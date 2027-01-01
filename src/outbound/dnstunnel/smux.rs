//! 100% pure-Rust `xtaci/smux` v1 client multiplexer (used by `dnstt`, `NoizDNS`, `VayDNS`).
//!
//! Exact 8-byte little-endian `smux` v1 frame header:
//! `version(1B=1) | cmd(1B: 0=SYN, 1=FIN, 2=PSH, 3=NOP) | length(u16 LE) | sid(u32 LE)`

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{anyhow, bail, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::common::{BoxStream, ManagedStream};

const SMUX_VER: u8 = 1;
const CMD_SYN: u8 = 0;
const CMD_FIN: u8 = 1;
const CMD_PSH: u8 = 2;
const CMD_NOP: u8 = 3;
const MAX_FRAME_PAYLOAD: usize = 16 * 1024;

fn encode_frame(cmd: u8, sid: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + payload.len());
    out.push(SMUX_VER);
    out.push(cmd);
    out.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    out.extend_from_slice(&sid.to_le_bytes());
    out.extend_from_slice(payload);
    out
}

pub struct SmuxSession {
    next_sid: AtomicU32,
    closed: Arc<AtomicBool>,
    out_tx: mpsc::Sender<Vec<u8>>,
    streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>>,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for SmuxSession {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        for t in &self.tasks {
            t.abort();
        }
    }
}

impl SmuxSession {
    /// Start a `smux` v1 client session over `transport` (typically the Noise NK stream).
    pub fn start_client(transport: BoxStream) -> Arc<Self> {
        let (mut tr_r, mut tr_w) = tokio::io::split(transport);
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(256);
        let streams: Arc<Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let closed = Arc::new(AtomicBool::new(false));

        // Writer pump
        let closed_w = closed.clone();
        let write_task = tokio::spawn(async move {
            while let Some(frame) = out_rx.recv().await {
                if tr_w.write_all(&frame).await.is_err() {
                    break;
                }
                if out_rx.is_empty() {
                    let _ = tr_w.flush().await;
                }
            }
            closed_w.store(true, Ordering::Release);
            let _ = tr_w.shutdown().await;
        });

        // Reader demux pump
        let streams_r = streams.clone();
        let closed_r = closed.clone();
        let read_task = tokio::spawn(async move {
            let mut hdr = [0u8; 8];
            loop {
                if tr_r.read_exact(&mut hdr).await.is_err() {
                    break;
                }
                let ver = hdr[0];
                let cmd = hdr[1];
                let len = u16::from_le_bytes([hdr[2], hdr[3]]) as usize;
                let sid = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
                let mut payload = vec![0u8; len];
                if len > 0 && tr_r.read_exact(&mut payload).await.is_err() {
                    break;
                }
                if ver != 1 && ver != 2 {
                    break;
                }
                match cmd {
                    CMD_PSH => {
                        let tx = streams_r.lock().unwrap().get(&sid).cloned();
                        if let Some(tx) = tx {
                            let _ = tx.send(payload).await;
                        }
                    }
                    CMD_FIN => {
                        streams_r.lock().unwrap().remove(&sid);
                    }
                    CMD_NOP | CMD_SYN => {}
                    _ => {}
                }
            }
            closed_r.store(true, Ordering::Release);
            streams_r.lock().unwrap().clear();
        });

        // Keepalive NOP task (every 10s, matching `smux.DefaultConfig()`)
        let ka_tx = out_tx.clone();
        let closed_ka = closed.clone();
        let ka_task = tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(10));
            interval.tick().await;
            loop {
                interval.tick().await;
                if closed_ka.load(Ordering::Acquire) {
                    break;
                }
                if ka_tx.send(encode_frame(CMD_NOP, 0, &[])).await.is_err() {
                    break;
                }
            }
        });

        Arc::new(Self {
            next_sid: AtomicU32::new(1), // Client stream IDs are odd: 1, 3, 5, ...
            closed,
            out_tx,
            streams,
            tasks: vec![write_task, read_task, ka_task],
        })
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Open a new multiplexed logical TCP stream over this `smux` session.
    pub async fn open_stream(&self) -> Result<BoxStream> {
        if self.is_closed() {
            bail!("smux session is closed");
        }
        let sid = self.next_sid.fetch_add(2, Ordering::Relaxed);
        let (in_tx, mut in_rx) = mpsc::channel::<Vec<u8>>(64);
        self.streams.lock().unwrap().insert(sid, in_tx);

        if self.out_tx.send(encode_frame(CMD_SYN, sid, &[])).await.is_err() {
            self.streams.lock().unwrap().remove(&sid);
            return Err(anyhow!("smux session writer closed"));
        }

        let (app, inner) = tokio::io::duplex(32 * 1024);
        let (mut app_r, mut app_w) = tokio::io::split(inner);

        let out_tx = self.out_tx.clone();
        let streams_up = self.streams.clone();
        let up_task = tokio::spawn(async move {
            let mut buf = vec![0u8; MAX_FRAME_PAYLOAD];
            loop {
                match app_r.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if out_tx.send(encode_frame(CMD_PSH, sid, &buf[..n])).await.is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = out_tx.send(encode_frame(CMD_FIN, sid, &[])).await;
            streams_up.lock().unwrap().remove(&sid);
        });

        let dn_task = tokio::spawn(async move {
            while let Some(chunk) = in_rx.recv().await {
                if app_w.write_all(&chunk).await.is_err() {
                    break;
                }
            }
            let _ = app_w.shutdown().await;
        });

        Ok(Box::new(ManagedStream::new(app, vec![up_task, dn_task])))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn smux_multiplexes_multiple_streams() {
        let (c_raw, mut s_raw) = tokio::io::duplex(64 * 1024);
        let sess = SmuxSession::start_client(Box::new(c_raw));

        // Minimal mock smux echo server
        let srv = tokio::spawn(async move {
            let mut hdr = [0u8; 8];
            while s_raw.read_exact(&mut hdr).await.is_ok() {
                let cmd = hdr[1];
                let len = u16::from_le_bytes([hdr[2], hdr[3]]) as usize;
                let sid = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
                let mut payload = vec![0u8; len];
                if len > 0 {
                    s_raw.read_exact(&mut payload).await.unwrap();
                }
                if cmd == CMD_PSH {
                    let resp = encode_frame(CMD_PSH, sid, &payload);
                    s_raw.write_all(&resp).await.unwrap();
                    s_raw.flush().await.unwrap();
                }
            }
        });

        let mut s1 = sess.open_stream().await.unwrap();
        let mut s2 = sess.open_stream().await.unwrap();

        s1.write_all(b"stream-1").await.unwrap();
        s2.write_all(b"stream-2").await.unwrap();

        let mut b1 = [0u8; 8];
        let mut b2 = [0u8; 8];
        s1.read_exact(&mut b1).await.unwrap();
        s2.read_exact(&mut b2).await.unwrap();
        assert_eq!(&b1, b"stream-1");
        assert_eq!(&b2, b"stream-2");

        drop(s1);
        drop(s2);
        drop(sess);
        let _ = srv.await;
    }
}
