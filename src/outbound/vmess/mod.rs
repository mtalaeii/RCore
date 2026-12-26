//! Pure-Rust VMess AEAD (alterId = 0) outbound supporting both TCP (`0x01`)
//! and UDP (`0x02`) streams.

mod kdf;

use std::{
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use aes::cipher::{generic_array::GenericArray, BlockEncrypt};
use aes::Aes128;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::Aes128Gcm;
use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use chacha20poly1305::ChaCha20Poly1305;
use md5::Md5;
use rand::{Rng, RngCore};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, Mutex as AsyncMutex};
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::common::{BoxPacketConn, BoxStream, ManagedStream, PacketConn, TargetAddr};
use crate::log::format_error_chain;
use crate::outbound::Outbound;
use crate::transport::{dial_transport, SecurityConfig, TransportConfig};
use crate::{log_error, log_warn};
use kdf::{kdf, kdf16};

const MAX_CHUNK: usize = 8192;
const OPT_CHUNK_STREAM: u8 = 0x01;
const CMD_TCP: u8 = 0x01;
const CMD_UDP: u8 = 0x02;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Security {
    Aes128Gcm,
    Chacha20Poly1305,
    None,
}

impl Security {
    pub fn parse(s: &str) -> Result<Self> {
        Ok(match s {
            "" | "auto" | "aes-128-gcm" => Self::Aes128Gcm,
            "chacha20-poly1305" => Self::Chacha20Poly1305,
            "none" => Self::None,
            other => bail!("unsupported vmess security '{other}'"),
        })
    }
    fn id(self) -> u8 {
        match self {
            Self::Aes128Gcm => 3,
            Self::Chacha20Poly1305 => 4,
            Self::None => 5,
        }
    }
}

fn md5(data: &[u8]) -> [u8; 16] {
    let mut o = [0u8; 16];
    o.copy_from_slice(&Md5::digest(data));
    o
}

fn sha256_16(data: &[u8]) -> [u8; 16] {
    let mut o = [0u8; 16];
    o.copy_from_slice(&Sha256::digest(data)[..16]);
    o
}

fn cmd_key(uuid: &Uuid) -> [u8; 16] {
    let mut b = uuid.as_bytes().to_vec();
    b.extend_from_slice(b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
    md5(&b)
}

fn fnv1a32(data: &[u8]) -> u32 {
    let mut h: u32 = 0x811c9dc5;
    for b in data {
        h ^= *b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

fn aead_err(what: &'static str) -> impl Fn(aes_gcm::aead::Error) -> anyhow::Error {
    move |_| anyhow!("{what}")
}

fn gcm_seal(key: &[u8; 16], nonce: &[u8], msg: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    Aes128Gcm::new(GenericArray::from_slice(key))
        .encrypt(GenericArray::from_slice(&nonce[..12]), Payload { msg, aad })
        .map_err(aead_err("aes-gcm seal failed"))
}

fn gcm_open(key: &[u8; 16], nonce: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
    Aes128Gcm::new(GenericArray::from_slice(key))
        .decrypt(GenericArray::from_slice(&nonce[..12]), msg)
        .map_err(aead_err("aes-gcm open failed"))
}

fn create_auth_id(cmd_key: &[u8; 16], ts: u64) -> [u8; 16] {
    let mut buf = [0u8; 16];
    buf[..8].copy_from_slice(&ts.to_be_bytes());
    rand::thread_rng().fill_bytes(&mut buf[8..12]);
    let crc = crc32fast::hash(&buf[..12]);
    buf[12..].copy_from_slice(&crc.to_be_bytes());
    let key = kdf16(cmd_key, &[b"AES Auth ID Encryption".as_slice()]);
    Aes128::new(GenericArray::from_slice(&key)).encrypt_block(GenericArray::from_mut_slice(&mut buf));
    buf
}

/// AuthID(16) | Enc(len)(18) | ConnNonce(8) | Enc(header)
fn seal_header(cmd_key: &[u8; 16], header: &[u8]) -> Result<Vec<u8>> {
    let ts = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let auth_id = create_auth_id(cmd_key, ts);
    let mut nonce = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut nonce);

    let len_key = kdf16(cmd_key, &[b"VMess Header AEAD Key_Length".as_slice(), &auth_id, &nonce]);
    let len_iv = kdf(cmd_key, &[b"VMess Header AEAD Nonce_Length".as_slice(), &auth_id, &nonce]);
    let enc_len = gcm_seal(&len_key, &len_iv, &(header.len() as u16).to_be_bytes(), &auth_id)?;

    let hdr_key = kdf16(cmd_key, &[b"VMess Header AEAD Key".as_slice(), &auth_id, &nonce]);
    let hdr_iv = kdf(cmd_key, &[b"VMess Header AEAD Nonce".as_slice(), &auth_id, &nonce]);
    let enc_hdr = gcm_seal(&hdr_key, &hdr_iv, header, &auth_id)?;

    let mut out = Vec::with_capacity(16 + enc_len.len() + 8 + enc_hdr.len());
    out.extend_from_slice(&auth_id);
    out.extend_from_slice(&enc_len);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&enc_hdr);
    Ok(out)
}

fn build_request_header(
    cmd: u8,
    sec: Security,
    body_key: &[u8; 16],
    body_iv: &[u8; 16],
    resp_v: u8,
    host: &str,
    port: u16,
) -> Result<Vec<u8>> {
    let mut rng = rand::thread_rng();
    let pad_len: u8 = rng.gen_range(0..16);
    let mut h = Vec::with_capacity(96);
    h.push(1); // version
    h.extend_from_slice(body_iv);
    h.extend_from_slice(body_key);
    h.push(resp_v);
    h.push(OPT_CHUNK_STREAM);
    h.push((pad_len << 4) | sec.id());
    h.push(0); // reserved
    h.push(cmd);
    h.extend_from_slice(&port.to_be_bytes());
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            h.push(0x01);
            h.extend_from_slice(&ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            h.push(0x03);
            h.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            if host.is_empty() || host.len() > 255 {
                bail!("invalid target domain '{host}'");
            }
            h.push(0x02);
            h.push(host.len() as u8);
            h.extend_from_slice(host.as_bytes());
        }
    }
    let mut pad = vec![0u8; pad_len as usize];
    rng.fill_bytes(&mut pad);
    h.extend_from_slice(&pad);
    let f = fnv1a32(&h);
    h.extend_from_slice(&f.to_be_bytes());
    Ok(h)
}

enum BodyAead {
    Aes(Box<Aes128Gcm>),
    Chacha(Box<ChaCha20Poly1305>),
    Plain,
}

struct ChunkCodec {
    aead: BodyAead,
    iv: [u8; 16],
    count: u16,
}

impl ChunkCodec {
    fn new(sec: Security, key: &[u8; 16], iv: &[u8; 16]) -> Self {
        let aead = match sec {
            Security::Aes128Gcm => BodyAead::Aes(Box::new(Aes128Gcm::new(GenericArray::from_slice(key)))),
            Security::Chacha20Poly1305 => {
                let k1 = md5(key);
                let k2 = md5(&k1);
                let mut k = [0u8; 32];
                k[..16].copy_from_slice(&k1);
                k[16..].copy_from_slice(&k2);
                BodyAead::Chacha(Box::new(ChaCha20Poly1305::new(GenericArray::from_slice(&k))))
            }
            Security::None => BodyAead::Plain,
        };
        Self { aead, iv: *iv, count: 0 }
    }

    fn next_nonce(&mut self) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[..2].copy_from_slice(&self.count.to_be_bytes());
        n[2..].copy_from_slice(&self.iv[2..12]);
        self.count = self.count.wrapping_add(1);
        n
    }

    fn seal(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        let n = self.next_nonce();
        let n = GenericArray::from_slice(&n);
        let ct = match &self.aead {
            BodyAead::Aes(c) => c.encrypt(n, data).map_err(aead_err("chunk seal failed"))?,
            BodyAead::Chacha(c) => c.encrypt(n, data).map_err(aead_err("chunk seal failed"))?,
            BodyAead::Plain => data.to_vec(),
        };
        let mut out = Vec::with_capacity(2 + ct.len());
        out.extend_from_slice(&(ct.len() as u16).to_be_bytes());
        out.extend_from_slice(&ct);
        Ok(out)
    }

    fn open(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        let n = self.next_nonce();
        let n = GenericArray::from_slice(&n);
        Ok(match &self.aead {
            BodyAead::Aes(c) => c.decrypt(n, data).map_err(aead_err("chunk auth failed"))?,
            BodyAead::Chacha(c) => c.decrypt(n, data).map_err(aead_err("chunk auth failed"))?,
            BodyAead::Plain => data.to_vec(),
        })
    }
}

async fn read_response_header<R: AsyncRead + Unpin>(
    r: &mut R,
    key: &[u8; 16],
    iv: &[u8; 16],
    expected_v: u8,
) -> Result<()> {
    let len_key = kdf16(key, &[b"AEAD Resp Header Len Key".as_slice()]);
    let len_iv = kdf(iv, &[b"AEAD Resp Header Len IV".as_slice()]);
    let mut buf = [0u8; 18];
    r.read_exact(&mut buf).await.context(
        "server closed before sending a VMess response (wrong UUID, clock skew > 120s, or target unreachable)",
    )?;
    let len = gcm_open(&len_key, &len_iv, &buf).context("response header length")?;
    let len = u16::from_be_bytes([len[0], len[1]]) as usize;

    let hdr_key = kdf16(key, &[b"AEAD Resp Header Key".as_slice()]);
    let hdr_iv = kdf(iv, &[b"AEAD Resp Header IV".as_slice()]);
    let mut p = vec![0u8; len + 16];
    r.read_exact(&mut p).await.context("reading response header")?;
    let hdr = gcm_open(&hdr_key, &hdr_iv, &p).context("response header")?;
    if hdr.len() < 4 || hdr[0] != expected_v {
        bail!("response header mismatch");
    }
    Ok(())
}

#[derive(Clone, Default)]
pub struct ErrorSlot(Arc<Mutex<Option<String>>>);

impl ErrorSlot {
    fn set(&self, e: &anyhow::Error) {
        let mut g = self.0.lock().unwrap();
        if g.is_none() {
            *g = Some(format!("{e:#}"));
        }
    }
    pub fn get(&self) -> Option<String> {
        self.0.lock().unwrap().clone()
    }
}

pub struct Tunnel {
    pub stream: ManagedStream,
    #[allow(dead_code)]
    pub errors: ErrorSlot,
}

fn gen_session_keys() -> ([u8; 16], [u8; 16], u8, [u8; 16], [u8; 16]) {
    let mut rng = rand::thread_rng();
    let mut req_key = [0u8; 16];
    let mut req_iv = [0u8; 16];
    rng.fill_bytes(&mut req_key);
    rng.fill_bytes(&mut req_iv);
    let resp_v: u8 = rng.gen();
    let resp_key = sha256_16(&req_key);
    let resp_iv = sha256_16(&req_iv);
    (req_key, req_iv, resp_v, resp_key, resp_iv)
}

/// Open a VMess TCP tunnel through `server` (using `security` + `transport`) to `host:port`.
#[allow(clippy::too_many_arguments)]
pub async fn connect_tcp(
    server: SocketAddr,
    server_host: &str,
    uuid: &Uuid,
    sec: Security,
    host: &str,
    port: u16,
    bind_iface: Option<&str>,
    tls: &SecurityConfig,
    transport: &TransportConfig,
) -> Result<Tunnel> {
    let base = dial_transport(server, server_host, bind_iface, tls, transport).await?;
    let (req_key, req_iv, resp_v, resp_key, resp_iv) = gen_session_keys();
    let header = build_request_header(CMD_TCP, sec, &req_key, &req_iv, resp_v, host, port)?;
    let sealed = seal_header(&cmd_key(uuid), &header)?;

    let mut enc = ChunkCodec::new(sec, &req_key, &req_iv);
    let mut dec = ChunkCodec::new(sec, &resp_key, &resp_iv);

    let (app, inner) = tokio::io::duplex(32 * 1024);
    let (mut app_r, mut app_w) = tokio::io::split(inner);
    let (mut tcp_r, mut tcp_w) = tokio::io::split(base);
    let errors = ErrorSlot::default();

    let errs = errors.clone();
    let up_task = tokio::spawn(async move {
        let res: Result<()> = async {
            tcp_w.write_all(&sealed).await?;
            let mut buf = vec![0u8; MAX_CHUNK];
            loop {
                let n = app_r.read(&mut buf).await?;
                let chunk = enc.seal(&buf[..n])?;
                tcp_w.write_all(&chunk).await?;
                if n == 0 {
                    break;
                }
            }
            let _ = tcp_w.shutdown().await;
            Ok(())
        }
        .await;
        if let Err(e) = res {
            let err = e.context("uplink");
            log_warn!("vmess", "TCP {}", format_error_chain(&err));
            errs.set(&err);
        }
    });

    let errs = errors.clone();
    let dn_task = tokio::spawn(async move {
        let res: Result<()> = async {
            read_response_header(&mut tcp_r, &resp_key, &resp_iv, resp_v).await?;
            loop {
                let mut lb = [0u8; 2];
                match tcp_r.read_exact(&mut lb).await {
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                    Err(e) => return Err(e.into()),
                }
                let mut ct = vec![0u8; u16::from_be_bytes(lb) as usize];
                tcp_r.read_exact(&mut ct).await?;
                let pt = dec.open(&ct)?;
                if pt.is_empty() {
                    break;
                }
                app_w.write_all(&pt).await?;
            }
            Ok(())
        }
        .await;
        if let Err(e) = res {
            let err = e.context("downlink");
            log_error!("vmess", "TCP {}", format_error_chain(&err));
            errs.set(&err);
        }
        let _ = app_w.shutdown().await;
    });

    Ok(Tunnel {
        stream: ManagedStream::new(app, vec![up_task, dn_task]),
        errors,
    })
}

struct VmessUdpConn {
    tx: mpsc::Sender<Vec<u8>>,
    rx: AsyncMutex<mpsc::Receiver<Vec<u8>>>,
    errors: ErrorSlot,
    tasks: [JoinHandle<()>; 2],
}

impl Drop for VmessUdpConn {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

#[async_trait]
impl PacketConn for VmessUdpConn {
    async fn send(&self, data: &[u8]) -> Result<()> {
        self.tx
            .send(data.to_vec())
            .await
            .map_err(|_| anyhow!("vmess udp uplink closed"))
    }

    async fn recv(&self) -> Result<Vec<u8>> {
        let mut rx = self.rx.lock().await;
        rx.recv().await.ok_or_else(|| {
            if let Some(e) = self.errors.get() {
                anyhow!("vmess udp closed: {e}")
            } else {
                anyhow!("vmess udp downlink closed")
            }
        })
    }
}

/// Open a VMess UDP session (`CMD_UDP = 0x02`) through `server` to `host:port`.
#[allow(clippy::too_many_arguments)]
pub async fn connect_udp(
    server: SocketAddr,
    server_host: &str,
    uuid: &Uuid,
    sec: Security,
    host: &str,
    port: u16,
    bind_iface: Option<&str>,
    tls: &SecurityConfig,
    transport: &TransportConfig,
) -> Result<BoxPacketConn> {
    let base = dial_transport(server, server_host, bind_iface, tls, transport).await?;
    let (req_key, req_iv, resp_v, resp_key, resp_iv) = gen_session_keys();
    let header = build_request_header(CMD_UDP, sec, &req_key, &req_iv, resp_v, host, port)?;
    let sealed = seal_header(&cmd_key(uuid), &header)?;

    let mut enc = ChunkCodec::new(sec, &req_key, &req_iv);
    let mut dec = ChunkCodec::new(sec, &resp_key, &resp_iv);

    let (up_tx, mut up_rx) = mpsc::channel::<Vec<u8>>(16);
    let (dn_tx, dn_rx) = mpsc::channel::<Vec<u8>>(16);
    let (mut tcp_r, mut tcp_w) = tokio::io::split(base);
    let errors = ErrorSlot::default();

    let errs = errors.clone();
    let up_task = tokio::spawn(async move {
        let res: Result<()> = async {
            tcp_w.write_all(&sealed).await?;
            while let Some(pkt) = up_rx.recv().await {
                if pkt.is_empty() || pkt.len() > 65000 {
                    continue;
                }
                let chunk = enc.seal(&pkt)?;
                tcp_w.write_all(&chunk).await?;
            }
            let eof = enc.seal(&[])?;
            let _ = tcp_w.write_all(&eof).await;
            let _ = tcp_w.shutdown().await;
            Ok(())
        }
        .await;
        if let Err(e) = res {
            let err = e.context("udp uplink");
            log_warn!("vmess", "{}", format_error_chain(&err));
            errs.set(&err);
        }
    });

    let errs = errors.clone();
    let dn_task = tokio::spawn(async move {
        let res: Result<()> = async {
            read_response_header(&mut tcp_r, &resp_key, &resp_iv, resp_v).await?;
            loop {
                let mut lb = [0u8; 2];
                match tcp_r.read_exact(&mut lb).await {
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                    Err(e) => return Err(e.into()),
                }
                let mut ct = vec![0u8; u16::from_be_bytes(lb) as usize];
                tcp_r.read_exact(&mut ct).await?;
                let pt = dec.open(&ct)?;
                if pt.is_empty() {
                    break;
                }
                if dn_tx.send(pt).await.is_err() {
                    break;
                }
            }
            Ok(())
        }
        .await;
        if let Err(e) = res {
            let err = e.context("udp downlink");
            log_error!("vmess", "{}", format_error_chain(&err));
            errs.set(&err);
        }
    });

    Ok(Box::new(VmessUdpConn {
        tx: up_tx,
        rx: AsyncMutex::new(dn_rx),
        errors,
        tasks: [up_task, dn_task],
    }))
}

pub struct VmessOutbound {
    tag: String,
    server: SocketAddr,
    server_host: String,
    uuid: Uuid,
    sec: Security,
    tls: SecurityConfig,
    transport: TransportConfig,
    bind_iface: Option<String>,
}

impl VmessOutbound {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tag: String,
        server: SocketAddr,
        server_host: String,
        uuid: Uuid,
        sec: Security,
        tls: SecurityConfig,
        transport: TransportConfig,
        bind_iface: Option<String>,
    ) -> Self {
        Self {
            tag,
            server,
            server_host,
            uuid,
            sec,
            tls,
            transport,
            bind_iface,
        }
    }
}

#[async_trait]
impl Outbound for VmessOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn connect_tcp(&self, target: &TargetAddr) -> Result<BoxStream> {
        let t = connect_tcp(
            self.server,
            &self.server_host,
            &self.uuid,
            self.sec,
            &target.host(),
            target.port(),
            self.bind_iface.as_deref(),
            &self.tls,
            &self.transport,
        )
        .await?;
        Ok(Box::new(t.stream))
    }

    async fn connect_udp(&self, target: &TargetAddr) -> Result<BoxPacketConn> {
        connect_udp(
            self.server,
            &self.server_host,
            &self.uuid,
            self.sec,
            &target.host(),
            target.port(),
            self.bind_iface.as_deref(),
            &self.tls,
            &self.transport,
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fnv_known_vector() {
        assert_eq!(fnv1a32(b""), 0x811c9dc5);
        assert_eq!(fnv1a32(b"a"), 0xe40c292c);
    }

    #[test]
    fn chunk_roundtrip() {
        let k = [7u8; 16];
        let iv = [9u8; 16];
        for sec in [Security::Aes128Gcm, Security::Chacha20Poly1305, Security::None] {
            let mut e = ChunkCodec::new(sec, &k, &iv);
            let mut d = ChunkCodec::new(sec, &k, &iv);
            let c = e.seal(b"hello").unwrap();
            assert_eq!(d.open(&c[2..]).unwrap(), b"hello");
        }
    }
}
