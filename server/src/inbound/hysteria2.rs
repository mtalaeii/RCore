//! 100% pure-Rust Hysteria2 QUIC server inbound (`quinn` + `rustls/ring`):
//! - Optional Salamander UDP obfuscation (BLAKE2b-256) via `quinn::AsyncUdpSocket`
//! - HTTP/3 control stream + QPACK `/auth` POST authentication (returns status `233`)
//! - Per-QUIC-session concurrent tunnel enforcement (detects same-NAT sharing in < 1 ms!)
//! - Multiplexed QUIC bidirectional TCP streams (`0x401`) with metering, QoS, and instant kick
//! - Multiplexed QUIC unreliable datagrams for UDP relay

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};
use bytes::Bytes;
use quinn::crypto::rustls::QuicServerConfig;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{
    AsyncUdpSocket, Connection, Endpoint, EndpointConfig, IdleTimeout, RecvStream, Runtime,
    SendStream, ServerConfig as QuinnServerConfig, TokioRuntime, TransportConfig, UdpPoller,
};
use rand::RngCore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::{watch, Mutex as AsyncMutex};

use crate::inbound::ServerContext;
use crate::model::InboundConfig;
use crate::net_util::{
    dial_target, generate_self_signed_ed25519, is_private_ip, relay_bidirectional, TargetAddr,
};
use crate::syn_fp::ResolvedNatDevice;
use crate::transport::tls::load_pem_cert_and_key;

const HY2_TCP_REQUEST_ID: u64 = 0x401;
const SALAMANDER_SALT_LEN: usize = 8;
const H3_STREAM_CONTROL: u64 = 0x00;
const H3_FRAME_HEADERS: u64 = 0x01;
const H3_FRAME_SETTINGS: u64 = 0x04;
const H3_SETTING_H3_DATAGRAM: u64 = 0x33;

type Blake2b256 = Blake2b<U32>;

static NEXT_HY2_SESSION: AtomicU64 = AtomicU64::new(1);

// ============================================================================
// QUIC Varint + Salamander Obfuscation
// ============================================================================

fn encode_quic_varint(v: u64, out: &mut Vec<u8>) {
    if v < (1 << 6) {
        out.push(v as u8);
    } else if v < (1 << 14) {
        out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
    } else if v < (1 << 30) {
        out.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(&(v | 0xC000_0000_0000_0000).to_be_bytes());
    }
}

fn decode_quic_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut val = (first & 0x3F) as u64;
    for &b in &buf[1..len] {
        val = (val << 8) | (b as u64);
    }
    Some((val, len))
}

async fn read_quic_varint<R: AsyncRead + Unpin>(r: &mut R) -> Result<u64> {
    let mut b0 = [0u8; 1];
    r.read_exact(&mut b0).await?;
    let len = 1usize << (b0[0] >> 6);
    let mut val = (b0[0] & 0x3F) as u64;
    if len > 1 {
        let mut rest = [0u8; 7];
        r.read_exact(&mut rest[..len - 1]).await?;
        for &b in &rest[..len - 1] {
            val = (val << 8) | (b as u64);
        }
    }
    Ok(val)
}

fn salamander_key(psk: &[u8], salt: &[u8]) -> [u8; 32] {
    let mut h = Blake2b256::new();
    h.update(psk);
    h.update(salt);
    h.finalize().into()
}

fn salamander_obfuscate(psk: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let mut salt = [0u8; SALAMANDER_SALT_LEN];
    rand::thread_rng().fill_bytes(&mut salt);
    let key = salamander_key(psk, &salt);
    let mut out = Vec::with_capacity(SALAMANDER_SALT_LEN + plaintext.len());
    out.extend_from_slice(&salt);
    for (i, &b) in plaintext.iter().enumerate() {
        out.push(b ^ key[i % 32]);
    }
    out
}

fn salamander_deobfuscate_in_place(psk: &[u8], buf: &mut [u8]) -> usize {
    if buf.len() < SALAMANDER_SALT_LEN {
        return 0;
    }
    let mut salt = [0u8; SALAMANDER_SALT_LEN];
    salt.copy_from_slice(&buf[..SALAMANDER_SALT_LEN]);
    let key = salamander_key(psk, &salt);
    let plain_len = buf.len() - SALAMANDER_SALT_LEN;
    for i in 0..plain_len {
        buf[i] = buf[SALAMANDER_SALT_LEN + i] ^ key[i % 32];
    }
    plain_len
}

#[derive(Debug)]
struct SalamanderServerSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    psk: Vec<u8>,
}

impl AsyncUdpSocket for SalamanderServerSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let obfs = salamander_obfuscate(&self.psk, transmit.contents);
        let wrapped = Transmit {
            destination: transmit.destination,
            ecn: transmit.ecn,
            contents: &obfs,
            segment_size: None,
            src_ip: transmit.src_ip,
        };
        self.inner.try_send(&wrapped)
    }

    fn poll_recv(
        &self,
        cx: &mut TaskContext<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        match self.inner.poll_recv(cx, bufs, meta) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(count)) => {
                let mut kept = 0usize;
                for i in 0..count {
                    let raw_len = meta[i].len;
                    if raw_len < SALAMANDER_SALT_LEN {
                        continue;
                    }
                    let plain_len =
                        salamander_deobfuscate_in_place(&self.psk, &mut bufs[i][..raw_len]);
                    if kept != i {
                        let tmp = bufs[i][..plain_len].to_vec();
                        bufs[kept][..plain_len].copy_from_slice(&tmp);
                        meta[kept] = meta[i];
                    }
                    meta[kept].len = plain_len;
                    meta[kept].stride = plain_len;
                    kept += 1;
                }
                if kept == 0 {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                } else {
                    Poll::Ready(Ok(kept))
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        1
    }
}

// ============================================================================
// Minimal QPACK + RFC 7541 Huffman Decoder & HTTP/3 Response Builder
// ============================================================================

const HUFFMAN_CODES: [u32; 256] = [
    0x1ff8, 0x7fffd8, 0xfffffe2, 0xfffffe3, 0xfffffe4, 0xfffffe5, 0xfffffe6, 0xfffffe7, 0xfffffe8,
    0xffffea, 0x3ffffffc, 0xfffffe9, 0xfffffea, 0x3ffffffd, 0xfffffeb, 0xfffffec, 0xfffffed,
    0xfffffee, 0xfffffef, 0xffffff0, 0xffffff1, 0xffffff2, 0x3ffffffe, 0xffffff3, 0xffffff4,
    0xffffff5, 0xffffff6, 0xffffff7, 0xffffff8, 0xffffff9, 0xffffffa, 0xffffffb, 0x14, 0x3f8,
    0x3f9, 0xffa, 0x1ff9, 0x15, 0xf8, 0x7fa, 0x3fa, 0x3fb, 0xf9, 0x7fb, 0xfa, 0x16, 0x17, 0x18,
    0x0, 0x1, 0x2, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x5c, 0xfb, 0x7ffc, 0x20, 0xffb,
    0x3fc, 0x1ffa, 0x21, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68,
    0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72, 0xfc, 0x73, 0xfd, 0x1ffb, 0x7fff0,
    0x1ffc, 0x3ffc, 0x22, 0x7ffd, 0x3, 0x23, 0x4, 0x24, 0x5, 0x25, 0x26, 0x27, 0x6, 0x74, 0x75,
    0x28, 0x29, 0x2a, 0x7, 0x2b, 0x76, 0x2c, 0x8, 0x9, 0x2d, 0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7ffe,
    0x7fc, 0x3ffd, 0x1ffd, 0xffffffc, 0xfffe6, 0x3fffd2, 0xfffe7, 0xfffe8, 0x3fffd3, 0x3fffd4,
    0x3fffd5, 0x7fffd9, 0x3fffd6, 0x7fffda, 0x7fffdb, 0x7fffdc, 0x7fffdd, 0x7fffde, 0xffffeb,
    0x7fffdf, 0xffffec, 0xffffed, 0x3fffd7, 0x7fffe0, 0xffffee, 0x7fffe1, 0x7fffe2, 0x7fffe3,
    0x7fffe4, 0x1fffdc, 0x3fffd8, 0x7fffe5, 0x3fffd9, 0x7fffe6, 0x7fffe7, 0xffffef, 0x3fffda,
    0x1fffdd, 0xfffe9, 0x3fffdb, 0x3fffdc, 0x7fffe8, 0x7fffe9, 0x1fffde, 0x7fffea, 0x3fffdd,
    0x3fffde, 0xfffff0, 0x1fffdf, 0x3fffdf, 0x7fffeb, 0x7fffec, 0x1fffe0, 0x1fffe1, 0x3fffe0,
    0x1fffe2, 0x7fffed, 0x3fffe1, 0x7fffee, 0x7fffef, 0xfffea, 0x3fffe2, 0x3fffe3, 0x3fffe4,
    0x7ffff0, 0x3fffe5, 0x3fffe6, 0x7ffff1, 0x3ffffe0, 0x3ffffe1, 0xfffeb, 0x7fff1, 0x3fffe7,
    0x7ffff2, 0x3fffe8, 0x1ffffec, 0x3ffffe2, 0x3ffffe3, 0x3ffffe4, 0x7ffffde, 0x7ffffdf,
    0x3ffffe5, 0xfffff1, 0x1ffffed, 0x7fff2, 0x1fffe3, 0x3ffffe6, 0x7ffffe0, 0x7ffffe1, 0x3ffffe7,
    0x7ffffe2, 0xfffff2, 0x1fffe4, 0x1fffe5, 0x3ffffe8, 0x3ffffe9, 0xffffffd, 0x7ffffe3, 0x7ffffe4,
    0x7ffffe5, 0xfffec, 0xfffff3, 0xfffed, 0x1fffe6, 0x3fffe9, 0x1fffe7, 0x1fffe8, 0x7ffff3,
    0x3fffea, 0x3fffeb, 0x1ffffee, 0x1ffffef, 0xfffff4, 0xfffff5, 0x3ffffea, 0x7ffff4, 0x3ffffeb,
    0x7ffffe6, 0x3ffffec, 0x3ffffed, 0x7ffffe7, 0x7ffffe8, 0x7ffffe9, 0x7ffffea, 0x7ffffeb,
    0xffffffe, 0x7ffffec, 0x7ffffed, 0x7ffffee, 0x7ffffef, 0x7fffff0, 0x3ffffee,
];

const HUFFMAN_LENGTHS: [u8; 256] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5,
    5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6,
    6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22,
    23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22,
    21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20,
    22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19,
    21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22,
    22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
];

fn huffman_decode(data: &[u8]) -> Option<String> {
    let mut out = Vec::with_capacity(data.len() * 2);
    let mut cur: u32 = 0;
    let mut bits: u8 = 0;
    for &byte in data {
        for shift in (0..8).rev() {
            cur = (cur << 1) | (((byte >> shift) & 1) as u32);
            bits += 1;
            if bits >= 5 {
                for sym in 0..256 {
                    if HUFFMAN_LENGTHS[sym] == bits && HUFFMAN_CODES[sym] == cur {
                        out.push(sym as u8);
                        cur = 0;
                        bits = 0;
                        break;
                    }
                }
            }
            if bits > 30 {
                return None;
            }
        }
    }
    String::from_utf8(out).ok()
}

fn decode_qpack_int(buf: &[u8], prefix_bits: u8) -> Option<(usize, usize)> {
    let first = *buf.first()?;
    let max = (1usize << prefix_bits) - 1;
    let val = (first as usize) & max;
    if val < max {
        return Some((val, 1));
    }
    let mut acc = val;
    let mut shift = 0u32;
    for (i, &b) in buf[1..].iter().enumerate() {
        acc += ((b & 0x7f) as usize) << shift;
        if (b & 0x80) == 0 {
            return Some((acc, i + 2));
        }
        shift += 7;
        if shift > 28 {
            return None;
        }
    }
    None
}

fn decode_qpack_str(buf: &[u8], prefix_bits: u8) -> Option<(String, usize)> {
    let first = *buf.first()?;
    let huffman = (first & (1u8 << prefix_bits)) != 0;
    let (len, used) = decode_qpack_int(buf, prefix_bits)?;
    if buf.len() < used + len {
        return None;
    }
    let raw = &buf[used..used + len];
    let s = if huffman {
        huffman_decode(raw)?
    } else {
        String::from_utf8(raw.to_vec()).ok()?
    };
    Some((s, used + len))
}

/// Extract headers (lowercase name -> value) from a QPACK-encoded HTTP/3 HEADERS block.
fn decode_qpack_headers(block: &[u8]) -> HashMap<String, String> {
    let mut map = HashMap::new();
    if block.len() < 2 {
        return map;
    }
    // Skip Required Insert Count (8-bit prefix) and Delta Base (7-bit prefix)
    let Some((_, u1)) = decode_qpack_int(block, 8) else {
        return map;
    };
    let Some((_, u2)) = decode_qpack_int(&block[u1..], 7) else {
        return map;
    };
    let mut p = u1 + u2;
    while p < block.len() {
        let b = block[p];
        if (b & 0x80) != 0 {
            // Indexed field line (static/dynamic)
            let Some((idx, used)) = decode_qpack_int(&block[p..], 6) else {
                break;
            };
            if (b & 0x40) != 0 {
                match idx {
                    20 => { map.insert(":method".into(), "POST".into()); }
                    17 => { map.insert(":method".into(), "GET".into()); }
                    _ => {}
                }
            }
            p += used;
        } else if (b & 0xC0) == 0x40 {
            // Literal field line with name reference
            let is_static = (b & 0x10) != 0;
            let Some((idx, u_idx)) = decode_qpack_int(&block[p..], 4) else {
                break;
            };
            p += u_idx;
            let Some((val, u_val)) = decode_qpack_str(&block[p..], 7) else {
                break;
            };
            p += u_val;
            if is_static {
                let name = match idx {
                    0 => ":authority",
                    1 => ":path",
                    _ => "",
                };
                if !name.is_empty() {
                    map.insert(name.into(), val);
                }
            }
        } else if (b & 0xE0) == 0x20 {
            // Literal field line with literal name (3-bit prefix, H at bit 3)
            let Some((name, u_name)) = decode_qpack_str(&block[p..], 3) else {
                break;
            };
            p += u_name;
            let Some((val, u_val)) = decode_qpack_str(&block[p..], 7) else {
                break;
            };
            p += u_val;
            map.insert(name.to_ascii_lowercase(), val);
        } else {
            break;
        }
    }
    map
}

fn encode_qpack_int(prefix_bits: u8, prefix_mask: u8, val: usize, out: &mut Vec<u8>) {
    let max = (1usize << prefix_bits) - 1;
    if val < max {
        out.push(prefix_mask | (val as u8));
    } else {
        out.push(prefix_mask | (max as u8));
        let mut rem = val - max;
        while rem >= 128 {
            out.push(((rem & 0x7f) as u8) | 0x80);
            rem >>= 7;
        }
        out.push(rem as u8);
    }
}

fn encode_qpack_lit_header(name: &str, value: &str, out: &mut Vec<u8>) {
    encode_qpack_int(3, 0x20, name.len(), out);
    out.extend_from_slice(name.as_bytes());
    encode_qpack_int(7, 0x00, value.len(), out);
    out.extend_from_slice(value.as_bytes());
}

fn build_h3_server_control_stream() -> Vec<u8> {
    let mut settings = Vec::new();
    encode_quic_varint(H3_SETTING_H3_DATAGRAM, &mut settings);
    encode_quic_varint(1, &mut settings);

    let mut out = Vec::new();
    encode_quic_varint(H3_STREAM_CONTROL, &mut out);
    encode_quic_varint(H3_FRAME_SETTINGS, &mut out);
    encode_quic_varint(settings.len() as u64, &mut out);
    out.extend_from_slice(&settings);
    out
}

fn build_h3_auth_response(status: u16, cc_rx_bps: u64) -> Vec<u8> {
    let mut block = Vec::with_capacity(128);
    block.push(0x00);
    block.push(0x00);
    encode_qpack_lit_header(":status", &status.to_string(), &mut block);
    if status == 233 {
        encode_qpack_lit_header("hysteria-udp", "true", &mut block);
        encode_qpack_lit_header("hysteria-cc-rx", &cc_rx_bps.to_string(), &mut block);
        encode_qpack_lit_header("hysteria-padding", "rcore-server-hysteria2", &mut block);
    }
    let mut frame = Vec::with_capacity(8 + block.len());
    encode_quic_varint(H3_FRAME_HEADERS, &mut frame);
    encode_quic_varint(block.len() as u64, &mut frame);
    frame.extend_from_slice(&block);
    frame
}

// ============================================================================
// Bidirectional QUIC Stream Wrapper
// ============================================================================

struct Hy2TcpStream {
    send: SendStream,
    recv: RecvStream,
}

impl AsyncRead for Hy2TcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(Pin::new(&mut self.recv), cx, buf)
    }
}

impl AsyncWrite for Hy2TcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}

/// Start a Hysteria2 QUIC UDP inbound listener.
pub async fn run_hysteria2_inbound(
    ctx: Arc<ServerContext>,
    inb: InboundConfig,
    mut stop_rx: watch::Receiver<bool>,
) -> Result<()> {
    let (certs, key) = if !inb.tls.cert_path.is_empty() && !inb.tls.key_path.is_empty() {
        load_pem_cert_and_key(&inb.tls.cert_path, &inb.tls.key_path)?
    } else {
        let cn = if inb.tls.sni.is_empty() {
            "hysteria"
        } else {
            &inb.tls.sni
        };
        let (c, k) = generate_self_signed_ed25519(cn);
        (
            vec![CertificateDer::from(c)],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(k)),
        )
    };

    #[allow(deprecated)]
    let mut tls_cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("building Hysteria2 rustls ServerConfig")?;
    tls_cfg.alpn_protocols = vec![b"h3".to_vec()];

    let quic_crypto = QuicServerConfig::try_from(tls_cfg)
        .map_err(|e| anyhow!("converting rustls ServerConfig to QuicServerConfig: {e}"))?;
    let mut server_cfg = QuinnServerConfig::with_crypto(Arc::new(quic_crypto));

    let mut transport = TransportConfig::default();
    transport.max_idle_timeout(Some(IdleTimeout::try_from(Duration::from_secs(60)).unwrap()));
    transport.keep_alive_interval(Some(Duration::from_secs(15)));
    transport.datagram_receive_buffer_size(Some(2 * 1024 * 1024));
    transport.datagram_send_buffer_size(2 * 1024 * 1024);
    server_cfg.transport_config(Arc::new(transport));

    let bind_addr: SocketAddr = format!("{}:{}", inb.listen, inb.port)
        .parse()
        .with_context(|| format!("invalid Hysteria2 listen addr {}:{}", inb.listen, inb.port))?;
    let std_sock = std::net::UdpSocket::bind(bind_addr)
        .with_context(|| format!("binding Hysteria2 UDP {bind_addr}"))?;
    std_sock.set_nonblocking(true)?;

    let runtime: Arc<dyn Runtime> = Arc::new(TokioRuntime);
    let raw_async = runtime.wrap_udp_socket(std_sock)?;
    let socket: Arc<dyn AsyncUdpSocket> = if !inb.hy2_obfs_password.is_empty() {
        Arc::new(SalamanderServerSocket {
            inner: raw_async,
            psk: inb.hy2_obfs_password.as_bytes().to_vec(),
        })
    } else {
        raw_async
    };

    let endpoint = Endpoint::new_with_abstract_socket(
        EndpointConfig::default(),
        Some(server_cfg),
        socket,
        runtime,
    )?;

    eprintln!(
        "[engine] Hysteria2 QUIC listening on UDP {bind_addr} ({}{})",
        inb.tag,
        if inb.hy2_obfs_password.is_empty() {
            ""
        } else {
            " + Salamander"
        }
    );

    loop {
        tokio::select! {
            biased;
            _ = stop_rx.changed() => {
                if *stop_rx.borrow() {
                    break;
                }
            }
            incoming = endpoint.accept() => {
                let Some(inc) = incoming else { break };
                let ctx = ctx.clone();
                let inb = inb.clone();
                tokio::spawn(async move {
                    match inc.await {
                        Ok(conn) => handle_hy2_connection(ctx, inb, conn).await,
                        Err(e) => eprintln!("[hy2] '{}' QUIC handshake error: {e}", inb.tag),
                    }
                });
            }
        }
    }

    endpoint.close(0u32.into(), b"reload");
    Ok(())
}

async fn handle_hy2_connection(ctx: Arc<ServerContext>, inb: InboundConfig, conn: Connection) {
    let peer = conn.remote_address();

    // Open HTTP/3 server control stream (SETTINGS_H3_DATAGRAM = 1) and KEEP IT ALIVE
    // for the entire QUIC session — closing it early violates RFC 9114 §6.2.1
    // (`H3_CLOSED_CRITICAL_STREAM`) and causes hysteria/sing-box/v2rayNG clients to abort!
    let _server_ctrl_stream = match conn.open_uni().await {
        Ok(mut ctrl) => {
            let _ = ctrl.write_all(&build_h3_server_control_stream()).await;
            Some(ctrl)
        }
        Err(_) => None,
    };

    // Wait for client's HTTP/3 POST /auth request stream
    let (mut auth_send, mut auth_recv) =
        match tokio::time::timeout(Duration::from_secs(10), conn.accept_bi()).await {
            Ok(Ok(pair)) => pair,
            _ => return,
        };

    let Ok(frame_type) = read_quic_varint(&mut auth_recv).await else {
        return;
    };
    if frame_type != H3_FRAME_HEADERS {
        return;
    }
    let Ok(frame_len) = read_quic_varint(&mut auth_recv).await else {
        return;
    };
    if frame_len > 8192 {
        return;
    }
    let mut hdr_block = vec![0u8; frame_len as usize];
    if auth_recv.read_exact(&mut hdr_block).await.is_err() {
        return;
    }

    let headers = decode_qpack_headers(&hdr_block);
    let auth_pass = headers.get("hysteria-auth").cloned().unwrap_or_default();

    let Some((user, device)) = ctx.resolve_user_by_password(&auth_pass) else {
        eprintln!("[hy2] '{}' auth 404 (unknown password) from {peer}", inb.tag);
        let _ = auth_send.write_all(&build_h3_auth_response(404, 0)).await;
        let _ = auth_send.finish();
        return;
    };

    // Admit the persistent QUIC tunnel session immediately!
    // Each client device holds 1 persistent Hysteria2 QUIC tunnel -> instant same-NAT detection!
    let session_id = NEXT_HY2_SESSION.fetch_add(1, Ordering::Relaxed);
    let nat_dev = ResolvedNatDevice {
        device_key: format!("tunnel:hy2:{session_id}"),
        device_label: format!("Hysteria2 Tunnel #{session_id} ({})", peer.ip()),
        os_family: "QUIC/Hy2".to_string(),
        nat_cluster_id: None,
    };
    let tunnel_override = Some((
        format!("tunnel:hy2:{session_id}"),
        format!("Hysteria2 #{session_id} ({})", peer.ip()),
    ));
    let user_outbound = user.outbound_tag.clone();

    let session_guard = match ctx.admit_user(
        user.clone(),
        device.clone(),
        &inb,
        peer,
        &nat_dev,
        "hysteria2://tunnel".to_string(),
        tunnel_override,
    ) {
        Ok(g) => Arc::new(g),
        Err(e) => {
            eprintln!("[hy2] '{}' auth 403 for {} from {peer}: {e}", inb.tag, user.username);
            let _ = auth_send.write_all(&build_h3_auth_response(403, 0)).await;
            let _ = auth_send.finish();
            return;
        }
    };

    let cc_rx = inb.hy2_down_mbps.saturating_mul(125_000);
    if auth_send
        .write_all(&build_h3_auth_response(233, cc_rx))
        .await
        .is_err()
    {
        return;
    }
    let _ = auth_send.finish();

    // Background task: watch for admin kick / quota expiry and immediately close QUIC connection
    let conn_kick = conn.clone();
    let mut kick_rx = session_guard.cancel_rx.clone();
    tokio::spawn(async move {
        while kick_rx.changed().await.is_ok() {
            if *kick_rx.borrow() {
                conn_kick.close(0u32.into(), b"kicked");
                break;
            }
        }
    });

    // Background task: Hysteria2 QUIC UDP datagram relay
    let conn_udp = conn.clone();
    let ctx_udp = ctx.clone();
    let guard_udp = session_guard.clone();
    let udp_task = tokio::spawn(async move {
        handle_hy2_udp_datagrams(ctx_udp, conn_udp, guard_udp).await;
    });

    // Main loop: accept multiplexed Hysteria2 TCP streams (0x401)
    loop {
        if session_guard.is_cancelled() {
            break;
        }
        let Ok((send, recv)) = conn.accept_bi().await else {
            break;
        };
        let ctx_c = ctx.clone();
        let guard_c = session_guard.clone();
        let ob_tag = user_outbound.clone();
        tokio::spawn(async move {
            handle_hy2_tcp_stream(ctx_c, send, recv, guard_c, &ob_tag).await;
        });
    }

    udp_task.abort();
}

async fn handle_hy2_tcp_stream(
    ctx: Arc<ServerContext>,
    mut send: SendStream,
    mut recv: RecvStream,
    guard: Arc<crate::limiter::ConnGuard>,
    user_outbound: &str,
) {
    let Ok(req_id) = read_quic_varint(&mut recv).await else {
        return;
    };
    if req_id != HY2_TCP_REQUEST_ID {
        return;
    }
    let Ok(addr_len) = read_quic_varint(&mut recv).await else {
        return;
    };
    if addr_len == 0 || addr_len > 512 {
        return;
    }
    let mut addr_bytes = vec![0u8; addr_len as usize];
    if recv.read_exact(&mut addr_bytes).await.is_err() {
        return;
    }
    let Ok(pad_len) = read_quic_varint(&mut recv).await else {
        return;
    };
    if pad_len > 4096 {
        return;
    }
    if pad_len > 0 {
        let mut pad = vec![0u8; pad_len as usize];
        if recv.read_exact(&mut pad).await.is_err() {
            return;
        }
    }

    let Ok(addr_str) = String::from_utf8(addr_bytes) else {
        return;
    };
    let target = match parse_host_port(&addr_str) {
        Some(t) => t,
        None => return,
    };

    let (routing, outbounds) = ctx
        .store
        .read(|s| (s.routing.clone(), s.outbounds.clone()));

    let remote = match dial_target(&target, None, false, &routing, &outbounds, user_outbound).await {
        Ok(r) => r,
        Err(e) => {
            let msg = format!("{e}");
            let mut resp = vec![0x01]; // error status
            encode_quic_varint(msg.len() as u64, &mut resp);
            resp.extend_from_slice(msg.as_bytes());
            resp.push(0x00); // pad len 0
            let _ = send.write_all(&resp).await;
            let _ = send.finish();
            return;
        }
    };

    // TCPResponse OK: [status=0x00][msg_len=0][pad_len=0]
    if send.write_all(&[0x00, 0x00, 0x00]).await.is_err() {
        return;
    }

    let hy2_stream = Hy2TcpStream { send, recv };
    relay_bidirectional(hy2_stream, remote, &guard).await;
}

fn parse_host_port(s: &str) -> Option<TargetAddr> {
    if let Ok(sa) = s.parse::<SocketAddr>() {
        return Some(TargetAddr::Ip(sa));
    }
    let (host, port_s) = s.rsplit_once(':')?;
    let port: u16 = port_s.parse().ok()?;
    let host = host.trim_matches(|c| c == '[' || c == ']');
    if let Ok(ip) = host.parse() {
        Some(TargetAddr::Ip(SocketAddr::new(ip, port)))
    } else {
        Some(TargetAddr::Domain(host.to_string(), port))
    }
}

struct FragEntry {
    addr: String,
    frags: Vec<Option<Vec<u8>>>,
    received: usize,
    created: Instant,
}

fn encode_hy2_udp_datagrams(
    session_id: u32,
    pkt_id: u16,
    addr: &str,
    payload: &[u8],
    max_dgram: usize,
) -> Vec<Vec<u8>> {
    let mut addr_hdr = Vec::with_capacity(8 + addr.len());
    encode_quic_varint(addr.len() as u64, &mut addr_hdr);
    addr_hdr.extend_from_slice(addr.as_bytes());
    let overhead = 8 + addr_hdr.len();
    let max_chunk = max_dgram.saturating_sub(overhead).max(64);
    let chunks: Vec<&[u8]> = if payload.is_empty() {
        vec![&[]]
    } else {
        payload.chunks(max_chunk).collect()
    };
    let frag_count = chunks.len().min(255) as u8;
    let mut out = Vec::with_capacity(chunks.len());
    for (idx, chunk) in chunks.into_iter().take(255).enumerate() {
        let mut d = Vec::with_capacity(overhead + chunk.len());
        d.extend_from_slice(&session_id.to_be_bytes());
        d.extend_from_slice(&pkt_id.to_be_bytes());
        d.push(idx as u8);
        d.push(frag_count);
        d.extend_from_slice(&addr_hdr);
        d.extend_from_slice(chunk);
        out.push(d);
    }
    out
}

async fn handle_hy2_udp_datagrams(
    ctx: Arc<ServerContext>,
    conn: Connection,
    guard: Arc<crate::limiter::ConnGuard>,
) {
    // Keyed by `(session_id, is_ipv6)` so both IPv4 and IPv6 UDP destinations work cleanly.
    let sessions: Arc<AsyncMutex<HashMap<(u32, bool), Arc<UdpSocket>>>> =
        Arc::new(AsyncMutex::new(HashMap::new()));
    let mut defrag: HashMap<(u32, u16), FragEntry> = HashMap::new();
    let block_priv = ctx.store.read(|s| s.routing.block_private_ip);

    while let Ok(dgram) = conn.read_datagram().await {
        if guard.is_cancelled() {
            break;
        }
        // Format: session_id(4) | pkt_id(2) | frag_id(1) | frag_count(1) | addr_len(varint) | addr | payload
        if dgram.len() < 9 {
            continue;
        }
        let session_id = u32::from_be_bytes([dgram[0], dgram[1], dgram[2], dgram[3]]);
        let pkt_id = u16::from_be_bytes([dgram[4], dgram[5]]);
        let frag_id = dgram[6] as usize;
        let frag_count = dgram[7] as usize;
        if frag_count == 0 || frag_id >= frag_count {
            continue;
        }
        let Some((addr_len, used)) = decode_quic_varint(&dgram[8..]) else {
            continue;
        };
        let addr_start = 8 + used;
        let addr_end = addr_start + (addr_len as usize);
        if addr_end > dgram.len() {
            continue;
        }
        let Ok(addr_str) = std::str::from_utf8(&dgram[addr_start..addr_end]) else {
            continue;
        };
        let frag_payload = &dgram[addr_end..];

        let (final_addr, final_payload): (String, Vec<u8>) = if frag_count == 1 {
            (addr_str.to_string(), frag_payload.to_vec())
        } else {
            let now = Instant::now();
            defrag.retain(|_, v| now.duration_since(v.created) < Duration::from_secs(10));
            let key = (session_id, pkt_id);
            let entry = defrag.entry(key).or_insert_with(|| FragEntry {
                addr: addr_str.to_string(),
                frags: vec![None; frag_count],
                received: 0,
                created: now,
            });
            if entry.frags.len() != frag_count {
                defrag.remove(&key);
                continue;
            }
            if entry.frags[frag_id].is_none() {
                entry.frags[frag_id] = Some(frag_payload.to_vec());
                entry.received += 1;
            }
            if entry.received < frag_count {
                continue;
            }
            let done = defrag.remove(&key).unwrap();
            let mut assembled = Vec::new();
            for part in done.frags.into_iter().flatten() {
                assembled.extend_from_slice(&part);
            }
            (done.addr, assembled)
        };

        let Some(target) = parse_host_port(&final_addr) else {
            continue;
        };
        let dst = match target {
            TargetAddr::Ip(sa) => Some(sa),
            TargetAddr::Domain(h, p) => tokio::net::lookup_host((h.as_str(), p))
                .await
                .ok()
                .and_then(|mut it| it.next()),
        };
        let Some(dst_sa) = dst else {
            continue;
        };
        if block_priv && is_private_ip(dst_sa.ip()) {
            continue;
        }

        let is_v6 = dst_sa.is_ipv6();
        let sock_key = (session_id, is_v6);
        let sock = {
            let mut map = sessions.lock().await;
            if let Some(s) = map.get(&sock_key) {
                s.clone()
            } else {
                let bind_ip = if is_v6 { "[::]:0" } else { "0.0.0.0:0" };
                let Ok(s) = UdpSocket::bind(bind_ip).await else {
                    continue;
                };
                let s = Arc::new(s);
                map.insert(sock_key, s.clone());

                // Spawn reply pump for this UDP session and clean up map entry on idle/exit
                let s_dn = s.clone();
                let conn_dn = conn.clone();
                let guard_dn = guard.clone();
                let sessions_dn = sessions.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 65535];
                    let mut reply_pkt_id: u16 = 0;
                    loop {
                        if guard_dn.is_cancelled() {
                            break;
                        }
                        let Ok(Ok((n, from))) =
                            tokio::time::timeout(Duration::from_secs(60), s_dn.recv_from(&mut buf))
                                .await
                        else {
                            break;
                        };
                        reply_pkt_id = reply_pkt_id.wrapping_add(1);
                        let from_str = from.to_string();
                        let max_dgram = conn_dn.max_datagram_size().unwrap_or(1200);
                        let dgrams = encode_hy2_udp_datagrams(
                            session_id,
                            reply_pkt_id,
                            &from_str,
                            &buf[..n],
                            max_dgram,
                        );
                        let mut send_ok = true;
                        for d in dgrams {
                            if conn_dn.send_datagram(Bytes::from(d)).is_err() {
                                send_ok = false;
                                break;
                            }
                        }
                        if !send_ok {
                            break;
                        }
                        guard_dn.throttle(n).await;
                        guard_dn.record_down(n as u64);
                    }
                    sessions_dn.lock().await.remove(&sock_key);
                });
                s
            }
        };

        let _ = sock.send_to(&final_payload, dst_sa).await;
        guard.throttle(final_payload.len()).await;
        guard.record_up(final_payload.len() as u64);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn salamander_and_qpack_auth_roundtrip() {
        let psk = b"test-salamander-psk";
        let plain = b"quic-initial-packet-payload";
        let mut obfs = salamander_obfuscate(psk, plain);
        let n = salamander_deobfuscate_in_place(psk, &mut obfs);
        assert_eq!(&obfs[..n], plain);

        let resp = build_h3_auth_response(233, 12_500_000);
        // Frame type = HEADERS (0x01), followed by varint length and QPACK block
        assert_eq!(resp[0], H3_FRAME_HEADERS as u8);
        let (flen, used) = decode_quic_varint(&resp[1..]).unwrap();
        let hdrs = decode_qpack_headers(&resp[1 + used..1 + used + flen as usize]);
        assert_eq!(hdrs.get(":status").map(String::as_str), Some("233"));
        assert_eq!(hdrs.get("hysteria-udp").map(String::as_str), Some("true"));
        assert_eq!(hdrs.get("hysteria-cc-rx").map(String::as_str), Some("12500000"));
    }
}
