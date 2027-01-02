//! 100% pure-Rust `Slipstream` (QUIC-over-DNS) outbound client:
//! - Wire-compatible with `EndPositive/slipstream`, `Mygod/slipstream-rust`,
//!   `SlipGate`, and `SlipNet` (`ALPN = picoquic_sample`).
//! - Implements a pure-Rust small-MTU QUIC v1 (RFC 9000 / RFC 9001) transport engine
//!   backed by `rustls::quic::ClientConnection` — zero C/FFI (`picoquic` NOT needed!)
//!   and NO 1200-byte RFC 9000 Initial MTU wall, so every Initial, Handshake, and 1-RTT
//!   QUIC packet fits cleanly inside a 255-byte RFC 1035 DNS QNAME!
//! - Carries multiplexed QUIC bidirectional streams (client SIDs `0, 4, 8, ...`)
//!   with optional SOCKS5 or raw TCP backend over UDP (multi-resolver), DoT, or DoH.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aes::cipher::{generic_array::GenericArray, BlockEncrypt};
use aes::Aes128;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::Aes128Gcm;
use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use hkdf::Hkdf;
use rand::RngCore;
use rustls::pki_types::ServerName;
use rustls::quic::{ClientConnection, DirectionalKeys, KeyChange, Space as QuicSpace, Version};
use sha2::Sha256;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, Mutex as AsyncMutex};
use tokio::task::JoinHandle;

use crate::common::{BoxPacketConn, BoxStream, ManagedStream, TargetAddr};
use crate::outbound::dnstunnel::{
    build_dns_txt_query, dns_name_capacity, socks5_handshake, DnsExchanger, DnsTransport,
};
use crate::outbound::Outbound;
use crate::transport::tls::build_rustls_client_config;
use crate::{log_debug, log_info, log_warn};

const QUIC_V1: u32 = 0x0000_0001;
const INITIAL_SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c,
    0xad, 0xcc, 0xbb, 0x7f, 0x0a,
];
const SLIPSTREAM_ALPN: &str = "picoquic_sample";
/// `Mygod/slipstream-picoquic` (`picoquic_internal.h`) enforces a minimum client
/// Initial packet length of 129 bytes and silently drops shorter Initial packets
/// with `PICOQUIC_ERROR_INITIAL_TOO_SHORT`.
const SLIPSTREAM_MIN_INITIAL_LEN: usize = 129;
/// `Mygod/slipstream-picoquic` custom non-ack-eliciting POLL frame (`picoquic_frame_type_poll`).
const QUIC_FRAME_POLL: u8 = 0x20;
const MAX_INFLIGHT_DNS: usize = 8;
const DNS_QUERY_TIMEOUT: Duration = Duration::from_secs(4);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(25);
const ENGINE_TICK_MS: u64 = 25;
const INITIAL_RTO_MS: u64 = 500;
const MAX_RTO_MS: u64 = 4000;
const MIN_POLL_MS: u64 = 35;
const MAX_POLL_MS: u64 = 2000;
const IDLE_DEAD_TIMEOUT: Duration = Duration::from_secs(45);

fn fill_random(buf: &mut [u8]) {
    rand::thread_rng().fill_bytes(buf);
}

// ============================================================================
// 1. QUIC Variable-Length Integer Codec (RFC 9000 §16)
// ============================================================================

pub fn encode_varint(v: u64, out: &mut Vec<u8>) {
    if v < (1 << 6) {
        out.push(v as u8);
    } else if v < (1 << 14) {
        out.extend_from_slice(&((0x4000u16 | (v as u16)).to_be_bytes()));
    } else if v < (1 << 30) {
        out.extend_from_slice(&((0x8000_0000u32 | (v as u32)).to_be_bytes()));
    } else {
        out.extend_from_slice(&((0xc000_0000_0000_0000u64 | (v & 0x3fff_ffff_ffff_ffff)).to_be_bytes()));
    }
}

pub fn decode_varint(buf: &[u8]) -> Result<(u64, usize)> {
    if buf.is_empty() {
        bail!("truncated QUIC varint");
    }
    let prefix = buf[0] >> 6;
    let len = 1usize << prefix;
    if buf.len() < len {
        bail!("truncated QUIC varint ({} < {len})", buf.len());
    }
    let mut val = (buf[0] & 0x3f) as u64;
    for &b in &buf[1..len] {
        val = (val << 8) | (b as u64);
    }
    Ok((val, len))
}

fn varint_len(v: u64) -> usize {
    if v < (1 << 6) {
        1
    } else if v < (1 << 14) {
        2
    } else if v < (1 << 30) {
        4
    } else {
        8
    }
}

// ============================================================================
// 2. RFC 9001 §5.2 Initial Keys + Unified Directional Packet Protection
// ============================================================================

fn hkdf_expand_label(prk: &Hkdf<Sha256>, label: &[u8], out_len: usize) -> Vec<u8> {
    let mut info = Vec::with_capacity(4 + 6 + label.len());
    info.extend_from_slice(&(out_len as u16).to_be_bytes());
    info.push((6 + label.len()) as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0x00);
    let mut out = vec![0u8; out_len];
    prk.expand(&info, &mut out).expect("hkdf expand length valid");
    out
}

struct InitialDirKey {
    aead: Aes128Gcm,
    iv: [u8; 12],
    hp: Aes128,
}

impl InitialDirKey {
    fn from_secret(secret: &[u8]) -> Self {
        let prk = Hkdf::<Sha256>::from_prk(secret).expect("32-byte PRK valid");
        let key = hkdf_expand_label(&prk, b"quic key", 16);
        let iv_vec = hkdf_expand_label(&prk, b"quic iv", 12);
        let hp_vec = hkdf_expand_label(&prk, b"quic hp", 16);
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&iv_vec);
        Self {
            aead: Aes128Gcm::new_from_slice(&key).expect("16-byte AES-128-GCM key"),
            iv,
            hp: Aes128::new(GenericArray::from_slice(&hp_vec)),
        }
    }

    fn nonce(&self, pn: u64) -> [u8; 12] {
        let mut n = self.iv;
        let pn_bytes = pn.to_be_bytes();
        for i in 0..8 {
            n[4 + i] ^= pn_bytes[i];
        }
        n
    }

    fn hp_mask(&self, sample: &[u8]) -> Result<[u8; 5]> {
        if sample.len() < 16 {
            bail!("QUIC header protection sample too short");
        }
        let mut block = [0u8; 16];
        block.copy_from_slice(&sample[..16]);
        self.hp.encrypt_block(GenericArray::from_mut_slice(&mut block));
        Ok([block[0], block[1], block[2], block[3], block[4]])
    }
}

enum DirKey {
    Initial(InitialDirKey),
    Tls(DirectionalKeys),
}

impl DirKey {
    fn encrypt(&self, pn: u64, header: &[u8], payload: &[u8]) -> Result<Vec<u8>> {
        match self {
            DirKey::Initial(k) => {
                let nonce = k.nonce(pn);
                k.aead
                    .encrypt((&nonce).into(), Payload { msg: payload, aad: header })
                    .map_err(|_| anyhow!("QUIC Initial encrypt failed"))
            }
            DirKey::Tls(k) => {
                let mut buf = payload.to_vec();
                let tag = k
                    .packet
                    .encrypt_in_place(pn, header, &mut buf)
                    .map_err(|e| anyhow!("QUIC packet encrypt failed: {e}"))?;
                buf.extend_from_slice(tag.as_ref());
                Ok(buf)
            }
        }
    }

    fn decrypt(&self, pn: u64, header: &[u8], ct_with_tag: &[u8]) -> Result<Vec<u8>> {
        match self {
            DirKey::Initial(k) => {
                let nonce = k.nonce(pn);
                k.aead
                    .decrypt((&nonce).into(), Payload { msg: ct_with_tag, aad: header })
                    .map_err(|_| anyhow!("QUIC Initial decrypt failed"))
            }
            DirKey::Tls(k) => {
                let mut buf = ct_with_tag.to_vec();
                let pt = k
                    .packet
                    .decrypt_in_place(pn, header, &mut buf)
                    .map_err(|e| anyhow!("QUIC packet decrypt failed: {e}"))?;
                Ok(pt.to_vec())
            }
        }
    }

    fn protect_header(&self, sample: &[u8], first: &mut u8, pn_bytes: &mut [u8]) -> Result<()> {
        match self {
            DirKey::Initial(k) => {
                let mask = k.hp_mask(sample)?;
                if (*first & 0x80) != 0 {
                    *first ^= mask[0] & 0x0f;
                } else {
                    *first ^= mask[0] & 0x1f;
                }
                for (b, m) in pn_bytes.iter_mut().zip(&mask[1..]) {
                    *b ^= *m;
                }
                Ok(())
            }
            DirKey::Tls(k) => k
                .header
                .encrypt_in_place(sample, first, pn_bytes)
                .map_err(|e| anyhow!("QUIC HP encrypt failed: {e}")),
        }
    }

    fn unprotect_header(&self, sample: &[u8], first: &mut u8, pn_slice_4: &mut [u8]) -> Result<usize> {
        match self {
            DirKey::Initial(k) => {
                let mask = k.hp_mask(sample)?;
                if (*first & 0x80) != 0 {
                    *first ^= mask[0] & 0x0f;
                } else {
                    *first ^= mask[0] & 0x1f;
                }
                let pn_len = ((*first & 0x03) as usize) + 1;
                for i in 0..pn_len {
                    pn_slice_4[i] ^= mask[1 + i];
                }
                Ok(pn_len)
            }
            DirKey::Tls(k) => {
                // `rustls::quic::HeaderProtectionKey::decrypt_in_place` unmasks `first`,
                // reads pn_len = (*first & 0x03) + 1, and unmasks `pn_slice[..pn_len]`.
                k.header
                    .decrypt_in_place(sample, first, pn_slice_4)
                    .map_err(|e| anyhow!("QUIC HP decrypt failed: {e}"))?;
                Ok(((*first & 0x03) as usize) + 1)
            }
        }
    }
}

struct SpaceKeys {
    local: DirKey,
    remote: DirKey,
}

fn derive_initial_keys(dcid: &[u8]) -> SpaceKeys {
    let initial_prk = Hkdf::<Sha256>::new(Some(&INITIAL_SALT_V1), dcid);
    let client_secret = hkdf_expand_label(&initial_prk, b"client in", 32);
    let server_secret = hkdf_expand_label(&initial_prk, b"server in", 32);
    SpaceKeys {
        local: DirKey::Initial(InitialDirKey::from_secret(&client_secret)),
        remote: DirKey::Initial(InitialDirKey::from_secret(&server_secret)),
    }
}

// ============================================================================
// 3. QUIC Transport Parameters & Packet Number Decoding
// ============================================================================

fn build_transport_params(scid: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    let push_int_param = |out: &mut Vec<u8>, id: u64, val: u64| {
        encode_varint(id, out);
        encode_varint(varint_len(val) as u64, out);
        encode_varint(val, out);
    };
    push_int_param(&mut out, 0x01, 120_000); // max_idle_timeout = 120s
    push_int_param(&mut out, 0x03, 1232); // max_udp_payload_size >= 1200 (RFC 9000 §18.2)
    push_int_param(&mut out, 0x04, 2_097_152); // initial_max_data = 2 MiB
    push_int_param(&mut out, 0x05, 262_144); // initial_max_stream_data_bidi_local
    push_int_param(&mut out, 0x06, 262_144); // initial_max_stream_data_bidi_remote
    push_int_param(&mut out, 0x07, 65_536); // initial_max_stream_data_uni
    push_int_param(&mut out, 0x08, 128); // initial_max_streams_bidi
    push_int_param(&mut out, 0x09, 16); // initial_max_streams_uni
    // 0x0f: initial_source_connection_id
    encode_varint(0x0f, &mut out);
    encode_varint(scid.len() as u64, &mut out);
    out.extend_from_slice(scid);
    out
}

/// RFC 9000 Appendix A.3 packet number reconstruction.
fn decode_pn(largest_pn: Option<u64>, truncated_pn: u64, pn_nbits: usize) -> u64 {
    let expected = largest_pn.map(|v| v + 1).unwrap_or(0);
    let win = 1u64 << pn_nbits;
    let half = win / 2;
    let mask = win - 1;
    let candidate = (expected & !mask) | truncated_pn;
    if candidate + half <= expected && candidate < (1u64 << 62) - win {
        candidate + win
    } else if candidate > expected + half && candidate >= win {
        candidate - win
    } else {
        candidate
    }
}

// ============================================================================
// 4. QUIC Space State, Reassembly & Packet Encoding/Decoding
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EncSpace {
    Initial = 0,
    Handshake = 1,
    App = 2,
}

struct SentPacket {
    payload: Vec<u8>,
    sent_at: Instant,
    rto_ms: u64,
    retx: u32,
}

struct OrderedStreamBuf {
    chunks: BTreeMap<u64, Vec<u8>>,
    read_off: u64,
    fin_off: Option<u64>,
}

impl OrderedStreamBuf {
    fn new() -> Self {
        Self {
            chunks: BTreeMap::new(),
            read_off: 0,
            fin_off: None,
        }
    }

    fn insert(&mut self, offset: u64, data: &[u8], fin: bool) {
        if fin {
            self.fin_off = Some(offset + data.len() as u64);
        }
        if data.is_empty() {
            return;
        }
        let end = offset + data.len() as u64;
        if end <= self.read_off {
            return;
        }
        if offset < self.read_off {
            let trim = (self.read_off - offset) as usize;
            self.chunks.entry(self.read_off).or_insert_with(|| data[trim..].to_vec());
        } else {
            self.chunks
                .entry(offset)
                .and_modify(|existing| {
                    if data.len() > existing.len() {
                        *existing = data.to_vec();
                    }
                })
                .or_insert_with(|| data.to_vec());
        }
    }

    fn drain_contiguous(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let Some((&off, _)) = self.chunks.iter().next() else {
                break;
            };
            if off > self.read_off {
                break;
            }
            let data = self.chunks.remove(&off).unwrap();
            let end = off + data.len() as u64;
            if end <= self.read_off {
                continue;
            }
            let start = (self.read_off - off) as usize;
            out.extend_from_slice(&data[start..]);
            self.read_off = end;
        }
        out
    }

    fn is_eof(&self) -> bool {
        self.fin_off.map(|f| self.read_off >= f).unwrap_or(false)
    }
}

struct SpaceState {
    keys: Option<SpaceKeys>,
    next_pn: u64,
    largest_rx_pn: Option<u64>,
    rx_pns: BTreeSet<u64>,
    ack_needed: bool,
    in_flight: BTreeMap<u64, SentPacket>,
    crypto_tx: Vec<u8>,
    crypto_tx_off: u64,
    crypto_rx: OrderedStreamBuf,
}

impl SpaceState {
    fn new(keys: Option<SpaceKeys>) -> Self {
        Self {
            keys,
            next_pn: 0,
            largest_rx_pn: None,
            rx_pns: BTreeSet::new(),
            ack_needed: false,
            in_flight: BTreeMap::new(),
            crypto_tx: Vec::new(),
            crypto_tx_off: 0,
            crypto_rx: OrderedStreamBuf::new(),
        }
    }

    fn record_rx_pn(&mut self, pn: u64, ack_eliciting: bool) {
        self.rx_pns.insert(pn);
        if self.rx_pns.len() > 256 {
            if let Some(&first) = self.rx_pns.iter().next() {
                self.rx_pns.remove(&first);
            }
        }
        self.largest_rx_pn = Some(self.largest_rx_pn.map_or(pn, |v| v.max(pn)));
        if ack_eliciting {
            self.ack_needed = true;
        }
    }

    /// Encode an RFC 9000 `ACK (0x02)` frame covering the top contiguous range(s).
    fn encode_ack_frame(&self, out: &mut Vec<u8>) -> bool {
        if self.rx_pns.is_empty() {
            return false;
        }
        // Build descending contiguous ranges
        let mut ranges: Vec<(u64, u64)> = Vec::new();
        for &pn in self.rx_pns.iter().rev() {
            if let Some(last) = ranges.last_mut() {
                if pn + 1 == last.0 {
                    last.0 = pn;
                    continue;
                }
            }
            ranges.push((pn, pn));
            if ranges.len() >= 4 {
                break;
            }
        }
        let largest = ranges[0].1;
        let first_range = ranges[0].1 - ranges[0].0;
        out.push(0x02); // ACK
        encode_varint(largest, out);
        encode_varint(0, out); // ack_delay = 0
        encode_varint((ranges.len() - 1) as u64, out);
        encode_varint(first_range, out);
        let mut prev_smallest = ranges[0].0;
        for &(lo, hi) in &ranges[1..] {
            let gap = prev_smallest.saturating_sub(hi).saturating_sub(2);
            let len = hi - lo;
            encode_varint(gap, out);
            encode_varint(len, out);
            prev_smallest = lo;
        }
        true
    }

    fn apply_ack(&mut self, largest: u64, first_range: u64, extra_ranges: &[(u64, u64)]) {
        let mut remove_range = |lo: u64, hi: u64| {
            let to_rm: Vec<u64> = self
                .in_flight
                .range(lo..=hi)
                .map(|(&pn, _)| pn)
                .collect();
            for pn in to_rm {
                self.in_flight.remove(&pn);
            }
        };
        let mut smallest = largest.saturating_sub(first_range);
        remove_range(smallest, largest);
        for &(gap, range_len) in extra_ranges {
            if smallest < gap + 2 {
                break;
            }
            let hi = smallest - gap - 2;
            let lo = hi.saturating_sub(range_len);
            remove_range(lo, hi);
            smallest = lo;
        }
    }
}

/// Build an encrypted, header-protected QUIC v1 packet (Initial, Handshake, or 1-RTT Short).
/// Uses a compact 2-byte packet number so overhead stays minimal for DNS QNAME budgets.
/// For `EncSpace::Initial`, pads with `0x00` (`PADDING`) frames up to `min_wire_len`
/// (at least `SLIPSTREAM_MIN_INITIAL_LEN = 129` bytes for `slipstream-picoquic`).
fn encode_quic_packet(
    space: EncSpace,
    keys: &DirKey,
    dcid: &[u8],
    scid: &[u8],
    pn: u64,
    mut plaintext: Vec<u8>,
    min_wire_len: usize,
) -> Result<Vec<u8>> {
    // Ensure >= 2 plaintext bytes so pn_offset + 4 + 16 sample is ALWAYS in bounds!
    while plaintext.len() < 2 {
        plaintext.push(0x00); // PADDING
    }
    let pn_len: usize = 2;
    if space == EncSpace::Initial && min_wire_len > 0 {
        let prefix_len = 1 + 4 + 1 + dcid.len() + 1 + scid.len() + 1;
        loop {
            let pkt_len = (pn_len + plaintext.len() + 16) as u64;
            let total_len = prefix_len + varint_len(pkt_len) + (pkt_len as usize);
            if total_len >= min_wire_len {
                break;
            }
            plaintext.push(0x00); // PADDING
        }
    }
    let pn_bytes_plain = (pn as u16).to_be_bytes();

    let mut hdr = Vec::with_capacity(48);
    let pn_offset: usize;
    match space {
        EncSpace::Initial | EncSpace::Handshake => {
            let ptype = if space == EncSpace::Initial { 0u8 } else { 2u8 };
            hdr.push(0xc0 | (ptype << 4) | ((pn_len as u8) - 1));
            hdr.extend_from_slice(&QUIC_V1.to_be_bytes());
            hdr.push(dcid.len() as u8);
            hdr.extend_from_slice(dcid);
            hdr.push(scid.len() as u8);
            hdr.extend_from_slice(scid);
            if space == EncSpace::Initial {
                encode_varint(0, &mut hdr); // token_len = 0
            }
            let pkt_len = (pn_len + plaintext.len() + 16) as u64;
            encode_varint(pkt_len, &mut hdr);
            pn_offset = hdr.len();
            hdr.extend_from_slice(&pn_bytes_plain);
        }
        EncSpace::App => {
            hdr.push(0x40 | ((pn_len as u8) - 1));
            hdr.extend_from_slice(dcid);
            pn_offset = hdr.len();
            hdr.extend_from_slice(&pn_bytes_plain);
        }
    }

    let ct = keys.encrypt(pn, &hdr, &plaintext)?;
    let mut pkt = hdr;
    pkt.extend_from_slice(&ct);

    let sample_off = pn_offset + 4;
    if sample_off + 16 > pkt.len() {
        bail!("QUIC packet too short for HP sample");
    }
    let sample = pkt[sample_off..sample_off + 16].to_vec();
    let mut first = pkt[0];
    let mut pn_masked = [pkt[pn_offset], pkt[pn_offset + 1]];
    keys.protect_header(&sample, &mut first, &mut pn_masked)?;
    pkt[0] = first;
    pkt[pn_offset] = pn_masked[0];
    pkt[pn_offset + 1] = pn_masked[1];
    Ok(pkt)
}

enum StreamCmd {
    Open {
        sid: u64,
        in_tx: mpsc::UnboundedSender<Vec<u8>>,
    },
    Write {
        sid: u64,
        data: Vec<u8>,
    },
    Close {
        sid: u64,
    },
}

struct AppStreamState {
    rx: OrderedStreamBuf,
    in_tx: Option<mpsc::UnboundedSender<Vec<u8>>>,
    tx_queue: VecDeque<u8>,
    tx_off: u64,
    tx_fin_pending: bool,
    tx_fin_sent: bool,
    rx_consumed: u64,
    rx_max_data: u64,
}

// ============================================================================
// 5. Slipstream Session (Engine Loop + Multiplexed Streams)
// ============================================================================

struct SlipstreamSession {
    next_sid: AtomicU64,
    closed: Arc<AtomicBool>,
    cmd_tx: mpsc::Sender<StreamCmd>,
    task: JoinHandle<()>,
}

impl Drop for SlipstreamSession {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        self.task.abort();
    }
}

impl SlipstreamSession {
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    async fn connect(
        tag: String,
        domain: String,
        sni: String,
        allow_insecure: bool,
        exchanger: Arc<DnsExchanger>,
    ) -> Result<Arc<Self>> {
        let dns_cap = dns_name_capacity(&domain);
        if dns_cap < 64 {
            bail!(
                "Slipstream '{}': domain '{}' too long (QNAME capacity {}B < 64B)",
                tag,
                domain,
                dns_cap
            );
        }
        if dns_cap < SLIPSTREAM_MIN_INITIAL_LEN {
            log_warn!(
                "slipstream",
                "[{}] domain '{}' QNAME capacity ({dns_cap}B) is below slipstream-server's {SLIPSTREAM_MIN_INITIAL_LEN}B Initial MTU",
                tag,
                domain
            );
        }
        let min_initial_len = if dns_cap >= SLIPSTREAM_MIN_INITIAL_LEN {
            SLIPSTREAM_MIN_INITIAL_LEN
        } else {
            dns_cap.saturating_sub(1)
        };

        // Probe configured resolvers in parallel (matching slipstream-client's probe_resolvers)
        // so dead/blocked resolvers don't stall the QUIC-over-DNS handshake.
        exchanger.probe_resolvers(&domain).await;

        let mut scid = [0u8; 8];
        let mut init_dcid = [0u8; 8];
        fill_random(&mut scid);
        fill_random(&mut init_dcid);

        let tls_cfg = build_rustls_client_config(&[SLIPSTREAM_ALPN.to_string()], allow_insecure)?;
        let sni_host = if sni.is_empty() { domain.clone() } else { sni };
        let server_name = ServerName::try_from(sni_host.clone())
            .or_else(|_| ServerName::try_from("test.example.com".to_string()))
            .with_context(|| format!("Slipstream '{}': invalid SNI '{sni_host}'", tag))?;
        let tp = build_transport_params(&scid);
        let mut tls = ClientConnection::new(Arc::new(tls_cfg), Version::V1, server_name, tp)
            .map_err(|e| anyhow!("Slipstream '{}': rustls QUIC init failed: {e}", tag))?;

        let mut spaces = [
            SpaceState::new(Some(derive_initial_keys(&init_dcid))),
            SpaceState::new(None),
            SpaceState::new(None),
        ];

        // Pull initial TLS ClientHello CRYPTO bytes
        let mut hs_out = Vec::new();
        let _ = tls.write_hs(&mut hs_out);
        if !hs_out.is_empty() {
            spaces[EncSpace::Initial as usize].crypto_tx.extend_from_slice(&hs_out);
        }

        let closed = Arc::new(AtomicBool::new(false));
        let (cmd_tx, mut cmd_rx) = mpsc::channel::<StreamCmd>(256);
        let (ready_tx, ready_rx) = oneshot::channel::<Result<()>>();

        let diag_sent = Arc::new(AtomicUsize::new(0));
        let diag_ok = Arc::new(AtomicUsize::new(0));
        let diag_txt = Arc::new(AtomicUsize::new(0));
        let diag_err = Arc::new(AtomicUsize::new(0));
        let diag_stage = Arc::new(AtomicUsize::new(0));
        let diag_last_err: Arc<std::sync::Mutex<Option<String>>> =
            Arc::new(std::sync::Mutex::new(None));

        let closed_bg = closed.clone();
        let tag_bg = tag.clone();
        let domain_bg = domain.clone();
        let diag_sent_bg = diag_sent.clone();
        let diag_ok_bg = diag_ok.clone();
        let diag_txt_bg = diag_txt.clone();
        let diag_err_bg = diag_err.clone();
        let diag_stage_bg = diag_stage.clone();
        let diag_last_err_bg = diag_last_err.clone();

        let task = tokio::spawn(async move {
            let mut dcid = init_dcid.to_vec();
            let scid_vec = scid.to_vec();
            let mut ready_tx = Some(ready_tx);
            let mut handshake_done = false;
            let mut one_rtt_ready_at: Option<Instant> = None;
            let mut app_streams: BTreeMap<u64, AppStreamState> = BTreeMap::new();
            let mut last_tx_sid: u64 = 0;
            let mut pending_path_responses: VecDeque<[u8; 8]> = VecDeque::new();
            let mut conn_rx_consumed: u64 = 0;
            let mut conn_rx_max: u64 = 2_097_152;
            let mut last_rx_at = Instant::now();

            let (resp_tx, mut resp_rx) = mpsc::channel::<Result<Vec<u8>>>(64);
            let mut inflight: usize = 0;
            let mut poll_delay = Duration::from_millis(MIN_POLL_MS);
            let mut tick = tokio::time::interval(Duration::from_millis(ENGINE_TICK_MS));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            let send_dns = |raw_quic: Vec<u8>,
                            pin_preferred: bool,
                            inflight: &mut usize,
                            domain: &str,
                            exchanger: &Arc<DnsExchanger>,
                            resp_tx: &mpsc::Sender<Result<Vec<u8>>>| {
                match build_dns_txt_query(domain, &raw_quic, false) {
                    Ok((tx_id, query)) => {
                        *inflight += 1;
                        diag_sent_bg.fetch_add(1, Ordering::Relaxed);
                        let ex = exchanger.clone();
                        let tx = resp_tx.clone();
                        tokio::spawn(async move {
                            let res = if pin_preferred {
                                ex.exchange_preferred(&query, tx_id, DNS_QUERY_TIMEOUT).await
                            } else {
                                ex.exchange(&query, tx_id, DNS_QUERY_TIMEOUT).await
                            };
                            let _ = tx.send(res).await;
                        });
                    }
                    Err(e) => {
                        log_debug!("slipstream", "[{}] DNS query build error ({}B QUIC): {e}", tag_bg, raw_quic.len());
                    }
                }
            };

            let send_poll = |spaces: &mut [SpaceState; 3],
                             dcid: &[u8],
                             scid_vec: &[u8],
                             handshake_done: bool,
                             inflight: &mut usize,
                             domain: &str,
                             exchanger: &Arc<DnsExchanger>,
                             resp_tx: &mpsc::Sender<Result<Vec<u8>>>|
             -> bool {
                let space = if spaces[EncSpace::App as usize].keys.is_some() {
                    EncSpace::App
                } else if spaces[EncSpace::Handshake as usize].keys.is_some() {
                    EncSpace::Handshake
                } else if spaces[EncSpace::Initial as usize].largest_rx_pn.is_some() {
                    EncSpace::Initial
                } else {
                    return false;
                };
                let idx = space as usize;
                let sp = &mut spaces[idx];
                if sp.keys.is_none() {
                    return false;
                }
                let pn = sp.next_pn;
                sp.next_pn += 1;
                let min_len = if space == EncSpace::Initial { min_initial_len } else { 0 };
                let res = encode_quic_packet(
                    space,
                    &sp.keys.as_ref().unwrap().local,
                    dcid,
                    scid_vec,
                    pn,
                    vec![QUIC_FRAME_POLL, 0x00],
                    min_len,
                );
                if let Ok(wire) = res {
                    send_dns(wire, !handshake_done, inflight, domain, exchanger, resp_tx);
                    true
                } else {
                    false
                }
            };

            // Helper: emit packets for any pending CRYPTO / ACK / PATH_RESPONSE / STREAM / retransmit
            let emit_packets = |spaces: &mut [SpaceState; 3],
                                dcid: &[u8],
                                scid_vec: &[u8],
                                handshake_done: bool,
                                app_streams: &mut BTreeMap<u64, AppStreamState>,
                                last_tx_sid: &mut u64,
                                pending_path_responses: &mut VecDeque<[u8; 8]>,
                                conn_rx_consumed: u64,
                                conn_rx_max: &mut u64,
                                inflight: &mut usize,
                                domain: &str,
                                exchanger: &Arc<DnsExchanger>,
                                resp_tx: &mpsc::Sender<Result<Vec<u8>>>|
             -> (usize, bool) {
                let mut sent_cnt = 0usize;
                let mut retx_exhausted = false;
                let now = Instant::now();

                for idx in [0usize, 1, 2] {
                    if *inflight >= MAX_INFLIGHT_DNS + 4 {
                        break;
                    }
                    let space = match idx {
                        0 => EncSpace::Initial,
                        1 => EncSpace::Handshake,
                        _ => EncSpace::App,
                    };
                    if spaces[idx].keys.is_none() {
                        continue;
                    }
                    let min_len = if space == EncSpace::Initial { min_initial_len } else { 0 };

                    // Header overhead calculation so final QUIC packet <= dns_cap
                    let hdr_overhead = match space {
                        EncSpace::Initial => 1 + 4 + 1 + dcid.len() + 1 + scid_vec.len() + 1 + 2 + 2 + 16,
                        EncSpace::Handshake => 1 + 4 + 1 + dcid.len() + 1 + scid_vec.len() + 2 + 2 + 16,
                        EncSpace::App => 1 + dcid.len() + 2 + 16,
                    };
                    let max_plain = dns_cap.saturating_sub(hdr_overhead);
                    if max_plain < 16 {
                        continue;
                    }

                    // 1. Retransmit timed-out packets (with a fresh packet number)
                    let timed_out: Vec<u64> = spaces[idx]
                        .in_flight
                        .iter()
                        .filter(|(_, sp)| now.duration_since(sp.sent_at).as_millis() as u64 >= sp.rto_ms)
                        .map(|(&pn, _)| pn)
                        .collect();
                    for old_pn in timed_out {
                        if *inflight >= MAX_INFLIGHT_DNS + 4 {
                            break;
                        }
                        if let Some(mut sp) = spaces[idx].in_flight.remove(&old_pn) {
                            if sp.retx >= 12 {
                                retx_exhausted = true;
                                continue;
                            }
                            let new_pn = spaces[idx].next_pn;
                            spaces[idx].next_pn += 1;
                            let keys = &spaces[idx].keys.as_ref().unwrap().local;
                            if let Ok(wire) = encode_quic_packet(
                                space,
                                keys,
                                dcid,
                                scid_vec,
                                new_pn,
                                sp.payload.clone(),
                                min_len,
                            ) {
                                send_dns(wire, !handshake_done, inflight, domain, exchanger, resp_tx);
                                sent_cnt += 1;
                                sp.sent_at = now;
                                sp.retx += 1;
                                sp.rto_ms = (sp.rto_ms * 3 / 2).min(MAX_RTO_MS);
                                spaces[idx].in_flight.insert(new_pn, sp);
                            }
                        }
                    }

                    // 2. Emit new CRYPTO frames (Initial / Handshake)
                    while !spaces[idx].crypto_tx.is_empty() && *inflight < MAX_INFLIGHT_DNS + 2 {
                        let mut payload = Vec::with_capacity(max_plain);
                        if spaces[idx].ack_needed {
                            spaces[idx].encode_ack_frame(&mut payload);
                            spaces[idx].ack_needed = false;
                        }
                        let off = spaces[idx].crypto_tx_off;
                        let frame_hdr_len = 1 + varint_len(off) + 2;
                        let take = spaces[idx]
                            .crypto_tx
                            .len()
                            .min(max_plain.saturating_sub(payload.len() + frame_hdr_len));
                        if take == 0 {
                            break;
                        }
                        let chunk: Vec<u8> = spaces[idx].crypto_tx.drain(..take).collect();
                        spaces[idx].crypto_tx_off += take as u64;
                        payload.push(0x06); // CRYPTO
                        encode_varint(off, &mut payload);
                        encode_varint(chunk.len() as u64, &mut payload);
                        payload.extend_from_slice(&chunk);

                        let pn = spaces[idx].next_pn;
                        spaces[idx].next_pn += 1;
                        let keys = &spaces[idx].keys.as_ref().unwrap().local;
                        if let Ok(wire) = encode_quic_packet(
                            space,
                            keys,
                            dcid,
                            scid_vec,
                            pn,
                            payload.clone(),
                            min_len,
                        ) {
                            send_dns(wire, !handshake_done, inflight, domain, exchanger, resp_tx);
                            sent_cnt += 1;
                            spaces[idx].in_flight.insert(
                                pn,
                                SentPacket {
                                    payload,
                                    sent_at: now,
                                    rto_ms: INITIAL_RTO_MS,
                                    retx: 0,
                                },
                            );
                        }
                    }

                    // 3. Emit App-space control & STREAM frames
                    if space == EncSpace::App {
                        // Send PATH_RESPONSE / MAX_DATA / MAX_STREAM_DATA / STREAM chunks
                        loop {
                            if *inflight >= MAX_INFLIGHT_DNS + 2 {
                                break;
                            }
                            let mut payload = Vec::with_capacity(max_plain);
                            let mut ack_eliciting = false;

                            if spaces[idx].ack_needed {
                                spaces[idx].encode_ack_frame(&mut payload);
                                spaces[idx].ack_needed = false;
                            }
                            while let Some(pr) = pending_path_responses.front() {
                                if payload.len() + 9 > max_plain {
                                    break;
                                }
                                payload.push(0x1b); // PATH_RESPONSE
                                payload.extend_from_slice(pr);
                                pending_path_responses.pop_front();
                                ack_eliciting = true;
                            }
                            if conn_rx_consumed + 524_288 > *conn_rx_max && payload.len() + 9 <= max_plain {
                                *conn_rx_max = conn_rx_consumed + 2_097_152;
                                payload.push(0x10); // MAX_DATA
                                encode_varint(*conn_rx_max, &mut payload);
                                ack_eliciting = true;
                            }
                            for (&sid, st) in app_streams.iter_mut() {
                                if st.rx_consumed + 65_536 > st.rx_max_data && payload.len() + 14 <= max_plain {
                                    st.rx_max_data = st.rx_consumed + 262_144;
                                    payload.push(0x11); // MAX_STREAM_DATA
                                    encode_varint(sid, &mut payload);
                                    encode_varint(st.rx_max_data, &mut payload);
                                    ack_eliciting = true;
                                }
                            }

                            // Fair round-robin STREAM selection across active streams
                            let is_tx_ready = |st: &AppStreamState| {
                                !st.tx_queue.is_empty() || (st.tx_fin_pending && !st.tx_fin_sent)
                            };
                            let active_sid = app_streams
                                .range(last_tx_sid.saturating_add(1)..)
                                .find(|&(_, st)| is_tx_ready(st))
                                .or_else(|| app_streams.iter().find(|&(_, st)| is_tx_ready(st)))
                                .map(|(&sid, _)| sid);
                            let mut finished_sid: Option<u64> = None;
                            if let Some(sid) = active_sid {
                                *last_tx_sid = sid;
                                if let Some(st) = app_streams.get_mut(&sid) {
                                    let off = st.tx_off;
                                    let overhead = 1 + varint_len(sid) + varint_len(off) + 2;
                                    let avail = max_plain.saturating_sub(payload.len() + overhead);
                                    if avail > 0 || (st.tx_queue.is_empty() && st.tx_fin_pending) {
                                        let take = st.tx_queue.len().min(avail);
                                        let mut chunk = Vec::with_capacity(take);
                                        for _ in 0..take {
                                            chunk.push(st.tx_queue.pop_front().unwrap());
                                        }
                                        st.tx_off += take as u64;
                                        let send_fin = st.tx_queue.is_empty() && st.tx_fin_pending && !st.tx_fin_sent;
                                        if send_fin {
                                            st.tx_fin_sent = true;
                                            if st.in_tx.is_none() {
                                                finished_sid = Some(sid);
                                            }
                                        }
                                        // STREAM frame with OFF (0x04) + LEN (0x02) + optional FIN (0x01)
                                        let ftype = 0x08 | 0x04 | 0x02 | if send_fin { 0x01 } else { 0x00 };
                                        payload.push(ftype);
                                        encode_varint(sid, &mut payload);
                                        encode_varint(off, &mut payload);
                                        encode_varint(chunk.len() as u64, &mut payload);
                                        payload.extend_from_slice(&chunk);
                                        ack_eliciting = true;
                                    }
                                }
                            }
                            if let Some(sid) = finished_sid {
                                app_streams.remove(&sid);
                            }

                            if payload.is_empty() {
                                break;
                            }

                            let pn = spaces[idx].next_pn;
                            spaces[idx].next_pn += 1;
                            let keys = &spaces[idx].keys.as_ref().unwrap().local;
                            if let Ok(wire) = encode_quic_packet(
                                space,
                                keys,
                                dcid,
                                scid_vec,
                                pn,
                                payload.clone(),
                                0,
                            ) {
                                send_dns(wire, !handshake_done, inflight, domain, exchanger, resp_tx);
                                sent_cnt += 1;
                                if ack_eliciting {
                                    spaces[idx].in_flight.insert(
                                        pn,
                                        SentPacket {
                                            payload,
                                            sent_at: now,
                                            rto_ms: INITIAL_RTO_MS,
                                            retx: 0,
                                        },
                                    );
                                }
                            }
                            if !ack_eliciting {
                                break;
                            }
                        }
                    } else if spaces[idx].ack_needed && *inflight < MAX_INFLIGHT_DNS + 2 {
                        let mut payload = Vec::with_capacity(max_plain);
                        if spaces[idx].encode_ack_frame(&mut payload) {
                            spaces[idx].ack_needed = false;
                            let pn = spaces[idx].next_pn;
                            spaces[idx].next_pn += 1;
                            let keys = &spaces[idx].keys.as_ref().unwrap().local;
                            if let Ok(wire) = encode_quic_packet(
                                space,
                                keys,
                                dcid,
                                scid_vec,
                                pn,
                                payload,
                                min_len,
                            ) {
                                send_dns(wire, !handshake_done, inflight, domain, exchanger, resp_tx);
                                sent_cnt += 1;
                            }
                        }
                    }
                }
                (sent_cnt, retx_exhausted)
            };

            // Kick off the TLS 1.3 ClientHello Initial packets immediately!
            let _ = emit_packets(
                &mut spaces,
                &dcid,
                &scid_vec,
                handshake_done,
                &mut app_streams,
                &mut last_tx_sid,
                &mut pending_path_responses,
                conn_rx_consumed,
                &mut conn_rx_max,
                &mut inflight,
                &domain_bg,
                &exchanger,
                &resp_tx,
            );
            let mut last_poll = Instant::now();

            let mut fatal_err: Option<String> = None;

            loop {
                tokio::select! {
                    Some(cmd) = cmd_rx.recv() => {
                        match cmd {
                            StreamCmd::Open { sid, in_tx } => {
                                app_streams.insert(sid, AppStreamState {
                                    rx: OrderedStreamBuf::new(),
                                    in_tx: Some(in_tx),
                                    tx_queue: VecDeque::new(),
                                    tx_off: 0,
                                    tx_fin_pending: false,
                                    tx_fin_sent: false,
                                    rx_consumed: 0,
                                    rx_max_data: 262_144,
                                });
                            }
                            StreamCmd::Write { sid, data } => {
                                if let Some(st) = app_streams.get_mut(&sid) {
                                    st.tx_queue.extend(data);
                                }
                            }
                            StreamCmd::Close { sid } => {
                                if let Some(st) = app_streams.get_mut(&sid) {
                                    st.tx_fin_pending = true;
                                }
                            }
                        }
                        let (sent, exhausted) = emit_packets(
                            &mut spaces,
                            &dcid,
                            &scid_vec,
                            handshake_done,
                            &mut app_streams,
                            &mut last_tx_sid,
                            &mut pending_path_responses,
                            conn_rx_consumed,
                            &mut conn_rx_max,
                            &mut inflight,
                            &domain_bg,
                            &exchanger,
                            &resp_tx,
                        );
                        if exhausted {
                            fatal_err = Some("Slipstream QUIC packet retransmission limit exceeded".into());
                            break;
                        }
                        if sent > 0 {
                            poll_delay = Duration::from_millis(MIN_POLL_MS);
                            last_poll = Instant::now();
                        }
                    }

                    Some(dns_res) = resp_rx.recv() => {
                        inflight = inflight.saturating_sub(1);
                        match dns_res {
                            Ok(txt) if !txt.is_empty() => {
                                diag_ok_bg.fetch_add(1, Ordering::Relaxed);
                                diag_txt_bg.fetch_add(1, Ordering::Relaxed);
                                last_rx_at = Instant::now();
                                // Decode one or more coalesced QUIC packets inside TXT reply
                                let mut off = 0usize;
                                while off < txt.len() {
                                    let first_byte = txt[off];
                                    let is_long = (first_byte & 0x80) != 0;
                                    let (space, pkt_slice, next_off, new_scid) = if is_long {
                                        if off + 7 > txt.len() {
                                            break;
                                        }
                                        let ptype = (first_byte >> 4) & 0x03;
                                        let space = match ptype {
                                            0 => EncSpace::Initial,
                                            2 => EncSpace::Handshake,
                                            _ => break,
                                        };
                                        let dcid_len = txt[off + 5] as usize;
                                        let scid_pos = off + 6 + dcid_len;
                                        if scid_pos >= txt.len() {
                                            break;
                                        }
                                        let scid_len = txt[scid_pos] as usize;
                                        let mut cursor = scid_pos + 1 + scid_len;
                                        if cursor > txt.len() {
                                            break;
                                        }
                                        let server_scid = txt[scid_pos + 1..scid_pos + 1 + scid_len].to_vec();
                                        if space == EncSpace::Initial {
                                            let Ok((tok_len, n)) = decode_varint(&txt[cursor..]) else { break; };
                                            cursor += n + (tok_len as usize);
                                            if cursor > txt.len() {
                                                break;
                                            }
                                        }
                                        let Ok((rem_len, n)) = decode_varint(&txt[cursor..]) else { break; };
                                        let pn_off_rel = (cursor + n) - off;
                                        let pkt_end = cursor + n + (rem_len as usize);
                                        if pkt_end > txt.len() {
                                            break;
                                        }
                                        (space, (pn_off_rel, &txt[off..pkt_end]), pkt_end, Some(server_scid))
                                    } else {
                                        let pn_off_rel = 1 + scid_vec.len();
                                        (EncSpace::App, (pn_off_rel, &txt[off..]), txt.len(), None)
                                    };
                                    off = next_off;

                                    let (pn_off, raw_pkt) = pkt_slice;
                                    let idx = space as usize;
                                    if spaces[idx].keys.is_none() || raw_pkt.len() < pn_off + 20 {
                                        continue;
                                    }

                                    // Unprotect header & decrypt payload
                                    let sample = &raw_pkt[pn_off + 4..pn_off + 20];
                                    let mut first = raw_pkt[0];
                                    let mut pn_buf = [0u8; 4];
                                    pn_buf.copy_from_slice(&raw_pkt[pn_off..pn_off + 4]);
                                    let keys = &spaces[idx].keys.as_ref().unwrap().remote;
                                    let Ok(pn_len) = keys.unprotect_header(sample, &mut first, &mut pn_buf) else {
                                        continue;
                                    };
                                    let mut trunc_pn = 0u64;
                                    for &b in &pn_buf[..pn_len] {
                                        trunc_pn = (trunc_pn << 8) | (b as u64);
                                    }
                                    let full_pn = decode_pn(spaces[idx].largest_rx_pn, trunc_pn, pn_len * 8);

                                    let mut hdr_plain = raw_pkt[..pn_off + pn_len].to_vec();
                                    hdr_plain[0] = first;
                                    hdr_plain[pn_off..pn_off + pn_len].copy_from_slice(&pn_buf[..pn_len]);
                                    let ct = &raw_pkt[pn_off + pn_len..];
                                    let Ok(plain) = keys.decrypt(full_pn, &hdr_plain, ct) else {
                                        continue;
                                    };

                                    // Adopt server's SCID as our DCID once authenticated
                                    if let Some(srv_cid) = new_scid {
                                        if !srv_cid.is_empty() && dcid != srv_cid {
                                            dcid = srv_cid;
                                        }
                                    }

                                    // Parse QUIC frames inside decrypted plaintext
                                    let mut pos = 0usize;
                                    let mut ack_eliciting = false;
                                    let mut close_reason: Option<String> = None;
                                    while pos < plain.len() {
                                        let Ok((ftype, n)) = decode_varint(&plain[pos..]) else { break; };
                                        pos += n;
                                        match ftype {
                                            0x00 => {} // PADDING
                                            0x01 => {
                                                ack_eliciting = true; // PING
                                            }
                                            0x02 | 0x03 => {
                                                // ACK / ACK_ECN
                                                let Ok((largest, n1)) = decode_varint(&plain[pos..]) else { break; };
                                                pos += n1;
                                                let Ok((_, n2)) = decode_varint(&plain[pos..]) else { break; };
                                                pos += n2;
                                                let Ok((cnt, n3)) = decode_varint(&plain[pos..]) else { break; };
                                                pos += n3;
                                                let Ok((first_r, n4)) = decode_varint(&plain[pos..]) else { break; };
                                                pos += n4;
                                                let mut extra = Vec::new();
                                                for _ in 0..cnt {
                                                    let Ok((g, ng)) = decode_varint(&plain[pos..]) else { break; };
                                                    pos += ng;
                                                    let Ok((r, nr)) = decode_varint(&plain[pos..]) else { break; };
                                                    pos += nr;
                                                    extra.push((g, r));
                                                }
                                                if ftype == 0x03 {
                                                    for _ in 0..3 {
                                                        if let Ok((_, ne)) = decode_varint(&plain[pos..]) {
                                                            pos += ne;
                                                        }
                                                    }
                                                }
                                                spaces[idx].apply_ack(largest, first_r, &extra);
                                            }
                                            0x04 => {
                                                // RESET_STREAM
                                                ack_eliciting = true;
                                                let Ok((sid, n1)) = decode_varint(&plain[pos..]) else { break; };
                                                pos += n1;
                                                let Ok((_, n2)) = decode_varint(&plain[pos..]) else { break; };
                                                pos += n2;
                                                let Ok((_, n3)) = decode_varint(&plain[pos..]) else { break; };
                                                pos += n3;
                                                app_streams.remove(&sid);
                                            }
                                            0x05 => {
                                                // STOP_SENDING
                                                ack_eliciting = true;
                                                let Ok((sid, n1)) = decode_varint(&plain[pos..]) else { break; };
                                                pos += n1;
                                                let Ok((_, n2)) = decode_varint(&plain[pos..]) else { break; };
                                                pos += n2;
                                                app_streams.remove(&sid);
                                            }
                                            0x06 => {
                                                // CRYPTO
                                                ack_eliciting = true;
                                                let Ok((coff, n1)) = decode_varint(&plain[pos..]) else { break; };
                                                pos += n1;
                                                let Ok((clen, n2)) = decode_varint(&plain[pos..]) else { break; };
                                                pos += n2;
                                                let clen = clen as usize;
                                                if pos + clen > plain.len() {
                                                    break;
                                                }
                                                spaces[idx].crypto_rx.insert(coff, &plain[pos..pos + clen], false);
                                                pos += clen;
                                            }
                                            0x07 => {
                                                // NEW_TOKEN
                                                ack_eliciting = true;
                                                let Ok((tlen, n1)) = decode_varint(&plain[pos..]) else { break; };
                                                pos += n1 + (tlen as usize);
                                            }
                                            0x08..=0x0f => {
                                                // STREAM
                                                ack_eliciting = true;
                                                let has_off = (ftype & 0x04) != 0;
                                                let has_len = (ftype & 0x02) != 0;
                                                let is_fin = (ftype & 0x01) != 0;
                                                let Ok((sid, n1)) = decode_varint(&plain[pos..]) else { break; };
                                                pos += n1;
                                                let soff = if has_off {
                                                    let Ok((v, n2)) = decode_varint(&plain[pos..]) else { break; };
                                                    pos += n2;
                                                    v
                                                } else {
                                                    0
                                                };
                                                let slen = if has_len {
                                                    let Ok((v, n3)) = decode_varint(&plain[pos..]) else { break; };
                                                    pos += n3;
                                                    v as usize
                                                } else {
                                                    plain.len().saturating_sub(pos)
                                                };
                                                if pos + slen > plain.len() {
                                                    break;
                                                }
                                                let sdata = &plain[pos..pos + slen];
                                                pos += slen;

                                                let mut remove_sid = false;
                                                if let Some(st) = app_streams.get_mut(&sid) {
                                                    st.rx.insert(soff, sdata, is_fin);
                                                    let ready = st.rx.drain_contiguous();
                                                    if !ready.is_empty() {
                                                        let rlen = ready.len() as u64;
                                                        st.rx_consumed += rlen;
                                                        conn_rx_consumed += rlen;
                                                        if let Some(ref tx) = st.in_tx {
                                                            if tx.send(ready).is_err() {
                                                                st.in_tx = None;
                                                            }
                                                        }
                                                    }
                                                    if st.rx.is_eof() {
                                                        st.in_tx = None;
                                                        remove_sid = st.tx_queue.is_empty() && st.tx_fin_sent;
                                                    }
                                                }
                                                if remove_sid {
                                                    app_streams.remove(&sid);
                                                }
                                            }
                                            0x10 | 0x12 | 0x13 | 0x14 | 0x16 | 0x17 | 0x19 => {
                                                // Single-varint control frames
                                                ack_eliciting = true;
                                                let Ok((_, n1)) = decode_varint(&plain[pos..]) else { break; };
                                                pos += n1;
                                            }
                                            0x11 | 0x15 => {
                                                // Two-varint stream flow-control frames
                                                ack_eliciting = true;
                                                let Ok((_, n1)) = decode_varint(&plain[pos..]) else { break; };
                                                pos += n1;
                                                let Ok((_, n2)) = decode_varint(&plain[pos..]) else { break; };
                                                pos += n2;
                                            }
                                            0x18 => {
                                                // NEW_CONNECTION_ID: seq(v), retire(v), len(1B), cid, token(16B)
                                                ack_eliciting = true;
                                                let Ok((_, n1)) = decode_varint(&plain[pos..]) else { break; };
                                                pos += n1;
                                                let Ok((_, n2)) = decode_varint(&plain[pos..]) else { break; };
                                                pos += n2;
                                                if pos >= plain.len() {
                                                    break;
                                                }
                                                let cid_l = plain[pos] as usize;
                                                pos += 1 + cid_l + 16;
                                            }
                                            0x1a => {
                                                // PATH_CHALLENGE
                                                ack_eliciting = true;
                                                if pos + 8 > plain.len() {
                                                    break;
                                                }
                                                let mut ch = [0u8; 8];
                                                ch.copy_from_slice(&plain[pos..pos + 8]);
                                                pending_path_responses.push_back(ch);
                                                pos += 8;
                                            }
                                            0x1b => {
                                                // PATH_RESPONSE
                                                ack_eliciting = true;
                                                pos += 8;
                                            }
                                            0x1c | 0x1d => {
                                                // CONNECTION_CLOSE
                                                let Ok((err_code, n1)) = decode_varint(&plain[pos..]) else { break; };
                                                pos += n1;
                                                if ftype == 0x1c {
                                                    let Ok((_, n2)) = decode_varint(&plain[pos..]) else { break; };
                                                    pos += n2;
                                                }
                                                let reason = if let Ok((rlen, n3)) = decode_varint(&plain[pos..]) {
                                                    pos += n3;
                                                    let rlen = (rlen as usize).min(plain.len().saturating_sub(pos));
                                                    String::from_utf8_lossy(&plain[pos..pos + rlen]).to_string()
                                                } else {
                                                    String::new()
                                                };
                                                close_reason = Some(format!("QUIC CONNECTION_CLOSE code={err_code:#x} '{reason}'"));
                                                break;
                                            }
                                            0x1e => {
                                                // HANDSHAKE_DONE
                                                ack_eliciting = true;
                                                handshake_done = true;
                                                diag_stage_bg.store(3, Ordering::Relaxed);
                                                spaces[EncSpace::Initial as usize].in_flight.clear();
                                                spaces[EncSpace::Handshake as usize].in_flight.clear();
                                                if let Some(tx) = ready_tx.take() {
                                                    let _ = tx.send(Ok(()));
                                                }
                                            }
                                            0x20 => {
                                                // Slipstream-picoquic POLL frame (0-length, non-ack-eliciting)
                                            }
                                            0x30 => {
                                                // DATAGRAM without length (consumes remainder of packet)
                                                ack_eliciting = true;
                                                pos = plain.len();
                                            }
                                            0x31 => {
                                                // DATAGRAM with length
                                                ack_eliciting = true;
                                                let Ok((dlen, n1)) = decode_varint(&plain[pos..]) else { break; };
                                                pos = pos.saturating_add(n1).saturating_add(dlen as usize);
                                            }
                                            _ => break,
                                        }
                                    }

                                    spaces[idx].record_rx_pn(full_pn, ack_eliciting);

                                    // Once server sends any authenticated Handshake packet, our
                                    // full ClientHello has been received; stop retransmitting Initial.
                                    if space == EncSpace::Handshake {
                                        spaces[EncSpace::Initial as usize].in_flight.clear();
                                        spaces[EncSpace::Initial as usize].crypto_tx.clear();
                                    } else if space == EncSpace::App && one_rtt_ready_at.is_some() && !handshake_done {
                                        handshake_done = true;
                                        diag_stage_bg.store(3, Ordering::Relaxed);
                                        spaces[EncSpace::Initial as usize].in_flight.clear();
                                        spaces[EncSpace::Handshake as usize].in_flight.clear();
                                        if let Some(tx) = ready_tx.take() {
                                            let _ = tx.send(Ok(()));
                                        }
                                    }

                                    if let Some(reason) = close_reason {
                                        fatal_err = Some(reason);
                                        break;
                                    }

                                    // Feed contiguous CRYPTO bytes into rustls::quic
                                    let crypto_in = spaces[idx].crypto_rx.drain_contiguous();
                                    if !crypto_in.is_empty() {
                                        let tls_space = match space {
                                            EncSpace::Initial => QuicSpace::Initial,
                                            EncSpace::Handshake => QuicSpace::Handshake,
                                            EncSpace::App => QuicSpace::ApplicationData,
                                        };
                                        if let Err(e) = tls.read_hs_in_space(&crypto_in, tls_space) {
                                            fatal_err = Some(format!("Slipstream TLS 1.3 handshake error: {e}"));
                                            break;
                                        }
                                        loop {
                                            let mut hs_bytes = Vec::new();
                                            let kc = tls.write_hs(&mut hs_bytes);
                                            if !hs_bytes.is_empty() {
                                                let target_space = if spaces[EncSpace::Handshake as usize].keys.is_some() {
                                                    EncSpace::Handshake as usize
                                                } else {
                                                    EncSpace::Initial as usize
                                                };
                                                spaces[target_space].crypto_tx.extend_from_slice(&hs_bytes);
                                            }
                                            match kc {
                                                Some(KeyChange::Handshake { keys }) => {
                                                    diag_stage_bg.store(1, Ordering::Relaxed);
                                                    spaces[EncSpace::Handshake as usize].keys = Some(SpaceKeys {
                                                        local: DirKey::Tls(keys.local),
                                                        remote: DirKey::Tls(keys.remote),
                                                    });
                                                }
                                                Some(KeyChange::OneRtt { keys, .. }) => {
                                                    diag_stage_bg.store(2, Ordering::Relaxed);
                                                    spaces[EncSpace::App as usize].keys = Some(SpaceKeys {
                                                        local: DirKey::Tls(keys.local),
                                                        remote: DirKey::Tls(keys.remote),
                                                    });
                                                    if one_rtt_ready_at.is_none() {
                                                        one_rtt_ready_at = Some(Instant::now());
                                                    }
                                                }
                                                None => {
                                                    if hs_bytes.is_empty() {
                                                        break;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }

                                if fatal_err.is_some() {
                                    break;
                                }

                                // Flush Client Finished / ACKs / pending STREAMs before completing handshake
                                let (sent, exhausted) = emit_packets(
                                    &mut spaces,
                                    &dcid,
                                    &scid_vec,
                                    handshake_done,
                                    &mut app_streams,
                                    &mut last_tx_sid,
                                    &mut pending_path_responses,
                                    conn_rx_consumed,
                                    &mut conn_rx_max,
                                    &mut inflight,
                                    &domain_bg,
                                    &exchanger,
                                    &resp_tx,
                                );
                                if exhausted {
                                    fatal_err = Some("Slipstream QUIC packet retransmission limit exceeded".into());
                                    break;
                                }
                                if !handshake_done
                                    && one_rtt_ready_at.is_some()
                                    && spaces[EncSpace::Handshake as usize].crypto_tx.is_empty()
                                    && spaces[EncSpace::Handshake as usize].in_flight.is_empty()
                                {
                                    handshake_done = true;
                                    diag_stage_bg.store(3, Ordering::Relaxed);
                                    if let Some(tx) = ready_tx.take() {
                                        let _ = tx.send(Ok(()));
                                    }
                                }
                                poll_delay = Duration::from_millis(MIN_POLL_MS);
                                // Non-empty reply: keep polling promptly both during Handshake
                                // (for multi-packet server certs / HANDSHAKE_DONE) and during data flow!
                                if sent == 0
                                    && inflight < MAX_INFLIGHT_DNS
                                    && send_poll(
                                        &mut spaces,
                                        &dcid,
                                        &scid_vec,
                                        handshake_done,
                                        &mut inflight,
                                        &domain_bg,
                                        &exchanger,
                                        &resp_tx,
                                    )
                                {
                                    last_poll = Instant::now();
                                }
                            }
                            Ok(_) => {
                                diag_ok_bg.fetch_add(1, Ordering::Relaxed);
                                last_rx_at = Instant::now();
                                poll_delay = (poll_delay * 2).min(Duration::from_millis(MAX_POLL_MS));
                            }
                            Err(e) => {
                                diag_err_bg.fetch_add(1, Ordering::Relaxed);
                                if let Ok(mut guard) = diag_last_err_bg.lock() {
                                    *guard = Some(e.to_string());
                                }
                                poll_delay = (poll_delay * 2).min(Duration::from_millis(MAX_POLL_MS));
                            }
                        }
                    }

                    _ = tick.tick() => {
                        if !handshake_done {
                            if let Some(t) = one_rtt_ready_at {
                                if spaces[EncSpace::Handshake as usize].crypto_tx.is_empty()
                                    && (spaces[EncSpace::Handshake as usize].in_flight.is_empty()
                                        || t.elapsed() >= Duration::from_millis(1200))
                                {
                                    handshake_done = true;
                                    diag_stage_bg.store(3, Ordering::Relaxed);
                                    if let Some(tx) = ready_tx.take() {
                                        let _ = tx.send(Ok(()));
                                    }
                                }
                            }
                        }
                        if handshake_done
                            && last_rx_at.elapsed() >= IDLE_DEAD_TIMEOUT
                            && (!app_streams.is_empty()
                                || !spaces[EncSpace::App as usize].in_flight.is_empty())
                        {
                            fatal_err = Some("Slipstream QUIC session became unresponsive".into());
                            break;
                        }
                        let (sent, exhausted) = emit_packets(
                            &mut spaces,
                            &dcid,
                            &scid_vec,
                            handshake_done,
                            &mut app_streams,
                            &mut last_tx_sid,
                            &mut pending_path_responses,
                            conn_rx_consumed,
                            &mut conn_rx_max,
                            &mut inflight,
                            &domain_bg,
                            &exchanger,
                            &resp_tx,
                        );
                        if exhausted {
                            fatal_err = Some("Slipstream QUIC packet retransmission limit exceeded".into());
                            break;
                        }
                        let effective_poll_delay = if handshake_done {
                            poll_delay
                        } else {
                            poll_delay.min(Duration::from_millis(250))
                        };
                        if sent > 0 {
                            last_poll = Instant::now();
                        } else if inflight < MAX_INFLIGHT_DNS
                            && last_poll.elapsed() >= effective_poll_delay
                            && send_poll(
                                &mut spaces,
                                &dcid,
                                &scid_vec,
                                handshake_done,
                                &mut inflight,
                                &domain_bg,
                                &exchanger,
                                &resp_tx,
                            )
                        {
                            last_poll = Instant::now();
                        }
                    }
                }
            }

            closed_bg.store(true, Ordering::Release);
            if let Some(tx) = ready_tx.take() {
                let msg = fatal_err.unwrap_or_else(|| "Slipstream QUIC session terminated".into());
                let _ = tx.send(Err(anyhow!(msg)));
            }
        });

        match tokio::time::timeout(HANDSHAKE_TIMEOUT, ready_rx).await {
            Ok(Ok(Ok(()))) => {
                log_info!(
                    "slipstream",
                    "[{}] established pure-Rust QUIC-over-DNS session to '{}' (ALPN={SLIPSTREAM_ALPN}, MTU={dns_cap}B)",
                    tag,
                    domain
                );
                Ok(Arc::new(Self {
                    next_sid: AtomicU64::new(0), // Client-initiated bidi QUIC stream IDs: 0, 4, 8, ...
                    closed,
                    cmd_tx,
                    task,
                }))
            }
            Ok(Ok(Err(e))) => {
                task.abort();
                Err(e)
            }
            Ok(Err(_)) => {
                task.abort();
                bail!("Slipstream '{}': handshake task exited unexpectedly", tag);
            }
            Err(_) => {
                task.abort();
                let stage_name = match diag_stage.load(Ordering::Relaxed) {
                    0 => "Initial",
                    1 => "Handshake",
                    2 => "OneRtt-WaitConfirm",
                    _ => "Done",
                };
                let sent_n = diag_sent.load(Ordering::Relaxed);
                let ok_n = diag_ok.load(Ordering::Relaxed);
                let txt_n = diag_txt.load(Ordering::Relaxed);
                let err_n = diag_err.load(Ordering::Relaxed);
                let last_err = diag_last_err
                    .lock()
                    .ok()
                    .and_then(|g| g.clone())
                    .unwrap_or_else(|| "none".into());
                bail!(
                    "Slipstream '{}': QUIC-over-DNS handshake to '{}' timed out after {}s \
                     [stage={stage_name}, dns_sent={sent_n}, dns_ok={ok_n}, dns_txt={txt_n}, dns_err={err_n}, last_dns_err='{last_err}'] \
                     (verify domain/resolver or run `rcore dns-scan`)",
                    tag,
                    domain,
                    HANDSHAKE_TIMEOUT.as_secs()
                );
            }
        }
    }

    async fn open_stream(&self) -> Result<BoxStream> {
        if self.is_closed() {
            bail!("Slipstream QUIC session is closed");
        }
        let sid = self.next_sid.fetch_add(4, Ordering::Relaxed);
        let (in_tx, mut in_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        self.cmd_tx
            .send(StreamCmd::Open { sid, in_tx })
            .await
            .map_err(|_| anyhow!("Slipstream session command channel closed"))?;

        let (app, inner) = tokio::io::duplex(32 * 1024);
        let (mut app_r, mut app_w) = tokio::io::split(inner);

        let cmd_up = self.cmd_tx.clone();
        let up_task = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                match app_r.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if cmd_up
                            .send(StreamCmd::Write {
                                sid,
                                data: buf[..n].to_vec(),
                            })
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
            let _ = cmd_up.send(StreamCmd::Close { sid }).await;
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

// ============================================================================
// 6. SlipstreamOutbound
// ============================================================================

pub struct SlipstreamOutbound {
    tag: String,
    domain: String,
    sni: String,
    allow_insecure: bool,
    backend: String,
    socks_user: Option<String>,
    socks_pass: Option<String>,
    exchanger: Arc<DnsExchanger>,
    session: AsyncMutex<Option<Arc<SlipstreamSession>>>,
}

impl SlipstreamOutbound {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tag: String,
        domain: String,
        transport: DnsTransport,
        sni: String,
        allow_insecure: bool,
        backend: String,
        socks_user: Option<String>,
        socks_pass: Option<String>,
        bind_iface: Option<String>,
    ) -> Result<Self> {
        let domain = domain.trim().trim_matches('.').to_string();
        if domain.is_empty() {
            bail!("Slipstream outbound '{tag}': tunnel domain must not be empty");
        }
        let exchanger = DnsExchanger::new(transport, bind_iface);
        Ok(Self {
            tag,
            domain,
            sni,
            allow_insecure,
            backend: if backend.is_empty() { "socks".into() } else { backend.to_ascii_lowercase() },
            socks_user,
            socks_pass,
            exchanger,
            session: AsyncMutex::new(None),
        })
    }

    async fn get_or_connect_session(&self) -> Result<Arc<SlipstreamSession>> {
        let mut guard = self.session.lock().await;
        if let Some(ref s) = *guard {
            if !s.is_closed() {
                return Ok(s.clone());
            }
            log_debug!("slipstream", "[{}] previous QUIC-over-DNS session closed; reconnecting", self.tag);
        }
        let sess = SlipstreamSession::connect(
            self.tag.clone(),
            self.domain.clone(),
            self.sni.clone(),
            self.allow_insecure,
            self.exchanger.clone(),
        )
        .await?;
        *guard = Some(sess.clone());
        Ok(sess)
    }
}

#[async_trait]
impl Outbound for SlipstreamOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn connect_tcp(&self, target: &TargetAddr) -> Result<BoxStream> {
        let sess = self.get_or_connect_session().await?;
        let mut stream = match sess.open_stream().await {
            Ok(s) => s,
            Err(_) => {
                *self.session.lock().await = None;
                let fresh = self.get_or_connect_session().await?;
                fresh.open_stream().await?
            }
        };

        if self.backend != "raw" && self.backend != "direct" {
            socks5_handshake(
                &mut stream,
                target,
                self.socks_user.as_deref(),
                self.socks_pass.as_deref(),
            )
            .await
            .with_context(|| format!("Slipstream '{}': SOCKS5 handshake to {target}", self.tag))?;
        }
        Ok(stream)
    }

    async fn connect_udp(&self, _target: &TargetAddr) -> Result<BoxPacketConn> {
        bail!(
            "Slipstream outbound '{}' carries TCP streams over QUIC-over-DNS (note: rcore TUN automatically hijacks DNS over TCP so browsing & apps work seamlessly)",
            self.tag
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quic_varint_and_initial_packet_roundtrip() {
        for &v in &[0u64, 37, 63, 64, 15293, 494878333, 151288809941952652] {
            let mut buf = Vec::new();
            encode_varint(v, &mut buf);
            let (dec, len) = decode_varint(&buf).unwrap();
            assert_eq!(dec, v);
            assert_eq!(len, buf.len());
        }

        let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let scid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let keys = derive_initial_keys(&dcid);

        let payload = b"hello slipstream quic-over-dns!".to_vec();
        let pkt = encode_quic_packet(
            EncSpace::Initial,
            &keys.local,
            &dcid,
            &scid,
            7,
            payload.clone(),
            SLIPSTREAM_MIN_INITIAL_LEN,
        )
        .unwrap();
        // Verify Initial packet meets slipstream-picoquic's 129B minimum AND fits DNS QNAME!
        assert_eq!(pkt.len(), SLIPSTREAM_MIN_INITIAL_LEN);
        assert!(pkt.len() <= dns_name_capacity("s.example.com"));

        // Verify server-side initial key can unprotect & decrypt client packet
        let mut cursor = 6 + dcid.len() + 1 + scid.len();
        let (tok_len, n1) = decode_varint(&pkt[cursor..]).unwrap();
        cursor += n1 + (tok_len as usize);
        let (_rem_len, n2) = decode_varint(&pkt[cursor..]).unwrap();
        let pn_off = cursor + n2;

        let sample = &pkt[pn_off + 4..pn_off + 20];
        let mut first = pkt[0];
        let mut pn_buf = [0u8; 4];
        pn_buf.copy_from_slice(&pkt[pn_off..pn_off + 4]);
        let pn_len = keys.local.unprotect_header(sample, &mut first, &mut pn_buf).unwrap();
        assert_eq!(pn_len, 2);
        let pn = u16::from_be_bytes([pn_buf[0], pn_buf[1]]) as u64;
        assert_eq!(pn, 7);

        let mut hdr = pkt[..pn_off + pn_len].to_vec();
        hdr[0] = first;
        hdr[pn_off..pn_off + pn_len].copy_from_slice(&pn_buf[..pn_len]);
        let dec = keys.local.decrypt(pn, &hdr, &pkt[pn_off + pn_len..]).unwrap();
        assert!(dec.starts_with(&payload));
        assert!(dec[payload.len()..].iter().all(|&b| b == 0x00));

        // Verify tiny Initial ACK packet is ALSO padded to 129 bytes!
        let ack_pkt = encode_quic_packet(
            EncSpace::Initial,
            &keys.local,
            &dcid,
            &scid,
            8,
            vec![0x02, 0x00, 0x00, 0x00, 0x00],
            SLIPSTREAM_MIN_INITIAL_LEN,
        )
        .unwrap();
        assert_eq!(ack_pkt.len(), SLIPSTREAM_MIN_INITIAL_LEN);
    }
}
