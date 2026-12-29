//! 100% pure-Rust WireGuard Noise_IKpsk2 handshake, cookie reply, transport
//! ChaCha20-Poly1305 encryption/decryption, and RFC 6479 sliding replay window.
//!
//! Supports standard WireGuard peers as well as Cloudflare WARP 3-byte `reserved`
//! header bytes and optional pre-shared keys (`psk`).

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aes::cipher::generic_array::GenericArray;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use blake2::digest::consts::U16;
use blake2::{Blake2s256, Blake2sMac, Digest};
use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305, XNonce};
use hmac::Mac;
use rand::Rng;
use x25519_dalek::{PublicKey, StaticSecret};

const CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
const LABEL_MAC1: &[u8] = b"mac1----";
const LABEL_COOKIE: &[u8] = b"cookie--";

pub const MSG_HANDSHAKE_INIT: u8 = 1;
pub const MSG_HANDSHAKE_RESP: u8 = 2;
pub const MSG_COOKIE_REPLY: u8 = 3;
pub const MSG_TRANSPORT_DATA: u8 = 4;

pub const REKEY_AFTER_TIME: Duration = Duration::from_secs(120);
pub const REJECT_AFTER_TIME: Duration = Duration::from_secs(180);
pub const COOKIE_LIFETIME: Duration = Duration::from_secs(120);
const REKEY_AFTER_MESSAGES: u64 = 1u64 << 60;
const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (1u64 << 13);

type Blake2sMac128 = Blake2sMac<U16>;

pub fn decode_wg_key(s: &str, label: &str) -> Result<[u8; 32]> {
    let t = s.trim();
    let bytes = STANDARD
        .decode(t)
        .or_else(|_| STANDARD_NO_PAD.decode(t))
        .or_else(|_| URL_SAFE.decode(t))
        .or_else(|_| URL_SAFE_NO_PAD.decode(t))
        .with_context(|| format!("invalid Base64 WireGuard {label}"))?;
    if bytes.len() != 32 {
        bail!(
            "invalid WireGuard {label} length: {} bytes (expected 32)",
            bytes.len()
        );
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn blake2s_hash(inputs: &[&[u8]]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    for inp in inputs {
        h.update(inp);
    }
    h.finalize().into()
}

fn blake2s_mac16(key: &[u8], inputs: &[&[u8]]) -> [u8; 16] {
    let mut m = <Blake2sMac128 as Mac>::new_from_slice(key).expect("valid blake2s mac key");
    for inp in inputs {
        m.update(inp);
    }
    m.finalize().into_bytes().into()
}

fn hmac_blake2s(key: &[u8], inputs: &[&[u8]]) -> [u8; 32] {
    // RFC 2104 HMAC over BLAKE2s-256 (block size = 64 bytes, digest = 32 bytes).
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let kh = blake2s_hash(&[key]);
        k_block[..32].copy_from_slice(&kh);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Blake2s256::new();
    inner.update(ipad);
    for inp in inputs {
        inner.update(inp);
    }
    let inner_hash: [u8; 32] = inner.finalize().into();

    let mut outer = Blake2s256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn kdf1(key: &[u8; 32], input: &[u8]) -> [u8; 32] {
    let t0 = hmac_blake2s(key, &[input]);
    hmac_blake2s(&t0, &[&[0x01]])
}

fn kdf2(key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32]) {
    let t0 = hmac_blake2s(key, &[input]);
    let t1 = hmac_blake2s(&t0, &[&[0x01]]);
    let t2 = hmac_blake2s(&t0, &[&t1, &[0x02]]);
    (t1, t2)
}

fn kdf3(key: &[u8; 32], input: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let t0 = hmac_blake2s(key, &[input]);
    let t1 = hmac_blake2s(&t0, &[&[0x01]]);
    let t2 = hmac_blake2s(&t0, &[&t1, &[0x02]]);
    let t3 = hmac_blake2s(&t0, &[&t2, &[0x03]]);
    (t1, t2, t3)
}

fn aead_seal(key: &[u8; 32], counter: u64, pt: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&counter.to_le_bytes());
    ChaCha20Poly1305::new(GenericArray::from_slice(key))
        .encrypt(GenericArray::from_slice(&nonce), Payload { msg: pt, aad })
        .map_err(|_| anyhow!("WireGuard ChaCha20-Poly1305 seal failed"))
}

fn aead_open(key: &[u8; 32], counter: u64, ct: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&counter.to_le_bytes());
    ChaCha20Poly1305::new(GenericArray::from_slice(key))
        .decrypt(GenericArray::from_slice(&nonce), Payload { msg: ct, aad })
        .map_err(|_| anyhow!("WireGuard ChaCha20-Poly1305 authentication failed"))
}

/// Sliding anti-replay window (2048 packets wide).
struct ReplayWindow {
    highest: u64,
    initialized: bool,
    bitmap: [u64; 32], // 32 * 64 = 2048 bits
}

impl ReplayWindow {
    fn new() -> Self {
        Self {
            highest: 0,
            initialized: false,
            bitmap: [0u64; 32],
        }
    }

    fn check(&self, counter: u64) -> bool {
        if counter >= REJECT_AFTER_MESSAGES {
            return false;
        }
        if !self.initialized || counter > self.highest {
            return true;
        }
        let diff = self.highest - counter;
        if diff >= 2048 {
            return false;
        }
        let idx = (counter as usize) & 2047;
        (self.bitmap[idx >> 6] & (1u64 << (idx & 63))) == 0
    }

    fn update(&mut self, counter: u64) {
        if !self.initialized {
            self.initialized = true;
            self.highest = counter;
            let idx = (counter as usize) & 2047;
            self.bitmap[idx >> 6] |= 1u64 << (idx & 63);
            return;
        }
        if counter > self.highest {
            let diff = counter - self.highest;
            if diff >= 2048 {
                self.bitmap = [0u64; 32];
            } else {
                for c in (self.highest + 1)..=counter {
                    let idx = (c as usize) & 2047;
                    self.bitmap[idx >> 6] &= !(1u64 << (idx & 63));
                }
            }
            self.highest = counter;
        }
        let idx = (counter as usize) & 2047;
        self.bitmap[idx >> 6] |= 1u64 << (idx & 63);
    }
}

struct PendingHandshake {
    sender_index: u32,
    ephemeral_priv: StaticSecret,
    chaining_key: [u8; 32],
    hash: [u8; 32],
    last_mac1: [u8; 16],
    created_at: Instant,
}

struct TransportSession {
    local_index: u32,
    remote_index: u32,
    send_key: [u8; 32],
    recv_key: [u8; 32],
    send_counter: u64,
    replay: ReplayWindow,
    created_at: Instant,
}

impl TransportSession {
    fn is_expired(&self) -> bool {
        self.created_at.elapsed() >= REJECT_AFTER_TIME
            || self.send_counter >= REJECT_AFTER_MESSAGES
    }

    fn needs_rekey(&self) -> bool {
        self.created_at.elapsed() >= REKEY_AFTER_TIME
            || self.send_counter >= REKEY_AFTER_MESSAGES
    }
}

/// Outcome of processing an incoming WireGuard UDP datagram.
pub enum WgRecvAction {
    /// Handshake completed; transport session is now active.
    HandshakeComplete,
    /// Cookie reply received and saved; caller may retry handshake if pending.
    CookieUpdated,
    /// Decrypted IP packet (exact IPv4/IPv6 length with WireGuard padding stripped).
    IpPacket(Vec<u8>),
    /// Empty keepalive or ignored packet.
    Keepalive,
}

/// Pure-Rust WireGuard peer state machine (initiator role).
pub struct WireGuardTunnel {
    local_priv: StaticSecret,
    local_pub: PublicKey,
    peer_pub: PublicKey,
    psk: [u8; 32],
    reserved: [u8; 3],
    mac1_key: [u8; 32],
    cookie_key: [u8; 32],
    cookie: Option<([u8; 16], Instant)>,
    pending: Option<PendingHandshake>,
    current: Option<TransportSession>,
    previous: Option<TransportSession>,
    last_tai_secs: u64,
    last_tai_nanos: u32,
    last_sent: Instant,
    last_received: Instant,
}

impl WireGuardTunnel {
    pub fn new(
        private_key: [u8; 32],
        peer_public_key: [u8; 32],
        psk: Option<[u8; 32]>,
        reserved: [u8; 3],
    ) -> Self {
        let local_priv = StaticSecret::from(private_key);
        let local_pub = PublicKey::from(&local_priv);
        let peer_pub = PublicKey::from(peer_public_key);
        let mac1_key = blake2s_hash(&[LABEL_MAC1, peer_pub.as_bytes()]);
        let cookie_key = blake2s_hash(&[LABEL_COOKIE, peer_pub.as_bytes()]);
        let now = Instant::now();
        Self {
            local_priv,
            local_pub,
            peer_pub,
            psk: psk.unwrap_or([0u8; 32]),
            reserved,
            mac1_key,
            cookie_key,
            cookie: None,
            pending: None,
            current: None,
            previous: None,
            last_tai_secs: 0,
            last_tai_nanos: 0,
            last_sent: now,
            last_received: now,
        }
    }

    pub fn has_active_session(&self) -> bool {
        self.current.as_ref().is_some_and(|s| !s.is_expired())
    }

    pub fn needs_handshake(&self) -> bool {
        match &self.current {
            None => true,
            Some(s) => s.is_expired() || s.needs_rekey(),
        }
    }

    pub fn handshake_in_flight_recently(&self, cooldown: Duration) -> bool {
        self.pending
            .as_ref()
            .is_some_and(|p| p.created_at.elapsed() < cooldown)
    }

    pub fn last_sent_elapsed(&self) -> Duration {
        self.last_sent.elapsed()
    }

    pub fn last_received_elapsed(&self) -> Duration {
        self.last_received.elapsed()
    }

    fn next_tai64n(&mut self) -> [u8; 12] {
        let dur = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let mut secs = dur.as_secs().saturating_add(0x4000_0000_0000_000a);
        let mut nanos = dur.subsec_nanos();
        // Guarantee strictly monotonic TAI64N across rapid re-handshakes
        if secs < self.last_tai_secs || (secs == self.last_tai_secs && nanos <= self.last_tai_nanos)
        {
            secs = self.last_tai_secs;
            if self.last_tai_nanos >= 999_999_999 {
                secs = secs.saturating_add(1);
                nanos = 0;
            } else {
                nanos = self.last_tai_nanos + 1;
            }
        }
        self.last_tai_secs = secs;
        self.last_tai_nanos = nanos;

        let mut out = [0u8; 12];
        out[0..8].copy_from_slice(&secs.to_be_bytes());
        out[8..12].copy_from_slice(&nanos.to_be_bytes());
        out
    }

    /// Build a 148-byte WireGuard Handshake Initiation (Type 1) packet.
    pub fn create_handshake_init(&mut self) -> Result<Vec<u8>> {
        let init_ck = blake2s_hash(&[CONSTRUCTION]);
        let init_h = blake2s_hash(&[&init_ck, IDENTIFIER]);
        let mut h = blake2s_hash(&[&init_h, self.peer_pub.as_bytes()]);

        let ephemeral_priv = StaticSecret::random_from_rng(rand::thread_rng());
        let ephemeral_pub = PublicKey::from(&ephemeral_priv);

        let mut ck = kdf1(&init_ck, ephemeral_pub.as_bytes());
        h = blake2s_hash(&[&h, ephemeral_pub.as_bytes()]);

        let es_dh = ephemeral_priv.diffie_hellman(&self.peer_pub);
        let (ck2, key1) = kdf2(&ck, es_dh.as_bytes());
        ck = ck2;
        let enc_static = aead_seal(&key1, 0, self.local_pub.as_bytes(), &h)?;
        h = blake2s_hash(&[&h, &enc_static]);

        let ss_dh = self.local_priv.diffie_hellman(&self.peer_pub);
        let (ck3, key2) = kdf2(&ck, ss_dh.as_bytes());
        ck = ck3;
        let tai64n = self.next_tai64n();
        let enc_ts = aead_seal(&key2, 0, &tai64n, &h)?;
        h = blake2s_hash(&[&h, &enc_ts]);

        let sender_index: u32 = rand::thread_rng().gen();
        let mut pkt = Vec::with_capacity(148);
        pkt.push(MSG_HANDSHAKE_INIT);
        pkt.extend_from_slice(&self.reserved);
        pkt.extend_from_slice(&sender_index.to_le_bytes());
        pkt.extend_from_slice(ephemeral_pub.as_bytes());
        pkt.extend_from_slice(&enc_static);
        pkt.extend_from_slice(&enc_ts);
        debug_assert_eq!(pkt.len(), 116);

        let mac1 = blake2s_mac16(&self.mac1_key, &[&pkt[..116]]);
        pkt.extend_from_slice(&mac1);

        let mac2 = match self.cookie {
            Some((cookie, ts)) if ts.elapsed() < COOKIE_LIFETIME => {
                blake2s_mac16(&cookie, &[&pkt[..132]])
            }
            _ => [0u8; 16],
        };
        pkt.extend_from_slice(&mac2);
        debug_assert_eq!(pkt.len(), 148);

        self.pending = Some(PendingHandshake {
            sender_index,
            ephemeral_priv,
            chaining_key: ck,
            hash: h,
            last_mac1: mac1,
            created_at: Instant::now(),
        });
        self.last_sent = Instant::now();
        Ok(pkt)
    }

    /// Encrypt an IP packet (or empty `&[]` keepalive) as a Type 4 Transport Data packet.
    pub fn encrypt_transport(&mut self, ip_packet: &[u8]) -> Result<Vec<u8>> {
        let sess = self
            .current
            .as_mut()
            .filter(|s| !s.is_expired())
            .ok_or_else(|| anyhow!("no active WireGuard transport session"))?;

        let counter = sess.send_counter;
        sess.send_counter = sess
            .send_counter
            .checked_add(1)
            .ok_or_else(|| anyhow!("WireGuard send counter overflow"))?;

        // WireGuard pads non-empty payloads to a 16-byte multiple; keepalive stays 0 bytes.
        let padded_len = if ip_packet.is_empty() {
            0
        } else {
            (ip_packet.len() + 15) & !15
        };
        let mut pt = vec![0u8; padded_len];
        pt[..ip_packet.len()].copy_from_slice(ip_packet);

        let ct = aead_seal(&sess.send_key, counter, &pt, &[])?;

        let mut pkt = Vec::with_capacity(16 + ct.len());
        pkt.push(MSG_TRANSPORT_DATA);
        pkt.extend_from_slice(&self.reserved);
        pkt.extend_from_slice(&sess.remote_index.to_le_bytes());
        pkt.extend_from_slice(&counter.to_le_bytes());
        pkt.extend_from_slice(&ct);

        self.last_sent = Instant::now();
        Ok(pkt)
    }

    /// Process any incoming WireGuard UDP datagram (Types 2, 3, or 4).
    pub fn handle_incoming(&mut self, pkt: &[u8]) -> Result<WgRecvAction> {
        if pkt.len() < 4 {
            bail!("WireGuard packet too short ({}B)", pkt.len());
        }
        match pkt[0] {
            MSG_HANDSHAKE_RESP => self.handle_handshake_response(pkt),
            MSG_COOKIE_REPLY => self.handle_cookie_reply(pkt),
            MSG_TRANSPORT_DATA => self.handle_transport_data(pkt),
            other => bail!("unexpected WireGuard message type {other}"),
        }
    }

    fn handle_handshake_response(&mut self, pkt: &[u8]) -> Result<WgRecvAction> {
        if pkt.len() != 92 {
            bail!("invalid WireGuard handshake response length {} (expected 92)", pkt.len());
        }
        let responder_index = u32::from_le_bytes(pkt[4..8].try_into().unwrap());
        let receiver_index = u32::from_le_bytes(pkt[8..12].try_into().unwrap());
        let pending = self
            .pending
            .as_ref()
            .ok_or_else(|| anyhow!("received WireGuard handshake response with no pending initiation"))?;
        if receiver_index != pending.sender_index {
            bail!(
                "WireGuard handshake response receiver_index {receiver_index:#x} != pending {:#x}",
                pending.sender_index
            );
        }

        let er_bytes: [u8; 32] = pkt[12..44].try_into().unwrap();
        let er_pub = PublicKey::from(er_bytes);
        let enc_nothing = &pkt[44..60];

        let mut ck = kdf1(&pending.chaining_key, er_pub.as_bytes());
        let mut h = blake2s_hash(&[&pending.hash, er_pub.as_bytes()]);

        let ee_dh = pending.ephemeral_priv.diffie_hellman(&er_pub);
        ck = kdf1(&ck, ee_dh.as_bytes());

        let se_dh = self.local_priv.diffie_hellman(&er_pub);
        ck = kdf1(&ck, se_dh.as_bytes());

        let (ck2, tau, key) = kdf3(&ck, &self.psk);
        ck = ck2;
        h = blake2s_hash(&[&h, &tau]);

        let nothing = aead_open(&key, 0, enc_nothing, &h)
            .context("WireGuard handshake response verification failed")?;
        if !nothing.is_empty() {
            bail!("WireGuard handshake response decrypted non-empty payload");
        }

        let (send_key, recv_key) = kdf2(&ck, &[]);
        let new_session = TransportSession {
            local_index: pending.sender_index,
            remote_index: responder_index,
            send_key,
            recv_key,
            send_counter: 0,
            replay: ReplayWindow::new(),
            created_at: Instant::now(),
        };

        self.previous = self.current.take();
        self.current = Some(new_session);
        self.pending = None;
        self.last_received = Instant::now();
        Ok(WgRecvAction::HandshakeComplete)
    }

    fn handle_cookie_reply(&mut self, pkt: &[u8]) -> Result<WgRecvAction> {
        if pkt.len() != 64 {
            bail!("invalid WireGuard cookie reply length {} (expected 64)", pkt.len());
        }
        let receiver_index = u32::from_le_bytes(pkt[4..8].try_into().unwrap());
        let pending = self
            .pending
            .as_ref()
            .ok_or_else(|| anyhow!("cookie reply with no pending handshake"))?;
        if receiver_index != pending.sender_index {
            bail!("cookie reply receiver_index mismatch");
        }
        let nonce24 = &pkt[8..32];
        let enc_cookie = &pkt[32..64];
        let cookie_vec = XChaCha20Poly1305::new(GenericArray::from_slice(&self.cookie_key))
            .decrypt(
                XNonce::from_slice(nonce24),
                Payload {
                    msg: enc_cookie,
                    aad: &pending.last_mac1,
                },
            )
            .map_err(|_| anyhow!("WireGuard cookie reply decryption failed"))?;
        if cookie_vec.len() != 16 {
            bail!("invalid decrypted cookie length {}", cookie_vec.len());
        }
        let mut cookie = [0u8; 16];
        cookie.copy_from_slice(&cookie_vec);
        self.cookie = Some((cookie, Instant::now()));
        Ok(WgRecvAction::CookieUpdated)
    }

    fn handle_transport_data(&mut self, pkt: &[u8]) -> Result<WgRecvAction> {
        if pkt.len() < 32 {
            bail!("WireGuard transport packet too short ({}B)", pkt.len());
        }
        let receiver_index = u32::from_le_bytes(pkt[4..8].try_into().unwrap());
        let counter = u64::from_le_bytes(pkt[8..16].try_into().unwrap());
        let ct = &pkt[16..];

        let sess = if self
            .current
            .as_ref()
            .is_some_and(|s| s.local_index == receiver_index && !s.is_expired())
        {
            self.current.as_mut().unwrap()
        } else if self
            .previous
            .as_ref()
            .is_some_and(|s| s.local_index == receiver_index && !s.is_expired())
        {
            self.previous.as_mut().unwrap()
        } else {
            bail!("unknown or expired WireGuard receiver_index {receiver_index:#x}");
        };

        if !sess.replay.check(counter) {
            bail!("WireGuard replayed or out-of-window counter {counter}");
        }
        let mut pt = aead_open(&sess.recv_key, counter, ct, &[])?;
        sess.replay.update(counter);
        self.last_received = Instant::now();

        if pt.is_empty() {
            return Ok(WgRecvAction::Keepalive);
        }

        // Trim WireGuard's trailing zero padding back to the exact IPv4 / IPv6 packet length.
        let ip_len = match pt[0] >> 4 {
            4 if pt.len() >= 20 => u16::from_be_bytes([pt[2], pt[3]]) as usize,
            6 if pt.len() >= 40 => 40 + u16::from_be_bytes([pt[4], pt[5]]) as usize,
            _ => return Ok(WgRecvAction::Keepalive),
        };
        if ip_len == 0 || ip_len > pt.len() {
            bail!("invalid inner IP packet length {ip_len} (decrypted {}B)", pt.len());
        }
        pt.truncate(ip_len);
        Ok(WgRecvAction::IpPacket(pt))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal responder-side Noise_IKpsk2 implementation used solely to verify
    /// our initiator handshake + transport AEAD byte-for-byte in unit tests.
    fn mock_server_respond(
        server_priv: &StaticSecret,
        expected_client_pub: &PublicKey,
        psk: &[u8; 32],
        init_pkt: &[u8],
    ) -> (Vec<u8>, [u8; 32], [u8; 32], u32, u32) {
        assert_eq!(init_pkt.len(), 148);
        assert_eq!(init_pkt[0], MSG_HANDSHAKE_INIT);
        let server_pub = PublicKey::from(server_priv);

        // Verify mac1
        let mac1_key = blake2s_hash(&[LABEL_MAC1, server_pub.as_bytes()]);
        let expected_mac1 = blake2s_mac16(&mac1_key, &[&init_pkt[..116]]);
        assert_eq!(&init_pkt[116..132], &expected_mac1);

        let sender_index = u32::from_le_bytes(init_pkt[4..8].try_into().unwrap());
        let ei_pub = PublicKey::from(<[u8; 32]>::try_from(&init_pkt[8..40]).unwrap());
        let enc_static = &init_pkt[40..88];
        let enc_ts = &init_pkt[88..116];

        let init_ck = blake2s_hash(&[CONSTRUCTION]);
        let init_h = blake2s_hash(&[&init_ck, IDENTIFIER]);
        let mut h = blake2s_hash(&[&init_h, server_pub.as_bytes()]);
        let mut ck = kdf1(&init_ck, ei_pub.as_bytes());
        h = blake2s_hash(&[&h, ei_pub.as_bytes()]);

        let (ck2, key1) = kdf2(&ck, server_priv.diffie_hellman(&ei_pub).as_bytes());
        ck = ck2;
        let client_static = aead_open(&key1, 0, enc_static, &h).unwrap();
        assert_eq!(client_static.as_slice(), expected_client_pub.as_bytes());
        h = blake2s_hash(&[&h, enc_static]);

        let (ck3, key2) = kdf2(&ck, server_priv.diffie_hellman(expected_client_pub).as_bytes());
        ck = ck3;
        let ts = aead_open(&key2, 0, enc_ts, &h).unwrap();
        assert_eq!(ts.len(), 12);
        h = blake2s_hash(&[&h, enc_ts]);

        // Build Type 2 response
        let er_priv = StaticSecret::random_from_rng(rand::thread_rng());
        let er_pub = PublicKey::from(&er_priv);
        ck = kdf1(&ck, er_pub.as_bytes());
        h = blake2s_hash(&[&h, er_pub.as_bytes()]);
        ck = kdf1(&ck, er_priv.diffie_hellman(&ei_pub).as_bytes());
        ck = kdf1(&ck, er_priv.diffie_hellman(expected_client_pub).as_bytes());
        let (ck4, tau, key3) = kdf3(&ck, psk);
        ck = ck4;
        h = blake2s_hash(&[&h, &tau]);
        let enc_nothing = aead_seal(&key3, 0, &[], &h).unwrap();

        let (recv_key, send_key) = kdf2(&ck, &[]);
        let responder_index = 0xCAFE_BABEu32;

        let mut resp = Vec::with_capacity(92);
        resp.push(MSG_HANDSHAKE_RESP);
        resp.extend_from_slice(&[0, 0, 0]);
        resp.extend_from_slice(&responder_index.to_le_bytes());
        resp.extend_from_slice(&sender_index.to_le_bytes());
        resp.extend_from_slice(er_pub.as_bytes());
        resp.extend_from_slice(&enc_nothing);
        let client_mac1_key = blake2s_hash(&[LABEL_MAC1, expected_client_pub.as_bytes()]);
        let rmac1 = blake2s_mac16(&client_mac1_key, &[&resp[..60]]);
        resp.extend_from_slice(&rmac1);
        resp.extend_from_slice(&[0u8; 16]);
        assert_eq!(resp.len(), 92);

        (resp, send_key, recv_key, sender_index, responder_index)
    }

    #[test]
    fn noise_ikpsk2_handshake_and_transport_roundtrip() {
        let client_priv_bytes = [0x11u8; 32];
        let server_priv_bytes = [0x22u8; 32];
        let psk = [0x33u8; 32];

        let client_priv = StaticSecret::from(client_priv_bytes);
        let client_pub = PublicKey::from(&client_priv);
        let server_priv = StaticSecret::from(server_priv_bytes);
        let server_pub = PublicKey::from(&server_priv);

        let mut tun = WireGuardTunnel::new(
            client_priv_bytes,
            *server_pub.as_bytes(),
            Some(psk),
            [1, 2, 3], // WARP reserved bytes
        );

        let init = tun.create_handshake_init().unwrap();
        assert_eq!(&init[1..4], &[1, 2, 3]);

        let (resp, srv_send_key, srv_recv_key, cli_idx, srv_idx) =
            mock_server_respond(&server_priv, &client_pub, &psk, &init);

        assert!(matches!(
            tun.handle_incoming(&resp).unwrap(),
            WgRecvAction::HandshakeComplete
        ));
        assert!(tun.has_active_session());

        // Client -> Server transport packet (minimal valid 20-byte IPv4 header)
        let mut fake_ip = vec![0u8; 25];
        fake_ip[0] = 0x45;
        fake_ip[2..4].copy_from_slice(&(25u16).to_be_bytes());
        let wire_c2s = tun.encrypt_transport(&fake_ip).unwrap();
        assert_eq!(wire_c2s[0], MSG_TRANSPORT_DATA);
        assert_eq!(&wire_c2s[1..4], &[1, 2, 3]);
        assert_eq!(u32::from_le_bytes(wire_c2s[4..8].try_into().unwrap()), srv_idx);
        let dec_c2s = aead_open(&srv_recv_key, 0, &wire_c2s[16..], &[]).unwrap();
        assert_eq!(dec_c2s.len(), 32); // padded to 16B multiple
        assert_eq!(&dec_c2s[..25], &fake_ip[..]);

        // Server -> Client transport packet (padded to 32 bytes, trimmed back to 25)
        let mut padded = vec![0u8; 32];
        padded[..25].copy_from_slice(&fake_ip);
        let ct = aead_seal(&srv_send_key, 7, &padded, &[]).unwrap();
        let mut wire_s2c = vec![MSG_TRANSPORT_DATA, 0, 0, 0];
        wire_s2c.extend_from_slice(&cli_idx.to_le_bytes());
        wire_s2c.extend_from_slice(&7u64.to_le_bytes());
        wire_s2c.extend_from_slice(&ct);

        match tun.handle_incoming(&wire_s2c).unwrap() {
            WgRecvAction::IpPacket(ip) => assert_eq!(ip, fake_ip),
            _ => panic!("expected IpPacket"),
        }

        // Replay of counter 7 MUST be rejected
        assert!(tun.handle_incoming(&wire_s2c).is_err());
    }
}
