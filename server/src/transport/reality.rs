//! 100% pure-Rust XTLS REALITY (TLS 1.3) server implementation.
//!
//! Wire-compatible with `rcore`, Xray-core (v1.8/v25/v26+), sing-box, v2rayNG,
//! Shadowrocket, and Happ:
//! 1. Parses incoming TLS 1.3 `ClientHello` (`client_random`, `legacy_session_id`,
//!    SNI, cipher suites, ALPN, and `key_share` for both `X25519MLKEM768` (`0x11ec`)
//!    and classic `X25519` (`0x001d`)).
//! 2. Authenticates the client against one or more REALITY server configs sharing
//!    the same port (e.g. `:443`):
//!    - Computes `shared = X25519(server_priv, client_x25519_pub)`
//!    - Derives `auth_key = HKDF-SHA256(salt=client_random[..20], ikm=shared, info="REALITY")`
//!    - Decrypts `legacy_session_id` with `AES-256-GCM(auth_key, client_random[20..32], aad=ClientHello_zero_sid)`
//!    - Validates timestamp drift (`max_time_diff_ms`), `shortId`, and optional `server_names`.
//! 3. On valid authentication, completes the RFC 8446 TLS 1.3 handshake using an
//!    ephemeral Ed25519 certificate whose 64-byte X.509 signature equals
//!    `HMAC-SHA512(auth_key, ed25519_pub)`, plus Ed25519 `CertificateVerify` and `Finished`.
//! 4. Returns a split `ServerRealityConn` whose read and write halves can independently
//!    switch to raw TCP direct-copy mode for XTLS-RPRX-Vision without read-ahead races,
//!    or convert into a standard `BoxStream`.
//! 5. On unauthorized traffic / active probes, transparently replays the raw `ClientHello`
//!    to the configured masquerade `dest` (e.g. `www.microsoft.com:443`).

use std::collections::VecDeque;
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use anyhow::{anyhow, bail, Context, Result};
use chacha20poly1305::ChaCha20Poly1305;
use dashmap::DashMap;
use ed25519_dalek::{Signer, SigningKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ml_kem::kem::Encapsulate;
use ml_kem::{Encoded, EncodedSizeUser, KemCore, MlKem768};
use rand::RngCore;
use sha2::{Digest, Sha256, Sha384, Sha512};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::model::RealitySettings;
use crate::net_util::{build_ed25519_x509_with_sig, BoxStream};
use crate::store::decode_key_32;

const REC_CHANGE_CIPHER_SPEC: u8 = 20;
const REC_ALERT: u8 = 21;
const REC_HANDSHAKE: u8 = 22;
const REC_APP_DATA: u8 = 23;

const HS_CLIENT_HELLO: u8 = 1;
const HS_SERVER_HELLO: u8 = 2;
const HS_ENCRYPTED_EXTENSIONS: u8 = 8;
const HS_CERTIFICATE: u8 = 11;
const HS_CERTIFICATE_VERIFY: u8 = 15;
const HS_FINISHED: u8 = 20;

const CS_AES_128_GCM_SHA256: u16 = 0x1301;
const CS_AES_256_GCM_SHA384: u16 = 0x1302;
const CS_CHACHA20_POLY1305_SHA256: u16 = 0x1303;

const GROUP_X25519: u16 = 0x001d;
const GROUP_X25519_MLKEM768: u16 = 0x11ec;
const MLKEM768_EK_LEN: usize = 1184;
const MAX_TLS_PLAINTEXT: usize = 16384;

#[derive(Clone, Copy)]
enum CipherSuite {
    Aes128GcmSha256,
    Aes256GcmSha384,
    ChaCha20Poly1305Sha256,
}

impl CipherSuite {
    fn id(self) -> u16 {
        match self {
            Self::Aes128GcmSha256 => CS_AES_128_GCM_SHA256,
            Self::Aes256GcmSha384 => CS_AES_256_GCM_SHA384,
            Self::ChaCha20Poly1305Sha256 => CS_CHACHA20_POLY1305_SHA256,
        }
    }

    fn is_sha384(self) -> bool {
        matches!(self, Self::Aes256GcmSha384)
    }

    fn hash_len(self) -> usize {
        if self.is_sha384() { 48 } else { 32 }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::Aes256GcmSha384 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }

    fn hash(self, data: &[u8]) -> Vec<u8> {
        if self.is_sha384() {
            Sha384::digest(data).to_vec()
        } else {
            Sha256::digest(data).to_vec()
        }
    }

    fn hmac(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        if self.is_sha384() {
            let mut m = <Hmac<Sha384> as Mac>::new_from_slice(key).unwrap();
            m.update(data);
            m.finalize().into_bytes().to_vec()
        } else {
            let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).unwrap();
            m.update(data);
            m.finalize().into_bytes().to_vec()
        }
    }

    fn hkdf_extract(self, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
        if self.is_sha384() {
            let (prk, _) = Hkdf::<Sha384>::extract(Some(salt), ikm);
            prk.to_vec()
        } else {
            let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
            prk.to_vec()
        }
    }

    fn hkdf_expand_label(self, secret: &[u8], label: &[u8], context: &[u8], len: usize) -> Vec<u8> {
        let full_label_len = 6 + label.len();
        let mut info = Vec::with_capacity(2 + 1 + full_label_len + 1 + context.len());
        info.extend_from_slice(&(len as u16).to_be_bytes());
        info.push(full_label_len as u8);
        info.extend_from_slice(b"tls13 ");
        info.extend_from_slice(label);
        info.push(context.len() as u8);
        info.extend_from_slice(context);

        let mut okm = vec![0u8; len];
        if self.is_sha384() {
            Hkdf::<Sha384>::from_prk(secret)
                .unwrap()
                .expand(&info, &mut okm)
                .unwrap();
        } else {
            Hkdf::<Sha256>::from_prk(secret)
                .unwrap()
                .expand(&info, &mut okm)
                .unwrap();
        }
        okm
    }

    fn derive_secret(self, secret: &[u8], label: &[u8], transcript_hash: &[u8]) -> Vec<u8> {
        self.hkdf_expand_label(secret, label, transcript_hash, self.hash_len())
    }
}

enum RecordAead {
    Aes128(Box<Aes128Gcm>),
    Aes256(Box<Aes256Gcm>),
    ChaCha(Box<ChaCha20Poly1305>),
}

struct TrafficCipher {
    aead: RecordAead,
    iv: [u8; 12],
    seq: u64,
}

impl TrafficCipher {
    fn from_secret(cs: CipherSuite, secret: &[u8]) -> Self {
        let key = cs.hkdf_expand_label(secret, b"key", &[], cs.key_len());
        let iv_vec = cs.hkdf_expand_label(secret, b"iv", &[], 12);
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&iv_vec);
        let aead = match cs {
            CipherSuite::Aes128GcmSha256 => {
                RecordAead::Aes128(Box::new(Aes128Gcm::new_from_slice(&key).unwrap()))
            }
            CipherSuite::Aes256GcmSha384 => {
                RecordAead::Aes256(Box::new(Aes256Gcm::new_from_slice(&key).unwrap()))
            }
            CipherSuite::ChaCha20Poly1305Sha256 => {
                RecordAead::ChaCha(Box::new(ChaCha20Poly1305::new_from_slice(&key).unwrap()))
            }
        };
        Self { aead, iv, seq: 0 }
    }

    fn next_nonce(&mut self) -> [u8; 12] {
        let mut nonce = self.iv;
        let seq_be = self.seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq_be[i];
        }
        self.seq += 1;
        nonce
    }

    fn seal_record(&mut self, inner_type: u8, plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut inner = Vec::with_capacity(plaintext.len() + 1);
        inner.extend_from_slice(plaintext);
        inner.push(inner_type);

        let ct_len = inner.len() + 16;
        let aad = [
            REC_APP_DATA,
            0x03,
            0x03,
            (ct_len >> 8) as u8,
            (ct_len & 0xff) as u8,
        ];
        let nonce = self.next_nonce();
        let payload = Payload {
            msg: &inner,
            aad: &aad,
        };
        let ct = match &self.aead {
            RecordAead::Aes128(c) => c.encrypt((&nonce).into(), payload),
            RecordAead::Aes256(c) => c.encrypt((&nonce).into(), payload),
            RecordAead::ChaCha(c) => c.encrypt((&nonce).into(), payload),
        }
        .map_err(|_| anyhow!("TLS 1.3 record encrypt failed"))?;

        let mut rec = Vec::with_capacity(5 + ct.len());
        rec.extend_from_slice(&aad);
        rec.extend_from_slice(&ct);
        Ok(rec)
    }

    fn open_record(&mut self, header: &[u8; 5], ct: &[u8]) -> Result<(u8, Vec<u8>)> {
        let nonce = self.next_nonce();
        let payload = Payload {
            msg: ct,
            aad: header,
        };
        let mut pt = match &self.aead {
            RecordAead::Aes128(c) => c.decrypt((&nonce).into(), payload),
            RecordAead::Aes256(c) => c.decrypt((&nonce).into(), payload),
            RecordAead::ChaCha(c) => c.decrypt((&nonce).into(), payload),
        }
        .map_err(|_| anyhow!("TLS 1.3 record decrypt failed"))?;

        while pt.last() == Some(&0) {
            pt.pop();
        }
        let inner_type = pt
            .pop()
            .ok_or_else(|| anyhow!("empty TLS 1.3 inner plaintext"))?;
        Ok((inner_type, pt))
    }
}

/// Parsed fields from an incoming TLS 1.3 ClientHello message (without the 5-byte TLS record header).
pub struct ParsedClientHello {
    pub raw_hs: Vec<u8>,
    pub client_random: [u8; 32],
    pub session_id: Vec<u8>,
    pub session_id_offset: usize,
    pub sni: Option<String>,
    pub cipher_suites: Vec<u16>,
    pub supports_tls13: bool,
    pub alpn: Vec<String>,
    pub x25519_pub: Option<[u8; 32]>,
    pub mlkem_ek_and_x25519: Option<(Vec<u8>, [u8; 32])>,
}

pub fn parse_client_hello(hs: &[u8]) -> Result<ParsedClientHello> {
    if hs.len() < 4 + 2 + 32 + 1 || hs[0] != HS_CLIENT_HELLO {
        bail!("not a valid TLS ClientHello");
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    if hs.len() < 4 + hs_len {
        bail!("truncated ClientHello handshake");
    }
    let raw_hs = hs[..4 + hs_len].to_vec();

    let mut p = 4 + 2; // skip hs header + legacy_version
    let mut client_random = [0u8; 32];
    client_random.copy_from_slice(&raw_hs[p..p + 32]);
    p += 32;

    let sid_len = raw_hs[p] as usize;
    p += 1;
    let session_id_offset = p;
    if p + sid_len + 2 > raw_hs.len() {
        bail!("truncated ClientHello session_id");
    }
    let session_id = raw_hs[p..p + sid_len].to_vec();
    p += sid_len;

    let cs_len = u16::from_be_bytes([raw_hs[p], raw_hs[p + 1]]) as usize;
    p += 2;
    if p + cs_len + 1 > raw_hs.len() {
        bail!("truncated ClientHello cipher_suites");
    }
    let mut cipher_suites = Vec::new();
    let mut ci = 0;
    while ci + 2 <= cs_len {
        cipher_suites.push(u16::from_be_bytes([raw_hs[p + ci], raw_hs[p + ci + 1]]));
        ci += 2;
    }
    p += cs_len;

    let comp_len = raw_hs[p] as usize;
    p += 1 + comp_len;
    if p + 2 > raw_hs.len() {
        bail!("ClientHello missing extensions");
    }
    let ext_total = u16::from_be_bytes([raw_hs[p], raw_hs[p + 1]]) as usize;
    p += 2;
    let ext_end = (p + ext_total).min(raw_hs.len());

    let mut sni = None;
    let mut supports_tls13 = false;
    let mut alpn = Vec::new();
    let mut x25519_pub = None;
    let mut mlkem_ek_and_x25519 = None;

    while p + 4 <= ext_end {
        let etype = u16::from_be_bytes([raw_hs[p], raw_hs[p + 1]]);
        let elen = u16::from_be_bytes([raw_hs[p + 2], raw_hs[p + 3]]) as usize;
        p += 4;
        if p + elen > ext_end {
            break;
        }
        let edata = &raw_hs[p..p + elen];
        match etype {
            // SNI
            0x0000 if elen >= 5 => {
                if edata[2] == 0x00 {
                    let nlen = u16::from_be_bytes([edata[3], edata[4]]) as usize;
                    if 5 + nlen <= edata.len() {
                        sni = std::str::from_utf8(&edata[5..5 + nlen])
                            .ok()
                            .map(|s| s.to_string());
                    }
                }
            }
            // ALPN
            0x0010 if elen >= 2 => {
                let list_len = u16::from_be_bytes([edata[0], edata[1]]) as usize;
                let mut ai = 2;
                let aend = (2 + list_len).min(edata.len());
                while ai < aend {
                    let plen = edata[ai] as usize;
                    ai += 1;
                    if ai + plen <= aend {
                        if let Ok(proto) = std::str::from_utf8(&edata[ai..ai + plen]) {
                            alpn.push(proto.to_string());
                        }
                    }
                    ai += plen;
                }
            }
            // supported_versions
            0x002b if elen >= 3 => {
                let vlen = edata[0] as usize;
                let mut vi = 1;
                while vi + 2 <= (1 + vlen).min(edata.len()) {
                    if edata[vi] == 0x03 && edata[vi + 1] == 0x04 {
                        supports_tls13 = true;
                        break;
                    }
                    vi += 2;
                }
            }
            // key_share
            0x0033 if elen >= 2 => {
                let ks_len = u16::from_be_bytes([edata[0], edata[1]]) as usize;
                let mut ki = 2;
                let kend = (2 + ks_len).min(edata.len());
                while ki + 4 <= kend {
                    let group = u16::from_be_bytes([edata[ki], edata[ki + 1]]);
                    let klen = u16::from_be_bytes([edata[ki + 2], edata[ki + 3]]) as usize;
                    ki += 4;
                    if ki + klen > kend {
                        break;
                    }
                    let kdata = &edata[ki..ki + klen];
                    if group == GROUP_X25519 && klen == 32 {
                        let mut k = [0u8; 32];
                        k.copy_from_slice(kdata);
                        x25519_pub = Some(k);
                    } else if group == GROUP_X25519_MLKEM768 && klen == MLKEM768_EK_LEN + 32 {
                        let ek = kdata[..MLKEM768_EK_LEN].to_vec();
                        let mut xk = [0u8; 32];
                        xk.copy_from_slice(&kdata[MLKEM768_EK_LEN..MLKEM768_EK_LEN + 32]);
                        mlkem_ek_and_x25519 = Some((ek, xk));
                        if x25519_pub.is_none() {
                            x25519_pub = Some(xk);
                        }
                    }
                    ki += klen;
                }
            }
            _ => {}
        }
        p += elen;
    }

    Ok(ParsedClientHello {
        raw_hs,
        client_random,
        session_id,
        session_id_offset,
        sni,
        cipher_suites,
        supports_tls13,
        alpn,
        x25519_pub,
        mlkem_ek_and_x25519,
    })
}

/// Verified REALITY client authentication result.
pub struct RealityAuthMatch {
    pub auth_key: [u8; 32],
    pub client_x25519_pub: [u8; 32],
}

fn check_and_record_reality_sid(sid: &[u8]) -> bool {
    if sid.len() != 32 {
        return false;
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(sid);
    static CACHE: OnceLock<DashMap<[u8; 32], Instant>> = OnceLock::new();
    let map = CACHE.get_or_init(DashMap::new);
    let now = Instant::now();
    if map.len() > 4096 {
        map.retain(|_, ts| now.duration_since(*ts) < Duration::from_secs(600));
    }
    if let Some(prev) = map.get(&key) {
        if now.duration_since(*prev) < Duration::from_secs(600) {
            return false;
        }
    }
    map.insert(key, now);
    true
}

/// Attempt to authenticate a parsed ClientHello against a REALITY inbound config.
/// Returns `Some(RealityAuthMatch)` if `SessionId` decrypts and passes `shortId`,
/// replay protection, optional timestamp check, and `server_names` checks; `None` if
/// it is a probe or belongs to another config.
pub fn try_authenticate_reality(
    ch: &ParsedClientHello,
    cfg: &RealitySettings,
    global_max_clock_skew_secs: u64,
) -> Option<RealityAuthMatch> {
    if !ch.supports_tls13 || ch.session_id.len() != 32 {
        return None;
    }
    // Check SNI against allowed server_names (if non-empty)
    if !cfg.server_names.is_empty() {
        let sni = ch.sni.as_deref().unwrap_or("");
        if !cfg
            .server_names
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(sni))
        {
            return None;
        }
    }

    let priv_bytes = decode_key_32(&cfg.private_key).ok()?;
    let server_priv = StaticSecret::from(priv_bytes);

    // Build AAD = ClientHello with zeroed 32-byte legacy_session_id
    let mut aad = ch.raw_hs.clone();
    for b in &mut aad[ch.session_id_offset..ch.session_id_offset + 32] {
        *b = 0;
    }

    // Try classic X25519 key_share first, then the X25519 half of X25519MLKEM768
    let mut candidates = Vec::with_capacity(2);
    if let Some(k) = ch.x25519_pub {
        candidates.push(k);
    }
    if let Some((_, k)) = &ch.mlkem_ek_and_x25519 {
        if !candidates.contains(k) {
            candidates.push(*k);
        }
    }

    for client_pub in candidates {
        let shared = server_priv.diffie_hellman(&PublicKey::from(client_pub));
        let hk = Hkdf::<Sha256>::new(Some(&ch.client_random[..20]), shared.as_bytes());
        let mut auth_key = [0u8; 32];
        if hk.expand(b"REALITY", &mut auth_key).is_err() {
            continue;
        }
        let aead = Aes256Gcm::new_from_slice(&auth_key).ok()?;
        let pt = match aead.decrypt(
            (&ch.client_random[20..32]).into(),
            Payload {
                msg: &ch.session_id,
                aad: &aad,
            },
        ) {
            Ok(p) if p.len() == 16 => p,
            _ => continue,
        };

        // Plaintext format: [ver(3), 0, unix_ts_u32_be(4), short_id(8)]
        let client_ts = u32::from_be_bytes([pt[4], pt[5], pt[6], pt[7]]) as i64;
        // Enforce timestamp skew only when global_max_clock_skew_secs > 0 (3x-ui default is 0 =
        // accept drifted client clocks while preventing replays via the SessionId replay cache).
        if global_max_clock_skew_secs > 0 {
            let max_diff_s = if cfg.max_time_diff_ms > 0 {
                (cfg.max_time_diff_ms / 1000).max(30) as i64
            } else {
                global_max_clock_skew_secs.max(30) as i64
            };
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let diff = (now - client_ts).abs();
            if diff > max_diff_s {
                eprintln!(
                    "[reality] auth rejected (clock skew {diff}s > max {max_diff_s}s; falling back to cover site)"
                );
                continue;
            }
        }

        // Validate shortId (if short_ids is empty or contains "", allow zero shortId)
        let client_sid = &pt[8..16];
        let sid_ok = if cfg.short_ids.is_empty() {
            client_sid == [0u8; 8]
        } else {
            cfg.short_ids.iter().any(|hex_sid| {
                let clean = hex_sid.trim();
                let mut expected = [0u8; 8];
                if clean.is_empty() {
                    return client_sid == expected;
                }
                if let Ok(dec) = hex::decode(clean) {
                    if dec.len() <= 8 {
                        expected[..dec.len()].copy_from_slice(&dec);
                        return client_sid == expected;
                    }
                }
                false
            })
        };

        if sid_ok {
            if !check_and_record_reality_sid(&ch.session_id) {
                eprintln!("[reality] auth rejected (replayed SessionId; falling back to cover site)");
                continue;
            }
            return Some(RealityAuthMatch {
                auth_key,
                client_x25519_pub: client_pub,
            });
        } else {
            eprintln!(
                "[reality] auth rejected (shortId {} not in configured {:?}; falling back to cover site)",
                hex::encode(client_sid),
                cfg.short_ids
            );
        }
    }

    None
}

async fn read_tls_record_opt<R: tokio::io::AsyncRead + Unpin>(
    r: &mut R,
) -> Result<Option<([u8; 5], Vec<u8>)>> {
    let mut hdr = [0u8; 5];
    let mut got = 0usize;
    while got < 5 {
        let n = r.read(&mut hdr[got..]).await?;
        if n == 0 {
            if got == 0 {
                return Ok(None);
            }
            bail!("EOF inside TLS record header");
        }
        got += n;
    }
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if len > 18432 {
        bail!("TLS record too large ({len} bytes)");
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).await?;
    Ok(Some((hdr, body)))
}

/// Split REALITY server connection with atomic per-direction direct-copy mode
/// switching for XTLS-RPRX-Vision.
pub struct ServerRealityConn {
    pub reader: ServerRealityReader,
    pub writer: ServerRealityWriter,
}

pub struct ServerRealityReader {
    net_r: ReadHalf<BoxStream>,
    cipher: TrafficCipher,
    plaintext_buf: VecDeque<u8>,
    direct_mode: bool,
}

pub struct ServerRealityWriter {
    net_w: WriteHalf<BoxStream>,
    cipher: TrafficCipher,
    direct_mode: bool,
}

impl ServerRealityReader {
    pub fn enable_direct_mode(&mut self) {
        self.direct_mode = true;
    }

    pub async fn read(&mut self, dst: &mut [u8]) -> Result<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        if !self.plaintext_buf.is_empty() {
            let (front, _) = self.plaintext_buf.as_slices();
            if front.is_empty() {
                self.plaintext_buf.make_contiguous();
            }
            let (front, _) = self.plaintext_buf.as_slices();
            let n = front.len().min(dst.len());
            dst[..n].copy_from_slice(&front[..n]);
            self.plaintext_buf.drain(..n);
            return Ok(n);
        }
        if self.direct_mode {
            return Ok(self.net_r.read(dst).await?);
        }
        loop {
            let Some((hdr, body)) = read_tls_record_opt(&mut self.net_r).await? else {
                return Ok(0);
            };
            match hdr[0] {
                REC_CHANGE_CIPHER_SPEC => continue,
                REC_ALERT => return Ok(0),
                REC_APP_DATA => {
                    let (inner_type, pt) = self
                        .cipher
                        .open_record(&hdr, &body)
                        .context("REALITY server record decrypt failed")?;
                    match inner_type {
                        REC_APP_DATA if !pt.is_empty() => {
                            let n = pt.len().min(dst.len());
                            dst[..n].copy_from_slice(&pt[..n]);
                            if n < pt.len() {
                                self.plaintext_buf.extend(&pt[n..]);
                            }
                            return Ok(n);
                        }
                        REC_ALERT => return Ok(0),
                        _ => {}
                    }
                }
                _ => return Ok(0),
            }
        }
    }

    pub async fn read_exact(&mut self, dst: &mut [u8]) -> Result<()> {
        let mut off = 0usize;
        while off < dst.len() {
            let n = self.read(&mut dst[off..]).await?;
            if n == 0 {
                bail!("unexpected EOF reading REALITY stream ({off}/{} bytes)", dst.len());
            }
            off += n;
        }
        Ok(())
    }
}

impl ServerRealityWriter {
    pub fn enable_direct_mode(&mut self) {
        self.direct_mode = true;
    }

    pub async fn write_all(&mut self, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        if self.direct_mode {
            self.net_w.write_all(data).await?;
            return Ok(());
        }
        for chunk in data.chunks(MAX_TLS_PLAINTEXT) {
            let rec = self.cipher.seal_record(REC_APP_DATA, chunk)?;
            self.net_w.write_all(&rec).await?;
        }
        Ok(())
    }

    pub async fn flush(&mut self) -> Result<()> {
        self.net_w.flush().await?;
        Ok(())
    }

    pub async fn shutdown(&mut self) -> Result<()> {
        if !self.direct_mode {
            if let Ok(rec) = self.cipher.seal_record(REC_ALERT, &[1, 0]) {
                let _ = self.net_w.write_all(&rec).await;
            }
        }
        self.net_w.shutdown().await?;
        Ok(())
    }
}

impl ServerRealityConn {
    /// Convert into a plain `BoxStream` for non-Vision protocols (plain VLESS, WS, gRPC, etc.).
    pub fn into_box_stream(self) -> BoxStream {
        let (app, inner) = tokio::io::duplex(32 * 1024);
        let (mut app_r, mut app_w) = tokio::io::split(inner);
        let mut r = self.reader;
        let mut w = self.writer;

        tokio::spawn(async move {
            let mut buf = vec![0u8; 16 * 1024];
            loop {
                match r.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if app_w.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = app_w.shutdown().await;
        });

        tokio::spawn(async move {
            let mut buf = vec![0u8; 16 * 1024];
            loop {
                match app_r.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if w.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = w.shutdown().await;
        });

        Box::new(app)
    }
}

fn wrap_hs(msg_type: u8, body: &[u8]) -> Vec<u8> {
    let len = body.len();
    let mut out = Vec::with_capacity(4 + len);
    out.push(msg_type);
    out.push(((len >> 16) & 0xff) as u8);
    out.push(((len >> 8) & 0xff) as u8);
    out.push((len & 0xff) as u8);
    out.extend_from_slice(body);
    out
}

/// Complete the REALITY TLS 1.3 server handshake after `ClientHello` has been
/// authenticated via `try_authenticate_reality`.
pub async fn accept_reality(
    mut stream: BoxStream,
    ch: &ParsedClientHello,
    auth: &RealityAuthMatch,
    alpn_override: Option<&str>,
) -> Result<ServerRealityConn> {
    // Select TLS 1.3 cipher suite
    let cs = if ch.cipher_suites.contains(&CS_AES_128_GCM_SHA256) {
        CipherSuite::Aes128GcmSha256
    } else if ch.cipher_suites.contains(&CS_AES_256_GCM_SHA384) {
        CipherSuite::Aes256GcmSha384
    } else if ch.cipher_suites.contains(&CS_CHACHA20_POLY1305_SHA256) {
        CipherSuite::ChaCha20Poly1305Sha256
    } else {
        CipherSuite::Aes128GcmSha256
    };

    // Perform ephemeral key exchange (prefer X25519MLKEM768 if client offered it)
    let (server_ks_group, server_ks_payload, handshake_ikm) = {
        let mut rng = rand::thread_rng();
        let eph_priv = StaticSecret::random_from_rng(&mut rng);
        let eph_pub = PublicKey::from(&eph_priv);

        if let Some((ref ek_bytes, client_x25519)) = ch.mlkem_ek_and_x25519 {
            type MlKemEk = <MlKem768 as KemCore>::EncapsulationKey;
            let ek_arr = Encoded::<MlKemEk>::try_from(ek_bytes.as_slice())
                .map_err(|_| anyhow!("invalid ML-KEM-768 encapsulation key"))?;
            let ek = MlKemEk::from_bytes(&ek_arr);
            let (ct, mlkem_ss) = ek
                .encapsulate(&mut rng)
                .map_err(|_| anyhow!("ML-KEM-768 encapsulation failed"))?;
            let x25519_ss = eph_priv.diffie_hellman(&PublicKey::from(client_x25519));

            let mut ks = Vec::with_capacity(ct.as_slice().len() + 32);
            ks.extend_from_slice(ct.as_slice());
            ks.extend_from_slice(eph_pub.as_bytes());

            let mut ikm = Vec::with_capacity(64);
            ikm.extend_from_slice(mlkem_ss.as_slice());
            ikm.extend_from_slice(x25519_ss.as_bytes());

            (GROUP_X25519_MLKEM768, ks, ikm)
        } else {
            let x25519_ss = eph_priv.diffie_hellman(&PublicKey::from(auth.client_x25519_pub));
            (
                GROUP_X25519,
                eph_pub.as_bytes().to_vec(),
                x25519_ss.as_bytes().to_vec(),
            )
        }
    };

    // Build ServerHello
    let mut server_random = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut server_random);

    let mut sh_exts = Vec::with_capacity(64 + server_ks_payload.len());
    // supported_versions (0x002b): 0x0304
    sh_exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
    // key_share (0x0033)
    sh_exts.extend_from_slice(&0x0033u16.to_be_bytes());
    sh_exts.extend_from_slice(&((4 + server_ks_payload.len()) as u16).to_be_bytes());
    sh_exts.extend_from_slice(&server_ks_group.to_be_bytes());
    sh_exts.extend_from_slice(&(server_ks_payload.len() as u16).to_be_bytes());
    sh_exts.extend_from_slice(&server_ks_payload);

    let mut sh_body = Vec::with_capacity(128 + sh_exts.len());
    sh_body.extend_from_slice(&[0x03, 0x03]); // legacy_version
    sh_body.extend_from_slice(&server_random);
    sh_body.push(ch.session_id.len() as u8);
    sh_body.extend_from_slice(&ch.session_id); // echo legacy_session_id
    sh_body.extend_from_slice(&cs.id().to_be_bytes());
    sh_body.push(0x00); // compression
    sh_body.extend_from_slice(&(sh_exts.len() as u16).to_be_bytes());
    sh_body.extend_from_slice(&sh_exts);

    let sh_msg = wrap_hs(HS_SERVER_HELLO, &sh_body);

    // Transcript: ClientHello || ServerHello
    let mut transcript = Vec::with_capacity(ch.raw_hs.len() + sh_msg.len() + 2048);
    transcript.extend_from_slice(&ch.raw_hs);
    transcript.extend_from_slice(&sh_msg);

    // RFC 8446 Key Schedule: handshake secrets
    let zero_hash = vec![0u8; cs.hash_len()];
    let empty_hash = cs.hash(&[]);
    let early_secret = cs.hkdf_extract(&zero_hash, &zero_hash);
    let derived_hs = cs.derive_secret(&early_secret, b"derived", &empty_hash);
    let handshake_secret = cs.hkdf_extract(&derived_hs, &handshake_ikm);

    let ch_sh_hash = cs.hash(&transcript);
    let c_hs_secret = cs.derive_secret(&handshake_secret, b"c hs traffic", &ch_sh_hash);
    let s_hs_secret = cs.derive_secret(&handshake_secret, b"s hs traffic", &ch_sh_hash);

    let mut client_hs_cipher = TrafficCipher::from_secret(cs, &c_hs_secret);
    let mut server_hs_cipher = TrafficCipher::from_secret(cs, &s_hs_secret);

    // 1. EncryptedExtensions (with optional ALPN if negotiated)
    let mut ee_exts = Vec::new();
    let chosen_alpn = alpn_override.or_else(|| {
        if ch.alpn.iter().any(|p| p == "h2") {
            Some("h2")
        } else if ch.alpn.iter().any(|p| p == "http/1.1") {
            Some("http/1.1")
        } else {
            None
        }
    });
    if let Some(proto) = chosen_alpn {
        if ch.alpn.iter().any(|p| p == proto) {
            let mut alpn_body = Vec::with_capacity(3 + proto.len());
            alpn_body.extend_from_slice(&((1 + proto.len()) as u16).to_be_bytes());
            alpn_body.push(proto.len() as u8);
            alpn_body.extend_from_slice(proto.as_bytes());
            ee_exts.extend_from_slice(&0x0010u16.to_be_bytes());
            ee_exts.extend_from_slice(&(alpn_body.len() as u16).to_be_bytes());
            ee_exts.extend_from_slice(&alpn_body);
        }
    }
    let mut ee_body = Vec::with_capacity(2 + ee_exts.len());
    ee_body.extend_from_slice(&(ee_exts.len() as u16).to_be_bytes());
    ee_body.extend_from_slice(&ee_exts);
    let ee_msg = wrap_hs(HS_ENCRYPTED_EXTENSIONS, &ee_body);
    transcript.extend_from_slice(&ee_msg);

    // 2. REALITY Certificate: ephemeral Ed25519 key with HMAC-SHA512(auth_key, ed25519_pub) as X.509 sig
    let mut ed_seed = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut ed_seed);
    let ed_sk = SigningKey::from_bytes(&ed_seed);
    let ed_pub = *ed_sk.verifying_key().as_bytes();

    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(&auth.auth_key).unwrap();
    mac.update(&ed_pub);
    let mut cert_sig = [0u8; 64];
    cert_sig.copy_from_slice(&mac.finalize().into_bytes());

    let sni_cn = ch.sni.as_deref().unwrap_or("localhost");
    let cert_der = build_ed25519_x509_with_sig(sni_cn, &ed_pub, Some(cert_sig), None);

    // TLS 1.3 Certificate message: ctx_len(1)=0 | list_len(3) | cert_len(3) | cert_der | ext_len(2)=0
    let entry_len = 3 + cert_der.len() + 2;
    let mut cert_body = Vec::with_capacity(4 + entry_len);
    cert_body.push(0x00); // request context empty
    cert_body.push(((entry_len >> 16) & 0xff) as u8);
    cert_body.push(((entry_len >> 8) & 0xff) as u8);
    cert_body.push((entry_len & 0xff) as u8);
    cert_body.push(((cert_der.len() >> 16) & 0xff) as u8);
    cert_body.push(((cert_der.len() >> 8) & 0xff) as u8);
    cert_body.push((cert_der.len() & 0xff) as u8);
    cert_body.extend_from_slice(&cert_der);
    cert_body.extend_from_slice(&[0x00, 0x00]); // cert extensions empty
    let cert_msg = wrap_hs(HS_CERTIFICATE, &cert_body);
    transcript.extend_from_slice(&cert_msg);

    // 3. CertificateVerify (Ed25519 = 0x0807)
    let th_cert = cs.hash(&transcript);
    let mut signed_content = Vec::with_capacity(64 + 34 + th_cert.len());
    signed_content.extend_from_slice(&[0x20u8; 64]);
    signed_content.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
    signed_content.extend_from_slice(&th_cert);
    let cv_sig = ed_sk.sign(&signed_content).to_bytes();

    let mut cv_body = Vec::with_capacity(4 + 64);
    cv_body.extend_from_slice(&[0x08, 0x07]); // ed25519
    cv_body.extend_from_slice(&64u16.to_be_bytes());
    cv_body.extend_from_slice(&cv_sig);
    let cv_msg = wrap_hs(HS_CERTIFICATE_VERIFY, &cv_body);
    transcript.extend_from_slice(&cv_msg);

    // 4. Server Finished
    let th_cv = cs.hash(&transcript);
    let s_fin_key = cs.hkdf_expand_label(&s_hs_secret, b"finished", &[], cs.hash_len());
    let s_verify = cs.hmac(&s_fin_key, &th_cv);
    let s_fin_msg = wrap_hs(HS_FINISHED, &s_verify);
    transcript.extend_from_slice(&s_fin_msg);

    // Derive Application Traffic Secrets from transcript through Server Finished
    let sf_hash = cs.hash(&transcript);
    let derived_master = cs.derive_secret(&handshake_secret, b"derived", &empty_hash);
    let master_secret = cs.hkdf_extract(&derived_master, &zero_hash);
    let c_app_secret = cs.derive_secret(&master_secret, b"c ap traffic", &sf_hash);
    let s_app_secret = cs.derive_secret(&master_secret, b"s ap traffic", &sf_hash);

    // Send Server flight: ServerHello + ChangeCipherSpec + encrypted(EE || Cert || CV || Finished)
    let mut flight = Vec::with_capacity(sh_msg.len() + 2048);
    // ServerHello record
    flight.extend_from_slice(&[REC_HANDSHAKE, 0x03, 0x03]);
    flight.extend_from_slice(&(sh_msg.len() as u16).to_be_bytes());
    flight.extend_from_slice(&sh_msg);
    // Middlebox compat ChangeCipherSpec
    flight.extend_from_slice(&[REC_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x01]);
    // Encrypted handshake messages
    let mut enc_hs_pt = Vec::with_capacity(ee_msg.len() + cert_msg.len() + cv_msg.len() + s_fin_msg.len());
    enc_hs_pt.extend_from_slice(&ee_msg);
    enc_hs_pt.extend_from_slice(&cert_msg);
    enc_hs_pt.extend_from_slice(&cv_msg);
    enc_hs_pt.extend_from_slice(&s_fin_msg);
    let enc_hs_rec = server_hs_cipher.seal_record(REC_HANDSHAKE, &enc_hs_pt)?;
    flight.extend_from_slice(&enc_hs_rec);

    stream.write_all(&flight).await?;
    stream.flush().await?;

    // Read Client Finished (ignoring optional middlebox compat CCS)
    let c_fin_key = cs.hkdf_expand_label(&c_hs_secret, b"finished", &[], cs.hash_len());
    let expected_c_verify = cs.hmac(&c_fin_key, &sf_hash);

    let mut hs_buf = Vec::new();
    let mut client_finished_ok = false;
    while !client_finished_ok {
        let Some((hdr, body)) = read_tls_record_opt(&mut stream).await? else {
            bail!("client closed before sending TLS 1.3 Finished");
        };
        match hdr[0] {
            REC_CHANGE_CIPHER_SPEC => continue,
            REC_ALERT => bail!("client sent TLS alert during REALITY handshake"),
            REC_APP_DATA => {
                let (inner_type, pt) = client_hs_cipher.open_record(&hdr, &body)?;
                if inner_type != REC_HANDSHAKE {
                    bail!("expected client handshake Finished, got inner type {inner_type}");
                }
                hs_buf.extend_from_slice(&pt);
                if hs_buf.len() >= 4 {
                    let mtype = hs_buf[0];
                    let mlen = ((hs_buf[1] as usize) << 16)
                        | ((hs_buf[2] as usize) << 8)
                        | (hs_buf[3] as usize);
                    if hs_buf.len() >= 4 + mlen {
                        if mtype != HS_FINISHED || &hs_buf[4..4 + mlen] != expected_c_verify.as_slice() {
                            bail!("client TLS 1.3 Finished MAC mismatch");
                        }
                        client_finished_ok = true;
                    }
                }
            }
            other => bail!("unexpected record type {other} waiting for client Finished"),
        }
    }

    let (net_r, net_w) = tokio::io::split(stream);
    Ok(ServerRealityConn {
        reader: ServerRealityReader {
            net_r,
            cipher: TrafficCipher::from_secret(cs, &c_app_secret),
            plaintext_buf: VecDeque::new(),
            direct_mode: false,
        },
        writer: ServerRealityWriter {
            net_w,
            cipher: TrafficCipher::from_secret(cs, &s_app_secret),
            direct_mode: false,
        },
    })
}

/// Transparently splice an unauthorized / active-probe TCP connection to the REALITY
/// masquerade `dest` (e.g., `www.microsoft.com:443`), replaying the already-read bytes.
pub async fn fallback_splice_to_dest(mut client: BoxStream, dest: &str) {
    let target = if dest.contains(':') {
        dest.to_string()
    } else {
        format!("{dest}:443")
    };
    let Ok(Ok(mut remote)) =
        tokio::time::timeout(std::time::Duration::from_secs(8), TcpStream::connect(&target)).await
    else {
        return;
    };
    let _ = remote.set_nodelay(true);
    let _ = tokio::io::copy_bidirectional(&mut client, &mut remote).await;
}
