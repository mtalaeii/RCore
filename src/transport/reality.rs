//! 100% pure-Rust XTLS REALITY (TLS 1.3) client implementation.
//!
//! Matches `XTLS/REALITY` and `sing-box` wire format:
//! 1. Generates ephemeral X25519 keypair, computes `shared = X25519(client_priv, server_pbk)`,
//!    derives `auth_key = HKDF-SHA256(salt=client_random[..20], ikm=shared, info="REALITY")`.
//! 2. Encrypts `[ver(3), 0, ts_u32_be, short_id(8)]` with AES-256-GCM using
//!    `key=auth_key`, `nonce=client_random[20..32]`, `aad=ClientHello(with zero SessionId)`
//!    and embeds the 32-byte `ciphertext||tag` into `ClientHello.legacy_session_id`.
//! 3. Completes RFC 8446 TLS 1.3 key schedule (AES-128-GCM-SHA256, AES-256-GCM-SHA384,
//!    or ChaCha20-Poly1305-SHA256).
//! 4. Authenticates the REALITY server by verifying `HMAC-SHA512(auth_key, cert_ed25519_pub)`
//!    equals the certificate's 64-byte signature, plus Ed25519 `CertificateVerify` and
//!    `Finished` MAC verification.
//! 5. Exposes an encrypted RFC 8446 TLS 1.3 record stream as a plain `BoxStream`.

use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use chacha20poly1305::ChaCha20Poly1305;
use ed25519_dalek::{Signature as EdSignature, Verifier, VerifyingKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ml_kem::kem::Decapsulate;
use ml_kem::{Ciphertext, EncodedSizeUser, KemCore, MlKem768};
use rand::RngCore;
use sha2::{Digest, Sha256, Sha384, Sha512};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::common::{BoxStream, ManagedStream};
use crate::log_trace;

fn describe_tls_alert(body: &[u8]) -> String {
    if body.len() < 2 {
        return format!("raw={body:?}");
    }
    let level = match body[0] {
        1 => "warning",
        2 => "fatal",
        n => return format!("level={n}, desc={}", body[1]),
    };
    let desc = match body[1] {
        0 => "close_notify",
        10 => "unexpected_message",
        20 => "bad_record_mac",
        40 => "handshake_failure",
        42 => "bad_certificate",
        46 => "certificate_unknown",
        47 => "illegal_parameter",
        48 => "unknown_ca",
        50 => "decode_error",
        51 => "decrypt_error",
        70 => "protocol_version",
        71 => "insufficient_security",
        80 => "internal_error",
        109 => "missing_extension",
        112 => "unrecognized_name (SNI rejected)",
        n => return format!("{level}, code={n}"),
    };
    format!("{level}/{desc} (code={})", body[1])
}

const REC_CHANGE_CIPHER_SPEC: u8 = 20;
const REC_ALERT: u8 = 21;
const REC_HANDSHAKE: u8 = 22;
const REC_APP_DATA: u8 = 23;

const HS_CLIENT_HELLO: u8 = 1;
const HS_SERVER_HELLO: u8 = 2;
const HS_NEW_SESSION_TICKET: u8 = 4;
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
const MLKEM768_CT_LEN: usize = 1088;

const MAX_TLS_PLAINTEXT: usize = 16384;

#[derive(Debug, Clone)]
pub struct RealityConfig {
    pub sni: String,
    pub public_key: [u8; 32],
    pub short_id: [u8; 8],
    pub alpn: Vec<String>,
}

impl RealityConfig {
    pub fn parse(sni: &str, pbk_b64: &str, sid_hex: &str, alpn: Vec<String>) -> Result<Self> {
        use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
        let pbk_clean = pbk_b64.trim();
        let mut pbk_bytes = None;
        for eng in [&URL_SAFE_NO_PAD, &URL_SAFE, &STANDARD_NO_PAD, &STANDARD] {
            if let Ok(v) = eng.decode(pbk_clean) {
                pbk_bytes = Some(v);
                break;
            }
        }
        let pbk_bytes = pbk_bytes.ok_or_else(|| anyhow!("invalid REALITY public key base64"))?;
        if pbk_bytes.len() != 32 {
            bail!("REALITY public key must be 32 bytes, got {}", pbk_bytes.len());
        }
        let mut public_key = [0u8; 32];
        public_key.copy_from_slice(&pbk_bytes);

        let sid_clean = sid_hex.trim();
        let mut short_id = [0u8; 8];
        if !sid_clean.is_empty() {
            let decoded = hex::decode(sid_clean).context("invalid REALITY shortId hex")?;
            if decoded.len() > 8 {
                bail!("REALITY shortId exceeds 8 bytes");
            }
            short_id[..decoded.len()].copy_from_slice(&decoded);
        }

        Ok(Self {
            sni: sni.to_string(),
            public_key,
            short_id,
            alpn,
        })
    }
}

#[derive(Clone, Copy)]
enum CipherSuite {
    Aes128GcmSha256,
    Aes256GcmSha384,
    ChaCha20Poly1305Sha256,
}

impl CipherSuite {
    fn from_u16(id: u16) -> Result<Self> {
        match id {
            CS_AES_128_GCM_SHA256 => Ok(Self::Aes128GcmSha256),
            CS_AES_256_GCM_SHA384 => Ok(Self::Aes256GcmSha384),
            CS_CHACHA20_POLY1305_SHA256 => Ok(Self::ChaCha20Poly1305Sha256),
            other => bail!("unsupported TLS 1.3 cipher suite {other:#06x}"),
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

    /// Encrypt inner plaintext + content_type into a full TLS 1.3 record (`17 03 03 len ct`).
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
        let payload = Payload { msg: &inner, aad: &aad };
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

    /// Decrypt an encrypted TLS 1.3 record body (`ct`, with 5-byte `header` as AAD).
    /// Returns `(inner_content_type, plaintext)`.
    fn open_record(&mut self, header: &[u8; 5], ct: &[u8]) -> Result<(u8, Vec<u8>)> {
        let nonce = self.next_nonce();
        let payload = Payload { msg: ct, aad: header };
        let mut pt = match &self.aead {
            RecordAead::Aes128(c) => c.decrypt((&nonce).into(), payload),
            RecordAead::Aes256(c) => c.decrypt((&nonce).into(), payload),
            RecordAead::ChaCha(c) => c.decrypt((&nonce).into(), payload),
        }
        .map_err(|_| anyhow!("TLS 1.3 record decrypt failed"))?;

        // Strip trailing zero padding (RFC 8446 §5.4).
        while pt.last() == Some(&0) {
            pt.pop();
        }
        let inner_type = pt.pop().ok_or_else(|| anyhow!("empty TLS 1.3 inner plaintext"))?;
        Ok((inner_type, pt))
    }
}

fn push_ext(exts: &mut Vec<u8>, ext_type: u16, body: &[u8]) {
    exts.extend_from_slice(&ext_type.to_be_bytes());
    exts.extend_from_slice(&(body.len() as u16).to_be_bytes());
    exts.extend_from_slice(body);
}

/// Build a REALITY TLS 1.3 ClientHello handshake message (without the 5-byte TLS record header).
/// Includes post-quantum hybrid `X25519MLKEM768` (0x11ec) BEFORE `X25519` (0x001d),
/// matching modern XTLS/REALITY servers (Xray-core v25/v26+) while remaining compatible
/// with older X25519-only REALITY servers.
fn build_reality_client_hello(
    cfg: &RealityConfig,
    mlkem_ek: &[u8],
    client_pub: &[u8; 32],
    shared_secret: &[u8; 32],
) -> Result<(Vec<u8>, [u8; 32])> {
    let mut client_random = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut client_random);

    // REALITY auth_key = HKDF-SHA256(salt=client_random[0..20], ikm=shared_secret, info="REALITY")
    let hk = Hkdf::<Sha256>::new(Some(&client_random[..20]), shared_secret);
    let mut auth_key = [0u8; 32];
    hk.expand(b"REALITY", &mut auth_key)
        .map_err(|_| anyhow!("REALITY HKDF failed"))?;

    // Build TLS 1.3 extensions.
    let mut exts = Vec::with_capacity(1400);

    // 1. SNI (0x0000)
    if !cfg.sni.is_empty() {
        let name = cfg.sni.as_bytes();
        let mut sni = Vec::with_capacity(5 + name.len());
        sni.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
        sni.push(0x00); // host_name
        sni.extend_from_slice(&(name.len() as u16).to_be_bytes());
        sni.extend_from_slice(name);
        push_ext(&mut exts, 0x0000, &sni);
    }

    // 2. supported_groups (0x000a): X25519MLKEM768 (0x11ec), x25519 (0x001d), secp256r1 (0x0017)
    push_ext(
        &mut exts,
        0x000a,
        &[0x00, 0x06, 0x11, 0xec, 0x00, 0x1d, 0x00, 0x17],
    );

    // 3. ec_point_formats (0x000b)
    push_ext(&mut exts, 0x000b, &[0x01, 0x00]);

    // 4. signature_algorithms (0x000d)
    push_ext(
        &mut exts,
        0x000d,
        &[
            0x00, 0x0c,
            0x08, 0x07, // ed25519
            0x04, 0x03, // ecdsa_secp256r1_sha256
            0x08, 0x04, // rsa_pss_rsae_sha256
            0x04, 0x01, // rsa_pkcs1_sha256
            0x05, 0x03, // ecdsa_secp384r1_sha384
            0x08, 0x05, // rsa_pss_rsae_sha384
        ],
    );

    // 5. ALPN (0x0010)
    if !cfg.alpn.is_empty() {
        let mut list = Vec::new();
        for p in &cfg.alpn {
            list.push(p.len() as u8);
            list.extend_from_slice(p.as_bytes());
        }
        let mut body = Vec::with_capacity(2 + list.len());
        body.extend_from_slice(&(list.len() as u16).to_be_bytes());
        body.extend_from_slice(&list);
        push_ext(&mut exts, 0x0010, &body);
    }

    // 6. supported_versions (0x002b): TLS 1.3 (0x0304)
    push_ext(&mut exts, 0x002b, &[0x02, 0x03, 0x04]);

    // 7. psk_key_exchange_modes (0x002d): psk_dhe_ke
    push_ext(&mut exts, 0x002d, &[0x01, 0x01]);

    // 8. key_share (0x0033): X25519MLKEM768 (1184+32=1216B) followed by X25519 (32B)
    let mlkem_entry_len = mlkem_ek.len() + 32;
    let ks_entries_len = (4 + mlkem_entry_len) + (4 + 32);
    let mut ks = Vec::with_capacity(2 + ks_entries_len);
    ks.extend_from_slice(&(ks_entries_len as u16).to_be_bytes());
    // Entry 1: X25519MLKEM768
    ks.extend_from_slice(&GROUP_X25519_MLKEM768.to_be_bytes());
    ks.extend_from_slice(&(mlkem_entry_len as u16).to_be_bytes());
    ks.extend_from_slice(mlkem_ek);
    ks.extend_from_slice(client_pub);
    // Entry 2: X25519
    ks.extend_from_slice(&GROUP_X25519.to_be_bytes());
    ks.extend_from_slice(&32u16.to_be_bytes());
    ks.extend_from_slice(client_pub);
    push_ext(&mut exts, 0x0033, &ks);

    // Assemble ClientHello body with 32-byte zeroed legacy_session_id first (used as AAD).
    let mut body = Vec::with_capacity(128 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version = TLS 1.2
    body.extend_from_slice(&client_random);
    body.push(32); // legacy_session_id length
    let sid_offset_in_body = body.len();
    body.extend_from_slice(&[0u8; 32]); // zeroed SessionId for AAD
    // cipher_suites
    body.extend_from_slice(&[
        0x00, 0x06,
        0x13, 0x01, // TLS_AES_128_GCM_SHA256
        0x13, 0x02, // TLS_AES_256_GCM_SHA384
        0x13, 0x03, // TLS_CHACHA20_POLY1305_SHA256
    ]);
    body.extend_from_slice(&[0x01, 0x00]); // legacy_compression_methods = null
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    // Wrap in Handshake header (type=1, 24-bit length)
    let blen = body.len();
    let mut ch = Vec::with_capacity(4 + blen);
    ch.push(HS_CLIENT_HELLO);
    ch.push(((blen >> 16) & 0xff) as u8);
    ch.push(((blen >> 8) & 0xff) as u8);
    ch.push((blen & 0xff) as u8);
    ch.extend_from_slice(&body);

    // Build 16-byte REALITY SessionId plaintext: [ver(3), 0, unix_ts_u32_be, short_id(8)]
    let ts = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as u32;
    let mut sid_pt = [0u8; 16];
    sid_pt[0] = 26;
    sid_pt[1] = 2;
    sid_pt[2] = 6;
    sid_pt[3] = 0;
    sid_pt[4..8].copy_from_slice(&ts.to_be_bytes());
    sid_pt[8..16].copy_from_slice(&cfg.short_id);

    // Encrypt SessionId with AES-256-GCM(key=auth_key, nonce=client_random[20..32], aad=ch_zero_sid)
    let aead = Aes256Gcm::new_from_slice(&auth_key).unwrap();
    let encrypted_sid = aead
        .encrypt(
            (&client_random[20..32]).into(),
            Payload { msg: &sid_pt, aad: &ch },
        )
        .map_err(|_| anyhow!("REALITY SessionId seal failed"))?;
    debug_assert_eq!(encrypted_sid.len(), 32);

    let sid_off = 4 + sid_offset_in_body;
    ch[sid_off..sid_off + 32].copy_from_slice(&encrypted_sid);

    Ok((ch, auth_key))
}

async fn read_tls_record<R: tokio::io::AsyncRead + Unpin>(r: &mut R) -> Result<([u8; 5], Vec<u8>)> {
    let mut hdr = [0u8; 5];
    r.read_exact(&mut hdr).await.context("reading TLS record header")?;
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if len > 18432 {
        bail!("TLS record too large ({len} bytes)");
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).await.context("reading TLS record body")?;
    Ok((hdr, body))
}

enum ServerKeyShare {
    X25519([u8; 32]),
    X25519MlKem768 {
        mlkem_ct: Vec<u8>,
        x25519_pub: [u8; 32],
    },
}

fn parse_server_hello(sh: &[u8]) -> Result<(CipherSuite, ServerKeyShare)> {
    if sh.len() < 4 + 2 + 32 + 1 {
        bail!("truncated ServerHello");
    }
    if sh[0] != HS_SERVER_HELLO {
        bail!("expected ServerHello (2), got {}", sh[0]);
    }
    let mut p = 4 + 2 + 32; // skip hs header + legacy_version + server_random
    let sid_len = sh[p] as usize;
    p += 1 + sid_len;
    if p + 3 > sh.len() {
        bail!("truncated ServerHello cipher suite");
    }
    let cs_id = u16::from_be_bytes([sh[p], sh[p + 1]]);
    let cs = CipherSuite::from_u16(cs_id)?;
    p += 3; // cipher_suite(2) + compression(1)

    if p + 2 > sh.len() {
        bail!("ServerHello missing extensions (not TLS 1.3)");
    }
    let ext_total = u16::from_be_bytes([sh[p], sh[p + 1]]) as usize;
    p += 2;
    let ext_end = (p + ext_total).min(sh.len());
    let mut server_share = None;
    let mut is_tls13 = false;

    while p + 4 <= ext_end {
        let etype = u16::from_be_bytes([sh[p], sh[p + 1]]);
        let elen = u16::from_be_bytes([sh[p + 2], sh[p + 3]]) as usize;
        p += 4;
        if p + elen > ext_end {
            break;
        }
        let edata = &sh[p..p + elen];
        match etype {
            0x002b if elen == 2 && edata == [0x03, 0x04] => is_tls13 = true,
            0x0033 if elen >= 4 => {
                let group = u16::from_be_bytes([edata[0], edata[1]]);
                let klen = u16::from_be_bytes([edata[2], edata[3]]) as usize;
                if group == GROUP_X25519 && klen == 32 && edata.len() >= 4 + 32 {
                    let mut k = [0u8; 32];
                    k.copy_from_slice(&edata[4..36]);
                    server_share = Some(ServerKeyShare::X25519(k));
                } else if group == GROUP_X25519_MLKEM768
                    && klen == MLKEM768_CT_LEN + 32
                    && edata.len() >= 4 + MLKEM768_CT_LEN + 32
                {
                    let mlkem_ct = edata[4..4 + MLKEM768_CT_LEN].to_vec();
                    let mut x25519_pub = [0u8; 32];
                    x25519_pub.copy_from_slice(
                        &edata[4 + MLKEM768_CT_LEN..4 + MLKEM768_CT_LEN + 32],
                    );
                    server_share = Some(ServerKeyShare::X25519MlKem768 {
                        mlkem_ct,
                        x25519_pub,
                    });
                }
            }
            _ => {}
        }
        p += elen;
    }

    if !is_tls13 {
        bail!("server did not negotiate TLS 1.3 (REALITY requires TLS 1.3)");
    }
    let share = server_share
        .ok_or_else(|| anyhow!("ServerHello missing X25519 / X25519MLKEM768 key_share"))?;
    Ok((cs, share))
}

/// Verify a REALITY leaf X.509 certificate:
/// 1. Extract the 32-byte Ed25519 SubjectPublicKey (OID 1.3.101.112 -> BIT STRING).
/// 2. Extract the 64-byte X.509 signatureValue BIT STRING.
/// 3. Check `HMAC-SHA512(auth_key, ed25519_pubkey) == signature`.
fn verify_reality_cert(cert_der: &[u8], auth_key: &[u8; 32]) -> Result<VerifyingKey> {
    // Minimal DER TLV walker for X.509 Certificate ::= SEQUENCE { tbsCertificate, sigAlg, sigValue }
    fn read_tlv(data: &[u8]) -> Result<(u8, &[u8], &[u8])> {
        if data.len() < 2 {
            bail!("truncated DER");
        }
        let tag = data[0];
        let (len, hdr) = if data[1] & 0x80 == 0 {
            (data[1] as usize, 2)
        } else {
            let nbytes = (data[1] & 0x7f) as usize;
            if nbytes == 0 || nbytes > 4 || data.len() < 2 + nbytes {
                bail!("invalid DER length");
            }
            let mut l = 0usize;
            for &b in &data[2..2 + nbytes] {
                l = (l << 8) | (b as usize);
            }
            (l, 2 + nbytes)
        };
        if data.len() < hdr + len {
            bail!("DER value out of bounds");
        }
        Ok((tag, &data[hdr..hdr + len], &data[hdr + len..]))
    }

    let (tag, cert_seq, _) = read_tlv(cert_der)?;
    if tag != 0x30 {
        bail!("X.509 cert is not a SEQUENCE");
    }
    let (_, tbs, rest) = read_tlv(cert_seq)?;
    let (_, _sig_alg, rest) = read_tlv(rest)?;
    let (sig_tag, sig_bits, _) = read_tlv(rest)?;
    if sig_tag != 0x03 || sig_bits.len() != 65 || sig_bits[0] != 0x00 {
        bail!(
            "REALITY server fell back to cover site certificate (signature tag={sig_tag:#x}, len={} instead of 65B Ed25519/HMAC) — check pbk, sid, sni, clock skew, or server minClientVer",
            sig_bits.len()
        );
    }
    let cert_sig = &sig_bits[1..65];

    // Locate Ed25519 OID (06 03 2b 65 70) inside tbsCertificate, followed by BIT STRING 03 21 00 <32B>.
    const ED25519_OID: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x70];
    let pos = tbs
        .windows(ED25519_OID.len())
        .position(|w| w == ED25519_OID)
        .ok_or_else(|| anyhow!("REALITY cert does not contain Ed25519 public key (got cover site cert instead of REALITY!)"))?;
    let after_oid = &tbs[pos + ED25519_OID.len()..];
    let key_marker = [0x03, 0x21, 0x00];
    let kpos = after_oid
        .windows(3)
        .position(|w| w == key_marker)
        .ok_or_else(|| anyhow!("Ed25519 BIT STRING not found in REALITY cert"))?;
    if after_oid.len() < kpos + 3 + 32 {
        bail!("truncated Ed25519 public key in REALITY cert");
    }
    let mut pub_bytes = [0u8; 32];
    pub_bytes.copy_from_slice(&after_oid[kpos + 3..kpos + 35]);

    // REALITY authentication: HMAC-SHA512(auth_key, ed25519_pubkey) == cert_sig
    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(auth_key).unwrap();
    mac.update(&pub_bytes);
    let expected = mac.finalize().into_bytes();
    if expected.as_slice() != cert_sig {
        bail!("REALITY certificate HMAC mismatch (wrong pbk/sid, clock skew, or server fell back to cover site)");
    }

    VerifyingKey::from_bytes(&pub_bytes).context("invalid Ed25519 verifying key")
}

/// Complete a pure-Rust XTLS REALITY TLS 1.3 handshake over `stream` and return
/// the encrypted duplex `BoxStream`.
pub async fn connect_reality(mut stream: BoxStream, cfg: &RealityConfig) -> Result<BoxStream> {
    let (client_priv, mlkem_dk, ch, auth_key) = {
        let mut rng = rand::thread_rng();
        let client_priv = StaticSecret::random_from_rng(&mut rng);
        let client_pub = PublicKey::from(&client_priv);
        let (mlkem_dk, mlkem_ek) = MlKem768::generate(&mut rng);
        let mlkem_ek_bytes = mlkem_ek.as_bytes();
        debug_assert_eq!(mlkem_ek_bytes.len(), MLKEM768_EK_LEN);

        let server_static_pub = PublicKey::from(cfg.public_key);
        let auth_shared = client_priv.diffie_hellman(&server_static_pub);

        let (ch, auth_key) = build_reality_client_hello(
            cfg,
            mlkem_ek_bytes.as_slice(),
            client_pub.as_bytes(),
            auth_shared.as_bytes(),
        )?;
        (client_priv, mlkem_dk, ch, auth_key)
    };

    // Send ClientHello record (TLS 1.0 record version 0x0301 for compatibility).
    let mut ch_rec = Vec::with_capacity(5 + ch.len());
    ch_rec.extend_from_slice(&[REC_HANDSHAKE, 0x03, 0x01]);
    ch_rec.extend_from_slice(&(ch.len() as u16).to_be_bytes());
    ch_rec.extend_from_slice(&ch);
    stream.write_all(&ch_rec).await?;
    stream.flush().await?;

    // Read ServerHello record.
    let (sh_hdr, sh_body) = read_tls_record(&mut stream).await?;
    if sh_hdr[0] == REC_ALERT {
        bail!("REALITY server sent TLS alert after ClientHello: {}", describe_tls_alert(&sh_body));
    }
    if sh_hdr[0] != REC_HANDSHAKE {
        bail!("expected ServerHello record (22), got {}", sh_hdr[0]);
    }
    let (cs, server_share) = parse_server_hello(&sh_body)?;
    log_trace!(
        "reality",
        "sni={} negotiated group={} cipher={}",
        cfg.sni,
        match &server_share {
            ServerKeyShare::X25519(_) => "X25519(0x001d)",
            ServerKeyShare::X25519MlKem768 { .. } => "X25519MLKEM768(0x11ec)",
        },
        match cs {
            CipherSuite::Aes128GcmSha256 => "TLS_AES_128_GCM_SHA256",
            CipherSuite::Aes256GcmSha384 => "TLS_AES_256_GCM_SHA384",
            CipherSuite::ChaCha20Poly1305Sha256 => "TLS_CHACHA20_POLY1305_SHA256",
        }
    );

    // Build TLS 1.3 transcript (ClientHello || ServerHello).
    let mut transcript = Vec::with_capacity(ch.len() + sh_body.len() + 2048);
    transcript.extend_from_slice(&ch);
    transcript.extend_from_slice(&sh_body);

    // Compute TLS 1.3 handshake shared secret (X25519MLKEM768 hybrid or classic X25519).
    let handshake_ikm: Vec<u8> = match server_share {
        ServerKeyShare::X25519(server_pub) => {
            client_priv
                .diffie_hellman(&PublicKey::from(server_pub))
                .as_bytes()
                .to_vec()
        }
        ServerKeyShare::X25519MlKem768 {
            mlkem_ct,
            x25519_pub,
        } => {
            let ct = Ciphertext::<MlKem768>::try_from(mlkem_ct.as_slice())
                .map_err(|_| anyhow!("invalid ML-KEM-768 ciphertext length"))?;
            let mlkem_ss = mlkem_dk
                .decapsulate(&ct)
                .map_err(|_| anyhow!("ML-KEM-768 decapsulation failed"))?;
            let x25519_ss = client_priv.diffie_hellman(&PublicKey::from(x25519_pub));
            let mut combined = Vec::with_capacity(64);
            combined.extend_from_slice(mlkem_ss.as_slice());
            combined.extend_from_slice(x25519_ss.as_bytes());
            combined
        }
    };

    // RFC 8446 Key Schedule: handshake secrets.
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

    // Read encrypted server handshake flight (EncryptedExtensions, Certificate, CertificateVerify, Finished).
    let mut hs_buf = Vec::new();
    let mut verified_key: Option<VerifyingKey> = None;
    let mut cv_ok = false;
    let mut server_finished_ok = false;

    while !server_finished_ok {
        let (hdr, body) = read_tls_record(&mut stream).await?;
        match hdr[0] {
            REC_CHANGE_CIPHER_SPEC => continue, // middlebox compat CCS
            REC_ALERT => bail!("TLS alert during REALITY handshake: {}", describe_tls_alert(&body)),
            REC_APP_DATA => {
                let (inner_type, pt) = server_hs_cipher.open_record(&hdr, &body)?;
                if inner_type == REC_ALERT {
                    bail!(
                        "encrypted TLS alert during REALITY handshake: {}",
                        describe_tls_alert(&pt)
                    );
                }
                if inner_type != REC_HANDSHAKE {
                    continue;
                }
                hs_buf.extend_from_slice(&pt);

                while hs_buf.len() >= 4 {
                    let msg_type = hs_buf[0];
                    let msg_len = ((hs_buf[1] as usize) << 16)
                        | ((hs_buf[2] as usize) << 8)
                        | (hs_buf[3] as usize);
                    if hs_buf.len() < 4 + msg_len {
                        break;
                    }
                    let msg: Vec<u8> = hs_buf.drain(..4 + msg_len).collect();
                    let payload = &msg[4..];

                    match msg_type {
                        HS_ENCRYPTED_EXTENSIONS => {
                            transcript.extend_from_slice(&msg);
                        }
                        HS_CERTIFICATE => {
                            // TLS 1.3 Certificate: context_len(1) | context | list_len(3) | cert_len(3) | cert_der | ...
                            if payload.len() < 8 {
                                bail!("truncated TLS 1.3 Certificate");
                            }
                            let ctx_len = payload[0] as usize;
                            let off = 1 + ctx_len + 3; // skip context + total list len
                            if payload.len() < off + 3 {
                                bail!("truncated certificate entry");
                            }
                            let cert_len = ((payload[off] as usize) << 16)
                                | ((payload[off + 1] as usize) << 8)
                                | (payload[off + 2] as usize);
                            if payload.len() < off + 3 + cert_len {
                                bail!("truncated leaf certificate");
                            }
                            let leaf_der = &payload[off + 3..off + 3 + cert_len];
                            verified_key = Some(verify_reality_cert(leaf_der, &auth_key)?);
                            transcript.extend_from_slice(&msg);
                        }
                        HS_CERTIFICATE_VERIFY => {
                            let vk = verified_key.as_ref().ok_or_else(|| {
                                anyhow!("CertificateVerify received before Certificate")
                            })?;
                            if payload.len() < 4 {
                                bail!("truncated CertificateVerify");
                            }
                            let sig_len = u16::from_be_bytes([payload[2], payload[3]]) as usize;
                            if payload.len() < 4 + sig_len || sig_len != 64 {
                                bail!("invalid Ed25519 CertificateVerify length {sig_len}");
                            }
                            let th = cs.hash(&transcript);
                            let mut signed_content = Vec::with_capacity(64 + 34 + th.len());
                            signed_content.extend_from_slice(&[0x20u8; 64]);
                            signed_content.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
                            signed_content.extend_from_slice(&th);
                            let sig = EdSignature::from_slice(&payload[4..68])
                                .context("invalid Ed25519 signature bytes")?;
                            vk.verify(&signed_content, &sig)
                                .map_err(|_| anyhow!("REALITY CertificateVerify signature invalid"))?;
                            cv_ok = true;
                            transcript.extend_from_slice(&msg);
                        }
                        HS_FINISHED => {
                            let th = cs.hash(&transcript);
                            let finished_key =
                                cs.hkdf_expand_label(&s_hs_secret, b"finished", &[], cs.hash_len());
                            let expected = cs.hmac(&finished_key, &th);
                            if payload != expected.as_slice() {
                                bail!("REALITY server Finished MAC mismatch");
                            }
                            transcript.extend_from_slice(&msg);
                            server_finished_ok = true;
                        }
                        _ => {
                            transcript.extend_from_slice(&msg);
                        }
                    }
                }
            }
            other => bail!("unexpected TLS record type {other} in REALITY handshake"),
        }
    }

    if verified_key.is_none() || !cv_ok {
        bail!("REALITY handshake incomplete (missing server certificate verification)");
    }
    log_trace!("reality", "sni={} REALITY HMAC-SHA512 + Ed25519 + Finished verified OK", cfg.sni);

    // Derive Application Traffic Secrets from transcript through Server Finished.
    let sf_hash = cs.hash(&transcript);
    let derived_master = cs.derive_secret(&handshake_secret, b"derived", &empty_hash);
    let master_secret = cs.hkdf_extract(&derived_master, &zero_hash);
    let c_app_secret = cs.derive_secret(&master_secret, b"c ap traffic", &sf_hash);
    let s_app_secret = cs.derive_secret(&master_secret, b"s ap traffic", &sf_hash);

    // Send Client ChangeCipherSpec (compat) + encrypted Client Finished.
    let c_fin_key = cs.hkdf_expand_label(&c_hs_secret, b"finished", &[], cs.hash_len());
    let c_verify = cs.hmac(&c_fin_key, &sf_hash);
    let mut c_fin_msg = Vec::with_capacity(4 + c_verify.len());
    c_fin_msg.push(HS_FINISHED);
    c_fin_msg.push(0);
    c_fin_msg.push(0);
    c_fin_msg.push(c_verify.len() as u8);
    c_fin_msg.extend_from_slice(&c_verify);

    let c_fin_rec = client_hs_cipher.seal_record(REC_HANDSHAKE, &c_fin_msg)?;
    let mut flight = Vec::with_capacity(6 + c_fin_rec.len());
    flight.extend_from_slice(&[REC_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x01]);
    flight.extend_from_slice(&c_fin_rec);
    stream.write_all(&flight).await?;
    stream.flush().await?;

    // Transition to TLS 1.3 Application Data duplex stream!
    let mut c_app = TrafficCipher::from_secret(cs, &c_app_secret);
    let mut s_app = TrafficCipher::from_secret(cs, &s_app_secret);

    let (app, inner) = tokio::io::duplex(32 * 1024);
    let (mut app_r, mut app_w) = tokio::io::split(inner);
    let (mut net_r, mut net_w) = tokio::io::split(stream);

    // Uplink: app -> TLS 1.3 Application Data records
    let up_task = tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_TLS_PLAINTEXT];
        loop {
            match app_r.read(&mut buf).await {
                Ok(0) | Err(_) => {
                    // Send close_notify alert (best-effort)
                    if let Ok(rec) = c_app.seal_record(REC_ALERT, &[1, 0]) {
                        let _ = net_w.write_all(&rec).await;
                    }
                    let _ = net_w.shutdown().await;
                    break;
                }
                Ok(n) => {
                    let Ok(rec) = c_app.seal_record(REC_APP_DATA, &buf[..n]) else {
                        break;
                    };
                    if net_w.write_all(&rec).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    // Downlink: TLS 1.3 Application Data records -> app
    let dn_task = tokio::spawn(async move {
        loop {
            let Ok((hdr, body)) = read_tls_record(&mut net_r).await else {
                break;
            };
            match hdr[0] {
                REC_CHANGE_CIPHER_SPEC => continue,
                REC_ALERT => break,
                REC_APP_DATA => {
                    let Ok((inner_type, pt)) = s_app.open_record(&hdr, &body) else {
                        break;
                    };
                    match inner_type {
                        REC_APP_DATA => {
                            if !pt.is_empty() && app_w.write_all(&pt).await.is_err() {
                                break;
                            }
                        }
                        REC_HANDSHAKE => {
                            // Ignore post-handshake messages like NewSessionTicket (4)
                            let _ = HS_NEW_SESSION_TICKET;
                        }
                        REC_ALERT => break,
                        _ => {}
                    }
                }
                _ => break,
            }
        }
        let _ = app_w.shutdown().await;
    });

    Ok(Box::new(ManagedStream::new(app, vec![up_task, dn_task])))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    /// Build a minimal valid DER X.509 certificate with an Ed25519 SubjectPublicKey
    /// and a REALITY HMAC-SHA512 signature for testing our REALITY client verifier.
    fn make_mock_reality_cert(ed_pub: &[u8; 32], auth_key: &[u8; 32]) -> Vec<u8> {
        fn tlv(tag: u8, val: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            if val.len() < 128 {
                out.push(val.len() as u8);
            } else {
                out.push(0x81);
                out.push(val.len() as u8);
            }
            out.extend_from_slice(val);
            out
        }
        let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(auth_key).unwrap();
        mac.update(ed_pub);
        let sig_hmac = mac.finalize().into_bytes();

        let alg_id = tlv(0x30, &[0x06, 0x03, 0x2b, 0x65, 0x70]);
        let mut pub_bits = vec![0x00];
        pub_bits.extend_from_slice(ed_pub);
        let spki = tlv(0x30, &[alg_id.clone(), tlv(0x03, &pub_bits)].concat());
        let tbs = tlv(0x30, &spki);
        let mut sig_bits = vec![0x00];
        sig_bits.extend_from_slice(&sig_hmac);
        let sig_val = tlv(0x03, &sig_bits);
        tlv(0x30, &[tbs, alg_id, sig_val].concat())
    }

    #[tokio::test]
    async fn reality_full_tls13_handshake_and_data_roundtrip() {
        let server_static_priv = StaticSecret::random_from_rng(rand::thread_rng());
        let server_static_pub = PublicKey::from(&server_static_priv);
        let short_id = [0x12, 0x34, 0x56, 0x78, 0, 0, 0, 0];

        let cfg = RealityConfig {
            sni: "www.microsoft.com".into(),
            public_key: *server_static_pub.as_bytes(),
            short_id,
            alpn: vec!["h2".into()],
        };

        let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);

        // Mock REALITY server task
        let srv = tokio::spawn(async move {
            // 1. Read ClientHello
            let (_hdr, ch) = read_tls_record(&mut server_io).await.unwrap();
            assert_eq!(ch[0], HS_CLIENT_HELLO);
            let client_random = &ch[6..38];
            let sid_len = ch[38] as usize;
            assert_eq!(sid_len, 32);
            let enc_sid = ch[39..71].to_vec();

            // Extract client's X25519 key_share from end of ClientHello
            let client_pub_bytes: [u8; 32] = ch[ch.len() - 32..].try_into().unwrap();
            let shared = server_static_priv.diffie_hellman(&PublicKey::from(client_pub_bytes));
            let hk = Hkdf::<Sha256>::new(Some(&client_random[..20]), shared.as_bytes());
            let mut auth_key = [0u8; 32];
            hk.expand(b"REALITY", &mut auth_key).unwrap();

            // Verify SessionId decrypts cleanly with zeroed-SessionId ClientHello as AAD!
            let mut ch_zero = ch.clone();
            ch_zero[39..71].fill(0);
            let sid_pt = Aes256Gcm::new_from_slice(&auth_key)
                .unwrap()
                .decrypt((&client_random[20..32]).into(), Payload { msg: &enc_sid, aad: &ch_zero })
                .expect("REALITY SessionId decryption failed");
            assert_eq!(&sid_pt[8..16], &short_id);

            // 2. Build & send ServerHello (TLS 1.3 + AES_128_GCM_SHA256 + X25519)
            let server_eph_priv = StaticSecret::random_from_rng(rand::thread_rng());
            let server_eph_pub = PublicKey::from(&server_eph_priv);
            let mut sh_exts = Vec::new();
            push_ext(&mut sh_exts, 0x002b, &[0x03, 0x04]);
            let mut ks = vec![0x00, 0x1d, 0x00, 0x20];
            ks.extend_from_slice(server_eph_pub.as_bytes());
            push_ext(&mut sh_exts, 0x0033, &ks);

            let mut sh_body = vec![0x03, 0x03];
            sh_body.extend_from_slice(&[7u8; 32]); // server_random
            sh_body.push(32);
            sh_body.extend_from_slice(&enc_sid);
            sh_body.extend_from_slice(&[0x13, 0x01, 0x00]); // AES_128_GCM_SHA256
            sh_body.extend_from_slice(&(sh_exts.len() as u16).to_be_bytes());
            sh_body.extend_from_slice(&sh_exts);

            let mut sh = vec![HS_SERVER_HELLO, 0, (sh_body.len() >> 8) as u8, sh_body.len() as u8];
            sh.extend_from_slice(&sh_body);

            let mut sh_rec = vec![REC_HANDSHAKE, 0x03, 0x03, (sh.len() >> 8) as u8, sh.len() as u8];
            sh_rec.extend_from_slice(&sh);
            server_io.write_all(&sh_rec).await.unwrap();

            // 3. Key schedule
            let cs = CipherSuite::Aes128GcmSha256;
            let ecdhe = server_eph_priv.diffie_hellman(&PublicKey::from(client_pub_bytes));
            let zero = vec![0u8; 32];
            let empty_h = cs.hash(&[]);
            let early = cs.hkdf_extract(&zero, &zero);
            let hs_sec = cs.hkdf_extract(&cs.derive_secret(&early, b"derived", &empty_h), ecdhe.as_bytes());

            let mut transcript = [ch.as_slice(), sh.as_slice()].concat();
            let ch_sh_h = cs.hash(&transcript);
            let c_hs = cs.derive_secret(&hs_sec, b"c hs traffic", &ch_sh_h);
            let s_hs = cs.derive_secret(&hs_sec, b"s hs traffic", &ch_sh_h);
            let mut s_hs_c = TrafficCipher::from_secret(cs, &s_hs);
            let mut c_hs_c = TrafficCipher::from_secret(cs, &c_hs);

            // 4. EncryptedExtensions + REALITY Certificate + CertificateVerify + Finished
            let ee = vec![HS_ENCRYPTED_EXTENSIONS, 0, 0, 2, 0, 0];
            transcript.extend_from_slice(&ee);

            let ed_sk = SigningKey::from_bytes(&[9u8; 32]);
            let ed_pk = ed_sk.verifying_key();
            let cert_der = make_mock_reality_cert(ed_pk.as_bytes(), &auth_key);
            let mut cert_payload = vec![0u8]; // context len
            let entry_len = 3 + cert_der.len() + 2;
            cert_payload.extend_from_slice(&[0, (entry_len >> 8) as u8, entry_len as u8]);
            cert_payload.extend_from_slice(&[0, (cert_der.len() >> 8) as u8, cert_der.len() as u8]);
            cert_payload.extend_from_slice(&cert_der);
            cert_payload.extend_from_slice(&[0, 0]); // cert extensions
            let mut cert_msg = vec![HS_CERTIFICATE, 0, (cert_payload.len() >> 8) as u8, cert_payload.len() as u8];
            cert_msg.extend_from_slice(&cert_payload);
            transcript.extend_from_slice(&cert_msg);

            let th_cv = cs.hash(&transcript);
            let mut to_sign = vec![0x20u8; 64];
            to_sign.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
            to_sign.extend_from_slice(&th_cv);
            let sig = ed_sk.sign(&to_sign);
            let mut cv_msg = vec![HS_CERTIFICATE_VERIFY, 0, 0, 68, 0x08, 0x07, 0x00, 0x40];
            cv_msg.extend_from_slice(&sig.to_bytes());
            transcript.extend_from_slice(&cv_msg);

            let th_fin = cs.hash(&transcript);
            let fin_key = cs.hkdf_expand_label(&s_hs, b"finished", &[], 32);
            let fin_mac = cs.hmac(&fin_key, &th_fin);
            let mut fin_msg = vec![HS_FINISHED, 0, 0, 32];
            fin_msg.extend_from_slice(&fin_mac);
            transcript.extend_from_slice(&fin_msg);

            let flight = [ee, cert_msg, cv_msg, fin_msg].concat();
            let rec = s_hs_c.seal_record(REC_HANDSHAKE, &flight).unwrap();
            server_io.write_all(&rec).await.unwrap();

            // 5. Read client CCS + Finished
            let (h1, _) = read_tls_record(&mut server_io).await.unwrap();
            assert_eq!(h1[0], REC_CHANGE_CIPHER_SPEC);
            let (h2, b2) = read_tls_record(&mut server_io).await.unwrap();
            let (t, pt) = c_hs_c.open_record(&h2, &b2).unwrap();
            assert_eq!(t, REC_HANDSHAKE);
            assert_eq!(pt[0], HS_FINISHED);

            // 6. Echo one encrypted Application Data record
            let sf_h = cs.hash(&transcript);
            let master = cs.hkdf_extract(&cs.derive_secret(&hs_sec, b"derived", &empty_h), &zero);
            let mut c_app = TrafficCipher::from_secret(cs, &cs.derive_secret(&master, b"c ap traffic", &sf_h));
            let mut s_app = TrafficCipher::from_secret(cs, &cs.derive_secret(&master, b"s ap traffic", &sf_h));

            let (hd, bd) = read_tls_record(&mut server_io).await.unwrap();
            let (dt, dpt) = c_app.open_record(&hd, &bd).unwrap();
            assert_eq!(dt, REC_APP_DATA);
            let mut reply = b"REALITY-OK:".to_vec();
            reply.extend_from_slice(&dpt);
            let rrec = s_app.seal_record(REC_APP_DATA, &reply).unwrap();
            server_io.write_all(&rrec).await.unwrap();
        });

        let mut s = connect_reality(Box::new(client_io), &cfg).await.unwrap();
        s.write_all(b"secret-vless").await.unwrap();
        let mut out = vec![0u8; 64];
        let n = s.read(&mut out).await.unwrap();
        assert_eq!(&out[..n], b"REALITY-OK:secret-vless");
        srv.await.unwrap();
    }
}
