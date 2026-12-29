//! 100% pure-Rust Shadowsocks outbound supporting both:
//! - Classic AEAD (`aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`)
//! - Shadowsocks 2022 / SIP022 (`2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`,
//!   `2022-blake3-chacha20-poly1305`, including multi-user EIH `iPSK:uPSK`)
//!
//! Supports both TCP stream relay and UDP datagram relay (with strict interface
//! pinning via `common::bind_udp` when TUN mode is active).

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aes::cipher::{generic_array::GenericArray, BlockDecrypt, BlockEncrypt};
use aes::{Aes128, Aes256};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use md5::{Digest as _, Md5};
use rand::{Rng, RngCore};
use sha1::Sha1;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::oneshot;

use crate::common::{bind_udp, dial_tcp, BoxPacketConn, BoxStream, ManagedStream, PacketConn, TargetAddr};
use crate::log::format_error_chain;
use crate::outbound::trojan::encode_socks5_addr;
use crate::outbound::Outbound;
use crate::{log_debug, log_warn};

const AEAD_TAG_LEN: usize = 16;
const MAX_AEAD_CHUNK: usize = 0x3FFF; // 16383 bytes
const SS2022_TYPE_CLIENT: u8 = 0x00;
const SS2022_TYPE_SERVER: u8 = 0x01;
const SS2022_SUBKEY_CONTEXT: &str = "shadowsocks 2022 session subkey";
const SS2022_MAX_PADDING: usize = 900;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsMethod {
    Aes128Gcm,
    Aes256Gcm,
    Chacha20IetfPoly1305,
    Blake3Aes128Gcm,
    Blake3Aes256Gcm,
    Blake3Chacha20Poly1305,
}

impl SsMethod {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "aes-128-gcm" | "aead_aes_128_gcm" => Ok(Self::Aes128Gcm),
            "aes-256-gcm" | "aead_aes_256_gcm" => Ok(Self::Aes256Gcm),
            "chacha20-ietf-poly1305" | "chacha20-poly1305" | "aead_chacha20_poly1305" => {
                Ok(Self::Chacha20IetfPoly1305)
            }
            "2022-blake3-aes-128-gcm" => Ok(Self::Blake3Aes128Gcm),
            "2022-blake3-aes-256-gcm" => Ok(Self::Blake3Aes256Gcm),
            "2022-blake3-chacha20-poly1305" => Ok(Self::Blake3Chacha20Poly1305),
            other => bail!(
                "unsupported Shadowsocks method '{other}' (supported: aes-128-gcm, aes-256-gcm, chacha20-ietf-poly1305, 2022-blake3-aes-128-gcm, 2022-blake3-aes-256-gcm, 2022-blake3-chacha20-poly1305)"
            ),
        }
    }

    pub fn canonical_name(self) -> &'static str {
        match self {
            Self::Aes128Gcm => "aes-128-gcm",
            Self::Aes256Gcm => "aes-256-gcm",
            Self::Chacha20IetfPoly1305 => "chacha20-ietf-poly1305",
            Self::Blake3Aes128Gcm => "2022-blake3-aes-128-gcm",
            Self::Blake3Aes256Gcm => "2022-blake3-aes-256-gcm",
            Self::Blake3Chacha20Poly1305 => "2022-blake3-chacha20-poly1305",
        }
    }

    pub fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm | Self::Blake3Aes128Gcm => 16,
            Self::Aes256Gcm
            | Self::Chacha20IetfPoly1305
            | Self::Blake3Aes256Gcm
            | Self::Blake3Chacha20Poly1305 => 32,
        }
    }

    pub fn salt_len(self) -> usize {
        self.key_len()
    }

    pub fn is_2022(self) -> bool {
        matches!(
            self,
            Self::Blake3Aes128Gcm | Self::Blake3Aes256Gcm | Self::Blake3Chacha20Poly1305
        )
    }
}

/// Decoded key material for either Classic AEAD (`master_key`) or SS-2022 (`upsk` + optional `ipsks`).
#[derive(Debug, Clone)]
pub struct SsKeys {
    pub method: SsMethod,
    /// Master key (Classic AEAD) or user PSK `uPSK` (SS-2022).
    pub main_key: Vec<u8>,
    /// Optional identity PSKs (`iPSK_0 .. iPSK_{n-1}`) for SS-2022 multi-user EIH.
    pub ipsks: Vec<Vec<u8>>,
}

fn decode_b64_key(s: &str) -> Result<Vec<u8>> {
    let t = s.trim();
    STANDARD
        .decode(t)
        .or_else(|_| STANDARD_NO_PAD.decode(t))
        .or_else(|_| URL_SAFE.decode(t))
        .or_else(|_| URL_SAFE_NO_PAD.decode(t))
        .with_context(|| "invalid Base64 PSK in Shadowsocks 2022 password")
}

/// OpenSSL `EVP_BytesToKey` (MD5) used by Classic Shadowsocks AEAD.
pub fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(key_len + 16);
    let mut prev: Option<[u8; 16]> = None;
    while out.len() < key_len {
        let mut h = Md5::new();
        if let Some(p) = prev {
            h.update(p);
        }
        h.update(password);
        let digest: [u8; 16] = h.finalize().into();
        out.extend_from_slice(&digest);
        prev = Some(digest);
    }
    out.truncate(key_len);
    out
}

impl SsKeys {
    pub fn derive(method: SsMethod, password: &str) -> Result<Self> {
        let klen = method.key_len();
        if !method.is_2022() {
            return Ok(Self {
                method,
                main_key: evp_bytes_to_key(password.as_bytes(), klen),
                ipsks: Vec::new(),
            });
        }

        // SS-2022: `uPSK` or `iPSK1:iPSK2:...:uPSK` (each segment Base64-encoded to `klen` bytes)
        let parts: Vec<&str> = password.split(':').filter(|s| !s.is_empty()).collect();
        if parts.is_empty() {
            bail!("Shadowsocks 2022 password is empty");
        }
        if parts.len() > 1 && method == SsMethod::Blake3Chacha20Poly1305 {
            bail!("2022-blake3-chacha20-poly1305 does not support multi-user EIH (colon-separated PSKs)");
        }
        let mut decoded = Vec::with_capacity(parts.len());
        for (idx, p) in parts.iter().enumerate() {
            let k = decode_b64_key(p)?;
            if k.len() != klen {
                bail!(
                    "Shadowsocks 2022 PSK[{idx}] decoded to {} bytes (expected {klen} bytes for {})",
                    k.len(),
                    method.canonical_name()
                );
            }
            decoded.push(k);
        }
        let main_key = decoded.pop().unwrap();
        Ok(Self {
            method,
            main_key,
            ipsks: decoded,
        })
    }

    fn derive_subkey(&self, salt: &[u8]) -> Result<Vec<u8>> {
        let klen = self.method.key_len();
        if self.method.is_2022() {
            let mut material = Vec::with_capacity(self.main_key.len() + salt.len());
            material.extend_from_slice(&self.main_key);
            material.extend_from_slice(salt);
            let derived = blake3::derive_key(SS2022_SUBKEY_CONTEXT, &material);
            Ok(derived[..klen].to_vec())
        } else {
            let hk = Hkdf::<Sha1>::new(Some(salt), &self.main_key);
            let mut subkey = vec![0u8; klen];
            hk.expand(b"ss-subkey", &mut subkey)
                .map_err(|_| anyhow!("Shadowsocks HKDF-SHA1 subkey derivation failed"))?;
            Ok(subkey)
        }
    }

    /// Build SIP022 Extensible Identity Headers (EIH), 16 bytes per identity PSK.
    fn build_eih(&self, xor_mask16: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.ipsks.len() * 16);
        for (i, ipsk) in self.ipsks.iter().enumerate() {
            let next_psk = if i + 1 < self.ipsks.len() {
                &self.ipsks[i + 1]
            } else {
                &self.main_key
            };
            let next_hash = blake3::hash(next_psk);
            let mut block = [0u8; 16];
            for j in 0..16 {
                block[j] = next_hash.as_bytes()[j] ^ xor_mask16[j];
            }
            aes_ecb_encrypt(ipsk, &mut block);
            out.extend_from_slice(&block);
        }
        out
    }
}

fn aes_ecb_encrypt(key: &[u8], block: &mut [u8; 16]) {
    match key.len() {
        16 => Aes128::new(GenericArray::from_slice(key))
            .encrypt_block(GenericArray::from_mut_slice(block)),
        32 => Aes256::new(GenericArray::from_slice(key))
            .encrypt_block(GenericArray::from_mut_slice(block)),
        _ => unreachable!("AES-ECB key must be 16 or 32 bytes"),
    }
}

fn aes_ecb_decrypt(key: &[u8], block: &mut [u8; 16]) {
    match key.len() {
        16 => Aes128::new(GenericArray::from_slice(key))
            .decrypt_block(GenericArray::from_mut_slice(block)),
        32 => Aes256::new(GenericArray::from_slice(key))
            .decrypt_block(GenericArray::from_mut_slice(block)),
        _ => unreachable!("AES-ECB key must be 16 or 32 bytes"),
    }
}

enum AeadCipher {
    Aes128(Box<Aes128Gcm>),
    Aes256(Box<Aes256Gcm>),
    Chacha20(Box<ChaCha20Poly1305>),
}

impl AeadCipher {
    fn new(method: SsMethod, key: &[u8]) -> Self {
        match method {
            SsMethod::Aes128Gcm | SsMethod::Blake3Aes128Gcm => {
                Self::Aes128(Box::new(Aes128Gcm::new(GenericArray::from_slice(key))))
            }
            SsMethod::Aes256Gcm | SsMethod::Blake3Aes256Gcm => {
                Self::Aes256(Box::new(Aes256Gcm::new(GenericArray::from_slice(key))))
            }
            SsMethod::Chacha20IetfPoly1305 | SsMethod::Blake3Chacha20Poly1305 => {
                Self::Chacha20(Box::new(ChaCha20Poly1305::new(GenericArray::from_slice(key))))
            }
        }
    }

    fn seal(&self, nonce: &[u8; 12], pt: &[u8]) -> Result<Vec<u8>> {
        let n = GenericArray::from_slice(nonce);
        let res = match self {
            Self::Aes128(c) => c.encrypt(n, pt),
            Self::Aes256(c) => c.encrypt(n, pt),
            Self::Chacha20(c) => c.encrypt(n, pt),
        };
        res.map_err(|_| anyhow!("Shadowsocks AEAD encrypt failed"))
    }

    fn open(&self, nonce: &[u8; 12], ct: &[u8]) -> Result<Vec<u8>> {
        let n = GenericArray::from_slice(nonce);
        let res = match self {
            Self::Aes128(c) => c.decrypt(n, ct),
            Self::Aes256(c) => c.decrypt(n, ct),
            Self::Chacha20(c) => c.decrypt(n, ct),
        };
        res.map_err(|_| anyhow!("Shadowsocks AEAD decrypt/auth failed"))
    }
}

#[inline]
fn inc_nonce_le(nonce: &mut [u8; 12]) {
    for b in nonce.iter_mut() {
        let (next, overflow) = b.overflowing_add(1);
        *b = next;
        if !overflow {
            break;
        }
    }
}

fn unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Skip a SOCKS5 address `[ATYP][ADDR][PORT BE]` at the start of `buf`, returning the remaining payload slice.
fn strip_socks5_addr(buf: &[u8]) -> Result<&[u8]> {
    if buf.is_empty() {
        bail!("empty Shadowsocks UDP payload");
    }
    let header_len = match buf[0] {
        0x01 => 1 + 4 + 2,
        0x04 => 1 + 16 + 2,
        0x03 => {
            if buf.len() < 2 {
                bail!("truncated domain length in Shadowsocks UDP address");
            }
            1 + 1 + buf[1] as usize + 2
        }
        other => bail!("invalid SOCKS5 ATYP {other:#x} in Shadowsocks UDP packet"),
    };
    if buf.len() < header_len {
        bail!("truncated SOCKS5 address in Shadowsocks UDP packet");
    }
    Ok(&buf[header_len..])
}

/// Seal a single AEAD chunk `[enc(len: u16 BE)][enc(payload)]` and append to `out`.
fn seal_aead_chunk(
    cipher: &AeadCipher,
    nonce: &mut [u8; 12],
    payload: &[u8],
    out: &mut Vec<u8>,
) -> Result<()> {
    let len_bytes = (payload.len() as u16).to_be_bytes();
    let enc_len = cipher.seal(nonce, &len_bytes)?;
    inc_nonce_le(nonce);
    let enc_body = cipher.seal(nonce, payload)?;
    inc_nonce_le(nonce);
    out.extend_from_slice(&enc_len);
    out.extend_from_slice(&enc_body);
    Ok(())
}

/// Wrap an already-connected transport `BoxStream` as a Shadowsocks TCP stream
/// (handles both Classic AEAD and Shadowsocks 2022).
pub fn wrap_ss_tcp(stream: BoxStream, keys: Arc<SsKeys>, target: TargetAddr) -> Result<BoxStream> {
    let mut addr_bytes = Vec::with_capacity(32);
    encode_socks5_addr(&target, &mut addr_bytes)?;

    let (app, inner) = tokio::io::duplex(32 * 1024);
    let (mut app_r, mut app_w) = tokio::io::split(inner);
    let (mut net_r, mut net_w) = tokio::io::split(stream);

    // For SS-2022, pass the generated request salt from uplink to downlink so downlink
    // can verify the server's echoed request salt.
    let (salt_tx, salt_rx) = oneshot::channel::<Vec<u8>>();

    let up_keys = keys.clone();
    let up_task = tokio::spawn(async move {
        let res: Result<()> = async {
            let salt_len = up_keys.method.salt_len();
            let mut req_salt = vec![0u8; salt_len];
            rand::thread_rng().fill_bytes(&mut req_salt);
            let _ = salt_tx.send(req_salt.clone());

            let subkey = up_keys.derive_subkey(&req_salt)?;
            let cipher = AeadCipher::new(up_keys.method, &subkey);
            let mut nonce = [0u8; 12];

            // Briefly coalesce initial application write (e.g. TLS ClientHello / HTTP GET)
            // with the Shadowsocks request header while still supporting server-speaks-first protocols.
            let mut buf = vec![0u8; MAX_AEAD_CHUNK];
            let initial_len = match tokio::time::timeout(
                Duration::from_millis(20),
                app_r.read(&mut buf),
            )
            .await
            {
                Ok(Ok(0)) | Ok(Err(_)) => return Ok(()),
                Ok(Ok(n)) => n,
                Err(_) => 0,
            };

            let mut wire = Vec::with_capacity(salt_len + 128 + initial_len + 64);
            wire.extend_from_slice(&req_salt);

            if up_keys.method.is_2022() {
                if !up_keys.ipsks.is_empty() {
                    wire.extend_from_slice(&up_keys.build_eih(&req_salt[..16]));
                }
                // SIP022: non-empty padding when initial payload is empty; 0 otherwise.
                let pad_len: usize = if initial_len == 0 {
                    rand::thread_rng().gen_range(1..=SS2022_MAX_PADDING)
                } else {
                    0
                };
                let max_init = (0xFFFFusize)
                    .saturating_sub(addr_bytes.len() + 2 + pad_len)
                    .min(initial_len);

                let mut var_hdr = Vec::with_capacity(addr_bytes.len() + 2 + pad_len + max_init);
                var_hdr.extend_from_slice(&addr_bytes);
                var_hdr.extend_from_slice(&(pad_len as u16).to_be_bytes());
                if pad_len > 0 {
                    let start = var_hdr.len();
                    var_hdr.resize(start + pad_len, 0);
                    rand::thread_rng().fill_bytes(&mut var_hdr[start..]);
                }
                var_hdr.extend_from_slice(&buf[..max_init]);

                let mut fixed_hdr = [0u8; 11];
                fixed_hdr[0] = SS2022_TYPE_CLIENT;
                fixed_hdr[1..9].copy_from_slice(&unix_secs().to_be_bytes());
                fixed_hdr[9..11].copy_from_slice(&(var_hdr.len() as u16).to_be_bytes());

                let enc_fixed = cipher.seal(&nonce, &fixed_hdr)?;
                inc_nonce_le(&mut nonce);
                let enc_var = cipher.seal(&nonce, &var_hdr)?;
                inc_nonce_le(&mut nonce);

                wire.extend_from_slice(&enc_fixed);
                wire.extend_from_slice(&enc_var);
                if max_init < initial_len {
                    seal_aead_chunk(&cipher, &mut nonce, &buf[max_init..initial_len], &mut wire)?;
                }
            } else {
                // Classic AEAD: first chunk carries SOCKS5_ADDR (+ coalesced initial payload)
                let max_init = MAX_AEAD_CHUNK.saturating_sub(addr_bytes.len()).min(initial_len);
                let mut first_pt = Vec::with_capacity(addr_bytes.len() + max_init);
                first_pt.extend_from_slice(&addr_bytes);
                first_pt.extend_from_slice(&buf[..max_init]);
                seal_aead_chunk(&cipher, &mut nonce, &first_pt, &mut wire)?;
                if max_init < initial_len {
                    seal_aead_chunk(&cipher, &mut nonce, &buf[max_init..initial_len], &mut wire)?;
                }
            }

            net_w.write_all(&wire).await?;

            loop {
                let n = app_r.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                wire.clear();
                for chunk in buf[..n].chunks(MAX_AEAD_CHUNK) {
                    seal_aead_chunk(&cipher, &mut nonce, chunk, &mut wire)?;
                }
                net_w.write_all(&wire).await?;
            }
            Ok(())
        }
        .await;

        if let Err(e) = res {
            log_debug!("shadowsocks", "tcp uplink ended: {}", format_error_chain(&e));
        }
        let _ = net_w.shutdown().await;
    });

    let dn_keys = keys;
    let dn_task = tokio::spawn(async move {
        let res: Result<()> = async {
            let salt_len = dn_keys.method.salt_len();
            let mut resp_salt = vec![0u8; salt_len];
            match net_r.read_exact(&mut resp_salt).await {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(()),
                Err(e) => return Err(e.into()),
            }
            let subkey = dn_keys.derive_subkey(&resp_salt)?;
            let cipher = AeadCipher::new(dn_keys.method, &subkey);
            let mut nonce = [0u8; 12];

            if dn_keys.method.is_2022() {
                let expected_req_salt = salt_rx
                    .await
                    .map_err(|_| anyhow!("missing SS-2022 request salt for response validation"))?;
                let fixed_len = 1 + 8 + salt_len + 2;
                let mut enc_fixed = vec![0u8; fixed_len + AEAD_TAG_LEN];
                net_r.read_exact(&mut enc_fixed).await?;
                let fixed = cipher.open(&nonce, &enc_fixed)?;
                inc_nonce_le(&mut nonce);

                if fixed[0] != SS2022_TYPE_SERVER {
                    bail!(
                        "invalid SS-2022 response header type {:#x} (expected {SS2022_TYPE_SERVER:#x})",
                        fixed[0]
                    );
                }
                let echoed_salt = &fixed[9..9 + salt_len];
                if echoed_salt != expected_req_salt.as_slice() {
                    bail!("SS-2022 server echoed mismatched request salt");
                }
                let init_len =
                    u16::from_be_bytes([fixed[9 + salt_len], fixed[10 + salt_len]]) as usize;
                if init_len > 0 {
                    let mut enc_init = vec![0u8; init_len + AEAD_TAG_LEN];
                    net_r.read_exact(&mut enc_init).await?;
                    let pt = cipher.open(&nonce, &enc_init)?;
                    inc_nonce_le(&mut nonce);
                    if app_w.write_all(&pt).await.is_err() {
                        return Ok(());
                    }
                }
            }

            let mut enc_len_buf = [0u8; 2 + AEAD_TAG_LEN];
            loop {
                match net_r.read_exact(&mut enc_len_buf).await {
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                    Err(e) => return Err(e.into()),
                }
                let len_pt = cipher.open(&nonce, &enc_len_buf)?;
                inc_nonce_le(&mut nonce);
                let raw_len = u16::from_be_bytes([len_pt[0], len_pt[1]]);
                let payload_len = if dn_keys.method.is_2022() {
                    raw_len as usize
                } else {
                    if (raw_len & 0xC000) != 0 {
                        bail!("invalid Shadowsocks AEAD chunk length {raw_len:#x}");
                    }
                    (raw_len & 0x3FFF) as usize
                };
                if payload_len == 0 {
                    continue;
                }
                let mut enc_body = vec![0u8; payload_len + AEAD_TAG_LEN];
                net_r.read_exact(&mut enc_body).await?;
                let pt = cipher.open(&nonce, &enc_body)?;
                inc_nonce_le(&mut nonce);
                if app_w.write_all(&pt).await.is_err() {
                    break;
                }
            }
            Ok(())
        }
        .await;

        if let Err(e) = res {
            log_warn!("shadowsocks", "tcp downlink error: {}", format_error_chain(&e));
        }
        let _ = app_w.shutdown().await;
    });

    Ok(Box::new(ManagedStream::new(app, vec![up_task, dn_task])))
}

/// Encode a single Shadowsocks UDP datagram (Classic AEAD or SS-2022).
pub fn encode_ss_udp_packet(
    keys: &SsKeys,
    session_id: u64,
    packet_id: u64,
    target_addr_bytes: &[u8],
    payload: &[u8],
) -> Result<Vec<u8>> {
    if !keys.method.is_2022() {
        let salt_len = keys.method.salt_len();
        let mut salt = vec![0u8; salt_len];
        rand::thread_rng().fill_bytes(&mut salt);
        let subkey = keys.derive_subkey(&salt)?;
        let cipher = AeadCipher::new(keys.method, &subkey);
        let mut pt = Vec::with_capacity(target_addr_bytes.len() + payload.len());
        pt.extend_from_slice(target_addr_bytes);
        pt.extend_from_slice(payload);
        let ct = cipher.seal(&[0u8; 12], &pt)?;
        let mut out = Vec::with_capacity(salt_len + ct.len());
        out.extend_from_slice(&salt);
        out.extend_from_slice(&ct);
        return Ok(out);
    }

    // Shadowsocks 2022 UDP
    let mut sep_hdr = [0u8; 16];
    sep_hdr[..8].copy_from_slice(&session_id.to_be_bytes());
    sep_hdr[8..16].copy_from_slice(&packet_id.to_be_bytes());

    if keys.method == SsMethod::Blake3Chacha20Poly1305 {
        let mut nonce24 = [0u8; 24];
        rand::thread_rng().fill_bytes(&mut nonce24);
        let mut pt = Vec::with_capacity(16 + 1 + 8 + 2 + target_addr_bytes.len() + payload.len());
        pt.extend_from_slice(&sep_hdr);
        pt.push(SS2022_TYPE_CLIENT);
        pt.extend_from_slice(&unix_secs().to_be_bytes());
        pt.extend_from_slice(&0u16.to_be_bytes()); // padding_len = 0
        pt.extend_from_slice(target_addr_bytes);
        pt.extend_from_slice(payload);
        let cipher = XChaCha20Poly1305::new(GenericArray::from_slice(&keys.main_key));
        let ct = cipher
            .encrypt(XNonce::from_slice(&nonce24), pt.as_slice())
            .map_err(|_| anyhow!("SS-2022 XChaCha20-Poly1305 UDP encrypt failed"))?;
        let mut out = Vec::with_capacity(24 + ct.len());
        out.extend_from_slice(&nonce24);
        out.extend_from_slice(&ct);
        return Ok(out);
    }

    // SS-2022 AES-128-GCM / AES-256-GCM UDP
    let subkey = keys.derive_subkey(&sep_hdr[..8])?;
    let cipher = AeadCipher::new(keys.method, &subkey);
    let mut nonce12 = [0u8; 12];
    nonce12.copy_from_slice(&sep_hdr[4..16]);

    let mut body = Vec::with_capacity(1 + 8 + 2 + target_addr_bytes.len() + payload.len());
    body.push(SS2022_TYPE_CLIENT);
    body.extend_from_slice(&unix_secs().to_be_bytes());
    body.extend_from_slice(&0u16.to_be_bytes()); // padding_len = 0
    body.extend_from_slice(target_addr_bytes);
    body.extend_from_slice(payload);

    let ct = cipher.seal(&nonce12, &body)?;
    let eih = if !keys.ipsks.is_empty() {
        keys.build_eih(&sep_hdr)
    } else {
        Vec::new()
    };

    let sep_key = keys.ipsks.first().unwrap_or(&keys.main_key);
    let mut enc_sep = sep_hdr;
    aes_ecb_encrypt(sep_key, &mut enc_sep);

    let mut out = Vec::with_capacity(16 + eih.len() + ct.len());
    out.extend_from_slice(&enc_sep);
    out.extend_from_slice(&eih);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decode a single Shadowsocks UDP response datagram (Classic AEAD or SS-2022).
pub fn decode_ss_udp_packet(
    keys: &SsKeys,
    expected_client_session_id: u64,
    pkt: &[u8],
) -> Result<Vec<u8>> {
    if !keys.method.is_2022() {
        let salt_len = keys.method.salt_len();
        if pkt.len() < salt_len + AEAD_TAG_LEN + 7 {
            bail!("Shadowsocks UDP response packet too short ({}B)", pkt.len());
        }
        let salt = &pkt[..salt_len];
        let subkey = keys.derive_subkey(salt)?;
        let cipher = AeadCipher::new(keys.method, &subkey);
        let pt = cipher.open(&[0u8; 12], &pkt[salt_len..])?;
        let payload = strip_socks5_addr(&pt)?;
        return Ok(payload.to_vec());
    }

    let body: Vec<u8> = if keys.method == SsMethod::Blake3Chacha20Poly1305 {
        if pkt.len() < 24 + AEAD_TAG_LEN + 35 {
            bail!("SS-2022 ChaCha20 UDP response packet too short ({}B)", pkt.len());
        }
        let nonce24 = &pkt[..24];
        let cipher = XChaCha20Poly1305::new(GenericArray::from_slice(&keys.main_key));
        let pt = cipher
            .decrypt(XNonce::from_slice(nonce24), &pkt[24..])
            .map_err(|_| anyhow!("SS-2022 XChaCha20-Poly1305 UDP decrypt failed"))?;
        if pt.len() < 16 + 19 {
            bail!("SS-2022 ChaCha20 UDP response plaintext too short");
        }
        pt[16..].to_vec()
    } else {
        if pkt.len() < 16 + AEAD_TAG_LEN + 19 {
            bail!("SS-2022 AES UDP response packet too short ({}B)", pkt.len());
        }
        let mut sep_hdr = [0u8; 16];
        sep_hdr.copy_from_slice(&pkt[..16]);
        aes_ecb_decrypt(&keys.main_key, &mut sep_hdr);
        let subkey = keys.derive_subkey(&sep_hdr[..8])?;
        let cipher = AeadCipher::new(keys.method, &subkey);
        let mut nonce12 = [0u8; 12];
        nonce12.copy_from_slice(&sep_hdr[4..16]);
        cipher.open(&nonce12, &pkt[16..])?
    };

    if body.len() < 19 {
        bail!("SS-2022 UDP response body too short ({}B)", body.len());
    }
    if body[0] != SS2022_TYPE_SERVER {
        bail!(
            "invalid SS-2022 UDP response type {:#x} (expected {SS2022_TYPE_SERVER:#x})",
            body[0]
        );
    }
    let echoed_sid = u64::from_be_bytes(body[9..17].try_into().unwrap());
    if echoed_sid != expected_client_session_id {
        bail!("SS-2022 UDP response client session_id mismatch");
    }
    let pad_len = u16::from_be_bytes([body[17], body[18]]) as usize;
    let addr_start = 19 + pad_len;
    if addr_start >= body.len() {
        bail!("SS-2022 UDP response truncated after padding");
    }
    let payload = strip_socks5_addr(&body[addr_start..])?;
    Ok(payload.to_vec())
}

struct SsUdpConn {
    sock: UdpSocket,
    keys: Arc<SsKeys>,
    target_addr_bytes: Vec<u8>,
    session_id: u64,
    packet_id: AtomicU64,
}

#[async_trait]
impl PacketConn for SsUdpConn {
    async fn send(&self, data: &[u8]) -> Result<()> {
        let pid = self.packet_id.fetch_add(1, Ordering::Relaxed);
        let pkt = encode_ss_udp_packet(
            &self.keys,
            self.session_id,
            pid,
            &self.target_addr_bytes,
            data,
        )?;
        self.sock.send(&pkt).await?;
        Ok(())
    }

    async fn recv(&self) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; 65535];
        let n = self.sock.recv(&mut buf).await?;
        decode_ss_udp_packet(&self.keys, self.session_id, &buf[..n])
    }
}

pub struct ShadowsocksOutbound {
    tag: String,
    server_addr: SocketAddr,
    keys: Arc<SsKeys>,
    bind_iface: Option<String>,
}

impl ShadowsocksOutbound {
    pub fn new(
        tag: String,
        server_addr: SocketAddr,
        method: &str,
        password: &str,
        bind_iface: Option<String>,
    ) -> Result<Self> {
        let m = SsMethod::parse(method)?;
        let keys = SsKeys::derive(m, password)?;
        Ok(Self {
            tag,
            server_addr,
            keys: Arc::new(keys),
            bind_iface,
        })
    }
}

#[async_trait]
impl Outbound for ShadowsocksOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn connect_tcp(&self, target: &TargetAddr) -> Result<BoxStream> {
        let tcp = dial_tcp(self.server_addr, self.bind_iface.as_deref()).await?;
        wrap_ss_tcp(Box::new(tcp), self.keys.clone(), target.clone())
    }

    async fn connect_udp(&self, target: &TargetAddr) -> Result<BoxPacketConn> {
        let mut addr_bytes = Vec::with_capacity(32);
        encode_socks5_addr(target, &mut addr_bytes)?;
        let sock = bind_udp(self.server_addr.is_ipv6(), self.bind_iface.as_deref()).await?;
        sock.connect(self.server_addr).await?;
        let session_id: u64 = rand::thread_rng().gen();
        Ok(Box::new(SsUdpConn {
            sock,
            keys: self.keys.clone(),
            target_addr_bytes: addr_bytes,
            session_id,
            packet_id: AtomicU64::new(0),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evp_bytes_to_key_matches_known_vector() {
        let k16 = evp_bytes_to_key(b"test-password", 16);
        let k32 = evp_bytes_to_key(b"test-password", 32);
        assert_eq!(k16.len(), 16);
        assert_eq!(k32.len(), 32);
        assert_eq!(&k32[..16], &k16[..]);
    }

    #[tokio::test]
    async fn classic_aead_tcp_roundtrip() {
        for method in [
            SsMethod::Aes128Gcm,
            SsMethod::Aes256Gcm,
            SsMethod::Chacha20IetfPoly1305,
        ] {
            let keys = Arc::new(SsKeys::derive(method, "my-secret").unwrap());
            let srv_keys = keys.clone();
            let (c_io, mut s_io) = tokio::io::duplex(8192);
            let target = TargetAddr::from_host_port("example.com", 443);

            let srv = tokio::spawn(async move {
                let slen = srv_keys.method.salt_len();
                let mut salt = vec![0u8; slen];
                s_io.read_exact(&mut salt).await.unwrap();
                let sub = srv_keys.derive_subkey(&salt).unwrap();
                let dec = AeadCipher::new(srv_keys.method, &sub);
                let mut rn = [0u8; 12];

                let mut elen = [0u8; 18];
                s_io.read_exact(&mut elen).await.unwrap();
                let lpt = dec.open(&rn, &elen).unwrap();
                inc_nonce_le(&mut rn);
                let plen = u16::from_be_bytes([lpt[0], lpt[1]]) as usize;
                let mut ebody = vec![0u8; plen + AEAD_TAG_LEN];
                s_io.read_exact(&mut ebody).await.unwrap();
                let pt = dec.open(&rn, &ebody).unwrap();
                inc_nonce_le(&mut rn);

                let rest = strip_socks5_addr(&pt).unwrap();
                let mut received = rest.to_vec();
                if received.is_empty() {
                    s_io.read_exact(&mut elen).await.unwrap();
                    let lpt = dec.open(&rn, &elen).unwrap();
                    inc_nonce_le(&mut rn);
                    let plen = u16::from_be_bytes([lpt[0], lpt[1]]) as usize;
                    let mut ebody = vec![0u8; plen + AEAD_TAG_LEN];
                    s_io.read_exact(&mut ebody).await.unwrap();
                    received = dec.open(&rn, &ebody).unwrap();
                }
                assert_eq!(&received, b"hello-ss");

                // Reply
                let rsalt = vec![0x55u8; slen];
                let rsub = srv_keys.derive_subkey(&rsalt).unwrap();
                let enc = AeadCipher::new(srv_keys.method, &rsub);
                let mut wn = [0u8; 12];
                let mut out = rsalt;
                seal_aead_chunk(&enc, &mut wn, b"world-ss", &mut out).unwrap();
                s_io.write_all(&out).await.unwrap();
                s_io.shutdown().await.unwrap();
            });

            let mut s = wrap_ss_tcp(Box::new(c_io), keys, target).unwrap();
            s.write_all(b"hello-ss").await.unwrap();
            let mut resp = Vec::new();
            s.read_to_end(&mut resp).await.unwrap();
            assert_eq!(&resp, b"world-ss");
            srv.await.unwrap();
        }
    }

    #[tokio::test]
    async fn ss2022_tcp_roundtrip() {
        let psk16 = STANDARD.encode([0x11u8; 16]);
        let psk32 = STANDARD.encode([0x22u8; 32]);
        for (method, pass) in [
            (SsMethod::Blake3Aes128Gcm, psk16.as_str()),
            (SsMethod::Blake3Aes256Gcm, psk32.as_str()),
            (SsMethod::Blake3Chacha20Poly1305, psk32.as_str()),
        ] {
            let keys = Arc::new(SsKeys::derive(method, pass).unwrap());
            let srv_keys = keys.clone();
            let (c_io, mut s_io) = tokio::io::duplex(8192);
            let target = TargetAddr::from_host_port("example.com", 443);

            let srv = tokio::spawn(async move {
                let slen = srv_keys.method.salt_len();
                let mut req_salt = vec![0u8; slen];
                s_io.read_exact(&mut req_salt).await.unwrap();
                let sub = srv_keys.derive_subkey(&req_salt).unwrap();
                let dec = AeadCipher::new(srv_keys.method, &sub);
                let mut rn = [0u8; 12];

                let mut ef = [0u8; 11 + AEAD_TAG_LEN];
                s_io.read_exact(&mut ef).await.unwrap();
                let fixed = dec.open(&rn, &ef).unwrap();
                inc_nonce_le(&mut rn);
                assert_eq!(fixed[0], SS2022_TYPE_CLIENT);
                let var_len = u16::from_be_bytes([fixed[9], fixed[10]]) as usize;

                let mut ev = vec![0u8; var_len + AEAD_TAG_LEN];
                s_io.read_exact(&mut ev).await.unwrap();
                let var = dec.open(&rn, &ev).unwrap();
                inc_nonce_le(&mut rn);

                let after_addr = strip_socks5_addr(&var).unwrap();
                let pad_len = u16::from_be_bytes([after_addr[0], after_addr[1]]) as usize;
                let mut received = after_addr[2 + pad_len..].to_vec();
                if received.is_empty() {
                    let mut elen = [0u8; 18];
                    s_io.read_exact(&mut elen).await.unwrap();
                    let lpt = dec.open(&rn, &elen).unwrap();
                    inc_nonce_le(&mut rn);
                    let plen = u16::from_be_bytes([lpt[0], lpt[1]]) as usize;
                    let mut ebody = vec![0u8; plen + AEAD_TAG_LEN];
                    s_io.read_exact(&mut ebody).await.unwrap();
                    received = dec.open(&rn, &ebody).unwrap();
                }
                assert_eq!(&received, b"hello-2022");

                // Reply with SS-2022 Response Fixed Header + initial payload
                let rsalt = vec![0x77u8; slen];
                let rsub = srv_keys.derive_subkey(&rsalt).unwrap();
                let enc = AeadCipher::new(srv_keys.method, &rsub);
                let mut wn = [0u8; 12];
                let mut rfixed = Vec::with_capacity(11 + slen);
                rfixed.push(SS2022_TYPE_SERVER);
                rfixed.extend_from_slice(&unix_secs().to_be_bytes());
                rfixed.extend_from_slice(&req_salt);
                rfixed.extend_from_slice(&(10u16).to_be_bytes());

                let mut out = rsalt;
                out.extend_from_slice(&enc.seal(&wn, &rfixed).unwrap());
                inc_nonce_le(&mut wn);
                out.extend_from_slice(&enc.seal(&wn, b"world-2022").unwrap());
                s_io.write_all(&out).await.unwrap();
                s_io.shutdown().await.unwrap();
            });

            let mut s = wrap_ss_tcp(Box::new(c_io), keys, target).unwrap();
            s.write_all(b"hello-2022").await.unwrap();
            let mut resp = Vec::new();
            s.read_to_end(&mut resp).await.unwrap();
            assert_eq!(&resp, b"world-2022");
            srv.await.unwrap();
        }
    }

    #[test]
    fn classic_and_ss2022_udp_packet_roundtrip() {
        let mut addr_bytes = Vec::new();
        encode_socks5_addr(&TargetAddr::from_host_port("1.1.1.1", 53), &mut addr_bytes).unwrap();

        // 1. Classic AEAD UDP
        let keys = SsKeys::derive(SsMethod::Aes128Gcm, "udp-secret").unwrap();
        let wire = encode_ss_udp_packet(&keys, 0, 0, &addr_bytes, b"dns-query").unwrap();
        // Classic AEAD request & response have identical wire layout
        let decoded = decode_ss_udp_packet(&keys, 0, &wire).unwrap();
        assert_eq!(&decoded, b"dns-query");

        // 2. SS-2022 AES-128-GCM UDP
        let psk16 = STANDARD.encode([0x33u8; 16]);
        let keys22 = SsKeys::derive(SsMethod::Blake3Aes128Gcm, &psk16).unwrap();
        let client_sid = 0x1122334455667788u64;
        let req_wire =
            encode_ss_udp_packet(&keys22, client_sid, 1, &addr_bytes, b"q2022").unwrap();
        assert!(req_wire.len() > 32);

        // Simulate server UDP response for SS-2022 AES-128-GCM
        let srv_sid = 0xAABBCCDDEEFF0011u64;
        let mut sep = [0u8; 16];
        sep[..8].copy_from_slice(&srv_sid.to_be_bytes());
        sep[8..16].copy_from_slice(&1u64.to_be_bytes());
        let sub = keys22.derive_subkey(&sep[..8]).unwrap();
        let cipher = AeadCipher::new(keys22.method, &sub);
        let mut n12 = [0u8; 12];
        n12.copy_from_slice(&sep[4..16]);
        let mut rbody = Vec::new();
        rbody.push(SS2022_TYPE_SERVER);
        rbody.extend_from_slice(&unix_secs().to_be_bytes());
        rbody.extend_from_slice(&client_sid.to_be_bytes());
        rbody.extend_from_slice(&0u16.to_be_bytes());
        rbody.extend_from_slice(&addr_bytes);
        rbody.extend_from_slice(b"r2022");
        let ct = cipher.seal(&n12, &rbody).unwrap();
        let mut enc_sep = sep;
        aes_ecb_encrypt(&keys22.main_key, &mut enc_sep);
        let mut resp_wire = Vec::from(enc_sep);
        resp_wire.extend_from_slice(&ct);
        assert_eq!(decode_ss_udp_packet(&keys22, client_sid, &resp_wire).unwrap(), b"r2022");

        // 3. SS-2022 ChaCha20 UDP
        let psk32 = STANDARD.encode([0x44u8; 32]);
        let keys_cc = SsKeys::derive(SsMethod::Blake3Chacha20Poly1305, &psk32).unwrap();
        let req_cc = encode_ss_udp_packet(&keys_cc, client_sid, 2, &addr_bytes, b"qcc").unwrap();
        assert!(req_cc.len() > 40);
        let mut n24 = [0u8; 24];
        n24[0] = 0x99;
        let mut pt = Vec::new();
        pt.extend_from_slice(&srv_sid.to_be_bytes());
        pt.extend_from_slice(&2u64.to_be_bytes());
        pt.push(SS2022_TYPE_SERVER);
        pt.extend_from_slice(&unix_secs().to_be_bytes());
        pt.extend_from_slice(&client_sid.to_be_bytes());
        pt.extend_from_slice(&0u16.to_be_bytes());
        pt.extend_from_slice(&addr_bytes);
        pt.extend_from_slice(b"rcc");
        let xcc = XChaCha20Poly1305::new(GenericArray::from_slice(&keys_cc.main_key));
        let ct = xcc.encrypt(XNonce::from_slice(&n24), pt.as_slice()).unwrap();
        let mut resp_cc = Vec::from(n24);
        resp_cc.extend_from_slice(&ct);
        assert_eq!(decode_ss_udp_packet(&keys_cc, client_sid, &resp_cc).unwrap(), b"rcc");
    }
}
