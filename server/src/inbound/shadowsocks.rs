//! 100% pure-Rust Shadowsocks 2022 (SIP022 BLAKE3 + multi-user EIH) TCP server inbound.
//! Supports `2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`, and
//! `2022-blake3-chacha20-poly1305`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aes::cipher::{generic_array::GenericArray, BlockDecrypt};
use aes::{Aes128, Aes256};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use anyhow::{anyhow, bail, Result};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use chacha20poly1305::ChaCha20Poly1305;
use dashmap::DashMap;
use rand::RngCore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::inbound::ServerContext;
use crate::model::{InboundConfig, UserRecord};
use crate::net_util::{dial_target, TargetAddr};
use crate::syn_fp::ResolvedNatDevice;

const SS2022_TYPE_CLIENT: u8 = 0x00;
const SS2022_TYPE_SERVER: u8 = 0x01;
const SS2022_SUBKEY_CONTEXT: &str = "shadowsocks 2022 session subkey";
const MAX_CHUNK: usize = 0x3FFF;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Ss2022Method {
    Aes128Gcm,
    Aes256Gcm,
    Chacha20Poly1305,
}

impl Ss2022Method {
    fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "2022-blake3-aes-128-gcm" => Ok(Self::Aes128Gcm),
            "2022-blake3-aes-256-gcm" => Ok(Self::Aes256Gcm),
            "2022-blake3-chacha20-poly1305" => Ok(Self::Chacha20Poly1305),
            other => bail!("unsupported SS-2022 method '{other}'"),
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::Chacha20Poly1305 => 32,
        }
    }

    fn supports_eih(self) -> bool {
        matches!(self, Self::Aes128Gcm | Self::Aes256Gcm)
    }
}

/// Derive a deterministic `klen`-byte SS-2022 user PSK from `user.password`
/// (and format it as Base64 for `ss://` share links `server_psk:user_psk`).
pub fn derive_user_ss2022_psk(password: &str, method: &str) -> (Vec<u8>, String) {
    let klen = if method.contains("128") { 16 } else { 32 };
    let derived = blake3::derive_key("rcore-ss2022-user-psk", password.as_bytes());
    let key = derived[..klen].to_vec();
    let b64 = STANDARD.encode(&key);
    (key, b64)
}

fn decode_b64(s: &str) -> Option<Vec<u8>> {
    let t = s.trim();
    STANDARD
        .decode(t)
        .or_else(|_| STANDARD_NO_PAD.decode(t))
        .or_else(|_| URL_SAFE.decode(t))
        .or_else(|_| URL_SAFE_NO_PAD.decode(t))
        .ok()
}

fn aes_ecb_decrypt(key: &[u8], block: &mut [u8; 16]) {
    match key.len() {
        16 => Aes128::new(GenericArray::from_slice(key))
            .decrypt_block(GenericArray::from_mut_slice(block)),
        32 => Aes256::new(GenericArray::from_slice(key))
            .decrypt_block(GenericArray::from_mut_slice(block)),
        _ => {}
    }
}

fn derive_subkey(psk: &[u8], salt: &[u8], klen: usize) -> Vec<u8> {
    let mut mat = Vec::with_capacity(psk.len() + salt.len());
    mat.extend_from_slice(psk);
    mat.extend_from_slice(salt);
    blake3::derive_key(SS2022_SUBKEY_CONTEXT, &mat)[..klen].to_vec()
}

enum AeadBox {
    Aes128(Box<Aes128Gcm>),
    Aes256(Box<Aes256Gcm>),
    Chacha(Box<ChaCha20Poly1305>),
}

struct SsStreamCipher {
    aead: AeadBox,
    nonce: u64,
}

impl SsStreamCipher {
    fn new(method: Ss2022Method, subkey: &[u8]) -> Self {
        let aead = match method {
            Ss2022Method::Aes128Gcm => {
                AeadBox::Aes128(Box::new(Aes128Gcm::new(GenericArray::from_slice(subkey))))
            }
            Ss2022Method::Aes256Gcm => {
                AeadBox::Aes256(Box::new(Aes256Gcm::new(GenericArray::from_slice(subkey))))
            }
            Ss2022Method::Chacha20Poly1305 => {
                AeadBox::Chacha(Box::new(ChaCha20Poly1305::new(GenericArray::from_slice(subkey))))
            }
        };
        Self { aead, nonce: 0 }
    }

    fn next_nonce(&mut self) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[..8].copy_from_slice(&self.nonce.to_le_bytes());
        self.nonce = self.nonce.wrapping_add(1);
        n
    }

    fn seal(&mut self, pt: &[u8]) -> Result<Vec<u8>> {
        let n = self.next_nonce();
        let ng = GenericArray::from_slice(&n);
        match &self.aead {
            AeadBox::Aes128(c) => c.encrypt(ng, pt),
            AeadBox::Aes256(c) => c.encrypt(ng, pt),
            AeadBox::Chacha(c) => c.encrypt(ng, pt),
        }
        .map_err(|_| anyhow!("ss2022 seal failed"))
    }

    fn open(&mut self, ct: &[u8]) -> Result<Vec<u8>> {
        let n = self.next_nonce();
        let ng = GenericArray::from_slice(&n);
        match &self.aead {
            AeadBox::Aes128(c) => c.decrypt(ng, ct),
            AeadBox::Aes256(c) => c.decrypt(ng, ct),
            AeadBox::Chacha(c) => c.decrypt(ng, ct),
        }
        .map_err(|_| anyhow!("ss2022 open failed"))
    }
}

fn parse_socks5_addr_slice(buf: &[u8]) -> Option<(TargetAddr, usize)> {
    let atyp = *buf.first()?;
    match atyp {
        0x01 if buf.len() >= 7 => {
            let ip = IpAddr::V4(Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]));
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Some((TargetAddr::Ip(SocketAddr::new(ip, port)), 7))
        }
        0x04 if buf.len() >= 19 => {
            let mut ip_b = [0u8; 16];
            ip_b.copy_from_slice(&buf[1..17]);
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Some((TargetAddr::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip_b)), port)), 19))
        }
        0x03 if buf.len() >= 2 => {
            let dlen = buf[1] as usize;
            if buf.len() < 2 + dlen + 2 {
                return None;
            }
            let host = std::str::from_utf8(&buf[2..2 + dlen]).ok()?.to_string();
            let port = u16::from_be_bytes([buf[2 + dlen], buf[3 + dlen]]);
            Some((TargetAddr::Domain(host, port), 4 + dlen))
        }
        _ => None,
    }
}

fn check_and_record_ss2022_salt(salt: &[u8]) -> bool {
    static CACHE: OnceLock<DashMap<Vec<u8>, Instant>> = OnceLock::new();
    let map = CACHE.get_or_init(DashMap::new);
    let now = Instant::now();
    if map.len() > 4096 {
        map.retain(|_, ts| now.duration_since(*ts) < Duration::from_secs(600));
    }
    if let Some(prev) = map.get(salt) {
        if now.duration_since(*prev) < Duration::from_secs(600) {
            return false;
        }
    }
    map.insert(salt.to_vec(), now);
    true
}

pub async fn handle_ss2022(
    ctx: Arc<ServerContext>,
    inb: InboundConfig,
    mut stream: crate::net_util::BoxStream,
    peer: SocketAddr,
    nat_dev: ResolvedNatDevice,
) {
    let method = match Ss2022Method::parse(&inb.ss_method) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("[ss2022] '{}' config error: {e}", inb.tag);
            return;
        }
    };
    let klen = method.key_len();
    let Some(server_psk) = decode_b64(&inb.ss_server_key).filter(|k| k.len() == klen) else {
        eprintln!(
            "[ss2022] '{}' invalid server_key (must decode to {klen} bytes for {})",
            inb.tag, inb.ss_method
        );
        return;
    };

    // 1. Read client request salt (`klen` bytes)
    let mut req_salt = vec![0u8; klen];
    if !tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut req_salt))
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false)
    {
        return;
    }

    // 2. Multi-user EIH (16 bytes) for AES-128/256-GCM, or single-user PSK for ChaCha20
    let (user, user_psk): (UserRecord, Vec<u8>) = if method.supports_eih() {
        let mut eih = [0u8; 16];
        if stream.read_exact(&mut eih).await.is_err() {
            return;
        }
        aes_ecb_decrypt(&server_psk, &mut eih);
        for j in 0..16 {
            eih[j] ^= req_salt[j];
        }

        // Match decrypted uPSK hash prefix across all enabled users
        let users = ctx.store.read(|s| s.users.clone());
        let mut found = None;
        for u in users {
            if !u.enabled {
                continue;
            }
            let (upsk, _) = derive_user_ss2022_psk(&u.password, &inb.ss_method);
            let h = blake3::hash(&upsk);
            if h.as_bytes()[..16] == eih {
                found = Some((u, upsk));
                break;
            }
        }
        match found {
            Some(pair) => pair,
            None => {
                eprintln!("[ss2022] '{}' unknown EIH user from {peer}", inb.tag);
                return;
            }
        }
    } else {
        // ChaCha20-Poly1305: single-PSK mode -> prefer first enabled user allowed on this inbound
        let found = ctx.store.read(|s| {
            s.users
                .iter()
                .find(|u| u.enabled && u.is_inbound_allowed(&inb.tag))
                .or_else(|| s.users.iter().find(|u| u.enabled))
                .cloned()
        });
        let Some(u) = found else {
            eprintln!("[ss2022] '{}' no enabled user configured for ChaCha20 inbound", inb.tag);
            return;
        };
        (u, server_psk.clone())
    };

    let req_subkey = derive_subkey(&user_psk, &req_salt, klen);
    let mut dec = SsStreamCipher::new(method, &req_subkey);

    // 3. Read & decrypt Fixed Header (11B plaintext + 16B tag = 27B): type(1) + ts(8) + var_len(2)
    let mut fixed_ct = [0u8; 27];
    if stream.read_exact(&mut fixed_ct).await.is_err() {
        return;
    }
    let fixed_pt = match dec.open(&fixed_ct) {
        Ok(pt) => pt,
        Err(_) => {
            eprintln!("[ss2022] '{}' fixed-header AEAD auth failed from {peer}", inb.tag);
            return;
        }
    };
    if fixed_pt.len() != 11 || fixed_pt[0] != SS2022_TYPE_CLIENT {
        eprintln!("[ss2022] '{}' invalid fixed header type from {peer}", inb.tag);
        return;
    }
    let ts = u64::from_be_bytes([
        fixed_pt[1], fixed_pt[2], fixed_pt[3], fixed_pt[4], fixed_pt[5], fixed_pt[6], fixed_pt[7],
        fixed_pt[8],
    ]) as i64;
    let max_skew = ctx.store.read(|s| s.settings.max_clock_skew_secs);
    if max_skew > 0 {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let skew = (now - ts).abs();
        if skew > max_skew as i64 {
            eprintln!("[ss2022] '{}' rejected {peer}: clock skew {skew}s > {max_skew}s", inb.tag);
            return;
        }
    }
    if !check_and_record_ss2022_salt(&req_salt) {
        eprintln!("[ss2022] '{}' rejected replayed request salt from {peer}", inb.tag);
        return;
    }
    let var_len = u16::from_be_bytes([fixed_pt[9], fixed_pt[10]]) as usize;
    // SIP022 variable header holds SOCKS5_ADDR + pad_len(2) + padding(0..=900) + initial payload
    // (modern PQ TLS 1.3 ClientHellos + padding routinely exceed 2 KB!).
    if var_len < 7 {
        eprintln!("[ss2022] '{}' invalid var_len {var_len} from {peer}", inb.tag);
        return;
    }

    // 4. Read & decrypt Variable Header (SOCKS5_ADDR + pad_len(2) + padding + initial payload)
    let mut var_ct = vec![0u8; var_len + 16];
    if stream.read_exact(&mut var_ct).await.is_err() {
        return;
    }
    let var_pt = match dec.open(&var_ct) {
        Ok(pt) => pt,
        Err(_) => {
            eprintln!("[ss2022] '{}' variable-header AEAD auth failed from {peer}", inb.tag);
            return;
        }
    };
    let Some((target, addr_used)) = parse_socks5_addr_slice(&var_pt) else {
        eprintln!("[ss2022] '{}' invalid SOCKS5 address in variable header from {peer}", inb.tag);
        return;
    };
    if var_pt.len() < addr_used + 2 {
        return;
    }
    let pad_len = u16::from_be_bytes([var_pt[addr_used], var_pt[addr_used + 1]]) as usize;
    let payload_start = addr_used + 2 + pad_len;
    if payload_start > var_pt.len() {
        eprintln!("[ss2022] '{}' pad_len {pad_len} exceeds variable header from {peer}", inb.tag);
        return;
    }
    let init_payload = var_pt[payload_start..].to_vec();

    let user_outbound = user.outbound_tag.clone();
    let guard = match ctx.admit_user(
        user,
        None,
        &inb,
        peer,
        &nat_dev,
        target.display(),
        None,
    ) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("[ss2022] '{}' rejected {peer}: {e}", inb.tag);
            return;
        }
    };

    let (routing, outbounds) = ctx
        .store
        .read(|s| (s.routing.clone(), s.outbounds.clone()));

    let mut remote = match dial_target(&target, None, false, &routing, &outbounds, &user_outbound).await {
        Ok(r) => r,
        Err(e) => {
            eprintln!(
                "[ss2022] '{}' dial {} failed for {peer}: {e:#}",
                inb.tag,
                target.display()
            );
            return;
        }
    };

    if !init_payload.is_empty() {
        if remote.write_all(&init_payload).await.is_err() {
            return;
        }
        guard.record_up(init_payload.len() as u64);
    }

    // Prepare server response salt & cipher
    let mut resp_salt = vec![0u8; klen];
    rand::thread_rng().fill_bytes(&mut resp_salt);
    let resp_subkey = derive_subkey(&user_psk, &resp_salt, klen);
    let mut enc = SsStreamCipher::new(method, &resp_subkey);

    let (mut cr, mut cw) = tokio::io::split(stream);
    let (mut rr, mut rw) = tokio::io::split(remote);
    let mut cancel_up = guard.cancel_rx.clone();
    let mut cancel_dn = guard.cancel_rx.clone();

    let up = async {
        let mut len_ct = [0u8; 18]; // 2B len + 16B tag
        loop {
            let ok = tokio::select! {
                biased;
                _ = cancel_up.changed() => {
                    if *cancel_up.borrow() { break; }
                    continue;
                }
                res = cr.read_exact(&mut len_ct) => res.is_ok(),
            };
            if !ok {
                break;
            }
            let Ok(len_pt) = dec.open(&len_ct) else {
                break;
            };
            let plen = u16::from_be_bytes([len_pt[0], len_pt[1]]) as usize;
            if plen == 0 || plen > MAX_CHUNK {
                break;
            }
            let mut body_ct = vec![0u8; plen + 16];
            if cr.read_exact(&mut body_ct).await.is_err() {
                break;
            }
            let Ok(pt) = dec.open(&body_ct) else {
                break;
            };
            guard.throttle(pt.len()).await;
            if rw.write_all(&pt).await.is_err() {
                break;
            }
            guard.record_up(pt.len() as u64);
        }
        let _ = rw.shutdown().await;
    };

    let dn = async {
        let mut buf = vec![0u8; MAX_CHUNK];
        let mut sent_header = false;
        loop {
            let n = tokio::select! {
                biased;
                _ = cancel_dn.changed() => {
                    if *cancel_dn.borrow() { break; }
                    continue;
                }
                res = rr.read(&mut buf) => match res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                }
            };
            guard.throttle(n).await;
            if !sent_header {
                // First downlink chunk carries response salt + fixed header (type=1, ts, req_salt, len) + body
                let ts_now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let mut fixed = Vec::with_capacity(1 + 8 + req_salt.len() + 2);
                fixed.push(SS2022_TYPE_SERVER);
                fixed.extend_from_slice(&ts_now.to_be_bytes());
                fixed.extend_from_slice(&req_salt);
                fixed.extend_from_slice(&(n as u16).to_be_bytes());
                let Ok(fixed_ct) = enc.seal(&fixed) else {
                    break;
                };
                let Ok(body_ct) = enc.seal(&buf[..n]) else {
                    break;
                };
                let mut wire = Vec::with_capacity(resp_salt.len() + fixed_ct.len() + body_ct.len());
                wire.extend_from_slice(&resp_salt);
                wire.extend_from_slice(&fixed_ct);
                wire.extend_from_slice(&body_ct);
                if cw.write_all(&wire).await.is_err() || cw.flush().await.is_err() {
                    break;
                }
                sent_header = true;
            } else {
                let Ok(len_ct) = enc.seal(&(n as u16).to_be_bytes()) else {
                    break;
                };
                let Ok(body_ct) = enc.seal(&buf[..n]) else {
                    break;
                };
                let mut wire = Vec::with_capacity(len_ct.len() + body_ct.len());
                wire.extend_from_slice(&len_ct);
                wire.extend_from_slice(&body_ct);
                if cw.write_all(&wire).await.is_err() {
                    break;
                }
            }
            guard.record_down(n as u64);
        }
        let _ = cw.shutdown().await;
    };

    tokio::join!(up, dn);
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::BlockEncrypt;

    #[test]
    fn ss2022_eih_and_stream_cipher_roundtrip() {
        for (method, name) in [
            (Ss2022Method::Aes128Gcm, "2022-blake3-aes-128-gcm"),
            (Ss2022Method::Aes256Gcm, "2022-blake3-aes-256-gcm"),
        ] {
            let klen = method.key_len();
            let server_psk = vec![0x33u8; klen];
            let (user_psk, _) = derive_user_ss2022_psk("test-user-pass", name);
            let req_salt = vec![0x55u8; klen];

            // Client builds EIH = AES-ECB(server_psk, BLAKE3(user_psk)[0..16] XOR req_salt[0..16])
            let h = blake3::hash(&user_psk);
            let mut eih = [0u8; 16];
            for j in 0..16 {
                eih[j] = h.as_bytes()[j] ^ req_salt[j];
            }
            match klen {
                16 => Aes128::new(GenericArray::from_slice(&server_psk))
                    .encrypt_block(GenericArray::from_mut_slice(&mut eih)),
                32 => Aes256::new(GenericArray::from_slice(&server_psk))
                    .encrypt_block(GenericArray::from_mut_slice(&mut eih)),
                _ => unreachable!(),
            }

            // Server decrypts EIH and verifies uPSK hash match
            aes_ecb_decrypt(&server_psk, &mut eih);
            for j in 0..16 {
                eih[j] ^= req_salt[j];
            }
            assert_eq!(&eih, &h.as_bytes()[..16]);

            // Stream cipher roundtrip (including >2KB variable header)
            let subkey = derive_subkey(&user_psk, &req_salt, klen);
            let mut enc = SsStreamCipher::new(method, &subkey);
            let mut dec = SsStreamCipher::new(method, &subkey);
            let large_var = vec![0xABu8; 3200];
            let ct = enc.seal(&large_var).unwrap();
            let pt = dec.open(&ct).unwrap();
            assert_eq!(pt, large_var);
        }
    }
}
