//! 100% pure-Rust VMess AEAD (alterId = 0) TCP + UDP server inbound.
//! Supports AES-128-GCM, ChaCha20-Poly1305, None, and SHAKE128 ChunkMasking
//! for full interoperability with `rcore`, Xray, sing-box, v2rayNG, and Shadowrocket.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aes::cipher::{generic_array::GenericArray, BlockDecrypt};
use aes::Aes128;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::Aes128Gcm;
use anyhow::{anyhow, bail, Result};
use chacha20poly1305::ChaCha20Poly1305;
use dashmap::DashMap;
use hmac::{Hmac, Mac};
use md5::Md5;
use rand::RngCore;
use sha2::{Digest, Sha256};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::Shake128;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use uuid::Uuid;

use crate::inbound::ServerContext;
use crate::model::{InboundConfig, RegisteredDevice, UserRecord};
use crate::net_util::{
    dial_target, is_private_ip, sniff_payload, BoxStream, PrefixedStream, TargetAddr,
};
use crate::syn_fp::ResolvedNatDevice;

const CMD_TCP: u8 = 0x01;
const CMD_UDP: u8 = 0x02;
const OPT_CHUNK_MASKING: u8 = 0x04;
const OPT_GLOBAL_PADDING: u8 = 0x08;
const MAX_CHUNK: usize = 8192;

// ============================================================================
// Nested HMAC-SHA256 KDF (exact match to Xray `vmess/aead/kdf.go`)
// ============================================================================

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).unwrap();
    hmac::Mac::update(&mut m, data);
    m.finalize().into_bytes().into()
}

fn nested_kdf(paths: &[&[u8]], data: &[u8]) -> [u8; 32] {
    match paths.split_last() {
        None => hmac_sha256(b"VMess AEAD KDF", data),
        Some((key, rest)) => {
            let mut k = [0u8; 64];
            if key.len() > 64 {
                k[..32].copy_from_slice(&nested_kdf(rest, key));
            } else {
                k[..key.len()].copy_from_slice(key);
            }
            let mut inner = Vec::with_capacity(64 + data.len());
            inner.extend(k.iter().map(|b| b ^ 0x36));
            inner.extend_from_slice(data);
            let ih = nested_kdf(rest, &inner);

            let mut outer = Vec::with_capacity(64 + 32);
            outer.extend(k.iter().map(|b| b ^ 0x5c));
            outer.extend_from_slice(&ih);
            nested_kdf(rest, &outer)
        }
    }
}

fn kdf(key: &[u8], paths: &[&[u8]]) -> [u8; 32] {
    nested_kdf(paths, key)
}

fn kdf16(key: &[u8], paths: &[&[u8]]) -> [u8; 16] {
    let mut out = [0u8; 16];
    out.copy_from_slice(&kdf(key, paths)[..16]);
    out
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

fn gcm_seal(key: &[u8; 16], nonce: &[u8], msg: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    Aes128Gcm::new(GenericArray::from_slice(key))
        .encrypt(GenericArray::from_slice(&nonce[..12]), Payload { msg, aad })
        .map_err(|_| anyhow!("vmess aes-gcm seal failed"))
}

fn gcm_open(key: &[u8; 16], nonce: &[u8], msg: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    Aes128Gcm::new(GenericArray::from_slice(key))
        .decrypt(GenericArray::from_slice(&nonce[..12]), Payload { msg, aad })
        .map_err(|_| anyhow!("vmess aes-gcm open failed"))
}

#[derive(Clone, Copy)]
enum Security {
    Aes128Gcm,
    Chacha20Poly1305,
    None,
}

impl Security {
    fn from_id(id: u8) -> Result<Self> {
        match id {
            0 | 3 => Ok(Self::Aes128Gcm),
            4 => Ok(Self::Chacha20Poly1305),
            5 | 6 => Ok(Self::None),
            other => bail!("unsupported VMess security id {other}"),
        }
    }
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
    masker: Option<sha3::Shake128Reader>,
    global_padding: bool,
}

impl ChunkCodec {
    fn new(
        sec: Security,
        key: &[u8; 16],
        iv: &[u8; 16],
        chunk_masking: bool,
        global_padding: bool,
    ) -> Self {
        let aead = match sec {
            Security::Aes128Gcm => {
                BodyAead::Aes(Box::new(Aes128Gcm::new(GenericArray::from_slice(key))))
            }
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
        let use_mask = chunk_masking || global_padding;
        let masker = if use_mask {
            let mut h = Shake128::default();
            h.update(iv);
            Some(h.finalize_xof())
        } else {
            None
        };
        Self {
            aead,
            iv: *iv,
            count: 0,
            masker,
            global_padding: global_padding && chunk_masking,
        }
    }

    fn next_mask(&mut self) -> u16 {
        if let Some(ref mut r) = self.masker {
            let mut b = [0u8; 2];
            r.read(&mut b);
            u16::from_be_bytes(b)
        } else {
            0
        }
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
            BodyAead::Aes(c) => c.encrypt(n, data).map_err(|_| anyhow!("chunk seal failed"))?,
            BodyAead::Chacha(c) => c.encrypt(n, data).map_err(|_| anyhow!("chunk seal failed"))?,
            BodyAead::Plain => data.to_vec(),
        };
        let pad_len = if self.global_padding {
            (self.next_mask() % 64) as usize
        } else {
            0
        };
        let mask = self.next_mask();
        let wire_len = ((ct.len() + pad_len) as u16) ^ mask;
        let mut out = Vec::with_capacity(2 + ct.len() + pad_len);
        out.extend_from_slice(&wire_len.to_be_bytes());
        out.extend_from_slice(&ct);
        if pad_len > 0 {
            let start = out.len();
            out.resize(start + pad_len, 0);
            rand::thread_rng().fill_bytes(&mut out[start..]);
        }
        Ok(out)
    }

    fn open(&mut self, data: &[u8], pad_len: usize) -> Result<Vec<u8>> {
        if data.len() < pad_len {
            bail!("VMess chunk shorter than global padding ({} < {pad_len})", data.len());
        }
        let ct = &data[..data.len() - pad_len];
        let n = self.next_nonce();
        let n = GenericArray::from_slice(&n);
        Ok(match &self.aead {
            BodyAead::Aes(c) => c.decrypt(n, ct).map_err(|_| anyhow!("chunk open failed"))?,
            BodyAead::Chacha(c) => c.decrypt(n, ct).map_err(|_| anyhow!("chunk open failed"))?,
            BodyAead::Plain => ct.to_vec(),
        })
    }

    /// Decode `(total_wire_len, pad_len)` for the next incoming VMess chunk.
    fn decode_sizes(&mut self, raw_len: u16) -> Result<(usize, usize)> {
        let pad_len = if self.global_padding {
            (self.next_mask() % 64) as usize
        } else {
            0
        };
        let total = (raw_len ^ self.next_mask()) as usize;
        if total < pad_len {
            bail!("invalid VMess padded chunk length {total} < {pad_len}");
        }
        Ok((total, pad_len))
    }
}

enum AuthMatch {
    Ok(UserRecord, Option<RegisteredDevice>, [u8; 16]),
    Replay { username: String },
    ClockSkew { username: String, skew_secs: i64 },
    NotFound,
}

fn check_and_record_auth_id(auth_id: [u8; 16]) -> bool {
    static CACHE: OnceLock<DashMap<[u8; 16], Instant>> = OnceLock::new();
    let map = CACHE.get_or_init(DashMap::new);
    let now = Instant::now();
    if map.len() > 4096 {
        map.retain(|_, ts| now.duration_since(*ts) < Duration::from_secs(600));
    }
    if let Some(prev) = map.get(&auth_id) {
        if now.duration_since(*prev) < Duration::from_secs(600) {
            return false;
        }
    }
    map.insert(auth_id, now);
    true
}

/// Match a 16-byte VMess AEAD `AuthID` against all enabled users (including per-device HWID UUIDs).
/// Cryptographically verifies AES-128 decryption + CRC32 + AuthID replay cache, and only
/// enforces timestamp skew when `max_clock_skew_secs > 0` (matching modern 3x-ui default `0`).
fn match_vmess_auth_id(
    ctx: &ServerContext,
    auth_id: &[u8; 16],
    max_clock_skew_secs: u64,
) -> AuthMatch {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    let mut skew_match: Option<(String, i64)> = None;
    let users = ctx.store.read(|s| s.users.clone());
    for u in users {
        if !u.enabled {
            continue;
        }
        let mut candidates: Vec<(Uuid, Option<RegisteredDevice>)> = Vec::new();
        if let Ok(primary) = Uuid::parse_str(&u.uuid) {
            candidates.push((primary, None));
        }
        for d in &u.devices {
            if let Ok(du) = Uuid::parse_str(&d.device_uuid) {
                candidates.push((du, Some(d.clone())));
            }
        }
        for (uuid, dev) in candidates {
            let ck = cmd_key(&uuid);
            let auth_key = kdf16(&ck, &[b"AES Auth ID Encryption".as_slice()]);
            let mut block = *auth_id;
            Aes128::new(GenericArray::from_slice(&auth_key))
                .decrypt_block(GenericArray::from_mut_slice(&mut block));
            let crc_actual = crc32fast::hash(&block[..12]);
            let crc_expected = u32::from_be_bytes([block[12], block[13], block[14], block[15]]);
            if crc_actual != crc_expected {
                continue;
            }
            let ts = u64::from_be_bytes([
                block[0], block[1], block[2], block[3], block[4], block[5], block[6], block[7],
            ]) as i64;
            let skew = now - ts;
            if max_clock_skew_secs == 0 || skew.abs() <= max_clock_skew_secs as i64 {
                if !check_and_record_auth_id(*auth_id) {
                    return AuthMatch::Replay {
                        username: u.username.clone(),
                    };
                }
                return AuthMatch::Ok(u, dev, ck);
            }
            skew_match = Some((u.username.clone(), skew));
        }
    }
    if let Some((username, skew_secs)) = skew_match {
        AuthMatch::ClockSkew {
            username,
            skew_secs,
        }
    } else {
        AuthMatch::NotFound
    }
}

pub async fn handle_vmess(
    ctx: std::sync::Arc<ServerContext>,
    inb: InboundConfig,
    mut stream: BoxStream,
    peer: SocketAddr,
    nat_dev: ResolvedNatDevice,
) {
    // 1. Read AuthID(16) + EncLen(18) + ConnNonce(8) = 42 bytes
    let mut prefix = [0u8; 42];
    if !tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut prefix))
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false)
    {
        return;
    }

    let mut auth_id = [0u8; 16];
    auth_id.copy_from_slice(&prefix[..16]);
    let enc_len = &prefix[16..34];
    let mut nonce = [0u8; 8];
    nonce.copy_from_slice(&prefix[34..42]);

    let max_skew = ctx.store.read(|s| s.settings.max_clock_skew_secs);
    let (user, device, ck) = match match_vmess_auth_id(&ctx, &auth_id, max_skew) {
        AuthMatch::Ok(u, d, ck) => (u, d, ck),
        AuthMatch::Replay { username } => {
            eprintln!(
                "[vmess] '{}' rejected replayed AuthID for '{}' from {peer}",
                inb.tag, username
            );
            return;
        }
        AuthMatch::ClockSkew {
            username,
            skew_secs,
        } => {
            eprintln!(
                "[vmess] '{}' rejected user '{}' from {peer}: clock skew {skew_secs}s exceeds ±{max_skew}s",
                inb.tag, username
            );
            return;
        }
        AuthMatch::NotFound => {
            eprintln!(
                "[vmess] '{}' rejected connection from {peer}: unknown UUID or invalid VMess AEAD AuthID",
                inb.tag
            );
            return;
        }
    };

    // 2. Decrypt header length
    let len_key = kdf16(&ck, &[b"VMess Header AEAD Key_Length".as_slice(), &auth_id, &nonce]);
    let len_iv = kdf(&ck, &[b"VMess Header AEAD Nonce_Length".as_slice(), &auth_id, &nonce]);
    let Ok(len_bytes) = gcm_open(&len_key, &len_iv, enc_len, &auth_id) else {
        eprintln!("[vmess] '{}' header length AEAD open failed for '{}' ({peer})", inb.tag, user.username);
        return;
    };
    if len_bytes.len() != 2 {
        return;
    }
    let hdr_len = u16::from_be_bytes([len_bytes[0], len_bytes[1]]) as usize;
    if hdr_len < 41 || hdr_len > 2048 {
        eprintln!("[vmess] '{}' invalid header length {hdr_len} from '{}' ({peer})", inb.tag, user.username);
        return;
    }

    // 3. Read & decrypt request header (+ 16B GCM tag)
    let mut enc_hdr = vec![0u8; hdr_len + 16];
    if !tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut enc_hdr))
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false)
    {
        return;
    }
    let hdr_key = kdf16(&ck, &[b"VMess Header AEAD Key".as_slice(), &auth_id, &nonce]);
    let hdr_iv = kdf(&ck, &[b"VMess Header AEAD Nonce".as_slice(), &auth_id, &nonce]);
    let Ok(hdr) = gcm_open(&hdr_key, &hdr_iv, &enc_hdr, &auth_id) else {
        eprintln!("[vmess] '{}' header AEAD open failed for '{}' ({peer})", inb.tag, user.username);
        return;
    };
    if hdr.len() < 41 || hdr[0] != 1 {
        return;
    }

    // Verify FNV1a-32 checksum (last 4 bytes)
    let expected_f = u32::from_be_bytes([
        hdr[hdr.len() - 4],
        hdr[hdr.len() - 3],
        hdr[hdr.len() - 2],
        hdr[hdr.len() - 1],
    ]);
    if fnv1a32(&hdr[..hdr.len() - 4]) != expected_f {
        eprintln!("[vmess] '{}' header FNV1a checksum mismatch for '{}' ({peer})", inb.tag, user.username);
        return;
    }

    let mut body_iv = [0u8; 16];
    let mut body_key = [0u8; 16];
    body_iv.copy_from_slice(&hdr[1..17]);
    body_key.copy_from_slice(&hdr[17..33]);
    let resp_v = hdr[33];
    let opt = hdr[34];
    let sec_id = hdr[35] & 0x0f;
    let Ok(sec) = Security::from_id(sec_id) else {
        eprintln!("[vmess] '{}' unsupported security id {sec_id} from '{}' ({peer})", inb.tag, user.username);
        return;
    };
    let cmd = hdr[37];
    let port = u16::from_be_bytes([hdr[38], hdr[39]]);
    let atyp = hdr[40];

    let target = match atyp {
        0x01 if hdr.len() >= 45 => TargetAddr::Ip(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(hdr[41], hdr[42], hdr[43], hdr[44])),
            port,
        )),
        0x02 if hdr.len() >= 42 => {
            let dlen = hdr[41] as usize;
            if 42 + dlen > hdr.len() - 4 {
                return;
            }
            let Ok(host) = String::from_utf8(hdr[42..42 + dlen].to_vec()) else {
                return;
            };
            TargetAddr::Domain(host, port)
        }
        0x03 if hdr.len() >= 57 => {
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&hdr[41..57]);
            TargetAddr::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip)), port))
        }
        _ => {
            eprintln!("[vmess] '{}' unsupported ATYP {atyp:#x} from '{}' ({peer})", inb.tag, user.username);
            return;
        }
    };

    let uname_log = user.username.clone();
    let user_outbound = user.outbound_tag.clone();
    let guard = match ctx.admit_user(
        user,
        device,
        &inb,
        peer,
        &nat_dev,
        target.display(),
        None,
    ) {
        Ok(g) => g,
        Err(_) => return,
    };

    let (routing, outbounds) = ctx
        .store
        .read(|s| (s.routing.clone(), s.outbounds.clone()));

    let chunk_masking = (opt & OPT_CHUNK_MASKING) != 0;
    let global_padding = (opt & OPT_GLOBAL_PADDING) != 0;
    let mut dec_codec = ChunkCodec::new(sec, &body_key, &body_iv, chunk_masking, global_padding);
    let resp_key = sha256_16(&body_key);
    let resp_iv = sha256_16(&body_iv);
    let mut enc_codec = ChunkCodec::new(sec, &resp_key, &resp_iv, chunk_masking, global_padding);

    // Build VMess AEAD response header ([resp_v, 0, 0, 0]) in a single buffer
    let resp_hdr_plain = [resp_v, 0x00, 0x00, 0x00];
    let r_len_key = kdf16(&resp_key, &[b"AEAD Resp Header Len Key".as_slice()]);
    let r_len_iv = kdf(&resp_iv, &[b"AEAD Resp Header Len IV".as_slice()]);
    let Ok(r_enc_len) = gcm_seal(&r_len_key, &r_len_iv, &4u16.to_be_bytes(), &[]) else {
        return;
    };
    let r_hdr_key = kdf16(&resp_key, &[b"AEAD Resp Header Key".as_slice()]);
    let r_hdr_iv = kdf(&resp_iv, &[b"AEAD Resp Header IV".as_slice()]);
    let Ok(r_enc_hdr) = gcm_seal(&r_hdr_key, &r_hdr_iv, &resp_hdr_plain, &[]) else {
        return;
    };
    let mut resp_frame = Vec::with_capacity(r_enc_len.len() + r_enc_hdr.len());
    resp_frame.extend_from_slice(&r_enc_len);
    resp_frame.extend_from_slice(&r_enc_hdr);

    match cmd {
        CMD_TCP => {
            // Non-destructive optional sniff of the first chunk (never drops partial bytes)
            let mut first_plain: Option<Vec<u8>> = None;
            let mut sniff_dom = None;
            let mut is_bt = false;
            if inb.sniffing {
                let mut peek = vec![0u8; 4096];
                if let Ok(Ok(n)) =
                    tokio::time::timeout(Duration::from_millis(60), stream.read(&mut peek)).await
                {
                    if n > 0 {
                        peek.truncate(n);
                        if peek.len() >= 2 {
                            // Peek chunk size on a cloned masker state? Better: only decode if full chunk fits
                            let raw_len = u16::from_be_bytes([peek[0], peek[1]]);
                            let mut probe_codec = ChunkCodec::new(
                                sec,
                                &body_key,
                                &body_iv,
                                chunk_masking,
                                global_padding,
                            );
                            if let Ok((clen, pad_len)) = probe_codec.decode_sizes(raw_len) {
                                if clen > 0 && clen <= 32768 {
                                    let need = 2 + clen;
                                    if peek.len() < need {
                                        let mut rest = vec![0u8; need - peek.len()];
                                        if matches!(
                                            tokio::time::timeout(
                                                Duration::from_millis(60),
                                                stream.read_exact(&mut rest)
                                            )
                                            .await,
                                            Ok(Ok(_))
                                        ) {
                                            peek.extend_from_slice(&rest);
                                        }
                                    }
                                    if peek.len() >= need {
                                        if let Ok(pt) = probe_codec.open(&peek[2..need], pad_len) {
                                            let sr = sniff_payload(&pt);
                                            sniff_dom = sr.domain;
                                            is_bt = sr.is_bittorrent;
                                            first_plain = Some(pt);
                                            dec_codec = probe_codec;
                                            let leftover = peek.split_off(need);
                                            if !leftover.is_empty() {
                                                stream = Box::new(PrefixedStream::new(leftover, stream));
                                            }
                                        } else {
                                            stream = Box::new(PrefixedStream::new(peek, stream));
                                        }
                                    } else {
                                        stream = Box::new(PrefixedStream::new(peek, stream));
                                    }
                                } else {
                                    stream = Box::new(PrefixedStream::new(peek, stream));
                                }
                            } else {
                                stream = Box::new(PrefixedStream::new(peek, stream));
                            }
                        } else {
                            stream = Box::new(PrefixedStream::new(peek, stream));
                        }
                    }
                }
            }

            let mut remote = match dial_target(
                &target,
                sniff_dom.as_deref(),
                is_bt,
                &routing,
                &outbounds,
                &user_outbound,
            )
            .await
            {
                Ok(r) => r,
                Err(e) => {
                    eprintln!(
                        "[vmess] '{}' dial {} failed for '{}': {e:#}",
                        inb.tag,
                        target.display(),
                        uname_log
                    );
                    return;
                }
            };

            if stream.write_all(&resp_frame).await.is_err() || stream.flush().await.is_err() {
                return;
            }
            if let Some(pt) = first_plain {
                if !pt.is_empty() {
                    if remote.write_all(&pt).await.is_err() {
                        return;
                    }
                    guard.record_up(pt.len() as u64);
                }
            }

            let (mut cr, mut cw) = tokio::io::split(stream);
            let (mut rr, mut rw) = tokio::io::split(remote);
            let mut cancel_up = guard.cancel_rx.clone();
            let mut cancel_dn = guard.cancel_rx.clone();

            let up = async {
                let mut lb = [0u8; 2];
                loop {
                    let ok = tokio::select! {
                        biased;
                        _ = cancel_up.changed() => {
                            if *cancel_up.borrow() { break; }
                            continue;
                        }
                        res = cr.read_exact(&mut lb) => res.is_ok(),
                    };
                    if !ok {
                        break;
                    }
                    let raw_len = u16::from_be_bytes(lb);
                    let Ok((clen, pad_len)) = dec_codec.decode_sizes(raw_len) else {
                        break;
                    };
                    if clen == 0 || clen > 32768 {
                        break;
                    }
                    let mut ct = vec![0u8; clen];
                    if cr.read_exact(&mut ct).await.is_err() {
                        break;
                    }
                    let Ok(pt) = dec_codec.open(&ct, pad_len) else {
                        break;
                    };
                    if pt.is_empty() {
                        break; // EOF marker chunk
                    }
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
                    let Ok(frame) = enc_codec.seal(&buf[..n]) else {
                        break;
                    };
                    if cw.write_all(&frame).await.is_err() {
                        break;
                    }
                    guard.record_down(n as u64);
                }
                if let Ok(eof) = enc_codec.seal(&[]) {
                    let _ = cw.write_all(&eof).await;
                }
                let _ = cw.shutdown().await;
            };

            tokio::join!(up, dn);
        }
        CMD_UDP => {
            if stream.write_all(&resp_frame).await.is_err() || stream.flush().await.is_err() {
                return;
            }
            let target_sa = match &target {
                TargetAddr::Ip(sa) => *sa,
                TargetAddr::Domain(host, port) => {
                    match tokio::net::lookup_host((host.as_str(), *port))
                        .await
                        .ok()
                        .and_then(|mut it| it.next())
                    {
                        Some(sa) => sa,
                        None => return,
                    }
                }
            };
            if routing.block_private_ip && is_private_ip(target_sa.ip()) {
                return;
            }
            let bind_ip = if target_sa.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
            let Ok(udp) = UdpSocket::bind(bind_ip).await else {
                return;
            };
            if udp.connect(target_sa).await.is_err() {
                return;
            }

            let (mut cr, mut cw) = tokio::io::split(stream);
            let mut cancel_up = guard.cancel_rx.clone();
            let mut cancel_dn = guard.cancel_rx.clone();

            let up = async {
                let mut lb = [0u8; 2];
                loop {
                    let ok = tokio::select! {
                        biased;
                        _ = cancel_up.changed() => {
                            if *cancel_up.borrow() { break; }
                            continue;
                        }
                        res = cr.read_exact(&mut lb) => res.is_ok(),
                    };
                    if !ok {
                        break;
                    }
                    let raw_len = u16::from_be_bytes(lb);
                    let Ok((clen, pad_len)) = dec_codec.decode_sizes(raw_len) else {
                        break;
                    };
                    if clen == 0 || clen > 32768 {
                        break;
                    }
                    let mut ct = vec![0u8; clen];
                    if cr.read_exact(&mut ct).await.is_err() {
                        break;
                    }
                    let Ok(pt) = dec_codec.open(&ct, pad_len) else {
                        break;
                    };
                    if pt.is_empty() {
                        break;
                    }
                    if udp.send(&pt).await.is_err() {
                        break;
                    }
                    guard.record_up(pt.len() as u64);
                }
            };

            let dn = async {
                let mut buf = vec![0u8; 8192];
                loop {
                    let n = tokio::select! {
                        biased;
                        _ = cancel_dn.changed() => {
                            if *cancel_dn.borrow() { break; }
                            continue;
                        }
                        res = tokio::time::timeout(Duration::from_secs(60), udp.recv(&mut buf)) => {
                            match res {
                                Ok(Ok(n)) if n > 0 => n,
                                _ => break,
                            }
                        }
                    };
                    let Ok(frame) = enc_codec.seal(&buf[..n]) else {
                        break;
                    };
                    if cw.write_all(&frame).await.is_err() {
                        break;
                    }
                    guard.record_down(n as u64);
                }
                let _ = cw.shutdown().await;
            };

            tokio::join!(up, dn);
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::BlockEncrypt;

    #[test]
    fn vmess_aead_chunk_plain_masked_and_global_padded_roundtrip() {
        let key = [0x42u8; 16];
        let iv = [0x24u8; 16];
        for sec in [Security::Aes128Gcm, Security::Chacha20Poly1305, Security::None] {
            for (mask, gpad) in [(false, false), (true, false), (true, true)] {
                let mut enc = ChunkCodec::new(sec, &key, &iv, mask, gpad);
                let mut dec = ChunkCodec::new(sec, &key, &iv, mask, gpad);
                for msg in [b"GET / HTTP/1.1\r\n".as_slice(), b"hello world!", b""] {
                    let wire = enc.seal(msg).unwrap();
                    let raw_len = u16::from_be_bytes([wire[0], wire[1]]);
                    let (total, pad_len) = dec.decode_sizes(raw_len).unwrap();
                    assert_eq!(total, wire.len() - 2);
                    let pt = dec.open(&wire[2..], pad_len).unwrap();
                    assert_eq!(pt, msg);
                }
            }
        }
    }

    #[test]
    fn vmess_aead_auth_id_and_header_roundtrip() {
        let uuid = Uuid::parse_str("00000000-0000-4000-8000-000000000001").unwrap();
        let ck = cmd_key(&uuid);
        let ts = 1_750_000_000u64;
        let mut auth_id = [0u8; 16];
        auth_id[..8].copy_from_slice(&ts.to_be_bytes());
        auth_id[8..12].copy_from_slice(&[1, 2, 3, 4]);
        let crc = crc32fast::hash(&auth_id[..12]);
        auth_id[12..].copy_from_slice(&crc.to_be_bytes());
        let auth_key = kdf16(&ck, &[b"AES Auth ID Encryption".as_slice()]);
        Aes128::new(GenericArray::from_slice(&auth_key))
            .encrypt_block(GenericArray::from_mut_slice(&mut auth_id));

        let mut dec_block = auth_id;
        Aes128::new(GenericArray::from_slice(&auth_key))
            .decrypt_block(GenericArray::from_mut_slice(&mut dec_block));
        assert_eq!(crc32fast::hash(&dec_block[..12]), crc);
        assert_eq!(u64::from_be_bytes(dec_block[..8].try_into().unwrap()), ts);
    }
}
