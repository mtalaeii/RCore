//! 100% pure-Rust `Noise_NK_25519_ChaChaPoly_BLAKE2s` implementation
//! byte-for-byte compatible with David Fifield's `dnstt` (`noise/noise.go`).
//!
//! - Protocol name: `"Noise_NK_25519_ChaChaPoly_BLAKE2s"`
//! - Prologue: `"dnstt 2020-04-13"`
//! - Wire framing: 16-bit big-endian length prefix (`[u16 BE len][message]`)
//! - Transport max plaintext chunk: 4096 bytes (+ 16-byte Poly1305 tag)

use anyhow::{anyhow, bail, Context, Result};
use blake2::{Blake2s256, Digest};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::common::{BoxStream, ManagedStream};

const NOISE_PROTOCOL_NAME: &[u8] = b"Noise_NK_25519_ChaChaPoly_BLAKE2s";
const DNSTT_PROLOGUE: &[u8] = b"dnstt 2020-04-13";
const MAX_TRANSPORT_CHUNK: usize = 4096;

fn blake2s(data: &[u8]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    h.update(data);
    h.finalize().into()
}

fn hmac_blake2s(key: &[u8], data: &[u8]) -> [u8; 32] {
    // RFC 2104 HMAC over BLAKE2s-256 (block size = 64 bytes, digest = 32 bytes).
    // Implemented directly because `Blake2s256` uses `Lazy` buffering and does not
    // satisfy `hmac::Hmac`'s `Eager` buffer bound.
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let kh = blake2s(key);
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
    inner.update(data);
    let inner_hash: [u8; 32] = inner.finalize().into();

    let mut outer = Blake2s256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn hkdf2_blake2s(ck: &[u8; 32], ikm: &[u8]) -> ([u8; 32], [u8; 32]) {
    let temp_key = hmac_blake2s(ck, ikm);
    let out1 = hmac_blake2s(&temp_key, &[0x01]);
    let mut in2 = [0u8; 33];
    in2[..32].copy_from_slice(&out1);
    in2[32] = 0x02;
    let out2 = hmac_blake2s(&temp_key, &in2);
    (out1, out2)
}

fn noise_nonce(n: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&n.to_le_bytes());
    nonce
}

struct CipherState {
    key: [u8; 32],
    has_key: bool,
    n: u64,
}

impl CipherState {
    fn empty() -> Self {
        Self {
            key: [0u8; 32],
            has_key: false,
            n: 0,
        }
    }

    fn with_key(key: [u8; 32]) -> Self {
        Self {
            key,
            has_key: true,
            n: 0,
        }
    }

    fn encrypt(&mut self, ad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        if !self.has_key {
            return Ok(pt.to_vec());
        }
        let aead = ChaCha20Poly1305::new_from_slice(&self.key)
            .map_err(|_| anyhow!("invalid chacha20 key"))?;
        let nonce = noise_nonce(self.n);
        self.n = self
            .n
            .checked_add(1)
            .ok_or_else(|| anyhow!("Noise nonce overflow"))?;
        aead.encrypt((&nonce).into(), Payload { msg: pt, aad: ad })
            .map_err(|_| anyhow!("Noise ChaCha20-Poly1305 encrypt failed"))
    }

    fn decrypt(&mut self, ad: &[u8], ct: &[u8]) -> Result<Vec<u8>> {
        if !self.has_key {
            return Ok(ct.to_vec());
        }
        let aead = ChaCha20Poly1305::new_from_slice(&self.key)
            .map_err(|_| anyhow!("invalid chacha20 key"))?;
        let nonce = noise_nonce(self.n);
        self.n = self
            .n
            .checked_add(1)
            .ok_or_else(|| anyhow!("Noise nonce overflow"))?;
        aead.decrypt((&nonce).into(), Payload { msg: ct, aad: ad })
            .map_err(|_| anyhow!("Noise ChaCha20-Poly1305 decrypt/auth failed (wrong server pubkey?)"))
    }
}

struct SymmetricState {
    cs: CipherState,
    ck: [u8; 32],
    h: [u8; 32],
}

impl SymmetricState {
    fn initialize() -> Self {
        // NOISE_PROTOCOL_NAME is 33 bytes (> 32), so h = HASH(protocol_name)
        let h = blake2s(NOISE_PROTOCOL_NAME);
        Self {
            cs: CipherState::empty(),
            ck: h,
            h,
        }
    }

    fn mix_hash(&mut self, data: &[u8]) {
        let mut buf = Vec::with_capacity(32 + data.len());
        buf.extend_from_slice(&self.h);
        buf.extend_from_slice(data);
        self.h = blake2s(&buf);
    }

    fn mix_key(&mut self, ikm: &[u8]) {
        let (ck, temp_k) = hkdf2_blake2s(&self.ck, ikm);
        self.ck = ck;
        self.cs = CipherState::with_key(temp_k);
    }

    fn encrypt_and_hash(&mut self, pt: &[u8]) -> Result<Vec<u8>> {
        let ct = self.cs.encrypt(&self.h, pt)?;
        self.mix_hash(&ct);
        Ok(ct)
    }

    fn decrypt_and_hash(&mut self, ct: &[u8]) -> Result<Vec<u8>> {
        let pt = self.cs.decrypt(&self.h, ct)?;
        self.mix_hash(ct);
        Ok(pt)
    }

    fn split(self) -> (CipherState, CipherState) {
        let (k1, k2) = hkdf2_blake2s(&self.ck, &[]);
        (CipherState::with_key(k1), CipherState::with_key(k2))
    }
}

async fn write_noise_msg<W: tokio::io::AsyncWrite + Unpin>(w: &mut W, msg: &[u8]) -> Result<()> {
    if msg.len() > u16::MAX as usize {
        bail!("Noise message exceeds 65535 bytes");
    }
    let mut frame = Vec::with_capacity(2 + msg.len());
    frame.extend_from_slice(&(msg.len() as u16).to_be_bytes());
    frame.extend_from_slice(msg);
    w.write_all(&frame).await?;
    w.flush().await?;
    Ok(())
}

async fn read_noise_msg<R: tokio::io::AsyncRead + Unpin>(r: &mut R) -> Result<Vec<u8>> {
    let mut lb = [0u8; 2];
    r.read_exact(&mut lb).await?;
    let len = u16::from_be_bytes(lb) as usize;
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await?;
    Ok(buf)
}

/// Complete the `dnstt` `Noise_NK_25519_ChaChaPoly_BLAKE2s` client handshake over
/// `stream` (typically a KCP reliable stream) and wrap it as an encrypted `BoxStream`.
pub async fn connect_noise_nk(mut stream: BoxStream, server_pubkey: [u8; 32]) -> Result<BoxStream> {
    let (e_priv, mut sym, msg1) = {
        let mut sym = SymmetricState::initialize();
        sym.mix_hash(DNSTT_PROLOGUE);
        sym.mix_hash(&server_pubkey); // pre-message `<- s`

        // Message 1 (`-> e, es`):
        let e_priv = StaticSecret::random_from_rng(rand::thread_rng());
        let e_pub = PublicKey::from(&e_priv);
        sym.mix_hash(e_pub.as_bytes());
        let es = e_priv.diffie_hellman(&PublicKey::from(server_pubkey));
        sym.mix_key(es.as_bytes());
        let ct1 = sym.encrypt_and_hash(&[])?;

        let mut msg1 = Vec::with_capacity(32 + ct1.len());
        msg1.extend_from_slice(e_pub.as_bytes());
        msg1.extend_from_slice(&ct1);
        (e_priv, sym, msg1)
    };

    write_noise_msg(&mut stream, &msg1)
        .await
        .context("sending DNSTT Noise NK handshake message 1")?;

    // Message 2 (`<- e, ee`):
    let msg2 = read_noise_msg(&mut stream)
        .await
        .context("reading DNSTT Noise NK handshake response (check pubkey, domain, or DNS resolver)")?;
    if msg2.len() < 48 {
        bail!("DNSTT Noise NK message 2 too short ({}B, expected >= 48B)", msg2.len());
    }
    let mut re_bytes = [0u8; 32];
    re_bytes.copy_from_slice(&msg2[..32]);
    sym.mix_hash(&re_bytes);
    let ee = e_priv.diffie_hellman(&PublicKey::from(re_bytes));
    sym.mix_key(ee.as_bytes());
    let _payload2 = sym
        .decrypt_and_hash(&msg2[32..])
        .context("DNSTT Noise NK handshake authentication failed")?;

    let (mut send_cs, mut recv_cs) = sym.split();

    let (app, inner) = tokio::io::duplex(64 * 1024);
    let (mut app_r, mut app_w) = tokio::io::split(inner);
    let (mut net_r, mut net_w) = tokio::io::split(stream);

    let up_task = tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_TRANSPORT_CHUNK];
        loop {
            match app_r.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let Ok(ct) = send_cs.encrypt(&[], &buf[..n]) else {
                        break;
                    };
                    if write_noise_msg(&mut net_w, &ct).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = net_w.shutdown().await;
    });

    let dn_task = tokio::spawn(async move {
        loop {
            let Ok(ct) = read_noise_msg(&mut net_r).await else {
                break;
            };
            let Ok(pt) = recv_cs.decrypt(&[], &ct) else {
                break;
            };
            if !pt.is_empty() && app_w.write_all(&pt).await.is_err() {
                break;
            }
        }
        let _ = app_w.shutdown().await;
    });

    Ok(Box::new(ManagedStream::new(app, vec![up_task, dn_task])))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reference server side of `Noise_NK_25519_ChaChaPoly_BLAKE2s` to verify our client end-to-end.
    async fn accept_noise_nk_test(mut stream: BoxStream, server_priv: StaticSecret) -> Result<BoxStream> {
        let server_pub = PublicKey::from(&server_priv);
        let mut sym = SymmetricState::initialize();
        sym.mix_hash(DNSTT_PROLOGUE);
        sym.mix_hash(server_pub.as_bytes());

        let msg1 = read_noise_msg(&mut stream).await?;
        let mut re = [0u8; 32];
        re.copy_from_slice(&msg1[..32]);
        sym.mix_hash(&re);
        let es = server_priv.diffie_hellman(&PublicKey::from(re));
        sym.mix_key(es.as_bytes());
        let _ = sym.decrypt_and_hash(&msg1[32..])?;

        let msg2 = {
            let e_priv = StaticSecret::random_from_rng(rand::thread_rng());
            let e_pub = PublicKey::from(&e_priv);
            sym.mix_hash(e_pub.as_bytes());
            let ee = e_priv.diffie_hellman(&PublicKey::from(re));
            sym.mix_key(ee.as_bytes());
            let ct2 = sym.encrypt_and_hash(&[])?;
            let mut m = Vec::with_capacity(32 + ct2.len());
            m.extend_from_slice(e_pub.as_bytes());
            m.extend_from_slice(&ct2);
            m
        };
        write_noise_msg(&mut stream, &msg2).await?;

        let (mut recv_cs, mut send_cs) = sym.split();
        let (app, inner) = tokio::io::duplex(32 * 1024);
        let (mut app_r, mut app_w) = tokio::io::split(inner);
        let (mut net_r, mut net_w) = tokio::io::split(stream);

        let t1 = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            while let Ok(n) = app_r.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                let ct = send_cs.encrypt(&[], &buf[..n]).unwrap();
                if write_noise_msg(&mut net_w, &ct).await.is_err() {
                    break;
                }
            }
            let _ = net_w.shutdown().await;
        });
        let t2 = tokio::spawn(async move {
            while let Ok(ct) = read_noise_msg(&mut net_r).await {
                let pt = recv_cs.decrypt(&[], &ct).unwrap();
                if app_w.write_all(&pt).await.is_err() {
                    break;
                }
            }
            let _ = app_w.shutdown().await;
        });
        Ok(Box::new(ManagedStream::new(app, vec![t1, t2])))
    }

    #[tokio::test]
    async fn noise_nk_handshake_and_transport_roundtrip() {
        let server_priv = StaticSecret::random_from_rng(rand::thread_rng());
        let server_pub = *PublicKey::from(&server_priv).as_bytes();
        let (c_raw, s_raw) = tokio::io::duplex(32 * 1024);

        let srv = tokio::spawn(async move {
            let mut s = accept_noise_nk_test(Box::new(s_raw), server_priv).await.unwrap();
            let mut b = [0u8; 11];
            s.read_exact(&mut b).await.unwrap();
            assert_eq!(&b, b"hello dnstt");
            s.write_all(b"world!").await.unwrap();
            s.flush().await.unwrap();
            // Keep the server `ManagedStream` alive until the client finishes reading
            // and closes its half, so dropping `s` does not abort the pump task before
            // it encrypts and forwards `b"world!"`.
            let mut eof = [0u8; 1];
            let n = s.read(&mut eof).await.unwrap();
            assert_eq!(n, 0);
        });

        let mut c = connect_noise_nk(Box::new(c_raw), server_pub).await.unwrap();
        c.write_all(b"hello dnstt").await.unwrap();
        c.flush().await.unwrap();
        let mut resp = [0u8; 6];
        c.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"world!");
        drop(c);
        srv.await.unwrap();
    }
}
