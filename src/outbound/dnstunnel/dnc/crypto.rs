//! Pure-Rust DNC v1 cryptography — bit-for-bit wire-compatible with `xChunkBase/dnc` (`dnc_crypto.c` + Monocypher):
//! - Curve25519 Elligator-2 (`elligator_key_pair`, `elligator_map`, `elligator_rev`) over GF(2^255 - 19)
//! - X25519 Diffie-Hellman (`x25519-dalek`)
//! - BLAKE2b-256 / BLAKE2b-128 / BLAKE2b-64 keyed KDF & MAC (`blake2`)
//! - ChaCha20-DJB (8-byte nonce, 64-bit LE counter) for header masking
//! - ChaCha20-IETF + Poly1305 AEAD supporting both 8-byte truncated and 16-byte full tags
//! - 16384-bit sliding replay window & 16-bit QUIC-style packet number reconstruction

use anyhow::{anyhow, bail, Result};
use blake2::digest::consts::{U16, U32, U8};
use blake2::Blake2bMac;
use hmac::Mac;
use x25519_dalek::{PublicKey, StaticSecret};

type Blake2bMac256 = Blake2bMac<U32>;
type Blake2bMac128 = Blake2bMac<U16>;
type Blake2bMac64 = Blake2bMac<U8>;

pub const DNC_TAG_LEN_SHORT: usize = 8;
pub const DNC_TAG_LEN_FULL: usize = 16;
pub const DNC_SID_HANDSHAKE: u16 = 0xFFFF;
#[allow(dead_code)]
pub const DNC_SID_PROBE: u16 = 0xFFFE;
pub const DNC_MAX_SESSIONS: u16 = 0xFFFC;
pub const DNC_MAX_PATHS: u8 = 64;
pub const DNC_MASKED_UP_HDR_LEN: usize = 5;
pub const DNC_MASKED_DOWN_HDR_LEN: usize = 4;
pub const DNC_HS_REQ_OVERHEAD: usize = 50; // 32B c_hidden + 2B masked sid + 16B hs1_mac
pub const DNC_HS_RSP_OVERHEAD: usize = 58; // 32B s_eph_pk + 16B hs2_mac + 10B plain_hdr
#[allow(dead_code)]
pub const DNC_PROBE_RSP_LEN: usize = 24;   // 8B mac + 16B masked body
pub const DNC_REPLAY_WINDOW_BITS: u64 = 16384;
pub const DNC_REPLAY_WORDS: usize = (DNC_REPLAY_WINDOW_BITS as usize) / 64;
pub const DNC_MAX_FORGERIES: u32 = 32;

// ============================================================================
// 1. Constant-time helpers & BLAKE2b-256 keyed derivation
// ============================================================================

#[inline]
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[inline]
fn is_all_zero32(buf: &[u8; 32]) -> bool {
    let mut acc = 0u8;
    for &b in buf {
        acc |= b;
    }
    acc == 0
}

fn blake2b_keyed_32(key: &[u8; 32], chunks: &[&[u8]]) -> [u8; 32] {
    let mut mac = <Blake2bMac256 as Mac>::new_from_slice(key).expect("32-byte key valid for BLAKE2b");
    for c in chunks {
        mac.update(c);
    }
    mac.finalize().into_bytes().into()
}

#[allow(dead_code)]
fn blake2b_keyed_16(key: &[u8; 32], chunks: &[&[u8]]) -> [u8; 16] {
    let mut mac = <Blake2bMac128 as Mac>::new_from_slice(key).expect("32-byte key valid for BLAKE2b");
    for c in chunks {
        mac.update(c);
    }
    mac.finalize().into_bytes().into()
}

#[allow(dead_code)]
fn blake2b_keyed_8(key: &[u8; 32], chunks: &[&[u8]]) -> [u8; 8] {
    let mut mac = <Blake2bMac64 as Mac>::new_from_slice(key).expect("32-byte key valid for BLAKE2b");
    for c in chunks {
        mac.update(c);
    }
    mac.finalize().into_bytes().into()
}

// ============================================================================
// 2. ChaCha20-DJB (8B nonce, 64-bit LE ctr), ChaCha20-IETF & RFC 8439 Poly1305
// ============================================================================

#[inline]
fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(16);

    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(12);

    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(8);

    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(7);
}

fn chacha20_block_raw(key: &[u8; 32], w12: u32, w13: u32, w14: u32, w15: u32) -> [u8; 64] {
    let mut init = [0u32; 16];
    init[0] = 0x6170_7865;
    init[1] = 0x3320_646e;
    init[2] = 0x7962_2d32;
    init[3] = 0x6b20_6574;
    for i in 0..8 {
        let off = i * 4;
        init[4 + i] = u32::from_le_bytes([key[off], key[off + 1], key[off + 2], key[off + 3]]);
    }
    init[12] = w12;
    init[13] = w13;
    init[14] = w14;
    init[15] = w15;

    let mut x = init;
    for _ in 0..10 {
        qr(&mut x, 0, 4, 8, 12);
        qr(&mut x, 1, 5, 9, 13);
        qr(&mut x, 2, 6, 10, 14);
        qr(&mut x, 3, 7, 11, 15);
        qr(&mut x, 0, 5, 10, 15);
        qr(&mut x, 1, 6, 11, 12);
        qr(&mut x, 2, 7, 8, 13);
        qr(&mut x, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for i in 0..16 {
        let v = x[i].wrapping_add(init[i]).to_le_bytes();
        out[i * 4..i * 4 + 4].copy_from_slice(&v);
    }
    out
}

/// Exact match to Monocypher's `crypto_chacha20_djb`: 8-byte nonce, 64-bit LE counter.
pub fn chacha20_djb_xor(key: &[u8; 32], nonce8: &[u8; 8], mut ctr: u64, data: &mut [u8]) {
    let n0 = u32::from_le_bytes([nonce8[0], nonce8[1], nonce8[2], nonce8[3]]);
    let n1 = u32::from_le_bytes([nonce8[4], nonce8[5], nonce8[6], nonce8[7]]);
    for chunk in data.chunks_mut(64) {
        let blk = chacha20_block_raw(key, ctr as u32, (ctr >> 32) as u32, n0, n1);
        for (b, k) in chunk.iter_mut().zip(blk.iter()) {
            *b ^= *k;
        }
        ctr = ctr.wrapping_add(1);
    }
}

/// Exact match to RFC 8439 & Monocypher's `crypto_chacha20_ietf`: 12-byte nonce, 32-bit LE counter.
fn chacha20_ietf_xor(key: &[u8; 32], nonce12: &[u8; 12], mut ctr: u32, data: &mut [u8]) {
    let n0 = u32::from_le_bytes([nonce12[0], nonce12[1], nonce12[2], nonce12[3]]);
    let n1 = u32::from_le_bytes([nonce12[4], nonce12[5], nonce12[6], nonce12[7]]);
    let n2 = u32::from_le_bytes([nonce12[8], nonce12[9], nonce12[10], nonce12[11]]);
    for chunk in data.chunks_mut(64) {
        let blk = chacha20_block_raw(key, ctr, n0, n1, n2);
        for (b, k) in chunk.iter_mut().zip(blk.iter()) {
            *b ^= *k;
        }
        ctr = ctr.wrapping_add(1);
    }
}

/// RFC 8439 Poly1305 MAC over streaming byte slices using 26-bit radix arithmetic.
struct Poly1305 {
    r: [u64; 5],
    s: [u64; 4],
    h: [u64; 5],
    buf: [u8; 16],
    buf_len: usize,
}

impl Poly1305 {
    fn new(key: &[u8; 32]) -> Self {
        let t0 = u32::from_le_bytes([key[0], key[1], key[2], key[3]]) as u64;
        let t1 = u32::from_le_bytes([key[4], key[5], key[6], key[7]]) as u64;
        let t2 = u32::from_le_bytes([key[8], key[9], key[10], key[11]]) as u64;
        let t3 = u32::from_le_bytes([key[12], key[13], key[14], key[15]]) as u64;

        let r0 = t0 & 0x03ff_ffff;
        let r1 = ((t0 >> 26) | (t1 << 6)) & 0x03ff_ff03;
        let r2 = ((t1 >> 20) | (t2 << 12)) & 0x03ff_c0ff;
        let r3 = ((t2 >> 14) | (t3 << 18)) & 0x03f0_3fff;
        let r4 = (t3 >> 8) & 0x000f_ffff;

        let s = [
            u32::from_le_bytes([key[16], key[17], key[18], key[19]]) as u64,
            u32::from_le_bytes([key[20], key[21], key[22], key[23]]) as u64,
            u32::from_le_bytes([key[24], key[25], key[26], key[27]]) as u64,
            u32::from_le_bytes([key[28], key[29], key[30], key[31]]) as u64,
        ];

        Self {
            r: [r0, r1, r2, r3, r4],
            s,
            h: [0; 5],
            buf: [0; 16],
            buf_len: 0,
        }
    }

    fn process_block(&mut self, block: &[u8; 16], hibit: u64) {
        let t0 = u32::from_le_bytes([block[0], block[1], block[2], block[3]]) as u64;
        let t1 = u32::from_le_bytes([block[4], block[5], block[6], block[7]]) as u64;
        let t2 = u32::from_le_bytes([block[8], block[9], block[10], block[11]]) as u64;
        let t3 = u32::from_le_bytes([block[12], block[13], block[14], block[15]]) as u64;

        let h0 = self.h[0] + (t0 & 0x03ff_ffff);
        let h1 = self.h[1] + (((t0 >> 26) | (t1 << 6)) & 0x03ff_ffff);
        let h2 = self.h[2] + (((t1 >> 20) | (t2 << 12)) & 0x03ff_ffff);
        let h3 = self.h[3] + (((t2 >> 14) | (t3 << 18)) & 0x03ff_ffff);
        let h4 = self.h[4] + (t3 >> 8) + hibit;

        let r0 = self.r[0] as u128;
        let r1 = self.r[1] as u128;
        let r2 = self.r[2] as u128;
        let r3 = self.r[3] as u128;
        let r4 = self.r[4] as u128;

        let s1 = r1 * 5;
        let s2 = r2 * 5;
        let s3 = r3 * 5;
        let s4 = r4 * 5;

        let (h0, h1, h2, h3, h4) = (h0 as u128, h1 as u128, h2 as u128, h3 as u128, h4 as u128);

        let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        let mut d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
        let mut d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
        let mut d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
        let mut d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

        let mut c = d0 >> 26;
        let mut h0 = (d0 as u64) & 0x03ff_ffff;
        d1 += c;
        c = d1 >> 26;
        let mut h1 = (d1 as u64) & 0x03ff_ffff;
        d2 += c;
        c = d2 >> 26;
        let h2 = (d2 as u64) & 0x03ff_ffff;
        d3 += c;
        c = d3 >> 26;
        let h3 = (d3 as u64) & 0x03ff_ffff;
        d4 += c;
        c = d4 >> 26;
        let h4 = (d4 as u64) & 0x03ff_ffff;
        h0 += (c as u64) * 5;
        let c2 = h0 >> 26;
        h0 &= 0x03ff_ffff;
        h1 += c2;

        self.h = [h0, h1, h2, h3, h4];
    }

    fn update(&mut self, mut data: &[u8]) {
        if self.buf_len > 0 {
            let take = (16 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 16 {
                let blk = self.buf;
                self.buf_len = 0;
                self.process_block(&blk, 1 << 24);
            }
        }
        while data.len() >= 16 {
            let blk: [u8; 16] = data[..16].try_into().unwrap();
            self.process_block(&blk, 1 << 24);
            data = &data[16..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize(mut self) -> [u8; 16] {
        if self.buf_len > 0 {
            let mut blk = [0u8; 16];
            blk[..self.buf_len].copy_from_slice(&self.buf[..self.buf_len]);
            blk[self.buf_len] = 1;
            self.process_block(&blk, 0);
        }

        let [mut h0, mut h1, mut h2, mut h3, mut h4] = self.h;
        let mut c = h1 >> 26;
        h1 &= 0x03ff_ffff;
        h2 += c;
        c = h2 >> 26;
        h2 &= 0x03ff_ffff;
        h3 += c;
        c = h3 >> 26;
        h3 &= 0x03ff_ffff;
        h4 += c;
        c = h4 >> 26;
        h4 &= 0x03ff_ffff;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x03ff_ffff;
        h1 += c;

        // Compute h - p = h + 5 - 2^130
        let mut g0 = h0 + 5;
        c = g0 >> 26;
        g0 &= 0x03ff_ffff;
        let mut g1 = h1 + c;
        c = g1 >> 26;
        g1 &= 0x03ff_ffff;
        let mut g2 = h2 + c;
        c = g2 >> 26;
        g2 &= 0x03ff_ffff;
        let mut g3 = h3 + c;
        c = g3 >> 26;
        g3 &= 0x03ff_ffff;
        let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

        // Select g if h >= p (bit 63 of g4 is 0), else h
        let mask = (g4 >> 63).wrapping_sub(1);
        let nmask = !mask;
        h0 = (h0 & nmask) | (g0 & mask);
        h1 = (h1 & nmask) | (g1 & mask);
        h2 = (h2 & nmask) | (g2 & mask);
        h3 = (h3 & nmask) | (g3 & mask);
        h4 = (h4 & nmask) | (g4 & mask);

        let f0 = ((h0) | (h1 << 26)) & 0xffff_ffff;
        let f1 = ((h1 >> 6) | (h2 << 20)) & 0xffff_ffff;
        let f2 = ((h2 >> 12) | (h3 << 14)) & 0xffff_ffff;
        let f3 = ((h3 >> 18) | (h4 << 8)) & 0xffff_ffff;

        let mut f = f0 + self.s[0];
        let w0 = f as u32;
        f = f1 + self.s[1] + (f >> 32);
        let w1 = f as u32;
        f = f2 + self.s[2] + (f >> 32);
        let w2 = f as u32;
        f = f3 + self.s[3] + (f >> 32);
        let w3 = f as u32;

        let mut tag = [0u8; 16];
        tag[0..4].copy_from_slice(&w0.to_le_bytes());
        tag[4..8].copy_from_slice(&w1.to_le_bytes());
        tag[8..12].copy_from_slice(&w2.to_le_bytes());
        tag[12..16].copy_from_slice(&w3.to_le_bytes());
        tag
    }
}

fn poly1305_aead_tag(key: &[u8; 32], nonce12: &[u8; 12], ad: &[u8], ct: &[u8]) -> [u8; 16] {
    let n0 = u32::from_le_bytes([nonce12[0], nonce12[1], nonce12[2], nonce12[3]]);
    let n1 = u32::from_le_bytes([nonce12[4], nonce12[5], nonce12[6], nonce12[7]]);
    let n2 = u32::from_le_bytes([nonce12[8], nonce12[9], nonce12[10], nonce12[11]]);
    let otk_blk = chacha20_block_raw(key, 0, n0, n1, n2);
    let otk: [u8; 32] = otk_blk[..32].try_into().unwrap();

    let zeros = [0u8; 16];
    let mut p = Poly1305::new(&otk);
    if !ad.is_empty() {
        p.update(ad);
        let pad = (16 - (ad.len() & 15)) & 15;
        if pad > 0 {
            p.update(&zeros[..pad]);
        }
    }
    if !ct.is_empty() {
        p.update(ct);
        let pad = (16 - (ct.len() & 15)) & 15;
        if pad > 0 {
            p.update(&zeros[..pad]);
        }
    }
    let mut lens = [0u8; 16];
    lens[0..8].copy_from_slice(&(ad.len() as u64).to_le_bytes());
    lens[8..16].copy_from_slice(&(ct.len() as u64).to_le_bytes());
    p.update(&lens);
    p.finalize()
}

fn aead_ietf_seal(
    key: &[u8; 32],
    nonce12: &[u8; 12],
    ad: &[u8],
    plain: &[u8],
) -> (Vec<u8>, [u8; 16]) {
    let mut ct = plain.to_vec();
    chacha20_ietf_xor(key, nonce12, 1, &mut ct);
    let tag = poly1305_aead_tag(key, nonce12, ad, &ct);
    (ct, tag)
}

fn aead_ietf_open_trunc(
    key: &[u8; 32],
    nonce12: &[u8; 12],
    ad: &[u8],
    ct: &[u8],
    wire_tag: &[u8],
) -> Result<Vec<u8>> {
    let expected = poly1305_aead_tag(key, nonce12, ad, ct);
    if !ct_eq(&expected[..wire_tag.len()], wire_tag) {
        bail!("AEAD authentication failed");
    }
    let mut plain = ct.to_vec();
    chacha20_ietf_xor(key, nonce12, 1, &mut plain);
    Ok(plain)
}

// ============================================================================
// 3. GF(2^255 - 19) Field Arithmetic & Monocypher-Compatible Elligator-2
// ============================================================================

const MASK51: u64 = (1u64 << 51) - 1;
const CURVE25519_A: u64 = 486_662;

/// Field element modulo p = 2^255 - 19 in 5 radix-2^51 limbs.
#[derive(Clone, Copy, Debug)]
struct Fe([u64; 5]);

impl Fe {
    const ZERO: Self = Self([0, 0, 0, 0, 0]);
    const ONE: Self = Self([1, 0, 0, 0, 0]);

    #[inline]
    fn from_u64(v: u64) -> Self {
        Self([v & MASK51, v >> 51, 0, 0, 0])
    }

    fn from_bytes_mask(s: &[u8; 32], mask_top_bits: u32) -> Self {
        let mut b = *s;
        if mask_top_bits == 1 {
            b[31] &= 0x7F;
        } else if mask_top_bits == 2 {
            b[31] &= 0x3F;
        }
        let load8 = |off: usize| -> u64 {
            u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
        };
        Self([
            load8(0) & MASK51,
            (load8(6) >> 3) & MASK51,
            (load8(12) >> 6) & MASK51,
            (load8(19) >> 1) & MASK51,
            (load8(24) >> 12) & MASK51,
        ])
    }

    fn reduce(mut self) -> Self {
        let mut c = self.0[0] >> 51;
        self.0[0] &= MASK51;
        self.0[1] += c;
        c = self.0[1] >> 51;
        self.0[1] &= MASK51;
        self.0[2] += c;
        c = self.0[2] >> 51;
        self.0[2] &= MASK51;
        self.0[3] += c;
        c = self.0[3] >> 51;
        self.0[3] &= MASK51;
        self.0[4] += c;
        c = self.0[4] >> 51;
        self.0[4] &= MASK51;
        self.0[0] += c * 19;
        c = self.0[0] >> 51;
        self.0[0] &= MASK51;
        self.0[1] += c;
        self
    }

    fn to_bytes(self) -> [u8; 32] {
        let mut l = self.reduce().0;
        // One extra carry in case l[1] reached 2^51
        for _ in 0..2 {
            let mut c = l[0] >> 51;
            l[0] &= MASK51;
            l[1] += c;
            c = l[1] >> 51;
            l[1] &= MASK51;
            l[2] += c;
            c = l[2] >> 51;
            l[2] &= MASK51;
            l[3] += c;
            c = l[3] >> 51;
            l[3] &= MASK51;
            l[4] += c;
            c = l[4] >> 51;
            l[4] &= MASK51;
            l[0] += c * 19;
        }
        // Conditional subtraction of p = 2^255 - 19
        let mut q = (l[0] + 19) >> 51;
        q = (l[1] + q) >> 51;
        q = (l[2] + q) >> 51;
        q = (l[3] + q) >> 51;
        q = (l[4] + q) >> 51;

        l[0] += 19 * q;
        let c0 = l[0] >> 51;
        l[0] &= MASK51;
        l[1] += c0;
        let c1 = l[1] >> 51;
        l[1] &= MASK51;
        l[2] += c1;
        let c2 = l[2] >> 51;
        l[2] &= MASK51;
        l[3] += c2;
        let c3 = l[3] >> 51;
        l[3] &= MASK51;
        l[4] += c3;
        l[4] &= MASK51;

        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&(l[0] | (l[1] << 51)).to_le_bytes());
        out[8..16].copy_from_slice(&((l[1] >> 13) | (l[2] << 38)).to_le_bytes());
        out[16..24].copy_from_slice(&((l[2] >> 26) | (l[3] << 25)).to_le_bytes());
        out[24..32].copy_from_slice(&((l[3] >> 39) | (l[4] << 12)).to_le_bytes());
        out
    }

    fn add(self, rhs: Self) -> Self {
        Self([
            self.0[0] + rhs.0[0],
            self.0[1] + rhs.0[1],
            self.0[2] + rhs.0[2],
            self.0[3] + rhs.0[3],
            self.0[4] + rhs.0[4],
        ])
        .reduce()
    }

    fn sub(self, rhs: Self) -> Self {
        let a = self.reduce().0;
        let b = rhs.reduce().0;
        // Add 2*p so every limb subtraction stays strictly non-negative.
        Self([
            (a[0] + ((1u64 << 52) - 38)) - b[0],
            (a[1] + ((1u64 << 52) - 2)) - b[1],
            (a[2] + ((1u64 << 52) - 2)) - b[2],
            (a[3] + ((1u64 << 52) - 2)) - b[3],
            (a[4] + ((1u64 << 52) - 2)) - b[4],
        ])
        .reduce()
    }

    fn neg(self) -> Self {
        Self::ZERO.sub(self)
    }

    fn mul(self, rhs: Self) -> Self {
        let a = self.reduce().0;
        let b = rhs.reduce().0;
        let (a0, a1, a2, a3, a4) = (a[0] as u128, a[1] as u128, a[2] as u128, a[3] as u128, a[4] as u128);
        let (b0, b1, b2, b3, b4) = (b[0] as u128, b[1] as u128, b[2] as u128, b[3] as u128, b[4] as u128);
        let (b1_19, b2_19, b3_19, b4_19) = (b1 * 19, b2 * 19, b3 * 19, b4 * 19);

        let mut t0 = a0 * b0 + a1 * b4_19 + a2 * b3_19 + a3 * b2_19 + a4 * b1_19;
        let mut t1 = a0 * b1 + a1 * b0 + a2 * b4_19 + a3 * b3_19 + a4 * b2_19;
        let mut t2 = a0 * b2 + a1 * b1 + a2 * b0 + a3 * b4_19 + a4 * b3_19;
        let mut t3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4 * b4_19;
        let mut t4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0;

        let mask = MASK51 as u128;
        let mut c = t0 >> 51;
        t0 &= mask;
        t1 += c;
        c = t1 >> 51;
        t1 &= mask;
        t2 += c;
        c = t2 >> 51;
        t2 &= mask;
        t3 += c;
        c = t3 >> 51;
        t3 &= mask;
        t4 += c;
        c = t4 >> 51;
        t4 &= mask;
        t0 += c * 19;
        c = t0 >> 51;
        t0 &= mask;
        t1 += c;

        Self([t0 as u64, t1 as u64, t2 as u64, t3 as u64, t4 as u64])
    }

    #[inline]
    fn sq(self) -> Self {
        self.mul(self)
    }

    fn sq_n(mut self, n: usize) -> Self {
        for _ in 0..n {
            self = self.sq();
        }
        self
    }

    /// Compute `self^((p - 5) / 8) = self^(2^252 - 3)`.
    fn pow_p58(self) -> Self {
        let t0 = self.sq();
        let t1 = t0.sq_n(2).mul(self);
        let t0 = t0.mul(t1);
        let t0 = t0.sq().mul(t1);
        let t1 = t0.sq_n(5);
        let t0 = t1.mul(t0);
        let t1 = t0.sq_n(10).mul(t0);
        let t2 = t1.sq_n(20).mul(t1);
        let t0 = t2.sq_n(10).mul(t0);
        let t1 = t0.sq_n(50).mul(t0);
        let t2 = t1.sq_n(100).mul(t1);
        let t0 = t2.sq_n(50).mul(t0);
        t0.sq_n(2).mul(self)
    }

    /// Compute `self^(p - 2)` (multiplicative inverse, or 0 for 0).
    fn invert(self) -> Self {
        // p - 2 = 2^255 - 21 = 8 * (2^252 - 3) + 3
        // Actually compute via pow_p58: self^(2^255 - 21) = (self^(2^252 - 3))^8 * self^3!
        // Check: 8*(2^252 - 3) + 3 = 2^255 - 24 + 3 = 2^255 - 21 = p - 2!
        let p58 = self.pow_p58();
        let x2 = self.sq();
        let x3 = x2.mul(self);
        p58.sq_n(3).mul(x3)
    }

    fn is_equal(self, rhs: Self) -> bool {
        ct_eq(&self.to_bytes(), &rhs.to_bytes())
    }

    fn is_odd(self) -> bool {
        (self.to_bytes()[0] & 1) != 0
    }

    /// `sqrt(-1) = 2^((p - 1) / 4) mod p`.
    fn sqrt_m1() -> Self {
        // (p - 1) / 4 = 2^253 - 5 = 2 * (2^252 - 3) + 1
        let two = Self::from_u64(2);
        two.pow_p58().sq().mul(two)
    }

    /// Inverse square root matching Monocypher's `invsqrt`:
    /// Returns `(isr, is_square)` where if `self` is a non-zero square then `isr^2 * self == 1`.
    fn invsqrt(self) -> (Self, bool) {
        let t0 = self.pow_p58();
        let quartic = t0.sq().mul(self);
        let sqrt_m1 = Self::sqrt_m1();
        let z0 = self.is_equal(Self::ZERO);
        let p1 = quartic.is_equal(Self::ONE);
        let m1 = quartic.is_equal(Self::ONE.neg());
        let ms = quartic.is_equal(sqrt_m1.neg());

        let isr = if m1 || ms {
            t0.mul(sqrt_m1)
        } else {
            t0
        };
        (isr, p1 || m1 || z0)
    }
}

/// Monocypher-compatible Elligator-2 direct map: 32-byte uniform representative -> Curve25519 u-coordinate.
pub fn elligator_map(hidden: &[u8; 32]) -> [u8; 32] {
    let a = Fe::from_u64(CURVE25519_A);
    let r = Fe::from_bytes_mask(hidden, 2);
    let r_sq = r.sq();
    let r1 = r_sq.add(r_sq); // 2 * r^2
    let r2 = r1.add(Fe::ONE); // 1 + 2 * r^2
    let w = a.neg().mul(r2.invert()); // -A / (1 + 2*r^2)
    // rhs = w^3 + A*w^2 + w = w * (w^2 + A*w + 1)
    let rhs = w.mul(w.sq().add(a.mul(w)).add(Fe::ONE));
    let (_, is_sq) = rhs.invsqrt();
    let u = if is_sq { w } else { w.neg().sub(a) };
    u.to_bytes()
}

/// Monocypher-compatible Elligator-2 inverse map: Curve25519 u-coordinate -> hidden representative (if representable).
pub fn elligator_rev(public_key: &[u8; 32], tweak: u8) -> Option<[u8; 32]> {
    let a = Fe::from_u64(CURVE25519_A);
    let u = Fe::from_bytes_mask(public_key, 1);
    let u_plus_a = u.add(a);
    let neg_two = Fe::from_u64(2).neg();
    let denom = u.mul(u_plus_a).mul(neg_two); // -2 * u * (u + A)
    if denom.is_equal(Fe::ZERO) {
        return None;
    }
    let (isr, is_sq) = denom.invsqrt();
    if !is_sq {
        return None;
    }
    let factor = if (tweak & 1) != 0 { u_plus_a } else { u };
    let mut r = isr.mul(factor);
    let twice_r = r.add(r);
    if twice_r.is_odd() {
        r = r.neg();
    }
    let mut hidden = r.to_bytes();
    hidden[31] |= tweak & 0xC0;
    Some(hidden)
}

/// Generate an ephemeral X25519 key pair `(hidden, secret_key, public_key)` whose
/// public key is Elligator-2 representable and satisfies `elligator_map(&hidden) == public_key`.
pub fn elligator_key_pair(seed: &[u8; 32]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let mut state = *seed;
    let zero_nonce = [0u8; 8];
    loop {
        let mut buf = [0u8; 64];
        chacha20_djb_xor(&state, &zero_nonce, 0, &mut buf);
        let sk: [u8; 32] = buf[0..32].try_into().unwrap();
        let next_seed: [u8; 32] = buf[32..64].try_into().unwrap();
        let tweak = buf[32];

        let secret = StaticSecret::from(sk);
        let pk = PublicKey::from(&secret).to_bytes();
        if let Some(hidden) = elligator_rev(&pk, tweak) {
            let mapped = elligator_map(&hidden);
            if ct_eq(&mapped, &pk) {
                return (hidden, sk, mapped);
            }
        }
        state = next_seed;
    }
}

fn x25519_dh(sk: &[u8; 32], pk: &[u8; 32]) -> [u8; 32] {
    let secret = StaticSecret::from(*sk);
    let peer = PublicKey::from(*pk);
    *secret.diffie_hellman(&peer).as_bytes()
}

// ============================================================================
// 4. DNC v1 Identity, Handshake, Replay Window & Packet Sealing/Opening
// ============================================================================

#[derive(Clone)]
pub struct DncIdentity {
    pub server_pk: [u8; 32],
    pub psk: [u8; 32],
    #[allow(dead_code)]
    pub has_psk: bool,
    pub tag_len: usize,
    pub routing_key: [u8; 32],
    #[allow(dead_code)]
    pub probe_key: [u8; 32],
}

impl DncIdentity {
    pub fn new_client(server_pk: [u8; 32], psk: Option<[u8; 32]>, full_tag: bool) -> Self {
        let (psk_bytes, has_psk) = match psk {
            Some(p) => (p, true),
            None => ([0u8; 32], false),
        };
        let routing_key = blake2b_keyed_32(&server_pk, &[b"dnc-v1-route", &psk_bytes]);
        let probe_key = blake2b_keyed_32(&server_pk, &[b"dnc-v1-probe", &psk_bytes]);
        Self {
            server_pk,
            psk: psk_bytes,
            has_psk,
            tag_len: if full_tag {
                DNC_TAG_LEN_FULL
            } else {
                DNC_TAG_LEN_SHORT
            },
            routing_key,
            probe_key,
        }
    }
}

#[derive(Clone)]
pub struct DncReplayWindow {
    pub largest_pn: u64,
    pub initialized: bool,
    words: [u64; DNC_REPLAY_WORDS],
}

impl Default for DncReplayWindow {
    fn default() -> Self {
        Self {
            largest_pn: 0,
            initialized: false,
            words: [0; DNC_REPLAY_WORDS],
        }
    }
}

impl DncReplayWindow {
    pub fn reconstruct_pn(&self, pn_low: u16) -> u64 {
        if !self.initialized {
            return pn_low as u64;
        }
        const PN_WIN: u64 = 1u64 << 16;
        const PN_HWIN: u64 = PN_WIN / 2;
        const PN_MASK: u64 = PN_WIN - 1;

        let expected = self.largest_pn.wrapping_add(1);
        let candidate = (expected & !PN_MASK) | (pn_low as u64);

        if candidate + PN_HWIN <= expected && candidate < (u64::MAX - PN_WIN) {
            return candidate + PN_WIN;
        }
        if candidate > expected + PN_HWIN && candidate >= PN_WIN {
            return candidate - PN_WIN;
        }
        candidate
    }

    pub fn check(&self, pn: u64) -> bool {
        if !self.initialized || pn > self.largest_pn {
            return true;
        }
        let diff = self.largest_pn - pn;
        if diff >= DNC_REPLAY_WINDOW_BITS {
            return false;
        }
        let idx = (pn & (DNC_REPLAY_WINDOW_BITS - 1)) as usize;
        (self.words[idx >> 6] & (1u64 << (idx & 63))) == 0
    }

    pub fn accept(&mut self, pn: u64) {
        if !self.initialized {
            self.initialized = true;
            self.largest_pn = pn;
            self.words = [0; DNC_REPLAY_WORDS];
            let idx = (pn & (DNC_REPLAY_WINDOW_BITS - 1)) as usize;
            self.words[idx >> 6] |= 1u64 << (idx & 63);
            return;
        }
        if pn > self.largest_pn {
            let shift = pn - self.largest_pn;
            if shift >= DNC_REPLAY_WINDOW_BITS {
                self.words = [0; DNC_REPLAY_WORDS];
            } else {
                for p in (self.largest_pn + 1)..=pn {
                    let clear_idx = (p & (DNC_REPLAY_WINDOW_BITS - 1)) as usize;
                    self.words[clear_idx >> 6] &= !(1u64 << (clear_idx & 63));
                }
            }
            self.largest_pn = pn;
        }
        let idx = (pn & (DNC_REPLAY_WINDOW_BITS - 1)) as usize;
        self.words[idx >> 6] |= 1u64 << (idx & 63);
    }
}

#[derive(Clone)]
pub struct DncHsClientState {
    pub c_hidden: [u8; 32],
    pub c_eph_sk: [u8; 32],
    pub c_eph_pk: [u8; 32],
    pub es: [u8; 32],
}

#[derive(Clone, Debug)]
pub struct DncHsReplyMeta {
    pub sid: u16,
    #[allow(dead_code)]
    pub server_caps: u16,
    pub egress_cluster_id: u32,
    pub observed_edns: u16,
}

#[derive(Clone)]
pub struct DncSessionCrypto {
    pub sid: u16,
    pub tag_len: usize,
    pub up_aead_key: [u8; 32],
    pub down_aead_key: [u8; 32],
    pub down_hp_key: [u8; 32],
    pub next_tx_pn: u64,
    pub rx_replay: DncReplayWindow,
    pub auth_failures: u32,
}

fn derive_hs1_key(
    es: &[u8; 32],
    c_eph_pk: &[u8; 32],
    server_pk: &[u8; 32],
    psk: &[u8; 32],
) -> [u8; 32] {
    blake2b_keyed_32(es, &[b"dnc-v1-hs1", c_eph_pk, server_pk, psk])
}

fn derive_session_keys(
    es: &[u8; 32],
    ee: &[u8; 32],
    c_eph_pk: &[u8; 32],
    s_eph_pk: &[u8; 32],
    server_pk: &[u8; 32],
    psk: &[u8; 32],
) -> ([u8; 32], [u8; 32], [u8; 32], [u8; 32]) {
    let master = blake2b_keyed_32(
        ee,
        &[b"dnc-v1-master", es, c_eph_pk, s_eph_pk, server_pk, psk],
    );
    let hs2_key = blake2b_keyed_32(&master, &[b"dnc-v1-hs2"]);
    let up_aead_key = blake2b_keyed_32(&master, &[b"dnc-v1-up-aead"]);
    let down_aead_key = blake2b_keyed_32(&master, &[b"dnc-v1-dn-aead"]);
    let down_hp_key = blake2b_keyed_32(&master, &[b"dnc-v1-dn-hp"]);
    (hs2_key, up_aead_key, down_aead_key, down_hp_key)
}

/// Build the 1-RTT DNC client handshake request packet (`50 + early_data.len()` bytes).
pub fn hs_client_init(
    id: &DncIdentity,
    rand32: &[u8; 32],
    early_data: &[u8],
) -> Result<(DncHsClientState, Vec<u8>)> {
    let (c_hidden, c_eph_sk, c_eph_pk) = elligator_key_pair(rand32);
    let es = x25519_dh(&c_eph_sk, &id.server_pk);
    if is_all_zero32(&es) {
        bail!("DNC handshake produced all-zero DH secret");
    }

    let hs1_key = derive_hs1_key(&es, &c_eph_pk, &id.server_pk, &id.psk);
    let tl = id.tag_len;

    let mut out = vec![0u8; DNC_HS_REQ_OVERHEAD + early_data.len()];
    out[0..tl].copy_from_slice(&c_hidden[0..tl]);

    let mut sid_masked = DNC_SID_HANDSHAKE.to_be_bytes();
    let nonce8: [u8; 8] = c_hidden[0..8].try_into().unwrap();
    chacha20_djb_xor(&id.routing_key, &nonce8, 0, &mut sid_masked);
    out[tl..tl + 2].copy_from_slice(&sid_masked);

    out[tl + 2..34].copy_from_slice(&c_hidden[tl..32]);

    let mut ad = [0u8; 42];
    ad[0..10].copy_from_slice(b"dnc-v1-c2s");
    ad[10..42].copy_from_slice(&c_hidden);

    const HS1_NONCE: [u8; 12] = *b"DNC_HS_1\0\0\0\0";
    let (ct, mac) = aead_ietf_seal(&hs1_key, &HS1_NONCE, &ad, early_data);
    out[34..50].copy_from_slice(&mac);
    out[50..].copy_from_slice(&ct);

    let st = DncHsClientState {
        c_hidden,
        c_eph_sk,
        c_eph_pk,
        es,
    };
    Ok((st, out))
}

/// Complete the 1-RTT DNC client handshake from the server's handshake response payload.
pub fn hs_client_finish(
    id: &DncIdentity,
    st: &DncHsClientState,
    rsp: &[u8],
) -> Result<(DncHsReplyMeta, DncSessionCrypto, Vec<u8>)> {
    if rsp.len() < DNC_HS_RSP_OVERHEAD {
        bail!("DNC handshake response too short ({}B)", rsp.len());
    }
    let s_eph_pk: [u8; 32] = rsp[0..32].try_into().unwrap();
    let hs2_mac = &rsp[32..48];
    let ct = &rsp[48..];

    let ee = x25519_dh(&st.c_eph_sk, &s_eph_pk);
    if is_all_zero32(&ee) {
        bail!("DNC handshake server DH secret is all-zero");
    }

    let (hs2_key, up_aead_key, down_aead_key, down_hp_key) = derive_session_keys(
        &st.es,
        &ee,
        &st.c_eph_pk,
        &s_eph_pk,
        &id.server_pk,
        &id.psk,
    );

    let mut ad = [0u8; 74];
    ad[0..10].copy_from_slice(b"dnc-v1-s2c");
    ad[10..42].copy_from_slice(&st.c_hidden);
    ad[42..74].copy_from_slice(&s_eph_pk);

    const HS2_NONCE: [u8; 12] = *b"DNC_HS_2\0\0\0\0";
    let plain = aead_ietf_open_trunc(&hs2_key, &HS2_NONCE, &ad, ct, hs2_mac)
        .map_err(|_| anyhow!("DNC handshake response authentication failed (verify server pubkey/PSK)"))?;
    if plain.len() < 10 {
        bail!("DNC handshake response plaintext too short");
    }

    let sid = u16::from_be_bytes([plain[0], plain[1]]);
    if sid >= DNC_MAX_SESSIONS {
        bail!("DNC server returned invalid session ID {sid:#06x}");
    }
    let server_caps = u16::from_be_bytes([plain[2], plain[3]]);
    let egress_cluster_id = u32::from_be_bytes([plain[4], plain[5], plain[6], plain[7]]);
    let observed_edns = u16::from_be_bytes([plain[8], plain[9]]);
    let early_rsp = plain[10..].to_vec();

    let meta = DncHsReplyMeta {
        sid,
        server_caps,
        egress_cluster_id,
        observed_edns,
    };
    let sc = DncSessionCrypto {
        sid,
        tag_len: id.tag_len,
        up_aead_key,
        down_aead_key,
        down_hp_key,
        next_tx_pn: 0,
        rx_replay: DncReplayWindow::default(),
        auth_failures: 0,
    };
    Ok((meta, sc, early_rsp))
}

/// Seal an upstream data/poll packet. Returns `(wire_packet, assigned_up_pn)`.
pub fn seal_upstream(
    id: &DncIdentity,
    sc: &mut DncSessionCrypto,
    path_id: u8,
    flags: u8,
    plain: &[u8],
) -> Result<(Vec<u8>, u64)> {
    if path_id >= DNC_MAX_PATHS || flags > 3 {
        bail!("invalid DNC upstream path_id={path_id} or flags={flags}");
    }
    let tl = sc.tag_len;
    let pn = sc.next_tx_pn;
    sc.next_tx_pn = sc.next_tx_pn.wrapping_add(1);

    let path_meta = (path_id << 2) | (flags & 0x03);

    let mut nonce12 = [0u8; 12];
    nonce12[0..4].copy_from_slice(b"DNUp");
    nonce12[4..12].copy_from_slice(&pn.to_be_bytes());

    let mut ad = [0u8; 16];
    ad[0..5].copy_from_slice(b"dnc1U");
    ad[5..7].copy_from_slice(&sc.sid.to_be_bytes());
    ad[7..15].copy_from_slice(&pn.to_be_bytes());
    ad[15] = path_meta;

    let (ct, full_mac) = aead_ietf_seal(&sc.up_aead_key, &nonce12, &ad, plain);

    let mut out = Vec::with_capacity(tl + DNC_MASKED_UP_HDR_LEN + ct.len());
    out.extend_from_slice(&full_mac[..tl]);

    let mut raw_hdr = [0u8; DNC_MASKED_UP_HDR_LEN];
    raw_hdr[0..2].copy_from_slice(&sc.sid.to_be_bytes());
    raw_hdr[2..4].copy_from_slice(&((pn & 0xFFFF) as u16).to_be_bytes());
    raw_hdr[4] = path_meta;
    let nonce8: [u8; 8] = full_mac[0..8].try_into().unwrap();
    chacha20_djb_xor(&id.routing_key, &nonce8, 0, &mut raw_hdr);
    out.extend_from_slice(&raw_hdr);
    out.extend_from_slice(&ct);

    Ok((out, pn))
}

#[derive(Debug)]
pub struct DownstreamOpened {
    pub plain: Vec<u8>,
    pub down_pn: u64,
    pub held_10ms: u8,
    pub backlog_pkts: u8,
}

/// Open and authenticate a downstream data packet tied to `expected_up_pn`.
pub fn open_downstream(
    sc: &mut DncSessionCrypto,
    expected_up_pn: u64,
    pkt: &[u8],
) -> Result<DownstreamOpened> {
    if sc.auth_failures >= DNC_MAX_FORGERIES {
        bail!("DNC session closed after excessive authentication failures");
    }
    let tl = sc.tag_len;
    let hdr_total = tl + DNC_MASKED_DOWN_HDR_LEN;
    if pkt.len() < hdr_total {
        bail!("DNC downstream packet too short ({}B)", pkt.len());
    }

    let mut raw_hdr = [0u8; DNC_MASKED_DOWN_HDR_LEN];
    raw_hdr.copy_from_slice(&pkt[tl..hdr_total]);
    let nonce8: [u8; 8] = pkt[0..8].try_into().unwrap();
    chacha20_djb_xor(&sc.down_hp_key, &nonce8, 0, &mut raw_hdr);

    let pn_low = u16::from_be_bytes([raw_hdr[0], raw_hdr[1]]);
    let held_10ms = raw_hdr[2];
    let backlog_pkts = raw_hdr[3];

    let down_pn = sc.rx_replay.reconstruct_pn(pn_low);
    if !sc.rx_replay.check(down_pn) {
        bail!("DNC downstream replay detected (down_pn={down_pn})");
    }

    let mut nonce12 = [0u8; 12];
    nonce12[0..4].copy_from_slice(b"DNDn");
    nonce12[4..12].copy_from_slice(&down_pn.to_be_bytes());

    let mut ad = [0u8; 25];
    ad[0..5].copy_from_slice(b"dnc1D");
    ad[5..7].copy_from_slice(&sc.sid.to_be_bytes());
    ad[7..15].copy_from_slice(&expected_up_pn.to_be_bytes());
    ad[15..23].copy_from_slice(&down_pn.to_be_bytes());
    ad[23] = held_10ms;
    ad[24] = backlog_pkts;

    let plain = match aead_ietf_open_trunc(&sc.down_aead_key, &nonce12, &ad, &pkt[hdr_total..], &pkt[0..tl]) {
        Ok(p) => p,
        Err(e) => {
            sc.auth_failures += 1;
            return Err(e);
        }
    };

    sc.auth_failures = 0;
    sc.rx_replay.accept(down_pn);

    Ok(DownstreamOpened {
        plain,
        down_pn,
        held_10ms,
        backlog_pkts,
    })
}

/// Stateless probe request packet (used for fast resolver verification).
#[allow(dead_code)]
#[derive(Debug, Clone, Copy)]
pub struct DncProbeReq {
    pub hunter_token: u64,
    pub probe_flags: u8,
    pub domain_idx: u8,
    pub probe_seq: u16,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy)]
pub struct DncProbeRsp {
    pub echoed_token: u64,
    pub egress_cluster_id: u32,
    pub observed_edns: u16,
    pub caps_flags: u8,
    pub domain_idx: u8,
}

#[allow(dead_code)]
pub fn probe_seal_req(id: &DncIdentity, req: &DncProbeReq) -> Vec<u8> {
    let mut body = [0u8; 12];
    body[0..8].copy_from_slice(&req.hunter_token.to_be_bytes());
    body[8] = req.probe_flags;
    body[9] = req.domain_idx;
    body[10..12].copy_from_slice(&req.probe_seq.to_be_bytes());

    let mac = blake2b_keyed_16(&id.probe_key, &[b"dnc-prq", &body]);
    let tl = id.tag_len;
    let nonce8: [u8; 8] = mac[0..8].try_into().unwrap();

    let mut sid_raw = DNC_SID_PROBE.to_be_bytes();
    chacha20_djb_xor(&id.routing_key, &nonce8, 0, &mut sid_raw);
    chacha20_djb_xor(&id.probe_key, &nonce8, 0, &mut body);

    let mut out = Vec::with_capacity(tl + 14);
    out.extend_from_slice(&mac[..tl]);
    out.extend_from_slice(&sid_raw);
    out.extend_from_slice(&body);
    out
}

#[allow(dead_code)]
pub fn probe_open_rsp(id: &DncIdentity, pkt: &[u8]) -> Result<DncProbeRsp> {
    if pkt.len() < DNC_PROBE_RSP_LEN {
        bail!("DNC probe response too short");
    }
    let nonce8: [u8; 8] = pkt[0..8].try_into().unwrap();
    let mut body = [0u8; 16];
    body.copy_from_slice(&pkt[8..24]);
    chacha20_djb_xor(&id.probe_key, &nonce8, 0, &mut body);

    let expected = blake2b_keyed_8(&id.probe_key, &[b"dnc-prs", &body]);
    if !ct_eq(&expected, &pkt[0..8]) {
        bail!("DNC probe response MAC mismatch");
    }
    Ok(DncProbeRsp {
        echoed_token: u64::from_be_bytes(body[0..8].try_into().unwrap()),
        egress_cluster_id: u32::from_be_bytes(body[8..12].try_into().unwrap()),
        observed_edns: u16::from_be_bytes(body[12..14].try_into().unwrap()),
        caps_flags: body[14],
        domain_idx: body[15],
    })
}

/// Parse a 64-character hex string into a 32-byte array.
pub fn parse_hex_key32(hex_str: &str, label: &str) -> Result<[u8; 32]> {
    let clean = hex_str.trim();
    let bytes = hex::decode(clean)
        .map_err(|e| anyhow!("invalid {label} hex (expected 64 hex chars): {e}"))?;
    if bytes.len() != 32 {
        bail!("{label} must be 32 bytes (64 hex chars), got {} bytes", bytes.len());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{ChaCha20Poly1305, Nonce};

    #[test]
    fn field_and_elligator2_roundtrip() {
        let sm1 = Fe::sqrt_m1();
        assert!(sm1.sq().is_equal(Fe::ONE.neg()));

        for i in 1u8..=8 {
            let mut seed = [0xA5u8; 32];
            seed[0] = i;
            seed[31] = i.wrapping_mul(17);
            let (hidden, sk, pk) = elligator_key_pair(&seed);
            let mapped = elligator_map(&hidden);
            assert_eq!(mapped, pk);
            let secret = StaticSecret::from(sk);
            assert_eq!(PublicKey::from(&secret).to_bytes(), pk);
        }
    }

    #[test]
    fn aead_matches_chacha20poly1305_crate_bit_for_bit() {
        let key = [0x42u8; 32];
        let nonce = *b"DNC_HS_1\x00\x00\x00\x00";
        let ad = b"dnc-v1-associated-data-check";
        let plain = b"hello dnc pure rust aead test payload!";

        let (ct, tag) = aead_ietf_seal(&key, &nonce, ad, plain);

        let cipher = ChaCha20Poly1305::new((&key).into());
        let expected = cipher
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: plain, aad: ad })
            .unwrap();
        assert_eq!(expected.len(), ct.len() + 16);
        assert_eq!(&expected[..ct.len()], &ct[..]);
        assert_eq!(&expected[ct.len()..], &tag[..]);

        // Both 8-byte truncated and 16-byte full tags verify cleanly
        assert_eq!(aead_ietf_open_trunc(&key, &nonce, ad, &ct, &tag[..8]).unwrap(), plain);
        assert_eq!(aead_ietf_open_trunc(&key, &nonce, ad, &ct, &tag).unwrap(), plain);

        let mut bad_tag = tag;
        bad_tag[0] ^= 1;
        assert!(aead_ietf_open_trunc(&key, &nonce, ad, &ct, &bad_tag[..8]).is_err());
    }

    #[test]
    fn handshake_and_bidirectional_data_roundtrip_8b_and_16b_tags() {
        for &(full_tag, use_psk) in &[(false, false), (true, true)] {
            let server_sk = [0x11u8; 32];
            let server_pk = PublicKey::from(&StaticSecret::from(server_sk)).to_bytes();
            let psk = use_psk.then_some([0x77u8; 32]);

            let id = DncIdentity::new_client(server_pk, psk, full_tag);
            let tl = id.tag_len;
            let rand32 = [0x22u8; 32];
            let (st, req) = hs_client_init(&id, &rand32, b"\x01").unwrap();
            assert_eq!(req.len(), DNC_HS_REQ_OVERHEAD + 1);

            // Simulate dnc-server handshake responder
            let mut c_hidden = [0u8; 32];
            c_hidden[0..tl].copy_from_slice(&req[0..tl]);
            c_hidden[tl..32].copy_from_slice(&req[tl + 2..34]);
            let mut sid_bytes = [req[tl], req[tl + 1]];
            chacha20_djb_xor(&id.routing_key, c_hidden[0..8].try_into().unwrap(), 0, &mut sid_bytes);
            assert_eq!(u16::from_be_bytes(sid_bytes), DNC_SID_HANDSHAKE);

            let c_eph_pk = elligator_map(&c_hidden);
            let es = x25519_dh(&server_sk, &c_eph_pk);
            let hs1_key = derive_hs1_key(&es, &c_eph_pk, &server_pk, &id.psk);
            let mut ad1 = [0u8; 42];
            ad1[0..10].copy_from_slice(b"dnc-v1-c2s");
            ad1[10..42].copy_from_slice(&c_hidden);
            let early = aead_ietf_open_trunc(&hs1_key, b"DNC_HS_1\0\0\0\0", &ad1, &req[50..], &req[34..50]).unwrap();
            assert_eq!(early, b"\x01");

            let s_eph_sk = [0x33u8; 32];
            let s_eph_pk = PublicKey::from(&StaticSecret::from(s_eph_sk)).to_bytes();
            let ee = x25519_dh(&s_eph_sk, &c_eph_pk);
            let (hs2_key, srv_up_key, srv_dn_key, srv_dn_hp) =
                derive_session_keys(&es, &ee, &c_eph_pk, &s_eph_pk, &server_pk, &id.psk);

            let mut plain_hdr = [0u8; 10];
            plain_hdr[0..2].copy_from_slice(&7u16.to_be_bytes());
            plain_hdr[2..4].copy_from_slice(&3u16.to_be_bytes());
            plain_hdr[4..8].copy_from_slice(&0xAABB_CCDDu32.to_be_bytes());
            plain_hdr[8..10].copy_from_slice(&1232u16.to_be_bytes());
            let mut ad2 = [0u8; 74];
            ad2[0..10].copy_from_slice(b"dnc-v1-s2c");
            ad2[10..42].copy_from_slice(&c_hidden);
            ad2[42..74].copy_from_slice(&s_eph_pk);
            let (ct2, mac2) = aead_ietf_seal(&hs2_key, b"DNC_HS_2\0\0\0\0", &ad2, &plain_hdr);
            let mut rsp = Vec::with_capacity(58);
            rsp.extend_from_slice(&s_eph_pk);
            rsp.extend_from_slice(&mac2);
            rsp.extend_from_slice(&ct2);

            let (meta, mut cli_sc, _) = hs_client_finish(&id, &st, &rsp).unwrap();
            assert_eq!(meta.sid, 7);
            assert_eq!(meta.egress_cluster_id, 0xAABB_CCDD);
            assert_eq!(meta.observed_edns, 1232);

            // Upstream packet client -> server
            let (up_pkt, up_pn) = seal_upstream(&id, &mut cli_sc, 3, 1, b"upstream-frame").unwrap();
            assert_eq!(up_pn, 0);
            let mut up_hdr = [0u8; 5];
            up_hdr.copy_from_slice(&up_pkt[tl..tl + 5]);
            chacha20_djb_xor(&id.routing_key, up_pkt[0..8].try_into().unwrap(), 0, &mut up_hdr);
            assert_eq!(u16::from_be_bytes([up_hdr[0], up_hdr[1]]), 7);
            assert_eq!(up_hdr[4], (3 << 2) | 1);
            let mut up_nonce = [0u8; 12];
            up_nonce[0..4].copy_from_slice(b"DNUp");
            up_nonce[4..12].copy_from_slice(&up_pn.to_be_bytes());
            let mut up_ad = [0u8; 16];
            up_ad[0..5].copy_from_slice(b"dnc1U");
            up_ad[5..7].copy_from_slice(&7u16.to_be_bytes());
            up_ad[7..15].copy_from_slice(&up_pn.to_be_bytes());
            up_ad[15] = up_hdr[4];
            let opened_up = aead_ietf_open_trunc(&srv_up_key, &up_nonce, &up_ad, &up_pkt[tl + 5..], &up_pkt[..tl]).unwrap();
            assert_eq!(opened_up, b"upstream-frame");

            // Downstream packet server -> client
            let down_pn = 42u64;
            let mut dn_nonce = [0u8; 12];
            dn_nonce[0..4].copy_from_slice(b"DNDn");
            dn_nonce[4..12].copy_from_slice(&down_pn.to_be_bytes());
            let mut dn_ad = [0u8; 25];
            dn_ad[0..5].copy_from_slice(b"dnc1D");
            dn_ad[5..7].copy_from_slice(&7u16.to_be_bytes());
            dn_ad[7..15].copy_from_slice(&up_pn.to_be_bytes());
            dn_ad[15..23].copy_from_slice(&down_pn.to_be_bytes());
            dn_ad[23] = 5;
            dn_ad[24] = 9;
            let (dn_ct, dn_mac) = aead_ietf_seal(&srv_dn_key, &dn_nonce, &dn_ad, b"downstream-frame");
            let mut dn_hdr = [0u8; 4];
            dn_hdr[0..2].copy_from_slice(&(down_pn as u16).to_be_bytes());
            dn_hdr[2] = 5;
            dn_hdr[3] = 9;
            chacha20_djb_xor(&srv_dn_hp, dn_mac[0..8].try_into().unwrap(), 0, &mut dn_hdr);
            let mut dn_pkt = Vec::new();
            dn_pkt.extend_from_slice(&dn_mac[..tl]);
            dn_pkt.extend_from_slice(&dn_hdr);
            dn_pkt.extend_from_slice(&dn_ct);

            let opened_dn = open_downstream(&mut cli_sc, up_pn, &dn_pkt).unwrap();
            assert_eq!(opened_dn.plain, b"downstream-frame");
            assert_eq!(opened_dn.down_pn, 42);
            assert_eq!(opened_dn.held_10ms, 5);
            assert_eq!(opened_dn.backlog_pkts, 9);
            // Replay must be rejected
            assert!(open_downstream(&mut cli_sc, up_pn, &dn_pkt).is_err());
        }
    }
}
