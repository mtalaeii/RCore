//! Pure-Rust DNC v1 wire framing, ACK range set & GF(2^8) RLNC FEC decoder
//! (exact wire match to `xChunkBase/dnc` `dnc_frames.c`, `dnc_session.c`, and `dnc_rlnc.c`).

use anyhow::{bail, Result};

pub const DNC_FR_PAD: u8 = 0x00;
pub const DNC_FR_ACK: u8 = 0x01;
pub const DNC_FR_LOST: u8 = 0x02;
pub const DNC_FR_STREAM_BASE: u8 = 0x04;
pub const DNC_FR_STREAM_FIN: u8 = 0x01;
pub const DNC_FR_STREAM_LEN: u8 = 0x02;
pub const DNC_FR_STREAM_OFF: u8 = 0x04;
pub const DNC_FR_OPEN: u8 = 0x14;
pub const DNC_FR_OPENED: u8 = 0x15;
pub const DNC_FR_MAX_STREAM: u8 = 0x16;
pub const DNC_FR_RESET: u8 = 0x17;
pub const DNC_FR_RLNC: u8 = 0x1A;
pub const DNC_FR_RLNC_LEN: u8 = 0x1B;

pub const DNC_ATYP_IPV4: u8 = 0x01;
pub const DNC_ATYP_DOMAIN: u8 = 0x03;
pub const DNC_ATYP_IPV6: u8 = 0x04;

pub const DNC_MAX_ACK_RANGES: usize = 8;
pub const DNC_MAX_LOST_PNS: usize = 32;
pub const DNC_RLNC_MAX_K: usize = 32;
pub const DNC_RLNC_MAX_SYM: usize = 2048;

// ============================================================================
// 1. QUIC-style Variable-Length Integers (RFC 9000 §16) & up_ctrl Header
// ============================================================================

pub fn varint_len(v: u64) -> usize {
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

pub fn varint_put(buf: &mut Vec<u8>, v: u64) -> Result<()> {
    if v >= (1u64 << 62) {
        bail!("varint overflow: {v}");
    }
    if v < (1 << 6) {
        buf.push(v as u8);
    } else if v < (1 << 14) {
        buf.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
    } else if v < (1 << 30) {
        buf.extend_from_slice(&((v as u32) | 0x8000_0000).to_be_bytes());
    } else {
        buf.extend_from_slice(&(v | 0xC000_0000_0000_0000).to_be_bytes());
    }
    Ok(())
}

pub fn varint_get(buf: &[u8], pos: &mut usize) -> Result<u64> {
    if *pos >= buf.len() {
        bail!("truncated varint");
    }
    let first = buf[*pos];
    match first >> 6 {
        0 => {
            *pos += 1;
            Ok((first & 0x3F) as u64)
        }
        1 => {
            if *pos + 2 > buf.len() {
                bail!("truncated 2-byte varint");
            }
            let v = u16::from_be_bytes([buf[*pos], buf[*pos + 1]]) & 0x3FFF;
            *pos += 2;
            Ok(v as u64)
        }
        2 => {
            if *pos + 4 > buf.len() {
                bail!("truncated 4-byte varint");
            }
            let v = u32::from_be_bytes(buf[*pos..*pos + 4].try_into().unwrap()) & 0x3FFF_FFFF;
            *pos += 4;
            Ok(v as u64)
        }
        _ => {
            if *pos + 8 > buf.len() {
                bail!("truncated 8-byte varint");
            }
            let v = u64::from_be_bytes(buf[*pos..*pos + 8].try_into().unwrap())
                & 0x3FFF_FFFF_FFFF_FFFF;
            *pos += 8;
            Ok(v)
        }
    }
}

pub fn size_class_to_bytes(cls6: u8) -> u16 {
    let c = cls6 & 0x3F;
    if c <= 23 {
        512 + (c as u16) * 32
    } else if c <= 47 {
        1280 + ((c - 24) as u16) * 128
    } else if c == 63 {
        16384
    } else {
        4608 + ((c - 48) as u16) * 768
    }
}

pub fn bytes_to_size_class(bytes: u16) -> u8 {
    let mut best = 0u8;
    for c in 0u8..64 {
        if size_class_to_bytes(c) <= bytes {
            best = c;
        } else {
            break;
        }
    }
    best
}

#[inline]
pub fn pack_up_ctrl(hold_cls: u8, max_down_bytes: u16) -> u8 {
    ((hold_cls & 0x03) << 6) | (bytes_to_size_class(max_down_bytes) & 0x3F)
}

// ============================================================================
// 2. Frame Structs & Wire Encoders / Decoders
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PnRange {
    pub start: u64,
    pub end: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrAck {
    pub largest_pn: u64,
    pub ack_delay_ms: u32,
    pub ranges: Vec<PnRange>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrLost {
    pub pns: Vec<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrStream {
    pub stream_id: u32,
    pub offset: u64,
    pub fin: bool,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrOpen {
    pub stream_id: u32,
    pub atyp: u8,
    pub addr: Vec<u8>,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrRlnc {
    pub gen_id: u32,
    pub k: u8,
    pub seed: u16,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DncFrame {
    Ack(FrAck),
    Lost(FrLost),
    Stream(FrStream),
    #[allow(dead_code)]
    Open(FrOpen),
    Opened { stream_id: u32, status: u8 },
    MaxStream { stream_id: u32, max_off: u64 },
    Reset { stream_id: u32, err_code: u32 },
    Rlnc(FrRlnc),
}

pub fn put_fr_ack(buf: &mut Vec<u8>, fr: &FrAck) -> Result<()> {
    if fr.ranges.is_empty() || fr.ranges.len() > DNC_MAX_ACK_RANGES {
        bail!("invalid ACK range count");
    }
    let saved = buf.len();
    buf.push(DNC_FR_ACK);
    if varint_put(buf, fr.largest_pn).is_err()
        || varint_put(buf, fr.ack_delay_ms as u64).is_err()
        || varint_put(buf, (fr.ranges.len() - 1) as u64).is_err()
    {
        buf.truncate(saved);
        bail!("failed encoding ACK header");
    }
    if fr.ranges[0].end < fr.ranges[0].start {
        buf.truncate(saved);
        bail!("invalid ACK range[0]");
    }
    let first_len = fr.ranges[0].end - fr.ranges[0].start;
    varint_put(buf, first_len)?;

    let mut prev_start = fr.ranges[0].start;
    for r in &fr.ranges[1..] {
        if r.end < r.start || prev_start < r.end + 2 {
            buf.truncate(saved);
            bail!("invalid ACK range ordering");
        }
        let gap = prev_start - r.end - 2;
        let rlen = r.end - r.start;
        varint_put(buf, gap)?;
        varint_put(buf, rlen)?;
        prev_start = r.start;
    }
    Ok(())
}

#[allow(dead_code)]
pub fn put_fr_lost(buf: &mut Vec<u8>, pns: &[u64]) -> Result<()> {
    if pns.is_empty() || pns.len() > DNC_MAX_LOST_PNS {
        bail!("invalid LOST count");
    }
    let saved = buf.len();
    buf.push(DNC_FR_LOST);
    buf.push(pns.len() as u8);
    varint_put(buf, pns[0])?;
    for w in pns.windows(2) {
        if w[1] <= w[0] {
            buf.truncate(saved);
            bail!("LOST PNs must be strictly ascending");
        }
        varint_put(buf, w[1] - w[0] - 1)?;
    }
    Ok(())
}

pub fn put_fr_stream(
    buf: &mut Vec<u8>,
    stream_id: u32,
    offset: u64,
    fin: bool,
    data: &[u8],
    is_last_in_pkt: bool,
) -> Result<()> {
    let mut flags = 0u8;
    if fin {
        flags |= DNC_FR_STREAM_FIN;
    }
    if !is_last_in_pkt {
        flags |= DNC_FR_STREAM_LEN;
    }
    if offset > 0 {
        flags |= DNC_FR_STREAM_OFF;
    }
    buf.push(DNC_FR_STREAM_BASE + flags);
    varint_put(buf, stream_id as u64)?;
    if offset > 0 {
        varint_put(buf, offset)?;
    }
    if !is_last_in_pkt {
        varint_put(buf, data.len() as u64)?;
    }
    buf.extend_from_slice(data);
    Ok(())
}

pub fn put_fr_open(buf: &mut Vec<u8>, fr: &FrOpen) -> Result<()> {
    if fr.addr.is_empty() || fr.addr.len() > 255 {
        bail!("invalid OPEN address length");
    }
    if fr.atyp == DNC_ATYP_IPV4 && fr.addr.len() != 4 {
        bail!("OPEN IPv4 must be 4 bytes");
    }
    if fr.atyp == DNC_ATYP_IPV6 && fr.addr.len() != 16 {
        bail!("OPEN IPv6 must be 16 bytes");
    }
    buf.push(DNC_FR_OPEN);
    varint_put(buf, fr.stream_id as u64)?;
    buf.push(fr.atyp);
    if fr.atyp == DNC_ATYP_DOMAIN {
        buf.push(fr.addr.len() as u8);
    }
    buf.extend_from_slice(&fr.addr);
    buf.extend_from_slice(&fr.port.to_be_bytes());
    Ok(())
}

pub fn put_fr_max_stream(buf: &mut Vec<u8>, stream_id: u32, max_off: u64) -> Result<()> {
    buf.push(DNC_FR_MAX_STREAM);
    varint_put(buf, stream_id as u64)?;
    varint_put(buf, max_off)?;
    Ok(())
}

pub fn put_fr_reset(buf: &mut Vec<u8>, stream_id: u32, err_code: u32) -> Result<()> {
    buf.push(DNC_FR_RESET);
    varint_put(buf, stream_id as u64)?;
    varint_put(buf, err_code as u64)?;
    Ok(())
}

/// Decode all frames in a DNC packet plaintext slice (stops at trailing PADs).
pub fn decode_frames(buf: &[u8]) -> Result<Vec<DncFrame>> {
    let mut frames = Vec::new();
    let mut pos = 0usize;

    while pos < buf.len() {
        while pos < buf.len() && buf[pos] == DNC_FR_PAD {
            pos += 1;
        }
        if pos >= buf.len() {
            break;
        }
        let ftype = buf[pos];
        pos += 1;

        if (DNC_FR_STREAM_BASE..DNC_FR_STREAM_BASE + 8).contains(&ftype) {
            let flags = ftype - DNC_FR_STREAM_BASE;
            let fin = (flags & DNC_FR_STREAM_FIN) != 0;
            let sid = varint_get(buf, &mut pos)?;
            if sid > u32::MAX as u64 {
                bail!("STREAM id overflow");
            }
            let offset = if (flags & DNC_FR_STREAM_OFF) != 0 {
                varint_get(buf, &mut pos)?
            } else {
                0
            };
            let flen = if (flags & DNC_FR_STREAM_LEN) != 0 {
                let l = varint_get(buf, &mut pos)? as usize;
                if l > buf.len() - pos {
                    bail!("truncated STREAM frame");
                }
                l
            } else {
                buf.len() - pos
            };
            let data = buf[pos..pos + flen].to_vec();
            pos += flen;
            frames.push(DncFrame::Stream(FrStream {
                stream_id: sid as u32,
                offset,
                fin,
                data,
            }));
            continue;
        }

        match ftype {
            DNC_FR_ACK => {
                let largest = varint_get(buf, &mut pos)?;
                let delay = varint_get(buf, &mut pos)?;
                let extra = varint_get(buf, &mut pos)? as usize;
                let first_len = varint_get(buf, &mut pos)?;
                if extra >= DNC_MAX_ACK_RANGES || first_len > largest {
                    bail!("malformed ACK frame");
                }
                let mut ranges = Vec::with_capacity(extra + 1);
                let first_start = largest - first_len;
                ranges.push(PnRange {
                    start: first_start,
                    end: largest,
                });
                let mut prev_start = first_start;
                for _ in 0..extra {
                    let gap = varint_get(buf, &mut pos)?;
                    let rlen = varint_get(buf, &mut pos)?;
                    if prev_start < gap + 2 {
                        bail!("malformed ACK gap");
                    }
                    let end = prev_start - gap - 2;
                    if rlen > end {
                        bail!("malformed ACK range length");
                    }
                    let start = end - rlen;
                    ranges.push(PnRange { start, end });
                    prev_start = start;
                }
                frames.push(DncFrame::Ack(FrAck {
                    largest_pn: largest,
                    ack_delay_ms: delay as u32,
                    ranges,
                }));
            }
            DNC_FR_LOST => {
                if pos >= buf.len() {
                    bail!("truncated LOST frame");
                }
                let cnt = buf[pos] as usize;
                pos += 1;
                if cnt == 0 || cnt > DNC_MAX_LOST_PNS {
                    bail!("invalid LOST count {cnt}");
                }
                let mut pns = Vec::with_capacity(cnt);
                let mut cur = varint_get(buf, &mut pos)?;
                pns.push(cur);
                for _ in 1..cnt {
                    let delta = varint_get(buf, &mut pos)?;
                    cur = cur.saturating_add(delta).saturating_add(1);
                    pns.push(cur);
                }
                frames.push(DncFrame::Lost(FrLost { pns }));
            }
            DNC_FR_OPEN => {
                let sid = varint_get(buf, &mut pos)?;
                if sid > u32::MAX as u64 || pos >= buf.len() {
                    bail!("malformed OPEN frame");
                }
                let atyp = buf[pos];
                pos += 1;
                let alen = match atyp {
                    DNC_ATYP_IPV4 => 4usize,
                    DNC_ATYP_IPV6 => 16usize,
                    DNC_ATYP_DOMAIN => {
                        if pos >= buf.len() {
                            bail!("truncated OPEN domain length");
                        }
                        let l = buf[pos] as usize;
                        pos += 1;
                        if l == 0 {
                            bail!("empty OPEN domain");
                        }
                        l
                    }
                    _ => bail!("invalid OPEN atyp {atyp}"),
                };
                if pos + alen + 2 > buf.len() {
                    bail!("truncated OPEN addr/port");
                }
                let addr = buf[pos..pos + alen].to_vec();
                pos += alen;
                let port = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
                pos += 2;
                frames.push(DncFrame::Open(FrOpen {
                    stream_id: sid as u32,
                    atyp,
                    addr,
                    port,
                }));
            }
            DNC_FR_OPENED => {
                let sid = varint_get(buf, &mut pos)?;
                if sid > u32::MAX as u64 || pos >= buf.len() {
                    bail!("truncated OPENED frame");
                }
                let status = buf[pos];
                pos += 1;
                frames.push(DncFrame::Opened {
                    stream_id: sid as u32,
                    status,
                });
            }
            DNC_FR_MAX_STREAM => {
                let sid = varint_get(buf, &mut pos)?;
                let max_off = varint_get(buf, &mut pos)?;
                if sid > u32::MAX as u64 {
                    bail!("MAX_STREAM id overflow");
                }
                frames.push(DncFrame::MaxStream {
                    stream_id: sid as u32,
                    max_off,
                });
            }
            DNC_FR_RESET => {
                let sid = varint_get(buf, &mut pos)?;
                let ec = varint_get(buf, &mut pos)?;
                if sid > u32::MAX as u64 || ec > u32::MAX as u64 {
                    bail!("RESET overflow");
                }
                frames.push(DncFrame::Reset {
                    stream_id: sid as u32,
                    err_code: ec as u32,
                });
            }
            DNC_FR_RLNC | DNC_FR_RLNC_LEN => {
                let gid = varint_get(buf, &mut pos)?;
                if gid > u32::MAX as u64 || pos + 3 > buf.len() {
                    bail!("truncated RLNC frame");
                }
                let k = buf[pos];
                let seed = u16::from_be_bytes([buf[pos + 1], buf[pos + 2]]);
                pos += 3;
                if !(2..=32).contains(&k) {
                    bail!("invalid RLNC k={k}");
                }
                let dlen = if ftype == DNC_FR_RLNC_LEN {
                    let l = varint_get(buf, &mut pos)? as usize;
                    if l > buf.len() - pos {
                        bail!("truncated RLNC payload");
                    }
                    l
                } else {
                    buf.len() - pos
                };
                let data = buf[pos..pos + dlen].to_vec();
                pos += dlen;
                frames.push(DncFrame::Rlnc(FrRlnc {
                    gen_id: gid as u32,
                    k,
                    seed,
                    data,
                }));
            }
            other => bail!("unknown DNC frame type 0x{other:02x}"),
        }
    }

    Ok(frames)
}

// ============================================================================
// 3. Descending ACK Range Set (exact match to `dnc_ackset_t`)
// ============================================================================

#[derive(Default, Clone)]
pub struct AckSet {
    ranges: Vec<PnRange>,
    dirty: bool,
    last_sent_us: u64,
}

impl AckSet {
    pub fn add(&mut self, pn: u64) {
        self.dirty = true;
        let mut idx = 0usize;
        while idx < self.ranges.len() && self.ranges[idx].start > pn.saturating_add(1) {
            idx += 1;
        }
        if idx < self.ranges.len() && pn >= self.ranges[idx].start && pn <= self.ranges[idx].end {
            return;
        }
        let merge_left = idx < self.ranges.len() && self.ranges[idx].start == pn + 1;
        let merge_right = idx < self.ranges.len() && self.ranges[idx].end + 1 == pn;

        if merge_left {
            self.ranges[idx].start = pn;
            if idx + 1 < self.ranges.len() && self.ranges[idx + 1].end + 1 >= self.ranges[idx].start {
                self.ranges[idx].start = self.ranges[idx + 1].start;
                self.ranges.remove(idx + 1);
            }
            return;
        }
        if merge_right {
            self.ranges[idx].end = pn;
            if idx > 0 && self.ranges[idx - 1].start <= self.ranges[idx].end + 1 {
                self.ranges[idx - 1].start = self.ranges[idx].start;
                self.ranges.remove(idx);
            }
            return;
        }
        if self.ranges.len() == DNC_MAX_ACK_RANGES {
            if idx >= DNC_MAX_ACK_RANGES {
                return;
            }
            self.ranges.pop();
        }
        self.ranges.insert(idx, PnRange { start: pn, end: pn });
    }

    pub fn build(&mut self, now_us: u64) -> Option<FrAck> {
        if self.ranges.is_empty() {
            return None;
        }
        if !self.dirty && now_us.saturating_sub(self.last_sent_us) < 150_000 {
            return None;
        }
        self.dirty = false;
        self.last_sent_us = now_us;
        Some(FrAck {
            largest_pn: self.ranges[0].end,
            ack_delay_ms: 0,
            ranges: self.ranges.clone(),
        })
    }
}

// ============================================================================
// 4. GF(2^8) (0x11D) RLNC Gaussian Elimination Decoder (exact match to `dnc_rlnc.c`)
// ============================================================================

struct Gf256Tables {
    exp: [u8; 512],
    log: [u8; 256],
}

fn gf256_tables() -> &'static Gf256Tables {
    static TABLES: std::sync::OnceLock<Gf256Tables> = std::sync::OnceLock::new();
    TABLES.get_or_init(|| {
        let mut exp = [0u8; 512];
        let mut log = [0u8; 256];
        let mut x: u16 = 1;
        for i in 0..255usize {
            exp[i] = x as u8;
            log[x as usize] = i as u8;
            x <<= 1;
            if (x & 0x100) != 0 {
                x ^= 0x11D;
            }
        }
        for i in 255..512usize {
            exp[i] = exp[i - 255];
        }
        log[0] = 0;
        Gf256Tables { exp, log }
    })
}

fn gf256_inv(a: u8) -> u8 {
    if a == 0 {
        return 0;
    }
    let t = gf256_tables();
    t.exp[255 - t.log[a as usize] as usize]
}

fn gf256_muladd(dst: &mut [u8], src: &[u8], coeff: u8) {
    if coeff == 0 {
        return;
    }
    if coeff == 1 {
        for (d, &s) in dst.iter_mut().zip(src.iter()) {
            *d ^= s;
        }
        return;
    }
    let t = gf256_tables();
    let log_c = t.log[coeff as usize] as usize;
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        if s != 0 {
            *d ^= t.exp[log_c + t.log[s as usize] as usize];
        }
    }
}

fn gf256_scale(buf: &mut [u8], coeff: u8) {
    if coeff == 1 {
        return;
    }
    if coeff == 0 {
        buf.fill(0);
        return;
    }
    let t = gf256_tables();
    let log_c = t.log[coeff as usize] as usize;
    for b in buf.iter_mut() {
        if *b != 0 {
            *b = t.exp[log_c + t.log[*b as usize] as usize];
        }
    }
}

pub fn rlnc_gen_coeffs(gen_id: u32, seed: u16, k: u8) -> [u8; DNC_RLNC_MAX_K] {
    let mut out = [0u8; DNC_RLNC_MAX_K];
    let mut s = gen_id
        .wrapping_mul(0x9E37_79B1)
        ^ (seed as u32).wrapping_mul(0x85EB_CA6B)
        ^ 0xC2B2_AE35;
    if s == 0 {
        s = 0x1234_5678;
    }
    for i in 0..(k as usize).min(DNC_RLNC_MAX_K) {
        s ^= s << 13;
        s ^= s >> 17;
        s ^= s << 5;
        let c = (s & 0xFF) as u8;
        out[i] = if c == 0 { 1 } else { c };
    }
    out
}

pub struct RlncDecoder {
    pub gen_id: u32,
    pub k: usize,
    pub rank: usize,
    pub solved: bool,
    pub sym_len: usize,
    has_row: [bool; DNC_RLNC_MAX_K],
    delivered_mask: u32,
    mat: [[u8; DNC_RLNC_MAX_K]; DNC_RLNC_MAX_K],
    syms: Vec<Vec<u8>>,
}

impl RlncDecoder {
    pub fn new(gen_id: u32, k: u8) -> Self {
        let k = (k as usize).clamp(2, DNC_RLNC_MAX_K);
        Self {
            gen_id,
            k,
            rank: 0,
            solved: false,
            sym_len: 0,
            has_row: [false; DNC_RLNC_MAX_K],
            delivered_mask: 0,
            mat: [[0u8; DNC_RLNC_MAX_K]; DNC_RLNC_MAX_K],
            syms: (0..k).map(|_| vec![0u8; DNC_RLNC_MAX_SYM]).collect(),
        }
    }

    pub fn mark_delivered(&mut self, idx: usize) {
        if idx < 32 {
            self.delivered_mask |= 1u32 << idx;
        }
    }

    pub fn is_delivered(&self, idx: usize) -> bool {
        idx < 32 && (self.delivered_mask & (1u32 << idx)) != 0
    }

    fn insert_row(&mut self, mut coeffs: [u8; DNC_RLNC_MAX_K], mut sym: Vec<u8>, slen: usize) -> bool {
        if self.solved {
            return true;
        }
        if slen > self.sym_len {
            self.sym_len = slen.min(DNC_RLNC_MAX_SYM);
        }
        let width = self.sym_len;
        let mut pivot: Option<usize> = None;

        for col in 0..self.k {
            let c = coeffs[col];
            if c == 0 {
                continue;
            }
            if self.has_row[col] {
                gf256_muladd(&mut coeffs[col..self.k], &self.mat[col][col..self.k], c);
                gf256_muladd(&mut sym[..width], &self.syms[col][..width], c);
            } else {
                pivot = Some(col);
                break;
            }
        }
        let Some(p) = pivot else {
            return false;
        };

        let inv = gf256_inv(coeffs[p]);
        gf256_scale(&mut coeffs[p..self.k], inv);
        gf256_scale(&mut sym[..width], inv);

        self.mat[p][..self.k].copy_from_slice(&coeffs[..self.k]);
        self.syms[p][..width].copy_from_slice(&sym[..width]);
        self.has_row[p] = true;
        self.rank += 1;

        if self.rank < self.k {
            return false;
        }

        // Back-substitution to diagonal identity matrix
        for r in (0..self.k).rev() {
            let row_sym = self.syms[r][..width].to_vec();
            for up in 0..r {
                let factor = self.mat[up][r];
                if factor != 0 {
                    self.mat[up][r] = 0;
                    gf256_muladd(&mut self.syms[up][..width], &row_sym, factor);
                }
            }
        }
        self.solved = true;
        true
    }

    /// Add a systematic packet (`seed & 0x8000 != 0`, `idx = seed & 0x1F`).
    /// Returns true if the generation just became completely solved.
    pub fn add_systematic(&mut self, idx: usize, pkt: &[u8]) -> bool {
        if idx >= self.k || pkt.len() + 2 > DNC_RLNC_MAX_SYM {
            return false;
        }
        let mut coeffs = [0u8; DNC_RLNC_MAX_K];
        coeffs[idx] = 1;
        let mut sym = vec![0u8; DNC_RLNC_MAX_SYM];
        sym[0..2].copy_from_slice(&(pkt.len() as u16).to_be_bytes());
        sym[2..2 + pkt.len()].copy_from_slice(pkt);
        self.insert_row(coeffs, sym, pkt.len() + 2)
    }

    /// Add a coded repair packet (`seed & 0x8000 == 0`).
    /// Returns true if the generation just became completely solved.
    pub fn add_coded(&mut self, seed: u16, coded: &[u8]) -> bool {
        if coded.len() < 2 || coded.len() > DNC_RLNC_MAX_SYM {
            return false;
        }
        let coeffs = rlnc_gen_coeffs(self.gen_id, seed, self.k as u8);
        let mut sym = vec![0u8; DNC_RLNC_MAX_SYM];
        sym[..coded.len()].copy_from_slice(coded);
        self.insert_row(coeffs, sym, coded.len())
    }

    /// Extract all recovered source packets that were NOT already delivered systematically.
    pub fn take_recovered_packets(&mut self) -> Vec<Vec<u8>> {
        if !self.solved {
            return Vec::new();
        }
        let mut out = Vec::new();
        for idx in 0..self.k {
            if self.is_delivered(idx) {
                continue;
            }
            if self.sym_len < 2 {
                continue;
            }
            let plen = u16::from_be_bytes([self.syms[idx][0], self.syms[idx][1]]) as usize;
            if plen + 2 <= self.sym_len {
                self.mark_delivered(idx);
                out.push(self.syms[idx][2..2 + plen].to_vec());
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_and_frames_roundtrip() {
        let mut buf = Vec::new();
        let ack = FrAck {
            largest_pn: 100,
            ack_delay_ms: 5,
            ranges: vec![
                PnRange { start: 95, end: 100 },
                PnRange { start: 80, end: 90 },
            ],
        };
        put_fr_ack(&mut buf, &ack).unwrap();
        put_fr_lost(&mut buf, &[91, 92, 94]).unwrap();
        put_fr_open(
            &mut buf,
            &FrOpen {
                stream_id: 1,
                atyp: DNC_ATYP_DOMAIN,
                addr: b"example.com".to_vec(),
                port: 443,
            },
        )
        .unwrap();
        put_fr_max_stream(&mut buf, 1, 65536).unwrap();
        put_fr_reset(&mut buf, 2, 0).unwrap();
        put_fr_stream(&mut buf, 1, 1024, true, b"hello", true).unwrap();

        let frames = decode_frames(&buf).unwrap();
        assert_eq!(frames.len(), 6);
        assert_eq!(frames[0], DncFrame::Ack(ack));
        assert_eq!(frames[1], DncFrame::Lost(FrLost { pns: vec![91, 92, 94] }));
        assert_eq!(
            frames[5],
            DncFrame::Stream(FrStream {
                stream_id: 1,
                offset: 1024,
                fin: true,
                data: b"hello".to_vec(),
            })
        );
    }

    #[test]
    fn rlnc_recovers_missing_packet_from_coded_repair() {
        let p0 = b"first-source-packet".to_vec();
        let p1 = b"second-lost-packet-12345".to_vec();
        let p2 = b"third-pkt".to_vec();
        let pkts = [&p0, &p1, &p2];
        let max_sym = pkts.iter().map(|p| p.len() + 2).max().unwrap();

        // Encode 1 coded repair packet (seed=1) matching dnc_rlnc_enc_make_coded
        let coeffs = rlnc_gen_coeffs(7, 1, 3);
        let mut coded = vec![0u8; max_sym];
        for (i, p) in pkts.iter().enumerate() {
            let mut sym = vec![0u8; max_sym];
            sym[0..2].copy_from_slice(&(p.len() as u16).to_be_bytes());
            sym[2..2 + p.len()].copy_from_slice(p);
            gf256_muladd(&mut coded, &sym, coeffs[i]);
        }

        // Receiver receives p0, p2 systematically (loses p1!), then receives coded repair
        let mut dec = RlncDecoder::new(7, 3);
        assert!(!dec.add_systematic(0, &p0));
        dec.mark_delivered(0);
        assert!(!dec.add_systematic(2, &p2));
        dec.mark_delivered(2);
        assert!(dec.add_coded(1, &coded));
        let recovered = dec.take_recovered_packets();
        assert_eq!(recovered, vec![p1]);
    }
}
