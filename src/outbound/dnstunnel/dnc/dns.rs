//! Pure-Rust DNC v1 DNS wire encoder/decoder — exact wire match to `xChunkBase/dnc` (`dnc_dns.c`):
//! - Base36 (recursive resolvers, 7B -> 11ch) & Base62 (`--direct`, 8B -> 11ch) QNAME payload codecs
//! - Turbo (63-char) & Stealth (12..27-char deterministic) DNS label splitting
//! - EDNS0 OPT record (UDP 1232B / TCP 8192B)
//! - Downstream RR carriers: `txt` (raw binary), `txt-ascii` (URL-safe unpadded Base64),
//!   `aaaa` (13B/RR xorshift32-masked), `a` (2B/RR xorshift32-masked)

use anyhow::{anyhow, bail, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;

pub const DNC_DNS_HDR_LEN: usize = 12;
pub const DNC_RR_A: u16 = 1;
pub const DNC_RR_TXT: u16 = 16;
pub const DNC_RR_AAAA: u16 = 28;
pub const DNC_RR_OPT: u16 = 41;
pub const DNC_DNS_CLASS_IN: u16 = 1;
pub const DNC_RCODE_NOERROR: u8 = 0;
pub const DNC_DEFAULT_EDNS_SIZE: u16 = 1232;
pub const DNC_TCP_EDNS_SIZE: u16 = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DncCarrier {
    #[default]
    Txt,
    TxtAscii,
    Aaaa,
    A,
}

impl DncCarrier {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "txt" | "txt-bin" | "txt_bin" => Ok(Self::Txt),
            "txt-ascii" | "txt_ascii" | "ascii" => Ok(Self::TxtAscii),
            "aaaa" => Ok(Self::Aaaa),
            "a" => Ok(Self::A),
            other => bail!("unsupported DNC carrier '{other}' (expected txt, txt-ascii, aaaa, or a)"),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Txt => "txt",
            Self::TxtAscii => "txt-ascii",
            Self::Aaaa => "aaaa",
            Self::A => "a",
        }
    }

    pub fn wire_id(self) -> u8 {
        match self {
            Self::Txt => 0,
            Self::TxtAscii => 1,
            Self::Aaaa => 2,
            Self::A => 3,
        }
    }

    pub fn qtype(self) -> u16 {
        match self {
            Self::Txt | Self::TxtAscii => DNC_RR_TXT,
            Self::Aaaa => DNC_RR_AAAA,
            Self::A => DNC_RR_A,
        }
    }

    pub fn default_max_down(self, is_tcp: bool) -> u16 {
        if is_tcp {
            return match self {
                Self::Txt => 3840,
                Self::TxtAscii => 2800,
                Self::Aaaa => 1200,
                Self::A => 400,
            };
        }
        match self {
            Self::Txt => 1120,
            Self::TxtAscii => 840,
            Self::Aaaa => 320,
            Self::A => 180,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DncEncoding {
    Base36,
    Base62,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DncLabelMode {
    Turbo,
    Stealth,
}

// ============================================================================
// 1. Base36 (7B -> 11ch) & Base62 (8B -> 11ch) Exact Codecs
// ============================================================================

const B36_ALPHA: &[u8; 36] = b"abcdefghijklmnopqrstuvwxyz0123456789";
const B36_TAIL_CHARS: [usize; 7] = [0, 2, 4, 5, 7, 8, 10];

const B62_ALPHA: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const B62_TAIL_CHARS: [usize; 8] = [0, 2, 3, 5, 6, 7, 9, 10];

pub fn base36_encode(input: &[u8]) -> Vec<u8> {
    let full = input.len() / 7;
    let rem = input.len() % 7;
    let out_len = full * 11 + B36_TAIL_CHARS[rem];
    let mut out = vec![0u8; out_len];
    let mut ip = 0usize;
    let mut op = 0usize;

    for _ in 0..full {
        let mut v: u64 = 0;
        for b in 0..7 {
            v = (v << 8) | (input[ip + b] as u64);
        }
        for j in (0..11).rev() {
            out[op + j] = B36_ALPHA[(v % 36) as usize];
            v /= 36;
        }
        ip += 7;
        op += 11;
    }

    if rem > 0 {
        let mut v: u64 = 0;
        for b in 0..rem {
            v = (v << 8) | (input[ip + b] as u64);
        }
        let tc = B36_TAIL_CHARS[rem];
        for j in (0..tc).rev() {
            out[op + j] = B36_ALPHA[(v % 36) as usize];
            v /= 36;
        }
    }
    out
}

#[cfg(test)]
pub fn base36_decode(input: &[u8]) -> Result<Vec<u8>> {
    let full = input.len() / 11;
    let rem_c = input.len() % 11;
    let rem_b = if rem_c == 0 {
        0
    } else {
        B36_TAIL_CHARS
            .iter()
            .position(|&c| c == rem_c)
            .ok_or_else(|| anyhow!("invalid base36 tail length {rem_c}"))?
    };
    let val_of = |c: u8| -> Result<u64> {
        match c {
            b'a'..=b'z' => Ok((c - b'a') as u64),
            b'A'..=b'Z' => Ok((c - b'A') as u64),
            b'0'..=b'9' => Ok((c - b'0' + 26) as u64),
            _ => bail!("invalid base36 char"),
        }
    };
    let mut out = Vec::with_capacity(full * 7 + rem_b);
    let mut ip = 0usize;
    for _ in 0..full {
        let mut v: u64 = 0;
        for j in 0..11 {
            v = v * 36 + val_of(input[ip + j])?;
        }
        if v >= (1u64 << 56) {
            bail!("base36 block overflow");
        }
        for b in (0..7).rev() {
            out.push(((v >> (b * 8)) & 0xFF) as u8);
        }
        ip += 11;
    }
    if rem_b > 0 {
        let mut v: u64 = 0;
        for j in 0..rem_c {
            v = v * 36 + val_of(input[ip + j])?;
        }
        if v >= (1u64 << (rem_b * 8)) {
            bail!("base36 tail overflow");
        }
        for b in (0..rem_b).rev() {
            out.push(((v >> (b * 8)) & 0xFF) as u8);
        }
    }
    Ok(out)
}

pub fn base62_encode(input: &[u8]) -> Vec<u8> {
    let full = input.len() / 8;
    let rem = input.len() % 8;
    let out_len = full * 11 + B62_TAIL_CHARS[rem];
    let mut out = vec![0u8; out_len];
    let mut ip = 0usize;
    let mut op = 0usize;

    for _ in 0..full {
        let mut v = u64::from_be_bytes(input[ip..ip + 8].try_into().unwrap());
        for j in (0..11).rev() {
            out[op + j] = B62_ALPHA[(v % 62) as usize];
            v /= 62;
        }
        ip += 8;
        op += 11;
    }

    if rem > 0 {
        let mut v: u64 = 0;
        for b in 0..rem {
            v = (v << 8) | (input[ip + b] as u64);
        }
        let tc = B62_TAIL_CHARS[rem];
        for j in (0..tc).rev() {
            out[op + j] = B62_ALPHA[(v % 62) as usize];
            v /= 62;
        }
    }
    out
}

#[cfg(test)]
pub fn base62_decode(input: &[u8]) -> Result<Vec<u8>> {
    let full = input.len() / 11;
    let rem_c = input.len() % 11;
    let rem_b = if rem_c == 0 {
        0
    } else {
        B62_TAIL_CHARS
            .iter()
            .position(|&c| c == rem_c)
            .ok_or_else(|| anyhow!("invalid base62 tail length {rem_c}"))?
    };
    let val_of = |c: u8| -> Result<u128> {
        match c {
            b'0'..=b'9' => Ok((c - b'0') as u128),
            b'A'..=b'Z' => Ok((c - b'A' + 10) as u128),
            b'a'..=b'z' => Ok((c - b'a' + 36) as u128),
            _ => bail!("invalid base62 char"),
        }
    };
    let mut out = Vec::with_capacity(full * 8 + rem_b);
    let mut ip = 0usize;
    for _ in 0..full {
        let mut v: u128 = 0;
        for j in 0..11 {
            v = v * 62 + val_of(input[ip + j])?;
        }
        if v > u64::MAX as u128 {
            bail!("base62 block overflow");
        }
        out.extend_from_slice(&(v as u64).to_be_bytes());
        ip += 11;
    }
    if rem_b > 0 {
        let mut v: u128 = 0;
        for j in 0..rem_c {
            v = v * 62 + val_of(input[ip + j])?;
        }
        if v >= (1u128 << (rem_b * 8)) {
            bail!("base62 tail overflow");
        }
        let v64 = v as u64;
        for b in (0..rem_b).rev() {
            out.push(((v64 >> (b * 8)) & 0xFF) as u8);
        }
    }
    Ok(out)
}

// ============================================================================
// 2. Upstream Capacity & DNS Query Builder
// ============================================================================

fn zone_wire_len(zone: &str) -> usize {
    let trimmed = zone.trim_matches('.');
    if trimmed.is_empty() {
        return 1;
    }
    trimmed
        .split('.')
        .filter(|l| !l.is_empty())
        .map(|l| 1 + l.len())
        .sum::<usize>()
        + 1
}

/// Maximum raw upstream payload bytes that fit inside a 255-byte QNAME under `zone`.
pub fn max_upstream_bytes(zone: &str, encoding: DncEncoding, label_mode: DncLabelMode) -> usize {
    let z_wire = zone_wire_len(zone);
    if z_wire >= 253 {
        return 0;
    }
    let avail_wire = 255 - z_wire;
    let max_chars = match label_mode {
        DncLabelMode::Turbo => {
            let full_labels = avail_wire / 64;
            let rem = avail_wire % 64;
            full_labels * 63 + rem.saturating_sub(1)
        }
        DncLabelMode::Stealth => {
            // Worst-case 12-char stealth labels consume 13 wire bytes per 12 payload chars
            let full_labels = avail_wire / 13;
            let rem = avail_wire % 13;
            full_labels * 12 + rem.saturating_sub(1)
        }
    };
    match encoding {
        DncEncoding::Base36 => {
            let full = max_chars / 11;
            let rem_c = max_chars % 11;
            let mut rem_b = 0usize;
            for b in 1..7 {
                if B36_TAIL_CHARS[b] <= rem_c {
                    rem_b = b;
                }
            }
            full * 7 + rem_b
        }
        DncEncoding::Base62 => {
            let full = max_chars / 11;
            let rem_c = max_chars % 11;
            let mut rem_b = 0usize;
            for b in 1..8 {
                if B62_TAIL_CHARS[b] <= rem_c {
                    rem_b = b;
                }
            }
            full * 8 + rem_b
        }
    }
}

/// Build an RFC 1035 DNS query carrying `payload` encoded in subdomain labels under `zone`.
pub fn build_query(
    dns_id: u16,
    zone: &str,
    qtype: u16,
    encoding: DncEncoding,
    label_mode: DncLabelMode,
    edns_size: u16,
    payload: &[u8],
) -> Result<Vec<u8>> {
    let encoded = match encoding {
        DncEncoding::Base36 => base36_encode(payload),
        DncEncoding::Base62 => base62_encode(payload),
    };

    let mut pkt = Vec::with_capacity(300);
    // Header: ID, Flags=0x0100 (RD=1), QD=1, AN=0, NS=0, AR=1 if edns else 0
    pkt.extend_from_slice(&dns_id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&(if edns_size > 0 { 1u16 } else { 0u16 }).to_be_bytes());

    let mut i = 0usize;
    let mut lbl_idx = 0usize;
    while i < encoded.len() {
        let want = match label_mode {
            DncLabelMode::Turbo => 63usize,
            DncLabelMode::Stealth => {
                if payload.is_empty() {
                    16
                } else {
                    12 + (payload[(lbl_idx * 3) % payload.len()] & 0x0F) as usize
                }
            }
        };
        let chunk = want.min(encoded.len() - i);
        pkt.push(chunk as u8);
        pkt.extend_from_slice(&encoded[i..i + chunk]);
        i += chunk;
        lbl_idx += 1;
    }

    for label in zone.trim_matches('.').split('.').filter(|l| !l.is_empty()) {
        if label.len() > 63 {
            bail!("DNC zone label '{}' exceeds 63 bytes", label);
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0x00);

    if pkt.len() - DNC_DNS_HDR_LEN > 255 {
        bail!("DNC encoded QNAME exceeds 255 wire bytes ({}B)", pkt.len() - DNC_DNS_HDR_LEN);
    }

    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&DNC_DNS_CLASS_IN.to_be_bytes());

    if edns_size > 0 {
        // EDNS0 OPT RR: root(0), TYPE=41, CLASS=edns_size, TTL=0, RDLEN=0
        pkt.push(0x00);
        pkt.extend_from_slice(&DNC_RR_OPT.to_be_bytes());
        pkt.extend_from_slice(&edns_size.to_be_bytes());
        pkt.extend_from_slice(&0u32.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes());
    }

    Ok(pkt)
}

// ============================================================================
// 3. DNS Answer Parser (TXT, TXT-ASCII, AAAA, A)
// ============================================================================

fn rr_xor_mask(buf: &mut [u8], dns_id: u16, idx: u8) {
    let mut s: u32 = ((dns_id as u32) << 8) ^ ((idx as u32).wrapping_mul(0x9E37_79B1)) ^ 0xA5A5_5A5A;
    for b in buf.iter_mut() {
        s ^= s << 13;
        s ^= s >> 17;
        s ^= s << 5;
        *b ^= (s & 0xFF) as u8;
    }
}

fn skip_wire_name(pkt: &[u8], pos: &mut usize) -> Result<()> {
    let mut jumps = 0usize;
    loop {
        if *pos >= pkt.len() {
            bail!("truncated DNS name");
        }
        let len = pkt[*pos];
        if len == 0 {
            *pos += 1;
            return Ok(());
        }
        if (len & 0xC0) == 0xC0 {
            if *pos + 2 > pkt.len() {
                bail!("truncated DNS pointer");
            }
            *pos += 2;
            return Ok(());
        }
        if (len & 0xC0) != 0 {
            bail!("invalid DNS label tag");
        }
        *pos += 1 + (len as usize);
        if *pos > pkt.len() {
            bail!("truncated DNS label");
        }
        jumps += 1;
        if jumps > 128 {
            bail!("DNS name loop");
        }
    }
}

#[derive(Debug, Clone)]
pub struct DncDnsAnswer {
    pub id: u16,
    pub rcode: u8,
    #[allow(dead_code)]
    pub tc: bool,
    pub payload: Vec<u8>,
}

/// Parse an RFC 1035 DNS response according to the active DNC carrier.
pub fn parse_answer(wire: &[u8], carrier: DncCarrier) -> Result<DncDnsAnswer> {
    if wire.len() < DNC_DNS_HDR_LEN {
        bail!("DNS answer too short ({}B)", wire.len());
    }
    let id = u16::from_be_bytes([wire[0], wire[1]]);
    let flags = u16::from_be_bytes([wire[2], wire[3]]);
    let qr = (flags & 0x8000) != 0;
    let tc = (flags & 0x0200) != 0;
    let rcode = (flags & 0x000F) as u8;
    let qdcount = u16::from_be_bytes([wire[4], wire[5]]);
    let ancount = u16::from_be_bytes([wire[6], wire[7]]);

    if !qr {
        bail!("DNS packet is not a response");
    }
    if rcode != DNC_RCODE_NOERROR || ancount == 0 {
        return Ok(DncDnsAnswer {
            id,
            rcode,
            tc,
            payload: Vec::new(),
        });
    }

    let mut pos = DNC_DNS_HDR_LEN;
    for _ in 0..qdcount {
        skip_wire_name(wire, &mut pos)?;
        if pos + 4 > wire.len() {
            bail!("truncated DNS question");
        }
        pos += 4;
    }

    match carrier {
        DncCarrier::Txt | DncCarrier::TxtAscii => {
            let mut raw = Vec::new();
            for _ in 0..ancount {
                skip_wire_name(wire, &mut pos)?;
                if pos + 10 > wire.len() {
                    bail!("truncated DNS answer RR");
                }
                let rtype = u16::from_be_bytes([wire[pos], wire[pos + 1]]);
                let rdlen = u16::from_be_bytes([wire[pos + 8], wire[pos + 9]]) as usize;
                pos += 10;
                if pos + rdlen > wire.len() {
                    bail!("truncated DNS answer RDATA");
                }
                if rtype == DNC_RR_TXT {
                    let end = pos + rdlen;
                    let mut p = pos;
                    while p < end {
                        let slen = wire[p] as usize;
                        p += 1;
                        if p + slen > end {
                            bail!("truncated TXT string");
                        }
                        raw.extend_from_slice(&wire[p..p + slen]);
                        p += slen;
                    }
                }
                pos += rdlen;
            }
            let payload = if carrier == DncCarrier::TxtAscii && !raw.is_empty() {
                URL_SAFE_NO_PAD
                    .decode(&raw)
                    .map_err(|e| anyhow!("invalid TXT-ASCII base64url payload: {e}"))?
            } else {
                raw
            };
            Ok(DncDnsAnswer {
                id,
                rcode,
                tc,
                payload,
            })
        }
        DncCarrier::Aaaa => {
            let mut framed = vec![0u8; 256 * 13];
            let mut seen = [false; 256];
            let mut count = 0usize;
            let idx_mask = ((id ^ (id >> 8) ^ 0x5A) & 0xFF) as u8;

            for _ in 0..ancount {
                skip_wire_name(wire, &mut pos)?;
                if pos + 10 > wire.len() {
                    bail!("truncated DNS AAAA RR");
                }
                let rtype = u16::from_be_bytes([wire[pos], wire[pos + 1]]);
                let rdlen = u16::from_be_bytes([wire[pos + 8], wire[pos + 9]]) as usize;
                pos += 10;
                if pos + rdlen > wire.len() {
                    bail!("truncated DNS AAAA RDATA");
                }
                if rtype == DNC_RR_AAAA && rdlen == 16 {
                    let idx = wire[pos + 2] ^ idx_mask;
                    if !seen[idx as usize] {
                        let mut chunk = [0u8; 13];
                        chunk.copy_from_slice(&wire[pos + 3..pos + 16]);
                        rr_xor_mask(&mut chunk, id, idx);
                        let off = (idx as usize) * 13;
                        framed[off..off + 13].copy_from_slice(&chunk);
                        seen[idx as usize] = true;
                        count += 1;
                    }
                }
                pos += rdlen;
            }
            if count == 0 || !seen[0] {
                bail!("missing AAAA carrier chunk 0");
            }
            let plen = u16::from_be_bytes([framed[0], framed[1]]) as usize;
            let needed = (plen + 2 + 12) / 13;
            if needed > 256 || plen + 2 > framed.len() {
                bail!("invalid AAAA payload length {plen}");
            }
            for i in 0..needed {
                if !seen[i] {
                    bail!("incomplete AAAA carrier chunks (missing {i}/{needed})");
                }
            }
            Ok(DncDnsAnswer {
                id,
                rcode,
                tc,
                payload: framed[2..2 + plen].to_vec(),
            })
        }
        DncCarrier::A => {
            let mut framed = vec![0u8; 256 * 2];
            let mut seen = [false; 256];
            let mut count = 0usize;
            let idx_mask = ((id ^ (id >> 8) ^ 0x3C) & 0xFF) as u8;

            for _ in 0..ancount {
                skip_wire_name(wire, &mut pos)?;
                if pos + 10 > wire.len() {
                    bail!("truncated DNS A RR");
                }
                let rtype = u16::from_be_bytes([wire[pos], wire[pos + 1]]);
                let rdlen = u16::from_be_bytes([wire[pos + 8], wire[pos + 9]]) as usize;
                pos += 10;
                if pos + rdlen > wire.len() {
                    bail!("truncated DNS A RDATA");
                }
                if rtype == DNC_RR_A && rdlen == 4 {
                    let idx = wire[pos + 1] ^ idx_mask;
                    if !seen[idx as usize] {
                        let mut chunk = [wire[pos + 2], wire[pos + 3]];
                        rr_xor_mask(&mut chunk, id, idx);
                        let off = (idx as usize) * 2;
                        framed[off..off + 2].copy_from_slice(&chunk);
                        seen[idx as usize] = true;
                        count += 1;
                    }
                }
                pos += rdlen;
            }
            if count == 0 || !seen[0] {
                bail!("missing A carrier chunk 0");
            }
            let plen = u16::from_be_bytes([framed[0], framed[1]]) as usize;
            let needed = (plen + 2 + 1) / 2;
            if needed > 256 || plen + 2 > framed.len() {
                bail!("invalid A payload length {plen}");
            }
            for i in 0..needed {
                if !seen[i] {
                    bail!("incomplete A carrier chunks (missing {i}/{needed})");
                }
            }
            Ok(DncDnsAnswer {
                id,
                rcode,
                tc,
                payload: framed[2..2 + plen].to_vec(),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base36_and_base62_roundtrip_all_tail_sizes() {
        for len in 0..=40usize {
            let data: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(37).wrapping_add(11)).collect();
            let e36 = base36_encode(&data);
            assert_eq!(base36_decode(&e36).unwrap(), data);
            let e62 = base62_encode(&data);
            assert_eq!(base62_decode(&e62).unwrap(), data);
        }
    }

    #[test]
    fn query_builder_and_aaaa_a_txt_parsers_work() {
        let payload = b"dnc-test-wire-payload-0123456789";
        let q = build_query(
            0x1234,
            "t.example.com",
            DNC_RR_TXT,
            DncEncoding::Base36,
            DncLabelMode::Stealth,
            DNC_DEFAULT_EDNS_SIZE,
            payload,
        )
        .unwrap();
        assert_eq!(&q[0..2], &0x1234u16.to_be_bytes());
        assert!(max_upstream_bytes("t.example.com", DncEncoding::Base36, DncLabelMode::Turbo) >= 120);

        // Synthetic AAAA response matching dnc_dns_build_answer
        let mut framed = Vec::new();
        framed.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        framed.extend_from_slice(payload);
        let n_rr = (framed.len() + 12) / 13;
        let dns_id = 0x5678u16;
        let mut resp = Vec::new();
        resp.extend_from_slice(&dns_id.to_be_bytes());
        resp.extend_from_slice(&0x8180u16.to_be_bytes());
        resp.extend_from_slice(&0u16.to_be_bytes()); // QD=0
        resp.extend_from_slice(&(n_rr as u16).to_be_bytes());
        resp.extend_from_slice(&0u16.to_be_bytes());
        resp.extend_from_slice(&0u16.to_be_bytes());
        let idx_mask = ((dns_id ^ (dns_id >> 8) ^ 0x5A) & 0xFF) as u8;
        for idx in 0..n_rr {
            resp.push(0x00); // root name
            resp.extend_from_slice(&DNC_RR_AAAA.to_be_bytes());
            resp.extend_from_slice(&DNC_DNS_CLASS_IN.to_be_bytes());
            resp.extend_from_slice(&1u32.to_be_bytes());
            resp.extend_from_slice(&16u16.to_be_bytes());
            let mut rr = [0u8; 16];
            rr[0] = 0x26;
            rr[1] = 0x06;
            rr[2] = (idx as u8) ^ idx_mask;
            let off = idx * 13;
            let take = (framed.len() - off).min(13);
            rr[3..3 + take].copy_from_slice(&framed[off..off + take]);
            rr_xor_mask(&mut rr[3..16], dns_id, idx as u8);
            resp.extend_from_slice(&rr);
        }
        let parsed = parse_answer(&resp, DncCarrier::Aaaa).unwrap();
        assert_eq!(parsed.payload, payload);
    }
}
