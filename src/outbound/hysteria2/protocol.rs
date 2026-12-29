//! 100% pure-Rust Hysteria2 wire protocol helpers:
//! - QUIC variable-length integer (RFC 9000) encoding & decoding
//! - Salamander UDP obfuscation (8-byte random salt + BLAKE2b-256 XOR)
//! - HTTP/3 control stream `SETTINGS` (`SETTINGS_H3_DATAGRAM = 1`) and
//!   `POST https://hysteria/auth` QPACK encoder + QPACK/RFC-7541 Huffman decoder
//! - Hysteria2 TCPRequest (`0x401`) / TCPResponse framing
//! - Hysteria2 UDP datagram framing (`SessionID | PacketID | FragID | FragCount | Addr | Payload`)
//!   with fragmentation & reassembly

use std::collections::HashMap;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Result};
use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};
use rand::{Rng, RngCore};
use tokio::io::{AsyncRead, AsyncReadExt};

pub const HY2_TCP_REQUEST_ID: u64 = 0x401;
pub const HY2_AUTH_STATUS_OK: u16 = 233;
pub const SALAMANDER_SALT_LEN: usize = 8;

const H3_STREAM_CONTROL: u64 = 0x00;
const H3_FRAME_HEADERS: u64 = 0x01;
const H3_FRAME_SETTINGS: u64 = 0x04;
const H3_SETTING_QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
const H3_SETTING_QPACK_BLOCKED_STREAMS: u64 = 0x07;
const H3_SETTING_H3_DATAGRAM: u64 = 0x33;

type Blake2b256 = Blake2b<U32>;

// ============================================================================
// 1. QUIC Variable-Length Integers (RFC 9000 Section 16)
// ============================================================================

pub fn encode_quic_varint(v: u64, out: &mut Vec<u8>) -> Result<()> {
    if v < (1 << 6) {
        out.push(v as u8);
    } else if v < (1 << 14) {
        let val = (v as u16) | 0x4000;
        out.extend_from_slice(&val.to_be_bytes());
    } else if v < (1 << 30) {
        let val = (v as u32) | 0x8000_0000;
        out.extend_from_slice(&val.to_be_bytes());
    } else if v < (1 << 62) {
        let val = v | 0xC000_0000_0000_0000;
        out.extend_from_slice(&val.to_be_bytes());
    } else {
        bail!("QUIC varint overflow: {v}");
    }
    Ok(())
}

pub fn decode_quic_varint(buf: &[u8]) -> Result<(u64, usize)> {
    if buf.is_empty() {
        bail!("truncated QUIC varint");
    }
    let first = buf[0];
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        bail!("truncated QUIC varint (need {len}B, have {}B)", buf.len());
    }
    let mut val = (first & 0x3F) as u64;
    for &b in &buf[1..len] {
        val = (val << 8) | (b as u64);
    }
    Ok((val, len))
}

pub async fn read_quic_varint<R: AsyncRead + Unpin>(r: &mut R) -> Result<u64> {
    let mut b0 = [0u8; 1];
    r.read_exact(&mut b0).await?;
    let len = 1usize << (b0[0] >> 6);
    let mut val = (b0[0] & 0x3F) as u64;
    if len > 1 {
        let mut rest = [0u8; 7];
        r.read_exact(&mut rest[..len - 1]).await?;
        for &b in &rest[..len - 1] {
            val = (val << 8) | (b as u64);
        }
    }
    Ok(val)
}

// ============================================================================
// 2. Salamander UDP Obfuscation (8B random salt + BLAKE2b-256 XOR keystream)
// ============================================================================

fn salamander_key(psk: &[u8], salt: &[u8]) -> [u8; 32] {
    let mut h = Blake2b256::new();
    h.update(psk);
    h.update(salt);
    h.finalize().into()
}

pub fn salamander_obfuscate(psk: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let mut salt = [0u8; SALAMANDER_SALT_LEN];
    rand::thread_rng().fill_bytes(&mut salt);
    let key = salamander_key(psk, &salt);

    let mut out = Vec::with_capacity(SALAMANDER_SALT_LEN + plaintext.len());
    out.extend_from_slice(&salt);
    for (i, &b) in plaintext.iter().enumerate() {
        out.push(b ^ key[i % 32]);
    }
    out
}

/// Deobfuscate a Salamander packet in place, shifting plaintext to `buf[..plain_len]`
/// and returning `plain_len`.
pub fn salamander_deobfuscate_in_place(psk: &[u8], buf: &mut [u8]) -> usize {
    if buf.len() < SALAMANDER_SALT_LEN {
        return 0;
    }
    let mut salt = [0u8; SALAMANDER_SALT_LEN];
    salt.copy_from_slice(&buf[..SALAMANDER_SALT_LEN]);
    let key = salamander_key(psk, &salt);
    let plain_len = buf.len() - SALAMANDER_SALT_LEN;
    for i in 0..plain_len {
        buf[i] = buf[SALAMANDER_SALT_LEN + i] ^ key[i % 32];
    }
    plain_len
}

// ============================================================================
// 3. HTTP/3 Control Stream + QPACK `/auth` Request & Response
// ============================================================================

/// Build the initial HTTP/3 client control stream bytes (stream type `0x00` + `SETTINGS`).
pub fn build_h3_client_control_stream() -> Vec<u8> {
    let mut settings_payload = Vec::with_capacity(16);
    let _ = encode_quic_varint(H3_SETTING_QPACK_MAX_TABLE_CAPACITY, &mut settings_payload);
    let _ = encode_quic_varint(0, &mut settings_payload);
    let _ = encode_quic_varint(H3_SETTING_QPACK_BLOCKED_STREAMS, &mut settings_payload);
    let _ = encode_quic_varint(0, &mut settings_payload);
    let _ = encode_quic_varint(H3_SETTING_H3_DATAGRAM, &mut settings_payload);
    let _ = encode_quic_varint(1, &mut settings_payload);

    let mut out = Vec::with_capacity(4 + settings_payload.len());
    let _ = encode_quic_varint(H3_STREAM_CONTROL, &mut out);
    let _ = encode_quic_varint(H3_FRAME_SETTINGS, &mut out);
    let _ = encode_quic_varint(settings_payload.len() as u64, &mut out);
    out.extend_from_slice(&settings_payload);
    out
}

fn encode_qpack_int(prefix_bits: u8, prefix_mask: u8, val: usize, out: &mut Vec<u8>) {
    let max = (1usize << prefix_bits) - 1;
    if val < max {
        out.push(prefix_mask | (val as u8));
    } else {
        out.push(prefix_mask | (max as u8));
        let mut rem = val - max;
        while rem >= 128 {
            out.push(((rem & 0x7F) as u8) | 0x80);
            rem >>= 7;
        }
        out.push(rem as u8);
    }
}

fn encode_qpack_literal_str(s: &[u8], out: &mut Vec<u8>) {
    encode_qpack_int(7, 0x00, s.len(), out);
    out.extend_from_slice(s);
}

fn encode_qpack_literal_header(name: &str, value: &str, out: &mut Vec<u8>) {
    // RFC 9204 Section 4.5.6: 001 N H NameLen(3+) -> N=0, H=0 => 0x20
    encode_qpack_int(3, 0x20, name.len(), out);
    out.extend_from_slice(name.as_bytes());
    encode_qpack_literal_str(value.as_bytes(), out);
}

/// Build the HTTP/3 `HEADERS` frame for Hysteria2 `POST https://hysteria/auth`.
pub fn build_hy2_auth_request(password: &str, cc_rx_bytes_per_sec: u64) -> Vec<u8> {
    let mut block = Vec::with_capacity(256);
    // QPACK Header Block Prefix: Required Insert Count = 0, Delta Base = 0
    block.push(0x00);
    block.push(0x00);

    // :method = POST (static index 20 -> 0xC0 | 20 = 0xD4)
    block.push(0xC0 | 20);
    // :scheme = https (static index 23 -> 0xC0 | 23 = 0xD7)
    block.push(0xC0 | 23);
    // :authority = hysteria (literal with static name ref index 0 -> 0x50)
    block.push(0x50);
    encode_qpack_literal_str(b"hysteria", &mut block);
    // :path = /auth (literal with static name ref index 1 -> 0x51)
    block.push(0x51);
    encode_qpack_literal_str(b"/auth", &mut block);

    encode_qpack_literal_header("host", "hysteria", &mut block);
    encode_qpack_literal_header("hysteria-auth", password, &mut block);
    encode_qpack_literal_header("hysteria-cc-rx", &cc_rx_bytes_per_sec.to_string(), &mut block);

    // Random ASCII padding (64..=128 chars)
    let mut rng = rand::thread_rng();
    let pad_len: usize = rng.gen_range(64..=128);
    let pad: String = (0..pad_len)
        .map(|_| {
            const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
            ALPHABET[rng.gen_range(0..ALPHABET.len())] as char
        })
        .collect();
    encode_qpack_literal_header("hysteria-padding", &pad, &mut block);

    let mut frame = Vec::with_capacity(8 + block.len());
    let _ = encode_quic_varint(H3_FRAME_HEADERS, &mut frame);
    let _ = encode_quic_varint(block.len() as u64, &mut frame);
    frame.extend_from_slice(&block);
    frame
}

// Verbatim RFC 7541 Appendix B Huffman codes & bit lengths (all 256 byte values).
const HUFFMAN_CODES: [u32; 256] = [
    0x1ff8, 0x7fffd8, 0xfffffe2, 0xfffffe3, 0xfffffe4, 0xfffffe5, 0xfffffe6, 0xfffffe7, 0xfffffe8,
    0xffffea, 0x3ffffffc, 0xfffffe9, 0xfffffea, 0x3ffffffd, 0xfffffeb, 0xfffffec, 0xfffffed,
    0xfffffee, 0xfffffef, 0xffffff0, 0xffffff1, 0xffffff2, 0x3ffffffe, 0xffffff3, 0xffffff4,
    0xffffff5, 0xffffff6, 0xffffff7, 0xffffff8, 0xffffff9, 0xffffffa, 0xffffffb, 0x14, 0x3f8,
    0x3f9, 0xffa, 0x1ff9, 0x15, 0xf8, 0x7fa, 0x3fa, 0x3fb, 0xf9, 0x7fb, 0xfa, 0x16, 0x17, 0x18,
    0x0, 0x1, 0x2, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x5c, 0xfb, 0x7ffc, 0x20, 0xffb,
    0x3fc, 0x1ffa, 0x21, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68,
    0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72, 0xfc, 0x73, 0xfd, 0x1ffb, 0x7fff0,
    0x1ffc, 0x3ffc, 0x22, 0x7ffd, 0x3, 0x23, 0x4, 0x24, 0x5, 0x25, 0x26, 0x27, 0x6, 0x74, 0x75,
    0x28, 0x29, 0x2a, 0x7, 0x2b, 0x76, 0x2c, 0x8, 0x9, 0x2d, 0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7ffe,
    0x7fc, 0x3ffd, 0x1ffd, 0xffffffc, 0xfffe6, 0x3fffd2, 0xfffe7, 0xfffe8, 0x3fffd3, 0x3fffd4,
    0x3fffd5, 0x7fffd9, 0x3fffd6, 0x7fffda, 0x7fffdb, 0x7fffdc, 0x7fffdd, 0x7fffde, 0xffffeb,
    0x7fffdf, 0xffffec, 0xffffed, 0x3fffd7, 0x7fffe0, 0xffffee, 0x7fffe1, 0x7fffe2, 0x7fffe3,
    0x7fffe4, 0x1fffdc, 0x3fffd8, 0x7fffe5, 0x3fffd9, 0x7fffe6, 0x7fffe7, 0xffffef, 0x3fffda,
    0x1fffdd, 0xfffe9, 0x3fffdb, 0x3fffdc, 0x7fffe8, 0x7fffe9, 0x1fffde, 0x7fffea, 0x3fffdd,
    0x3fffde, 0xfffff0, 0x1fffdf, 0x3fffdf, 0x7fffeb, 0x7fffec, 0x1fffe0, 0x1fffe1, 0x3fffe0,
    0x1fffe2, 0x7fffed, 0x3fffe1, 0x7fffee, 0x7fffef, 0xfffea, 0x3fffe2, 0x3fffe3, 0x3fffe4,
    0x7ffff0, 0x3fffe5, 0x3fffe6, 0x7ffff1, 0x3ffffe0, 0x3ffffe1, 0xfffeb, 0x7fff1, 0x3fffe7,
    0x7ffff2, 0x3fffe8, 0x1ffffec, 0x3ffffe2, 0x3ffffe3, 0x3ffffe4, 0x7ffffde, 0x7ffffdf,
    0x3ffffe5, 0xfffff1, 0x1ffffed, 0x7fff2, 0x1fffe3, 0x3ffffe6, 0x7ffffe0, 0x7ffffe1, 0x3ffffe7,
    0x7ffffe2, 0xfffff2, 0x1fffe4, 0x1fffe5, 0x3ffffe8, 0x3ffffe9, 0xffffffd, 0x7ffffe3, 0x7ffffe4,
    0x7ffffe5, 0xfffec, 0xfffff3, 0xfffed, 0x1fffe6, 0x3fffe9, 0x1fffe7, 0x1fffe8, 0x7ffff3,
    0x3fffea, 0x3fffeb, 0x1ffffee, 0x1ffffef, 0xfffff4, 0xfffff5, 0x3ffffea, 0x7ffff4, 0x3ffffeb,
    0x7ffffe6, 0x3ffffec, 0x3ffffed, 0x7ffffe7, 0x7ffffe8, 0x7ffffe9, 0x7ffffea, 0x7ffffeb,
    0xffffffe, 0x7ffffec, 0x7ffffed, 0x7ffffee, 0x7ffffef, 0x7fffff0, 0x3ffffee,
];

const HUFFMAN_LENGTHS: [u8; 256] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5,
    5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6,
    6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22,
    23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22,
    21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20,
    22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19,
    21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22,
    22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
];

fn huffman_decode(data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len() * 2);
    let mut cur: u32 = 0;
    let mut bits: u8 = 0;
    for &byte in data {
        for shift in (0..8).rev() {
            cur = (cur << 1) | (((byte >> shift) & 1) as u32);
            bits += 1;
            if bits >= 5 {
                for sym in 0..256usize {
                    if HUFFMAN_LENGTHS[sym] == bits && HUFFMAN_CODES[sym] == cur {
                        out.push(sym as u8);
                        cur = 0;
                        bits = 0;
                        break;
                    }
                }
            }
            if bits > 30 {
                bail!("invalid RFC 7541 Huffman code in HTTP/3 response");
            }
        }
    }
    // Trailing padding must be < 8 all-1 bits (prefix of EOS)
    if bits > 0 {
        let mask = (1u32 << bits) - 1;
        if bits >= 8 || (cur & mask) != mask {
            bail!("invalid RFC 7541 Huffman padding in HTTP/3 response");
        }
    }
    Ok(out)
}

fn decode_qpack_int(buf: &[u8], pos: &mut usize, prefix_bits: u8) -> Result<usize> {
    if *pos >= buf.len() {
        bail!("truncated QPACK integer");
    }
    let max = (1usize << prefix_bits) - 1;
    let mut val = (buf[*pos] as usize) & max;
    *pos += 1;
    if val < max {
        return Ok(val);
    }
    let mut m = 0u32;
    loop {
        if *pos >= buf.len() {
            bail!("truncated QPACK varint continuation");
        }
        let b = buf[*pos] as usize;
        *pos += 1;
        val = val
            .checked_add((b & 0x7F).checked_shl(m).ok_or_else(|| anyhow!("QPACK int overflow"))?)
            .ok_or_else(|| anyhow!("QPACK int overflow"))?;
        if (b & 0x80) == 0 {
            break;
        }
        m += 7;
        if m > 28 {
            bail!("QPACK integer too large");
        }
    }
    Ok(val)
}

fn decode_qpack_string(buf: &[u8], pos: &mut usize, prefix_bits: u8) -> Result<String> {
    if *pos >= buf.len() {
        bail!("truncated QPACK string");
    }
    let huffman = (buf[*pos] & (1u8 << prefix_bits)) != 0;
    let len = decode_qpack_int(buf, pos, prefix_bits)?;
    if *pos + len > buf.len() {
        bail!("truncated QPACK string payload");
    }
    let raw = &buf[*pos..*pos + len];
    *pos += len;
    let bytes = if huffman {
        huffman_decode(raw)?
    } else {
        raw.to_vec()
    };
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn qpack_static_entry(idx: usize) -> (&'static str, &'static str) {
    match idx {
        0 => (":authority", ""),
        1 => (":path", "/"),
        24 => (":status", "103"),
        25 => (":status", "200"),
        26 => (":status", "304"),
        27 => (":status", "404"),
        28 => (":status", "503"),
        63 => (":status", "100"),
        64 => (":status", "204"),
        65 => (":status", "206"),
        66 => (":status", "302"),
        67 => (":status", "400"),
        68 => (":status", "403"),
        69 => (":status", "421"),
        70 => (":status", "425"),
        71 => (":status", "500"),
        _ => ("", ""),
    }
}

#[derive(Debug, Clone)]
pub struct Hy2AuthResponse {
    pub status: u16,
    pub udp_enabled: bool,
    pub server_cc_rx: Option<u64>,
}

/// Read an HTTP/3 response stream and parse the Hysteria2 `/auth` `HEADERS` frame.
pub async fn read_hy2_auth_response<R: AsyncRead + Unpin>(r: &mut R) -> Result<Hy2AuthResponse> {
    loop {
        let frame_type = read_quic_varint(r).await?;
        let frame_len = read_quic_varint(r).await? as usize;
        if frame_len > 64 * 1024 {
            bail!("HTTP/3 auth response frame too large ({frame_len}B)");
        }
        let mut payload = vec![0u8; frame_len];
        r.read_exact(&mut payload).await?;
        if frame_type == H3_FRAME_HEADERS {
            return parse_qpack_auth_headers(&payload);
        }
    }
}

pub fn parse_qpack_auth_headers(block: &[u8]) -> Result<Hy2AuthResponse> {
    let mut pos = 0usize;
    let _ric = decode_qpack_int(block, &mut pos, 8)?;
    let _delta_base = decode_qpack_int(block, &mut pos, 7)?;

    let mut status: Option<u16> = None;
    let mut udp_enabled = false;
    let mut server_cc_rx = None;

    while pos < block.len() {
        let b = block[pos];
        let (name, value) = if (b & 0x80) != 0 {
            // Indexed Field Line: 1 T Index(6+)
            let is_static = (b & 0x40) != 0;
            let idx = decode_qpack_int(block, &mut pos, 6)?;
            if is_static {
                let (k, v) = qpack_static_entry(idx);
                (k.to_string(), v.to_string())
            } else {
                (String::new(), String::new())
            }
        } else if (b & 0x40) != 0 {
            // Literal Field Line With Name Reference: 0 1 N T NameIndex(4+)
            let is_static = (b & 0x10) != 0;
            let idx = decode_qpack_int(block, &mut pos, 4)?;
            let val = decode_qpack_string(block, &mut pos, 7)?;
            if is_static {
                let (k, _) = qpack_static_entry(idx);
                (k.to_string(), val)
            } else {
                (String::new(), val)
            }
        } else if (b & 0x20) != 0 {
            // Literal Field Line With Literal Name: 0 0 1 N H NameLen(3+)
            let k = decode_qpack_string(block, &mut pos, 3)?;
            let v = decode_qpack_string(block, &mut pos, 7)?;
            (k, v)
        } else if (b & 0x10) != 0 {
            // Indexed Field Line With Post-Base Index (dynamic table — skip)
            let _ = decode_qpack_int(block, &mut pos, 4)?;
            (String::new(), String::new())
        } else {
            // Literal Field Line With Post-Base Name Reference (dynamic table — skip)
            let _ = decode_qpack_int(block, &mut pos, 3)?;
            let _ = decode_qpack_string(block, &mut pos, 7)?;
            (String::new(), String::new())
        };

        match name.to_ascii_lowercase().as_str() {
            ":status" => {
                if let Ok(code) = value.trim().parse::<u16>() {
                    status = Some(code);
                }
            }
            "hysteria-udp" => {
                udp_enabled = value.trim().eq_ignore_ascii_case("true");
            }
            "hysteria-cc-rx" => {
                if let Ok(rx) = value.trim().parse::<u64>() {
                    server_cc_rx = Some(rx);
                }
            }
            _ => {}
        }
    }

    let status = status.ok_or_else(|| anyhow!("Hysteria2 auth response missing :status header"))?;
    Ok(Hy2AuthResponse {
        status,
        udp_enabled,
        server_cc_rx,
    })
}

// ============================================================================
// 4. Hysteria2 TCPRequest (0x401) & TCPResponse
// ============================================================================

/// Encode Hysteria2 TCPRequest: `[varint(0x401)][varint(addr.len)][addr][varint(pad.len)][pad]`
pub fn encode_tcp_request(addr: &str) -> Result<Vec<u8>> {
    let mut rng = rand::thread_rng();
    let pad_len: usize = rng.gen_range(64..=128);
    let mut out = Vec::with_capacity(16 + addr.len() + pad_len);
    encode_quic_varint(HY2_TCP_REQUEST_ID, &mut out)?;
    encode_quic_varint(addr.len() as u64, &mut out)?;
    out.extend_from_slice(addr.as_bytes());
    encode_quic_varint(pad_len as u64, &mut out)?;
    let start = out.len();
    out.resize(start + pad_len, 0);
    rng.fill_bytes(&mut out[start..]);
    Ok(out)
}

/// Read Hysteria2 TCPResponse: `[status: u8][varint(msg_len)][msg][varint(pad_len)][pad]`
pub async fn read_tcp_response<R: AsyncRead + Unpin>(r: &mut R) -> Result<()> {
    let mut status = [0u8; 1];
    r.read_exact(&mut status).await?;
    let msg_len = read_quic_varint(r).await? as usize;
    if msg_len > 4096 {
        bail!("Hysteria2 TCP response message too long ({msg_len}B)");
    }
    let mut msg = vec![0u8; msg_len];
    if msg_len > 0 {
        r.read_exact(&mut msg).await?;
    }
    let pad_len = read_quic_varint(r).await? as usize;
    if pad_len > 65536 {
        bail!("Hysteria2 TCP response padding too long ({pad_len}B)");
    }
    if pad_len > 0 {
        let mut pad = vec![0u8; pad_len];
        r.read_exact(&mut pad).await?;
    }
    if status[0] != 0 {
        let text = String::from_utf8_lossy(&msg);
        bail!("Hysteria2 server rejected TCP connect (status={}): {}", status[0], text);
    }
    Ok(())
}

// ============================================================================
// 5. Hysteria2 UDP Datagram Framing & Fragmentation / Reassembly
// ============================================================================

/// Encode a Hysteria2 UDP message into one or more QUIC datagrams obeying `max_dgram_size`.
pub fn encode_udp_datagrams(
    session_id: u32,
    packet_id: u16,
    addr: &str,
    payload: &[u8],
    max_dgram_size: usize,
) -> Result<Vec<Vec<u8>>> {
    let mut addr_part = Vec::with_capacity(4 + addr.len());
    encode_quic_varint(addr.len() as u64, &mut addr_part)?;
    addr_part.extend_from_slice(addr.as_bytes());

    let hdr_len = 8 + addr_part.len();
    if max_dgram_size <= hdr_len {
        bail!(
            "QUIC max_datagram_size ({max_dgram_size}) too small for Hysteria2 UDP header ({hdr_len})"
        );
    }
    let max_chunk = max_dgram_size - hdr_len;

    if payload.len() <= max_chunk {
        let mut dgram = Vec::with_capacity(hdr_len + payload.len());
        dgram.extend_from_slice(&session_id.to_be_bytes());
        dgram.extend_from_slice(&packet_id.to_be_bytes());
        dgram.push(0); // frag_id = 0
        dgram.push(1); // frag_count = 1
        dgram.extend_from_slice(&addr_part);
        dgram.extend_from_slice(payload);
        return Ok(vec![dgram]);
    }

    let chunks: Vec<&[u8]> = payload.chunks(max_chunk).collect();
    if chunks.len() > 255 {
        bail!("Hysteria2 UDP packet too large ({} fragments > 255)", chunks.len());
    }
    let frag_count = chunks.len() as u8;
    let mut out = Vec::with_capacity(chunks.len());
    for (i, chunk) in chunks.iter().enumerate() {
        let mut dgram = Vec::with_capacity(hdr_len + chunk.len());
        dgram.extend_from_slice(&session_id.to_be_bytes());
        dgram.extend_from_slice(&packet_id.to_be_bytes());
        dgram.push(i as u8);
        dgram.push(frag_count);
        dgram.extend_from_slice(&addr_part);
        dgram.extend_from_slice(chunk);
        out.push(dgram);
    }
    Ok(out)
}

#[derive(Debug)]
pub struct DecodedUdpFragment {
    pub session_id: u32,
    pub packet_id: u16,
    pub frag_id: u8,
    pub frag_count: u8,
    pub payload: Vec<u8>,
}

pub fn decode_udp_datagram(dgram: &[u8]) -> Result<DecodedUdpFragment> {
    if dgram.len() < 9 {
        bail!("Hysteria2 UDP datagram too short ({}B)", dgram.len());
    }
    let session_id = u32::from_be_bytes(dgram[0..4].try_into().unwrap());
    let packet_id = u16::from_be_bytes(dgram[4..6].try_into().unwrap());
    let frag_id = dgram[6];
    let frag_count = dgram[7];
    if frag_count == 0 || frag_id >= frag_count {
        bail!("invalid Hysteria2 UDP fragment {frag_id}/{frag_count}");
    }
    let (addr_len, vlen) = decode_quic_varint(&dgram[8..])?;
    let payload_start = 8 + vlen + (addr_len as usize);
    if payload_start > dgram.len() {
        bail!("truncated Hysteria2 UDP datagram address");
    }
    Ok(DecodedUdpFragment {
        session_id,
        packet_id,
        frag_id,
        frag_count,
        payload: dgram[payload_start..].to_vec(),
    })
}

struct FragSlot {
    created_at: Instant,
    frag_count: usize,
    received: usize,
    parts: Vec<Option<Vec<u8>>>,
}

/// Reassembles fragmented Hysteria2 UDP messages with bounded memory and expiry.
pub struct UdpDefragmenter {
    slots: HashMap<(u32, u16), FragSlot>,
}

impl UdpDefragmenter {
    pub fn new() -> Self {
        Self {
            slots: HashMap::new(),
        }
    }

    pub fn feed(&mut self, frag: DecodedUdpFragment) -> Option<(u32, Vec<u8>)> {
        if frag.frag_count == 1 {
            return Some((frag.session_id, frag.payload));
        }

        // Periodic GC of stale incomplete fragments (> 5s)
        if self.slots.len() > 64 {
            let now = Instant::now();
            self.slots
                .retain(|_, v| now.duration_since(v.created_at) < Duration::from_secs(5));
        }

        let key = (frag.session_id, frag.packet_id);
        let fc = frag.frag_count as usize;
        let fi = frag.frag_id as usize;
        let slot = self.slots.entry(key).or_insert_with(|| FragSlot {
            created_at: Instant::now(),
            frag_count: fc,
            received: 0,
            parts: vec![None; fc],
        });
        if slot.frag_count != fc || fi >= slot.parts.len() {
            self.slots.remove(&key);
            return None;
        }
        if slot.parts[fi].is_none() {
            slot.parts[fi] = Some(frag.payload);
            slot.received += 1;
        }
        if slot.received == slot.frag_count {
            let finished = self.slots.remove(&key)?;
            let total: usize = finished
                .parts
                .iter()
                .filter_map(|p| p.as_ref().map(Vec::len))
                .sum();
            let mut full = Vec::with_capacity(total);
            for p in finished.parts.into_iter().flatten() {
                full.extend_from_slice(&p);
            }
            return Some((frag.session_id, full));
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quic_varint_roundtrip() {
        for v in [0u64, 1, 63, 64, 0x401, 16383, 16384, 1_000_000, (1 << 62) - 1] {
            let mut buf = Vec::new();
            encode_quic_varint(v, &mut buf).unwrap();
            let (dec, used) = decode_quic_varint(&buf).unwrap();
            assert_eq!(dec, v);
            assert_eq!(used, buf.len());
        }
    }

    #[test]
    fn salamander_obfuscate_and_deobfuscate_roundtrip() {
        let psk = b"my-salamander-secret";
        let pt = b"quic-initial-packet-payload-0123456789abcdef-extra-bytes";
        let mut wire = salamander_obfuscate(psk, pt);
        assert_eq!(wire.len(), pt.len() + SALAMANDER_SALT_LEN);
        assert_ne!(&wire[SALAMANDER_SALT_LEN..], pt);
        let n = salamander_deobfuscate_in_place(psk, &mut wire);
        assert_eq!(n, pt.len());
        assert_eq!(&wire[..n], pt);
    }

    #[test]
    fn parses_h3_auth_response_plain_and_huffman() {
        // 1. Plain literal response (:status=233, hysteria-udp=true, hysteria-cc-rx=12500000)
        let mut block = vec![0x00, 0x00];
        // Static name ref index 24 (:status): 0x50 | 15 = 0x5F, 24 - 15 = 9
        encode_qpack_int(4, 0x50, 24, &mut block);
        encode_qpack_literal_str(b"233", &mut block);
        encode_qpack_literal_header("hysteria-udp", "true", &mut block);
        encode_qpack_literal_header("hysteria-cc-rx", "12500000", &mut block);

        let resp = parse_qpack_auth_headers(&block).unwrap();
        assert_eq!(resp.status, 233);
        assert!(resp.udp_enabled);
        assert_eq!(resp.server_cc_rx, Some(12_500_000));

        // 2. Huffman-encoded "233" (RFC 7541: '2'=00010(5), '3'=011001(6), '3'=011001(6), pad=1111111(7) -> 24 bits)
        // Bits: 00010_011 001_01100 1_1111111 = 0x13, 0x2C, 0xFF
        let mut hblock = vec![0x00, 0x00];
        encode_qpack_int(4, 0x50, 24, &mut hblock);
        hblock.push(0x80 | 3); // H=1, len=3
        hblock.extend_from_slice(&[0x13, 0x2C, 0xFF]);
        let hresp = parse_qpack_auth_headers(&hblock).unwrap();
        assert_eq!(hresp.status, 233);
    }

    #[test]
    fn udp_fragmentation_and_reassembly_roundtrip() {
        let payload: Vec<u8> = (0..1200).map(|i| (i % 251) as u8).collect();
        let dgrams = encode_udp_datagrams(42, 7, "1.1.1.1:53", &payload, 300).unwrap();
        assert!(dgrams.len() > 3);

        let mut defrag = UdpDefragmenter::new();
        let mut out = None;
        for d in dgrams.into_iter().rev() {
            // Deliver fragments out of order to test reassembly
            let f = decode_udp_datagram(&d).unwrap();
            if let Some(res) = defrag.feed(f) {
                out = Some(res);
            }
        }
        let (sid, reassembled) = out.expect("reassembled packet");
        assert_eq!(sid, 42);
        assert_eq!(reassembled, payload);
    }
}
