//! Pure-Rust XTLS-RPRX-Vision flow framing (padding / unpadding + true raw-TCP direct copy).
//!
//! Matches Xray-core / sing-box `xtls-rprx-vision`:
//! - First padded block carries `[uuid: 16B][cmd: 1B][content_len: u16 BE][pad_len: u16 BE][content][random_padding]`.
//! - Subsequent padded blocks omit the 16-byte UUID prefix.
//! - Commands:
//!   - `0x00` Continue padding inside outer TLS/REALITY
//!   - `0x01` End padding, remain inside outer TLS/REALITY
//!   - `0x02` End padding AND switch that direction to raw TCP direct copy (splice)
//! - Only emits `0x02` (`CMD_PADDING_DIRECT`) after inspecting the inner TLS 1.3 `ServerHello`
//!   (confirming `supported_versions == 0x0304`, non-HRR, cipher != `0x1305`) and seeing inner
//!   TLS 1.3 Application Data (`0x17 0x03 0x03`), and atomically switches outer REALITY/TLS
//!   read/write halves to raw TCP so the server and target never receive double-encrypted records.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use rand::{Rng, RngCore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::common::{BoxStream, ManagedStream};
use crate::log::format_error_chain;
use crate::transport::VisionOuterConn;
use crate::{log_debug, log_error, log_trace, log_warn};

const CMD_PADDING_CONTINUE: u8 = 0x00;
const CMD_PADDING_END: u8 = 0x01;
const CMD_PADDING_DIRECT: u8 = 0x02;
const MAX_VISION_CHUNK: usize = 8192 - 21;

/// RFC 8446 HelloRetryRequest special server_random value.
const TLS_HELLO_RETRY_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

struct VisionTlsState {
    is_tls: AtomicBool,
    enable_xtls: AtomicBool,
    /// Reassembly buffer if an inner ServerHello (e.g. post-quantum ML-KEM) spans TCP segments.
    sh_buf: Mutex<Vec<u8>>,
}

impl VisionTlsState {
    fn new() -> Self {
        Self {
            is_tls: AtomicBool::new(false),
            enable_xtls: AtomicBool::new(false),
            sh_buf: Mutex::new(Vec::new()),
        }
    }
}

/// Inspect a TLS record buffer starting with a `ServerHello` (`16 03 03 .. .. 02`).
/// Returns:
/// - `Some(true)` if it negotiates TLS 1.3 (`supported_versions == 0x0304`), is not a
///   HelloRetryRequest, and does not use `TLS_AES_128_CCM_8_SHA256` (`0x1305`).
/// - `Some(false)` if complete and not eligible for XTLS direct copy (e.g. TLS 1.2 or HRR).
/// - `None` if the ServerHello is truncated and needs more bytes.
fn parse_server_hello_tls13(buf: &[u8]) -> Option<bool> {
    if buf.len() < 9 {
        return None;
    }
    if buf[0] != 0x16 || buf[1] != 0x03 || buf[2] != 0x03 || buf[5] != 0x02 {
        return Some(false);
    }
    let hs_len = ((buf[6] as usize) << 16) | ((buf[7] as usize) << 8) | (buf[8] as usize);
    let sh_end = 9 + hs_len;
    if buf.len() < sh_end {
        return None;
    }

    let sh = &buf[5..sh_end];
    if sh.len() < 4 + 2 + 32 + 1 {
        return Some(false);
    }
    if sh[6..38] == TLS_HELLO_RETRY_RANDOM {
        return Some(false);
    }
    let sid_len = sh[38] as usize;
    let mut p = 39 + sid_len;
    if p + 3 > sh.len() {
        return Some(false);
    }
    let cipher = u16::from_be_bytes([sh[p], sh[p + 1]]);
    p += 3; // cipher_suite(2) + compression_method(1)

    if p + 2 > sh.len() {
        return Some(false);
    }
    let ext_total = u16::from_be_bytes([sh[p], sh[p + 1]]) as usize;
    p += 2;
    let ext_end = (p + ext_total).min(sh.len());

    while p + 4 <= ext_end {
        let etype = u16::from_be_bytes([sh[p], sh[p + 1]]);
        let elen = u16::from_be_bytes([sh[p + 2], sh[p + 3]]) as usize;
        p += 4;
        if p + elen > ext_end {
            break;
        }
        if etype == 0x002b && elen == 2 && sh[p] == 0x03 && sh[p + 1] == 0x04 {
            return Some(cipher != 0x1305);
        }
        p += elen;
    }
    Some(false)
}

fn filter_tls_uplink(data: &[u8], state: &VisionTlsState) {
    if data.len() >= 6
        && data[0] == 0x16
        && data[1] == 0x03
        && (0x01..=0x03).contains(&data[2])
        && data[5] == 0x01
    {
        state.is_tls.store(true, Ordering::Release);
    }
}

fn filter_tls_downlink(data: &[u8], state: &VisionTlsState) {
    {
        let mut buf = state.sh_buf.lock().unwrap();
        if !buf.is_empty() {
            let take = data.len().min(4096usize.saturating_sub(buf.len()));
            buf.extend_from_slice(&data[..take]);
            match parse_server_hello_tls13(&buf) {
                Some(true) => {
                    state.enable_xtls.store(true, Ordering::Release);
                    buf.clear();
                }
                Some(false) => buf.clear(),
                None => {
                    if buf.len() >= 4096 {
                        buf.clear();
                    }
                }
            }
            return;
        }
    }

    if data.len() >= 6
        && data[0] == 0x16
        && data[1] == 0x03
        && data[2] == 0x03
        && data[5] == 0x02
    {
        state.is_tls.store(true, Ordering::Release);
        match parse_server_hello_tls13(data) {
            Some(true) => {
                state.enable_xtls.store(true, Ordering::Release);
            }
            Some(false) => {}
            None => {
                let mut buf = state.sh_buf.lock().unwrap();
                buf.clear();
                buf.extend_from_slice(&data[..data.len().min(4096)]);
            }
        }
    }
}

fn build_padded_block(
    uuid: Option<&[u8; 16]>,
    cmd: u8,
    content: &[u8],
    long_pad: bool,
) -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let pad_len: usize = if content.len() < 900 && long_pad {
        rng.gen_range(0..500) + (900 - content.len())
    } else {
        rng.gen_range(0..256)
    };
    let pad_len = pad_len.min(u16::MAX as usize);

    let extra = if uuid.is_some() { 16 } else { 0 };
    let mut out = Vec::with_capacity(extra + 5 + content.len() + pad_len);
    if let Some(u) = uuid {
        out.extend_from_slice(u);
    }
    out.push(cmd);
    out.extend_from_slice(&(content.len() as u16).to_be_bytes());
    out.extend_from_slice(&(pad_len as u16).to_be_bytes());
    out.extend_from_slice(content);
    let start = out.len();
    out.resize(start + pad_len, 0);
    rng.fill_bytes(&mut out[start..]);
    out
}

fn is_tls_handshake_or_ccs(data: &[u8]) -> bool {
    data.len() >= 3 && matches!(data[0], 0x16 | 0x14) && data[1] == 0x03
}

fn is_tls13_app_data(data: &[u8]) -> bool {
    data.len() >= 3 && data[0] == 0x17 && data[1] == 0x03 && data[2] == 0x03
}

/// Wrap an outer split TLS/REALITY `VisionOuterConn` with XTLS-RPRX-Vision framing
/// and atomic raw-TCP direct-copy switching on `CMD_PADDING_DIRECT` (`0x02`).
/// `vless_header` is written right before the first Vision padded block.
pub fn wrap_vision(conn: VisionOuterConn, uuid: [u8; 16], vless_header: Vec<u8>) -> BoxStream {
    let (app, inner) = tokio::io::duplex(32 * 1024);
    let (mut app_r, mut app_w) = tokio::io::split(inner);
    let mut reader = conn.reader;
    let mut writer = conn.writer;
    let tls_state = Arc::new(VisionTlsState::new());

    // Uplink: app -> Vision padding (inside outer TLS/REALITY) -> raw TCP direct copy (or outer TLS)
    let up_state = tls_state.clone();
    let up_task = tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_VISION_CHUNK];
        let mut header_opt = Some(vless_header);
        let mut padding = true;
        let mut first_block = true;
        let mut up_filtered: u8 = 0;

        loop {
            let n = match app_r.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) => {
                    log_debug!("vless/vision", "uplink app read ended: {e}");
                    break;
                }
            };
            let data = &buf[..n];

            if !padding {
                if let Err(e) = writer.write_all(data).await {
                    log_warn!(
                        "vless/vision",
                        "uplink write error: {}",
                        format_error_chain(&e)
                    );
                    break;
                }
                continue;
            }

            if up_filtered < 8 {
                filter_tls_uplink(data, &up_state);
                up_filtered += 1;
            }

            let is_tls = up_state.is_tls.load(Ordering::Acquire);
            let enable_xtls = up_state.enable_xtls.load(Ordering::Acquire);
            let is_tls_app = is_tls13_app_data(data);
            let is_tls_hs = is_tls_handshake_or_ccs(data);

            let mut switch_to_direct = false;
            let cmd = if is_tls && is_tls_app {
                padding = false;
                if enable_xtls {
                    switch_to_direct = true;
                    CMD_PADDING_DIRECT
                } else {
                    CMD_PADDING_END
                }
            } else if !is_tls {
                // Non-TLS inner traffic (e.g. plain HTTP, DNS-over-TCP): pad first packet and end.
                padding = false;
                CMD_PADDING_END
            } else if up_filtered >= 8 {
                padding = false;
                CMD_PADDING_END
            } else {
                CMD_PADDING_CONTINUE
            };

            let block = build_padded_block(
                first_block.then_some(&uuid),
                cmd,
                data,
                is_tls_hs,
            );
            first_block = false;

            let write_res = if let Some(hdr) = header_opt.take() {
                let mut combined = Vec::with_capacity(hdr.len() + block.len());
                combined.extend_from_slice(&hdr);
                combined.extend_from_slice(&block);
                writer.write_all(&combined).await
            } else {
                writer.write_all(&block).await
            };
            if let Err(e) = write_res {
                log_warn!(
                    "vless/vision",
                    "uplink padded write error: {}",
                    format_error_chain(&e)
                );
                break;
            }
            if switch_to_direct {
                if let Err(e) = writer.flush().await {
                    log_warn!(
                        "vless/vision",
                        "uplink flush before direct copy failed: {}",
                        format_error_chain(&e)
                    );
                    break;
                }
                writer.enable_direct_mode();
                log_trace!("vless/vision", "uplink switched to XTLS direct copy (raw TCP)");
            }
        }
        let _ = writer.shutdown().await;
    });

    // Downlink: strip VLESS response header, unpad Vision blocks, and switch to raw TCP
    // direct copy immediately upon receiving `CMD_PADDING_DIRECT` (`0x02`).
    let dn_state = tls_state;
    let dn_task = tokio::spawn(async move {
        // 1. Read VLESS response header: [version: 1B, addons_len: 1B, ...addons]
        let mut rh = [0u8; 2];
        if let Err(e) = reader.read_exact(&mut rh).await {
            log_warn!(
                "vless/vision",
                "failed reading VLESS response header: {}",
                format_error_chain(&e)
            );
            let _ = app_w.shutdown().await;
            return;
        }
        if rh[0] != 0 {
            log_error!(
                "vless/vision",
                "unexpected VLESS response version {} (expected 0)",
                rh[0]
            );
            let _ = app_w.shutdown().await;
            return;
        }
        if rh[1] > 0 {
            let mut skip = vec![0u8; rh[1] as usize];
            if let Err(e) = reader.read_exact(&mut skip).await {
                log_warn!(
                    "vless/vision",
                    "failed reading VLESS response addons: {}",
                    format_error_chain(&e)
                );
                let _ = app_w.shutdown().await;
                return;
            }
        }

        // 2. Peek first 16 bytes to check if server started Vision padding with our UUID.
        let mut first16 = [0u8; 16];
        let mut got = 0usize;
        while got < 16 {
            match reader.read(&mut first16[got..]).await {
                Ok(0) => {
                    if got > 0 {
                        let _ = app_w.write_all(&first16[..got]).await;
                    }
                    let _ = app_w.shutdown().await;
                    return;
                }
                Ok(n) => got += n,
                Err(e) => {
                    log_error!(
                        "vless/vision",
                        "downlink read error before Vision header: {}",
                        format_error_chain(&e)
                    );
                    let _ = app_w.shutdown().await;
                    return;
                }
            }
        }

        if first16 == uuid {
            let mut dn_filtered: u8 = 0;
            let mut blocks_read: usize = 0;
            // Unpad Vision blocks until CMD_PADDING_END, CMD_PADDING_DIRECT, or clean EOF at a block boundary.
            loop {
                let mut bh = [0u8; 5];
                let mut bh_got = 0usize;
                while bh_got < 5 {
                    match reader.read(&mut bh[bh_got..]).await {
                        Ok(0) => {
                            if bh_got == 0 && blocks_read > 0 {
                                log_trace!(
                                    "vless/vision",
                                    "downlink clean EOF at Vision block boundary after {blocks_read} block(s)"
                                );
                            } else {
                                log_error!(
                                    "vless/vision",
                                    "downlink Vision block header truncated at EOF ({bh_got}/5 bytes, blocks_read={blocks_read})"
                                );
                            }
                            let _ = app_w.shutdown().await;
                            return;
                        }
                        Ok(n) => bh_got += n,
                        Err(e) => {
                            log_error!(
                                "vless/vision",
                                "downlink Vision block header read error: {}",
                                format_error_chain(&e)
                            );
                            let _ = app_w.shutdown().await;
                            return;
                        }
                    }
                }
                let cmd = bh[0];
                let content_len = u16::from_be_bytes([bh[1], bh[2]]) as usize;
                let pad_len = u16::from_be_bytes([bh[3], bh[4]]) as usize;

                if content_len > 0 {
                    let mut content = vec![0u8; content_len];
                    if let Err(e) = reader.read_exact(&mut content).await {
                        log_error!(
                            "vless/vision",
                            "downlink Vision content read error ({content_len}B): {}",
                            format_error_chain(&e)
                        );
                        let _ = app_w.shutdown().await;
                        return;
                    }
                    if dn_filtered < 8 {
                        filter_tls_downlink(&content, &dn_state);
                        dn_filtered += 1;
                    }
                    if app_w.write_all(&content).await.is_err() {
                        let _ = app_w.shutdown().await;
                        return;
                    }
                }
                if pad_len > 0 {
                    let mut pad = vec![0u8; pad_len];
                    if let Err(e) = reader.read_exact(&mut pad).await {
                        log_error!(
                            "vless/vision",
                            "downlink Vision padding read error ({pad_len}B): {}",
                            format_error_chain(&e)
                        );
                        let _ = app_w.shutdown().await;
                        return;
                    }
                }

                blocks_read += 1;
                match cmd {
                    CMD_PADDING_CONTINUE => continue,
                    CMD_PADDING_END => break,
                    CMD_PADDING_DIRECT => {
                        reader.enable_direct_mode();
                        log_trace!("vless/vision", "downlink switched to XTLS direct copy (raw TCP)");
                        break;
                    }
                    other => {
                        log_warn!("vless/vision", "unexpected Vision padding command {other:#x}");
                        break;
                    }
                }
            }
        } else if app_w.write_all(&first16).await.is_err() {
            let _ = app_w.shutdown().await;
            return;
        }

        // 3. Copy remaining stream bytes (either raw TCP direct copy or outer TLS/REALITY).
        let mut buf = vec![0u8; 16384];
        loop {
            match reader.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    if app_w.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                Err(e) => {
                    log_error!(
                        "vless/vision",
                        "downlink stream error: {}",
                        format_error_chain(&e)
                    );
                    break;
                }
            }
        }
        let _ = app_w.shutdown().await;
    });

    Box::new(ManagedStream::new(app, vec![up_task, dn_task]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::{VisionOuterReader, VisionOuterWriter};

    fn plain_vision_conn(io: BoxStream) -> VisionOuterConn {
        let (r, w) = tokio::io::split(io);
        VisionOuterConn {
            reader: VisionOuterReader::Plain(r),
            writer: VisionOuterWriter::Plain(w),
        }
    }

    #[test]
    fn detects_inner_tls13_server_hello_and_rejects_tls12_and_hrr() {
        // Minimal valid TLS 1.3 ServerHello with supported_versions=0x0304 and AES_128_GCM_SHA256
        let mut sh_body = vec![0x03, 0x03];
        sh_body.extend_from_slice(&[0x11u8; 32]); // server_random
        sh_body.push(0); // session_id_len
        sh_body.extend_from_slice(&[0x13, 0x01, 0x00]); // cipher + compression
        sh_body.extend_from_slice(&[0x00, 0x06, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]); // supported_versions=1.3
        let mut rec = vec![0x16, 0x03, 0x03];
        let total = 4 + sh_body.len();
        rec.extend_from_slice(&(total as u16).to_be_bytes());
        rec.extend_from_slice(&[0x02, 0x00, (sh_body.len() >> 8) as u8, sh_body.len() as u8]);
        rec.extend_from_slice(&sh_body);

        assert_eq!(parse_server_hello_tls13(&rec), Some(true));
        // Truncated returns None (triggers buffering)
        assert_eq!(parse_server_hello_tls13(&rec[..20]), None);

        // HelloRetryRequest must return Some(false)
        let mut hrr = rec.clone();
        hrr[11..43].copy_from_slice(&TLS_HELLO_RETRY_RANDOM);
        assert_eq!(parse_server_hello_tls13(&hrr), Some(false));

        // TLS 1.2 (no supported_versions=0x0304) must return Some(false)
        let mut tls12 = rec.clone();
        let last = tls12.len() - 1;
        tls12[last] = 0x03;
        assert_eq!(parse_server_hello_tls13(&tls12), Some(false));
    }

    #[tokio::test]
    async fn vision_padding_and_unpadding_roundtrip() {
        let uuid = [0x42u8; 16];
        let (client_end, mut server_end) = tokio::io::duplex(64 * 1024);

        let srv = tokio::spawn(async move {
            // Verify client sends vless_header + UUID + Vision block
            let mut hdr = [0u8; 4];
            server_end.read_exact(&mut hdr).await.unwrap();
            assert_eq!(&hdr, b"VLSH");
            let mut u = [0u8; 16];
            server_end.read_exact(&mut u).await.unwrap();
            assert_eq!(u, uuid);
            let mut bh = [0u8; 5];
            server_end.read_exact(&mut bh).await.unwrap();
            assert_eq!(bh[0], CMD_PADDING_END); // plain non-TLS payload ends padding
            let clen = u16::from_be_bytes([bh[1], bh[2]]) as usize;
            let plen = u16::from_be_bytes([bh[3], bh[4]]) as usize;
            let mut c = vec![0u8; clen];
            server_end.read_exact(&mut c).await.unwrap();
            let mut p = vec![0u8; plen];
            server_end.read_exact(&mut p).await.unwrap();
            assert_eq!(&c, b"hello-vision");

            // Reply with VLESS response header + Vision padded block + raw tail
            server_end.write_all(&[0x00, 0x00]).await.unwrap();
            let b1 = build_padded_block(Some(&uuid), CMD_PADDING_DIRECT, b"part1-", false);
            server_end.write_all(&b1).await.unwrap();
            server_end.write_all(b"part2-raw").await.unwrap();
            server_end.shutdown().await.unwrap();
        });

        let mut s = wrap_vision(plain_vision_conn(Box::new(client_end)), uuid, b"VLSH".to_vec());
        s.write_all(b"hello-vision").await.unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        assert_eq!(&resp, b"part1-part2-raw");
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn vision_downlink_clean_eof_after_continue_block() {
        let uuid = [0x24u8; 16];
        let (client_end, mut server_end) = tokio::io::duplex(64 * 1024);

        let srv = tokio::spawn(async move {
            let mut hdr = [0u8; 4];
            server_end.read_exact(&mut hdr).await.unwrap();
            let mut u = [0u8; 16];
            server_end.read_exact(&mut u).await.unwrap();
            let mut bh = [0u8; 5];
            server_end.read_exact(&mut bh).await.unwrap();
            let clen = u16::from_be_bytes([bh[1], bh[2]]) as usize;
            let plen = u16::from_be_bytes([bh[3], bh[4]]) as usize;
            let mut skip = vec![0u8; clen + plen];
            server_end.read_exact(&mut skip).await.unwrap();

            // Server replies with a CMD_PADDING_CONTINUE block then closes cleanly at the block boundary.
            server_end.write_all(&[0x00, 0x00]).await.unwrap();
            let b1 = build_padded_block(Some(&uuid), CMD_PADDING_CONTINUE, b"alert-then-eof", false);
            server_end.write_all(&b1).await.unwrap();
            server_end.shutdown().await.unwrap();
        });

        let mut s = wrap_vision(plain_vision_conn(Box::new(client_end)), uuid, b"VLSH".to_vec());
        s.write_all(b"probe").await.unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        assert_eq!(&resp, b"alert-then-eof");
        srv.await.unwrap();
    }
}
