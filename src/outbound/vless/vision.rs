//! Pure-Rust XTLS-RPRX-Vision flow framing (padding / unpadding + direct copy).
//!
//! Matches Xray-core / sing-box `xtls-rprx-vision`:
//! - First padded block carries `[uuid: 16B][cmd: 1B][content_len: u16 BE][pad_len: u16 BE][content][random_padding]`.
//! - Subsequent padded blocks omit the 16-byte UUID prefix.
//! - Commands: `0x00` Continue, `0x01` End padding, `0x02` Direct copy.

use rand::{Rng, RngCore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::common::{BoxStream, ManagedStream};

const CMD_PADDING_CONTINUE: u8 = 0x00;
const CMD_PADDING_END: u8 = 0x01;
const CMD_PADDING_DIRECT: u8 = 0x02;
const MAX_VISION_CHUNK: usize = 8192 - 21;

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

/// Wrap an outer TLS/REALITY `BoxStream` with XTLS-RPRX-Vision framing.
/// `vless_header` is written right before the first Vision padded block.
pub fn wrap_vision(stream: BoxStream, uuid: [u8; 16], vless_header: Vec<u8>) -> BoxStream {
    let (app, inner) = tokio::io::duplex(32 * 1024);
    let (mut app_r, mut app_w) = tokio::io::split(inner);
    let (mut net_r, mut net_w) = tokio::io::split(stream);

    // Uplink: app -> Vision padding -> direct copy
    let up_task = tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_VISION_CHUNK];
        let mut header_opt = Some(vless_header);
        let mut padding = true;
        let mut first_block = true;
        let mut packets_filtered: u8 = 0;

        loop {
            let n = match app_r.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            let data = &buf[..n];

            if !padding {
                if net_w.write_all(data).await.is_err() {
                    break;
                }
                continue;
            }

            let is_tls_app = is_tls13_app_data(data);
            let is_tls_hs = is_tls_handshake_or_ccs(data);
            let cmd = if is_tls_app {
                padding = false;
                CMD_PADDING_DIRECT
            } else if first_block && !is_tls_hs {
                // Non-TLS inner traffic (e.g. plain HTTP): pad first packet and end.
                padding = false;
                CMD_PADDING_END
            } else if packets_filtered >= 8 {
                padding = false;
                CMD_PADDING_END
            } else {
                packets_filtered += 1;
                CMD_PADDING_CONTINUE
            };

            let block = build_padded_block(
                first_block.then_some(&uuid),
                cmd,
                data,
                is_tls_hs,
            );
            first_block = false;

            if let Some(hdr) = header_opt.take() {
                let mut combined = Vec::with_capacity(hdr.len() + block.len());
                combined.extend_from_slice(&hdr);
                combined.extend_from_slice(&block);
                if net_w.write_all(&combined).await.is_err() {
                    break;
                }
            } else if net_w.write_all(&block).await.is_err() {
                break;
            }
        }
        let _ = net_w.shutdown().await;
    });

    // Downlink: strip VLESS response header, then Vision unpadding -> direct copy
    let dn_task = tokio::spawn(async move {
        // 1. Read VLESS response header: [version: 1B, addons_len: 1B, ...addons]
        let mut rh = [0u8; 2];
        if net_r.read_exact(&mut rh).await.is_err() || rh[0] != 0 {
            let _ = app_w.shutdown().await;
            return;
        }
        if rh[1] > 0 {
            let mut skip = vec![0u8; rh[1] as usize];
            if net_r.read_exact(&mut skip).await.is_err() {
                let _ = app_w.shutdown().await;
                return;
            }
        }

        // 2. Peek first 16 bytes to check if server started Vision padding with our UUID.
        let mut first16 = [0u8; 16];
        let mut got = 0;
        while got < 16 {
            match net_r.read(&mut first16[got..]).await {
                Ok(0) | Err(_) => {
                    if got > 0 {
                        let _ = app_w.write_all(&first16[..got]).await;
                    }
                    let _ = app_w.shutdown().await;
                    return;
                }
                Ok(n) => got += n,
            }
        }

        if first16 == uuid {
            // Unpad Vision blocks until CMD_PADDING_END or CMD_PADDING_DIRECT.
            loop {
                let mut bh = [0u8; 5];
                if net_r.read_exact(&mut bh).await.is_err() {
                    let _ = app_w.shutdown().await;
                    return;
                }
                let cmd = bh[0];
                let content_len = u16::from_be_bytes([bh[1], bh[2]]) as usize;
                let pad_len = u16::from_be_bytes([bh[3], bh[4]]) as usize;

                if content_len > 0 {
                    let mut content = vec![0u8; content_len];
                    if net_r.read_exact(&mut content).await.is_err() {
                        let _ = app_w.shutdown().await;
                        return;
                    }
                    if app_w.write_all(&content).await.is_err() {
                        let _ = app_w.shutdown().await;
                        return;
                    }
                }
                if pad_len > 0 {
                    let mut pad = vec![0u8; pad_len];
                    if net_r.read_exact(&mut pad).await.is_err() {
                        let _ = app_w.shutdown().await;
                        return;
                    }
                }
                if cmd != CMD_PADDING_CONTINUE {
                    break;
                }
            }
        } else if app_w.write_all(&first16).await.is_err() {
            let _ = app_w.shutdown().await;
            return;
        }

        // 3. Direct copy remaining raw bytes.
        let _ = tokio::io::copy(&mut net_r, &mut app_w).await;
        let _ = app_w.shutdown().await;
    });

    Box::new(ManagedStream::new(app, vec![up_task, dn_task]))
}

#[cfg(test)]
mod tests {
    use super::*;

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

        let mut s = wrap_vision(Box::new(client_end), uuid, b"VLSH".to_vec());
        s.write_all(b"hello-vision").await.unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        assert_eq!(&resp, b"part1-part2-raw");
        srv.await.unwrap();
    }
}
