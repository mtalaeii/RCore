//! Pure-Rust gRPC (`type=grpc`, Xray Gun `Tun`) bidirectional streaming
//! transport over HTTP/2 (`h2`) on top of any `BoxStream`.

use anyhow::{bail, Context, Result};
use bytes::{BufMut, Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::common::{BoxStream, ManagedStream};

/// Encode a protobuf varint.
fn put_varint(out: &mut BytesMut, mut v: usize) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.put_u8(b);
        if v == 0 {
            break;
        }
    }
}

/// Decode a protobuf varint from `buf`, returning `(value, bytes_consumed)`.
fn read_varint(buf: &[u8]) -> Option<(usize, usize)> {
    let mut val: usize = 0;
    let mut shift = 0u32;
    for (idx, &b) in buf.iter().enumerate() {
        if shift >= 63 {
            return None;
        }
        val |= ((b & 0x7f) as usize) << shift;
        if (b & 0x80) == 0 {
            return Some((val, idx + 1));
        }
        shift += 7;
    }
    None
}

/// Wrap raw payload bytes in a gRPC length-prefixed frame containing Xray Gun's
/// `message Hunk { bytes data = 1; }`.
fn encode_gun_frame(data: &[u8]) -> Bytes {
    let mut hunk = BytesMut::with_capacity(data.len() + 12);
    hunk.put_u8(0x0a); // field 1, wire type 2 (length-delimited)
    put_varint(&mut hunk, data.len());
    hunk.put_slice(data);

    let mut frame = BytesMut::with_capacity(5 + hunk.len());
    frame.put_u8(0x00); // uncompressed gRPC frame
    frame.put_u32(hunk.len() as u32);
    frame.put_slice(&hunk);
    frame.freeze()
}

/// Extract field 1 (`data`) from a protobuf `Hunk` payload.
fn decode_gun_hunk(hunk: &[u8]) -> Result<&[u8]> {
    let mut i = 0;
    while i < hunk.len() {
        let (tag, n) = read_varint(&hunk[i..]).context("bad protobuf tag in gRPC Hunk")?;
        i += n;
        let field = tag >> 3;
        let wire = tag & 0x07;
        if wire == 2 {
            let (len, ln) = read_varint(&hunk[i..]).context("bad protobuf len in gRPC Hunk")?;
            i += ln;
            if i + len > hunk.len() {
                bail!("truncated protobuf bytes in gRPC Hunk");
            }
            if field == 1 {
                return Ok(&hunk[i..i + len]);
            }
            i += len;
        } else {
            bail!("unexpected protobuf wire type {wire} in gRPC Hunk");
        }
    }
    Ok(&[])
}

pub async fn connect_grpc(
    stream: BoxStream,
    host: &str,
    service_name: &str,
) -> Result<BoxStream> {
    let svc = service_name.trim_matches('/');
    let svc = if svc.is_empty() { "GunService" } else { svc };
    let path = format!("/{svc}/Tun");

    let (mut client, conn) = h2::client::Builder::new()
        .initial_window_size(1024 * 1024)
        .initial_connection_window_size(2 * 1024 * 1024)
        .handshake::<BoxStream, Bytes>(stream)
        .await
        .context("gRPC HTTP/2 handshake failed")?;

    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let uri = format!("https://{host}{path}");
    let req = http::Request::builder()
        .method(http::Method::POST)
        .uri(uri)
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .header("user-agent", "grpc-go/1.64.0")
        .body(())
        .context("building gRPC request")?;

    let (resp_fut, mut send_stream) = client
        .send_request(req, false)
        .context("sending gRPC HTTP/2 request")?;

    let (app, inner) = tokio::io::duplex(32 * 1024);
    let (mut app_r, mut app_w) = tokio::io::split(inner);

    // Uplink: app -> gRPC Gun frames
    let up_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 16384];
        loop {
            match app_r.read(&mut buf).await {
                Ok(0) | Err(_) => {
                    let _ = send_stream.send_data(Bytes::new(), true);
                    break;
                }
                Ok(n) => {
                    let frame = encode_gun_frame(&buf[..n]);
                    if send_stream.send_data(frame, false).is_err() {
                        break;
                    }
                }
            }
        }
    });

    // Downlink: gRPC Gun frames -> app
    let dn_task = tokio::spawn(async move {
        let Ok(resp) = resp_fut.await else {
            let _ = app_w.shutdown().await;
            return;
        };
        if !resp.status().is_success() {
            let _ = app_w.shutdown().await;
            return;
        }
        let mut body = resp.into_body();
        let mut acc = BytesMut::new();
        while let Some(chunk) = body.data().await {
            let Ok(bytes) = chunk else { break };
            let _ = body.flow_control().release_capacity(bytes.len());
            acc.extend_from_slice(&bytes);

            while acc.len() >= 5 {
                let frame_len = u32::from_be_bytes([acc[1], acc[2], acc[3], acc[4]]) as usize;
                if acc.len() < 5 + frame_len {
                    break;
                }
                let _ = acc.split_to(5);
                let hunk = acc.split_to(frame_len);
                if let Ok(payload) = decode_gun_hunk(&hunk) {
                    if !payload.is_empty() && app_w.write_all(payload).await.is_err() {
                        let _ = app_w.shutdown().await;
                        return;
                    }
                }
            }
        }
        let _ = app_w.shutdown().await;
    });

    Ok(Box::new(ManagedStream::new(
        app,
        vec![conn_task, up_task, dn_task],
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gun_frame_roundtrip() {
        let payload = b"vless-over-grpc-payload";
        let frame = encode_gun_frame(payload);
        assert_eq!(frame[0], 0);
        let len = u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]) as usize;
        assert_eq!(len, frame.len() - 5);
        assert_eq!(decode_gun_hunk(&frame[5..]).unwrap(), payload);
    }
}
