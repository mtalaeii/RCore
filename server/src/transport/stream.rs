//! Server-side application transports: WebSocket, HTTPUpgrade, and gRPC (Xray Gun `Tun` over `h2`).

use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};

use anyhow::{anyhow, bail, Context, Result};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
use tokio_tungstenite::tungstenite::Message;

use crate::net_util::{BoxStream, PrefixedStream};

/// Accept a WebSocket server connection and wrap it as a byte `BoxStream`.
pub async fn accept_ws(
    stream: BoxStream,
    expected_path: &str,
    expected_host: &str,
) -> Result<BoxStream> {
    let exp_path = if expected_path.is_empty() {
        "/"
    } else {
        expected_path
    }
    .to_string();
    let exp_host = expected_host.trim().to_string();

    let ws_stream = tokio_tungstenite::accept_hdr_async(
        stream,
        move |req: &Request, resp: Response| {
            let path = req.uri().path();
            if exp_path != "/" && path != exp_path && !path.starts_with(&exp_path) {
                return Err(tokio_tungstenite::tungstenite::http::Response::builder()
                    .status(404)
                    .body(Some(String::from("Not Found")))
                    .unwrap());
            }
            if !exp_host.is_empty() {
                let host = req
                    .headers()
                    .get("host")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                let host_only = host.split(':').next().unwrap_or("");
                if !host_only.eq_ignore_ascii_case(&exp_host) {
                    return Err(tokio_tungstenite::tungstenite::http::Response::builder()
                        .status(403)
                        .body(Some(String::from("Forbidden")))
                        .unwrap());
                }
            }
            Ok(resp)
        },
    )
    .await
    .context("WebSocket server handshake failed")?;

    let (app, inner) = tokio::io::duplex(32 * 1024);
    let (mut app_r, mut app_w) = tokio::io::split(inner);
    let (mut ws_tx, mut ws_rx) = ws_stream.split();

    tokio::spawn(async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match app_r.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if ws_tx.send(Message::Binary(buf[..n].to_vec())).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = ws_tx.close().await;
    });

    tokio::spawn(async move {
        while let Some(msg) = ws_rx.next().await {
            match msg {
                Ok(Message::Binary(data)) => {
                    if app_w.write_all(&data).await.is_err() {
                        break;
                    }
                }
                Ok(Message::Text(text)) => {
                    if app_w.write_all(text.as_bytes()).await.is_err() {
                        break;
                    }
                }
                Ok(Message::Close(_)) | Err(_) => break,
                _ => {}
            }
        }
        let _ = app_w.shutdown().await;
    });

    Ok(Box::new(app))
}

/// Accept an HTTPUpgrade (`Upgrade: websocket` without WS framing) stream.
pub async fn accept_httpupgrade(
    mut stream: BoxStream,
    expected_path: &str,
    expected_host: &str,
) -> Result<BoxStream> {
    let mut header_buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 512];
    let header_end = loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            bail!("EOF before HTTPUpgrade headers completed");
        }
        header_buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = header_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if header_buf.len() > 8192 {
            bail!("HTTPUpgrade request headers too large");
        }
    };

    let head_str = std::str::from_utf8(&header_buf[..header_end])
        .context("invalid UTF-8 in HTTPUpgrade request")?;
    let mut lines = head_str.lines();
    let req_line = lines.next().unwrap_or("");
    let path = req_line.split_whitespace().nth(1).unwrap_or("/");

    if !expected_path.is_empty() && expected_path != "/" && !path.starts_with(expected_path) {
        let _ = stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nNot Found")
            .await;
        bail!("HTTPUpgrade path mismatch: {path}");
    }

    if !expected_host.is_empty() {
        let mut host_ok = false;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                if k.eq_ignore_ascii_case("host") {
                    let h = v.trim().split(':').next().unwrap_or("");
                    host_ok = h.eq_ignore_ascii_case(expected_host);
                    break;
                }
            }
        }
        if !host_ok {
            let _ = stream
                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 9\r\n\r\nForbidden")
                .await;
            bail!("HTTPUpgrade host mismatch");
        }
    }

    stream
        .write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
        )
        .await?;
    stream.flush().await?;

    let leftover = header_buf[header_end..].to_vec();
    if leftover.is_empty() {
        Ok(stream)
    } else {
        Ok(Box::new(PrefixedStream::new(leftover, stream)))
    }
}

/// Encode a protobuf varint (used by Xray gRPC Gun `Hunk { bytes data = 1; }`).
fn encode_varint(mut v: usize, out: &mut BytesMut) {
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

fn decode_varint(buf: &[u8]) -> Option<(usize, usize)> {
    let mut val = 0usize;
    let mut shift = 0u32;
    for (i, &b) in buf.iter().enumerate() {
        val |= ((b & 0x7f) as usize) << shift;
        if (b & 0x80) == 0 {
            return Some((val, i + 1));
        }
        shift += 7;
        if shift > 35 {
            return None;
        }
    }
    None
}

fn encode_gun_frame(payload: &[u8]) -> Bytes {
    // Protobuf Hunk: tag=0x0a + varint(len) + payload
    let mut pb = BytesMut::with_capacity(1 + 5 + payload.len());
    pb.put_u8(0x0a);
    encode_varint(payload.len(), &mut pb);
    pb.extend_from_slice(payload);

    // gRPC length-prefixed frame: compressed(0) + u32 BE len + pb
    let mut frame = BytesMut::with_capacity(5 + pb.len());
    frame.put_u8(0x00);
    frame.put_u32(pb.len() as u32);
    frame.extend_from_slice(&pb);
    frame.freeze()
}

/// Accept a gRPC (Xray Gun `Tun`) stream over HTTP/2 (`h2`) and call `on_stream`
/// for each incoming RPC stream on the multiplexed HTTP/2 connection.
pub async fn serve_grpc_h2<F, Fut>(
    stream: BoxStream,
    expected_service: String,
    on_stream: F,
) -> Result<()>
where
    F: Fn(BoxStream) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let mut conn = h2::server::handshake(stream)
        .await
        .context("HTTP/2 gRPC server handshake failed")?;

    let expected_prefix = if expected_service.is_empty() {
        "/GunService/Tun".to_string()
    } else {
        format!("/{}/Tun", expected_service.trim_matches('/'))
    };
    let on_stream = std::sync::Arc::new(on_stream);

    while let Some(res) = conn.accept().await {
        let (req, mut respond) = match res {
            Ok(pair) => pair,
            Err(_) => break,
        };

        let path = req.uri().path().to_string();
        if path != expected_prefix
            && !path.ends_with("/Tun")
            && !path.ends_with("/TunMulti")
        {
            eprintln!("[grpc] unexpected path '{path}' (expected '{expected_prefix}')");
            let resp = http::Response::builder()
                .status(404)
                .body(())
                .unwrap();
            let _ = respond.send_response(resp, true);
            continue;
        }

        let resp = http::Response::builder()
            .status(200)
            .header("content-type", "application/grpc")
            .body(())
            .unwrap();
        let Ok(mut send_stream) = respond.send_response(resp, false) else {
            continue;
        };
        let mut recv_stream = req.into_body();

        let (app, inner) = tokio::io::duplex(32 * 1024);
        let (mut app_r, mut app_w) = tokio::io::split(inner);

        // Downlink: app_r -> gRPC Gun frames -> h2 send_stream (respecting HTTP/2 flow control!)
        tokio::spawn(async move {
            let mut buf = vec![0u8; 16 * 1024];
            loop {
                match app_r.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let mut frame = encode_gun_frame(&buf[..n]);
                        while !frame.is_empty() {
                            send_stream.reserve_capacity(frame.len());
                            let cap = match std::future::poll_fn(|cx| {
                                send_stream.poll_capacity(cx)
                            })
                            .await
                            {
                                Some(Ok(c)) if c > 0 => c,
                                _ => return,
                            };
                            let chunk = frame.split_to(cap.min(frame.len()));
                            if send_stream.send_data(chunk, false).is_err() {
                                return;
                            }
                        }
                    }
                }
            }
            let mut trailers = http::HeaderMap::new();
            trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
            let _ = send_stream.send_trailers(trailers);
        });

        // Uplink: h2 recv_stream -> strip gRPC Gun frames -> app_w
        tokio::spawn(async move {
            let mut acc = BytesMut::new();
            while let Some(chunk) = recv_stream.data().await {
                let Ok(data) = chunk else { break };
                let _ = recv_stream.flow_control().release_capacity(data.len());
                acc.extend_from_slice(&data);

                while acc.len() >= 5 {
                    let msg_len =
                        u32::from_be_bytes([acc[1], acc[2], acc[3], acc[4]]) as usize;
                    if acc.len() < 5 + msg_len {
                        break;
                    }
                    acc.advance(5);
                    let pb = acc.split_to(msg_len);
                    // Unwrap protobuf field 1 (tag 0x0a)
                    if !pb.is_empty() && pb[0] == 0x0a {
                        if let Some((dlen, vlen)) = decode_varint(&pb[1..]) {
                            let start = 1 + vlen;
                            if start + dlen <= pb.len() {
                                if app_w.write_all(&pb[start..start + dlen]).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                }
            }
            let _ = app_w.shutdown().await;
        });

        let cb = on_stream.clone();
        tokio::spawn(async move {
            cb(Box::new(app)).await;
        });
    }

    Ok(())
}

/// Inspect raw HTTP request line (path + Upgrade/Content-Type) from peeked bytes
/// for L7 path-based multiplexing on a shared TLS port.
pub struct HttpPeekInfo {
    pub method: String,
    pub path: String,
    pub host: String,
    pub is_websocket: bool,
    pub is_h2_preface: bool,
}

pub fn peek_http_info(buf: &[u8]) -> Option<HttpPeekInfo> {
    if buf.starts_with(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n") {
        return Some(HttpPeekInfo {
            method: "PRI".into(),
            path: "/".into(),
            host: String::new(),
            is_websocket: false,
            is_h2_preface: true,
        });
    }
    let text = std::str::from_utf8(buf).ok()?;
    let mut lines = text.lines();
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();
    if !matches!(
        method.as_str(),
        "GET" | "POST" | "HEAD" | "PUT" | "DELETE" | "OPTIONS" | "PATCH"
    ) {
        return None;
    }
    let mut host = String::new();
    let mut is_websocket = false;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("host") {
                host = v.trim().split(':').next().unwrap_or("").to_string();
            } else if k.eq_ignore_ascii_case("upgrade")
                && v.trim().eq_ignore_ascii_case("websocket")
            {
                is_websocket = true;
            }
        }
    }
    Some(HttpPeekInfo {
        method,
        path,
        host,
        is_websocket,
        is_h2_preface: false,
    })
}

/// Serve a clean realistic decoy HTTP 200 page for unmatched HTTP probes on a shared TLS port.
pub async fn serve_decoy_http(mut stream: BoxStream) {
    let body = "<!doctype html><html><head><meta charset=\"utf-8\"><title>Welcome</title></head><body><h1>Welcome to nginx!</h1><p>If you see this page, the web server is successfully installed and working.</p></body></html>";
    let resp = format!(
        "HTTP/1.1 200 OK\r\nServer: nginx/1.26.2\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.shutdown().await;
}

// Keep unused imports clean if needed
#[allow(dead_code)]
fn _assert_pin_traits<T: AsyncRead + AsyncWrite + Unpin>(_: Pin<&mut T>, _: &mut TaskContext<'_>, _: &mut ReadBuf<'_>) -> Poll<()> {
    let _ = anyhow!("ok");
    Poll::Ready(())
}
