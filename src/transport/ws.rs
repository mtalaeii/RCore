//! Pure-Rust WebSocket (`type=ws`) transport over any `BoxStream`.

use anyhow::{Context, Result};
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::Message;

use crate::common::{BoxStream, ManagedStream};

pub async fn connect_ws(stream: BoxStream, host: &str, path: &str) -> Result<BoxStream> {
    let path = if path.is_empty() {
        "/".to_string()
    } else if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    let uri = format!("ws://{host}{path}");
    let mut req = uri.into_client_request().context("building WS request")?;
    req.headers_mut()
        .insert("Host", HeaderValue::from_str(host).context("invalid WS Host header")?);
    req.headers_mut()
        .insert("User-Agent", HeaderValue::from_static("rcore/0.3"));

    let (ws, _resp) = tokio_tungstenite::client_async(req, stream)
        .await
        .context("WebSocket transport handshake failed")?;

    let (mut ws_sink, mut ws_stream) = ws.split();
    let (app, inner) = tokio::io::duplex(32 * 1024);
    let (mut app_r, mut app_w) = tokio::io::split(inner);

    // app -> ws
    let up_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 16384];
        loop {
            match app_r.read(&mut buf).await {
                Ok(0) | Err(_) => {
                    let _ = ws_sink.close().await;
                    break;
                }
                Ok(n) => {
                    if ws_sink.send(Message::Binary(buf[..n].to_vec())).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    // ws -> app
    let dn_task = tokio::spawn(async move {
        while let Some(item) = ws_stream.next().await {
            match item {
                Ok(Message::Binary(data)) => {
                    if app_w.write_all(&data).await.is_err() {
                        break;
                    }
                }
                Ok(Message::Text(txt)) => {
                    if app_w.write_all(txt.as_bytes()).await.is_err() {
                        break;
                    }
                }
                Ok(Message::Close(_)) | Err(_) => break,
                Ok(_) => {}
            }
        }
        let _ = app_w.shutdown().await;
    });

    Ok(Box::new(ManagedStream::new(app, vec![up_task, dn_task])))
}
