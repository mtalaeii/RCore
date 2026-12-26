//! WebSocket test: open ws/wss through the proxy to an echo server, then
//! measure per-message round-trip time and lost (unanswered) messages.

use std::time::{Instant, SystemTime, UNIX_EPOCH};

use anyhow::Result;
use futures_util::{SinkExt, StreamExt};
use tokio::time::{sleep, timeout};
use tokio_tungstenite::{client_async, tungstenite::Message};

use super::Stats;
use crate::net::{Ctx, Target};

pub const DEFAULT_URL: &str = "wss://echo.websocket.org/";

pub struct WsReport {
    pub handshake_ms: Option<f64>,
    pub messages: Stats,
}

pub async fn run(ctx: &Ctx, url: &str, count: usize) -> Result<WsReport> {
    let target = Target::parse(url, &[("ws", false), ("wss", true)])?;
    println!("== WebSocket via proxy -> {url} x{count} msgs ==");

    let t0 = Instant::now();
    let connect = async {
        let s = ctx.open(&target).await?;
        Ok::<_, anyhow::Error>(client_async(url, s).await?)
    };
    let (mut ws, resp) = match timeout(ctx.timeout, connect).await {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => {
            println!("  handshake failed: {e:#}");
            return Ok(WsReport { handshake_ms: None, messages: Stats { sent: count, rtts: vec![] } });
        }
        Err(_) => {
            println!("  handshake timeout");
            return Ok(WsReport { handshake_ms: None, messages: Stats { sent: count, rtts: vec![] } });
        }
    };
    let hs = t0.elapsed().as_secs_f64() * 1000.0;
    println!("  handshake OK (HTTP {}) in {hs:.1} ms", resp.status().as_u16());

    let mut st = Stats::default();
    for i in 1..=count {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let payload = format!("vprobe-{i}-{nonce}");
        let t = Instant::now();
        let echo = async {
            ws.send(Message::Text(payload.clone().into())).await?;
            while let Some(msg) = ws.next().await {
                match msg? {
                    Message::Text(txt) if txt.as_str() == payload => return Ok(true),
                    Message::Close(_) => return Ok(false),
                    _ => continue, // banners, pings, stale echoes
                }
            }
            Ok::<bool, anyhow::Error>(false)
        };
        match timeout(ctx.timeout, echo).await {
            Ok(Ok(true)) => {
                let ms = t.elapsed().as_secs_f64() * 1000.0;
                println!("  msg #{i:<3} {ms:>8.1} ms");
                st.ok(ms);
            }
            Ok(Ok(false)) => {
                println!("  msg #{i:<3} connection closed");
                st.fail();
                st.sent += count - i; // remaining are lost too
                break;
            }
            Ok(Err(e)) => {
                println!("  msg #{i:<3} error: {e:#}");
                st.fail();
                st.sent += count - i;
                break;
            }
            Err(_) => {
                println!("  msg #{i:<3} timeout");
                st.fail();
            }
        }
        if i < count {
            sleep(ctx.interval).await;
        }
    }
    let _ = ws.close(None).await;
    println!("  => {}", st.summary());
    Ok(WsReport { handshake_ms: Some(hs), messages: st })
}
