//! Real delay: full HTTP(S) request through the proxy, like v2rayN's
//! "real delay" test. Each round opens a fresh tunnel, so the time includes
//! TCP connect + VMess handshake + (TLS) + request/response.

use std::time::Instant;

use anyhow::{anyhow, bail, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{sleep, timeout};

use super::Stats;
use crate::net::{Ctx, Target};

pub const DEFAULT_URL: &str = "https://www.gstatic.com/generate_204";

async fn once(ctx: &Ctx, target: &Target) -> Result<u16> {
    let mut s = ctx.open(target).await?;
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: rcore/0.3\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        target.path, target.host
    );
    s.write_all(req.as_bytes()).await?;
    s.flush().await?;
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 2048];
    while !buf.windows(2).any(|w| w == b"\r\n") {
        let n = s.read(&mut tmp).await?;
        if n == 0 {
            bail!("connection closed before HTTP response");
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > 32 * 1024 {
            bail!("response line too long");
        }
    }
    let line = String::from_utf8_lossy(&buf);
    line.lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| anyhow!("bad HTTP response: {:?}", line.lines().next()))
}

pub async fn run(ctx: &Ctx, url: &str, count: usize) -> Result<Stats> {
    let target = Target::parse(url, &[("http", false), ("https", true)])?;
    println!("== Real delay via proxy -> {url} x{count} ==");
    let mut st = Stats::default();
    for i in 1..=count {
        let t = Instant::now();
        match timeout(ctx.timeout, once(ctx, &target)).await {
            Ok(Ok(code)) => {
                let ms = t.elapsed().as_secs_f64() * 1000.0;
                println!("  #{i:<3} {ms:>8.1} ms  (HTTP {code})");
                st.ok(ms);
            }
            Ok(Err(e)) => {
                println!("  #{i:<3} failed: {e:#}");
                st.fail();
            }
            Err(_) => {
                println!("  #{i:<3} timeout");
                st.fail();
            }
        }
        if i < count {
            sleep(ctx.interval).await;
        }
    }
    println!("  => {}", st.summary());
    Ok(st)
}
