//! TCP ping: time of the TCP handshake to the proxy server (no proxy protocol).

use std::time::Instant;

use tokio::net::TcpStream;
use tokio::time::{sleep, timeout};

use super::Stats;
use crate::net::Ctx;

pub async fn run(ctx: &Ctx, count: usize) -> Stats {
    println!("== TCP ping {} ({}) x{count} ==", ctx.server, ctx.link.address());
    let mut st = Stats::default();
    for i in 1..=count {
        let t = Instant::now();
        match timeout(ctx.timeout, TcpStream::connect(ctx.server)).await {
            Ok(Ok(_s)) => {
                let ms = t.elapsed().as_secs_f64() * 1000.0;
                println!("  #{i:<3} {ms:>8.1} ms");
                st.ok(ms);
            }
            Ok(Err(e)) => {
                println!("  #{i:<3} failed: {e}");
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
    st
}
