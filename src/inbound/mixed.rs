//! Mixed inbound: listens on a single TCP port and automatically handles both
//! SOCKS5 (first byte 0x05) and HTTP/HTTPS proxy traffic (like sing-box mixed).

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Result;
use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::config::AuthConfig;
use crate::inbound::{http, socks5};
use crate::log::format_error_chain;
use crate::router::Router;
use crate::{log_error, log_info};

pub async fn serve(
    listen: SocketAddr,
    router: Arc<Router>,
    auth: Option<AuthConfig>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let listener = TcpListener::bind(listen).await?;
    log_info!("mixed", "listening on {listen} (SOCKS5 + HTTP)");
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            res = listener.accept() => {
                let (stream, peer) = res?;
                let _ = stream.set_nodelay(true);
                let r = router.clone();
                let a = auth.clone();
                tokio::spawn(async move {
                    let mut first = [0u8; 1];
                    match stream.peek(&mut first).await {
                        Ok(1) if first[0] == 0x05 => {
                            if let Err(e) = socks5::handle_client(stream, peer, r, a).await {
                                log_error!("mixed/socks5", "{peer}: {}", format_error_chain(&e));
                            }
                        }
                        Ok(1) => {
                            if let Err(e) = http::handle_client(stream, peer, r, a).await {
                                log_error!("mixed/http", "{peer}: {}", format_error_chain(&e));
                            }
                        }
                        _ => {}
                    }
                });
            }
        }
    }
    Ok(())
}
