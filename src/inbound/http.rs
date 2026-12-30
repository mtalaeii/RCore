//! Pure-Rust HTTP / HTTPS proxy inbound:
//! supports `CONNECT host:port` tunneling and plain HTTP request forwarding,
//! plus optional `Proxy-Authorization: Basic` auth.

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{anyhow, bail, Result};
use base64::Engine;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::common::TargetAddr;
use crate::config::AuthConfig;
use crate::log::format_error_chain;
use crate::router::Router;
use crate::{log_error, log_info};

const MAX_HEADER_BYTES: usize = 32 * 1024;

pub async fn serve(
    listen: SocketAddr,
    router: Arc<Router>,
    auth: Option<AuthConfig>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let listener = TcpListener::bind(listen).await?;
    log_info!("http", "listening on {listen}");
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            res = listener.accept() => {
                let (stream, peer) = res?;
                let _ = stream.set_nodelay(true);
                let r = router.clone();
                let a = auth.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_client(stream, peer, r, a).await {
                        log_error!("http", "{peer}: {}", format_error_chain(&e));
                    }
                });
            }
        }
    }
    Ok(())
}

fn check_auth(headers: &str, auth: &AuthConfig) -> bool {
    let expected = base64::engine::general_purpose::STANDARD
        .encode(format!("{}:{}", auth.username, auth.password));
    headers.lines().any(|line| {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("proxy-authorization") {
                if let Some(token) = v.trim().strip_prefix("Basic ") {
                    return token.trim() == expected;
                }
            }
        }
        false
    })
}

fn parse_host_port(authority: &str, default_port: u16) -> Result<TargetAddr> {
    let authority = authority.trim();
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| anyhow!("invalid IPv6 host '{authority}'"))?;
        let port = match tail.strip_prefix(':') {
            Some(p) => p.parse()?,
            None => default_port,
        };
        return Ok(TargetAddr::from_host_port(host, port));
    }
    match authority.rsplit_once(':') {
        Some((h, p)) => Ok(TargetAddr::from_host_port(h, p.parse()?)),
        None => Ok(TargetAddr::from_host_port(authority, default_port)),
    }
}

pub async fn handle_client(
    mut stream: TcpStream,
    peer: SocketAddr,
    router: Arc<Router>,
    auth: Option<AuthConfig>,
) -> Result<()> {
    // Read HTTP request headers until `\r\n\r\n`.
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > MAX_HEADER_BYTES {
            let _ = stream
                .write_all(b"HTTP/1.1 431 Request Header Fields Too Large\r\n\r\n")
                .await;
            bail!("HTTP headers too large");
        }
    };

    let header_str = std::str::from_utf8(&buf[..header_end])?;
    let leftover = &buf[header_end..];

    if let Some(cfg) = &auth {
        if !check_auth(header_str, cfg) {
            stream
                .write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"rcore\"\r\nConnection: close\r\n\r\n",
                )
                .await?;
            bail!("HTTP proxy auth failed");
        }
    }

    let mut lines = header_str.split("\r\n");
    let req_line = lines.next().ok_or_else(|| anyhow!("empty HTTP request"))?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next().ok_or_else(|| anyhow!("missing method"))?;
    let uri = parts.next().ok_or_else(|| anyhow!("missing uri"))?;
    let version = parts.next().unwrap_or("HTTP/1.1");

    if method.eq_ignore_ascii_case("CONNECT") {
        let target = parse_host_port(uri, 443)?;
        let (tag, ob) = router.select(&target);
        log_info!("http", "{peer} -> {target} [{tag}]");
        let mut upstream = match ob.connect_tcp(&target).await {
            Ok(s) => s,
            Err(e) => {
                let _ = stream
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                    .await;
                return Err(e.context(format!("HTTP CONNECT {target} via [{tag}]")));
            }
        };
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        if !leftover.is_empty() {
            upstream.write_all(leftover).await?;
        }
        let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
        return Ok(());
    }

    // Plain HTTP forwarding: rewrite absolute URI to origin-form path.
    let (target, origin_path) = if uri.starts_with("http://") || uri.starts_with("https://") {
        let u = url::Url::parse(uri)?;
        let host = u.host_str().ok_or_else(|| anyhow!("no host in {uri}"))?;
        let port = u.port_or_known_default().unwrap_or(80);
        let mut p = u.path().to_string();
        if let Some(q) = u.query() {
            p.push('?');
            p.push_str(q);
        }
        (TargetAddr::from_host_port(host, port), p)
    } else {
        let host_hdr = lines
            .clone()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim().eq_ignore_ascii_case("host").then(|| v.trim())
            })
            .ok_or_else(|| anyhow!("plain HTTP request missing Host header"))?;
        (parse_host_port(host_hdr, 80)?, uri.to_string())
    };

    let (tag, ob) = router.select(&target);
    log_info!("http", "{peer} -> {target} [{tag}]");
    let mut upstream = match ob.connect_tcp(&target).await {
        Ok(s) => s,
        Err(e) => {
            let _ = stream
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n")
                .await;
            return Err(e.context(format!("HTTP {method} {target} via [{tag}]")));
        }
    };

    let mut out_req = format!("{method} {origin_path} {version}\r\n");
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, _)) = line.split_once(':') {
            let k_low = k.trim().to_ascii_lowercase();
            if k_low == "proxy-connection"
                || k_low == "proxy-authorization"
                || k_low == "connection"
            {
                continue;
            }
        }
        out_req.push_str(line);
        out_req.push_str("\r\n");
    }
    out_req.push_str("Connection: close\r\n\r\n");

    upstream.write_all(out_req.as_bytes()).await?;
    if !leftover.is_empty() {
        upstream.write_all(leftover).await?;
    }
    let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
    Ok(())
}
