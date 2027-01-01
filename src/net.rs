//! Shared networking helpers for diagnostics/probes: DNS, TLS, URL targets,
//! and opening a target through any configured `Outbound` (VMess, VLESS, etc.).

use std::{net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{anyhow, Context, Result};

use crate::common::{BoxStream, TargetAddr};
use crate::config::ProxyLink;
use crate::outbound::{self, Outbound};
use crate::transport::tls::wrap_tls as transport_wrap_tls;

pub async fn resolve(host: &str, port: u16) -> Result<SocketAddr> {
    tokio::net::lookup_host((host, port))
        .await
        .with_context(|| format!("DNS lookup for {host}"))?
        .next()
        .ok_or_else(|| anyhow!("no address for {host}"))
}

pub async fn wrap_tls(stream: BoxStream, host: &str) -> Result<BoxStream> {
    transport_wrap_tls(stream, host, &[], false).await
}

#[derive(Debug, Clone)]
pub struct Target {
    pub host: String,
    pub port: u16,
    pub tls: bool,
    pub path: String,
}

impl Target {
    pub fn parse(url: &str, schemes: &[(&str, bool)]) -> Result<Self> {
        let u = url::Url::parse(url).with_context(|| format!("invalid url '{url}'"))?;
        let tls = schemes
            .iter()
            .find(|(s, _)| *s == u.scheme())
            .map(|(_, t)| *t)
            .ok_or_else(|| anyhow!("unsupported scheme '{}' in {url}", u.scheme()))?;
        let host = u
            .host_str()
            .ok_or_else(|| anyhow!("url has no host"))?
            .trim_matches(|c| c == '[' || c == ']')
            .to_string();
        let port = u
            .port_or_known_default()
            .ok_or_else(|| anyhow!("url has no port"))?;
        let mut path = u.path().to_string();
        if let Some(q) = u.query() {
            path.push('?');
            path.push_str(q);
        }
        Ok(Self { host, port, tls, path })
    }
}

pub struct Ctx {
    pub link: ProxyLink,
    pub server: SocketAddr,
    pub outbound: Arc<dyn Outbound>,
    pub timeout: Duration,
    pub interval: Duration,
}

impl Ctx {
    pub async fn new(link: ProxyLink, timeout: Duration, interval: Duration) -> Result<Self> {
        let ob_cfg = link.to_outbound_config("probe")?;
        let mut bypass = Vec::new();
        let outbound = outbound::build_one(&ob_cfg, None, &mut bypass).await?;
        let server = match resolve(link.address(), link.port()).await {
            Ok(sa) => sa,
            Err(e) => {
                // DNS-tunnel NS domains (dnstt / slipstream) often have no A/AAAA record;
                // fall back to the resolved recursive DNS resolver IP in `bypass`.
                if let Some(&ip) = bypass.first() {
                    SocketAddr::new(ip, link.port())
                } else {
                    return Err(e);
                }
            }
        };
        Ok(Self {
            link,
            server,
            outbound,
            timeout,
            interval,
        })
    }

    pub async fn open(&self, target: &Target) -> Result<BoxStream> {
        let addr = TargetAddr::from_host_port(&target.host, target.port);
        let mut s = self.outbound.connect_tcp(&addr).await?;
        if target.tls {
            s = wrap_tls(s, &target.host).await?;
        }
        Ok(s)
    }
}
