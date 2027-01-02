//! Outbound trait and factory for building outbounds from `CoreConfig`.

pub mod block;
pub mod direct;
pub mod dnstunnel;
pub mod hysteria2;
pub mod shadowsocks;
pub mod tor;
pub mod trojan;
pub mod vless;
pub mod vmess;
pub mod wireguard;

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use uuid::Uuid;

use crate::common::{BoxPacketConn, BoxStream, TargetAddr};
use crate::config::OutboundConfig;

#[async_trait]
pub trait Outbound: Send + Sync {
    #[allow(dead_code)]
    fn tag(&self) -> &str;
    async fn connect_tcp(&self, target: &TargetAddr) -> Result<BoxStream>;
    async fn connect_udp(&self, target: &TargetAddr) -> Result<BoxPacketConn>;
}

async fn resolve_server(server: &str, port: u16, bypass_ips: &mut Vec<IpAddr>) -> Result<std::net::SocketAddr> {
    let addrs: Vec<_> = tokio::net::lookup_host((server, port))
        .await
        .with_context(|| format!("resolving proxy server {server}:{port}"))?
        .collect();
    let addr = *addrs
        .first()
        .ok_or_else(|| anyhow::anyhow!("no DNS result for {server}"))?;
    for a in &addrs {
        if !bypass_ips.contains(&a.ip()) {
            bypass_ips.push(a.ip());
        }
    }
    Ok(addr)
}

/// Build a single `Outbound` from an `OutboundConfig`.
pub async fn build_one(
    cfg: &OutboundConfig,
    bind_iface: Option<String>,
    bypass_ips: &mut Vec<IpAddr>,
) -> Result<Arc<dyn Outbound>> {
    match cfg {
        OutboundConfig::Direct { tag } => {
            Ok(Arc::new(direct::DirectOutbound::new(tag.clone(), bind_iface)))
        }
        OutboundConfig::Block { tag } => Ok(Arc::new(block::BlockOutbound::new(tag.clone()))),
        OutboundConfig::Vmess {
            tag,
            server,
            port,
            uuid,
            alter_id,
            security,
            tls,
            transport,
        } => {
            if *alter_id != 0 {
                bail!("vmess outbound '{tag}': alter_id={alter_id} not supported (only AEAD alter_id=0)");
            }
            let uuid = Uuid::parse_str(uuid)
                .with_context(|| format!("vmess outbound '{tag}': invalid uuid"))?;
            let sec = vmess::Security::parse(security)?;
            let addr = resolve_server(server, *port, bypass_ips).await?;
            Ok(Arc::new(vmess::VmessOutbound::new(
                tag.clone(),
                addr,
                server.clone(),
                uuid,
                sec,
                tls.clone(),
                transport.clone(),
                bind_iface,
            )))
        }
        OutboundConfig::Vless {
            tag,
            server,
            port,
            uuid,
            flow,
            tls,
            transport,
        } => {
            let uuid = Uuid::parse_str(uuid)
                .with_context(|| format!("vless outbound '{tag}': invalid uuid"))?;
            let addr = resolve_server(server, *port, bypass_ips).await?;
            Ok(Arc::new(vless::VlessOutbound::new(
                tag.clone(),
                addr,
                server.clone(),
                uuid,
                flow.clone(),
                tls.clone(),
                transport.clone(),
                bind_iface,
            )))
        }
        OutboundConfig::Trojan {
            tag,
            server,
            port,
            password,
            tls,
            transport,
        } => {
            let addr = resolve_server(server, *port, bypass_ips).await?;
            Ok(Arc::new(trojan::TrojanOutbound::new(
                tag.clone(),
                addr,
                server.clone(),
                password,
                tls.clone(),
                transport.clone(),
                bind_iface,
            )))
        }
        OutboundConfig::Shadowsocks {
            tag,
            server,
            port,
            method,
            password,
        } => {
            let addr = resolve_server(server, *port, bypass_ips).await?;
            let ob = shadowsocks::ShadowsocksOutbound::new(
                tag.clone(),
                addr,
                method,
                password,
                bind_iface,
            )
            .with_context(|| format!("shadowsocks outbound '{tag}'"))?;
            Ok(Arc::new(ob))
        }
        OutboundConfig::WireGuard {
            tag,
            server,
            port,
            private_key,
            peer_public_key,
            pre_shared_key,
            reserved,
            local_address,
            mtu,
            keepalive,
        } => {
            let addr = resolve_server(server, *port, bypass_ips).await?;
            let ob = wireguard::WireGuardOutbound::new(
                tag.clone(),
                addr,
                private_key,
                peer_public_key,
                pre_shared_key.as_deref(),
                *reserved,
                local_address,
                *mtu,
                *keepalive,
                bind_iface,
            )
            .with_context(|| format!("wireguard outbound '{tag}'"))?;
            Ok(Arc::new(ob))
        }
        OutboundConfig::Hysteria2 {
            tag,
            server,
            port,
            password,
            sni,
            alpn,
            allow_insecure,
            obfs_salamander,
            down_mbps,
            ..
        } => {
            let addr = resolve_server(server, *port, bypass_ips).await?;
            Ok(Arc::new(hysteria2::Hysteria2Outbound::new(
                tag.clone(),
                addr,
                server.clone(),
                password.clone(),
                sni.clone(),
                alpn.clone(),
                *allow_insecure,
                obfs_salamander.clone(),
                *down_mbps,
                bind_iface,
            )))
        }
        OutboundConfig::Dnstt {
            tag,
            domain,
            pubkey,
            resolvers,
            doh,
            dot,
            client_id_size,
            noiz,
            mtu,
            backend,
            username,
            password,
        } => {
            let transport = dnstunnel::resolve_dns_transport(
                resolvers,
                doh.as_deref(),
                dot.as_deref(),
                bypass_ips,
            )
            .await
            .with_context(|| format!("dnstt outbound '{tag}'"))?;
            let ob = dnstunnel::DnsttOutbound::new(
                tag.clone(),
                domain.clone(),
                pubkey,
                transport,
                *client_id_size,
                *noiz,
                *mtu,
                backend.clone(),
                username.clone(),
                password.clone(),
                bind_iface,
            )?;
            Ok(Arc::new(ob))
        }
        OutboundConfig::Slipstream {
            tag,
            domain,
            resolvers,
            doh,
            dot,
            sni,
            allow_insecure,
            backend,
            username,
            password,
        } => {
            let transport = dnstunnel::resolve_dns_transport(
                resolvers,
                doh.as_deref(),
                dot.as_deref(),
                bypass_ips,
            )
            .await
            .with_context(|| format!("slipstream outbound '{tag}'"))?;
            let ob = dnstunnel::SlipstreamOutbound::new(
                tag.clone(),
                domain.clone(),
                transport,
                sni.clone(),
                *allow_insecure,
                backend.clone(),
                username.clone(),
                password.clone(),
                bind_iface,
            )?;
            Ok(Arc::new(ob))
        }
        OutboundConfig::Dnc {
            tag,
            domains,
            pubkey,
            resolvers,
            direct,
            tcp_resolver,
            psk,
            carrier,
            stealth,
            full_tag,
            hunt,
            scan,
            pps,
            cache,
        } => {
            let ob = dnstunnel::DncOutbound::new(
                tag.clone(),
                domains.clone(),
                pubkey,
                resolvers,
                direct.as_deref(),
                tcp_resolver.as_deref(),
                psk.as_deref(),
                carrier,
                *stealth,
                *full_tag,
                *hunt,
                scan.clone(),
                *pps,
                cache.clone(),
                false,
                bind_iface,
                bypass_ips,
            )
            .await
            .with_context(|| format!("dnc outbound '{tag}'"))?;
            if *hunt || !scan.is_empty() {
                ob.start_background().await;
            }
            Ok(Arc::new(ob))
        }
        OutboundConfig::Tor { tag, bridges } => {
            let ob = tor::TorOutbound::new(tag.clone(), bridges, bind_iface, bypass_ips)
                .await
                .with_context(|| format!("tor outbound '{tag}'"))?;
            Ok(Arc::new(ob))
        }
    }
}

/// Build all configured outbounds and return the resolved proxy server IPs
/// (so the router and TUN auto-route can bypass them and avoid routing loops).
pub async fn build_all(
    configs: &[OutboundConfig],
    bind_iface: Option<String>,
) -> Result<(HashMap<String, Arc<dyn Outbound>>, Vec<IpAddr>)> {
    let mut map: HashMap<String, Arc<dyn Outbound>> = HashMap::new();
    let mut bypass_ips = Vec::new();
    for cfg in configs {
        let ob = build_one(cfg, bind_iface.clone(), &mut bypass_ips).await?;
        map.insert(cfg.tag().to_string(), ob);
    }
    Ok((map, bypass_ips))
}
