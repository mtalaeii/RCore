//! Core internal configuration model + strict `sing-box` JSON I/O and share-link helpers.

pub mod share_link;
pub mod singbox;
pub mod subscription;
pub mod vmess_link;

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use anyhow::Result;
use serde::{Deserialize, Serialize};

pub use share_link::ProxyLink;
pub use singbox::{parse_json_config, to_singbox_json_pretty};
pub use subscription::{fetch_subscription, is_subscription_url, SubscriptionOptions};
use crate::geoshield::GeoShieldConfig;
use crate::log::LogConfig;
use crate::router::ruleset::RuleSetConfig;
use crate::transport::{SecurityConfig, TransportConfig};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DnsConfig {
    /// Domains that should be resolved via local/direct DNS instead of the proxy tunnel.
    #[serde(default)]
    pub local_domains: Vec<String>,
    /// Domain suffixes that should be resolved via local/direct DNS instead of the proxy tunnel.
    #[serde(default)]
    pub local_domain_suffixes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoreConfig {
    #[serde(default)]
    pub log: LogConfig,
    #[serde(default)]
    pub dns: DnsConfig,
    #[serde(default)]
    pub inbounds: Vec<InboundConfig>,
    pub outbounds: Vec<OutboundConfig>,
    #[serde(default)]
    pub route: RouteConfig,
    #[serde(default)]
    pub geoshield: GeoShieldConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthConfig {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum InboundConfig {
    Socks {
        #[serde(default = "default_socks_tag")]
        tag: String,
        listen: SocketAddr,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        auth: Option<AuthConfig>,
        #[serde(default)]
        set_system_proxy: bool,
    },
    Http {
        #[serde(default = "default_http_tag")]
        tag: String,
        listen: SocketAddr,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        auth: Option<AuthConfig>,
        #[serde(default)]
        set_system_proxy: bool,
    },
    Mixed {
        #[serde(default = "default_mixed_tag")]
        tag: String,
        listen: SocketAddr,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        auth: Option<AuthConfig>,
        #[serde(default)]
        set_system_proxy: bool,
    },
    Tun {
        #[serde(default = "default_tun_tag")]
        tag: String,
        #[serde(default = "default_tun_name")]
        interface_name: String,
        #[serde(default = "default_tun_addr")]
        address: Ipv4Addr,
        #[serde(default = "default_tun_prefix")]
        prefix: u8,
        #[serde(default = "default_tun_addr6")]
        address6: Ipv6Addr,
        #[serde(default = "default_tun_prefix6")]
        prefix6: u8,
        #[serde(default = "default_tun_mtu")]
        mtu: u16,
        #[serde(default = "default_true")]
        auto_route: bool,
        #[serde(default = "default_true")]
        hijack_dns: bool,
        #[serde(default = "default_dns_servers")]
        dns_servers: Vec<SocketAddr>,
    },
}

fn default_socks_tag() -> String { "socks-in".into() }
fn default_http_tag() -> String { "http-in".into() }
fn default_mixed_tag() -> String { "mixed-in".into() }
fn default_tun_tag() -> String { "tun-in".into() }
fn default_tun_name() -> String { "rcore0".into() }
fn default_tun_addr() -> Ipv4Addr { Ipv4Addr::new(172, 19, 0, 1) }
fn default_tun_prefix() -> u8 { 30 }
fn default_tun_addr6() -> Ipv6Addr { Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 1) }
fn default_tun_prefix6() -> u8 { 126 }
fn default_tun_mtu() -> u16 { 1500 }
fn default_dns_servers() -> Vec<SocketAddr> {
    vec![
        "1.1.1.1:53".parse().unwrap(),
        "8.8.8.8:53".parse().unwrap(),
    ]
}
fn default_true() -> bool { true }
fn default_final() -> String { "proxy".into() }
fn default_security() -> String { "aes-128-gcm".into() }
fn default_wg_mtu() -> u16 { 1408 }
fn default_wg_keepalive() -> u64 { 25 }
fn default_dnstt_cid_size() -> usize { 8 }
fn default_dns_backend() -> String { "socks".into() }
fn default_dnc_carrier() -> String { "txt".into() }
fn default_dnc_pps() -> f64 { 300.0 }

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum OutboundConfig {
    Vmess {
        tag: String,
        server: String,
        port: u16,
        uuid: String,
        #[serde(default)]
        alter_id: u32,
        #[serde(default = "default_security")]
        security: String,
        #[serde(default)]
        tls: SecurityConfig,
        #[serde(default)]
        transport: TransportConfig,
    },
    Vless {
        tag: String,
        server: String,
        port: u16,
        uuid: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        flow: String,
        #[serde(default)]
        tls: SecurityConfig,
        #[serde(default)]
        transport: TransportConfig,
    },
    Trojan {
        tag: String,
        server: String,
        port: u16,
        password: String,
        #[serde(default)]
        tls: SecurityConfig,
        #[serde(default)]
        transport: TransportConfig,
    },
    Shadowsocks {
        tag: String,
        server: String,
        port: u16,
        method: String,
        password: String,
    },
    WireGuard {
        tag: String,
        server: String,
        port: u16,
        private_key: String,
        peer_public_key: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pre_shared_key: Option<String>,
        #[serde(default)]
        reserved: [u8; 3],
        local_address: Vec<String>,
        #[serde(default = "default_wg_mtu")]
        mtu: u16,
        #[serde(default = "default_wg_keepalive")]
        keepalive: u64,
    },
    Hysteria2 {
        tag: String,
        server: String,
        port: u16,
        password: String,
        #[serde(default)]
        sni: String,
        #[serde(default)]
        alpn: Vec<String>,
        #[serde(default)]
        allow_insecure: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        obfs_salamander: Option<String>,
        #[serde(default)]
        up_mbps: u64,
        #[serde(default)]
        down_mbps: u64,
    },
    Dnstt {
        tag: String,
        domain: String,
        pubkey: String,
        #[serde(default)]
        resolvers: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        doh: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dot: Option<String>,
        #[serde(default = "default_dnstt_cid_size")]
        client_id_size: usize,
        #[serde(default)]
        noiz: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mtu: Option<usize>,
        #[serde(default = "default_dns_backend")]
        backend: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<String>,
    },
    Slipstream {
        tag: String,
        domain: String,
        #[serde(default)]
        resolvers: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        doh: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dot: Option<String>,
        #[serde(default)]
        sni: String,
        #[serde(default = "default_true")]
        allow_insecure: bool,
        #[serde(default = "default_dns_backend")]
        backend: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<String>,
    },
    Dnc {
        tag: String,
        domains: Vec<String>,
        pubkey: String,
        #[serde(default)]
        resolvers: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        direct: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tcp_resolver: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        psk: Option<String>,
        #[serde(default = "default_dnc_carrier")]
        carrier: String,
        #[serde(default)]
        stealth: bool,
        #[serde(default)]
        full_tag: bool,
        #[serde(default)]
        hunt: bool,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        scan: Vec<String>,
        #[serde(default = "default_dnc_pps")]
        pps: f64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cache: Option<String>,
    },
    Tor {
        tag: String,
        #[serde(default)]
        bridges: Vec<String>,
    },
    Direct {
        tag: String,
    },
    Block {
        tag: String,
    },
}

impl OutboundConfig {
    pub fn tag(&self) -> &str {
        match self {
            Self::Vmess { tag, .. }
            | Self::Vless { tag, .. }
            | Self::Trojan { tag, .. }
            | Self::Shadowsocks { tag, .. }
            | Self::WireGuard { tag, .. }
            | Self::Hysteria2 { tag, .. }
            | Self::Dnstt { tag, .. }
            | Self::Slipstream { tag, .. }
            | Self::Dnc { tag, .. }
            | Self::Tor { tag, .. }
            | Self::Direct { tag }
            | Self::Block { tag } => tag,
        }
    }

    pub fn is_direct(&self) -> bool {
        matches!(self, Self::Direct { .. })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteConfig {
    #[serde(default)]
    pub rules: Vec<RouteRule>,
    #[serde(default)]
    pub rule_sets: Vec<RuleSetConfig>,
    #[serde(default = "default_final", rename = "final")]
    pub final_outbound: String,
    #[serde(default = "default_true")]
    pub bypass_lan: bool,
}

impl Default for RouteConfig {
    fn default() -> Self {
        Self {
            rules: Vec::new(),
            rule_sets: Vec::new(),
            final_outbound: default_final(),
            bypass_lan: true,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RouteRule {
    #[serde(default)]
    pub domain: Vec<String>,
    #[serde(default)]
    pub domain_suffix: Vec<String>,
    #[serde(default)]
    pub domain_keyword: Vec<String>,
    #[serde(default)]
    pub ip_cidr: Vec<String>,
    #[serde(default)]
    pub ip_is_private: bool,
    #[serde(default)]
    pub port: Vec<u16>,
    #[serde(default)]
    pub rule_set: Vec<String>,
    pub outbound: String,
}

impl CoreConfig {
    /// Build a complete `CoreConfig` from any supported share link
    /// (`vmess://`, `vless://`, `trojan://`, `ss://`, `wg://`, `wireguard://`,
    /// `hy2://`, or `hysteria2://`) + CLI inbound choices.
    pub fn from_proxy_link(
        link: &ProxyLink,
        socks: Option<SocketAddr>,
        http: Option<SocketAddr>,
        mixed: Option<SocketAddr>,
        tun: bool,
        tun_name: String,
        auto_route: bool,
    ) -> Result<Self> {
        let mut inbounds = Vec::new();
        if let Some(listen) = socks {
            inbounds.push(InboundConfig::Socks {
                tag: default_socks_tag(),
                listen,
                auth: None,
                set_system_proxy: false,
            });
        }
        if let Some(listen) = http {
            inbounds.push(InboundConfig::Http {
                tag: default_http_tag(),
                listen,
                auth: None,
                set_system_proxy: false,
            });
        }
        if let Some(listen) = mixed {
            inbounds.push(InboundConfig::Mixed {
                tag: default_mixed_tag(),
                listen,
                auth: None,
                set_system_proxy: false,
            });
        }
        if tun {
            inbounds.push(InboundConfig::Tun {
                tag: default_tun_tag(),
                interface_name: tun_name,
                address: default_tun_addr(),
                prefix: default_tun_prefix(),
                address6: default_tun_addr6(),
                prefix6: default_tun_prefix6(),
                mtu: default_tun_mtu(),
                auto_route,
                hijack_dns: true,
                dns_servers: default_dns_servers(),
            });
        }
        Ok(Self {
            log: LogConfig::default(),
            dns: DnsConfig::default(),
            inbounds,
            outbounds: vec![
                link.to_outbound_config("proxy")?,
                OutboundConfig::Direct { tag: "direct".into() },
                OutboundConfig::Block { tag: "block".into() },
            ],
            route: RouteConfig::default(),
            geoshield: GeoShieldConfig::default(),
        })
    }
}
