//! Unified share-link parser for both `vmess://` (v2rayN JSON) and
//! `vless://` (Xray / sing-box URI standard).

use std::collections::HashMap;

use anyhow::{anyhow, bail, Context, Result};
use url::Url;
use uuid::Uuid;

use crate::config::vmess_link::VmessConfig;
use crate::config::OutboundConfig;
use crate::transport::{SecurityConfig, TransportConfig};

#[derive(Debug, Clone)]
pub struct VlessConfig {
    pub name: String,
    pub address: String,
    pub port: u16,
    pub uuid: Uuid,
    #[allow(dead_code)]
    pub encryption: String,
    pub flow: String,
    pub network: String,
    pub host: String,
    pub path: String,
    pub service_name: String,
    pub security: String,
    pub sni: String,
    pub alpn: Vec<String>,
    pub fingerprint: String,
    pub public_key: String,
    pub short_id: String,
    pub allow_insecure: bool,
}

fn percent_decode_str(s: &str) -> String {
    url::form_urlencoded::parse(format!("x={s}").as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_else(|| s.to_string())
}

impl VlessConfig {
    pub fn parse(link: &str) -> Result<Self> {
        let link = link.trim();
        if !link.starts_with("vless://") {
            bail!("VLESS link must start with vless://");
        }
        let u = Url::parse(link).context("invalid vless:// URI")?;
        let uuid_str = u.username();
        if uuid_str.is_empty() {
            bail!("vless:// link missing UUID");
        }
        let uuid = Uuid::parse_str(uuid_str).context("invalid UUID in vless:// link")?;
        let address = u
            .host_str()
            .ok_or_else(|| anyhow!("vless:// link missing host"))?
            .trim_matches(|c| c == '[' || c == ']')
            .to_string();
        let port = u.port().unwrap_or(443);
        let name = u.fragment().map(percent_decode_str).unwrap_or_default();

        let params: HashMap<String, String> = u
            .query_pairs()
            .map(|(k, v)| (k.to_ascii_lowercase(), v.into_owned()))
            .collect();
        let get = |k: &str| params.get(k).cloned().unwrap_or_default();

        let network = {
            let t = get("type").to_ascii_lowercase();
            if t.is_empty() { "tcp".into() } else { t }
        };
        let security = {
            let s = get("security").to_ascii_lowercase();
            if s.is_empty() { "none".into() } else { s }
        };
        let encryption = {
            let e = get("encryption").to_ascii_lowercase();
            if e.is_empty() { "none".into() } else { e }
        };
        let alpn = get("alpn")
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        let allow_insecure = matches!(
            get("allowinsecure").as_str(),
            "1" | "true" | "yes"
        ) || matches!(get("insecure").as_str(), "1" | "true" | "yes");

        let service_name = {
            let sn = get("servicename");
            if sn.is_empty() { get("path") } else { sn }
        };

        Ok(Self {
            name,
            address,
            port,
            uuid,
            encryption,
            flow: get("flow"),
            network,
            host: get("host"),
            path: get("path"),
            service_name,
            security,
            sni: get("sni"),
            alpn,
            fingerprint: get("fp"),
            public_key: get("pbk"),
            short_id: get("sid"),
            allow_insecure,
        })
    }

    pub fn to_security_config(&self) -> Result<SecurityConfig> {
        match self.security.as_str() {
            "" | "none" => Ok(SecurityConfig::None),
            "tls" => Ok(SecurityConfig::Tls {
                sni: self.sni.clone(),
                alpn: self.alpn.clone(),
                allow_insecure: self.allow_insecure,
            }),
            "reality" => {
                if self.public_key.is_empty() {
                    bail!("VLESS REALITY link missing `pbk` (public key)");
                }
                Ok(SecurityConfig::Reality {
                    sni: self.sni.clone(),
                    public_key: self.public_key.clone(),
                    short_id: self.short_id.clone(),
                    alpn: self.alpn.clone(),
                    fingerprint: self.fingerprint.clone(),
                })
            }
            other => bail!("unsupported VLESS security '{other}'"),
        }
    }

    pub fn to_transport_config(&self) -> Result<TransportConfig> {
        match self.network.as_str() {
            "" | "tcp" | "raw" => Ok(TransportConfig::Tcp),
            "ws" | "websocket" => Ok(TransportConfig::Ws {
                host: self.host.clone(),
                path: self.path.clone(),
            }),
            "httpupgrade" => Ok(TransportConfig::HttpUpgrade {
                host: self.host.clone(),
                path: self.path.clone(),
            }),
            "grpc" => Ok(TransportConfig::Grpc {
                service_name: self.service_name.clone(),
            }),
            other => bail!("unsupported VLESS transport '{other}'"),
        }
    }

    pub fn print_info(&self) {
        let dash = |s: &str| if s.is_empty() { "-".to_string() } else { s.to_string() };
        println!("== Config ==");
        println!("  Name       : {}", dash(&self.name));
        println!("  Protocol   : vless");
        println!("  Address    : {}", self.address);
        println!("  Port       : {}", self.port);
        println!("  UUID       : {}", self.uuid);
        println!("  Flow       : {}", dash(&self.flow));
        println!("  Network    : {}", self.network);
        println!("  Host/Path  : {} {}", dash(&self.host), dash(&self.path));
        if !self.service_name.is_empty() && self.network == "grpc" {
            println!("  gRPC Svc   : {}", self.service_name);
        }
        println!("  Security   : {}", self.security);
        println!(
            "  SNI/ALPN/FP: {} / {} / {}",
            dash(&self.sni),
            if self.alpn.is_empty() { "-".into() } else { self.alpn.join(",") },
            dash(&self.fingerprint)
        );
        if self.security == "reality" {
            println!("  REALITY pbk: {}", dash(&self.public_key));
            println!("  REALITY sid: {}", dash(&self.short_id));
        }
    }
}

#[derive(Debug, Clone)]
pub enum ProxyLink {
    Vmess(VmessConfig),
    Vless(VlessConfig),
}

impl ProxyLink {
    pub fn parse(link: &str) -> Result<Self> {
        let trimmed = link.trim();
        if trimmed.starts_with("vmess://") {
            Ok(Self::Vmess(VmessConfig::parse(trimmed)?))
        } else if trimmed.starts_with("vless://") {
            Ok(Self::Vless(VlessConfig::parse(trimmed)?))
        } else {
            bail!("unsupported share link (expected vmess:// or vless://)")
        }
    }

    pub fn is_share_link(s: &str) -> bool {
        let t = s.trim();
        t.starts_with("vmess://") || t.starts_with("vless://")
    }

    pub fn name(&self) -> &str {
        match self {
            Self::Vmess(c) => &c.name,
            Self::Vless(c) => &c.name,
        }
    }

    pub fn address(&self) -> &str {
        match self {
            Self::Vmess(c) => &c.address,
            Self::Vless(c) => &c.address,
        }
    }

    pub fn port(&self) -> u16 {
        match self {
            Self::Vmess(c) => c.port,
            Self::Vless(c) => c.port,
        }
    }

    pub fn print_info(&self) {
        match self {
            Self::Vmess(c) => c.print_info(),
            Self::Vless(c) => c.print_info(),
        }
    }

    pub fn to_outbound_config(&self, tag: &str) -> Result<OutboundConfig> {
        match self {
            Self::Vmess(c) => {
                if c.alter_id != 0 {
                    bail!("vmess alterId={} not supported (only AEAD alterId=0)", c.alter_id);
                }
                let tls = match c.tls.as_str() {
                    "" | "none" => SecurityConfig::None,
                    "tls" => SecurityConfig::Tls {
                        sni: if !c.sni.is_empty() { c.sni.clone() } else { c.host.clone() },
                        alpn: c
                            .alpn
                            .split(',')
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(String::from)
                            .collect(),
                        allow_insecure: false,
                    },
                    other => bail!("unsupported vmess tls '{other}'"),
                };
                let transport = match c.network.as_str() {
                    "" | "tcp" => TransportConfig::Tcp,
                    "ws" | "websocket" => TransportConfig::Ws {
                        host: c.host.clone(),
                        path: c.path.clone(),
                    },
                    "httpupgrade" => TransportConfig::HttpUpgrade {
                        host: c.host.clone(),
                        path: c.path.clone(),
                    },
                    "grpc" => TransportConfig::Grpc {
                        service_name: c.path.clone(),
                    },
                    other => bail!("unsupported vmess transport '{other}'"),
                };
                Ok(OutboundConfig::Vmess {
                    tag: tag.into(),
                    server: c.address.clone(),
                    port: c.port,
                    uuid: c.uuid.to_string(),
                    alter_id: c.alter_id,
                    security: c.security.clone(),
                    tls,
                    transport,
                })
            }
            Self::Vless(c) => Ok(OutboundConfig::Vless {
                tag: tag.into(),
                server: c.address.clone(),
                port: c.port,
                uuid: c.uuid.to_string(),
                flow: c.flow.clone(),
                tls: c.to_security_config()?,
                transport: c.to_transport_config()?,
            }),
        }
    }

    pub fn from_outbound_config(ob: &OutboundConfig) -> Result<Option<Self>> {
        match ob {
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
                let (net, host, path) = match transport {
                    TransportConfig::Tcp => ("tcp".into(), String::new(), String::new()),
                    TransportConfig::Ws { host, path } => ("ws".into(), host.clone(), path.clone()),
                    TransportConfig::HttpUpgrade { host, path } => {
                        ("httpupgrade".into(), host.clone(), path.clone())
                    }
                    TransportConfig::Grpc { service_name } => {
                        ("grpc".into(), String::new(), service_name.clone())
                    }
                };
                let (tls_str, sni, alpn) = match tls {
                    SecurityConfig::None => (String::new(), String::new(), String::new()),
                    SecurityConfig::Tls { sni, alpn, .. } => {
                        ("tls".into(), sni.clone(), alpn.join(","))
                    }
                    SecurityConfig::Reality { sni, alpn, .. } => {
                        ("reality".into(), sni.clone(), alpn.join(","))
                    }
                };
                Ok(Some(Self::Vmess(VmessConfig {
                    name: tag.clone(),
                    address: server.clone(),
                    port: *port,
                    uuid: Uuid::parse_str(uuid).context("invalid uuid in JSON config")?,
                    alter_id: *alter_id,
                    security: security.clone(),
                    network: net,
                    header_type: "none".into(),
                    host,
                    path,
                    tls: tls_str,
                    sni,
                    alpn,
                    fingerprint: String::new(),
                })))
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
                let (net, host, path, service_name) = match transport {
                    TransportConfig::Tcp => ("tcp".into(), String::new(), String::new(), String::new()),
                    TransportConfig::Ws { host, path } => {
                        ("ws".into(), host.clone(), path.clone(), String::new())
                    }
                    TransportConfig::HttpUpgrade { host, path } => {
                        ("httpupgrade".into(), host.clone(), path.clone(), String::new())
                    }
                    TransportConfig::Grpc { service_name } => {
                        ("grpc".into(), String::new(), String::new(), service_name.clone())
                    }
                };
                let (sec, sni, alpn, fp, pbk, sid, insecure) = match tls {
                    SecurityConfig::None => (
                        "none".into(),
                        String::new(),
                        vec![],
                        String::new(),
                        String::new(),
                        String::new(),
                        false,
                    ),
                    SecurityConfig::Tls {
                        sni,
                        alpn,
                        allow_insecure,
                    } => (
                        "tls".into(),
                        sni.clone(),
                        alpn.clone(),
                        String::new(),
                        String::new(),
                        String::new(),
                        *allow_insecure,
                    ),
                    SecurityConfig::Reality {
                        sni,
                        public_key,
                        short_id,
                        alpn,
                        fingerprint,
                    } => (
                        "reality".into(),
                        sni.clone(),
                        alpn.clone(),
                        fingerprint.clone(),
                        public_key.clone(),
                        short_id.clone(),
                        false,
                    ),
                };
                Ok(Some(Self::Vless(VlessConfig {
                    name: tag.clone(),
                    address: server.clone(),
                    port: *port,
                    uuid: Uuid::parse_str(uuid).context("invalid uuid in JSON config")?,
                    encryption: "none".into(),
                    flow: flow.clone(),
                    network: net,
                    host,
                    path,
                    service_name,
                    security: sec,
                    sni,
                    alpn,
                    fingerprint: fp,
                    public_key: pbk,
                    short_id: sid,
                    allow_insecure: insecure,
                })))
            }
            OutboundConfig::Direct { .. } | OutboundConfig::Block { .. } => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_vless_reality_vision_link() {
        let link = "vless://00000000-0000-4000-8000-000000000001@example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=1234abcd&type=tcp#My%20VLESS%20Node";
        let p = ProxyLink::parse(link).unwrap();
        let ProxyLink::Vless(c) = p else { panic!("expected vless") };
        assert_eq!(c.address, "example.com");
        assert_eq!(c.port, 443);
        assert_eq!(c.flow, "xtls-rprx-vision");
        assert_eq!(c.security, "reality");
        assert_eq!(c.sni, "www.microsoft.com");
        assert_eq!(c.short_id, "1234abcd");
        assert_eq!(c.name, "My VLESS Node");
        assert!(matches!(c.to_security_config().unwrap(), SecurityConfig::Reality { .. }));
    }

    #[test]
    fn parses_vless_ws_tls_and_grpc_links() {
        let ws = "vless://00000000-0000-4000-8000-000000000001@cdn.example.com:443?security=tls&type=ws&host=ws.example.com&path=%2Fvless&alpn=http/1.1#WS";
        let ProxyLink::Vless(c) = ProxyLink::parse(ws).unwrap() else { panic!() };
        assert!(matches!(c.to_transport_config().unwrap(), TransportConfig::Ws { ref host, ref path } if host == "ws.example.com" && path == "/vless"));

        let grpc = "vless://00000000-0000-4000-8000-000000000001@g.example.com:443?security=tls&type=grpc&serviceName=mygun#gRPC";
        let ProxyLink::Vless(g) = ProxyLink::parse(grpc).unwrap() else { panic!() };
        assert!(matches!(g.to_transport_config().unwrap(), TransportConfig::Grpc { ref service_name } if service_name == "mygun"));
    }
}
