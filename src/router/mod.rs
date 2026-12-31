//! Pure-Rust routing engine: routes connections by IP/CIDR, domain, domain suffix/keyword,
//! port, sing-box `.srs` rule-sets (GeoIP / GeoSite), private/LAN ranges, and proxy-server
//! anti-loop bypass.

pub mod ruleset;

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use anyhow::{anyhow, bail, Context, Result};

use crate::common::{BoxPacketConn, BoxStream, TargetAddr};
use crate::config::RouteConfig;
use crate::geoshield::GeoShieldPolicy;
use crate::outbound::{block::BlockOutbound, Outbound};
use crate::router::ruleset::RuleSet;

#[derive(Debug, Clone, Copy)]
pub enum Cidr {
    V4 { net: u32, mask: u32 },
    V6 { net: u128, mask: u128 },
}

impl Cidr {
    pub fn parse(s: &str) -> Result<Self> {
        let (ip_str, bits_str) = s
            .split_once('/')
            .ok_or_else(|| anyhow!("invalid CIDR '{s}' (missing '/')"))?;
        let ip: IpAddr = ip_str.parse().with_context(|| format!("invalid IP in CIDR '{s}'"))?;
        let bits: u32 = bits_str.parse().with_context(|| format!("invalid prefix in CIDR '{s}'"))?;
        match ip {
            IpAddr::V4(v4) => {
                if bits > 32 {
                    bail!("IPv4 prefix > 32 in '{s}'");
                }
                let mask = if bits == 0 { 0 } else { !0u32 << (32 - bits) };
                Ok(Self::V4 { net: u32::from(v4) & mask, mask })
            }
            IpAddr::V6(v6) => {
                if bits > 128 {
                    bail!("IPv6 prefix > 128 in '{s}'");
                }
                let mask = if bits == 0 { 0 } else { !0u128 << (128 - bits) };
                Ok(Self::V6 { net: u128::from(v6) & mask, mask })
            }
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (*self, ip) {
            (Self::V4 { net, mask }, IpAddr::V4(v4)) => (u32::from(v4) & mask) == net,
            (Self::V6 { net, mask }, IpAddr::V6(v6)) => (u128::from(v6) & mask) == net,
            _ => false,
        }
    }
}

pub fn is_private_or_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_unspecified()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00 // fc00::/7
                || (v6.segments()[0] & 0xffc0) == 0xfe80 // fe80::/10
        }
    }
}

struct CompiledRule {
    domains: Vec<String>,
    domain_suffixes: Vec<String>,
    domain_keywords: Vec<String>,
    cidrs: Vec<Cidr>,
    ip_is_private: bool,
    ports: Vec<u16>,
    rule_sets: Vec<String>,
    outbound: String,
}

impl CompiledRule {
    fn matches(
        &self,
        ip: Option<IpAddr>,
        domain: Option<&str>,
        port: u16,
        rule_sets_map: &HashMap<String, RuleSet>,
    ) -> bool {
        let mut has_cond = false;

        if !self.ports.is_empty() {
            has_cond = true;
            if !self.ports.contains(&port) {
                return false;
            }
        }

        let has_domain_cond = !self.domains.is_empty()
            || !self.domain_suffixes.is_empty()
            || !self.domain_keywords.is_empty();
        if has_domain_cond {
            has_cond = true;
            let dom_ok = match domain {
                Some(d) => {
                    let dl = d.trim_end_matches('.').to_ascii_lowercase();
                    self.domains.iter().any(|x| *x == dl)
                        || self.domain_suffixes.iter().any(|suf| {
                            let suf = suf.trim_start_matches('.');
                            dl == suf || dl.ends_with(&format!(".{suf}"))
                        })
                        || self.domain_keywords.iter().any(|kw| dl.contains(kw))
                }
                None => false,
            };
            if !dom_ok {
                return false;
            }
        }

        if !self.cidrs.is_empty() {
            has_cond = true;
            let ip_ok = ip
                .map(|a| self.cidrs.iter().any(|c| c.contains(a)))
                .unwrap_or(false);
            if !ip_ok {
                return false;
            }
        }

        if self.ip_is_private {
            has_cond = true;
            if !ip.map(is_private_or_local).unwrap_or(false) {
                return false;
            }
        }

        if !self.rule_sets.is_empty() {
            has_cond = true;
            let rs_ok = self.rule_sets.iter().any(|tag| {
                rule_sets_map
                    .get(tag)
                    .map(|rs| rs.matches(ip, domain, port))
                    .unwrap_or(false)
            });
            if !rs_ok {
                return false;
            }
        }

        has_cond
    }
}

pub struct Router {
    outbounds: HashMap<String, Arc<dyn Outbound>>,
    rule_sets: HashMap<String, RuleSet>,
    default_tag: String,
    direct_tag: Option<String>,
    rules: Vec<CompiledRule>,
    bypass_ips: Vec<IpAddr>,
    bypass_lan: bool,
    geoshield: Arc<GeoShieldPolicy>,
    block_outbound: Arc<dyn Outbound>,
}

impl Router {
    pub fn new(
        cfg: &RouteConfig,
        outbounds: HashMap<String, Arc<dyn Outbound>>,
        rule_sets: HashMap<String, RuleSet>,
        bypass_ips: Vec<IpAddr>,
        direct_tag: Option<String>,
    ) -> Result<Self> {
        if !outbounds.contains_key(&cfg.final_outbound) {
            bail!("route final outbound '{}' not found", cfg.final_outbound);
        }
        let mut rules = Vec::with_capacity(cfg.rules.len());
        for r in &cfg.rules {
            if !outbounds.contains_key(&r.outbound) {
                bail!("route rule outbound '{}' not found", r.outbound);
            }
            let cidrs = r
                .ip_cidr
                .iter()
                .map(|s| Cidr::parse(s))
                .collect::<Result<Vec<_>>>()?;
            rules.push(CompiledRule {
                domains: r.domain.iter().map(|s| s.to_ascii_lowercase()).collect(),
                domain_suffixes: r.domain_suffix.iter().map(|s| s.to_ascii_lowercase()).collect(),
                domain_keywords: r.domain_keyword.iter().map(|s| s.to_ascii_lowercase()).collect(),
                cidrs,
                ip_is_private: r.ip_is_private,
                ports: r.port.clone(),
                rule_sets: r.rule_set.clone(),
                outbound: r.outbound.clone(),
            });
        }
        let direct_tag = direct_tag
            .filter(|t| outbounds.contains_key(t))
            .or_else(|| outbounds.contains_key("direct").then(|| "direct".to_string()))
            .or_else(|| outbounds.contains_key("direct-out").then(|| "direct-out".to_string()));

        Ok(Self {
            outbounds,
            rule_sets,
            default_tag: cfg.final_outbound.clone(),
            direct_tag,
            rules,
            bypass_ips,
            bypass_lan: cfg.bypass_lan,
            geoshield: Arc::new(GeoShieldPolicy::default()),
            block_outbound: Arc::new(BlockOutbound::new("geoshield-block".into())),
        })
    }

    pub fn with_geoshield(mut self, policy: Arc<GeoShieldPolicy>) -> Self {
        self.geoshield = policy;
        self
    }

    pub fn direct_outbound(&self) -> Option<(&str, Arc<dyn Outbound>)> {
        let tag = self.direct_tag.as_deref()?;
        Some((tag, self.outbounds.get(tag)?.clone()))
    }

    pub fn default_outbound(&self) -> Option<Arc<dyn Outbound>> {
        self.outbounds.get(&self.default_tag).cloned()
    }

    pub fn select(&self, target: &TargetAddr) -> (&str, Arc<dyn Outbound>) {
        self.select_with_domain(target, None)
    }

    /// Select an outbound for `target`, optionally enriching an IP target with a
    /// reverse-DNS `domain_hint` (populated by the TUN DNS proxy) so domain &
    /// `geosite` rule-sets match seamlessly in TUN mode too.
    pub fn select_with_domain(
        &self,
        target: &TargetAddr,
        domain_hint: Option<&str>,
    ) -> (&str, Arc<dyn Outbound>) {
        let ip = target.ip();
        let domain = match target {
            TargetAddr::Domain(d, _) => Some(d.as_str()),
            TargetAddr::Ip(_) => domain_hint,
        };
        let port = target.port();

        // 1. Always bypass the proxy server's own IP(s) to prevent TUN loops.
        if let (Some(ip), Some(dtag)) = (ip, &self.direct_tag) {
            if self.bypass_ips.contains(&ip) {
                return (dtag.as_str(), self.outbounds[dtag].clone());
            }
        }
        // 1b. GeoShield core-level Kill Switch: block all non-LAN, non-proxy-server traffic
        //     while the tunnel is down (LAN & proxy server remain reachable for auto-reconnect).
        if self.geoshield.is_kill_switch_engaged() {
            if let (Some(ip), Some(dtag)) = (ip, &self.direct_tag) {
                if is_private_or_local(ip) {
                    return (dtag.as_str(), self.outbounds[dtag].clone());
                }
            }
            return ("geoshield-killswitch", self.block_outbound.clone());
        }
        // 1c. GeoShield core-level WebRTC/STUN leak block (ports 3478, 3479, 5349, 19302-19309).
        if self.geoshield.should_block_stun(port) {
            return ("geoshield-webrtc", self.block_outbound.clone());
        }
        // 1d. GeoShield core-level global IPv6 leak block on IPv4-only exits.
        if self.geoshield.should_block_ipv6(ip) {
            return ("geoshield-ipv6", self.block_outbound.clone());
        }
        // 2. Explicit user rules in order (supports domain, IP/CIDR, ip_is_private, rule_set).
        for rule in &self.rules {
            if rule.matches(ip, domain, port, &self.rule_sets) {
                return (rule.outbound.as_str(), self.outbounds[&rule.outbound].clone());
            }
        }
        // 3. Optional LAN / loopback bypass.
        if self.bypass_lan {
            if let (Some(ip), Some(dtag)) = (ip, &self.direct_tag) {
                if is_private_or_local(ip) {
                    return (dtag.as_str(), self.outbounds[dtag].clone());
                }
            }
        }
        // 4. Final default outbound.
        (self.default_tag.as_str(), self.outbounds[&self.default_tag].clone())
    }

    pub async fn connect_tcp(&self, target: &TargetAddr) -> Result<BoxStream> {
        let (_tag, ob) = self.select(target);
        ob.connect_tcp(target).await
    }

    pub async fn connect_udp(&self, target: &TargetAddr) -> Result<BoxPacketConn> {
        let (_tag, ob) = self.select(target);
        ob.connect_udp(target).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::parse_json_config;
    use crate::outbound::direct::DirectOutbound;
    use std::net::{Ipv4Addr, SocketAddr};

    #[test]
    fn cidr_matching() {
        let c = Cidr::parse("192.168.1.0/24").unwrap();
        assert!(c.contains(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42))));
        assert!(!c.contains(IpAddr::V4(Ipv4Addr::new(192, 168, 2, 1))));
    }

    #[test]
    fn singbox_ruleset_and_domain_bypass_routing() {
        let cfg = parse_json_config(r#"{
            "outbounds": [
                { "type": "vmess", "tag": "proxy-out", "server": "proxy.example.com", "server_port": 443, "uuid": "00000000-0000-4000-8000-000000000001" },
                { "type": "direct", "tag": "direct-out" }
            ],
            "route": {
                "rules": [
                    { "ip_is_private": true, "action": "route", "outbound": "direct-out" },
                    { "domain": "sub.example.com", "action": "route", "outbound": "direct-out" },
                    { "rule_set": ["geoip-local", "geosite-local"], "action": "route", "outbound": "direct-out" }
                ]
            }
        }"#).unwrap();

        let mut obs: HashMap<String, Arc<dyn Outbound>> = HashMap::new();
        obs.insert("proxy-out".into(), Arc::new(DirectOutbound::new("proxy-out".into(), None)));
        obs.insert("direct-out".into(), Arc::new(DirectOutbound::new("direct-out".into(), None)));

        let mut sets = HashMap::new();
        sets.insert(
            "geoip-local".into(),
            RuleSet::from_source_json(
                "geoip-local".into(),
                r#"{"version":1,"rules":[{"ip_cidr":["198.51.100.0/24"]}]}"#,
            )
            .unwrap(),
        );
        sets.insert(
            "geosite-local".into(),
            RuleSet::from_source_json(
                "geosite-local".into(),
                r#"{"version":1,"rules":[{"domain_suffix":["local.example"]}]}"#,
            )
            .unwrap(),
        );

        let router = Router::new(&cfg.route, obs, sets, vec![], Some("direct-out".into())).unwrap();

        // Matched IP in geoip-local -> direct-out
        let local_ip = TargetAddr::Ip(SocketAddr::from(([198, 51, 100, 42], 443)));
        assert_eq!(router.select_with_domain(&local_ip, None).0, "direct-out");

        // Matched domain via reverse DNS hint -> direct-out (geosite-local)
        let foreign_ip = TargetAddr::Ip(SocketAddr::from(([203, 0, 113, 10], 443)));
        assert_eq!(router.select_with_domain(&foreign_ip, Some("shop.local.example")).0, "direct-out");

        // Explicit bypass domain -> direct-out
        assert_eq!(router.select_with_domain(&foreign_ip, Some("sub.example.com")).0, "direct-out");

        // Private IP -> direct-out
        let lan_ip = TargetAddr::Ip(SocketAddr::from(([192, 168, 1, 5], 80)));
        assert_eq!(router.select_with_domain(&lan_ip, None).0, "direct-out");

        // Unmatched external traffic -> proxy-out
        assert_eq!(router.select_with_domain(&foreign_ip, Some("remote.example.net")).0, "proxy-out");
    }
}
