mod common;
mod config;
mod elevate;
mod geoshield;
mod inbound;
mod log;
mod net;
mod outbound;
mod probes;
mod router;
mod transport;

use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};

use config::{
    fetch_subscription, is_subscription_url, CoreConfig, ProxyLink, SubscriptionOptions,
};
use log::{format_error_chain, LogConfig, LogFormat, LogLevel};
use net::Ctx;
use probes::{icmp, real_delay, tcping, websocket, Stats};

#[derive(Parser)]
#[command(
    name = "rcore",
    version,
    about = "Pure-Rust proxy core (VLESS+REALITY+Vision, VMess, Trojan, Shadowsocks AEAD/2022, WireGuard, Hysteria2, DNC, SlipNet DNSTT/NoizDNS/Slipstream DNS tunnels, WS/gRPC/HTTPUpgrade, SOCKS5, HTTP, Mixed, Linux/Windows TUN, sing-box JSON, .srs rule-sets, subscriptions) and diagnostics",
    after_help = "\
Examples:
  # Run SOCKS5 (:1080) + HTTP (:8080), Mixed port, or full system TUN
  rcore run        -c \"vless://...\"
  rcore run        -c \"vless://...\" --tun
  rcore run        -c \"dnstt://t.example.com?pubkey=...&resolver=8.8.8.8:53\" --tun
  rcore run        -c \"slipstream://s.example.com?resolver=8.8.8.8:53\" --tun
  rcore run        -c \"slipnet://...\" --tun
  rcore run        -c config.json --tun --tun-name rcore0
  rcore run        -c config.json --mixed 127.0.0.1:10808

  # Outage survival: find working TXT recursive DNS resolvers for DNSTT / Slipstream
  rcore dns-scan   --domain t.example.com

  # Subscriptions (list nodes, inspect a node, run, or generate sing-box JSON)
  rcore sub        -c \"https://sub.example.com/token\"
  rcore sub        -c \"https://sub.example.com/token\" --sub-header sing-box
  rcore info       -c \"https://sub.example.com/token\" --sub-node 2
  rcore run        -c \"https://sub.example.com/token\" --sub-header sing-box --tun
  rcore run        -c \"https://sub.example.com/token\" -H \"User-Agent: CustomClient/1.0\" -H \"X-Token: secret\"
  rcore gen-config -c \"https://sub.example.com/token\" --sub-header xray --sub-node 2 --tun > config.json

  # Inspect & diagnose any link, file, inline JSON, or subscription node
  rcore info       -c \"vless://...\"
  rcore info       -c config.json
  rcore real-delay -c config.json
  rcore loss       -c links.txt -n 30
  rcore all        -c \"https://sub.example.com/token\" --sub-node 1"
)]
struct Cli {
    /// Config source: `vless://`, `vmess://`, `trojan://`, `ss://`, `wireguard://`, `hy2://`, `dnstt://`, `noizdns://`, `slipstream://`, `dnst://`, `slipnet://` link, subscription URL (`http://`/`https://`), inline sing-box JSON, `.txt` links file, or sing-box `.json` file [env: RCORE_LINK]
    #[arg(
        short = 'c',
        long = "config",
        visible_short_alias = 'l',
        visible_alias = "link",
        env = "RCORE_LINK",
        global = true,
        hide_env_values = true
    )]
    config: Option<String>,

    /// Listen address for SOCKS5 proxy (e.g. 127.0.0.1:1080) [run/gen-config]
    #[arg(long, global = true)]
    socks: Option<SocketAddr>,

    /// Listen address for HTTP/HTTPS proxy (e.g. 127.0.0.1:8080) [run/gen-config]
    #[arg(long, global = true)]
    http: Option<SocketAddr>,

    /// Listen address for Mixed SOCKS5+HTTP proxy on one port (e.g. 127.0.0.1:10808) [run/gen-config]
    #[arg(long, global = true)]
    mixed: Option<SocketAddr>,

    /// Enable complete system tunnel (Linux TUN / Windows Wintun + pure-Rust smoltcp stack + DNS hijack) [run/gen-config]
    #[arg(long, global = true)]
    tun: bool,

    /// TUN interface name [run/gen-config]
    #[arg(long, default_value = "rcore0", global = true)]
    tun_name: String,

    /// Disable automatic route installation when --tun is enabled [run/gen-config]
    #[arg(long, global = true)]
    no_auto_route: bool,

    /// Automatically configure OS System Proxy (Windows WinINet / Linux GNOME & KDE Plasma) while running [run/gen-config]
    #[arg(long = "system-proxy", global = true)]
    system_proxy: bool,

    /// Password for decrypting `slipnet-bundle-enc://` bundles (prompts interactively if omitted)
    #[arg(long = "slipnet-password", value_name = "PASS", global = true)]
    slipnet_password: Option<String>,

    /// Enable built-in pure-Rust GeoShield privacy suite (timezone/locale sync, WebRTC/STUN & IPv6 leak shield, Zero-ECS browser DoH, fail-closed Kill Switch, and Browser Companion bridge) [run]
    #[arg(long = "geoshield", global = true)]
    geoshield: bool,

    /// Pin GeoShield to a city preset ID (e.g. `de-fra`, `us-nyc`, `ch-zrh`) instead of auto exit GeoIP [run]
    #[arg(long = "geoshield-preset", value_name = "ID", global = true)]
    geoshield_preset: Option<String>,

    /// GeoShield local Browser Companion HTTP bridge port (default 47821; 0 disables bridge) [run]
    #[arg(long = "geoshield-port", default_value_t = geoshield::DEFAULT_BRIDGE_PORT, global = true)]
    geoshield_port: u16,

    /// Disable OS timezone sync when --geoshield is active [run]
    #[arg(long = "geoshield-no-tz", global = true)]
    geoshield_no_tz: bool,

    /// Disable OS locale/region sync when --geoshield is active [run]
    #[arg(long = "geoshield-no-locale", global = true)]
    geoshield_no_locale: bool,

    /// Disable OS location sensor lockdown / spoofing metadata when --geoshield is active [run]
    #[arg(long = "geoshield-no-location", global = true)]
    geoshield_no_location: bool,

    /// Disable WebRTC policy & STUN port blocking when --geoshield is active [run]
    #[arg(long = "geoshield-no-webrtc", global = true)]
    geoshield_no_webrtc: bool,

    /// Use standard WebRTC policy (`default_public_interface_only`) instead of strict (`disable_non_proxied_udp`) [run]
    #[arg(long = "geoshield-webrtc-standard", global = true)]
    geoshield_webrtc_standard: bool,

    /// Disable Zero-ECS browser DNS-over-HTTPS policies when --geoshield is active [run]
    #[arg(long = "geoshield-no-doh", global = true)]
    geoshield_no_doh: bool,

    /// Disable global IPv6 leak blocking when --geoshield is active [run]
    #[arg(long = "geoshield-no-ipv6-block", global = true)]
    geoshield_no_ipv6_block: bool,

    /// Disable fail-closed Kill Switch when --geoshield is active [run]
    #[arg(long = "geoshield-no-kill-switch", global = true)]
    geoshield_no_kill_switch: bool,

    /// GeoShield exit GeoIP & health poll interval in seconds (default 60) [run]
    #[arg(long = "geoshield-poll", default_value_t = 60, global = true)]
    geoshield_poll: u64,

    /// Subscription HTTP header or User-Agent preset: `xray` (default), `sing-box`, custom User-Agent, or `Name: Value` (repeatable)
    #[arg(
        short = 'H',
        long = "sub-header",
        value_name = "HEADER",
        global = true
    )]
    sub_headers: Vec<String>,

    /// Select a node from a multi-node subscription by 1-based index or name/tag substring
    #[arg(long = "sub-node", value_name = "INDEX_OR_NAME", global = true)]
    sub_node: Option<String>,

    /// Number of probes for diagnostic subcommands
    #[arg(short = 'n', long, global = true)]
    count: Option<usize>,

    /// Per-probe timeout in seconds
    #[arg(short, long, default_value_t = 5.0, global = true)]
    timeout: f64,

    /// Seconds between probes
    #[arg(short, long, default_value_t = 0.5, global = true)]
    interval: f64,

    /// Log verbosity: trace, debug, info, warn, error, fatal, off [env: RCORE_LOG]
    #[arg(short = 'L', long = "log-level", env = "RCORE_LOG", global = true)]
    log_level: Option<String>,

    /// Log output format: text or json
    #[arg(long = "log-format", global = true)]
    log_format: Option<String>,

    /// Also write plain logs to a file
    #[arg(long = "log-file", global = true)]
    log_file: Option<String>,

    /// Disable ANSI colors in log output
    #[arg(long = "no-color", global = true)]
    no_color: bool,

    /// Internal: named pipe for streaming logs back from an elevated Windows TUN worker
    #[arg(long = "elevate-log-pipe", hide = true, global = true)]
    elevate_log_pipe: Option<String>,

    /// Internal: named pipe for receiving shutdown signals in an elevated Windows TUN worker
    #[arg(long = "elevate-ctl-pipe", hide = true, global = true)]
    elevate_ctl_pipe: Option<String>,

    /// Internal: preserve ANSI color over Windows elevated log pipe when parent is a TTY
    #[arg(long = "elevate-color", hide = true, global = true)]
    elevate_color: bool,

    /// Internal (Windows): install/update the one-time UAC elevation service and exit
    #[arg(long = "install-service", hide = true, global = true)]
    install_service: bool,

    /// Internal (Windows): run as Windows SCM elevation service worker
    #[arg(long = "service-worker", hide = true, global = true)]
    service_worker: bool,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Start the proxy core (SOCKS5, HTTP, Mixed, and/or Linux/Windows TUN system tunnel)
    #[command(
        after_help = "\
Examples:
  rcore run -c \"vless://...\"
  rcore run -c \"vless://...\" --tun
  rcore run -c config.json --socks 127.0.0.1:1080 --http 127.0.0.1:8080
  rcore run -c config.json --mixed 127.0.0.1:10808
  rcore run -c \"https://sub.example.com/token\" --sub-header sing-box --sub-node 1 --tun"
    )]
    Run,
    /// Generate a `sing-box`-compatible JSON config from `-c` and print to stdout
    #[command(
        after_help = "\
Examples:
  rcore gen-config -c \"vless://...\" > config.json
  rcore gen-config -c \"vless://...\" --tun > config.json
  rcore gen-config -c \"https://sub.example.com/token\" --sub-node 2 --tun > config.json"
    )]
    GenConfig,
    /// Fetch a subscription URL (`http://`/`https://`) and list its metadata and available nodes
    #[command(
        after_help = "\
Examples:
  rcore sub -c \"https://sub.example.com/token\"
  rcore sub -c \"https://sub.example.com/token\" --sub-header sing-box
  rcore sub -c \"https://sub.example.com/token\" -H \"User-Agent: CustomClient/1.0\" -H \"X-Token: secret\""
    )]
    Sub,
    /// Decode and display proxy node details from a share link, subscription URL, .txt file, or sing-box JSON
    #[command(
        after_help = "\
Examples:
  rcore info -c \"vless://...\"
  rcore info -c \"vmess://...\"
  rcore info -c config.json
  rcore info -c links.txt
  rcore info -c \"https://sub.example.com/token\"
  rcore info -c \"https://sub.example.com/token\" --sub-node 2
  rcore info -c \"https://sub.example.com/token\" --sub-header sing-box --sub-node \"DE\""
    )]
    Info,
    /// TCP handshake latency to the server
    Tcping,
    /// Pure-Rust ICMP ping to the server
    Ping,
    /// HTTP(S) request through the proxy
    RealDelay {
        /// Target HTTP(S) URL to fetch through the proxy
        #[arg(long, default_value = real_delay::DEFAULT_URL)]
        url: String,
    },
    /// WebSocket echo through the proxy
    Ws {
        /// Target ws:// or wss:// echo URL to test through the proxy
        #[arg(long, default_value = websocket::DEFAULT_URL)]
        url: String,
    },
    /// Packet-loss focused run (ICMP + TCP + proxy requests)
    Loss {
        /// Target HTTP(S) URL for proxy request loss check
        #[arg(long, default_value = real_delay::DEFAULT_URL)]
        url: String,
    },
    /// Run every diagnostic probe and print a summary
    All {
        /// Target HTTP(S) URL for real-delay and loss probes
        #[arg(long, default_value = real_delay::DEFAULT_URL)]
        url: String,
        /// Target ws:// or wss:// URL for WebSocket echo probe
        #[arg(long, default_value = websocket::DEFAULT_URL)]
        ws_url: String,
    },
    /// Built-in pure-Rust GeoShield privacy audit, city presets, and crash-snapshot restore
    Geoshield {
        #[command(subcommand)]
        action: GeoShieldCmd,
    },
    /// Run a native DNC DNS-tunnel client with full dnc-client flags (-d, -p, -r, --direct, --tcp-resolver, --hunt, --scan, --pps, --cache, --fake-dns, --forward, --carrier, --stealth, --full-tag, --tui)
    #[command(
        after_help = "\
Examples:
  rcore dnc -d t.example.com -p <64hex> --hunt --tui
  rcore dnc -d t1.example.com,t2.example.com -p <64hex> -r 8.8.8.8:53,1.1.1.1:53 -s 127.0.0.1:1080
  rcore dnc -d t.example.com -p <64hex> --hunt --scan 1.1.1.0/24 --pps 300 --cache resolvers.txt --fake-dns 127.0.0.1:5353
  rcore dnc -d t.example.com -p <64hex> --direct 203.0.113.10:53 --forward 127.0.0.1:22 -s 127.0.0.1:2222"
    )]
    Dnc {
        /// Delegated tunnel domain(s), comma-separated or repeatable
        #[arg(short = 'd', long = "domain", required = true, value_delimiter = ',')]
        domains: Vec<String>,
        /// Server public key in hex (64 hex chars)
        #[arg(short = 'p', long = "pubkey", required = true)]
        pubkey: String,
        /// Recursive DNS resolver UDP address(es), comma-separated or repeatable
        #[arg(short = 'r', long = "resolver", value_delimiter = ',')]
        resolvers: Vec<String>,
        /// Direct authoritative server UDP address (enables Base62 QNAME mode)
        #[arg(long = "direct")]
        direct: Option<String>,
        /// Pipelined RFC 7766 TCP/53 resolver or server
        #[arg(long = "tcp-resolver")]
        tcp_resolver: Option<String>,
        /// Load and save verified resolver cache file
        #[arg(long = "cache")]
        cache: Option<String>,
        /// Optional 32-byte pre-shared key (64 hex chars)
        #[arg(long = "psk")]
        psk: Option<String>,
        /// SOCKS5 + HTTP CONNECT (or --forward) listen address
        #[arg(short = 's', long = "listen", default_value = "127.0.0.1:1080")]
        listen: SocketAddr,
        /// Local Fake-IP DNS server listen address (e.g. 127.0.0.1:5353)
        #[arg(long = "fake-dns")]
        fake_dns: Option<SocketAddr>,
        /// Raw TCP port-forward target (host:port) on -s listener
        #[arg(long = "forward")]
        forward: Option<String>,
        /// Enable stateless resolver discovery (hunter)
        #[arg(long = "hunt")]
        hunt: bool,
        /// Add IPv4 CIDR range(s) to resolver discovery, comma-separated or repeatable
        #[arg(long = "scan", value_delimiter = ',')]
        scan: Vec<String>,
        /// Resolver discovery probe rate limit in packets/sec
        #[arg(long = "pps", default_value_t = 300.0)]
        pps: f64,
        /// Downstream RR carrier: txt, txt-ascii, aaaa, a
        #[arg(long = "carrier", default_value = "txt")]
        carrier: String,
        /// Use variable-length stealth DNS labels
        #[arg(long = "stealth")]
        stealth: bool,
        /// Use 16-byte AEAD tags instead of 8-byte truncated tags (must match server)
        #[arg(long = "full-tag")]
        full_tag: bool,
        /// Show live 1 Hz swarm telemetry status line on stderr
        #[arg(long = "tui")]
        tui: bool,
    },
    /// Scan recursive DNS resolvers in parallel to find working TXT resolvers for DNSTT / NoizDNS / Slipstream during internet outages
    DnsScan {
        /// Tunnel NS domain to probe (e.g. t.example.com)
        #[arg(short = 'd', long = "domain")]
        domain: String,
        /// Optional path to a newline-separated list of resolver IPs (defaults to built-in global + regional list)
        #[arg(short = 'r', long = "resolvers")]
        resolvers: Option<String>,
        /// Per-resolver probe timeout in milliseconds
        #[arg(long = "timeout-ms", default_value_t = 2500)]
        timeout_ms: u64,
    },
}

#[derive(Subcommand)]
enum GeoShieldCmd {
    /// Run a full privacy & leak audit (exit GeoIP, IPv6, UDP STUN leak test, system timezone, browser policies)
    Check,
    /// List all 59 built-in GeoShield city presets
    Presets,
    /// Restore original OS timezone, locale, location sensors & browser policies from any saved snapshot
    Restore,
}

fn read_slipnet_bundle_password(cli_pw: Option<&str>) -> Result<String> {
    if let Some(pw) = cli_pw.filter(|s| !s.is_empty()) {
        return Ok(pw.to_string());
    }
    use std::io::{self, Write};
    eprint!("SlipNet bundle password: ");
    let _ = io::stderr().flush();
    let mut line = String::new();
    io::stdin()
        .read_line(&mut line)
        .context("reading SlipNet bundle password from stdin")?;
    let pw = line.trim_end_matches(&['\r', '\n'][..]).to_string();
    if pw.is_empty() {
        anyhow::bail!("empty password for slipnet-bundle-enc:// bundle");
    }
    Ok(pw)
}

fn select_raw_link_from_bundle(text: &str, node_filter: Option<&str>) -> Result<String> {
    let raw_links: Vec<(String, ProxyLink)> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && ProxyLink::is_share_link(l))
        .filter_map(|l| ProxyLink::parse(l).ok().map(|p| (l.to_string(), p)))
        .collect();
    if raw_links.is_empty() {
        anyhow::bail!("decrypted slipnet-bundle-enc:// bundle contains no supported proxy links");
    }
    if let Some(sel) = node_filter.map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(idx) = sel.parse::<usize>() {
            if idx >= 1 && idx <= raw_links.len() {
                return Ok(raw_links[idx - 1].0.clone());
            }
            anyhow::bail!(
                "bundle node index {idx} out of range (available: 1..={})",
                raw_links.len()
            );
        }
        let needle = sel.to_ascii_lowercase();
        if let Some((raw, _)) = raw_links.iter().find(|(_, p)| {
            p.name().to_ascii_lowercase().contains(&needle)
                || p.address().to_ascii_lowercase().contains(&needle)
        }) {
            return Ok(raw.clone());
        }
        anyhow::bail!("no node matching '{sel}' in decrypted SlipNet bundle");
    }
    Ok(raw_links[0].0.clone())
}

fn first_link_in_text(text: &str) -> Option<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .find(|l| ProxyLink::is_share_link(l))
        .map(String::from)
}

fn all_links_in_text(text: &str) -> Vec<ProxyLink> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter(|l| ProxyLink::is_share_link(l))
        .filter_map(|l| ProxyLink::parse(l).ok())
        .collect()
}

fn select_from_links(links: Vec<ProxyLink>, node_filter: Option<&str>) -> Result<Vec<ProxyLink>> {
    let Some(sel) = node_filter.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(links);
    };
    if let Ok(idx) = sel.parse::<usize>() {
        if idx >= 1 && idx <= links.len() {
            return Ok(vec![links[idx - 1].clone()]);
        }
        anyhow::bail!(
            "node index {idx} out of range (available: 1..={})",
            links.len()
        );
    }
    let needle = sel.to_ascii_lowercase();
    if let Some(found) = links.iter().find(|l| {
        l.name().to_ascii_lowercase().contains(&needle)
            || l.address().to_ascii_lowercase().contains(&needle)
    }) {
        return Ok(vec![found.clone()]);
    }
    anyhow::bail!("no node matching '{sel}' across {} node(s)", links.len())
}

async fn load_proxy_links(
    arg: Option<String>,
    sub_opts: &SubscriptionOptions,
) -> Result<(Vec<ProxyLink>, usize)> {
    let raw = arg.context(
        "no config given: use -c \"vless://...\", -c \"vmess://...\", -c \"trojan://...\", -c \"ss://...\", -c \"wg://...\", -c \"hy2://...\", -c \"https://sub...\", -c '{...}', -c links.txt, -c config.json, or RCORE_LINK",
    )?;
    let trimmed = raw.trim();
    if ProxyLink::is_share_link(trimmed) {
        return Ok((vec![ProxyLink::parse(trimmed)?], 0));
    }
    if is_subscription_url(trimmed) {
        let sub = fetch_subscription(trimmed, sub_opts).await?;
        let skipped = sub.skipped_links;
        if sub_opts.node.as_deref().is_some_and(|s| !s.trim().is_empty()) {
            return Ok((vec![sub.select_link(sub_opts.node.as_deref())?], skipped));
        }
        let all = sub.all_links()?;
        if all.is_empty() {
            anyhow::bail!("subscription contains no supported proxy nodes");
        }
        return Ok((all, skipped));
    }
    if trimmed.starts_with('{') {
        let core = config::parse_json_config(trimmed).context("parsing inline sing-box JSON config")?;
        let mut links = Vec::new();
        for ob in &core.outbounds {
            if let Some(link) = ProxyLink::from_outbound_config(ob)? {
                links.push(link);
            }
        }
        if links.is_empty() {
            anyhow::bail!("no supported proxy outbound found in inline sing-box JSON config");
        }
        return Ok((select_from_links(links, sub_opts.node.as_deref())?, 0));
    }
    let path_str = trimmed.strip_prefix('@').unwrap_or(trimmed);
    let text = std::fs::read_to_string(path_str)
        .with_context(|| format!("reading {path_str} (or pass a share link, subscription URL, or sing-box JSON)"))?;
    if text.trim_start().starts_with('{') {
        let core = config::parse_json_config(&text)
            .with_context(|| format!("parsing sing-box JSON config {path_str}"))?;
        let mut links = Vec::new();
        for ob in &core.outbounds {
            if let Some(link) = ProxyLink::from_outbound_config(ob)? {
                links.push(link);
            }
        }
        if links.is_empty() {
            anyhow::bail!("no supported proxy outbound found in sing-box JSON config {path_str}");
        }
        return Ok((select_from_links(links, sub_opts.node.as_deref())?, 0));
    }
    let links = all_links_in_text(&text);
    if links.is_empty() {
        anyhow::bail!("no supported share link found in {path_str}");
    }
    Ok((select_from_links(links, sub_opts.node.as_deref())?, 0))
}

async fn load_proxy_link(
    arg: Option<String>,
    sub_opts: &SubscriptionOptions,
) -> Result<ProxyLink> {
    let raw = arg.context(
        "no config given: use -c \"vless://...\", -c \"vmess://...\", -c \"trojan://...\", -c \"ss://...\", -c \"https://sub...\", -c '{...}', -c links.txt, -c config.json, or RCORE_LINK",
    )?;
    let trimmed = raw.trim();
    if ProxyLink::is_share_link(trimmed) {
        return ProxyLink::parse(trimmed);
    }
    if is_subscription_url(trimmed) {
        let sub = fetch_subscription(trimmed, sub_opts).await?;
        return sub.select_link(sub_opts.node.as_deref());
    }
    if trimmed.starts_with('{') {
        let core = config::parse_json_config(trimmed).context("parsing inline sing-box JSON config")?;
        for ob in &core.outbounds {
            if let Some(link) = ProxyLink::from_outbound_config(ob)? {
                return Ok(link);
            }
        }
        anyhow::bail!("no supported proxy outbound (vless/vmess/trojan/shadowsocks/wireguard/hysteria2) found in inline sing-box JSON config");
    }
    let path_str = trimmed.strip_prefix('@').unwrap_or(trimmed);
    let text = std::fs::read_to_string(path_str)
        .with_context(|| format!("reading {path_str} (or pass a vless:// / vmess:// / trojan:// / ss:// / wg:// / hy2:// link, subscription URL, or sing-box JSON)"))?;
    if text.trim_start().starts_with('{') {
        let core = config::parse_json_config(&text)
            .with_context(|| format!("parsing sing-box JSON config {path_str}"))?;
        for ob in &core.outbounds {
            if let Some(link) = ProxyLink::from_outbound_config(ob)? {
                return Ok(link);
            }
        }
        anyhow::bail!("no supported proxy outbound (vless/vmess/trojan/shadowsocks/wireguard/hysteria2) found in sing-box JSON config {path_str}");
    }
    let link = first_link_in_text(&text)
        .with_context(|| format!("no supported share link found in {path_str}"))?;
    ProxyLink::parse(&link)
}

fn apply_cli_inbound_overrides(
    cfg: &mut CoreConfig,
    socks: Option<SocketAddr>,
    http: Option<SocketAddr>,
    mixed: Option<SocketAddr>,
    tun: bool,
    tun_name: String,
    auto_route: bool,
) {
    use config::InboundConfig;
    if let Some(listen) = socks {
        cfg.inbounds.push(InboundConfig::Socks {
            tag: "cli-socks-in".into(),
            listen,
            auth: None,
            set_system_proxy: false,
        });
    }
    if let Some(listen) = http {
        cfg.inbounds.push(InboundConfig::Http {
            tag: "cli-http-in".into(),
            listen,
            auth: None,
            set_system_proxy: false,
        });
    }
    if let Some(listen) = mixed {
        cfg.inbounds.push(InboundConfig::Mixed {
            tag: "cli-mixed-in".into(),
            listen,
            auth: None,
            set_system_proxy: false,
        });
    }
    let has_tun = cfg
        .inbounds
        .iter()
        .any(|i| matches!(i, InboundConfig::Tun { .. }));
    if tun && !has_tun {
        cfg.inbounds.push(InboundConfig::Tun {
            tag: "cli-tun-in".into(),
            interface_name: tun_name,
            address: std::net::Ipv4Addr::new(172, 19, 0, 1),
            prefix: 30,
            address6: std::net::Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 1),
            prefix6: 126,
            mtu: 1500,
            auto_route,
            hijack_dns: true,
            dns_servers: vec![
                "1.1.1.1:53".parse().unwrap(),
                "8.8.8.8:53".parse().unwrap(),
            ],
        });
    }
    if !auto_route {
        for ib in &mut cfg.inbounds {
            if let InboundConfig::Tun { auto_route: ar, .. } = ib {
                *ar = false;
            }
        }
    }
    if cfg.inbounds.is_empty() {
        cfg.inbounds.push(InboundConfig::Socks {
            tag: "socks-in".into(),
            listen: "127.0.0.1:1080".parse().unwrap(),
            auth: None,
            set_system_proxy: false,
        });
        cfg.inbounds.push(InboundConfig::Http {
            tag: "http-in".into(),
            listen: "127.0.0.1:8080".parse().unwrap(),
            auth: None,
            set_system_proxy: false,
        });
    }
}

fn apply_system_proxy_flag(cfg: &mut CoreConfig, enabled: bool) {
    if !enabled {
        return;
    }
    use config::InboundConfig;
    for ib in &mut cfg.inbounds {
        match ib {
            InboundConfig::Socks {
                set_system_proxy, ..
            }
            | InboundConfig::Http {
                set_system_proxy, ..
            }
            | InboundConfig::Mixed {
                set_system_proxy, ..
            } => {
                *set_system_proxy = true;
            }
            InboundConfig::Tun { .. } => {}
        }
    }
}

async fn load_core_config(
    source: Option<String>,
    sub_opts: &SubscriptionOptions,
    mut socks: Option<SocketAddr>,
    mut http: Option<SocketAddr>,
    mixed: Option<SocketAddr>,
    tun: bool,
    tun_name: String,
    auto_route: bool,
) -> Result<CoreConfig> {
    let source = source.context(
        "no config given: use `-c \"vless://...\"`, `-c \"vmess://...\"`, `-c \"trojan://...\"`, `-c \"ss://...\"`, `-c \"https://sub...\"`, `-c '{...}'`, `-c links.txt`, or `-c config.json`",
    )?;
    let trimmed = source.trim();

    let default_inbounds = |s: &mut Option<SocketAddr>, h: &mut Option<SocketAddr>| {
        if s.is_none() && h.is_none() && mixed.is_none() && !tun {
            *s = Some("127.0.0.1:1080".parse().unwrap());
            *h = Some("127.0.0.1:8080".parse().unwrap());
        }
    };

    // 1. Direct share link (`vless://...` or `vmess://...`)
    if ProxyLink::is_share_link(trimmed) {
        default_inbounds(&mut socks, &mut http);
        let link = ProxyLink::parse(trimmed)?;
        return CoreConfig::from_proxy_link(&link, socks, http, mixed, tun, tun_name, auto_route);
    }

    // 2. Remote subscription URL (`http://...` or `https://...`)
    if is_subscription_url(trimmed) {
        let sub = fetch_subscription(trimmed, sub_opts).await?;
        let (mut cfg, apply_overrides) = sub.into_core_config(
            sub_opts.node.as_deref(),
            socks,
            http,
            mixed,
            tun,
            tun_name.clone(),
            auto_route,
        )?;
        if apply_overrides {
            apply_cli_inbound_overrides(&mut cfg, socks, http, mixed, tun, tun_name, auto_route);
        }
        return Ok(cfg);
    }

    // 3. Inline raw `sing-box` JSON string
    if trimmed.starts_with('{') {
        let mut cfg =
            config::parse_json_config(trimmed).context("parsing inline sing-box JSON config")?;
        apply_cli_inbound_overrides(&mut cfg, socks, http, mixed, tun, tun_name, auto_route);
        return Ok(cfg);
    }

    // 4. File path (`sing-box` JSON config OR plain-text links file)
    let path_str = trimmed.strip_prefix('@').unwrap_or(trimmed);
    let path = Path::new(path_str);
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading config '{}'", path.display()))?;
    if text.trim_start().starts_with('{') {
        let mut cfg = config::parse_json_config(&text)
            .with_context(|| format!("parsing sing-box JSON config '{}'", path.display()))?;
        apply_cli_inbound_overrides(&mut cfg, socks, http, mixed, tun, tun_name, auto_route);
        return Ok(cfg);
    }

    let raw_link = first_link_in_text(&text)
        .with_context(|| format!("no vless://, vmess://, trojan://, ss://, or sing-box JSON config found in '{}'", path.display()))?;
    default_inbounds(&mut socks, &mut http);
    let link = ProxyLink::parse(&raw_link)?;
    CoreConfig::from_proxy_link(&link, socks, http, mixed, tun, tun_name, auto_route)
}

fn row(name: &str, st: &Stats) {
    let f = |v: Option<f64>| v.map(|x| format!("{x:.0} ms")).unwrap_or_else(|| "-".into());
    println!(
        "  {name:<14} {:>9} {:>9} {:>9}  {:>6.1}%",
        f(st.avg()),
        f(st.min()),
        f(st.jitter()),
        st.loss_pct()
    );
}

#[tokio::main]
async fn main() {
    if let Err(err) = run_main().await {
        log_fatal!("core", "{}", format_error_chain(&err));
        std::process::exit(1);
    }
}

async fn run_main() -> Result<()> {
    // Handle Windows one-time UAC elevation service flags before clap requires a subcommand
    let raw_args: Vec<String> = std::env::args().collect();
    if raw_args.iter().any(|a| a == "--service-worker") {
        return elevate::run_elevation_service();
    }
    if raw_args.iter().any(|a| a == "--install-service") {
        return elevate::install_elevation_service();
    }

    let mut cli = Cli::parse();

    // Unwrap password-encrypted `slipnet-bundle-enc://` bundles before dispatch
    let mut decrypted_bundle_text: Option<String> = None;
    if let Some(ref raw_cfg) = cli.config {
        if config::share_link::is_slipnet_bundle_enc(raw_cfg) {
            let pw = read_slipnet_bundle_password(cli.slipnet_password.as_deref())?;
            let plain = config::share_link::decrypt_slipnet_bundle(raw_cfg, &pw)?;
            let selected = select_raw_link_from_bundle(&plain, cli.sub_node.as_deref())?;
            decrypted_bundle_text = Some(plain);
            cli.config = Some(selected);
        }
    }

    if let Some(ref lp) = cli.elevate_log_pipe {
        elevate::attach_elevated_session(lp, cli.elevate_ctl_pipe.as_deref(), cli.elevate_color);
    }

    let mut base_log = LogConfig::default();
    if let Some(ref lvl) = cli.log_level {
        base_log.level = LogLevel::parse(lvl)?;
    }
    if let Some(ref fmt) = cli.log_format {
        base_log.format = LogFormat::parse(fmt)?;
    }
    if let Some(ref path) = cli.log_file {
        base_log.output = Some(path.clone());
    }
    if cli.no_color {
        base_log.color = false;
    }
    log::init(&base_log)?;

    let sub_opts = SubscriptionOptions {
        headers: cli.sub_headers,
        node: cli.sub_node,
        timeout: Duration::from_secs_f64(cli.timeout.max(5.0)),
    };

    match cli.cmd {
        Cmd::Run => {
            let mut core_cfg = load_core_config(
                cli.config,
                &sub_opts,
                cli.socks,
                cli.http,
                cli.mixed,
                cli.tun,
                cli.tun_name,
                !cli.no_auto_route,
            )
            .await?;
            apply_system_proxy_flag(&mut core_cfg, cli.system_proxy);
            if cli.geoshield {
                core_cfg.geoshield.enabled = true;
                core_cfg.geoshield.preset = cli.geoshield_preset.filter(|s| !s.trim().is_empty());
                core_cfg.geoshield.bridge_port = cli.geoshield_port;
                core_cfg.geoshield.bridge_enabled = cli.geoshield_port > 0;
                core_cfg.geoshield.sync_timezone = !cli.geoshield_no_tz;
                core_cfg.geoshield.sync_locale = !cli.geoshield_no_locale;
                core_cfg.geoshield.spoof_location = !cli.geoshield_no_location;
                core_cfg.geoshield.webrtc_protection = !cli.geoshield_no_webrtc;
                core_cfg.geoshield.webrtc_strict = !cli.geoshield_webrtc_standard;
                core_cfg.geoshield.dns_doh_protection = !cli.geoshield_no_doh;
                core_cfg.geoshield.block_ipv6_leak = !cli.geoshield_no_ipv6_block;
                core_cfg.geoshield.kill_switch = !cli.geoshield_no_kill_switch;
                core_cfg.geoshield.poll_interval_secs = cli.geoshield_poll.clamp(15, 600);
            }
            // CLI log flags override JSON config log settings when explicitly provided.
            if let Some(ref lvl) = cli.log_level {
                core_cfg.log.level = LogLevel::parse(lvl)?;
            }
            if let Some(ref fmt) = cli.log_format {
                core_cfg.log.format = LogFormat::parse(fmt)?;
            }
            if let Some(ref path) = cli.log_file {
                core_cfg.log.output = Some(path.clone());
            }
            if cli.no_color {
                core_cfg.log.color = false;
            }
            log::init(&core_cfg.log)?;

            // Auto-elevate when TUN or GeoShield is enabled (Linux: sudo -> su root fallback; Windows: hidden UAC + named-pipe relay)
            let needs_tun = core_cfg
                .inbounds
                .iter()
                .any(|i| matches!(i, config::InboundConfig::Tun { .. }));
            let needs_geoshield = core_cfg.geoshield.enabled;
            if needs_tun || needs_geoshield {
                if let Some(code) = elevate::ensure_privileges(needs_tun, needs_geoshield)? {
                    std::process::exit(code);
                }
            }

            // Auto-calibrate in-memory UTC clock offset (Linux & Windows, no root)
            // before starting proxy/TUN so OS clock skew never breaks VMess/REALITY/SS-2022.
            common::calibrate_clock_offset(None).await;

            inbound::run_core(core_cfg).await
        }
        Cmd::GenConfig => {
            let link = load_proxy_link(cli.config, &sub_opts).await?;
            let socks = cli
                .socks
                .or_else(|| cli.mixed.is_none().then(|| "127.0.0.1:1080".parse().unwrap()));
            let http = cli
                .http
                .or_else(|| cli.mixed.is_none().then(|| "127.0.0.1:8080".parse().unwrap()));
            let mut cfg = CoreConfig::from_proxy_link(
                &link,
                socks,
                http,
                cli.mixed,
                cli.tun,
                cli.tun_name,
                !cli.no_auto_route,
            )?;
            apply_system_proxy_flag(&mut cfg, cli.system_proxy);
            println!("{}", config::to_singbox_json_pretty(&cfg)?);
            Ok(())
        }
        Cmd::Sub => {
            let url = cli.config.context(
                "no subscription URL given: use `rcore sub -c \"https://sub.example.com/...\"`",
            )?;
            if !is_subscription_url(&url) {
                anyhow::bail!(
                    "`rcore sub` expects an http:// or https:// subscription URL (got '{url}')"
                );
            }
            let sub = fetch_subscription(&url, &sub_opts).await?;
            sub.print_summary()?;
            Ok(())
        }
        Cmd::Info => {
            let (links, skipped) = if let Some(ref bundle_plain) = decrypted_bundle_text {
                let all = all_links_in_text(bundle_plain);
                if all.is_empty() {
                    anyhow::bail!("decrypted slipnet-bundle-enc:// bundle contains no supported proxy links");
                }
                (select_from_links(all, sub_opts.node.as_deref())?, 0)
            } else {
                load_proxy_links(cli.config, &sub_opts).await?
            };
            let total = links.len();
            if total == 1 {
                links[0].print_info();
            } else {
                for (idx, link) in links.iter().enumerate() {
                    if idx > 0 {
                        println!();
                    }
                    println!("[{}/{}]", idx + 1, total);
                    link.print_info();
                }
            }
            if skipped > 0 {
                println!(
                    "\n(note: skipped {skipped} unsupported or malformed link(s))"
                );
            }
            Ok(())
        }
        Cmd::Geoshield { action } => {
            match action {
                GeoShieldCmd::Presets => {
                    geoshield::print_presets();
                }
                GeoShieldCmd::Restore => {
                    if geoshield::os_shield::has_active_snapshot() {
                        if let Some(code) = elevate::ensure_privileges(false, true)? {
                            std::process::exit(code);
                        }
                    }
                    if geoshield::os_shield::recover_stale_geoshield() {
                        println!("GeoShield: restored original OS timezone, locale, and browser policies.");
                    } else {
                        println!("GeoShield: no active snapshot found (OS settings are already clean).");
                    }
                }
                GeoShieldCmd::Check => {
                    let outbound = if cli.config.is_some() {
                        let link = load_proxy_link(cli.config, &sub_opts).await?;
                        let ctx = Ctx::new(
                            link,
                            Duration::from_secs_f64(cli.timeout),
                            Duration::from_secs_f64(cli.interval),
                        )
                        .await?;
                        Some(ctx.outbound)
                    } else {
                        None
                    };
                    geoshield::run_leak_check(outbound).await;
                }
            }
            Ok(())
        }
        Cmd::Dnc {
            domains,
            pubkey,
            resolvers,
            direct,
            tcp_resolver,
            cache,
            psk,
            listen,
            fake_dns,
            forward,
            hunt,
            scan,
            pps,
            carrier,
            stealth,
            full_tag,
            tui,
        } => {
            if cli.tun {
                if let Some(code) = elevate::ensure_privileges(true, false)? {
                    std::process::exit(code);
                }
            }
            let effective_hunt = hunt || !scan.is_empty();
            let fake_pool = fake_dns.map(|_| outbound::dnstunnel::dnc::fakeip::FakeIpPool::new());

            let (default_route4, default_route6) = if cli.tun && !cli.no_auto_route {
                let r4 = inbound::tun::net::detect_default_route()
                    .ok()
                    .and_then(|s| s.default);
                let r6 = inbound::tun::net::detect_default_route6()
                    .ok()
                    .and_then(|s| s.default);
                (r4, r6)
            } else {
                (None, None)
            };
            let bind_iface = default_route4
                .as_ref()
                .or(default_route6.as_ref())
                .map(|d| d.iface_name.clone())
                .filter(|s| !s.is_empty());

            let mut bypass_ips = Vec::new();
            let mut dnc_ob = outbound::dnstunnel::DncOutbound::new(
                "proxy".into(),
                domains.clone(),
                &pubkey,
                &resolvers,
                direct.as_deref(),
                tcp_resolver.as_deref(),
                psk.as_deref(),
                &carrier,
                stealth,
                full_tag,
                effective_hunt,
                scan,
                pps,
                cache,
                tui,
                bind_iface.clone(),
                &mut bypass_ips,
            )
            .await?;
            if let Some(ref pool) = fake_pool {
                dnc_ob = dnc_ob.with_fakeip(pool.clone());
            }
            dnc_ob.start_background().await;
            let dnc_arc: std::sync::Arc<dyn outbound::Outbound> = std::sync::Arc::new(dnc_ob);

            let (sd_tx, sd_rx) = tokio::sync::watch::channel(false);
            let mut handles = Vec::new();

            if let (Some(fd_addr), Some(pool)) = (fake_dns, fake_pool) {
                handles.push(
                    outbound::dnstunnel::dnc::fakeip::spawn_fake_dns_server(
                        fd_addr,
                        pool,
                        sd_rx.clone(),
                    )
                    .await?,
                );
            }

            if let Some(ref fwd_spec) = forward {
                let (fwd_host, fwd_port) = fwd_spec
                    .rsplit_once(':')
                    .and_then(|(h, p)| Some((h.trim_matches(|c| c == '[' || c == ']').to_string(), p.parse::<u16>().ok()?)))
                    .ok_or_else(|| anyhow::anyhow!("invalid --forward '{fwd_spec}' (expected host:port)"))?;
                let listener = tokio::net::TcpListener::bind(listen)
                    .await
                    .with_context(|| format!("binding DNC --forward listener on {listen}"))?;
                log_info!(
                    "dnc/forward",
                    "forwarding TCP {listen} -> {fwd_host}:{fwd_port} over DNC"
                );
                let ob_fwd = dnc_arc.clone();
                let mut sd_fwd = sd_rx.clone();
                handles.push(tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            _ = sd_fwd.changed() => break,
                            res = listener.accept() => {
                                let Ok((mut local, _peer)) = res else { continue };
                                let ob_c = ob_fwd.clone();
                                let tgt = common::TargetAddr::from_host_port(&fwd_host, fwd_port);
                                tokio::spawn(async move {
                                    if let Ok(mut remote) = ob_c.connect_tcp(&tgt).await {
                                        let _ = tokio::io::copy_bidirectional(&mut local, &mut remote).await;
                                    }
                                });
                            }
                        }
                    }
                }));
            } else {
                let mut ob_map: std::collections::HashMap<String, std::sync::Arc<dyn outbound::Outbound>> =
                    std::collections::HashMap::new();
                ob_map.insert("proxy".into(), dnc_arc.clone());
                ob_map.insert(
                    "direct".into(),
                    std::sync::Arc::new(outbound::direct::DirectOutbound::new(
                        "direct".into(),
                        bind_iface,
                    )),
                );
                let route_cfg = config::RouteConfig::default();
                let router = std::sync::Arc::new(router::Router::new(
                    &route_cfg,
                    ob_map,
                    std::collections::HashMap::new(),
                    bypass_ips.clone(),
                    Some("direct".into()),
                )?);
                let r_mixed = router.clone();
                let sd_mixed = sd_rx.clone();
                handles.push(tokio::spawn(async move {
                    if let Err(e) = inbound::mixed::serve(listen, r_mixed, None, sd_mixed).await {
                        log_error!("dnc/mixed", "listener error: {e:#}");
                    }
                }));

                if cli.tun {
                    let tun_opts = inbound::tun::TunOptions {
                        interface_name: cli.tun_name,
                        address: std::net::Ipv4Addr::new(172, 19, 0, 1),
                        prefix: 30,
                        address6: std::net::Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 1),
                        prefix6: 126,
                        mtu: 1500,
                        auto_route: !cli.no_auto_route,
                        hijack_dns: true,
                        dns_servers: vec![
                            "1.1.1.1:53".parse().unwrap(),
                            "8.8.8.8:53".parse().unwrap(),
                        ],
                        dns_cfg: config::DnsConfig::default(),
                    };
                    let r_tun = router.clone();
                    let sd_tun = sd_rx.clone();
                    handles.push(tokio::spawn(async move {
                        if let Err(e) = inbound::tun::serve(
                            tun_opts,
                            r_tun,
                            default_route4,
                            default_route6,
                            bypass_ips,
                            sd_tun,
                        )
                        .await
                        {
                            log_error!("dnc/tun", "TUN error: {e:#}");
                        }
                    }));
                }
            }

            let _sysproxy_guard = if cli.system_proxy && forward.is_none() {
                Some(inbound::sysproxy::SystemProxyGuard::enable(
                    inbound::sysproxy::SystemProxyTarget {
                        http_port: Some(listen.port()),
                        socks_port: Some(listen.port()),
                        http_is_mixed: true,
                    },
                )?)
            } else {
                None
            };

            log_info!(
                "dnc",
                "rcore dnc running (listen={listen}, domains={:?}, hunter={}) — press Ctrl-C to stop",
                domains,
                if effective_hunt { "ON" } else { "off" }
            );
            let _ = tokio::signal::ctrl_c().await;
            drop(_sysproxy_guard);
            if tui {
                eprintln!();
            }
            let _ = sd_tx.send(true);
            for h in handles {
                let _ = h.await;
            }
            Ok(())
        }
        Cmd::DnsScan {
            domain,
            resolvers,
            timeout_ms,
        } => {
            let mut addrs: Vec<SocketAddr> = Vec::new();
            if let Some(ref path) = resolvers {
                let txt = std::fs::read_to_string(path)
                    .with_context(|| format!("reading resolvers file '{path}'"))?;
                for line in txt.lines() {
                    let t = line.trim();
                    if t.is_empty() || t.starts_with('#') {
                        continue;
                    }
                    if let Ok(sa) = t.parse::<SocketAddr>() {
                        addrs.push(sa);
                    } else if let Ok(ip) = t.parse::<std::net::IpAddr>() {
                        addrs.push(SocketAddr::new(ip, 53));
                    }
                }
            } else {
                for &ip_str in outbound::dnstunnel::DEFAULT_SCAN_RESOLVERS {
                    if let Ok(ip) = ip_str.parse::<std::net::IpAddr>() {
                        addrs.push(SocketAddr::new(ip, 53));
                    }
                }
            }
            if addrs.is_empty() {
                anyhow::bail!("no valid DNS resolver IPs to scan");
            }
            println!(
                "Scanning {} DNS resolvers for TXT tunnel reachability to '{}' (timeout {}ms)...",
                addrs.len(),
                domain,
                timeout_ms
            );
            let results = outbound::dnstunnel::scan_resolvers(
                &domain,
                addrs,
                Duration::from_millis(timeout_ms.clamp(200, 15_000)),
            )
            .await;

            println!(
                "\n  {:<22} {:>8}  {:<10}  {}",
                "RESOLVER", "RTT", "STATUS", "DETAIL"
            );
            println!("  {}", "-".repeat(62));
            let mut working: Vec<String> = Vec::new();
            for r in &results {
                let rtt_s = r
                    .rtt_ms
                    .map(|ms| format!("{ms} ms"))
                    .unwrap_or_else(|| "-".into());
                let (status, detail) = if r.has_txt {
                    working.push(r.resolver.to_string());
                    ("TXT-OK", "TXT answer received (tunnel reachable!)".to_string())
                } else if r.rcode == Some(0) {
                    working.push(r.resolver.to_string());
                    ("NOERROR", "NOERROR reply (resolver passes query)".to_string())
                } else if let Some(rc) = r.rcode {
                    ("RCODE", format!("DNS rcode={rc}"))
                } else {
                    ("FAIL", r.error.clone().unwrap_or_else(|| "unreachable".into()))
                };
                println!(
                    "  {:<22} {:>8}  {:<10}  {}",
                    r.resolver, rtt_s, status, detail
                );
            }
            println!();
            if working.is_empty() {
                println!("No working TXT resolvers found for '{domain}'. Try a larger resolver list with `--resolvers <file>` or DoH/DoT.");
            } else {
                let top: Vec<String> = working.into_iter().take(5).collect();
                println!("Recommended resolver parameter (copy into dnstt:// / slipstream://):");
                println!("  resolver={}", top.join(","));
            }
            Ok(())
        }
        cmd => {
            common::calibrate_clock_offset(None).await;
            let link = load_proxy_link(cli.config, &sub_opts).await?;
            let ctx = Ctx::new(
                link,
                Duration::from_secs_f64(cli.timeout),
                Duration::from_secs_f64(cli.interval),
            )
            .await?;
            let n = |d: usize| cli.count.unwrap_or(d);

            match cmd {
                Cmd::Tcping => {
                    tcping::run(&ctx, n(5)).await;
                }
                Cmd::Ping => {
                    icmp::run(&ctx, n(5)).await?;
                }
                Cmd::RealDelay { url } => {
                    real_delay::run(&ctx, &url, n(5)).await?;
                }
                Cmd::Ws { url } => {
                    websocket::run(&ctx, &url, n(5)).await?;
                }
                Cmd::Loss { url } => {
                    let icmp = icmp::run(&ctx, n(30)).await.unwrap_or_else(|e| {
                        println!("  icmp unavailable: {e:#}");
                        Stats::default()
                    });
                    let tcp = tcping::run(&ctx, n(30)).await;
                    let http = real_delay::run(&ctx, &url, n(30).min(15)).await?;
                    println!("\n== Packet loss ==");
                    println!(
                        "  ICMP        {:>6.1}%  ({}/{})",
                        icmp.loss_pct(),
                        icmp.sent - icmp.received(),
                        icmp.sent
                    );
                    println!(
                        "  TCP connect {:>6.1}%  ({}/{})",
                        tcp.loss_pct(),
                        tcp.sent - tcp.received(),
                        tcp.sent
                    );
                    println!(
                        "  Proxy HTTP  {:>6.1}%  ({}/{})",
                        http.loss_pct(),
                        http.sent - http.received(),
                        http.sent
                    );
                }
                Cmd::All { url, ws_url } => {
                    ctx.link.print_info();
                    println!();
                    let tcp = tcping::run(&ctx, n(5)).await;
                    println!();
                    let icmp = icmp::run(&ctx, n(5)).await.unwrap_or_else(|e| {
                        println!("  icmp unavailable: {e:#}");
                        Stats::default()
                    });
                    println!();
                    let real = real_delay::run(&ctx, &url, n(5)).await?;
                    println!();
                    let ws = websocket::run(&ctx, &ws_url, n(5)).await?;

                    println!("\n== Summary: {} ==", ctx.link.name());
                    println!(
                        "  {:<14} {:>9} {:>9} {:>9}  {:>7}",
                        "test", "avg", "min", "jitter", "loss"
                    );
                    row("TCP ping", &tcp);
                    row("ICMP ping", &icmp);
                    row("Real delay", &real);
                    row("WS echo", &ws.messages);
                    match ws.handshake_ms {
                        Some(h) => println!("  WS handshake   {h:.0} ms"),
                        None => println!("  WS handshake   FAILED"),
                    }
                    let verdict = if real.received() > 0 { "WORKING" } else { "NOT WORKING" };
                    println!("  Proxy status   {verdict}");
                }
                Cmd::Run
                | Cmd::GenConfig
                | Cmd::Sub
                | Cmd::Info
                | Cmd::Geoshield { .. }
                | Cmd::Dnc { .. }
                | Cmd::DnsScan { .. } => {
                    unreachable!()
                }
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VMESS_SAMPLE: &str = "vmess://eyJhZGQiOiJwcm94eS5leGFtcGxlLmNvbSIsImFpZCI6IjAiLCJhbHBuIjoiIiwiZnAiOiIiLCJob3N0IjoiIiwiaWQiOiIwMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDEiLCJuZXQiOiJ0Y3AiLCJwYXRoIjoiIiwicG9ydCI6IjQ0MyIsInBzIjoiRXhhbXBsZSBWTWVzcyBOb2RlIiwic2N5IjoiYWVzLTEyOC1nY20iLCJzbmkiOiIiLCJ0bHMiOiIiLCJ0eXBlIjoibm9uZSIsInYiOiIyIn0=";
    const VLESS_SAMPLE: &str = "vless://00000000-0000-4000-8000-000000000001@example.com:443?security=reality&sni=www.microsoft.com&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=abcd&flow=xtls-rprx-vision&type=tcp#VisionTest";

    #[tokio::test]
    async fn run_c_accepts_direct_vmess_and_vless_links() {
        let sub_opts = SubscriptionOptions::default();
        for link in [VMESS_SAMPLE, VLESS_SAMPLE] {
            let cfg = load_core_config(
                Some(link.into()),
                &sub_opts,
                None,
                None,
                None,
                false,
                "rcore0".into(),
                true,
            )
            .await
            .unwrap();
            assert_eq!(cfg.inbounds.len(), 2);
            assert_eq!(cfg.outbounds.len(), 3);
        }
    }

    #[test]
    fn txt_file_ignores_comments_and_blanks() {
        let txt = format!("\n# example server\n  \n{VLESS_SAMPLE}\n");
        assert_eq!(first_link_in_text(&txt).as_deref(), Some(VLESS_SAMPLE));
    }

    #[test]
    fn cli_accepts_c_on_every_subcommand() {
        for sub in [
            "run",
            "gen-config",
            "sub",
            "info",
            "tcping",
            "ping",
            "real-delay",
            "ws",
            "loss",
            "all",
        ] {
            let parsed = Cli::try_parse_from(["rcore", sub, "-c", VLESS_SAMPLE]);
            assert!(parsed.is_ok(), "`rcore {sub} -c ...` failed: {:?}", parsed.err());
        }
    }

    #[test]
    fn cli_accepts_subscription_header_presets_and_custom_headers() {
        let parsed = Cli::try_parse_from([
            "rcore",
            "run",
            "-c",
            "https://sub.example.com/token",
            "--sub-header",
            "sing-box",
            "-H",
            "X-Custom: abc",
            "--sub-node",
            "2",
        ])
        .unwrap();
        assert_eq!(parsed.sub_headers, vec!["sing-box", "X-Custom: abc"]);
        assert_eq!(parsed.sub_node.as_deref(), Some("2"));
    }

    #[tokio::test]
    async fn inline_singbox_json_string_works_for_run_and_probes() {
        let sub_opts = SubscriptionOptions::default();
        let sb_json = r#"{
            "log": { "level": "error" },
            "inbounds": [
                { "type": "tun", "tag": "tun-in", "address": ["172.18.0.1/30", "fdfe:dcba:9876::1/126"], "auto_route": true }
            ],
            "outbounds": [
                { "type": "vmess", "tag": "proxy-out", "server": "proxy.example.com", "server_port": 443, "uuid": "00000000-0000-4000-8000-000000000001" },
                { "type": "direct", "tag": "direct-out" }
            ],
            "route": {
                "rules": [
                    { "action": "sniff" },
                    { "port": 53, "action": "hijack-dns" },
                    { "ip_is_private": true, "action": "route", "outbound": "direct-out" },
                    { "rule_set": ["geoip-local", "geosite-local"], "action": "route", "outbound": "direct-out" }
                ],
                "default_http_client": "rule-set-client",
                "rule_set": [
                    { "type": "remote", "tag": "geoip-local", "format": "binary", "url": "https://rules.example.com/geoip.srs" },
                    { "type": "remote", "tag": "geosite-local", "format": "binary", "url": "https://rules.example.com/geosite.srs" }
                ]
            },
            "http_clients": [
                { "tag": "rule-set-client", "detour": "proxy-out" }
            ]
        }"#;

        // Works for `rcore run -c '{...}'` (even if --tun is also passed, doesn't duplicate TUN)
        let cfg = load_core_config(
            Some(sb_json.into()),
            &sub_opts,
            None,
            None,
            None,
            true,
            "rcore0".into(),
            true,
        )
        .await
        .unwrap();
        assert_eq!(cfg.inbounds.len(), 1);
        assert_eq!(cfg.route.rule_sets.len(), 2);

        // Works for probes (`rcore info -c '{...}'`, `rcore real-delay -c '{...}'`)
        let link = load_proxy_link(Some(sb_json.into()), &sub_opts).await.unwrap();
        assert_eq!(link.address(), "proxy.example.com");
        assert_eq!(link.port(), 443);
    }

    #[test]
    fn help_output_includes_tun_and_inbound_options() {
        use clap::CommandFactory;
        let help = Cli::command().render_help().to_string();
        for needle in [
            "--tun",
            "--socks",
            "--http",
            "--mixed",
            "--tun-name",
            "--no-auto-route",
            "rcore info",
            "rcore sub",
            "--sub-node",
        ] {
            assert!(help.contains(needle), "top-level --help missing '{needle}':\n{help}");
        }
        // Verify --tun and --system-proxy work both before and after `run`
        let p1 = Cli::try_parse_from(["rcore", "run", "-c", VLESS_SAMPLE, "--tun", "--system-proxy"]).unwrap();
        assert!(p1.tun);
        assert!(p1.system_proxy);
        let p2 = Cli::try_parse_from(["rcore", "--tun", "--system-proxy", "run", "-c", VLESS_SAMPLE]).unwrap();
        assert!(p2.tun);
        assert!(p2.system_proxy);
    }

    #[test]
    fn cli_dnc_subcommand_accepts_all_dnc_client_flags() {
        let pk = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let psk = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
        let parsed = Cli::try_parse_from([
            "rcore",
            "dnc",
            "-d",
            "t1.example.com,t2.example.com",
            "-p",
            pk,
            "-r",
            "8.8.8.8:53,1.1.1.1:53",
            "--direct",
            "203.0.113.10:53",
            "--tcp-resolver",
            "1.1.1.1:53",
            "--cache",
            "resolvers.txt",
            "--psk",
            psk,
            "-s",
            "127.0.0.1:1080",
            "--fake-dns",
            "127.0.0.1:5353",
            "--forward",
            "127.0.0.1:22",
            "--hunt",
            "--scan",
            "198.51.100.0/24,203.0.113.0/24",
            "--pps",
            "450",
            "--carrier",
            "aaaa",
            "--stealth",
            "--full-tag",
            "--tui",
        ])
        .unwrap();
        match parsed.cmd {
            Cmd::Dnc {
                domains,
                pubkey,
                resolvers,
                direct,
                tcp_resolver,
                cache,
                psk: parsed_psk,
                listen,
                fake_dns,
                forward,
                hunt,
                scan,
                pps,
                carrier,
                stealth,
                full_tag,
                tui,
            } => {
                assert_eq!(domains, vec!["t1.example.com", "t2.example.com"]);
                assert_eq!(pubkey, pk);
                assert_eq!(resolvers, vec!["8.8.8.8:53", "1.1.1.1:53"]);
                assert_eq!(direct.as_deref(), Some("203.0.113.10:53"));
                assert_eq!(tcp_resolver.as_deref(), Some("1.1.1.1:53"));
                assert_eq!(cache.as_deref(), Some("resolvers.txt"));
                assert_eq!(parsed_psk.as_deref(), Some(psk));
                assert_eq!(listen, "127.0.0.1:1080".parse::<SocketAddr>().unwrap());
                assert_eq!(fake_dns, Some("127.0.0.1:5353".parse::<SocketAddr>().unwrap()));
                assert_eq!(forward.as_deref(), Some("127.0.0.1:22"));
                assert!(hunt);
                assert_eq!(scan, vec!["198.51.100.0/24", "203.0.113.0/24"]);
                assert_eq!(pps, 450.0);
                assert_eq!(carrier, "aaaa");
                assert!(stealth);
                assert!(full_tag);
                assert!(tui);
            }
            _ => panic!("expected Cmd::Dnc"),
        }
    }
}
