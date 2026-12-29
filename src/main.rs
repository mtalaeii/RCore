mod common;
mod completions;
mod config;
mod elevate;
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
use clap::{CommandFactory, Parser, Subcommand, ValueHint};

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
    about = "Pure-Rust proxy core (VLESS+REALITY+Vision, VMess, WS/gRPC/HTTPUpgrade, SOCKS5, HTTP, Mixed, Linux/Windows TUN, sing-box JSON, .srs rule-sets, subscriptions) and diagnostics",
    after_help = "\
Subcommand-specific options (run `rcore <COMMAND> --help` for full details):
  run         --socks <ADDR>  --http <ADDR>  --mixed <ADDR>  --tun  --tun-name <NAME>  --no-auto-route
  gen-config  --socks <ADDR>  --http <ADDR>  --tun  --tun-name <NAME>
  completions [SHELL]  --install
  real-delay  --url <URL>
  ws          --url <URL>
  loss        --url <URL>
  all         --url <URL>  --ws-url <URL>

Examples:
  # Enable shell Tab auto-completion (Bash, Zsh, Fish, PowerShell)
  rcore completions --install
  rcore completions bash --install

  # Run SOCKS5 (:1080) + HTTP (:8080), Mixed port, or full system TUN
  rcore run        -c \"vless://...\"
  rcore run        -c \"vless://...\" --tun
  rcore run        -c config.json --tun --tun-name rcore0
  rcore run        -c config.json --mixed 127.0.0.1:10808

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
    /// Config source: `vless://` or `vmess://` link, subscription URL (`http://`/`https://`), inline sing-box JSON, `.txt` links file, or sing-box `.json` file [env: RCORE_LINK]
    #[arg(
        short = 'c',
        long = "config",
        visible_short_alias = 'l',
        visible_alias = "link",
        env = "RCORE_LINK",
        global = true,
        hide_env_values = true,
        value_hint = ValueHint::FilePath
    )]
    config: Option<String>,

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
    #[arg(long = "log-file", global = true, value_hint = ValueHint::FilePath)]
    log_file: Option<String>,

    /// Disable ANSI colors in log output
    #[arg(long = "no-color", global = true)]
    no_color: bool,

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
    Run {
        /// Listen address for SOCKS5 proxy (e.g. 127.0.0.1:1080)
        #[arg(long)]
        socks: Option<SocketAddr>,

        /// Listen address for HTTP/HTTPS proxy (e.g. 127.0.0.1:8080)
        #[arg(long)]
        http: Option<SocketAddr>,

        /// Listen address for Mixed SOCKS5+HTTP proxy on one port (e.g. 127.0.0.1:10808)
        #[arg(long)]
        mixed: Option<SocketAddr>,

        /// Enable complete system tunnel (Linux TUN / Windows Wintun + pure-Rust smoltcp stack + DNS hijack)
        #[arg(long)]
        tun: bool,

        /// TUN interface name
        #[arg(long, default_value = "rcore0")]
        tun_name: String,

        /// Disable automatic route installation when --tun is enabled
        #[arg(long)]
        no_auto_route: bool,
    },
    /// Generate a `sing-box`-compatible JSON config from `-c` and print to stdout
    #[command(
        after_help = "\
Examples:
  rcore gen-config -c \"vless://...\" > config.json
  rcore gen-config -c \"vless://...\" --tun > config.json
  rcore gen-config -c \"https://sub.example.com/token\" --sub-node 2 --tun > config.json"
    )]
    GenConfig {
        /// SOCKS5 inbound listen address in generated config
        #[arg(long, default_value = "127.0.0.1:1080")]
        socks: SocketAddr,
        /// HTTP inbound listen address in generated config
        #[arg(long, default_value = "127.0.0.1:8080")]
        http: SocketAddr,
        /// Include a dual-stack TUN inbound (auto_route + DNS hijack) in generated config
        #[arg(long)]
        tun: bool,
        /// TUN interface name in generated config (used with --tun)
        #[arg(long, default_value = "rcore0")]
        tun_name: String,
    },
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
        #[arg(long, default_value = real_delay::DEFAULT_URL, value_hint = ValueHint::Url)]
        url: String,
    },
    /// WebSocket echo through the proxy
    Ws {
        /// Target ws:// or wss:// echo URL to test through the proxy
        #[arg(long, default_value = websocket::DEFAULT_URL, value_hint = ValueHint::Url)]
        url: String,
    },
    /// Packet-loss focused run (ICMP + TCP + proxy requests)
    Loss {
        /// Target HTTP(S) URL for proxy request loss check
        #[arg(long, default_value = real_delay::DEFAULT_URL, value_hint = ValueHint::Url)]
        url: String,
    },
    /// Run every diagnostic probe and print a summary
    All {
        /// Target HTTP(S) URL for real-delay and loss probes
        #[arg(long, default_value = real_delay::DEFAULT_URL, value_hint = ValueHint::Url)]
        url: String,
        /// Target ws:// or wss:// URL for WebSocket echo probe
        #[arg(long, default_value = websocket::DEFAULT_URL, value_hint = ValueHint::Url)]
        ws_url: String,
    },
    /// Generate or install shell Tab auto-completion (bash, zsh, fish, powershell, elvish)
    #[command(
        after_help = "\
Examples:
  rcore completions --install
  rcore completions bash --install
  rcore completions zsh --install
  rcore completions fish --install
  rcore completions powershell --install
  rcore completions bash > ~/.local/share/bash-completion/completions/rcore"
    )]
    Completions {
        /// Target shell (auto-detected when --install is passed)
        #[arg(value_enum)]
        shell: Option<clap_complete::Shell>,

        /// Install completions automatically for the shell
        #[arg(long)]
        install: bool,
    },
}

fn first_link_in_text(text: &str) -> Option<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .find(|l| ProxyLink::is_share_link(l))
        .map(String::from)
}

async fn load_proxy_link(
    arg: Option<String>,
    sub_opts: &SubscriptionOptions,
) -> Result<ProxyLink> {
    let raw = arg.context(
        "no config given: use -c \"vless://...\", -c \"vmess://...\", -c \"https://sub...\", -c '{...}', -c links.txt, -c config.json, or RCORE_LINK",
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
        anyhow::bail!("no vless or vmess outbound found in inline sing-box JSON config");
    }
    let path_str = trimmed.strip_prefix('@').unwrap_or(trimmed);
    let text = std::fs::read_to_string(path_str)
        .with_context(|| format!("reading {path_str} (or pass a vless:// / vmess:// link, subscription URL, or sing-box JSON)"))?;
    if text.trim_start().starts_with('{') {
        let core = config::parse_json_config(&text)
            .with_context(|| format!("parsing sing-box JSON config {path_str}"))?;
        for ob in &core.outbounds {
            if let Some(link) = ProxyLink::from_outbound_config(ob)? {
                return Ok(link);
            }
        }
        anyhow::bail!("no vless or vmess outbound found in sing-box JSON config {path_str}");
    }
    let link = first_link_in_text(&text)
        .with_context(|| format!("no vless:// or vmess:// link found in {path_str}"))?;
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
        });
    }
    if let Some(listen) = http {
        cfg.inbounds.push(InboundConfig::Http {
            tag: "cli-http-in".into(),
            listen,
            auth: None,
        });
    }
    if let Some(listen) = mixed {
        cfg.inbounds.push(InboundConfig::Mixed {
            tag: "cli-mixed-in".into(),
            listen,
            auth: None,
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
        });
        cfg.inbounds.push(InboundConfig::Http {
            tag: "http-in".into(),
            listen: "127.0.0.1:8080".parse().unwrap(),
            auth: None,
        });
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
        "no config given: use `-c \"vless://...\"`, `-c \"vmess://...\"`, `-c \"https://sub...\"`, `-c '{...}'`, `-c links.txt`, or `-c config.json`",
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
        .with_context(|| format!("no vless://, vmess://, or sing-box JSON config found in '{}'", path.display()))?;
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
    let cli = Cli::parse();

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
        Cmd::Run {
            socks,
            http,
            mixed,
            tun,
            tun_name,
            no_auto_route,
        } => {
            let mut core_cfg = load_core_config(
                cli.config,
                &sub_opts,
                socks,
                http,
                mixed,
                tun,
                tun_name,
                !no_auto_route,
            )
            .await?;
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

            // Auto-elevate when TUN is configured (Linux: sudo -> su root fallback; Windows: UAC prompt)
            let needs_tun = core_cfg
                .inbounds
                .iter()
                .any(|i| matches!(i, config::InboundConfig::Tun { .. }));
            if needs_tun {
                if let Some(code) = elevate::ensure_tun_privileges()? {
                    std::process::exit(code);
                }
            }

            inbound::run_core(core_cfg).await
        }
        Cmd::GenConfig {
            socks,
            http,
            tun,
            tun_name,
        } => {
            let link = load_proxy_link(cli.config, &sub_opts).await?;
            let cfg = CoreConfig::from_proxy_link(
                &link,
                Some(socks),
                Some(http),
                None,
                tun,
                tun_name,
                true,
            )?;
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
        Cmd::Completions { shell, install } => {
            let target_shell = match shell {
                Some(s) => s,
                None if install => completions::detect_shell().context(
                    "could not auto-detect your shell; pass one explicitly, e.g. `rcore completions bash --install` (bash, zsh, fish, powershell, elvish)",
                )?,
                None => anyhow::bail!(
                    "specify a shell (`bash`, `zsh`, `fish`, `powershell`, `elvish`) or pass `--install` to auto-detect (e.g. `rcore completions --install`)"
                ),
            };
            let mut cmd = Cli::command();
            if install {
                completions::install(target_shell, &mut cmd)?;
            } else {
                use std::io::Write;
                let script = completions::generate_script(target_shell, &mut cmd);
                std::io::stdout().write_all(&script)?;
            }
            Ok(())
        }
        cmd => {
            let link = load_proxy_link(cli.config, &sub_opts).await?;
            if let Cmd::Info = cmd {
                link.print_info();
                return Ok(());
            }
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
                Cmd::Run { .. }
                | Cmd::GenConfig { .. }
                | Cmd::Sub
                | Cmd::Info
                | Cmd::Completions { .. } => unreachable!(),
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
    fn help_output_includes_subcommand_flags_and_info_examples() {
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
            "completions",
            "--sub-node",
        ] {
            assert!(help.contains(needle), "top-level --help missing '{needle}':\n{help}");
        }
    }

    #[test]
    fn completions_subcommand_parses_and_generates_for_all_shells() {
        assert!(Cli::try_parse_from(["rcore", "completions", "--install"]).is_ok());
        assert!(Cli::try_parse_from(["rcore", "completions", "bash"]).is_ok());
        assert!(Cli::try_parse_from(["rcore", "completions", "powershell", "--install"]).is_ok());

        for shell in [
            clap_complete::Shell::Bash,
            clap_complete::Shell::Zsh,
            clap_complete::Shell::Fish,
            clap_complete::Shell::PowerShell,
            clap_complete::Shell::Elvish,
        ] {
            let mut cmd = Cli::command();
            let script = String::from_utf8(completions::generate_script(shell, &mut cmd)).unwrap();
            assert!(!script.is_empty(), "empty completion script for {shell}");
            assert!(script.contains("sub"), "missing 'sub' subcommand in {shell} script");
            assert!(script.contains("tun"), "missing 'tun' flag in {shell} script");
        }
    }
}
