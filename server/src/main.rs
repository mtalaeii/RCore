//! `rcore-server`: 100% pure-Rust multi-protocol proxy server core + embedded Web GUI panel.
//!
//! Features:
//! - VLESS (+ XTLS-RPRX-Vision + post-quantum XTLS REALITY), VMess AEAD (+ ChunkMasking),
//!   Trojan (+ fallback), Shadowsocks 2022 (SIP022 BLAKE3 + EIH), and Hysteria2 QUIC (+ Salamander)
//! - Single-port L4/L7 Multiplexer (share `:443` across multiple REALITY, TLS, WS, gRPC & Trojan configs)
//! - Native instant (< 1 ms) Public IP limiting, HWID device binding, and Linux BPF TCP-SYN `TSval`
//!   behind-NAT device clustering + per-user QoS speed limits
//! - Embedded single-binary PasarGuard-style Web GUI Panel & Universal Subscription Server
//!   (Base64, ClashMeta YAML, strict `sing-box` 1.11+ JSON)

mod inbound;
mod install;
mod limiter;
mod model;
mod net_util;
mod panel;
mod store;
mod syn_fp;
mod transport;

use std::path::PathBuf;
use std::time::Duration;

use anyhow::Result;
use clap::{Parser, Subcommand};

use crate::inbound::ServerContext;
use crate::install::DEFAULT_DATA_DIR;
use crate::limiter::RuntimeLimiter;
use crate::store::{generate_reality_keypair, generate_short_id, generate_ss2022_key, Store};
use crate::syn_fp::SynTracker;
use crate::transport::mux::ServerEngine;

#[derive(Parser)]
#[command(
    name = "rcore-server",
    version,
    about = "100% pure-Rust proxy server core & embedded Web GUI panel (completely standalone)"
)]
struct Cli {
    /// Directory storing `state.json` and optional TLS certificates
    #[arg(long, global = true, default_value = DEFAULT_DATA_DIR)]
    data_dir: PathBuf,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Run the proxy server core + embedded Web GUI panel (default)
    Serve {
        /// Override Web GUI panel listen port
        #[arg(long)]
        panel_port: Option<u16>,
        /// Run headless proxy core only (disable Web GUI panel)
        #[arg(long)]
        no_panel: bool,
    },
    /// Zero-knowledge clean Linux VPS install (copies binary, creates systemd service, prints Panel URL)
    Install {
        /// Optional panel port (default: 2053)
        #[arg(long)]
        panel_port: Option<u16>,
        /// Optional public server domain or IP for generated share links
        #[arg(long)]
        public_host: Option<String>,
        /// Optional initial admin username (default: admin)
        #[arg(long)]
        username: Option<String>,
        /// Optional initial admin password (default: random 16 chars)
        #[arg(long)]
        password: Option<String>,
    },
    /// Remove systemd service and `/usr/local/bin/rcore-server`
    Uninstall {
        /// Also delete the data directory (`state.json`)
        #[arg(long)]
        purge: bool,
    },
    /// Reset Web GUI panel admin username/password
    ResetAdmin {
        #[arg(long)]
        username: Option<String>,
        #[arg(long)]
        password: Option<String>,
    },
    /// Generate cryptographic keys (REALITY X25519 keypair + shortId, UUID, SS-2022 PSK)
    Keygen,
    /// Print current panel URL, inbound summary, and user count
    Info,
}

#[tokio::main]
async fn main() -> Result<()> {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let cli = Cli::parse();
    match cli.command.unwrap_or(Commands::Serve {
        panel_port: None,
        no_panel: false,
    }) {
        Commands::Install {
            panel_port,
            public_host,
            username,
            password,
        } => install::cmd_install(&cli.data_dir, panel_port, public_host, username, password),
        Commands::Uninstall { purge } => install::cmd_uninstall(&cli.data_dir, purge),
        Commands::ResetAdmin { username, password } => {
            install::cmd_reset_admin(&cli.data_dir, username, password)
        }
        Commands::Keygen => {
            let (priv_k, pub_k) = generate_reality_keypair();
            let sid = generate_short_id();
            let uuid = uuid::Uuid::new_v4();
            let ss128 = generate_ss2022_key("2022-blake3-aes-128-gcm");
            let ss256 = generate_ss2022_key("2022-blake3-aes-256-gcm");
            println!("REALITY Private Key : {priv_k}");
            println!("REALITY Public Key  : {pub_k}");
            println!("REALITY Short ID    : {sid}");
            println!("UUID                : {uuid}");
            println!("SS-2022 128-bit Key : {ss128}");
            println!("SS-2022 256-bit Key : {ss256}");
            Ok(())
        }
        Commands::Info => {
            let (store, _) = Store::load_or_init(&cli.data_dir)?;
            let s = store.snapshot();
            println!("rcore-server v{}", env!("CARGO_PKG_VERSION"));
            println!("  Data dir : {}", store.data_dir().display());
            println!("  Panel    : http://{}:{}{}", s.panel.bind, s.panel.port, s.panel.base_path);
            println!("  Admin    : {}", s.panel.username);
            println!("  Inbounds : {} ({} enabled)", s.inbounds.len(), s.inbounds.iter().filter(|i| i.enabled).count());
            println!("  Users    : {}", s.users.len());
            Ok(())
        }
        Commands::Serve {
            panel_port,
            no_panel,
        } => run_serve(cli.data_dir, panel_port, no_panel).await,
    }
}

async fn run_serve(data_dir: PathBuf, panel_port: Option<u16>, no_panel: bool) -> Result<()> {
    let (store, init_creds) = Store::load_or_init(&data_dir)?;
    if let Some(port) = panel_port {
        store.mutate(|s| s.panel.port = port)?;
    }

    if let Some(c) = init_creds {
        println!("========================================================");
        println!("  Initialized fresh rcore-server state!");
        println!("  Panel URL : http://<SERVER_IP>:{}{}", c.panel_port, c.base_path);
        println!("  Username  : {}", c.username);
        println!("  Password  : {}", c.password);
        println!("========================================================");
    }

    let limiter = RuntimeLimiter::new();
    let syn_tracker = SynTracker::new();
    syn_tracker.start_background();

    let ctx = ServerContext::new(store.clone(), limiter.clone(), syn_tracker);
    let engine = ServerEngine::new(ctx.clone());
    engine.reload().await;

    // Background traffic flush + periodic reset + live quota/expiry enforcer
    let bg_store = store.clone();
    let bg_lim = limiter.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(15));
        loop {
            tick.tick().await;
            bg_lim.flush_to_store(&bg_store);
            bg_lim.enforce_active_quotas(&bg_store);
        }
    });

    if !no_panel {
        let p_ctx = ctx.clone();
        let p_eng = engine.clone();
        tokio::spawn(async move {
            if let Err(e) = panel::run_panel_server(p_ctx, p_eng).await {
                eprintln!("[panel] Web GUI server exited with error: {e:#}");
            }
        });
    }

    wait_for_shutdown().await;
    eprintln!("[rcore-server] shutting down gracefully, flushing traffic stats...");
    engine.shutdown().await;
    limiter.flush_to_store(&store);
    Ok(())
}

async fn wait_for_shutdown() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
