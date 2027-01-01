//! Embedded Web GUI Panel REST API, Multi-Admin RBAC, and Universal Subscription Server.

pub mod sub;

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::watch;
use uuid::Uuid;

use crate::inbound::ServerContext;
use crate::model::{
    now_secs, AdminRecord, GlobalSettings, InboundConfig, IpPolicy, OutboundConfig, Protocol,
    RealitySettings, RegisteredDevice, RemoteNode, ResetStrategy, RoutingConfig, Security,
    ServerState, SubSettings, TlsSettings, Transport, UserRecord, UserTemplate,
};
use crate::store::{
    derive_reality_public_key, generate_random_alnum, generate_random_hex,
    generate_reality_keypair, generate_short_id, generate_ss2022_key, hash_password,
    issue_session_token, verify_password, verify_session_token,
};
use crate::transport::mux::ServerEngine;
use crate::transport::tls::{
    build_panel_tls_acceptor, validate_pem_pair, write_self_signed_pem_in_dir,
};

const PANEL_HTML: &str = include_str!("../../web/index.html");

#[derive(Clone)]
pub struct PanelState {
    pub ctx: Arc<ServerContext>,
    pub engine: Arc<ServerEngine>,
    pub reload_tx: watch::Sender<u64>,
}

impl PanelState {
    pub fn schedule_panel_reload(&self) {
        let tx = self.reload_tx.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(350)).await;
            let next = tx.borrow().wrapping_add(1);
            let _ = tx.send(next);
        });
    }
}

struct AuthedAdmin {
    username: String,
    is_sudo: bool,
}

fn verify_token_str(state: &PanelState, token: &str) -> Result<AuthedAdmin, (StatusCode, Json<Value>)> {
    if token.is_empty() {
        return Err((StatusCode::UNAUTHORIZED, Json(json!({ "error": "unauthorized" }))));
    }
    let (secret, root_user, admins) = state.ctx.store.read(|s| {
        (
            s.panel.jwt_secret.clone(),
            s.panel.username.clone(),
            s.admins.clone(),
        )
    });
    let Some(username) = verify_session_token(&secret, token) else {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "invalid or expired token" })),
        ));
    };
    if username == root_user {
        return Ok(AuthedAdmin {
            username,
            is_sudo: true,
        });
    }
    if let Some(a) = admins.iter().find(|a| a.username == username) {
        return Ok(AuthedAdmin {
            username: a.username.clone(),
            is_sudo: a.is_sudo,
        });
    }
    Err((StatusCode::UNAUTHORIZED, Json(json!({ "error": "admin removed" }))))
}

fn require_auth(state: &PanelState, headers: &HeaderMap) -> Result<AuthedAdmin, (StatusCode, Json<Value>)> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .unwrap_or("");
    verify_token_str(state, token)
}

fn require_sudo(admin: &AuthedAdmin) -> Result<(), (StatusCode, Json<Value>)> {
    if admin.is_sudo {
        Ok(())
    } else {
        Err((
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "sudo admin privilege required" })),
        ))
    }
}

/// Start the embedded Web GUI Panel & Subscription HTTP/HTTPS server with live hot-reload
/// when domain, SSL certificate, port, or base path is updated.
pub async fn run_panel_server(ctx: Arc<ServerContext>, engine: Arc<ServerEngine>) -> anyhow::Result<()> {
    let (reload_tx, mut reload_rx) = watch::channel(0u64);
    let pstate = PanelState {
        ctx: ctx.clone(),
        engine,
        reload_tx,
    };

    loop {
        let panel_cfg = ctx.store.read(|s| s.panel.clone());
        let bind = panel_cfg.bind.clone();
        let port = panel_cfg.port;
        let clean_base = panel_cfg.base_path.trim().trim_end_matches('/').to_string();

        let api_router = Router::new()
            .route("/login", post(api_login))
            .route("/me", get(api_me))
            .route("/stats", get(api_stats))
            .route("/ws", get(api_ws))
            // Inbounds (3x-ui style with nested clients & traffic reset)
            .route("/inbounds", get(api_list_inbounds).post(api_create_inbound))
            .route(
                "/inbounds/:id",
                put(api_update_inbound).delete(api_delete_inbound),
            )
            .route("/inbounds/:id/reset", post(api_reset_inbound_traffic))
            .route("/inbounds/:id/clients", post(api_add_inbound_client))
            // Users
            .route("/users", get(api_list_users).post(api_create_user))
            .route("/users/bulk", post(api_bulk_create_users))
            .route("/users/delete-expired", post(api_delete_expired_users))
            .route("/users/:id", put(api_update_user).delete(api_delete_user))
            .route("/users/:id/reset", post(api_reset_user_traffic))
            .route("/users/:id/revoke-sub", post(api_revoke_user_sub))
            .route("/users/:id/kick", post(api_kick_user))
            .route("/users/:id/kick-ip", post(api_kick_user_ip))
            .route("/users/:id/links", get(api_user_links))
            .route("/users/:id/devices/:hwid", delete(api_revoke_user_device))
            // Templates
            .route("/templates", get(api_list_templates).post(api_create_template))
            .route("/templates/:id", delete(api_delete_template))
            // Admins (RBAC)
            .route("/admins", get(api_list_admins).post(api_create_admin))
            .route("/admins/:id", delete(api_delete_admin))
            // Remote Nodes
            .route("/nodes", get(api_list_nodes).post(api_create_node))
            .route("/nodes/:id", delete(api_delete_node))
            .route("/nodes/:id/ping", post(api_ping_node))
            // Live Connections & Block Events
            .route("/connections", get(api_list_connections))
            .route("/connections/:id/kick", post(api_kick_connection))
            .route("/events", get(api_list_events))
            // Outbounds & Routing
            .route("/outbounds", get(api_list_outbounds).post(api_upsert_outbound))
            .route("/outbounds/:tag", delete(api_delete_outbound))
            .route("/routing", get(api_get_routing).put(api_update_routing))
            // Settings, Domain & SSL Binding, Backup, Keygen
            .route("/settings", get(api_get_settings).put(api_update_settings))
            .route("/ssl/bind", post(api_ssl_bind))
            .route("/ssl/self-signed", post(api_ssl_self_signed))
            .route("/backup/export", get(api_backup_export))
            .route("/backup/import", post(api_backup_import))
            .route("/keygen/reality", post(api_keygen_reality))
            .route("/keygen/uuid", post(api_keygen_uuid))
            .route("/keygen/ss2022", post(api_keygen_ss2022));

        let app = if clean_base.is_empty() || clean_base == "/" {
            Router::new()
                .route("/", get(serve_panel_html))
                .route("/sub/:token", get(serve_subscription))
                .nest("/api", api_router)
                .with_state(pstate.clone())
        } else {
            let base_slash = format!("{clean_base}/");
            let base_api = format!("{clean_base}/api");
            Router::new()
                .route(&clean_base, get(serve_panel_html))
                .route(&base_slash, get(serve_panel_html))
                .route("/sub/:token", get(serve_subscription))
                .nest(&base_api, api_router)
                .with_state(pstate.clone())
        };

        let tls_acceptor = if panel_cfg.tls_enabled {
            match build_panel_tls_acceptor(&panel_cfg, ctx.store.data_dir()) {
                Ok(acc) => Some(acc),
                Err(e) => {
                    eprintln!(
                        "[panel] failed to load panel SSL cert ({e:#}); falling back to HTTP so panel stays reachable"
                    );
                    None
                }
            }
        } else {
            None
        };

        let scheme = if tls_acceptor.is_some() { "https" } else { "http" };
        let addr = format!("{bind}:{port}");
        let listener = TcpListener::bind(&addr).await?;
        let display_host = if !panel_cfg.public_host.trim().is_empty() {
            panel_cfg.public_host.trim().to_string()
        } else {
            bind.clone()
        };
        eprintln!(
            "[panel] Web GUI Panel listening on {scheme}://{display_host}:{port}{}",
            if clean_base.is_empty() { "/" } else { &clean_base }
        );
        eprintln!("[panel] Subscription endpoint active at {scheme}://{display_host}:{port}/sub/<token>");

        loop {
            tokio::select! {
                biased;
                res = reload_rx.changed() => {
                    if res.is_err() {
                        return Ok(());
                    }
                    eprintln!("[panel] reloading panel listener for updated domain / SSL / port settings...");
                    break;
                }
                accepted = listener.accept() => {
                    let Ok((tcp, _peer)) = accepted else {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    };
                    let _ = tcp.set_nodelay(true);
                    let app_clone = app.clone();
                    let acc_clone = tls_acceptor.clone();
                    tokio::spawn(async move {
                        let svc = TowerToHyperService::new(app_clone);
                        if let Some(acc) = acc_clone {
                            if let Ok(tls_stream) = acc.accept(tcp).await {
                                let io = TokioIo::new(tls_stream);
                                let _ = hyper::server::conn::http1::Builder::new()
                                    .serve_connection(io, svc)
                                    .with_upgrades()
                                    .await;
                            }
                        } else {
                            let io = TokioIo::new(tcp);
                            let _ = hyper::server::conn::http1::Builder::new()
                                .serve_connection(io, svc)
                                .with_upgrades()
                                .await;
                        }
                    });
                }
            }
        }
        drop(listener);
    }
}

async fn serve_panel_html() -> Html<&'static str> {
    Html(PANEL_HTML)
}

// ============================================================================
// Auth & Admin RBAC Endpoints
// ============================================================================

#[derive(Deserialize)]
struct LoginReq {
    username: String,
    password: String,
}

async fn api_login(
    State(st): State<PanelState>,
    Json(req): Json<LoginReq>,
) -> impl IntoResponse {
    let snap = st.ctx.store.snapshot();
    // Check root panel admin
    if req.username == snap.panel.username
        && verify_password(&req.password, &snap.panel.password_salt, &snap.panel.password_hash)
    {
        let token = issue_session_token(&snap.panel.jwt_secret, &req.username, 7 * 86_400);
        return (
            StatusCode::OK,
            Json(json!({ "token": token, "username": req.username, "is_sudo": true })),
        );
    }
    // Check multi-admin table
    for a in &snap.admins {
        if a.username == req.username
            && verify_password(&req.password, &a.password_salt, &a.password_hash)
        {
            let token = issue_session_token(&snap.panel.jwt_secret, &a.username, 7 * 86_400);
            return (
                StatusCode::OK,
                Json(json!({ "token": token, "username": a.username, "is_sudo": a.is_sudo })),
            );
        }
    }
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({ "error": "invalid username or password" })),
    )
}

async fn api_me(State(st): State<PanelState>, headers: HeaderMap) -> impl IntoResponse {
    match require_auth(&st, &headers) {
        Ok(a) => (
            StatusCode::OK,
            Json(json!({ "username": a.username, "is_sudo": a.is_sudo })),
        ),
        Err(e) => e,
    }
}

async fn api_list_admins(State(st): State<PanelState>, headers: HeaderMap) -> impl IntoResponse {
    let admin = match require_auth(&st, &headers) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if let Err(e) = require_sudo(&admin) {
        return e;
    }
    let admins: Vec<Value> = st.ctx.store.read(|s| {
        s.admins
            .iter()
            .map(|a| {
                let user_count = s.users.iter().filter(|u| u.admin_owner == a.username).count();
                json!({
                    "id": a.id,
                    "username": a.username,
                    "is_sudo": a.is_sudo,
                    "created_at": a.created_at,
                    "user_count": user_count,
                })
            })
            .collect()
    });
    (StatusCode::OK, Json(json!(admins)))
}

#[derive(Deserialize)]
struct CreateAdminReq {
    username: String,
    password: String,
    #[serde(default)]
    is_sudo: bool,
}

async fn api_create_admin(
    State(st): State<PanelState>,
    headers: HeaderMap,
    Json(req): Json<CreateAdminReq>,
) -> impl IntoResponse {
    let admin = match require_auth(&st, &headers) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if let Err(e) = require_sudo(&admin) {
        return e;
    }
    let uname = req.username.trim().to_string();
    if uname.is_empty() || req.password.len() < 4 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "username required and password >= 4 chars" })),
        );
    }
    let salt = generate_random_hex(16);
    let hash = hash_password(&req.password, &salt);
    let rec = AdminRecord {
        id: Uuid::new_v4().to_string(),
        username: uname.clone(),
        password_salt: salt,
        password_hash: hash,
        is_sudo: req.is_sudo,
        created_at: now_secs(),
    };
    let dup = st.ctx.store.read(|s| {
        s.panel.username == uname || s.admins.iter().any(|a| a.username == uname)
    });
    if dup {
        return (
            StatusCode::CONFLICT,
            Json(json!({ "error": "admin username already exists" })),
        );
    }
    if let Err(e) = st.ctx.store.mutate(|s| s.admins.push(rec.clone())) {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": format!("{e}") })));
    }
    (StatusCode::CREATED, Json(json!({ "id": rec.id, "username": rec.username, "is_sudo": rec.is_sudo })))
}

async fn api_delete_admin(
    State(st): State<PanelState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let admin = match require_auth(&st, &headers) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if let Err(e) = require_sudo(&admin) {
        return e;
    }
    let _ = st.ctx.store.mutate(|s| {
        s.admins
            .retain(|a| a.id != id || a.username == s.panel.username);
    });
    (StatusCode::OK, Json(json!({ "ok": true })))
}

// ============================================================================
// Dashboard & System Metrics
// ============================================================================

fn read_linux_system_metrics() -> (f64, u64, u64) {
    let mut mem_total_kb = 0u64;
    let mut mem_avail_kb = 0u64;
    if let Ok(text) = std::fs::read_to_string("/proc/meminfo") {
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:") {
                mem_total_kb = rest
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
            } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
                mem_avail_kb = rest
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
            }
        }
    }
    let mem_used_mb = mem_total_kb.saturating_sub(mem_avail_kb) / 1024;
    let mem_total_mb = mem_total_kb / 1024;

    let cpu_load_pct = std::fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
        .map(|l| {
            let cores = std::thread::available_parallelism()
                .map(|n| n.get() as f64)
                .unwrap_or(1.0);
            ((l / cores) * 100.0).min(100.0)
        })
        .unwrap_or(0.0);

    (cpu_load_pct, mem_used_mb, mem_total_mb)
}

fn build_stats_json(st: &PanelState) -> Value {
    let now = now_secs();
    let (cpu_pct, mem_used_mb, mem_total_mb) = read_linux_system_metrics();
    let (live_up, live_down) = st.ctx.limiter.total_bytes();
    let (up_bps, down_bps, history) = st.ctx.limiter.throughput_snapshot();
    let online_users = st.ctx.limiter.online_user_count();
    let active_conns = st.ctx.limiter.active_connection_count();
    let uptime_secs = st.ctx.limiter.uptime_secs();
    let nat_sniffer_active = st.ctx.syn_tracker.is_sniffer_active();
    let nat_summary = st.ctx.syn_tracker.summary();

    let (
        total_users,
        active_users,
        on_hold_users,
        limited_users,
        expired_users,
        disabled_users,
        persisted_up,
        persisted_down,
        inbounds_total,
        inbounds_enabled,
        shared_ports,
        nodes_count,
    ) = st.ctx.store.read(|s| {
        let mut active = 0usize;
        let mut on_hold = 0usize;
        let mut limited = 0usize;
        let mut expired = 0usize;
        let mut disabled = 0usize;
        let mut pup = 0u64;
        let mut pdown = 0u64;
        for u in &s.users {
            let (du, dd) = st.ctx.limiter.user_delta(&u.id);
            pup = pup.saturating_add(u.up_bytes).saturating_add(du);
            pdown = pdown.saturating_add(u.down_bytes).saturating_add(dd);
            match u.status(now, du, dd) {
                "active" => active += 1,
                "on_hold" => on_hold += 1,
                "limited" => limited += 1,
                "expired" => expired += 1,
                _ => disabled += 1,
            }
        }
        let mut port_counts: HashMap<u16, usize> = HashMap::new();
        let mut inb_en = 0usize;
        for i in &s.inbounds {
            if i.enabled {
                inb_en += 1;
                *port_counts.entry(i.port).or_insert(0) += 1;
            }
        }
        let shared: Vec<u16> = port_counts
            .into_iter()
            .filter(|(_, c)| *c > 1)
            .map(|(p, _)| p)
            .collect();
        (
            s.users.len(),
            active,
            on_hold,
            limited,
            expired,
            disabled,
            pup,
            pdown,
            s.inbounds.len(),
            inb_en,
            shared,
            s.nodes.len(),
        )
    });

    json!({
        "version": env!("CARGO_PKG_VERSION"),
        "uptime_secs": uptime_secs,
        "cpu_pct": (cpu_pct * 10.0).round() / 10.0,
        "mem_used_mb": mem_used_mb,
        "mem_total_mb": mem_total_mb,
        "up_bps": up_bps,
        "down_bps": down_bps,
        "history": history,
        "live_up_bytes": live_up,
        "live_down_bytes": live_down,
        "total_up_bytes": persisted_up,
        "total_down_bytes": persisted_down,
        "online_users": online_users,
        "active_conns": active_conns,
        "users": {
            "total": total_users,
            "active": active_users,
            "on_hold": on_hold_users,
            "limited": limited_users,
            "expired": expired_users,
            "disabled": disabled_users,
        },
        "inbounds_total": inbounds_total,
        "inbounds_enabled": inbounds_enabled,
        "shared_ports": shared_ports,
        "nodes_count": nodes_count,
        "nat_sniffer_active": nat_sniffer_active,
        "nat_tracked_ips": nat_summary.len(),
        "nat_tracked_devices": nat_summary.values().sum::<usize>(),
    })
}

async fn api_stats(State(st): State<PanelState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&st, &headers) {
        return e;
    }
    (StatusCode::OK, Json(build_stats_json(&st)))
}

#[derive(Deserialize)]
struct WsQuery {
    #[serde(default)]
    token: String,
}

fn build_ws_snapshot(st: &PanelState, admin: &AuthedAdmin) -> Value {
    let now = now_secs();
    let stats = build_stats_json(st);
    let connections = st.ctx.limiter.list_connections();
    let events = st.ctx.limiter.list_block_events();

    let (user_live, inbound_live): (Vec<Value>, Vec<Value>) = st.ctx.store.read(|s| {
        let u_live = s
            .users
            .iter()
            .filter(|u| admin.is_sudo || u.admin_owner == admin.username)
            .map(|u| {
                let live = st.ctx.limiter.user_live_snapshot(&u.id);
                json!({
                    "id": u.id,
                    "total_up_bytes": u.up_bytes.saturating_add(live.delta_up),
                    "total_down_bytes": u.down_bytes.saturating_add(live.delta_down),
                    "active_conns": live.active_conns,
                    "active_ips": live.active_ips,
                    "status": u.status(now, live.delta_up, live.delta_down),
                })
            })
            .collect();
        let i_live = s
            .inbounds
            .iter()
            .map(|i| {
                let (up, dn, conns) = st.ctx.limiter.inbound_stats(&i.tag);
                json!({
                    "id": i.id,
                    "tag": i.tag,
                    "live_up_bytes": up,
                    "live_down_bytes": dn,
                    "total_up_bytes": i.up_bytes.saturating_add(up),
                    "total_down_bytes": i.down_bytes.saturating_add(dn),
                    "active_conns": conns,
                })
            })
            .collect();
        (u_live, i_live)
    });

    json!({
        "type": "snapshot",
        "stats": stats,
        "connections": connections,
        "events": events,
        "user_live": user_live,
        "inbound_live": inbound_live,
    })
}

async fn api_ws(
    State(st): State<PanelState>,
    Query(q): Query<WsQuery>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let token = if !q.token.is_empty() {
        q.token.as_str()
    } else {
        headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
            .unwrap_or("")
    };
    let admin = match verify_token_str(&st, token) {
        Ok(a) => a,
        Err((status, body)) => return (status, body).into_response(),
    };
    ws.on_upgrade(move |socket| handle_panel_ws(st, admin, socket))
}

async fn handle_panel_ws(st: PanelState, admin: AuthedAdmin, mut socket: WebSocket) {
    // Push an immediate live snapshot upon WebSocket connect, then stream at 1 Hz.
    let initial = build_ws_snapshot(&st, &admin).to_string();
    if socket.send(Message::Text(initial)).await.is_err() {
        return;
    }

    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    tick.tick().await; // consume immediate first tick

    loop {
        tokio::select! {
            _ = tick.tick() => {
                let payload = build_ws_snapshot(&st, &admin).to_string();
                if socket.send(Message::Text(payload)).await.is_err() {
                    break;
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Text(txt))) => {
                        if txt.trim() == "refresh" || txt.trim() == "ping" {
                            let payload = build_ws_snapshot(&st, &admin).to_string();
                            if socket.send(Message::Text(payload)).await.is_err() {
                                break;
                            }
                        }
                    }
                    Some(Ok(Message::Ping(p))) => {
                        if socket.send(Message::Pong(p)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                    _ => {}
                }
            }
        }
    }
}

// ============================================================================
// Inbounds CRUD (with live Single-Port Multiplexer reload)
// ============================================================================

async fn api_list_inbounds(State(st): State<PanelState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&st, &headers) {
        return e;
    }
    let req_host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("127.0.0.1");
    let now = now_secs();
    let list: Vec<Value> = st.ctx.store.read(|s| {
        let pub_host = sub::resolve_public_host(s, req_host);
        let mut port_counts: HashMap<u16, usize> = HashMap::new();
        for i in &s.inbounds {
            if i.enabled && i.protocol != Protocol::Hysteria2 {
                *port_counts.entry(i.port).or_insert(0) += 1;
            }
        }
        s.inbounds
            .iter()
            .map(|i| {
                let (up, dn, conns) = st.ctx.limiter.inbound_stats(&i.tag);
                let clients: Vec<Value> = s
                    .users
                    .iter()
                    .filter(|u| u.is_inbound_allowed(&i.tag))
                    .map(|u| {
                        let live = st.ctx.limiter.user_live_snapshot(&u.id);
                        let link = sub::build_share_link(i, u, &u.uuid, &pub_host)
                            .unwrap_or_default();
                        json!({
                            "id": u.id,
                            "username": u.username,
                            "enabled": u.enabled,
                            "uuid": u.uuid,
                            "password": u.password,
                            "sub_token": u.sub_token,
                            "quota_bytes": u.quota_bytes,
                            "total_up_bytes": u.up_bytes.saturating_add(live.delta_up),
                            "total_down_bytes": u.down_bytes.saturating_add(live.delta_down),
                            "expires_at": u.expires_at,
                            "max_ips": u.max_ips,
                            "max_devices": u.max_devices,
                            "ip_policy": u.ip_policy,
                            "speed_limit_kbps": u.speed_limit_kbps,
                            "active_conns": live.active_conns,
                            "active_ips": live.active_ips,
                            "status": u.status(now, live.delta_up, live.delta_down),
                            "note": u.note,
                            "link": link,
                        })
                    })
                    .collect();

                let mut v = serde_json::to_value(i).unwrap_or(json!({}));
                v["live_up_bytes"] = json!(up);
                v["live_down_bytes"] = json!(dn);
                v["total_up_bytes"] = json!(i.up_bytes.saturating_add(up));
                v["total_down_bytes"] = json!(i.down_bytes.saturating_add(dn));
                v["active_conns"] = json!(conns);
                v["shared_port_count"] = json!(port_counts.get(&i.port).copied().unwrap_or(1));
                v["clients"] = json!(clients);
                v
            })
            .collect()
    });
    (StatusCode::OK, Json(json!(list)))
}

#[derive(Deserialize)]
struct InitialClientPayload {
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub uuid: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub quota_bytes: u64,
    #[serde(default)]
    pub expire_days: u64,
    #[serde(default)]
    pub max_ips: u32,
    #[serde(default)]
    pub max_devices: u32,
    #[serde(default)]
    pub ip_policy: IpPolicy,
    #[serde(default)]
    pub speed_limit_kbps: u64,
    #[serde(default)]
    pub sub_token: String,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub all_inbounds: bool,
}

#[derive(Deserialize)]
struct InboundPayload {
    pub tag: String,
    #[serde(default = "default_true_v")]
    pub enabled: bool,
    pub protocol: Protocol,
    #[serde(default = "default_listen_v")]
    pub listen: String,
    pub port: u16,
    #[serde(default)]
    pub security: Security,
    #[serde(default)]
    pub transport: Transport,
    #[serde(default)]
    pub flow: String,
    #[serde(default)]
    pub reality: RealitySettings,
    #[serde(default)]
    pub tls: TlsSettings,
    #[serde(default)]
    pub ws_path: String,
    #[serde(default)]
    pub ws_host: String,
    #[serde(default)]
    pub grpc_service_name: String,
    #[serde(default)]
    pub ss_method: String,
    #[serde(default)]
    pub ss_server_key: String,
    #[serde(default)]
    pub hy2_obfs_password: String,
    #[serde(default)]
    pub hy2_masquerade: String,
    #[serde(default)]
    pub hy2_up_mbps: u64,
    #[serde(default)]
    pub hy2_down_mbps: u64,
    #[serde(default = "default_true_v")]
    pub sniffing: bool,
    #[serde(default)]
    pub max_ips_per_user: u32,
    #[serde(default)]
    pub max_devices_per_user: u32,
    #[serde(default)]
    pub max_total_ips: u32,
    #[serde(default)]
    pub ip_policy: IpPolicy,
    #[serde(default)]
    pub speed_limit_kbps: u64,
    #[serde(default)]
    pub total_quota_bytes: u64,
    #[serde(default)]
    pub expires_at: u64,
    #[serde(default)]
    pub expire_days: u64,
    #[serde(default)]
    pub remark: String,
    #[serde(default)]
    pub initial_client: Option<InitialClientPayload>,
}

fn default_true_v() -> bool {
    true
}
fn default_listen_v() -> String {
    "0.0.0.0".to_string()
}

fn normalize_inbound(
    id: String,
    mut p: InboundPayload,
    prev_up: u64,
    prev_down: u64,
) -> (InboundConfig, Option<InitialClientPayload>) {
    let initial_client = p.initial_client.take();
    if p.security == Security::Reality {
        if p.reality.private_key.trim().is_empty() {
            let (priv_k, pub_k) = generate_reality_keypair();
            p.reality.private_key = priv_k;
            p.reality.public_key = pub_k;
        } else if p.reality.public_key.trim().is_empty() {
            if let Ok(pk) = derive_reality_public_key(&p.reality.private_key) {
                p.reality.public_key = pk;
            }
        }
        if p.reality.short_ids.is_empty() {
            p.reality.short_ids.push(generate_short_id());
        }
        if p.reality.dest.trim().is_empty() {
            p.reality.dest = "www.microsoft.com:443".into();
        }
        if p.reality.server_names.is_empty() {
            p.reality.server_names = vec!["www.microsoft.com".into()];
        }
        if p.reality.fingerprint.trim().is_empty() {
            p.reality.fingerprint = "chrome".into();
        }
        if p.reality.spider_x.trim().is_empty() {
            p.reality.spider_x = "/".into();
        }
    }
    if p.protocol == Protocol::Shadowsocks {
        if p.ss_method.trim().is_empty() {
            p.ss_method = "2022-blake3-aes-128-gcm".into();
        }
        if p.ss_server_key.trim().is_empty() {
            p.ss_server_key = generate_ss2022_key(&p.ss_method);
        }
    }
    if p.protocol == Protocol::Hysteria2 {
        if p.hy2_up_mbps == 0 {
            p.hy2_up_mbps = 100;
        }
        if p.hy2_down_mbps == 0 {
            p.hy2_down_mbps = 100;
        }
    }
    let expires_at = if p.expires_at > 0 {
        p.expires_at
    } else if p.expire_days > 0 {
        now_secs().saturating_add(p.expire_days * 86_400)
    } else {
        0
    };
    let tag = if p.tag.trim().is_empty() {
        format!("{}-{}", p.protocol.as_str(), p.port)
    } else {
        p.tag.trim().to_string()
    };
    (
        InboundConfig {
            id,
            tag,
            enabled: p.enabled,
            protocol: p.protocol,
            listen: if p.listen.trim().is_empty() {
                "0.0.0.0".into()
            } else {
                p.listen.trim().to_string()
            },
            port: p.port,
            security: p.security,
            transport: p.transport,
            flow: p.flow,
            reality: p.reality,
            tls: p.tls,
            ws_path: p.ws_path,
            ws_host: p.ws_host,
            grpc_service_name: p.grpc_service_name,
            ss_method: p.ss_method,
            ss_server_key: p.ss_server_key,
            hy2_obfs_password: p.hy2_obfs_password,
            hy2_masquerade: p.hy2_masquerade,
            hy2_up_mbps: p.hy2_up_mbps,
            hy2_down_mbps: p.hy2_down_mbps,
            sniffing: p.sniffing,
            max_ips_per_user: p.max_ips_per_user,
            max_devices_per_user: p.max_devices_per_user,
            max_total_ips: p.max_total_ips,
            ip_policy: p.ip_policy,
            speed_limit_kbps: p.speed_limit_kbps,
            total_quota_bytes: p.total_quota_bytes,
            up_bytes: prev_up,
            down_bytes: prev_down,
            expires_at,
            remark: p.remark,
        },
        initial_client,
    )
}

fn build_user_from_client_payload(
    c: InitialClientPayload,
    inbound_tag: &str,
    admin_owner: &str,
) -> UserRecord {
    let now = now_secs();
    let uname = if c.username.trim().is_empty() {
        format!("client_{}", generate_random_alnum(6).to_lowercase())
    } else {
        c.username.trim().to_string()
    };
    UserRecord {
        id: Uuid::new_v4().to_string(),
        username: uname,
        enabled: true,
        uuid: if c.uuid.trim().is_empty() {
            Uuid::new_v4().to_string()
        } else {
            c.uuid.trim().to_string()
        },
        password: if c.password.trim().is_empty() {
            generate_random_alnum(20)
        } else {
            c.password.trim().to_string()
        },
        sub_token: if c.sub_token.trim().is_empty() {
            generate_random_alnum(24)
        } else {
            c.sub_token.trim().to_string()
        },
        quota_bytes: c.quota_bytes,
        up_bytes: 0,
        down_bytes: 0,
        expires_at: if c.expire_days > 0 {
            now.saturating_add(c.expire_days * 86_400)
        } else {
            0
        },
        max_ips: c.max_ips,
        max_devices: c.max_devices,
        ip_policy: c.ip_policy,
        speed_limit_kbps: c.speed_limit_kbps,
        outbound_tag: "direct".into(),
        allowed_inbounds: if c.all_inbounds {
            Vec::new()
        } else {
            vec![inbound_tag.to_string()]
        },
        devices: Vec::new(),
        reset_strategy: ResetStrategy::NoReset,
        last_reset_at: now,
        on_hold: false,
        on_hold_duration_secs: 0,
        admin_owner: admin_owner.to_string(),
        note: c.note,
        created_at: now,
    }
}

async fn api_create_inbound(
    State(st): State<PanelState>,
    headers: HeaderMap,
    Json(payload): Json<InboundPayload>,
) -> impl IntoResponse {
    let admin = match require_auth(&st, &headers) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if let Err(e) = require_sudo(&admin) {
        return e;
    }
    if payload.port == 0 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "valid port is required" })),
        );
    }
    let (inb, init_client) = normalize_inbound(Uuid::new_v4().to_string(), payload, 0, 0);
    if let Err(e) = st.ctx.store.mutate(|s| {
        s.inbounds.push(inb.clone());
        if let Some(ic) = init_client {
            let mut u = build_user_from_client_payload(ic, &inb.tag, &admin.username);
            if s.users
                .iter()
                .any(|x| x.username.eq_ignore_ascii_case(&u.username))
            {
                u.username = format!("{}_{}", u.username, generate_random_alnum(4).to_lowercase());
            }
            s.users.push(u);
        }
    }) {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": format!("{e}") })));
    }
    st.engine.reload().await;
    (StatusCode::CREATED, Json(serde_json::to_value(inb).unwrap()))
}

async fn api_update_inbound(
    State(st): State<PanelState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(payload): Json<InboundPayload>,
) -> impl IntoResponse {
    let admin = match require_auth(&st, &headers) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if let Err(e) = require_sudo(&admin) {
        return e;
    }
    let (prev_up, prev_down) = st.ctx.store.read(|s| {
        s.inbounds
            .iter()
            .find(|i| i.id == id)
            .map(|i| (i.up_bytes, i.down_bytes))
            .unwrap_or((0, 0))
    });
    let (inb, _) = normalize_inbound(id.clone(), payload, prev_up, prev_down);
    let updated = st
        .ctx
        .store
        .mutate(|s| {
            let old_tag = s
                .inbounds
                .iter()
                .find(|i| i.id == id)
                .map(|i| i.tag.clone());
            if let Some(slot) = s.inbounds.iter_mut().find(|i| i.id == id) {
                *slot = inb.clone();
                if let Some(old) = old_tag {
                    if old != inb.tag {
                        for u in &mut s.users {
                            for t in &mut u.allowed_inbounds {
                                if *t == old {
                                    *t = inb.tag.clone();
                                }
                            }
                        }
                        for tpl in &mut s.templates {
                            for t in &mut tpl.allowed_inbounds {
                                if *t == old {
                                    *t = inb.tag.clone();
                                }
                            }
                        }
                    }
                }
                true
            } else {
                false
            }
        })
        .unwrap_or(false);
    if !updated {
        return (StatusCode::NOT_FOUND, Json(json!({ "error": "inbound not found" })));
    }
    st.ctx
        .limiter
        .set_inbound_speed_limit(&inb.tag, inb.speed_limit_kbps);
    st.engine.reload().await;
    (StatusCode::OK, Json(serde_json::to_value(inb).unwrap()))
}

async fn api_reset_inbound_traffic(
    State(st): State<PanelState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let admin = match require_auth(&st, &headers) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if let Err(e) = require_sudo(&admin) {
        return e;
    }
    st.ctx.limiter.flush_to_store(&st.ctx.store);
    let _ = st.ctx.store.mutate(|s| {
        if let Some(i) = s.inbounds.iter_mut().find(|i| i.id == id) {
            i.up_bytes = 0;
            i.down_bytes = 0;
        }
    });
    (StatusCode::OK, Json(json!({ "ok": true })))
}

async fn api_add_inbound_client(
    State(st): State<PanelState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(payload): Json<InitialClientPayload>,
) -> impl IntoResponse {
    let admin = match require_auth(&st, &headers) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let inb_tag = st
        .ctx
        .store
        .read(|s| s.inbounds.iter().find(|i| i.id == id).map(|i| i.tag.clone()));
    let Some(tag) = inb_tag else {
        return (StatusCode::NOT_FOUND, Json(json!({ "error": "inbound not found" })));
    };
    let mut user = build_user_from_client_payload(payload, &tag, &admin.username);
    let dup = st
        .ctx
        .store
        .read(|s| s.users.iter().any(|x| x.username.eq_ignore_ascii_case(&user.username)));
    if dup {
        user.username = format!(
            "{}_{}",
            user.username,
            generate_random_alnum(4).to_lowercase()
        );
    }
    if let Err(e) = st.ctx.store.mutate(|s| s.users.push(user.clone())) {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": format!("{e}") })));
    }
    (StatusCode::CREATED, Json(serde_json::to_value(user).unwrap()))
}

async fn api_delete_inbound(
    State(st): State<PanelState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let admin = match require_auth(&st, &headers) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if let Err(e) = require_sudo(&admin) {
        return e;
    }
    let _ = st
        .ctx
        .store
        .mutate(|s| s.inbounds.retain(|i| i.id != id));
    st.engine.reload().await;
    (StatusCode::OK, Json(json!({ "ok": true })))
}

// ============================================================================
// Users CRUD (PasarGuard features: templates, on_hold, reset_strategy, bulk, HWID)
// ============================================================================

async fn api_list_users(State(st): State<PanelState>, headers: HeaderMap) -> impl IntoResponse {
    let admin = match require_auth(&st, &headers) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let now = now_secs();
    let list: Vec<Value> = st.ctx.store.read(|s| {
        s.users
            .iter()
            .filter(|u| admin.is_sudo || u.admin_owner == admin.username)
            .map(|u| {
                let live = st.ctx.limiter.user_live_snapshot(&u.id);
                let total_up = u.up_bytes.saturating_add(live.delta_up);
                let total_down = u.down_bytes.saturating_add(live.delta_down);
                let status = u.status(now, live.delta_up, live.delta_down);
                let mut v = serde_json::to_value(u).unwrap_or(json!({}));
                v["total_up_bytes"] = json!(total_up);
                v["total_down_bytes"] = json!(total_down);
                v["active_conns"] = json!(live.active_conns);
                v["active_ips"] = json!(live.active_ips);
                v["active_devices"] = json!(live.active_devices);
                v["status"] = json!(status);
                v
            })
            .collect()
    });
    (StatusCode::OK, Json(json!(list)))
}

#[derive(Deserialize)]
struct UserPayload {
    pub username: String,
    #[serde(default = "default_true_v")]
    pub enabled: bool,
    #[serde(default)]
    pub uuid: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub quota_bytes: u64,
    #[serde(default)]
    pub expires_at: u64,
    #[serde(default)]
    pub expire_days: u64,
    #[serde(default)]
    pub max_ips: u32,
    #[serde(default)]
    pub max_devices: u32,
    #[serde(default)]
    pub ip_policy: IpPolicy,
    #[serde(default)]
    pub speed_limit_kbps: u64,
    #[serde(default)]
    pub outbound_tag: String,
    #[serde(default)]
    pub allowed_inbounds: Vec<String>,
    #[serde(default)]
    pub reset_strategy: ResetStrategy,
    #[serde(default)]
    pub on_hold: bool,
    #[serde(default)]
    pub on_hold_duration_days: u64,
    #[serde(default)]
    pub note: String,
}

async fn api_create_user(
    State(st): State<PanelState>,
    headers: HeaderMap,
    Json(p): Json<UserPayload>,
) -> impl IntoResponse {
    let admin = match require_auth(&st, &headers) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let uname = p.username.trim().to_string();
    if uname.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "username is required" })),
        );
    }
    let dup = st
        .ctx
        .store
        .read(|s| s.users.iter().any(|u| u.username.eq_ignore_ascii_case(&uname)));
    if dup {
        return (
            StatusCode::CONFLICT,
            Json(json!({ "error": "username already exists" })),
        );
    }
    let now = now_secs();
    let expires_at = if p.on_hold {
        0
    } else if p.expires_at > 0 {
        p.expires_at
    } else if p.expire_days > 0 {
        now.saturating_add(p.expire_days * 86_400)
    } else {
        0
    };
    let user = UserRecord {
        id: Uuid::new_v4().to_string(),
        username: uname,
        enabled: p.enabled,
        uuid: if p.uuid.trim().is_empty() {
            Uuid::new_v4().to_string()
        } else {
            p.uuid.trim().to_string()
        },
        password: if p.password.trim().is_empty() {
            generate_random_alnum(20)
        } else {
            p.password.trim().to_string()
        },
        sub_token: generate_random_alnum(24),
        quota_bytes: p.quota_bytes,
        up_bytes: 0,
        down_bytes: 0,
        expires_at,
        max_ips: p.max_ips,
        max_devices: p.max_devices,
        ip_policy: p.ip_policy,
        speed_limit_kbps: p.speed_limit_kbps,
        outbound_tag: if p.outbound_tag.trim().is_empty() {
            "direct".into()
        } else {
            p.outbound_tag.trim().to_string()
        },
        allowed_inbounds: p.allowed_inbounds,
        devices: Vec::new(),
        reset_strategy: p.reset_strategy,
        last_reset_at: now,
        on_hold: p.on_hold,
        on_hold_duration_secs: p.on_hold_duration_days * 86_400,
        admin_owner: admin.username,
        note: p.note,
        created_at: now,
    };
    if let Err(e) = st.ctx.store.mutate(|s| s.users.push(user.clone())) {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": format!("{e}") })));
    }
    (StatusCode::CREATED, Json(serde_json::to_value(user).unwrap()))
}

#[derive(Deserialize)]
struct BulkUsersReq {
    pub prefix: String,
    pub count: usize,
    #[serde(default)]
    pub template_id: String,
    #[serde(default)]
    pub quota_bytes: u64,
    #[serde(default)]
    pub expire_days: u64,
    #[serde(default)]
    pub max_ips: u32,
    #[serde(default)]
    pub max_devices: u32,
    #[serde(default)]
    pub speed_limit_kbps: u64,
    #[serde(default)]
    pub on_hold: bool,
}

async fn api_bulk_create_users(
    State(st): State<PanelState>,
    headers: HeaderMap,
    Json(req): Json<BulkUsersReq>,
) -> impl IntoResponse {
    let admin = match require_auth(&st, &headers) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let count = req.count.clamp(1, 200);
    let tpl = if !req.template_id.is_empty() {
        st.ctx
            .store
            .read(|s| s.templates.iter().find(|t| t.id == req.template_id).cloned())
    } else {
        None
    };

    let now = now_secs();
    let mut created = Vec::with_capacity(count);

    let res = st.ctx.store.mutate(|s| {
        for idx in 1..=count {
            let prefix = if !req.prefix.trim().is_empty() {
                req.prefix.trim()
            } else if let Some(ref t) = tpl {
                if t.username_prefix.is_empty() {
                    "user_"
                } else {
                    t.username_prefix.as_str()
                }
            } else {
                "user_"
            };
            let uname = format!("{prefix}{}_{}", generate_random_alnum(4).to_lowercase(), idx);
            let quota = tpl.as_ref().map(|t| t.quota_bytes).unwrap_or(req.quota_bytes);
            let days = tpl.as_ref().map(|t| t.expire_days).unwrap_or(req.expire_days);
            let max_ips = tpl.as_ref().map(|t| t.max_ips).unwrap_or(req.max_ips);
            let max_devs = tpl.as_ref().map(|t| t.max_devices).unwrap_or(req.max_devices);
            let speed = tpl
                .as_ref()
                .map(|t| t.speed_limit_kbps)
                .unwrap_or(req.speed_limit_kbps);
            let reset = tpl
                .as_ref()
                .map(|t| t.reset_strategy)
                .unwrap_or(ResetStrategy::NoReset);
            let ip_pol = tpl
                .as_ref()
                .map(|t| t.ip_policy)
                .unwrap_or(IpPolicy::Reject);
            let allowed = tpl
                .as_ref()
                .map(|t| t.allowed_inbounds.clone())
                .unwrap_or_default();

            let u = UserRecord {
                id: Uuid::new_v4().to_string(),
                username: uname,
                enabled: true,
                uuid: Uuid::new_v4().to_string(),
                password: generate_random_alnum(20),
                sub_token: generate_random_alnum(24),
                quota_bytes: quota,
                up_bytes: 0,
                down_bytes: 0,
                expires_at: if !req.on_hold && days > 0 {
                    now.saturating_add(days * 86_400)
                } else {
                    0
                },
                max_ips,
                max_devices: max_devs,
                ip_policy: ip_pol,
                speed_limit_kbps: speed,
                outbound_tag: "direct".into(),
                allowed_inbounds: allowed,
                devices: Vec::new(),
                reset_strategy: reset,
                last_reset_at: now,
                on_hold: req.on_hold,
                on_hold_duration_secs: if req.on_hold { days * 86_400 } else { 0 },
                admin_owner: admin.username.clone(),
                note: "Bulk generated".into(),
                created_at: now,
            };
            s.users.push(u.clone());
            created.push(u);
        }
    });

    match res {
        Ok(_) => (
            StatusCode::CREATED,
            Json(json!({ "created": created.len(), "users": created })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("{e}") })),
        ),
    }
}

async fn api_update_user(
    State(st): State<PanelState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(p): Json<UserPayload>,
) -> impl IntoResponse {
    let admin = match require_auth(&st, &headers) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let now = now_secs();
    let mut kicked = false;
    let updated = st
        .ctx
        .store
        .mutate(|s| {
            let Some(u) = s.users.iter_mut().find(|u| u.id == id) else {
                return None;
            };
            if !admin.is_sudo && u.admin_owner != admin.username {
                return None;
            }
            if !p.username.trim().is_empty() {
                u.username = p.username.trim().to_string();
            }
            if u.enabled && !p.enabled {
                kicked = true;
            }
            u.enabled = p.enabled;
            if !p.uuid.trim().is_empty() {
                u.uuid = p.uuid.trim().to_string();
            }
            if !p.password.trim().is_empty() {
                u.password = p.password.trim().to_string();
            }
            u.quota_bytes = p.quota_bytes;
            if p.on_hold {
                u.on_hold = true;
                u.expires_at = 0;
                if p.on_hold_duration_days > 0 {
                    u.on_hold_duration_secs = p.on_hold_duration_days * 86_400;
                }
            } else {
                u.on_hold = false;
                if p.expires_at > 0 {
                    u.expires_at = p.expires_at;
                } else if p.expire_days > 0 {
                    u.expires_at = now.saturating_add(p.expire_days * 86_400);
                } else if p.expires_at == 0 && p.expire_days == 0 {
                    u.expires_at = 0;
                }
            }
            u.max_ips = p.max_ips;
            u.max_devices = p.max_devices;
            u.ip_policy = p.ip_policy;
            u.speed_limit_kbps = p.speed_limit_kbps;
            if !p.outbound_tag.trim().is_empty() {
                u.outbound_tag = p.outbound_tag.trim().to_string();
            }
            u.allowed_inbounds = p.allowed_inbounds;
            u.reset_strategy = p.reset_strategy;
            u.note = p.note;
            Some(u.clone())
        })
        .ok()
        .flatten();

    if kicked {
        st.ctx.limiter.kick_user(&id);
    }
    // Live-update speed limit immediately on already-open connections!
    st.ctx.limiter.set_user_speed_limit(&id, p.speed_limit_kbps);

    match updated {
        Some(u) => (StatusCode::OK, Json(serde_json::to_value(u).unwrap())),
        None => (StatusCode::NOT_FOUND, Json(json!({ "error": "user not found" }))),
    }
}

async fn api_delete_user(
    State(st): State<PanelState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let admin = match require_auth(&st, &headers) {
        Ok(a) => a,
        Err(e) => return e,
    };
    st.ctx.limiter.kick_user(&id);
    let _ = st.ctx.store.mutate(|s| {
        s.users
            .retain(|u| !(u.id == id && (admin.is_sudo || u.admin_owner == admin.username)));
    });
    (StatusCode::OK, Json(json!({ "ok": true })))
}

async fn api_delete_expired_users(
    State(st): State<PanelState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let admin = match require_auth(&st, &headers) {
        Ok(a) => a,
        Err(e) => return e,
    };
    let now = now_secs();
    let mut removed = 0usize;
    let _ = st.ctx.store.mutate(|s| {
        let before = s.users.len();
        s.users.retain(|u| {
            let can = admin.is_sudo || u.admin_owner == admin.username;
            !(can && u.is_expired(now))
        });
        removed = before - s.users.len();
    });
    (StatusCode::OK, Json(json!({ "removed": removed })))
}

async fn api_reset_user_traffic(
    State(st): State<PanelState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if let Err(e) = require_auth(&st, &headers) {
        return e;
    }
    st.ctx.limiter.flush_to_store(&st.ctx.store);
    let now = now_secs();
    let _ = st.ctx.store.mutate(|s| {
        if let Some(u) = s.users.iter_mut().find(|u| u.id == id) {
            u.up_bytes = 0;
            u.down_bytes = 0;
            u.last_reset_at = now;
        }
    });
    (StatusCode::OK, Json(json!({ "ok": true })))
}

async fn api_revoke_user_sub(
    State(st): State<PanelState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if let Err(e) = require_auth(&st, &headers) {
        return e;
    }
    st.ctx.limiter.kick_user(&id);
    let new_tok = generate_random_alnum(24);
    let new_uuid = Uuid::new_v4().to_string();
    let _ = st.ctx.store.mutate(|s| {
        if let Some(u) = s.users.iter_mut().find(|u| u.id == id) {
            u.sub_token = new_tok.clone();
            u.uuid = new_uuid.clone();
            u.devices.clear();
        }
    });
    (
        StatusCode::OK,
        Json(json!({ "sub_token": new_tok, "uuid": new_uuid })),
    )
}

async fn api_kick_user(
    State(st): State<PanelState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if let Err(e) = require_auth(&st, &headers) {
        return e;
    }
    let kicked = st.ctx.limiter.kick_user(&id);
    (StatusCode::OK, Json(json!({ "kicked": kicked })))
}

#[derive(Deserialize)]
struct KickIpReq {
    ip: String,
}

async fn api_kick_user_ip(
    State(st): State<PanelState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<KickIpReq>,
) -> impl IntoResponse {
    if let Err(e) = require_auth(&st, &headers) {
        return e;
    }
    let Ok(ip) = req.ip.parse::<IpAddr>() else {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid IP" })));
    };
    let kicked = st.ctx.limiter.kick_user_ip(&id, ip);
    (StatusCode::OK, Json(json!({ "kicked": kicked })))
}

async fn api_revoke_user_device(
    State(st): State<PanelState>,
    headers: HeaderMap,
    Path((id, hwid)): Path<(String, String)>,
) -> impl IntoResponse {
    if let Err(e) = require_auth(&st, &headers) {
        return e;
    }
    st.ctx.limiter.kick_user_device(&id, &format!("hwid:{hwid}"));
    let _ = st.ctx.store.mutate(|s| {
        if let Some(u) = s.users.iter_mut().find(|u| u.id == id) {
            u.devices.retain(|d| d.hwid != hwid);
        }
    });
    (StatusCode::OK, Json(json!({ "ok": true })))
}

async fn api_user_links(
    State(st): State<PanelState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if let Err(e) = require_auth(&st, &headers) {
        return e;
    }
    let req_host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("127.0.0.1");
    let snap = st.ctx.store.snapshot();
    let Some(user) = snap.users.iter().find(|u| u.id == id) else {
        return (StatusCode::NOT_FOUND, Json(json!({ "error": "user not found" })));
    };
    let pub_host = sub::resolve_public_host(&snap, req_host);
    let links = sub::build_all_share_links(&snap, user, &user.uuid, &pub_host);

    let scheme = if snap.panel.tls_enabled { "https" } else { "http" };
    let sub_base = if !snap.panel.sub_base_url.trim().is_empty() {
        snap.panel.sub_base_url.trim().trim_end_matches('/').to_string()
    } else if !snap.panel.public_host.trim().is_empty() {
        format!("{scheme}://{}:{}", snap.panel.public_host.trim(), snap.panel.port)
    } else {
        format!("{scheme}://{req_host}")
    };
    let sub_url = format!("{sub_base}/sub/{}", user.sub_token);

    (
        StatusCode::OK,
        Json(json!({
            "username": user.username,
            "sub_url": sub_url,
            "sub_url_singbox": format!("{sub_url}?format=singbox"),
            "sub_url_clash": format!("{sub_url}?format=clash"),
            "links": links,
        })),
    )
}

// ============================================================================
// Templates (User Plans), Remote Nodes, Live Connections, Outbounds, Routing, Settings
// ============================================================================

async fn api_list_templates(State(st): State<PanelState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&st, &headers) {
        return e;
    }
    let list = st.ctx.store.read(|s| s.templates.clone());
    (StatusCode::OK, Json(serde_json::to_value(list).unwrap()))
}

async fn api_create_template(
    State(st): State<PanelState>,
    headers: HeaderMap,
    Json(mut tpl): Json<UserTemplate>,
) -> impl IntoResponse {
    let admin = match require_auth(&st, &headers) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if let Err(e) = require_sudo(&admin) {
        return e;
    }
    if tpl.id.is_empty() {
        tpl.id = Uuid::new_v4().to_string();
    }
    let _ = st.ctx.store.mutate(|s| {
        if let Some(slot) = s.templates.iter_mut().find(|t| t.id == tpl.id) {
            *slot = tpl.clone();
        } else {
            s.templates.push(tpl.clone());
        }
    });
    (StatusCode::CREATED, Json(serde_json::to_value(tpl).unwrap()))
}

async fn api_delete_template(
    State(st): State<PanelState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let admin = match require_auth(&st, &headers) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if let Err(e) = require_sudo(&admin) {
        return e;
    }
    let _ = st.ctx.store.mutate(|s| s.templates.retain(|t| t.id != id));
    (StatusCode::OK, Json(json!({ "ok": true })))
}

async fn api_list_nodes(State(st): State<PanelState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&st, &headers) {
        return e;
    }
    let list = st.ctx.store.read(|s| s.nodes.clone());
    (StatusCode::OK, Json(serde_json::to_value(list).unwrap()))
}

async fn api_create_node(
    State(st): State<PanelState>,
    headers: HeaderMap,
    Json(mut node): Json<RemoteNode>,
) -> impl IntoResponse {
    let admin = match require_auth(&st, &headers) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if let Err(e) = require_sudo(&admin) {
        return e;
    }
    if node.id.is_empty() {
        node.id = Uuid::new_v4().to_string();
    }
    if node.usage_coefficient <= 0.0 {
        node.usage_coefficient = 1.0;
    }
    let _ = st.ctx.store.mutate(|s| s.nodes.push(node.clone()));
    (StatusCode::CREATED, Json(serde_json::to_value(node).unwrap()))
}

async fn api_delete_node(
    State(st): State<PanelState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    let admin = match require_auth(&st, &headers) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if let Err(e) = require_sudo(&admin) {
        return e;
    }
    let _ = st.ctx.store.mutate(|s| s.nodes.retain(|n| n.id != id));
    (StatusCode::OK, Json(json!({ "ok": true })))
}

async fn api_ping_node(
    State(st): State<PanelState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> impl IntoResponse {
    if let Err(e) = require_auth(&st, &headers) {
        return e;
    }
    let node = st
        .ctx
        .store
        .read(|s| s.nodes.iter().find(|n| n.id == id).cloned());
    let Some(n) = node else {
        return (StatusCode::NOT_FOUND, Json(json!({ "error": "node not found" })));
    };
    let start = std::time::Instant::now();
    let res = tokio::time::timeout(
        Duration::from_secs(4),
        tokio::net::TcpStream::connect((n.address.as_str(), n.api_port)),
    )
    .await;
    match res {
        Ok(Ok(_)) => (
            StatusCode::OK,
            Json(json!({ "online": true, "latency_ms": start.elapsed().as_millis() })),
        ),
        _ => (
            StatusCode::OK,
            Json(json!({ "online": false, "latency_ms": null })),
        ),
    }
}

async fn api_list_connections(State(st): State<PanelState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&st, &headers) {
        return e;
    }
    let conns = st.ctx.limiter.list_connections();
    (StatusCode::OK, Json(serde_json::to_value(conns).unwrap()))
}

async fn api_kick_connection(
    State(st): State<PanelState>,
    headers: HeaderMap,
    Path(id): Path<u64>,
) -> impl IntoResponse {
    if let Err(e) = require_auth(&st, &headers) {
        return e;
    }
    let ok = st.ctx.limiter.kick_connection(id);
    (StatusCode::OK, Json(json!({ "kicked": ok })))
}

async fn api_list_events(State(st): State<PanelState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&st, &headers) {
        return e;
    }
    let events = st.ctx.limiter.list_block_events();
    (StatusCode::OK, Json(serde_json::to_value(events).unwrap()))
}

async fn api_list_outbounds(State(st): State<PanelState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&st, &headers) {
        return e;
    }
    let obs = st.ctx.store.read(|s| s.outbounds.clone());
    (StatusCode::OK, Json(serde_json::to_value(obs).unwrap()))
}

async fn api_upsert_outbound(
    State(st): State<PanelState>,
    headers: HeaderMap,
    Json(ob): Json<OutboundConfig>,
) -> impl IntoResponse {
    let admin = match require_auth(&st, &headers) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if let Err(e) = require_sudo(&admin) {
        return e;
    }
    if ob.tag.trim().is_empty() {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "tag required" })));
    }
    let _ = st.ctx.store.mutate(|s| {
        if let Some(slot) = s.outbounds.iter_mut().find(|o| o.tag == ob.tag) {
            *slot = ob.clone();
        } else {
            s.outbounds.push(ob.clone());
        }
    });
    (StatusCode::OK, Json(serde_json::to_value(ob).unwrap()))
}

async fn api_delete_outbound(
    State(st): State<PanelState>,
    headers: HeaderMap,
    Path(tag): Path<String>,
) -> impl IntoResponse {
    let admin = match require_auth(&st, &headers) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if let Err(e) = require_sudo(&admin) {
        return e;
    }
    if tag == "direct" || tag == "block" {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "cannot delete built-in outbound" })),
        );
    }
    let _ = st.ctx.store.mutate(|s| s.outbounds.retain(|o| o.tag != tag));
    (StatusCode::OK, Json(json!({ "ok": true })))
}

async fn api_get_routing(State(st): State<PanelState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&st, &headers) {
        return e;
    }
    let r = st.ctx.store.read(|s| s.routing.clone());
    (StatusCode::OK, Json(serde_json::to_value(r).unwrap()))
}

async fn api_update_routing(
    State(st): State<PanelState>,
    headers: HeaderMap,
    Json(routing): Json<RoutingConfig>,
) -> impl IntoResponse {
    let admin = match require_auth(&st, &headers) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if let Err(e) = require_sudo(&admin) {
        return e;
    }
    let _ = st.ctx.store.mutate(|s| s.routing = routing.clone());
    (StatusCode::OK, Json(serde_json::to_value(routing).unwrap()))
}

#[derive(Serialize, Deserialize)]
struct SettingsDto {
    public_host: String,
    sub_base_url: String,
    panel_port: u16,
    base_path: String,
    #[serde(default)]
    tls_enabled: bool,
    #[serde(default)]
    cert_path: String,
    #[serde(default)]
    key_path: String,
    username: String,
    #[serde(default)]
    new_password: String,
    settings: GlobalSettings,
    sub_settings: SubSettings,
}

async fn api_get_settings(State(st): State<PanelState>, headers: HeaderMap) -> impl IntoResponse {
    let admin = match require_auth(&st, &headers) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if let Err(e) = require_sudo(&admin) {
        return e;
    }
    let dto = st.ctx.store.read(|s| SettingsDto {
        public_host: s.panel.public_host.clone(),
        sub_base_url: s.panel.sub_base_url.clone(),
        panel_port: s.panel.port,
        base_path: s.panel.base_path.clone(),
        tls_enabled: s.panel.tls_enabled,
        cert_path: s.panel.cert_path.clone(),
        key_path: s.panel.key_path.clone(),
        username: s.panel.username.clone(),
        new_password: String::new(),
        settings: s.settings.clone(),
        sub_settings: s.sub_settings.clone(),
    });
    (StatusCode::OK, Json(serde_json::to_value(dto).unwrap()))
}

async fn api_update_settings(
    State(st): State<PanelState>,
    headers: HeaderMap,
    Json(dto): Json<SettingsDto>,
) -> impl IntoResponse {
    let admin = match require_auth(&st, &headers) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if let Err(e) = require_sudo(&admin) {
        return e;
    }
    if dto.tls_enabled && (!dto.cert_path.trim().is_empty() || !dto.key_path.trim().is_empty()) {
        if let Err(e) = validate_pem_pair(&dto.cert_path, &dto.key_path) {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("invalid SSL certificate/key: {e:#}") })),
            );
        }
    }
    let mut needs_reload = false;
    let _ = st.ctx.store.mutate(|s| {
        s.panel.public_host = dto.public_host.trim().to_string();
        s.panel.sub_base_url = dto.sub_base_url.trim().to_string();
        if dto.panel_port > 0 && dto.panel_port != s.panel.port {
            s.panel.port = dto.panel_port;
            needs_reload = true;
        }
        let new_bp = dto.base_path.trim().to_string();
        if new_bp != s.panel.base_path {
            s.panel.base_path = new_bp;
            needs_reload = true;
        }
        if dto.tls_enabled != s.panel.tls_enabled
            || dto.cert_path.trim() != s.panel.cert_path
            || dto.key_path.trim() != s.panel.key_path
        {
            s.panel.tls_enabled = dto.tls_enabled;
            s.panel.cert_path = dto.cert_path.trim().to_string();
            s.panel.key_path = dto.key_path.trim().to_string();
            needs_reload = true;
        }
        let old_user = s.panel.username.clone();
        if !dto.username.trim().is_empty() {
            s.panel.username = dto.username.trim().to_string();
        }
        if !dto.new_password.is_empty() {
            let salt = generate_random_hex(16);
            let hash = hash_password(&dto.new_password, &salt);
            s.panel.password_hash = hash.clone();
            s.panel.password_salt = salt.clone();
            s.panel.jwt_secret = generate_random_hex(32);
            crate::install::sync_root_admin(&mut s.admins, &old_user, &s.panel.username, &salt, &hash);
        } else if s.panel.username != old_user {
            let salt = s.panel.password_salt.clone();
            let hash = s.panel.password_hash.clone();
            crate::install::sync_root_admin(&mut s.admins, &old_user, &s.panel.username, &salt, &hash);
        }
        s.settings = dto.settings;
        s.sub_settings = dto.sub_settings;
    });
    if needs_reload {
        st.schedule_panel_reload();
    }
    (StatusCode::OK, Json(json!({ "ok": true, "reloading_panel": needs_reload })))
}

#[derive(Deserialize)]
struct BindDomainReq {
    domain: String,
    #[serde(default = "default_true_v")]
    tls_enabled: bool,
    #[serde(default)]
    cert_path: String,
    #[serde(default)]
    key_path: String,
    #[serde(default)]
    generate_self_signed: bool,
    #[serde(default = "default_true_v")]
    apply_to_inbounds: bool,
}

async fn api_ssl_bind(
    State(st): State<PanelState>,
    headers: HeaderMap,
    Json(req): Json<BindDomainReq>,
) -> impl IntoResponse {
    let admin = match require_auth(&st, &headers) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if let Err(e) = require_sudo(&admin) {
        return e;
    }
    let domain = req.domain.trim().to_string();
    if domain.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "domain name is required" })),
        );
    }

    let (cert_path, key_path) = if req.generate_self_signed {
        match write_self_signed_pem_in_dir(st.ctx.store.data_dir(), &domain) {
            Ok((c, k)) => (
                c.to_string_lossy().to_string(),
                k.to_string_lossy().to_string(),
            ),
            Err(e) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(json!({ "error": format!("generating self-signed cert failed: {e:#}") })),
                );
            }
        }
    } else {
        (req.cert_path.trim().to_string(), req.key_path.trim().to_string())
    };

    if req.tls_enabled {
        if cert_path.is_empty() || key_path.is_empty() {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "certificate and key paths are required when HTTPS is enabled (or choose self-signed)" })),
            );
        }
        if let Err(e) = validate_pem_pair(&cert_path, &key_path) {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": format!("invalid certificate/key PEM: {e:#}") })),
            );
        }
    }

    let mut updated_inbounds = 0usize;
    let panel_url = st
        .ctx
        .store
        .mutate(|s| {
            s.panel.public_host = domain.clone();
            s.panel.tls_enabled = req.tls_enabled;
            s.panel.cert_path = cert_path.clone();
            s.panel.key_path = key_path.clone();
            let scheme = if req.tls_enabled { "https" } else { "http" };
            s.panel.sub_base_url = format!("{scheme}://{domain}:{}", s.panel.port);

            if req.apply_to_inbounds {
                for inb in &mut s.inbounds {
                    if inb.security == Security::Tls || inb.protocol == Protocol::Hysteria2 {
                        inb.tls.sni = domain.clone();
                        inb.tls.cert_path = cert_path.clone();
                        inb.tls.key_path = key_path.clone();
                        updated_inbounds += 1;
                    }
                }
            }

            format!("{scheme}://{domain}:{}{}", s.panel.port, s.panel.base_path)
        })
        .unwrap_or_default();

    if req.apply_to_inbounds && updated_inbounds > 0 {
        st.engine.reload().await;
    }
    st.schedule_panel_reload();

    (
        StatusCode::OK,
        Json(json!({
            "ok": true,
            "panel_url": panel_url,
            "cert_path": cert_path,
            "key_path": key_path,
            "updated_inbounds": updated_inbounds,
        })),
    )
}

#[derive(Deserialize)]
struct SelfSignedReq {
    #[serde(default)]
    domain: String,
}

async fn api_ssl_self_signed(
    State(st): State<PanelState>,
    headers: HeaderMap,
    Json(req): Json<SelfSignedReq>,
) -> impl IntoResponse {
    let admin = match require_auth(&st, &headers) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if let Err(e) = require_sudo(&admin) {
        return e;
    }
    let dom = if req.domain.trim().is_empty() {
        st.ctx
            .store
            .read(|s| s.panel.public_host.clone())
    } else {
        req.domain.trim().to_string()
    };
    match write_self_signed_pem_in_dir(st.ctx.store.data_dir(), &dom) {
        Ok((c, k)) => (
            StatusCode::OK,
            Json(json!({
                "cert_path": c.to_string_lossy(),
                "key_path": k.to_string_lossy(),
            })),
        ),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": format!("{e:#}") })),
        ),
    }
}

async fn api_backup_export(State(st): State<PanelState>, headers: HeaderMap) -> impl IntoResponse {
    let admin = match require_auth(&st, &headers) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if let Err(e) = require_sudo(&admin) {
        return e;
    }
    st.ctx.limiter.flush_to_store(&st.ctx.store);
    let snap = st.ctx.store.snapshot();
    (StatusCode::OK, Json(serde_json::to_value(snap).unwrap()))
}

async fn api_backup_import(
    State(st): State<PanelState>,
    headers: HeaderMap,
    Json(new_state): Json<ServerState>,
) -> impl IntoResponse {
    let admin = match require_auth(&st, &headers) {
        Ok(a) => a,
        Err(e) => return e,
    };
    if let Err(e) = require_sudo(&admin) {
        return e;
    }
    if let Err(e) = st.ctx.store.replace_state(new_state) {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": format!("{e}") })));
    }
    st.engine.reload().await;
    (StatusCode::OK, Json(json!({ "ok": true })))
}

async fn api_keygen_reality(State(st): State<PanelState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&st, &headers) {
        return e;
    }
    let (private_key, public_key) = generate_reality_keypair();
    let short_id = generate_short_id();
    (
        StatusCode::OK,
        Json(json!({
            "private_key": private_key,
            "public_key": public_key,
            "short_id": short_id,
        })),
    )
}

async fn api_keygen_uuid(State(st): State<PanelState>, headers: HeaderMap) -> impl IntoResponse {
    if let Err(e) = require_auth(&st, &headers) {
        return e;
    }
    (StatusCode::OK, Json(json!({ "uuid": Uuid::new_v4().to_string() })))
}

#[derive(Deserialize)]
struct SsKeyReq {
    #[serde(default)]
    method: String,
}

async fn api_keygen_ss2022(
    State(st): State<PanelState>,
    headers: HeaderMap,
    Json(req): Json<SsKeyReq>,
) -> impl IntoResponse {
    if let Err(e) = require_auth(&st, &headers) {
        return e;
    }
    let key = generate_ss2022_key(&req.method);
    (StatusCode::OK, Json(json!({ "key": key })))
}

// ============================================================================
// Universal Subscription Endpoint (`/sub/:token`) with HWID Device Binding
// ============================================================================

#[derive(Deserialize)]
struct SubQuery {
    format: Option<String>,
}

async fn serve_subscription(
    State(st): State<PanelState>,
    Path(token): Path<String>,
    Query(q): Query<SubQuery>,
    headers: HeaderMap,
) -> Response {
    let now = now_secs();
    let hwid = headers
        .get("x-hwid")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let dev_os = headers
        .get("x-device-os")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let ver_os = headers
        .get("x-ver-os")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let dev_model = headers
        .get("x-device-model")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let req_host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("127.0.0.1");

    // Look up user by sub_token & optionally bind/enforce HWID device
    let mut active_uuid = String::new();
    let mut kicked_device: Option<(String, String)> = None;

    let bind_result: Result<UserRecord, StatusCode> = st
        .ctx
        .store
        .mutate(|s| {
            let Some(u) = s.users.iter_mut().find(|u| u.sub_token == token) else {
                return Err(StatusCode::NOT_FOUND);
            };
            if !u.enabled {
                return Err(StatusCode::FORBIDDEN);
            }
            if let Some(ref hw) = hwid {
                if let Some(existing) = u.devices.iter_mut().find(|d| &d.hwid == hw) {
                    existing.last_seen = now;
                    if !dev_os.is_empty() {
                        existing.device_os = dev_os.clone();
                    }
                    if !ver_os.is_empty() {
                        existing.os_version = ver_os.clone();
                    }
                    if !dev_model.is_empty() {
                        existing.device_model = dev_model.clone();
                    }
                    existing.user_agent = ua.clone();
                    active_uuid = existing.device_uuid.clone();
                } else {
                    if u.max_devices > 0 && u.devices.len() >= u.max_devices as usize {
                        match u.ip_policy {
                            IpPolicy::Reject => return Err(StatusCode::FORBIDDEN),
                            IpPolicy::KickOldest => {
                                if let Some((idx, _)) = u
                                    .devices
                                    .iter()
                                    .enumerate()
                                    .min_by_key(|(_, d)| d.last_seen)
                                {
                                    let old = u.devices.remove(idx);
                                    kicked_device = Some((u.id.clone(), old.hwid));
                                }
                            }
                        }
                    }
                    let dev_uuid = Uuid::new_v4().to_string();
                    u.devices.push(RegisteredDevice {
                        hwid: hw.clone(),
                        device_uuid: dev_uuid.clone(),
                        device_os: dev_os.clone(),
                        os_version: ver_os.clone(),
                        device_model: dev_model.clone(),
                        user_agent: ua.clone(),
                        last_ip: String::new(),
                        first_seen: now,
                        last_seen: now,
                    });
                    active_uuid = dev_uuid;
                }
            } else {
                active_uuid = u.uuid.clone();
            }
            Ok(u.clone())
        })
        .unwrap_or(Err(StatusCode::INTERNAL_SERVER_ERROR));

    if let Some((uid, old_hwid)) = kicked_device {
        st.ctx.limiter.kick_user_device(&uid, &format!("hwid:{old_hwid}"));
    }

    let user = match bind_result {
        Ok(u) => u,
        Err(code) => {
            let msg = if code == StatusCode::FORBIDDEN {
                "Device limit reached or user disabled"
            } else {
                "Subscription not found"
            };
            return (code, msg).into_response();
        }
    };

    let snap = st.ctx.store.snapshot();
    let pub_host = sub::resolve_public_host(&snap, req_host);
    let ua_low = ua.to_ascii_lowercase();
    let fmt = q
        .format
        .as_deref()
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| {
            if ua_low.contains("clash") || ua_low.contains("mihomo") || ua_low.contains("stash") {
                "clash".into()
            } else if ua_low.contains("sing-box") || ua_low.contains("sfa") || ua_low.contains("sfi")
            {
                "singbox".into()
            } else {
                "base64".into()
            }
        });

    let (body, content_type) = match fmt.as_str() {
        "singbox" | "sing-box" | "json" => (
            sub::build_singbox_subscription(&snap, &user, &active_uuid, &pub_host),
            "application/json; charset=utf-8",
        ),
        "clash" | "mihomo" | "yaml" => (
            sub::build_clash_subscription(&snap, &user, &active_uuid, &pub_host),
            "text/yaml; charset=utf-8",
        ),
        "plain" | "raw" => (
            sub::build_all_share_links(&snap, &user, &active_uuid, &pub_host).join("\n"),
            "text/plain; charset=utf-8",
        ),
        _ => {
            let plain = sub::build_all_share_links(&snap, &user, &active_uuid, &pub_host).join("\n");
            (STANDARD.encode(plain.as_bytes()), "text/plain; charset=utf-8")
        }
    };

    let (du, dd) = st.ctx.limiter.user_delta(&user.id);
    let up = user.up_bytes.saturating_add(du);
    let dn = user.down_bytes.saturating_add(dd);
    let userinfo = format!(
        "upload={up}; download={dn}; total={}; expire={}",
        user.quota_bytes, user.expires_at
    );
    let title = if snap.sub_settings.profile_title.is_empty() {
        format!("rcore-server · {}", user.username)
    } else {
        format!("{} · {}", snap.sub_settings.profile_title, user.username)
    };

    let mut resp = Response::new(axum::body::Body::from(body));
    *resp.status_mut() = StatusCode::OK;
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    if let Ok(v) = HeaderValue::from_str(&userinfo) {
        h.insert("subscription-userinfo", v);
    }
    if let Ok(v) = HeaderValue::from_str(&format!("base64:{}", STANDARD.encode(title.as_bytes()))) {
        h.insert("profile-title", v);
    }
    let interval = snap.sub_settings.update_interval_hours.max(1).to_string();
    if let Ok(v) = HeaderValue::from_str(&interval) {
        h.insert("profile-update-interval", v);
    }
    if !snap.sub_settings.support_url.is_empty() {
        if let Ok(v) = HeaderValue::from_str(&snap.sub_settings.support_url) {
            h.insert("support-url", v);
        }
    }
    if !snap.sub_settings.announce.is_empty() {
        let ann = format!("base64:{}", STANDARD.encode(snap.sub_settings.announce.as_bytes()));
        if let Ok(v) = HeaderValue::from_str(&ann) {
            h.insert("announce", v);
        }
    }
    resp
}
