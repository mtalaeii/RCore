//! Real-time per-config & per-user enforcement, IP/device limiting,
//! live connection tracking with instant kick, block event log, and exact async
//! multi-stream token-bucket QoS speed limiting.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{bail, Result};
use dashmap::DashMap;
use serde::Serialize;
use tokio::sync::watch;

use crate::model::{now_secs, IpPolicy, UserRecord};
use crate::store::Store;

/// Normalize IPv4-mapped IPv6 addresses (`::ffff:1.2.3.4`) to plain IPv4 (`1.2.3.4`)
/// so IP limits and Linux BPF NAT fingerprints match consistently on dual-stack sockets.
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

/// Serialized live connection entry displayed in the Web GUI Panel.
#[derive(Debug, Clone, Serialize)]
pub struct ActiveConnInfo {
    pub conn_id: u64,
    pub user_id: String,
    pub username: String,
    pub inbound_tag: String,
    pub protocol: String,
    pub client_ip: String,
    pub device_key: String,
    pub device_label: String,
    pub os_family: String,
    pub target: String,
    pub up_bytes: u64,
    pub down_bytes: u64,
    pub started_at: u64,
}

/// Recent IP / Device / Quota rejection event shown in the Web GUI Panel.
#[derive(Debug, Clone, Serialize)]
pub struct BlockEvent {
    pub timestamp: u64,
    pub username: String,
    pub inbound_tag: String,
    pub client_ip: String,
    pub device_label: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ThroughputPoint {
    pub ts: u64,
    pub up_bps: u64,
    pub down_bps: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct UserLiveSnapshot {
    pub user_id: String,
    pub delta_up: u64,
    pub delta_down: u64,
    pub active_conns: usize,
    pub active_ips: Vec<String>,
    pub active_devices: Vec<String>,
}

struct BucketState {
    tokens: f64,
    last_refill: Instant,
}

/// Lock-free live-updatable, multi-stream-accurate token bucket speed limiter.
/// Shared across all concurrent connections of a user (or an inbound/config).
#[derive(Clone)]
pub struct SpeedLimiter {
    /// Allowed rate in bytes/sec (`0` = unlimited).
    rate_bps: Arc<AtomicU64>,
    state: Arc<Mutex<BucketState>>,
}

impl SpeedLimiter {
    pub fn new(kbps: u64) -> Self {
        let bps = kbps.saturating_mul(1024);
        let init_cap = if bps == 0 {
            65_536.0
        } else {
            ((bps as f64) * 0.2).clamp(16_384.0, 262_144.0)
        };
        Self {
            rate_bps: Arc::new(AtomicU64::new(bps)),
            state: Arc::new(Mutex::new(BucketState {
                tokens: init_cap,
                last_refill: Instant::now(),
            })),
        }
    }

    pub fn update_rate(&self, kbps: u64) {
        self.rate_bps
            .store(kbps.saturating_mul(1024), Ordering::Relaxed);
    }

    /// Acquire `bytes` from the shared token bucket, sleeping cleanly until tokens
    /// refill so even 30+ parallel Speedtest connections cannot overshoot the cap.
    pub async fn throttle(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let mut remaining = bytes as f64;
        loop {
            let bps = self.rate_bps.load(Ordering::Relaxed);
            if bps == 0 {
                return;
            }
            let rate = bps as f64;
            let cap = (rate * 0.2).clamp(16_384.0, 262_144.0);

            let wait = {
                let mut st = self.state.lock().unwrap();
                let now = Instant::now();
                let elapsed = now.duration_since(st.last_refill).as_secs_f64();
                st.last_refill = now;
                st.tokens = (st.tokens + elapsed * rate).min(cap);

                if st.tokens >= remaining {
                    st.tokens -= remaining;
                    Duration::ZERO
                } else {
                    if st.tokens > 0.0 {
                        remaining -= st.tokens;
                        st.tokens = 0.0;
                    }
                    let need_secs = (remaining / rate).clamp(0.005, 0.4);
                    Duration::from_secs_f64(need_secs)
                }
            };

            if wait.is_zero() {
                return;
            }
            tokio::time::sleep(wait).await;
        }
    }
}

struct LiveConnEntry {
    conn_id: u64,
    user_id: String,
    username: String,
    inbound_tag: String,
    protocol: String,
    client_ip: IpAddr,
    device_key: String,
    device_label: String,
    os_family: String,
    target: String,
    up_bytes: Arc<AtomicU64>,
    down_bytes: Arc<AtomicU64>,
    started_at: u64,
    cancel_tx: watch::Sender<bool>,
}

struct UserCounters {
    delta_up: AtomicU64,
    delta_down: AtomicU64,
    active_conns: AtomicUsize,
}

impl UserCounters {
    fn new() -> Self {
        Self {
            delta_up: AtomicU64::new(0),
            delta_down: AtomicU64::new(0),
            active_conns: AtomicUsize::new(0),
        }
    }
}

struct InboundCounters {
    up_bytes: AtomicU64,
    down_bytes: AtomicU64,
    active_conns: AtomicUsize,
}

impl InboundCounters {
    fn new() -> Self {
        Self {
            up_bytes: AtomicU64::new(0),
            down_bytes: AtomicU64::new(0),
            active_conns: AtomicUsize::new(0),
        }
    }
}

/// Sliding recent-activity tracker so rapid short-lived connections still
/// respect `max_ips` and `max_devices` within `ip_ttl_secs`.
#[derive(Default)]
struct PresenceMap {
    recent_ips: HashMap<IpAddr, Instant>,
    recent_devices: HashMap<String, Instant>,
}

pub struct AdmissionRequest {
    pub user: UserRecord,
    pub inbound_tag: String,
    pub protocol: String,
    pub client_ip: IpAddr,
    pub device_key: String,
    pub device_label: String,
    pub os_family: String,
    pub target: String,
    /// Config/inbound-level overrides (0 = inherit user's limit).
    pub inbound_max_ips_per_user: u32,
    pub inbound_max_devices_per_user: u32,
    pub inbound_max_total_ips: u32,
    pub inbound_ip_policy: IpPolicy,
    pub inbound_speed_limit_kbps: u64,
    pub inbound_total_quota_bytes: u64,
    pub inbound_persisted_bytes: u64,
    pub inbound_expires_at: u64,
    pub enforce_nat_devices: bool,
    pub ip_ttl_secs: u64,
}

/// Return the stricter positive limit between two optional limits (`0` = unlimited).
fn effective_cap(a: u32, b: u32) -> u32 {
    match (a, b) {
        (0, x) | (x, 0) => x,
        (x, y) => x.min(y),
    }
}

/// RAII connection lease returned by `RuntimeLimiter::admit`.
pub struct ConnGuard {
    conn_id: u64,
    user_id: String,
    inbound_tag: String,
    limiter: Arc<RuntimeLimiter>,
    pub conn_up: Arc<AtomicU64>,
    pub conn_down: Arc<AtomicU64>,
    pub cancel_rx: watch::Receiver<bool>,
    /// Live-updatable per-user speed limiter.
    pub user_speed: SpeedLimiter,
    /// Live-updatable per-config/inbound speed limiter.
    pub inbound_speed: SpeedLimiter,
}

impl ConnGuard {
    pub fn record_up(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        self.conn_up.fetch_add(bytes, Ordering::Relaxed);
        self.limiter
            .add_traffic(&self.user_id, &self.inbound_tag, bytes, 0);
    }

    pub fn record_down(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        self.conn_down.fetch_add(bytes, Ordering::Relaxed);
        self.limiter
            .add_traffic(&self.user_id, &self.inbound_tag, 0, bytes);
    }

    pub async fn throttle(&self, bytes: usize) {
        self.user_speed.throttle(bytes).await;
        self.inbound_speed.throttle(bytes).await;
    }

    pub fn is_cancelled(&self) -> bool {
        *self.cancel_rx.borrow()
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.limiter
            .release(self.conn_id, &self.user_id, &self.inbound_tag);
    }
}

pub struct RuntimeLimiter {
    next_conn_id: AtomicU64,
    conns: DashMap<u64, LiveConnEntry>,
    user_counters: DashMap<String, Arc<UserCounters>>,
    inbound_counters: DashMap<String, Arc<InboundCounters>>,
    user_presence: DashMap<String, Mutex<PresenceMap>>,
    inbound_presence: DashMap<String, Mutex<PresenceMap>>,
    user_speed: DashMap<String, SpeedLimiter>,
    inbound_speed: DashMap<String, SpeedLimiter>,
    block_events: Mutex<VecDeque<BlockEvent>>,
    throughput_history: Mutex<VecDeque<ThroughputPoint>>,
    last_tp_sample: Mutex<(u64, u64, Instant)>,
    total_up: AtomicU64,
    total_down: AtomicU64,
    started_at: Instant,
}

impl RuntimeLimiter {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            next_conn_id: AtomicU64::new(1),
            conns: DashMap::new(),
            user_counters: DashMap::new(),
            inbound_counters: DashMap::new(),
            user_presence: DashMap::new(),
            inbound_presence: DashMap::new(),
            user_speed: DashMap::new(),
            inbound_speed: DashMap::new(),
            block_events: Mutex::new(VecDeque::with_capacity(100)),
            throughput_history: Mutex::new(VecDeque::with_capacity(64)),
            last_tp_sample: Mutex::new((0, 0, Instant::now())),
            total_up: AtomicU64::new(0),
            total_down: AtomicU64::new(0),
            started_at: Instant::now(),
        })
    }

    /// Sample exact per-second server-wide ↑ upload / ↓ download throughput into a 60s ring buffer.
    pub fn sample_throughput(&self) {
        let cur_up = self.total_up.load(Ordering::Relaxed);
        let cur_dn = self.total_down.load(Ordering::Relaxed);
        let now_inst = Instant::now();
        let (up_bps, down_bps) = {
            let mut last = self.last_tp_sample.lock().unwrap();
            let dt = now_inst.duration_since(last.2).as_secs_f64().max(0.25);
            let du = cur_up.saturating_sub(last.0);
            let dd = cur_dn.saturating_sub(last.1);
            *last = (cur_up, cur_dn, now_inst);
            (((du as f64) / dt) as u64, ((dd as f64) / dt) as u64)
        };
        let mut hist = self.throughput_history.lock().unwrap();
        if hist.len() >= 60 {
            hist.pop_front();
        }
        hist.push_back(ThroughputPoint {
            ts: now_secs(),
            up_bps,
            down_bps,
        });
    }

    /// Return `(latest_up_bps, latest_down_bps, history)` for Dashboard & WebSocket push.
    pub fn throughput_snapshot(&self) -> (u64, u64, Vec<ThroughputPoint>) {
        let hist = self.throughput_history.lock().unwrap();
        let (up, dn) = hist
            .back()
            .map(|p| (p.up_bps, p.down_bps))
            .unwrap_or((0, 0));
        (up, dn, hist.iter().cloned().collect())
    }

    pub fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    pub fn total_bytes(&self) -> (u64, u64) {
        (
            self.total_up.load(Ordering::Relaxed),
            self.total_down.load(Ordering::Relaxed),
        )
    }

    pub fn active_connection_count(&self) -> usize {
        self.conns.len()
    }

    /// Live-update a user's speed limit across all already-open connections immediately.
    pub fn set_user_speed_limit(&self, user_id: &str, kbps: u64) {
        if let Some(lim) = self.user_speed.get(user_id) {
            lim.update_rate(kbps);
        }
    }

    /// Live-update an inbound/config's speed limit across all already-open connections immediately.
    pub fn set_inbound_speed_limit(&self, inbound_tag: &str, kbps: u64) {
        if let Some(lim) = self.inbound_speed.get(inbound_tag) {
            lim.update_rate(kbps);
        }
    }

    fn record_block(&self, req: &AdmissionRequest, reason: String) {
        eprintln!(
            "[limiter] BLOCKED user='{}' config='{}' ip={} dev='{}': {}",
            req.user.username, req.inbound_tag, req.client_ip, req.device_label, reason
        );
        if let Ok(mut q) = self.block_events.lock() {
            if q.len() >= 100 {
                q.pop_front();
            }
            q.push_back(BlockEvent {
                timestamp: now_secs(),
                username: req.user.username.clone(),
                inbound_tag: req.inbound_tag.clone(),
                client_ip: req.client_ip.to_string(),
                device_label: req.device_label.clone(),
                reason,
            });
        }
    }

    pub fn list_block_events(&self) -> Vec<BlockEvent> {
        self.block_events
            .lock()
            .map(|q| q.iter().rev().cloned().collect())
            .unwrap_or_default()
    }

    /// Admit a newly authenticated connection immediately (< 1 ms), enforcing BOTH
    /// config/inbound-level limits AND user-level limits.
    pub fn admit(self: &Arc<Self>, mut req: AdmissionRequest) -> Result<ConnGuard> {
        req.client_ip = normalize_ip(req.client_ip);
        let now = now_secs();
        let u = &req.user;

        if !u.enabled {
            let reason = format!("user '{}' is disabled", u.username);
            self.record_block(&req, reason.clone());
            bail!(reason);
        }
        if !u.is_inbound_allowed(&req.inbound_tag) {
            let reason = format!("user '{}' not permitted on config '{}'", u.username, req.inbound_tag);
            self.record_block(&req, reason.clone());
            bail!(reason);
        }
        if u.is_expired(now) {
            let reason = format!("user '{}' has expired", u.username);
            self.record_block(&req, reason.clone());
            bail!(reason);
        }

        let (delta_up, delta_down) = self.user_delta(&u.id);
        if u.is_over_quota(delta_up, delta_down) {
            let reason = format!("user '{}' exceeded traffic quota", u.username);
            self.record_block(&req, reason.clone());
            bail!(reason);
        }

        // Inbound-level expiration & total traffic quota (3x-ui style)
        if req.inbound_expires_at > 0 && now >= req.inbound_expires_at {
            let reason = format!("inbound '{}' has expired", req.inbound_tag);
            self.record_block(&req, reason.clone());
            bail!(reason);
        }
        if req.inbound_total_quota_bytes > 0 {
            let (iup, idn, _) = self.inbound_stats(&req.inbound_tag);
            if req
                .inbound_persisted_bytes
                .saturating_add(iup)
                .saturating_add(idn)
                >= req.inbound_total_quota_bytes
            {
                let reason = format!("inbound '{}' exceeded total traffic quota", req.inbound_tag);
                self.record_block(&req, reason.clone());
                bail!(reason);
            }
        }

        let ttl = Duration::from_secs(req.ip_ttl_secs.max(10));
        let now_inst = Instant::now();

        // ------------------------------------------------------------------
        // A. Config/Inbound-wide total IP cap (`max_total_ips`)
        // ------------------------------------------------------------------
        let mut inbound_ips_to_kick: Vec<IpAddr> = Vec::new();
        if req.inbound_max_total_ips > 0 {
            let entry = self
                .inbound_presence
                .entry(req.inbound_tag.clone())
                .or_insert_with(|| Mutex::new(PresenceMap::default()));
            let mut pres = entry.lock().unwrap();

            let mut live_inb_ips = HashSet::new();
            for c in self.conns.iter() {
                if c.inbound_tag == req.inbound_tag {
                    live_inb_ips.insert(c.client_ip);
                }
            }
            pres.recent_ips
                .retain(|ip, ts| live_inb_ips.contains(ip) || now_inst.duration_since(*ts) < ttl);

            if !pres.recent_ips.contains_key(&req.client_ip)
                && pres.recent_ips.len() >= req.inbound_max_total_ips as usize
            {
                match req.inbound_ip_policy {
                    IpPolicy::Reject => {
                        let reason = format!(
                            "config '{}' reached max_total_ips ({}) — rejected {}",
                            req.inbound_tag, req.inbound_max_total_ips, req.client_ip
                        );
                        drop(pres);
                        self.record_block(&req, reason.clone());
                        bail!(reason);
                    }
                    IpPolicy::KickOldest => {
                        while pres.recent_ips.len() >= req.inbound_max_total_ips as usize {
                            if let Some((&oldest_ip, _)) =
                                pres.recent_ips.iter().min_by_key(|(_, ts)| **ts)
                            {
                                pres.recent_ips.remove(&oldest_ip);
                                inbound_ips_to_kick.push(oldest_ip);
                            } else {
                                break;
                            }
                        }
                    }
                }
            }
            pres.recent_ips.insert(req.client_ip, now_inst);
        }

        for ip in inbound_ips_to_kick {
            self.kick_inbound_ip(&req.inbound_tag, ip);
        }

        // ------------------------------------------------------------------
        // B. Effective per-user IP & Device limits (stricter of Config & User)
        // ------------------------------------------------------------------
        let eff_max_ips = effective_cap(u.max_ips, req.inbound_max_ips_per_user);
        let eff_max_devices = effective_cap(u.max_devices, req.inbound_max_devices_per_user);
        // If either the config or the user specifies Reject when imposing a stricter cap, prefer strict Reject
        let eff_policy = if req.inbound_max_ips_per_user > 0 || req.inbound_max_devices_per_user > 0
        {
            if req.inbound_ip_policy == IpPolicy::Reject || u.ip_policy == IpPolicy::Reject {
                IpPolicy::Reject
            } else {
                IpPolicy::KickOldest
            }
        } else {
            u.ip_policy
        };

        let mut ips_to_kick: Vec<IpAddr> = Vec::new();
        let mut devices_to_kick: Vec<String> = Vec::new();

        {
            let pres_entry = self
                .user_presence
                .entry(u.id.clone())
                .or_insert_with(|| Mutex::new(PresenceMap::default()));
            let mut pres = pres_entry.lock().unwrap();

            let mut live_ips = HashSet::new();
            let mut live_devs = HashSet::new();
            for entry in self.conns.iter() {
                if entry.user_id == u.id {
                    live_ips.insert(entry.client_ip);
                    live_devs.insert(entry.device_key.clone());
                }
            }

            pres.recent_ips
                .retain(|ip, ts| live_ips.contains(ip) || now_inst.duration_since(*ts) < ttl);
            // Persistent QUIC tunnels (`tunnel:*`, e.g. Hysteria2) mint a fresh session ID on every
            // reconnect, so retain them ONLY while live (otherwise reconnecting a single device
            // within `ip_ttl_secs` gets falsely locked out under `max_devices = 1` + Reject).
            pres.recent_devices.retain(|dk, ts| {
                live_devs.contains(dk)
                    || (!dk.starts_with("tunnel:") && now_inst.duration_since(*ts) < ttl)
            });

            // 1. Public IP limit check (works on ALL direct configs AND subscriptions)
            if eff_max_ips > 0 && !pres.recent_ips.contains_key(&req.client_ip) {
                if pres.recent_ips.len() >= eff_max_ips as usize {
                    match eff_policy {
                        IpPolicy::Reject => {
                            let reason = format!(
                                "IP limit ({}) reached on '{}' — rejected {}",
                                eff_max_ips, req.inbound_tag, req.client_ip
                            );
                            drop(pres);
                            self.record_block(&req, reason.clone());
                            bail!(reason);
                        }
                        IpPolicy::KickOldest => {
                            while pres.recent_ips.len() >= eff_max_ips as usize {
                                if let Some((&oldest_ip, _)) =
                                    pres.recent_ips.iter().min_by_key(|(_, ts)| **ts)
                                {
                                    pres.recent_ips.remove(&oldest_ip);
                                    ips_to_kick.push(oldest_ip);
                                } else {
                                    break;
                                }
                            }
                        }
                    }
                }
            }

            // 2. Device limit check (HWID + NAT TSval cluster + QUIC session)
            // Reconcile BPF fallback `ip:<IP>` with `nat:<IP>#<id>` for the exact same IP
            // so a SYN capture race during a connection burst never double-counts 1 device as 2.
            let ip_fallback_key = format!("ip:{}", req.client_ip);
            let nat_prefix = format!("nat:{}#", req.client_ip);
            if req.device_key.starts_with(&nat_prefix) {
                pres.recent_devices.remove(&ip_fallback_key);
            } else if req.device_key == ip_fallback_key {
                if let Some(existing_nat) = pres
                    .recent_devices
                    .keys()
                    .find(|k| k.starts_with(&nat_prefix))
                    .cloned()
                {
                    req.device_key = existing_nat;
                }
            }

            let check_dev = eff_max_devices > 0
                && (req.enforce_nat_devices
                    || req.device_key.starts_with("hwid:")
                    || req.device_key.starts_with("tunnel:"));
            if check_dev && !pres.recent_devices.contains_key(&req.device_key) {
                if pres.recent_devices.len() >= eff_max_devices as usize {
                    match eff_policy {
                        IpPolicy::Reject => {
                            let reason = format!(
                                "device limit ({}) reached on '{}' — rejected {}",
                                eff_max_devices, req.inbound_tag, req.device_label
                            );
                            drop(pres);
                            self.record_block(&req, reason.clone());
                            bail!(reason);
                        }
                        IpPolicy::KickOldest => {
                            while pres.recent_devices.len() >= eff_max_devices as usize {
                                if let Some((oldest_dev, _)) =
                                    pres.recent_devices.iter().min_by_key(|(_, ts)| **ts)
                                {
                                    let oldest_dev = oldest_dev.clone();
                                    pres.recent_devices.remove(&oldest_dev);
                                    devices_to_kick.push(oldest_dev);
                                } else {
                                    break;
                                }
                            }
                        }
                    }
                }
            }

            pres.recent_ips.insert(req.client_ip, now_inst);
            pres.recent_devices.insert(req.device_key.clone(), now_inst);
        }

        for ip in ips_to_kick {
            self.kick_user_ip(&u.id, ip);
        }
        for dev in devices_to_kick {
            self.kick_user_device(&u.id, &dev);
        }

        // Live-updatable per-user & per-config speed limiters
        let user_speed = self
            .user_speed
            .entry(u.id.clone())
            .or_insert_with(|| SpeedLimiter::new(u.speed_limit_kbps))
            .clone();
        user_speed.update_rate(u.speed_limit_kbps);

        let inbound_speed = self
            .inbound_speed
            .entry(req.inbound_tag.clone())
            .or_insert_with(|| SpeedLimiter::new(req.inbound_speed_limit_kbps))
            .clone();
        inbound_speed.update_rate(req.inbound_speed_limit_kbps);

        let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let conn_up = Arc::new(AtomicU64::new(0));
        let conn_down = Arc::new(AtomicU64::new(0));
        let (cancel_tx, cancel_rx) = watch::channel(false);

        let uc = self
            .user_counters
            .entry(u.id.clone())
            .or_insert_with(|| Arc::new(UserCounters::new()))
            .clone();
        uc.active_conns.fetch_add(1, Ordering::Relaxed);

        let ic = self
            .inbound_counters
            .entry(req.inbound_tag.clone())
            .or_insert_with(|| Arc::new(InboundCounters::new()))
            .clone();
        ic.active_conns.fetch_add(1, Ordering::Relaxed);

        self.conns.insert(
            conn_id,
            LiveConnEntry {
                conn_id,
                user_id: u.id.clone(),
                username: u.username.clone(),
                inbound_tag: req.inbound_tag.clone(),
                protocol: req.protocol,
                client_ip: req.client_ip,
                device_key: req.device_key,
                device_label: req.device_label,
                os_family: req.os_family,
                target: req.target,
                up_bytes: conn_up.clone(),
                down_bytes: conn_down.clone(),
                started_at: now,
                cancel_tx,
            },
        );

        Ok(ConnGuard {
            conn_id,
            user_id: u.id.clone(),
            inbound_tag: req.inbound_tag,
            limiter: self.clone(),
            conn_up,
            conn_down,
            cancel_rx,
            user_speed,
            inbound_speed,
        })
    }

    fn release(&self, conn_id: u64, user_id: &str, inbound_tag: &str) {
        if self.conns.remove(&conn_id).is_some() {
            if let Some(uc) = self.user_counters.get(user_id) {
                uc.active_conns.fetch_sub(1, Ordering::Relaxed);
            }
            if let Some(ic) = self.inbound_counters.get(inbound_tag) {
                ic.active_conns.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }

    fn add_traffic(&self, user_id: &str, inbound_tag: &str, up: u64, down: u64) {
        if up > 0 {
            self.total_up.fetch_add(up, Ordering::Relaxed);
        }
        if down > 0 {
            self.total_down.fetch_add(down, Ordering::Relaxed);
        }
        if let Some(uc) = self.user_counters.get(user_id) {
            if up > 0 {
                uc.delta_up.fetch_add(up, Ordering::Relaxed);
            }
            if down > 0 {
                uc.delta_down.fetch_add(down, Ordering::Relaxed);
            }
        }
        if let Some(ic) = self.inbound_counters.get(inbound_tag) {
            if up > 0 {
                ic.up_bytes.fetch_add(up, Ordering::Relaxed);
            }
            if down > 0 {
                ic.down_bytes.fetch_add(down, Ordering::Relaxed);
            }
        }
    }

    pub fn user_delta(&self, user_id: &str) -> (u64, u64) {
        match self.user_counters.get(user_id) {
            Some(uc) => (
                uc.delta_up.load(Ordering::Relaxed),
                uc.delta_down.load(Ordering::Relaxed),
            ),
            None => (0, 0),
        }
    }

    pub fn inbound_stats(&self, tag: &str) -> (u64, u64, usize) {
        match self.inbound_counters.get(tag) {
            Some(ic) => (
                ic.up_bytes.load(Ordering::Relaxed),
                ic.down_bytes.load(Ordering::Relaxed),
                ic.active_conns.load(Ordering::Relaxed),
            ),
            None => (0, 0, 0),
        }
    }

    pub fn kick_connection(&self, conn_id: u64) -> bool {
        if let Some(entry) = self.conns.get(&conn_id) {
            let _ = entry.cancel_tx.send(true);
            true
        } else {
            false
        }
    }

    pub fn kick_user(&self, user_id: &str) -> usize {
        let mut count = 0;
        for entry in self.conns.iter() {
            if entry.user_id == user_id {
                let _ = entry.cancel_tx.send(true);
                count += 1;
            }
        }
        count
    }

    pub fn kick_user_ip(&self, user_id: &str, ip: IpAddr) -> usize {
        let ip = normalize_ip(ip);
        let mut count = 0;
        for entry in self.conns.iter() {
            if entry.user_id == user_id && entry.client_ip == ip {
                let _ = entry.cancel_tx.send(true);
                count += 1;
            }
        }
        count
    }

    pub fn kick_inbound_ip(&self, inbound_tag: &str, ip: IpAddr) -> usize {
        let ip = normalize_ip(ip);
        let mut count = 0;
        for entry in self.conns.iter() {
            if entry.inbound_tag == inbound_tag && entry.client_ip == ip {
                let _ = entry.cancel_tx.send(true);
                count += 1;
            }
        }
        count
    }

    pub fn kick_user_device(&self, user_id: &str, device_key: &str) -> usize {
        let mut count = 0;
        for entry in self.conns.iter() {
            if entry.user_id == user_id && entry.device_key == device_key {
                let _ = entry.cancel_tx.send(true);
                count += 1;
            }
        }
        count
    }

    pub fn list_connections(&self) -> Vec<ActiveConnInfo> {
        let mut out: Vec<ActiveConnInfo> = self
            .conns
            .iter()
            .map(|e| ActiveConnInfo {
                conn_id: e.conn_id,
                user_id: e.user_id.clone(),
                username: e.username.clone(),
                inbound_tag: e.inbound_tag.clone(),
                protocol: e.protocol.clone(),
                client_ip: e.client_ip.to_string(),
                device_key: e.device_key.clone(),
                device_label: e.device_label.clone(),
                os_family: e.os_family.clone(),
                target: e.target.clone(),
                up_bytes: e.up_bytes.load(Ordering::Relaxed),
                down_bytes: e.down_bytes.load(Ordering::Relaxed),
                started_at: e.started_at,
            })
            .collect();
        out.sort_by(|a, b| b.started_at.cmp(&a.started_at));
        out
    }

    pub fn user_live_snapshot(&self, user_id: &str) -> UserLiveSnapshot {
        let (delta_up, delta_down) = self.user_delta(user_id);
        let active_conns = self
            .user_counters
            .get(user_id)
            .map(|uc| uc.active_conns.load(Ordering::Relaxed))
            .unwrap_or(0);
        let mut ips = HashSet::new();
        let mut devs = HashSet::new();
        for e in self.conns.iter() {
            if e.user_id == user_id {
                ips.insert(e.client_ip.to_string());
                devs.insert(e.device_label.clone());
            }
        }
        UserLiveSnapshot {
            user_id: user_id.to_string(),
            delta_up,
            delta_down,
            active_conns,
            active_ips: ips.into_iter().collect(),
            active_devices: devs.into_iter().collect(),
        }
    }

    pub fn online_user_count(&self) -> usize {
        let mut set = HashSet::new();
        for e in self.conns.iter() {
            set.insert(e.user_id.clone());
        }
        set.len()
    }

    pub fn flush_to_store(&self, store: &Store) {
        let mut deltas: Vec<(String, u64, u64)> = Vec::new();
        for entry in self.user_counters.iter() {
            let up = entry.delta_up.load(Ordering::Relaxed);
            let dn = entry.delta_down.load(Ordering::Relaxed);
            if up > 0 || dn > 0 {
                deltas.push((entry.key().clone(), up, dn));
            }
        }
        let mut inb_deltas: Vec<(String, u64, u64)> = Vec::new();
        for entry in self.inbound_counters.iter() {
            let up = entry.up_bytes.load(Ordering::Relaxed);
            let dn = entry.down_bytes.load(Ordering::Relaxed);
            if up > 0 || dn > 0 {
                inb_deltas.push((entry.key().clone(), up, dn));
            }
        }
        if deltas.is_empty() && inb_deltas.is_empty() {
            return;
        }
        // Only subtract flushed deltas AFTER `store.mutate` succeeds so live reads never
        // observe a momentary 0-byte drop and failed writes never lose traffic counters.
        if store
            .mutate(|state| {
                for (uid, up, dn) in &deltas {
                    if let Some(u) = state.users.iter_mut().find(|u| u.id == *uid) {
                        u.up_bytes = u.up_bytes.saturating_add(*up);
                        u.down_bytes = u.down_bytes.saturating_add(*dn);
                    }
                }
                for (tag, up, dn) in &inb_deltas {
                    if let Some(i) = state.inbounds.iter_mut().find(|i| i.tag == *tag) {
                        i.up_bytes = i.up_bytes.saturating_add(*up);
                        i.down_bytes = i.down_bytes.saturating_add(*dn);
                    }
                }
            })
            .is_ok()
        {
            for (uid, up, dn) in deltas {
                if let Some(uc) = self.user_counters.get(&uid) {
                    if up > 0 {
                        let _ = uc.delta_up.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |c| {
                            Some(c.saturating_sub(up))
                        });
                    }
                    if dn > 0 {
                        let _ = uc.delta_down.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |c| {
                            Some(c.saturating_sub(dn))
                        });
                    }
                }
            }
            for (tag, up, dn) in inb_deltas {
                if let Some(ic) = self.inbound_counters.get(&tag) {
                    if up > 0 {
                        let _ = ic.up_bytes.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |c| {
                            Some(c.saturating_sub(up))
                        });
                    }
                    if dn > 0 {
                        let _ = ic.down_bytes.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |c| {
                            Some(c.saturating_sub(dn))
                        });
                    }
                }
            }
        }
    }

    pub fn enforce_active_quotas(&self, store: &Store) {
        let now = now_secs();

        let mut reset_ids = Vec::new();
        let _ = store.mutate(|state| {
            for u in &mut state.users {
                if let Some(interval) = u.reset_strategy.interval_secs() {
                    let base = if u.last_reset_at > 0 {
                        u.last_reset_at
                    } else {
                        u.created_at
                    };
                    if base > 0 && now.saturating_sub(base) >= interval {
                        u.up_bytes = 0;
                        u.down_bytes = 0;
                        u.last_reset_at = now;
                        reset_ids.push(u.id.clone());
                    }
                }
            }
        });
        for uid in reset_ids {
            if let Some(uc) = self.user_counters.get(&uid) {
                uc.delta_up.store(0, Ordering::Relaxed);
                uc.delta_down.store(0, Ordering::Relaxed);
            }
        }

        let users = store.read(|s| s.users.clone());
        for u in users {
            let (du, dd) = self.user_delta(&u.id);
            if !u.enabled || u.is_expired(now) || u.is_over_quota(du, dd) {
                self.kick_user(&u.id);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{ResetStrategy, UserRecord};

    fn sample_user(max_ips: u32, max_devices: u32, policy: IpPolicy) -> UserRecord {
        UserRecord {
            id: "u1".into(),
            username: "alice".into(),
            enabled: true,
            uuid: "00000000-0000-4000-8000-000000000001".into(),
            password: "pass".into(),
            sub_token: "tok".into(),
            quota_bytes: 0,
            up_bytes: 0,
            down_bytes: 0,
            expires_at: 0,
            max_ips,
            max_devices,
            ip_policy: policy,
            speed_limit_kbps: 0,
            outbound_tag: "direct".into(),
            allowed_inbounds: vec![],
            devices: vec![],
            reset_strategy: ResetStrategy::NoReset,
            last_reset_at: 0,
            on_hold: false,
            on_hold_duration_secs: 0,
            admin_owner: "admin".into(),
            note: String::new(),
            created_at: 0,
        }
    }

    #[test]
    fn enforces_inbound_config_ip_limit_on_direct_config() {
        let lim = RuntimeLimiter::new();
        // User has unlimited IPs (0), but the Config/Inbound enforces max_ips_per_user = 1!
        let u = sample_user(0, 0, IpPolicy::Reject);

        let _g1 = lim
            .admit(AdmissionRequest {
                user: u.clone(),
                inbound_tag: "vless-443".into(),
                protocol: "vless".into(),
                client_ip: "198.51.100.1".parse().unwrap(),
                device_key: "ip:198.51.100.1".into(),
                device_label: "198.51.100.1".into(),
                os_family: "Linux".into(),
                target: "example.com:443".into(),
                inbound_max_ips_per_user: 1,
                inbound_max_devices_per_user: 0,
                inbound_max_total_ips: 0,
                inbound_ip_policy: IpPolicy::Reject,
                inbound_speed_limit_kbps: 0,
                inbound_total_quota_bytes: 0,
                inbound_persisted_bytes: 0,
                inbound_expires_at: 0,
                enforce_nat_devices: false,
                ip_ttl_secs: 60,
            })
            .unwrap();

        let err = lim.admit(AdmissionRequest {
            user: u,
            inbound_tag: "vless-443".into(),
            protocol: "vless".into(),
            client_ip: "198.51.100.2".parse().unwrap(),
            device_key: "ip:198.51.100.2".into(),
            device_label: "198.51.100.2".into(),
            os_family: "Linux".into(),
            target: "example.com:443".into(),
            inbound_max_ips_per_user: 1,
            inbound_max_devices_per_user: 0,
            inbound_max_total_ips: 0,
            inbound_ip_policy: IpPolicy::Reject,
            inbound_speed_limit_kbps: 0,
            inbound_total_quota_bytes: 0,
            inbound_persisted_bytes: 0,
            inbound_expires_at: 0,
            enforce_nat_devices: false,
            ip_ttl_secs: 60,
        });
        assert!(err.is_err());
        assert_eq!(lim.list_block_events().len(), 1);
    }

    #[test]
    fn enforces_same_nat_max_devices() {
        let lim = RuntimeLimiter::new();
        let u = sample_user(2, 1, IpPolicy::Reject);

        let _g1 = lim
            .admit(AdmissionRequest {
                user: u.clone(),
                inbound_tag: "in1".into(),
                protocol: "vless".into(),
                client_ip: "198.51.100.10".parse().unwrap(),
                device_key: "nat:198.51.100.10#1".into(),
                device_label: "Linux/Android #1".into(),
                os_family: "Linux/Android".into(),
                target: "example.com:443".into(),
                inbound_max_ips_per_user: 0,
                inbound_max_devices_per_user: 0,
                inbound_max_total_ips: 0,
                inbound_ip_policy: IpPolicy::Reject,
                inbound_speed_limit_kbps: 0,
                inbound_total_quota_bytes: 0,
                inbound_persisted_bytes: 0,
                inbound_expires_at: 0,
                enforce_nat_devices: true,
                ip_ttl_secs: 60,
            })
            .unwrap();

        let r2 = lim.admit(AdmissionRequest {
            user: u,
            inbound_tag: "in1".into(),
            protocol: "vless".into(),
            client_ip: "198.51.100.10".parse().unwrap(),
            device_key: "nat:198.51.100.10#2".into(),
            device_label: "Linux/Android #2".into(),
            os_family: "Linux/Android".into(),
            target: "example.com:443".into(),
            inbound_max_ips_per_user: 0,
            inbound_max_devices_per_user: 0,
            inbound_max_total_ips: 0,
            inbound_ip_policy: IpPolicy::Reject,
            inbound_speed_limit_kbps: 0,
            inbound_total_quota_bytes: 0,
            inbound_persisted_bytes: 0,
            inbound_expires_at: 0,
            enforce_nat_devices: true,
            ip_ttl_secs: 60,
        });
        assert!(r2.is_err());
    }

    #[test]
    fn fallback_ip_key_and_nat_cluster_same_ip_do_not_double_count() {
        let lim = RuntimeLimiter::new();
        let u = sample_user(1, 1, IpPolicy::Reject);

        // Connection 1 missed BPF -> fallback `ip:<IP>`
        let _g1 = lim
            .admit(AdmissionRequest {
                user: u.clone(),
                inbound_tag: "vmess-443".into(),
                protocol: "vmess".into(),
                client_ip: "198.51.100.20".parse().unwrap(),
                device_key: "ip:198.51.100.20".into(),
                device_label: "198.51.100.20".into(),
                os_family: "Unknown".into(),
                target: "example.com:443".into(),
                inbound_max_ips_per_user: 0,
                inbound_max_devices_per_user: 0,
                inbound_max_total_ips: 0,
                inbound_ip_policy: IpPolicy::Reject,
                inbound_speed_limit_kbps: 0,
                inbound_total_quota_bytes: 0,
                inbound_persisted_bytes: 0,
                inbound_expires_at: 0,
                enforce_nat_devices: true,
                ip_ttl_secs: 60,
            })
            .unwrap();

        // Connection 2 from the exact same IP got BPF fingerprint `nat:<IP>#1` -> must NOT be blocked!
        let _g2 = lim
            .admit(AdmissionRequest {
                user: u.clone(),
                inbound_tag: "vmess-443".into(),
                protocol: "vmess".into(),
                client_ip: "198.51.100.20".parse().unwrap(),
                device_key: "nat:198.51.100.20#1".into(),
                device_label: "Linux/Android #1".into(),
                os_family: "Linux/Android".into(),
                target: "example.com:443".into(),
                inbound_max_ips_per_user: 0,
                inbound_max_devices_per_user: 0,
                inbound_max_total_ips: 0,
                inbound_ip_policy: IpPolicy::Reject,
                inbound_speed_limit_kbps: 0,
                inbound_total_quota_bytes: 0,
                inbound_persisted_bytes: 0,
                inbound_expires_at: 0,
                enforce_nat_devices: true,
                ip_ttl_secs: 60,
            })
            .unwrap();

        // Connection 3 missed BPF again -> must reuse `nat:<IP>#1` and NOT be blocked!
        let _g3 = lim
            .admit(AdmissionRequest {
                user: u,
                inbound_tag: "vmess-443".into(),
                protocol: "vmess".into(),
                client_ip: "198.51.100.20".parse().unwrap(),
                device_key: "ip:198.51.100.20".into(),
                device_label: "198.51.100.20".into(),
                os_family: "Unknown".into(),
                target: "example.com:443".into(),
                inbound_max_ips_per_user: 0,
                inbound_max_devices_per_user: 0,
                inbound_max_total_ips: 0,
                inbound_ip_policy: IpPolicy::Reject,
                inbound_speed_limit_kbps: 0,
                inbound_total_quota_bytes: 0,
                inbound_persisted_bytes: 0,
                inbound_expires_at: 0,
                enforce_nat_devices: true,
                ip_ttl_secs: 60,
            })
            .unwrap();
    }

    #[test]
    fn hysteria2_tunnel_reconnect_not_locked_out_after_disconnect() {
        let lim = RuntimeLimiter::new();
        let u = sample_user(0, 1, IpPolicy::Reject);

        // First Hysteria2 session connects
        let g1 = lim
            .admit(AdmissionRequest {
                user: u.clone(),
                inbound_tag: "hy2-8443".into(),
                protocol: "hysteria2".into(),
                client_ip: "198.51.100.30".parse().unwrap(),
                device_key: "tunnel:hy2:1".into(),
                device_label: "Hysteria2 #1 (198.51.100.30)".into(),
                os_family: "QUIC/Hy2".into(),
                target: "hysteria2://tunnel".into(),
                inbound_max_ips_per_user: 0,
                inbound_max_devices_per_user: 0,
                inbound_max_total_ips: 0,
                inbound_ip_policy: IpPolicy::Reject,
                inbound_speed_limit_kbps: 0,
                inbound_total_quota_bytes: 0,
                inbound_persisted_bytes: 0,
                inbound_expires_at: 0,
                enforce_nat_devices: true,
                ip_ttl_secs: 90,
            })
            .unwrap();

        // Concurrent second tunnel while first is live MUST still be rejected
        let concurrent = lim.admit(AdmissionRequest {
            user: u.clone(),
            inbound_tag: "hy2-8443".into(),
            protocol: "hysteria2".into(),
            client_ip: "198.51.100.30".parse().unwrap(),
            device_key: "tunnel:hy2:2".into(),
            device_label: "Hysteria2 #2 (198.51.100.30)".into(),
            os_family: "QUIC/Hy2".into(),
            target: "hysteria2://tunnel".into(),
            inbound_max_ips_per_user: 0,
            inbound_max_devices_per_user: 0,
            inbound_max_total_ips: 0,
            inbound_ip_policy: IpPolicy::Reject,
            inbound_speed_limit_kbps: 0,
            inbound_total_quota_bytes: 0,
            inbound_persisted_bytes: 0,
            inbound_expires_at: 0,
            enforce_nat_devices: true,
            ip_ttl_secs: 90,
        });
        assert!(concurrent.is_err());

        // First tunnel disconnects -> reconnecting immediately as tunnel:hy2:3 MUST succeed!
        drop(g1);
        let _g3 = lim
            .admit(AdmissionRequest {
                user: u,
                inbound_tag: "hy2-8443".into(),
                protocol: "hysteria2".into(),
                client_ip: "198.51.100.30".parse().unwrap(),
                device_key: "tunnel:hy2:3".into(),
                device_label: "Hysteria2 #3 (198.51.100.30)".into(),
                os_family: "QUIC/Hy2".into(),
                target: "hysteria2://tunnel".into(),
                inbound_max_ips_per_user: 0,
                inbound_max_devices_per_user: 0,
                inbound_max_total_ips: 0,
                inbound_ip_policy: IpPolicy::Reject,
                inbound_speed_limit_kbps: 0,
                inbound_total_quota_bytes: 0,
                inbound_persisted_bytes: 0,
                inbound_expires_at: 0,
                enforce_nat_devices: true,
                ip_ttl_secs: 90,
            })
            .unwrap();
    }

    #[tokio::test]
    async fn token_bucket_speed_limiter_actually_throttles() {
        // 64 KB/s cap -> burst ~16 KB, sending 48 KB should take at least ~350 ms
        let lim = SpeedLimiter::new(64);
        let t0 = Instant::now();
        for _ in 0..3 {
            lim.throttle(16_384).await;
        }
        assert!(t0.elapsed() >= Duration::from_millis(300));
    }
}
