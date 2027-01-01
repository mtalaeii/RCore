//! Real-time per-user & per-inbound enforcement, IP/device limiting,
//! live connection tracking with instant kick, and async token-bucket QoS.

use std::collections::{HashMap, HashSet};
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

#[derive(Debug, Clone, Serialize)]
pub struct UserLiveSnapshot {
    pub user_id: String,
    pub delta_up: u64,
    pub delta_down: u64,
    pub active_conns: usize,
    pub active_ips: Vec<String>,
    pub active_devices: Vec<String>,
}

/// Token bucket rate limiter (in bytes/sec) shared across all connections of a user.
pub struct TokenBucket {
    rate_bytes_per_sec: f64,
    capacity: f64,
    tokens: f64,
    last_refill: Instant,
}

impl TokenBucket {
    pub fn new(kbps: u64) -> Self {
        // kbps is kilobytes/sec (1024 B/s)
        let rate = (kbps.max(1) as f64) * 1024.0;
        let cap = (rate * 0.5).max(32_768.0);
        Self {
            rate_bytes_per_sec: rate,
            capacity: cap,
            tokens: cap,
            last_refill: Instant::now(),
        }
    }

    pub fn update_rate(&mut self, kbps: u64) {
        let rate = (kbps.max(1) as f64) * 1024.0;
        self.rate_bytes_per_sec = rate;
        self.capacity = (rate * 0.5).max(32_768.0);
        if self.tokens > self.capacity {
            self.tokens = self.capacity;
        }
    }

    /// Consume `bytes` tokens and return how long the caller should sleep (if any).
    pub fn take(&mut self, bytes: usize) -> Duration {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.last_refill = now;
        self.tokens = (self.tokens + elapsed * self.rate_bytes_per_sec).min(self.capacity);
        self.tokens -= bytes as f64;
        if self.tokens >= 0.0 {
            Duration::ZERO
        } else {
            let wait_secs = (-self.tokens) / self.rate_bytes_per_sec;
            Duration::from_secs_f64(wait_secs.min(2.0))
        }
    }
}

#[derive(Clone)]
pub struct SpeedLimiter {
    inner: Arc<Mutex<TokenBucket>>,
}

impl SpeedLimiter {
    pub fn new(kbps: u64) -> Self {
        Self {
            inner: Arc::new(Mutex::new(TokenBucket::new(kbps))),
        }
    }

    pub fn update_rate(&self, kbps: u64) {
        if let Ok(mut b) = self.inner.lock() {
            b.update_rate(kbps);
        }
    }

    pub async fn throttle(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let wait = {
            let mut b = self.inner.lock().unwrap();
            b.take(bytes)
        };
        if !wait.is_zero() {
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

/// Sliding recent-activity tracker per user so rapid short-lived connections
/// still respect `max_ips` and `max_devices` within `ip_ttl_secs`.
#[derive(Default)]
struct UserPresence {
    /// IP -> last active instant
    recent_ips: HashMap<IpAddr, Instant>,
    /// device_key -> last active instant
    recent_devices: HashMap<String, Instant>,
}

pub struct AdmissionRequest {
    pub user: UserRecord,
    pub inbound_tag: String,
    pub protocol: String,
    pub client_ip: IpAddr,
    /// Stable device key (HWID UUID, NAT TSval cluster ID, QUIC session ID, or IP fallback).
    pub device_key: String,
    /// Human-readable device label for the panel UI.
    pub device_label: String,
    pub os_family: String,
    pub target: String,
    pub enforce_nat_devices: bool,
    pub ip_ttl_secs: u64,
}

/// RAII connection lease returned by `RuntimeLimiter::admit`.
/// Dropping the lease automatically decrements active connection counts and
/// removes the entry from the live connection table.
pub struct ConnGuard {
    conn_id: u64,
    user_id: String,
    inbound_tag: String,
    limiter: Arc<RuntimeLimiter>,
    pub conn_up: Arc<AtomicU64>,
    pub conn_down: Arc<AtomicU64>,
    pub cancel_rx: watch::Receiver<bool>,
    pub speed_limiter: Option<SpeedLimiter>,
}

impl ConnGuard {
    pub fn record_up(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        self.conn_up.fetch_add(bytes, Ordering::Relaxed);
        self.limiter.add_traffic(&self.user_id, &self.inbound_tag, bytes, 0);
    }

    pub fn record_down(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        self.conn_down.fetch_add(bytes, Ordering::Relaxed);
        self.limiter.add_traffic(&self.user_id, &self.inbound_tag, 0, bytes);
    }

    pub fn is_cancelled(&self) -> bool {
        *self.cancel_rx.borrow()
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.limiter.release(self.conn_id, &self.user_id, &self.inbound_tag);
    }
}

pub struct RuntimeLimiter {
    next_conn_id: AtomicU64,
    conns: DashMap<u64, LiveConnEntry>,
    user_counters: DashMap<String, Arc<UserCounters>>,
    inbound_counters: DashMap<String, Arc<InboundCounters>>,
    user_presence: DashMap<String, Mutex<UserPresence>>,
    user_speed: DashMap<String, SpeedLimiter>,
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
            user_speed: DashMap::new(),
            total_up: AtomicU64::new(0),
            total_down: AtomicU64::new(0),
            started_at: Instant::now(),
        })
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

    /// Admit a newly authenticated connection immediately (< 1 ms).
    pub fn admit(self: &Arc<Self>, req: AdmissionRequest) -> Result<ConnGuard> {
        let now = now_secs();
        let u = &req.user;
        if !u.enabled {
            bail!("user '{}' is disabled", u.username);
        }
        if !u.is_inbound_allowed(&req.inbound_tag) {
            bail!(
                "user '{}' is not permitted on inbound '{}'",
                u.username,
                req.inbound_tag
            );
        }
        if u.is_expired(now) {
            bail!("user '{}' has expired", u.username);
        }

        let (delta_up, delta_down) = self.user_delta(&u.id);
        if u.is_over_quota(delta_up, delta_down) {
            bail!("user '{}' exceeded traffic quota", u.username);
        }

        // Enforce max_ips and max_devices
        let ttl = Duration::from_secs(req.ip_ttl_secs.max(10));
        let now_inst = Instant::now();

        let mut ips_to_kick: Vec<IpAddr> = Vec::new();
        let mut devices_to_kick: Vec<String> = Vec::new();

        {
            let pres_entry = self
                .user_presence
                .entry(u.id.clone())
                .or_insert_with(|| Mutex::new(UserPresence::default()));
            let mut pres = pres_entry.lock().unwrap();

            // Refresh currently active IPs & devices from live connections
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
            pres.recent_devices
                .retain(|dk, ts| live_devs.contains(dk) || now_inst.duration_since(*ts) < ttl);

            // 1. Public IP limit check
            if u.max_ips > 0 && !pres.recent_ips.contains_key(&req.client_ip) {
                if pres.recent_ips.len() >= u.max_ips as usize {
                    match u.ip_policy {
                        IpPolicy::Reject => {
                            bail!(
                                "user '{}' reached max_ips ({}) — rejected {}",
                                u.username,
                                u.max_ips,
                                req.client_ip
                            );
                        }
                        IpPolicy::KickOldest => {
                            while pres.recent_ips.len() >= u.max_ips as usize {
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
            let check_dev = u.max_devices > 0
                && (req.enforce_nat_devices
                    || req.device_key.starts_with("hwid:")
                    || req.device_key.starts_with("tunnel:"));
            if check_dev && !pres.recent_devices.contains_key(&req.device_key) {
                if pres.recent_devices.len() >= u.max_devices as usize {
                    match u.ip_policy {
                        IpPolicy::Reject => {
                            bail!(
                                "user '{}' reached max_devices ({}) — rejected device {}",
                                u.username,
                                u.max_devices,
                                req.device_label
                            );
                        }
                        IpPolicy::KickOldest => {
                            while pres.recent_devices.len() >= u.max_devices as usize {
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

        // Execute FIFO kicks outside presence lock
        for ip in ips_to_kick {
            self.kick_user_ip(&u.id, ip);
        }
        for dev in devices_to_kick {
            self.kick_user_device(&u.id, &dev);
        }

        // Speed limiter (QoS)
        let speed_limiter = if u.speed_limit_kbps > 0 {
            let lim = self
                .user_speed
                .entry(u.id.clone())
                .or_insert_with(|| SpeedLimiter::new(u.speed_limit_kbps))
                .clone();
            lim.update_rate(u.speed_limit_kbps);
            Some(lim)
        } else {
            self.user_speed.remove(&u.id);
            None
        };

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
            speed_limiter,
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
        let mut count = 0;
        for entry in self.conns.iter() {
            if entry.user_id == user_id && entry.client_ip == ip {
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

    /// Flush accumulated per-user traffic deltas into persistent `Store`.
    pub fn flush_to_store(&self, store: &Store) {
        let mut deltas: Vec<(String, u64, u64)> = Vec::new();
        for entry in self.user_counters.iter() {
            let up = entry.delta_up.swap(0, Ordering::Relaxed);
            let dn = entry.delta_down.swap(0, Ordering::Relaxed);
            if up > 0 || dn > 0 {
                deltas.push((entry.key().clone(), up, dn));
            }
        }
        if deltas.is_empty() {
            return;
        }
        let _ = store.mutate(|state| {
            for (uid, up, dn) in deltas {
                if let Some(u) = state.users.iter_mut().find(|u| u.id == uid) {
                    u.up_bytes = u.up_bytes.saturating_add(up);
                    u.down_bytes = u.down_bytes.saturating_add(dn);
                }
            }
        });
    }

    /// Enforce live quotas, expiry, and periodic traffic reset schedules on active users.
    pub fn enforce_active_quotas(&self, store: &Store) {
        let now = now_secs();

        // 1. Apply periodic traffic resets (Daily / Weekly / Monthly / Yearly)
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

        // 2. Kick users who became disabled, expired, or over-quota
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
    use crate::model::UserRecord;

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
            reset_strategy: crate::model::ResetStrategy::NoReset,
            last_reset_at: 0,
            on_hold: false,
            on_hold_duration_secs: 0,
            admin_owner: "admin".into(),
            note: String::new(),
            created_at: 0,
        }
    }

    #[test]
    fn enforces_max_ips_reject_and_kick_oldest() {
        let lim = RuntimeLimiter::new();
        let u = sample_user(1, 0, IpPolicy::Reject);

        let g1 = lim
            .admit(AdmissionRequest {
                user: u.clone(),
                inbound_tag: "in1".into(),
                protocol: "vless".into(),
                client_ip: "198.51.100.1".parse().unwrap(),
                device_key: "ip:198.51.100.1".into(),
                device_label: "198.51.100.1".into(),
                os_family: "Linux".into(),
                target: "example.com:443".into(),
                enforce_nat_devices: false,
                ip_ttl_secs: 60,
            })
            .unwrap();

        // 2nd IP rejected under Reject policy
        let err = lim.admit(AdmissionRequest {
            user: u.clone(),
            inbound_tag: "in1".into(),
            protocol: "vless".into(),
            client_ip: "198.51.100.2".parse().unwrap(),
            device_key: "ip:198.51.100.2".into(),
            device_label: "198.51.100.2".into(),
            os_family: "Linux".into(),
            target: "example.com:443".into(),
            enforce_nat_devices: false,
            ip_ttl_secs: 60,
        });
        assert!(err.is_err());

        // Under KickOldest, 2nd IP kicks 1st IP
        let u_kick = sample_user(1, 0, IpPolicy::KickOldest);
        let g2 = lim
            .admit(AdmissionRequest {
                user: u_kick,
                inbound_tag: "in1".into(),
                protocol: "vless".into(),
                client_ip: "198.51.100.2".parse().unwrap(),
                device_key: "ip:198.51.100.2".into(),
                device_label: "198.51.100.2".into(),
                os_family: "Linux".into(),
                target: "example.com:443".into(),
                enforce_nat_devices: false,
                ip_ttl_secs: 60,
            })
            .unwrap();
        assert!(g1.is_cancelled());
        assert!(!g2.is_cancelled());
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
                enforce_nat_devices: true,
                ip_ttl_secs: 60,
            })
            .unwrap();

        // Same public IP, different NAT TSval device cluster -> blocked!
        let r2 = lim.admit(AdmissionRequest {
            user: u,
            inbound_tag: "in1".into(),
            protocol: "vless".into(),
            client_ip: "198.51.100.10".parse().unwrap(),
            device_key: "nat:198.51.100.10#2".into(),
            device_label: "Linux/Android #2".into(),
            os_family: "Linux/Android".into(),
            target: "example.com:443".into(),
            enforce_nat_devices: true,
            ip_ttl_secs: 60,
        });
        assert!(r2.is_err());
    }
}
