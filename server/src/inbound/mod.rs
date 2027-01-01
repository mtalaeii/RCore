//! Server protocol inbound handlers (VLESS + Vision, VMess AEAD, Trojan,
//! Shadowsocks 2022, Hysteria2 QUIC) and shared user authentication / admission context.

pub mod hysteria2;
pub mod shadowsocks;
pub mod trojan;
pub mod vless;
pub mod vmess;

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Result;
use sha2::{Digest, Sha224};
use uuid::Uuid;

use crate::limiter::{AdmissionRequest, ConnGuard, RuntimeLimiter};
use crate::model::{InboundConfig, Protocol, RegisteredDevice, UserRecord};
use crate::net_util::BoxStream;
use crate::store::Store;
use crate::syn_fp::{ResolvedNatDevice, SynTracker};

pub struct ServerContext {
    pub store: Store,
    pub limiter: Arc<RuntimeLimiter>,
    pub syn_tracker: Arc<SynTracker>,
}

impl ServerContext {
    pub fn new(store: Store, limiter: Arc<RuntimeLimiter>, syn_tracker: Arc<SynTracker>) -> Arc<Self> {
        Arc::new(Self {
            store,
            limiter,
            syn_tracker,
        })
    }

    /// Resolve a user by UUID, checking both primary `user.uuid` and any
    /// HWID-registered per-device `device.device_uuid`.
    pub fn resolve_user_by_uuid(&self, uuid: &Uuid) -> Option<(UserRecord, Option<RegisteredDevice>)> {
        let target = uuid.to_string();
        self.store.read(|s| {
            for u in &s.users {
                if u.uuid.eq_ignore_ascii_case(&target) {
                    return Some((u.clone(), None));
                }
                for dev in &u.devices {
                    if dev.device_uuid.eq_ignore_ascii_case(&target) {
                        return Some((u.clone(), Some(dev.clone())));
                    }
                }
            }
            None
        })
    }

    /// Resolve a user by plaintext password (used by Hysteria2 and Shadowsocks 2022).
    pub fn resolve_user_by_password(&self, password: &str) -> Option<(UserRecord, Option<RegisteredDevice>)> {
        self.store.read(|s| {
            for u in &s.users {
                if u.password == password || u.uuid.eq_ignore_ascii_case(password) {
                    return Some((u.clone(), None));
                }
                for dev in &u.devices {
                    if dev.device_uuid.eq_ignore_ascii_case(password) {
                        return Some((u.clone(), Some(dev.clone())));
                    }
                }
            }
            None
        })
    }

    /// Resolve a user by 56-byte lowercase hex SHA-224 Trojan password hash.
    pub fn resolve_user_by_trojan_hash(
        &self,
        hash_hex: &[u8; 56],
    ) -> Option<(UserRecord, Option<RegisteredDevice>)> {
        self.store.read(|s| {
            for u in &s.users {
                if trojan_sha224(&u.password) == *hash_hex || trojan_sha224(&u.uuid) == *hash_hex {
                    return Some((u.clone(), None));
                }
                for dev in &u.devices {
                    if trojan_sha224(&dev.device_uuid) == *hash_hex {
                        return Some((u.clone(), Some(dev.clone())));
                    }
                }
            }
            None
        })
    }

    /// Admit an authenticated user connection through the live IP/Device/Quota/QoS limiter.
    pub fn admit_user(
        &self,
        mut user: UserRecord,
        device: Option<RegisteredDevice>,
        inb: &InboundConfig,
        peer: SocketAddr,
        nat_dev: &ResolvedNatDevice,
        target: String,
        tunnel_override_key: Option<(String, String)>,
    ) -> Result<ConnGuard> {
        // Activate `on_hold` users automatically on their very first connection (PasarGuard style)
        if user.on_hold && user.enabled {
            let now = crate::model::now_secs();
            let dur = user.on_hold_duration_secs;
            let uid = user.id.clone();
            let _ = self.store.mutate(|s| {
                if let Some(u) = s.users.iter_mut().find(|x| x.id == uid) {
                    if u.on_hold {
                        u.on_hold = false;
                        if dur > 0 {
                            u.expires_at = now.saturating_add(dur);
                        }
                    }
                }
            });
            user.on_hold = false;
            if dur > 0 {
                user.expires_at = now.saturating_add(dur);
            }
        }

        let (enforce_nat, ip_ttl) = self
            .store
            .read(|s| (s.settings.enforce_nat_devices, s.settings.ip_ttl_secs));

        let (device_key, device_label, os_family) = if let Some(dev) = device {
            let os = if dev.device_os.is_empty() {
                nat_dev.os_family.clone()
            } else if dev.os_version.is_empty() {
                dev.device_os.clone()
            } else {
                format!("{} {}", dev.device_os, dev.os_version)
            };
            let label = if dev.device_model.is_empty() {
                format!("HWID:{} ({})", &dev.hwid[..dev.hwid.len().min(8)], os)
            } else {
                format!("{} · {}", dev.device_model, os)
            };
            (format!("hwid:{}", dev.hwid), label, os)
        } else if let Some((tk, tl)) = tunnel_override_key {
            (tk, tl, nat_dev.os_family.clone())
        } else {
            (
                nat_dev.device_key.clone(),
                nat_dev.device_label.clone(),
                nat_dev.os_family.clone(),
            )
        };

        self.limiter.admit(AdmissionRequest {
            user,
            inbound_tag: inb.tag.clone(),
            protocol: inb.protocol.as_str().to_string(),
            client_ip: peer.ip(),
            device_key,
            device_label,
            os_family,
            target,
            inbound_max_ips_per_user: inb.max_ips_per_user,
            inbound_max_devices_per_user: inb.max_devices_per_user,
            inbound_max_total_ips: inb.max_total_ips,
            inbound_ip_policy: inb.ip_policy,
            inbound_speed_limit_kbps: inb.speed_limit_kbps,
            inbound_total_quota_bytes: inb.total_quota_bytes,
            inbound_persisted_bytes: inb.up_bytes.saturating_add(inb.down_bytes),
            inbound_expires_at: inb.expires_at,
            enforce_nat_devices: enforce_nat,
            ip_ttl_secs: ip_ttl,
        })
    }
}

pub fn trojan_sha224(password: &str) -> [u8; 56] {
    let digest = Sha224::digest(password.as_bytes());
    let hex_str = hex::encode(digest);
    let mut out = [0u8; 56];
    out.copy_from_slice(hex_str.as_bytes());
    out
}

pub async fn dispatch_tcp_inbound(
    ctx: Arc<ServerContext>,
    inb: InboundConfig,
    stream: BoxStream,
    peer: SocketAddr,
    nat_dev: ResolvedNatDevice,
) {
    match inb.protocol {
        Protocol::Vless => vless::handle_vless(ctx, inb, stream, peer, nat_dev).await,
        Protocol::Vmess => vmess::handle_vmess(ctx, inb, stream, peer, nat_dev).await,
        Protocol::Trojan => trojan::handle_trojan(ctx, inb, stream, peer, nat_dev).await,
        Protocol::Shadowsocks => shadowsocks::handle_ss2022(ctx, inb, stream, peer, nat_dev).await,
        Protocol::Hysteria2 => {}
    }
}
