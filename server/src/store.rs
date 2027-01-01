//! Crash-safe atomic persistence, cryptographic key generators, password KDF,
//! and stateless HMAC-SHA256 session tokens for `rcore-server`.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use anyhow::{Context, Result};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;
use uuid::Uuid;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::model::{
    now_secs, AdminRecord, GlobalSettings, InboundConfig, IpPolicy, OutboundConfig, PanelConfig,
    Protocol, RealitySettings, ResetStrategy, RoutingConfig, Security, ServerState, SubSettings,
    TlsSettings, Transport, UserRecord, UserTemplate,
};

type HmacSha256 = Hmac<Sha256>;

/// Credentials returned only when initializing a brand-new server state.
#[derive(Debug, Clone)]
pub struct InitCredentials {
    pub username: String,
    pub password: String,
    pub panel_port: u16,
    pub base_path: String,
}

#[derive(Clone)]
pub struct Store {
    path: PathBuf,
    data_dir: PathBuf,
    state: Arc<RwLock<ServerState>>,
}

impl Store {
    pub fn load_or_init(data_dir: &Path) -> Result<(Self, Option<InitCredentials>)> {
        fs::create_dir_all(data_dir)
            .with_context(|| format!("creating data directory {}", data_dir.display()))?;
        let path = data_dir.join("state.json");
        if path.exists() {
            let raw = fs::read_to_string(&path)
                .with_context(|| format!("reading {}", path.display()))?;
            let state: ServerState = serde_json::from_str(&raw)
                .with_context(|| format!("parsing {}", path.display()))?;
            return Ok((
                Self {
                    path,
                    data_dir: data_dir.to_path_buf(),
                    state: Arc::new(RwLock::new(state)),
                },
                None,
            ));
        }

        let username = "admin".to_string();
        let password = generate_random_alnum(16);
        let salt = generate_random_hex(16);
        let password_hash = hash_password(&password, &salt);
        let jwt_secret = generate_random_hex(32);
        let base_path = format!("/p-{}", generate_random_alnum(10).to_lowercase());
        let (priv_key, pub_key) = generate_reality_keypair();
        let short_id = generate_short_id();

        let default_inbound = InboundConfig {
            id: Uuid::new_v4().to_string(),
            tag: "vless-reality-443".to_string(),
            enabled: true,
            protocol: Protocol::Vless,
            listen: "0.0.0.0".to_string(),
            port: 443,
            security: Security::Reality,
            transport: Transport::Tcp,
            flow: "xtls-rprx-vision".to_string(),
            reality: RealitySettings {
                dest: "www.microsoft.com:443".to_string(),
                server_names: vec!["www.microsoft.com".to_string()],
                private_key: priv_key,
                public_key: pub_key,
                short_ids: vec![short_id],
                max_time_diff_ms: 120_000,
                fingerprint: "chrome".to_string(),
                spider_x: "/".to_string(),
            },
            tls: TlsSettings::default(),
            ws_path: String::new(),
            ws_host: String::new(),
            grpc_service_name: String::new(),
            ss_method: "2022-blake3-aes-128-gcm".to_string(),
            ss_server_key: generate_ss2022_key("2022-blake3-aes-128-gcm"),
            hy2_obfs_password: String::new(),
            hy2_masquerade: String::new(),
            hy2_up_mbps: 100,
            hy2_down_mbps: 100,
            sniffing: true,
            max_ips_per_user: 0,
            max_devices_per_user: 0,
            max_total_ips: 0,
            ip_policy: IpPolicy::Reject,
            speed_limit_kbps: 0,
            total_quota_bytes: 0,
            up_bytes: 0,
            down_bytes: 0,
            expires_at: 0,
            remark: "Default VLESS + REALITY + Vision on :443".to_string(),
        };

        let default_user = UserRecord {
            id: Uuid::new_v4().to_string(),
            username: "default".to_string(),
            enabled: true,
            uuid: Uuid::new_v4().to_string(),
            password: generate_random_alnum(20),
            sub_token: generate_random_alnum(24),
            quota_bytes: 0,
            up_bytes: 0,
            down_bytes: 0,
            expires_at: 0,
            max_ips: 2,
            max_devices: 2,
            ip_policy: IpPolicy::Reject,
            speed_limit_kbps: 0,
            outbound_tag: "direct".to_string(),
            allowed_inbounds: Vec::new(),
            devices: Vec::new(),
            reset_strategy: ResetStrategy::NoReset,
            last_reset_at: now_secs(),
            on_hold: false,
            on_hold_duration_secs: 0,
            admin_owner: username.clone(),
            note: "Initial default user".to_string(),
            created_at: now_secs(),
        };

        let default_admin = AdminRecord {
            id: Uuid::new_v4().to_string(),
            username: username.clone(),
            password_salt: salt.clone(),
            password_hash: password_hash.clone(),
            is_sudo: true,
            created_at: now_secs(),
        };

        let default_template = UserTemplate {
            id: Uuid::new_v4().to_string(),
            name: "Standard 50GB / 30d".to_string(),
            quota_bytes: 50 * 1024 * 1024 * 1024,
            expire_days: 30,
            max_ips: 2,
            max_devices: 2,
            ip_policy: IpPolicy::Reject,
            speed_limit_kbps: 0,
            reset_strategy: ResetStrategy::Month,
            allowed_inbounds: Vec::new(),
            username_prefix: "user_".to_string(),
        };

        let state = ServerState {
            version: 1,
            panel: PanelConfig {
                bind: "0.0.0.0".to_string(),
                port: 2053,
                base_path: base_path.clone(),
                username: username.clone(),
                password_salt: salt,
                password_hash,
                jwt_secret,
                public_host: String::new(),
                sub_base_url: String::new(),
                tls_enabled: false,
                cert_path: String::new(),
                key_path: String::new(),
            },
            settings: GlobalSettings::default(),
            sub_settings: SubSettings {
                profile_title: "rcore-server".to_string(),
                support_url: String::new(),
                update_interval_hours: 12,
                announce: String::new(),
            },
            admins: vec![default_admin],
            templates: vec![default_template],
            nodes: Vec::new(),
            inbounds: vec![default_inbound],
            users: vec![default_user],
            outbounds: vec![
                OutboundConfig {
                    tag: "direct".to_string(),
                    kind: "direct".to_string(),
                    address: String::new(),
                    port: 0,
                    username: String::new(),
                    password: String::new(),
                },
                OutboundConfig {
                    tag: "block".to_string(),
                    kind: "block".to_string(),
                    address: String::new(),
                    port: 0,
                    username: String::new(),
                    password: String::new(),
                },
            ],
            routing: RoutingConfig::default(),
        };

        let store = Self {
            path,
            data_dir: data_dir.to_path_buf(),
            state: Arc::new(RwLock::new(state)),
        };
        store.save()?;

        let creds = InitCredentials {
            username,
            password,
            panel_port: 2053,
            base_path,
        };
        Ok((store, Some(creds)))
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn snapshot(&self) -> ServerState {
        self.state.read().unwrap().clone()
    }

    pub fn read<R>(&self, f: impl FnOnce(&ServerState) -> R) -> R {
        let guard = self.state.read().unwrap();
        f(&guard)
    }

    pub fn mutate<R>(&self, f: impl FnOnce(&mut ServerState) -> R) -> Result<R> {
        let res = {
            let mut guard = self.state.write().unwrap();
            f(&mut guard)
        };
        self.save()?;
        Ok(res)
    }

    pub fn replace_state(&self, new_state: ServerState) -> Result<()> {
        {
            let mut guard = self.state.write().unwrap();
            *guard = new_state;
        }
        self.save()
    }

    pub fn save(&self) -> Result<()> {
        let json = {
            let guard = self.state.read().unwrap();
            serde_json::to_string_pretty(&*guard).context("serializing state.json")?
        };
        let tmp = self.path.with_extension("json.tmp");
        {
            let mut file = fs::File::create(&tmp)
                .with_context(|| format!("creating {}", tmp.display()))?;
            file.write_all(json.as_bytes())?;
            file.sync_all()?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        fs::rename(&tmp, &self.path).with_context(|| {
            format!(
                "atomically replacing {} with {}",
                self.path.display(),
                tmp.display()
            )
        })?;
        Ok(())
    }
}

/// Generate a standard X25519 keypair in URL-safe base64 (no padding), matching
/// `xray x25519`, `sing-box generate reality-keypair`, and `rcore`.
pub fn generate_reality_keypair() -> (String, String) {
    let mut priv_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut priv_bytes);
    let secret = StaticSecret::from(priv_bytes);
    let public = PublicKey::from(&secret);
    (
        URL_SAFE_NO_PAD.encode(secret.to_bytes()),
        URL_SAFE_NO_PAD.encode(public.as_bytes()),
    )
}

/// Derive a REALITY public key from a base64 private key.
pub fn derive_reality_public_key(priv_b64: &str) -> Result<String> {
    let bytes = decode_key_32(priv_b64)?;
    let secret = StaticSecret::from(bytes);
    let public = PublicKey::from(&secret);
    Ok(URL_SAFE_NO_PAD.encode(public.as_bytes()))
}

pub fn decode_key_32(input: &str) -> Result<[u8; 32]> {
    let clean = input.trim();
    for eng in [
        &URL_SAFE_NO_PAD,
        &base64::engine::general_purpose::URL_SAFE,
        &base64::engine::general_purpose::STANDARD_NO_PAD,
        &STANDARD,
    ] {
        if let Ok(v) = eng.decode(clean) {
            if v.len() == 32 {
                let mut out = [0u8; 32];
                out.copy_from_slice(&v);
                return Ok(out);
            }
        }
    }
    anyhow::bail!("invalid 32-byte base64 key")
}

pub fn generate_short_id() -> String {
    generate_random_hex(8)
}

pub fn generate_ss2022_key(method: &str) -> String {
    let len = if method.contains("128") { 16 } else { 32 };
    let mut buf = vec![0u8; len];
    rand::thread_rng().fill_bytes(&mut buf);
    STANDARD.encode(buf)
}

pub fn generate_random_hex(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

pub fn generate_random_alnum(len: usize) -> String {
    const CHARSET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    let mut bytes = vec![0u8; len];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes
        .into_iter()
        .map(|b| CHARSET[(b as usize) % CHARSET.len()] as char)
        .collect()
}

/// Iterative HMAC-SHA256 password KDF (pure Rust, constant-time compare).
pub fn hash_password(password: &str, salt: &str) -> String {
    let mut acc = [0u8; 32];
    let mut mac = <HmacSha256 as Mac>::new_from_slice(salt.as_bytes()).unwrap();
    mac.update(password.as_bytes());
    acc.copy_from_slice(&mac.finalize().into_bytes());
    for i in 0u32..50_000 {
        let mut m = <HmacSha256 as Mac>::new_from_slice(&acc).unwrap();
        m.update(password.as_bytes());
        m.update(&i.to_be_bytes());
        acc.copy_from_slice(&m.finalize().into_bytes());
    }
    hex::encode(acc)
}

pub fn verify_password(password: &str, salt: &str, expected_hex: &str) -> bool {
    let actual = hash_password(password, salt);
    constant_time_eq(actual.as_bytes(), expected_hex.as_bytes())
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Stateless HMAC-SHA256 session token: `base64(user|exp).hex(mac)`.
pub fn issue_session_token(secret: &str, username: &str, ttl_secs: u64) -> String {
    let exp = now_secs().saturating_add(ttl_secs);
    let payload = format!("{username}|{exp}");
    let payload_b64 = URL_SAFE_NO_PAD.encode(payload.as_bytes());
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(payload_b64.as_bytes());
    let sig = hex::encode(mac.finalize().into_bytes());
    format!("{payload_b64}.{sig}")
}

pub fn verify_session_token(secret: &str, token: &str) -> Option<String> {
    let (payload_b64, sig_hex) = token.split_once('.')?;
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret.as_bytes()).ok()?;
    mac.update(payload_b64.as_bytes());
    let expected = hex::encode(mac.finalize().into_bytes());
    if !constant_time_eq(expected.as_bytes(), sig_hex.as_bytes()) {
        return None;
    }
    let raw = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
    let text = String::from_utf8(raw).ok()?;
    let (user, exp_str) = text.split_once('|')?;
    let exp: u64 = exp_str.parse().ok()?;
    if now_secs() > exp {
        return None;
    }
    Some(user.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_and_token_roundtrip() {
        let salt = generate_random_hex(16);
        let h = hash_password("s3cr3t-pass", &salt);
        assert!(verify_password("s3cr3t-pass", &salt, &h));
        assert!(!verify_password("wrong-pass", &salt, &h));

        let secret = generate_random_hex(32);
        let tok = issue_session_token(&secret, "admin", 3600);
        assert_eq!(verify_session_token(&secret, &tok).as_deref(), Some("admin"));
        assert!(verify_session_token("other-secret", &tok).is_none());
    }

    #[test]
    fn reality_keypair_derivation_matches() {
        let (priv_k, pub_k) = generate_reality_keypair();
        assert_eq!(derive_reality_public_key(&priv_k).unwrap(), pub_k);
    }
}
