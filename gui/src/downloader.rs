//! Pure-Rust GitHub Releases core auto-downloader (`rcore`, `sing-box`, `xray`)
//! and live HTTP(S) subscription fetcher.

use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use flate2::read::GzDecoder;
use serde::Deserialize;

use crate::profile::{app_config_dir, CoreEngine, SubscriptionInfo};

pub fn managed_cores_dir() -> PathBuf {
    app_config_dir().join("cores")
}

fn http_client(user_agent: &str, timeout_secs: u64) -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .user_agent(user_agent)
        .timeout(Duration::from_secs(timeout_secs))
        .build()
        .context("building HTTP client")
}

#[derive(Deserialize)]
struct GhRelease {
    tag_name: String,
    assets: Vec<GhAsset>,
}

#[derive(Deserialize)]
struct GhAsset {
    name: String,
    browser_download_url: String,
}

fn select_asset(engine: CoreEngine, assets: &[GhAsset]) -> Option<&GhAsset> {
    let os = std::env::consts::OS; // "linux" | "windows" | "macos"
    let arch = std::env::consts::ARCH; // "x86_64" | "aarch64"

    match engine {
        CoreEngine::Rcore => {
            let exact = match (os, arch) {
                ("linux", "x86_64") => "rcore-linux-x86_64",
                ("linux", "aarch64") => "rcore-linux-aarch64",
                ("windows", "x86_64") => "rcore-windows-x86_64.exe",
                ("macos", "aarch64") => "rcore-macos-aarch64",
                ("macos", "x86_64") => "rcore-macos-x86_64",
                _ => return None,
            };
            assets.iter().find(|a| a.name == exact)
        }
        CoreEngine::SingBox => {
            let (os_tok, ext) = match os {
                "linux" => ("linux", ".tar.gz"),
                "windows" => ("windows", ".zip"),
                "macos" => ("darwin", ".tar.gz"),
                _ => return None,
            };
            let arch_tok = match arch {
                "x86_64" => "amd64",
                "aarch64" => "arm64",
                _ => return None,
            };
            let needle = format!("-{os_tok}-{arch_tok}{ext}");
            assets
                .iter()
                .find(|a| a.name.ends_with(&needle) && !a.name.contains("musl") && !a.name.contains("legacy"))
                .or_else(|| assets.iter().find(|a| a.name.ends_with(&needle)))
        }
        CoreEngine::Xray => {
            let exact = match (os, arch) {
                ("linux", "x86_64") => "Xray-linux-64.zip",
                ("linux", "aarch64") => "Xray-linux-arm64-v8a.zip",
                ("windows", "x86_64") => "Xray-windows-64.zip",
                ("macos", "aarch64") => "Xray-macos-arm64-v8a.zip",
                ("macos", "x86_64") => "Xray-macos-64.zip",
                _ => return None,
            };
            assets.iter().find(|a| a.name == exact)
        }
    }
}

fn mark_executable(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(path)?.permissions();
        perms.set_mode(0o755);
        fs::set_permissions(path, perms)?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Download and install the latest official release binary for `engine` into `cores/`.
pub async fn download_core(engine: CoreEngine) -> Result<(CoreEngine, PathBuf, String)> {
    let repo = match engine {
        CoreEngine::Rcore => "mtalaeii/RCore",
        CoreEngine::SingBox => "SagerNet/sing-box",
        CoreEngine::Xray => "XTLS/Xray-core",
    };
    let api_url = format!("https://api.github.com/repos/{repo}/releases/latest");
    let client = http_client("rcore-gui/0.3", 120)?;

    let resp = client
        .get(&api_url)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .with_context(|| format!("fetching latest release metadata from {repo}"))?;

    if !resp.status().is_success() {
        bail!(
            "GitHub API returned HTTP {} for {repo} (no published release yet or rate-limited)",
            resp.status()
        );
    }

    let release: GhRelease = resp
        .json()
        .await
        .with_context(|| format!("parsing GitHub release JSON for {repo}"))?;

    let asset = select_asset(engine, &release.assets).ok_or_else(|| {
        anyhow!(
            "no matching asset for {}/{} in {} release {}",
            std::env::consts::OS,
            std::env::consts::ARCH,
            repo,
            release.tag_name
        )
    })?;

    let dl_resp = client
        .get(&asset.browser_download_url)
        .send()
        .await
        .with_context(|| format!("downloading {}", asset.name))?;
    if !dl_resp.status().is_success() {
        bail!("HTTP {} downloading {}", dl_resp.status(), asset.name);
    }
    let bytes = dl_resp
        .bytes()
        .await
        .with_context(|| format!("reading body of {}", asset.name))?;

    let cores_dir = managed_cores_dir();
    fs::create_dir_all(&cores_dir)?;

    let bin_name = if cfg!(windows) {
        format!("{}.exe", engine.binary_name())
    } else {
        engine.binary_name().to_string()
    };
    let target_path = cores_dir.join(&bin_name);

    if asset.name.ends_with(".zip") {
        extract_from_zip(&bytes, &bin_name, &cores_dir, &target_path, engine == CoreEngine::Xray)?;
    } else if asset.name.ends_with(".tar.gz") || asset.name.ends_with(".tgz") {
        extract_from_targz(&bytes, &bin_name, &target_path)?;
    } else {
        fs::write(&target_path, &bytes)
            .with_context(|| format!("writing {}", target_path.display()))?;
    }

    mark_executable(&target_path)?;
    let msg = format!(
        "Downloaded {} {} ({})",
        engine.binary_name(),
        release.tag_name,
        asset.name
    );
    Ok((engine, target_path, msg))
}

fn extract_from_zip(
    bytes: &[u8],
    bin_name: &str,
    cores_dir: &Path,
    target_path: &Path,
    also_extract_dat: bool,
) -> Result<()> {
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes)).context("opening zip archive")?;
    let mut found_bin = false;
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i)?;
        if entry.is_dir() {
            continue;
        }
        let fname = Path::new(entry.name())
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        if fname.eq_ignore_ascii_case(bin_name) {
            let mut out = fs::File::create(target_path)?;
            std::io::copy(&mut entry, &mut out)?;
            found_bin = true;
        } else if also_extract_dat && (fname == "geoip.dat" || fname == "geosite.dat") {
            let mut out = fs::File::create(cores_dir.join(fname))?;
            std::io::copy(&mut entry, &mut out)?;
        }
    }
    if !found_bin {
        bail!("binary '{bin_name}' not found inside downloaded zip archive");
    }
    Ok(())
}

fn extract_from_targz(bytes: &[u8], bin_name: &str, target_path: &Path) -> Result<()> {
    let gz = GzDecoder::new(Cursor::new(bytes));
    let mut archive = tar::Archive::new(gz);
    for entry_res in archive.entries()? {
        let mut entry = entry_res?;
        let path = entry.path()?;
        let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if fname == bin_name {
            let mut out = fs::File::create(target_path)?;
            std::io::copy(&mut entry, &mut out)?;
            return Ok(());
        }
    }
    bail!("binary '{bin_name}' not found inside downloaded tar.gz archive")
}

#[derive(Debug, Clone)]
pub struct FetchedSubscription {
    pub body: String,
    pub info: Option<SubscriptionInfo>,
}

fn decode_b64_flexible(raw: &str) -> Option<Vec<u8>> {
    let compact: String = raw.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if compact.is_empty() {
        return None;
    }
    STANDARD
        .decode(&compact)
        .or_else(|_| STANDARD_NO_PAD.decode(&compact))
        .or_else(|_| URL_SAFE.decode(&compact))
        .or_else(|_| URL_SAFE_NO_PAD.decode(&compact))
        .ok()
}

fn decode_profile_title(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.is_empty() {
        return None;
    }
    if let Some(b64) = t
        .strip_prefix("base64:")
        .or_else(|| t.strip_prefix("BASE64:"))
    {
        if let Some(bytes) = decode_b64_flexible(b64) {
            if let Ok(s) = String::from_utf8(bytes) {
                let s = s.trim();
                if !s.is_empty() {
                    return Some(s.to_string());
                }
            }
        }
    }
    Some(t.to_string())
}

fn parse_u64_flexible(val: &str) -> Option<u64> {
    let v = val.trim();
    if let Ok(n) = v.parse::<u64>() {
        return Some(n);
    }
    if let Ok(f) = v.parse::<f64>() {
        if f.is_finite() && f >= 0.0 {
            return Some(f.round() as u64);
        }
    }
    None
}

fn parse_subscription_headers(headers: &reqwest::header::HeaderMap) -> Option<SubscriptionInfo> {
    let mut info = SubscriptionInfo::default();

    let header_str = |name: &str| -> Option<String> {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
    };

    if let Some(ui) = header_str("subscription-userinfo") {
        for part in ui.split(';') {
            let Some((k, v)) = part.split_once('=') else {
                continue;
            };
            let Some(num) = parse_u64_flexible(v) else {
                continue;
            };
            match k.trim().to_ascii_lowercase().as_str() {
                "upload" => info.upload = Some(num),
                "download" => info.download = Some(num),
                "total" => info.total = Some(num),
                "expire" => {
                    // Normalize millisecond timestamps if a panel emits ms instead of unix secs.
                    let secs = if num > 10_000_000_000 { num / 1000 } else { num };
                    info.expire = Some(secs);
                }
                _ => {}
            }
        }
    }

    if let Some(title) = header_str("profile-title") {
        info.profile_title = decode_profile_title(&title);
    }
    if let Some(portal) = header_str("profile-web-page-url") {
        info.web_page_url = Some(portal);
    }
    if let Some(support) = header_str("support-url") {
        info.support_url = Some(support);
    }
    if let Some(interval) = header_str("profile-update-interval") {
        info.update_interval_hours = parse_u64_flexible(&interval);
    }

    if info.has_display_info() || info.profile_title.is_some() {
        info.updated_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .map(|d| d.as_secs());
        Some(info)
    } else {
        None
    }
}

/// Fetch a subscription URL over HTTPS using the requested header preset (`xray`, `sing-box`, or custom UA),
/// returning both the response body and parsed subscription metadata headers (`subscription-userinfo`,
/// `profile-title`, `profile-web-page-url`, `support-url`, `profile-update-interval`).
pub async fn fetch_subscription_http(url: String, header: String) -> Result<FetchedSubscription> {
    let ua = match header.trim().to_ascii_lowercase().as_str() {
        "" | "xray" => "Xray/25.1.30".to_string(),
        "sing-box" | "singbox" => "sing-box/1.12.0".to_string(),
        _ => header.trim().to_string(),
    };
    let client = http_client(&ua, 20)?;
    let resp = client
        .get(&url)
        .send()
        .await
        .with_context(|| format!("fetching subscription {url}"))?;
    if !resp.status().is_success() {
        bail!("subscription returned HTTP {}", resp.status());
    }
    let info = parse_subscription_headers(resp.headers());
    let body = resp.text().await.context("reading subscription body")?;
    Ok(FetchedSubscription { body, info })
}

#[derive(Debug, Clone)]
pub struct ExitGeoInfo {
    pub ip: String,
    pub location: String,
    pub isp: String,
}

#[derive(Deserialize)]
struct IpApiResp {
    #[serde(default)]
    status: String,
    #[serde(default)]
    country: String,
    #[serde(rename = "countryCode", default)]
    country_code: String,
    #[serde(default)]
    city: String,
    #[serde(default)]
    isp: String,
    #[serde(default)]
    query: String,
}

fn proxy_http_client(http_port: u16, timeout_secs: u64) -> Result<reqwest::Client> {
    let proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{http_port}"))
        .context("configuring local HTTP proxy")?;
    reqwest::Client::builder()
        .user_agent("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36")
        .proxy(proxy)
        .timeout(Duration::from_secs(timeout_secs))
        .build()
        .context("building proxied HTTP client")
}

/// Lookup the active tunnel's exit IP, country, city, and ISP via the local HTTP/Mixed proxy.
pub async fn fetch_exit_geoip(http_port: u16) -> Result<ExitGeoInfo> {
    let client = proxy_http_client(http_port, 9)?;
    let resp = client
        .get("http://ip-api.com/json/?fields=status,country,countryCode,city,isp,query")
        .send()
        .await
        .context("querying exit GeoIP")?;
    if !resp.status().is_success() {
        bail!("GeoIP returned HTTP {}", resp.status());
    }
    let data: IpApiResp = resp.json().await.context("parsing GeoIP JSON")?;
    if data.status != "success" && data.query.is_empty() {
        bail!("GeoIP lookup failed");
    }
    let location = match (
        data.country_code.trim(),
        data.country.trim(),
        data.city.trim(),
    ) {
        (cc, country, city) if !cc.is_empty() && !country.is_empty() && !city.is_empty() => {
            format!("{cc} • {country}, {city}")
        }
        (cc, country, _) if !cc.is_empty() && !country.is_empty() => {
            format!("{cc} • {country}")
        }
        (_, country, _) if !country.is_empty() => country.to_string(),
        _ => data.query.clone(),
    };
    Ok(ExitGeoInfo {
        ip: data.query,
        location,
        isp: data.isp,
    })
}

async fn probe_unlock(
    client: &reqwest::Client,
    url: &str,
    strict_200: bool,
    reject_body_substr: Option<&str>,
) -> bool {
    let Ok(resp) = client.get(url).send().await else {
        return false;
    };
    let code = resp.status().as_u16();
    let status_ok = if strict_200 {
        code == 200 || code == 204
    } else {
        (200..403).contains(&code)
    };
    if !status_ok {
        return false;
    }
    if let Some(bad) = reject_body_substr {
        if let Ok(body) = resp.text().await {
            if body.to_ascii_lowercase().contains(bad) {
                return false;
            }
        }
    }
    true
}

/// Probe AI & streaming unlock badges (`GPT`, `CLD`, `GEM`, `YT`, `NF`, `SPT`, `TT`, `GH`)
/// concurrently through the active local proxy.
pub async fn probe_service_unlocks(http_port: u16) -> Result<Vec<String>> {
    let client = proxy_http_client(http_port, 6)?;
    let (gpt, cld, gem, yt, nf, spt, tt, gh) = tokio::join!(
        probe_unlock(&client, "https://chatgpt.com/", false, Some("unsupported_country")),
        probe_unlock(&client, "https://claude.ai/", false, Some("app-unavailable-in-region")),
        probe_unlock(&client, "https://gemini.google.com/", false, Some("isn't currently supported")),
        probe_unlock(&client, "https://www.youtube.com/generate_204", true, None),
        probe_unlock(&client, "https://www.netflix.com/title/80018499", true, None),
        probe_unlock(&client, "https://open.spotify.com/", false, None),
        probe_unlock(&client, "https://www.tiktok.com/", false, None),
        probe_unlock(&client, "https://github.com/", true, None),
    );
    let mut out = Vec::new();
    for (ok, tag) in [
        (gpt, "GPT"),
        (cld, "CLD"),
        (gem, "GEM"),
        (yt, "YT"),
        (nf, "NF"),
        (spt, "SPT"),
        (tt, "TT"),
        (gh, "GH"),
    ] {
        if ok {
            out.push(tag.to_string());
        }
    }
    Ok(out)
}

/// Measure real download throughput (Mbps) through the active local proxy using Cloudflare's
/// 5 MB speed endpoint (capped at ~6 seconds so slow links still finish promptly).
pub async fn run_speed_test(http_port: u16) -> Result<f32> {
    let client = proxy_http_client(http_port, 12)?;
    let mut resp = client
        .get("https://speed.cloudflare.com/__down?bytes=5000000")
        .send()
        .await
        .context("starting speed test download")?;
    if !resp.status().is_success() {
        bail!("speed endpoint returned HTTP {}", resp.status());
    }
    let started = Instant::now();
    let mut total_bytes: u64 = 0;
    while let Some(chunk) = resp.chunk().await.context("reading speed test stream")? {
        total_bytes = total_bytes.saturating_add(chunk.len() as u64);
        if started.elapsed() >= Duration::from_secs(6) {
            break;
        }
    }
    let secs = started.elapsed().as_secs_f64().max(0.05);
    if total_bytes == 0 {
        bail!("no bytes received");
    }
    let mbps = (total_bytes as f64 * 8.0) / (secs * 1_000_000.0);
    Ok(mbps as f32)
}
