//! Pure-Rust GitHub Releases core auto-downloader (`rcore`, `sing-box`, `xray`)
//! and live HTTP(S) subscription fetcher.

use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use flate2::read::GzDecoder;
use serde::Deserialize;

use crate::profile::{app_config_dir, CoreEngine};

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

/// Fetch a subscription URL over HTTPS using the requested header preset (`xray`, `sing-box`, or custom UA).
pub async fn fetch_subscription_http(url: String, header: String) -> Result<String> {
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
    let body = resp.text().await.context("reading subscription body")?;
    Ok(body)
}
