//! Pure-Rust Windows TUN device wrapper powered by WireGuard's signed `wintun.dll`
//! loaded dynamically at runtime via Win32 `LoadLibraryW` / `GetProcAddress`.
//!
//! If `wintun.dll` is not found locally, `ensure_wintun_dll()` automatically detects
//! the CPU architecture (`amd64`, `arm64`, `x86`, `arm`), downloads the official
//! `wintun-0.14.1.zip` directly from `https://www.wintun.net/`, verifies its SHA-256
//! hash and ZIP CRC32, extracts the matching `wintun.dll` in pure Rust, and saves it
//! next to `rcore.exe` (or `%LOCALAPPDATA%\rcore\wintun.dll`).

#![cfg(windows)]

use std::ffi::{c_void, OsStr};
use std::fs;
use std::io::{self, Read};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::Arc;

use anyhow::{anyhow, bail, Context, Result};
use flate2::read::DeflateDecoder;
use sha2::{Digest, Sha256};
use windows_sys::Win32::Foundation::{
    FreeLibrary, GetLastError, ERROR_NO_MORE_ITEMS, HANDLE, HMODULE, WAIT_OBJECT_0,
};
use windows_sys::Win32::NetworkManagement::IpHelper::ConvertInterfaceLuidToIndex;
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::Threading::WaitForSingleObject;

use crate::common::TargetAddr;
use crate::log::format_error_chain;
use crate::outbound::{direct::DirectOutbound, Outbound};
use crate::router::{ruleset::http_get_via_outbound, Router};
use crate::{log_debug, log_info, log_warn};

const WINTUN_URL: &str = "https://www.wintun.net/builds/wintun-0.14.1.zip";
const WINTUN_SHA256: &str = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51";

type WintunAdapterHandle = *mut c_void;
type WintunSessionHandle = *mut c_void;

type FnCreateAdapter = unsafe extern "system" fn(*const u16, *const u16, *const u8) -> WintunAdapterHandle;
type FnCloseAdapter = unsafe extern "system" fn(WintunAdapterHandle);
type FnGetAdapterLuid = unsafe extern "system" fn(WintunAdapterHandle, *mut NET_LUID_LH);
type FnStartSession = unsafe extern "system" fn(WintunAdapterHandle, u32) -> WintunSessionHandle;
type FnEndSession = unsafe extern "system" fn(WintunSessionHandle);
type FnGetReadWaitEvent = unsafe extern "system" fn(WintunSessionHandle) -> HANDLE;
type FnReceivePacket = unsafe extern "system" fn(WintunSessionHandle, *mut u32) -> *const u8;
type FnReleaseReceivePacket = unsafe extern "system" fn(WintunSessionHandle, *const u8);
type FnAllocateSendPacket = unsafe extern "system" fn(WintunSessionHandle, u32) -> *mut u8;
type FnSendPacket = unsafe extern "system" fn(WintunSessionHandle, *const u8);

const RING_CAPACITY: u32 = 0x40_0000; // 4 MiB ring buffer

fn to_wide_null(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

fn wintun_arch_dir() -> Result<&'static str> {
    match std::env::consts::ARCH {
        "x86_64" => Ok("amd64"),
        "aarch64" => Ok("arm64"),
        "x86" => Ok("x86"),
        "arm" => Ok("arm"),
        other => bail!("unsupported Windows CPU architecture '{other}' for Wintun"),
    }
}

fn candidate_search_paths(preferred: Option<&Path>) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(p) = preferred {
        out.push(p.to_path_buf());
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            out.push(dir.join("wintun.dll"));
        }
    }
    if let Some(local_app) = std::env::var_os("LOCALAPPDATA") {
        out.push(PathBuf::from(local_app).join("rcore").join("wintun.dll"));
    }
    out.push(std::env::temp_dir().join("rcore").join("wintun.dll"));
    out.push(PathBuf::from("wintun.dll"));
    out
}

fn is_wintun_already_available() -> bool {
    for path in candidate_search_paths(None) {
        let wide = to_wide_null(path.as_os_str());
        let h = unsafe { LoadLibraryW(wide.as_ptr()) };
        if !h.is_null() {
            unsafe {
                FreeLibrary(h);
            }
            return true;
        }
    }
    false
}

/// Pure-Rust ZIP Central Directory extractor (supports Stored & Deflate + CRC32 check).
fn extract_zip_entry(zip: &[u8], target_name: &str) -> Result<Vec<u8>> {
    if zip.len() < 22 {
        bail!("downloaded wintun archive is too small ({} bytes)", zip.len());
    }
    let min_pos = zip.len().saturating_sub(22 + 65_535);
    let mut eocd_pos = None;
    let mut i = zip.len() - 22;
    loop {
        if &zip[i..i + 4] == b"PK\x05\x06" {
            let comment_len = u16::from_le_bytes([zip[i + 20], zip[i + 21]]) as usize;
            if i + 22 + comment_len == zip.len() {
                eocd_pos = Some(i);
                break;
            }
        }
        if i == min_pos {
            break;
        }
        i -= 1;
    }
    let eocd =
        eocd_pos.ok_or_else(|| anyhow!("invalid ZIP archive: End of Central Directory not found"))?;
    let cd_entries = u16::from_le_bytes([zip[eocd + 10], zip[eocd + 11]]) as usize;
    let cd_offset = u32::from_le_bytes([
        zip[eocd + 16],
        zip[eocd + 17],
        zip[eocd + 18],
        zip[eocd + 19],
    ]) as usize;

    let mut off = cd_offset;
    for _ in 0..cd_entries {
        if off + 46 > zip.len() || &zip[off..off + 4] != b"PK\x01\x02" {
            bail!("corrupt ZIP Central Directory entry at offset {off}");
        }
        let method = u16::from_le_bytes([zip[off + 10], zip[off + 11]]);
        let expected_crc =
            u32::from_le_bytes([zip[off + 16], zip[off + 17], zip[off + 18], zip[off + 19]]);
        let comp_size =
            u32::from_le_bytes([zip[off + 20], zip[off + 21], zip[off + 22], zip[off + 23]])
                as usize;
        let uncomp_size =
            u32::from_le_bytes([zip[off + 24], zip[off + 25], zip[off + 26], zip[off + 27]])
                as usize;
        let name_len = u16::from_le_bytes([zip[off + 28], zip[off + 29]]) as usize;
        let extra_len = u16::from_le_bytes([zip[off + 30], zip[off + 31]]) as usize;
        let comment_len = u16::from_le_bytes([zip[off + 32], zip[off + 33]]) as usize;
        let local_off =
            u32::from_le_bytes([zip[off + 42], zip[off + 43], zip[off + 44], zip[off + 45]])
                as usize;

        let name_end = off + 46 + name_len;
        if name_end > zip.len() {
            bail!("truncated ZIP filename at offset {off}");
        }
        let name = std::str::from_utf8(&zip[off + 46..name_end]).unwrap_or("");
        off = name_end + extra_len + comment_len;

        if name.eq_ignore_ascii_case(target_name) {
            if local_off + 30 > zip.len() || &zip[local_off..local_off + 4] != b"PK\x03\x04" {
                bail!("corrupt ZIP Local File Header for '{target_name}'");
            }
            let lh_name_len =
                u16::from_le_bytes([zip[local_off + 26], zip[local_off + 27]]) as usize;
            let lh_extra_len =
                u16::from_le_bytes([zip[local_off + 28], zip[local_off + 29]]) as usize;
            let data_start = local_off + 30 + lh_name_len + lh_extra_len;
            let data_end = data_start
                .checked_add(comp_size)
                .ok_or_else(|| anyhow!("ZIP size overflow"))?;
            if data_end > zip.len() {
                bail!("truncated ZIP payload for '{target_name}'");
            }
            let comp = &zip[data_start..data_end];
            let out = match method {
                0 => comp.to_vec(),
                8 => {
                    let mut dec = DeflateDecoder::new(comp);
                    let mut buf = Vec::with_capacity(uncomp_size);
                    dec.read_to_end(&mut buf)
                        .with_context(|| format!("deflate-decompressing '{target_name}'"))?;
                    buf
                }
                other => bail!("unsupported ZIP compression method {other} for '{target_name}'"),
            };
            if out.len() != uncomp_size {
                bail!(
                    "size mismatch extracting '{target_name}': got {} bytes, expected {uncomp_size}",
                    out.len()
                );
            }
            let actual_crc = crc32fast::hash(&out);
            if actual_crc != expected_crc {
                bail!(
                    "CRC32 mismatch extracting '{target_name}': got 0x{actual_crc:08x}, expected 0x{expected_crc:08x}"
                );
            }
            return Ok(out);
        }
    }
    bail!("entry '{target_name}' not found inside official wintun archive")
}

fn save_wintun_dll(bytes: &[u8]) -> Result<PathBuf> {
    let mut targets = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            targets.push(dir.join("wintun.dll"));
        }
    }
    if let Some(local_app) = std::env::var_os("LOCALAPPDATA") {
        targets.push(PathBuf::from(local_app).join("rcore").join("wintun.dll"));
    }
    targets.push(std::env::temp_dir().join("rcore").join("wintun.dll"));

    let mut last_err = anyhow!("no writable install path found for wintun.dll");
    for path in targets {
        if let Some(parent) = path.parent() {
            if let Err(e) = fs::create_dir_all(parent) {
                last_err = e.into();
                continue;
            }
        }
        let tmp = path.with_extension("dll.tmp");
        match fs::write(&tmp, bytes).and_then(|()| {
            let _ = fs::remove_file(&path);
            fs::rename(&tmp, &path)
        }) {
            Ok(()) => return Ok(path),
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                last_err = e.into();
            }
        }
    }
    Err(last_err).context("writing downloaded wintun.dll to disk")
}

/// Ensure official signed `wintun.dll` is present on disk, auto-downloading directly
/// from `https://www.wintun.net/builds/wintun-0.14.1.zip` for the current CPU
/// architecture if missing (trying direct first, then falling back to the proxy).
pub async fn ensure_wintun_dll(router: &Arc<Router>) -> Result<Option<PathBuf>> {
    if is_wintun_already_available() {
        return Ok(None);
    }

    let arch = wintun_arch_dir()?;
    let entry = format!("wintun/bin/{arch}/wintun.dll");
    log_info!(
        "tun/wintun",
        "wintun.dll not found — downloading official driver from {WINTUN_URL} (arch={arch})..."
    );

    let direct_ob: Arc<dyn Outbound> = router
        .direct_outbound()
        .map(|(_, ob)| ob)
        .unwrap_or_else(|| Arc::new(DirectOutbound::new("direct".into(), None)));

    let zip_bytes = match http_get_via_outbound(WINTUN_URL, &direct_ob).await {
        Ok(b) => b,
        Err(direct_err) => {
            let (tag, proxy_ob) =
                router.select(&TargetAddr::from_host_port("www.wintun.net", 443));
            log_warn!(
                "tun/wintun",
                "direct download from wintun.net failed ({}); retrying via outbound '{tag}'...",
                format_error_chain(&direct_err)
            );
            http_get_via_outbound(WINTUN_URL, &proxy_ob)
                .await
                .with_context(|| format!("downloading official wintun.dll from {WINTUN_URL}"))?
        }
    };

    let actual_sha = hex::encode(Sha256::digest(&zip_bytes));
    if actual_sha != WINTUN_SHA256 {
        bail!(
            "SHA-256 verification failed for {WINTUN_URL} (expected {WINTUN_SHA256}, got {actual_sha})"
        );
    }
    log_debug!(
        "tun/wintun",
        "verified wintun-0.14.1.zip SHA-256 ({} bytes)",
        zip_bytes.len()
    );

    let dll_bytes = extract_zip_entry(&zip_bytes, &entry)?;
    let saved = save_wintun_dll(&dll_bytes)?;
    log_info!(
        "tun/wintun",
        "installed official wintun.dll ({} bytes, arch={arch}) -> {}",
        dll_bytes.len(),
        saved.display()
    );
    Ok(Some(saved))
}

unsafe fn load_sym<T>(module: HMODULE, name: &[u8]) -> Result<T> {
    let ptr = GetProcAddress(module, name.as_ptr())
        .ok_or_else(|| anyhow!("missing symbol '{}' in wintun.dll", String::from_utf8_lossy(name)))?;
    Ok(std::mem::transmute_copy(&ptr))
}

fn load_wintun_dll(preferred: Option<&Path>) -> Result<(HMODULE, String)> {
    let mut tried = Vec::new();
    for path in candidate_search_paths(preferred) {
        let label = path.display().to_string();
        let wide = to_wide_null(path.as_os_str());
        let h = unsafe { LoadLibraryW(wide.as_ptr()) };
        if !h.is_null() {
            return Ok((h, label));
        }
        tried.push(label);
    }

    bail!(
        "could not load 'wintun.dll' (searched: {})\n  \
         └─ hint: download official signed wintun.dll from https://www.wintun.net/ \
         and place wintun/bin/<arch>/wintun.dll next to rcore.exe",
        tried.join(", ")
    );
}

pub struct WintunDevice {
    pub name: String,
    pub luid: u64,
    #[allow(dead_code)]
    pub ifindex: u32,
    module: HMODULE,
    adapter: WintunAdapterHandle,
    session: WintunSessionHandle,
    read_event: HANDLE,
    fn_close_adapter: FnCloseAdapter,
    fn_end_session: FnEndSession,
    fn_receive_packet: FnReceivePacket,
    fn_release_receive_packet: FnReleaseReceivePacket,
    fn_allocate_send_packet: FnAllocateSendPacket,
    fn_send_packet: FnSendPacket,
}

// Wintun session receive (single reader thread) + send (single writer thread) is thread-safe.
unsafe impl Send for WintunDevice {}
unsafe impl Sync for WintunDevice {}

impl WintunDevice {
    pub fn open(name: &str, preferred_dll: Option<&Path>) -> Result<Self> {
        let (module, loaded_from) = load_wintun_dll(preferred_dll)?;
        log_debug!("tun/wintun", "loaded wintun.dll from {loaded_from}");

        unsafe {
            let fn_create: FnCreateAdapter = load_sym(module, b"WintunCreateAdapter\0")?;
            let fn_close_adapter: FnCloseAdapter = load_sym(module, b"WintunCloseAdapter\0")?;
            let fn_get_luid: FnGetAdapterLuid = load_sym(module, b"WintunGetAdapterLUID\0")?;
            let fn_start_session: FnStartSession = load_sym(module, b"WintunStartSession\0")?;
            let fn_end_session: FnEndSession = load_sym(module, b"WintunEndSession\0")?;
            let fn_get_read_event: FnGetReadWaitEvent =
                load_sym(module, b"WintunGetReadWaitEvent\0")?;
            let fn_receive_packet: FnReceivePacket = load_sym(module, b"WintunReceivePacket\0")?;
            let fn_release_receive_packet: FnReleaseReceivePacket =
                load_sym(module, b"WintunReleaseReceivePacket\0")?;
            let fn_allocate_send_packet: FnAllocateSendPacket =
                load_sym(module, b"WintunAllocateSendPacket\0")?;
            let fn_send_packet: FnSendPacket = load_sym(module, b"WintunSendPacket\0")?;

            let name_w = to_wide_null(OsStr::new(name));
            let tunnel_type_w = to_wide_null(OsStr::new("rcore"));
            let adapter = fn_create(name_w.as_ptr(), tunnel_type_w.as_ptr(), null());
            if adapter.is_null() {
                let err = io::Error::last_os_error();
                FreeLibrary(module);
                return Err(err).with_context(|| {
                    format!("WintunCreateAdapter('{name}') failed (requires Administrator privileges)")
                });
            }

            let mut luid_union: NET_LUID_LH = std::mem::zeroed();
            fn_get_luid(adapter, &mut luid_union);
            let luid = luid_union.Value;

            let mut ifindex: u32 = 0;
            let rc = ConvertInterfaceLuidToIndex(&luid_union, &mut ifindex);
            if rc != 0 {
                fn_close_adapter(adapter);
                FreeLibrary(module);
                bail!("ConvertInterfaceLuidToIndex failed with Win32 error {rc}");
            }

            let session = fn_start_session(adapter, RING_CAPACITY);
            if session.is_null() {
                let err = io::Error::last_os_error();
                fn_close_adapter(adapter);
                FreeLibrary(module);
                return Err(err).context("WintunStartSession failed");
            }

            let read_event = fn_get_read_event(session);
            log_debug!(
                "tun/wintun",
                "created Wintun adapter '{name}' (ifindex={ifindex}, luid=0x{luid:x})"
            );

            Ok(Self {
                name: name.to_string(),
                luid,
                ifindex,
                module,
                adapter,
                session,
                read_event,
                fn_close_adapter,
                fn_end_session,
                fn_receive_packet,
                fn_release_receive_packet,
                fn_allocate_send_packet,
                fn_send_packet,
            })
        }
    }

    /// Blocking read with timeout (milliseconds). Returns `Ok(None)` on timeout so
    /// the reader thread can check the shutdown flag cleanly.
    pub fn read_packet_timeout(&self, timeout_ms: u32) -> io::Result<Option<Vec<u8>>> {
        unsafe {
            loop {
                let mut size: u32 = 0;
                let ptr = (self.fn_receive_packet)(self.session, &mut size);
                if !ptr.is_null() {
                    let pkt = std::slice::from_raw_parts(ptr, size as usize).to_vec();
                    (self.fn_release_receive_packet)(self.session, ptr);
                    return Ok(Some(pkt));
                }
                let err = GetLastError();
                if err != ERROR_NO_MORE_ITEMS {
                    return Err(io::Error::from_raw_os_error(err as i32));
                }
                let wait = WaitForSingleObject(self.read_event, timeout_ms);
                if wait != WAIT_OBJECT_0 {
                    return Ok(None);
                }
            }
        }
    }

    pub fn write_packet(&self, pkt: &[u8]) -> io::Result<()> {
        if pkt.is_empty() || pkt.len() > u32::MAX as usize {
            return Ok(());
        }
        unsafe {
            let ptr = (self.fn_allocate_send_packet)(self.session, pkt.len() as u32);
            if ptr.is_null() {
                return Err(io::Error::last_os_error());
            }
            std::ptr::copy_nonoverlapping(pkt.as_ptr(), ptr, pkt.len());
            (self.fn_send_packet)(self.session, ptr);
            Ok(())
        }
    }
}

impl Drop for WintunDevice {
    fn drop(&mut self) {
        unsafe {
            if !self.session.is_null() {
                (self.fn_end_session)(self.session);
                self.session = null_mut();
            }
            if !self.adapter.is_null() {
                (self.fn_close_adapter)(self.adapter);
                self.adapter = null_mut();
            }
            if !self.module.is_null() {
                FreeLibrary(self.module);
                self.module = null_mut();
            }
        }
    }
}
