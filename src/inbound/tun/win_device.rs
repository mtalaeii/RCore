//! Pure-Rust Windows TUN device wrapper powered by WireGuard's signed `wintun.dll`
//! loaded dynamically at runtime via Win32 `LoadLibraryW` / `GetProcAddress`.
//!
//! Zero C build dependencies: just place `wintun.dll` (amd64 from https://www.wintun.net/)
//! next to `rcore.exe`, in the current directory, or in `C:\Windows\System32`.

#![cfg(windows)]

use std::ffi::{c_void, OsStr};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;
use std::ptr::{null, null_mut};

use anyhow::{anyhow, bail, Context, Result};
use windows_sys::Win32::Foundation::{FreeLibrary, GetLastError, ERROR_NO_MORE_ITEMS, HANDLE, HMODULE, WAIT_OBJECT_0};
use windows_sys::Win32::NetworkManagement::IpHelper::ConvertInterfaceLuidToIndex;
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::Threading::WaitForSingleObject;

use crate::log_debug;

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

unsafe fn load_sym<T>(module: HMODULE, name: &[u8]) -> Result<T> {
    let ptr = GetProcAddress(module, name.as_ptr())
        .ok_or_else(|| anyhow!("missing symbol '{}' in wintun.dll", String::from_utf8_lossy(name)))?;
    Ok(std::mem::transmute_copy(&ptr))
}

fn load_wintun_dll() -> Result<(HMODULE, String)> {
    let mut candidates: Vec<(PathBuf, String)> = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let p = dir.join("wintun.dll");
            candidates.push((p.clone(), p.display().to_string()));
        }
    }
    candidates.push((PathBuf::from("wintun.dll"), "wintun.dll (CWD / System32)".into()));

    let mut tried = Vec::new();
    for (path, label) in candidates {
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
         and place wintun/bin/amd64/wintun.dll next to rcore.exe",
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
    pub fn open(name: &str) -> Result<Self> {
        let (module, loaded_from) = load_wintun_dll()?;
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
