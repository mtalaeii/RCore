//! Zero-leak active VPN application detector (Linux `/proc` & Windows IP Helper API).
//!
//! Detects which local applications are currently routing traffic through the VPN
//! (both local SOCKS5/HTTP proxy clients AND TUN `172.19.0.1` / `fdfe:dcba:9876::1` sockets)
//! using strictly bounded, on-demand scans with zero background threads or external binaries.

use std::collections::HashMap;

const MAX_ACTIVE_APPS: usize = 32;
const MAX_PORT_MAP: usize = 256;
const MAX_LIVE_SOCKETS: usize = 128;

#[derive(Debug, Clone)]
pub struct AppVpnUsage {
    pub app_name: String,
    pub connections: usize,
}

#[derive(Debug, Clone)]
pub struct LiveSocketConn {
    pub app_name: String,
    pub protocol: String,
    pub destination: String,
    pub outbound: String,
    pub src_port: u16,
}

#[derive(Debug, Clone, Default)]
pub struct VpnAppSnapshot {
    pub active_apps: Vec<AppVpnUsage>,
    pub port_to_app: HashMap<u16, String>,
    pub active_sockets: Vec<LiveSocketConn>,
}

/// Scan currently active OS sockets routing through our local proxy ports or TUN interface.
pub fn scan_vpn_apps(
    socks_port: u16,
    http_port: u16,
    tun_active: bool,
    core_pid: Option<u32>,
) -> VpnAppSnapshot {
    #[cfg(target_os = "linux")]
    {
        linux_impl::scan(socks_port, http_port, tun_active, core_pid)
    }
    #[cfg(target_os = "macos")]
    {
        macos_impl::scan(socks_port, http_port, tun_active, core_pid)
    }
    #[cfg(windows)]
    {
        windows_impl::scan(socks_port, http_port, tun_active, core_pid)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = (socks_port, http_port, tun_active, core_pid);
        VpnAppSnapshot::default()
    }
}

#[cfg(target_os = "macos")]
mod macos_impl {
    use super::*;
    use std::process::{Command, Stdio};

    pub fn scan(
        socks_port: u16,
        http_port: u16,
        tun_active: bool,
        core_pid: Option<u32>,
    ) -> VpnAppSnapshot {
        let mut snap = VpnAppSnapshot::default();
        let my_pid = std::process::id();

        let Ok(out) = Command::new("/usr/sbin/lsof")
            .args(["-nP", "-iTCP", "-sTCP:ESTABLISHED", "-F", "pcn"])
            .stdin(Stdio::null())
            .output()
        else {
            return snap;
        };
        if !out.status.success() {
            return snap;
        }

        let text = String::from_utf8_lossy(&out.stdout);
        let mut cur_pid: u32 = 0;
        let mut cur_cmd = String::new();
        let mut app_counts: HashMap<String, usize> = HashMap::new();

        for line in text.lines() {
            if let Some(p) = line.strip_prefix('p') {
                cur_pid = p.trim().parse().unwrap_or(0);
                cur_cmd.clear();
            } else if let Some(c) = line.strip_prefix('c') {
                cur_cmd = c.trim().to_string();
            } else if let Some(n) = line.strip_prefix('n') {
                if cur_pid == 0 || cur_pid == my_pid || core_pid == Some(cur_pid) || cur_cmd.is_empty() {
                    continue;
                }
                let Some((local_s, remote_s)) = n.split_once("->") else {
                    continue;
                };
                let local_port = local_s
                    .rsplit_once(':')
                    .and_then(|(_, p)| p.parse::<u16>().ok())
                    .unwrap_or(0);
                let remote_port = remote_s
                    .rsplit_once(':')
                    .and_then(|(_, p)| p.parse::<u16>().ok())
                    .unwrap_or(0);
                let remote_host = remote_s
                    .rsplit_once(':')
                    .map(|(h, _)| h.trim_matches(|c| c == '[' || c == ']'))
                    .unwrap_or("");
                let local_host = local_s
                    .rsplit_once(':')
                    .map(|(h, _)| h.trim_matches(|c| c == '[' || c == ']'))
                    .unwrap_or("");

                let is_local_proxy = matches!(remote_host, "127.0.0.1" | "::1")
                    && ((socks_port > 0 && remote_port == socks_port)
                        || (http_port > 0 && remote_port == http_port));
                let is_tun_socket = tun_active
                    && (local_host == "172.19.0.1" || local_host.eq_ignore_ascii_case("fdfe:dcba:9876::1"));

                if !is_local_proxy && !is_tun_socket {
                    continue;
                }

                *app_counts.entry(cur_cmd.clone()).or_insert(0) += 1;
                if local_port > 0 && snap.port_to_app.len() < MAX_PORT_MAP {
                    snap.port_to_app.insert(local_port, cur_cmd.clone());
                }
                if snap.active_sockets.len() < MAX_LIVE_SOCKETS {
                    snap.active_sockets.push(LiveSocketConn {
                        app_name: cur_cmd.clone(),
                        protocol: if is_tun_socket { "tun/tcp".into() } else { "tcp".into() },
                        destination: remote_s.to_string(),
                        outbound: "proxy".into(),
                        src_port: local_port,
                    });
                }
            }
        }

        let mut apps: Vec<AppVpnUsage> = app_counts
            .into_iter()
            .map(|(app_name, connections)| AppVpnUsage {
                app_name,
                connections,
            })
            .collect();
        apps.sort_by(|a, b| {
            b.connections
                .cmp(&a.connections)
                .then_with(|| a.app_name.cmp(&b.app_name))
        });
        apps.truncate(MAX_ACTIVE_APPS);
        snap.active_apps = apps;
        snap
    }
}

#[cfg(target_os = "linux")]
mod linux_impl {
    use super::*;
    use std::fs;
    use std::net::{Ipv4Addr, Ipv6Addr};

    struct SocketMeta {
        local_port: u16,
        protocol: &'static str,
        destination: String,
        outbound: &'static str,
    }

    fn ipv4_hex(octets: [u8; 4]) -> String {
        format!("{:08X}", u32::from_ne_bytes(octets))
    }

    fn ipv6_hex(octets: [u8; 16]) -> String {
        let mut out = String::with_capacity(32);
        for chunk in octets.chunks_exact(4) {
            let w = u32::from_ne_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            out.push_str(&format!("{w:08X}"));
        }
        out
    }

    fn decode_proc_ipv4(hex: &str) -> Option<Ipv4Addr> {
        let v = u32::from_str_radix(hex, 16).ok()?;
        Some(Ipv4Addr::from(v.to_ne_bytes()))
    }

    fn decode_proc_ipv6(hex: &str) -> Option<Ipv6Addr> {
        if hex.len() != 32 {
            return None;
        }
        let mut bytes = [0u8; 16];
        for i in 0..4 {
            let w = u32::from_str_radix(&hex[i * 8..(i + 1) * 8], 16).ok()?;
            bytes[i * 4..(i + 1) * 4].copy_from_slice(&w.to_ne_bytes());
        }
        Some(Ipv6Addr::from(bytes))
    }

    fn parse_addr_port(tok: &str) -> Option<(&str, u16)> {
        let (ip_hex, port_hex) = tok.split_once(':')?;
        let port = u16::from_str_radix(port_hex, 16).ok()?;
        Some((ip_hex, port))
    }

    fn collect_matching_inodes(
        path: &str,
        is_tcp: bool,
        is_v6: bool,
        socks_port: u16,
        http_port: u16,
        tun_active: bool,
        out: &mut HashMap<u64, SocketMeta>,
    ) {
        let Ok(text) = fs::read_to_string(path) else {
            return;
        };
        let lo4 = ipv4_hex([127, 0, 0, 1]);
        let tun4 = ipv4_hex([172, 19, 0, 1]);
        let lo6 = ipv6_hex([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let lo6_mapped = ipv6_hex([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1]);
        let tun6 = ipv6_hex([
            0xfd, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        ]);

        for line in text.lines().skip(1) {
            let mut cols = line.split_whitespace();
            let _sl = cols.next();
            let Some(local_tok) = cols.next() else {
                continue;
            };
            let Some(rem_tok) = cols.next() else {
                continue;
            };
            let Some(state) = cols.next() else {
                continue;
            };
            // Skip LISTEN (0A) and TIME_WAIT (06) on TCP
            if is_tcp && (state == "0A" || state == "06") {
                continue;
            }
            // Skip tx/rx, tr/tm, retrnsmt, uid, timeout (5 cols) to reach inode (col 9)
            let Some(inode_tok) = cols.nth(5) else {
                continue;
            };
            let Ok(inode) = inode_tok.parse::<u64>() else {
                continue;
            };
            if inode == 0 {
                continue;
            }
            let Some((local_ip, local_port)) = parse_addr_port(local_tok) else {
                continue;
            };
            let Some((rem_ip, rem_port)) = parse_addr_port(rem_tok) else {
                continue;
            };

            let is_proxy_client = is_tcp
                && (rem_port == socks_port || rem_port == http_port)
                && if is_v6 {
                    rem_ip.eq_ignore_ascii_case(&lo6) || rem_ip.eq_ignore_ascii_case(&lo6_mapped)
                } else {
                    rem_ip.eq_ignore_ascii_case(&lo4)
                };

            let is_tun_client = tun_active
                && if is_v6 {
                    local_ip.eq_ignore_ascii_case(&tun6)
                } else {
                    local_ip.eq_ignore_ascii_case(&tun4)
                };

            if is_proxy_client {
                let proto = if rem_port == socks_port {
                    "socks5"
                } else {
                    "http"
                };
                out.insert(
                    inode,
                    SocketMeta {
                        local_port,
                        protocol: proto,
                        destination: format!("127.0.0.1:{rem_port} (src :{local_port})"),
                        outbound: "proxy",
                    },
                );
            } else if is_tun_client {
                let proto = if is_tcp { "tun/tcp" } else { "tun/udp" };
                let dst = if is_v6 {
                    decode_proc_ipv6(rem_ip)
                        .map(|ip| format!("[{ip}]:{rem_port}"))
                        .unwrap_or_else(|| format!("ipv6:{rem_port}"))
                } else {
                    decode_proc_ipv4(rem_ip)
                        .map(|ip| format!("{ip}:{rem_port}"))
                        .unwrap_or_else(|| format!("ipv4:{rem_port}"))
                };
                out.insert(
                    inode,
                    SocketMeta {
                        local_port,
                        protocol: proto,
                        destination: dst,
                        outbound: "tun",
                    },
                );
            }

            if out.len() >= MAX_PORT_MAP {
                break;
            }
        }
    }

    pub fn scan(
        socks_port: u16,
        http_port: u16,
        tun_active: bool,
        core_pid: Option<u32>,
    ) -> VpnAppSnapshot {
        let mut target_inodes: HashMap<u64, SocketMeta> = HashMap::new();
        collect_matching_inodes(
            "/proc/net/tcp",
            true,
            false,
            socks_port,
            http_port,
            tun_active,
            &mut target_inodes,
        );
        collect_matching_inodes(
            "/proc/net/tcp6",
            true,
            true,
            socks_port,
            http_port,
            tun_active,
            &mut target_inodes,
        );
        if tun_active {
            collect_matching_inodes(
                "/proc/net/udp",
                false,
                false,
                socks_port,
                http_port,
                tun_active,
                &mut target_inodes,
            );
            collect_matching_inodes(
                "/proc/net/udp6",
                false,
                true,
                socks_port,
                http_port,
                tun_active,
                &mut target_inodes,
            );
        }

        if target_inodes.is_empty() {
            return VpnAppSnapshot::default();
        }

        let self_pid = std::process::id();
        let mut app_counts: HashMap<String, usize> = HashMap::new();
        let mut port_to_app: HashMap<u16, String> = HashMap::new();
        let mut active_sockets: Vec<LiveSocketConn> = Vec::new();
        let mut remaining = target_inodes.len();

        let Ok(proc_dir) = fs::read_dir("/proc") else {
            return VpnAppSnapshot::default();
        };

        for entry in proc_dir.flatten() {
            if remaining == 0 {
                break;
            }
            let Ok(fname) = entry.file_name().into_string() else {
                continue;
            };
            let Ok(pid) = fname.parse::<u32>() else {
                continue;
            };
            if pid == self_pid || core_pid == Some(pid) {
                continue;
            }

            let fd_dir = entry.path().join("fd");
            let Ok(fds) = fs::read_dir(fd_dir) else {
                continue;
            };

            let mut comm_cache: Option<String> = None;
            for fd in fds.flatten() {
                let Ok(link) = fs::read_link(fd.path()) else {
                    continue;
                };
                let Some(s) = link.to_str() else {
                    continue;
                };
                let Some(inner) = s.strip_prefix("socket:[").and_then(|x| x.strip_suffix(']'))
                else {
                    continue;
                };
                let Ok(inode) = inner.parse::<u64>() else {
                    continue;
                };
                if let Some(meta) = target_inodes.remove(&inode) {
                    remaining = remaining.saturating_sub(1);
                    let app = comm_cache
                        .get_or_insert_with(|| {
                            fs::read_to_string(entry.path().join("comm"))
                                .map(|c| c.trim().to_string())
                                .ok()
                                .filter(|c| !c.is_empty())
                                .unwrap_or_else(|| format!("pid:{pid}"))
                        })
                        .clone();
                    *app_counts.entry(app.clone()).or_insert(0) += 1;
                    if port_to_app.len() < MAX_PORT_MAP {
                        port_to_app.insert(meta.local_port, app.clone());
                    }
                    if active_sockets.len() < MAX_LIVE_SOCKETS {
                        active_sockets.push(LiveSocketConn {
                            app_name: app,
                            protocol: meta.protocol.to_string(),
                            destination: meta.destination,
                            outbound: meta.outbound.to_string(),
                            src_port: meta.local_port,
                        });
                    }
                    if remaining == 0 {
                        break;
                    }
                }
            }
        }

        let mut active_apps: Vec<AppVpnUsage> = app_counts
            .into_iter()
            .map(|(app_name, connections)| AppVpnUsage {
                app_name,
                connections,
            })
            .collect();
        active_apps.sort_by(|a, b| {
            b.connections
                .cmp(&a.connections)
                .then_with(|| a.app_name.cmp(&b.app_name))
        });
        active_apps.truncate(MAX_ACTIVE_APPS);

        VpnAppSnapshot {
            active_apps,
            port_to_app,
            active_sockets,
        }
    }
}

#[cfg(windows)]
mod windows_impl {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_INSUFFICIENT_BUFFER, INVALID_HANDLE_VALUE, NO_ERROR,
    };
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
        MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID,
        MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
        TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    const AF_INET_U32: u32 = 2;
    const AF_INET6_U32: u32 = 23;
    const MIB_TCP_STATE_CLOSED: u32 = 1;
    const MIB_TCP_STATE_LISTEN: u32 = 2;
    const MIB_TCP_STATE_TIME_WAIT: u32 = 11;
    const MIB_TCP_STATE_DELETE_TCB: u32 = 12;

    /// Build a PID -> executable name map using ToolHelp snapshot, which works for EVERY
    /// process on Windows (normal, elevated, UWP, and protected system services) without
    /// requiring `OpenProcess` permissions.
    fn snapshot_process_names() -> HashMap<u32, String> {
        let mut map = HashMap::new();
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap.is_null() || snap == INVALID_HANDLE_VALUE {
                return map;
            }
            let mut pe: PROCESSENTRY32W = std::mem::zeroed();
            pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            if Process32FirstW(snap, &mut pe) != 0 {
                loop {
                    let nul_pos = pe
                        .szExeFile
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(pe.szExeFile.len());
                    if nul_pos > 0 {
                        let name = String::from_utf16_lossy(&pe.szExeFile[..nul_pos])
                            .trim()
                            .to_string();
                        if !name.is_empty() {
                            map.insert(pe.th32ProcessID, name);
                        }
                    }
                    if Process32NextW(snap, &mut pe) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
        }
        map
    }

    fn process_name_for_pid_fallback(pid: u32) -> Option<String> {
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return None;
            }
            let mut buf = [0u16; 260];
            let mut len = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len);
            CloseHandle(h);
            if ok == 0 || len == 0 {
                return None;
            }
            let full = String::from_utf16_lossy(&buf[..len as usize]);
            let base = full
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or(&full)
                .trim()
                .to_string();
            if base.is_empty() {
                None
            } else {
                Some(base)
            }
        }
    }

    fn is_core_or_gui_exe(name: &str) -> bool {
        let low = name.to_ascii_lowercase();
        matches!(
            low.as_str(),
            "rcore.exe" | "rcore-gui.exe" | "sing-box.exe" | "xray.exe"
        )
    }

    fn is_active_tcp_state(state: u32) -> bool {
        !matches!(
            state,
            MIB_TCP_STATE_CLOSED
                | MIB_TCP_STATE_LISTEN
                | MIB_TCP_STATE_TIME_WAIT
                | MIB_TCP_STATE_DELETE_TCB
        )
    }

    fn fetch_extended_tcp_table(af: u32) -> Option<Vec<u32>> {
        let mut size: u32 = 0;
        unsafe {
            let rc = GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                af,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if rc != ERROR_INSUFFICIENT_BUFFER || size == 0 {
                return None;
            }
            for _ in 0..3 {
                // Add headroom so new connections opened between calls don't fail the fetch,
                // and ALWAYS update `size` to the actual buffer byte length.
                let alloc_bytes = (size as usize).saturating_add(4096);
                let mut buf = vec![0u32; (alloc_bytes + 3) / 4];
                size = (buf.len() * 4) as u32;
                let rc = GetExtendedTcpTable(
                    buf.as_mut_ptr().cast(),
                    &mut size,
                    0,
                    af,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                );
                if rc == NO_ERROR {
                    return Some(buf);
                }
                if rc != ERROR_INSUFFICIENT_BUFFER {
                    return None;
                }
            }
        }
        None
    }

    fn fetch_extended_udp_table(af: u32) -> Option<Vec<u32>> {
        let mut size: u32 = 0;
        unsafe {
            let rc = GetExtendedUdpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                af,
                UDP_TABLE_OWNER_PID,
                0,
            );
            if rc != ERROR_INSUFFICIENT_BUFFER || size == 0 {
                return None;
            }
            for _ in 0..3 {
                let alloc_bytes = (size as usize).saturating_add(4096);
                let mut buf = vec![0u32; (alloc_bytes + 3) / 4];
                size = (buf.len() * 4) as u32;
                let rc = GetExtendedUdpTable(
                    buf.as_mut_ptr().cast(),
                    &mut size,
                    0,
                    af,
                    UDP_TABLE_OWNER_PID,
                    0,
                );
                if rc == NO_ERROR {
                    return Some(buf);
                }
                if rc != ERROR_INSUFFICIENT_BUFFER {
                    return None;
                }
            }
        }
        None
    }

    fn resolve_app(pid: u32, pid_names: &mut HashMap<u32, String>) -> String {
        pid_names
            .entry(pid)
            .or_insert_with(|| {
                process_name_for_pid_fallback(pid).unwrap_or_else(|| format!("pid:{pid}"))
            })
            .clone()
    }

    pub fn scan(
        socks_port: u16,
        http_port: u16,
        tun_active: bool,
        core_pid: Option<u32>,
    ) -> VpnAppSnapshot {
        let lo4 = u32::from_ne_bytes([127, 0, 0, 1]);
        let tun4 = u32::from_ne_bytes([172, 19, 0, 1]);
        let lo6: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let lo6_mapped: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1];
        let tun6: [u8; 16] = [
            0xfd, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        ];
        let tun6_mapped: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 172, 19, 0, 1];

        let self_pid = std::process::id();
        let mut pid_names = snapshot_process_names();
        let mut app_counts: HashMap<String, usize> = HashMap::new();
        let mut port_to_app: HashMap<u16, String> = HashMap::new();
        let mut active_sockets: Vec<LiveSocketConn> = Vec::new();

        // 1. IPv4 TCP table (proxy clients + TUN IPv4 TCP sockets)
        if let Some(buf) = fetch_extended_tcp_table(AF_INET_U32) {
            unsafe {
                let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
                let count = table.dwNumEntries as usize;
                let max_rows = (buf.len() * 4).saturating_sub(4)
                    / std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
                let rows = std::slice::from_raw_parts(
                    table.table.as_ptr() as *const MIB_TCPROW_OWNER_PID,
                    count.min(max_rows),
                );
                for row in rows {
                    if !is_active_tcp_state(row.dwState) {
                        continue;
                    }
                    let pid = row.dwOwningPid;
                    if pid == 0 || pid == self_pid || core_pid == Some(pid) {
                        continue;
                    }
                    let local_port = u16::from_be(row.dwLocalPort as u16);
                    let rem_port = u16::from_be(row.dwRemotePort as u16);

                    let is_proxy = row.dwRemoteAddr == lo4
                        && (rem_port == socks_port || rem_port == http_port);
                    let is_tun = tun_active && row.dwLocalAddr == tun4;
                    if !is_proxy && !is_tun {
                        continue;
                    }

                    let app = resolve_app(pid, &mut pid_names);
                    if is_core_or_gui_exe(&app) {
                        continue;
                    }
                    *app_counts.entry(app.clone()).or_insert(0) += 1;
                    if port_to_app.len() < MAX_PORT_MAP {
                        port_to_app.insert(local_port, app.clone());
                    }
                    if active_sockets.len() < MAX_LIVE_SOCKETS {
                        let (protocol, destination, outbound) = if is_proxy {
                            let proto = if rem_port == socks_port {
                                "socks5"
                            } else {
                                "http"
                            };
                            (
                                proto.to_string(),
                                format!("127.0.0.1:{rem_port} (src :{local_port})"),
                                "proxy".to_string(),
                            )
                        } else {
                            let ip = Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes());
                            (
                                "tun/tcp".to_string(),
                                format!("{ip}:{rem_port}"),
                                "tun".to_string(),
                            )
                        };
                        active_sockets.push(LiveSocketConn {
                            app_name: app,
                            protocol,
                            destination,
                            outbound,
                            src_port: local_port,
                        });
                    }
                }
            }
        }

        // 2. IPv6 TCP table (::1 / ::ffff:127.0.0.1 proxy clients + IPv6 TUN TCP sockets)
        if let Some(buf) = fetch_extended_tcp_table(AF_INET6_U32) {
            unsafe {
                let table = &*(buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID);
                let count = table.dwNumEntries as usize;
                let max_rows = (buf.len() * 4).saturating_sub(4)
                    / std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>();
                let rows = std::slice::from_raw_parts(
                    table.table.as_ptr() as *const MIB_TCP6ROW_OWNER_PID,
                    count.min(max_rows),
                );
                for row in rows {
                    if !is_active_tcp_state(row.dwState) {
                        continue;
                    }
                    let pid = row.dwOwningPid;
                    if pid == 0 || pid == self_pid || core_pid == Some(pid) {
                        continue;
                    }
                    let local_port = u16::from_be(row.dwLocalPort as u16);
                    let rem_port = u16::from_be(row.dwRemotePort as u16);

                    let is_proxy = (row.ucRemoteAddr == lo6 || row.ucRemoteAddr == lo6_mapped)
                        && (rem_port == socks_port || rem_port == http_port);
                    let is_tun = tun_active
                        && (row.ucLocalAddr == tun6 || row.ucLocalAddr == tun6_mapped);
                    if !is_proxy && !is_tun {
                        continue;
                    }

                    let app = resolve_app(pid, &mut pid_names);
                    if is_core_or_gui_exe(&app) {
                        continue;
                    }
                    *app_counts.entry(app.clone()).or_insert(0) += 1;
                    if port_to_app.len() < MAX_PORT_MAP {
                        port_to_app.insert(local_port, app.clone());
                    }
                    if active_sockets.len() < MAX_LIVE_SOCKETS {
                        let (protocol, destination, outbound) = if is_proxy {
                            let proto = if rem_port == socks_port {
                                "socks5"
                            } else {
                                "http"
                            };
                            (
                                proto.to_string(),
                                format!("[::1]:{rem_port} (src :{local_port})"),
                                "proxy".to_string(),
                            )
                        } else {
                            let ip = Ipv6Addr::from(row.ucRemoteAddr);
                            (
                                "tun/tcp".to_string(),
                                format!("[{ip}]:{rem_port}"),
                                "tun".to_string(),
                            )
                        };
                        active_sockets.push(LiveSocketConn {
                            app_name: app,
                            protocol,
                            destination,
                            outbound,
                            src_port: local_port,
                        });
                    }
                }
            }
        }

        // 3. IPv4 & IPv6 UDP tables when TUN is active (QUIC / HTTP3 / DNS / VoIP):
        //    - Map local UDP ports -> app name in `port_to_app` so `tun/udp` logs resolve their app.
        //    - Record explicitly TUN-bound UDP sockets directly in `active_apps` / `active_sockets`.
        if tun_active {
            if let Some(buf) = fetch_extended_udp_table(AF_INET_U32) {
                unsafe {
                    let table = &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
                    let count = table.dwNumEntries as usize;
                    let max_rows = (buf.len() * 4).saturating_sub(4)
                        / std::mem::size_of::<MIB_UDPROW_OWNER_PID>();
                    let rows = std::slice::from_raw_parts(
                        table.table.as_ptr() as *const MIB_UDPROW_OWNER_PID,
                        count.min(max_rows),
                    );
                    for row in rows {
                        let pid = row.dwOwningPid;
                        if pid == 0 || pid == self_pid || core_pid == Some(pid) {
                            continue;
                        }
                        let local_port = u16::from_be(row.dwLocalPort as u16);
                        if local_port == 0 {
                            continue;
                        }
                        let app = resolve_app(pid, &mut pid_names);
                        if is_core_or_gui_exe(&app) {
                            continue;
                        }
                        if row.dwLocalAddr == tun4 {
                            *app_counts.entry(app.clone()).or_insert(0) += 1;
                            if port_to_app.len() < MAX_PORT_MAP {
                                port_to_app.insert(local_port, app.clone());
                            }
                            if active_sockets.len() < MAX_LIVE_SOCKETS {
                                active_sockets.push(LiveSocketConn {
                                    app_name: app,
                                    protocol: "tun/udp".to_string(),
                                    destination: format!("172.19.0.1:{local_port} (UDP)"),
                                    outbound: "tun".to_string(),
                                    src_port: local_port,
                                });
                            }
                        } else if row.dwLocalAddr == 0 && port_to_app.len() < MAX_PORT_MAP {
                            // Wildcard UDP socket: populate port->app for `tun/udp` log correlation
                            port_to_app.entry(local_port).or_insert(app);
                        }
                    }
                }
            }

            if let Some(buf) = fetch_extended_udp_table(AF_INET6_U32) {
                unsafe {
                    let table = &*(buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID);
                    let count = table.dwNumEntries as usize;
                    let max_rows = (buf.len() * 4).saturating_sub(4)
                        / std::mem::size_of::<MIB_UDP6ROW_OWNER_PID>();
                    let rows = std::slice::from_raw_parts(
                        table.table.as_ptr() as *const MIB_UDP6ROW_OWNER_PID,
                        count.min(max_rows),
                    );
                    let unspec6 = [0u8; 16];
                    for row in rows {
                        let pid = row.dwOwningPid;
                        if pid == 0 || pid == self_pid || core_pid == Some(pid) {
                            continue;
                        }
                        let local_port = u16::from_be(row.dwLocalPort as u16);
                        if local_port == 0 {
                            continue;
                        }
                        let app = resolve_app(pid, &mut pid_names);
                        if is_core_or_gui_exe(&app) {
                            continue;
                        }
                        if row.ucLocalAddr == tun6 || row.ucLocalAddr == tun6_mapped {
                            *app_counts.entry(app.clone()).or_insert(0) += 1;
                            if port_to_app.len() < MAX_PORT_MAP {
                                port_to_app.insert(local_port, app.clone());
                            }
                            if active_sockets.len() < MAX_LIVE_SOCKETS {
                                active_sockets.push(LiveSocketConn {
                                    app_name: app,
                                    protocol: "tun/udp".to_string(),
                                    destination: format!("[fdfe:dcba:9876::1]:{local_port} (UDP)"),
                                    outbound: "tun".to_string(),
                                    src_port: local_port,
                                });
                            }
                        } else if row.ucLocalAddr == unspec6 && port_to_app.len() < MAX_PORT_MAP {
                            port_to_app.entry(local_port).or_insert(app);
                        }
                    }
                }
            }
        }

        let mut active_apps: Vec<AppVpnUsage> = app_counts
            .into_iter()
            .map(|(app_name, connections)| AppVpnUsage {
                app_name,
                connections,
            })
            .collect();
        active_apps.sort_by(|a, b| {
            b.connections
                .cmp(&a.connections)
                .then_with(|| a.app_name.cmp(&b.app_name))
        });
        active_apps.truncate(MAX_ACTIVE_APPS);

        VpnAppSnapshot {
            active_apps,
            port_to_app,
            active_sockets,
        }
    }
}
