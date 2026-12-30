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
    #[cfg(windows)]
    {
        windows_impl::scan(socks_port, http_port, tun_active, core_pid)
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = (socks_port, http_port, tun_active, core_pid);
        VpnAppSnapshot::default()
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
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
        TCP_TABLE_OWNER_PID_ALL,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    const AF_INET_U32: u32 = 2;
    const MIB_TCP_STATE_SYN_SENT: u32 = 3;
    const MIB_TCP_STATE_ESTAB: u32 = 5;

    fn process_name_for_pid(pid: u32) -> Option<String> {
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

    pub fn scan(
        socks_port: u16,
        http_port: u16,
        tun_active: bool,
        core_pid: Option<u32>,
    ) -> VpnAppSnapshot {
        let lo4 = u32::from_ne_bytes([127, 0, 0, 1]);
        let tun4 = u32::from_ne_bytes([172, 19, 0, 1]);
        let self_pid = std::process::id();

        let mut size: u32 = 0;
        unsafe {
            let rc = GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                AF_INET_U32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if rc != ERROR_INSUFFICIENT_BUFFER || size == 0 {
                return VpnAppSnapshot::default();
            }
            let mut buf = vec![0u8; size as usize + 64];
            let rc = GetExtendedTcpTable(
                buf.as_mut_ptr().cast(),
                &mut size,
                0,
                AF_INET_U32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if rc != NO_ERROR {
                return VpnAppSnapshot::default();
            }

            let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
            let count = table.dwNumEntries as usize;
            let rows_ptr = table.table.as_ptr() as *const MIB_TCPROW_OWNER_PID;
            let rows = std::slice::from_raw_parts(rows_ptr, count);

            let mut pid_names: HashMap<u32, String> = HashMap::new();
            let mut app_counts: HashMap<String, usize> = HashMap::new();
            let mut port_to_app: HashMap<u16, String> = HashMap::new();
            let mut active_sockets: Vec<LiveSocketConn> = Vec::new();

            for row in rows {
                if row.dwState != MIB_TCP_STATE_ESTAB && row.dwState != MIB_TCP_STATE_SYN_SENT {
                    continue;
                }
                let pid = row.dwOwningPid;
                if pid == 0 || pid == self_pid || core_pid == Some(pid) {
                    continue;
                }
                let local_port = u16::from_be(row.dwLocalPort as u16);
                let rem_port = u16::from_be(row.dwRemotePort as u16);

                let is_proxy =
                    row.dwRemoteAddr == lo4 && (rem_port == socks_port || rem_port == http_port);
                let is_tun = tun_active && row.dwLocalAddr == tun4;
                if !is_proxy && !is_tun {
                    continue;
                }

                let app = pid_names
                    .entry(pid)
                    .or_insert_with(|| {
                        process_name_for_pid(pid).unwrap_or_else(|| format!("pid:{pid}"))
                    })
                    .clone();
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
                        let ip = std::net::Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes());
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
}
