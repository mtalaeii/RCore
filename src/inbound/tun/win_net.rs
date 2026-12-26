//! Pure-Rust Windows IP Helper API (`iphlpapi.dll` + `dnsapi.dll`) networking
//! for TUN mode:
//! - Detects physical WAN IPv4 & IPv6 default routes (`GetIpForwardTable2`)
//! - Assigns IPv4 + IPv6 addresses & MTU to the Wintun adapter
//! - Installs `/32` + `/128` proxy-server bypass routes & split default routes
//!   (`0.0.0.0/1`, `128.0.0.0/1`, `::/1`, `8000::/1`) with RAII cleanup
//! - Configures per-interface DNS servers via `SetInterfaceDnsSettings` +
//!   `DnsFlushResolverCache` (zero `netsh.exe` or `route.exe` shelling out!)

#![cfg(windows)]

use std::ffi::OsStr;
use std::mem::zeroed;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};

use anyhow::{bail, Result};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{FreeLibrary, ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceLuidToGuid, CreateIpForwardEntry2, CreateUnicastIpAddressEntry,
    DeleteIpForwardEntry2, FreeMibTable, GetIpForwardTable2, GetIpInterfaceEntry,
    InitializeIpForwardEntry, InitializeIpInterfaceEntry, InitializeUnicastIpAddressEntry,
    SetIpInterfaceEntry, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW,
    MIB_UNICASTIPADDRESS_ROW,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, IN6_ADDR, IN6_ADDR_0, IN_ADDR, IN_ADDR_0, SOCKADDR_IN, SOCKADDR_IN6,
    SOCKADDR_IN6_0, SOCKADDR_INET,
};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryA};

use crate::{log_debug, log_warn};

#[derive(Debug, Clone)]
pub struct DefaultRoute {
    pub oif: u32,
    pub luid: u64,
    /// On Windows, `iface_name` carries the numeric interface index string so
    /// `common::dial_tcp` / `bind_udp` can bind sockets with `IP_UNICAST_IF`.
    pub iface_name: String,
    pub gateway: Option<IpAddr>,
    pub metric: u32,
}

#[derive(Debug, Clone)]
pub struct RouteScan {
    pub default: Option<DefaultRoute>,
    pub total_main_routes: usize,
    pub seen_routes: Vec<String>,
    pub family_name: &'static str,
}

fn ip_to_sockaddr(ip: IpAddr) -> SOCKADDR_INET {
    let mut sa: SOCKADDR_INET = unsafe { zeroed() };
    match ip {
        IpAddr::V4(v4) => {
            sa.Ipv4 = SOCKADDR_IN {
                sin_family: AF_INET,
                sin_port: 0,
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(v4.octets()),
                    },
                },
                sin_zero: [0; 8],
            };
        }
        IpAddr::V6(v6) => {
            sa.Ipv6 = SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_port: 0,
                sin6_flowinfo: 0,
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 { Byte: v6.octets() },
                },
                Anonymous: SOCKADDR_IN6_0 { sin6_scope_id: 0 },
            };
        }
    }
    sa
}

fn sockaddr_to_ip(sa: &SOCKADDR_INET) -> Option<IpAddr> {
    unsafe {
        match sa.si_family {
            AF_INET => {
                let bytes = sa.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes();
                Some(IpAddr::V4(Ipv4Addr::from(bytes)))
            }
            AF_INET6 => Some(IpAddr::V6(Ipv6Addr::from(sa.Ipv6.sin6_addr.u.Byte))),
            _ => None,
        }
    }
}

fn detect_default_route_family(family: u16, family_name: &'static str) -> Result<RouteScan> {
    let mut table: *mut MIB_IPFORWARD_TABLE2 = null_mut();
    let rc = unsafe { GetIpForwardTable2(family, &mut table) };
    if rc != NO_ERROR || table.is_null() {
        bail!("GetIpForwardTable2({family_name}) failed with Win32 error {rc}");
    }

    let mut best: Option<DefaultRoute> = None;
    let mut total = 0usize;
    let mut seen = Vec::new();

    unsafe {
        let count = (*table).NumEntries as usize;
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), count);
        for row in rows {
            total += 1;
            let dst_len = row.DestinationPrefix.PrefixLength;
            let gw = sockaddr_to_ip(&row.NextHop).filter(|ip| !ip.is_unspecified());
            if seen.len() < 8 {
                let dst_str = sockaddr_to_ip(&row.DestinationPrefix.Prefix)
                    .map(|ip| format!("{ip}/{dst_len}"))
                    .unwrap_or_else(|| format!("?/{dst_len}"));
                seen.push(format!("{dst_str} if={} metric={}", row.InterfaceIndex, row.Metric));
            }
            if dst_len == 0 && row.InterfaceIndex != 0 {
                // Combine interface metric + route metric if possible.
                let mut if_metric = 0u32;
                let mut if_row: MIB_IPINTERFACE_ROW = zeroed();
                InitializeIpInterfaceEntry(&mut if_row);
                if_row.Family = family;
                if_row.InterfaceLuid = row.InterfaceLuid;
                if GetIpInterfaceEntry(&mut if_row) == NO_ERROR {
                    if_metric = if_row.Metric;
                }
                let eff_metric = row.Metric.saturating_add(if_metric);
                let cand = DefaultRoute {
                    oif: row.InterfaceIndex,
                    luid: row.InterfaceLuid.Value,
                    iface_name: row.InterfaceIndex.to_string(),
                    gateway: gw,
                    metric: eff_metric,
                };
                if best.as_ref().map(|b| cand.metric < b.metric).unwrap_or(true) {
                    best = Some(cand);
                }
            }
        }
        FreeMibTable(table as *const _);
    }

    Ok(RouteScan {
        default: best,
        total_main_routes: total,
        seen_routes: seen,
        family_name,
    })
}

pub fn detect_default_route() -> Result<RouteScan> {
    detect_default_route_family(AF_INET, "IPv4")
}

pub fn detect_default_route6() -> Result<RouteScan> {
    detect_default_route_family(AF_INET6, "IPv6")
}

fn add_unicast_addr(luid: u64, ip: IpAddr, prefix_len: u8) -> Result<()> {
    unsafe {
        let mut row: MIB_UNICASTIPADDRESS_ROW = zeroed();
        InitializeUnicastIpAddressEntry(&mut row);
        row.InterfaceLuid = NET_LUID_LH { Value: luid };
        row.Address = ip_to_sockaddr(ip);
        row.OnLinkPrefixLength = prefix_len;
        row.DadState = 4; // IpDadStatePreferred (skip duplicate-address delay)
        let rc = CreateUnicastIpAddressEntry(&row);
        if rc != NO_ERROR && rc != ERROR_OBJECT_ALREADY_EXISTS {
            bail!("CreateUnicastIpAddressEntry({ip}/{prefix_len}) failed with Win32 error {rc}");
        }
    }
    Ok(())
}

fn configure_if_mtu_metric(luid: u64, family: u16, mtu: u32) -> Result<()> {
    unsafe {
        let mut row: MIB_IPINTERFACE_ROW = zeroed();
        InitializeIpInterfaceEntry(&mut row);
        row.Family = family;
        row.InterfaceLuid = NET_LUID_LH { Value: luid };
        let rc = GetIpInterfaceEntry(&mut row);
        if rc != NO_ERROR {
            bail!("GetIpInterfaceEntry(family={family}) failed with Win32 error {rc}");
        }
        row.NlMtu = mtu;
        row.UseAutomaticMetric = 0;
        row.Metric = 5;
        row.SitePrefixLength = 0; // Required to be 0 for IPv4 SetIpInterfaceEntry
        let rc = SetIpInterfaceEntry(&mut row);
        if rc != NO_ERROR {
            bail!("SetIpInterfaceEntry(family={family}) failed with Win32 error {rc}");
        }
    }
    Ok(())
}

/// Assign IPv4 + IPv6 addresses and MTU/metric on the Wintun adapter.
/// Returns `Ok(ipv6_enabled)`.
pub fn configure_tun_interface(
    luid: u64,
    addr4: Ipv4Addr,
    prefix4: u8,
    addr6: Ipv6Addr,
    prefix6: u8,
    mtu: u16,
) -> Result<bool> {
    add_unicast_addr(luid, IpAddr::V4(addr4), prefix4)?;
    let _ = configure_if_mtu_metric(luid, AF_INET, mtu as u32);

    let v6_ok = match add_unicast_addr(luid, IpAddr::V6(addr6), prefix6) {
        Ok(()) => {
            let _ = configure_if_mtu_metric(luid, AF_INET6, mtu as u32);
            true
        }
        Err(e) => {
            log_warn!("tun/win", "IPv6 setup on Wintun skipped (IPv4 remains active): {e:#}");
            false
        }
    };
    Ok(v6_ok)
}

fn make_route_row(
    luid: u64,
    dst: IpAddr,
    prefix_len: u8,
    gateway: Option<IpAddr>,
    metric: u32,
) -> MIB_IPFORWARD_ROW2 {
    unsafe {
        let mut row: MIB_IPFORWARD_ROW2 = zeroed();
        InitializeIpForwardEntry(&mut row);
        row.InterfaceLuid = NET_LUID_LH { Value: luid };
        row.DestinationPrefix.Prefix = ip_to_sockaddr(dst);
        row.DestinationPrefix.PrefixLength = prefix_len;
        row.NextHop = match gateway {
            Some(gw) => ip_to_sockaddr(gw),
            None => match dst {
                IpAddr::V4(_) => ip_to_sockaddr(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                IpAddr::V6(_) => ip_to_sockaddr(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
            },
        };
        row.Metric = metric;
        row
    }
}

fn add_route(row: &MIB_IPFORWARD_ROW2) -> Result<()> {
    let rc = unsafe { CreateIpForwardEntry2(row) };
    if rc != NO_ERROR && rc != ERROR_OBJECT_ALREADY_EXISTS {
        bail!("CreateIpForwardEntry2 failed with Win32 error {rc}");
    }
    log_debug!(
        "tun/win",
        "CreateIpForwardEntry2 {:?}/{} luid=0x{:x} ok",
        sockaddr_to_ip(&row.DestinationPrefix.Prefix),
        row.DestinationPrefix.PrefixLength,
        unsafe { row.InterfaceLuid.Value }
    );
    Ok(())
}

pub struct RouteGuard {
    installed: Vec<MIB_IPFORWARD_ROW2>,
    bypass_count: usize,
}

unsafe impl Send for RouteGuard {}

impl RouteGuard {
    pub fn install(
        tun_luid: u64,
        _tun_ip4: Ipv4Addr,
        tun_ip6: Option<Ipv6Addr>,
        default_route4: Option<&DefaultRoute>,
        default_route6: Option<&DefaultRoute>,
        bypass_ips: &[IpAddr],
    ) -> Result<Self> {
        let mut guard = Self {
            installed: Vec::new(),
            bypass_count: 0,
        };

        // 1. Install /32 and /128 proxy-server bypass routes via physical WAN FIRST.
        for &ip in bypass_ips {
            match ip {
                IpAddr::V4(v4) => {
                    if let Some(dr) = default_route4 {
                        let row = make_route_row(dr.luid, IpAddr::V4(v4), 32, dr.gateway, 0);
                        match add_route(&row) {
                            Ok(()) => {
                                guard.installed.push(row);
                                guard.bypass_count += 1;
                            }
                            Err(e) => {
                                log_warn!("tun/win", "failed to install IPv4 bypass route {v4}/32: {e:#}");
                            }
                        }
                    }
                }
                IpAddr::V6(v6) => {
                    if let Some(dr) = default_route6 {
                        let row = make_route_row(dr.luid, IpAddr::V6(v6), 128, dr.gateway, 0);
                        match add_route(&row) {
                            Ok(()) => {
                                guard.installed.push(row);
                                guard.bypass_count += 1;
                            }
                            Err(e) => {
                                log_warn!("tun/win", "failed to install IPv6 bypass route {v6}/128: {e:#}");
                            }
                        }
                    }
                }
            }
        }

        // 2. Install split default IPv4 routes (0.0.0.0/1 + 128.0.0.0/1 -> Wintun).
        for net in [Ipv4Addr::new(0, 0, 0, 0), Ipv4Addr::new(128, 0, 0, 0)] {
            let row = make_route_row(tun_luid, IpAddr::V4(net), 1, None, 0);
            add_route(&row)?;
            guard.installed.push(row);
        }

        // 3. Install split default IPv6 routes (::/1 + 8000::/1 -> Wintun).
        if tun_ip6.is_some() {
            for net in [
                Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
                Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0),
            ] {
                let row = make_route_row(tun_luid, IpAddr::V6(net), 1, None, 0);
                if add_route(&row).is_ok() {
                    guard.installed.push(row);
                }
            }
        }

        Ok(guard)
    }

    pub fn refresh_bypass_routes(
        &mut self,
        default_route4: Option<&DefaultRoute>,
        default_route6: Option<&DefaultRoute>,
        bypass_ips: &[IpAddr],
    ) -> Result<usize> {
        // Delete previous bypass routes, keep TUN split routes.
        for row in self.installed.drain(..self.bypass_count) {
            unsafe {
                let _ = DeleteIpForwardEntry2(&row);
            }
        }
        self.bypass_count = 0;

        let mut added = Vec::new();
        for &ip in bypass_ips {
            match ip {
                IpAddr::V4(v4) => {
                    if let Some(dr) = default_route4 {
                        let row = make_route_row(dr.luid, IpAddr::V4(v4), 32, dr.gateway, 0);
                        if add_route(&row).is_ok() {
                            added.push(row);
                        }
                    }
                }
                IpAddr::V6(v6) => {
                    if let Some(dr) = default_route6 {
                        let row = make_route_row(dr.luid, IpAddr::V6(v6), 128, dr.gateway, 0);
                        if add_route(&row).is_ok() {
                            added.push(row);
                        }
                    }
                }
            }
        }
        let n = added.len();
        self.bypass_count = n;
        for (i, r) in added.into_iter().enumerate() {
            self.installed.insert(i, r);
        }
        Ok(n)
    }

    pub fn restore(&mut self) {
        for row in self.installed.drain(..).rev() {
            unsafe {
                let _ = DeleteIpForwardEntry2(&row);
            }
        }
        self.bypass_count = 0;
    }
}

impl Drop for RouteGuard {
    fn drop(&mut self) {
        self.restore();
    }
}

/// Windows 10 2004+ / Windows 11 `DNS_INTERFACE_SETTINGS` layout for `SetInterfaceDnsSettings`.
#[repr(C)]
struct DnsInterfaceSettings {
    version: u32,
    flags: u64,
    domain: *const u16,
    name_server: *const u16,
    search_list: *const u16,
    registration_enabled: u32,
    register_adapter_name: u32,
    enable_llmnr: u32,
    query_adapter_name: u32,
    profile_name_server: *const u16,
}

const DNS_INTERFACE_SETTINGS_VERSION1: u32 = 1;
const DNS_SETTING_NAMESERVER: u64 = 0x0001;
const DNS_SETTING_IPV6: u64 = 0x0001_0000;

type FnSetInterfaceDnsSettings =
    unsafe extern "system" fn(GUID, *const DnsInterfaceSettings) -> u32;
type FnDnsFlushResolverCache = unsafe extern "system" fn() -> i32;

pub fn flush_dns_cache() {
    unsafe {
        let h = LoadLibraryA(b"dnsapi.dll\0".as_ptr());
        if !h.is_null() {
            if let Some(sym) = GetProcAddress(h, b"DnsFlushResolverCache\0".as_ptr()) {
                let f: FnDnsFlushResolverCache = std::mem::transmute(sym);
                let _ = f();
            }
            FreeLibrary(h);
        }
    }
}

/// Set DNS servers directly on the Wintun adapter using `SetInterfaceDnsSettings`
/// (`iphlpapi.dll`, Win10 2004+ / Win11) and flush the Windows DNS resolver cache.
pub fn configure_interface_dns(luid: u64, dns4: Ipv4Addr, dns6: Option<Ipv6Addr>) -> Result<()> {
    unsafe {
        let mut guid: GUID = zeroed();
        let luid_union = NET_LUID_LH { Value: luid };
        let rc = ConvertInterfaceLuidToGuid(&luid_union, &mut guid);
        if rc != NO_ERROR {
            bail!("ConvertInterfaceLuidToGuid failed with Win32 error {rc}");
        }

        let h = LoadLibraryA(b"iphlpapi.dll\0".as_ptr());
        if h.is_null() {
            bail!("LoadLibraryA(iphlpapi.dll) failed");
        }
        let Some(sym) = GetProcAddress(h, b"SetInterfaceDnsSettings\0".as_ptr()) else {
            FreeLibrary(h);
            bail!("SetInterfaceDnsSettings not available on this Windows version (requires Win10 2004+)");
        };
        let set_dns: FnSetInterfaceDnsSettings = std::mem::transmute(sym);

        let ns4_str = dns4.to_string();
        let ns4_w: Vec<u16> = OsStr::new(&ns4_str)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let settings4 = DnsInterfaceSettings {
            version: DNS_INTERFACE_SETTINGS_VERSION1,
            flags: DNS_SETTING_NAMESERVER,
            domain: null(),
            name_server: ns4_w.as_ptr(),
            search_list: null(),
            registration_enabled: 0,
            register_adapter_name: 0,
            enable_llmnr: 0,
            query_adapter_name: 0,
            profile_name_server: null(),
        };
        let rc4 = set_dns(guid, &settings4);
        if rc4 != NO_ERROR {
            FreeLibrary(h);
            bail!("SetInterfaceDnsSettings(IPv4={dns4}) failed with Win32 error {rc4}");
        }

        if let Some(ip6) = dns6 {
            let ns6_str = ip6.to_string();
            let ns6_w: Vec<u16> = OsStr::new(&ns6_str)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            let settings6 = DnsInterfaceSettings {
                version: DNS_INTERFACE_SETTINGS_VERSION1,
                flags: DNS_SETTING_NAMESERVER | DNS_SETTING_IPV6,
                domain: null(),
                name_server: ns6_w.as_ptr(),
                search_list: null(),
                registration_enabled: 0,
                register_adapter_name: 0,
                enable_llmnr: 0,
                query_adapter_name: 0,
                profile_name_server: null(),
            };
            let rc6 = set_dns(guid, &settings6);
            if rc6 != NO_ERROR {
                log_warn!("tun/dns", "SetInterfaceDnsSettings(IPv6={ip6}) returned Win32 error {rc6}");
            }
        }
        FreeLibrary(h);
        flush_dns_cache();
    }
    Ok(())
}
