//! Pure-Rust Windows IP Helper API (`iphlpapi.dll` + `dnsapi.dll` + Registry)
//! networking for TUN mode:
//! - Detects physical WAN IPv4 & IPv6 default routes (`GetIpForwardTable2`)
//! - Assigns IPv4 + IPv6 addresses & MTU/metric (`Metric = 0`) to the Wintun adapter
//! - Installs `/32` + `/128` proxy-server bypass routes & split default routes
//!   (`0.0.0.0/1`, `128.0.0.0/1`, `::/1`, `8000::/1`) with RAII cleanup
//! - Configures per-interface DNS servers via `SetInterfaceDnsSettings` (with
//!   Registry fallback for pre-2004 Windows) AND installs a volatile RAII Windows
//!   NRPT (`DnsPolicyConfig`) catch-all rule to defeat Smart Multi-Homed Name
//!   Resolution (SMHNR) DNS leaks/poisoning, plus `DnsFlushResolverCache`
//!   (zero `netsh.exe` or `route.exe` shelling out!).

#![cfg(windows)]

use std::ffi::OsStr;
use std::mem::zeroed;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::windows::ffi::OsStrExt;
use std::ptr::{null, null_mut};

use anyhow::{bail, Result};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{
    FreeLibrary, ERROR_FILE_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceLuidToGuid, CreateIpForwardEntry2, CreateUnicastIpAddressEntry,
    DeleteIpForwardEntry2, FreeMibTable, GetIpForwardTable2, GetIpInterfaceEntry,
    InitializeIpForwardEntry, InitializeIpInterfaceEntry, InitializeUnicastIpAddressEntry,
    SetIpInterfaceEntry, DNS_INTERFACE_SETTINGS, DNS_INTERFACE_SETTINGS_VERSION1,
    DNS_SETTING_IPV6, DNS_SETTING_NAMESERVER, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
    MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, IN6_ADDR, IN6_ADDR_0, IN_ADDR, IN_ADDR_0, SOCKADDR_IN, SOCKADDR_IN6,
    SOCKADDR_IN6_0, SOCKADDR_INET,
};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryA};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteKeyW, RegOpenKeyExW, RegSetValueExW, HKEY,
    HKEY_LOCAL_MACHINE, KEY_CREATE_SUB_KEY, KEY_SET_VALUE, KEY_WRITE, REG_DWORD, REG_MULTI_SZ,
    REG_OPTION_NON_VOLATILE, REG_OPTION_VOLATILE, REG_SZ,
};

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
        row.Metric = 0; // Highest interface priority on Windows (matches WireGuard / sing-tun)
        if family == AF_INET {
            row.SitePrefixLength = 0; // Required to be 0 for IPv4 SetIpInterfaceEntry
        }
        let mut rc = SetIpInterfaceEntry(&mut row);
        if rc != NO_ERROR {
            // Some Windows builds reject Metric=0; fall back to Metric=1.
            row.Metric = 1;
            rc = SetIpInterfaceEntry(&mut row);
        }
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
    if let Err(e) = configure_if_mtu_metric(luid, AF_INET, mtu as u32) {
        log_warn!("tun/win", "IPv4 MTU/metric setup warning: {e:#}");
    }

    let v6_ok = match add_unicast_addr(luid, IpAddr::V6(addr6), prefix6) {
        Ok(()) => {
            if let Err(e) = configure_if_mtu_metric(luid, AF_INET6, mtu as u32) {
                log_warn!("tun/win", "IPv6 MTU/metric setup warning: {e:#}");
            }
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

type FnSetInterfaceDnsSettings =
    unsafe extern "system" fn(GUID, *const DNS_INTERFACE_SETTINGS) -> u32;
type FnDnsFlushResolverCache = unsafe extern "system" fn() -> i32;

const NRPT_PARENT_KEY: &str =
    r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";
const NRPT_RULE_NAME: &str = "rcore-tun-dns";
/// `[MS-GPNRPT]` `DNS_POLICY_CONFIG_GENERIC_DNS` (only generic DNS servers specified).
const NRPT_CONFIG_GENERIC_DNS: u32 = 0x0000_0008;

fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn format_guid_braced(g: &GUID) -> String {
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        g.data1,
        g.data2,
        g.data3,
        g.data4[0],
        g.data4[1],
        g.data4[2],
        g.data4[3],
        g.data4[4],
        g.data4[5],
        g.data4[6],
        g.data4[7],
    )
}

unsafe fn reg_set_dword(hkey: HKEY, name: &str, value: u32) -> Result<()> {
    let name_w = to_wide_null(name);
    let bytes = value.to_le_bytes();
    let rc = RegSetValueExW(
        hkey,
        name_w.as_ptr(),
        0,
        REG_DWORD,
        bytes.as_ptr(),
        bytes.len() as u32,
    );
    if rc != NO_ERROR {
        bail!("RegSetValueExW({name}, REG_DWORD) failed with Win32 error {rc}");
    }
    Ok(())
}

unsafe fn reg_set_sz(hkey: HKEY, name: &str, value: &str) -> Result<()> {
    let name_w = to_wide_null(name);
    let val_w = to_wide_null(value);
    let rc = RegSetValueExW(
        hkey,
        name_w.as_ptr(),
        0,
        REG_SZ,
        val_w.as_ptr() as *const u8,
        (val_w.len() * 2) as u32,
    );
    if rc != NO_ERROR {
        bail!("RegSetValueExW({name}, REG_SZ) failed with Win32 error {rc}");
    }
    Ok(())
}

unsafe fn reg_set_multi_sz(hkey: HKEY, name: &str, values: &[&str]) -> Result<()> {
    let name_w = to_wide_null(name);
    let mut buf: Vec<u16> = Vec::new();
    for v in values {
        buf.extend(OsStr::new(v).encode_wide());
        buf.push(0);
    }
    buf.push(0); // Final double-null terminator for REG_MULTI_SZ
    let rc = RegSetValueExW(
        hkey,
        name_w.as_ptr(),
        0,
        REG_MULTI_SZ,
        buf.as_ptr() as *const u8,
        (buf.len() * 2) as u32,
    );
    if rc != NO_ERROR {
        bail!("RegSetValueExW({name}, REG_MULTI_SZ) failed with Win32 error {rc}");
    }
    Ok(())
}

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

/// Legacy Registry fallback for per-interface DNS on Windows builds prior to Win10 2004
/// where `SetInterfaceDnsSettings` is absent.
unsafe fn set_interface_dns_registry(guid: &GUID, dns4: Ipv4Addr, dns6: Option<Ipv6Addr>) -> Result<()> {
    let guid_str = format_guid_braced(guid);
    let key4 = format!(r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{guid_str}");
    let key4_w = to_wide_null(&key4);
    let mut h4: HKEY = null_mut();
    let rc4 = RegOpenKeyExW(HKEY_LOCAL_MACHINE, key4_w.as_ptr(), 0, KEY_SET_VALUE, &mut h4);
    if rc4 != NO_ERROR {
        bail!("RegOpenKeyExW({key4}) failed with Win32 error {rc4}");
    }
    let res4 = reg_set_sz(h4, "NameServer", &dns4.to_string());
    RegCloseKey(h4);
    res4?;

    if let Some(ip6) = dns6 {
        let key6 =
            format!(r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\{guid_str}");
        let key6_w = to_wide_null(&key6);
        let mut h6: HKEY = null_mut();
        if RegOpenKeyExW(HKEY_LOCAL_MACHINE, key6_w.as_ptr(), 0, KEY_SET_VALUE, &mut h6) == NO_ERROR
        {
            let _ = reg_set_sz(h6, "NameServer", &ip6.to_string());
            RegCloseKey(h6);
        }
    }
    Ok(())
}

/// Set DNS servers directly on the Wintun adapter using `SetInterfaceDnsSettings`
/// (`iphlpapi.dll`, Win10 2004+ / Win11), falling back to Tcpip interface registry
/// keys on older Windows versions, and flush the Windows DNS resolver cache.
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
            log_debug!(
                "tun/dns",
                "SetInterfaceDnsSettings unavailable; falling back to Tcpip registry"
            );
            set_interface_dns_registry(&guid, dns4, dns6)?;
            flush_dns_cache();
            return Ok(());
        };
        let set_dns: FnSetInterfaceDnsSettings = std::mem::transmute(sym);

        let mut ns4_w = to_wide_null(&dns4.to_string());
        let mut settings4: DNS_INTERFACE_SETTINGS = zeroed();
        settings4.Version = DNS_INTERFACE_SETTINGS_VERSION1;
        settings4.Flags = DNS_SETTING_NAMESERVER as u64;
        settings4.NameServer = ns4_w.as_mut_ptr();

        let rc4 = set_dns(guid, &settings4);
        if rc4 != NO_ERROR {
            FreeLibrary(h);
            log_warn!(
                "tun/dns",
                "SetInterfaceDnsSettings(IPv4={dns4}) returned Win32 error {rc4}; trying registry fallback"
            );
            set_interface_dns_registry(&guid, dns4, dns6)?;
            flush_dns_cache();
            return Ok(());
        }

        if let Some(ip6) = dns6 {
            let mut ns6_w = to_wide_null(&ip6.to_string());
            let mut settings6: DNS_INTERFACE_SETTINGS = zeroed();
            settings6.Version = DNS_INTERFACE_SETTINGS_VERSION1;
            settings6.Flags = (DNS_SETTING_NAMESERVER | DNS_SETTING_IPV6) as u64;
            settings6.NameServer = ns6_w.as_mut_ptr();

            let rc6 = set_dns(guid, &settings6);
            if rc6 != NO_ERROR {
                log_warn!(
                    "tun/dns",
                    "SetInterfaceDnsSettings(IPv6={ip6}) returned Win32 error {rc6}"
                );
            }
        }
        FreeLibrary(h);
        flush_dns_cache();
    }
    Ok(())
}

/// Delete any stale `rcore-tun-dns` Windows NRPT rule left behind by an unclean exit
/// (e.g. Task Manager force-kill). Must be called BEFORE resolving proxy server hosts!
pub fn recover_stale_dns_policy() {
    unsafe {
        let parent_w = to_wide_null(NRPT_PARENT_KEY);
        let mut parent: HKEY = null_mut();
        let rc = RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            parent_w.as_ptr(),
            0,
            KEY_WRITE,
            &mut parent,
        );
        if rc != NO_ERROR {
            return;
        }
        let rule_w = to_wide_null(NRPT_RULE_NAME);
        let del_rc = RegDeleteKeyW(parent, rule_w.as_ptr());
        RegCloseKey(parent);
        if del_rc == NO_ERROR {
            flush_dns_cache();
            log_warn!(
                "tun/dns",
                "removed stale Windows NRPT rule '{NRPT_RULE_NAME}' from previous unclean exit"
            );
        } else if del_rc != ERROR_FILE_NOT_FOUND {
            log_debug!(
                "tun/dns",
                "RegDeleteKeyW({NRPT_RULE_NAME}) returned Win32 error {del_rc}"
            );
        }
    }
}

/// Install a volatile Windows NRPT (`DnsPolicyConfig`) catch-all rule (`Name = "."`)
/// pointing all DNS lookups to our Wintun DNS-over-TCP proxy (`dns4`).
///
/// Why NRPT in addition to `SetInterfaceDnsSettings`?
/// Windows 10/11 Smart Multi-Homed Name Resolution (SMHNR) queries the physical
/// Wi-Fi/Ethernet adapter's local router/ISP DNS *in parallel* with the Wintun
/// adapter and accepts whichever responds first. Because a local router responds
/// in ~1-2 ms with poisoned IPs (e.g. `10.10.34.*`) while proxy DNS-over-TCP takes
/// ~50-200 ms, SMHNR causes poisoned IPs to win unless NRPT overrides it!
fn install_nrpt_catchall(dns4: Ipv4Addr) -> Result<()> {
    unsafe {
        let parent_w = to_wide_null(NRPT_PARENT_KEY);
        let mut parent: HKEY = null_mut();
        let rc = RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            parent_w.as_ptr(),
            0,
            null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE | KEY_CREATE_SUB_KEY,
            null(),
            &mut parent,
            null_mut(),
        );
        if rc != NO_ERROR {
            bail!("RegCreateKeyExW({NRPT_PARENT_KEY}) failed with Win32 error {rc}");
        }

        let rule_w = to_wide_null(NRPT_RULE_NAME);
        let mut rule: HKEY = null_mut();
        // Volatile subkey: automatically wiped by Windows on reboot even after power loss.
        let rc_rule = RegCreateKeyExW(
            parent,
            rule_w.as_ptr(),
            0,
            null(),
            REG_OPTION_VOLATILE,
            KEY_WRITE,
            null(),
            &mut rule,
            null_mut(),
        );
        if rc_rule != NO_ERROR {
            RegCloseKey(parent);
            bail!("RegCreateKeyExW({NRPT_RULE_NAME}) failed with Win32 error {rc_rule}");
        }

        // Write Version, Name, GenericDNSServers first, and ConfigOptions LAST so
        // Dnscache never observes an incomplete policy rule.
        let res = (|| -> Result<()> {
            reg_set_dword(rule, "Version", 2)?;
            reg_set_multi_sz(rule, "Name", &["."])?;
            reg_set_sz(rule, "GenericDNSServers", &dns4.to_string())?;
            reg_set_dword(rule, "ConfigOptions", NRPT_CONFIG_GENERIC_DNS)?;
            Ok(())
        })();

        RegCloseKey(rule);
        if res.is_err() {
            let _ = RegDeleteKeyW(parent, rule_w.as_ptr());
        }
        RegCloseKey(parent);
        res
    }
}

/// RAII guard for Windows TUN DNS configuration (Wintun adapter DNS + volatile NRPT
/// anti-SMHNR catch-all rule). Automatically removes the NRPT rule and flushes the
/// Windows DNS resolver cache on `restore()` or `Drop`.
pub struct WindowsDnsGuard {
    nrpt_installed: bool,
}

impl WindowsDnsGuard {
    pub fn install(luid: u64, dns4: Ipv4Addr, dns6: Option<Ipv6Addr>) -> Result<Self> {
        let iface_res = configure_interface_dns(luid, dns4, dns6);
        if let Err(ref e) = iface_res {
            log_warn!(
                "tun/dns",
                "adapter DNS configuration warning (will still apply NRPT policy): {e:#}"
            );
        }

        let nrpt_installed = match install_nrpt_catchall(dns4) {
            Ok(()) => {
                log_debug!(
                    "tun/dns",
                    "installed volatile Windows NRPT catch-all rule ({NRPT_RULE_NAME} -> {dns4})"
                );
                true
            }
            Err(e) => {
                log_warn!(
                    "tun/dns",
                    "could not install Windows NRPT anti-SMHNR rule (adapter DNS remains active): {e:#}"
                );
                false
            }
        };

        if iface_res.is_err() && !nrpt_installed {
            return Err(iface_res.unwrap_err());
        }

        flush_dns_cache();
        Ok(Self { nrpt_installed })
    }

    pub fn nrpt_active(&self) -> bool {
        self.nrpt_installed
    }

    pub fn restore(&mut self) {
        if !self.nrpt_installed {
            return;
        }
        self.nrpt_installed = false;
        unsafe {
            let parent_w = to_wide_null(NRPT_PARENT_KEY);
            let mut parent: HKEY = null_mut();
            if RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                parent_w.as_ptr(),
                0,
                KEY_WRITE,
                &mut parent,
            ) == NO_ERROR
            {
                let rule_w = to_wide_null(NRPT_RULE_NAME);
                let _ = RegDeleteKeyW(parent, rule_w.as_ptr());
                RegCloseKey(parent);
            }
        }
        flush_dns_cache();
    }
}

impl Drop for WindowsDnsGuard {
    fn drop(&mut self) {
        self.restore();
    }
}
