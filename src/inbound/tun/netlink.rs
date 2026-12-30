//! Pure-Rust Linux `rtnetlink` (`AF_NETLINK` / `NETLINK_ROUTE`) client.
//!
//! Dual-stack IPv4 + IPv6 support:
//! - Detects host's physical IPv4 and IPv6 default routes.
//! - Assigns IPv4 + IPv6 addresses, sets MTU, and brings `rcore0` UP.
//! - Installs `/32` & `/128` bypass routes for proxy server IPs and crash-safe
//!   split default routes (`0.0.0.0/1` + `128.0.0.0/1`, `::/1` + `8000::/1`).
//! - Restores every installed route cleanly on `Drop`.

use std::ffi::CStr;
use std::io;
use std::mem::{size_of, zeroed};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use anyhow::{bail, Context, Result};

use crate::log::describe_os_error;
use crate::{log_debug, log_trace, log_warn};

#[derive(Debug, Clone)]
pub struct DefaultRoute {
    pub oif: u32,
    pub iface_name: String,
    pub gateway: Option<IpAddr>,
    pub metric: u32,
}

/// Complete inspection result of the Linux kernel's `RT_TABLE_MAIN` routing table,
/// so when no default interface exists we report the exact routes/interfaces seen
/// instead of a vague "missing default interface" error.
#[derive(Debug, Clone)]
pub struct RouteTableScan {
    pub family_name: &'static str,
    pub default: Option<DefaultRoute>,
    pub total_main_routes: usize,
    pub seen_routes: Vec<String>,
}

/// Linux `<linux/rtnetlink.h>` `struct rtmsg` (12 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
struct RtMsg {
    rtm_family: u8,
    rtm_dst_len: u8,
    rtm_src_len: u8,
    rtm_tos: u8,
    rtm_table: u8,
    rtm_protocol: u8,
    rtm_scope: u8,
    rtm_type: u8,
    rtm_flags: u32,
}

fn align4(len: usize) -> usize {
    (len + 3) & !3
}

struct NetlinkSocket {
    fd: OwnedFd,
    seq: u32,
}

impl NetlinkSocket {
    fn open() -> Result<Self> {
        let raw = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error()).context("socket(AF_NETLINK)");
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let mut sa: libc::sockaddr_nl = unsafe { zeroed() };
        sa.nl_family = libc::AF_NETLINK as u16;
        let ret = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                &sa as *const libc::sockaddr_nl as *const libc::sockaddr,
                size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error()).context("bind(AF_NETLINK)");
        }
        Ok(Self { fd, seq: 1 })
    }

    fn next_seq(&mut self) -> u32 {
        let s = self.seq;
        self.seq = self.seq.wrapping_add(1);
        s
    }

    fn send(&self, msg: &[u8]) -> Result<()> {
        let mut sa: libc::sockaddr_nl = unsafe { zeroed() };
        sa.nl_family = libc::AF_NETLINK as u16;
        let ret = unsafe {
            libc::sendto(
                self.fd.as_raw_fd(),
                msg.as_ptr() as *const libc::c_void,
                msg.len(),
                0,
                &sa as *const libc::sockaddr_nl as *const libc::sockaddr,
                size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if ret < 0 {
            return Err(io::Error::last_os_error()).context("netlink sendto");
        }
        Ok(())
    }

    fn send_and_ack(&self, msg: &[u8]) -> Result<i32> {
        self.send(msg)?;
        let mut buf = vec![0u8; 8192];
        let n = unsafe {
            libc::recv(
                self.fd.as_raw_fd(),
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                0,
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error()).context("netlink recv");
        }
        let n = n as usize;
        if n < size_of::<libc::nlmsghdr>() {
            bail!("truncated netlink reply");
        }
        let hdr: libc::nlmsghdr = unsafe { std::ptr::read_unaligned(buf.as_ptr() as *const _) };
        if hdr.nlmsg_type == libc::NLMSG_ERROR as u16 {
            let err_off = size_of::<libc::nlmsghdr>();
            if n < err_off + size_of::<libc::nlmsgerr>() {
                bail!("truncated NLMSG_ERROR");
            }
            let err: libc::nlmsgerr =
                unsafe { std::ptr::read_unaligned(buf[err_off..].as_ptr() as *const _) };
            return Ok(-err.error);
        }
        Ok(0)
    }
}

struct NlMsgBuilder {
    buf: Vec<u8>,
}

impl NlMsgBuilder {
    fn new(msg_type: u16, flags: u16, seq: u32) -> Self {
        let mut buf = vec![0u8; size_of::<libc::nlmsghdr>()];
        let hdr = libc::nlmsghdr {
            nlmsg_len: 0,
            nlmsg_type: msg_type,
            nlmsg_flags: flags,
            nlmsg_seq: seq,
            nlmsg_pid: 0,
        };
        unsafe {
            std::ptr::write_unaligned(buf.as_mut_ptr() as *mut libc::nlmsghdr, hdr);
        }
        Self { buf }
    }

    fn push_struct<T>(&mut self, val: &T) {
        let bytes = unsafe {
            std::slice::from_raw_parts(val as *const T as *const u8, size_of::<T>())
        };
        self.buf.extend_from_slice(bytes);
        let pad = align4(self.buf.len()) - self.buf.len();
        self.buf.resize(self.buf.len() + pad, 0);
    }

    fn push_attr(&mut self, rta_type: u16, data: &[u8]) {
        let rta_len = (size_of::<libc::rtattr>() + data.len()) as u16;
        let attr = libc::rtattr { rta_len, rta_type };
        let hdr_bytes = unsafe {
            std::slice::from_raw_parts(
                &attr as *const libc::rtattr as *const u8,
                size_of::<libc::rtattr>(),
            )
        };
        self.buf.extend_from_slice(hdr_bytes);
        self.buf.extend_from_slice(data);
        let pad = align4(self.buf.len()) - self.buf.len();
        self.buf.resize(self.buf.len() + pad, 0);
    }

    fn finish(mut self) -> Vec<u8> {
        let len = self.buf.len() as u32;
        self.buf[0..4].copy_from_slice(&len.to_ne_bytes());
        self.buf
    }
}

fn ifindex_to_name(ifindex: u32) -> Option<String> {
    let mut name_buf = [0 as libc::c_char; libc::IFNAMSIZ];
    let ptr = unsafe { libc::if_indextoname(ifindex, name_buf.as_mut_ptr()) };
    if ptr.is_null() {
        return None;
    }
    let cstr = unsafe { CStr::from_ptr(name_buf.as_ptr()) };
    Some(cstr.to_string_lossy().into_owned())
}

fn detect_default_route_family(family: i32) -> Result<RouteTableScan> {
    let family_name = if family == libc::AF_INET6 { "IPv6" } else { "IPv4" };
    let mut sock = NetlinkSocket::open()?;
    let seq = sock.next_seq();
    let mut b = NlMsgBuilder::new(
        libc::RTM_GETROUTE,
        (libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16,
        seq,
    );
    let mut rtm: RtMsg = unsafe { zeroed() };
    rtm.rtm_family = family as u8;
    rtm.rtm_table = libc::RT_TABLE_MAIN;
    b.push_struct(&rtm);
    sock.send(&b.finish())?;

    let mut best: Option<(u32, DefaultRoute)> = None;
    let mut total_main_routes = 0usize;
    let mut seen_routes = Vec::new();
    let mut buf = vec![0u8; 32768];
    loop {
        let n = unsafe {
            libc::recv(
                sock.fd.as_raw_fd(),
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                0,
            )
        };
        if n < 0 {
            let code = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            bail!(
                "RTM_GETROUTE ({family_name}) netlink dump recv failed: {}",
                describe_os_error(code)
            );
        }
        let n = n as usize;
        let mut off = 0usize;
        let mut done = false;
        while off + size_of::<libc::nlmsghdr>() <= n {
            let hdr: libc::nlmsghdr =
                unsafe { std::ptr::read_unaligned(buf[off..].as_ptr() as *const _) };
            let msg_len = hdr.nlmsg_len as usize;
            if msg_len < size_of::<libc::nlmsghdr>() || off + msg_len > n {
                break;
            }
            if hdr.nlmsg_type == libc::NLMSG_DONE as u16 {
                done = true;
                break;
            }
            if hdr.nlmsg_type == libc::RTM_NEWROUTE {
                let rtm_off = off + size_of::<libc::nlmsghdr>();
                if rtm_off + size_of::<RtMsg>() <= off + msg_len {
                    let r: RtMsg =
                        unsafe { std::ptr::read_unaligned(buf[rtm_off..].as_ptr() as *const _) };
                    if r.rtm_family == family as u8
                        && r.rtm_table == libc::RT_TABLE_MAIN
                        && r.rtm_type == libc::RTN_UNICAST
                    {
                        total_main_routes += 1;
                        let mut oif: Option<u32> = None;
                        let mut gw: Option<IpAddr> = None;
                        let mut dst: Option<IpAddr> = None;
                        let mut prio: u32 = 0;

                        let mut aoff = align4(rtm_off + size_of::<RtMsg>());
                        let end = off + msg_len;
                        while aoff + size_of::<libc::rtattr>() <= end {
                            let a: libc::rtattr = unsafe {
                                std::ptr::read_unaligned(buf[aoff..].as_ptr() as *const _)
                            };
                            let alen = a.rta_len as usize;
                            if alen < size_of::<libc::rtattr>() || aoff + alen > end {
                                break;
                            }
                            let payload = &buf[aoff + size_of::<libc::rtattr>()..aoff + alen];
                            match a.rta_type {
                                libc::RTA_OIF if payload.len() >= 4 => {
                                    oif = Some(u32::from_ne_bytes(payload[..4].try_into().unwrap()));
                                }
                                libc::RTA_DST => {
                                    if family == libc::AF_INET && payload.len() >= 4 {
                                        dst = Some(IpAddr::V4(Ipv4Addr::new(
                                            payload[0], payload[1], payload[2], payload[3],
                                        )));
                                    } else if family == libc::AF_INET6 && payload.len() >= 16 {
                                        let mut oct = [0u8; 16];
                                        oct.copy_from_slice(&payload[..16]);
                                        dst = Some(IpAddr::V6(Ipv6Addr::from(oct)));
                                    }
                                }
                                libc::RTA_GATEWAY => {
                                    if family == libc::AF_INET && payload.len() >= 4 {
                                        gw = Some(IpAddr::V4(Ipv4Addr::new(
                                            payload[0], payload[1], payload[2], payload[3],
                                        )));
                                    } else if family == libc::AF_INET6 && payload.len() >= 16 {
                                        let mut oct = [0u8; 16];
                                        oct.copy_from_slice(&payload[..16]);
                                        gw = Some(IpAddr::V6(Ipv6Addr::from(oct)));
                                    }
                                }
                                libc::RTA_PRIORITY if payload.len() >= 4 => {
                                    prio = u32::from_ne_bytes(payload[..4].try_into().unwrap());
                                }
                                _ => {}
                            }
                            aoff += align4(alen);
                        }
                        if let Some(idx) = oif {
                            let iface_name = ifindex_to_name(idx)
                                .unwrap_or_else(|| format!("if#{idx}"));
                            if seen_routes.len() < 8 {
                                let dst_str = match (dst, r.rtm_dst_len) {
                                    (None, 0) => "default".to_string(),
                                    (Some(d), p) => format!("{d}/{p}"),
                                    (None, p) => format!("0/{p}"),
                                };
                                let gw_str = gw
                                    .map(|g| format!(" via {g}"))
                                    .unwrap_or_default();
                                seen_routes.push(format!("{dst_str}{gw_str} dev {iface_name} metric {prio}"));
                            }
                            if r.rtm_dst_len == 0
                                && best.as_ref().map(|(p, _)| prio < *p).unwrap_or(true)
                            {
                                best = Some((
                                    prio,
                                    DefaultRoute {
                                        oif: idx,
                                        iface_name,
                                        gateway: gw,
                                        metric: prio,
                                    },
                                ));
                            }
                        }
                    }
                }
            }
            off += align4(msg_len);
        }
        if done {
            break;
        }
    }
    log_trace!(
        "tun/netlink",
        "scanned {family_name} RT_TABLE_MAIN: {total_main_routes} unicast routes, seen={seen_routes:?}"
    );
    Ok(RouteTableScan {
        family_name,
        default: best.map(|(_, r)| r),
        total_main_routes,
        seen_routes,
    })
}

pub fn detect_default_route() -> Result<RouteTableScan> {
    detect_default_route_family(libc::AF_INET)
}

pub fn detect_default_route6() -> Result<RouteTableScan> {
    detect_default_route_family(libc::AF_INET6)
}

fn add_interface_addr(sock: &mut NetlinkSocket, ifindex: u32, addr: IpAddr, prefix: u8) -> Result<()> {
    let seq = sock.next_seq();
    let mut b = NlMsgBuilder::new(
        libc::RTM_NEWADDR,
        (libc::NLM_F_REQUEST | libc::NLM_F_ACK | libc::NLM_F_CREATE | libc::NLM_F_REPLACE) as u16,
        seq,
    );
    let mut ifa: libc::ifaddrmsg = unsafe { zeroed() };
    ifa.ifa_family = match addr {
        IpAddr::V4(_) => libc::AF_INET as u8,
        IpAddr::V6(_) => libc::AF_INET6 as u8,
    };
    ifa.ifa_prefixlen = prefix;
    ifa.ifa_scope = libc::RT_SCOPE_UNIVERSE;
    ifa.ifa_index = ifindex;
    b.push_struct(&ifa);
    match addr {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            b.push_attr(libc::IFA_LOCAL, &oct);
            b.push_attr(libc::IFA_ADDRESS, &oct);
        }
        IpAddr::V6(v6) => {
            let oct = v6.octets();
            b.push_attr(libc::IFA_LOCAL, &oct);
            b.push_attr(libc::IFA_ADDRESS, &oct);
        }
    }
    let err = sock.send_and_ack(&b.finish())?;
    if err != 0 && err != libc::EEXIST {
        bail!(
            "RTM_NEWADDR ({addr}/{prefix} on ifindex={ifindex}) failed: {}",
            describe_os_error(err)
        );
    }
    log_trace!("tun/netlink", "RTM_NEWADDR {addr}/{prefix} on ifindex={ifindex} ok");
    Ok(())
}

/// Assign IPv4 + IPv6 addresses, set MTU, and bring the TUN link UP.
/// Returns `true` if IPv6 address assignment succeeded.
pub fn configure_tun_interface(
    ifindex: u32,
    addr4: Ipv4Addr,
    prefix4: u8,
    addr6: Ipv6Addr,
    prefix6: u8,
    mtu: u16,
) -> Result<bool> {
    let mut sock = NetlinkSocket::open()?;

    // 1. Add IPv4 address
    add_interface_addr(&mut sock, ifindex, IpAddr::V4(addr4), prefix4)?;

    // 2. Set MTU and bring link UP (must be UP before some kernels accept IPv6 addresses)
    let seq = sock.next_seq();
    let mut b = NlMsgBuilder::new(
        libc::RTM_NEWLINK,
        (libc::NLM_F_REQUEST | libc::NLM_F_ACK) as u16,
        seq,
    );
    let mut ifi: libc::ifinfomsg = unsafe { zeroed() };
    ifi.ifi_family = libc::AF_UNSPEC as u8;
    ifi.ifi_index = ifindex as i32;
    ifi.ifi_flags = libc::IFF_UP as u32;
    ifi.ifi_change = libc::IFF_UP as u32;
    b.push_struct(&ifi);
    let mtu_u32 = mtu as u32;
    b.push_attr(libc::IFLA_MTU, &mtu_u32.to_ne_bytes());
    let err = sock.send_and_ack(&b.finish())?;
    if err != 0 {
        bail!(
            "RTM_NEWLINK (set IFF_UP + mtu={mtu} on ifindex={ifindex}) failed: {}",
            describe_os_error(err)
        );
    }
    log_trace!("tun/netlink", "RTM_NEWLINK ifindex={ifindex} UP mtu={mtu} ok");

    // 3. Add IPv6 address (best-effort in case host disabled IPv6 in kernel)
    let ipv6_ok = match add_interface_addr(&mut sock, ifindex, IpAddr::V6(addr6), prefix6) {
        Ok(()) => true,
        Err(e) => {
            log_warn!(
                "tun/netlink",
                "IPv6 address assignment skipped on TUN (IPv4 will still work): {e:#}"
            );
            false
        }
    };

    Ok(ipv6_ok)
}

/// Dedicated routing table for `SO_MARK`ed physical-WAN bypass traffic (direct
/// rules like `geosite-ir`/`geoip-ir` and proxy server dials).
const RT_TABLE_BYPASS: u8 = 210;
const RTM_NEWRULE: u16 = 32;
const RTM_DELRULE: u16 = 33;
const FR_ACT_TO_TBL: u8 = 1;
const FRA_PRIORITY: u16 = 6;
const FRA_FWMARK: u16 = 10;
const BYPASS_RULE_PRIO: u32 = 9000;

/// Linux `<linux/fib_rules.h>` `struct fib_rule_hdr` (12 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
struct FibRuleHdr {
    family: u8,
    dst_len: u8,
    src_len: u8,
    tos: u8,
    table: u8,
    res1: u8,
    res2: u8,
    action: u8,
    flags: u32,
}

#[derive(Debug, Clone, Copy)]
struct ManagedRoute {
    table: u8,
    dst: IpAddr,
    prefix: u8,
    oif: u32,
    gateway: Option<IpAddr>,
    prefsrc: Option<IpAddr>,
}

fn ip_bytes(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    }
}

fn apply_fwmark_rule(sock: &mut NetlinkSocket, add: bool, family: u8) -> Result<bool> {
    let (msg_type, flags) = if add {
        (
            RTM_NEWRULE,
            (libc::NLM_F_REQUEST | libc::NLM_F_ACK | libc::NLM_F_CREATE | libc::NLM_F_EXCL) as u16,
        )
    } else {
        (RTM_DELRULE, (libc::NLM_F_REQUEST | libc::NLM_F_ACK) as u16)
    };

    let seq = sock.next_seq();
    let mut b = NlMsgBuilder::new(msg_type, flags, seq);
    let hdr = FibRuleHdr {
        family,
        dst_len: 0,
        src_len: 0,
        tos: 0,
        table: RT_TABLE_BYPASS,
        res1: 0,
        res2: 0,
        action: FR_ACT_TO_TBL,
        flags: 0,
    };
    b.push_struct(&hdr);
    b.push_attr(FRA_PRIORITY, &BYPASS_RULE_PRIO.to_ne_bytes());
    b.push_attr(FRA_FWMARK, &crate::common::BYPASS_FWMARK.to_ne_bytes());

    let err = sock.send_and_ack(&b.finish())?;
    let op = if add { "RTM_NEWRULE" } else { "RTM_DELRULE" };
    if err == 0 {
        log_debug!(
            "tun/netlink",
            "{op} family={family} prio={BYPASS_RULE_PRIO} fwmark={:#x} table={RT_TABLE_BYPASS} ok",
            crate::common::BYPASS_FWMARK
        );
        Ok(true)
    } else if add && err == libc::EEXIST {
        Ok(false)
    } else if !add && (err == libc::ESRCH || err == libc::ENOENT) {
        Ok(false)
    } else {
        bail!(
            "{op} (family={family} fwmark={:#x} table={RT_TABLE_BYPASS}) failed: {}",
            crate::common::BYPASS_FWMARK,
            describe_os_error(err)
        );
    }
}

fn apply_route(sock: &mut NetlinkSocket, add: bool, r: ManagedRoute) -> Result<bool> {
    let (msg_type, flags) = if add {
        let create_flags = if r.table == RT_TABLE_BYPASS {
            libc::NLM_F_CREATE | libc::NLM_F_REPLACE
        } else {
            libc::NLM_F_CREATE | libc::NLM_F_EXCL
        };
        (
            libc::RTM_NEWROUTE,
            (libc::NLM_F_REQUEST | libc::NLM_F_ACK | create_flags) as u16,
        )
    } else {
        (
            libc::RTM_DELROUTE,
            (libc::NLM_F_REQUEST | libc::NLM_F_ACK) as u16,
        )
    };

    let is_v6 = r.dst.is_ipv6();
    let seq = sock.next_seq();
    let mut b = NlMsgBuilder::new(msg_type, flags, seq);
    let mut rtm: RtMsg = unsafe { zeroed() };
    rtm.rtm_family = if is_v6 {
        libc::AF_INET6 as u8
    } else {
        libc::AF_INET as u8
    };
    rtm.rtm_dst_len = r.prefix;
    rtm.rtm_table = r.table;
    rtm.rtm_protocol = libc::RTPROT_BOOT;
    rtm.rtm_scope = if is_v6 || r.gateway.is_some() {
        libc::RT_SCOPE_UNIVERSE
    } else {
        libc::RT_SCOPE_LINK
    };
    rtm.rtm_type = libc::RTN_UNICAST;
    b.push_struct(&rtm);

    if r.prefix > 0 {
        b.push_attr(libc::RTA_DST, &ip_bytes(r.dst));
    }
    b.push_attr(libc::RTA_OIF, &r.oif.to_ne_bytes());
    if let Some(gw) = r.gateway {
        b.push_attr(libc::RTA_GATEWAY, &ip_bytes(gw));
    }
    if let Some(src) = r.prefsrc {
        b.push_attr(libc::RTA_PREFSRC, &ip_bytes(src));
    }

    let err = sock.send_and_ack(&b.finish())?;
    let op = if add { "RTM_NEWROUTE" } else { "RTM_DELROUTE" };
    if err == 0 {
        log_debug!(
            "tun/netlink",
            "{op} {}/{} table={} oif={} gw={:?} src={:?} ok",
            r.dst,
            r.prefix,
            r.table,
            r.oif,
            r.gateway,
            r.prefsrc
        );
        Ok(true)
    } else if add && err == libc::EEXIST {
        log_trace!("tun/netlink", "{op} {}/{} already exists (EEXIST), keeping existing", r.dst, r.prefix);
        Ok(false)
    } else if !add && (err == libc::ESRCH || err == libc::ENOENT) {
        Ok(false)
    } else {
        bail!(
            "{op} ({}/{} table={} oif={} gw={:?} src={:?}) failed: {}",
            r.dst,
            r.prefix,
            r.table,
            r.oif,
            r.gateway,
            r.prefsrc,
            describe_os_error(err)
        );
    }
}

/// RAII guard for system IPv4 + IPv6 routes and `fwmark` bypass policy rules
/// installed by TUN auto-route.
pub struct RouteGuard {
    installed: Vec<ManagedRoute>,
    installed_rules: Vec<u8>,
}

impl RouteGuard {
    pub fn install(
        tun_ifindex: u32,
        tun_ip4: Ipv4Addr,
        tun_ip6: Option<Ipv6Addr>,
        default_route4: Option<&DefaultRoute>,
        default_route6: Option<&DefaultRoute>,
        bypass_ips: &[IpAddr],
    ) -> Result<Self> {
        let mut sock = NetlinkSocket::open()?;
        let mut guard = Self {
            installed: Vec::new(),
            installed_rules: Vec::new(),
        };

        // 0. Policy routing bypass table (table 210 + fwmark 0x5243 -> physical WAN gateway)
        //    so ALL `[direct]` rules (e.g. geosite-ir / geoip-ir) and proxy dials bypass
        //    split `/1` TUN routes cleanly without triggering `EHOSTUNREACH` (os error 113).
        if let Some(def4) = default_route4 {
            let bypass_def4 = ManagedRoute {
                table: RT_TABLE_BYPASS,
                dst: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                prefix: 0,
                oif: def4.oif,
                gateway: def4.gateway,
                prefsrc: None,
            };
            match apply_route(&mut sock, true, bypass_def4) {
                Ok(true) => guard.installed.push(bypass_def4),
                Ok(false) => {}
                Err(e) => log_warn!("tun/netlink", "IPv4 bypass table route skipped: {e:#}"),
            }
            match apply_fwmark_rule(&mut sock, true, libc::AF_INET as u8) {
                Ok(true) => guard.installed_rules.push(libc::AF_INET as u8),
                Ok(false) => {}
                Err(e) => log_warn!("tun/netlink", "IPv4 fwmark policy rule skipped: {e:#}"),
            }
        }
        if let Some(def6) = default_route6 {
            let bypass_def6 = ManagedRoute {
                table: RT_TABLE_BYPASS,
                dst: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                prefix: 0,
                oif: def6.oif,
                gateway: def6.gateway,
                prefsrc: None,
            };
            match apply_route(&mut sock, true, bypass_def6) {
                Ok(true) => guard.installed.push(bypass_def6),
                Ok(false) => {}
                Err(e) => log_warn!("tun/netlink", "IPv6 bypass table route skipped: {e:#}"),
            }
            match apply_fwmark_rule(&mut sock, true, libc::AF_INET6 as u8) {
                Ok(true) => guard.installed_rules.push(libc::AF_INET6 as u8),
                Ok(false) => {}
                Err(e) => log_warn!("tun/netlink", "IPv6 fwmark policy rule skipped: {e:#}"),
            }
        }

        // 1. Bypass routes for proxy server IPv4/IPv6 addresses via original gateways.
        for &ip in bypass_ips {
            if ip.is_loopback() {
                continue;
            }
            match ip {
                IpAddr::V4(_) => {
                    if let Some(def) = default_route4 {
                        let r = ManagedRoute {
                            table: libc::RT_TABLE_MAIN,
                            dst: ip,
                            prefix: 32,
                            oif: def.oif,
                            gateway: def.gateway,
                            prefsrc: None,
                        };
                        if apply_route(&mut sock, true, r)? {
                            guard.installed.push(r);
                        }
                    }
                }
                IpAddr::V6(_) => {
                    if let Some(def) = default_route6 {
                        let r = ManagedRoute {
                            table: libc::RT_TABLE_MAIN,
                            dst: ip,
                            prefix: 128,
                            oif: def.oif,
                            gateway: def.gateway,
                            prefsrc: None,
                        };
                        if apply_route(&mut sock, true, r)? {
                            guard.installed.push(r);
                        }
                    }
                }
            }
        }

        // 2. IPv4 split default routes (0.0.0.0/1 + 128.0.0.0/1) -> TUN.
        for dst in [Ipv4Addr::new(0, 0, 0, 0), Ipv4Addr::new(128, 0, 0, 0)] {
            let r = ManagedRoute {
                table: libc::RT_TABLE_MAIN,
                dst: IpAddr::V4(dst),
                prefix: 1,
                oif: tun_ifindex,
                gateway: None,
                prefsrc: Some(IpAddr::V4(tun_ip4)),
            };
            if apply_route(&mut sock, true, r)? {
                guard.installed.push(r);
            }
        }

        // 3. IPv6 split default routes (::/1 + 8000::/1) -> TUN (when IPv6 is enabled).
        if let Some(ip6) = tun_ip6 {
            for dst in [
                Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0),
                Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0),
            ] {
                let r = ManagedRoute {
                    table: libc::RT_TABLE_MAIN,
                    dst: IpAddr::V6(dst),
                    prefix: 1,
                    oif: tun_ifindex,
                    gateway: None,
                    prefsrc: Some(IpAddr::V6(ip6)),
                };
                match apply_route(&mut sock, true, r) {
                    Ok(true) => guard.installed.push(r),
                    Ok(false) => {}
                    Err(e) => {
                        log_warn!("tun/netlink", "IPv6 route {dst}/1 skipped: {e:#}");
                    }
                }
            }
        }

        Ok(guard)
    }

    /// Re-install bypass table defaults and `/32` & `/128` proxy bypass routes
    /// after a WAN interface flaps (e.g. USB Ethernet re-enumerates with a new ifindex).
    pub fn refresh_bypass_routes(
        &mut self,
        default_route4: Option<&DefaultRoute>,
        default_route6: Option<&DefaultRoute>,
        bypass_ips: &[IpAddr],
    ) -> Result<usize> {
        let mut sock = NetlinkSocket::open()?;
        let mut added = 0usize;

        if let Some(def4) = default_route4 {
            let bypass_def4 = ManagedRoute {
                table: RT_TABLE_BYPASS,
                dst: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                prefix: 0,
                oif: def4.oif,
                gateway: def4.gateway,
                prefsrc: None,
            };
            if let Ok(true) = apply_route(&mut sock, true, bypass_def4) {
                self.installed.push(bypass_def4);
                added += 1;
            }
        }
        if let Some(def6) = default_route6 {
            let bypass_def6 = ManagedRoute {
                table: RT_TABLE_BYPASS,
                dst: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                prefix: 0,
                oif: def6.oif,
                gateway: def6.gateway,
                prefsrc: None,
            };
            if let Ok(true) = apply_route(&mut sock, true, bypass_def6) {
                self.installed.push(bypass_def6);
                added += 1;
            }
        }

        for &ip in bypass_ips {
            if ip.is_loopback() {
                continue;
            }
            let route = match ip {
                IpAddr::V4(_) => default_route4.map(|def| ManagedRoute {
                    table: libc::RT_TABLE_MAIN,
                    dst: ip,
                    prefix: 32,
                    oif: def.oif,
                    gateway: def.gateway,
                    prefsrc: None,
                }),
                IpAddr::V6(_) => default_route6.map(|def| ManagedRoute {
                    table: libc::RT_TABLE_MAIN,
                    dst: ip,
                    prefix: 128,
                    oif: def.oif,
                    gateway: def.gateway,
                    prefsrc: None,
                }),
            };
            if let Some(r) = route {
                if apply_route(&mut sock, true, r)? {
                    self.installed.push(r);
                    added += 1;
                }
            }
        }
        Ok(added)
    }

    pub fn restore(&mut self) {
        if self.installed.is_empty() && self.installed_rules.is_empty() {
            return;
        }
        if let Ok(mut sock) = NetlinkSocket::open() {
            for family in self.installed_rules.drain(..).rev() {
                let _ = apply_fwmark_rule(&mut sock, false, family);
            }
            for r in self.installed.drain(..).rev() {
                let _ = apply_route(&mut sock, false, r);
            }
        } else {
            self.installed_rules.clear();
            self.installed.clear();
        }
    }
}

impl Drop for RouteGuard {
    fn drop(&mut self) {
        self.restore();
    }
}
