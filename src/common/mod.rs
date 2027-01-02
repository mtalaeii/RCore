//! Core abstractions shared across inbounds, router, and outbounds.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::os::fd::AsRawFd;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tokio::task::JoinHandle;

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}
pub type BoxStream = Box<dyn AsyncStream>;

/// Wraps a `DuplexStream` and immediately aborts its background pump tasks
/// when dropped, preventing leaked Tokio tasks, sockets, and buffers.
pub struct ManagedStream {
    inner: DuplexStream,
    tasks: Vec<JoinHandle<()>>,
}

impl ManagedStream {
    pub fn new(inner: DuplexStream, tasks: Vec<JoinHandle<()>>) -> Self {
        Self { inner, tasks }
    }
}

impl Drop for ManagedStream {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

impl AsyncRead for ManagedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for ManagedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// A connected UDP datagram session bound to a single remote target.
#[async_trait]
pub trait PacketConn: Send + Sync {
    async fn send(&self, data: &[u8]) -> Result<()>;
    async fn recv(&self) -> Result<Vec<u8>>;
}
pub type BoxPacketConn = Box<dyn PacketConn>;

/// Destination address: either an IP+port or a domain name+port.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TargetAddr {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl TargetAddr {
    pub fn from_host_port(host: &str, port: u16) -> Self {
        let clean = host.trim_matches(|c| c == '[' || c == ']');
        match clean.parse::<IpAddr>() {
            Ok(ip) => Self::Ip(SocketAddr::new(ip, port)),
            Err(_) => Self::Domain(clean.to_string(), port),
        }
    }

    pub fn host(&self) -> String {
        match self {
            Self::Ip(sa) => sa.ip().to_string(),
            Self::Domain(d, _) => d.clone(),
        }
    }

    pub fn port(&self) -> u16 {
        match self {
            Self::Ip(sa) => sa.port(),
            Self::Domain(_, p) => *p,
        }
    }

    pub fn ip(&self) -> Option<IpAddr> {
        match self {
            Self::Ip(sa) => Some(sa.ip()),
            Self::Domain(_, _) => None,
        }
    }
}

impl fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(sa) => write!(f, "{sa}"),
            Self::Domain(d, p) => write!(f, "{d}:{p}"),
        }
    }
}

/// Linux `SO_MARK` value attached to outbound sockets when TUN is active so
/// `rtnetlink` policy routing (`fwmark -> bypass table`) routes all `[direct]`
/// and proxy-server connections directly through the physical WAN gateway
/// instead of hitting split `/1` TUN routes in `RT_TABLE_MAIN`.
#[cfg(target_os = "linux")]
pub const BYPASS_FWMARK: u32 = 0x5243;

/// Bind a raw socket to a specific Linux network interface (`SO_BINDTODEVICE`)
/// and attach `SO_MARK` (`BYPASS_FWMARK`) so outbound traffic bypasses the TUN
/// device and resolves via the physical WAN routing table even when split `/1`
/// TUN routes are active in `RT_TABLE_MAIN`.
#[cfg(target_os = "linux")]
pub fn bind_to_device<F: AsRawFd>(sock: &F, iface: &str) -> Result<()> {
    let c_iface = std::ffi::CString::new(iface)?;
    let bytes = c_iface.as_bytes_with_nul();
    let ret = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            bytes.as_ptr() as *const libc::c_void,
            bytes.len() as libc::socklen_t,
        )
    };
    if ret != 0 {
        return Err(std::io::Error::last_os_error())
            .with_context(|| format!("SO_BINDTODEVICE({iface})"));
    }

    let mark: u32 = BYPASS_FWMARK;
    let mret = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_MARK,
            &mark as *const u32 as *const libc::c_void,
            std::mem::size_of::<u32>() as libc::socklen_t,
        )
    };
    if mret != 0 {
        crate::log_debug!(
            "net",
            "SO_MARK({mark:#x}) failed on {iface}: {}",
            std::io::Error::last_os_error()
        );
    }
    Ok(())
}

/// Bind a raw socket to a specific macOS physical interface (`en0`, etc.) using
/// `IP_BOUND_IF` / `IPV6_BOUND_IF` so outbound traffic bypasses `utun` routes and cannot loop.
#[cfg(target_os = "macos")]
pub fn bind_to_device_macos<F: AsRawFd>(sock: &F, iface: &str, v6: bool) -> Result<()> {
    // Darwin <netinet/in.h> IP_BOUND_IF = 25, <netinet6/in6.h> IPV6_BOUND_IF = 125
    const IP_BOUND_IF: libc::c_int = 25;
    const IPV6_BOUND_IF: libc::c_int = 125;

    let c_iface = std::ffi::CString::new(iface)?;
    let ifindex: u32 = unsafe { libc::if_nametoindex(c_iface.as_ptr()) };
    if ifindex == 0 {
        anyhow::bail!("macOS interface '{iface}' not found (if_nametoindex returned 0)");
    }
    let (level, optname) = if v6 {
        (libc::IPPROTO_IPV6, IPV6_BOUND_IF)
    } else {
        (libc::IPPROTO_IP, IP_BOUND_IF)
    };
    let ret = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            level,
            optname,
            &ifindex as *const u32 as *const libc::c_void,
            std::mem::size_of::<u32>() as libc::socklen_t,
        )
    };
    if ret != 0 {
        return Err(std::io::Error::last_os_error()).with_context(|| {
            format!(
                "{}({iface}, ifindex={ifindex})",
                if v6 { "IPV6_BOUND_IF" } else { "IP_BOUND_IF" }
            )
        });
    }
    Ok(())
}

/// Bind a raw socket to a specific Windows physical interface index using
/// `IP_UNICAST_IF` (IPv4, big-endian) or `IPV6_UNICAST_IF` (IPv6, host-endian)
/// so outbound traffic bypasses the Wintun adapter even when default routes point to TUN.
#[cfg(windows)]
pub fn bind_to_interface_index<S: std::os::windows::io::AsRawSocket>(
    sock: &S,
    iface: &str,
    v6: bool,
) -> Result<()> {
    use windows_sys::Win32::Networking::WinSock::{
        setsockopt, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, IP_UNICAST_IF, SOCKET,
    };

    let ifindex: u32 = iface
        .parse()
        .with_context(|| format!("invalid Windows interface index '{iface}'"))?;
    let (level, optname, val): (i32, i32, u32) = if v6 {
        (IPPROTO_IPV6, IPV6_UNICAST_IF, ifindex)
    } else {
        (IPPROTO_IP, IP_UNICAST_IF, ifindex.to_be())
    };
    let ret = unsafe {
        setsockopt(
            sock.as_raw_socket() as SOCKET,
            level,
            optname,
            &val as *const u32 as *const u8,
            std::mem::size_of::<u32>() as i32,
        )
    };
    if ret != 0 {
        return Err(std::io::Error::last_os_error()).with_context(|| {
            format!(
                "{}(ifindex={ifindex})",
                if v6 { "IPV6_UNICAST_IF" } else { "IP_UNICAST_IF" }
            )
        });
    }
    Ok(())
}

/// Connect a TCP socket, optionally binding to an interface first to avoid TUN loops.
/// If `bind_iface` is set, binding MUST succeed — otherwise an unbound socket could
/// route back into `rcore0` and trigger a routing loop when the WAN interface flaps.
pub async fn dial_tcp(addr: SocketAddr, bind_iface: Option<&str>) -> Result<TcpStream> {
    let sock = match addr {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    #[cfg(target_os = "linux")]
    if let Some(iface) = bind_iface {
        bind_to_device(&sock, iface).with_context(|| {
            format!(
                "refusing to dial {addr} unbound while TUN is active (WAN interface '{iface}' unavailable)"
            )
        })?;
    }
    #[cfg(target_os = "macos")]
    if let Some(iface) = bind_iface {
        bind_to_device_macos(&sock, iface, addr.is_ipv6()).with_context(|| {
            format!(
                "refusing to dial {addr} unbound while TUN is active (WAN interface '{iface}' unavailable)"
            )
        })?;
    }
    #[cfg(windows)]
    if let Some(iface) = bind_iface {
        bind_to_interface_index(&sock, iface, addr.is_ipv6()).with_context(|| {
            format!(
                "refusing to dial {addr} unbound while TUN is active (WAN interface '{iface}' unavailable)"
            )
        })?;
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    let _ = bind_iface;
    let stream = sock
        .connect(addr)
        .await
        .with_context(|| format!("tcp connect {addr}"))?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

/// Bind a UDP socket, optionally pinning it to an interface to avoid TUN loops.
pub async fn bind_udp(v6: bool, bind_iface: Option<&str>) -> Result<UdpSocket> {
    let bind_addr: SocketAddr = if v6 {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let sock = UdpSocket::bind(bind_addr).await?;
    #[cfg(target_os = "linux")]
    if let Some(iface) = bind_iface {
        bind_to_device(&sock, iface).with_context(|| {
            format!("refusing to bind UDP unbound while TUN is active (WAN interface '{iface}' unavailable)")
        })?;
    }
    #[cfg(target_os = "macos")]
    if let Some(iface) = bind_iface {
        bind_to_device_macos(&sock, iface, v6).with_context(|| {
            format!("refusing to bind UDP unbound while TUN is active (WAN interface '{iface}' unavailable)")
        })?;
    }
    #[cfg(windows)]
    if let Some(iface) = bind_iface {
        bind_to_interface_index(&sock, iface, v6).with_context(|| {
            format!("refusing to bind UDP unbound while TUN is active (WAN interface '{iface}' unavailable)")
        })?;
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    let _ = bind_iface;
    Ok(sock)
}

// ============================================================================
// Pure-Rust In-Memory Network UTC Clock Calibration (Linux & Windows, No Root)
// ============================================================================

static CLOCK_OFFSET_SECS: AtomicI64 = AtomicI64::new(0);
static CLOCK_CALIBRATED: AtomicBool = AtomicBool::new(false);

/// Return current Unix timestamp in seconds adjusted by the auto-calibrated
/// network UTC offset. Ensures VMess AEAD, XTLS REALITY, and Shadowsocks 2022
/// succeed on both Linux and Windows even when the OS clock is wrong or NTP is masked.
pub fn calibrated_unix_secs() -> u64 {
    let raw = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let off = CLOCK_OFFSET_SECS.load(Ordering::Relaxed);
    raw.saturating_add(off).max(0) as u64
}

/// Parse an SNTP (RFC 4330) 48-byte reply and extract Unix seconds (UTC).
fn parse_sntp_unix_secs(pkt: &[u8]) -> Option<u64> {
    if pkt.len() < 48 {
        return None;
    }
    // Transmit Timestamp (bytes 40..44): seconds since 1900-01-01 00:00:00 UTC.
    const NTP_UNIX_EPOCH_DELTA: u64 = 2_208_988_800;
    let ntp_secs = u32::from_be_bytes([pkt[40], pkt[41], pkt[42], pkt[43]]) as u64;
    ntp_secs.checked_sub(NTP_UNIX_EPOCH_DELTA)
}

/// Parse an HTTP `Date:` header (RFC 7231 IMF-fixdate, e.g. `Date: Thu, 02 Jan 2026 12:34:56 GMT`)
/// into Unix epoch seconds (UTC) with zero external date crates.
fn parse_http_date_unix_secs(resp: &str) -> Option<u64> {
    let date_val = resp.lines().find_map(|line| {
        let (k, v) = line.split_once(':')?;
        if k.trim().eq_ignore_ascii_case("date") {
            Some(v.trim())
        } else {
            None
        }
    })?;
    // Format: "Thu, 02 Jan 2026 12:34:56 GMT"
    let after_comma = date_val.split_once(',').map(|(_, r)| r.trim()).unwrap_or(date_val);
    let mut parts = after_comma.split_whitespace();
    let day: i64 = parts.next()?.parse().ok()?;
    let mon: i64 = match parts.next()? {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year: i64 = parts.next()?.parse().ok()?;
    let time_s = parts.next()?;
    let mut tparts = time_s.split(':');
    let hour: i64 = tparts.next()?.parse().ok()?;
    let min: i64 = tparts.next()?.parse().ok()?;
    let sec: i64 = tparts.next()?.parse().ok()?;
    if !(1970..=2100).contains(&year)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=60).contains(&sec)
    {
        return None;
    }
    // Howard Hinnant's civil-from-days inverse algorithm (exact proleptic Gregorian UTC).
    let y = year - if mon <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = mon + if mon > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let total = days * 86_400 + hour * 3600 + min * 60 + sec;
    u64::try_from(total).ok()
}

async fn query_sntp_once(host: &str, bind_iface: Option<&str>) -> Option<u64> {
    let sa = tokio::time::timeout(
        Duration::from_millis(900),
        tokio::net::lookup_host((host, 123)),
    )
    .await
    .ok()?
    .ok()?
    .next()?;
    let sock = bind_udp(sa.is_ipv6(), bind_iface).await.ok()?;
    let mut req = [0u8; 48];
    req[0] = 0x1b; // LI=0, VN=3, Mode=3 (client)
    tokio::time::timeout(Duration::from_millis(900), sock.send_to(&req, sa))
        .await
        .ok()?
        .ok()?;
    let mut resp = [0u8; 64];
    let (n, _) = tokio::time::timeout(Duration::from_millis(900), sock.recv_from(&mut resp))
        .await
        .ok()?
        .ok()?;
    parse_sntp_unix_secs(&resp[..n])
}

async fn query_http_date_once(host: &str, port: u16, bind_iface: Option<&str>) -> Option<u64> {
    let sa = if let Ok(ip) = host.parse::<IpAddr>() {
        SocketAddr::new(ip, port)
    } else {
        tokio::time::timeout(
            Duration::from_millis(900),
            tokio::net::lookup_host((host, port)),
        )
        .await
        .ok()?
        .ok()?
        .next()?
    };
    let mut tcp = tokio::time::timeout(Duration::from_millis(900), dial_tcp(sa, bind_iface))
        .await
        .ok()?
        .ok()?;
    let req = format!("HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    tokio::time::timeout(Duration::from_millis(900), tcp.write_all(req.as_bytes()))
        .await
        .ok()?
        .ok()?;
    let mut buf = [0u8; 1024];
    let n = tokio::time::timeout(Duration::from_millis(900), tcp.read(&mut buf))
        .await
        .ok()?
        .ok()?;
    if n == 0 {
        return None;
    }
    let text = std::str::from_utf8(&buf[..n]).ok()?;
    parse_http_date_unix_secs(text)
}

/// Auto-calibrate the in-memory UTC clock offset once per process (bounded to ~1.5s,
/// works on Linux & Windows with zero root/admin privileges, SNTP UDP/123 + HTTP `Date:` fallback).
pub async fn calibrate_clock_offset(bind_iface: Option<&str>) {
    if CLOCK_CALIBRATED.swap(true, Ordering::AcqRel) {
        return;
    }

    // Try fast SNTP first (Cloudflare, Google, Windows, NTP pool), then plain HTTP Date fallback.
    let net_utc = tokio::time::timeout(Duration::from_millis(1800), async {
        for host in [
            "time.cloudflare.com",
            "time.google.com",
            "time.windows.com",
            "pool.ntp.org",
        ] {
            if let Some(ts) = query_sntp_once(host, bind_iface).await {
                return Some(ts);
            }
        }
        for (host, port) in [
            ("1.1.1.1", 80u16),
            ("captive.apple.com", 80u16),
            ("connectivitycheck.gstatic.com", 80u16),
            ("www.msftconnecttest.com", 80u16),
        ] {
            if let Some(ts) = query_http_date_once(host, port, bind_iface).await {
                return Some(ts);
            }
        }
        None
    })
    .await
    .ok()
    .flatten();

    if let Some(net_ts) = net_utc {
        let local_ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let offset = (net_ts as i64).saturating_sub(local_ts);
        if offset.abs() > 15 {
            CLOCK_OFFSET_SECS.store(offset, Ordering::Relaxed);
            crate::log_warn!(
                "clock",
                "OS clock skew detected ({offset:+}s vs UTC); auto-calibrated in-memory UTC offset for VMess/REALITY/SS-2022"
            );
        }
    }
}

#[cfg(test)]
mod clock_tests {
    use super::*;

    #[test]
    fn parses_rfc7231_http_date_and_sntp_timestamp() {
        let hdr = "HTTP/1.1 200 OK\r\nDate: Thu, 01 Jan 1970 00:00:00 GMT\r\n\r\n";
        assert_eq!(parse_http_date_unix_secs(hdr), Some(0));

        let hdr2 = "HTTP/1.1 301 Moved\r\nDate: Thu, 01 Jan 2026 00:00:00 GMT\r\nServer: cf\r\n\r\n";
        assert_eq!(parse_http_date_unix_secs(hdr2), Some(1_767_225_600));

        let mut sntp = [0u8; 48];
        let ntp_val: u32 = (1_767_225_600u64 + 2_208_988_800u64) as u32;
        sntp[40..44].copy_from_slice(&ntp_val.to_be_bytes());
        assert_eq!(parse_sntp_unix_secs(&sntp), Some(1_767_225_600));
    }
}
