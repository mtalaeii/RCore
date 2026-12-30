//! Core abstractions shared across inbounds, router, and outbounds.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::pin::Pin;
use std::task::{Context as TaskContext, Poll};

use anyhow::{Context, Result};
use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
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
    #[cfg(windows)]
    if let Some(iface) = bind_iface {
        bind_to_interface_index(&sock, iface, addr.is_ipv6()).with_context(|| {
            format!(
                "refusing to dial {addr} unbound while TUN is active (WAN interface '{iface}' unavailable)"
            )
        })?;
    }
    #[cfg(not(any(target_os = "linux", windows)))]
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
    #[cfg(windows)]
    if let Some(iface) = bind_iface {
        bind_to_interface_index(&sock, iface, v6).with_context(|| {
            format!("refusing to bind UDP unbound while TUN is active (WAN interface '{iface}' unavailable)")
        })?;
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    let _ = bind_iface;
    Ok(sock)
}
