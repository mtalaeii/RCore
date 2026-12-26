//! Core abstractions shared across inbounds, router, and outbounds.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::AsRawFd;

use anyhow::{Context, Result};
use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}
pub type BoxStream = Box<dyn AsyncStream>;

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

/// Bind a raw socket to a specific Linux network interface (`SO_BINDTODEVICE`)
/// so outbound traffic bypasses the TUN device even when default routes point to TUN.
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
    Ok(sock)
}
