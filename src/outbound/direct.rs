//! Direct outbound: connects straight to the target (optionally bound to a
//! physical interface to avoid TUN routing loops).

use std::net::SocketAddr;

use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use tokio::net::UdpSocket;

use crate::common::{bind_udp, dial_tcp, BoxPacketConn, BoxStream, PacketConn, TargetAddr};
use crate::outbound::Outbound;

pub struct DirectOutbound {
    tag: String,
    bind_iface: Option<String>,
}

impl DirectOutbound {
    pub fn new(tag: String, bind_iface: Option<String>) -> Self {
        Self { tag, bind_iface }
    }

    async fn resolve(target: &TargetAddr) -> Result<SocketAddr> {
        match target {
            TargetAddr::Ip(sa) => Ok(*sa),
            TargetAddr::Domain(host, port) => tokio::net::lookup_host((host.as_str(), *port))
                .await
                .with_context(|| format!("direct DNS lookup {host}:{port}"))?
                .next()
                .ok_or_else(|| anyhow!("no DNS records for {host}")),
        }
    }
}

struct DirectUdp {
    sock: UdpSocket,
}

#[async_trait]
impl PacketConn for DirectUdp {
    async fn send(&self, data: &[u8]) -> Result<()> {
        self.sock.send(data).await?;
        Ok(())
    }

    async fn recv(&self) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; 65535];
        let n = self.sock.recv(&mut buf).await?;
        buf.truncate(n);
        Ok(buf)
    }
}

#[async_trait]
impl Outbound for DirectOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn connect_tcp(&self, target: &TargetAddr) -> Result<BoxStream> {
        let sa = Self::resolve(target).await?;
        let s = dial_tcp(sa, self.bind_iface.as_deref()).await?;
        Ok(Box::new(s))
    }

    async fn connect_udp(&self, target: &TargetAddr) -> Result<BoxPacketConn> {
        let sa = Self::resolve(target).await?;
        let sock = bind_udp(sa.is_ipv6(), self.bind_iface.as_deref()).await?;
        sock.connect(sa)
            .await
            .with_context(|| format!("direct udp connect {sa}"))?;
        Ok(Box::new(DirectUdp { sock }))
    }
}
