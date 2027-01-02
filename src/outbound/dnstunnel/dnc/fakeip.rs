//! Pure-Rust local Fake-IP DNS server (`--fake-dns <ip:port>`) matching `xChunkBase/dnc` (`dnc_proxy.c`):
//! Hands out RFC 2544 benchmark IPv4 addresses (`198.18.0.1+`) for queried hostnames and
//! transparently translates Fake-IP destinations back to real domain names before opening DNC streams.

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, RwLock};

use anyhow::{Context, Result};
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::{log_info, log_warn};

const FAKEIP_BASE: u32 = 0xC612_0001; // 198.18.0.1
const FAKEIP_POOL_CAP: usize = 4096;

#[derive(Default)]
struct PoolInner {
    slots: Vec<String>,
    by_name: HashMap<String, usize>,
    next_idx: usize,
}

pub struct FakeIpPool {
    inner: RwLock<PoolInner>,
}

impl FakeIpPool {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: RwLock::new(PoolInner {
                slots: vec![String::new(); FAKEIP_POOL_CAP],
                by_name: HashMap::new(),
                next_idx: 0,
            }),
        })
    }

    pub fn assign(&self, hostname: &str) -> Option<Ipv4Addr> {
        let clean = hostname.trim().trim_end_matches('.').to_ascii_lowercase();
        if clean.is_empty() || clean.len() > 253 {
            return None;
        }
        let mut g = self.inner.write().ok()?;
        if let Some(&slot) = g.by_name.get(&clean) {
            return Some(Ipv4Addr::from(FAKEIP_BASE + slot as u32));
        }
        let slot = g.next_idx % FAKEIP_POOL_CAP;
        g.next_idx = g.next_idx.wrapping_add(1);
        let old = std::mem::replace(&mut g.slots[slot], clean.clone());
        if !old.is_empty() {
            g.by_name.remove(&old);
        }
        g.by_name.insert(clean, slot);
        Some(Ipv4Addr::from(FAKEIP_BASE + slot as u32))
    }

    pub fn lookup(&self, ip: Ipv4Addr) -> Option<String> {
        let raw = u32::from(ip);
        if raw < FAKEIP_BASE || raw >= FAKEIP_BASE + FAKEIP_POOL_CAP as u32 {
            return None;
        }
        let slot = (raw - FAKEIP_BASE) as usize;
        let g = self.inner.read().ok()?;
        let name = g.slots.get(slot)?;
        if name.is_empty() {
            None
        } else {
            Some(name.clone())
        }
    }

    /// Handle a single RFC 1035 DNS UDP query and return the wire response.
    pub fn handle_dns_query(&self, req: &[u8]) -> Option<Vec<u8>> {
        if req.len() < 12 {
            return None;
        }
        let qdcount = u16::from_be_bytes([req[4], req[5]]);
        if qdcount < 1 {
            return None;
        }

        // Parse QNAME labels starting at offset 12
        let mut pos = 12usize;
        let mut labels: Vec<String> = Vec::new();
        loop {
            if pos >= req.len() {
                return None;
            }
            let len = req[pos] as usize;
            pos += 1;
            if len == 0 {
                break;
            }
            if (len & 0xC0) != 0 || pos + len > req.len() {
                return None;
            }
            labels.push(String::from_utf8_lossy(&req[pos..pos + len]).into_owned());
            pos += len;
        }
        if pos + 4 > req.len() {
            return None;
        }
        let qtype = u16::from_be_bytes([req[pos], req[pos + 1]]);
        let hdr_q_end = pos + 4;
        let qname = labels.join(".");

        let mut rsp = Vec::with_capacity(hdr_q_end + 16);
        rsp.extend_from_slice(&req[..hdr_q_end]);
        // Standard response, RD=1, RA=1, NOERROR
        rsp[2] = 0x81;
        rsp[3] = 0x80;
        rsp[4..6].copy_from_slice(&1u16.to_be_bytes());
        rsp[8..10].copy_from_slice(&0u16.to_be_bytes());
        rsp[10..12].copy_from_slice(&0u16.to_be_bytes());

        if qtype == 1 {
            if let Some(fake_ip) = self.assign(&qname) {
                rsp[6..8].copy_from_slice(&1u16.to_be_bytes());
                rsp.extend_from_slice(&[0xC0, 0x0C]); // pointer to QNAME at offset 12
                rsp.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
                rsp.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
                rsp.extend_from_slice(&10u32.to_be_bytes()); // TTL 10s
                rsp.extend_from_slice(&4u16.to_be_bytes()); // RDLEN 4
                rsp.extend_from_slice(&fake_ip.octets());
                return Some(rsp);
            }
        }
        // NODATA for AAAA / other RR types so clients connect via the Fake-IPv4 A record
        rsp[6..8].copy_from_slice(&0u16.to_be_bytes());
        Some(rsp)
    }
}

pub async fn spawn_fake_dns_server(
    listen: SocketAddr,
    pool: Arc<FakeIpPool>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<JoinHandle<()>> {
    let sock = UdpSocket::bind(listen)
        .await
        .with_context(|| format!("binding DNC Fake-IP DNS listener on {listen}"))?;
    log_info!("dnc/fakedns", "Fake-IP DNS listening on {listen} (198.18.0.0/15)");
    Ok(tokio::spawn(async move {
        let mut buf = vec![0u8; 1024];
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                res = sock.recv_from(&mut buf) => {
                    match res {
                        Ok((n, peer)) => {
                            if let Some(rsp) = pool.handle_dns_query(&buf[..n]) {
                                let _ = sock.send_to(&rsp, peer).await;
                            }
                        }
                        Err(e) => {
                            log_warn!("dnc/fakedns", "recv error: {e}");
                        }
                    }
                }
            }
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fakeip_assign_lookup_and_dns_a_response() {
        let pool = FakeIpPool::new();
        let ip1 = pool.assign("example.com").unwrap();
        assert_eq!(ip1, Ipv4Addr::new(198, 18, 0, 1));
        assert_eq!(pool.assign("EXAMPLE.COM.").unwrap(), ip1);
        assert_eq!(pool.lookup(ip1).as_deref(), Some("example.com"));

        // Build minimal DNS A query for test.example.org
        let mut q = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for lbl in ["test", "example", "org"] {
            q.push(lbl.len() as u8);
            q.extend_from_slice(lbl.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);

        let rsp = pool.handle_dns_query(&q).unwrap();
        assert_eq!(u16::from_be_bytes([rsp[6], rsp[7]]), 1);
        let assigned = Ipv4Addr::new(
            rsp[rsp.len() - 4],
            rsp[rsp.len() - 3],
            rsp[rsp.len() - 2],
            rsp[rsp.len() - 1],
        );
        assert_eq!(pool.lookup(assigned).as_deref(), Some("test.example.org"));
    }
}
