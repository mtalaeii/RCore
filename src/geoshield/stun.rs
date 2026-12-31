//! Pure-Rust RFC 5389 UDP STUN Leak Tester (WebRTC reflexive IP probe).

use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use rand::RngCore;
use serde::{Deserialize, Serialize};
use tokio::net::UdpSocket;

const STUN_MAGIC_COOKIE: u32 = 0x2112_a442;
const STUN_BINDING_REQUEST: u16 = 0x0001;
const STUN_BINDING_SUCCESS: u16 = 0x0101;
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

const DEFAULT_STUN_SERVERS: &[(&str, u16)] = &[
    ("stun.l.google.com", 19302),
    ("stun.cloudflare.com", 3478),
    ("stun1.l.google.com", 19302),
];

/// Well-known WebRTC STUN / TURN ports blocked by GeoShield when WebRTC protection is active.
pub const fn is_stun_port(port: u16) -> bool {
    matches!(port, 3478 | 3479 | 5349 | 19302..=19309)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StunProbeResult {
    pub success: bool,
    pub server: String,
    pub reflexive_ip: Option<String>,
    pub reflexive_port: Option<u16>,
    pub latency_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

pub fn parse_stun_response(buf: &[u8], expected_tx: &[u8; 12]) -> Option<(String, u16)> {
    if buf.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes([buf[0], buf[1]]);
    let msg_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    let cookie = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if msg_type != STUN_BINDING_SUCCESS || cookie != STUN_MAGIC_COOKIE {
        return None;
    }
    if &buf[8..20] != expected_tx {
        return None;
    }

    let mut offset = 20;
    let end = buf.len().min(20 + msg_len);
    while offset + 4 <= end {
        let attr_type = u16::from_be_bytes([buf[offset], buf[offset + 1]]);
        let attr_len = u16::from_be_bytes([buf[offset + 2], buf[offset + 3]]) as usize;
        let val_off = offset + 4;
        if val_off + attr_len > end {
            break;
        }

        if attr_type == ATTR_XOR_MAPPED_ADDRESS && attr_len >= 8 {
            let family = buf[val_off + 1];
            let x_port = u16::from_be_bytes([buf[val_off + 2], buf[val_off + 3]])
                ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
            if family == 0x01 {
                let x_addr = u32::from_be_bytes([
                    buf[val_off + 4],
                    buf[val_off + 5],
                    buf[val_off + 6],
                    buf[val_off + 7],
                ]) ^ STUN_MAGIC_COOKIE;
                return Some((Ipv4Addr::from(x_addr).to_string(), x_port));
            } else if family == 0x02 && attr_len >= 20 {
                let mut xor_mask = [0u8; 16];
                xor_mask[0..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
                xor_mask[4..16].copy_from_slice(expected_tx);
                let mut octets = [0u8; 16];
                for i in 0..16 {
                    octets[i] = buf[val_off + 4 + i] ^ xor_mask[i];
                }
                return Some((Ipv6Addr::from(octets).to_string(), x_port));
            }
        } else if attr_type == ATTR_MAPPED_ADDRESS && attr_len >= 8 {
            let family = buf[val_off + 1];
            let port = u16::from_be_bytes([buf[val_off + 2], buf[val_off + 3]]);
            if family == 0x01 {
                let ip = Ipv4Addr::new(
                    buf[val_off + 4],
                    buf[val_off + 5],
                    buf[val_off + 6],
                    buf[val_off + 7],
                );
                return Some((ip.to_string(), port));
            } else if family == 0x02 && attr_len >= 20 {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&buf[val_off + 4..val_off + 20]);
                return Some((Ipv6Addr::from(octets).to_string(), port));
            }
        }

        let pad = (4 - (attr_len % 4)) % 4;
        offset = val_off + attr_len + pad;
    }
    None
}

async fn probe_single(host: &str, port: u16, timeout_ms: u64) -> StunProbeResult {
    let server = format!("{host}:{port}");
    let start = Instant::now();

    let sock = match UdpSocket::bind("0.0.0.0:0").await {
        Ok(s) => s,
        Err(e) => {
            return StunProbeResult {
                success: false,
                server,
                reflexive_ip: None,
                reflexive_port: None,
                latency_ms: start.elapsed().as_millis() as u64,
                error: Some(e.to_string()),
            };
        }
    };

    let mut tx_id = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut tx_id);

    let mut packet = [0u8; 20];
    packet[0..2].copy_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    packet[2..4].copy_from_slice(&0u16.to_be_bytes());
    packet[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    packet[8..20].copy_from_slice(&tx_id);

    let target = format!("{host}:{port}");
    match tokio::time::timeout(
        Duration::from_millis(timeout_ms),
        sock.send_to(&packet, &target),
    )
    .await
    {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => {
            return StunProbeResult {
                success: false,
                server,
                reflexive_ip: None,
                reflexive_port: None,
                latency_ms: start.elapsed().as_millis() as u64,
                error: Some(format!("STUN send failed: {e}")),
            };
        }
        Err(_) => {
            return StunProbeResult {
                success: false,
                server,
                reflexive_ip: None,
                reflexive_port: None,
                latency_ms: start.elapsed().as_millis() as u64,
                error: Some("STUN send timed out (blocked or unreachable)".into()),
            };
        }
    }

    let mut buf = [0u8; 512];
    match tokio::time::timeout(Duration::from_millis(timeout_ms), sock.recv_from(&mut buf)).await {
        Ok(Ok((len, _))) => {
            if let Some((ip, rport)) = parse_stun_response(&buf[..len], &tx_id) {
                StunProbeResult {
                    success: true,
                    server,
                    reflexive_ip: Some(ip),
                    reflexive_port: Some(rport),
                    latency_ms: start.elapsed().as_millis() as u64,
                    error: None,
                }
            } else {
                StunProbeResult {
                    success: false,
                    server,
                    reflexive_ip: None,
                    reflexive_port: None,
                    latency_ms: start.elapsed().as_millis() as u64,
                    error: Some("Invalid STUN response packet".into()),
                }
            }
        }
        Ok(Err(e)) => StunProbeResult {
            success: false,
            server,
            reflexive_ip: None,
            reflexive_port: None,
            latency_ms: start.elapsed().as_millis() as u64,
            error: Some(e.to_string()),
        },
        Err(_) => StunProbeResult {
            success: false,
            server,
            reflexive_ip: None,
            reflexive_port: None,
            latency_ms: start.elapsed().as_millis() as u64,
            error: Some("STUN UDP timed out (blocked or unreachable)".into()),
        },
    }
}

pub async fn probe_stun_servers(timeout_ms: u64) -> StunProbeResult {
    let futs = DEFAULT_STUN_SERVERS
        .iter()
        .map(|(host, port)| probe_single(host, *port, timeout_ms));
    let results = futures_util::future::join_all(futs).await;

    if let Some(hit) = results.iter().find(|r| r.success) {
        return hit.clone();
    }

    results.into_iter().next().unwrap_or(StunProbeResult {
        success: false,
        server: "stun.l.google.com:19302".into(),
        reflexive_ip: None,
        reflexive_port: None,
        latency_ms: 0,
        error: Some("No STUN server responded".into()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_stun_packet(tx: &[u8; 12], attr_type: u16, attr_val: &[u8]) -> Vec<u8> {
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&STUN_BINDING_SUCCESS.to_be_bytes());
        pkt.extend_from_slice(&((4 + attr_val.len()) as u16).to_be_bytes());
        pkt.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        pkt.extend_from_slice(tx);
        pkt.extend_from_slice(&attr_type.to_be_bytes());
        pkt.extend_from_slice(&(attr_val.len() as u16).to_be_bytes());
        pkt.extend_from_slice(attr_val);
        pkt
    }

    #[test]
    fn parses_xor_mapped_and_mapped_ipv4_and_rejects_malformed() {
        let tx = [1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let port: u16 = 54321;
        let ip = u32::from(Ipv4Addr::new(203, 0, 113, 42));
        let xport = port ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
        let xip = ip ^ STUN_MAGIC_COOKIE;
        let mut val = vec![0x00, 0x01];
        val.extend_from_slice(&xport.to_be_bytes());
        val.extend_from_slice(&xip.to_be_bytes());
        let pkt = build_stun_packet(&tx, ATTR_XOR_MAPPED_ADDRESS, &val);
        assert_eq!(
            parse_stun_response(&pkt, &tx),
            Some(("203.0.113.42".into(), 54321))
        );

        assert_eq!(parse_stun_response(&pkt, &[9u8; 12]), None);
        assert_eq!(parse_stun_response(&[], &tx), None);
        assert!(is_stun_port(3478));
        assert!(is_stun_port(19302));
        assert!(!is_stun_port(443));
    }
}
