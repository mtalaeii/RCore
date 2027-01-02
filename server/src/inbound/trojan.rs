//! 100% pure-Rust Trojan TCP (`0x01`) + UDP (`0x03`) server inbound with
//! transparent fallback on authentication mismatch.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;

use crate::inbound::ServerContext;
use crate::model::InboundConfig;
use crate::net_util::{
    dial_target, is_private_ip, relay_bidirectional, sniff_payload, BoxStream, PrefixedStream,
    TargetAddr,
};
use crate::syn_fp::ResolvedNatDevice;
use crate::transport::reality::fallback_splice_to_dest;
use crate::transport::stream::serve_decoy_http;

const CMD_TCP: u8 = 0x01;
const CMD_UDP: u8 = 0x03;

const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

async fn read_socks5_addr<R: AsyncRead + Unpin>(r: &mut R) -> Result<TargetAddr> {
    let mut atyp = [0u8; 1];
    r.read_exact(&mut atyp).await?;
    match atyp[0] {
        ATYP_IPV4 => {
            let mut buf = [0u8; 6];
            r.read_exact(&mut buf).await?;
            let ip = IpAddr::V4(Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]));
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            Ok(TargetAddr::Ip(SocketAddr::new(ip, port)))
        }
        ATYP_IPV6 => {
            let mut buf = [0u8; 18];
            r.read_exact(&mut buf).await?;
            let mut ip_b = [0u8; 16];
            ip_b.copy_from_slice(&buf[..16]);
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            Ok(TargetAddr::Ip(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(ip_b)),
                port,
            )))
        }
        ATYP_DOMAIN => {
            let mut dlen = [0u8; 1];
            r.read_exact(&mut dlen).await?;
            let mut dom = vec![0u8; dlen[0] as usize];
            r.read_exact(&mut dom).await?;
            let mut pb = [0u8; 2];
            r.read_exact(&mut pb).await?;
            let host = String::from_utf8(dom)?;
            let port = u16::from_be_bytes(pb);
            Ok(TargetAddr::Domain(host, port))
        }
        other => bail!("invalid Trojan SOCKS5 ATYP {other:#x}"),
    }
}

fn encode_socks5_addr(sa: SocketAddr, out: &mut Vec<u8>) {
    match sa {
        SocketAddr::V4(v4) => {
            out.push(ATYP_IPV4);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            out.push(ATYP_IPV6);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
}

pub async fn handle_trojan(
    ctx: Arc<ServerContext>,
    inb: InboundConfig,
    mut stream: BoxStream,
    peer: SocketAddr,
    nat_dev: ResolvedNatDevice,
) {
    // Read initial 58 bytes (56B hex SHA-224 + "\r\n")
    let mut head = [0u8; 58];
    let mut got = 0usize;
    while got < 58 {
        match tokio::time::timeout(Duration::from_secs(10), stream.read(&mut head[got..])).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => {
                if got > 0 {
                    fallback_trojan(Box::new(PrefixedStream::new(head[..got].to_vec(), stream)), &inb).await;
                }
                return;
            }
            Ok(Ok(n)) => got += n,
        }
    }

    let mut hash_hex = [0u8; 56];
    hash_hex.copy_from_slice(&head[..56]);
    let crlf_ok = head[56] == b'\r' && head[57] == b'\n';

    let user_match = if crlf_ok {
        ctx.resolve_user_by_trojan_hash(&hash_hex)
    } else {
        None
    };

    let Some((user, device)) = user_match else {
        let replay: BoxStream = Box::new(PrefixedStream::new(head.to_vec(), stream));
        fallback_trojan(replay, &inb).await;
        return;
    };

    let mut cmd_b = [0u8; 1];
    if stream.read_exact(&mut cmd_b).await.is_err() {
        eprintln!("[trojan] '{}' EOF reading cmd from {peer}", inb.tag);
        return;
    }
    let target = match read_socks5_addr(&mut stream).await {
        Ok(t) => t,
        Err(e) => {
            eprintln!("[trojan] '{}' bad target address from {peer}: {e}", inb.tag);
            return;
        }
    };
    let mut crlf = [0u8; 2];
    if stream.read_exact(&mut crlf).await.is_err() || &crlf != b"\r\n" {
        eprintln!("[trojan] '{}' missing CRLF after target from {peer}", inb.tag);
        return;
    }

    let user_outbound = user.outbound_tag.clone();
    let guard = match ctx.admit_user(
        user,
        device,
        &inb,
        peer,
        &nat_dev,
        target.display(),
        None,
    ) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("[trojan] '{}' rejected {peer}: {e}", inb.tag);
            return;
        }
    };

    let (routing, outbounds) = ctx
        .store
        .read(|s| (s.routing.clone(), s.outbounds.clone()));

    match cmd_b[0] {
        CMD_TCP => {
            let mut sniff_buf = Vec::new();
            let mut sniff_dom = None;
            let mut is_bt = false;
            if inb.sniffing {
                let mut tmp = vec![0u8; 2048];
                if let Ok(Ok(n)) =
                    tokio::time::timeout(Duration::from_millis(80), stream.read(&mut tmp)).await
                {
                    if n > 0 {
                        tmp.truncate(n);
                        let sr = sniff_payload(&tmp);
                        sniff_dom = sr.domain;
                        is_bt = sr.is_bittorrent;
                        sniff_buf = tmp;
                    }
                }
            }

            let mut remote = match dial_target(
                &target,
                sniff_dom.as_deref(),
                is_bt,
                &routing,
                &outbounds,
                &user_outbound,
            )
            .await
            {
                Ok(r) => r,
                Err(e) => {
                    eprintln!(
                        "[trojan] '{}' dial {} failed for {peer}: {e:#}",
                        inb.tag,
                        target.display()
                    );
                    return;
                }
            };

            if !sniff_buf.is_empty() {
                if remote.write_all(&sniff_buf).await.is_err() {
                    return;
                }
                guard.record_up(sniff_buf.len() as u64);
            }

            relay_bidirectional(stream, remote, &guard).await;
        }
        CMD_UDP => {
            let Ok(udp_v4) = UdpSocket::bind("0.0.0.0:0").await else {
                return;
            };
            let udp_v4 = Arc::new(udp_v4);
            let udp_v6 = UdpSocket::bind("[::]:0").await.ok().map(Arc::new);
            let (mut sr, mut sw) = tokio::io::split(stream);
            let mut cancel_up = guard.cancel_rx.clone();
            let mut cancel_dn = guard.cancel_rx.clone();
            let udp_v4_up = udp_v4.clone();
            let udp_v6_up = udp_v6.clone();
            let block_priv = routing.block_private_ip;

            let up = async {
                loop {
                    let pkt_target = tokio::select! {
                        biased;
                        _ = cancel_up.changed() => {
                            if *cancel_up.borrow() { break; }
                            continue;
                        }
                        res = read_socks5_addr(&mut sr) => match res {
                            Ok(t) => t,
                            Err(_) => break,
                        }
                    };
                    let mut hdr = [0u8; 4]; // len(2) + \r\n
                    if sr.read_exact(&mut hdr).await.is_err() || hdr[2] != b'\r' || hdr[3] != b'\n' {
                        break;
                    }
                    let plen = u16::from_be_bytes([hdr[0], hdr[1]]) as usize;
                    let mut payload = vec![0u8; plen];
                    if sr.read_exact(&mut payload).await.is_err() {
                        break;
                    }
                    let dst = match pkt_target {
                        TargetAddr::Ip(sa) => Some(sa),
                        TargetAddr::Domain(h, p) => tokio::net::lookup_host((h.as_str(), p))
                            .await
                            .ok()
                            .and_then(|mut it| it.next()),
                    };
                    if let Some(sa) = dst {
                        if block_priv && is_private_ip(sa.ip()) {
                            continue;
                        }
                        if sa.is_ipv6() {
                            if let Some(ref s6) = udp_v6_up {
                                let _ = s6.send_to(&payload, sa).await;
                            }
                        } else {
                            let _ = udp_v4_up.send_to(&payload, sa).await;
                        }
                        guard.throttle(plen).await;
                        guard.record_up(plen as u64);
                    }
                }
            };

            let dn = async {
                let mut buf4 = vec![0u8; 65535];
                let mut buf6 = vec![0u8; 65535];
                loop {
                    let recv_fut = async {
                        match &udp_v6 {
                            Some(s6) => {
                                tokio::select! {
                                    r4 = udp_v4.recv_from(&mut buf4) => r4.map(|(n, a)| (true, n, a)),
                                    r6 = s6.recv_from(&mut buf6) => r6.map(|(n, a)| (false, n, a)),
                                }
                            }
                            None => udp_v4.recv_from(&mut buf4).await.map(|(n, a)| (true, n, a)),
                        }
                    };
                    let (is_v4, n, from) = tokio::select! {
                        biased;
                        _ = cancel_dn.changed() => {
                            if *cancel_dn.borrow() { break; }
                            continue;
                        }
                        res = tokio::time::timeout(Duration::from_secs(60), recv_fut) => {
                            match res {
                                Ok(Ok(triple)) => triple,
                                _ => break,
                            }
                        }
                    };
                    let data = if is_v4 { &buf4[..n] } else { &buf6[..n] };
                    let mut frame = Vec::with_capacity(32 + n);
                    encode_socks5_addr(from, &mut frame);
                    frame.extend_from_slice(&(n as u16).to_be_bytes());
                    frame.extend_from_slice(b"\r\n");
                    frame.extend_from_slice(data);
                    if sw.write_all(&frame).await.is_err() {
                        break;
                    }
                    guard.throttle(n).await;
                    guard.record_down(n as u64);
                }
                let _ = sw.shutdown().await;
            };

            tokio::join!(up, dn);
        }
        other => {
            eprintln!("[trojan] '{}' unsupported cmd {other:#x} from {peer}", inb.tag);
        }
    }
}

async fn fallback_trojan(stream: BoxStream, inb: &InboundConfig) {
    if !inb.tls.fallback_dest.is_empty() {
        fallback_splice_to_dest(stream, &inb.tls.fallback_dest).await;
    } else {
        serve_decoy_http(stream).await;
    }
}
