//! Pure-Rust SOCKS5 inbound (RFC 1928 + RFC 1929 user/pass auth):
//! supports TCP `CONNECT` (0x01) and `UDP ASSOCIATE` (0x03).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{watch, Mutex};

use crate::common::{BoxPacketConn, TargetAddr};
use crate::config::AuthConfig;
use crate::log::format_error_chain;
use crate::router::Router;
use crate::{log_debug, log_error, log_info};

const SOCKS5_VER: u8 = 0x05;
const METHOD_NONE: u8 = 0x00;
const METHOD_USERPASS: u8 = 0x02;
const METHOD_NO_ACCEPTABLE: u8 = 0xFF;

const CMD_CONNECT: u8 = 0x01;
const CMD_UDP_ASSOCIATE: u8 = 0x03;

const ATYP_V4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_V6: u8 = 0x04;

pub async fn serve(
    listen: SocketAddr,
    router: Arc<Router>,
    auth: Option<AuthConfig>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let listener = TcpListener::bind(listen).await?;
    log_info!("socks5", "listening on {listen}");
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            res = listener.accept() => {
                let (stream, peer) = res?;
                let _ = stream.set_nodelay(true);
                let r = router.clone();
                let a = auth.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_client(stream, peer, r, a).await {
                        log_error!("socks5", "{peer}: {}", format_error_chain(&e));
                    }
                });
            }
        }
    }
    Ok(())
}

async fn read_target(s: &mut TcpStream) -> Result<TargetAddr> {
    let mut atyp = [0u8; 1];
    s.read_exact(&mut atyp).await?;
    let host_ip = match atyp[0] {
        ATYP_V4 => {
            let mut ip = [0u8; 4];
            s.read_exact(&mut ip).await?;
            let mut port = [0u8; 2];
            s.read_exact(&mut port).await?;
            TargetAddr::Ip(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::from(ip)),
                u16::from_be_bytes(port),
            ))
        }
        ATYP_V6 => {
            let mut ip = [0u8; 16];
            s.read_exact(&mut ip).await?;
            let mut port = [0u8; 2];
            s.read_exact(&mut port).await?;
            TargetAddr::Ip(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(ip)),
                u16::from_be_bytes(port),
            ))
        }
        ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            s.read_exact(&mut len).await?;
            let mut dom = vec![0u8; len[0] as usize];
            s.read_exact(&mut dom).await?;
            let mut port = [0u8; 2];
            s.read_exact(&mut port).await?;
            let host = String::from_utf8(dom)?;
            TargetAddr::from_host_port(&host, u16::from_be_bytes(port))
        }
        other => bail!("unsupported SOCKS5 ATYP {other:#x}"),
    };
    Ok(host_ip)
}

async fn write_reply(s: &mut TcpStream, rep: u8, bind: SocketAddr) -> Result<()> {
    let mut buf = Vec::with_capacity(22);
    buf.extend_from_slice(&[SOCKS5_VER, rep, 0x00]);
    match bind {
        SocketAddr::V4(v4) => {
            buf.push(ATYP_V4);
            buf.extend_from_slice(&v4.ip().octets());
            buf.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            buf.push(ATYP_V6);
            buf.extend_from_slice(&v6.ip().octets());
            buf.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
    s.write_all(&buf).await?;
    Ok(())
}

pub async fn handle_client(
    mut stream: TcpStream,
    _peer: SocketAddr,
    router: Arc<Router>,
    auth: Option<AuthConfig>,
) -> Result<()> {
    // 1. Greeting
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await?;
    if head[0] != SOCKS5_VER {
        bail!("not SOCKS5 (version {})", head[0]);
    }
    let mut methods = vec![0u8; head[1] as usize];
    stream.read_exact(&mut methods).await?;

    if let Some(cfg) = &auth {
        if !methods.contains(&METHOD_USERPASS) {
            stream.write_all(&[SOCKS5_VER, METHOD_NO_ACCEPTABLE]).await?;
            bail!("client does not support username/password auth");
        }
        stream.write_all(&[SOCKS5_VER, METHOD_USERPASS]).await?;
        let mut v = [0u8; 2];
        stream.read_exact(&mut v).await?;
        let mut user = vec![0u8; v[1] as usize];
        stream.read_exact(&mut user).await?;
        let mut plen = [0u8; 1];
        stream.read_exact(&mut plen).await?;
        let mut pass = vec![0u8; plen[0] as usize];
        stream.read_exact(&mut pass).await?;
        if user == cfg.username.as_bytes() && pass == cfg.password.as_bytes() {
            stream.write_all(&[0x01, 0x00]).await?;
        } else {
            stream.write_all(&[0x01, 0x01]).await?;
            bail!("SOCKS5 auth failed");
        }
    } else if methods.contains(&METHOD_NONE) {
        stream.write_all(&[SOCKS5_VER, METHOD_NONE]).await?;
    } else {
        stream.write_all(&[SOCKS5_VER, METHOD_NO_ACCEPTABLE]).await?;
        bail!("no acceptable SOCKS5 auth method");
    }

    // 2. Request
    let mut req = [0u8; 3];
    stream.read_exact(&mut req).await?;
    if req[0] != SOCKS5_VER {
        bail!("invalid request version");
    }
    let target = read_target(&mut stream).await?;
    let zero = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);

    match req[1] {
        CMD_CONNECT => {
            let (tag, ob) = router.select(&target);
            log_debug!("socks5", "CONNECT {target} -> [{tag}]");
            let mut upstream = match ob.connect_tcp(&target).await {
                Ok(s) => s,
                Err(e) => {
                    let _ = write_reply(&mut stream, 0x05, zero).await;
                    return Err(e.context(format!("SOCKS5 CONNECT {target} via [{tag}]")));
                }
            };
            write_reply(&mut stream, 0x00, zero).await?;
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
            Ok(())
        }
        CMD_UDP_ASSOCIATE => handle_udp_associate(stream, router).await,
        cmd => {
            let _ = write_reply(&mut stream, 0x07, zero).await;
            bail!("unsupported SOCKS5 command {cmd:#x}");
        }
    }
}

fn parse_udp_packet(buf: &[u8]) -> Result<(TargetAddr, &[u8])> {
    if buf.len() < 4 || buf[2] != 0 {
        bail!("invalid or fragmented SOCKS5 UDP packet");
    }
    match buf[3] {
        ATYP_V4 => {
            if buf.len() < 10 {
                bail!("truncated IPv4 UDP header");
            }
            let ip = Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]);
            let port = u16::from_be_bytes([buf[8], buf[9]]);
            Ok((TargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), port)), &buf[10..]))
        }
        ATYP_V6 => {
            if buf.len() < 22 {
                bail!("truncated IPv6 UDP header");
            }
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&buf[4..20]);
            let port = u16::from_be_bytes([buf[20], buf[21]]);
            Ok((
                TargetAddr::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(oct)), port)),
                &buf[22..],
            ))
        }
        ATYP_DOMAIN => {
            if buf.len() < 5 {
                bail!("truncated domain UDP header");
            }
            let dlen = buf[4] as usize;
            if buf.len() < 5 + dlen + 2 {
                bail!("truncated domain UDP header");
            }
            let host = String::from_utf8(buf[5..5 + dlen].to_vec())?;
            let port = u16::from_be_bytes([buf[5 + dlen], buf[6 + dlen]]);
            Ok((TargetAddr::from_host_port(&host, port), &buf[7 + dlen..]))
        }
        other => Err(anyhow!("unsupported SOCKS5 UDP ATYP {other:#x}")),
    }
}

fn encode_udp_packet(src: &TargetAddr, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(24 + payload.len());
    out.extend_from_slice(&[0x00, 0x00, 0x00]);
    match src {
        TargetAddr::Ip(SocketAddr::V4(v4)) => {
            out.push(ATYP_V4);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        TargetAddr::Ip(SocketAddr::V6(v6)) => {
            out.push(ATYP_V6);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
        TargetAddr::Domain(d, p) => {
            out.push(ATYP_DOMAIN);
            out.push(d.len().min(255) as u8);
            out.extend_from_slice(&d.as_bytes()[..d.len().min(255)]);
            out.extend_from_slice(&p.to_be_bytes());
        }
    }
    out.extend_from_slice(payload);
    out
}

async fn handle_udp_associate(mut ctrl: TcpStream, router: Arc<Router>) -> Result<()> {
    let local_ip = ctrl.local_addr()?.ip();
    let udp = Arc::new(UdpSocket::bind(SocketAddr::new(local_ip, 0)).await?);
    let bound = udp.local_addr()?;
    write_reply(&mut ctrl, 0x00, bound).await?;

    let sessions: Arc<Mutex<HashMap<TargetAddr, Arc<BoxPacketConn>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let mut ctrl_buf = [0u8; 16];
    let mut pkt_buf = vec![0u8; 65535];

    loop {
        tokio::select! {
            // UDP association ends when the TCP control connection closes.
            n = ctrl.read(&mut ctrl_buf) => {
                match n {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            res = udp.recv_from(&mut pkt_buf) => {
                let (n, client_addr) = res?;
                let Ok((dst, payload)) = parse_udp_packet(&pkt_buf[..n]) else {
                    continue;
                };
                let conn = {
                    let mut map = sessions.lock().await;
                    if let Some(c) = map.get(&dst) {
                        c.clone()
                    } else {
                        match router.connect_udp(&dst).await {
                            Ok(c) => {
                                let c = Arc::new(c);
                                map.insert(dst.clone(), c.clone());
                                // Spawn downlink reader back to client_addr
                                let udp_tx = udp.clone();
                                let c_rx = c.clone();
                                let dst_key = dst.clone();
                                let sessions_ref = sessions.clone();
                                tokio::spawn(async move {
                                    while let Ok(Ok(data)) =
                                        tokio::time::timeout(Duration::from_secs(60), c_rx.recv()).await
                                    {
                                        let framed = encode_udp_packet(&dst_key, &data);
                                        if udp_tx.send_to(&framed, client_addr).await.is_err() {
                                            break;
                                        }
                                    }
                                    sessions_ref.lock().await.remove(&dst_key);
                                });
                                c
                            }
                            Err(_) => continue,
                        }
                    }
                };
                let _ = conn.send(payload).await;
            }
        }
    }
    Ok(())
}
