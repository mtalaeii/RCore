//! Pure-Rust dual-stack (IPv4 + IPv6) userspace TCP/IP stack for TUN powered by `smoltcp`.
//!
//! - TCP (IPv4 & IPv6): intercepts SYNs to *any* IP (`any_ip = true`), terminates
//!   TCP locally in `smoltcp`, and bridges each stream through `Router`.
//! - DNS Hijack (UDP/53 & TCP/53): intercepts DNS queries and resolves them via
//!   `DnsProxy` (DNS-over-TCP through the proxy tunnel + in-memory cache) to
//!   completely eliminate ISP DNS poisoning.
//! - UDP (IPv4 & IPv6): parses datagrams via `smoltcp::wire`, maintains a per-4-tuple
//!   NAT table backed by `Router::connect_udp`, and emits valid IPv4/IPv6 reply packets.
//! - ICMPv4 / ICMPv6: handled natively by `smoltcp` for the virtual gateway IPs.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant as StdInstant};

use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, SocketBuffer, State as TcpState};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{
    HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpProtocol, Ipv4Packet, Ipv4Repr, Ipv6Packet,
    Ipv6Repr, TcpPacket, UdpPacket, UdpRepr,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, watch, Mutex, Notify};
use tokio::task::JoinHandle;

use crate::common::TargetAddr;
use crate::config::DnsConfig;
use crate::inbound::tun::dns::{DnsProxy, IpDomainMap};
use crate::log::format_error_chain;
use crate::router::Router;
use crate::{log_debug, log_error, log_warn};

type Tuple4 = (IpAddr, u16, IpAddr, u16);

const MAX_TCP_SESSIONS: usize = 512;
const MAX_UDP_SESSIONS: usize = 256;
const MAX_RX_QUEUE: usize = 512;
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const UDP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

fn is_unroutable_noise(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_multicast() || v4.is_broadcast() || v4.is_unspecified() || v4.is_link_local()
        }
        IpAddr::V6(v6) => {
            v6.is_multicast()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
        }
    }
}

pub struct StackConfig {
    pub mtu: usize,
    pub tun_ip4: Ipv4Addr,
    pub tun_prefix4: u8,
    pub tun_ip6: Option<(Ipv6Addr, u8)>,
    pub hijack_dns: bool,
    pub dns_servers: Vec<SocketAddr>,
    pub dns_cfg: DnsConfig,
}

/// Virtual gateway IPv4 inside the TUN subnet (`172.19.0.1` -> `172.19.0.2`).
pub fn peer_ip4(tun_ip: Ipv4Addr) -> Ipv4Addr {
    let mut oct = tun_ip.octets();
    oct[3] = if oct[3] == 1 { 2 } else { 1 };
    Ipv4Addr::from(oct)
}

/// Virtual gateway IPv6 inside the TUN subnet (`...::1` -> `...::2`).
pub fn peer_ip6(tun_ip: Ipv6Addr) -> Ipv6Addr {
    let mut seg = tun_ip.segments();
    seg[7] = if seg[7] == 1 { 2 } else { 1 };
    Ipv6Addr::from(seg)
}

fn to_smol_ip(ip: IpAddr) -> IpAddress {
    match ip {
        IpAddr::V4(v4) => IpAddress::Ipv4(v4),
        IpAddr::V6(v6) => IpAddress::Ipv6(v6),
    }
}

struct VirtualDevice {
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
}

struct BufRxToken(Vec<u8>);
impl RxToken for BufRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct BufTxToken<'a>(&'a mut VecDeque<Vec<u8>>);
impl<'a> TxToken for BufTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.0.push_back(buf);
        res
    }
}

impl Device for VirtualDevice {
    type RxToken<'a> = BufRxToken;
    type TxToken<'a> = BufTxToken<'a>;

    fn receive(&mut self, _ts: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((BufRxToken(pkt), BufTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _ts: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(BufTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps.checksum = ChecksumCapabilities::default();
        caps
    }
}

struct TcpBridge {
    handle: SocketHandle,
    task: JoinHandle<()>,
    to_upstream: Option<mpsc::Sender<Vec<u8>>>,
    from_upstream: mpsc::Receiver<Vec<u8>>,
    pending_tx: VecDeque<u8>,
    upstream_eof: bool,
    connect_failed: Arc<AtomicBool>,
    closed_sent: bool,
    created_at: StdInstant,
    last_active: StdInstant,
    closing_since: Option<StdInstant>,
}

impl Drop for TcpBridge {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn smol_now(epoch: StdInstant) -> SmolInstant {
    SmolInstant::from_millis(epoch.elapsed().as_millis() as i64)
}

/// Extract `(src_ip, dst_ip, next_header, payload)` from either an IPv4 or IPv6 packet.
fn parse_ip_packet(pkt: &[u8]) -> Option<(IpAddr, IpAddr, IpProtocol, &[u8])> {
    if pkt.is_empty() {
        return None;
    }
    match pkt[0] >> 4 {
        4 => {
            let ip = Ipv4Packet::new_checked(pkt).ok()?;
            Some((
                IpAddr::V4(ip.src_addr()),
                IpAddr::V4(ip.dst_addr()),
                ip.next_header(),
                ip.payload(),
            ))
        }
        6 => {
            let ip = Ipv6Packet::new_checked(pkt).ok()?;
            Some((
                IpAddr::V6(ip.src_addr()),
                IpAddr::V6(ip.dst_addr()),
                ip.next_header(),
                ip.payload(),
            ))
        }
        _ => None,
    }
}

/// Build an IPv4+UDP or IPv6+UDP packet with valid checksums.
fn build_udp_ip_packet(
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let udp_len = 8 + payload.len();
    let caps = ChecksumCapabilities::default();
    let udp_repr = UdpRepr { src_port, dst_port };

    match (src_ip, dst_ip) {
        (IpAddr::V4(s4), IpAddr::V4(d4)) => {
            let mut buf = vec![0u8; 20 + udp_len];
            let ip_repr = Ipv4Repr {
                src_addr: s4,
                dst_addr: d4,
                next_header: IpProtocol::Udp,
                payload_len: udp_len,
                hop_limit: 64,
            };
            let mut ip_pkt = Ipv4Packet::new_unchecked(&mut buf);
            ip_repr.emit(&mut ip_pkt, &caps);
            let mut udp_pkt = UdpPacket::new_unchecked(ip_pkt.payload_mut());
            udp_repr.emit(
                &mut udp_pkt,
                &IpAddress::Ipv4(s4),
                &IpAddress::Ipv4(d4),
                payload.len(),
                |dst| dst.copy_from_slice(payload),
                &caps,
            );
            Some(buf)
        }
        (IpAddr::V6(s6), IpAddr::V6(d6)) => {
            let mut buf = vec![0u8; 40 + udp_len];
            let ip_repr = Ipv6Repr {
                src_addr: s6,
                dst_addr: d6,
                next_header: IpProtocol::Udp,
                payload_len: udp_len,
                hop_limit: 64,
            };
            let mut ip_pkt = Ipv6Packet::new_unchecked(&mut buf);
            ip_repr.emit(&mut ip_pkt);
            let mut udp_pkt = UdpPacket::new_unchecked(ip_pkt.payload_mut());
            udp_repr.emit(
                &mut udp_pkt,
                &IpAddress::Ipv6(s6),
                &IpAddress::Ipv6(d6),
                payload.len(),
                |dst| dst.copy_from_slice(payload),
                &caps,
            );
            Some(buf)
        }
        _ => None,
    }
}

/// Run the dual-stack (IPv4 + IPv6) L3 TCP/IP + DNS-hijack stack.
pub async fn run_stack(
    mut tun_rx: mpsc::Receiver<Vec<u8>>,
    tun_tx: mpsc::Sender<Vec<u8>>,
    cfg: StackConfig,
    router: Arc<Router>,
    mut shutdown: watch::Receiver<bool>,
) {
    let epoch = StdInstant::now();
    let mut dev = VirtualDevice {
        mtu: cfg.mtu,
        rx_queue: VecDeque::new(),
        tx_queue: VecDeque::new(),
    };

    let stack_ip4 = peer_ip4(cfg.tun_ip4);
    let stack_ip6 = cfg.tun_ip6.map(|(ip6, _)| peer_ip6(ip6));

    let mut icfg = IfaceConfig::new(HardwareAddress::Ip);
    icfg.random_seed = rand::random();
    let mut iface = Interface::new(icfg, &mut dev, smol_now(epoch));
    iface.set_any_ip(true);
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(stack_ip4), cfg.tun_prefix4));
        if let (Some(gw6), Some((_, p6))) = (stack_ip6, cfg.tun_ip6) {
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv6(gw6), p6));
        }
    });
    let _ = iface.routes_mut().add_default_ipv4_route(stack_ip4);
    if let Some(gw6) = stack_ip6 {
        let _ = iface.routes_mut().add_default_ipv6_route(gw6);
    }

    let ip_domains: IpDomainMap = Arc::new(std::sync::RwLock::new(HashMap::new()));
    let dns_proxy = cfg.hijack_dns.then(|| {
        Arc::new(DnsProxy::new(
            router.clone(),
            cfg.dns_servers.clone(),
            cfg.dns_cfg.clone(),
            ip_domains.clone(),
        ))
    });
    let fallback_tcp_dns = cfg
        .dns_servers
        .first()
        .copied()
        .unwrap_or_else(|| "1.1.1.1:53".parse().unwrap());

    let mut sockets = SocketSet::new(vec![]);
    let mut tcp_sessions: HashMap<Tuple4, TcpBridge> = HashMap::new();
    let udp_sessions: Arc<Mutex<HashMap<Tuple4, mpsc::Sender<Vec<u8>>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let wake = Arc::new(Notify::new());

    loop {
        let now = smol_now(epoch);
        let delay = iface
            .poll_delay(now, &sockets)
            .map(|d| Duration::from_millis(d.total_millis().max(1)))
            .unwrap_or(Duration::from_millis(50));

        tokio::select! {
            _ = shutdown.changed() => break,
            _ = wake.notified() => {}
            _ = tokio::time::sleep(delay) => {}
            maybe_pkt = tun_rx.recv() => {
                let Some(pkt) = maybe_pkt else { break };
                handle_inbound_packet(
                    pkt,
                    &mut iface,
                    epoch,
                    &mut dev,
                    &mut sockets,
                    &mut tcp_sessions,
                    &udp_sessions,
                    &tun_tx,
                    &router,
                    &wake,
                    dns_proxy.as_ref(),
                    &ip_domains,
                    stack_ip4,
                    stack_ip6,
                    fallback_tcp_dns,
                ).await;
                for _ in 0..32 {
                    match tun_rx.try_recv() {
                        Ok(p) => {
                            handle_inbound_packet(
                                p,
                                &mut iface,
                                epoch,
                                &mut dev,
                                &mut sockets,
                                &mut tcp_sessions,
                                &udp_sessions,
                                &tun_tx,
                                &router,
                                &wake,
                                dns_proxy.as_ref(),
                                &ip_domains,
                                stack_ip4,
                                stack_ip6,
                                fallback_tcp_dns,
                            ).await;
                        }
                        Err(_) => break,
                    }
                }
            }
        }

        // 1. Poll smoltcp ingress + timers.
        let now = smol_now(epoch);
        iface.poll(now, &mut dev, &mut sockets);

        // 2. Pump data between active smoltcp TCP sockets and async upstream bridges.
        let wall_now = StdInstant::now();
        let mut dead = Vec::new();
        for (key, bridge) in tcp_sessions.iter_mut() {
            let sock = sockets.get_mut::<tcp::Socket>(bridge.handle);

            if bridge.connect_failed.load(Ordering::Relaxed) {
                sock.abort();
                dead.push(*key);
                continue;
            }

            if let Some(ref tx) = bridge.to_upstream {
                while sock.can_recv() {
                    if tx.capacity() == 0 {
                        break;
                    }
                    let mut tmp = [0u8; 8192];
                    match sock.recv_slice(&mut tmp) {
                        Ok(0) => break,
                        Ok(n) => {
                            bridge.last_active = wall_now;
                            if tx.try_send(tmp[..n].to_vec()).is_err() {
                                sock.abort();
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            }

            let state = sock.state();
            if matches!(
                state,
                TcpState::CloseWait
                    | TcpState::LastAck
                    | TcpState::Closing
                    | TcpState::TimeWait
                    | TcpState::Closed
            ) && !sock.can_recv()
            {
                bridge.to_upstream = None;
            }

            if !bridge.upstream_eof {
                while bridge.pending_tx.len() < 32768 {
                    match bridge.from_upstream.try_recv() {
                        Ok(chunk) => bridge.pending_tx.extend(chunk),
                        Err(mpsc::error::TryRecvError::Empty) => break,
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            bridge.upstream_eof = true;
                            break;
                        }
                    }
                }
            }
            while sock.can_send() && !bridge.pending_tx.is_empty() {
                let (slice, _) = bridge.pending_tx.as_slices();
                if slice.is_empty() {
                    bridge.pending_tx.make_contiguous();
                    continue;
                }
                match sock.send_slice(slice) {
                    Ok(0) => break,
                    Ok(n) => {
                        bridge.last_active = wall_now;
                        bridge.pending_tx.drain(..n);
                    }
                    Err(_) => break,
                }
            }

            if bridge.upstream_eof
                && bridge.pending_tx.is_empty()
                && !bridge.closed_sent
                && matches!(state, TcpState::Established | TcpState::CloseWait)
            {
                sock.close();
                bridge.closed_sent = true;
            }

            match sock.state() {
                TcpState::Closed => dead.push(*key),
                TcpState::TimeWait => {
                    let since = *bridge.closing_since.get_or_insert(wall_now);
                    if wall_now.duration_since(since) > Duration::from_secs(3) {
                        sock.abort();
                        dead.push(*key);
                    }
                }
                TcpState::FinWait1
                | TcpState::FinWait2
                | TcpState::Closing
                | TcpState::LastAck
                | TcpState::CloseWait => {
                    let since = *bridge.closing_since.get_or_insert(wall_now);
                    if wall_now.duration_since(since) > Duration::from_secs(10) {
                        sock.abort();
                        dead.push(*key);
                    }
                }
                TcpState::Listen | TcpState::SynReceived => {
                    if wall_now.duration_since(bridge.created_at) > Duration::from_secs(15) {
                        sock.abort();
                        dead.push(*key);
                    }
                }
                TcpState::Established => {
                    if wall_now.duration_since(bridge.last_active) > Duration::from_secs(300) {
                        sock.abort();
                        dead.push(*key);
                    }
                }
                _ => {}
            }
        }

        for key in dead {
            if let Some(b) = tcp_sessions.remove(&key) {
                sockets.remove(b.handle);
                // Dropping `b` automatically aborts `b.task` and frees its upstream tunnel.
            }
        }
        if tcp_sessions.is_empty() && tcp_sessions.capacity() > 64 {
            tcp_sessions.shrink_to(32);
        }

        // 3. Poll smoltcp egress.
        let now = smol_now(epoch);
        iface.poll(now, &mut dev, &mut sockets);

        // 4. Flush all emitted IPv4/IPv6 packets back to TUN.
        while let Some(out_pkt) = dev.tx_queue.pop_front() {
            if tun_tx.send(out_pkt).await.is_err() {
                return;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_inbound_packet(
    pkt: Vec<u8>,
    iface: &mut Interface,
    epoch: StdInstant,
    dev: &mut VirtualDevice,
    sockets: &mut SocketSet<'static>,
    tcp_sessions: &mut HashMap<Tuple4, TcpBridge>,
    udp_sessions: &Arc<Mutex<HashMap<Tuple4, mpsc::Sender<Vec<u8>>>>>,
    tun_tx: &mpsc::Sender<Vec<u8>>,
    router: &Arc<Router>,
    wake: &Arc<Notify>,
    dns_proxy: Option<&Arc<DnsProxy>>,
    ip_domains: &IpDomainMap,
    stack_ip4: Ipv4Addr,
    stack_ip6: Option<Ipv6Addr>,
    fallback_tcp_dns: SocketAddr,
) {
    let Some((src_ip, dst_ip, proto, payload)) = parse_ip_packet(&pkt) else {
        return;
    };

    // Drop multicast, broadcast, link-local, and unspecified background noise
    // (SSDP, mDNS, LLMNR, NetBIOS, IPv6 RS/RA) before allocating any session state!
    if is_unroutable_noise(dst_ip) {
        return;
    }

    match proto {
        IpProtocol::Tcp => {
            let mut created_new = false;
            if let Ok(tcp_pkt) = TcpPacket::new_checked(payload) {
                let src_port = tcp_pkt.src_port();
                let dst_port = tcp_pkt.dst_port();
                let key = (src_ip, src_port, dst_ip, dst_port);

                if tcp_pkt.syn() && !tcp_pkt.ack() && !tcp_sessions.contains_key(&key) {
                    if tcp_sessions.len() >= MAX_TCP_SESSIONS {
                        log_warn!(
                            "tun/tcp",
                            "max concurrent TCP sessions ({MAX_TCP_SESSIONS}) reached; dropping SYN to {dst_ip}:{dst_port}"
                        );
                        return;
                    }
                    let mut sock = tcp::Socket::new(
                        SocketBuffer::new(vec![0u8; 32768]),
                        SocketBuffer::new(vec![0u8; 32768]),
                    );
                    sock.set_nagle_enabled(false);
                    if sock.listen(IpEndpoint::new(to_smol_ip(dst_ip), dst_port)).is_ok() {
                        let handle = sockets.add(sock);
                        let (to_up_tx, mut to_up_rx) = mpsc::channel::<Vec<u8>>(16);
                        let (from_up_tx, from_up_rx) = mpsc::channel::<Vec<u8>>(16);
                        let connect_failed = Arc::new(AtomicBool::new(false));
                        let cf_task = connect_failed.clone();

                        // If an app sends TCP DNS directly to our virtual TUN gateway,
                        // remap it to the configured clean upstream DNS server (e.g. 1.1.1.1:53).
                        let is_tun_gw = dst_ip == IpAddr::V4(stack_ip4)
                            || stack_ip6.map(|ip6| dst_ip == IpAddr::V6(ip6)).unwrap_or(false);
                        let target_sa = if dns_proxy.is_some() && dst_port == 53 && is_tun_gw {
                            fallback_tcp_dns
                        } else {
                            SocketAddr::new(dst_ip, dst_port)
                        };

                        let r = router.clone();
                        let w = wake.clone();
                        let target = TargetAddr::Ip(target_sa);
                        let domain_hint = ip_domains
                            .read()
                            .ok()
                            .and_then(|m| m.get(&target_sa.ip()).cloned());
                        let task = tokio::spawn(async move {
                            let (tag, ob) = r.select_with_domain(&target, domain_hint.as_deref());
                            let tag = tag.to_string();
                            let dom_label = domain_hint
                                .as_deref()
                                .map(|d| format!(" ({d})"))
                                .unwrap_or_default();
                            log_debug!("tun/tcp", "{src_ip}:{src_port} -> {target}{dom_label} [{tag}]");
                            let upstream = match tokio::time::timeout(
                                TCP_CONNECT_TIMEOUT,
                                ob.connect_tcp(&target),
                            )
                            .await
                            {
                                Ok(Ok(s)) => s,
                                Ok(Err(e)) => {
                                    log_error!(
                                        "tun/tcp",
                                        "{src_ip}:{src_port} -> {target}{dom_label} [{tag}] failed: {}",
                                        format_error_chain(&e)
                                    );
                                    cf_task.store(true, Ordering::Relaxed);
                                    drop(from_up_tx);
                                    w.notify_one();
                                    return;
                                }
                                Err(_) => {
                                    log_error!(
                                        "tun/tcp",
                                        "{src_ip}:{src_port} -> {target}{dom_label} [{tag}] timed out after {}s",
                                        TCP_CONNECT_TIMEOUT.as_secs()
                                    );
                                    cf_task.store(true, Ordering::Relaxed);
                                    drop(from_up_tx);
                                    w.notify_one();
                                    return;
                                }
                            };
                            let (mut ur, mut uw) = tokio::io::split(upstream);
                            let w_down = w.clone();
                            let target_up = target.clone();
                            let tag_up = tag.clone();
                            let dom_up = dom_label.clone();
                            let down = async move {
                                let mut buf = vec![0u8; 8192];
                                loop {
                                    match ur.read(&mut buf).await {
                                        Ok(0) => break,
                                        Err(e) => {
                                            log_error!(
                                                "tun/tcp",
                                                "{src_ip}:{src_port} -> {target}{dom_label} [{tag}] read error: {e}"
                                            );
                                            break;
                                        }
                                        Ok(n) => {
                                            if from_up_tx.send(buf[..n].to_vec()).await.is_err() {
                                                break;
                                            }
                                            w_down.notify_one();
                                        }
                                    }
                                }
                                drop(from_up_tx);
                                w_down.notify_one();
                            };
                            let up = async move {
                                while let Some(data) = to_up_rx.recv().await {
                                    if let Err(e) = uw.write_all(&data).await {
                                        log_error!(
                                            "tun/tcp",
                                            "{src_ip}:{src_port} -> {target_up}{dom_up} [{tag_up}] write error: {e}"
                                        );
                                        break;
                                    }
                                }
                                let _ = uw.shutdown().await;
                            };
                            let _ = tokio::join!(down, up);
                        });

                        let now_wall = StdInstant::now();
                        tcp_sessions.insert(
                            key,
                            TcpBridge {
                                handle,
                                task,
                                to_upstream: Some(to_up_tx),
                                from_upstream: from_up_rx,
                                pending_tx: VecDeque::new(),
                                upstream_eof: false,
                                connect_failed,
                                closed_sent: false,
                                created_at: now_wall,
                                last_active: now_wall,
                                closing_since: None,
                            },
                        );
                        created_new = true;
                    }
                }
            }
            if dev.rx_queue.len() < MAX_RX_QUEUE {
                dev.rx_queue.push_back(pkt);
            }
            if created_new {
                iface.poll(smol_now(epoch), dev, sockets);
            }
        }
        IpProtocol::Udp => {
            let Ok(udp_pkt) = UdpPacket::new_checked(payload) else {
                return;
            };
            let src_port = udp_pkt.src_port();
            let dst_port = udp_pkt.dst_port();
            let udp_payload = udp_pkt.payload().to_vec();

            // Intercept ALL UDP/53 DNS traffic and resolve over encrypted TCP through proxy!
            if dst_port == 53 {
                if let Some(dns) = dns_proxy {
                    let dns = dns.clone();
                    let out_tx = tun_tx.clone();
                    tokio::spawn(async move {
                        match dns.resolve(&udp_payload).await {
                            Ok(reply) => {
                                if let Some(ip_pkt) =
                                    build_udp_ip_packet(dst_ip, 53, src_ip, src_port, &reply)
                                {
                                    let _ = out_tx.send(ip_pkt).await;
                                }
                            }
                            Err(e) => {
                                log_error!("tun/dns", "all DNS upstreams failed: {}", format_error_chain(&e));
                            }
                        }
                    });
                    return;
                }
            }

            let key = (src_ip, src_port, dst_ip, dst_port);
            let mut map = udp_sessions.lock().await;
            if let Some(tx) = map.get(&key) {
                if tx.try_send(udp_payload).is_ok() {
                    return;
                }
                map.remove(&key);
            } else {
                if map.len() >= MAX_UDP_SESSIONS {
                    return;
                }
                let (tx, mut rx) = mpsc::channel::<Vec<u8>>(16);
                let _ = tx.try_send(udp_payload);
                map.insert(key, tx);
                drop(map);

                let r = router.clone();
                let out_tx = tun_tx.clone();
                let map_ref = udp_sessions.clone();
                let target = TargetAddr::Ip(SocketAddr::new(dst_ip, dst_port));
                let domain_hint = ip_domains
                    .read()
                    .ok()
                    .and_then(|m| m.get(&dst_ip).cloned());

                tokio::spawn(async move {
                    let (tag, ob) = r.select_with_domain(&target, domain_hint.as_deref());
                    let tag = tag.to_string();
                    let dom_label = domain_hint
                        .as_deref()
                        .map(|d| format!(" ({d})"))
                        .unwrap_or_default();
                    log_debug!("tun/udp", "{src_ip}:{src_port} -> {target}{dom_label} [{tag}]");
                    match tokio::time::timeout(UDP_CONNECT_TIMEOUT, ob.connect_udp(&target)).await {
                        Ok(Ok(conn)) => {
                            let up = async {
                                while let Ok(Some(dgram)) =
                                    tokio::time::timeout(UDP_IDLE_TIMEOUT, rx.recv()).await
                                {
                                    if let Err(e) = conn.send(&dgram).await {
                                        log_error!(
                                            "tun/udp",
                                            "{src_ip}:{src_port} -> {target}{dom_label} [{tag}] send error: {}",
                                            format_error_chain(&e)
                                        );
                                        break;
                                    }
                                }
                            };
                            let dn = async {
                                loop {
                                    match tokio::time::timeout(UDP_IDLE_TIMEOUT, conn.recv()).await
                                    {
                                        Ok(Ok(reply)) => {
                                            if let Some(ip_pkt) = build_udp_ip_packet(
                                                dst_ip, dst_port, src_ip, src_port, &reply,
                                            ) {
                                                if out_tx.send(ip_pkt).await.is_err() {
                                                    break;
                                                }
                                            }
                                        }
                                        Ok(Err(e)) => {
                                            log_error!(
                                                "tun/udp",
                                                "{src_ip}:{src_port} -> {target}{dom_label} [{tag}] recv error: {}",
                                                format_error_chain(&e)
                                            );
                                            break;
                                        }
                                        Err(_) => break,
                                    }
                                }
                            };
                            tokio::select! {
                                _ = up => {}
                                _ = dn => {}
                            }
                            // Dropping `conn` here immediately aborts any VMess/VLESS UDP pump tasks.
                        }
                        Ok(Err(e)) => {
                            log_error!(
                                "tun/udp",
                                "{src_ip}:{src_port} -> {target}{dom_label} [{tag}] failed: {}",
                                format_error_chain(&e)
                            );
                        }
                        Err(_) => {
                            log_error!(
                                "tun/udp",
                                "{src_ip}:{src_port} -> {target}{dom_label} [{tag}] connect timed out after {}s",
                                UDP_CONNECT_TIMEOUT.as_secs()
                            );
                        }
                    }
                    map_ref.lock().await.remove(&key);
                });
            }
        }
        IpProtocol::Icmp | IpProtocol::Icmpv6 => {
            if dev.rx_queue.len() < MAX_RX_QUEUE {
                dev.rx_queue.push_back(pkt);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RouteConfig;
    use crate::outbound::{direct::DirectOutbound, Outbound};
    use tokio::net::{TcpListener, UdpSocket};

    fn direct_router() -> Arc<Router> {
        let mut obs: HashMap<String, Arc<dyn Outbound>> = HashMap::new();
        obs.insert(
            "direct".into(),
            Arc::new(DirectOutbound::new("direct".into(), None)),
        );
        let rcfg = RouteConfig {
            rules: vec![],
            rule_sets: vec![],
            final_outbound: "direct".into(),
            bypass_lan: true,
        };
        Arc::new(Router::new(&rcfg, obs, HashMap::new(), vec![], Some("direct".into())).unwrap())
    }

    fn test_stack_cfg(dns: Vec<SocketAddr>, hijack_dns: bool) -> StackConfig {
        StackConfig {
            mtu: 1500,
            tun_ip4: Ipv4Addr::new(172, 19, 0, 1),
            tun_prefix4: 30,
            tun_ip6: Some((Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 1), 126)),
            hijack_dns,
            dns_servers: dns,
            dns_cfg: DnsConfig::default(),
        }
    }

    #[tokio::test]
    async fn tun_udp_packet_roundtrip_via_stack() {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            if let Ok((n, from)) = echo.recv_from(&mut buf).await {
                let _ = echo.send_to(&buf[..n], from).await;
            }
        });

        let (to_stack_tx, to_stack_rx) = mpsc::channel(64);
        let (from_stack_tx, mut from_stack_rx) = mpsc::channel(64);
        let (sd_tx, sd_rx) = watch::channel(false);

        tokio::spawn(run_stack(
            to_stack_rx,
            from_stack_tx,
            test_stack_cfg(vec![], false),
            direct_router(),
            sd_rx,
        ));

        let client_ip = IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1));
        let req_pkt = build_udp_ip_packet(
            client_ip,
            40000,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            echo_port,
            b"ping-tun-udp",
        )
        .unwrap();
        to_stack_tx.send(req_pkt).await.unwrap();

        let reply_raw = tokio::time::timeout(Duration::from_secs(3), from_stack_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let (src, dst, proto, payload) = parse_ip_packet(&reply_raw).unwrap();
        assert_eq!(src, IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(dst, client_ip);
        assert_eq!(proto, IpProtocol::Udp);
        let udp = UdpPacket::new_checked(payload).unwrap();
        assert_eq!(udp.payload(), b"ping-tun-udp");

        let _ = sd_tx.send(true);
    }

    #[tokio::test]
    async fn tun_tcp_full_handshake_and_transfer_via_stack() {
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = ln.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = ln.accept().await {
                let mut buf = [0u8; 256];
                if let Ok(n) = s.read(&mut buf).await {
                    let mut reply = b"ECHO:".to_vec();
                    reply.extend_from_slice(&buf[..n]);
                    let _ = s.write_all(&reply).await;
                    let _ = s.shutdown().await;
                }
            }
        });

        let (to_stack_tx, to_stack_rx) = mpsc::channel(128);
        let (from_stack_tx, mut from_stack_rx) = mpsc::channel(128);
        let (sd_tx, sd_rx) = watch::channel(false);

        tokio::spawn(run_stack(
            to_stack_rx,
            from_stack_tx,
            test_stack_cfg(vec![], false),
            direct_router(),
            sd_rx,
        ));

        let epoch = StdInstant::now();
        let mut cdev = VirtualDevice {
            mtu: 1500,
            rx_queue: VecDeque::new(),
            tx_queue: VecDeque::new(),
        };
        let mut ccfg = IfaceConfig::new(HardwareAddress::Ip);
        ccfg.random_seed = 42;
        let mut ciface = Interface::new(ccfg, &mut cdev, smol_now(epoch));
        ciface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::v4(172, 19, 0, 1), 30));
        });
        let _ = ciface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Addr::new(172, 19, 0, 2));

        let mut csocks = SocketSet::new(vec![]);
        let mut csock = tcp::Socket::new(
            SocketBuffer::new(vec![0u8; 16384]),
            SocketBuffer::new(vec![0u8; 16384]),
        );
        csock
            .connect(
                ciface.context(),
                IpEndpoint::new(IpAddress::v4(127, 0, 0, 1), echo_port),
                50000,
            )
            .unwrap();
        let ch = csocks.add(csock);

        let mut sent = false;
        let mut received = Vec::new();
        let deadline = StdInstant::now() + Duration::from_secs(5);
        while StdInstant::now() < deadline {
            ciface.poll(smol_now(epoch), &mut cdev, &mut csocks);
            while let Some(pkt) = cdev.tx_queue.pop_front() {
                to_stack_tx.send(pkt).await.unwrap();
            }
            {
                let s = csocks.get_mut::<tcp::Socket>(ch);
                if !sent && s.can_send() {
                    s.send_slice(b"hello-over-tun-tcp").unwrap();
                    sent = true;
                }
                while s.can_recv() {
                    let mut tmp = [0u8; 256];
                    let n = s.recv_slice(&mut tmp).unwrap();
                    if n == 0 {
                        break;
                    }
                    received.extend_from_slice(&tmp[..n]);
                }
                if received == b"ECHO:hello-over-tun-tcp" {
                    break;
                }
            }
            if let Ok(Some(pkt)) =
                tokio::time::timeout(Duration::from_millis(20), from_stack_rx.recv()).await
            {
                cdev.rx_queue.push_back(pkt);
            }
        }
        assert_eq!(String::from_utf8_lossy(&received), "ECHO:hello-over-tun-tcp");
        let _ = sd_tx.send(true);
    }

    #[tokio::test]
    async fn tun_ipv6_tcp_full_handshake_and_transfer_via_stack() {
        let ln = TcpListener::bind("[::1]:0").await.unwrap();
        let echo_port = ln.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = ln.accept().await {
                let mut buf = [0u8; 256];
                if let Ok(n) = s.read(&mut buf).await {
                    let mut reply = b"V6:".to_vec();
                    reply.extend_from_slice(&buf[..n]);
                    let _ = s.write_all(&reply).await;
                    let _ = s.shutdown().await;
                }
            }
        });

        let (to_stack_tx, to_stack_rx) = mpsc::channel(128);
        let (from_stack_tx, mut from_stack_rx) = mpsc::channel(128);
        let (sd_tx, sd_rx) = watch::channel(false);

        tokio::spawn(run_stack(
            to_stack_rx,
            from_stack_tx,
            test_stack_cfg(vec![], false),
            direct_router(),
            sd_rx,
        ));

        let client6 = Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 1);
        let gw6 = Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 2);

        let epoch = StdInstant::now();
        let mut cdev = VirtualDevice {
            mtu: 1500,
            rx_queue: VecDeque::new(),
            tx_queue: VecDeque::new(),
        };
        let mut ccfg = IfaceConfig::new(HardwareAddress::Ip);
        ccfg.random_seed = 99;
        let mut ciface = Interface::new(ccfg, &mut cdev, smol_now(epoch));
        ciface.update_ip_addrs(|a| {
            let _ = a.push(IpCidr::new(IpAddress::Ipv6(client6), 126));
        });
        let _ = ciface.routes_mut().add_default_ipv6_route(gw6);

        let mut csocks = SocketSet::new(vec![]);
        let mut csock = tcp::Socket::new(
            SocketBuffer::new(vec![0u8; 16384]),
            SocketBuffer::new(vec![0u8; 16384]),
        );
        csock
            .connect(
                ciface.context(),
                IpEndpoint::new(IpAddress::Ipv6(Ipv6Addr::LOCALHOST), echo_port),
                50001,
            )
            .unwrap();
        let ch = csocks.add(csock);

        let mut sent = false;
        let mut received = Vec::new();
        let deadline = StdInstant::now() + Duration::from_secs(5);
        while StdInstant::now() < deadline {
            ciface.poll(smol_now(epoch), &mut cdev, &mut csocks);
            while let Some(pkt) = cdev.tx_queue.pop_front() {
                to_stack_tx.send(pkt).await.unwrap();
            }
            {
                let s = csocks.get_mut::<tcp::Socket>(ch);
                if !sent && s.can_send() {
                    s.send_slice(b"ipv6-works").unwrap();
                    sent = true;
                }
                while s.can_recv() {
                    let mut tmp = [0u8; 256];
                    let n = s.recv_slice(&mut tmp).unwrap();
                    if n == 0 {
                        break;
                    }
                    received.extend_from_slice(&tmp[..n]);
                }
                if received == b"V6:ipv6-works" {
                    break;
                }
            }
            if let Ok(Some(pkt)) =
                tokio::time::timeout(Duration::from_millis(20), from_stack_rx.recv()).await
            {
                cdev.rx_queue.push_back(pkt);
            }
        }
        assert_eq!(String::from_utf8_lossy(&received), "V6:ipv6-works");
        let _ = sd_tx.send(true);
    }

    #[tokio::test]
    async fn tun_dns_hijack_over_tcp_via_stack() {
        // Mock TCP DNS server: echoes back the query with QR=1 (response bit) set.
        let dns_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dns_addr = dns_ln.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = dns_ln.accept().await {
                let mut lb = [0u8; 2];
                s.read_exact(&mut lb).await.unwrap();
                let mut q = vec![0u8; u16::from_be_bytes(lb) as usize];
                s.read_exact(&mut q).await.unwrap();
                q[2] |= 0x80; // QR = response
                let mut resp = (q.len() as u16).to_be_bytes().to_vec();
                resp.extend_from_slice(&q);
                let _ = s.write_all(&resp).await;
            }
        });

        let (to_stack_tx, to_stack_rx) = mpsc::channel(64);
        let (from_stack_tx, mut from_stack_rx) = mpsc::channel(64);
        let (sd_tx, sd_rx) = watch::channel(false);

        tokio::spawn(run_stack(
            to_stack_rx,
            from_stack_tx,
            test_stack_cfg(vec![dns_addr], true),
            direct_router(),
            sd_rx,
        ));

        // Send a UDP/53 query to the virtual TUN gateway 172.19.0.2:53.
        let mut query = vec![0xab, 0xcd, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        query.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
        let pkt = build_udp_ip_packet(
            IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)),
            53000,
            IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)),
            53,
            &query,
        )
        .unwrap();
        to_stack_tx.send(pkt).await.unwrap();

        let raw = tokio::time::timeout(Duration::from_secs(3), from_stack_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let (src, dst, proto, payload) = parse_ip_packet(&raw).unwrap();
        assert_eq!(src, IpAddr::V4(Ipv4Addr::new(172, 19, 0, 2)));
        assert_eq!(dst, IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)));
        assert_eq!(proto, IpProtocol::Udp);
        let udp = UdpPacket::new_checked(payload).unwrap();
        assert_eq!(udp.src_port(), 53);
        assert_eq!(udp.dst_port(), 53000);
        assert_eq!(&udp.payload()[0..2], &[0xab, 0xcd]);
        assert_ne!(udp.payload()[2] & 0x80, 0);

        let _ = sd_tx.send(true);
    }
}
