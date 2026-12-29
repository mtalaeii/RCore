//! 100% pure-Rust WireGuard outbound combining:
//! - Pure-Rust Noise_IKpsk2 handshake & ChaCha20-Poly1305 tunnel (`noise.rs`)
//! - Userspace `smoltcp` L3/L4 TCP & UDP stack over the encrypted IP tunnel
//! - In-tunnel anti-poisoning DNS resolver (UDP/53 through WireGuard) with TTL cache
//!
//! Requires zero root/admin privileges, zero kernel WireGuard module, and zero C libraries.

pub mod noise;

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant as StdInstant};

use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use rand::Rng;
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, SocketBuffer, State as TcpState};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{
    HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpProtocol, Ipv4Packet, Ipv4Repr, Ipv6Packet,
    Ipv6Repr, UdpPacket, UdpRepr,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot, Mutex as AsyncMutex, Notify, OnceCell};
use tokio::task::JoinHandle;

use crate::common::{bind_udp, BoxPacketConn, BoxStream, ManagedStream, PacketConn, TargetAddr};
use crate::log::format_error_chain;
use crate::outbound::Outbound;
use crate::{log_debug, log_info, log_warn};

use noise::{decode_wg_key, WgRecvAction, WireGuardTunnel};

const MAX_TCP_SESSIONS: usize = 512;
const MAX_UDP_SESSIONS: usize = 256;
const MAX_PENDING_TX_PKTS: usize = 64;
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const TCP_CLOSING_TIMEOUT: Duration = Duration::from_secs(10);
const DNS_CACHE_TTL: Duration = Duration::from_secs(120);

/// Parsed IPv4/IPv6 CIDR assigned to the local WireGuard interface.
#[derive(Debug, Clone, Copy)]
pub struct WgLocalAddrs {
    pub v4: Option<(Ipv4Addr, u8)>,
    pub v6: Option<(Ipv6Addr, u8)>,
}

impl WgLocalAddrs {
    pub fn parse_list(cidrs: &[String]) -> Result<Self> {
        let mut v4 = None;
        let mut v6 = None;
        for raw in cidrs {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let (ip_str, prefix_opt) = match trimmed.split_once('/') {
                Some((a, b)) => (a.trim(), Some(b.trim())),
                None => (trimmed, None),
            };
            let ip: IpAddr = ip_str
                .parse()
                .with_context(|| format!("invalid WireGuard local_address IP '{trimmed}'"))?;
            match ip {
                IpAddr::V4(a4) => {
                    let p = match prefix_opt {
                        Some(ps) => ps
                            .parse::<u8>()
                            .with_context(|| format!("invalid IPv4 prefix in '{trimmed}'"))?,
                        None => 32,
                    };
                    if p > 32 {
                        bail!("WireGuard IPv4 prefix > 32 in '{trimmed}'");
                    }
                    if v4.is_none() {
                        v4 = Some((a4, p));
                    }
                }
                IpAddr::V6(a6) => {
                    let p = match prefix_opt {
                        Some(ps) => ps
                            .parse::<u8>()
                            .with_context(|| format!("invalid IPv6 prefix in '{trimmed}'"))?,
                        None => 128,
                    };
                    if p > 128 {
                        bail!("WireGuard IPv6 prefix > 128 in '{trimmed}'");
                    }
                    if v6.is_none() {
                        v6 = Some((a6, p));
                    }
                }
            }
        }
        if v4.is_none() && v6.is_none() {
            bail!("WireGuard outbound requires at least one valid IPv4 or IPv6 local_address");
        }
        Ok(Self { v4, v6 })
    }

    fn local_ip_for(&self, dst: IpAddr) -> Result<IpAddr> {
        match dst {
            IpAddr::V4(_) => self
                .v4
                .map(|(ip, _)| IpAddr::V4(ip))
                .ok_or_else(|| anyhow!("WireGuard tunnel has no IPv4 local_address for {dst}")),
            IpAddr::V6(_) => self
                .v6
                .map(|(ip, _)| IpAddr::V6(ip))
                .ok_or_else(|| anyhow!("WireGuard tunnel has no IPv6 local_address for {dst}")),
        }
    }
}

fn to_smol_ip(ip: IpAddr) -> IpAddress {
    match ip {
        IpAddr::V4(v4) => IpAddress::Ipv4(v4),
        IpAddr::V6(v6) => IpAddress::Ipv6(v6),
    }
}

fn smol_now(epoch: StdInstant) -> SmolInstant {
    SmolInstant::from_millis(epoch.elapsed().as_millis() as i64)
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

enum WgCmd {
    ConnectTcp {
        dst: SocketAddr,
        reply: oneshot::Sender<Result<BoxStream>>,
    },
    BindUdp {
        dst: SocketAddr,
        reply: oneshot::Sender<Result<BoxPacketConn>>,
    },
    SendUdp {
        local_port: u16,
        dst: SocketAddr,
        payload: Vec<u8>,
    },
    CloseUdp {
        local_port: u16,
    },
}

struct TcpSession {
    handle: SocketHandle,
    dst: SocketAddr,
    connect_reply: Option<oneshot::Sender<Result<BoxStream>>>,
    from_app: Option<mpsc::Receiver<Vec<u8>>>,
    to_app: Option<mpsc::Sender<Vec<u8>>>,
    pending_tx: VecDeque<u8>,
    app_eof: bool,
    closed_sent: bool,
    created_at: StdInstant,
    last_active: StdInstant,
    closing_since: Option<StdInstant>,
}

struct WgUdpConn {
    local_port: u16,
    dst: SocketAddr,
    cmd_tx: mpsc::Sender<WgCmd>,
    rx: AsyncMutex<mpsc::Receiver<Vec<u8>>>,
}

impl Drop for WgUdpConn {
    fn drop(&mut self) {
        let _ = self.cmd_tx.try_send(WgCmd::CloseUdp {
            local_port: self.local_port,
        });
    }
}

#[async_trait]
impl PacketConn for WgUdpConn {
    async fn send(&self, data: &[u8]) -> Result<()> {
        self.cmd_tx
            .send(WgCmd::SendUdp {
                local_port: self.local_port,
                dst: self.dst,
                payload: data.to_vec(),
            })
            .await
            .map_err(|_| anyhow!("WireGuard UDP runtime stopped"))
    }

    async fn recv(&self) -> Result<Vec<u8>> {
        let mut rx = self.rx.lock().await;
        rx.recv()
            .await
            .ok_or_else(|| anyhow!("WireGuard UDP session closed"))
    }
}

struct WgHandle {
    cmd_tx: mpsc::Sender<WgCmd>,
    _task: JoinHandle<()>,
}

impl Drop for WgHandle {
    fn drop(&mut self) {
        self._task.abort();
    }
}

fn alloc_ephemeral_port(next_port: &mut u16, used_udp: &HashMap<u16, mpsc::Sender<Vec<u8>>>) -> u16 {
    for _ in 0..20000 {
        let p = *next_port;
        *next_port = if *next_port >= 64999 { 40000 } else { *next_port + 1 };
        if !used_udp.contains_key(&p) {
            return p;
        }
    }
    let p = *next_port;
    *next_port = if *next_port >= 64999 { 40000 } else { *next_port + 1 };
    p
}

async fn send_wg_ip_packet(
    sock: &UdpSocket,
    tun: &mut WireGuardTunnel,
    pending_tx: &mut VecDeque<Vec<u8>>,
    pkt: Vec<u8>,
) {
    if tun.has_active_session() {
        match tun.encrypt_transport(&pkt) {
            Ok(wire) => {
                if let Err(e) = sock.send(&wire).await {
                    log_warn!("wireguard", "UDP send error: {e}");
                }
            }
            Err(e) => log_warn!("wireguard", "encrypt_transport error: {e}"),
        }
    } else {
        if pending_tx.len() >= MAX_PENDING_TX_PKTS {
            pending_tx.pop_front();
        }
        pending_tx.push_back(pkt);
        if !tun.handshake_in_flight_recently(Duration::from_secs(2)) {
            match tun.create_handshake_init() {
                Ok(init) => {
                    if let Err(e) = sock.send(&init).await {
                        log_warn!("wireguard", "failed sending handshake init: {e}");
                    }
                }
                Err(e) => log_warn!("wireguard", "create_handshake_init failed: {e}"),
            }
        }
    }
}

async fn run_wg_actor(
    tag: String,
    sock: UdpSocket,
    mut tun: WireGuardTunnel,
    local_addrs: WgLocalAddrs,
    mtu: usize,
    keepalive_secs: u64,
    mut cmd_rx: mpsc::Receiver<WgCmd>,
    cmd_tx_weak: mpsc::Sender<WgCmd>,
) {
    let epoch = StdInstant::now();
    let mut dev = VirtualDevice {
        mtu,
        rx_queue: VecDeque::new(),
        tx_queue: VecDeque::new(),
    };
    let mut icfg = IfaceConfig::new(HardwareAddress::Ip);
    icfg.random_seed = rand::random();
    let mut iface = Interface::new(icfg, &mut dev, smol_now(epoch));
    iface.update_ip_addrs(|addrs| {
        if let Some((ip4, p4)) = local_addrs.v4 {
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(ip4), p4));
        }
        if let Some((ip6, p6)) = local_addrs.v6 {
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv6(ip6), p6));
        }
    });
    if let Some((ip4, _)) = local_addrs.v4 {
        let _ = iface.routes_mut().add_default_ipv4_route(ip4);
    }
    if let Some((ip6, _)) = local_addrs.v6 {
        let _ = iface.routes_mut().add_default_ipv6_route(ip6);
    }

    let mut sockets = SocketSet::new(vec![]);
    let mut tcp_sessions: Vec<TcpSession> = Vec::new();
    let mut udp_sessions: HashMap<u16, mpsc::Sender<Vec<u8>>> = HashMap::new();
    let mut pending_tx: VecDeque<Vec<u8>> = VecDeque::new();
    let mut next_port: u16 = rand::thread_rng().gen_range(40000..55000);
    let wake = Arc::new(Notify::new());

    // Proactively kick off the WireGuard handshake so the tunnel is warm immediately.
    if let Ok(init) = tun.create_handshake_init() {
        let _ = sock.send(&init).await;
    }

    let mut udp_buf = vec![0u8; 65535];
    let mut maintenance = tokio::time::interval(Duration::from_secs(1));
    maintenance.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        // 1. Poll smoltcp and drain all outgoing IP packets through WireGuard.
        let now = smol_now(epoch);
        iface.poll(now, &mut dev, &mut sockets);
        while let Some(pkt) = dev.tx_queue.pop_front() {
            send_wg_ip_packet(&sock, &mut tun, &mut pending_tx, pkt).await;
        }

        // 2. Service TCP sessions (connect completions, TX/RX bridging, idle/closing eviction).
        let std_now = StdInstant::now();
        let mut idx = 0;
        while idx < tcp_sessions.len() {
            let mut remove = false;
            {
                let s = &mut tcp_sessions[idx];
                let sock_ref = sockets.get_mut::<tcp::Socket>(s.handle);
                let state = sock_ref.state();

                // Complete pending connect() once Established
                if s.connect_reply.is_some() {
                    if state == TcpState::Established {
                        let (app_end, stack_end) = tokio::io::duplex(32 * 1024);
                        let (mut stack_r, mut stack_w) = tokio::io::split(stack_end);
                        let (app_to_wg_tx, app_to_wg_rx) = mpsc::channel::<Vec<u8>>(32);
                        let (wg_to_app_tx, mut wg_to_app_rx) = mpsc::channel::<Vec<u8>>(32);
                        let wake_r = wake.clone();
                        let wake_w = wake.clone();

                        let r_task = tokio::spawn(async move {
                            let mut b = vec![0u8; 16384];
                            loop {
                                match stack_r.read(&mut b).await {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        if app_to_wg_tx.send(b[..n].to_vec()).await.is_err() {
                                            break;
                                        }
                                        wake_r.notify_one();
                                    }
                                }
                            }
                            wake_r.notify_one();
                        });

                        let w_task = tokio::spawn(async move {
                            while let Some(chunk) = wg_to_app_rx.recv().await {
                                wake_w.notify_one();
                                if stack_w.write_all(&chunk).await.is_err() {
                                    break;
                                }
                            }
                            let _ = stack_w.shutdown().await;
                        });

                        s.from_app = Some(app_to_wg_rx);
                        s.to_app = Some(wg_to_app_tx);
                        s.last_active = std_now;
                        let managed: BoxStream =
                            Box::new(ManagedStream::new(app_end, vec![r_task, w_task]));
                        if let Some(reply) = s.connect_reply.take() {
                            if reply.send(Ok(managed)).is_err() {
                                sock_ref.abort();
                                remove = true;
                            }
                        }
                    } else if state == TcpState::Closed
                        || std_now.duration_since(s.created_at) >= TCP_CONNECT_TIMEOUT
                    {
                        let dst = s.dst;
                        if let Some(reply) = s.connect_reply.take() {
                            let _ = reply.send(Err(anyhow!(
                                "WireGuard TCP connect to {dst} failed (state={state:?})"
                            )));
                        }
                        sock_ref.abort();
                        remove = true;
                    }
                }

                // Drain incoming data from smoltcp -> app with proper TCP window backpressure
                if !remove && sock_ref.can_recv() {
                    if let Some(ref tx) = s.to_app {
                        if tx.is_closed() {
                            sock_ref.abort();
                            remove = true;
                        } else {
                            while sock_ref.can_recv() && tx.capacity() > 0 {
                                let mut chunk: Option<Vec<u8>> = None;
                                let _ = sock_ref.recv(|data| {
                                    if data.is_empty() {
                                        (0, ())
                                    } else {
                                        let take = data.len().min(16384);
                                        chunk = Some(data[..take].to_vec());
                                        (take, ())
                                    }
                                });
                                match chunk {
                                    Some(c) => {
                                        s.last_active = std_now;
                                        if tx.try_send(c).is_err() {
                                            sock_ref.abort();
                                            remove = true;
                                            break;
                                        }
                                    }
                                    None => break,
                                }
                            }
                        }
                    }
                }

                // If remote sent FIN (`CloseWait`), drop `to_app` to signal EOF to app
                if !remove && state == TcpState::CloseWait && !sock_ref.can_recv() {
                    s.to_app = None;
                }

                // Drain outgoing data from app -> smoltcp
                if !remove && !s.app_eof {
                    if let Some(ref mut rx) = s.from_app {
                        while s.pending_tx.len() < 32 * 1024 {
                            match rx.try_recv() {
                                Ok(chunk) => {
                                    s.pending_tx.extend(chunk);
                                    s.last_active = std_now;
                                }
                                Err(mpsc::error::TryRecvError::Empty) => break,
                                Err(mpsc::error::TryRecvError::Disconnected) => {
                                    s.app_eof = true;
                                    break;
                                }
                            }
                        }
                    }
                }
                if !remove && !s.pending_tx.is_empty() && sock_ref.can_send() {
                    let (front, _) = s.pending_tx.as_slices();
                    if front.is_empty() {
                        s.pending_tx.make_contiguous();
                    }
                    let (front, _) = s.pending_tx.as_slices();
                    if let Ok(sent) = sock_ref.send_slice(front) {
                        if sent > 0 {
                            s.pending_tx.drain(..sent);
                            s.last_active = std_now;
                        }
                    }
                }
                if !remove && s.app_eof && s.pending_tx.is_empty() && !s.closed_sent {
                    sock_ref.close();
                    s.closed_sent = true;
                    s.closing_since = Some(std_now);
                }

                // Evict closed, stuck-closing, or long-idle sockets
                if !remove {
                    if state == TcpState::Closed {
                        remove = true;
                    } else if let Some(since) = s.closing_since {
                        if std_now.duration_since(since) >= TCP_CLOSING_TIMEOUT {
                            sock_ref.abort();
                            remove = true;
                        }
                    } else if s.connect_reply.is_none()
                        && std_now.duration_since(s.last_active) >= TCP_IDLE_TIMEOUT
                    {
                        sock_ref.abort();
                        remove = true;
                    }
                }
            }

            if remove {
                let s = tcp_sessions.swap_remove(idx);
                sockets.remove(s.handle);
            } else {
                idx += 1;
            }
        }

        // Flush any TCP packets generated while servicing sessions
        iface.poll(smol_now(epoch), &mut dev, &mut sockets);
        while let Some(pkt) = dev.tx_queue.pop_front() {
            send_wg_ip_packet(&sock, &mut tun, &mut pending_tx, pkt).await;
        }

        // Compute next smoltcp timer wake delay
        let poll_wait = iface
            .poll_delay(smol_now(epoch), &sockets)
            .map(|d| Duration::from_millis(d.total_millis().clamp(1, 200)))
            .unwrap_or_else(|| {
                if tcp_sessions.is_empty() {
                    Duration::from_millis(500)
                } else {
                    Duration::from_millis(25)
                }
            });

        tokio::select! {
            _ = wake.notified() => {}
            _ = tokio::time::sleep(poll_wait) => {}
            _ = maintenance.tick() => {
                // Handshake retry if packets or TCP connects are waiting
                let has_waiters = !pending_tx.is_empty()
                    || tcp_sessions.iter().any(|s| s.connect_reply.is_some());
                if !tun.has_active_session() && has_waiters
                    && !tun.handshake_in_flight_recently(Duration::from_secs(2))
                {
                    if let Ok(init) = tun.create_handshake_init() {
                        let _ = sock.send(&init).await;
                    }
                }
                // Periodic 120s rekey while active
                if tun.has_active_session()
                    && tun.needs_handshake()
                    && !tun.handshake_in_flight_recently(Duration::from_secs(5))
                {
                    if let Ok(init) = tun.create_handshake_init() {
                        let _ = sock.send(&init).await;
                    }
                }
                // Keepalive
                if keepalive_secs > 0
                    && tun.has_active_session()
                    && tun.last_sent_elapsed() >= Duration::from_secs(keepalive_secs)
                {
                    if let Ok(ka) = tun.encrypt_transport(&[]) {
                        let _ = sock.send(&ka).await;
                    }
                }
                // Warn if handshake seems unresponsive while traffic is active
                if has_waiters && tun.last_received_elapsed() > Duration::from_secs(30) {
                    log_debug!("wireguard", "[{tag}] waiting for peer handshake response");
                }
            }
            recv_res = sock.recv(&mut udp_buf) => {
                match recv_res {
                    Ok(n) => {
                        match tun.handle_incoming(&udp_buf[..n]) {
                            Ok(WgRecvAction::HandshakeComplete) => {
                                log_info!("wireguard", "[{tag}] Noise_IKpsk2 handshake complete");
                                while let Some(pkt) = pending_tx.pop_front() {
                                    if let Ok(wire) = tun.encrypt_transport(&pkt) {
                                        let _ = sock.send(&wire).await;
                                    }
                                }
                            }
                            Ok(WgRecvAction::CookieUpdated) => {
                                log_debug!("wireguard", "[{tag}] received cookie reply; retrying handshake");
                                if let Ok(init) = tun.create_handshake_init() {
                                    let _ = sock.send(&init).await;
                                }
                            }
                            Ok(WgRecvAction::IpPacket(ip_pkt)) => {
                                let mut delivered_udp = false;
                                if let Some((_src, _dst, IpProtocol::Udp, payload)) = parse_ip_packet(&ip_pkt) {
                                    if let Ok(udp_pkt) = UdpPacket::new_checked(payload) {
                                        let dport = udp_pkt.dst_port();
                                        if let Some(tx) = udp_sessions.get(&dport) {
                                            let _ = tx.try_send(udp_pkt.payload().to_vec());
                                            delivered_udp = true;
                                        }
                                    }
                                }
                                if !delivered_udp {
                                    dev.rx_queue.push_back(ip_pkt);
                                }
                            }
                            Ok(WgRecvAction::Keepalive) => {}
                            Err(e) => {
                                log_debug!("wireguard", "[{tag}] ignored/invalid packet: {}", format_error_chain(&e));
                            }
                        }
                    }
                    Err(e) => {
                        log_warn!("wireguard", "[{tag}] UDP recv error: {e}");
                    }
                }
            }
            cmd_opt = cmd_rx.recv() => {
                let Some(cmd) = cmd_opt else {
                    break;
                };
                match cmd {
                    WgCmd::ConnectTcp { dst, reply } => {
                        if tcp_sessions.len() >= MAX_TCP_SESSIONS {
                            let _ = reply.send(Err(anyhow!("WireGuard max TCP sessions ({MAX_TCP_SESSIONS}) reached")));
                            continue;
                        }
                        let local_ip = match local_addrs.local_ip_for(dst.ip()) {
                            Ok(ip) => ip,
                            Err(e) => {
                                let _ = reply.send(Err(e));
                                continue;
                            }
                        };
                        let local_port = alloc_ephemeral_port(&mut next_port, &udp_sessions);
                        let mut sock = tcp::Socket::new(
                            SocketBuffer::new(vec![0u8; 64 * 1024]),
                            SocketBuffer::new(vec![0u8; 64 * 1024]),
                        );
                        sock.set_keep_alive(Some(smoltcp::time::Duration::from_secs(30)));
                        sock.set_timeout(Some(smoltcp::time::Duration::from_secs(60)));
                        let remote_ep = IpEndpoint::new(to_smol_ip(dst.ip()), dst.port());
                        let local_ep = IpEndpoint::new(to_smol_ip(local_ip), local_port);
                        if let Err(e) = sock.connect(iface.context(), remote_ep, local_ep) {
                            let _ = reply.send(Err(anyhow!("smoltcp WireGuard connect failed: {e:?}")));
                            continue;
                        }
                        let handle = sockets.add(sock);
                        let now_i = StdInstant::now();
                        tcp_sessions.push(TcpSession {
                            handle,
                            dst,
                            connect_reply: Some(reply),
                            from_app: None,
                            to_app: None,
                            pending_tx: VecDeque::new(),
                            app_eof: false,
                            closed_sent: false,
                            created_at: now_i,
                            last_active: now_i,
                            closing_since: None,
                        });
                    }
                    WgCmd::BindUdp { dst, reply } => {
                        if udp_sessions.len() >= MAX_UDP_SESSIONS {
                            let _ = reply.send(Err(anyhow!("WireGuard max UDP sessions ({MAX_UDP_SESSIONS}) reached")));
                            continue;
                        }
                        if let Err(e) = local_addrs.local_ip_for(dst.ip()) {
                            let _ = reply.send(Err(e));
                            continue;
                        }
                        let local_port = alloc_ephemeral_port(&mut next_port, &udp_sessions);
                        let (tx, rx) = mpsc::channel::<Vec<u8>>(32);
                        udp_sessions.insert(local_port, tx);
                        let conn: BoxPacketConn = Box::new(WgUdpConn {
                            local_port,
                            dst,
                            cmd_tx: cmd_tx_weak.clone(),
                            rx: AsyncMutex::new(rx),
                        });
                        let _ = reply.send(Ok(conn));
                    }
                    WgCmd::SendUdp { local_port, dst, payload } => {
                        if let Ok(local_ip) = local_addrs.local_ip_for(dst.ip()) {
                            if let Some(ip_pkt) = build_udp_ip_packet(local_ip, local_port, dst.ip(), dst.port(), &payload) {
                                send_wg_ip_packet(&sock, &mut tun, &mut pending_tx, ip_pkt).await;
                            }
                        }
                    }
                    WgCmd::CloseUdp { local_port } => {
                        udp_sessions.remove(&local_port);
                    }
                }
            }
        }
    }
}

/// Build a minimal RFC 1035 DNS query for `qtype` (1 = A, 28 = AAAA).
fn build_dns_query(tx_id: u16, host: &str, qtype: u16) -> Result<Vec<u8>> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00]); // RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0

    for label in host.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            bail!("invalid DNS label '{label}' in '{host}'");
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    Ok(pkt)
}

fn skip_dns_name(pkt: &[u8], mut pos: usize) -> Result<usize> {
    let mut jumps = 0usize;
    loop {
        if pos >= pkt.len() {
            bail!("truncated DNS name");
        }
        let b = pkt[pos];
        if b == 0 {
            return Ok(pos + 1);
        }
        if (b & 0xC0) == 0xC0 {
            if pos + 2 > pkt.len() {
                bail!("truncated DNS compression pointer");
            }
            return Ok(pos + 2);
        }
        if (b & 0xC0) != 0 {
            bail!("invalid DNS label tag {b:#x}");
        }
        pos += 1 + (b as usize);
        jumps += 1;
        if jumps > 128 {
            bail!("DNS name loop");
        }
    }
}

/// Extract the first A (qtype=1) or AAAA (qtype=28) record from a DNS response.
fn parse_dns_response_ip(pkt: &[u8], expected_tx_id: u16, want_v6: bool) -> Result<Option<IpAddr>> {
    if pkt.len() < 12 {
        bail!("DNS response too short");
    }
    let tx_id = u16::from_be_bytes([pkt[0], pkt[1]]);
    if tx_id != expected_tx_id {
        bail!("DNS response tx_id mismatch");
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 4 > pkt.len() {
            bail!("truncated DNS question");
        }
        pos += 4;
    }

    let want_type: u16 = if want_v6 { 28 } else { 1 };
    let mut fallback: Option<IpAddr> = None;
    for _ in 0..ancount {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 10 > pkt.len() {
            bail!("truncated DNS answer header");
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rclass = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            bail!("truncated DNS answer rdata");
        }
        let rdata = &pkt[pos..pos + rdlen];
        pos += rdlen;

        if rclass == 1 {
            if rtype == 1 && rdlen == 4 {
                let ip = IpAddr::V4(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]));
                if want_type == 1 {
                    return Ok(Some(ip));
                }
                fallback.get_or_insert(ip);
            } else if rtype == 28 && rdlen == 16 {
                let arr: [u8; 16] = rdata.try_into().unwrap();
                let ip = IpAddr::V6(Ipv6Addr::from(arr));
                if want_type == 28 {
                    return Ok(Some(ip));
                }
                fallback.get_or_insert(ip);
            }
        }
    }
    Ok(fallback)
}

pub struct WireGuardOutbound {
    tag: String,
    endpoint: SocketAddr,
    private_key: [u8; 32],
    peer_public_key: [u8; 32],
    psk: Option<[u8; 32]>,
    reserved: [u8; 3],
    local_addrs: WgLocalAddrs,
    mtu: usize,
    keepalive_secs: u64,
    bind_iface: Option<String>,
    runtime: OnceCell<WgHandle>,
    dns_cache: AsyncMutex<HashMap<String, (IpAddr, StdInstant)>>,
}

impl WireGuardOutbound {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tag: String,
        endpoint: SocketAddr,
        private_key_b64: &str,
        peer_public_key_b64: &str,
        psk_b64: Option<&str>,
        reserved: [u8; 3],
        local_address: &[String],
        mtu: u16,
        keepalive_secs: u64,
        bind_iface: Option<String>,
    ) -> Result<Self> {
        let private_key = decode_wg_key(private_key_b64, "private_key")?;
        let peer_public_key = decode_wg_key(peer_public_key_b64, "peer_public_key")?;
        let psk = match psk_b64.map(str::trim).filter(|s| !s.is_empty()) {
            Some(p) => Some(decode_wg_key(p, "pre_shared_key")?),
            None => None,
        };
        let local_addrs = WgLocalAddrs::parse_list(local_address)?;
        let mtu = (mtu as usize).clamp(576, 1500);
        Ok(Self {
            tag,
            endpoint,
            private_key,
            peer_public_key,
            psk,
            reserved,
            local_addrs,
            mtu,
            keepalive_secs,
            bind_iface,
            runtime: OnceCell::new(),
            dns_cache: AsyncMutex::new(HashMap::new()),
        })
    }

    async fn ensure_runtime(&self) -> Result<&WgHandle> {
        self.runtime
            .get_or_try_init(|| async {
                let sock = bind_udp(self.endpoint.is_ipv6(), self.bind_iface.as_deref()).await?;
                sock.connect(self.endpoint).await.with_context(|| {
                    format!(
                        "WireGuard '{}': connecting UDP socket to {}",
                        self.tag, self.endpoint
                    )
                })?;
                let tun = WireGuardTunnel::new(
                    self.private_key,
                    self.peer_public_key,
                    self.psk,
                    self.reserved,
                );
                let (cmd_tx, cmd_rx) = mpsc::channel::<WgCmd>(128);
                let task = tokio::spawn(run_wg_actor(
                    self.tag.clone(),
                    sock,
                    tun,
                    self.local_addrs,
                    self.mtu,
                    self.keepalive_secs,
                    cmd_rx,
                    cmd_tx.clone(),
                ));
                Ok(WgHandle {
                    cmd_tx,
                    _task: task,
                })
            })
            .await
    }

    async fn bind_udp_ip(&self, dst: SocketAddr) -> Result<BoxPacketConn> {
        let rt = self.ensure_runtime().await?;
        let (tx, rx) = oneshot::channel();
        rt.cmd_tx
            .send(WgCmd::BindUdp { dst, reply: tx })
            .await
            .map_err(|_| anyhow!("WireGuard '{}' runtime stopped", self.tag))?;
        rx.await
            .map_err(|_| anyhow!("WireGuard '{}' UDP bind canceled", self.tag))?
    }

    async fn resolve_target(&self, target: &TargetAddr) -> Result<SocketAddr> {
        match target {
            TargetAddr::Ip(sa) => Ok(*sa),
            TargetAddr::Domain(host, port) => {
                if let Ok(ip) = host.parse::<IpAddr>() {
                    return Ok(SocketAddr::new(ip, *port));
                }
                let key = host.to_ascii_lowercase();
                {
                    let cache = self.dns_cache.lock().await;
                    if let Some(&(ip, ts)) = cache.get(&key) {
                        if ts.elapsed() < DNS_CACHE_TTL {
                            return Ok(SocketAddr::new(ip, *port));
                        }
                    }
                }

                // Resolve via DNS-over-UDP inside the WireGuard tunnel itself (anti-poisoning).
                let want_v6 = self.local_addrs.v4.is_none();
                let qtype: u16 = if want_v6 { 28 } else { 1 };
                let dns_servers: &[SocketAddr] = if want_v6 {
                    &[
                        SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)), 53),
                        SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888)), 53),
                    ]
                } else {
                    &[
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53),
                    ]
                };

                let tx_id: u16 = rand::thread_rng().gen();
                let query = build_dns_query(tx_id, host, qtype)?;
                for &dns_sa in dns_servers {
                    if let Ok(udp) = self.bind_udp_ip(dns_sa).await {
                        if udp.send(&query).await.is_ok() {
                            if let Ok(Ok(resp)) =
                                tokio::time::timeout(Duration::from_secs(4), udp.recv()).await
                            {
                                if let Ok(Some(ip)) = parse_dns_response_ip(&resp, tx_id, want_v6) {
                                    let mut cache = self.dns_cache.lock().await;
                                    if cache.len() >= 1024 {
                                        cache.clear();
                                    }
                                    cache.insert(key, (ip, StdInstant::now()));
                                    return Ok(SocketAddr::new(ip, *port));
                                }
                            }
                        }
                    }
                }

                bail!(
                    "WireGuard '{}': DNS resolution through tunnel failed for '{host}'",
                    self.tag
                )
            }
        }
    }
}

#[async_trait]
impl Outbound for WireGuardOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn connect_tcp(&self, target: &TargetAddr) -> Result<BoxStream> {
        let dst = self.resolve_target(target).await?;
        let rt = self.ensure_runtime().await?;
        let (tx, rx) = oneshot::channel();
        rt.cmd_tx
            .send(WgCmd::ConnectTcp { dst, reply: tx })
            .await
            .map_err(|_| anyhow!("WireGuard '{}' runtime stopped", self.tag))?;
        rx.await
            .map_err(|_| anyhow!("WireGuard '{}' TCP connect canceled", self.tag))?
    }

    async fn connect_udp(&self, target: &TargetAddr) -> Result<BoxPacketConn> {
        let dst = self.resolve_target(target).await?;
        self.bind_udp_ip(dst).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_dual_stack_local_addresses() {
        let addrs = WgLocalAddrs::parse_list(&[
            "10.0.0.2/32".into(),
            "fd00:1234::2/128".into(),
        ])
        .unwrap();
        assert_eq!(addrs.v4, Some((Ipv4Addr::new(10, 0, 0, 2), 32)));
        assert!(addrs.v6.is_some());
    }

    #[test]
    fn dns_query_and_compressed_response_roundtrip() {
        let q = build_dns_query(0x1234, "example.com", 1).unwrap();
        assert_eq!(&q[0..2], &[0x12, 0x34]);

        // Build matching compressed A-record response (198.51.100.42)
        let mut resp = q.clone();
        resp[2] = 0x81; // QR=1, RD=1
        resp[3] = 0x80; // RA=1
        resp[6..8].copy_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
        resp.extend_from_slice(&[0xC0, 0x0C]); // pointer to offset 12 ("example.com")
        resp.extend_from_slice(&1u16.to_be_bytes()); // TYPE=A
        resp.extend_from_slice(&1u16.to_be_bytes()); // CLASS=IN
        resp.extend_from_slice(&60u32.to_be_bytes()); // TTL=60
        resp.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH=4
        resp.extend_from_slice(&[198, 51, 100, 42]);

        let ip = parse_dns_response_ip(&resp, 0x1234, false).unwrap();
        assert_eq!(ip, Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))));
    }
}
