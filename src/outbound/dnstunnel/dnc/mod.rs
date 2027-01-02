//! 100% pure-Rust DNC (DNS-over-DNS Multiplexed Tunnel) client outbound —
//! wire-compatible with `xChunkBase/dnc` (`dnc-server`):
//! - 1-RTT Elligator-2 X25519 handshake + BLAKE2b-256 KDF + optional 32-byte PSK
//! - ChaCha20-DJB header masking + truncated (8B) / full (16B) ChaCha20-Poly1305 AEAD
//! - Base36 (recursive UDP/TCP) & Base62 (direct UDP) QNAME encoding, Turbo & Stealth labels
//! - All 4 downstream RR carriers (`txt`, `txt-ascii`, `aaaa`, `a`)
//! - Multi-resolver swarm with per-path BBR/RRL congestion control & automatic failover
//! - Pipelined RFC 7766 TCP/53 transport support (`tcp_resolver`)
//! - QUIC-varint stream multiplexing (`OPEN`/`OPENED`/`STREAM`/`MAX_STREAM`/`RESET`),
//!   ACK/LOST selective retransmit, and GF(2^8) RLNC FEC repair decoding.

pub mod crypto;
pub mod dns;
pub mod fakeip;
pub mod frames;
pub mod hunter;

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use rand::{Rng, RngCore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot, Mutex as AsyncMutex};

use crate::common::{bind_udp, dial_tcp, BoxPacketConn, BoxStream, ManagedStream, TargetAddr};
use crate::outbound::Outbound;
use crate::{log_debug, log_info, log_warn};

use crypto::{
    hs_client_finish, hs_client_init, open_downstream, parse_hex_key32, seal_upstream,
    DncHsClientState, DncIdentity, DncSessionCrypto, DNC_MASKED_UP_HDR_LEN, DNC_MAX_PATHS,
};
use dns::{
    build_query, max_upstream_bytes, parse_answer, DncCarrier, DncEncoding, DncLabelMode,
    DNC_DEFAULT_EDNS_SIZE, DNC_RCODE_NOERROR, DNC_TCP_EDNS_SIZE,
};
use fakeip::FakeIpPool;
use frames::{
    decode_frames, pack_up_ctrl, put_fr_ack, put_fr_max_stream, put_fr_open, put_fr_reset,
    put_fr_stream, varint_len, AckSet, DncFrame, FrOpen, RlncDecoder, DNC_ATYP_DOMAIN,
    DNC_ATYP_IPV4, DNC_ATYP_IPV6,
};
use hunter::DncHunter;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(25);
const STREAM_RX_WINDOW: u64 = 256 * 1024;
const STREAM_TX_BUF_CAP: usize = 256 * 1024;
const TICK_INTERVAL_MS: u64 = 15;
const STALE_SESSION_US: u64 = 15_000_000;

// ============================================================================
// 1. Per-Path Congestion Control (matches `dnc_cc.c`)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CcState {
    Startup,
    Cruise,
    Probe,
    Drain,
}

#[derive(Debug, Clone)]
struct PathCc {
    state: CcState,
    has_rtt: bool,
    srtt_us: u64,
    rttvar_us: u64,
    min_rtt_us: u64,
    min_rtt_ts_us: u64,
    rate_qps: f64,
    min_qps: f64,
    max_qps: f64,
    delivered_qps: f64,
    rrl_ceiling_qps: f64,
    rrl_learn_ts_us: u64,
    cwnd_q: f64,
    inflight_q: u32,
    delivery_win_start_us: u64,
    delivery_win_acked: u32,
    next_send_us: u64,
    last_cut_us: u64,
    state_ts_us: u64,
    loss_window: u32,
    loss_samples: u8,
    consec_losses: u32,
    last_ack_us: u64,
    suspended_until_us: u64,
}

impl PathCc {
    fn new(init_qps: f64, max_qps: f64, now_us: u64) -> Self {
        let min_qps = 4.0;
        let max_qps = if max_qps >= 8.0 { max_qps } else { 500.0 };
        let rate_qps = init_qps.clamp(min_qps, max_qps);
        Self {
            state: CcState::Startup,
            has_rtt: false,
            srtt_us: 120_000,
            rttvar_us: 60_000,
            min_rtt_us: 120_000,
            min_rtt_ts_us: now_us,
            rate_qps,
            min_qps,
            max_qps,
            delivered_qps: rate_qps,
            rrl_ceiling_qps: 0.0,
            rrl_learn_ts_us: 0,
            cwnd_q: 32.0,
            inflight_q: 0,
            delivery_win_start_us: now_us,
            delivery_win_acked: 0,
            next_send_us: now_us,
            last_cut_us: 0,
            state_ts_us: now_us,
            loss_window: 0,
            loss_samples: 0,
            consec_losses: 0,
            last_ack_us: now_us,
            suspended_until_us: 0,
        }
    }

    fn loss_rate(&self) -> f64 {
        if self.loss_samples == 0 {
            return 0.0;
        }
        let mask = if self.loss_samples >= 32 {
            u32::MAX
        } else {
            (1u32 << self.loss_samples) - 1
        };
        ((self.loss_window & mask).count_ones() as f64) / (self.loss_samples as f64)
    }

    fn rto_us(&self) -> u64 {
        if !self.has_rtt {
            return 750_000;
        }
        let var = (self.rttvar_us * 4).max(100_000);
        (self.srtt_us + var).clamp(250_000, 5_000_000)
    }

    fn can_send(&self, now_us: u64) -> bool {
        if now_us < self.suspended_until_us {
            return false;
        }
        let slack = if self.rate_qps >= 60.0 { 1500 } else { 0 };
        if now_us + slack < self.next_send_us {
            return false;
        }
        let cap = (self.cwnd_q as u32).max(2);
        self.inflight_q < cap
    }

    fn on_send(&mut self, now_us: u64, jitter_byte: u8) {
        self.inflight_q = self.inflight_q.saturating_add(1);
        let base_interval = 1_000_000.0 / self.rate_qps.clamp(self.min_qps, self.max_qps);
        let j = 0.90 + ((jitter_byte as f64) / 255.0) * 0.20;
        let step_us = ((base_interval * j) as u64).max(100);
        if self.next_send_us < now_us {
            self.next_send_us = now_us + step_us;
        } else {
            self.next_send_us += step_us;
        }
    }

    fn update_cwnd(&mut self) {
        let rtt_sec = ((self.srtt_us as f64) * 1e-6).max(0.015);
        self.cwnd_q = (self.rate_qps * rtt_sec * 1.5 + 4.0).clamp(4.0, 192.0);
    }

    fn on_ack(&mut self, mut rtt_us: u64, now_us: u64, active_traffic: bool) {
        self.inflight_q = self.inflight_q.saturating_sub(1);
        self.consec_losses = 0;
        self.last_ack_us = now_us;
        self.loss_window <<= 1;
        if self.loss_samples < 32 {
            self.loss_samples += 1;
        }
        if rtt_us < 1000 {
            rtt_us = 1000;
        }
        if !self.has_rtt {
            self.has_rtt = true;
            self.srtt_us = rtt_us;
            self.rttvar_us = rtt_us / 2;
            self.min_rtt_us = rtt_us;
            self.min_rtt_ts_us = now_us;
        } else {
            let diff = rtt_us.abs_diff(self.srtt_us);
            self.rttvar_us = (3 * self.rttvar_us + diff) / 4;
            self.srtt_us = (7 * self.srtt_us + rtt_us) / 8;
            if rtt_us <= self.min_rtt_us || now_us.saturating_sub(self.min_rtt_ts_us) > 10_000_000 {
                self.min_rtt_us = rtt_us;
                self.min_rtt_ts_us = now_us;
            }
        }
        if !active_traffic {
            return;
        }

        let idle_gap = now_us.saturating_sub(self.delivery_win_start_us);
        if self.delivery_win_acked == 0 && idle_gap > self.srtt_us * 2 + 150_000 {
            self.delivery_win_start_us = now_us;
        }
        self.delivery_win_acked += 1;
        let win_dt = now_us.saturating_sub(self.delivery_win_start_us);
        let min_win = self.srtt_us.max(150_000);
        if win_dt >= min_win {
            let inst_qps = (self.delivery_win_acked as f64) * 1_000_000.0 / (win_dt as f64);
            if inst_qps >= self.delivered_qps || self.loss_samples <= 12 {
                self.delivered_qps = inst_qps;
            } else {
                self.delivered_qps = 0.55 * self.delivered_qps + 0.45 * inst_qps;
            }
            if self.rrl_ceiling_qps > 0.0 && inst_qps > self.rrl_ceiling_qps * 1.02 {
                self.rrl_ceiling_qps = inst_qps;
                self.rrl_learn_ts_us = now_us;
            }
            self.delivery_win_acked = 0;
            self.delivery_win_start_us = now_us;
        }

        let q_delay = self.srtt_us.saturating_sub(self.min_rtt_us);
        let delay_target = self.min_rtt_us.max(120_000);
        let loss = self.loss_rate();

        if q_delay > delay_target * 2 && now_us.saturating_sub(self.last_cut_us) > self.srtt_us {
            let floor = if loss < 0.05 && self.delivered_qps > self.min_qps {
                self.delivered_qps * 0.85
            } else {
                self.min_qps
            };
            self.rate_qps = (self.rate_qps * 0.90).clamp(floor, self.max_qps);
            self.last_cut_us = now_us;
            self.state = CcState::Cruise;
            self.update_cwnd();
            return;
        }

        if self.rrl_ceiling_qps > 0.0 && now_us.saturating_sub(self.rrl_learn_ts_us) > 6_000_000 {
            self.rrl_ceiling_qps = 0.0;
        }
        let soft_cap = if self.rrl_ceiling_qps > 0.0 {
            self.rrl_ceiling_qps * 0.96
        } else {
            self.max_qps
        };

        match self.state {
            CcState::Startup => {
                if self.rrl_ceiling_qps > 0.0 && self.rate_qps >= soft_cap * 0.96 {
                    self.state = CcState::Cruise;
                    self.state_ts_us = now_us;
                } else {
                    let inc = 1.0 / self.cwnd_q.max(1.0);
                    self.rate_qps = (self.rate_qps * (1.0 + inc)).clamp(self.min_qps, soft_cap);
                    if self.rate_qps >= soft_cap * 0.98 {
                        self.state = CcState::Cruise;
                        self.state_ts_us = now_us;
                    }
                }
            }
            CcState::Cruise => {
                if loss < 0.16 && q_delay <= delay_target {
                    let add = 4.0 / self.cwnd_q.max(1.0);
                    self.rate_qps = (self.rate_qps + add).clamp(self.min_qps, soft_cap);
                }
                if loss < 0.15 && now_us.saturating_sub(self.state_ts_us) > 1_500_000 {
                    self.state = CcState::Probe;
                    self.state_ts_us = now_us;
                    self.rate_qps = (self.rate_qps * 1.25).clamp(self.min_qps, self.max_qps);
                }
            }
            CcState::Probe => {
                if now_us.saturating_sub(self.state_ts_us) > self.srtt_us * 2 + 100_000 {
                    self.state = CcState::Cruise;
                    self.state_ts_us = now_us;
                }
            }
            CcState::Drain => {
                if now_us.saturating_sub(self.state_ts_us) > self.srtt_us {
                    self.state = CcState::Cruise;
                    self.state_ts_us = now_us;
                }
            }
        }
        self.update_cwnd();
    }

    fn on_loss(&mut self, now_us: u64) {
        self.inflight_q = self.inflight_q.saturating_sub(1);
        self.consec_losses += 1;
        self.loss_window = (self.loss_window << 1) | 1;
        if self.loss_samples < 32 {
            self.loss_samples += 1;
        }
        let loss = self.loss_rate();
        let rto = self.rto_us();

        if self.consec_losses >= 6 && now_us.saturating_sub(self.last_ack_us) > 2_000_000 {
            let shift = (self.consec_losses - 6).min(4);
            let backoff = (1_000_000u64 << shift).min(15_000_000);
            self.suspended_until_us = now_us + backoff;
            self.rate_qps = (self.rate_qps * 0.5).clamp(self.min_qps, self.max_qps);
            self.cwnd_q = 2.0;
            self.state = CcState::Drain;
            return;
        }

        let rate_overshoot = self.loss_samples >= 16
            && self.delivered_qps >= self.min_qps
            && loss >= 0.18
            && self.rate_qps > self.delivered_qps * 1.35;
        let rrl_triggered = (self.loss_samples >= 20 && loss >= 0.22) || rate_overshoot;
        let burst_loss = self.consec_losses >= 4;

        if (rrl_triggered || burst_loss) && now_us.saturating_sub(self.last_cut_us) >= rto / 2 {
            let q_delay = self.srtt_us.saturating_sub(self.min_rtt_us);
            if rrl_triggered && q_delay < 40_000 && self.delivered_qps >= self.min_qps {
                let wall = if self.delivered_qps > self.rrl_ceiling_qps {
                    self.delivered_qps
                } else {
                    0.7 * self.rrl_ceiling_qps + 0.3 * self.delivered_qps
                };
                self.rrl_ceiling_qps = wall;
                self.rrl_learn_ts_us = now_us;
                self.rate_qps = (wall * 0.96).clamp(self.min_qps, self.max_qps);
            } else {
                self.rate_qps = (self.rate_qps * 0.88).clamp(self.min_qps, self.max_qps);
            }
            self.last_cut_us = now_us;
            self.state = CcState::Drain;
            self.state_ts_us = now_us;
            self.update_cwnd();
        }
    }
}

// ============================================================================
// 2. Swarm Path & Reliable TX / Stream State
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PathTransport {
    UdpRecursive,
    UdpDirect,
    TcpDns,
}

#[derive(Debug, Clone)]
struct SwarmPath {
    id: u8,
    addr: SocketAddr,
    transport: PathTransport,
    encoding: DncEncoding,
    edns_size: u16,
    max_down_bytes: u16,
    cc: PathCc,
}

#[derive(Debug, Clone)]
enum ReliableItem {
    Open(FrOpen),
    Reset { stream_id: u32, err_code: u32 },
    MaxStream { stream_id: u32, max_off: u64 },
    Stream { stream_id: u32, offset: u64, fin: bool, data: Vec<u8> },
}

struct InflightQuery {
    up_pn: u64,
    path_id: u8,
    sent_us: u64,
    is_poll: bool,
    items: Vec<ReliableItem>,
}

struct LocalStream {
    tx_buf: VecDeque<u8>,
    tx_offset: u64,
    tx_eof_local: bool,
    tx_fin_sent: bool,
    peer_max_off: u64,

    rx_next_off: u64,
    rx_ooo: BTreeMap<u64, Vec<u8>>,
    rx_fin_off: Option<u64>,
    rx_max_sent: u64,
    rx_tx: Option<mpsc::Sender<Vec<u8>>>,
}

impl LocalStream {
    fn new(rx_tx: mpsc::Sender<Vec<u8>>) -> Self {
        Self {
            tx_buf: VecDeque::new(),
            tx_offset: 0,
            tx_eof_local: false,
            tx_fin_sent: false,
            peer_max_off: STREAM_RX_WINDOW,
            rx_next_off: 0,
            rx_ooo: BTreeMap::new(),
            rx_fin_off: None,
            rx_max_sent: STREAM_RX_WINDOW,
            rx_tx: Some(rx_tx),
        }
    }

    fn has_sendable_tx(&self) -> bool {
        if !self.tx_buf.is_empty() && self.tx_offset < self.peer_max_off {
            return true;
        }
        self.tx_eof_local && self.tx_buf.is_empty() && !self.tx_fin_sent
    }

    fn push_rx_chunk(&mut self, offset: u64, data: Vec<u8>, fin: bool) -> (Vec<Vec<u8>>, bool) {
        let mut ready = Vec::new();
        let data_len = data.len() as u64;
        if !data.is_empty() {
            let end = offset.saturating_add(data_len);
            if end > self.rx_next_off {
                if offset <= self.rx_next_off {
                    let skip = (self.rx_next_off - offset) as usize;
                    let slice = data[skip..].to_vec();
                    self.rx_next_off += slice.len() as u64;
                    ready.push(slice);
                } else {
                    self.rx_ooo.entry(offset).or_insert(data);
                }
            }
        }
        if fin {
            let fin_end = offset.saturating_add(data_len);
            self.rx_fin_off = Some(fin_end);
        }
        // Drain contiguous OOO segments
        loop {
            let next_key = match self.rx_ooo.keys().next().copied() {
                Some(k) if k <= self.rx_next_off => k,
                _ => break,
            };
            let seg = self.rx_ooo.remove(&next_key).unwrap();
            let seg_end = next_key.saturating_add(seg.len() as u64);
            if seg_end > self.rx_next_off {
                let skip = (self.rx_next_off - next_key) as usize;
                let slice = seg[skip..].to_vec();
                self.rx_next_off += slice.len() as u64;
                ready.push(slice);
            }
        }
        let reached_fin = self
            .rx_fin_off
            .map(|fin_off| self.rx_next_off >= fin_off)
            .unwrap_or(false);
        (ready, reached_fin)
    }
}

enum EngineCmd {
    OpenStream {
        target: TargetAddr,
        reply: oneshot::Sender<Result<BoxStream>>,
    },
    StreamWrite {
        stream_id: u32,
        data: Vec<u8>,
    },
    StreamEof {
        stream_id: u32,
    },
    StreamAbort {
        stream_id: u32,
    },
}

// ============================================================================
// 3. Engine Core Loop
// ============================================================================

struct EngineConfig {
    tag: String,
    identity: DncIdentity,
    domains: Vec<String>,
    paths: Vec<SwarmPath>,
    carrier: DncCarrier,
    label_mode: DncLabelMode,
    bind_iface: Option<String>,
    hunt: bool,
    scan_cidrs: Vec<String>,
    pps: f64,
    cache_path: Option<String>,
    tui: bool,
}

struct EngineState {
    cfg: EngineConfig,
    start: Instant,
    session_ready: bool,
    hs_state: Option<DncHsClientState>,
    hs_dns_id: u16,
    hs_last_sent_us: u64,
    hs_waiters: Vec<(TargetAddr, oneshot::Sender<Result<BoxStream>>)>,
    sc: Option<DncSessionCrypto>,
    rx_acks: AckSet,
    rlnc_decs: HashMap<u32, RlncDecoder>,
    inflight_by_dns_id: HashMap<u16, InflightQuery>,
    unacked_by_pn: HashMap<u64, Vec<ReliableItem>>,
    ctrl_queue: VecDeque<ReliableItem>,
    retx_queue: VecDeque<ReliableItem>,
    streams: HashMap<u32, LocalStream>,
    stream_rr: usize,
    next_stream_id: u32,
    zone_rr: usize,
    path_rr: usize,
    remote_backlog: u8,
    last_activity_us: u64,
    last_poll_us: u64,
    last_tui_us: u64,
    stat_rx_bytes: u64,
    rlnc_repairs_solved: u32,
    cmd_tx: mpsc::Sender<EngineCmd>,
    tcp_dns_tx: Option<mpsc::Sender<Vec<u8>>>,
}

impl EngineState {
    fn now_us(&self) -> u64 {
        self.start.elapsed().as_micros() as u64
    }

    fn next_zone(&mut self) -> &str {
        let idx = self.zone_rr % self.cfg.domains.len();
        self.zone_rr = self.zone_rr.wrapping_add(1);
        &self.cfg.domains[idx]
    }

    fn pick_path(&mut self, now_us: u64) -> Option<usize> {
        let n = self.cfg.paths.len();
        if n == 0 {
            return None;
        }
        let mut best: Option<(usize, f64)> = None;
        for off in 0..n {
            let idx = (self.path_rr + off) % n;
            let p = &self.cfg.paths[idx];
            if !p.cc.can_send(now_us) {
                continue;
            }
            if p.transport == PathTransport::TcpDns && self.tcp_dns_tx.is_none() {
                continue;
            }
            let loss_penalty = 1.0 - p.cc.loss_rate().min(0.8);
            let score = p.cc.rate_qps * loss_penalty / (p.cc.srtt_us.max(10_000) as f64);
            if best.map(|(_, s)| score > s).unwrap_or(true) {
                best = Some((idx, score));
            }
        }
        if let Some((idx, _)) = best {
            self.path_rr = (idx + 1) % n;
            Some(idx)
        } else {
            None
        }
    }

    fn open_stream_now(&mut self, target: TargetAddr) -> Result<BoxStream> {
        let stream_id = self.next_stream_id;
        self.next_stream_id = self.next_stream_id.wrapping_add(1);
        if self.next_stream_id == 0 {
            self.next_stream_id = 1;
        }

        let (atyp, addr_bytes, port) = match &target {
            TargetAddr::Ip(sa) => match sa.ip() {
                IpAddr::V4(v4) => (DNC_ATYP_IPV4, v4.octets().to_vec(), sa.port()),
                IpAddr::V6(v6) => (DNC_ATYP_IPV6, v6.octets().to_vec(), sa.port()),
            },
            TargetAddr::Domain(dom, port) => {
                if dom.len() > 255 {
                    bail!("target domain exceeds 255 bytes");
                }
                (DNC_ATYP_DOMAIN, dom.as_bytes().to_vec(), *port)
            }
        };

        let (app_side, engine_side) = tokio::io::duplex(STREAM_TX_BUF_CAP);
        let (mut eng_r, mut eng_w) = tokio::io::split(engine_side);
        let (rx_tx, mut rx_rx) = mpsc::channel::<Vec<u8>>(128);

        // Writer task: pushes reassembled downstream bytes into app_side
        let writer_task = tokio::spawn(async move {
            while let Some(chunk) = rx_rx.recv().await {
                if eng_w.write_all(&chunk).await.is_err() {
                    break;
                }
            }
            let _ = eng_w.shutdown().await;
        });

        // Reader task: forwards app_side writes into engine command channel
        let cmd_tx = self.cmd_tx.clone();
        let reader_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                match eng_r.read(&mut buf).await {
                    Ok(0) => {
                        let _ = cmd_tx.send(EngineCmd::StreamEof { stream_id }).await;
                        break;
                    }
                    Ok(n) => {
                        if cmd_tx
                            .send(EngineCmd::StreamWrite {
                                stream_id,
                                data: buf[..n].to_vec(),
                            })
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    Err(_) => {
                        let _ = cmd_tx.send(EngineCmd::StreamAbort { stream_id }).await;
                        break;
                    }
                }
            }
        });

        self.streams.insert(stream_id, LocalStream::new(rx_tx));
        self.ctrl_queue.push_back(ReliableItem::Open(FrOpen {
            stream_id,
            atyp,
            addr: addr_bytes,
            port,
        }));

        Ok(Box::new(ManagedStream::new(
            app_side,
            vec![writer_task, reader_task],
        )))
    }

    fn reset_session(&mut self, reason: &str) {
        log_warn!("dnc", "[{}] resetting session: {reason}", self.cfg.tag);
        self.session_ready = false;
        self.hs_state = None;
        self.sc = None;
        self.rx_acks = AckSet::default();
        self.rlnc_decs.clear();
        self.inflight_by_dns_id.clear();
        self.unacked_by_pn.clear();
        self.ctrl_queue.clear();
        self.retx_queue.clear();
        self.streams.clear();
        self.remote_backlog = 0;
    }

    fn has_active_tx_or_streams(&self) -> bool {
        !self.ctrl_queue.is_empty()
            || !self.retx_queue.is_empty()
            || self.streams.values().any(|s| s.has_sendable_tx())
    }

    fn dispatch_frames(&mut self, frames: Vec<DncFrame>) {
        for fr in frames {
            match fr {
                DncFrame::Ack(ack) => {
                    for range in &ack.ranges {
                        let to_ack: Vec<u64> = self
                            .unacked_by_pn
                            .keys()
                            .copied()
                            .filter(|&pn| pn >= range.start && pn <= range.end)
                            .collect();
                        for pn in to_ack {
                            self.unacked_by_pn.remove(&pn);
                        }
                    }
                }
                DncFrame::Lost(lost) => {
                    for pn in lost.pns {
                        if let Some(items) = self.unacked_by_pn.remove(&pn) {
                            for it in items {
                                self.retx_queue.push_back(it);
                            }
                        }
                    }
                }
                DncFrame::Open(_) => {
                    // Server-to-client OPEN is unused in client mode
                }
                DncFrame::Opened { stream_id, status } => {
                    if status != 0 {
                        log_debug!("dnc", "[{}] remote rejected stream {stream_id} (status={status})", self.cfg.tag);
                        self.streams.remove(&stream_id);
                    }
                }
                DncFrame::MaxStream { stream_id, max_off } => {
                    if let Some(st) = self.streams.get_mut(&stream_id) {
                        if max_off > st.peer_max_off {
                            st.peer_max_off = max_off;
                        }
                    }
                }
                DncFrame::Reset { stream_id, .. } => {
                    self.streams.remove(&stream_id);
                }
                DncFrame::Stream(fs) => {
                    let mut send_max: Option<u64> = None;
                    let mut remove_stream = false;
                    if let Some(st) = self.streams.get_mut(&fs.stream_id) {
                        let (chunks, reached_fin) = st.push_rx_chunk(fs.offset, fs.data, fs.fin);
                        if let Some(ref tx) = st.rx_tx {
                            for c in chunks {
                                self.stat_rx_bytes = self.stat_rx_bytes.saturating_add(c.len() as u64);
                                if tx.try_send(c).is_err() {
                                    // Local reader closed or full; if closed, tear down
                                    if tx.is_closed() {
                                        remove_stream = true;
                                        break;
                                    }
                                }
                            }
                        }
                        if reached_fin {
                            // Drop sender after flushing final data chunks so local reader gets clean EOF
                            st.rx_tx = None;
                        }
                        if st.rx_next_off + STREAM_RX_WINDOW > st.rx_max_sent + (STREAM_RX_WINDOW / 3) {
                            let new_max = st.rx_next_off + STREAM_RX_WINDOW;
                            st.rx_max_sent = new_max;
                            send_max = Some(new_max);
                        }
                        if st.rx_tx.is_none() && st.tx_fin_sent {
                            remove_stream = true;
                        }
                    }
                    if remove_stream {
                        self.streams.remove(&fs.stream_id);
                    } else if let Some(max_off) = send_max {
                        self.ctrl_queue.push_back(ReliableItem::MaxStream {
                            stream_id: fs.stream_id,
                            max_off,
                        });
                    }
                }
                DncFrame::Rlnc(rlnc) => {
                    // Prune old RLNC generations to bound memory
                    if self.rlnc_decs.len() > 16 {
                        let keep_min = rlnc.gen_id.saturating_sub(12);
                        self.rlnc_decs.retain(|&gid, _| gid >= keep_min);
                    }
                    let dec = self
                        .rlnc_decs
                        .entry(rlnc.gen_id)
                        .or_insert_with(|| RlncDecoder::new(rlnc.gen_id, rlnc.k));

                    let mut inner_pkts = Vec::new();
                    if (rlnc.seed & 0x8000) != 0 {
                        let idx = (rlnc.seed & 0x1F) as usize;
                        if !dec.is_delivered(idx) {
                            dec.mark_delivered(idx);
                            inner_pkts.push(rlnc.data.clone());
                        }
                        if dec.add_systematic(idx, &rlnc.data) {
                            let rec = dec.take_recovered_packets();
                            self.rlnc_repairs_solved =
                                self.rlnc_repairs_solved.saturating_add(rec.len() as u32);
                            inner_pkts.extend(rec);
                        }
                    } else if dec.add_coded(rlnc.seed, &rlnc.data) {
                        let rec = dec.take_recovered_packets();
                        self.rlnc_repairs_solved =
                            self.rlnc_repairs_solved.saturating_add(rec.len() as u32);
                        inner_pkts.extend(rec);
                    }

                    for pkt in inner_pkts {
                        if let Ok(inner_frames) = decode_frames(&pkt) {
                            self.dispatch_frames(inner_frames);
                        }
                    }
                }
            }
        }
    }

    fn build_upstream_query(&mut self, path_idx: usize, now_us: u64) -> Option<(u16, Vec<u8>, bool)> {
        let tag_len = self.sc.as_ref()?.tag_len;
        let path = &self.cfg.paths[path_idx];
        let path_id = path.id;
        let encoding = path.encoding;
        let edns_size = path.edns_size;
        let ask_down = path.max_down_bytes;
        let zone = self.cfg.domains[self.zone_rr % self.cfg.domains.len()].clone();
        self.zone_rr = self.zone_rr.wrapping_add(1);

        let max_wire = max_upstream_bytes(&zone, encoding, self.cfg.label_mode);
        let crypto_oh = tag_len + DNC_MASKED_UP_HDR_LEN;
        if max_wire <= crypto_oh + 8 {
            return None;
        }
        let max_plain = max_wire - crypto_oh;

        let active_tx = self.has_active_tx_or_streams();
        let hold_cls: u8 = if active_tx || self.remote_backlog > 0 {
            0
        } else if !self.streams.is_empty() && now_us.saturating_sub(self.last_activity_us) < 5_000_000 {
            1
        } else {
            2
        };

        let mut plain = Vec::with_capacity(max_plain);
        plain.push(pack_up_ctrl(hold_cls, ask_down));

        // 1. Piggyback ACK frame if ready
        if let Some(ack) = self.rx_acks.build(now_us) {
            let saved = plain.len();
            if put_fr_ack(&mut plain, &ack).is_err() || plain.len() > max_plain {
                plain.truncate(saved);
            }
        }

        let mut reliable_items: Vec<ReliableItem> = Vec::new();
        let mut is_pure_poll = true;

        // 2. Pack queued control & retransmit items
        let pack_item = |plain: &mut Vec<u8>, item: &ReliableItem, is_last_hint: bool| -> bool {
            let saved = plain.len();
            let res = match item {
                ReliableItem::Open(op) => put_fr_open(plain, op),
                ReliableItem::Reset { stream_id, err_code } => put_fr_reset(plain, *stream_id, *err_code),
                ReliableItem::MaxStream { stream_id, max_off } => put_fr_max_stream(plain, *stream_id, *max_off),
                ReliableItem::Stream { stream_id, offset, fin, data } => {
                    put_fr_stream(plain, *stream_id, *offset, *fin, data, is_last_hint)
                }
            };
            if res.is_err() || plain.len() > max_plain {
                plain.truncate(saved);
                false
            } else {
                true
            }
        };

        while let Some(it) = self.ctrl_queue.front() {
            let fits = pack_item(&mut plain, it, false);
            if !fits {
                break;
            }
            let popped = self.ctrl_queue.pop_front().unwrap();
            if matches!(popped, ReliableItem::Open(_) | ReliableItem::Reset { .. }) {
                is_pure_poll = false;
            }
            reliable_items.push(popped);
        }

        while let Some(it) = self.retx_queue.front() {
            let fits = pack_item(&mut plain, it, false);
            if !fits {
                break;
            }
            let popped = self.retx_queue.pop_front().unwrap();
            is_pure_poll = false;
            reliable_items.push(popped);
        }

        // 3. Pack fresh STREAM data/FIN from active streams (round-robin)
        if !self.streams.is_empty() && plain.len() + 6 < max_plain {
            let mut sids: Vec<u32> = self.streams.keys().copied().collect();
            sids.sort_unstable();
            let n_sids = sids.len();
            for off in 0..n_sids {
                if plain.len() + 6 >= max_plain {
                    break;
                }
                let sid = sids[(self.stream_rr + off) % n_sids];
                let Some(st) = self.streams.get_mut(&sid) else {
                    continue;
                };
                if !st.has_sendable_tx() {
                    continue;
                }
                let hdr_oh = 1
                    + varint_len(sid as u64)
                    + if st.tx_offset > 0 { varint_len(st.tx_offset) } else { 0 };
                if plain.len() + hdr_oh > max_plain {
                    continue;
                }
                let avail_pkt = max_plain - plain.len() - hdr_oh;
                let flow_room = st.peer_max_off.saturating_sub(st.tx_offset) as usize;
                let take = st.tx_buf.len().min(avail_pkt).min(flow_room);

                let mut data = Vec::with_capacity(take);
                for _ in 0..take {
                    data.push(st.tx_buf.pop_front().unwrap());
                }
                let fin = st.tx_eof_local && st.tx_buf.is_empty() && !st.tx_fin_sent;
                if take == 0 && !fin {
                    continue;
                }
                let offset = st.tx_offset;
                st.tx_offset = st.tx_offset.saturating_add(take as u64);
                if fin {
                    st.tx_fin_sent = true;
                }

                // Always emit as last frame in packet (saves 1-2B length varint)
                if put_fr_stream(&mut plain, sid, offset, fin, &data, true).is_ok() {
                    is_pure_poll = false;
                    reliable_items.push(ReliableItem::Stream {
                        stream_id: sid,
                        offset,
                        fin,
                        data,
                    });
                    self.stream_rr = (self.stream_rr + off + 1) % n_sids;
                    break;
                }
            }
        }

        while plain.len() < 4 {
            plain.push(0x00);
        }

        let flags = (if is_pure_poll { 0x01 } else { 0x00 })
            | (if self.cfg.carrier == DncCarrier::TxtAscii { 0x02 } else { 0x00 });

        let sc = self.sc.as_mut()?;
        let (sealed, up_pn) = seal_upstream(&self.cfg.identity, sc, path_id, flags, &plain).ok()?;
        let dns_id = loop {
            let candidate: u16 = rand::thread_rng().gen();
            if candidate != 0 && !self.inflight_by_dns_id.contains_key(&candidate) {
                break candidate;
            }
        };

        let wire = build_query(
            dns_id,
            &zone,
            self.cfg.carrier.qtype(),
            encoding,
            self.cfg.label_mode,
            edns_size,
            &sealed,
        )
        .ok()?;

        if !reliable_items.is_empty() {
            self.unacked_by_pn.insert(up_pn, reliable_items.clone());
        }
        self.inflight_by_dns_id.insert(
            dns_id,
            InflightQuery {
                up_pn,
                path_id,
                sent_us: now_us,
                is_poll: is_pure_poll,
                items: reliable_items,
            },
        );

        let jitter: u8 = rand::thread_rng().gen();
        self.cfg.paths[path_idx].cc.on_send(now_us, jitter);
        self.last_poll_us = now_us;

        Some((dns_id, wire, is_pure_poll))
    }

    fn on_dns_reply(&mut self, pkt: &[u8], now_us: u64) {
        let Ok(ans) = parse_answer(pkt, self.cfg.carrier) else {
            return;
        };

        // 1. Handshake response?
        if !self.session_ready {
            if ans.id == self.hs_dns_id
                && ans.rcode == DNC_RCODE_NOERROR
                && !ans.payload.is_empty()
            {
                let hs_res = self
                    .hs_state
                    .as_ref()
                    .map(|hs| hs_client_finish(&self.cfg.identity, hs, &ans.payload));
                if let Some(res) = hs_res {
                    match res {
                        Ok((meta, sc, _early_rsp)) => {
                            log_info!(
                                "dnc",
                                "[{}] connected sid={} cluster={:#010x} edns={}B paths={}",
                                self.cfg.tag,
                                meta.sid,
                                meta.egress_cluster_id,
                                meta.observed_edns,
                                self.cfg.paths.len()
                            );
                            if meta.observed_edns >= 512 {
                                for p in &mut self.cfg.paths {
                                    if p.transport != PathTransport::TcpDns
                                        && self.cfg.carrier == DncCarrier::Txt
                                    {
                                        let safe_down = meta.observed_edns.saturating_sub(96).clamp(512, 1180);
                                        p.max_down_bytes = p.max_down_bytes.min(safe_down);
                                    }
                                }
                            }
                            self.sc = Some(sc);
                            self.hs_state = None;
                            self.session_ready = true;
                            self.last_activity_us = now_us;

                            let waiters = std::mem::take(&mut self.hs_waiters);
                            for (target, reply) in waiters {
                                let res = self.open_stream_now(target);
                                let _ = reply.send(res);
                            }
                        }
                        Err(e) => {
                            log_warn!("dnc", "[{}] handshake reply rejected: {e}", self.cfg.tag);
                        }
                    }
                }
            }
            return;
        }

        // 2. Data / poll response
        let Some(inf) = self.inflight_by_dns_id.remove(&ans.id) else {
            return;
        };
        let path_idx = self.cfg.paths.iter().position(|p| p.id == inf.path_id);

        if ans.rcode != DNC_RCODE_NOERROR {
            if let Some(pi) = path_idx {
                self.cfg.paths[pi].cc.on_loss(now_us);
            }
            if let Some(items) = self.unacked_by_pn.remove(&inf.up_pn) {
                for it in items {
                    self.retx_queue.push_back(it);
                }
            }
            return;
        }

        let elapsed = now_us.saturating_sub(inf.sent_us);
        if ans.payload.is_empty() {
            self.last_activity_us = now_us;
            if let Some(pi) = path_idx {
                self.cfg.paths[pi].cc.on_ack(elapsed, now_us, false);
            }
            return;
        }

        let Some(sc) = self.sc.as_mut() else {
            return;
        };
        match open_downstream(sc, inf.up_pn, &ans.payload) {
            Ok(opened) => {
                self.last_activity_us = now_us;
                self.remote_backlog = opened.backlog_pkts;
                self.rx_acks.add(opened.down_pn);

                let held_us = (opened.held_10ms as u64) * 10_000;
                let net_rtt = elapsed.saturating_sub(held_us).max(1000);
                let active_traffic = !inf.is_poll || !opened.plain.is_empty() || opened.backlog_pkts > 0;
                if let Some(pi) = path_idx {
                    self.cfg.paths[pi].cc.on_ack(net_rtt, now_us, active_traffic);
                }

                if let Ok(frames) = decode_frames(&opened.plain) {
                    self.dispatch_frames(frames);
                }
            }
            Err(e) => {
                log_debug!("dnc", "[{}] dropped invalid downstream packet: {e}", self.cfg.tag);
            }
        }
    }

    fn add_discovered_resolver(
        &mut self,
        addr: SocketAddr,
        observed_edns: u16,
        egress_cluster_id: u32,
        now_us: u64,
    ) -> bool {
        if self.cfg.paths.len() >= DNC_MAX_PATHS as usize {
            return false;
        }
        if self.cfg.paths.iter().any(|p| p.addr == addr) {
            return false;
        }
        let next_id = self
            .cfg
            .paths
            .iter()
            .map(|p| p.id)
            .max()
            .map(|m| m.saturating_add(1))
            .unwrap_or(0);
        if next_id >= DNC_MAX_PATHS {
            return false;
        }
        let mut max_down = self.cfg.carrier.default_max_down(false);
        if self.cfg.carrier == DncCarrier::Txt && observed_edns >= 512 {
            max_down = max_down.min(observed_edns.saturating_sub(96).clamp(512, 1180));
        }
        self.cfg.paths.push(SwarmPath {
            id: next_id,
            addr,
            transport: PathTransport::UdpRecursive,
            encoding: DncEncoding::Base36,
            edns_size: DNC_DEFAULT_EDNS_SIZE,
            max_down_bytes: max_down,
            cc: PathCc::new(24.0, 500.0, now_us),
        });
        log_info!(
            "dnc/hunter",
            "[{}] verified resolver {} (cluster={:#010x}, edns={}B, swarm={})",
            self.cfg.tag,
            addr,
            egress_cluster_id,
            observed_edns,
            self.cfg.paths.len()
        );
        if let Some(ref path) = self.cfg.cache_path {
            let addrs: Vec<SocketAddr> = self
                .cfg
                .paths
                .iter()
                .filter(|p| p.transport == PathTransport::UdpRecursive)
                .map(|p| p.addr)
                .collect();
            DncHunter::save_cache(path, &addrs);
        }
        true
    }

    fn maybe_print_tui(&mut self, now_us: u64, hunter_probes: u32) {
        if !self.cfg.tui || now_us.saturating_sub(self.last_tui_us) < 1_000_000 {
            return;
        }
        self.last_tui_us = now_us;
        let total_qps: f64 = self.cfg.paths.iter().map(|p| p.cc.rate_qps).sum();
        let down_b = self
            .cfg
            .paths
            .first()
            .map(|p| p.max_down_bytes)
            .unwrap_or(0);
        let (loss_sum, loss_cnt) = self.cfg.paths.iter().fold((0.0f64, 0u32), |(s, c), p| {
            if p.cc.loss_samples > 0 {
                (s + p.cc.loss_rate(), c + 1)
            } else {
                (s, c)
            }
        });
        let loss_pct = if loss_cnt > 0 {
            (loss_sum / loss_cnt as f64) * 100.0
        } else {
            0.0
        };
        use std::io::Write;
        let _ = write!(
            std::io::stderr(),
            "\r[dnc-swarm] active={} qps={:.0} down={}B inf={} bl={} loss={:.1}% rlnc={} probes={} | RX={:.1}KB  ",
            self.cfg.paths.len(),
            total_qps,
            down_b,
            self.inflight_by_dns_id.len(),
            self.remote_backlog,
            loss_pct,
            self.rlnc_repairs_solved,
            hunter_probes,
            (self.stat_rx_bytes as f64) / 1024.0
        );
        let _ = std::io::stderr().flush();
    }

    fn on_tick(&mut self, now_us: u64) {
        // Expire timed-out inflight queries
        let mut timed_out = Vec::new();
        for (&dns_id, inf) in &self.inflight_by_dns_id {
            let rto = self
                .cfg
                .paths
                .iter()
                .find(|p| p.id == inf.path_id)
                .map(|p| p.cc.rto_us())
                .unwrap_or(1_000_000);
            if now_us.saturating_sub(inf.sent_us) >= rto {
                timed_out.push(dns_id);
            }
        }
        for dns_id in timed_out {
            if let Some(inf) = self.inflight_by_dns_id.remove(&dns_id) {
                if let Some(pi) = self.cfg.paths.iter().position(|p| p.id == inf.path_id) {
                    self.cfg.paths[pi].cc.on_loss(now_us);
                }
                if !inf.items.is_empty() {
                    if let Some(items) = self.unacked_by_pn.remove(&inf.up_pn) {
                        for it in items {
                            self.retx_queue.push_back(it);
                        }
                    }
                }
            }
        }

        // Auto-reconnect stale session if we have traffic/inflight and no server replies for 15s
        if self.session_ready
            && (!self.inflight_by_dns_id.is_empty() || !self.unacked_by_pn.is_empty())
            && now_us.saturating_sub(self.last_activity_us) > STALE_SESSION_US
        {
            self.reset_session("session stale (>15s without server reply)");
        }
    }
}

async fn send_on_path(
    path: &SwarmPath,
    wire: &[u8],
    udp4: Option<&UdpSocket>,
    udp6: Option<&UdpSocket>,
    tcp_tx: Option<&mpsc::Sender<Vec<u8>>>,
) {
    match path.transport {
        PathTransport::TcpDns => {
            if let Some(tx) = tcp_tx {
                let _ = tx.try_send(wire.to_vec());
            }
        }
        PathTransport::UdpRecursive | PathTransport::UdpDirect => {
            if path.addr.is_ipv6() {
                if let Some(s) = udp6 {
                    let _ = s.send_to(wire, path.addr).await;
                }
            } else if let Some(s) = udp4 {
                let _ = s.send_to(wire, path.addr).await;
            }
        }
    }
}

async fn run_dnc_engine(cfg: EngineConfig, mut cmd_rx: mpsc::Receiver<EngineCmd>, cmd_tx: mpsc::Sender<EngineCmd>) {
    let has_v4 = cfg.hunt
        || cfg
            .paths
            .iter()
            .any(|p| p.transport != PathTransport::TcpDns && p.addr.is_ipv4());
    let has_v6 = cfg
        .paths
        .iter()
        .any(|p| p.transport != PathTransport::TcpDns && p.addr.is_ipv6());
    let tcp_addr = cfg
        .paths
        .iter()
        .find(|p| p.transport == PathTransport::TcpDns)
        .map(|p| p.addr);

    let udp4 = if has_v4 {
        bind_udp(false, cfg.bind_iface.as_deref()).await.ok()
    } else {
        None
    };
    let udp6 = if has_v6 {
        bind_udp(true, cfg.bind_iface.as_deref()).await.ok()
    } else {
        None
    };

    // Optional stateless resolver hunter (`--hunt` / `--scan`)
    let (mut hunter, hunter_udp) = if cfg.hunt {
        let mut h = DncHunter::new(cfg.pps, cfg.carrier, 0);
        if let Some(ref cp) = cfg.cache_path {
            h.load_cache(cp);
        }
        h.load_resolv_conf();
        for cidr in &cfg.scan_cidrs {
            h.add_cidr(cidr);
        }
        h.load_default_seeds();
        let sock = bind_udp(false, cfg.bind_iface.as_deref()).await.ok();
        log_info!(
            "dnc/hunter",
            "[{}] stateless resolver hunter active ({} candidates, {:.0} pps)",
            cfg.tag,
            h.candidate_count(),
            cfg.pps
        );
        (Some(h), sock)
    } else {
        (None, None)
    };

    // Optional RFC 7766 pipelined TCP/53 worker with auto-reconnect
    let (tcp_in_tx, mut tcp_in_rx) = mpsc::channel::<Vec<u8>>(128);
    let tcp_out_tx = if let Some(taddr) = tcp_addr {
        let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(128);
        let iface = cfg.bind_iface.clone();
        let tag = cfg.tag.clone();
        tokio::spawn(async move {
            loop {
                match dial_tcp(taddr, iface.as_deref()).await {
                    Ok(stream) => {
                        log_debug!("dnc", "[{tag}] TCP/53 connected to {taddr}");
                        let (mut rd, mut wr) = tokio::io::split(stream);
                        let in_tx_c = tcp_in_tx.clone();
                        let reader = tokio::spawn(async move {
                            let mut len_buf = [0u8; 2];
                            loop {
                                if rd.read_exact(&mut len_buf).await.is_err() {
                                    break;
                                }
                                let mlen = u16::from_be_bytes(len_buf) as usize;
                                if mlen == 0 || mlen > 16384 {
                                    break;
                                }
                                let mut msg = vec![0u8; mlen];
                                if rd.read_exact(&mut msg).await.is_err() {
                                    break;
                                }
                                if in_tx_c.send(msg).await.is_err() {
                                    break;
                                }
                            }
                        });
                        while let Some(query) = out_rx.recv().await {
                            if reader.is_finished() {
                                break;
                            }
                            let mut framed = Vec::with_capacity(2 + query.len());
                            framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
                            framed.extend_from_slice(&query);
                            if wr.write_all(&framed).await.is_err() {
                                break;
                            }
                        }
                        reader.abort();
                    }
                    Err(e) => {
                        log_debug!("dnc", "[{tag}] TCP/53 connect to {taddr} failed: {e}");
                    }
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        });
        Some(out_tx)
    } else {
        None
    };

    let mut st = EngineState {
        cfg,
        start: Instant::now(),
        session_ready: false,
        hs_state: None,
        hs_dns_id: 0,
        hs_last_sent_us: 0,
        hs_waiters: Vec::new(),
        sc: None,
        rx_acks: AckSet::default(),
        rlnc_decs: HashMap::new(),
        inflight_by_dns_id: HashMap::new(),
        unacked_by_pn: HashMap::new(),
        ctrl_queue: VecDeque::new(),
        retx_queue: VecDeque::new(),
        streams: HashMap::new(),
        stream_rr: 0,
        next_stream_id: 1,
        zone_rr: 0,
        path_rr: 0,
        remote_backlog: 0,
        last_activity_us: 0,
        last_poll_us: 0,
        last_tui_us: 0,
        stat_rx_bytes: 0,
        rlnc_repairs_solved: 0,
        cmd_tx,
        tcp_dns_tx: tcp_out_tx,
    };

    let mut buf4 = vec![0u8; 4096];
    let mut buf6 = vec![0u8; 4096];
    let mut buf_hunt = vec![0u8; 1500];
    let mut tick = tokio::time::interval(Duration::from_millis(TICK_INTERVAL_MS));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        let now_us = st.now_us();

        // 0. Pump stateless resolver hunter probes if enabled
        if let (Some(ref mut h), Some(ref hsock)) = (&mut hunter, &hunter_udp) {
            let batch = h.next_probe_batch(&st.cfg.identity, &st.cfg.domains, now_us);
            for (dst, wire) in batch {
                let _ = hsock.send_to(&wire, dst).await;
            }
        }

        // 1. Initiate / retry 1-RTT Elligator-2 handshake whenever needed
        if !st.session_ready
            && (!st.hs_waiters.is_empty() || st.hs_state.is_some())
            && (st.hs_state.is_none() || now_us.saturating_sub(st.hs_last_sent_us) >= 1_200_000)
        {
            if let Some(path_idx) = st.pick_path(now_us).or(if st.cfg.paths.is_empty() { None } else { Some(0) }) {
                let mut rand32 = [0u8; 32];
                rand::thread_rng().fill_bytes(&mut rand32);
                let early: &[u8] = if st.cfg.carrier == DncCarrier::TxtAscii {
                    &[DncCarrier::TxtAscii.wire_id()]
                } else {
                    &[]
                };
                if let Ok((hs, req)) = hs_client_init(&st.cfg.identity, &rand32, early) {
                    let dns_id: u16 = rand::thread_rng().gen_range(1..=u16::MAX);
                    let zone = st.next_zone().to_string();
                    let p = st.cfg.paths[path_idx].clone();
                    if let Ok(wire) = build_query(
                        dns_id,
                        &zone,
                        st.cfg.carrier.qtype(),
                        p.encoding,
                        st.cfg.label_mode,
                        p.edns_size,
                        &req,
                    ) {
                        st.hs_state = Some(hs);
                        st.hs_dns_id = dns_id;
                        st.hs_last_sent_us = now_us;
                        send_on_path(&p, &wire, udp4.as_ref(), udp6.as_ref(), st.tcp_dns_tx.as_ref()).await;
                    }
                }
            }
        }

        // 2. Pump data / ACK / poll queries across swarm paths
        if st.session_ready {
            for _ in 0..8 {
                let need_send = st.has_active_tx_or_streams()
                    || st.remote_backlog > 0
                    || (!st.streams.is_empty()
                        && (st.inflight_by_dns_id.len() < 2
                            || now_us.saturating_sub(st.last_poll_us) >= 80_000))
                    || (st.streams.is_empty() && now_us.saturating_sub(st.last_poll_us) >= 4_000_000);
                if !need_send {
                    break;
                }
                let Some(pi) = st.pick_path(now_us) else {
                    break;
                };
                let p = st.cfg.paths[pi].clone();
                let Some((_dns_id, wire, is_poll)) = st.build_upstream_query(pi, now_us) else {
                    break;
                };
                send_on_path(&p, &wire, udp4.as_ref(), udp6.as_ref(), st.tcp_dns_tx.as_ref()).await;
                if is_poll && st.remote_backlog == 0 {
                    break;
                }
            }
        }

        // 3. Await next event
        tokio::select! {
            _ = tick.tick() => {
                let now = st.now_us();
                st.on_tick(now);
                let h_probes = hunter.as_ref().map(|h| h.probes_sent).unwrap_or(0);
                st.maybe_print_tui(now, h_probes);
            }
            Some(cmd) = cmd_rx.recv() => {
                match cmd {
                    EngineCmd::OpenStream { target, reply } => {
                        if st.session_ready {
                            let res = st.open_stream_now(target);
                            let _ = reply.send(res);
                        } else {
                            st.hs_waiters.push((target, reply));
                        }
                    }
                    EngineCmd::StreamWrite { stream_id, data } => {
                        if let Some(s) = st.streams.get_mut(&stream_id) {
                            s.tx_buf.extend(data);
                        }
                    }
                    EngineCmd::StreamEof { stream_id } => {
                        if let Some(s) = st.streams.get_mut(&stream_id) {
                            s.tx_eof_local = true;
                        }
                    }
                    EngineCmd::StreamAbort { stream_id } => {
                        if st.streams.remove(&stream_id).is_some() {
                            st.ctrl_queue.push_back(ReliableItem::Reset { stream_id, err_code: 2 });
                        }
                    }
                }
            }
            res = async {
                match &udp4 {
                    Some(s) => s.recv_from(&mut buf4).await,
                    None => std::future::pending().await,
                }
            } => {
                if let Ok((n, _peer)) = res {
                    let now = st.now_us();
                    st.on_dns_reply(&buf4[..n], now);
                }
            }
            res = async {
                match &udp6 {
                    Some(s) => s.recv_from(&mut buf6).await,
                    None => std::future::pending().await,
                }
            } => {
                if let Ok((n, _peer)) = res {
                    let now = st.now_us();
                    st.on_dns_reply(&buf6[..n], now);
                }
            }
            Some(msg) = tcp_in_rx.recv() => {
                let now = st.now_us();
                st.on_dns_reply(&msg, now);
            }
            res = async {
                match &hunter_udp {
                    Some(s) => s.recv_from(&mut buf_hunt).await,
                    None => std::future::pending().await,
                }
            } => {
                if let Ok((n, peer)) = res {
                    let now = st.now_us();
                    if let Some(ref mut h) = hunter {
                        if let Some(disc) = h.handle_reply(&st.cfg.identity, peer, &buf_hunt[..n], now) {
                            st.add_discovered_resolver(
                                disc.addr,
                                disc.observed_edns,
                                disc.egress_cluster_id,
                                now,
                            );
                        }
                    }
                }
            }
        }
    }
}

// ============================================================================
// 4. DncOutbound (Public `Outbound` Trait Implementation)
// ============================================================================

pub struct DncOutbound {
    tag: String,
    identity: DncIdentity,
    domains: Vec<String>,
    resolvers: Vec<SocketAddr>,
    direct: Option<SocketAddr>,
    tcp_resolver: Option<SocketAddr>,
    carrier: DncCarrier,
    stealth: bool,
    hunt: bool,
    scan_cidrs: Vec<String>,
    pps: f64,
    cache_path: Option<String>,
    tui: bool,
    fakeip: Option<Arc<FakeIpPool>>,
    bind_iface: Option<String>,
    engine_tx: AsyncMutex<Option<mpsc::Sender<EngineCmd>>>,
}

async fn resolve_endpoint(spec: &str, default_port: u16, bypass_ips: &mut Vec<IpAddr>) -> Result<SocketAddr> {
    let clean = spec
        .trim()
        .strip_prefix("udp://")
        .or_else(|| spec.trim().strip_prefix("tcp://"))
        .unwrap_or(spec.trim());
    if let Ok(sa) = clean.parse::<SocketAddr>() {
        if !bypass_ips.contains(&sa.ip()) {
            bypass_ips.push(sa.ip());
        }
        return Ok(sa);
    }
    if let Ok(ip) = clean.trim_matches(|c| c == '[' || c == ']').parse::<IpAddr>() {
        if !bypass_ips.contains(&ip) {
            bypass_ips.push(ip);
        }
        return Ok(SocketAddr::new(ip, default_port));
    }
    let (host, port) = if let Some(rest) = clean.strip_prefix('[') {
        let (h, tail) = rest
            .split_once(']')
            .ok_or_else(|| anyhow!("invalid IPv6 address '{spec}'"))?;
        let p = tail
            .strip_prefix(':')
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(default_port);
        (h, p)
    } else if let Some((h, p)) = clean.rsplit_once(':') {
        (h, p.parse::<u16>().unwrap_or(default_port))
    } else {
        (clean, default_port)
    };
    let addr = tokio::net::lookup_host((host, port))
        .await
        .with_context(|| format!("resolving DNC endpoint '{spec}'"))?
        .next()
        .ok_or_else(|| anyhow!("no IP for DNC endpoint '{spec}'"))?;
    if !bypass_ips.contains(&addr.ip()) {
        bypass_ips.push(addr.ip());
    }
    Ok(addr)
}

impl DncOutbound {
    #[allow(clippy::too_many_arguments)]
    pub async fn new(
        tag: String,
        domains: Vec<String>,
        pubkey_hex: &str,
        resolvers_raw: &[String],
        direct_raw: Option<&str>,
        tcp_resolver_raw: Option<&str>,
        psk_hex: Option<&str>,
        carrier_str: &str,
        stealth: bool,
        full_tag: bool,
        hunt: bool,
        scan_cidrs: Vec<String>,
        pps: f64,
        cache_path: Option<String>,
        tui: bool,
        bind_iface: Option<String>,
        bypass_ips: &mut Vec<IpAddr>,
    ) -> Result<Self> {
        let clean_domains: Vec<String> = domains
            .into_iter()
            .map(|d| d.trim().trim_matches('.').to_string())
            .filter(|d| !d.is_empty())
            .collect();
        if clean_domains.is_empty() {
            bail!("DNC outbound '{tag}': at least one delegated domain is required");
        }

        let server_pk = parse_hex_key32(pubkey_hex, "DNC server public key")?;
        let psk = match psk_hex.map(str::trim).filter(|s| !s.is_empty()) {
            Some(hex) => Some(parse_hex_key32(hex, "DNC PSK")?),
            None => None,
        };
        let carrier = DncCarrier::parse(carrier_str)?;
        let identity = DncIdentity::new_client(server_pk, psk, full_tag);

        let direct = match direct_raw.map(str::trim).filter(|s| !s.is_empty()) {
            Some(d) => Some(resolve_endpoint(d, 53, bypass_ips).await?),
            None => None,
        };
        let tcp_resolver = match tcp_resolver_raw.map(str::trim).filter(|s| !s.is_empty()) {
            Some(t) => Some(resolve_endpoint(t, 53, bypass_ips).await?),
            None => None,
        };

        let mut resolvers = Vec::new();
        for r in resolvers_raw {
            let trimmed = r.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(sa) = resolve_endpoint(trimmed, 53, bypass_ips).await {
                if !resolvers.contains(&sa) {
                    resolvers.push(sa);
                }
            }
        }
        // Pre-load cached resolvers into the initial swarm as well
        if let Some(ref cp) = cache_path {
            if let Ok(text) = std::fs::read_to_string(cp) {
                for line in text.lines() {
                    let l = line.trim();
                    if l.is_empty() || l.starts_with('#') {
                        continue;
                    }
                    if let Ok(sa) = resolve_endpoint(l, 53, bypass_ips).await {
                        if !resolvers.contains(&sa) {
                            resolvers.push(sa);
                        }
                    }
                }
            }
        }

        let effective_hunt = hunt || !scan_cidrs.is_empty();
        if resolvers.is_empty() && direct.is_none() && tcp_resolver.is_none() && !effective_hunt {
            for def in ["8.8.8.8:53", "1.1.1.1:53"] {
                let sa: SocketAddr = def.parse().unwrap();
                if !bypass_ips.contains(&sa.ip()) {
                    bypass_ips.push(sa.ip());
                }
                resolvers.push(sa);
            }
        }

        Ok(Self {
            tag,
            identity,
            domains: clean_domains,
            resolvers,
            direct,
            tcp_resolver,
            carrier,
            stealth,
            hunt: effective_hunt,
            scan_cidrs,
            pps: if pps >= 10.0 { pps } else { 300.0 },
            cache_path,
            tui,
            fakeip: None,
            bind_iface,
            engine_tx: AsyncMutex::new(None),
        })
    }

    pub fn with_fakeip(mut self, pool: Arc<FakeIpPool>) -> Self {
        self.fakeip = Some(pool);
        self
    }

    /// Eagerly start the background swarm + hunter engine (ideal for `--hunt` / `--tui` CLI mode).
    pub async fn start_background(&self) {
        let _ = self.get_or_start_engine().await;
    }

    async fn get_or_start_engine(&self) -> mpsc::Sender<EngineCmd> {
        let mut guard = self.engine_tx.lock().await;
        if let Some(ref tx) = *guard {
            if !tx.is_closed() {
                return tx.clone();
            }
        }

        let mut paths = Vec::new();
        let mut next_id = 0u8;

        if let Some(daddr) = self.direct {
            paths.push(SwarmPath {
                id: next_id,
                addr: daddr,
                transport: PathTransport::UdpDirect,
                encoding: DncEncoding::Base62,
                edns_size: DNC_DEFAULT_EDNS_SIZE,
                max_down_bytes: self.carrier.default_max_down(false),
                cc: PathCc::new(60.0, 2000.0, 0),
            });
            next_id += 1;
        }
        if let Some(taddr) = self.tcp_resolver {
            if next_id < DNC_MAX_PATHS {
                paths.push(SwarmPath {
                    id: next_id,
                    addr: taddr,
                    transport: PathTransport::TcpDns,
                    encoding: DncEncoding::Base36,
                    edns_size: DNC_TCP_EDNS_SIZE,
                    max_down_bytes: self.carrier.default_max_down(true),
                    cc: PathCc::new(40.0, 400.0, 0),
                });
                next_id += 1;
            }
        }
        for &raddr in &self.resolvers {
            if next_id >= DNC_MAX_PATHS {
                break;
            }
            paths.push(SwarmPath {
                id: next_id,
                addr: raddr,
                transport: PathTransport::UdpRecursive,
                encoding: DncEncoding::Base36,
                edns_size: DNC_DEFAULT_EDNS_SIZE,
                max_down_bytes: self.carrier.default_max_down(false),
                cc: PathCc::new(24.0, 500.0, 0),
            });
            next_id += 1;
        }

        let cfg = EngineConfig {
            tag: self.tag.clone(),
            identity: self.identity.clone(),
            domains: self.domains.clone(),
            paths,
            carrier: self.carrier,
            label_mode: if self.stealth {
                DncLabelMode::Stealth
            } else {
                DncLabelMode::Turbo
            },
            bind_iface: self.bind_iface.clone(),
            hunt: self.hunt,
            scan_cidrs: self.scan_cidrs.clone(),
            pps: self.pps,
            cache_path: self.cache_path.clone(),
            tui: self.tui,
        };

        let (tx, rx) = mpsc::channel::<EngineCmd>(256);
        let tx_clone = tx.clone();
        tokio::spawn(run_dnc_engine(cfg, rx, tx_clone));
        *guard = Some(tx.clone());
        tx
    }
}

#[async_trait]
impl Outbound for DncOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn connect_tcp(&self, target: &TargetAddr) -> Result<BoxStream> {
        let mut effective_target = target.clone();
        if let Some(ref pool) = self.fakeip {
            if let TargetAddr::Ip(SocketAddr::V4(v4)) = effective_target {
                if let Some(real_host) = pool.lookup(*v4.ip()) {
                    effective_target = TargetAddr::Domain(real_host, v4.port());
                }
            }
        }

        let tx = self.get_or_start_engine().await;
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(EngineCmd::OpenStream {
            target: effective_target,
            reply: reply_tx,
        })
        .await
        .map_err(|_| anyhow!("DNC '{}' background engine stopped", self.tag))?;

        tokio::time::timeout(HANDSHAKE_TIMEOUT, reply_rx)
            .await
            .map_err(|_| {
                anyhow!(
                    "DNC '{}': handshake to '{}' timed out after {}s (verify domain, server pubkey, PSK, or resolver)",
                    self.tag,
                    self.domains.first().map(String::as_str).unwrap_or(""),
                    HANDSHAKE_TIMEOUT.as_secs()
                )
            })?
            .map_err(|_| anyhow!("DNC '{}' stream open cancelled", self.tag))?
    }

    async fn connect_udp(&self, _target: &TargetAddr) -> Result<BoxPacketConn> {
        bail!("DNC outbound '{}' supports TCP streams only (UDP over DNC is not defined in DNC v1)", self.tag)
    }
}
