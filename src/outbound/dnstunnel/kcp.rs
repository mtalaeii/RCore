//! 100% pure-Rust KCP ARQ reliability engine wire-compatible with `xtaci/kcp-go`
//! (used by `dnstt`, `NoizDNS`, and `VayDNS`).
//!
//! Exact 24-byte little-endian KCP header:
//! `conv(u32 LE) | cmd(u8) | frg(u8) | wnd(u16 LE) | ts(u32 LE) | sn(u32 LE) | una(u32 LE) | len(u32 LE) | data`

use std::collections::{BTreeMap, VecDeque};

pub const KCP_OVERHEAD: usize = 24;
const CMD_PUSH: u8 = 81;
const CMD_ACK: u8 = 82;
const CMD_WASK: u8 = 83;
const CMD_WINS: u8 = 84;

const RTO_MIN_MS: u32 = 100;
const RTO_DEF_MS: u32 = 300;
const RTO_MAX_MS: u32 = 15_000;

fn itimediff(later: u32, earlier: u32) -> i32 {
    later.wrapping_sub(earlier) as i32
}

#[derive(Clone)]
struct Segment {
    conv: u32,
    cmd: u8,
    frg: u8,
    wnd: u16,
    ts: u32,
    sn: u32,
    una: u32,
    data: Vec<u8>,
    resendts: u32,
    rto: u32,
    fastack: u32,
    xmit: u32,
}

impl Segment {
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.conv.to_le_bytes());
        out.push(self.cmd);
        out.push(self.frg);
        out.extend_from_slice(&self.wnd.to_le_bytes());
        out.extend_from_slice(&self.ts.to_le_bytes());
        out.extend_from_slice(&self.sn.to_le_bytes());
        out.extend_from_slice(&self.una.to_le_bytes());
        out.extend_from_slice(&(self.data.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.data);
    }
}

/// Pure-Rust KCP state machine tuned for DNS tunnels (`stream=true`, `nc=true`).
pub struct KcpState {
    conv: u32,
    mtu: usize,
    mss: usize,
    snd_una: u32,
    snd_nxt: u32,
    rcv_nxt: u32,
    rx_srtt: i32,
    rx_rttval: i32,
    rx_rto: u32,
    snd_wnd: u32,
    rcv_wnd: u32,
    rmt_wnd: u32,
    current: u32,
    snd_queue: VecDeque<Vec<u8>>,
    snd_buf: VecDeque<Segment>,
    rcv_buf: BTreeMap<u32, Vec<u8>>,
    rcv_queue: VecDeque<u8>,
    acklist: Vec<(u32, u32)>,
    probe_wins: bool,
    ts_probe: u32,
    probe_wait: u32,
}

impl KcpState {
    pub fn new(conv: u32, mtu: usize) -> Self {
        let mtu = mtu.max(KCP_OVERHEAD + 16);
        let mss = mtu - KCP_OVERHEAD;
        Self {
            conv,
            mtu,
            mss,
            snd_una: 0,
            snd_nxt: 0,
            rcv_nxt: 0,
            rx_srtt: 0,
            rx_rttval: 0,
            rx_rto: RTO_DEF_MS,
            snd_wnd: 64,
            rcv_wnd: 128,
            rmt_wnd: 128,
            current: 0,
            snd_queue: VecDeque::new(),
            snd_buf: VecDeque::new(),
            rcv_buf: BTreeMap::new(),
            rcv_queue: VecDeque::new(),
            acklist: Vec::new(),
            probe_wins: false,
            ts_probe: 0,
            probe_wait: 0,
        }
    }

    #[allow(dead_code)]
    pub fn mtu(&self) -> usize {
        self.mtu
    }

    /// Enqueue outgoing stream bytes (stream mode: split into MSS chunks with `frg = 0`).
    pub fn send(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        for chunk in data.chunks(self.mss) {
            self.snd_queue.push_back(chunk.to_vec());
        }
    }

    /// Drain available ordered received stream bytes.
    pub fn recv(&mut self, dst: &mut [u8]) -> usize {
        let n = dst.len().min(self.rcv_queue.len());
        for slot in dst.iter_mut().take(n) {
            *slot = self.rcv_queue.pop_front().unwrap();
        }
        n
    }

    pub fn has_recv_data(&self) -> bool {
        !self.rcv_queue.is_empty()
    }

    pub fn wait_snd(&self) -> usize {
        self.snd_buf.len() + self.snd_queue.len()
    }

    /// Feed a raw incoming KCP packet (may contain one or more concatenated KCP segments).
    pub fn input(&mut self, mut buf: &[u8]) {
        let mut max_ack: u32 = 0;
        let mut has_ack = false;

        while buf.len() >= KCP_OVERHEAD {
            let conv = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
            if conv != self.conv {
                return;
            }
            let cmd = buf[4];
            let _frg = buf[5];
            let wnd = u16::from_le_bytes([buf[6], buf[7]]);
            let ts = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
            let sn = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);
            let una = u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]);
            let len = u32::from_le_bytes([buf[20], buf[21], buf[22], buf[23]]) as usize;
            buf = &buf[KCP_OVERHEAD..];
            if buf.len() < len {
                break;
            }
            let data = &buf[..len];
            buf = &buf[len..];

            self.rmt_wnd = wnd as u32;
            self.parse_una(una);
            self.shrink_buf();

            match cmd {
                CMD_ACK => {
                    let rtt = itimediff(self.current, ts);
                    if rtt >= 0 {
                        self.update_rto(rtt);
                    }
                    self.parse_ack(sn);
                    self.shrink_buf();
                    if !has_ack || itimediff(sn, max_ack) > 0 {
                        max_ack = sn;
                        has_ack = true;
                    }
                }
                CMD_PUSH => {
                    if itimediff(sn, self.rcv_nxt.wrapping_add(self.rcv_wnd)) < 0 {
                        self.acklist.push((sn, ts));
                        if itimediff(sn, self.rcv_nxt) >= 0 && !self.rcv_buf.contains_key(&sn) {
                            self.rcv_buf.insert(sn, data.to_vec());
                        }
                        while let Some(chunk) = self.rcv_buf.remove(&self.rcv_nxt) {
                            self.rcv_queue.extend(chunk);
                            self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
                        }
                    }
                }
                CMD_WASK => {
                    self.probe_wins = true;
                }
                CMD_WINS => {}
                _ => return,
            }
        }

        if has_ack {
            for seg in &mut self.snd_buf {
                if itimediff(max_ack, seg.sn) > 0 {
                    seg.fastack = seg.fastack.saturating_add(1);
                }
            }
        }
    }

    fn update_rto(&mut self, rtt: i32) {
        if self.rx_srtt == 0 {
            self.rx_srtt = rtt;
            self.rx_rttval = rtt / 2;
        } else {
            let delta = (rtt - self.rx_srtt).abs();
            self.rx_rttval = (3 * self.rx_rttval + delta) / 4;
            self.rx_srtt = (7 * self.rx_srtt + rtt) / 8;
            if self.rx_srtt < 1 {
                self.rx_srtt = 1;
            }
        }
        let rto = (self.rx_srtt + (4 * self.rx_rttval).max(20)) as u32;
        self.rx_rto = rto.clamp(RTO_MIN_MS, RTO_MAX_MS);
    }

    fn parse_una(&mut self, una: u32) {
        while let Some(front) = self.snd_buf.front() {
            if itimediff(una, front.sn) > 0 {
                self.snd_buf.pop_front();
            } else {
                break;
            }
        }
    }

    fn parse_ack(&mut self, sn: u32) {
        if itimediff(sn, self.snd_una) < 0 || itimediff(sn, self.snd_nxt) >= 0 {
            return;
        }
        self.snd_buf.retain(|s| s.sn != sn);
    }

    fn shrink_buf(&mut self) {
        if let Some(front) = self.snd_buf.front() {
            self.snd_una = front.sn;
        } else {
            self.snd_una = self.snd_nxt;
        }
    }

    fn wnd_unused(&self) -> u16 {
        let used = (self.rcv_queue.len() / self.mss.max(1)) as u32;
        self.rcv_wnd.saturating_sub(used).min(u16::MAX as u32) as u16
    }

    /// Advance clock (`now_ms`) and flush outgoing KCP packets (each <= `self.mtu`).
    pub fn flush(&mut self, now_ms: u32) -> Vec<Vec<u8>> {
        self.current = now_ms;
        let mut packets: Vec<Vec<u8>> = Vec::new();
        let mut cur_pkt = Vec::with_capacity(self.mtu);
        let wnd = self.wnd_unused();

        let push_seg = |seg: &Segment, cur_pkt: &mut Vec<u8>, packets: &mut Vec<Vec<u8>>, mtu: usize| {
            let need = KCP_OVERHEAD + seg.data.len();
            if !cur_pkt.is_empty() && cur_pkt.len() + need > mtu {
                packets.push(std::mem::replace(cur_pkt, Vec::with_capacity(mtu)));
            }
            seg.encode(cur_pkt);
        };

        // 1. Flush pending ACKs
        let acks = std::mem::take(&mut self.acklist);
        for (sn, ts) in acks {
            let seg = Segment {
                conv: self.conv,
                cmd: CMD_ACK,
                frg: 0,
                wnd,
                ts,
                sn,
                una: self.rcv_nxt,
                data: Vec::new(),
                resendts: 0,
                rto: 0,
                fastack: 0,
                xmit: 0,
            };
            push_seg(&seg, &mut cur_pkt, &mut packets, self.mtu);
        }

        // 2. Probe remote window if zero
        if self.rmt_wnd == 0 {
            if self.probe_wait == 0 {
                self.probe_wait = 1000;
                self.ts_probe = now_ms.wrapping_add(self.probe_wait);
            } else if itimediff(now_ms, self.ts_probe) >= 0 {
                let seg = Segment {
                    conv: self.conv,
                    cmd: CMD_WASK,
                    frg: 0,
                    wnd,
                    ts: now_ms,
                    sn: 0,
                    una: self.rcv_nxt,
                    data: Vec::new(),
                    resendts: 0,
                    rto: 0,
                    fastack: 0,
                    xmit: 0,
                };
                push_seg(&seg, &mut cur_pkt, &mut packets, self.mtu);
                self.probe_wait = (self.probe_wait + self.probe_wait / 2).min(15_000);
                self.ts_probe = now_ms.wrapping_add(self.probe_wait);
            }
        } else {
            self.ts_probe = 0;
            self.probe_wait = 0;
        }

        if self.probe_wins {
            self.probe_wins = false;
            let seg = Segment {
                conv: self.conv,
                cmd: CMD_WINS,
                frg: 0,
                wnd,
                ts: now_ms,
                sn: 0,
                una: self.rcv_nxt,
                data: Vec::new(),
                resendts: 0,
                rto: 0,
                fastack: 0,
                xmit: 0,
            };
            push_seg(&seg, &mut cur_pkt, &mut packets, self.mtu);
        }

        // 3. Move queued data into snd_buf within window (no cwnd throttling `nc=1`)
        let eff_wnd = self.snd_wnd.min(self.rmt_wnd.max(1));
        while itimediff(self.snd_nxt, self.snd_una.wrapping_add(eff_wnd)) < 0 {
            let Some(data) = self.snd_queue.pop_front() else {
                break;
            };
            self.snd_buf.push_back(Segment {
                conv: self.conv,
                cmd: CMD_PUSH,
                frg: 0,
                wnd,
                ts: now_ms,
                sn: self.snd_nxt,
                una: self.rcv_nxt,
                data,
                resendts: now_ms,
                rto: self.rx_rto,
                fastack: 0,
                xmit: 0,
            });
            self.snd_nxt = self.snd_nxt.wrapping_add(1);
        }

        // 4. Emit new, fast-retransmit, and timed-out data segments
        for seg in &mut self.snd_buf {
            let mut needsend = false;
            if seg.xmit == 0 {
                needsend = true;
                seg.xmit = 1;
                seg.rto = self.rx_rto;
                seg.resendts = now_ms.wrapping_add(seg.rto);
            } else if itimediff(now_ms, seg.resendts) >= 0 {
                needsend = true;
                seg.xmit = seg.xmit.saturating_add(1);
                seg.rto = (seg.rto + seg.rto / 2).min(RTO_MAX_MS);
                seg.resendts = now_ms.wrapping_add(seg.rto);
            } else if seg.fastack >= 2 {
                needsend = true;
                seg.xmit = seg.xmit.saturating_add(1);
                seg.fastack = 0;
                seg.resendts = now_ms.wrapping_add(seg.rto);
            }
            if needsend {
                seg.ts = now_ms;
                seg.wnd = wnd;
                seg.una = self.rcv_nxt;
                push_seg(seg, &mut cur_pkt, &mut packets, self.mtu);
            }
        }

        if !cur_pkt.is_empty() {
            packets.push(cur_pkt);
        }
        packets
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kcp_delivers_reliably_under_packet_loss() {
        let mut c = KcpState::new(0x11223344, 110);
        let mut s = KcpState::new(0x11223344, 110);

        let payload: Vec<u8> = (0u8..=255).cycle().take(2048).collect();
        c.send(&payload);

        let mut received = Vec::new();
        let mut drop_counter = 0u32;
        for step in 0..400u32 {
            let now = step * 50;
            for pkt in c.flush(now) {
                drop_counter += 1;
                if drop_counter % 5 != 0 {
                    s.input(&pkt);
                }
            }
            for pkt in s.flush(now) {
                c.input(&pkt);
            }
            let mut tmp = [0u8; 512];
            loop {
                let n = s.recv(&mut tmp);
                if n == 0 {
                    break;
                }
                received.extend_from_slice(&tmp[..n]);
            }
            if received.len() == payload.len() {
                break;
            }
        }
        assert_eq!(received, payload);
    }
}
