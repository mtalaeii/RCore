//! Pure-Rust DNC stateless resolver discovery (`--hunt`, `--scan <cidr>`, `--pps`, `--cache`),
//! exact wire match to `xChunkBase/dnc` (`src/io/dnc_hunter.c`).

use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use rand::RngCore;

use super::crypto::{probe_open_rsp, probe_seal_req, DncIdentity, DncProbeReq, DNC_PROBE_RSP_LEN};
use super::dns::{
    build_query, parse_answer, DncCarrier, DncEncoding, DncLabelMode, DNC_DEFAULT_EDNS_SIZE,
    DNC_RCODE_NOERROR,
};

pub const DNC_HUNTER_MAX_CANDS: usize = 4096;

const DEFAULT_SEEDS: &[&str] = &[
    "1.1.1.1",
    "1.0.0.1",
    "8.8.8.8",
    "8.8.4.4",
    "9.9.9.9",
    "149.112.112.112",
    "208.67.222.222",
    "208.67.220.220",
    "94.140.14.14",
    "94.140.15.15",
    "76.76.2.0",
    "76.76.10.0",
    "4.2.2.1",
    "4.2.2.2",
    "4.2.2.4",
    "64.6.64.6",
    "77.88.8.8",
    "77.88.8.1",
    "223.5.5.5",
    "119.29.29.29",
    "185.51.200.2",
    "178.22.122.100",
    "10.202.10.202",
    "10.202.10.102",
];

// ============================================================================
// Pure-Rust SipHash-2-4 (stateless anti-spoofing cookie)
// ============================================================================

#[inline]
fn sip_round(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
    *v0 = v0.wrapping_add(*v1);
    *v1 = v1.rotate_left(13);
    *v1 ^= *v0;
    *v0 = v0.rotate_left(32);

    *v2 = v2.wrapping_add(*v3);
    *v3 = v3.rotate_left(16);
    *v3 ^= *v2;

    *v0 = v0.wrapping_add(*v3);
    *v3 = v3.rotate_left(21);
    *v3 ^= *v0;

    *v2 = v2.wrapping_add(*v1);
    *v1 = v1.rotate_left(17);
    *v1 ^= *v2;
    *v2 = v2.rotate_left(32);
}

pub fn siphash24(key: &[u8; 16], data: &[u8]) -> u64 {
    let k0 = u64::from_le_bytes(key[0..8].try_into().unwrap());
    let k1 = u64::from_le_bytes(key[8..16].try_into().unwrap());

    let mut v0 = k0 ^ 0x736f_6d65_7073_6575;
    let mut v1 = k1 ^ 0x646f_7261_6e64_6f6d;
    let mut v2 = k0 ^ 0x6c79_6765_6e65_7261;
    let mut v3 = k1 ^ 0x7465_6462_7974_6573;

    let full_blocks = data.len() / 8;
    for i in 0..full_blocks {
        let m = u64::from_le_bytes(data[i * 8..i * 8 + 8].try_into().unwrap());
        v3 ^= m;
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^= m;
    }

    let mut b = ((data.len() as u64) & 0xFF) << 56;
    let tail = &data[full_blocks * 8..];
    for (idx, &byte) in tail.iter().enumerate() {
        b |= (byte as u64) << (idx * 8);
    }

    v3 ^= b;
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= b;

    v2 ^= 0xFF;
    for _ in 0..4 {
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    }
    v0 ^ v1 ^ v2 ^ v3
}

fn hunter_compute_token(
    secret: &[u8; 16],
    ip_host: u32,
    port: u16,
    epoch_10s: u32,
    domain_idx: u8,
) -> u64 {
    let mut msg = [0u8; 11];
    msg[0..4].copy_from_slice(&ip_host.to_be_bytes());
    msg[4..6].copy_from_slice(&port.to_be_bytes());
    msg[6..10].copy_from_slice(&epoch_10s.to_be_bytes());
    msg[10] = domain_idx;
    siphash24(secret, &msg)
}

#[derive(Debug, Clone, Copy)]
pub struct DiscoveredResolver {
    pub addr: SocketAddr,
    pub egress_cluster_id: u32,
    pub observed_edns: u16,
}

pub struct DncHunter {
    secret: [u8; 16],
    pps_limit: f64,
    carrier: DncCarrier,
    next_probe_us: u64,
    start_us: u64,
    seq: u16,
    cands: Vec<(u32, u16)>,
    cand_set: HashSet<(u32, u16)>,
    cand_cursor: usize,
    pub probes_sent: u32,
    #[allow(dead_code)]
    pub resolvers_found: u32,
    #[allow(dead_code)]
    pub poisoned_dropped: u32,
}

impl DncHunter {
    pub fn new(pps_limit: f64, carrier: DncCarrier, now_us: u64) -> Self {
        let mut secret = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut secret);
        Self {
            secret,
            pps_limit: if pps_limit >= 10.0 { pps_limit } else { 300.0 },
            carrier,
            next_probe_us: now_us,
            start_us: now_us,
            seq: 0,
            cands: Vec::new(),
            cand_set: HashSet::new(),
            cand_cursor: 0,
            probes_sent: 0,
            resolvers_found: 0,
            poisoned_dropped: 0,
        }
    }

    pub fn candidate_count(&self) -> usize {
        self.cands.len()
    }

    pub fn add_ip4(&mut self, ip_host: u32, port: u16) {
        if self.cands.len() >= DNC_HUNTER_MAX_CANDS {
            return;
        }
        let port = if port == 0 { 53 } else { port };
        if self.cand_set.insert((ip_host, port)) {
            self.cands.push((ip_host, port));
        }
    }

    pub fn add_addr_str(&mut self, s: &str) {
        let trimmed = s.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            return;
        }
        if let Ok(sa) = trimmed.parse::<SocketAddrV4>() {
            self.add_ip4(u32::from(*sa.ip()), sa.port());
            return;
        }
        if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
            self.add_ip4(u32::from(ip), 53);
        }
    }

    /// Expand an IPv4 CIDR (`/16`..=`/32`) into candidate resolvers with hot-octet prioritization
    /// (`.1`, `.2`, `.53`, `.100`, `.200`, `.254`) matching `dnc_hunter_add_cidr`.
    pub fn add_cidr(&mut self, cidr_str: &str) {
        let trimmed = cidr_str.trim();
        if trimmed.is_empty() {
            return;
        }
        let (ip_part, prefix) = match trimmed.split_once('/') {
            Some((a, b)) => match b.trim().parse::<u32>() {
                Ok(p) if (16..=32).contains(&p) => (a.trim(), p),
                _ => return,
            },
            None => (trimmed, 32),
        };
        let Ok(ip) = ip_part.parse::<Ipv4Addr>() else {
            return;
        };
        let base = u32::from(ip);
        let mask = if prefix == 0 { 0 } else { !0u32 << (32 - prefix) };
        let net = base & mask;
        let count: u32 = if prefix == 32 { 1 } else { 1u32 << (32 - prefix) };

        if count >= 256 {
            const HOT_OCTETS: [u32; 6] = [1, 2, 53, 100, 200, 254];
            let mut s = 0u32;
            while s < count && self.cands.len() < DNC_HUNTER_MAX_CANDS {
                for &oct in &HOT_OCTETS {
                    self.add_ip4(net.wrapping_add(s).wrapping_add(oct), 53);
                }
                s = s.saturating_add(256);
            }
        }
        let start = if count > 2 { 1 } else { 0 };
        for i in start..count {
            if self.cands.len() >= DNC_HUNTER_MAX_CANDS {
                break;
            }
            self.add_ip4(net.wrapping_add(i), 53);
        }
    }

    pub fn load_resolv_conf(&mut self) {
        #[cfg(unix)]
        if let Ok(text) = std::fs::read_to_string("/etc/resolv.conf") {
            for line in text.lines() {
                let l = line.trim();
                if let Some(rest) = l.strip_prefix("nameserver") {
                    if let Some(ip) = rest.split_whitespace().next() {
                        self.add_addr_str(ip);
                    }
                }
            }
        }
    }

    pub fn load_default_seeds(&mut self) {
        for &seed in DEFAULT_SEEDS {
            self.add_addr_str(seed);
        }
    }

    pub fn load_cache(&mut self, path: &str) {
        if let Ok(text) = std::fs::read_to_string(path) {
            for line in text.lines() {
                let l = line.trim();
                if l.is_empty() || l.starts_with('#') {
                    continue;
                }
                if let Some(tok) = l.split_whitespace().next() {
                    self.add_addr_str(tok);
                }
            }
        }
    }

    pub fn save_cache(path: &str, addrs: &[SocketAddr]) {
        let mut out = String::from("# dnc verified swarm resolvers\n");
        for &sa in addrs {
            if let SocketAddr::V4(v4) = sa {
                out.push_str(&format!("{}:{}\n", v4.ip(), v4.port()));
            }
        }
        let _ = std::fs::write(path, out);
    }

    /// Generate up to 16 rate-limited authenticated probe queries ready to send.
    pub fn next_probe_batch(
        &mut self,
        id: &DncIdentity,
        domains: &[String],
        now_us: u64,
    ) -> Vec<(SocketAddr, Vec<u8>)> {
        if self.cands.is_empty() || domains.is_empty() {
            return Vec::new();
        }
        let mut batch = Vec::new();
        let step_us = ((1_000_000.0 / self.pps_limit) as u64).max(200);
        let qtype = self.carrier.qtype();
        let pflags: u8 = 0x03 | if self.carrier == DncCarrier::TxtAscii { 0x04 } else { 0x00 };
        let epoch_10s = (now_us.saturating_sub(self.start_us) / 10_000_000) as u32;

        while batch.len() < 16 && now_us >= self.next_probe_us {
            let idx = self.cand_cursor % self.cands.len();
            self.cand_cursor = self.cand_cursor.wrapping_add(1);

            let (ip_h, port) = self.cands[idx];
            let zidx = (self.seq as usize % domains.len()) as u8;
            let token = hunter_compute_token(&self.secret, ip_h, port, epoch_10s, zidx);
            let preq = DncProbeReq {
                hunter_token: token,
                probe_flags: pflags,
                domain_idx: zidx,
                probe_seq: self.seq,
            };
            self.seq = self.seq.wrapping_add(1);

            let raw = probe_seal_req(id, &preq);
            let dns_id = ((token ^ (token >> 16)) & 0xFFFF) as u16;
            let dns_id = if dns_id == 0 { 1 } else { dns_id };
            if let Ok(wire) = build_query(
                dns_id,
                &domains[zidx as usize],
                qtype,
                DncEncoding::Base36,
                DncLabelMode::Turbo,
                DNC_DEFAULT_EDNS_SIZE,
                &raw,
            ) {
                let dst = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(ip_h), port));
                batch.push((dst, wire));
                self.probes_sent = self.probes_sent.saturating_add(1);
            }

            if self.next_probe_us + step_us < now_us {
                self.next_probe_us = now_us + step_us;
            } else {
                self.next_probe_us += step_us;
            }

            if self.cand_cursor >= self.cands.len() && self.pps_limit > 15.0 {
                self.pps_limit = 10.0;
                break;
            }
        }
        batch
    }

    /// Authenticate an incoming probe reply and return the verified resolver if genuine.
    pub fn handle_reply(
        &mut self,
        id: &DncIdentity,
        from: SocketAddr,
        wire: &[u8],
        now_us: u64,
    ) -> Option<DiscoveredResolver> {
        let SocketAddr::V4(v4) = from else {
            return None;
        };
        let ip_h = u32::from(*v4.ip());
        let port = v4.port();

        let Ok(ans) = parse_answer(wire, self.carrier) else {
            self.poisoned_dropped = self.poisoned_dropped.saturating_add(1);
            return None;
        };
        if ans.rcode != DNC_RCODE_NOERROR || ans.payload.len() < DNC_PROBE_RSP_LEN {
            self.poisoned_dropped = self.poisoned_dropped.saturating_add(1);
            return None;
        }
        let Ok(rsp) = probe_open_rsp(id, &ans.payload) else {
            self.poisoned_dropped = self.poisoned_dropped.saturating_add(1);
            return None;
        };

        let cur_epoch = (now_us.saturating_sub(self.start_us) / 10_000_000) as u32;
        let t_now = hunter_compute_token(&self.secret, ip_h, port, cur_epoch, rsp.domain_idx);
        let t_prev = if cur_epoch > 0 {
            hunter_compute_token(&self.secret, ip_h, port, cur_epoch - 1, rsp.domain_idx)
        } else {
            t_now
        };
        if rsp.echoed_token != t_now && rsp.echoed_token != t_prev {
            self.poisoned_dropped = self.poisoned_dropped.saturating_add(1);
            return None;
        }

        self.resolvers_found = self.resolvers_found.saturating_add(1);
        let observed_edns = rsp.observed_edns.clamp(512, DNC_DEFAULT_EDNS_SIZE);
        Some(DiscoveredResolver {
            addr: from,
            egress_cluster_id: rsp.egress_cluster_id,
            observed_edns,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn siphash24_matches_reference_test_vector() {
        // RFC/reference SipHash-2-4 test vector for key 0x00..0x0f and 15-byte msg 0x00..0x0e
        let key: [u8; 16] = core::array::from_fn(|i| i as u8);
        let msg: [u8; 15] = core::array::from_fn(|i| i as u8);
        assert_eq!(siphash24(&key, &msg), 0xa129_ca61_49be_45e5);
    }

    #[test]
    fn hunter_cidr_prioritizes_hot_octets() {
        let mut h = DncHunter::new(300.0, DncCarrier::Txt, 0);
        h.add_cidr("198.51.100.0/24");
        assert!(h.candidate_count() >= 254);
        assert_eq!(Ipv4Addr::from(h.cands[0].0), Ipv4Addr::new(198, 51, 100, 1));
        assert_eq!(Ipv4Addr::from(h.cands[2].0), Ipv4Addr::new(198, 51, 100, 53));
    }
}
