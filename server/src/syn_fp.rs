//! Pure-Rust passive L3/L4 NAT device detector using Linux `AF_PACKET` + BPF
//! TCP SYN inspection and RFC 7323 `TSval` linear clock clustering.
//!
//! Even when two identical Linux/Android/iOS/macOS devices share the exact same
//! Wi-Fi/NAT public IP, each device's kernel generates its own `TSval` offset
//! (`uptime_ms + hash(lan_ip, server_ip)`) before NAT. By capturing incoming
//! TCP SYN headers in-kernel via BPF and clustering `(ttl, tcp_opts, tsval_line)`
//! per public IP, `rcore-server` detects distinct behind-NAT devices in < 1 ms.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use dashmap::DashMap;

#[derive(Debug, Clone)]
pub struct SynFingerprint {
    pub ttl: u8,
    pub ip_id: u16,
    pub window: u16,
    pub mss: Option<u16>,
    pub wscale: Option<u8>,
    pub tsval: Option<u32>,
    /// Compact signature of TCP option kinds in wire order (e.g. `"2,4,8,1,3"`).
    pub opts_sig: String,
    pub captured_at: Instant,
}

impl SynFingerprint {
    pub fn os_family(&self) -> &'static str {
        // Initial TTL survives home NAT (decremented by hops):
        // Windows starts at 128 (~90..=128), Linux/Android/iOS/macOS start at 64 (~32..=64).
        if self.ttl > 64 && self.ttl <= 128 {
            return "Windows";
        }
        if self.ttl <= 64 {
            // Apple (iOS/macOS) typically uses WScale=6 and option order 2,1,3,1,1,8,4,2...
            if self.wscale == Some(6) && self.opts_sig.starts_with("2,1,3") {
                return "iOS/macOS";
            }
            if self.tsval.is_some() {
                return "Linux/Android";
            }
            return "Unix/Other";
        }
        "Unknown"
    }
}

/// Resolution result for an incoming connection's device identity.
#[derive(Debug, Clone)]
pub struct ResolvedNatDevice {
    pub device_key: String,
    pub device_label: String,
    pub os_family: String,
    pub nat_cluster_id: Option<u32>,
}

struct TsCluster {
    id: u32,
    os_family: &'static str,
    opts_sig: String,
    /// Reference `(arrival_time, tsval)` anchor for linear prediction.
    anchor_time: Instant,
    anchor_tsval: Option<u32>,
    /// Learned clock rate in Hz (1000, 250, or 100); 0 = unknown yet.
    clock_hz: u32,
    last_seen: Instant,
}

struct IpNatState {
    next_cluster_id: u32,
    clusters: Vec<TsCluster>,
    /// Tracks consecutive unmatched TSvals in a short window to detect ISP
    /// middleboxes that randomize TSval on every SYN (prevents false positives).
    rapid_new_tsval_count: u32,
    window_start: Instant,
    tsval_unreliable: bool,
}

impl Default for IpNatState {
    fn default() -> Self {
        Self {
            next_cluster_id: 1,
            clusters: Vec::new(),
            rapid_new_tsval_count: 0,
            window_start: Instant::now(),
            tsval_unreliable: false,
        }
    }
}

pub struct SynTracker {
    /// Recent SYN headers indexed by `(client_ip, client_port)`.
    syn_map: DashMap<(IpAddr, u16), SynFingerprint>,
    /// Per-public-IP behind-NAT device clusters.
    nat_clusters: DashMap<IpAddr, Mutex<IpNatState>>,
    /// Whether the Linux `AF_PACKET` BPF sniffer is active.
    sniffer_active: AtomicBool,
}

impl SynTracker {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            syn_map: DashMap::new(),
            nat_clusters: DashMap::new(),
            sniffer_active: AtomicBool::new(false),
        })
    }

    pub fn is_sniffer_active(&self) -> bool {
        self.sniffer_active.load(Ordering::Relaxed)
    }

    /// Start background Linux `AF_PACKET` + BPF SYN sniffer (best-effort:
    /// requires `CAP_NET_RAW`; gracefully degrades if unprivileged).
    pub fn start_background(self: &Arc<Self>) {
        // Periodic GC for stale SYN entries
        let gc_self = self.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(30));
            loop {
                interval.tick().await;
                let now = Instant::now();
                gc_self
                    .syn_map
                    .retain(|_, fp| now.duration_since(fp.captured_at) < Duration::from_secs(30));
            }
        });

        #[cfg(target_os = "linux")]
        {
            let cap_self = self.clone();
            std::thread::Builder::new()
                .name("rcore-syn-bpf".into())
                .spawn(move || {
                    if let Err(e) = linux_bpf::run_syn_sniffer(&cap_self) {
                        eprintln!(
                            "[syn_fp] passive TCP SYN NAT sniffer inactive ({e}); \
                             falling back to IP + HWID + tunnel limiting \
                             (grant CAP_NET_RAW to enable same-NAT TSval device detection)"
                        );
                    }
                })
                .ok();
        }
    }

    /// Manually record a parsed SYN fingerprint (used by BPF sniffer and unit tests).
    pub fn record_syn(&self, src: SocketAddr, fp: SynFingerprint) {
        if self.syn_map.len() > 65_536 {
            let now = Instant::now();
            self.syn_map
                .retain(|_, v| now.duration_since(v.captured_at) < Duration::from_secs(15));
        }
        self.syn_map.insert((src.ip(), src.port()), fp);
    }

    /// Resolve a behind-NAT device identity for an accepted TCP connection.
    pub fn resolve_device(
        &self,
        peer: SocketAddr,
        window_secs: u64,
        enabled: bool,
    ) -> ResolvedNatDevice {
        let peer_ip = crate::limiter::normalize_ip(peer.ip());
        if !enabled {
            return ResolvedNatDevice {
                device_key: format!("ip:{peer_ip}"),
                device_label: peer_ip.to_string(),
                os_family: "Unknown".to_string(),
                nat_cluster_id: None,
            };
        }

        let ttl = Duration::from_secs(window_secs.max(30));

        let fp = match self.syn_map.remove(&(peer_ip, peer.port())) {
            Some((_, fp)) if fp.captured_at.elapsed() < Duration::from_secs(30) => fp,
            _ => {
                // If BPF hasn't delivered this SYN yet (race during connection burst),
                // reuse an active NAT cluster for this exact IP instead of minting a
                // conflicting `ip:<IP>` device key that could falsely trigger max_devices=1!
                if let Some(entry) = self.nat_clusters.get(&peer_ip) {
                    if let Ok(st) = entry.value().lock() {
                        let now = Instant::now();
                        if let Some(c) = st
                            .clusters
                            .iter()
                            .filter(|c| now.duration_since(c.last_seen) < ttl)
                            .max_by_key(|c| c.last_seen)
                        {
                            let cid = c.id;
                            let os = c.os_family;
                            return ResolvedNatDevice {
                                device_key: format!("nat:{peer_ip}#{cid}"),
                                device_label: format!("{os} #{cid} ({peer_ip})"),
                                os_family: os.to_string(),
                                nat_cluster_id: Some(cid),
                            };
                        }
                    }
                }
                return ResolvedNatDevice {
                    device_key: format!("ip:{peer_ip}"),
                    device_label: peer_ip.to_string(),
                    os_family: "Unknown".to_string(),
                    nat_cluster_id: None,
                };
            }
        };

        let os = fp.os_family();
        let now = fp.captured_at;

        let entry = self
            .nat_clusters
            .entry(peer_ip)
            .or_insert_with(|| Mutex::new(IpNatState::default()));
        let mut st = entry.lock().unwrap();

        // Evict stale clusters
        st.clusters.retain(|c| now.duration_since(c.last_seen) < ttl);

        // Reset ISP TSval-randomization detector every 15s
        if now.duration_since(st.window_start) > Duration::from_secs(15) {
            st.window_start = now;
            st.rapid_new_tsval_count = 0;
        }

        // Try matching an existing cluster for this public IP
        let tsval_unreliable = st.tsval_unreliable;
        let mut matched_idx: Option<usize> = None;
        for (idx, c) in st.clusters.iter_mut().enumerate() {
            if c.os_family != os {
                continue;
            }
            match (c.anchor_tsval, fp.tsval) {
                (Some(ref_ts), Some(cur_ts)) if !tsval_unreliable => {
                    let dt = now
                        .saturating_duration_since(c.anchor_time)
                        .as_secs_f64()
                        .max(0.0);
                    let delta_ts = cur_ts.wrapping_sub(ref_ts) as i32;
                    // Test learned clock rate first, else test standard OS rates (1000, 250, 100 Hz)
                    let rates: &[u32] = if c.clock_hz > 0 {
                        &[c.clock_hz]
                    } else {
                        &[1000, 250, 100]
                    };
                    let mut hit_rate = None;
                    for &hz in rates {
                        let expected = dt * (hz as f64);
                        // Allow generous +/- (0.4s + 2% drift) tolerance for network jitter
                        let tol = (hz as f64) * 0.4 + expected * 0.02 + 20.0;
                        if (delta_ts as f64 - expected).abs() <= tol {
                            hit_rate = Some(hz);
                            break;
                        }
                    }
                    if let Some(hz) = hit_rate {
                        if c.clock_hz == 0 && dt >= 0.25 {
                            c.clock_hz = hz;
                        }
                        c.anchor_time = now;
                        c.anchor_tsval = Some(cur_ts);
                        c.last_seen = now;
                        matched_idx = Some(idx);
                        break;
                    }
                }
                // Without TSval (e.g. Windows or TSval marked unreliable), match by OS + TCP options sig
                (None, None) | (_, _) if tsval_unreliable || fp.tsval.is_none() => {
                    if c.opts_sig == fp.opts_sig {
                        c.last_seen = now;
                        matched_idx = Some(idx);
                        break;
                    }
                }
                _ => {}
            }
        }

        if let Some(idx) = matched_idx {
            let cid = st.clusters[idx].id;
            return ResolvedNatDevice {
                device_key: format!("nat:{peer_ip}#{cid}"),
                device_label: format!("{os} #{cid} ({peer_ip})"),
                os_family: os.to_string(),
                nat_cluster_id: Some(cid),
            };
        }

        // Guard against middleboxes or OS kernels randomizing TSval per connection
        if fp.tsval.is_some() && !st.tsval_unreliable {
            st.rapid_new_tsval_count += 1;
            if st.rapid_new_tsval_count > 4 {
                st.tsval_unreliable = true;
                st.clusters.clear();
                let cid = 1;
                st.clusters.push(TsCluster {
                    id: cid,
                    os_family: os,
                    opts_sig: fp.opts_sig.clone(),
                    anchor_time: now,
                    anchor_tsval: None,
                    clock_hz: 0,
                    last_seen: now,
                });
                return ResolvedNatDevice {
                    device_key: format!("nat:{peer_ip}#{cid}"),
                    device_label: format!("{os} #{cid} ({peer_ip})"),
                    os_family: os.to_string(),
                    nat_cluster_id: Some(cid),
                };
            }
        }

        let cid = st.next_cluster_id;
        st.next_cluster_id = st.next_cluster_id.saturating_add(1);
        let anchor_tsval = if st.tsval_unreliable { None } else { fp.tsval };
        st.clusters.push(TsCluster {
            id: cid,
            os_family: os,
            opts_sig: fp.opts_sig,
            anchor_time: now,
            anchor_tsval,
            clock_hz: 0,
            last_seen: now,
        });

        ResolvedNatDevice {
            device_key: format!("nat:{peer_ip}#{cid}"),
            device_label: format!("{os} #{cid} ({peer_ip})"),
            os_family: os.to_string(),
            nat_cluster_id: Some(cid),
        }
    }

    /// Return a summary of currently tracked public IPs and their active NAT cluster counts.
    pub fn summary(&self) -> HashMap<String, usize> {
        let mut out = HashMap::new();
        for entry in self.nat_clusters.iter() {
            if let Ok(st) = entry.value().lock() {
                if !st.clusters.is_empty() {
                    out.insert(entry.key().to_string(), st.clusters.len());
                }
            }
        }
        out
    }
}

/// Parse an Ethernet + IPv4 + TCP SYN frame into `(src_addr, SynFingerprint)`.
pub fn parse_eth_ipv4_syn(pkt: &[u8]) -> Option<(SocketAddr, SynFingerprint)> {
    if pkt.len() < 14 + 20 + 20 {
        return None;
    }
    // EtherType == 0x0800 (IPv4)
    if pkt[12] != 0x08 || pkt[13] != 0x00 {
        return None;
    }
    let ip = &pkt[14..];
    if (ip[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((ip[0] & 0x0f) as usize) * 4;
    if ihl < 20 || ip.len() < ihl + 20 {
        return None;
    }
    if ip[9] != 6 {
        return None; // Not TCP
    }
    let ttl = ip[8];
    let ip_id = u16::from_be_bytes([ip[4], ip[5]]);
    let src_ip = IpAddr::V4(Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]));

    let tcp = &ip[ihl..];
    let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
    let data_off = ((tcp[12] >> 4) as usize) * 4;
    let flags = tcp[13];
    // Must be SYN=1, ACK=0
    if (flags & 0x12) != 0x02 || data_off < 20 || tcp.len() < data_off {
        return None;
    }
    let window = u16::from_be_bytes([tcp[14], tcp[15]]);

    let mut mss = None;
    let mut wscale = None;
    let mut tsval = None;
    let mut kinds: Vec<String> = Vec::new();

    let opts = &tcp[20..data_off];
    let mut i = 0usize;
    while i < opts.len() {
        let kind = opts[i];
        kinds.push(kind.to_string());
        match kind {
            0 => break, // EOL
            1 => {
                i += 1; // NOP
            }
            _ => {
                if i + 1 >= opts.len() {
                    break;
                }
                let olen = opts[i + 1] as usize;
                if olen < 2 || i + olen > opts.len() {
                    break;
                }
                let val = &opts[i + 2..i + olen];
                match kind {
                    2 if val.len() == 2 => mss = Some(u16::from_be_bytes([val[0], val[1]])),
                    3 if val.len() == 1 => wscale = Some(val[0]),
                    8 if val.len() == 8 => {
                        tsval = Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]]));
                    }
                    _ => {}
                }
                i += olen;
            }
        }
    }

    Some((
        SocketAddr::new(src_ip, src_port),
        SynFingerprint {
            ttl,
            ip_id,
            window,
            mss,
            wscale,
            tsval,
            opts_sig: kinds.join(","),
            captured_at: Instant::now(),
        },
    ))
}

#[cfg(target_os = "linux")]
mod linux_bpf {
    use super::*;
    use anyhow::{anyhow, Result};

    #[repr(C)]
    struct SockFilter {
        code: u16,
        jt: u8,
        jf: u8,
        k: u32,
    }

    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }

    pub fn run_syn_sniffer(tracker: &SynTracker) -> Result<()> {
        const ETH_P_IP: u16 = 0x0800;
        let proto = (ETH_P_IP.to_be()) as libc::c_int;
        let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW, proto) };
        if fd < 0 {
            return Err(anyhow!(
                "socket(AF_PACKET) failed: {}",
                std::io::Error::last_os_error()
            ));
        }

        // Classic BPF: accept ONLY Ethernet -> IPv4 -> non-fragmented TCP SYN (SYN=1, ACK=0)
        let filter: [SockFilter; 12] = [
            SockFilter { code: 0x28, jt: 0, jf: 0, k: 12 },     // [0]  A = ethertype
            SockFilter { code: 0x15, jt: 0, jf: 8, k: 0x0800 }, // [1]  if != IPv4 -> drop [10]
            SockFilter { code: 0x30, jt: 0, jf: 0, k: 23 },     // [2]  A = ip.proto
            SockFilter { code: 0x15, jt: 0, jf: 6, k: 6 },      // [3]  if != TCP -> drop [10]
            SockFilter { code: 0x28, jt: 0, jf: 0, k: 20 },     // [4]  A = ip.frag
            SockFilter { code: 0x45, jt: 4, jf: 0, k: 0x1fff }, // [5]  if frag != 0 -> drop [10]
            SockFilter { code: 0xb1, jt: 0, jf: 0, k: 14 },     // [6]  X = IPv4 IHL * 4
            SockFilter { code: 0x50, jt: 0, jf: 0, k: 27 },     // [7]  A = tcp.flags (14+X+13)
            SockFilter { code: 0x54, jt: 0, jf: 0, k: 0x12 },   // [8]  A &= (SYN | ACK)
            SockFilter { code: 0x15, jt: 1, jf: 0, k: 0x02 },   // [9]  if == SYN -> accept [11]
            SockFilter { code: 0x06, jt: 0, jf: 0, k: 0 },      // [10] RET 0 (drop)
            SockFilter { code: 0x06, jt: 0, jf: 0, k: 160 },    // [11] RET 160 bytes
        ];

        let prog = SockFprog {
            len: filter.len() as u16,
            filter: filter.as_ptr(),
        };

        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_ATTACH_FILTER,
                (&prog as *const SockFprog).cast(),
                std::mem::size_of::<SockFprog>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(anyhow!("SO_ATTACH_FILTER failed: {err}"));
        }

        tracker.sniffer_active.store(true, Ordering::Relaxed);
        eprintln!("[syn_fp] Linux AF_PACKET BPF TCP-SYN NAT device detector active");

        let mut buf = [0u8; 256];
        loop {
            let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n <= 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
            if let Some((src, fp)) = parse_eth_ipv4_syn(&buf[..n as usize]) {
                tracker.record_syn(src, fp);
            }
        }

        tracker.sniffer_active.store(false, Ordering::Relaxed);
        unsafe { libc::close(fd) };
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn separates_two_identical_linux_laptops_behind_same_nat_by_tsval() {
        let tracker = SynTracker::new();
        let nat_ip: IpAddr = "198.51.100.50".parse().unwrap();
        let t0 = Instant::now();

        // Laptop A: TSval offset ~ 100_000
        let a1 = SocketAddr::new(nat_ip, 40001);
        tracker.record_syn(
            a1,
            SynFingerprint {
                ttl: 56,
                ip_id: 1,
                window: 64240,
                mss: Some(1460),
                wscale: Some(7),
                tsval: Some(100_000),
                opts_sig: "2,4,8,1,3".into(),
                captured_at: t0,
            },
        );
        let dev_a1 = tracker.resolve_device(a1, 180, true);

        // Laptop B (exact same Linux kernel & options, different TSval offset ~ 950_000_000)
        let b1 = SocketAddr::new(nat_ip, 40002);
        tracker.record_syn(
            b1,
            SynFingerprint {
                ttl: 56,
                ip_id: 2,
                window: 64240,
                mss: Some(1460),
                wscale: Some(7),
                tsval: Some(950_000_000),
                opts_sig: "2,4,8,1,3".into(),
                captured_at: t0,
            },
        );
        let dev_b1 = tracker.resolve_device(b1, 180, true);

        assert_ne!(dev_a1.device_key, dev_b1.device_key);
        assert_eq!(dev_a1.os_family, "Linux/Android");
        assert_eq!(dev_b1.os_family, "Linux/Android");

        // Second connection from Laptop A stays on Laptop A's cluster
        let a2 = SocketAddr::new(nat_ip, 40003);
        tracker.record_syn(
            a2,
            SynFingerprint {
                ttl: 56,
                ip_id: 3,
                window: 64240,
                mss: Some(1460),
                wscale: Some(7),
                tsval: Some(100_050),
                opts_sig: "2,4,8,1,3".into(),
                captured_at: t0 + Duration::from_millis(50),
            },
        );
        let dev_a2 = tracker.resolve_device(a2, 180, true);
        assert_eq!(dev_a1.device_key, dev_a2.device_key);
    }
}
