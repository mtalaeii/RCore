//! 100% pure-Rust `DNSTT` / `NoizDNS` / `VayDNS` outbound client:
//! - Exact wire compatibility with David Fifield's `dnstt-server`, `NoizDNS` DPI-evasion,
//!   `VayDNS` custom client-ID sizing, `SlipGate`, `dnstm`, and `SlipNet`.
//! - Stack: DNS TXT (UDP/DoT/DoH, multi-resolver) <-> KCP ARQ (`xtaci/kcp-go`)
//!   <-> `Noise_NK_25519_ChaChaPoly_BLAKE2s` <-> `smux` v1 <-> SOCKS5 / raw TCP backend.

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use async_trait::async_trait;
use rand::{Rng, RngCore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, Mutex as AsyncMutex};

use crate::common::{BoxPacketConn, BoxStream, ManagedStream, TargetAddr};
use crate::outbound::dnstunnel::kcp::KcpState;
use crate::outbound::dnstunnel::noise_nk::connect_noise_nk;
use crate::outbound::dnstunnel::smux::SmuxSession;
use crate::outbound::dnstunnel::{
    build_dns_txt_query, dns_name_capacity, socks5_handshake, DnsExchanger, DnsTransport,
};
use crate::outbound::Outbound;
use crate::{log_debug, log_info};

const MAX_INFLIGHT_QUERIES: usize = 8;
const DNS_QUERY_TIMEOUT: Duration = Duration::from_secs(6);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(25);
const KCP_TICK_MS: u64 = 25;
const MIN_POLL_DELAY_MS: u64 = 30;
const MAX_POLL_DELAY_MS: u64 = 2000;

fn fill_random(buf: &mut [u8]) {
    rand::thread_rng().fill_bytes(buf);
}

fn rand_nonzero_u32() -> u32 {
    let mut rng = rand::thread_rng();
    loop {
        let v: u32 = rng.gen();
        if v != 0 {
            return v;
        }
    }
}

fn rand_range_usize(lo: usize, hi: usize) -> usize {
    if lo >= hi {
        return lo;
    }
    rand::thread_rng().gen_range(lo..=hi)
}

/// Encode a `dnstt` upstream DNS QNAME raw payload:
/// `[client_id][0xe0 | pad_len][pad_bytes]([pkt_len (<0xe0)][kcp_pkt])*`
pub fn encode_dnstt_upstream(
    client_id: &[u8],
    packets: &[Vec<u8>],
    max_raw: usize,
    noiz_stealth: bool,
) -> Vec<u8> {
    let is_poll = packets.is_empty();
    let packets_bytes: usize = packets.iter().map(|p| 1 + p.len()).sum();
    let avail_for_pad = max_raw
        .saturating_sub(client_id.len())
        .saturating_sub(1)
        .saturating_sub(packets_bytes)
        .min(31);

    let pad_len = if noiz_stealth {
        let lo = if is_poll { 6 } else { 3 }.min(avail_for_pad);
        let hi = if is_poll { 24 } else { 14 }.min(avail_for_pad);
        rand_range_usize(lo, hi)
    } else if is_poll {
        8usize.min(avail_for_pad)
    } else {
        3usize.min(avail_for_pad)
    };

    let mut out = Vec::with_capacity(client_id.len() + 1 + pad_len + packets_bytes);
    out.extend_from_slice(client_id);
    out.push(0xe0 | (pad_len as u8));
    if pad_len > 0 {
        let start = out.len();
        out.resize(start + pad_len, 0);
        fill_random(&mut out[start..]);
    }
    for pkt in packets {
        if pkt.len() < 0xe0 {
            out.push(pkt.len() as u8);
            out.extend_from_slice(pkt);
        }
    }
    out
}

/// Decode a `dnstt` downstream DNS TXT payload into raw KCP packets:
/// sequence of `[u16 BE pkt_len][kcp_pkt]`.
pub fn decode_dnstt_downstream(txt: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 2 <= txt.len() {
        let len = u16::from_be_bytes([txt[pos], txt[pos + 1]]) as usize;
        pos += 2;
        if pos + len > txt.len() {
            break;
        }
        if len > 0 {
            out.push(txt[pos..pos + len].to_vec());
        }
        pos += len;
    }
    out
}

/// Parse a 64-char hex-encoded Curve25519 DNSTT server public key.
pub fn parse_dnstt_pubkey(pubkey_hex: &str) -> Result<[u8; 32]> {
    let clean = pubkey_hex.trim();
    let bytes = hex::decode(clean)
        .with_context(|| format!("invalid DNSTT pubkey hex (expected 64 hex chars, got len {})", clean.len()))?;
    if bytes.len() != 32 {
        bail!(
            "DNSTT pubkey must decode to 32 bytes (64 hex chars), got {} bytes",
            bytes.len()
        );
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Start the KCP-over-DNS-TXT transport engine and return a reliable `BoxStream`
/// suitable for running `connect_noise_nk`.
fn start_kcp_dns_stream(
    tag: String,
    domain: String,
    exchanger: Arc<DnsExchanger>,
    client_id_size: usize,
    noiz_stealth: bool,
    mtu_override: Option<usize>,
) -> Result<BoxStream> {
    let raw_cap = dns_name_capacity(&domain);
    let cid_len = client_id_size.clamp(1, 16);
    // Reserve client_id + padding header (1) + min data padding (3) + packet len prefix (1)
    let overhead = cid_len + 5;
    if raw_cap <= overhead + 40 {
        bail!(
            "DNSTT domain '{domain}' is too long for DNS tunneling (QNAME raw capacity {raw_cap}B)"
        );
    }
    let max_kcp_mtu = (raw_cap - overhead).min(223);
    let kcp_mtu = match mtu_override {
        Some(m) if m >= 48 => m.min(max_kcp_mtu),
        _ => max_kcp_mtu,
    };

    let mut client_id = vec![0u8; cid_len];
    fill_random(&mut client_id);
    let conv = rand_nonzero_u32();

    let (app, inner) = tokio::io::duplex(64 * 1024);

    let engine = tokio::spawn(async move {
        let (mut app_r, mut app_w) = tokio::io::split(inner);
        let mut kcp = KcpState::new(conv, kcp_mtu);
        let (resp_tx, mut resp_rx) = mpsc::channel::<Result<Vec<u8>>>(64);
        let mut inflight: usize = 0;
        let mut poll_delay = Duration::from_millis(MIN_POLL_DELAY_MS);
        let mut last_poll = Instant::now() - Duration::from_secs(1);
        let start = Instant::now();
        let mut tick = tokio::time::interval(Duration::from_millis(KCP_TICK_MS));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        let mut read_buf = [0u8; 4096];
        let mut recv_buf = [0u8; 4096];
        let mut consecutive_errors: u32 = 0;

        let spawn_query = |packets: &[Vec<u8>],
                           inflight: &mut usize,
                           domain: &str,
                           client_id: &[u8],
                           exchanger: &Arc<DnsExchanger>,
                           resp_tx: &mpsc::Sender<Result<Vec<u8>>>| {
            let raw = encode_dnstt_upstream(client_id, packets, raw_cap, noiz_stealth);
            match build_dns_txt_query(domain, &raw, noiz_stealth) {
                Ok((tx_id, query)) => {
                    *inflight += 1;
                    let ex = exchanger.clone();
                    let tx = resp_tx.clone();
                    tokio::spawn(async move {
                        let res = ex.exchange(&query, tx_id, DNS_QUERY_TIMEOUT).await;
                        let _ = tx.send(res).await;
                    });
                }
                Err(e) => {
                    log_debug!("dnstt", "[{}] query build error: {e}", tag);
                }
            }
        };

        // Pack outgoing KCP packets greedily into as few DNS queries as fit in `raw_cap`.
        let flush_kcp_packets = |kcp_pkts: Vec<Vec<u8>>,
                                 inflight: &mut usize,
                                 domain: &str,
                                 client_id: &[u8],
                                 exchanger: &Arc<DnsExchanger>,
                                 resp_tx: &mpsc::Sender<Result<Vec<u8>>>|
         -> usize {
            let mut sent_queries = 0usize;
            let mut batch: Vec<Vec<u8>> = Vec::new();
            let mut batch_bytes = 0usize;
            let max_payload = raw_cap.saturating_sub(client_id.len() + 4);
            for pkt in kcp_pkts {
                let need = 1 + pkt.len();
                if !batch.is_empty() && batch_bytes + need > max_payload {
                    spawn_query(&batch, inflight, domain, client_id, exchanger, resp_tx);
                    sent_queries += 1;
                    batch.clear();
                    batch_bytes = 0;
                }
                batch_bytes += need;
                batch.push(pkt);
            }
            if !batch.is_empty() {
                spawn_query(&batch, inflight, domain, client_id, exchanger, resp_tx);
                sent_queries += 1;
            }
            sent_queries
        };

        loop {
            let can_read = kcp.wait_snd() < 64;
            tokio::select! {
                res = app_r.read(&mut read_buf), if can_read => {
                    match res {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            kcp.send(&read_buf[..n]);
                            let now_ms = start.elapsed().as_millis() as u32;
                            let pkts = kcp.flush(now_ms);
                            if !pkts.is_empty() {
                                flush_kcp_packets(pkts, &mut inflight, &domain, &client_id, &exchanger, &resp_tx);
                                poll_delay = Duration::from_millis(MIN_POLL_DELAY_MS);
                                last_poll = Instant::now();
                            }
                        }
                    }
                }

                Some(dns_res) = resp_rx.recv() => {
                    inflight = inflight.saturating_sub(1);
                    match dns_res {
                        Ok(txt) if !txt.is_empty() => {
                            consecutive_errors = 0;
                            let down_pkts = decode_dnstt_downstream(&txt);
                            for pkt in down_pkts {
                                kcp.input(&pkt);
                            }
                            let mut drained = Vec::new();
                            loop {
                                let n = kcp.recv(&mut recv_buf);
                                if n == 0 {
                                    break;
                                }
                                drained.extend_from_slice(&recv_buf[..n]);
                            }
                            if !drained.is_empty() && app_w.write_all(&drained).await.is_err() {
                                break;
                            }
                            let now_ms = start.elapsed().as_millis() as u32;
                            let pkts = kcp.flush(now_ms);
                            let sent = if !pkts.is_empty() {
                                flush_kcp_packets(pkts, &mut inflight, &domain, &client_id, &exchanger, &resp_tx)
                            } else {
                                0
                            };
                            poll_delay = Duration::from_millis(MIN_POLL_DELAY_MS);
                            // Server had data: immediately send follow-up poll(s) to saturate downlink
                            if sent == 0 && inflight < MAX_INFLIGHT_QUERIES {
                                spawn_query(&[], &mut inflight, &domain, &client_id, &exchanger, &resp_tx);
                                last_poll = Instant::now();
                            }
                        }
                        Ok(_) => {
                            // Empty TXT response: back off poll delay smoothly
                            consecutive_errors = 0;
                            poll_delay = (poll_delay * 2).min(Duration::from_millis(MAX_POLL_DELAY_MS));
                        }
                        Err(e) => {
                            consecutive_errors = consecutive_errors.saturating_add(1);
                            if consecutive_errors <= 3 || consecutive_errors % 20 == 0 {
                                log_debug!("dnstt", "[{}] DNS exchange error (#{consecutive_errors}): {e}", tag);
                            }
                            poll_delay = (poll_delay * 2).min(Duration::from_millis(MAX_POLL_DELAY_MS));
                        }
                    }
                }

                _ = tick.tick() => {
                    let now_ms = start.elapsed().as_millis() as u32;
                    let pkts = kcp.flush(now_ms);
                    let mut sent = 0usize;
                    if !pkts.is_empty() && inflight < MAX_INFLIGHT_QUERIES + 4 {
                        sent = flush_kcp_packets(pkts, &mut inflight, &domain, &client_id, &exchanger, &resp_tx);
                        if sent > 0 {
                            last_poll = Instant::now();
                        }
                    }
                    if kcp.has_recv_data() {
                        let mut drained = Vec::new();
                        loop {
                            let n = kcp.recv(&mut recv_buf);
                            if n == 0 {
                                break;
                            }
                            drained.extend_from_slice(&recv_buf[..n]);
                        }
                        if !drained.is_empty() && app_w.write_all(&drained).await.is_err() {
                            break;
                        }
                    }
                    if sent == 0 && inflight < MAX_INFLIGHT_QUERIES && last_poll.elapsed() >= poll_delay {
                        spawn_query(&[], &mut inflight, &domain, &client_id, &exchanger, &resp_tx);
                        last_poll = Instant::now();
                    }
                }
            }
        }
        let _ = app_w.shutdown().await;
    });

    Ok(Box::new(ManagedStream::new(app, vec![engine])))
}

pub struct DnsttOutbound {
    tag: String,
    domain: String,
    pubkey: [u8; 32],
    exchanger: Arc<DnsExchanger>,
    client_id_size: usize,
    noiz_stealth: bool,
    mtu_override: Option<usize>,
    backend: String,
    socks_user: Option<String>,
    socks_pass: Option<String>,
    session: AsyncMutex<Option<Arc<SmuxSession>>>,
}

impl DnsttOutbound {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        tag: String,
        domain: String,
        pubkey_hex: &str,
        transport: DnsTransport,
        client_id_size: usize,
        noiz_stealth: bool,
        mtu_override: Option<usize>,
        backend: String,
        socks_user: Option<String>,
        socks_pass: Option<String>,
        bind_iface: Option<String>,
    ) -> Result<Self> {
        let domain = domain.trim().trim_matches('.').to_string();
        if domain.is_empty() {
            bail!("DNSTT outbound '{tag}': tunnel domain must not be empty");
        }
        let pubkey = parse_dnstt_pubkey(pubkey_hex)
            .with_context(|| format!("DNSTT outbound '{tag}'"))?;
        let exchanger = DnsExchanger::new(transport, bind_iface);
        Ok(Self {
            tag,
            domain,
            pubkey,
            exchanger,
            client_id_size: if client_id_size == 0 { 8 } else { client_id_size },
            noiz_stealth,
            mtu_override,
            backend: if backend.is_empty() { "socks".into() } else { backend.to_ascii_lowercase() },
            socks_user,
            socks_pass,
            session: AsyncMutex::new(None),
        })
    }

    async fn get_or_connect_session(&self) -> Result<Arc<SmuxSession>> {
        let mut guard = self.session.lock().await;
        if let Some(ref s) = *guard {
            if !s.is_closed() {
                return Ok(s.clone());
            }
            log_debug!("dnstt", "[{}] previous smux/Noise session closed; reconnecting", self.tag);
        }

        // Probe configured resolvers in parallel so dead/blocked resolvers
        // don't stall the KCP + Noise NK handshake.
        self.exchanger.probe_resolvers(&self.domain).await;

        let kcp_stream = start_kcp_dns_stream(
            self.tag.clone(),
            self.domain.clone(),
            self.exchanger.clone(),
            self.client_id_size,
            self.noiz_stealth,
            self.mtu_override,
        )?;

        let noise_stream = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            connect_noise_nk(kcp_stream, self.pubkey),
        )
        .await
        .map_err(|_| {
            anyhow!(
                "DNSTT '{}': Noise NK handshake over '{}' timed out after {}s (verify pubkey, domain, or run `rcore dns-scan`)",
                self.tag,
                self.domain,
                HANDSHAKE_TIMEOUT.as_secs()
            )
        })??;

        let smux = SmuxSession::start_client(noise_stream);
        log_info!(
            "dnstt",
            "[{}] established {} tunnel to '{}' (smux v1 ready)",
            self.tag,
            if self.noiz_stealth { "NoizDNS/DNSTT" } else { "DNSTT" },
            self.domain
        );
        *guard = Some(smux.clone());
        Ok(smux)
    }
}

#[async_trait]
impl Outbound for DnsttOutbound {
    fn tag(&self) -> &str {
        &self.tag
    }

    async fn connect_tcp(&self, target: &TargetAddr) -> Result<BoxStream> {
        let sess = self.get_or_connect_session().await?;
        let mut stream = match sess.open_stream().await {
            Ok(s) => s,
            Err(_) => {
                // Session died between check and open; reset once and reconnect.
                *self.session.lock().await = None;
                let fresh = self.get_or_connect_session().await?;
                fresh.open_stream().await?
            }
        };

        if self.backend != "raw" && self.backend != "direct" {
            socks5_handshake(
                &mut stream,
                target,
                self.socks_user.as_deref(),
                self.socks_pass.as_deref(),
            )
            .await
            .with_context(|| format!("DNSTT '{}': SOCKS5 handshake to {target}", self.tag))?;
        }

        Ok(stream)
    }

    async fn connect_udp(&self, _target: &TargetAddr) -> Result<BoxPacketConn> {
        bail!(
            "DNSTT outbound '{}' carries TCP streams over DNS (note: rcore TUN automatically hijacks DNS over TCP so browsing & apps work seamlessly)",
            self.tag
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dnstt_upstream_and_downstream_framing() {
        let cid = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let p1 = vec![0xaa; 32];
        let p2 = vec![0xbb; 20];
        let up = encode_dnstt_upstream(&cid, &[p1.clone(), p2.clone()], 140, false);
        assert_eq!(&up[..8], &cid);
        assert_eq!(up[8] & 0xe0, 0xe0);
        let pad_len = (up[8] & 0x1f) as usize;
        let mut pos = 9 + pad_len;
        assert_eq!(up[pos] as usize, 32);
        pos += 1;
        assert_eq!(&up[pos..pos + 32], &p1[..]);
        pos += 32;
        assert_eq!(up[pos] as usize, 20);
        pos += 1;
        assert_eq!(&up[pos..pos + 20], &p2[..]);

        // Downstream [u16 BE len][pkt]
        let mut down = Vec::new();
        down.extend_from_slice(&(p1.len() as u16).to_be_bytes());
        down.extend_from_slice(&p1);
        down.extend_from_slice(&(p2.len() as u16).to_be_bytes());
        down.extend_from_slice(&p2);
        let decoded = decode_dnstt_downstream(&down);
        assert_eq!(decoded, vec![p1, p2]);
    }

    #[test]
    fn dnstt_pubkey_validation() {
        let hex_key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let pk = parse_dnstt_pubkey(hex_key).unwrap();
        assert_eq!(pk[0], 0x01);
        assert_eq!(pk[31], 0xef);
        assert!(parse_dnstt_pubkey("abcd").is_err());
    }
}
