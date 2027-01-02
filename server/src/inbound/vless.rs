//! 100% pure-Rust VLESS TCP (`0x01`), UDP (`0x02`), and XTLS-RPRX-Vision server inbound.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{bail, Result};
use rand::{Rng, RngCore};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use uuid::Uuid;

use crate::inbound::ServerContext;
use crate::model::InboundConfig;
use crate::net_util::{
    dial_target, is_private_ip, relay_bidirectional, sniff_payload, BoxStream, PrefixedStream,
    TargetAddr,
};
use crate::syn_fp::ResolvedNatDevice;
use crate::transport::reality::ServerRealityConn;

const VLESS_VERSION: u8 = 0x00;
const CMD_TCP: u8 = 0x01;
const CMD_UDP: u8 = 0x02;

const CMD_PADDING_CONTINUE: u8 = 0x00;
const CMD_PADDING_END: u8 = 0x01;
const CMD_PADDING_DIRECT: u8 = 0x02;
const MAX_VISION_CHUNK: usize = 8192 - 21;

const TLS_HELLO_RETRY_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

struct VlessRequest {
    uuid: Uuid,
    flow: String,
    cmd: u8,
    target: TargetAddr,
}

/// Extract protobuf `Addons { string Flow = 1; }` from VLESS request addons bytes.
fn extract_vless_flow(addons: &[u8]) -> String {
    let mut p = 0usize;
    while p < addons.len() {
        let tag = addons[p];
        p += 1;
        let wire_type = tag & 0x07;
        let field_num = tag >> 3;
        match wire_type {
            2 => {
                // Length-delimited (varint length + bytes)
                let mut len = 0usize;
                let mut shift = 0u32;
                let mut ok = false;
                while p < addons.len() && shift <= 28 {
                    let b = addons[p];
                    p += 1;
                    len |= ((b & 0x7f) as usize) << shift;
                    if (b & 0x80) == 0 {
                        ok = true;
                        break;
                    }
                    shift += 7;
                }
                if !ok || p + len > addons.len() {
                    break;
                }
                if field_num == 1 {
                    if let Ok(s) = std::str::from_utf8(&addons[p..p + len]) {
                        return s.to_string();
                    }
                }
                p += len;
            }
            0 => {
                // Varint
                while p < addons.len() {
                    let b = addons[p];
                    p += 1;
                    if (b & 0x80) == 0 {
                        break;
                    }
                }
            }
            _ => break,
        }
    }
    String::new()
}

async fn read_vless_request<R: AsyncRead + Unpin>(r: &mut R) -> Result<VlessRequest> {
    let mut head = [0u8; 18]; // ver(1) + uuid(16) + addons_len(1)
    r.read_exact(&mut head).await?;
    if head[0] != VLESS_VERSION {
        bail!("unsupported VLESS version {}", head[0]);
    }
    let mut uuid_bytes = [0u8; 16];
    uuid_bytes.copy_from_slice(&head[1..17]);
    let uuid = Uuid::from_bytes(uuid_bytes);

    let addons_len = head[17] as usize;
    let flow = if addons_len > 0 {
        let mut addons = vec![0u8; addons_len];
        r.read_exact(&mut addons).await?;
        extract_vless_flow(&addons)
    } else {
        String::new()
    };

    let mut cp = [0u8; 4]; // cmd(1) + port(2 BE) + atyp(1)
    r.read_exact(&mut cp).await?;
    let cmd = cp[0];
    let port = u16::from_be_bytes([cp[1], cp[2]]);
    let atyp = cp[3];

    let target = match atyp {
        0x01 => {
            let mut ip = [0u8; 4];
            r.read_exact(&mut ip).await?;
            TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port))
        }
        0x02 => {
            let mut dlen = [0u8; 1];
            r.read_exact(&mut dlen).await?;
            let mut dom = vec![0u8; dlen[0] as usize];
            r.read_exact(&mut dom).await?;
            let host = String::from_utf8(dom)?;
            TargetAddr::Domain(host, port)
        }
        0x03 => {
            let mut ip = [0u8; 16];
            r.read_exact(&mut ip).await?;
            TargetAddr::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip)), port))
        }
        other => bail!("invalid VLESS ATYP {other:#x}"),
    };

    Ok(VlessRequest {
        uuid,
        flow,
        cmd,
        target,
    })
}

/// Read an exact VLESS request header directly from `ServerRealityReader`,
/// returning both the parsed request and the exact raw header bytes for delegation.
async fn read_vless_request_from_reality(
    r: &mut crate::transport::reality::ServerRealityReader,
) -> Result<(VlessRequest, Vec<u8>)> {
    let mut raw = Vec::with_capacity(64);
    let mut head = [0u8; 18];
    r.read_exact(&mut head).await?;
    raw.extend_from_slice(&head);
    if head[0] != VLESS_VERSION {
        bail!("unsupported VLESS version {}", head[0]);
    }
    let mut uuid_bytes = [0u8; 16];
    uuid_bytes.copy_from_slice(&head[1..17]);
    let uuid = Uuid::from_bytes(uuid_bytes);

    let addons_len = head[17] as usize;
    let flow = if addons_len > 0 {
        let mut addons = vec![0u8; addons_len];
        r.read_exact(&mut addons).await?;
        raw.extend_from_slice(&addons);
        extract_vless_flow(&addons)
    } else {
        String::new()
    };

    let mut cp = [0u8; 4];
    r.read_exact(&mut cp).await?;
    raw.extend_from_slice(&cp);
    let cmd = cp[0];
    let port = u16::from_be_bytes([cp[1], cp[2]]);
    let atyp = cp[3];

    let target = match atyp {
        0x01 => {
            let mut ip = [0u8; 4];
            r.read_exact(&mut ip).await?;
            raw.extend_from_slice(&ip);
            TargetAddr::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port))
        }
        0x02 => {
            let mut dlen = [0u8; 1];
            r.read_exact(&mut dlen).await?;
            raw.push(dlen[0]);
            let mut dom = vec![0u8; dlen[0] as usize];
            r.read_exact(&mut dom).await?;
            raw.extend_from_slice(&dom);
            let host = String::from_utf8(dom)?;
            TargetAddr::Domain(host, port)
        }
        0x03 => {
            let mut ip = [0u8; 16];
            r.read_exact(&mut ip).await?;
            raw.extend_from_slice(&ip);
            TargetAddr::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip)), port))
        }
        other => bail!("invalid VLESS ATYP {other:#x}"),
    };

    Ok((
        VlessRequest {
            uuid,
            flow,
            cmd,
            target,
        },
        raw,
    ))
}

/// Standard VLESS TCP + UDP server handler (works over TCP/TLS/REALITY/WS/HTTPUpgrade/gRPC).
pub async fn handle_vless(
    ctx: Arc<ServerContext>,
    inb: InboundConfig,
    mut stream: BoxStream,
    peer: SocketAddr,
    nat_dev: ResolvedNatDevice,
) {
    let req = match tokio::time::timeout(Duration::from_secs(10), read_vless_request(&mut stream))
        .await
    {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            eprintln!("[vless] '{}' bad request header from {peer}: {e}", inb.tag);
            return;
        }
        Err(_) => {
            eprintln!("[vless] '{}' timed out reading request header from {peer}", inb.tag);
            return;
        }
    };

    let Some((user, device)) = ctx.resolve_user_by_uuid(&req.uuid) else {
        eprintln!("[vless] '{}' unknown UUID {} from {peer}", inb.tag, req.uuid);
        return;
    };

    let user_outbound = user.outbound_tag.clone();
    let guard = match ctx.admit_user(
        user,
        device,
        &inb,
        peer,
        &nat_dev,
        req.target.display(),
        None,
    ) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("[vless] '{}' rejected {peer}: {e}", inb.tag);
            return;
        }
    };

    let (routing, outbounds) = ctx
        .store
        .read(|s| (s.routing.clone(), s.outbounds.clone()));

    match req.cmd {
        CMD_TCP => {
            // If client negotiated `xtls-rprx-vision` over standard TLS (`BoxStream`),
            // run Vision padding/unpadding (ending with CMD_PADDING_END, no raw-TCP splice).
            if req.flow.eq_ignore_ascii_case("xtls-rprx-vision") {
                let remote = match dial_target(
                    &req.target,
                    None,
                    false,
                    &routing,
                    &outbounds,
                    &user_outbound,
                )
                .await
                {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!(
                            "[vless] '{}' dial {} failed for {peer}: {e:#}",
                            inb.tag,
                            req.target.display()
                        );
                        return;
                    }
                };
                relay_vless_vision_box(stream, remote, *req.uuid.as_bytes(), &guard).await;
                return;
            }

            // Optional payload sniffing (read first payload chunk with short timeout)
            let mut sniff_buf = Vec::new();
            let mut sniff_domain = None;
            let mut is_bt = false;
            if inb.sniffing {
                let mut tmp = vec![0u8; 2048];
                if let Ok(Ok(n)) =
                    tokio::time::timeout(Duration::from_millis(80), stream.read(&mut tmp)).await
                {
                    if n > 0 {
                        tmp.truncate(n);
                        let sr = sniff_payload(&tmp);
                        sniff_domain = sr.domain;
                        is_bt = sr.is_bittorrent;
                        sniff_buf = tmp;
                    }
                }
            }

            let mut remote = match dial_target(
                &req.target,
                sniff_domain.as_deref(),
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
                        "[vless] '{}' dial {} failed for {peer}: {e:#}",
                        inb.tag,
                        req.target.display()
                    );
                    return;
                }
            };

            // Send VLESS response header `[0x00, 0x00]` and flush so WS/gRPC push it immediately
            if stream.write_all(&[VLESS_VERSION, 0x00]).await.is_err()
                || stream.flush().await.is_err()
            {
                return;
            }
            if !sniff_buf.is_empty() {
                if remote.write_all(&sniff_buf).await.is_err() {
                    return;
                }
                guard.record_up(sniff_buf.len() as u64);
            }

            relay_bidirectional(stream, remote, &guard).await;
        }
        CMD_UDP => {
            if stream.write_all(&[VLESS_VERSION, 0x00]).await.is_err()
                || stream.flush().await.is_err()
            {
                return;
            }
            let target_sa = match &req.target {
                TargetAddr::Ip(sa) => *sa,
                TargetAddr::Domain(host, port) => {
                    match tokio::net::lookup_host((host.as_str(), *port))
                        .await
                        .ok()
                        .and_then(|mut it| it.next())
                    {
                        Some(sa) => sa,
                        None => return,
                    }
                }
            };
            if routing.block_private_ip && is_private_ip(target_sa.ip()) {
                return;
            }
            let bind_ip = if target_sa.is_ipv6() {
                "[::]:0"
            } else {
                "0.0.0.0:0"
            };
            let Ok(udp) = UdpSocket::bind(bind_ip).await else {
                return;
            };
            if udp.connect(target_sa).await.is_err() {
                return;
            }

            let (mut sr, mut sw) = tokio::io::split(stream);
            let mut cancel_up = guard.cancel_rx.clone();
            let mut cancel_dn = guard.cancel_rx.clone();

            let up = async {
                let mut len_buf = [0u8; 2];
                loop {
                    let ok = tokio::select! {
                        biased;
                        _ = cancel_up.changed() => {
                            if *cancel_up.borrow() { break; }
                            continue;
                        }
                        res = sr.read_exact(&mut len_buf) => res.is_ok(),
                    };
                    if !ok {
                        break;
                    }
                    let plen = u16::from_be_bytes(len_buf) as usize;
                    if plen == 0 {
                        continue;
                    }
                    let mut pkt = vec![0u8; plen];
                    if sr.read_exact(&mut pkt).await.is_err() {
                        break;
                    }
                    if udp.send(&pkt).await.is_err() {
                        break;
                    }
                    guard.throttle(plen).await;
                    guard.record_up(plen as u64);
                }
            };

            let dn = async {
                let mut buf = vec![0u8; 65535];
                loop {
                    let n = tokio::select! {
                        biased;
                        _ = cancel_dn.changed() => {
                            if *cancel_dn.borrow() { break; }
                            continue;
                        }
                        res = tokio::time::timeout(Duration::from_secs(60), udp.recv(&mut buf)) => {
                            match res {
                                Ok(Ok(n)) if n > 0 => n,
                                _ => break,
                            }
                        }
                    };
                    let mut frame = Vec::with_capacity(2 + n);
                    frame.extend_from_slice(&(n as u16).to_be_bytes());
                    frame.extend_from_slice(&buf[..n]);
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
        _ => {}
    }
}

// ============================================================================
// XTLS-RPRX-Vision Server Handler (with atomic direct-copy switching)
// ============================================================================

struct VisionState {
    is_tls: AtomicBool,
    enable_xtls: AtomicBool,
    client_uses_vision: AtomicBool,
    sh_buf: Mutex<Vec<u8>>,
}

impl VisionState {
    fn new() -> Self {
        Self {
            is_tls: AtomicBool::new(false),
            enable_xtls: AtomicBool::new(false),
            client_uses_vision: AtomicBool::new(true),
            sh_buf: Mutex::new(Vec::new()),
        }
    }
}

/// Vision padding/unpadding relay over a standard `BoxStream` (e.g. standard TLS without
/// raw-TCP splice): unpads client Vision blocks and emits `CMD_PADDING_END` on downlink.
async fn relay_vless_vision_box(
    stream: BoxStream,
    remote: tokio::net::TcpStream,
    uuid_bytes: [u8; 16],
    guard: &crate::limiter::ConnGuard,
) {
    let vision_state = Arc::new(VisionState::new());
    let (mut cr, mut cw) = tokio::io::split(stream);
    let (mut rem_r, mut rem_w) = tokio::io::split(remote);

    let st_up = vision_state.clone();
    let mut cancel_up = guard.cancel_rx.clone();
    let up = async {
        let mut pending = Vec::new();
        let mut tmp = vec![0u8; 16 * 1024];
        let mut unpadding = true;
        let mut expect_uuid = true;
        let mut remaining_content: usize = 0;
        let mut remaining_pad: usize = 0;
        let mut cur_cmd: u8 = CMD_PADDING_CONTINUE;

        loop {
            let n = tokio::select! {
                biased;
                _ = cancel_up.changed() => {
                    if *cancel_up.borrow() { break; }
                    continue;
                }
                res = cr.read(&mut tmp) => match res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                }
            };

            if !unpadding {
                guard.throttle(n).await;
                if rem_w.write_all(&tmp[..n]).await.is_err() {
                    break;
                }
                guard.record_up(n as u64);
                continue;
            }

            pending.extend_from_slice(&tmp[..n]);
            let mut progressed = true;
            while progressed && unpadding {
                progressed = false;
                if remaining_content > 0 {
                    let take = remaining_content.min(pending.len());
                    if take > 0 {
                        let chunk: Vec<u8> = pending.drain(..take).collect();
                        if chunk.len() >= 6
                            && chunk[0] == 0x16
                            && chunk[1] == 0x03
                            && (0x01..=0x03).contains(&chunk[2])
                            && chunk[5] == 0x01
                        {
                            st_up.is_tls.store(true, Ordering::Release);
                        }
                        guard.throttle(chunk.len()).await;
                        if rem_w.write_all(&chunk).await.is_err() {
                            return;
                        }
                        guard.record_up(chunk.len() as u64);
                        remaining_content -= take;
                        progressed = true;
                    }
                } else if remaining_pad > 0 {
                    let drop_n = remaining_pad.min(pending.len());
                    if drop_n > 0 {
                        pending.drain(..drop_n);
                        remaining_pad -= drop_n;
                        progressed = true;
                    }
                } else {
                    if cur_cmd == CMD_PADDING_END || cur_cmd == CMD_PADDING_DIRECT {
                        unpadding = false;
                        if !pending.is_empty() {
                            let rest = std::mem::take(&mut pending);
                            if rem_w.write_all(&rest).await.is_err() {
                                return;
                            }
                            guard.record_up(rest.len() as u64);
                        }
                        break;
                    }
                    if expect_uuid {
                        if pending.len() < 16 {
                            break;
                        }
                        if pending[..16] == uuid_bytes {
                            pending.drain(..16);
                            expect_uuid = false;
                            progressed = true;
                            continue;
                        } else {
                            st_up.client_uses_vision.store(false, Ordering::Release);
                            unpadding = false;
                            let rest = std::mem::take(&mut pending);
                            if rem_w.write_all(&rest).await.is_err() {
                                return;
                            }
                            guard.record_up(rest.len() as u64);
                            break;
                        }
                    }
                    if pending.len() < 5 {
                        break;
                    }
                    cur_cmd = pending[0];
                    remaining_content = u16::from_be_bytes([pending[1], pending[2]]) as usize;
                    remaining_pad = u16::from_be_bytes([pending[3], pending[4]]) as usize;
                    pending.drain(..5);
                    progressed = true;
                }
            }
        }
        let _ = rem_w.shutdown().await;
    };

    let st_dn = vision_state;
    let mut cancel_dn = guard.cancel_rx.clone();
    let dn = async {
        let mut buf = vec![0u8; 16 * 1024];
        let mut sent_vless_resp = false;
        let mut sent_uuid = false;
        let mut padding_active = true;
        let mut packets_seen: u32 = 0;

        loop {
            let n = tokio::select! {
                biased;
                _ = cancel_dn.changed() => {
                    if *cancel_dn.borrow() { break; }
                    continue;
                }
                res = rem_r.read(&mut buf) => match res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                }
            };
            let data = &buf[..n];
            guard.throttle(n).await;
            guard.record_down(n as u64);

            if !st_dn.client_uses_vision.load(Ordering::Acquire) {
                padding_active = false;
            }
            if !padding_active {
                if !sent_vless_resp {
                    sent_vless_resp = true;
                    let mut out = Vec::with_capacity(2 + data.len());
                    out.extend_from_slice(&[VLESS_VERSION, 0x00]);
                    out.extend_from_slice(data);
                    if cw.write_all(&out).await.is_err() {
                        break;
                    }
                } else if cw.write_all(data).await.is_err() {
                    break;
                }
                continue;
            }

            packets_seen += 1;
            inspect_downlink_tls(data, &st_dn);
            let is_app_data = data.len() >= 3 && data[0] == 0x17 && data[1] == 0x03 && data[2] == 0x03;
            let end_padding = is_app_data || !st_dn.is_tls.load(Ordering::Acquire) || packets_seen >= 8;

            let mut out = Vec::new();
            if !sent_vless_resp {
                out.extend_from_slice(&[VLESS_VERSION, 0x00]);
                sent_vless_resp = true;
            }
            for (idx, chunk) in data.chunks(MAX_VISION_CHUNK).enumerate() {
                let is_last = (idx + 1) * MAX_VISION_CHUNK >= data.len();
                let cmd = if end_padding && is_last {
                    CMD_PADDING_END
                } else {
                    CMD_PADDING_CONTINUE
                };
                let u = if !sent_uuid {
                    sent_uuid = true;
                    Some(&uuid_bytes)
                } else {
                    None
                };
                out.extend_from_slice(&build_vision_block(
                    u,
                    cmd,
                    chunk,
                    st_dn.is_tls.load(Ordering::Acquire),
                ));
            }
            if cw.write_all(&out).await.is_err() || cw.flush().await.is_err() {
                break;
            }
            if end_padding {
                padding_active = false;
            }
        }
        let _ = cw.shutdown().await;
    };

    tokio::join!(up, dn);
}

fn parse_server_hello_tls13(buf: &[u8]) -> Option<bool> {
    if buf.len() < 9 {
        return None;
    }
    if buf[0] != 0x16 || buf[1] != 0x03 || buf[2] != 0x03 || buf[5] != 0x02 {
        return Some(false);
    }
    let hs_len = ((buf[6] as usize) << 16) | ((buf[7] as usize) << 8) | (buf[8] as usize);
    let sh_end = 9 + hs_len;
    if buf.len() < sh_end {
        return None;
    }
    let sh = &buf[5..sh_end];
    if sh.len() < 4 + 2 + 32 + 1 {
        return Some(false);
    }
    if sh[6..38] == TLS_HELLO_RETRY_RANDOM {
        return Some(false);
    }
    let sid_len = sh[38] as usize;
    let mut p = 39 + sid_len;
    if p + 3 > sh.len() {
        return Some(false);
    }
    let cipher = u16::from_be_bytes([sh[p], sh[p + 1]]);
    p += 3;
    if p + 2 > sh.len() {
        return Some(false);
    }
    let ext_total = u16::from_be_bytes([sh[p], sh[p + 1]]) as usize;
    p += 2;
    let ext_end = (p + ext_total).min(sh.len());
    while p + 4 <= ext_end {
        let etype = u16::from_be_bytes([sh[p], sh[p + 1]]);
        let elen = u16::from_be_bytes([sh[p + 2], sh[p + 3]]) as usize;
        p += 4;
        if p + elen > ext_end {
            break;
        }
        if etype == 0x002b && elen == 2 && sh[p] == 0x03 && sh[p + 1] == 0x04 {
            return Some(cipher != 0x1305);
        }
        p += elen;
    }
    Some(false)
}

fn inspect_downlink_tls(data: &[u8], st: &VisionState) {
    {
        let mut buf = st.sh_buf.lock().unwrap();
        if !buf.is_empty() {
            let take = data.len().min(4096usize.saturating_sub(buf.len()));
            buf.extend_from_slice(&data[..take]);
            match parse_server_hello_tls13(&buf) {
                Some(true) => {
                    st.enable_xtls.store(true, Ordering::Release);
                    buf.clear();
                }
                Some(false) => buf.clear(),
                None if buf.len() >= 4096 => buf.clear(),
                None => {}
            }
            return;
        }
    }
    if data.len() >= 6 && data[0] == 0x16 && data[1] == 0x03 && data[2] == 0x03 && data[5] == 0x02 {
        st.is_tls.store(true, Ordering::Release);
        match parse_server_hello_tls13(data) {
            Some(true) => st.enable_xtls.store(true, Ordering::Release),
            Some(false) => {}
            None => {
                let mut buf = st.sh_buf.lock().unwrap();
                buf.extend_from_slice(&data[..data.len().min(4096)]);
            }
        }
    }
}

fn build_vision_block(uuid: Option<&[u8; 16]>, cmd: u8, content: &[u8], long_pad: bool) -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let pad_len: usize = if content.len() < 900 && long_pad {
        rng.gen_range(0..500) + (900 - content.len())
    } else {
        rng.gen_range(0..256)
    };
    let pad_len = pad_len.min(u16::MAX as usize);
    let extra = if uuid.is_some() { 16 } else { 0 };
    let mut out = Vec::with_capacity(extra + 5 + content.len() + pad_len);
    if let Some(u) = uuid {
        out.extend_from_slice(u);
    }
    out.push(cmd);
    out.extend_from_slice(&(content.len() as u16).to_be_bytes());
    out.extend_from_slice(&(pad_len as u16).to_be_bytes());
    out.extend_from_slice(content);
    let start = out.len();
    out.resize(start + pad_len, 0);
    rng.fill_bytes(&mut out[start..]);
    out
}

/// Handle a VLESS + XTLS-RPRX-Vision connection directly over `ServerRealityConn`.
pub async fn handle_vless_vision(
    ctx: Arc<ServerContext>,
    inb: InboundConfig,
    mut conn: ServerRealityConn,
    peer: SocketAddr,
    nat_dev: ResolvedNatDevice,
) {
    // Read the exact VLESS request header cleanly across arbitrary TLS record boundaries.
    let (req, raw_header) = match tokio::time::timeout(
        Duration::from_secs(10),
        read_vless_request_from_reality(&mut conn.reader),
    )
    .await
    {
        Ok(Ok(pair)) => pair,
        Ok(Err(e)) => {
            eprintln!("[vless/vision] '{}' bad request header from {peer}: {e}", inb.tag);
            return;
        }
        Err(_) => {
            eprintln!("[vless/vision] '{}' timed out reading request header from {peer}", inb.tag);
            return;
        }
    };

    // If client requested UDP OR did not negotiate `xtls-rprx-vision` in VLESS addons,
    // delegate cleanly to plain `handle_vless` so downlink never emits bogus Vision padding!
    if req.cmd != CMD_TCP || !req.flow.eq_ignore_ascii_case("xtls-rprx-vision") {
        let box_s: BoxStream = Box::new(PrefixedStream::new(raw_header, conn.into_box_stream()));
        handle_vless(ctx, inb, box_s, peer, nat_dev).await;
        return;
    }

    let Some((user, device)) = ctx.resolve_user_by_uuid(&req.uuid) else {
        eprintln!("[vless/vision] '{}' unknown UUID {} from {peer}", inb.tag, req.uuid);
        return;
    };
    let user_outbound = user.outbound_tag.clone();
    let guard = match ctx.admit_user(
        user,
        device,
        &inb,
        peer,
        &nat_dev,
        req.target.display(),
        None,
    ) {
        Ok(g) => g,
        Err(e) => {
            eprintln!("[vless/vision] '{}' rejected {peer}: {e}", inb.tag);
            return;
        }
    };

    let (routing, outbounds) = ctx
        .store
        .read(|s| (s.routing.clone(), s.outbounds.clone()));

    let remote = match dial_target(&req.target, None, false, &routing, &outbounds, &user_outbound).await {
        Ok(r) => r,
        Err(e) => {
            eprintln!(
                "[vless/vision] '{}' dial {} failed for {peer}: {e:#}",
                inb.tag,
                req.target.display()
            );
            return;
        }
    };

    let uuid_bytes = *req.uuid.as_bytes();
    let vision_state = Arc::new(VisionState::new());
    let (mut rem_r, mut rem_w) = tokio::io::split(remote);
    let mut r = conn.reader;
    let mut w = conn.writer;

    // Uplink: unpad Vision blocks from client, switch reader to direct mode on CMD_PADDING_DIRECT
    let st_up = vision_state.clone();
    let mut cancel_up = guard.cancel_rx.clone();
    let up = async {
        let mut pending: Vec<u8> = Vec::new();
        let mut tmp = vec![0u8; 16 * 1024];
        let mut unpadding = true;
        let mut expect_uuid = true;
        let mut remaining_content: usize = 0;
        let mut remaining_pad: usize = 0;
        let mut cur_cmd: u8 = CMD_PADDING_CONTINUE;

        loop {
            let n = tokio::select! {
                biased;
                _ = cancel_up.changed() => {
                    if *cancel_up.borrow() { break; }
                    continue;
                }
                res = r.read(&mut tmp) => match res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                }
            };

            if !unpadding {
                guard.throttle(n).await;
                if rem_w.write_all(&tmp[..n]).await.is_err() {
                    break;
                }
                guard.record_up(n as u64);
                continue;
            }

            pending.extend_from_slice(&tmp[..n]);

            // Drain parsed Vision blocks from `pending`
            let mut progressed = true;
            while progressed && unpadding {
                progressed = false;
                if remaining_content > 0 {
                    let take = remaining_content.min(pending.len());
                    if take > 0 {
                        let chunk: Vec<u8> = pending.drain(..take).collect();
                        if chunk.len() >= 6
                            && chunk[0] == 0x16
                            && chunk[1] == 0x03
                            && (0x01..=0x03).contains(&chunk[2])
                            && chunk[5] == 0x01
                        {
                            st_up.is_tls.store(true, Ordering::Release);
                        }
                        guard.throttle(chunk.len()).await;
                        if rem_w.write_all(&chunk).await.is_err() {
                            return;
                        }
                        guard.record_up(chunk.len() as u64);
                        remaining_content -= take;
                        progressed = true;
                    }
                } else if remaining_pad > 0 {
                    let drop_n = remaining_pad.min(pending.len());
                    if drop_n > 0 {
                        pending.drain(..drop_n);
                        remaining_pad -= drop_n;
                        progressed = true;
                    }
                } else {
                    // Block finished; check if previous block ended padding
                    if cur_cmd == CMD_PADDING_END {
                        unpadding = false;
                        if !pending.is_empty() {
                            let rest = std::mem::take(&mut pending);
                            if rem_w.write_all(&rest).await.is_err() {
                                return;
                            }
                            guard.record_up(rest.len() as u64);
                        }
                        break;
                    } else if cur_cmd == CMD_PADDING_DIRECT {
                        unpadding = false;
                        r.enable_direct_mode();
                        if !pending.is_empty() {
                            let rest = std::mem::take(&mut pending);
                            if rem_w.write_all(&rest).await.is_err() {
                                return;
                            }
                            guard.record_up(rest.len() as u64);
                        }
                        break;
                    }

                    // Parse next Vision block header
                    if expect_uuid {
                        if pending.len() < 16 {
                            break;
                        }
                        if pending[..16] == uuid_bytes {
                            pending.drain(..16);
                            expect_uuid = false;
                            progressed = true;
                            continue;
                        } else {
                            // Defensive fallback if client sent flow=vision without UUID prefix
                            st_up.client_uses_vision.store(false, Ordering::Release);
                            unpadding = false;
                            let rest = std::mem::take(&mut pending);
                            if rem_w.write_all(&rest).await.is_err() {
                                return;
                            }
                            guard.record_up(rest.len() as u64);
                            break;
                        }
                    }

                    if pending.len() < 5 {
                        break;
                    }
                    cur_cmd = pending[0];
                    remaining_content = u16::from_be_bytes([pending[1], pending[2]]) as usize;
                    remaining_pad = u16::from_be_bytes([pending[3], pending[4]]) as usize;
                    pending.drain(..5);
                    progressed = true;
                }
            }
        }
        let _ = rem_w.shutdown().await;
    };

    // Downlink: prepend VLESS response [0x00, 0x00], apply Vision padding & direct-copy switch
    let st_dn = vision_state;
    let mut cancel_dn = guard.cancel_rx.clone();
    let dn = async {
        let mut buf = vec![0u8; 16 * 1024];
        let mut sent_vless_resp = false;
        let mut sent_uuid = false;
        let mut padding_active = true;
        let mut packets_seen: u32 = 0;

        loop {
            let n = tokio::select! {
                biased;
                _ = cancel_dn.changed() => {
                    if *cancel_dn.borrow() { break; }
                    continue;
                }
                res = rem_r.read(&mut buf) => match res {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                }
            };
            let data = &buf[..n];
            guard.throttle(n).await;
            guard.record_down(n as u64);

            if !st_dn.client_uses_vision.load(Ordering::Acquire) {
                padding_active = false;
            }
            if !padding_active {
                if !sent_vless_resp {
                    sent_vless_resp = true;
                    let mut out = Vec::with_capacity(2 + data.len());
                    out.extend_from_slice(&[VLESS_VERSION, 0x00]);
                    out.extend_from_slice(data);
                    if w.write_all(&out).await.is_err() {
                        break;
                    }
                } else if w.write_all(data).await.is_err() {
                    break;
                }
                continue;
            }

            packets_seen += 1;
            inspect_downlink_tls(data, &st_dn);

            let is_app_data = data.len() >= 3 && data[0] == 0x17 && data[1] == 0x03 && data[2] == 0x03;
            let switch_direct = is_app_data && st_dn.enable_xtls.load(Ordering::Acquire);
            let end_padding = !switch_direct && (!st_dn.is_tls.load(Ordering::Acquire) || packets_seen >= 8);

            let mut out = Vec::new();
            if !sent_vless_resp {
                out.extend_from_slice(&[VLESS_VERSION, 0x00]);
                sent_vless_resp = true;
            }

            // Emit Vision block(s): carry `data` inside the final `CMD_PADDING_DIRECT` /
            // `CMD_PADDING_END` block (matching Xray-core / sing-box / rcore client exactly),
            // then flush and switch the outer REALITY writer to raw TCP direct copy!
            let total_chunks = (data.len() + MAX_VISION_CHUNK - 1) / MAX_VISION_CHUNK;
            for (idx, chunk) in data.chunks(MAX_VISION_CHUNK).enumerate() {
                let is_last = idx + 1 >= total_chunks;
                let cmd = if switch_direct && is_last {
                    CMD_PADDING_DIRECT
                } else if end_padding && is_last {
                    CMD_PADDING_END
                } else {
                    CMD_PADDING_CONTINUE
                };
                let u = if !sent_uuid {
                    sent_uuid = true;
                    Some(&uuid_bytes)
                } else {
                    None
                };
                out.extend_from_slice(&build_vision_block(
                    u,
                    cmd,
                    chunk,
                    !switch_direct && st_dn.is_tls.load(Ordering::Acquire),
                ));
            }
            if w.write_all(&out).await.is_err() || w.flush().await.is_err() {
                break;
            }
            if switch_direct {
                w.enable_direct_mode();
                padding_active = false;
            } else if end_padding {
                padding_active = false;
            }
        }
        let _ = w.shutdown().await;
    };

    tokio::join!(up, dn);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn parses_vless_request_with_vision_addons_and_domain() {
        let uuid = Uuid::from_bytes([0x11u8; 16]);
        let flow = b"xtls-rprx-vision";
        let mut wire = Vec::new();
        wire.push(VLESS_VERSION);
        wire.extend_from_slice(uuid.as_bytes());
        wire.push((2 + flow.len()) as u8);
        wire.push(0x0a);
        wire.push(flow.len() as u8);
        wire.extend_from_slice(flow);
        wire.push(CMD_TCP);
        wire.extend_from_slice(&443u16.to_be_bytes());
        wire.push(0x02);
        wire.push(11);
        wire.extend_from_slice(b"example.com");

        let mut cur = std::io::Cursor::new(wire);
        let req = read_vless_request(&mut cur).await.unwrap();
        assert_eq!(req.uuid, uuid);
        assert_eq!(req.flow, "xtls-rprx-vision");
        assert_eq!(req.cmd, CMD_TCP);
        assert_eq!(req.target.display(), "example.com:443");
    }

    #[test]
    fn vision_server_hello_tls13_detection_and_block_framing() {
        let mut sh_body = vec![0x03, 0x03];
        sh_body.extend_from_slice(&[0x22u8; 32]);
        sh_body.push(0);
        sh_body.extend_from_slice(&[0x13, 0x01, 0x00]);
        sh_body.extend_from_slice(&[0x00, 0x06, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
        let mut rec = vec![0x16, 0x03, 0x03];
        let total = 4 + sh_body.len();
        rec.extend_from_slice(&(total as u16).to_be_bytes());
        rec.extend_from_slice(&[0x02, 0x00, (sh_body.len() >> 8) as u8, sh_body.len() as u8]);
        rec.extend_from_slice(&sh_body);

        assert_eq!(parse_server_hello_tls13(&rec), Some(true));

        let uuid = [0x42u8; 16];
        let blk = build_vision_block(Some(&uuid), CMD_PADDING_DIRECT, b"payload", false);
        assert_eq!(&blk[..16], &uuid);
        assert_eq!(blk[16], CMD_PADDING_DIRECT);
        assert_eq!(u16::from_be_bytes([blk[17], blk[18]]), 7);
        assert_eq!(&blk[21..28], b"payload");
    }
}
