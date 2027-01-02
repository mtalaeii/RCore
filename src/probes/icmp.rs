//! 100% pure-Rust ICMP Echo (ping) — zero external `ping` binary!
//!
//! - **Linux/Unix**: `SOCK_DGRAM` `IPPROTO_ICMP` (unprivileged ping sockets) with
//!   automatic `SOCK_RAW` fallback.
//! - **Windows**: Native Win32 IP Helper API (`IcmpCreateFile` / `IcmpSendEcho`),
//!   works without Administrator privileges.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Instant;

use anyhow::{bail, Result};
use tokio::time::sleep;

use super::Stats;
use crate::net::Ctx;

const ICMP_ECHO_REQUEST: u8 = 8;
#[cfg(unix)]
const ICMP_ECHO_REPLY: u8 = 0;

/// Standard RFC 1071 Internet checksum.
#[allow(dead_code)]
fn icmp_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let Some(&b) = chunks.remainder().first() {
        sum += (b as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[allow(dead_code)]
fn build_echo_request(id: u16, seq: u16) -> [u8; 16] {
    let mut pkt = [0u8; 16];
    pkt[0] = ICMP_ECHO_REQUEST;
    pkt[1] = 0; // code
    pkt[4..6].copy_from_slice(&id.to_be_bytes());
    pkt[6..8].copy_from_slice(&seq.to_be_bytes());
    pkt[8..16].copy_from_slice(b"rcore000");
    let csum = icmp_checksum(&pkt);
    pkt[2..4].copy_from_slice(&csum.to_be_bytes());
    pkt
}

#[cfg(unix)]
mod imp {
    use super::*;
    use std::io;
    use std::mem::{size_of, zeroed};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    use anyhow::Context;
    use tokio::io::unix::AsyncFd;
    use tokio::time::timeout;

    fn configure_nonblock_cloexec(raw_fd: libc::c_int) -> Result<OwnedFd> {
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
        if flags < 0
            || unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
        {
            return Err(io::Error::last_os_error()).context("setting O_NONBLOCK on ICMP socket");
        }
        let _ = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };
        Ok(fd)
    }

    fn open_icmp_socket() -> Result<(AsyncFd<OwnedFd>, bool)> {
        let dgram = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, libc::IPPROTO_ICMP) };
        if dgram >= 0 {
            let fd = configure_nonblock_cloexec(dgram)?;
            return Ok((AsyncFd::new(fd)?, false));
        }
        let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_ICMP) };
        if raw >= 0 {
            let fd = configure_nonblock_cloexec(raw)?;
            return Ok((AsyncFd::new(fd)?, true));
        }
        Err(io::Error::last_os_error()).context(
            "could not open ICMP socket (needs unprivileged ping sockets or root/sudo)",
        )
    }

    fn send_echo(fd: &OwnedFd, dst: Ipv4Addr, pkt: &[u8]) -> io::Result<()> {
        let mut sa: libc::sockaddr_in = unsafe { zeroed() };
        sa.sin_family = libc::AF_INET as libc::sa_family_t;
        sa.sin_addr.s_addr = u32::from_ne_bytes(dst.octets());
        let ret = unsafe {
            libc::sendto(
                fd.as_raw_fd(),
                pkt.as_ptr() as *const libc::c_void,
                pkt.len(),
                0,
                &sa as *const libc::sockaddr_in as *const libc::sockaddr,
                size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };
        if ret < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    async fn recv_matching_reply(
        sock: &AsyncFd<OwnedFd>,
        is_raw: bool,
        expected_id: u16,
        expected_seq: u16,
    ) -> io::Result<()> {
        let mut buf = [0u8; 256];
        loop {
            let mut guard = sock.readable().await?;
            let res = guard.try_io(|inner| {
                let n = unsafe {
                    libc::recv(
                        inner.as_raw_fd(),
                        buf.as_mut_ptr() as *mut libc::c_void,
                        buf.len(),
                        0,
                    )
                };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            });
            let n = match res {
                Ok(Ok(n)) => n,
                Ok(Err(e)) => return Err(e),
                Err(_would_block) => continue,
            };
            // On macOS, SOCK_DGRAM IPPROTO_ICMP also prepends the IPv4 header.
            let has_ip_hdr = is_raw || (cfg!(target_os = "macos") && n >= 20 && (buf[0] >> 4) == 4);
            let icmp = if has_ip_hdr {
                if n < 20 {
                    continue;
                }
                let ihl = ((buf[0] & 0x0f) as usize) * 4;
                if n < ihl + 8 {
                    continue;
                }
                &buf[ihl..n]
            } else {
                if n < 8 {
                    continue;
                }
                &buf[..n]
            };

            if icmp[0] == ICMP_ECHO_REPLY && icmp[1] == 0 {
                let seq = u16::from_be_bytes([icmp[6], icmp[7]]);
                let id = u16::from_be_bytes([icmp[4], icmp[5]]);
                if seq == expected_seq && (!is_raw || id == expected_id) {
                    return Ok(());
                }
            }
        }
    }

    pub async fn run_v4(ctx: &Ctx, dst: Ipv4Addr, count: usize) -> Result<Stats> {
        let (sock, is_raw) = open_icmp_socket()?;
        let id = (std::process::id() & 0xffff) as u16;
        let mut st = Stats::default();

        for seq in 1..=(count as u16) {
            let pkt = build_echo_request(id, seq);
            let t0 = Instant::now();
            if let Err(e) = send_echo(sock.get_ref(), dst, &pkt) {
                println!("  seq {seq:<3} send failed: {e}");
                st.fail();
            } else {
                match timeout(ctx.timeout, recv_matching_reply(&sock, is_raw, id, seq)).await {
                    Ok(Ok(())) => {
                        let ms = t0.elapsed().as_secs_f64() * 1000.0;
                        println!("  seq {seq:<3} {ms:>8.1} ms");
                        st.ok(ms);
                    }
                    Ok(Err(e)) => {
                        println!("  seq {seq:<3} error: {e}");
                        st.fail();
                    }
                    Err(_) => {
                        println!("  seq {seq:<3} timeout");
                        st.fail();
                    }
                }
            }
            if (seq as usize) < count {
                sleep(ctx.interval).await;
            }
        }
        Ok(st)
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::ptr::null;

    use anyhow::Context;
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho, ICMP_ECHO_REPLY, IP_REQ_TIMED_OUT,
    };

    fn ping_once_win(dst: Ipv4Addr, timeout_ms: u32) -> std::io::Result<Option<f64>> {
        unsafe {
            let h = IcmpCreateFile();
            if h == INVALID_HANDLE_VALUE || h.is_null() {
                return Err(std::io::Error::last_os_error());
            }
            let payload = b"rcore000";
            let mut reply_buf = vec![0u8; std::mem::size_of::<ICMP_ECHO_REPLY>() + payload.len() + 64];
            let dst_u32 = u32::from_ne_bytes(dst.octets());
            let t0 = Instant::now();
            let count = IcmpSendEcho(
                h,
                dst_u32,
                payload.as_ptr() as *const _,
                payload.len() as u16,
                null(),
                reply_buf.as_mut_ptr() as *mut _,
                reply_buf.len() as u32,
                timeout_ms.max(100),
            );
            let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
            let err = std::io::Error::last_os_error();
            IcmpCloseHandle(h);

            if count > 0 {
                let rep = &*(reply_buf.as_ptr() as *const ICMP_ECHO_REPLY);
                if rep.Status == 0 {
                    return Ok(Some(elapsed_ms));
                }
                if rep.Status == IP_REQ_TIMED_OUT {
                    return Ok(None);
                }
                return Err(std::io::Error::from_raw_os_error(rep.Status as i32));
            }
            if err.raw_os_error() == Some(IP_REQ_TIMED_OUT as i32) {
                Ok(None)
            } else {
                Err(err)
            }
        }
    }

    pub async fn run_v4(ctx: &Ctx, dst: Ipv4Addr, count: usize) -> Result<Stats> {
        let timeout_ms = (ctx.timeout.as_millis().min(u32::MAX as u128)) as u32;
        let mut st = Stats::default();

        for seq in 1..=(count as u16) {
            let res = tokio::task::spawn_blocking(move || ping_once_win(dst, timeout_ms))
                .await
                .context("ICMP worker task failed")?;
            match res {
                Ok(Some(ms)) => {
                    println!("  seq {seq:<3} {ms:>8.1} ms");
                    st.ok(ms);
                }
                Ok(None) => {
                    println!("  seq {seq:<3} timeout");
                    st.fail();
                }
                Err(e) => {
                    println!("  seq {seq:<3} error: {e}");
                    st.fail();
                }
            }
            if (seq as usize) < count {
                sleep(ctx.interval).await;
            }
        }
        Ok(st)
    }
}

pub async fn run(ctx: &Ctx, count: usize) -> Result<Stats> {
    let IpAddr::V4(dst) = ctx.server.ip() else {
        bail!("pure-Rust ICMP probe currently supports IPv4 addresses");
    };
    println!("== ICMP ping {dst} ({}) x{count} [pure Rust] ==", ctx.link.address());
    let st = imp::run_v4(ctx, dst, count).await?;
    println!("  => {}", st.summary());
    Ok(st)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_verifies_to_zero() {
        let pkt = build_echo_request(0x1234, 1);
        assert_eq!(icmp_checksum(&pkt), 0);
    }
}
