//! 100% pure-Rust ICMP Echo (ping) using Linux `SOCK_DGRAM` `IPPROTO_ICMP`
//! (unprivileged ping sockets) with automatic `SOCK_RAW` fallback — zero
//! external `ping` binary!

use std::io;
use std::mem::{size_of, zeroed};
use std::net::{IpAddr, Ipv4Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::Instant;

use anyhow::{bail, Context, Result};
use tokio::io::unix::AsyncFd;
use tokio::time::{sleep, timeout};

use super::Stats;
use crate::net::Ctx;

const ICMP_ECHO_REQUEST: u8 = 8;
const ICMP_ECHO_REPLY: u8 = 0;

/// Standard RFC 1071 Internet checksum.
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

/// Returns `(fd, is_raw)`.
fn open_icmp_socket() -> Result<(AsyncFd<OwnedFd>, bool)> {
    // Try unprivileged DGRAM ICMP first.
    let dgram = unsafe {
        libc::socket(
            libc::AF_INET,
            libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            libc::IPPROTO_ICMP,
        )
    };
    if dgram >= 0 {
        let fd = unsafe { OwnedFd::from_raw_fd(dgram) };
        // SAFETY: `fd` is an OwnedFd that remains valid until AsyncFd drops it.
        return Ok((unsafe { AsyncFd::register(fd)? }, false));
    }
    // Fallback to RAW ICMP (works under sudo / CAP_NET_RAW).
    let raw = unsafe {
        libc::socket(
            libc::AF_INET,
            libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            libc::IPPROTO_ICMP,
        )
    };
    if raw >= 0 {
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        // SAFETY: `fd` is an OwnedFd that remains valid until AsyncFd drops it.
        return Ok((unsafe { AsyncFd::register(fd)? }, true));
    }
    Err(io::Error::last_os_error()).context(
        "could not open ICMP socket (needs Linux ping_group_range or CAP_NET_RAW/sudo)",
    )
}

fn send_echo(fd: &OwnedFd, dst: Ipv4Addr, pkt: &[u8]) -> io::Result<()> {
    let mut sa: libc::sockaddr_in = unsafe { zeroed() };
    sa.sin_family = libc::AF_INET as u16;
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
        let icmp = if is_raw {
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
            // Kernel rewrites ICMP id on SOCK_DGRAM, so only check id on SOCK_RAW.
            if seq == expected_seq && (!is_raw || id == expected_id) {
                return Ok(());
            }
        }
    }
}

pub async fn run(ctx: &Ctx, count: usize) -> Result<Stats> {
    let IpAddr::V4(dst) = ctx.server.ip() else {
        bail!("pure-Rust ICMP probe currently supports IPv4 addresses");
    };
    println!("== ICMP ping {dst} ({}) x{count} [pure Rust] ==", ctx.link.address());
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
