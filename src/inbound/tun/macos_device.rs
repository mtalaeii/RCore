//! 100% pure-Rust macOS `utun` virtual network interface (`PF_SYSTEM` / `SYSPROTO_CONTROL` /
//! `com.apple.net.utun_control`), wrapped in Tokio `AsyncFd` for zero-copy async packet I/O.
//!
//! macOS `utun` sockets prepend a 4-byte big-endian protocol family header
//! (`AF_INET = 2` or `AF_INET6 = 30`) to every packet read or written; this module
//! transparently strips/prepends it so the shared `smoltcp` stack sees raw IP packets.

#![cfg(target_os = "macos")]

use std::ffi::CStr;
use std::io;
use std::mem::{size_of, zeroed};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use anyhow::{bail, Context, Result};
use tokio::io::unix::AsyncFd;

const AF_SYSTEM: libc::c_int = 32;
const AF_SYS_CONTROL: u16 = 2;
const SYSPROTO_CONTROL: libc::c_int = 2;
const UTUN_CONTROL_NAME: &[u8] = b"com.apple.net.utun_control\0";
const UTUN_OPT_IFNAME: libc::c_int = 2;
// _IOWR('N', 3, struct ctl_info) where sizeof(ctl_info) == 100 (4 + 96)
const CTLIOCGINFO: libc::c_ulong = 0xc064_4e03;

const UTUN_AF_INET: [u8; 4] = (libc::AF_INET as u32).to_be_bytes();
const UTUN_AF_INET6: [u8; 4] = (libc::AF_INET6 as u32).to_be_bytes();

#[repr(C)]
struct CtlInfo {
    ctl_id: u32,
    ctl_name: [u8; 96],
}

#[repr(C)]
struct SockaddrCtl {
    sc_len: u8,
    sc_family: u8,
    ss_sysaddr: u16,
    sc_id: u32,
    sc_unit: u32,
    sc_reserved: [u32; 5],
}

pub struct MacOsTunDevice {
    fd: AsyncFd<OwnedFd>,
    pub name: String,
    #[allow(dead_code)]
    pub ifindex: u32,
}

impl MacOsTunDevice {
    /// Open a macOS `utun` device. If `requested_name` looks like `"utunN"`, requests unit `N + 1`;
    /// otherwise (e.g. `"rcore0"` or `"utun"`) lets the Darwin kernel auto-assign the next free `utunN`.
    pub fn open(requested_name: &str) -> Result<Self> {
        let sc_unit: u32 = requested_name
            .trim()
            .strip_prefix("utun")
            .and_then(|rest| rest.parse::<u32>().ok())
            .map(|n| n.saturating_add(1))
            .unwrap_or(0);

        let raw_fd = unsafe { libc::socket(AF_SYSTEM, libc::SOCK_DGRAM, SYSPROTO_CONTROL) };
        if raw_fd < 0 {
            return Err(io::Error::last_os_error())
                .context("socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL) failed (needs root/sudo)");
        }
        let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        let mut info: CtlInfo = unsafe { zeroed() };
        info.ctl_name[..UTUN_CONTROL_NAME.len()].copy_from_slice(UTUN_CONTROL_NAME);
        let ret = unsafe { libc::ioctl(owned.as_raw_fd(), CTLIOCGINFO, &mut info) };
        if ret < 0 {
            return Err(io::Error::last_os_error())
                .context("ioctl(CTLIOCGINFO, com.apple.net.utun_control) failed");
        }

        let sc = SockaddrCtl {
            sc_len: size_of::<SockaddrCtl>() as u8,
            sc_family: AF_SYSTEM as u8,
            ss_sysaddr: AF_SYS_CONTROL,
            sc_id: info.ctl_id,
            sc_unit,
            sc_reserved: [0; 5],
        };
        let cret = unsafe {
            libc::connect(
                owned.as_raw_fd(),
                &sc as *const SockaddrCtl as *const libc::sockaddr,
                size_of::<SockaddrCtl>() as libc::socklen_t,
            )
        };
        if cret < 0 {
            return Err(io::Error::last_os_error())
                .context("connect(utun_control) failed (needs root/sudo privileges)");
        }

        // Query the kernel-assigned utun interface name (e.g. "utun4")
        let mut name_buf = [0u8; 64];
        let mut name_len = name_buf.len() as libc::socklen_t;
        let gret = unsafe {
            libc::getsockopt(
                owned.as_raw_fd(),
                SYSPROTO_CONTROL,
                UTUN_OPT_IFNAME,
                name_buf.as_mut_ptr() as *mut libc::c_void,
                &mut name_len,
            )
        };
        if gret < 0 {
            return Err(io::Error::last_os_error()).context("getsockopt(UTUN_OPT_IFNAME) failed");
        }
        let name = CStr::from_bytes_until_nul(&name_buf)
            .ok()
            .and_then(|c| c.to_str().ok())
            .unwrap_or("utun0")
            .to_string();

        // Set O_NONBLOCK + FD_CLOEXEC
        let flags = unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_GETFL) };
        if flags < 0
            || unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
        {
            return Err(io::Error::last_os_error()).context("fcntl(O_NONBLOCK) on utun failed");
        }
        let _ = unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };

        let c_name = std::ffi::CString::new(name.as_str())?;
        let ifindex = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
        if ifindex == 0 {
            bail!("if_nametoindex('{name}') returned 0");
        }

        let async_fd = AsyncFd::new(owned).context("registering macOS utun fd with Tokio")?;
        Ok(Self {
            fd: async_fd,
            name,
            ifindex,
        })
    }

    /// Read one raw IPv4/IPv6 packet from the `utun` interface (stripping the 4-byte AF header).
    pub async fn read_packet(&self, out: &mut [u8]) -> io::Result<usize> {
        let mut raw = vec![0u8; out.len() + 4];
        loop {
            let mut guard = self.fd.readable().await?;
            match guard.try_io(|inner| {
                let n = unsafe {
                    libc::read(
                        inner.as_raw_fd(),
                        raw.as_mut_ptr() as *mut libc::c_void,
                        raw.len(),
                    )
                };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            }) {
                Ok(Ok(n)) => {
                    if n <= 4 {
                        return Ok(0);
                    }
                    let ip_len = n - 4;
                    out[..ip_len].copy_from_slice(&raw[4..n]);
                    return Ok(ip_len);
                }
                Ok(Err(e)) => return Err(e),
                Err(_would_block) => continue,
            }
        }
    }

    /// Write one raw IPv4/IPv6 packet to the `utun` interface (prepending the 4-byte AF header).
    pub async fn write_packet(&self, pkt: &[u8]) -> io::Result<usize> {
        if pkt.is_empty() {
            return Ok(0);
        }
        let af_hdr = match pkt[0] >> 4 {
            4 => UTUN_AF_INET,
            6 => UTUN_AF_INET6,
            _ => return Ok(0),
        };
        let mut framed = Vec::with_capacity(4 + pkt.len());
        framed.extend_from_slice(&af_hdr);
        framed.extend_from_slice(pkt);

        loop {
            let mut guard = self.fd.writable().await?;
            match guard.try_io(|inner| {
                let n = unsafe {
                    libc::write(
                        inner.as_raw_fd(),
                        framed.as_ptr() as *const libc::c_void,
                        framed.len(),
                    )
                };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok((n as usize).saturating_sub(4))
                }
            }) {
                Ok(res) => return res,
                Err(_would_block) => continue,
            }
        }
    }
}
