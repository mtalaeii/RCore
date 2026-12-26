//! Pure-Rust Linux `/dev/net/tun` device wrapper using raw Linux ioctl
//! (`TUNSETIFF`) and `tokio::io::unix::AsyncFd` — zero external C libraries.

use std::ffi::CString;
use std::fs::OpenOptions;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;

use anyhow::{bail, Context, Result};
use tokio::io::unix::AsyncFd;

use crate::log::describe_os_error;
use crate::log_debug;

// Linux <linux/if_tun.h> constants (x86_64 / aarch64 / riscv64).
const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const IFF_TUN: libc::c_short = 0x0001;
const IFF_NO_PI: libc::c_short = 0x1000;

#[repr(C)]
struct IfReq {
    ifr_name: [u8; libc::IFNAMSIZ],
    ifr_flags: libc::c_short,
    _pad: [u8; 22],
}

pub struct TunDevice {
    fd: AsyncFd<OwnedFd>,
    pub name: String,
    pub ifindex: u32,
}

impl TunDevice {
    /// Open `/dev/net/tun` and attach a Layer-3 TUN interface named `name`.
    pub fn open(name: &str) -> Result<Self> {
        if name.len() >= libc::IFNAMSIZ {
            bail!("TUN interface name '{name}' is too long (max {} chars)", libc::IFNAMSIZ - 1);
        }

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open("/dev/net/tun")
            .map_err(|e| {
                let code = e.raw_os_error().unwrap_or(0);
                anyhow::anyhow!(
                    "failed to open /dev/net/tun: {} (hint: ensure kernel `tun` module is loaded via `sudo modprobe tun`)",
                    describe_os_error(code)
                )
            })?;
        let owned: OwnedFd = file.into();

        let mut ifr = IfReq {
            ifr_name: [0u8; libc::IFNAMSIZ],
            ifr_flags: IFF_TUN | IFF_NO_PI,
            _pad: [0u8; 22],
        };
        ifr.ifr_name[..name.len()].copy_from_slice(name.as_bytes());

        let ret = unsafe { libc::ioctl(owned.as_raw_fd(), TUNSETIFF as _, &mut ifr) };
        if ret < 0 {
            let err = io::Error::last_os_error();
            let code = err.raw_os_error().unwrap_or(0);
            bail!(
                "ioctl(TUNSETIFF, name='{name}', flags=IFF_TUN|IFF_NO_PI) failed: {}",
                describe_os_error(code)
            );
        }

        let actual_len = ifr
            .ifr_name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(libc::IFNAMSIZ);
        let actual_name = String::from_utf8_lossy(&ifr.ifr_name[..actual_len]).into_owned();

        let c_name = CString::new(actual_name.as_str())?;
        let ifindex = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
        if ifindex == 0 {
            return Err(io::Error::last_os_error())
                .with_context(|| format!("if_nametoindex({actual_name})"));
        }

        // SAFETY: `owned` is an OwnedFd that remains valid until AsyncFd drops it.
        let fd = unsafe { AsyncFd::register(owned) }
            .context("registering TUN fd with tokio reactor")?;
        log_debug!("tun/dev", "created TUN device '{}' (ifindex={ifindex})", actual_name);
        Ok(Self {
            fd,
            name: actual_name,
            ifindex,
        })
    }

    pub async fn read_packet(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let mut guard = self.fd.readable().await?;
            match guard.try_io(|inner| {
                let n = unsafe {
                    libc::read(
                        inner.as_raw_fd(),
                        buf.as_mut_ptr() as *mut libc::c_void,
                        buf.len(),
                    )
                };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            }) {
                Ok(res) => return res,
                Err(_would_block) => continue,
            }
        }
    }

    pub async fn write_packet(&self, pkt: &[u8]) -> io::Result<usize> {
        loop {
            let mut guard = self.fd.writable().await?;
            match guard.try_io(|inner| {
                let n = unsafe {
                    libc::write(
                        inner.as_raw_fd(),
                        pkt.as_ptr() as *const libc::c_void,
                        pkt.len(),
                    )
                };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            }) {
                Ok(res) => return res,
                Err(_would_block) => continue,
            }
        }
    }
}
