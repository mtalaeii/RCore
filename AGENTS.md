---
description: Core architecture, build preferences, TUN/protocol/memory guardrails, and GitHub hygiene for rcore.
---

# rcore Project Rules

Read `PROJECT.md` at the start of a task for the current module map and roadmap.

## Build & Workflow Preferences
- **Do NOT run local builds (`cargo build`, `cargo check`, `cargo test`) unless the user explicitly asks.** GitHub Actions (`.github/workflows/ci.yml`) automatically runs tests and builds release binaries for Linux `x86_64`, Linux `aarch64` (static musl), and Windows `x86_64` (MSVC with `windows/rcore.manifest` + `windows/rcore.rc`).
- **Auto-commit EVERY change locally (do not push)**: Before finishing any task that edits files, run `git status`, verify public hygiene, and stage **all** modified/new project files (including `Cargo.lock`, `Cargo.toml`, `server/`, `gui/`, `src/`, docs, and CI files — never leaving tracked changes uncommitted, while still excluding secrets/personal files/logs/gitignored artifacts). Create a clean local `git commit` and re-check `git status` to confirm no tracked changes remain dirty. Only push if explicitly asked.
- **Explicitly state which binaries to replace at the end of every response**: Whenever code changes are made, always end the reply with a clear binary-update note telling the user whether they need to replace **`rcore` core**, **`rcore-gui`**, or **BOTH `rcore` core and `rcore-gui`** after CI finishes (and explicitly call out **"Replace `rcore` core"** anytime `src/` or root `Cargo.toml` changed).
- Keep changes clean, carefully type-checked by inspection when local builds are disabled, and update `PROJECT.md` / `README.md` when adding features.

## Pure-Rust Core Invariants
- **100% Pure Rust, zero external proxy/network helpers**: Never wrap `xray`, `sing-box`, `ip`, `iptables`, `netsh`, `route.exe`, `ping`, or C `lwip` inside the `rcore` core engine. (Only sanctioned OS privilege elevation — Linux `sudo`/`su`, Windows UAC `ShellExecuteExW` — and WireGuard's official signed `wintun.dll` loaded dynamically on Windows.)
- **1-Repo, 2-Package Workspace (CLI + GUI)**: Keep both CLI (`rcore`) and desktop GUI (`rcore-gui`) in this single Cargo workspace repository as **two independently installable packages**. The `rcore` CLI package must remain 100% headless with zero GUI dependencies.
- **GUI Stack & Tiny RAM Footprint**: Build `rcore-gui` in **Rust + Iced** (inspired by Throne / NekoRay / v2rayNG), targeting ultra-low RAM usage — keep `iced` on `default-features = false` with `tiny-skia` software rendering only (never enable `wgpu`/Vulkan), avoid blurred `Shadow` (`blur_radius > 0`) on stacked popups/modals under `iced_tiny_skia`, use daemon close-to-tray, and keep log buffers bounded and lazily synced.
- **GUI Multi-Core Selection**: Unlike the headless `rcore` core (which stays 100% standalone pure Rust), `rcore-gui` manages proxy cores as external child processes and lets the user choose between **`rcore` (default, always recommended)**, **`sing-box`**, and **`xray`**.
- **Unified abstractions**: Every outbound implements `outbound::Outbound` (`connect_tcp -> BoxStream`, `connect_udp -> BoxPacketConn`). Shared transports live in `src/transport/`. All inbounds (`socks5`, `http`, `mixed`, `tun`) route through `router::Router`.
- **Global CLI `-c`/`--config`** (alias `-l`/`--link`): Works across every subcommand and accepts `vless://` / `vmess://` links, HTTP(S) subscription URLs (`--sub-header xray|sing-box|<custom>`, `--sub-node`), `.txt` link files, `.json` files, and **inline raw JSON strings** (strictly `sing-box` 1.11/1.12+ JSON; `gen-config` also emits `sing-box`-compatible JSON).

## Hard-Won Protocol, TUN & Memory Guardrails
- **XTLS REALITY (`src/transport/reality.rs`)**: Always offer post-quantum `X25519MLKEM768` (`0x11ec`) before `X25519` (`0x001d`) in `ClientHello`; verify `HMAC-SHA512(auth_key, ed25519_pub)` + Ed25519 `CertificateVerify` + `Finished`.
- **XTLS-RPRX-Vision (`src/outbound/vless/vision.rs`, `src/transport/reality.rs`, `src/transport/tls.rs`)**: Only emit `CMD_PADDING_DIRECT` (`0x02`) after verifying inner TLS 1.3 `ServerHello` (`supported_versions == 0x0304`, non-HRR, cipher `!= 0x1305`), and atomically switch outer REALITY/TLS read/write halves to raw TCP using single-record reads (no read-ahead past record boundaries). Always log post-connect TLS/Vision/VMess/TUN stream errors instead of silently breaking.
- **Linux & Windows TUN (`src/inbound/tun/`)**:
  - Assign TUN `.1` and `smoltcp` peer `.2` (IPv4 & IPv6) with split default routes (`0.0.0.0/1` + `128.0.0.0/1`, `::/1` + `8000::/1`), `/32`/`/128` proxy bypass (metric offset `0` on Windows), and 3s WAN watchdog.
  - Socket pinning (`SO_BINDTODEVICE` on Linux, `IP_UNICAST_IF`/`IPV6_UNICAST_IF` on Windows) must fail hard when TUN is active to prevent routing loops.
  - Linux `/etc/resolv.conf` uses symlink-safe RAII `ResolvConfGuard` + `/run` crash recovery (`recover_stale_resolv_conf()` before DNS resolution).
  - Windows `wintun.dll` auto-downloads directly from `https://www.wintun.net/` by CPU arch (`amd64`/`arm64`/`x86`/`arm`) with SHA-256 + ZIP CRC32 verification and proxy fallback (never bundled in git).
  - Auto-elevation (`src/elevate.rs`): Linux tries `sudo` password first and falls back to `su` (root password) if sudo is unavailable; Windows invokes UAC (`ShellExecuteExW` `"runas"`).
- **Memory & Task Safety (never regress)**:
  - Always wrap `tokio::io::duplex` streams in `common::ManagedStream` (aborts background pump tasks on `Drop`); abort `TcpBridge`, `VmessUdpConn`, and `VlessUdpConn` tasks on `Drop`.
  - In `stack.rs`, drop multicast (`224.0.0.0/4`, `ff00::/8`), broadcast, link-local, and unspecified packets immediately; evict all closing/half-open/idle TCP states; enforce connect/idle timeouts and cap sessions (`MAX_TCP_SESSIONS`, `MAX_UDP_SESSIONS`); never detach `JoinHandle`s inside `tokio::select!`.

## Debug Logger & Public GitHub Hygiene
- Use `src/log.rs` (`log_trace!`..`log_fatal!`, `format_error_chain`, `describe_os_error`, `emit_diagnostic`) — never emit vague errors; always include exact operation, causal chain, OS error, inspected state, and fix hint.
- **Public repo**: Never commit real UUIDs, server domains/IPs, share links, or personal logs/identifiers in code, tests, or docs. Use synthetic RFC-2606/RFC-5737 fixtures (`proxy.example.com`, `00000000-0000-4000-8000-000000000001`, `198.51.100.0/24`). Keep `links.txt`, `list.txt`, `config.json`, `*.log`, `*.srs`, `/target`, `/dist` gitignored.
