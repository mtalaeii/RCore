# rcore

A **100% pure-Rust** proxy core, desktop GUI, and standalone server + Web GUI panel workspace — split into **three independently installable packages** in one repository:

1. **`rcore` (Client CLI Core)** — Headless, zero GUI dependencies, zero external proxy/network helpers (`xray`, `sing-box`, `ip`, `ping`, `curl`) and zero C TCP/IP bindings.
2. **`rcore-gui` (Desktop GUI)** — Lightweight **Rust + Iced** desktop app inspired by **Throne + v2rayN + NekoRay**, featuring a **live Download/Upload speed graph**, one-click **GitHub Releases core auto-downloader** & native **Browse...** picker (**`rcore` [Always Recommended]**, `sing-box`, or `xray`), **System TUN**, and **System Proxy with selectable HTTP / SOCKS5 / Both**.
3. **`rcore-server` (Server Core + Embedded Web GUI Panel)** — Completely separate, single static Linux binary combining a pure-Rust multi-protocol server core (**VLESS + post-quantum REALITY + Vision**, **VMess AEAD**, **Trojan**, **Shadowsocks 2022**, **Hysteria2 + Salamander**), **Single-Port `:443` L4/L7 Multiplexer**, **instant (< 1 ms) Public IP + HWID + Linux BPF `TSval` NAT Device Limiter**, **per-user QoS speed limits**, **Universal Subscriptions** (Base64, ClashMeta YAML, `sing-box` JSON), and an embedded PasarGuard-style **Web GUI Panel** with zero-knowledge `rcore-server install`.

---

## Features

### Core (`rcore`)
- **Native Outbounds**
  - **VLESS** TCP & UDP (`0x01`/`0x02`) + **XTLS-RPRX-Vision**
  - **VMess AEAD** (`alterId = 0`) TCP & UDP (`aes-128-gcm`, `chacha20-poly1305`, `none`)
  - **Trojan** TCP & UDP (`0x01`/`0x03`) over all shared transports (TLS/REALITY + TCP/WS/HTTPUpgrade/gRPC)
  - **Shadowsocks** Classic AEAD (`aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`) & **Shadowsocks 2022** (`2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`, `2022-blake3-chacha20-poly1305`, multi-user EIH) TCP & UDP
  - **WireGuard** userspace tunnel (pure-Rust Noise_IKpsk2 + `smoltcp` TCP/UDP + in-tunnel anti-poisoning DNS + Cloudflare WARP `reserved`, zero root/kernel module needed)
  - **Hysteria2** (pure-Rust `quinn` QUIC + HTTP/3 `/auth` + Salamander BLAKE2b-256 obfuscation + multiplexed TCP & fragmented QUIC-datagram UDP)
  - **SlipNet DNS Tunnels (Outage Survival)** — 100% pure-Rust (zero `dnstt-client` / `slipstream-client` / `picoquic` C FFI):
    - **DNSTT / NoizDNS / VayDNS**: DNS TXT (UDP multi-resolver round-robin, DoT RFC 7858, DoH RFC 8484) ↔ `xtaci/kcp-go` ARQ ↔ `Noise_NK_25519_ChaChaPoly_BLAKE2s` ↔ `xtaci/smux` v1 ↔ SOCKS5/raw TCP (with NoizDNS randomized padding + 0x20 DNS case randomization and VayDNS custom client-ID size)
    - **Slipstream (QUIC-over-DNS)**: Pure-Rust small-MTU RFC 9000/9001 QUIC v1 over `rustls::quic` (`ALPN = picoquic_sample`) fitting cleanly inside 255-byte RFC 1035 DNS QNAMEs
    - **Parallel DNS Resolver Scanner (`rcore dns-scan`)**: Probes global & regional recursive resolvers in parallel to find working TXT resolvers during internet blackouts
  - **Direct** (with strict `SO_BINDTODEVICE` / `IP_UNICAST_IF` loop protection when TUN is active) & **Block**
- **Pure-Rust Transports & Security**
  - **XTLS REALITY TLS 1.3** (post-quantum `X25519MLKEM768` + `X25519`, AES-256-GCM SessionId, HMAC-SHA512 cert auth, Ed25519 `CertificateVerify`)
  - **TLS 1.2 / 1.3** (`rustls`), **TCP**, **WebSocket**, **HTTPUpgrade**, and **gRPC (Gun HTTP/2)**
- **Inbounds**
  - **Linux & Windows Dual-Stack TUN (IPv4 + IPv6)** (`smoltcp` + anti-poisoning DNS-over-TCP hijack + auto-elevation via Linux `sudo`/`su` or Windows UAC + auto-downloaded signed `wintun.dll` on Windows)
  - **SOCKS5** (TCP CONNECT + UDP ASSOCIATE + auth), **HTTP/HTTPS** (CONNECT + plain forwarding), and **Mixed** (single-port auto-detect)
- **Routing, Subscriptions & Diagnostics**
  - Accepts `vless://`, `vmess://`, `trojan://`, `ss://`, `wg://`/`wireguard://`, `hy2://`/`hysteria2://`, `dnstt://`, `noizdns://`, `slipstream://`, `dnst://`, `slipnet://`, **HTTP(S) subscriptions**, `.txt` link lists, and strict **`sing-box` 1.11/1.12+ JSON** (files & inline strings)
  - Pure-Rust **`.srs` binary GeoIP / GeoSite rule-set engine** (remote detour download + cache + TUN reverse-DNS matching)
  - Diagnostics: `info`, `sub`, `tcping`, `ping`, `real-delay --url <SITE>`, `ws`, `loss`, `all`, and structured logging (`-L`, `--log-format`, `--log-file`)

### Desktop GUI (`rcore-gui`)
- **Tiny RAM Footprint & Single Clean Window**: Built with **Rust + Iced 0.14** (reactive rendering, native GPU `wgpu` with automatic `tiny-skia` software fallback, proper Linux `application_id`) — no Electron, no WebView, no ghost `"winit window"`.
- **Throne-Faithful Desktop Layout**:
  - **Top Toolbar**: Raised **`Program ▾`**, **`Settings ▾`**, **`Groups ▾`**, **`Routing ▾`**, and **`Tools ▾`** dropdown menus, circular green **Start** / red **Stop** button, **`Tun Mode`** checkbox, and **`System Proxy`** checkbox with inline **HTTP Proxy / SOCKS5 Proxy / HTTP + SOCKS5** selector.
  - **Group Tabs & Server Table**: Flat group/subscription tabs (`Default`, custom groups, `+`), toggleable filter bar (`⏷`), and crisp `# | Type | Address | Name | Test Result | Traffic` table tracking per-profile cumulative traffic (`↑ / ↓`).
  - **Fast Mouse & Keyboard Workflow**:
    - Press **`Ctrl+V`** anywhere inside the window to immediately paste & import share links (`vless://`, `vmess://`, `trojan://`, `ss://`, `wg://`, `hy2://`), Base64 link lists, or `sing-box` JSON into the current group (`Ctrl+O` imports from file, `Ctrl+N` opens New Profile, `Ctrl+U` updates subscription, `Enter` connects, `Delete` removes, `F5` Real-Delay, `F6` WS Test).
    - **Left-click** any row to select it and access the one-click action strip (**Start/Stop**, **Real-Delay**, **WS Test**, **TCPing**, **Ping**, **Loss**, **All**, **Info**, **Copy**, **Menu ▾**).
    - **Double left-click** any row to connect immediately.
    - **Right-click** any row (or click **Menu ▾**) for the floating context menu.
  - **Bottom Tabbed Panel**:
    - **Traffic Graph**: Throne-style chart with `1m / 2m / 5m / 10m` range buttons, Y-axis speed ticks, X-axis timestamps, solid `↓ Down` + dashed `↑ Up` curves, and diagonal hatched `Stopped` overlay when disconnected.
    - **Diagnostics**: Run `rcore` built-in **`Real-Delay`** (with custom HTTP URL), **`WS Test`** (with custom WS echo URL), **`TCPing`**, **`ICMP Ping`**, **`Packet Loss`**, **`All`**, and **`Info`** right inside the GUI without starting the full tunnel.
    - **Logs**: Filterable (`All | Info | Warn | Error | Debug`) dark monospace log console.
- **First-Run Core Setup & Core Manager**:
  - Choose **`rcore` (Always Recommended)**, **`sing-box`**, or **`xray`**.
  - Click **⬇ Download** to fetch & extract the latest official GitHub Release binary into `~/.config/rcore-gui/cores/` (`%APPDATA%\rcore-gui\cores\`), or click **Browse...** to select any local executable.

---

## Installation

### Option A: Prebuilt Binaries (GitHub Releases)
Download only what you need from **Releases**:
- **CLI only**: `rcore-linux-x86_64`, `rcore-linux-aarch64` (static musl, e.g. Raspberry Pi), or `rcore-windows-x86_64.exe`
- **GUI**: `rcore-gui-linux-x86_64` or `rcore-gui-windows-x86_64.exe`

> **Tip for GUI users:** Place `rcore` (or `rcore.exe`) in the **same folder** as `rcore-gui` (or anywhere on your `PATH`), and `rcore-gui` will automatically detect and use `rcore` out of the box. You can also place `sing-box` or `xray` alongside it and switch cores inside **Core Manager**.

### Option B: Build / Install from Source (Rust)

#### 1. Install CLI Only (`rcore` — zero GUI dependencies)
```bash
# Install directly into ~/.cargo/bin/rcore
cargo install --path .

# Or build release binary (target/release/rcore)
cargo build --release

# Linux ARM64 static binary (e.g. Raspberry Pi)
rustup target add aarch64-unknown-linux-musl
cargo build --release --target aarch64-unknown-linux-musl
```

#### 2. Install GUI Only (`rcore-gui`)
On **Linux (Ubuntu/Debian)**, install windowing/font dev libraries first:
```bash
sudo apt-get update
sudo apt-get install -y \
  libx11-dev libxcursor-dev libxi-dev libxrandr-dev libxinerama-dev \
  libxkbcommon-dev libwayland-dev libfontconfig-dev libfreetype6-dev \
  libgl1-mesa-dev libegl1-mesa-dev libvulkan1
```
*(No extra libraries are required on Windows.)*

Then build or install `rcore-gui`:
```bash
# Install directly into ~/.cargo/bin/rcore-gui
cargo install --path gui

# Or build release binary (target/release/rcore-gui)
cargo build --release -p rcore-gui
```

---

## Configuring & Using the CLI (`rcore`)

```bash
# 1. Start local SOCKS5 (:1080) + HTTP (:8080) from any share link
rcore run -c "vless://..."
rcore run -c "vmess://..."
rcore run -c "trojan://..."
rcore run -c "ss://..."
rcore run -c "wireguard://..."
rcore run -c "hy2://..."
rcore run -c "dnstt://t.example.com?pubkey=<64-hex>&resolver=8.8.8.8:53&noiz=1" --tun
rcore run -c "slipstream://s.example.com?resolver=8.8.8.8:53" --tun
rcore run -c "slipnet://<base64-profile>" --tun

# Find working TXT recursive DNS resolvers during internet outages
rcore dns-scan --domain t.example.com

# 2. Full system tunnel (auto-elevates: Linux sudo/su prompt, Windows UAC prompt)
rcore run -c "vless://..." --tun
rcore run -c config.json --tun

# 3. Custom inbound ports / Mixed port
rcore run -c config.json --socks 127.0.0.1:1080 --http 127.0.0.1:8080
rcore run -c config.json --mixed 127.0.0.1:10808

# 4. Run from an inline sing-box JSON string
rcore run -c '{"inbounds":[{"type":"socks","listen":"127.0.0.1","listen_port":1080}],"outbounds":[...],"route":{...}}'

# 5. Subscriptions (list nodes, inspect all nodes, or select one with --sub-node)
rcore sub        -c "https://sub.example.com/token"
rcore info       -c "https://sub.example.com/token"
rcore info       -c "https://sub.example.com/token" --sub-node 2
rcore run        -c "https://sub.example.com/token" --sub-header sing-box --sub-node 1 --tun
rcore run        -c "https://sub.example.com/token" -H "User-Agent: CustomClient/1.0" -H "X-Token: secret"

# 6. Generate a sing-box-compatible JSON config
rcore gen-config -c "vless://..." --tun > config.json

# 7. Test any config against a specific website (no TUN/proxy startup needed)
rcore real-delay -c config.json --url "https://www.google.com/" -n 3
rcore loss       -c config.json --url "https://cloudflare.com/" -n 10
rcore all        -c links.txt
```

### Windows TUN Setup (`--tun`)
Zero manual setup required:
1. Run `rcore.exe run -c "vless://..." --tun` (or enable **System TUN** in `rcore-gui.exe`).
2. `rcore` automatically requests Administrator privileges via Windows UAC.
3. On first run, if `wintun.dll` is not present, `rcore` detects your CPU architecture, downloads the official signed `wintun-0.14.1.zip` directly from [wintun.net](https://www.wintun.net/) (falling back through the proxy if needed), verifies its SHA-256 hash and ZIP CRC32, extracts `wintun.dll` next to `rcore.exe`, and starts the tunnel immediately.

*(SOCKS5, HTTP, Mixed, `sing-box` JSON, `.srs` rule-sets, and all diagnostics work on Windows with **no** `wintun.dll` and **no** Administrator privileges.)*

---

## Configuring & Using the GUI (`rcore-gui`)

1. **Launch `rcore-gui`** — on first launch, the **Core Setup Wizard** opens:
   - Choose **`rcore (Recommended)`**, **`sing-box`**, or **`xray`**.
   - Click **⬇ Download** to install the latest release directly from GitHub, or click **Browse...** to select an existing binary on disk.
   - Click **Continue** to enter the main dashboard (you can switch, download, or browse cores anytime in **Core Manager**).
2. **Import Profiles or Subscriptions**:
   - In **Dashboard & Nodes**, paste one or more share links (`vless://`, `vmess://`, `trojan://`, `ss://`, `wg://`, `hy2://`), a Base64 link list, or a `sing-box` JSON config — or click **Import File...** to pick a `.json`/`.txt` file from disk.
   - Or open **Subscriptions**, add your subscription URL (with `xray` or `sing-box` header), and click **+ Add & Fetch** / **↻ Update Now**.
   - Click **Test** (or **Test All**) to measure latency (`real-delay` via `rcore`, with TCP fallback).
3. **Configure System Mode**:
   - **System TUN**: Toggle ON for full system-wide tunneling (uses Polkit `pkexec` on Linux or UAC on Windows; supported with `rcore` and `sing-box`).
   - **System Proxy**: Toggle ON and pick the exact **Proxy Side**:
     - **HTTP Proxy** (`127.0.0.1:8080`)
     - **SOCKS5 Proxy** (`127.0.0.1:1080`)
     - **HTTP + SOCKS5** (enables both in OS proxy settings simultaneously)
   - On disconnect or closing `rcore-gui`, the running core is stopped and OS System Proxy is cleanly disabled automatically.
4. **Monitor Traffic & Logs**:
   - Watch live **Download / Upload** throughput on the split-pane **Real-Time Speed Graph** and sidebar session counters alongside the color-coded **Core Logs** console.
5. **Routing & Custom Rules**:
   - Open **Routing & Ports** to pick a preset (`Bypass Iran (GeoIP+GeoSite)`, `Bypass LAN`, `Global`, `Direct`), edit SOCKS5/HTTP ports, toggle Allow LAN, or add comma-separated direct/proxy/block domain suffixes.
   - Settings, downloaded cores, and profiles are saved in `~/.config/rcore-gui/` (Linux) or `%APPDATA%\rcore-gui\` (Windows).

---

## Running Tests

```bash
# Test CLI core only
cargo test

# Test GUI package only
cargo test -p rcore-gui

# Test full workspace
cargo test --workspace
```

## License

[MIT](LICENSE)
