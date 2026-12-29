# rcore

A **100% pure-Rust** proxy core (in the spirit of `sing-box` / `xray`) with built-in network diagnostics — zero external helper binaries (`xray`, `sing-box`, `ip`, `ping`, `curl`) and zero C TCP/IP bindings.

## Features

- **Native Outbounds**
  - **VLESS** TCP & UDP (`0x01`/`0x02`) + **XTLS-RPRX-Vision**
  - **VMess AEAD** (`alterId = 0`) TCP & UDP (`aes-128-gcm`, `chacha20-poly1305`, `none`)
  - **Trojan** TCP & UDP (`0x01`/`0x03`) over all shared transports (TLS/REALITY + TCP/WS/HTTPUpgrade/gRPC)
  - **Shadowsocks** Classic AEAD (`aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`) & **Shadowsocks 2022** (`2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`, `2022-blake3-chacha20-poly1305`, multi-user EIH) TCP & UDP
  - **WireGuard** userspace tunnel (pure-Rust Noise_IKpsk2 + `smoltcp` TCP/UDP + in-tunnel DNS + Cloudflare WARP `reserved`, zero root/kernel module needed)
  - **Hysteria2** (pure-Rust `quinn` QUIC + HTTP/3 `/auth` + Salamander BLAKE2b-256 obfuscation + multiplexed TCP & fragmented QUIC-datagram UDP)
  - **Direct** (with strict `SO_BINDTODEVICE` loop protection when TUN is active) & **Block**
- **Pure-Rust Transports & Security**
  - **XTLS REALITY TLS 1.3** (post-quantum `X25519MLKEM768` + `X25519`, AES-256-GCM SessionId, HMAC-SHA512 cert auth, Ed25519 `CertificateVerify`)
  - **TLS 1.2 / 1.3** (`rustls`), **TCP**, **WebSocket**, **HTTPUpgrade**, and **gRPC (Gun HTTP/2)**
- **Inbounds**
  - **Linux & Windows Dual-Stack TUN (IPv4 + IPv6)**:
    - **Linux**: `/dev/net/tun` ioctl + pure-Rust `rtnetlink` split-default auto-routing + `/32`/`/128` proxy bypass + WAN reconnect watchdog + `/etc/resolv.conf` RAII guard & crash recovery
    - **Windows**: WireGuard's signed `wintun.dll` (loaded dynamically) + pure-Rust Win32 IP Helper API (`CreateIpForwardEntry2`, `IP_UNICAST_IF` loop protection, `SetInterfaceDnsSettings` DNS hijack)
    - **Shared Userspace Stack**: `smoltcp` TCP/IP stack + anti-poisoning DNS-over-TCP proxy
    - **Auto-Elevation**: Linux automatically prompts via `sudo` (or falls back to `su` root password if the user lacks sudo access); Windows automatically shows the native UAC Administrator prompt
  - **SOCKS5** (TCP CONNECT + UDP ASSOCIATE + auth), **HTTP/HTTPS** (CONNECT + plain forwarding), and **Mixed** (single-port auto-detect)
- **Routing & `sing-box` Compatibility**
  - Accepts `vless://` / `vmess://` / `trojan://` / `ss://` / `wg://` / `hy2://` links, **HTTP(S) subscription URLs** (base64/plain share-link lists and remote `sing-box` JSON with `--sub-header xray|sing-box|<custom>` and `--sub-node`), plain-text link lists, and strictly **`sing-box` (1.11 / 1.12+) JSON** (both `.json` files and inline JSON strings `-c '{ ... }'`); `gen-config` emits `sing-box`-compatible JSON
  - Pure-Rust **`.srs` binary GeoIP / GeoSite rule-set engine** (zlib + succinct domain trie + sorted IPv4/IPv6 range sets), remote download via detour with on-disk caching, plus reverse-DNS IP→domain matching in TUN mode
- **Built-in Diagnostics & Structured Logging**
  - `info`, `tcping`, pure-Rust `IPPROTO_ICMP` `ping`, `real-delay`, `ws` echo, `loss`, and `all`
  - Structured logger (`-L trace|debug|info|warn|error|fatal|off`, `--log-format text|json`, `--log-file`) with full error chains and Linux errno diagnostics

## Building

```bash
# Linux (x86_64)
cargo build --release

# Linux ARM64 static binary (e.g. Raspberry Pi)
rustup target add aarch64-unknown-linux-musl
cargo build --release --target aarch64-unknown-linux-musl

# Windows (x86_64, native MSVC or GitHub Actions)
cargo build --release
```

### Windows TUN Setup (`--tun`)
Zero manual setup required:
1. Run `rcore.exe run -c "vless://..." --tun` (or `-c singbox.json`).
2. `rcore` automatically requests Administrator privileges via Windows UAC.
3. On first run, if `wintun.dll` is not present, `rcore` detects your CPU architecture (`amd64` / `arm64` / `x86` / `arm`), downloads the official signed `wintun-0.14.1.zip` directly from [wintun.net](https://www.wintun.net/) (falling back through the proxy if needed), verifies its SHA-256 hash and ZIP CRC32, extracts `wintun.dll` next to `rcore.exe`, and starts the tunnel immediately.

*(SOCKS5, HTTP, Mixed, `sing-box` JSON, `.srs` rule-sets, and all diagnostics including `ping` work on Windows with **no** `wintun.dll` and **no** Administrator privileges.)*

### Note on Windows Defender / SmartScreen
`rcore.exe` embeds a proper Windows 10/11 application manifest (`windows/rcore.manifest`) and PE `VERSIONINFO` metadata (`windows/rcore.rc`), and releases include `SHA256SUMS.txt` for verification. Because binaries built by GitHub Actions are not yet Authenticode code-signed, Windows SmartScreen may still show an "Unknown publisher" prompt on new releases until signed with a code-signing certificate (e.g. free open-source signing via [SignPath.io](https://signpath.io/) or Microsoft Trusted Signing) or submitted as a false positive to [Microsoft Security Intelligence](https://www.microsoft.com/en-us/wdsi/filesubmission).

## Quick Start

```bash
# 1. Start local SOCKS5 (:1080) + HTTP (:8080) from a share link
./rcore run -c "vless://..."
./rcore run -c "vmess://..."

# 2. Full system tunnel (auto-elevates: Linux sudo/su root prompt, Windows UAC prompt)
./rcore run -c "vless://..." --tun

# 3. Run directly from a sing-box JSON file (including TUN & .srs GeoIP/GeoSite rules)
./rcore run -c singbox.json -L info

# 4. Run from an inline sing-box JSON string
./rcore run -c '{"inbounds":[{"type":"tun",...}],"outbounds":[...],"route":{...}}'

# 5. Subscription URLs (default header: xray; optional: sing-box or custom headers)
./rcore sub -c "https://sub.example.com/token"
./rcore run -c "https://sub.example.com/token" --tun
./rcore run -c "https://sub.example.com/token" --sub-header sing-box --tun
./rcore run -c "https://sub.example.com/token" -H "User-Agent: CustomClient/1.0" -H "X-Token: secret" --sub-node 2

# 6. Generate a sing-box-compatible JSON config
./rcore gen-config -c "vless://..." --tun > config.json

# 7. Diagnostics
./rcore info -c "vless://..."
./rcore real-delay -c "vless://..."
./rcore all -c links.txt
./rcore loss -c links.txt -n 30
```

## Running Tests

```bash
cargo test
```

## License

[MIT](LICENSE)
