# rcore

A **100% pure-Rust** proxy core (in the spirit of `sing-box` / `xray`) with built-in network diagnostics — zero external helper binaries (`xray`, `sing-box`, `ip`, `ping`, `curl`) and zero C TCP/IP bindings.

## Features

- **Native Outbounds**
  - **VLESS** TCP & UDP (`0x01`/`0x02`) + **XTLS-RPRX-Vision**
  - **VMess AEAD** (`alterId = 0`) TCP & UDP (`aes-128-gcm`, `chacha20-poly1305`, `none`)
  - **Direct** (with strict `SO_BINDTODEVICE` loop protection when TUN is active) & **Block**
- **Pure-Rust Transports & Security**
  - **XTLS REALITY TLS 1.3** (post-quantum `X25519MLKEM768` + `X25519`, AES-256-GCM SessionId, HMAC-SHA512 cert auth, Ed25519 `CertificateVerify`)
  - **TLS 1.2 / 1.3** (`rustls`), **TCP**, **WebSocket**, **HTTPUpgrade**, and **gRPC (Gun HTTP/2)**
- **Inbounds**
  - **Linux Dual-Stack TUN (IPv4 + IPv6)**: `/dev/net/tun` ioctl, pure-Rust `rtnetlink` split-default auto-routing with `/32`/`/128` proxy bypass and WAN reconnect watchdog, `smoltcp` userspace TCP/IP stack, anti-poisoning DNS-over-TCP hijack with RAII `/etc/resolv.conf` guard & crash recovery
  - **SOCKS5** (TCP CONNECT + UDP ASSOCIATE + auth), **HTTP/HTTPS** (CONNECT + plain forwarding), and **Mixed** (single-port auto-detect)
- **Routing & `sing-box` Compatibility**
  - Accepts `vless://` / `vmess://` links, plain-text link lists, native JSON, **and `sing-box` (1.11 / 1.12+) JSON** (both `.json` files and inline JSON strings `-c '{ ... }'`)
  - Pure-Rust **`.srs` binary GeoIP / GeoSite rule-set engine** (zlib + succinct domain trie + sorted IPv4/IPv6 range sets), remote download via detour with on-disk caching, plus reverse-DNS IP→domain matching in TUN mode
- **Built-in Diagnostics & Structured Logging**
  - `info`, `tcping`, pure-Rust `IPPROTO_ICMP` `ping`, `real-delay`, `ws` echo, `loss`, and `all`
  - Structured logger (`-L trace|debug|info|warn|error|fatal|off`, `--log-format text|json`, `--log-file`) with full error chains and Linux errno diagnostics

## Building

```bash
# Native build (e.g. x86_64 Linux)
cargo build --release

# Static ARM64 build (e.g. Raspberry Pi / aarch64 Linux)
rustup target add aarch64-unknown-linux-musl
cargo build --release --target aarch64-unknown-linux-musl
```

## Quick Start

```bash
# 1. Start local SOCKS5 (:1080) + HTTP (:8080) from a share link
./target/release/rcore run -c "vless://..."
./target/release/rcore run -c "vmess://..."

# 2. Full Linux system tunnel (TUN, requires root or CAP_NET_ADMIN)
sudo ./target/release/rcore run -c "vless://..." --tun

# 3. Run directly from a sing-box JSON file (including TUN & .srs GeoIP/GeoSite rules)
sudo ./target/release/rcore run -c singbox.json -L info

# 4. Run from an inline sing-box JSON string
sudo ./target/release/rcore run -c '{"inbounds":[{"type":"tun",...}],"outbounds":[...],"route":{...}}'

# 5. Generate a starter JSON config
./target/release/rcore gen-config -c "vless://..." --tun > config.json

# 6. Diagnostics
./target/release/rcore info -c "vless://..."
./target/release/rcore real-delay -c "vless://..."
./target/release/rcore all -c links.txt
./target/release/rcore loss -c links.txt -n 30
```

## Running Tests

```bash
cargo test
```

## License

[MIT](LICENSE)
