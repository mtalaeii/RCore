# rcore — project memory

> Read this first when resuming work. It records goals, architecture, decisions, and the roadmap.

## Goal
A complete, 100% pure-Rust proxy core (like `sing-box` / `xray` / `v2ray`) with zero external
binaries, scripts, or C proxy libraries, plus built-in latency/loss diagnostics.

Keep personal links/configs in gitignored files (`links.txt`, `config.json`, `*.local.json`).

## Architecture
```
src/
  main.rs                    CLI: run | gen-config | sub | info | dns-scan | tcping | ping | real-delay | ws | loss | all + global -c/-H/--sub-node/--tun/--socks/--http/--mixed/-L/--log-format/--log-file
  elevate.rs                 Cross-platform TUN & GeoShield elevation: Linux (sudo -> su root fallback) & Windows (one-time UAC `RcoreElevationService` Windows Service in `%ProgramData%\rcore\rcore-service.exe` + hidden `SW_HIDE` named-pipe log/shutdown relay with single-run UAC fallback)
  geoshield/                 100% pure-Rust built-in GeoShield privacy engine (zero external helpers):
    mod.rs                   GeoShieldConfig, lock-free Router GeoShieldPolicy (WebRTC STUN block, IPv6 leak block, fail-closed Kill Switch), live runtime & CLI leak audit
    geo_data.rs              Sorted CLDR 600 IANA->Windows TZ, 144 Windows TZ offsets, and 249 ISO 3166-1 GeoID/BCP-47 locale tables
    presets.rs               59 built-in city presets & O(log n) lookup helpers
    geoip.rs                 Pure-Rust Exit GeoIP + IPv6 detector routed directly through `rcore` Outbound + `rustls`
    stun.rs                  Pure-Rust RFC 5389 UDP STUN reflexive-IP leak tester (`XOR-MAPPED-ADDRESS` + `MAPPED-ADDRESS`)
    timezone.rs              Native OS timezone engine (Win32 `SetDynamicTimeZoneInformation`/`SeTimeZonePrivilege` + Linux atomic `/etc/localtime` symlink)
    os_shield.rs             RAII + crash-recovery OS & browser privacy shield (Win32 Registry / Linux `/etc/*` WebRTC & Zero-ECS DoH policies, location sensor lockdown)
    bridge.rs                Pure-Rust local HTTP bridge (`127.0.0.1:47821`) wire-compatible with GeoShield Browser Companion (MV3)
  log.rs                     Pure-Rust structured debug logger (trace|debug|info|warn|error|fatal|off, text/json, file sink, exact error chains & OS errno diagnostics)
  common/mod.rs              TargetAddr, BoxStream, PacketConn (UDP), dial_tcp/bind_udp (SO_BINDTODEVICE)
  config/
    mod.rs                   CoreConfig (internal model + builder from share links)
    singbox.rs               Strict sing-box (1.11/1.12+) JSON parser & serializer (gen-config output + file/inline input)
    share_link.rs            Unified `vless://` + `vmess://` + `trojan://` + `ss://` + `wg://` + `hy2://` + SlipNet (`dnstt://` / `noizdns://` / `slipstream://` / `dnst://` / `slipnet://`) share-link parser
    subscription.rs          Pure-Rust HTTP(S) subscription fetcher & parser (base64/plain links + sing-box JSON, `xray`/`sing-box`/custom headers)
    vmess_link.rs            `vmess://` v2rayN JSON parser
  transport/
    mod.rs                   Shared transport stack: none | tls | reality + tcp | ws | httpupgrade | grpc
    tls.rs                   Standard TLS 1.2/1.3 (rustls, SNI, ALPN, allow_insecure)
    reality.rs               100% pure-Rust XTLS REALITY TLS 1.3 client (X25519, AES-256-GCM SessionId, HMAC-SHA512 cert auth, Ed25519 CertificateVerify)
    ws.rs                    WebSocket transport
    httpupgrade.rs           HTTPUpgrade transport
    grpc.rs                  gRPC (Xray Gun `Tun`) transport over HTTP/2 (`h2`)
  outbound/
    mod.rs                   Outbound trait (connect_tcp, connect_udp) + factory
    direct.rs                Direct TCP + UDP outbound (with SO_BINDTODEVICE anti-loop support)
    block.rs                 Block (blackhole) outbound
    vless/mod.rs             Native VLESS TCP (`0x01`) + UDP (`0x02`) outbound
    vless/vision.rs          Pure-Rust XTLS-RPRX-Vision padding/unpadding + direct copy
    vmess/mod.rs             Native VMess AEAD TCP (`0x01`) + UDP (`0x02`) outbound (uses shared transports!)
    vmess/kdf.rs             VMess nested-HMAC KDF
    trojan.rs                Native Trojan TCP (`0x01`) + UDP (`0x03`) outbound (uses shared transports!)
    shadowsocks.rs           Native Shadowsocks Classic AEAD + Shadowsocks 2022 (SIP022 BLAKE3 + EIH) TCP & UDP outbound
    wireguard/
      noise.rs               100% pure-Rust WireGuard Noise_IKpsk2 handshake, cookie reply, ChaCha20-Poly1305 transport & replay window
      mod.rs                 Userspace `smoltcp` L3/L4 TCP+UDP stack & anti-poisoning in-tunnel DNS over WireGuard (no root/kernel module needed)
  hysteria2/
    protocol.rs              Pure-Rust QUIC varints, Salamander BLAKE2b-256 obfuscation, H3 `/auth` QPACK+Huffman, TCP `0x401`, UDP fragmentation
    mod.rs                   Native QUIC (`quinn` + `rustls`) Hysteria2 TCP & UDP outbound with Salamander `AsyncUdpSocket` & TUN loop pinning
  dnstunnel/                 100% pure-Rust SlipNet DNS-tunneling stack (zero external binaries, zero C/FFI)
    mod.rs                   RFC 1035 DNS TXT wire codec (Base32 lowercase, EDNS0 1232, 0x20 case randomization), multi-transport UDP/DoT/DoH exchanger with TUN pinning & bypass_ips, SOCKS5-over-tunnel handshake, parallel DNS resolver scanner (`rcore dns-scan`)
    noise_nk.rs              Pure-Rust `Noise_NK_25519_ChaChaPoly_BLAKE2s` (`dnstt 2020-04-13` prologue, `[u16 BE]` framing)
    kcp.rs                   Pure-Rust 24-byte LE `xtaci/kcp-go` ARQ reliability engine (`stream=true`, `nc=true`)
    smux.rs                  Pure-Rust 8-byte LE `xtaci/smux` v1 client stream multiplexer
    dnstt.rs                 DNSTT + NoizDNS DPI-evasion + VayDNS outbound (DNS TXT/TCP/DoT/DoH <-> KCP <-> Noise NK <-> smux <-> SOCKS5/raw)
    slipstream.rs            Pure-Rust small-MTU QUIC v1 (`rustls::quic` + RFC 9000/9001, `ALPN = picoquic_sample`) over DNS TXT outbound (zero `picoquic` C FFI, fits inside 255B QNAME)
  tor.rs                     100% pure-Rust Arti (`arti-client`) Tor + WebTunnel bridge outbound (custom `tor-rtcompat` `NetStreamProvider` speaking TLS + HTTP/1.1 `Upgrade: websocket` with TUN pinning; supports SlipNet `snowflake` links)

gui/                         Separate Cargo workspace package (`rcore-gui`, Iced 0.14 + `tiny-skia` software renderer + canvas, zero `wgpu`/Vulkan bloat, zero GUI deps in `rcore` CLI)
  Cargo.toml                 Independent `rcore-gui` package manifest
  assets/                    Embedded custom V2/Rust shield app & tray icon assets (`icon_128.png`, `icon_64.rgba`, `icon_32.rgba`) + bundled `Vazirmatn-Bold.ttf` UI font
  src/
    main.rs                  Usque-inspired Sky Blue translucent frosted-glass desktop UI with Vazirmatn Bold font (compact left rail [Home | Profiles | Activity | Proxy | Settings], Hero Connection Ring + compact TUN/System Proxy/GeoShield controls + Local Proxies + smooth Traffic card, unified inline Add Config/Subscription drawer + smart `Ctrl+V` `import_sub` auto-import + inline rename + `Ctrl+Click` / `Ctrl+A` multi-select + stay-on-Profiles test results, fast native-scroll Logs/Diagnostics with custom URL/WS/count/timeout controls, inline GeoShield Control Center, Settings with Dark+Blur defaults & live adjustable Font Size)
    window_fx.rs             Native OS window opacity + frosted background blur without `wgpu` RAM overhead (Wayland `wp_alpha_modifier_v1` + KDE KWin `org_kde_kwin_blur_manager`, X11 `_NET_WM_WINDOW_OPACITY` + `_KDE_NET_WM_BLUR_BEHIND_REGION`, Windows 10/11 DWM Acrylic backdrop + `SetWindowCompositionAttribute` + `WS_EX_LAYERED` + dark titlebar) + automatic Linux `.desktop` & PNG icon installer
    proc_apps.rs             Zero-leak active VPN application detector (Linux `/proc/net/{tcp,tcp6,udp,udp6}` + `/proc/<pid>/fd`, Windows IPv4/IPv6 `GetExtendedTcpTable`/`GetExtendedUdpTable` + ToolHelp32 process snapshot, strictly bounded cache)
    qr.rs                    Pure-Rust QR code encoder (`qrcode`), vector Iced `canvas` renderer, PNG exporter (`image`), image-file QR decoder (`rqrr`), and cross-platform screen QR scanner (Linux Spectacle/grim/gnome-screenshot/scrot/import, Windows GDI)
    icons.rs                 Pure-Rust `iced::widget::canvas` minimalist vector navigation/control icons, Sky Blue pill toggle switches, and the 60-tick glowing Hero Connection Ring
    downloader.rs            Pure-Rust GitHub Releases auto-downloader (`rcore`, `sing-box`, `xray`), live HTTP(S) subscription fetcher + header info parser, proxied Exit GeoIP lookup, AI/streaming Unlock checker, and Cloudflare download Speed Test
    graph.rs                 Real-time OS throughput sampler (`/proc/net/dev` Linux, `GetProcessIoCounters` Windows) + Usque-style smooth Chaikin-curved `iced::widget::canvas` Traffic Graph (`1m/2m/5m/10m`, Sky-Cyan Down + Violet Up with soft area washes and glowing terminal dots)
    theme.rs                 Usque-inspired Sky Blue Dark (`#0E0E10` canvas, `#17171B` 18px cards, `#38BDF8` sky accent) & Warm Light (`#F5F4F1` canvas, `#FFFFFF` cards, `#0284C7` sky accent) design tokens with shadow-free floating menus (`tiny-skia` safe)
    profile.rs               Persistent state, share-link & multi-node sing-box JSON parser (all 6 protocols), per-profile traffic/exit/unlock/speed metadata, sing-box JSON & Xray JSON generators
    core.rs                  Multi-core process manager (`rcore` [default/recommended], `sing-box`, `xray`), one-time Linux `setcap` TUN capability grant, Windows `CREATE_NO_WINDOW`, live log ring buffer, full `rcore` CLI diagnostics (`real-delay`, `ws`, `tcping`, `ping`, `loss`, `all`, `info`)
    sysproxy.rs              Cross-platform OS System Proxy (Windows WinINet + Linux GNOME/KDE D-Bus) with selectable HTTP+SOCKS5 / HTTP / SOCKS5 modes
    tray.rs                  Throne-style cross-platform System Tray & taskbar icon (Linux pure-Rust `ksni` D-Bus SNI + Windows native `tray-icon`) using the custom embedded app icon + live status dot, close-to-tray, and complete Exit

server/                      Completely separate Cargo workspace package (`rcore-server`, zero GUI/TUN/client deps, single static musl Linux binary)
  Cargo.toml                 Independent `rcore-server` manifest (`axum`, `dashmap`, `quinn`, `rustls`, `ml-kem`, `sha3`, pure-Rust crypto)
  install.sh                 Zero-knowledge 1-line Linux VPS installer (auto-detects x86_64/aarch64 static musl binary + systemd setup)
  web/index.html             Self-contained Sky Blue Dark Glass PasarGuard-style Web GUI Panel embedded into the binary via `include_str!`
  src/
    main.rs                  CLI: interactive `x-ui`-style menu (default) | serve | bind-domain | install | uninstall | reset-admin | keygen | info + graceful SIGTERM/Ctrl-C traffic flush
    menu.rs                  Interactive colored `x-ui`-style terminal management menu (start/stop/restart/logs/reset-admin/port/path/domain+SSL binding/certbot/self-signed/keygen/backup) + scriptable `bind-domain`
    model.rs                 Users (quota, expiry, on-hold, periodic traffic reset, max_ips, max_devices, IP policy, speed limit, per-user outbound, HWID devices), Inbounds (3x-ui fields + config-level IP/device/speed/quota/expiry limits), Templates, Multi-Admin RBAC, Remote Nodes, Routing
    store.rs                 Crash-safe atomic `state.json` store, iterative HMAC-SHA256 password KDF, stateless session tokens, X25519 REALITY & SS-2022 keygen
    syn_fp.rs                Pure-Rust Linux `AF_PACKET` + classic BPF TCP-SYN sniffer + RFC 7323 `TSval` linear clock clustering (detects distinct behind-NAT devices on same Wi-Fi in < 1 ms)
    limiter.rs               Instant (< 1 ms) Public IP + HWID + NAT-TSval + QUIC tunnel limiter (`Reject` / `KickOldest` FIFO), live connection registry with instant kick, shared per-user async TokenBucket QoS, periodic traffic reset
    net_util.rs              `PrefixedStream` zero-copy peek/replay, `dial_target` (`direct`/`block`/`socks5`), TLS SNI/HTTP Host/BitTorrent sniffer, metered/QoS/cancelable `relay_bidirectional`, pure-Rust X.509 Ed25519 DER cert builder
    install.rs               Zero-knowledge `rcore-server install/uninstall/reset-admin` systemd manager with `CAP_NET_BIND_SERVICE` + `CAP_NET_RAW`
    transport/
      reality.rs             100% pure-Rust XTLS REALITY TLS 1.3 server (post-quantum `X25519MLKEM768` + `X25519`, AES-256-GCM SessionId auth, HMAC-SHA512 cert, Ed25519 CertificateVerify, atomic Vision direct-copy switch, transparent `dest` splice fallback)
      tls.rs                 `tokio-rustls` TLS server acceptor (PEM files or auto self-signed Ed25519)
      stream.rs              Server WebSocket, HTTPUpgrade, gRPC Gun (`h2`) acceptors, L7 HTTP peek, and decoy HTML fallback
      mux.rs                 True Single-Port L4/L7 Multiplexer (`:443` shared across multiple REALITY configs, TLS SNIs, WS/HTTPUpgrade/gRPC paths, Trojan/VLESS/VMess/SS-2022) + zero-downtime hot reload
    inbound/
      vless.rs               VLESS TCP (`0x01`) + UDP (`0x02`) + full XTLS-RPRX-Vision server state machine
      vmess.rs               VMess AEAD TCP + UDP server (`AES-128-GCM`, `ChaCha20-Poly1305`, `None`, SHAKE128 ChunkMasking)
      trojan.rs              Trojan TCP + UDP server with transparent fallback splice / decoy HTTP
      shadowsocks.rs         Shadowsocks 2022 (SIP022 BLAKE3 + multi-user EIH) TCP server
      hysteria2.rs           Hysteria2 QUIC (`quinn`) + Salamander BLAKE2b-256 + HTTP/3 `/auth` (`233`) + TCP `0x401` & UDP datagram server with per-session tunnel limiting
    panel/
      mod.rs                 Embedded `axum` REST API + Multi-Admin RBAC + Templates + Bulk Users + Nodes + Live Connection Inspector + Backup/Restore + `/sub/:token` with HWID device binding
      sub.rs                 Share-link generator (`vless://`, `vmess://`, `trojan://`, `ss://`, `hysteria2://`) + Universal Subscriptions (Base64, Plain, ClashMeta/Mihomo YAML, strict `sing-box` 1.11+ JSON)
  router/
    mod.rs                   Pure-Rust CIDR/domain/keyword/port/ip_is_private/rule_set router + automatic LAN & proxy-server IP bypass
    ruleset.rs               100% pure-Rust sing-box `.srs` binary parser (zlib + succinct domain trie + sorted IP range set) & HTTPS downloader/cache
  inbound/
    mod.rs                   Core runtime + graceful Ctrl-C / SIGTERM shutdown + RAII OS System Proxy
    socks5.rs                Pure-Rust SOCKS5 server (RFC 1928 TCP CONNECT + UDP ASSOCIATE + RFC 1929 auth)
    http.rs                  Pure-Rust HTTP/HTTPS proxy (CONNECT tunnel + plain HTTP forwarding + Basic auth)
    mixed.rs                 Single-port auto-detecting SOCKS5 + HTTP proxy
    sysproxy.rs              Cross-platform OS System Proxy (`--system-proxy` / `set_system_proxy`: Windows WinINet `INTERNET_OPTION_PER_CONNECTION_OPTION`, Linux GNOME `gsettings` + KDE Plasma 5/6 `kioslaverc` + D-Bus reload, RAII cleanup)
    tun/
      mod.rs                 Cross-platform TUN inbound orchestrator (Linux + Windows)
      device.rs              Linux `/dev/net/tun` (ioctl TUNSETIFF + tokio AsyncFd)
      netlink.rs             Linux rtnetlink (AF_NETLINK): IP/MTU/UP, split default routes, bypass routes, WAN watchdog, RAII restore
      win_device.rs          Windows Wintun (`wintun.dll` dynamic loader via Win32 LoadLibraryW)
      win_net.rs             Windows IP Helper API (`GetIpForwardTable2`, `CreateIpForwardEntry2`, `SetInterfaceDnsSettings`, RAII restore)
      dns.rs                 Anti-poisoning DNS-over-TCP proxy, local-DNS rules, reverse IP->domain map for TUN geosite routing, RAII `/etc/resolv.conf` guard
      stack.rs               Pure-Rust userspace TCP/IP stack (smoltcp any_ip TCP + smoltcp::wire UDP NAT + reverse-DNS routing + ICMP)
  net.rs                     TLS wrapper (rustls) & URL targets for probes
  probes/
    stats.rs                 loss %, min/avg/max/median, jitter
    tcping.rs                TCP handshake latency
    icmp.rs                  Pure-Rust ICMP Echo (SOCK_DGRAM IPPROTO_ICMP + SOCK_RAW fallback; no `ping` binary)
    real_delay.rs            HTTP(S) GET through VMess tunnel
    websocket.rs             ws/wss echo through VMess tunnel
```

## Key Design Decisions
- **Pure Rust, zero helpers**: No `xray-core`, no `sing-box`, no `lwip` C bindings, no shelling out to `ping` or `ip`.
- **1-repo, 2-package CLI + GUI**: Cargo workspace separating the headless `rcore` CLI package (zero GUI deps) from `rcore-gui` (**Rust + Iced**, tiny NekoRay/Throne-class RAM footprint). `rcore-gui` supports user-selectable external cores: **`rcore` (default, always recommended)**, **`sing-box`**, and **`xray`**.
- **Unified stream/packet traits**: Every outbound implements `Outbound` (`connect_tcp -> BoxStream`, `connect_udp -> BoxPacketConn`), so adding VLESS/Trojan/Shadowsocks immediately works with SOCKS5, HTTP, Mixed, and TUN.
- **Crash-safe TUN auto-route**: Uses Linux split default routes (`0.0.0.0/1` + `128.0.0.0/1` -> `rcore0`) plus `/32` proxy-server bypass via the original gateway and `SO_BINDTODEVICE`. Restores cleanly on Ctrl-C, and even if `SIGKILL`ed the kernel removes `rcore0` routes automatically without deleting the host's `/0` default route.

## Roadmap
- [x] Native VMess AEAD TCP + UDP outbound
- [x] Direct + Block outbounds & rule-based Router
- [x] SOCKS5 (TCP + UDP ASSOCIATE) + HTTP/HTTPS + Mixed inbounds
- [x] Pure-Rust Linux TUN + `smoltcp` userspace TCP/IP stack + `rtnetlink` auto-route
- [x] Pure-Rust ICMP Echo probe (no `ping` binary)
- [x] Sing-box-style JSON config (`rcore run -c config.json`, `rcore gen-config`)
- [x] Native VLESS TCP + UDP + XTLS-RPRX-Vision
- [x] Shared pure-Rust transports: TCP, WebSocket, HTTPUpgrade, gRPC (Gun), TLS, and XTLS REALITY TLS 1.3
- [x] Pure-Rust dual-stack IPv4 + IPv6 Linux TUN + `smoltcp` + `rtnetlink` + anti-poisoning DNS-over-TCP hijack
- [x] Strict `sing-box` 1.11/1.12+ JSON config support (files, inline JSON strings `-c '{ ... }'`, and `gen-config` output)
- [x] Pure-Rust GeoIP / GeoSite `.srs` binary rule-set engine (`geoip-ir`, `geosite-ir`, remote detour download + cache + TUN reverse-DNS matching)
- [x] Full Windows CLI + Wintun TUN + IP Helper API routing + UAC auto-elevation + native ICMP ping (`IcmpSendEcho`)
- [x] Linux TUN auto-elevation (`sudo` password, falling back to `su` root password when sudo is unavailable)
- [x] Pure-Rust subscription URL support (`-c "https://..."`, `rcore sub`, `--sub-header xray|sing-box|<custom>`, `--sub-node`)
- [x] Native Trojan TCP + UDP outbound (`trojan://` + `sing-box` JSON + shared TLS/REALITY/WS/HTTPUpgrade/gRPC transports)
- [x] Native Shadowsocks Classic AEAD (`aes-128-gcm`, `aes-256-gcm`, `chacha20-ietf-poly1305`) + Shadowsocks 2022 (`2022-blake3-*` + EIH) TCP & UDP outbound (`ss://` SIP002/legacy/2022 + `sing-box` JSON)
- [x] Native userspace WireGuard outbound (pure-Rust Noise_IKpsk2 + `smoltcp` TCP/UDP + WARP `reserved` + `wg://`/`wireguard://` + `sing-box` outbound & 1.11+ `endpoints` JSON)
- [x] Native Hysteria2 outbound (pure-Rust `quinn` QUIC + HTTP/3 `/auth` status `233` + Salamander BLAKE2b-256 obfs + TCP `0x401` + fragmented UDP datagrams + `hy2://`/`hysteria2://` + `sing-box` JSON)
- [x] Built-in 100% pure-Rust GeoShield privacy suite (`--geoshield`, `rcore geoshield check|presets|restore`: auto exit GeoIP/59 city presets, native OS timezone/locale sync with RAII & crash recovery, browser WebRTC + Zero-ECS DoH policies, core Router STUN/IPv6 leak shield & fail-closed Kill Switch, and `127.0.0.1:47821` Browser Companion HTTP bridge)
- [ ] VMess ChunkMasking + GlobalPadding
- [ ] Speed test + bulk/subscription testing + JSON output
- [x] Desktop GUI package (`rcore-gui` in Rust + Iced 0.14, Throne 1.4.1-faithful toolbar/table/menus/Traffic Graph, left/double/right-click + global `Ctrl+V` clipboard paste, full `rcore` diagnostics [`real-delay`/`ws`/`tcping`/`ping`/`loss`/`all`/`info`], GitHub Releases core auto-downloader + native `Browse...`, System TUN + selectable HTTP/SOCKS5/Both System Proxy, selectable `rcore` [recommended] / `sing-box` / `xray` cores)

## Usage
```bash
cargo build --release

# Run SOCKS5 (:1080) + HTTP (:8080) directly from a vmess:// link, a txt file, or JSON config
./target/release/rcore run -c "vmess://..."
./target/release/rcore run -c links.txt
./target/release/rcore run -c config.json

# Run SOCKS5 + HTTP + complete Linux system tunnel (TUN, needs sudo or CAP_NET_ADMIN)
sudo ./target/release/rcore run -c "vmess://..." --socks 127.0.0.1:1080 --http 127.0.0.1:8080 --tun

# Generate & run from JSON config
./target/release/rcore -l links.txt gen-config --tun > config.json
sudo ./target/release/rcore run -c config.json

# Diagnostics
./target/release/rcore -l links.txt all
./target/release/rcore -l links.txt loss -n 50
```
