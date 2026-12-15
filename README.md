<div align="center">

# v6_4Each

**Serverless Pure-IPv6 Decentralized Mesh & Virtual LAN Core**

基于 Go 的零服务器纯 IPv6 异地组网与全互联虚拟局域网核心——原生打洞直连、自适应 UDP/TCP 双模隧道、去中心化多跳中继、以及无需公网 IPv4 的 L3 虚拟网卡引擎。

[![Go 1.26+](https://img.shields.io/badge/Go-1.26%2B-00ADD8?style=flat-square&logo=go&logoColor=white)](https://go.dev/)
[![Core](https://img.shields.io/badge/main-Pure%20Cross--Platform%20Core-2E83FF?style=flat-square)](#branch-architecture)
[![Windows](https://img.shields.io/badge/windows--dev-WinTun%20%2B%20WebView2-0078D6?style=flat-square&logo=windows11&logoColor=white)](#branch-architecture)
[![No VPS](https://img.shields.io/badge/Topology-100%25%20Serverless%20Mesh-10B981?style=flat-square)](#architecture)
[![License: MIT](https://img.shields.io/badge/License-MIT-6B7280?style=flat-square)](LICENSE)

</div>

---

## Overview

`v6_4Each` began as a zero-server LAN bridge for classic IPv4 games, and has evolved into a general-purpose **pure-IPv6 L3 overlay network core** (`10.66.0.0/16`):

- **Zero infrastructure required** — No central coordination server, no VPN account, no rented relay VPS, and no router port forwarding.
- **Public IPv6 edge-to-edge** — Exploits stateful ISP/router IPv6 firewalls via stepped SPI hole-punching and an adaptive **UDP + IPv6 TCP** dual-mode overlay bound on the same randomized high port (`32768–59999`).
- **Full decentralized mesh** — Nodes automatically exchange peers (`PEX`), measure all-pairs RTT/loss, publish link-state advertisements (`LSA`), and self-heal through open-inbound room members when carriers isolate peer-to-peer traffic.
- **Built for real apps beyond games** — Native high-BDP TCP overlay for bulk transfers (e.g. **LocalSend**, HTTP/SMB sharing), legacy game broadcast/multicast discovery bridging, same-LAN `<1ms` IPv4 shortcuts, and coexistence with existing TUN work proxies.

---

## Architecture

```mermaid
flowchart LR
  subgraph A["Node A · 10.66.0.1"]
    APP_A["Games / LocalSend / TCP·UDP Apps"] --> VNIC_A["Virtual NIC (L3 10.66.0.0/16)"]
    VNIC_A --> CORE_A["Core Engine<br/>Broadcast & Multicast Bridge · Dynamic MSS (1068 / 1440)"]
    CORE_A --> TR_A["Transport Mesh<br/>X25519 · AES-256-GCM · Stepped Punch · Dual-Lane TX"]
  end

  subgraph B["Node B · 10.66.0.2"]
    TR_B["Transport Mesh"] --> CORE_B["Core Engine"]
    CORE_B --> VNIC_B["Virtual NIC"] --> APP_B["Target App"]
  end

  subgraph R["Open Room Peer C (Optional Mesh Relay)"]
    REL["1–3 Hop Routed Relay · Control Priority"]
  end

  TR_A -- "1. Same-LAN IPv4 Direct (<1ms)" --> TR_B
  TR_A -- "2. IPv6 UDP Direct / SPI Punched" --> TR_B
  TR_A -- "3. Adaptive / Forced IPv6 TCP Overlay (Coalesced 64KB Batch)" --> TR_B
  TR_A -. "4. Same-Pool / Symmetric NAT Fallback" .-> REL -.-> TR_B
```

### Path Selection Priority

Every peer link automatically evaluates and upgrades across four tiers without dropping established sessions:

1. **Same-LAN IPv4 Shortcut (`lan_v4`)** — Detects shared local `/24` subnets and switches to `<1ms` local IPv4 direct traffic instead of hairpinning across the ISP.
2. **Direct / SPI Punched IPv6 UDP (`ipv6`)** — Stepped burst punching (`150 ms → 450 ms → 5 s`, 120 s anti-scanner circuit breaker) with bidirectional handshake verification (`msgPunchAck` / `msgPingAck`) to prevent false one-way readiness.
3. **Adaptive / Forced IPv6 TCP Overlay (`ipv6_tcp`)** — Automatically dialed after `2 s` if ISP UDP QoS / one-way filtering stalls UDP, or forced in one click from the dashboard for bulk transfers:
   - Strictly preserves FIFO ordering for all inner IPv4 TCP (`proto=6`) flows while keeping control frames, ICMP, and small UDP responsive.
   - Coalesces burst frames into contiguous writes (up to `48–64 KiB` per batch), tunes `4 MiB` TCP socket buffers + `TCP_NODELAY`, and unlocks full **`1440` MSS** (`MaxTCPInnerChunk = 1540`).
4. **Decentralized Multi-Hop Mesh Relay (`mesh_relay`)** — Routes around cellular UE-to-UE same-pool isolation or dual symmetric NAT via open-inbound teammates (`1..3` hops via shortest-path LSA routing) and supports single-egress **LAN Anchor** mode when a LAN teammate lacks public IPv6.

---

## Core Capabilities

| Layer | Design & Mechanisms |
|---|---|
| **Wire Security & Anti-DPI** | Per-peer **X25519 ECDH** → directional **AES-256-GCM**, 64-packet sliding-window replay protection, 24-byte XOR-masked header with **zero magic bytes**, pre-auth `3 s` TCP deadline guard. |
| **Dual-Protocol Overlay** | Single port serves both **UDP6** and **TCP6**. Dashboard segmented control lets users switch live between **Auto**, **Force UDP**, and **Force TCP** (`-proto` in CLI) without tearing down the virtual NIC. |
| **MSS & PMTU Integrity** | Clamps TCP SYN/SYN-ACK to **`1068` MSS** on UDP/relay paths (preventing IPv6 `1280 B` double fragmentation) and expands dynamically to **`1440` MSS** whenever the active peer runs over TCP overlay. |
| **App Discovery Bridging** | Rewrites IPv4/UDP checksums cleanly, deduplicates multi-NIC broadcasts, and supports declarative multicast groups (`224.0.2.60:4445` Minecraft LAN, `224.0.0.167:53317` LocalSend, and custom port ranges). |
| **Self-Healing Mesh** | Unified `v6e://` share-and-join block, `PEX` auto-discovery across teammates, host-driven VIP collision quarantine & reassignment, in-tunnel ICMP path probing, N×N matrix, and IPv6 prefix-drift auto-rebind. |
| **Proxy / TUN Coexistence** | Audits `AF_INET` & `AF_INET6` default routes, supports directed broadcast (`10.66.255.255`) bypass via `sendto_redirect`, and exports Clash/Mihomo `route-exclude-address` rules in one click without disabling work proxies. |
| **Built-in Web Console** | Local-only HTTP + SSE interface at `127.0.0.1:17640` with live TX/RX sparklines, SVG topology graph, N×N mesh matrix, preflight health check, diagnostic bundle export, and built-in IPv6 TCP/UDP `test-server`. |

---

## Branch Architecture

`v6_4Each` separates the portable Go networking core cleanly from OS-specific drivers and desktop shells:

| Branch | Scope | Build Target |
|---|---|---|
| **`main`** | **Pure Cross-Platform Core** — transport, crypto, mesh router, VIP/PEX, packet bridge, signaling, Web UI, CLI, and interface contracts (`CGO_ENABLED=0`, zero OS-locked imports). | `windows/amd64` · `darwin/arm64` · `linux/amd64` |
| **`windows-dev`** | **Windows x64 Desktop** — `WinTun` L3 adapter (`wintun.dll`), `netsh` UDP/TCP firewall automation, IPv6 + STUN + TUN route conflict probe, native WebView2 shell, tray, and UAC elevation. | Windows 10 / 11 x64 |
| **`macos` / `android`** | Downstream platform adaptation branches built directly over `main`'s Core interfaces (`core.VirtualNIC`, `core.AddressProbe`, `core.FirewallProvider`, `core.NetWatcher`). | Apple / Android |

Porting to a new OS only requires implementing the clean plugin contracts in [`internal/core/interfaces.go`](internal/core/interfaces.go) against your platform's TUN and route APIs.

---

## Quick Start

### Option A: Build Pure Core (`main` — Any OS, Headless / Dry-Run / Development)

```bash
git clone https://github.com/Idealist-7/v6_4each.git
cd v6_4each
CGO_ENABLED=0 go build -o v6lan ./cmd/v6lan
```

Verify environment readiness or launch the local web console in memory-NIC mode:

```bash
./v6lan probe
./v6lan ui -dry-run
```

### Option B: Windows Production Desktop (`windows-dev` — Full WinTun Virtual NIC)

```powershell
git clone -b windows-dev https://github.com/Idealist-7/v6_4each.git
cd v6_4each
$env:CGO_ENABLED="0"
go build -trimpath -ldflags="-s -w -H windowsgui" -o v6lan.exe ./cmd/v6lan
```

Or download `v6_4Each-win64.zip` and run `v6lan.exe` **as Administrator** (required by Windows to create the `WinTun` adapter; console defaults to `http://127.0.0.1:17640`).

### Joining a Mesh

1. Pick **Create Room (Host)** (`10.66.0.1`) or **Join Room (Peer)** (`10.66.0.2+`) and select a preset (`generic_lan`, `file_transfer` for LocalSend, or a game profile) and transport mode (`Auto` | `UDP` | `TCP`).
2. Start the engine and exchange `v6e://…` codes using the unified copy/paste block.
3. Once connected, all members reach each other directly over `10.66.0.x`; 3+ nodes auto-mesh via `PEX`.

---

## CLI Subcommands

```text
v6lan [ui|probe|host|join|test-server|test-peer]
```

| Command | Purpose & Flags |
|---|---|
| `ui` *(default)* | Launch local console & API (`-addr 127.0.0.1:17640`, `-dry-run`, `-no-open`, `-no-elevate`, `-no-tray`, `-state`) |
| `probe` | Inspect global IPv6 addresses, carrier pool isolation, STUN port preservation, and proxy TUN route conflicts (`-port 0`) |
| `host` / `join` | Headless CLI node (`-name`, `-vip`, `-port 0`, `-game`, `-bridge auto\|metric\|sendto_redirect`, `-proto auto\|udp\|tcp`, `-peer <v6e://>`, `-dry-run`) |
| `test-server` | Built-in IPv6 TCP+UDP reachability test server (`-port`, `-vip`, `-loopback`) |
| `test-peer` | Multi-packet TCP+UDP probe against a remote `test-server` (`-target [v6]:port`, `-count`) |

State and persistent X25519 keys are stored locally in `%AppData%\v6_4Each\v6lan_state.json` (never share your state file; use **Reset Keys** in Settings if leaked).

---

## Repository Structure

| Package | Responsibility |
|---|---|
| [`cmd/v6lan`](cmd/v6lan) | CLI entrypoint, E2E integration suite, state management (and native Windows shell on `windows-dev`) |
| [`internal/core`](internal/core) | Core interfaces, engine lifecycle, LAN matching, dynamic TCP MSS clamping, VIP/mesh state |
| [`internal/transport`](internal/transport) | IPv6 UDP + coalesced TCP overlay (`tcp_overlay.go`), AEAD crypto, hole punch, LSA mesh router, N×N matrix |
| [`internal/vnic`](internal/vnic) | Virtual NIC abstraction, packet/checksum rewriters, broadcast/multicast bridges |
| [`internal/games`](internal/games) | Embedded declarative presets (`war3_124e`, `cs16_p47`, `ron_tp`, `open_world`, `generic_lan`, `file_transfer`) |
| [`internal/signal`](internal/signal) | `v6e://` peer descriptor codec |
| [`internal/ui`](internal/ui) | Embedded WebUI assets + local HTTP/SSE control server |
| [`internal/diagtest`](internal/diagtest) | Standalone IPv6 TCP/UDP reachability test server & client |
| [`internal/icmpx`](internal/icmpx), [`internal/obs`](internal/obs) | In-tunnel ICMPv4 echo probes, structured telemetry, flight recorder, packet tap |
| `internal/{probe,firewall,watcher,relay}` | Platform interfaces & no-op portable defaults on `main`; full Windows providers on `windows-dev` |

---

## Verification & Development

```bash
go vet ./...
go test -timeout 300s -count=1 -race ./...
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build ./cmd/v6lan
CGO_ENABLED=0 GOOS=linux  GOARCH=amd64 go build ./cmd/v6lan
```

---

## Security Notes

- Every frame is authenticated and encrypted end-to-end with **X25519 + AES-256-GCM** and verified against replay (`64`-packet window).
- `v6e://` codes encode your public IPv6 endpoint and public key — treat them like a private address and share only with trusted peers.
- The local web console binds strictly to `127.0.0.1` without authentication; keep `-addr` on loopback.

---

## License

MIT © 2026 [Idealist-7](https://github.com/Idealist-7) — see [LICENSE](LICENSE).  
On `windows-dev`, bundled third-party components (`drivers/wintun.dll` 0.14.1 and Go modules) retain their respective upstream licenses.
