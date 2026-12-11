# v6_4Each

V6_4Each 是一个基于 Go 的纯 IPv6 异地局域网联机工具：无需服务器，加密 P2P 直连，并适配只支持 IPv4 的经典 PC 游戏。

**Serverless IPv6 virtual LAN for legacy PC games** — host a LAN game, share a `v6e://` join code, and play together over the public IPv6 internet. No VPN account, no relay server, no port forwarding.

> 没有公网 IPv4、没有服务器、不想开会员 —— 只要双方有 IPv6，就能让只会「局域网广播」的老游戏以为彼此坐在同一个机房里。

[![Go](https://img.shields.io/badge/Go-1.26+-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Architecture](https://img.shields.io/badge/Branch-Cross--Platform%20Core-0A84FF)](#branch--platform-layout)
[![Dependencies](https://img.shields.io/badge/Dependencies-Pure%20Go%20Stdlib-success)](#requirements)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

---

## Why

Classic LAN titles — Warcraft III, CS 1.6, Rise of Nations, Red Alert 2, Age of Empires, Minecraft Java "Open to LAN" — discover hosts by spraying UDP broadcast / multicast packets across `255.255.255.255`. That works in an internet café and nowhere else.

The usual workarounds are a hosted VPN (Radmin / Hamachi / ZeroTier / Tailscale) or a rented VPS relay, which means an account, a subscription cap, or a hop through a third party.

**v6_4Each takes a different route:** residential ISPs in many regions now hand out public IPv6 to every household, and home routers are *stateful* firewalls — inbound is dropped, but once both sides send a packet to each other's `<global-v6>:<port>`, the SPI state lets traffic through in both directions. v6_4Each turns that into an encrypted L3 virtual NIC so old games never know they are not on the same switch.

```mermaid
flowchart LR
  subgraph PC-A["Host PC · 10.66.0.1"]
    G1["War3 / CS 1.6 / RoN"] --> T1["WinTun v6lan (MTU 1500)"]
    T1 --> E1["v6lan engine<br/>MSS clamp · broadcast bridge"]
  end
  subgraph PC-B["Peer PC · 10.66.0.2"]
    G2["Game client"] --> T2["WinTun v6lan"]
    E2["v6lan engine"] --> T2
  end
  E1 -- "X25519 · AES-256-GCM<br/>public IPv6 UDP · hole-punched" --> E2
```

## Features

- **Pure IPv6 peer-to-peer** — no signaling server, no relay VPS, no account. Peers are exchanged with a compact `v6e://` join code (zlib + base64url JSON of your public key, IPv6 address, port and virtual IP).
- **SPI hole punching** — stepped fast punch (`150 ms → 450 ms → 5 s`) with a 120 s circuit breaker. Falls back to relaying through an open-inbound room member (`RouteRelayed`) when both ends are behind symmetric NAT, and transparently upgrades back to direct once the direct path comes up (make-before-break).
- **Encrypted by default** — X25519 ECDH → directional AES-256-GCM, 64-packet sliding-window replay protection, and a 24-byte randomised header with no magic bytes so the tunnel does not advertise itself on the wire.
- **Real virtual NIC** — WinTun L3 adapter with IPv4/UDP checksum rewrite, directed-broadcast handling, and Minecraft Java `224.0.2.60:4445` multicast discovery forwarding.
- **Game-aware profiles** — declarative rules per title (discovery ports, MTU, broadcast direction, subnet mask), plus a generic mode that forwards all non-noise UDP broadcasts and lets you add custom ports.
- **Zero-tuning MTU strategy** — adapter stays at a game-friendly `1500`, the tunnel splits payloads at `1170 B` (safe inside the IPv6 `1280` minimum PMTU), and TCP `MSS` is clamped to `1116` on SYN so TCP games never double-fragment.
- **Mesh with PEX** — add everyone on the host; peers discover each other automatically. Includes VIP conflict detection, host-driven auto IP reassignment, an N×N connectivity matrix, and in-tunnel ICMP echo path tests.
- **Web UI, no install** — a local-only web console at `http://127.0.0.1:17640` (opened as an app window) with live telemetry, preflight diagnostics, a built-in IPv6 TCP/UDP test server, and log/packet taps.
- **Survives network changes** — polling watcher detects IPv6 prefix drift (hotspot / redial) and rebinds the transport without dropping the room.

## Branch & platform layout

`main` holds the **OS-agnostic universal Go Core** (zero third-party runtime dependencies; builds natively with Go stdlib on Windows, macOS, and Linux via `MockNIC`, `GenericProbe`, `StubFirewallProvider`, and `PollingNetWatcher` through `cmd/v6lan/platformHost` and `internal/core/interfaces.go`):

| Branch | Scope | Backend / Shell |
|---|---|---|
| **`main`** | Universal cross-platform Core, wire crypto, P2P transport, mesh PEX, diagtest, WebUI & CLI | `MockNIC` + Go stdlib adapters |
| **`windows-dev`** | Full Windows 10/11 desktop client | WinTun L3 driver + WebView2 / Win32 tray |
| **`macos`** | macOS client branch | Planned `utun` backend |
| **`android`** | Android edition branch | Companion mobile client |

## Requirements

| | |
|---|---|
| Platforms (`main`) | Windows, macOS, Linux (Go stdlib only, `CGO_ENABLED=0` compatible) |
| Network | Global unicast IPv6 on **both** ends (check with `v6lan probe`) |
| Virtual NIC | Uses in-memory `MockNIC` on `main` (CLI/WebUI dry-run, diagnostics & protocol interop); use `windows-dev` for full WinTun L3 gameplay |
| Build | Go 1.26+, Git |

## Quick start

### 1. Build

```bash
git clone https://github.com/Idealist-7/v6_4each.git
cd v6_4each
go build ./cmd/v6lan
```

### 2. Run Core WebUI / CLI

```bash
./v6lan ui -dry-run
```

Console address: `http://127.0.0.1:17640`. For full Windows WinTun L3 virtual-adapter gameplay (and prebuilt `v6lan.exe` + `wintun.dll`), switch to `windows-dev` or download the Windows release archive.

### 3. Host & join

1. **Host** keeps the default *create room · host* role → virtual IP `10.66.0.1`. **Peers** switch to *join room · teammate* → `10.66.0.2`, `.3`, …
2. Pick the game profile (or *generic LAN*), click **Start**.
3. Copy your **`v6e://…`** join code and send it to your friends (any chat app). Paste theirs into the input and press Enter.
4. When the peer card shows **direct P2P** or **SPI punched**, open the game → LAN → the host's room is listed. Everyone's LAN IP is the `10.66.0.x` shown in the UI.

> **3+ players:** the host adds everyone; PEX introduces the teammates to each other automatically. If two peers collide on `10.66.0.2`, the host clicks **auto-assign IP** and the affected peer confirms the yellow banner — no new codes needed.

## Command-line usage

```
v6lan [ui|probe|host|join|test-server|test-peer]
```

| Subcommand | Purpose |
|---|---|
| `ui` *(default)* | Web console. `-addr 127.0.0.1:17640` `-dry-run` `-no-open` `-state <path>` |
| `probe` | Print a JSON readiness report: global IPv6, STUN port preservation, TUN/proxy conflicts. `-port 0` |
| `host` / `join` | Headless room. `-name` `-vip` `-port 0` `-game <id>` `-bridge auto\|metric\|sendto_redirect` `-peer <v6e://…>` `-dry-run` `-state` |
| `test-server` | Standalone IPv6 TCP+UDP echo server for checking inbound reachability. `-port` `-vip` `-loopback` |
| `test-peer` | Probe a `test-server` endpoint. `-target [2408:…]:38800` `-count 6` |

Node identity (X25519 key, port, cached peers) is persisted at `%AppData%\v6_4Each\v6lan_state.json` — never ship that file to anyone; use **Reset keys** in the UI to regenerate.

## How it works

```
Game ──IPv4──▶ WinTun "v6lan" (10.66.0.0/16, MTU 1500)
                   │
                   ├─ 255.255.255.255 / 224.0.2.60 ──▶ BroadcastBridge (metric | sendto_redirect) ──▶ all peers
                   └─ unicast 10.66.x.y ──▶ MSS clamp (SYN) ──▶ chunk ≤1170B ──▶ AES-256-GCM ──▶ public IPv6 UDP
```

| Package | Role |
|---|---|
| `cmd/v6lan` | Entry point, subcommands, default state path |
| `internal/core` | Interfaces, room state machine, game switching, mesh/VIP logic, MSS clamping |
| `internal/transport` | IPv6 UDP transport, AEAD sessions, hole punching, relay fallback, PEX, matrix, fragmentation |
| `internal/vnic` | Virtual NIC interface, mock NIC, packet rewriting, broadcast bridges |
| `internal/probe` | Generic Go stdlib IPv6 & LAN IPv4 probe |
| `internal/signal` | `v6e://` join-code codec |
| `internal/games` | Embedded game profiles (`profiles.json`) |
| `internal/ui` | Local HTTP API + SSE + static web console |
| `internal/diagtest` | IPv6 TCP/UDP test server & client |
| `internal/obs` | slog hub, flight recorder, rotating JSONL, packet tap |
| `internal/icmpx` | ICMPv4 echo over the virtual network |
| `internal/firewall`, `internal/watcher`, `internal/relay` | Firewall stub, IPv6 polling watcher, placeholder user-space relay |

## Supported games

| Profile | Titles | Notes |
|---|---|---|
| `war3_124e` | Warcraft III 1.24e | UDP 6112 bidirectional broadcast |
| `cs16_p47` | Counter-Strike 1.6 (protocol 47) | UDP 27015–27020; everyone on `10.66.0.0/16` |
| `ron_tp` | Rise of Nations: Thrones & Patriots (DirectPlay 8) | UDP 34987, MTU 1500 — **start v6lan before the game** |
| `open_world` | Minecraft Java/Bedrock, Palworld, VC:MP, dedicated servers | MTU 1170, MC multicast discovery, direct `10.66.0.1:port` |
| `generic_lan` | Red Alert 2, AoE, StarCraft, L4D, … | All non-noise UDP broadcasts + multicast, custom ports |

## Development

```powershell
go test -count=1 -race ./...                                        # full suite
go test -run=^$ -bench=SendUnicast -benchtime=1s ./internal/transport
go vet ./...
```

Code on `main` uses pure Go standard library only (`CGO_ENABLED=0` ready). Everything is wired through `internal/core/interfaces.go` and `cmd/v6lan/platformHost`; OS-specific drivers and desktop shells (WinTun, WebView2, `utun`) live on their respective platform branches.



### Known limitations

- **`main` uses `MockNIC` & `GenericProbe`**: full L3 virtual adapter gameplay requires a platform branch (`windows-dev` WinTun, future `macos` `utun`).
- **IPv6 mandatory.** If your ISP is IPv4-only you need a different tool. `v6lan probe` tells you in one command.
- The firewall provider is a **stub** — it logs policy changes without modifying OS firewall rules.
- `StartCoordinator` (host-run HTTP signaling) is not implemented; rooms bootstrap via `v6e://` codes and PEX. `internal/relay` (user-space port-forward fallback without admin) is a placeholder.

## Security notes

- Every data frame is encrypted and authenticated per peer; the header carries no magic bytes and the sender tag/counter are XOR-masked with a per-packet salt. Replay is rejected via a 64-packet window.
- Join codes reveal your public IPv6 address and UDP port to whoever you share them with — treat them like an address, share them over a private channel, and **reset keys** if you leak one.
- The web UI binds to `127.0.0.1` only and has no authentication; do not expose it with `-addr 0.0.0.0`.

## License

MIT © 2026 Idealist-7 — see [LICENSE](LICENSE).

---

<sub>Not affiliated with any game publisher. Game titles are trademarks of their respective owners and are used for identification only.</sub>
