# v6_4Each

V6_4Each 是一个基于 Go 的纯 IPv6 异地局域网联机工具：无需服务器，加密 P2P 直连，并适配只支持 IPv4 的经典 PC 游戏。

**Serverless IPv6 virtual LAN for legacy PC games** — host a LAN game, share a `v6e://` join code, and play together over the public IPv6 internet. No VPN account, no relay server, no port forwarding.

> 没有公网 IPv4、没有服务器、不想开会员 —— 只要双方有 IPv6，就能让只会「局域网广播」的老游戏以为彼此坐在同一个机房里。

[![Go](https://img.shields.io/badge/Go-1.26+-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Platform](https://img.shields.io/badge/Windows-10%20%7C%2011%20x64-0078D6?logo=windows11&logoColor=white)](#platform-status)
[![macOS](https://img.shields.io/badge/macOS-utun%20on%20macos--dev-000000?logo=apple&logoColor=white)](#platform-status)
[![Linux](https://img.shields.io/badge/Linux-planned-lightgrey?logo=linux&logoColor=white)](#platform-status)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![WinTun](https://img.shields.io/badge/WinTun-0.14.1%20bundled-8B1A1A)](#license)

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

## Platform status

| Platform | Status | Artifact |
|---|---|---|
| **Windows 10/11 x64** | ✅ Working (WinTun adapter) | `v6lan-<ver>-win64.zip` — `v6lan.exe` + official `wintun.dll`（运行需管理员权限） |
| **macOS** | ✅ Working on this branch via **utun**（`255.255.255.255` 有限广播为尽力路由，不等价于 WinTun 接口 Metric） | 本地构建 |
| **Linux** | 🗓 Planned (TUN backend) | — |

The transport, crypto, signalling, mesh and UI packages are plain Go with no OS-specific imports. The virtual NIC is WinTun on Windows and **utun** on this `macos-dev` branch; interface enumeration uses the same `//go:build windows` / `//go:build darwin` split. Linux (TUN) is still planned — it would implement `core.VirtualNIC` and `core.AddressProbe` (see [`internal/core/interfaces.go`](internal/core/interfaces.go)); open an issue first if you want to take that on.

## Requirements

| | Windows | macOS（本分支 `macos-dev`） |
|---|---|---|
| OS | Windows 10 / 11 **x64** (WinTun driver) | macOS，虚拟网卡为 **utun** |
| 权限 | **管理员**才能创建虚拟网卡（`-dry-run` 不需要） | **root**（`sudo`）才能创建 utun（`-dry-run` 不需要） |
| Network | Global unicast IPv6 on **both** ends (check with `v6lan probe`) | 同左 |
| Runtime | `wintun.dll` — bundled at `drivers/wintun.dll`; the release zip puts it in `drivers\`, and `v6lan.exe` looks there (or next to itself) | **不需要** `wintun.dll` |
| Build | Go 1.26+, Git | Go 1.26+, Git |

## Quick start

### 1. Build

Windows（PowerShell）：

```powershell
git clone https://github.com/Idealist-7/v6_4each.git
cd v6_4Each
go build -o v6lan.exe ./cmd/v6lan          # drivers\wintun.dll is already in the repo
```

macOS（本分支 `macos-dev`，不需要 `wintun.dll`）：

```bash
go build -o v6lan ./cmd/v6lan
```

真实网卡模式需要 root：`sudo ./v6lan`（创建 utun）。Dry-run 不需要 root，也不创建 utun：`./v6lan ui -dry-run`。

Or grab `v6lan-<ver>-win64.zip` from **Releases** — prebuilt `v6lan.exe` + `wintun.dll`（仅 Windows；macOS 请本地构建，本分支没有 GitHub Release）。

### 2. Run it

Windows（需要管理员）：

> [!IMPORTANT]
> **必须以管理员身份运行**：右键 `v6lan.exe` → **以管理员身份运行**，或在管理员终端里执行下面的命令。创建 WinTun 虚拟网卡需要管理员权限，否则会报「创建 WinTun 虚拟网卡被拒绝」。

```powershell
.\v6lan.exe
```

启动后控制台地址：`http://127.0.0.1:17640`。

没有管理员权限，或只想先测连通性？运行 `.\v6lan.exe ui -dry-run`：界面、信令和连通性测试全部用内存虚拟网卡跑，不需要管理员，也不会创建真实网卡（**正式进游戏联机必须关闭此模式**）。

macOS（本分支）真实 utun：`sudo ./v6lan`。演练模式：`./v6lan ui -dry-run`（不需要 root，内存 MockNIC，不创建 utun）。控制台同样是 `http://127.0.0.1:17640`。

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
| `internal/vnic` | WinTun adapter, mock NIC, packet rewriting, broadcast bridges |
| `internal/probe` | IPv6 enumeration, STUN port-preservation, proxy/TUN conflict detection |
| `internal/signal` | `v6e://` join-code codec |
| `internal/games` | Embedded game profiles (`profiles.json`) |
| `internal/ui` | Local HTTP API + SSE + static web console |
| `internal/diagtest` | IPv6 TCP/UDP test server & client |
| `internal/obs` | slog hub, flight recorder, rotating JSONL, packet tap |
| `internal/icmpx` | ICMPv4 echo over the virtual network |
| `internal/firewall`, `internal/watcher`, `internal/relay` | Firewall stub, IPv6 change watcher, placeholder user-space relay |
| `hook/sendto_redirect` | Optional 32-bit IAT hook DLL source for games behind a proxy TUN |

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

Code is plain Go with no CGO for the main binary. Everything is wired through the interfaces in `internal/core/interfaces.go`; platform-specific code lives behind `//go:build windows` and `//go:build darwin` tags.



### Known limitations

- **macOS utun on this branch (`macos-dev`).** Real NIC mode uses utun and needs `sudo`; `-dry-run` does not. `255.255.255.255` limited broadcast is best-effort routing into utun and is not equivalent to the WinTun interface metric. This branch does not ship `sendto_redirect` or a Network Extension. Games that only discover rooms via limited broadcast may still miss the room on Mac. Linux TUN is still planned. The transport, signaling and mesh code stay portable.
- **IPv6 mandatory.** If your ISP is IPv4-only you need a different tool. `v6lan probe` tells you in one command.
- The firewall provider is a **stub** — it will not add Windows Firewall rules or set the adapter to *Private*. If inbound UDP is blocked, run as admin: `Set-NetConnectionProfile -InterfaceAlias "v6lan" -NetworkCategory Private`.
- `StartCoordinator` (host-run HTTP signaling) is not implemented; rooms bootstrap via `v6e://` codes and PEX. `internal/relay` (user-space port-forward fallback without admin) is a placeholder.
- The `sendto_redirect` hook DLL is source-only and patches only modules loaded at process start.

## Security notes

- Every data frame is encrypted and authenticated per peer; the header carries no magic bytes and the sender tag/counter are XOR-masked with a per-packet salt. Replay is rejected via a 64-packet window.
- Join codes reveal your public IPv6 address and UDP port to whoever you share them with — treat them like an address, share them over a private channel, and **reset keys** if you leak one.
- The web UI binds to `127.0.0.1` only and has no authentication; do not expose it with `-addr 0.0.0.0`.

## License

MIT © 2026 Idealist-7 — see [LICENSE](LICENSE).

Third-party components keep their own licences:

- **WinTun** — `drivers/wintun.dll` (0.14.1, x64) is the unmodified, WireGuard-signed binary from [wintun.net](https://wintun.net/), redistributed under its *Prebuilt Binaries License*: see [`drivers/wintun-LICENSE.txt`](drivers/wintun-LICENSE.txt). Do not modify or re-sign it.
- **Go modules** — `golang.org/x/*`, `golang.zx2c4.com/wintun`, `golang.zx2c4.com/wireguard/windows/tunnel/winipcfg` (Apache-2.0); see `go.sum`.

---

<sub>Not affiliated with any game publisher. Game titles are trademarks of their respective owners and are used for identification only.</sub>
