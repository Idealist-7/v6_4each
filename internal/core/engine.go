package core

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"time"

	"v6_4each/internal/icmpx"
	"v6_4each/internal/obs"
)

const pathTestTTL = 10 * time.Minute

// EngineDeps groups all pluggable dependencies wired into Engine.
type EngineDeps struct {
	Obs        *obs.Hub
	Bus        *EventBus
	Probe      AddressProbe
	Firewall   FirewallProvider
	Signaler   Signaler
	Transport  PeerTransport
	VNIC       VirtualNIC
	DryRunVNIC VirtualNIC
	Bridges    map[string]BroadcastBridge // keyed by mode: "metric", "sendto_redirect", etc.
	Watcher    NetWatcher
	Games      GameRepo
	StatePath  string // Optional path for persistent identity/port/peer cache (e.g. v6lan_state.json)
}

// Engine orchestrates probing, firewall lockdown, pure-IPv6 transport, WinTun packet forwarding,
// and game-specific broadcast bridging.
type Engine struct {
	deps EngineDeps
	log  *slog.Logger

	mu            sync.RWMutex
	running       bool
	cancel        context.CancelFunc
	cfg           RoomConfig
	privKey       [32]byte
	pubKey        [32]byte
	savedLastPort uint16
	localDesc     PeerDescriptor
	joinCode      string
	selfProbe     SelfProbeReport
	activeGame    GameProfile
	activeBridge  BroadcastBridge
	activeVNIC    VirtualNIC
	startedAt     time.Time

	echoMu      sync.Mutex
	pendingEcho map[uint32]chan time.Time

	pathTestMu sync.Mutex
	pathTests  map[string]PathTestResult

	persistMu sync.Mutex
}

// NewEngine constructs an Engine with its injected plugins and restores persistent state if configured.
func NewEngine(deps EngineDeps) (*Engine, error) {
	if deps.Obs == nil {
		return nil, errors.New("obs.Hub is required")
	}
	if deps.Bus == nil {
		deps.Bus = NewEventBus()
	}
	e := &Engine{
		deps:        deps,
		log:         deps.Obs.Component("engine"),
		pendingEcho: make(map[uint32]chan time.Time),
		pathTests:   make(map[string]PathTestResult),
	}
	if err := e.loadOrInitState(); err != nil {
		return nil, err
	}
	if deps.Transport != nil {
		deps.Transport.UpdateRoutingConfig(ResolveRoutingConfig(e.cfg))
		deps.Transport.OnPeersChanged(func() {
			e.syncFirewall(context.Background())
			e.persistState()
			e.deps.Bus.Publish(Event{Topic: TopicPeersUpdated, Payload: deps.Transport.Peers()})
		})
	}
	return e, nil
}

// Transport returns the underlying PeerTransport so decoupled Track-B services (e.g. filedrop)
// can type-assert narrow carrier interfaces without coupling core to Track-B packages.
func (e *Engine) Transport() PeerTransport {
	return e.deps.Transport
}

func (e *Engine) generateKeys() error {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("generate x25519 key: %w", err)
	}
	copy(e.privKey[:], k.Bytes())
	copy(e.pubKey[:], k.PublicKey().Bytes())
	e.localDesc.PeerID = base64.RawURLEncoding.EncodeToString(e.pubKey[:8])
	e.localDesc.PubKeyB64 = base64.StdEncoding.EncodeToString(e.pubKey[:])
	return nil
}

func (e *Engine) loadOrInitState() error {
	if ps, ok := loadPersistedState(e.deps.StatePath); ok {
		rawPriv, err := base64.StdEncoding.DecodeString(ps.PrivKeyB64)
		if err == nil && len(rawPriv) == 32 {
			if k, err2 := ecdh.X25519().NewPrivateKey(rawPriv); err2 == nil {
				copy(e.privKey[:], k.Bytes())
				copy(e.pubKey[:], k.PublicKey().Bytes())
				e.localDesc.PeerID = base64.RawURLEncoding.EncodeToString(e.pubKey[:8])
				e.localDesc.PubKeyB64 = base64.StdEncoding.EncodeToString(e.pubKey[:])
				e.savedLastPort = ps.LastPort
				if ps.Room.LocalVIP.IsValid() || ps.Room.LocalName != "" {
					e.cfg = ps.Room
				}
				restored := 0
				if e.deps.Transport != nil {
					for _, p := range ps.SavedPeers {
						if p.PeerID == "" || p.PeerID == e.localDesc.PeerID {
							continue
						}
						if e.deps.Transport.UpsertPeer(p) == nil {
							restored++
						}
					}
				}
				e.log.Info("restored persistent node identity",
					"peer_id", e.localDesc.PeerID,
					"last_port", e.savedLastPort,
					"cached_peers", restored,
				)
				return nil
			}
		}
	}
	if err := e.generateKeys(); err != nil {
		return err
	}
	e.persistState()
	return nil
}

func (e *Engine) persistState() {
	if e.deps.StatePath == "" {
		return
	}
	e.persistMu.Lock()
	defer e.persistMu.Unlock()

	e.mu.RLock()
	st := PersistedState{
		PrivKeyB64: base64.StdEncoding.EncodeToString(e.privKey[:]),
		PubKeyB64:  base64.StdEncoding.EncodeToString(e.pubKey[:]),
		LastPort:   e.savedLastPort,
		Room:       e.cfg,
	}
	e.mu.RUnlock()

	if e.deps.Transport != nil {
		peers := e.deps.Transport.Peers()
		st.SavedPeers = make([]PeerDescriptor, 0, len(peers))
		for _, p := range peers {
			if p.Telemetry.VIPConflict {
				continue
			}
			d := p.PeerDescriptor
			if ep, err := netip.ParseAddrPort(p.Telemetry.Endpoint); err == nil && ep.IsValid() {
				if ep.Addr().Is6() {
					d.StableV6 = ep.Addr()
					d.Port = ep.Port()
				}
			}
			st.SavedPeers = append(st.SavedPeers, d)
		}
	}
	if err := savePersistedState(e.deps.StatePath, st); err != nil {
		e.log.Warn("persist engine state failed", "path", e.deps.StatePath, "err", err)
	}
}

// RunProbe runs local IPv6 + STUN port-preservation + FlClash conflict inspection without starting the tunnel.
func (e *Engine) RunProbe(ctx context.Context, port uint16) (SelfProbeReport, error) {
	if e.deps.Probe == nil {
		return SelfProbeReport{}, errors.New("AddressProbe plugin not configured")
	}
	e.log.Info("running local ipv6 and conflict probe", "bind_port", port)
	rep, err := e.deps.Probe.InspectLocal(ctx, port)
	e.mu.Lock()
	e.selfProbe = rep
	e.mu.Unlock()
	if err != nil {
		e.log.Warn("probe finished with warnings", "err", err)
	} else {
		e.log.Info("probe completed",
			"stable_v6", rep.StableV6,
			"outbound_ok", rep.OutboundOK,
			"port_preserved", rep.PortPreserved,
			"tun_conflict", rep.Conflicts.HasTunConflict,
			"strips_aaaa", rep.Conflicts.StripsAAAA,
		)
	}
	e.deps.Bus.Publish(Event{Topic: TopicProbeCompleted, Payload: rep})
	if rep.Conflicts.HasTunConflict || rep.Conflicts.StripsAAAA {
		e.deps.Bus.Publish(Event{Topic: TopicConflictFound, Payload: rep.Conflicts})
	}
	return rep, err
}

func (e *Engine) selectVNIC(dryRun bool) VirtualNIC {
	if dryRun && e.deps.DryRunVNIC != nil {
		return e.deps.DryRunVNIC
	}
	if e.deps.VNIC != nil {
		return e.deps.VNIC
	}
	return e.deps.DryRunVNIC
}

// Start brings up firewall lockdown, WinTun (/16, MTU 1500), pure-IPv6 transport, and broadcast bridge.
func (e *Engine) Start(ctx context.Context, cfg RoomConfig) error {
	e.mu.Lock()
	if e.running {
		e.mu.Unlock()
		return errors.New("engine already running")
	}
	if !cfg.Subnet.IsValid() {
		cfg.Subnet = netip.MustParsePrefix("10.66.0.0/16")
	}
	if !cfg.LocalVIP.IsValid() {
		if cfg.Role == "peer" {
			cfg.LocalVIP = DefaultPeerVIP(e.localDesc.PeerID)
		} else {
			cfg.LocalVIP = netip.MustParseAddr("10.66.0.1")
		}
	}
	if cfg.RoomID == "" {
		cfg.RoomID = "room-v6"
	}
	if cfg.BridgeMode == "" {
		cfg.BridgeMode = "auto"
	}
	if cfg.MTUMode == "" {
		cfg.MTUMode = "auto"
	}
	game, ok := e.deps.Games.Get(cfg.ActiveGameID)
	if !ok {
		list := e.deps.Games.List()
		if len(list) == 0 {
			e.mu.Unlock()
			return errors.New("no game profiles registered")
		}
		game = list[0]
		cfg.ActiveGameID = game.ID
	}
	if e.deps.Transport != nil && cfg.LocalVIP.IsValid() {
		if owner, conflict := e.deps.Transport.LocalVIPConflict(cfg.LocalVIP); conflict {
			ownerName := owner
			for _, p := range e.deps.Transport.Peers() {
				if p.PeerID == owner && p.Name != "" {
					ownerName = p.Name
					break
				}
			}
			e.mu.Unlock()
			return fmt.Errorf("本机虚拟 IP %s 与已缓存的队友「%s」冲突，请修改本机虚拟 IP 或先移除该队友", cfg.LocalVIP.String(), ownerName)
		}
	}
	e.cfg = cfg
	e.activeGame = game
	e.mu.Unlock()

	rep, probeErr := e.RunProbe(ctx, cfg.ListenPort)
	if probeErr != nil && !cfg.DryRun {
		e.log.Warn("continuing startup despite probe warning", "err", probeErr)
	}
	stableV6, err := netip.ParseAddr(rep.StableV6)
	if err != nil || !stableV6.IsValid() {
		if cfg.DryRun {
			stableV6 = netip.IPv6Loopback()
		} else if len(rep.LANAddrs) > 0 {
			stableV6 = netip.Addr{}
			e.log.Warn("no global IPv6 address found; starting in LAN-only single-egress client mode",
				"lan_addrs", rep.LANAddrs)
		} else {
			return fmt.Errorf("未检测到可用公网 IPv6 且未发现本地局域网 IPv4 地址: %w", err)
		}
	}

	nic := e.selectVNIC(cfg.DryRun)
	runCtx, cancel := context.WithCancel(ctx)
	cleanupOnErr := func() {
		cancel()
		e.mu.Lock()
		e.activeVNIC = nil
		e.mu.Unlock()
		if e.deps.Firewall != nil {
			_ = e.deps.Firewall.Cleanup(context.Background())
		}
		if nic != nil {
			_ = nic.Close()
		}
		if e.deps.Transport != nil {
			_ = e.deps.Transport.Close()
		}
	}

	if e.deps.Firewall != nil {
		if err := e.deps.Firewall.EnsureProtected(runCtx); err != nil {
			e.log.Warn("firewall protection check reported warning", "err", err)
		}
	}

	// Open virtual NIC (/16 subnet; configurable MTU with 1500 universal default).
	localPrefix := netip.PrefixFrom(cfg.LocalVIP, cfg.Subnet.Bits())
	mtu := ResolveVirtualMTU(game, cfg)
	metric := 1
	if rep.Conflicts.HasTunConflict {
		// Keep deterministic metric; BroadcastBridge handles coexistence.
		metric = 2
	}
	if nic != nil {
		if err := nic.Open(runCtx, "v6lan", localPrefix, mtu, metric); err != nil {
			cleanupOnErr()
			return fmt.Errorf("open virtual nic: %w", err)
		}
		e.log.Info("virtual nic ready", "alias", nic.Info().Alias, "prefix", localPrefix.String(), "mtu", mtu, "mocked", nic.Info().Mocked)
	}

	if e.deps.Firewall != nil {
		nicAlias := "v6lan"
		if nic != nil && nic.Info().Alias != "" {
			nicAlias = nic.Info().Alias
		}
		ports := collectDiscoveryPorts(game)
		if err := e.deps.Firewall.ConfigureVirtualNIC(runCtx, nicAlias, ports); err != nil {
			e.log.Warn("configure virtual nic firewall warning", "err", err)
		}
	}

	bridge := e.selectBridge(cfg.BridgeMode, rep.Conflicts)
	if bridge != nil && nic != nil {
		if err := bridge.Prepare(runCtx, nic, game, rep.Conflicts); err != nil {
			e.log.Warn("broadcast bridge prepare warning", "bridge", bridge.Name(), "err", err)
		}
	}

	desc := PeerDescriptor{
		PeerID:      base64.RawURLEncoding.EncodeToString(e.pubKey[:8]),
		Name:        cfg.LocalName,
		PubKeyB64:   base64.StdEncoding.EncodeToString(e.pubKey[:]),
		StableV6:    stableV6,
		Port:        cfg.ListenPort,
		VirtualIP:      cfg.LocalVIP,
		InboundOpen:    rep.InboundUDP,
		TransportProto: NormalizeTransportProto(cfg.TransportProto),
		RoomID:         cfg.RoomID,
		Role:        cfg.Role,
		GameID:      cfg.ActiveGameID,
	}

	e.mu.Lock()
	e.activeVNIC = nic
	e.mu.Unlock()

	if e.deps.Transport != nil {
		e.deps.Transport.UpdateRoutingConfig(ResolveRoutingConfig(cfg))
		bindPort := cfg.ListenPort
		if bindPort == 0 && e.savedLastPort >= 32768 && e.savedLastPort <= 59999 {
			bindPort = e.savedLastPort
		}
		err := e.deps.Transport.Start(runCtx, stableV6, bindPort, e.privKey, desc)
		if err != nil && cfg.ListenPort == 0 && bindPort != 0 {
			timer := time.NewTimer(50 * time.Millisecond)
			select {
			case <-runCtx.Done():
				timer.Stop()
			case <-timer.C:
				err = e.deps.Transport.Start(runCtx, stableV6, bindPort, e.privKey, desc)
			}
		}
		if err != nil && cfg.ListenPort == 0 && bindPort != 0 {
			e.log.Warn("saved port unavailable; picking new random high port", "old_port", bindPort, "err", err)
			err = e.deps.Transport.Start(runCtx, stableV6, 0, e.privKey, desc)
		}
		if err != nil {
			cleanupOnErr()
			return fmt.Errorf("start ipv6 transport: %w", err)
		}
		if bp := e.deps.Transport.BoundPort(); bp != 0 {
			cfg.ListenPort = bp
			desc.Port = bp
		}
		type lanAddrProvider interface {
			LocalLANAddrs() []string
		}
		if lp, ok := e.deps.Transport.(lanAddrProvider); ok {
			desc.LANAddrs = lp.LocalLANAddrs()
		}
		e.deps.Transport.OnInboundPacket(func(srcPeerID string, srcVIP netip.Addr, pkt []byte) {
			e.handleInboundTunnelPacket(srcPeerID, srcVIP, pkt)
		})
	}

	joinCode := ""
	if e.deps.Signaler != nil {
		joinCode, _ = e.deps.Signaler.EncodeJoinCode(desc)
	}

	e.mu.Lock()
	e.running = true
	e.cancel = cancel
	e.cfg = cfg
	e.savedLastPort = cfg.ListenPort
	e.localDesc = desc
	e.joinCode = joinCode
	e.activeBridge = bridge
	e.activeVNIC = nic
	e.startedAt = time.Now()
	e.mu.Unlock()

	e.syncFirewall(runCtx)
	e.persistState()

	if nic != nil && e.deps.Transport != nil {
		go e.vnicReadLoop(runCtx, nic)
	}
	if e.deps.Watcher != nil {
		go func() {
			_ = e.deps.Watcher.Watch(runCtx, stableV6, func(oldV6, newV6 netip.Addr) {
				e.handlePrefixChanged(runCtx, oldV6, newV6)
			})
		}()
	}

	e.deps.Bus.Publish(Event{Topic: TopicStatusChanged, Payload: e.Status()})
	e.log.Info("v6_4each engine started", "room", cfg.RoomID, "vip", cfg.LocalVIP.String(), "bridge", func() string {
		if bridge != nil {
			return bridge.Name()
		}
		return "none"
	}())
	return nil
}

func (e *Engine) selectBridge(mode string, conflicts ConflictReport) BroadcastBridge {
	if len(e.deps.Bridges) == 0 {
		return nil
	}
	if mode != "auto" {
		if b, ok := e.deps.Bridges[mode]; ok {
			return b
		}
	}
	if conflicts.HasTunConflict {
		if b, ok := e.deps.Bridges["sendto_redirect"]; ok {
			return b
		}
	}
	if b, ok := e.deps.Bridges["metric"]; ok {
		return b
	}
	for _, b := range e.deps.Bridges {
		return b
	}
	return nil
}

func (e *Engine) vnicReadLoop(ctx context.Context, nic VirtualNIC) {
	buf := make([]byte, 4096)
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		n, err := nic.ReadPacket(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			time.Sleep(5 * time.Millisecond)
			continue
		}
		if n < 20 {
			continue
		}
		e.processOutboundNICPacket(buf[:n])
	}
}

func isDirectedBroadcast(dst4 [4]byte, subnet netip.Prefix) bool {
	if !subnet.IsValid() || !subnet.Addr().Is4() {
		return false
	}
	bits := subnet.Bits()
	if bits < 0 || bits >= 32 {
		return false
	}
	base := subnet.Masked().Addr().As4()
	hostMask := ^uint32(0) >> bits
	bcast := binary.BigEndian.Uint32(base[:]) | hostMask
	return binary.BigEndian.Uint32(dst4[:]) == bcast
}

func needsBroadcastBridge(dst4 [4]byte, dst netip.Addr, subnet netip.Prefix) bool {
	return dst4 == [4]byte{255, 255, 255, 255} || dst.IsMulticast() || isDirectedBroadcast(dst4, subnet)
}

func (e *Engine) processOutboundNICPacket(pkt []byte) {
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return
	}
	e.mu.RLock()
	game := e.activeGame
	bridge := e.activeBridge
	vip := e.cfg.LocalVIP
	subnet := e.cfg.Subnet
	e.mu.RUnlock()

	dst4 := [4]byte{pkt[16], pkt[17], pkt[18], pkt[19]}
	dst := netip.AddrFrom4(dst4)

	if bridge != nil && needsBroadcastBridge(dst4, dst, subnet) {
		isBcast, fanout, drop := bridge.ProcessOutbound(pkt, game, vip)
		if drop {
			return
		}
		if isBcast {
			peers := e.deps.Transport.Peers()
			e.deps.Obs.Tap.RecordDiscovery("TAP-OUT", game.ID, vip.String(), dst.String(), "fanned_out", "", fanout, len(peers))
			_ = e.deps.Transport.SendBroadcast(fanout)
			return
		}
	}

	// Unicast IPv4 fast path: clamp TCP SYN MSS <= 1068 on UDP/relay to prevent double fragmentation,
	// or allow full 1440B MSS when traversing outer IPv6 TCP overlay.
	ClampIPv4TCPMSS(pkt, e.tcpMSSLimitForPeer(dst))
	e.deps.Obs.Tap.AddUnicastTx(uint64(len(pkt)))
	_ = e.deps.Transport.SendUnicast(dst, pkt)
}

func (e *Engine) tcpMSSLimitForPeer(peerVIP netip.Addr) uint16 {
	e.mu.RLock()
	forcedTCP := NormalizeTransportProto(e.cfg.TransportProto) == "tcp"
	e.mu.RUnlock()
	if forcedTCP {
		return TCPOverlayMaxTCPMSS
	}
	type tcpPeerChecker interface {
		PeerUsesTCP(vip netip.Addr) bool
	}
	if e.deps.Transport != nil && peerVIP.IsValid() {
		if tc, ok := e.deps.Transport.(tcpPeerChecker); ok && tc.PeerUsesTCP(peerVIP) {
			return TCPOverlayMaxTCPMSS
		}
	}
	return DefaultMaxTCPMSS
}

func (e *Engine) handleInboundTunnelPacket(srcPeerID string, srcVIP netip.Addr, pkt []byte) {
	e.mu.RLock()
	game := e.activeGame
	bridge := e.activeBridge
	nic := e.activeVNIC
	localVIP := e.cfg.LocalVIP
	e.mu.RUnlock()

	if len(pkt) < 20 || pkt[0]>>4 != 4 || nic == nil {
		return
	}
	if icmpx.IsEchoRequest(pkt) {
		if _, _, isReply, err := icmpx.Parse(pkt); err == nil && !isReply && srcVIP.IsValid() {
			if reply := icmpx.BuildEchoReply(pkt); reply != nil {
				e.deps.Obs.Tap.AddUnicastRx(uint64(len(pkt)))
				_ = e.deps.Transport.SendUnicast(srcVIP, reply)
			}
		}
		return
	}
	if probe, _, isReply, err := icmpx.Parse(pkt); err == nil && isReply {
		e.resolveEcho(probe)
		return
	}
	if bridge != nil {
		if rewritten, isBcast := bridge.PrepareInbound(pkt, srcVIP, localVIP, game); isBcast {
			if err := nic.WritePacket(rewritten); err == nil {
				e.deps.Obs.Tap.RecordDiscovery("TAP-IN", game.ID, srcVIP.String(), "local_vnic", "injected_wintun", "", rewritten, 0)
			}
			return
		}
	}
	ClampIPv4TCPMSS(pkt, e.tcpMSSLimitForPeer(srcVIP))
	e.deps.Obs.Tap.AddUnicastRx(uint64(len(pkt)))
	_ = nic.WritePacket(pkt)
}

// AddJoinCode decodes a peer's v6e:// code, registers it with transport, and updates firewall whitelist.
func (e *Engine) AddJoinCode(ctx context.Context, code string) (PeerDescriptor, error) {
	if e.deps.Signaler == nil {
		return PeerDescriptor{}, errors.New("signaler plugin missing")
	}
	desc, err := e.deps.Signaler.DecodeJoinCode(code)
	if err != nil {
		return PeerDescriptor{}, err
	}
	if err := e.AddPeer(ctx, desc); err != nil {
		return PeerDescriptor{}, err
	}
	return desc, nil
}

// AddPeer adds or updates a remote peer in transport and syncs firewall whitelist.
// When the local node is the room host and the newcomer's virtual IP collides with an existing
// member, the host admits the newcomer in conflict-quarantine (not routed/PEXed yet) and assigns
// a conflict-free suggested VIP so it can auto-resolve over the encrypted tunnel without re-pasting.
func (e *Engine) AddPeer(ctx context.Context, desc PeerDescriptor) error {
	if e.deps.Transport == nil {
		return errors.New("transport plugin missing")
	}
	e.mu.RLock()
	selfDesc := e.localDesc
	selfV6Str := e.selfProbe.StableV6
	role := e.cfg.Role
	selfVIP := selfDesc.VirtualIP
	if !selfVIP.IsValid() {
		selfVIP = e.cfg.LocalVIP
	}
	e.mu.RUnlock()
	if (selfDesc.PeerID != "" && desc.PeerID == selfDesc.PeerID) ||
		(selfDesc.PubKeyB64 != "" && desc.PubKeyB64 == selfDesc.PubKeyB64) {
		localV6 := selfDesc.StableV6
		if !localV6.IsValid() && selfV6Str != "" {
			if parsed, pErr := netip.ParseAddr(selfV6Str); pErr == nil {
				localV6 = parsed
			}
		}
		if desc.StableV6.IsValid() && localV6.IsValid() && desc.StableV6 != localV6 {
			return fmt.Errorf("节点身份冲突：对方与本机使用了相同的密钥/PeerID (%s)，但公网 IPv6 不同（本机 %s，对方 %s）。常见原因是打包/复制程序时把同一份 v6lan_state.json 发给了对方；请任一方在右上角设置中点击「重置密钥/清空缓存」生成新身份后再重新交换加入码",
				selfDesc.PeerID, localV6.String(), desc.StableV6.String())
		}
		return errors.New("这是本机自己的加入码，请粘贴好友发来的 v6e:// 加入码")
	}
	if role == "host" && desc.Role == "host" && desc.VirtualIP.IsValid() && selfVIP.IsValid() && desc.VirtualIP == selfVIP {
		return fmt.Errorf("双方当前角色均为「房主 (Host)」且虚拟 IP 同为 %s；同一房间只能有一位房主，请其中一方切换为「加入房间 · 队友」并重启后再互加", desc.VirtualIP.String())
	}
	err := e.deps.Transport.UpsertPeer(desc)
	if err != nil {
		if role == "host" && desc.Role == "host" && strings.Contains(err.Error(), "冲突") {
			return fmt.Errorf("双方当前角色均为「房主 (Host)」且虚拟 IP 同为 %s；同一房间只能有一位房主，请其中一方切换为「加入房间 · 队友」并重启后再互加", desc.VirtualIP.String())
		}
		if role == "host" && strings.Contains(err.Error(), "冲突") {
			if nextVIP, _, sugErr := e.SuggestVIP(); sugErr == nil && nextVIP.IsValid() {
				reason := fmt.Sprintf("原虚拟 IP %s 与房内已有成员冲突，房主已建议改用 %s", desc.VirtualIP.String(), nextVIP.String())
				if qErr := e.deps.Transport.UpsertPeerPendingVIP(desc, nextVIP.String(), reason); qErr == nil {
					e.syncFirewall(ctx)
					e.persistState()
					e.deps.Bus.Publish(Event{Topic: TopicPeersUpdated, Payload: e.deps.Transport.Peers()})
					e.log.Warn("peer admitted in VIP conflict quarantine; auto-suggest prepared",
						"peer_id", desc.PeerID, "name", desc.Name, "requested_vip", desc.VirtualIP.String(), "suggested_vip", nextVIP.String())
					return nil
				}
			}
		}
		return err
	}
	e.syncFirewall(ctx)
	e.persistState()
	e.deps.Bus.Publish(Event{Topic: TopicPeersUpdated, Payload: e.deps.Transport.Peers()})
	e.log.Info("peer added", "peer_id", desc.PeerID, "name", desc.Name, "vip", desc.VirtualIP.String(), "v6", desc.StableV6.String(), "port", desc.Port)
	return nil
}

// RemovePeer removes a peer and tightens the firewall whitelist.
func (e *Engine) RemovePeer(ctx context.Context, peerID string) error {
	if e.deps.Transport == nil {
		return nil
	}
	err := e.deps.Transport.RemovePeer(peerID)
	e.syncFirewall(ctx)
	e.persistState()
	e.deps.Bus.Publish(Event{Topic: TopicPeersUpdated, Payload: e.deps.Transport.Peers()})
	return err
}

func (e *Engine) handlePrefixChanged(ctx context.Context, oldV6, newV6 netip.Addr) {
	e.mu.RLock()
	running := e.running
	desc := e.localDesc
	port := e.cfg.ListenPort
	e.mu.RUnlock()
	if !running || !newV6.IsValid() {
		return
	}

	e.log.Warn("stable IPv6 prefix changed; rebinding transport", "old", oldV6.String(), "new", newV6.String())
	if e.deps.Transport != nil {
		newPort, err := e.deps.Transport.Rebind(ctx, newV6, port)
		if err != nil {
			e.log.Error("rebind IPv6 transport failed", "err", err)
			return
		}
		port = newPort
	}

	desc.StableV6 = newV6
	desc.Port = port
	type lanAddrProvider interface {
		LocalLANAddrs() []string
	}
	if lp, ok := e.deps.Transport.(lanAddrProvider); ok {
		desc.LANAddrs = lp.LocalLANAddrs()
	}
	newJoin := ""
	if e.deps.Signaler != nil {
		newJoin, _ = e.deps.Signaler.EncodeJoinCode(desc)
	}
	poolInfo := ClassifyCarrierV6(newV6)

	e.mu.Lock()
	e.localDesc = desc
	e.cfg.ListenPort = port
	e.savedLastPort = port
	e.selfProbe.HasGlobalV6 = true
	e.selfProbe.StableV6 = newV6.String()
	e.selfProbe.CarrierHint = poolInfo.Carrier
	e.selfProbe.CarrierPool = FormatCarrierPoolSummary(poolInfo)
	e.selfProbe.IsCellularV6 = poolInfo.Cellular
	e.joinCode = newJoin
	e.mu.Unlock()

	e.syncFirewall(ctx)
	e.persistState()
	e.deps.Bus.Publish(Event{Topic: TopicV6PrefixChanged, Payload: map[string]string{
		"old": oldV6.String(),
		"new": newV6.String(),
	}})
	e.deps.Bus.Publish(Event{Topic: TopicStatusChanged, Payload: e.Status()})
}

// TriggerPunch sends an immediate SPI hole-punch probe to the given peer.
func (e *Engine) TriggerPunch(peerID string) error {
	if e.deps.Transport == nil {
		return errors.New("transport plugin missing")
	}
	e.log.Info("manual SPI hole-punch requested", "peer_id", peerID)
	return e.deps.Transport.TriggerPunch(peerID)
}

// PingPeer sends a multi-packet encrypted probe burst to measure RTT, jitter, and loss.
func (e *Engine) PingPeer(ctx context.Context, peerID string, count int) (PeerPingReport, error) {
	if e.deps.Transport == nil {
		return PeerPingReport{}, errors.New("transport plugin missing")
	}
	return e.deps.Transport.PingPeer(ctx, peerID, count)
}

// PingAllPeers measures active RTT/jitter/loss concurrently across all added peers.
func (e *Engine) PingAllPeers(ctx context.Context, count int) ([]PeerPingReport, error) {
	if e.deps.Transport == nil {
		return nil, errors.New("transport plugin missing")
	}
	peers := e.deps.Transport.Peers()
	results := make([]PeerPingReport, len(peers))
	var wg sync.WaitGroup
	for i, p := range peers {
		wg.Add(1)
		go func(idx int, id string) {
			defer wg.Done()
			rep, err := e.deps.Transport.PingPeer(ctx, id, count)
			if err != nil {
				rep = PeerPingReport{PeerID: id, Verdict: err.Error()}
			}
			results[idx] = rep
		}(i, p.PeerID)
	}
	wg.Wait()
	return results, nil
}

// SwitchGame updates active game discovery rules at runtime.
func (e *Engine) SwitchGame(ctx context.Context, gameID string) error {
	game, ok := e.deps.Games.Get(gameID)
	if !ok {
		return fmt.Errorf("unknown game profile %q", gameID)
	}
	e.mu.Lock()
	e.activeGame = game
	e.cfg.ActiveGameID = gameID
	e.localDesc.GameID = gameID
	desc := e.localDesc
	running := e.running
	e.mu.Unlock()
	if e.deps.Transport != nil {
		e.deps.Transport.UpdateLocalGame(gameID)
	}
	if running {
		if e.deps.Signaler != nil && desc.PeerID != "" {
			if code, err := e.deps.Signaler.EncodeJoinCode(desc); err == nil && code != "" {
				e.mu.Lock()
				e.joinCode = code
				e.mu.Unlock()
			}
		}
		if e.deps.Transport != nil {
			_ = e.deps.Transport.AnnounceSelf()
		}
		if e.deps.Firewall != nil {
			_ = e.deps.Firewall.ConfigureVirtualNIC(ctx, e.currentNICAlias(), collectDiscoveryPorts(game))
		}
	}
	e.persistState()
	e.log.Info("switched active game profile", "game", game.ID, "name", game.Name)
	e.deps.Bus.Publish(Event{Topic: TopicStatusChanged, Payload: e.Status()})
	return nil
}

// ConfigureGenericGame updates the generic_lan profile's wildcard broadcast or custom port whitelist.
func (e *Engine) ConfigureGenericGame(ctx context.Context, broadcastAll bool, customPorts []PortRange) (GameProfile, error) {
	if e.deps.Games == nil {
		return GameProfile{}, errors.New("game repo missing")
	}
	game, ok := e.deps.Games.Get("generic_lan")
	if !ok {
		game = GameProfile{
			ID:                 "generic_lan",
			Name:               "通用局域网模式 (全部游戏 / 自定义)",
			VersionHint:        "红警2 / 帝国时代 / 星际 / 求生之路等通用 IPv4 局域网",
			AllowMulticast:     true,
			MulticastEndpoints: []string{"224.0.2.60:4445", "224.0.0.167:53317"},
			VirtualMTU:         DefaultVirtualMTU,
			BroadcastDirection: BcastBidirectional,
			MinSubnetPrefix:    16,
			BindMode:           "wildcard_0.0.0.0",
			ExecutableHint:     "*",
		}
	}
	game.BroadcastAllPorts = broadcastAll
	game.AllowMulticast = true
	if len(game.MulticastEndpoints) == 0 {
		game.MulticastEndpoints = []string{"224.0.2.60:4445", "224.0.0.167:53317"}
	}
	if game.VirtualMTU == 0 {
		game.VirtualMTU = DefaultVirtualMTU
	}
	game.DiscoveryPorts = customPorts
	if broadcastAll {
		game.PreLaunchHint = "默认 MTU 1500 全兼容模式并自动透传非噪声 UDP 广播；玩帝国时代决定版或现代游戏可在「参数与外观」切换 MTU 1170 降低分片卡顿。"
	} else {
		game.PreLaunchHint = fmt.Sprintf("当前仅透传指定自定义发现端口 (%d 组区间)，保持 /16 网段（可在「参数与外观」调整 MTU）。", len(customPorts))
	}
	if err := e.deps.Games.Upsert(game); err != nil {
		return GameProfile{}, err
	}
	e.mu.Lock()
	if e.activeGame.ID == "generic_lan" || e.cfg.ActiveGameID == "generic_lan" {
		e.activeGame = game
	}
	running := e.running
	active := e.activeGame.ID == "generic_lan"
	e.mu.Unlock()
	if running && active && e.deps.Firewall != nil {
		_ = e.deps.Firewall.ConfigureVirtualNIC(ctx, e.currentNICAlias(), collectDiscoveryPorts(game))
	}
	e.log.Info("updated generic_lan discovery rules", "broadcast_all", broadcastAll, "port_ranges", len(customPorts))
	e.deps.Bus.Publish(Event{Topic: TopicStatusChanged, Payload: e.Status()})
	return game, nil
}

func (e *Engine) currentNICAlias() string {
	e.mu.RLock()
	nic := e.activeVNIC
	e.mu.RUnlock()
	if nic == nil {
		nic = e.deps.VNIC
	}
	if nic != nil && nic.Info().Alias != "" {
		return nic.Info().Alias
	}
	return "v6lan"
}

func collectDiscoveryPorts(game GameProfile) []uint16 {
	if game.BroadcastAllPorts {
		return nil // Virtual NIC firewall helper handles wildcard when port slice is empty
	}
	var ports []uint16
	for _, pr := range game.DiscoveryPorts {
		start := uint32(pr.Start)
		end := uint32(pr.End)
		if end < start {
			continue
		}
		if end-start > 256 {
			// Guard against huge port range expansions into thousands of firewall rules.
			return nil
		}
		for p := start; p <= end; p++ {
			ports = append(ports, uint16(p))
		}
	}
	return ports
}

func (e *Engine) syncFirewall(ctx context.Context) {
	if e.deps.Firewall == nil || e.deps.Transport == nil {
		return
	}
	peers := e.deps.Transport.Peers()
	v6s := make([]netip.Addr, 0, len(peers))
	for _, p := range peers {
		if p.StableV6.IsValid() {
			v6s = append(v6s, p.StableV6)
		}
	}
	e.mu.RLock()
	port := e.cfg.ListenPort
	e.mu.RUnlock()
	if err := e.deps.Firewall.SyncPeerWhitelist(ctx, port, v6s); err != nil {
		e.log.Warn("sync firewall whitelist failed", "err", err)
	}
}

// SubscribeEvents subscribes to engine EventBus notifications.
func (e *Engine) SubscribeEvents(fn func(Event)) func() {
	if e.deps.Bus == nil {
		return func() {}
	}
	return e.deps.Bus.Subscribe(fn)
}

// Status returns a snapshot of the complete engine state for WebUI and diagnostics.
func (e *Engine) Status() EngineStatus {
	e.mu.RLock()
	running := e.running
	cfg := e.cfg
	joinCode := e.joinCode
	selfProbe := e.selfProbe
	activeGame := e.activeGame
	startedAt := e.startedAt
	bridge := e.activeBridge
	vnic := e.activeVNIC
	localDesc := e.localDesc
	localPeerID := localDesc.PeerID
	e.mu.RUnlock()

	if vnic == nil {
		vnic = e.deps.VNIC
	}

	var fw FirewallStatus
	if e.deps.Firewall != nil {
		fw, _ = e.deps.Firewall.Status(context.Background())
	}
	var nic NICInfo
	if vnic != nil {
		nic = vnic.Info()
	}
	var peers []PeerInfo
	var matrix []MatrixReport
	var suggest *VIPSuggestion
	var topo *TopologySnapshot
	if e.deps.Transport != nil {
		peers = e.deps.Transport.Peers()
		matrix = e.deps.Transport.MatrixSnapshot()
		suggest = e.deps.Transport.PendingVIPSuggestion()
		ts := e.deps.Transport.Topology()
		topo = &ts
	}
	bridgeName := ""
	if bridge != nil {
		bridgeName = bridge.Name()
	}
	hasLocalV6 := localDesc.StableV6.IsValid() && !localDesc.StableV6.IsUnspecified()
	lanOnlyMode := running && !hasLocalV6 && len(localDesc.LANAddrs) > 0
	lanAnchorActive := false
	if running && hasLocalV6 {
		for _, p := range peers {
			if p.Telemetry.TransportKind == "lan_v4" &&
				(p.Telemetry.RouteMode == RouteDirect || p.Telemetry.RouteMode == RoutePunched) {
				lanAnchorActive = true
				break
			}
		}
	}
	return EngineStatus{
		Running:         running,
		Room:            cfg,
		LocalJoinCode:   joinCode,
		SelfProbe:       selfProbe,
		Firewall:        fw,
		NIC:             nic,
		ActiveBridge:    bridgeName,
		ActiveGame:      activeGame,
		Peers:           peers,
		StartedAt:       startedAt,
		Matrix:          matrix,
		PathTests:       e.pathTestSnapshot(),
		VIPSuggest:      suggest,
		Topology:        topo,
		Routing:         ResolveRoutingConfig(cfg),
		DefaultPeerIP:   DefaultPeerVIP(localPeerID).String(),
		LANOnlyMode:     lanOnlyMode,
		LANAnchorActive: lanAnchorActive,
	}
}

// Stop gracefully tears down transport, virtual NIC, broadcast bridge, and firewall rules,
// while preserving cached peers and identity on disk for quick reconnect next launch.
func (e *Engine) Stop(ctx context.Context) error {
	e.mu.Lock()
	if !e.running {
		e.mu.Unlock()
		return nil
	}
	cancel := e.cancel
	bridge := e.activeBridge
	nic := e.activeVNIC
	e.running = false
	e.cancel = nil
	e.activeBridge = nil
	e.activeVNIC = nil
	e.joinCode = ""
	e.mu.Unlock()

	e.persistState()

	if cancel != nil {
		cancel()
	}
	if bridge != nil {
		_ = bridge.Teardown(ctx)
	}
	if e.deps.Transport != nil {
		_ = e.deps.Transport.Close()
	}
	if nic != nil {
		_ = nic.Close()
	}
	if e.deps.Firewall != nil {
		_ = e.deps.Firewall.Cleanup(ctx)
	}
	e.persistMu.Lock()
	e.persistMu.Unlock()
	e.deps.Bus.Publish(Event{Topic: TopicStatusChanged, Payload: e.Status()})
	e.log.Info("v6_4each engine stopped")
	return nil
}

// ResetIdentity regenerates a fresh X25519 keypair, clears cached peers/port, and persists clean state.
func (e *Engine) ResetIdentity(ctx context.Context) error {
	if err := e.Stop(ctx); err != nil {
		return err
	}
	if e.deps.Transport != nil {
		for _, p := range e.deps.Transport.Peers() {
			_ = e.deps.Transport.RemovePeer(p.PeerID)
		}
	}
	e.mu.Lock()
	err := e.generateKeys()
	e.savedLastPort = 0
	e.cfg.ListenPort = 0
	peerID := e.localDesc.PeerID
	e.mu.Unlock()
	if err != nil {
		return err
	}
	e.persistState()
	e.deps.Bus.Publish(Event{Topic: TopicStatusChanged, Payload: e.Status()})
	e.log.Info("regenerated node identity and cleared cached peers", "peer_id", peerID)
	return nil
}
