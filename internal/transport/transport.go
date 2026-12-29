package transport

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"v6_4each/internal/core"
	"v6_4each/internal/filedrop"
	"v6_4each/internal/obs"
)

const (
	// Anti-DPI / Anti-Scanner / Stepped Fast-Punch timing parameters
	punchTickInterval    = 180 * time.Millisecond
	punchFastDuration    = 2 * time.Second
	punchFastInterval    = 150 * time.Millisecond
	punchMedInterval     = 450 * time.Millisecond
	punchBurstDuration   = 15 * time.Second
	punchSlowInterval    = 5 * time.Second
	punchCircuitBreaker  = 120 * time.Second

	punchKeepalive        = 5 * time.Second  // Only emitted if no game packet sent for 5s
	steadyKeepalive       = 8 * time.Second  // Only emitted if idle for 8s
	peerProbeThresh       = 16 * time.Second // Active bidirectional liveness probe before timeout
	relayFallbackThresh   = 5 * time.Second
	relayReprobeInterval  = 15 * time.Second // Background synchronized hole-punch direct recovery
	peerLostThresh        = 30 * time.Second
	lsaInterval           = 10 * time.Second
	degradedProbeInterval = 10 * time.Second
	degradedSustainDur    = 10 * time.Second
	routeHoldDownDur      = 20 * time.Second
	pexFreshSeenWindow    = 60 * time.Second
	pexFreshAddedWindow   = 120 * time.Second

	// Anti-PCDN room guards
	maxPeersPerRoom = 12
	maxRelayTargets = 6
)

// txFramePool holds 8 KiB stack-sized byte arrays for zero-allocation in-place AEAD TX framing
// (large enough for multi-hop routed relay envelopes wrapping PEX/Matrix/LSA frames).
var txFramePool = sync.Pool{
	New: func() any {
		return new([8192]byte)
	},
}

type peerSession struct {
	desc                core.PeerDescriptor
	pubKey              [32]byte
	tag                 PeerTag
	crypto              *SessionCrypto
	reasm               *Reassembler
	endpoint            netip.AddrPort
	routeMode           core.PeerRouteMode
	relayViaID          string
	relayPath           []string
	relayHops           int
	bypassed            bool
	relaySwitchedAt     time.Time
	lastRouteSwitchAt   time.Time
	degradedSince       time.Time
	punchBurstUntil     time.Time
	lastPunchSyncSent   time.Time
	lastProbeSent       time.Time
	supportsRoutedRelay bool
	rttMs               float64
	rttVarMs            float64
	lossPct             float64
	txPkts              atomic.Uint64
	rxPkts              atomic.Uint64
	txBytes             atomic.Uint64
	rxBytes             atomic.Uint64
	lastSentNs          atomic.Int64 // UnixNano; 0 == never
	lastSeenNs          atomic.Int64 // UnixNano; 0 == never
	lastDirectSeenNs    atomic.Int64 // UnixNano; 0 == never (direct UDP or direct TCP, excludes relayed)
	lastDirectUDPSeenNs atomic.Int64 // UnixNano; 0 == never (direct UDP only, excludes TCP & relayed)
	lastTCPSeenNs       atomic.Int64 // UnixNano; 0 == never (direct IPv6 TCP overlay only)
	lastLANSeenNs       atomic.Int64 // UnixNano; 0 == never (direct LAN IPv4 UDP only)
	tcpConn             *peerTCPConn
	tcpDialing          bool
	lastTCPDialAt       time.Time
	addedAt             time.Time
	lastPEXSent         time.Time
	lastSuggestSent     time.Time
	lastPunchSent       time.Time
	lastReprobe         time.Time
	punchStartedAt      time.Time
	punchSent           uint64
	punchAcked          uint64
	directConfirmed     bool
	loggedOneWayWarn    bool
	vipConflict         bool
	suggestedVIP        string
	conflictReason      string
	pendingSelfPEX      bool
	initPingRunning     bool
	lanEndpoints        []netip.AddrPort
	sameLAN             bool
	sameCarrierPool     bool
	carrierPoolName     string
}

func (s *peerSession) recordTx(n int, now time.Time) {
	s.txPkts.Add(1)
	s.txBytes.Add(uint64(n))
	s.lastSentNs.Store(now.UnixNano())
}

func (s *peerSession) recordRx(n int, now time.Time) {
	s.rxPkts.Add(1)
	s.rxBytes.Add(uint64(n))
	s.lastSeenNs.Store(now.UnixNano())
}

func (s *peerSession) lastSentTime() time.Time {
	if ns := s.lastSentNs.Load(); ns > 0 {
		return time.Unix(0, ns)
	}
	return time.Time{}
}

func (s *peerSession) lastSeenTime() time.Time {
	if ns := s.lastSeenNs.Load(); ns > 0 {
		return time.Unix(0, ns)
	}
	return time.Time{}
}

func (s *peerSession) lastDirectSeenTime() time.Time {
	if ns := s.lastDirectSeenNs.Load(); ns > 0 {
		return time.Unix(0, ns)
	}
	return time.Time{}
}

func (s *peerSession) lastLANSeenTime() time.Time {
	if ns := s.lastLANSeenNs.Load(); ns > 0 {
		return time.Unix(0, ns)
	}
	return time.Time{}
}

// PureIPv6Transport implements explicit-bind IPv6 UDP transport with obfuscated headers,
// random high-port selection, AEAD encryption, PMTU-safe chunking, bounded SPI punching,
// business-traffic keepalive suppression, roaming, PEX discovery, mesh matrix, and bounded peer relay.
type PureIPv6Transport struct {
	hub *obs.Hub
	log *slog.Logger

	mu               sync.RWMutex
	conn             *net.UDPConn
	tcpListener      *net.TCPListener
	lanConn          *net.UDPConn
	lanPort          uint16
	localLANAddrs    []netip.Addr
	localLANPrefixes []netip.Prefix
	disableAutoLAN   bool
	bindLANLoopback  bool
	localPub         [32]byte
	localTag     PeerTag
	localDesc    core.PeerDescriptor
	privKey      [32]byte
	peersByID    map[string]*peerSession
	byTag        map[PeerTag]*peerSession
	byVIP        map[netip.Addr]*peerSession
	onInbound    func(srcPeerID string, srcVIP netip.Addr, ipv4Packet []byte)
	onPeersChg   func()
	onBulkCtrl   func(peerID string, body []byte)
	onBulkData   func(peerID string, body []byte)
	onBulkStream func(peerID, transferID string, streamIdx uint8, stream filedrop.BulkStream)
	lastGameTxNs atomic.Int64 // UnixNano of most recent Track-A virtual NIC packet sent
	runCtx       context.Context
	cancel       context.CancelFunc
	readCancel   context.CancelFunc
	wg           sync.WaitGroup
	pingMu       sync.Mutex
	pendingPings map[uint64]chan time.Time
	matrix       *matrixStore
	vipSuggestMu sync.Mutex
	vipSuggest   *core.VIPSuggestion
	router         *MeshRouter
	relayLimiter   *relayTokenBucket
	routingCfg     core.ResolvedRoutingConfig
	lsaSeq         uint64
	lastLSASent    time.Time
	testDropDirect map[PeerTag]bool // test-only simulated SPI/NAT direct UDP+TCP drop filter
	testDropUDP    map[PeerTag]bool // test-only simulated ISP IPv6 UDP drop filter (TCP allowed)
}

// NewPureIPv6Transport creates a pure-IPv6 peer transport instance.
func NewPureIPv6Transport(hub *obs.Hub) *PureIPv6Transport {
	defCfg := core.ResolveRoutingConfig(core.RoomConfig{})
	return &PureIPv6Transport{
		hub:          hub,
		log:          hub.Component("transport"),
		peersByID:    make(map[string]*peerSession),
		byTag:        make(map[PeerTag]*peerSession),
		byVIP:        make(map[netip.Addr]*peerSession),
		pendingPings: make(map[uint64]chan time.Time),
		matrix:       newMatrixStore(),
		router:       NewMeshRouter(),
		relayLimiter: newRelayTokenBucket(defCfg.RelayRateLimitKbps),
		routingCfg:   defCfg,
	}
}

// UpdateRoutingConfig updates decentralized relay and congestion-bypass settings at runtime.
func (t *PureIPv6Transport) UpdateRoutingConfig(cfg core.ResolvedRoutingConfig) {
	if cfg.MaxRelayHops < 1 {
		cfg.MaxRelayHops = 1
	}
	if cfg.MaxRelayHops > 3 {
		cfg.MaxRelayHops = 3
	}
	if cfg.RelayRateLimitKbps < 0 {
		cfg.RelayRateLimitKbps = 0
	}
	cfg.TransportProto = core.NormalizeTransportProto(cfg.TransportProto)
	var closeTCP []*peerTCPConn
	now := time.Now()
	t.mu.Lock()
	prevProto := core.NormalizeTransportProto(t.routingCfg.TransportProto)
	t.routingCfg = cfg
	if t.localDesc.PeerID != "" {
		t.localDesc.TransportProto = cfg.TransportProto
	}
	if t.relayLimiter != nil {
		t.relayLimiter.SetRateKbps(cfg.RelayRateLimitKbps)
	}
	if !cfg.AutoBypassDegraded {
		for _, s := range t.peersByID {
			s.degradedSince = time.Time{}
			if s.bypassed && s.routeMode == core.RouteRelayed {
				s.bypassed = false
				s.lastReprobe = time.Time{}
			}
		}
	}
	if cfg.TransportProto == "udp" {
		for _, s := range t.peersByID {
			if s.tcpConn != nil {
				closeTCP = append(closeTCP, s.tcpConn)
				s.tcpConn = nil
				if !s.vipConflict && s.lastDirectUDPSeenTime().IsZero() {
					s.directConfirmed = false
					s.punchStartedAt = now
					if s.routeMode == core.RouteDirect || s.routeMode == core.RoutePunched {
						s.routeMode = core.RouteUnknown
					}
					t.sendControlLocked(s, msgPunch, makePunchPayload(s))
				}
			}
		}
	} else if cfg.TransportProto == "tcp" || prevProto != cfg.TransportProto {
		for _, s := range t.peersByID {
			s.lastTCPDialAt = time.Time{}
			t.maybeDialPeerTCPLocked(s, now)
		}
	}
	t.mu.Unlock()
	for _, pc := range closeTCP {
		pc.close()
	}
}

// Topology returns a deterministic snapshot of the mesh nodes and link-state edges for SVG rendering.
func (t *PureIPv6Transport) Topology() core.TopologySnapshot {
	now := time.Now()
	t.mu.RLock()
	selfDesc := t.localDesc
	if t.conn != nil {
		if ua, ok := t.conn.LocalAddr().(*net.UDPAddr); ok {
			selfDesc.StableV6 = netip.AddrFrom16([16]byte(ua.IP.To16()))
			selfDesc.Port = uint16(ua.Port)
		}
	}
	selfID := selfDesc.PeerID
	nodes := make([]core.TopologyNode, 0, len(t.peersByID)+1)
	if selfID != "" {
		vip := ""
		if selfDesc.VirtualIP.IsValid() {
			vip = selfDesc.VirtualIP.String()
		}
		nodes = append(nodes, core.TopologyNode{
			PeerID:      selfID,
			Name:        selfDesc.Name,
			VIP:         vip,
			Role:        selfDesc.Role,
			IsSelf:      true,
			Online:      t.isStartedLocked(),
			RouteMode:   core.RouteDirect,
			InboundOpen: selfDesc.InboundOpen,
		})
	}
	peerIDs := make([]string, 0, len(t.peersByID))
	for id := range t.peersByID {
		peerIDs = append(peerIDs, id)
	}
	sort.Strings(peerIDs)

	activeEdges := make(map[string]bool)
	for _, id := range peerIDs {
		s := t.peersByID[id]
		vip := ""
		if s.desc.VirtualIP.IsValid() {
			vip = s.desc.VirtualIP.String()
		}
		var pathCopy []string
		if len(s.relayPath) > 0 {
			pathCopy = append([]string(nil), s.relayPath...)
		}
		online := s.routeMode == core.RouteDirect || s.routeMode == core.RoutePunched || s.routeMode == core.RouteRelayed
		nodes = append(nodes, core.TopologyNode{
			PeerID:      s.desc.PeerID,
			Name:        s.desc.Name,
			VIP:         vip,
			Role:        s.desc.Role,
			Online:      online,
			RouteMode:   s.routeMode,
			RelayVia:    s.relayViaID,
			RelayHops:   s.relayHops,
			RelayPath:   pathCopy,
			Bypassed:    s.bypassed,
			RTTMs:       s.rttMs,
			LossPct:     s.lossPct,
			InboundOpen: s.desc.InboundOpen,
		})
		if s.routeMode == core.RouteDirect || s.routeMode == core.RoutePunched {
			activeEdges[selfID+"\x00"+id] = true
		} else if s.routeMode == core.RouteRelayed {
			if len(s.relayPath) >= 2 {
				for i := 0; i+1 < len(s.relayPath); i++ {
					activeEdges[s.relayPath[i]+"\x00"+s.relayPath[i+1]] = true
				}
			} else if s.relayViaID != "" {
				activeEdges[selfID+"\x00"+s.relayViaID] = true
				activeEdges[s.relayViaID+"\x00"+id] = true
			}
		}
	}
	localDirect := t.collectLocalDirectLocked(now)
	t.mu.RUnlock()

	edges := t.router.SnapshotEdges(selfID, localDirect, activeEdges, now)
	return core.TopologySnapshot{
		SelfPeerID: selfID,
		Nodes:      nodes,
		Edges:      edges,
		At:         now,
	}
}

func (t *PureIPv6Transport) collectLocalDirectLocked(now time.Time) map[string]LinkMetric {
	out := make(map[string]LinkMetric, len(t.peersByID))
	for id, s := range t.peersByID {
		if s.vipConflict {
			continue
		}
		if s.routeMode != core.RouteDirect && s.routeMode != core.RoutePunched {
			continue
		}
		lastSeen := s.lastSeenTime()
		if lastSeen.IsZero() || now.Sub(lastSeen) >= peerLostThresh {
			continue
		}
		out[id] = LinkMetric{
			PeerID:  id,
			RTTMs:   s.rttMs,
			LossPct: s.lossPct,
		}
	}
	return out
}

func bindExplicitV6(localStableV6 netip.Addr, listenPort uint16) (*net.UDPConn, uint16, error) {
	if listenPort == 0 {
		conn, port, err := PickAndBindRandomHighPort(localStableV6)
		if err != nil {
			return nil, 0, fmt.Errorf("random high-port bind [%s] failed: %w", localStableV6, err)
		}
		_ = conn.SetReadBuffer(4 * 1024 * 1024)
		_ = conn.SetWriteBuffer(4 * 1024 * 1024)
		tuneUDPSocket(conn)
		return conn, port, nil
	}
	la := &net.UDPAddr{IP: net.ParseIP(localStableV6.String()), Port: int(listenPort)}
	conn, err := net.ListenUDP("udp6", la)
	if err != nil {
		return nil, 0, fmt.Errorf("explicit bind [%s]:%d failed: %w", localStableV6, listenPort, err)
	}
	_ = conn.SetReadBuffer(4 * 1024 * 1024)
	_ = conn.SetWriteBuffer(4 * 1024 * 1024)
	tuneUDPSocket(conn)
	return conn, listenPort, nil
}

// Start binds the explicit IPv6 UDP socket (when localStableV6 is valid) AND a companion
// local LAN IPv4 UDP socket for <1ms same-LAN direct & single-egress LAN Anchor support.
// When localStableV6 is unset, Start cleanly enters LAN-only single-egress client mode if local LAN IPv4 is available.
func (t *PureIPv6Transport) Start(ctx context.Context, localStableV6 netip.Addr, listenPort uint16, privKey [32]byte, localDesc core.PeerDescriptor) error {
	hasV6 := localStableV6.IsValid() && localStableV6.Is6() && !localStableV6.IsUnspecified()

	priv, err := ecdh.X25519().NewPrivateKey(privKey[:])
	if err != nil {
		return err
	}
	var localPub [32]byte
	copy(localPub[:], priv.PublicKey().Bytes())
	localTag := TagFromPubKey(localPub)

	t.mu.RLock()
	disableAutoLAN := t.disableAutoLAN
	bindLANLoopback := t.bindLANLoopback
	lanAddrs := append([]netip.Addr(nil), t.localLANAddrs...)
	lanPrefixes := append([]netip.Prefix(nil), t.localLANPrefixes...)
	t.mu.RUnlock()

	if !disableAutoLAN {
		lanAddrs, lanPrefixes = core.EnumerateLocalLANIPv4()
	}

	if !hasV6 && len(lanAddrs) == 0 {
		return fmt.Errorf("invalid IPv6 address (%v) and no local LAN IPv4 address available", localStableV6)
	}

	var conn *net.UDPConn
	var tcpLn *net.TCPListener
	var boundPort uint16
	if hasV6 {
		var tcpErr error
		conn, tcpLn, boundPort, tcpErr = bindExplicitV6Pair(localStableV6, listenPort)
		if conn == nil {
			return tcpErr
		}
		if tcpErr != nil {
			if core.NormalizeTransportProto(t.routingCfg.TransportProto) == "tcp" {
				_ = conn.Close()
				return fmt.Errorf("ipv6 tcp overlay bind failed: %w", tcpErr)
			}
			t.log.Warn("companion IPv6 TCP listener unavailable (UDP-only mode)", "err", tcpErr)
		}
		listenPort = boundPort
	}

	var lanConn *net.UDPConn
	var lanPort uint16
	if len(lanAddrs) > 0 && (!hasV6 || !localStableV6.IsLoopback() || disableAutoLAN) {
		preferPort := listenPort
		if bindLANLoopback {
			preferPort = 0
		}
		lc, lp, lerr := bindLANUDP4(preferPort, bindLANLoopback)
		if lerr != nil {
			if !hasV6 {
				return fmt.Errorf("bind LAN IPv4 socket failed: %w", lerr)
			}
			t.log.Warn("companion LAN IPv4 listener unavailable (IPv6-only mode)", "err", lerr)
		} else {
			lanConn = lc
			lanPort = lp
			if !hasV6 {
				listenPort = lanPort
			}
		}
	}

	if hasV6 {
		localDesc.StableV6 = localStableV6
	} else {
		localDesc.StableV6 = netip.Addr{}
	}
	localDesc.Port = listenPort
	if localDesc.TransportProto == "" {
		localDesc.TransportProto = core.NormalizeTransportProto(t.routingCfg.TransportProto)
	} else {
		localDesc.TransportProto = core.NormalizeTransportProto(localDesc.TransportProto)
	}
	if lanConn != nil && lanPort > 0 {
		localDesc.LANAddrs = core.FormatLANAddrPorts(lanAddrs, lanPort, 2)
	} else {
		localDesc.LANAddrs = nil
	}

	runCtx, cancel := context.WithCancel(ctx)
	readCtx, readCancel := context.WithCancel(runCtx)

	var oldTCPs []*peerTCPConn
	t.mu.Lock()
	t.conn = conn
	t.tcpListener = tcpLn
	t.lanConn = lanConn
	t.lanPort = lanPort
	t.localLANAddrs = lanAddrs
	t.localLANPrefixes = lanPrefixes
	t.privKey = privKey
	t.localPub = localPub
	t.localTag = localTag
	t.localDesc = localDesc
	t.runCtx = runCtx
	t.cancel = cancel
	t.readCancel = readCancel

	now := time.Now()
	t.router.Reset()
	t.lsaSeq = 0
	t.lastLSASent = time.Time{}
	t.byVIP = make(map[netip.Addr]*peerSession)
	for _, s := range t.peersByID {
		sc, err := NewSessionCrypto(privKey, s.pubKey)
		if err == nil {
			s.crypto = sc
		}
		s.reasm = NewReassembler()
		s.routeMode = core.RouteUnknown
		s.directConfirmed = false
		s.loggedOneWayWarn = false
		s.relayViaID = ""
		s.relayPath = nil
		s.relayHops = 0
		s.bypassed = false
		s.relaySwitchedAt = time.Time{}
		s.lastRouteSwitchAt = time.Time{}
		s.degradedSince = time.Time{}
		s.punchBurstUntil = time.Time{}
		s.lastPunchSyncSent = time.Time{}
		s.lastProbeSent = time.Time{}
		s.punchStartedAt = now
		s.lastDirectUDPSeenNs.Store(0)
		s.lastTCPSeenNs.Store(0)
		s.lastTCPDialAt = time.Time{}
		s.tcpDialing = false
		if s.tcpConn != nil {
			oldTCPs = append(oldTCPs, s.tcpConn)
			s.tcpConn = nil
		}
		s.pendingSelfPEX = true
		s.initPingRunning = false
		s.rttMs = 0
		s.rttVarMs = 0
		s.punchSent = 0
		s.punchAcked = 0
		s.lossPct = 0
		if s.addedAt.IsZero() {
			s.addedAt = now
		}
		// Reset prior VIP quarantine before re-evaluating against the updated localDesc.VirtualIP.
		s.vipConflict = false
		t.refreshPeerNetworkContextLocked(s)
	}
	for _, s := range t.peersByID {
		if _, _, conflict := t.vipConflictLocked(s.desc); conflict {
			s.vipConflict = true
		} else {
			s.suggestedVIP = ""
			s.conflictReason = ""
			if s.desc.VirtualIP.IsValid() {
				t.byVIP[s.desc.VirtualIP] = s
			}
		}
		t.sendControlLocked(s, msgPunch, makePunchPayload(s))
		t.maybeDialPeerTCPLocked(s, now)
	}
	t.mu.Unlock()
	for _, pc := range oldTCPs {
		pc.close()
	}

	if localDesc.VirtualIP.IsValid() {
		t.vipSuggestMu.Lock()
		if t.vipSuggest != nil && t.vipSuggest.SuggestedVIP == localDesc.VirtualIP.String() {
			t.vipSuggest = nil
		}
		t.vipSuggestMu.Unlock()
	}

	bindDesc := ""
	if conn != nil {
		bindDesc = conn.LocalAddr().String()
	} else if lanConn != nil {
		bindDesc = "lan-only:" + lanConn.LocalAddr().String()
	}
	t.log.Info("pure-ipv6 obfuscated transport listening",
		"bind", bindDesc,
		"port", listenPort,
		"lan_addrs", localDesc.LANAddrs,
		"lan_only", !hasV6,
		"peer_tag", fmt.Sprintf("%x", localTag),
	)

	if conn != nil {
		t.wg.Add(1)
		go func() {
			defer t.wg.Done()
			t.readLoop(readCtx, conn)
		}()
	}
	if tcpLn != nil {
		t.wg.Add(1)
		go func() {
			defer t.wg.Done()
			t.tcpAcceptLoop(readCtx, tcpLn)
		}()
	}
	if lanConn != nil {
		t.wg.Add(1)
		go func() {
			defer t.wg.Done()
			t.readLoop(runCtx, lanConn)
		}()
	}
	t.wg.Add(1)
	go func() {
		defer t.wg.Done()
		t.maintenanceLoop(runCtx)
	}()
	return nil
}

// Rebind atomically switches the underlying IPv6 UDP socket to a new local IPv6 address (e.g. prefix change)
// while preserving the companion LAN IPv4 socket and session keys, and refreshing diagnostics.
func (t *PureIPv6Transport) Rebind(ctx context.Context, newStableV6 netip.Addr, listenPort uint16) (uint16, error) {
	if !newStableV6.IsValid() || !newStableV6.Is6() {
		return 0, fmt.Errorf("invalid IPv6 address: %v", newStableV6)
	}
	newConn, newTCPLn, newPort, tcpErr := bindExplicitV6Pair(newStableV6, listenPort)
	if newConn == nil && listenPort != 0 {
		// Fall back to fresh safe random high port if previous port is unavailable on the new prefix.
		newConn, newTCPLn, newPort, tcpErr = bindExplicitV6Pair(newStableV6, 0)
	}
	if newConn == nil {
		return 0, tcpErr
	}
	if tcpErr != nil {
		t.log.Warn("companion IPv6 TCP rebind unavailable", "err", tcpErr)
	}

	var closeTCPs []*peerTCPConn
	t.mu.Lock()
	parentCtx := t.runCtx
	if parentCtx == nil {
		parentCtx = ctx
	}
	oldConn := t.conn
	oldTCPLn := t.tcpListener
	oldReadCancel := t.readCancel
	readCtx, readCancel := context.WithCancel(parentCtx)

	t.conn = newConn
	t.tcpListener = newTCPLn
	t.readCancel = readCancel
	t.localDesc.StableV6 = newStableV6
	t.localDesc.Port = newPort
	for _, s := range t.peersByID {
		if s.tcpConn != nil {
			closeTCPs = append(closeTCPs, s.tcpConn)
			s.tcpConn = nil
		}
		s.lastTCPDialAt = time.Time{}
		s.tcpDialing = false
	}
	spawnRebind := t.runCtx != nil && parentCtx.Err() == nil
	if spawnRebind {
		t.wg.Add(1)
		if newTCPLn != nil {
			t.wg.Add(1)
		}
	}
	t.mu.Unlock()

	if oldReadCancel != nil {
		oldReadCancel()
	}
	if oldTCPLn != nil {
		_ = oldTCPLn.Close()
	}
	for _, pc := range closeTCPs {
		pc.close()
	}
	if oldConn != nil {
		_ = oldConn.Close()
	}

	if spawnRebind {
		go func() {
			defer t.wg.Done()
			t.readLoop(readCtx, newConn)
		}()
		if newTCPLn != nil {
			go func() {
				defer t.wg.Done()
				t.tcpAcceptLoop(readCtx, newTCPLn)
			}()
		}
	} else {
		if newTCPLn != nil {
			_ = newTCPLn.Close()
		}
		_ = newConn.Close()
	}

	t.mu.Lock()
	now := time.Now()
	for _, s := range t.peersByID {
		t.refreshPeerNetworkContextLocked(s)
		s.directConfirmed = false
		if s.routeMode == core.RouteUnreachable {
			s.routeMode = core.RouteUnknown
		}
		s.pendingSelfPEX = true
		s.punchStartedAt = now
		t.sendControlLocked(s, msgPunch, makePunchPayload(s))
		t.maybeDialPeerTCPLocked(s, now)
	}
	t.publishLSALocked(now)
	t.mu.Unlock()

	t.log.Info("transport rebound to updated IPv6 endpoint", "bind", newConn.LocalAddr().String(), "port", newPort)
	return newPort, nil
}

// BoundPort returns the actual UDP port bound by the primary socket (IPv6, or LAN IPv4 in LAN-only mode).
func (t *PureIPv6Transport) BoundPort() uint16 {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.conn != nil {
		if ua, ok := t.conn.LocalAddr().(*net.UDPAddr); ok {
			return uint16(ua.Port)
		}
	}
	return t.lanPort
}

func (t *PureIPv6Transport) vipConflictLocked(desc core.PeerDescriptor) (kind, ownerID string, conflict bool) {
	if !desc.VirtualIP.IsValid() {
		return "", "", false
	}
	if t.localDesc.VirtualIP.IsValid() && desc.VirtualIP == t.localDesc.VirtualIP {
		return "local", t.localDesc.PeerID, true
	}
	for id, s := range t.peersByID {
		if id == desc.PeerID || s.vipConflict {
			continue
		}
		if s.desc.VirtualIP.IsValid() && s.desc.VirtualIP == desc.VirtualIP {
			return "peer", id, true
		}
	}
	return "", "", false
}

// LocalVIPConflict reports whether a candidate local VIP collides with any active cached peer.
func (t *PureIPv6Transport) LocalVIPConflict(candidate netip.Addr) (string, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if !candidate.IsValid() {
		return "", false
	}
	for id, s := range t.peersByID {
		if s.vipConflict {
			continue
		}
		if s.desc.VirtualIP.IsValid() && s.desc.VirtualIP == candidate {
			return id, true
		}
	}
	return "", false
}

func (t *PureIPv6Transport) rekeyVIPLocked(s *peerSession, oldVIP netip.Addr) {
	if oldVIP.IsValid() {
		if cur, ok := t.byVIP[oldVIP]; ok && cur == s {
			delete(t.byVIP, oldVIP)
		}
	}
	if !s.vipConflict && s.desc.VirtualIP.IsValid() {
		t.byVIP[s.desc.VirtualIP] = s
	}
}

func vipConflictError(desc core.PeerDescriptor, kind, ownerID string, peers map[string]*peerSession) error {
	if kind == "local" {
		return fmt.Errorf("队友「%s」的虚拟 IP %s 与本机虚拟 IP 冲突，请修改虚拟 IP 后重发加入码", desc.Name, desc.VirtualIP.String())
	}
	ownerName := ownerID
	if s, ok := peers[ownerID]; ok && s.desc.Name != "" {
		ownerName = s.desc.Name
	}
	return fmt.Errorf("队友「%s」的虚拟 IP %s 与已有成员「%s」冲突，请让对方修改虚拟 IP 或由房主点击「自动分配 IP」", desc.Name, desc.VirtualIP.String(), ownerName)
}

// UpsertPeer registers or updates a peer (enforcing room size limit and virtual-IP uniqueness).
func (t *PureIPv6Transport) UpsertPeer(desc core.PeerDescriptor) error {
	return t.upsertPeerInternal(desc, false, "", "")
}

// UpsertPeerPendingVIP admits a duplicate-VIP peer in quarantine (without binding byVIP or PEX
// gossip) so the host can still punch and push suggestedVIP over the encrypted tunnel.
func (t *PureIPv6Transport) UpsertPeerPendingVIP(desc core.PeerDescriptor, suggestedVIP, reason string) error {
	return t.upsertPeerInternal(desc, true, suggestedVIP, reason)
}

func (t *PureIPv6Transport) upsertPeerInternal(desc core.PeerDescriptor, allowQuarantine bool, suggestedVIP, reason string) error {
	pubSlice, err := base64.StdEncoding.DecodeString(desc.PubKeyB64)
	if err != nil || len(pubSlice) != 32 {
		return fmt.Errorf("invalid peer pubkey for %s", desc.PeerID)
	}
	var pub [32]byte
	copy(pub[:], pubSlice)
	tag := TagFromPubKey(pub)

	t.mu.Lock()
	kind, ownerID, conflict := t.vipConflictLocked(desc)
	if conflict && !allowQuarantine {
		err := vipConflictError(desc, kind, ownerID, t.peersByID)
		t.mu.Unlock()
		return err
	}

	now := time.Now()
	var initEP netip.AddrPort
	if desc.StableV6.IsValid() && !desc.StableV6.IsUnspecified() && desc.Port > 0 {
		initEP = netip.AddrPortFrom(desc.StableV6, desc.Port)
	}
	if old, ok := t.peersByID[desc.PeerID]; ok {
		oldVIP := old.desc.VirtualIP
		wasConflicted := old.vipConflict
		old.desc = desc
		old.pubKey = pub
		if !(old.endpoint.IsValid() && old.endpoint.Addr().Is4() && (old.routeMode == core.RouteDirect || old.routeMode == core.RoutePunched)) {
			if old.endpoint != initEP {
				old.endpoint = initEP
				old.directConfirmed = false
				old.lastTCPDialAt = time.Time{}
			}
		}
		t.refreshPeerNetworkContextLocked(old)
		old.punchStartedAt = now
		if old.routeMode == core.RouteUnreachable {
			old.routeMode = core.RouteUnknown
			old.directConfirmed = false
		}
		old.vipConflict = conflict
		if conflict {
			old.suggestedVIP = suggestedVIP
			old.conflictReason = reason
		} else {
			old.suggestedVIP = ""
			old.conflictReason = ""
		}
		t.rekeyVIPLocked(old, oldVIP)
		t.sendControlLocked(old, msgPunch, makePunchPayload(old))
		t.maybeDialPeerTCPLocked(old, now)
		if conflict && suggestedVIP != "" && old.routeMode != core.RouteUnknown && old.routeMode != core.RouteUnreachable {
			_ = t.sendVIPSuggestionLocked(old, suggestedVIP, reason)
		} else if !conflict && (wasConflicted || oldVIP != desc.VirtualIP) && len(t.peersByID) > 1 {
			t.broadcastPEXLocked(old, now)
		}
		t.mu.Unlock()
		t.notifyPeersChanged()
		return nil
	}

	if len(t.peersByID) >= maxPeersPerRoom {
		t.mu.Unlock()
		return fmt.Errorf("room peer limit reached (%d max; anti-PCDN guard)", maxPeersPerRoom)
	}

	var sc *SessionCrypto
	if t.privKey != ([32]byte{}) {
		sc, err = NewSessionCrypto(t.privKey, pub)
		if err != nil {
			t.mu.Unlock()
			return err
		}
	}
	sess := &peerSession{
		desc:           desc,
		pubKey:         pub,
		tag:            tag,
		crypto:         sc,
		reasm:          NewReassembler(),
		endpoint:       initEP,
		routeMode:      core.RouteUnknown,
		punchStartedAt: now,
		addedAt:        now,
		vipConflict:    conflict,
		suggestedVIP:   suggestedVIP,
		conflictReason: reason,
		pendingSelfPEX: true,
	}
	t.refreshPeerNetworkContextLocked(sess)
	t.peersByID[desc.PeerID] = sess
	t.byTag[tag] = sess
	if !conflict && desc.VirtualIP.IsValid() {
		t.byVIP[desc.VirtualIP] = sess
	}

	t.sendControlLocked(sess, msgPunch, makePunchPayload(sess))
	t.maybeDialPeerTCPLocked(sess, now)
	t.mu.Unlock()
	t.notifyPeersChanged()
	return nil
}

// OnPeersChanged registers a callback triggered when PEX adds/updates peers or an endpoint roams.
func (t *PureIPv6Transport) OnPeersChanged(handler func()) {
	t.mu.Lock()
	t.onPeersChg = handler
	t.mu.Unlock()
}

func (t *PureIPv6Transport) notifyPeersChanged() {
	t.mu.RLock()
	cb := t.onPeersChg
	t.mu.RUnlock()
	if cb != nil {
		go cb()
	}
}

// UpdateLocalGame updates the active game ID carried in local PEX announcements.
func (t *PureIPv6Transport) UpdateLocalGame(gameID string) {
	t.mu.Lock()
	t.localDesc.GameID = gameID
	t.mu.Unlock()
}

// AnnounceSelf pushes the local descriptor over PEX to every connected peer immediately.
func (t *PureIPv6Transport) AnnounceSelf() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.isStartedLocked() {
		return errors.New("transport not started")
	}
	now := time.Now()
	for _, s := range t.peersByID {
		s.pendingSelfPEX = true
		if s.routeMode != core.RouteUnknown && s.routeMode != core.RouteUnreachable {
			t.sendPEXLocked(s, now, true)
		}
	}
	return nil
}

// RemovePeer removes a peer from active routing, crypto tables, and matrix cache.
func (t *PureIPv6Transport) RemovePeer(peerID string) error {
	var closePC *peerTCPConn
	t.mu.Lock()
	if s, ok := t.peersByID[peerID]; ok {
		closePC = s.tcpConn
		s.tcpConn = nil
		delete(t.peersByID, peerID)
		delete(t.byTag, s.tag)
		if cur, ok2 := t.byVIP[s.desc.VirtualIP]; ok2 && cur == s {
			delete(t.byVIP, s.desc.VirtualIP)
		}
	}
	t.mu.Unlock()
	if closePC != nil {
		closePC.close()
	}
	if t.router != nil {
		t.router.RemovePeer(peerID)
	}
	if t.matrix != nil {
		t.matrix.remove(peerID)
	}
	return nil
}

// TriggerPunch resets the backoff circuit breaker and immediately fires a SPI probe
// (or a synchronized punch burst over the active relay when currently relayed).
func (t *PureIPv6Transport) TriggerPunch(peerID string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	s, ok := t.peersByID[peerID]
	if !ok {
		return fmt.Errorf("peer %s not found", peerID)
	}
	now := time.Now()
	s.punchStartedAt = now
	s.directConfirmed = false
	s.loggedOneWayWarn = false
	s.bypassed = false
	s.degradedSince = time.Time{}
	if s.routeMode == core.RouteUnreachable {
		s.routeMode = core.RouteUnknown
	}
	if s.routeMode == core.RouteRelayed && s.relayViaID != "" {
		t.startSyncPunchLocked(s, now)
		return nil
	}
	s.lastTCPDialAt = time.Time{}
	t.sendControlLocked(s, msgPunch, makePunchPayload(s))
	t.maybeDialPeerTCPLocked(s, now)
	return nil
}

// PingPeer sends count encrypted probes over the peer's active IPv6 path (direct/punched/relayed)
// and computes exact RTT, jitter, packet loss, and a human-readable connectivity verdict.
func (t *PureIPv6Transport) PingPeer(ctx context.Context, peerID string, count int) (core.PeerPingReport, error) {
	if count <= 0 {
		count = 5
	}
	if count > 20 {
		count = 20
	}

	t.mu.Lock()
	s, ok := t.peersByID[peerID]
	started := t.isStartedLocked()
	if !ok {
		t.mu.Unlock()
		return core.PeerPingReport{}, fmt.Errorf("peer %s not found", peerID)
	}
	if !started {
		t.mu.Unlock()
		return core.PeerPingReport{}, errors.New("transport not started (请先启动组网)")
	}
	if s.routeMode == core.RouteUnreachable {
		s.routeMode = core.RouteUnknown
		s.punchStartedAt = time.Now()
	}
	rep := core.PeerPingReport{
		PeerID:    s.desc.PeerID,
		PeerName:  s.desc.Name,
		VIP:       s.desc.VirtualIP.String(),
		Endpoint:  s.endpoint.String(),
		RouteMode: s.routeMode,
		Sent:      count,
	}
	t.mu.Unlock()

	rtts := make([]float64, 0, count)
	for i := 0; i < count; i++ {
		if ctx.Err() != nil {
			break
		}
		var tokBytes [8]byte
		_, _ = rand.Read(tokBytes[:])
		token := binary.BigEndian.Uint64(tokBytes[:])
		ch := make(chan time.Time, 1)

		t.pingMu.Lock()
		t.pendingPings[token] = ch
		t.pingMu.Unlock()

		t0 := time.Now()
		err := t.sendEncryptedToSession(s, msgPingProbe, PackControlWithPadding(tokBytes[:]))
		if err == nil {
			timer := time.NewTimer(1500 * time.Millisecond)
			select {
			case t1 := <-ch:
				rtts = append(rtts, float64(t1.Sub(t0).Microseconds())/1000.0)
			case <-timer.C:
			case <-ctx.Done():
			}
			timer.Stop()
		}

		t.pingMu.Lock()
		delete(t.pendingPings, token)
		t.pingMu.Unlock()

		if i+1 < count && ctx.Err() == nil {
			gap := time.NewTimer(70 * time.Millisecond)
			select {
			case <-gap.C:
			case <-ctx.Done():
			}
			gap.Stop()
		}
	}

	rep.Received = len(rtts)
	if rep.Sent > 0 {
		rep.LossPct = float64(rep.Sent-rep.Received) / float64(rep.Sent) * 100.0
	}

	var sum, prev, jitterSum float64
	for idx, r := range rtts {
		if idx == 0 || r < rep.MinMs {
			rep.MinMs = r
		}
		if r > rep.MaxMs {
			rep.MaxMs = r
		}
		sum += r
		if idx > 0 {
			jitterSum += math.Abs(r - prev)
		}
		prev = r
	}
	if len(rtts) > 0 {
		rep.AvgMs = sum / float64(len(rtts))
	}
	if len(rtts) > 1 {
		rep.JitterMs = jitterSum / float64(len(rtts)-1)
	}

	t.mu.Lock()
	rep.RouteMode = s.routeMode
	rep.Endpoint = s.endpoint.String()
	hops := s.relayHops
	epIsLAN := s.endpoint.IsValid() && s.endpoint.Addr().Is4()
	_, _, diagHint := t.computePeerDiagLocked(s, time.Now())
	if rep.Received > 0 {
		s.rttMs = rep.AvgMs
	}
	s.lossPct = rep.LossPct
	t.mu.Unlock()

	switch {
	case rep.Received == 0:
		if diagHint != "" {
			rep.Verdict = "探针全丢包：" + diagHint
		} else {
			rep.Verdict = "探针全丢包：对方未启动引擎、未互加加入码，或受双方对称 NAT / 运营商终端隔离拦截"
		}
	case rep.LossPct > 0:
		rep.Verdict = fmt.Sprintf("连通但不稳定（丢包 %.0f%% · 平均 %.1f ms）", rep.LossPct, rep.AvgMs)
	case (rep.RouteMode == core.RouteDirect || rep.RouteMode == core.RoutePunched) && epIsLAN:
		rep.Verdict = fmt.Sprintf("同局域网内网直连 · 平均 %.1f ms (抖动 %.1f ms)", rep.AvgMs, rep.JitterMs)
	case rep.RouteMode == core.RouteDirect:
		rep.Verdict = fmt.Sprintf("IPv6 直连全通 · 平均 %.1f ms (抖动 %.1f ms)", rep.AvgMs, rep.JitterMs)
	case rep.RouteMode == core.RoutePunched:
		rep.Verdict = fmt.Sprintf("SPI 同步打洞直连 · 平均 %.1f ms (抖动 %.1f ms)", rep.AvgMs, rep.JitterMs)
	case rep.RouteMode == core.RouteRelayed:
		if hops < 1 {
			hops = 1
		}
		if diagHint != "" {
			rep.Verdict = fmt.Sprintf("%s · 平均 %.1f ms (抖动 %.1f ms)", diagHint, rep.AvgMs, rep.JitterMs)
		} else {
			rep.Verdict = fmt.Sprintf("去中心化 %d 跳中继 · 平均 %.1f ms (抖动 %.1f ms)", hops, rep.AvgMs, rep.JitterMs)
		}
	default:
		rep.Verdict = fmt.Sprintf("互通正常 · 平均 %.1f ms (抖动 %.1f ms)", rep.AvgMs, rep.JitterMs)
	}
	return rep, nil
}

// OnInboundPacket registers the callback invoked for decrypted, reassembled IPv4 packets.
func (t *PureIPv6Transport) OnInboundPacket(handler func(srcPeerID string, srcVIP netip.Addr, ipv4Packet []byte)) {
	t.mu.Lock()
	t.onInbound = handler
	t.mu.Unlock()
}

// SendUnicast sends an IPv4 packet to the peer owning dstVIP, chunking if > MaxInnerChunk.
func (t *PureIPv6Transport) SendUnicast(dstVIP netip.Addr, ipv4Packet []byte) error {
	t.lastGameTxNs.Store(time.Now().UnixNano())
	t.mu.RLock()
	s := t.byVIP[dstVIP]
	t.mu.RUnlock()
	if s == nil {
		return fmt.Errorf("no peer owns virtual ip %s", dstVIP)
	}
	return t.sendPacketToSession(s, ipv4Packet)
}

// SendBroadcast fans out an IPv4 packet to every active, non-conflicted peer.
func (t *PureIPv6Transport) SendBroadcast(ipv4Packet []byte) error {
	t.lastGameTxNs.Store(time.Now().UnixNano())
	t.mu.RLock()
	sessions := make([]*peerSession, 0, len(t.peersByID))
	for _, s := range t.peersByID {
		if s.routeMode != core.RouteUnreachable && !s.vipConflict {
			sessions = append(sessions, s)
		}
	}
	t.mu.RUnlock()

	var lastErr error
	for _, s := range sessions {
		if err := t.sendPacketToSession(s, ipv4Packet); err != nil {
			lastErr = err
		}
	}
	return lastErr
}

func (t *PureIPv6Transport) sendPacketToSession(s *peerSession, ipv4Packet []byte) error {
	now := time.Now()
	t.mu.RLock()
	relayed := s.routeMode == core.RouteRelayed
	tc, _ := t.chooseTCPConnForSessionLocked(s, now)
	t.mu.RUnlock()

	maxChunk := MaxInnerChunk
	if relayed {
		// Reserve extra headroom for multi-hop routed relay envelope so outer IPv6 UDP <= 1280B PMTU.
		maxChunk = MaxRelayedInnerChunk
	} else if tc != nil {
		maxChunk = MaxTCPInnerChunk
	}
	// Zero-copy single-chunk fast path covering 100% of MSS-clamped TCP traffic and >99% of game UDP traffic.
	if len(ipv4Packet) > 0 && len(ipv4Packet) <= maxChunk {
		return t.sendPreparedFrameToSession(s, msgData, 0x00, true, ipv4Packet)
	}
	chunks := ChunkPacketWithLimit(ipv4Packet, maxChunk)
	if len(chunks) == 0 {
		return errors.New("packet exceeds max fragmentation size")
	}
	multiFrag := len(chunks) > 1
	for _, chunk := range chunks {
		if multiFrag && t.hub.Tap != nil {
			t.hub.Tap.AddFragmentSent()
		}
		if err := t.sendPreparedFrameToSession(s, msgData, 0, false, chunk); err != nil {
			return err
		}
	}
	return nil
}

func (t *PureIPv6Transport) sendEncryptedToSession(s *peerSession, msgType byte, plain []byte) error {
	return t.sendPreparedFrameToSession(s, msgType, 0, false, plain)
}

func (t *PureIPv6Transport) sendPreparedFrameToSession(s *peerSession, msgType byte, prefixByte byte, hasPrefix bool, payload []byte) error {
	now := time.Now()
	t.mu.RLock()
	conn := t.conn
	lanConn := t.lanConn
	localTag := t.localTag
	sc := s.crypto
	targetAddr := s.endpoint
	sTag := s.tag
	sPub := s.pubKey
	var tcpPC *peerTCPConn
	allowUDP := true
	var relayCrypto *SessionCrypto
	var relayPub [32]byte
	var relayAddr netip.AddrPort
	var relayHops int
	var relaySupportsRouted bool
	if s.routeMode == core.RouteRelayed && s.relayViaID != "" {
		if relayPeer := t.peersByID[s.relayViaID]; relayPeer != nil {
			relayCrypto = relayPeer.crypto
			relayPub = relayPeer.pubKey
			relayAddr = relayPeer.endpoint
			relayHops = s.relayHops
			relaySupportsRouted = relayPeer.supportsRoutedRelay
			tcpPC, allowUDP = t.chooseTCPConnForSessionLocked(relayPeer, now)
		}
	} else {
		tcpPC, allowUDP = t.chooseTCPConnForSessionLocked(s, now)
	}
	t.mu.RUnlock()

	if conn == nil && lanConn == nil && tcpPC == nil {
		return errors.New("transport not started")
	}
	if sc == nil {
		return errors.New("session key not ready")
	}

	innerPtr := txFramePool.Get().(*[8192]byte)
	defer txFramePool.Put(innerPtr)
	frame := SealInto(innerPtr[:0], sc, msgType, localTag, sPub, prefixByte, hasPrefix, payload)

	highPrio := msgType != msgData || isHighPriorityDataPayload(hasPrefix, payload)
	if relayCrypto != nil && relayAddr.IsValid() {
		outerPtr := txFramePool.Get().(*[8192]byte)
		defer txFramePool.Put(outerPtr)
		hops := relayHops
		if hops < 1 {
			hops = 1
		}
		if hops > 3 {
			hops = 3
		}
		if relaySupportsRouted || hops > 1 {
			frame = SealRoutedRelayInto(outerPtr[:0], relayCrypto, localTag, relayPub, uint8(hops), sTag, frame)
		} else {
			frame = SealRelayInto(outerPtr[:0], relayCrypto, localTag, relayPub, sTag, frame)
		}
		targetAddr = relayAddr
	}
	if tcpPC != nil {
		if tcpPC.sendFrame(frame, highPrio) {
			s.recordTx(len(frame), now)
			return nil
		}
		if !tcpPC.closed.Load() || !allowUDP {
			return nil
		}
	}
	if !allowUDP {
		return errors.New("ipv6 tcp connection not ready")
	}

	n, err := writeFrameToAddr(conn, lanConn, frame, targetAddr)
	if err == nil {
		s.recordTx(n, now)
	}
	return err
}

func makePunchPayload(s *peerSession) []byte {
	var core [12]byte
	binary.BigEndian.PutUint64(core[0:8], uint64(time.Now().UnixNano()))
	s.punchSent++
	binary.BigEndian.PutUint32(core[8:12], uint32(s.punchSent))
	return PackControlWithPadding(core[:])
}

func (t *PureIPv6Transport) sendControlLocked(s *peerSession, msgType byte, paddedPayload []byte) {
	if !t.isStartedLocked() || s.crypto == nil {
		return
	}
	now := time.Now()
	if s.routeMode != core.RouteRelayed {
		tcpPC, allowUDP := t.chooseTCPConnForSessionLocked(s, now)
		if tcpPC != nil {
			if t.sendTCPControlLocked(s, tcpPC, msgType, paddedPayload) && !allowUDP {
				return
			}
			if !allowUDP {
				return
			}
		} else if !allowUDP {
			t.maybeDialPeerTCPLocked(s, now)
			return
		}
	}
	var targets [2]netip.AddrPort
	nTargets := 0
	if s.endpoint.IsValid() {
		if (s.endpoint.Addr().Is4() && t.lanConn != nil) || (s.endpoint.Addr().Is6() && t.conn != nil) {
			targets[nTargets] = s.endpoint
			nTargets++
		}
	}
	// Dual-stack LAN race: also punch the matched local LAN IPv4 endpoint so same-LAN peers
	// lock onto <1ms local direct immediately instead of hairpinning through the ISP.
	if msgType == msgPunch && t.lanConn != nil && len(s.lanEndpoints) > 0 {
		lanEP := s.lanEndpoints[0]
		if nTargets == 0 || targets[0] != lanEP {
			targets[nTargets] = lanEP
			nTargets++
		}
	}
	if nTargets == 0 {
		return
	}

	now = time.Now()
	for i := 0; i < nTargets; i++ {
		bufPtr := txFramePool.Get().(*[8192]byte)
		frame := SealInto(bufPtr[:0], s.crypto, msgType, t.localTag, s.pubKey, 0, false, paddedPayload)
		n, err := writeFrameToAddr(t.conn, t.lanConn, frame, targets[i])
		txFramePool.Put(bufPtr)
		if err == nil {
			s.recordTx(n, now)
		}
	}
	if msgType == msgPunch {
		s.lastPunchSent = now
	}
}

func pexCandidateFresh(s *peerSession, now time.Time) bool {
	if s.vipConflict {
		return false
	}
	if s.routeMode != core.RouteDirect && s.routeMode != core.RoutePunched {
		return false
	}
	lastSeen := s.lastSeenTime()
	return !lastSeen.IsZero() && now.Sub(lastSeen) < peerLostThresh
}

func appendUniqueLANAddr(list []string, addr string) []string {
	if addr == "" {
		return list
	}
	for _, existing := range list {
		if existing == addr {
			return list
		}
	}
	out := make([]string, len(list)+1)
	copy(out, list)
	out[len(list)] = addr
	return out
}

func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (t *PureIPv6Transport) pexListLocked(recipient *peerSession, now time.Time) []core.PeerDescriptor {
	list := make([]core.PeerDescriptor, 0, len(t.peersByID)+1)
	self := t.localDesc
	if t.conn != nil {
		if ua, ok := t.conn.LocalAddr().(*net.UDPAddr); ok {
			self.StableV6 = netip.AddrFrom16([16]byte(ua.IP.To16()))
			self.Port = uint16(ua.Port)
		}
	}
	list = append(list, self)
	for id, s := range t.peersByID {
		if id == recipient.desc.PeerID || !pexCandidateFresh(s, now) {
			continue
		}
		d := s.desc
		if s.endpoint.IsValid() {
			if s.endpoint.Addr().Is6() {
				d.StableV6 = s.endpoint.Addr()
				d.Port = s.endpoint.Port()
			} else if s.endpoint.Addr().Is4() {
				d.LANAddrs = appendUniqueLANAddr(d.LANAddrs, s.endpoint.String())
			}
		}
		list = append(list, d)
	}
	return list
}

func (t *PureIPv6Transport) sendPEXLocked(recipient *peerSession, now time.Time, forceSelf bool) {
	if !t.isStartedLocked() || recipient.crypto == nil {
		return
	}
	if !recipient.endpoint.IsValid() && !(recipient.routeMode == core.RouteRelayed && recipient.relayViaID != "") {
		return
	}
	if (recipient.vipConflict && !forceSelf) || recipient.routeMode == core.RouteUnknown || recipient.routeMode == core.RouteUnreachable {
		return
	}
	var list []core.PeerDescriptor
	if recipient.vipConflict {
		// Disclose only self when forceSelf is requested for a quarantined peer (e.g. after resolving our own VIP).
		list = []core.PeerDescriptor{t.localDesc}
	} else {
		list = t.pexListLocked(recipient, now)
	}
	if len(list) <= 1 && !forceSelf {
		return
	}
	b, err := json.Marshal(list)
	if err != nil || len(b) > 8192 {
		return
	}
	if err := t.sendEncryptedLocked(recipient, msgPeerExchange, b); err == nil {
		recipient.lastPEXSent = now
		recipient.pendingSelfPEX = false
	}
}

func (t *PureIPv6Transport) broadcastPEXLocked(subject *peerSession, now time.Time) {
	if subject.vipConflict {
		return
	}
	for id, s := range t.peersByID {
		if id == subject.desc.PeerID || s.vipConflict {
			continue
		}
		if s.routeMode == core.RouteUnknown || s.routeMode == core.RouteUnreachable {
			continue
		}
		t.sendPEXLocked(s, now, false)
	}
}

func (t *PureIPv6Transport) handlePeerExchange(body []byte) {
	if len(body) == 0 || len(body) > 8192 {
		return
	}
	var list []core.PeerDescriptor
	if err := json.Unmarshal(body, &list); err != nil {
		return
	}

	changed := false
	now := time.Now()
	var promoted []*peerSession

	t.mu.Lock()
	selfID := t.localDesc.PeerID
	selfPub := t.localPub
	privKey := t.privKey

	for _, cand := range list {
		if cand.PeerID == "" || cand.PeerID == selfID {
			continue
		}
		hasV6 := cand.StableV6.IsValid() && !cand.StableV6.IsUnspecified() && cand.Port > 0
		hasLAN := len(cand.LANAddrs) > 0
		if (!hasV6 && !hasLAN) || !cand.VirtualIP.IsValid() {
			continue
		}
		pubSlice, err := base64.StdEncoding.DecodeString(cand.PubKeyB64)
		if err != nil || len(pubSlice) != 32 {
			continue
		}
		var pub [32]byte
		copy(pub[:], pubSlice)
		if pub == selfPub {
			continue
		}

		var newEP netip.AddrPort
		if hasV6 {
			newEP = netip.AddrPortFrom(cand.StableV6, cand.Port)
		}
		if old, exists := t.peersByID[cand.PeerID]; exists {
			if old.pubKey != pub {
				continue
			}
			oldVIP := old.desc.VirtualIP
			if cand.VirtualIP != oldVIP || old.vipConflict {
				if kind, ownerID, conflict := t.vipConflictLocked(cand); conflict {
					t.log.Warn("PEX: peer virtual IP still conflicts; keeping quarantined/previous entry",
						"peer", cand.PeerID, "vip", cand.VirtualIP.String(), "conflict", kind, "owner", ownerID)
				} else {
					wasConflicted := old.vipConflict
					old.desc.VirtualIP = cand.VirtualIP
					old.desc.Name = cand.Name
					old.desc.Role = cand.Role
					old.desc.GameID = cand.GameID
					old.desc.InboundOpen = cand.InboundOpen
					old.vipConflict = false
					old.suggestedVIP = ""
					old.conflictReason = ""
					t.rekeyVIPLocked(old, oldVIP)
					changed = true
					t.log.Info("updated peer virtual IP via PEX", "peer", cand.PeerID, "old", oldVIP.String(), "new", cand.VirtualIP.String(), "cleared_conflict", wasConflicted)
					if wasConflicted || oldVIP != cand.VirtualIP {
						promoted = append(promoted, old)
					}
				}
			} else {
				if old.desc.Name != cand.Name || old.desc.Role != cand.Role || old.desc.GameID != cand.GameID || old.desc.InboundOpen != cand.InboundOpen {
					changed = true
				}
				old.desc.Name = cand.Name
				old.desc.Role = cand.Role
				old.desc.GameID = cand.GameID
				old.desc.InboundOpen = cand.InboundOpen
			}
			lanChanged := !equalStringSlices(old.desc.LANAddrs, cand.LANAddrs)
			if lanChanged {
				old.desc.LANAddrs = append([]string(nil), cand.LANAddrs...)
				changed = true
			}
			if hasV6 && (old.desc.StableV6 != cand.StableV6 || old.desc.Port != cand.Port) {
				old.desc.StableV6 = cand.StableV6
				old.desc.Port = cand.Port
			}
			t.refreshPeerNetworkContextLocked(old)
			// Never overwrite an active <1ms same-LAN IPv4 direct endpoint with an IPv6 PEX update.
			activeLAN := old.endpoint.IsValid() && old.endpoint.Addr().Is4() && (old.routeMode == core.RouteDirect || old.routeMode == core.RoutePunched)
			if !activeLAN && newEP.IsValid() && (old.routeMode == core.RouteUnknown || old.routeMode == core.RouteUnreachable || old.routeMode == core.RouteRelayed) && newEP != old.endpoint && !(t.conn == nil && len(old.lanEndpoints) > 0) {
				old.endpoint = newEP
				if old.routeMode == core.RouteRelayed {
					old.lastReprobe = time.Time{}
				} else {
					old.routeMode = core.RouteUnknown
					old.punchStartedAt = now
				}
				t.sendControlLocked(old, msgPunch, makePunchPayload(old))
				changed = true
				t.log.Info("updated peer endpoint via PEX", "peer", cand.PeerID, "endpoint", newEP.String())
			} else if lanChanged && len(old.lanEndpoints) > 0 && !(old.endpoint.IsValid() && old.endpoint.Addr().Is4()) {
				// Peer is on our same LAN: race a LAN IPv4 punch immediately for <1ms direct upgrade.
				t.sendControlLocked(old, msgPunch, makePunchPayload(old))
			}
			continue
		}

		if len(t.peersByID) >= maxPeersPerRoom || privKey == ([32]byte{}) {
			continue
		}
		if kind, ownerID, conflict := t.vipConflictLocked(cand); conflict {
			t.log.Warn("PEX: skipping peer with duplicate virtual IP",
				"peer", cand.PeerID, "name", cand.Name, "vip", cand.VirtualIP.String(), "conflict", kind, "owner", ownerID)
			continue
		}
		sc, err := NewSessionCrypto(privKey, pub)
		if err != nil {
			continue
		}
		tag := TagFromPubKey(pub)
		sess := &peerSession{
			desc:           cand,
			pubKey:         pub,
			tag:            tag,
			crypto:         sc,
			reasm:          NewReassembler(),
			endpoint:       newEP,
			routeMode:      core.RouteUnknown,
			punchStartedAt: now,
			addedAt:        now,
			pendingSelfPEX: true,
		}
		t.refreshPeerNetworkContextLocked(sess)
		t.peersByID[cand.PeerID] = sess
		t.byTag[tag] = sess
		t.byVIP[cand.VirtualIP] = sess
		t.sendControlLocked(sess, msgPunch, makePunchPayload(sess))
		changed = true
		t.log.Info("discovered peer via PEX", "peer", cand.PeerID, "name", cand.Name, "endpoint", sess.endpoint.String(), "vip", cand.VirtualIP.String(), "lan_addrs", cand.LANAddrs)
	}
	for _, p := range promoted {
		t.sendPEXLocked(p, now, true)
		t.broadcastPEXLocked(p, now)
	}
	t.mu.Unlock()

	if changed {
		t.notifyPeersChanged()
	}
}

func (t *PureIPv6Transport) readLoop(ctx context.Context, conn *net.UDPConn) {
	buf := make([]byte, 8192)
	for {
		n, ap, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		if n < wireHeaderLen+1+16 {
			continue
		}
		if ap.IsValid() {
			ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
		}
		t.handleRawFrame(buf[:n], ap, "", 0)
	}
}

func (t *PureIPv6Transport) shouldIgnoreRoamToV6Locked(sess *peerSession, remoteAP netip.AddrPort, now time.Time) bool {
	if !remoteAP.IsValid() || !remoteAP.Addr().Is6() {
		return false
	}
	if !sess.endpoint.IsValid() || !sess.endpoint.Addr().Is4() {
		return false
	}
	lanSeen := sess.lastLANSeenTime()
	return !lanSeen.IsZero() && now.Sub(lanSeen) < relayFallbackThresh
}

func (t *PureIPv6Transport) needsFrameTransitionLocked(sess *peerSession, remoteAP netip.AddrPort, prevHopID string, bidirProof bool, now time.Time) bool {
	viaRelay := prevHopID != ""
	confirmed := sess.directConfirmed || bidirProof
	roamed := !viaRelay && remoteAP.IsValid() && remoteAP != sess.endpoint && !t.shouldIgnoreRoamToV6Locked(sess, remoteAP, now)
	inBypassHoldDown := sess.routeMode == core.RouteRelayed && sess.bypassed && now.Sub(sess.lastRouteSwitchAt) < routeHoldDownDur
	needConfirmMark := bidirProof && !sess.directConfirmed && !inBypassHoldDown
	needDirectPromote := !viaRelay && confirmed && !inBypassHoldDown && (sess.routeMode == core.RouteUnknown || sess.routeMode == core.RouteRelayed || sess.routeMode == core.RouteUnreachable)
	// Symmetric failover: if the peer is reaching us via relay and we have seen no direct packet from it
	// for >= relayFallbackThresh (or ever), switch our return path to prevHopID immediately so both sides
	// converge on the live relay hop without waiting 30s for a stale relay/direct timeout.
	directCold := sess.lastDirectSeenTime().IsZero() || now.Sub(sess.lastDirectSeenTime()) >= relayFallbackThresh
	relaySwitched := sess.routeMode == core.RouteRelayed && prevHopID != "" && sess.relayViaID != prevHopID && !sess.bypassed
	needRelayAdopt := viaRelay && (sess.routeMode == core.RouteUnknown ||
		sess.routeMode == core.RouteUnreachable ||
		(sess.routeMode == core.RouteRelayed && sess.relayViaID == "") ||
		relaySwitched ||
		((sess.routeMode == core.RouteDirect || sess.routeMode == core.RoutePunched) && directCold))
	needSelfPEX := sess.pendingSelfPEX && sess.routeMode != core.RouteUnknown && sess.routeMode != core.RouteUnreachable
	needVIPSuggest := sess.vipConflict && sess.suggestedVIP != "" && now.Sub(sess.lastSuggestSent) >= 6*time.Second && sess.routeMode != core.RouteUnknown && sess.routeMode != core.RouteUnreachable
	return roamed || needConfirmMark || needDirectPromote || needRelayAdopt || needSelfPEX || needVIPSuggest
}

func (t *PureIPv6Transport) applyFrameTransitionLocked(sess *peerSession, remoteAP netip.AddrPort, prevHopID string, bidirProof bool, now time.Time) bool {
	viaRelay := prevHopID != ""
	notifyChange := false
	if bidirProof && !sess.directConfirmed {
		sess.directConfirmed = true
		sess.loggedOneWayWarn = false
	}
	if !viaRelay && remoteAP.IsValid() && remoteAP != sess.endpoint && !t.shouldIgnoreRoamToV6Locked(sess, remoteAP, now) {
		wasV6 := sess.endpoint.IsValid() && sess.endpoint.Addr().Is6()
		oldEP := sess.endpoint
		sess.endpoint = remoteAP
		if remoteAP.Addr().Is6() {
			sess.desc.StableV6 = remoteAP.Addr()
			sess.desc.Port = remoteAP.Port()
			t.log.Info("peer endpoint roamed", "peer", sess.desc.PeerID, "old", oldEP.String(), "new", remoteAP.String())
		} else if remoteAP.Addr().Is4() {
			sess.sameLAN = true
			sess.desc.LANAddrs = appendUniqueLANAddr(sess.desc.LANAddrs, remoteAP.String())
			if wasV6 {
				t.log.Info("peer upgraded to same-LAN IPv4 direct", "peer", sess.desc.PeerID, "old", oldEP.String(), "new", remoteAP.String())
			} else {
				t.log.Info("peer LAN endpoint updated", "peer", sess.desc.PeerID, "old", oldEP.String(), "new", remoteAP.String())
			}
		}
		if !sess.vipConflict && len(t.peersByID) > 1 {
			for _, other := range t.peersByID {
				if other != sess && !other.vipConflict && other.routeMode != core.RouteUnknown && other.routeMode != core.RouteUnreachable && now.Sub(other.lastPEXSent) >= 2*time.Second {
					t.sendPEXLocked(other, now, false)
				}
			}
		}
		notifyChange = true
	}
	canDirectPromote := !viaRelay && sess.directConfirmed && (sess.routeMode == core.RouteUnknown || sess.routeMode == core.RouteRelayed || sess.routeMode == core.RouteUnreachable)
	if canDirectPromote && sess.routeMode == core.RouteRelayed && sess.bypassed && now.Sub(sess.lastRouteSwitchAt) < routeHoldDownDur {
		canDirectPromote = false
	}
	if canDirectPromote {
		if sess.desc.InboundOpen {
			sess.routeMode = core.RouteDirect
		} else {
			sess.routeMode = core.RoutePunched
		}
		sess.relayViaID = ""
		sess.relayPath = nil
		sess.relayHops = 0
		sess.bypassed = false
		sess.degradedSince = time.Time{}
		sess.punchBurstUntil = time.Time{}
		sess.lastRouteSwitchAt = now
		t.log.Info("peer direct path established", "peer", sess.desc.PeerID, "mode", sess.routeMode, "endpoint", sess.endpoint.String())
		if sess.vipConflict && sess.suggestedVIP != "" {
			_ = t.sendVIPSuggestionLocked(sess, sess.suggestedVIP, sess.conflictReason)
		}
		if sess.vipConflict && sess.pendingSelfPEX {
			t.sendPEXLocked(sess, now, true)
		} else if !sess.vipConflict {
			t.sendPEXLocked(sess, now, sess.pendingSelfPEX)
			if len(t.peersByID) > 1 {
				t.broadcastPEXLocked(sess, now)
			}
			t.publishLSALocked(now)
			t.syncLSDBToPeerLocked(sess, now)
			if !sess.initPingRunning && t.runCtx != nil {
				sess.initPingRunning = true
				ctx := t.runCtx
				peerID := sess.desc.PeerID
				go t.probeInitialRTT(ctx, peerID)
			}
		}
		notifyChange = true
	} else if viaRelay && (sess.routeMode == core.RouteUnknown ||
		sess.routeMode == core.RouteUnreachable ||
		(sess.routeMode == core.RouteRelayed && (sess.relayViaID == "" || (prevHopID != "" && sess.relayViaID != prevHopID && !sess.bypassed))) ||
		((sess.routeMode == core.RouteDirect || sess.routeMode == core.RoutePunched) &&
			(sess.lastDirectSeenTime().IsZero() || now.Sub(sess.lastDirectSeenTime()) >= relayFallbackThresh))) {
		wasDirect := sess.routeMode == core.RouteDirect || sess.routeMode == core.RoutePunched
		selfID := t.selfPeerIDLocked()
		localDirect := t.collectLocalDirectLocked(now)
		sess.routeMode = core.RouteRelayed
		sess.bypassed = false
		sess.relaySwitchedAt = now
		sess.lastRouteSwitchAt = now
		sess.lastReprobe = now
		sess.lastProbeSent = now
		// Prefer the proven live incoming hop prevHopID so failovers (e.g. host offline) take effect in 1 RTT
		// even before the old dead relay expires locally!
		if plan, ok := t.router.ComputeBestPath(selfID, sess.desc.PeerID, localDirect, t.routingCfg.MaxRelayHops, now); ok && (prevHopID == "" || plan.NextHopID == prevHopID) {
			sess.relayViaID = plan.NextHopID
			sess.relayPath = plan.FullPath
			sess.relayHops = plan.RelayHops
		} else if prevHopID != "" {
			// Compute path constrained to prevHopID if available in LSDB, else use reverse-hint with MaxRelayHops TTL.
			onlyPrev := map[string]LinkMetric{}
			if lm, ok := localDirect[prevHopID]; ok {
				onlyPrev[prevHopID] = lm
			}
			if plan, ok := t.router.ComputeBestPath(selfID, sess.desc.PeerID, onlyPrev, t.routingCfg.MaxRelayHops, now); ok {
				sess.relayViaID = plan.NextHopID
				sess.relayPath = plan.FullPath
				sess.relayHops = plan.RelayHops
			} else {
				sess.relayViaID = prevHopID
				sess.relayPath = []string{selfID, prevHopID, sess.desc.PeerID}
				sess.relayHops = t.routingCfg.MaxRelayHops
				if sess.relayHops < 1 {
					sess.relayHops = 1
				}
			}
		}
		t.log.Info("adopted reverse relay path from incoming mesh frame",
			"peer", sess.desc.PeerID, "relay_via", sess.relayViaID, "hops", sess.relayHops)
		if wasDirect {
			t.publishLSALocked(now)
		}
		if sess.pendingSelfPEX {
			t.sendPEXLocked(sess, now, true)
		}
		notifyChange = true
	} else {
		if sess.pendingSelfPEX && sess.routeMode != core.RouteUnknown && sess.routeMode != core.RouteUnreachable {
			t.sendPEXLocked(sess, now, true)
		}
		if sess.vipConflict && sess.suggestedVIP != "" && now.Sub(sess.lastSuggestSent) >= 6*time.Second && sess.routeMode != core.RouteUnknown && sess.routeMode != core.RouteUnreachable {
			_ = t.sendVIPSuggestionLocked(sess, sess.suggestedVIP, sess.conflictReason)
		}
	}
	return notifyChange
}

func (t *PureIPv6Transport) selfPeerIDLocked() string {
	if t.localDesc.PeerID != "" {
		return t.localDesc.PeerID
	}
	return "_self"
}

func (t *PureIPv6Transport) publishLSALocked(now time.Time) {
	if !t.isStartedLocked() || t.localDesc.PeerID == "" {
		return
	}
	localDirect := t.collectLocalDirectLocked(now)
	ids := make([]string, 0, len(localDirect))
	for id := range localDirect {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	links := make([]LinkMetric, 0, len(ids))
	for _, id := range ids {
		links = append(links, localDirect[id])
	}
	t.lsaSeq++
	lsa := LinkStateAdv{
		From:  t.localDesc.PeerID,
		Seq:   t.lsaSeq,
		Links: links,
	}
	t.router.IngestLSA(lsa, now)
	body, err := json.Marshal(lsa)
	if err != nil || len(body) > 4096 {
		return
	}
	for _, s := range t.peersByID {
		if s.vipConflict {
			continue
		}
		if s.routeMode == core.RouteDirect || s.routeMode == core.RoutePunched {
			_ = t.sendEncryptedLocked(s, msgLinkState, body)
		}
	}
	t.lastLSASent = now
}

func (t *PureIPv6Transport) syncLSDBToPeerLocked(sess *peerSession, now time.Time) {
	if !t.isStartedLocked() || sess == nil || sess.vipConflict {
		return
	}
	selfID := t.localDesc.PeerID
	for _, lsa := range t.router.SnapshotLSAs(now) {
		if lsa.From == selfID || lsa.From == sess.desc.PeerID {
			continue
		}
		body, err := json.Marshal(lsa)
		if err != nil || len(body) > 4096 {
			continue
		}
		_ = t.sendEncryptedLocked(sess, msgLinkState, body)
	}
}

func (t *PureIPv6Transport) handleLinkState(sess *peerSession, body []byte) {
	if len(body) == 0 || len(body) > 4096 {
		return
	}
	var lsa LinkStateAdv
	if err := json.Unmarshal(body, &lsa); err != nil || lsa.From == "" || lsa.Seq == 0 {
		return
	}
	now := time.Now()
	t.mu.Lock()
	sess.supportsRoutedRelay = true
	selfID := t.localDesc.PeerID
	t.mu.Unlock()
	if lsa.From == selfID {
		return
	}
	if !t.router.IngestLSA(lsa, now) {
		return
	}
	// Flood once to all other direct/punched neighbors so the full mesh converges within milliseconds.
	t.mu.Lock()
	for id, other := range t.peersByID {
		if other == sess || id == lsa.From || other.vipConflict {
			continue
		}
		if other.routeMode == core.RouteDirect || other.routeMode == core.RoutePunched {
			_ = t.sendEncryptedLocked(other, msgLinkState, body)
		}
	}
	t.mu.Unlock()
	t.notifyPeersChanged()
}

type punchSyncMsg struct {
	DelayMs int `json:"d"`
}

func (t *PureIPv6Transport) startSyncPunchLocked(s *peerSession, now time.Time) {
	if s.routeMode != core.RouteRelayed || s.relayViaID == "" {
		return
	}
	body, err := json.Marshal(punchSyncMsg{DelayMs: 120})
	if err == nil {
		_ = t.sendEncryptedLocked(s, msgPunchSync, body)
	}
	s.lastPunchSyncSent = now
	s.lastReprobe = now
	s.punchBurstUntil = now.Add(3 * time.Second)
	t.sendControlLocked(s, msgPunch, makePunchPayload(s))
}

func (t *PureIPv6Transport) handlePunchSync(sess *peerSession, body []byte) {
	var msg punchSyncMsg
	_ = json.Unmarshal(body, &msg)
	now := time.Now()
	t.mu.Lock()
	sess.supportsRoutedRelay = true
	sess.punchBurstUntil = now.Add(3 * time.Second)
	t.sendControlLocked(sess, msgPunch, makePunchPayload(sess))
	t.maybeDialPeerTCPLocked(sess, now)
	t.mu.Unlock()
}

func (t *PureIPv6Transport) probeInitialRTT(ctx context.Context, peerID string) {
	defer func() {
		t.mu.Lock()
		if s, ok := t.peersByID[peerID]; ok {
			s.initPingRunning = false
		}
		t.mu.Unlock()
	}()
	timer := time.NewTimer(80 * time.Millisecond)
	select {
	case <-timer.C:
	case <-ctx.Done():
		timer.Stop()
		return
	}
	if rep, err := t.PingPeer(ctx, peerID, 2); err == nil && rep.Received > 0 {
		t.mu.Lock()
		t.publishLSALocked(time.Now())
		t.mu.Unlock()
		t.notifyPeersChanged()
	}
}

func (t *PureIPv6Transport) handleRawFrame(pkt []byte, remoteAP netip.AddrPort, prevHopID string, depth int) {
	t.handleRawFrameWithOrigin(pkt, remoteAP, prevHopID, depth, false)
}

func (t *PureIPv6Transport) handleRawFrameWithOrigin(pkt []byte, remoteAP netip.AddrPort, prevHopID string, depth int, fromTCP bool) {
	if depth > 1 {
		return
	}
	t.mu.RLock()
	localPub := t.localPub
	t.mu.RUnlock()

	senderTag, counter, aad, ct, err := UnmaskHeader(pkt, localPub)
	if err != nil {
		return
	}

	t.mu.RLock()
	sess := t.byTag[senderTag]
	dropDirect := prevHopID == "" && ((t.testDropDirect != nil && t.testDropDirect[senderTag]) ||
		(!fromTCP && t.testDropUDP != nil && t.testDropUDP[senderTag]))
	t.mu.RUnlock()
	if dropDirect || sess == nil || sess.crypto == nil {
		return
	}

	plain, err := sess.crypto.OpenInPlace(counter, aad, ct)
	if err != nil || len(plain) < 1 {
		t.log.Debug("drop unauthenticated packet", "sender_tag", fmt.Sprintf("%x", senderTag), "err", err)
		return
	}
	t.dispatchVerifiedFrame(sess, plain, len(pkt), remoteAP, prevHopID, depth, fromTCP)
}

func (t *PureIPv6Transport) dispatchVerifiedFrame(sess *peerSession, plain []byte, pktLen int, remoteAP netip.AddrPort, prevHopID string, depth int, fromTCP bool) {
	t.mu.RLock()
	localTag := t.localTag
	cb := t.onInbound
	bulkCtrlCb := t.onBulkCtrl
	bulkDataCb := t.onBulkData
	t.mu.RUnlock()

	msgType := plain[0]
	body := plain[1:]

	now := time.Now()
	sess.recordRx(pktLen, now)
	if prevHopID == "" {
		sess.lastDirectSeenNs.Store(now.UnixNano())
		if fromTCP {
			sess.lastTCPSeenNs.Store(now.UnixNano())
		} else {
			sess.lastDirectUDPSeenNs.Store(now.UnixNano())
			if remoteAP.IsValid() && remoteAP.Addr().Is4() {
				sess.lastLANSeenNs.Store(now.UnixNano())
			}
		}
	} else {
		t.router.RecordReverseHint(sess.desc.PeerID, prevHopID, now)
		t.router.ClearNextHopFailed(sess.desc.PeerID, prevHopID)
	}

	bidirProof := prevHopID == "" && (msgType == msgPunchAck || msgType == msgPingAck)
	t.mu.RLock()
	needSlowPath := t.needsFrameTransitionLocked(sess, remoteAP, prevHopID, bidirProof, now)
	t.mu.RUnlock()

	notifyChange := false
	if needSlowPath {
		t.mu.Lock()
		notifyChange = t.applyFrameTransitionLocked(sess, remoteAP, prevHopID, bidirProof, now)
		t.mu.Unlock()
	}

	if notifyChange {
		t.notifyPeersChanged()
	}

	switch msgType {
	case msgPunch:
		coreBytes, err := UnpackControlWithPadding(body, 12)
		if err != nil {
			return
		}
		t.mu.RLock()
		conn := t.conn
		lanConn := t.lanConn
		ep := sess.endpoint
		sc := sess.crypto
		pub := sess.pubKey
		needBidirProbe := prevHopID == "" && !sess.directConfirmed && !sess.vipConflict
		lastPunch := sess.lastPunchSent
		tcpPC := sess.tcpConn
		preferTCP := fromTCP && tcpPC != nil && !tcpPC.closed.Load()
		t.mu.RUnlock()
		if preferTCP && sc != nil {
			ackPayload := PackControlWithPadding(coreBytes)
			bufPtr := txFramePool.Get().(*[8192]byte)
			ackFrame := SealInto(bufPtr[:0], sc, msgPunchAck, localTag, pub, 0, false, ackPayload)
			if tcpPC.sendFrame(ackFrame, true) {
				sess.recordTx(len(ackFrame), time.Now())
			}
			txFramePool.Put(bufPtr)
			if needBidirProbe && (lastPunch.IsZero() || now.Sub(lastPunch) >= 120*time.Millisecond) {
				t.mu.Lock()
				if !sess.directConfirmed && (sess.lastPunchSent.IsZero() || now.Sub(sess.lastPunchSent) >= 120*time.Millisecond) {
					punchPayload := makePunchPayload(sess)
					sess.lastPunchSent = now
					t.mu.Unlock()
					pBuf := txFramePool.Get().(*[8192]byte)
					punchFrame := SealInto(pBuf[:0], sc, msgPunch, localTag, pub, 0, false, punchPayload)
					if tcpPC.sendFrame(punchFrame, true) {
						sess.recordTx(len(punchFrame), time.Now())
					}
					txFramePool.Put(pBuf)
				} else {
					t.mu.Unlock()
				}
			}
			return
		}
		replyEP := ep
		if prevHopID == "" && remoteAP.IsValid() {
			replyEP = remoteAP
		}
		if (conn != nil || lanConn != nil) && sc != nil && replyEP.IsValid() {
			ackPayload := PackControlWithPadding(coreBytes)
			bufPtr := txFramePool.Get().(*[8192]byte)
			ackFrame := SealInto(bufPtr[:0], sc, msgPunchAck, localTag, pub, 0, false, ackPayload)
			n, err := writeFrameToAddr(conn, lanConn, ackFrame, replyEP)
			txFramePool.Put(bufPtr)
			if err == nil {
				sess.recordTx(n, time.Now())
			}
			// While bidirectional direct proof (msgPunchAck/msgPingAck) is not yet observed,
			// immediately fire our own msgPunch back to replyEP so symmetric pairs confirm in 1 RTT
			// without falsely reporting one-way packets as RoutePunched.
			if needBidirProbe && (lastPunch.IsZero() || now.Sub(lastPunch) >= 120*time.Millisecond) {
				t.mu.Lock()
				if !sess.directConfirmed && (sess.lastPunchSent.IsZero() || now.Sub(sess.lastPunchSent) >= 120*time.Millisecond) {
					punchPayload := makePunchPayload(sess)
					sess.lastPunchSent = now
					t.mu.Unlock()
					pBuf := txFramePool.Get().(*[8192]byte)
					punchFrame := SealInto(pBuf[:0], sc, msgPunch, localTag, pub, 0, false, punchPayload)
					pn, pErr := writeFrameToAddr(conn, lanConn, punchFrame, replyEP)
					txFramePool.Put(pBuf)
					if pErr == nil {
						sess.recordTx(pn, time.Now())
					}
				} else {
					t.mu.Unlock()
				}
			}
		}
	case msgPunchAck:
		coreBytes, err := UnpackControlWithPadding(body, 12)
		if err != nil {
			return
		}
		sentNs := int64(binary.BigEndian.Uint64(coreBytes[0:8]))
		rtt := float64(time.Now().UnixNano()-sentNs) / float64(time.Millisecond)
		if rtt >= 0 && rtt < 5000 {
			t.mu.Lock()
			if rtt < 1500 {
				if sess.rttMs == 0 {
					sess.rttMs = rtt
					sess.rttVarMs = rtt / 2.0
				} else {
					diff := math.Abs(rtt - sess.rttMs)
					sess.rttVarMs = sess.rttVarMs*0.75 + diff*0.25
					sess.rttMs = sess.rttMs*0.875 + rtt*0.125
				}
			}
			sess.punchAcked++
			if sess.punchSent > 0 {
				loss := (1.0 - float64(sess.punchAcked)/float64(sess.punchSent)) * 100
				if loss < 0 {
					loss = 0
				}
				sess.lossPct = loss
			}
			t.mu.Unlock()
		}
	case msgKeepalive:
		_, _ = UnpackControlWithPadding(body, 4)
	case msgPingProbe:
		tok, err := UnpackControlWithPadding(body, 8)
		if err != nil {
			return
		}
		_ = t.sendEncryptedToSession(sess, msgPingAck, PackControlWithPadding(tok))
	case msgPingAck:
		tok, err := UnpackControlWithPadding(body, 8)
		if err != nil {
			return
		}
		token := binary.BigEndian.Uint64(tok)
		nowTs := time.Now()
		t.pingMu.Lock()
		ch := t.pendingPings[token]
		t.pingMu.Unlock()
		if ch != nil {
			select {
			case ch <- nowTs:
			default:
			}
		}
	case msgPeerExchange:
		t.handlePeerExchange(body)
	case msgMatrixRequest:
		t.handleMatrixRequest(sess, body)
	case msgMatrixAck:
	case msgMatrixReport:
		t.handleMatrixReport(sess, body)
	case msgVIPSuggest:
		t.handleVIPSuggest(sess, body)
	case msgPunchSync:
		t.handlePunchSync(sess, body)
	case msgLinkState:
		t.handleLinkState(sess, body)
	case msgBulkCtrl:
		if bulkCtrlCb != nil {
			cp := append([]byte(nil), body...)
			bulkCtrlCb(sess.desc.PeerID, cp)
		}
	case msgBulkData:
		if bulkDataCb != nil {
			cp := append([]byte(nil), body...)
			bulkDataCb(sess.desc.PeerID, cp)
		}
	case msgRoutedRelay:
		if len(body) < 1+8+wireHeaderLen+1+16 {
			return
		}
		t.mu.Lock()
		sess.supportsRoutedRelay = true
		t.mu.Unlock()

		ttl := body[0]
		if ttl == 0 || ttl > 3 {
			return
		}
		var targetTag PeerTag
		copy(targetTag[:], body[1:9])
		inner := body[9:]
		if targetTag == localTag {
			t.handleRawFrame(inner, netip.AddrPort{}, sess.desc.PeerID, depth+1)
			return
		}
		t.forwardRelayedFrame(sess.desc.PeerID, targetTag, ttl, inner, now, true)
	case msgRelayEnvelope:
		if len(body) < 8+wireHeaderLen+1+16 {
			return
		}
		var targetTag PeerTag
		copy(targetTag[:], body[0:8])
		inner := body[8:]
		if targetTag == localTag {
			t.handleRawFrame(inner, netip.AddrPort{}, sess.desc.PeerID, depth+1)
			return
		}
		t.forwardRelayedFrame(sess.desc.PeerID, targetTag, 1, inner, now, false)
	case msgData:
		full, complete, timeouts := sess.reasm.Feed(body)
		if timeouts > 0 && t.hub.Tap != nil {
			for i := 0; i < timeouts; i++ {
				t.hub.Tap.AddFragmentTimeout()
			}
		}
		if complete {
			if len(body) > 0 && body[0] == 0x01 && t.hub.Tap != nil {
				t.hub.Tap.AddFragmentReassembled()
			}
			if cb != nil {
				cb(sess.desc.PeerID, sess.desc.VirtualIP, full)
			}
		}
	}
}

func (t *PureIPv6Transport) forwardRelayedFrame(fromPeerID string, targetTag PeerTag, ttl uint8, inner []byte, now time.Time, routedCapable bool) {
	// Control frames (<=256B) bypass the relay rate limiter so keepalive/LSA/ping/punchSync never starve.
	if len(inner) > 256 && t.relayLimiter != nil && !t.relayLimiter.Allow(len(inner), now) {
		return
	}

	t.mu.RLock()
	if !t.routingCfg.AllowRelay || !t.isStartedLocked() || len(t.peersByID) > maxPeersPerRoom {
		t.mu.RUnlock()
		return
	}
	conn := t.conn
	lanConn := t.lanConn
	localTag := t.localTag
	selfID := t.selfPeerIDLocked()
	targetSess := t.byTag[targetTag]
	if targetSess == nil || targetSess.vipConflict || targetSess.desc.PeerID == fromPeerID {
		t.mu.RUnlock()
		return
	}

	targetDirect := (targetSess.routeMode == core.RouteDirect || targetSess.routeMode == core.RoutePunched) &&
		!targetSess.lastSeenTime().IsZero() && now.Sub(targetSess.lastSeenTime()) < peerLostThresh

	var nextSess *peerSession
	var nextTTL uint8
	var useRouted bool

	if targetDirect {
		nextSess = targetSess
		nextTTL = 1
		useRouted = routedCapable && targetSess.supportsRoutedRelay
	} else if ttl > 1 {
		localDirect := t.collectLocalDirectLocked(now)
		delete(localDirect, fromPeerID)
		if plan, ok := t.router.ComputeBestPath(selfID, targetSess.desc.PeerID, localDirect, int(ttl-1), now); ok && plan.NextHopID != fromPeerID {
			if nh := t.peersByID[plan.NextHopID]; nh != nil && !nh.vipConflict {
				nextSess = nh
				nextTTL = ttl - 1
				useRouted = true
			}
		}
	}

	var nextCrypto *SessionCrypto
	var nextPub [32]byte
	var nextEP netip.AddrPort
	var nextTCP *peerTCPConn
	if nextSess != nil {
		nextCrypto = nextSess.crypto
		nextPub = nextSess.pubKey
		nextEP = nextSess.endpoint
		nextTCP, _ = t.chooseTCPConnForSessionLocked(nextSess, now)
	}
	t.mu.RUnlock()

	if nextSess == nil || nextCrypto == nil || (!nextEP.IsValid() && nextTCP == nil) {
		return
	}

	fwdPtr := txFramePool.Get().(*[8192]byte)
	var fwd []byte
	if useRouted {
		fwd = SealRoutedRelayInto(fwdPtr[:0], nextCrypto, localTag, nextPub, nextTTL, targetTag, inner)
	} else {
		fwd = SealRelayInto(fwdPtr[:0], nextCrypto, localTag, nextPub, targetTag, inner)
	}
	if nextTCP != nil {
		ok := nextTCP.sendFrame(fwd, len(inner) <= 256)
		n := len(fwd)
		txFramePool.Put(fwdPtr)
		if ok {
			nextSess.recordTx(n, time.Now())
		}
		return
	}
	n, err := writeFrameToAddr(conn, lanConn, fwd, nextEP)
	txFramePool.Put(fwdPtr)
	if err == nil {
		nextSess.recordTx(n, time.Now())
	}
}

func jitterMs(maxJitter int) time.Duration {
	if maxJitter <= 0 {
		return 0
	}
	var b [1]byte
	_, _ = rand.Read(b[:])
	return time.Duration(int(b[0])%maxJitter) * time.Millisecond
}

func (t *PureIPv6Transport) maintenanceLoop(ctx context.Context) {
	timer := time.NewTimer(punchTickInterval)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-timer.C:
			t.tickMaintenance(now)
			timer.Reset(punchTickInterval + jitterMs(30))
		}
	}
}

func (t *PureIPv6Transport) emitIdleKeepaliveAndPEXLocked(s *peerSession, peerTotal int, idleThresh time.Duration, now time.Time) {
	// Suppress redundant keepalive while game traffic is actively flowing.
	if now.Sub(s.lastSentTime()) >= idleThresh {
		var nonceTag [4]byte
		_, _ = rand.Read(nonceTag[:])
		if s.routeMode == core.RouteRelayed {
			_ = t.sendEncryptedLocked(s, msgKeepalive, PackControlWithPadding(nonceTag[:]))
		} else {
			t.sendControlLocked(s, msgKeepalive, PackControlWithPadding(nonceTag[:]))
		}
	}
	if peerTotal > 1 && now.Sub(s.lastPEXSent) >= 14*time.Second {
		t.sendPEXLocked(s, now, false)
	}
	if s.vipConflict && s.suggestedVIP != "" && now.Sub(s.lastSuggestSent) >= 8*time.Second {
		_ = t.sendVIPSuggestionLocked(s, s.suggestedVIP, s.conflictReason)
	}
}

func (t *PureIPv6Transport) switchToRelayOrRepunchLocked(s *peerSession, now time.Time, reason string) bool {
	selfID := t.selfPeerIDLocked()
	localDirect := t.collectLocalDirectLocked(now)
	s.directConfirmed = false
	if plan, ok := t.router.ComputeBestPath(selfID, s.desc.PeerID, localDirect, t.routingCfg.MaxRelayHops, now); ok {
		s.routeMode = core.RouteRelayed
		s.relayViaID = plan.NextHopID
		s.relayPath = plan.FullPath
		s.relayHops = plan.RelayHops
		s.bypassed = false
		s.relaySwitchedAt = now
		s.lastRouteSwitchAt = now
		s.lastReprobe = now
		s.lastProbeSent = now
		s.degradedSince = time.Time{}
		var nonceTag [4]byte
		_, _ = rand.Read(nonceTag[:])
		_ = t.sendEncryptedLocked(s, msgKeepalive, PackControlWithPadding(nonceTag[:]))
		t.log.Warn(reason+"; switching to mesh relay",
			"peer", s.desc.PeerID, "relay_via", plan.NextHopID, "hops", plan.RelayHops, "path", plan.FullPath)
		return true
	}
	s.routeMode = core.RouteUnknown
	s.relayViaID = ""
	s.relayPath = nil
	s.relayHops = 0
	s.bypassed = false
	s.degradedSince = time.Time{}
	s.punchStartedAt = now
	s.lastRouteSwitchAt = now
	t.log.Warn(reason+"; no relay candidate, returning to punch probe", "peer", s.desc.PeerID)
	return false
}

func (t *PureIPv6Transport) tickMaintenance(now time.Time) {
	notify := false
	t.mu.Lock()

	peerTotal := len(t.peersByID)
	if t.isStartedLocked() && peerTotal > 0 && (t.lastLSASent.IsZero() || now.Sub(t.lastLSASent) >= lsaInterval) {
		t.publishLSALocked(now)
	}

	selfID := t.selfPeerIDLocked()
	for _, s := range t.peersByID {
		switch s.routeMode {
		case core.RouteUnknown:
			elapsed := now.Sub(s.punchStartedAt)
			directCapable := t.canDirectReachLocked(s)
			if elapsed > punchCircuitBreaker {
				localDirect := t.collectLocalDirectLocked(now)
				if plan, ok := t.router.ComputeBestPath(selfID, s.desc.PeerID, localDirect, t.routingCfg.MaxRelayHops, now); ok {
					s.routeMode = core.RouteRelayed
					s.relayViaID = plan.NextHopID
					s.relayPath = plan.FullPath
					s.relayHops = plan.RelayHops
					s.bypassed = false
					s.relaySwitchedAt = now
					s.lastRouteSwitchAt = now
					s.lastReprobe = now
					s.lastProbeSent = now
					t.log.Warn("punch timeout; using decentralized mesh relay",
						"peer", s.desc.PeerID, "relay_via", plan.NextHopID, "hops", plan.RelayHops)
					notify = true
				} else {
					s.routeMode = core.RouteUnreachable
					s.directConfirmed = false
					t.log.Warn("punch circuit breaker tripped (120s); halting probes to avoid scanner behavior",
						"peer", s.desc.PeerID,
						"endpoint", s.endpoint.String(),
						"rx_pkts", s.rxPkts.Load(),
						"tx_pkts", s.txPkts.Load(),
						"one_way_rx", !s.lastDirectSeenTime().IsZero(),
					)
					notify = true
				}
				continue
			}
			if !s.directConfirmed && !s.loggedOneWayWarn && !s.lastDirectSeenTime().IsZero() && elapsed >= 2*time.Second {
				s.loggedOneWayWarn = true
				t.log.Warn("asymmetric one-way direct path detected; peer packets arrive but ACKs never return",
					"peer", s.desc.PeerID,
					"endpoint", s.endpoint.String(),
					"rx_pkts", s.rxPkts.Load(),
					"tx_pkts", s.txPkts.Load(),
				)
				notify = true
			}
			fbThresh := relayFallbackThresh
			if !directCapable {
				// LAN-only client <-> remote IPv6 peer: skip direct wait and adopt LAN Anchor single-egress immediately.
				fbThresh = 0
			} else if s.sameCarrierPool {
				// Same cellular IPv6 pool UE-to-UE isolation: shorten relay fallback from 5s to 2.5s.
				fbThresh = samePoolFallbackThresh
			}
			if elapsed >= fbThresh {
				localDirect := t.collectLocalDirectLocked(now)
				if plan, ok := t.router.ComputeBestPath(selfID, s.desc.PeerID, localDirect, t.routingCfg.MaxRelayHops, now); ok {
					s.routeMode = core.RouteRelayed
					s.relayViaID = plan.NextHopID
					s.relayPath = plan.FullPath
					s.relayHops = plan.RelayHops
					s.bypassed = false
					s.relaySwitchedAt = now
					s.lastRouteSwitchAt = now
					s.lastReprobe = now
					s.lastProbeSent = now
					var nonceTag [4]byte
					_, _ = rand.Read(nonceTag[:])
					_ = t.sendEncryptedLocked(s, msgKeepalive, PackControlWithPadding(nonceTag[:]))
					reason := "direct/punch slow; switching to decentralized mesh relay"
					if !directCapable {
						reason = "adopting LAN anchor single-egress mesh relay"
					} else if s.sameCarrierPool {
						reason = "same-carrier cellular pool isolation; fast-switching to mesh relay"
					}
					t.log.Warn(reason,
						"peer", s.desc.PeerID, "relay_via", plan.NextHopID, "hops", plan.RelayHops, "same_carrier_pool", s.sameCarrierPool)
					notify = true
					continue
				}
			}
			if !directCapable {
				continue
			}
			t.maybeDialPeerTCPLocked(s, now)
			if !s.punchBurstUntil.IsZero() && now.Before(s.punchBurstUntil) {
				if s.lastPunchSent.IsZero() || now.Sub(s.lastPunchSent) >= 200*time.Millisecond {
					t.sendControlLocked(s, msgPunch, makePunchPayload(s))
				}
			} else if elapsed <= punchFastDuration {
				if s.lastPunchSent.IsZero() || now.Sub(s.lastPunchSent) >= punchFastInterval {
					t.sendControlLocked(s, msgPunch, makePunchPayload(s))
				}
			} else if elapsed <= punchBurstDuration {
				if s.lastPunchSent.IsZero() || now.Sub(s.lastPunchSent) >= punchMedInterval {
					t.sendControlLocked(s, msgPunch, makePunchPayload(s))
				}
			} else if now.Sub(s.lastSentTime()) >= punchSlowInterval {
				t.sendControlLocked(s, msgPunch, makePunchPayload(s))
			}

		case core.RoutePunched, core.RouteDirect:
			if core.NormalizeTransportProto(t.routingCfg.TransportProto) == "tcp" && !s.hasLiveTCP() {
				t.maybeDialPeerTCPLocked(s, now)
			}
			idleThresh := steadyKeepalive
			if s.routeMode == core.RoutePunched {
				idleThresh = punchKeepalive
			}
			t.emitIdleKeepaliveAndPEXLocked(s, peerTotal, idleThresh, now)

			lastSeen := s.lastDirectSeenTime()
			if lastSeen.IsZero() {
				lastSeen = s.lastSeenTime()
			}
			// Active bidirectional liveness probe before timeout so idle links never falsely drop.
			if !lastSeen.IsZero() && now.Sub(lastSeen) >= peerProbeThresh && now.Sub(s.lastProbeSent) >= 3*time.Second {
				s.lastProbeSent = now
				t.sendControlLocked(s, msgPunch, makePunchPayload(s))
			}

			// Optional congestion bypass (disabled by default): probe RTT/loss and detour if sustained degradation.
			if t.routingCfg.AutoBypassDegraded && !s.vipConflict && now.Sub(s.lastRouteSwitchAt) >= routeHoldDownDur {
				if s.lastProbeSent.IsZero() || now.Sub(s.lastProbeSent) >= degradedProbeInterval {
					s.lastProbeSent = now
					t.sendControlLocked(s, msgPunch, makePunchPayload(s))
				}
				localDirect := t.collectLocalDirectLocked(now)
				if plan, ok := t.router.ComputeBestPath(selfID, s.desc.PeerID, localDirect, t.routingCfg.MaxRelayHops, now); ok &&
					ShouldBypassDegraded(LinkMetric{PeerID: s.desc.PeerID, RTTMs: s.rttMs, LossPct: s.lossPct}, plan) {
					if s.degradedSince.IsZero() {
						s.degradedSince = now
					} else if now.Sub(s.degradedSince) >= degradedSustainDur {
						s.routeMode = core.RouteRelayed
						s.directConfirmed = false
						s.relayViaID = plan.NextHopID
						s.relayPath = plan.FullPath
						s.relayHops = plan.RelayHops
						s.bypassed = true
						s.relaySwitchedAt = now
						s.lastRouteSwitchAt = now
						s.lastReprobe = now
						s.degradedSince = time.Time{}
						t.log.Info("bypassing degraded direct link via faster mesh relay",
							"peer", s.desc.PeerID, "direct_rtt", s.rttMs, "direct_loss", s.lossPct,
							"relay_via", plan.NextHopID, "est_rtt", plan.EstRTTMs)
						notify = true
						continue
					}
				} else {
					s.degradedSince = time.Time{}
				}
			}

			if !lastSeen.IsZero() && now.Sub(lastSeen) > peerLostThresh {
				reason := "direct path stale"
				if s.routeMode == core.RoutePunched {
					reason = "punched path expired"
				}
				t.switchToRelayOrRepunchLocked(s, now, reason)
				t.publishLSALocked(now)
				notify = true
			}

		case core.RouteRelayed:
			t.emitIdleKeepaliveAndPEXLocked(s, peerTotal, steadyKeepalive, now)

			refTime := s.lastSeenTime()
			if s.relaySwitchedAt.After(refTime) {
				refTime = s.relaySwitchedAt
			}
			// Bidirectional liveness probe over the active relay tunnel so idle relayed links stay fresh.
			if !refTime.IsZero() && now.Sub(refTime) >= peerProbeThresh && now.Sub(s.lastProbeSent) >= 4*time.Second {
				s.lastProbeSent = now
				var tok [8]byte
				_, _ = rand.Read(tok[:])
				_ = t.sendEncryptedLocked(s, msgPingProbe, PackControlWithPadding(tok[:]))
			}

			// Make-before-break recovery via synchronized hole-punching over the relay channel.
			// Skip direct reprobes when sockets/families cannot reach directly (LAN-only <-> remote IPv6),
			// and throttle reprobes to 60s when both peers sit inside the same isolated cellular IPv6 pool.
			if t.canDirectReachLocked(s) && (!s.bypassed || now.Sub(s.lastRouteSwitchAt) >= routeHoldDownDur) {
				t.maybeDialPeerTCPLocked(s, now)
				reprobeInt := relayReprobeInterval
				if s.sameCarrierPool {
					reprobeInt = samePoolReprobeInt
				}
				if !s.punchBurstUntil.IsZero() && now.Before(s.punchBurstUntil) {
					if s.lastPunchSent.IsZero() || now.Sub(s.lastPunchSent) >= 200*time.Millisecond {
						t.sendControlLocked(s, msgPunch, makePunchPayload(s))
					}
				} else if s.lastReprobe.IsZero() || now.Sub(s.lastReprobe) >= reprobeInt {
					t.startSyncPunchLocked(s, now)
				}
			}

			relayAlive := false
			if rp := t.peersByID[s.relayViaID]; rp != nil && !rp.vipConflict &&
				(rp.routeMode == core.RouteDirect || rp.routeMode == core.RoutePunched) {
				if rSeen := rp.lastSeenTime(); !rSeen.IsZero() && now.Sub(rSeen) < peerLostThresh {
					relayAlive = true
				}
			}
			targetStale := !refTime.IsZero() && now.Sub(refTime) > peerLostThresh
			if !relayAlive || targetStale {
				failedHop := s.relayViaID
				t.router.MarkNextHopFailed(s.desc.PeerID, failedHop, now)
				t.switchToRelayOrRepunchLocked(s, now, "relay path degraded")
				notify = true
			}

		case core.RouteUnreachable:
			// Circuit breaker open: stay silent on direct UDP, but adopt a mesh relay if LSDB reveals one.
			localDirect := t.collectLocalDirectLocked(now)
			if plan, ok := t.router.ComputeBestPath(selfID, s.desc.PeerID, localDirect, t.routingCfg.MaxRelayHops, now); ok {
				s.routeMode = core.RouteRelayed
				s.relayViaID = plan.NextHopID
				s.relayPath = plan.FullPath
				s.relayHops = plan.RelayHops
				s.bypassed = false
				s.relaySwitchedAt = now
				s.lastRouteSwitchAt = now
				s.lastReprobe = now
				s.lastProbeSent = now
				t.log.Info("recovered unreachable peer via decentralized mesh relay",
					"peer", s.desc.PeerID, "relay_via", plan.NextHopID, "hops", plan.RelayHops)
				notify = true
			}
		}
	}
	t.mu.Unlock()
	if notify {
		t.notifyPeersChanged()
	}
}

// Peers returns current peer descriptors and telemetry snapshots.
func (t *PureIPv6Transport) Peers() []core.PeerInfo {
	t.mu.RLock()
	defer t.mu.RUnlock()
	now := time.Now()
	out := make([]core.PeerInfo, 0, len(t.peersByID))
	for _, s := range t.peersByID {
		var pathCopy []string
		if len(s.relayPath) > 0 {
			pathCopy = append([]string(nil), s.relayPath...)
		}
		tk, diagCode, diagHint := t.computePeerDiagLocked(s, now)
		out = append(out, core.PeerInfo{
			PeerDescriptor: s.desc,
			Telemetry: core.PeerTelemetry{
				PeerID:          s.desc.PeerID,
				RouteMode:       s.routeMode,
				RelayVia:        s.relayViaID,
				RelayHops:       s.relayHops,
				RelayPath:       pathCopy,
				Bypassed:        s.bypassed,
				Endpoint:        s.endpoint.String(),
				RTTMs:           s.rttMs,
				RTTVarMs:        s.rttVarMs,
				LossPct:         s.lossPct,
				TxPackets:       s.txPkts.Load(),
				RxPackets:       s.rxPkts.Load(),
				TxBytes:         s.txBytes.Load(),
				RxBytes:         s.rxBytes.Load(),
				LastSeen:        s.lastSeenTime(),
				AddedAt:         s.addedAt,
				VIPConflict:     s.vipConflict,
				SuggestedVIP:    s.suggestedVIP,
				ConflictReason:  s.conflictReason,
				TransportKind:   tk,
				SameLAN:         s.sameLAN,
				SameCarrierPool: s.sameCarrierPool,
				DiagCode:        diagCode,
				DiagHint:        diagHint,
			},
		})
	}
	return out
}

// Close shuts down the UDP sockets and maintenance loops while keeping cached peer list intact.
func (t *PureIPv6Transport) Close() error {
	var closeTCPs []*peerTCPConn
	t.mu.Lock()
	cancel := t.cancel
	readCancel := t.readCancel
	conn := t.conn
	tcpLn := t.tcpListener
	lanConn := t.lanConn
	for _, s := range t.peersByID {
		if s.tcpConn != nil {
			closeTCPs = append(closeTCPs, s.tcpConn)
			s.tcpConn = nil
		}
		s.tcpDialing = false
	}
	t.cancel = nil
	t.readCancel = nil
	t.runCtx = nil
	t.conn = nil
	t.tcpListener = nil
	t.lanConn = nil
	t.lanPort = 0
	t.mu.Unlock()

	if readCancel != nil {
		readCancel()
	}
	if cancel != nil {
		cancel()
	}
	var closeErr error
	for _, pc := range closeTCPs {
		pc.close()
	}
	if tcpLn != nil {
		if err := tcpLn.Close(); err != nil && closeErr == nil {
			closeErr = err
		}
	}
	if lanConn != nil {
		if err := lanConn.Close(); err != nil {
			closeErr = err
		}
	}
	if conn != nil {
		if err := conn.Close(); err != nil && closeErr == nil {
			closeErr = err
		}
	}
	t.wg.Wait()
	return closeErr
}
