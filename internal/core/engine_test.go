package core

import (
	"context"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"v6_4each/internal/obs"
)

type stubProbe struct{ rep SelfProbeReport }

func (s stubProbe) InspectLocal(context.Context, uint16) (SelfProbeReport, error) { return s.rep, nil }
func (s stubProbe) DetectConflicts(context.Context) (ConflictReport, error) {
	return s.rep.Conflicts, nil
}
func (s stubProbe) ResolveAAAA(context.Context, string, netip.Addr) ([]netip.Addr, error) {
	return nil, nil
}

type stubGames struct{ list []GameProfile }

func (g stubGames) List() []GameProfile { return g.list }
func (g stubGames) Get(id string) (GameProfile, bool) {
	for _, p := range g.list {
		if p.ID == id {
			return p, true
		}
	}
	return GameProfile{}, false
}
func (g stubGames) Upsert(GameProfile) error { return nil }

type stubTransport struct {
	peers       map[string]PeerInfo
	cb          func(string, netip.Addr, []byte)
	lastGame    string
	announceCnt int
}

func (t *stubTransport) Start(context.Context, netip.Addr, uint16, [32]byte, PeerDescriptor) error {
	return nil
}
func (t *stubTransport) Rebind(_ context.Context, _ netip.Addr, listenPort uint16) (uint16, error) {
	if listenPort == 0 {
		return 41234, nil
	}
	return listenPort, nil
}
func (t *stubTransport) BoundPort() uint16 { return 41234 }
func (t *stubTransport) UpsertPeer(d PeerDescriptor) error {
	if t.peers == nil {
		t.peers = make(map[string]PeerInfo)
	}
	t.peers[d.PeerID] = PeerInfo{PeerDescriptor: d}
	return nil
}
func (t *stubTransport) UpsertPeerPendingVIP(d PeerDescriptor, suggestedVIP, reason string) error {
	if t.peers == nil {
		t.peers = make(map[string]PeerInfo)
	}
	t.peers[d.PeerID] = PeerInfo{
		PeerDescriptor: d,
		Telemetry: PeerTelemetry{
			PeerID:         d.PeerID,
			VIPConflict:    true,
			SuggestedVIP:   suggestedVIP,
			ConflictReason: reason,
		},
	}
	return nil
}
func (t *stubTransport) LocalVIPConflict(candidate netip.Addr) (string, bool) {
	for id, p := range t.peers {
		if !p.Telemetry.VIPConflict && p.VirtualIP == candidate {
			return id, true
		}
	}
	return "", false
}
func (t *stubTransport) UpdateLocalGame(g string)                             { t.lastGame = g }
func (t *stubTransport) AnnounceSelf() error                                    { t.announceCnt++; return nil }
func (t *stubTransport) RemovePeer(id string) error                             { delete(t.peers, id); return nil }
func (t *stubTransport) SendUnicast(netip.Addr, []byte) error                   { return nil }
func (t *stubTransport) SendBroadcast([]byte) error                             { return nil }
func (t *stubTransport) OnInboundPacket(fn func(string, netip.Addr, []byte))   { t.cb = fn }
func (t *stubTransport) OnPeersChanged(func())                                  {}
func (t *stubTransport) Peers() []PeerInfo {
	out := make([]PeerInfo, 0, len(t.peers))
	for _, p := range t.peers {
		out = append(out, p)
	}
	return out
}
func (t *stubTransport) TriggerPunch(string) error                                         { return nil }
func (t *stubTransport) PingPeer(_ context.Context, peerID string, count int) (PeerPingReport, error) {
	return PeerPingReport{PeerID: peerID, Sent: count, Received: count, Verdict: "直连低延迟"}, nil
}
func (t *stubTransport) RunMatrixTest(context.Context, int) ([]MatrixCell, error) { return nil, nil }
func (t *stubTransport) MatrixSnapshot() []MatrixReport                           { return nil }
func (t *stubTransport) SendVIPSuggestion(string, string, string) error           { return nil }
func (t *stubTransport) PendingVIPSuggestion() *VIPSuggestion                     { return nil }
func (t *stubTransport) ClearVIPSuggestion()                                      {}
func (t *stubTransport) UpdateRoutingConfig(ResolvedRoutingConfig)                {}
func (t *stubTransport) Topology() TopologySnapshot                               { return TopologySnapshot{} }
func (t *stubTransport) Close() error                                             { return nil }

func TestEngineLifecycleAndConflictSelection(t *testing.T) {
	hub, err := obs.NewHub(obs.Config{MinLevel: slog.LevelDebug})
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(EngineDeps{
		Obs: hub,
		Probe: stubProbe{rep: SelfProbeReport{
			StableV6: "2408:8215:e21:5030:72f3:14d9:7257:b68c",
			Conflicts: ConflictReport{
				HasTunConflict: true,
				ProxyName:      "FlClash",
			},
		}},
		Transport: &stubTransport{},
		Games: stubGames{list: []GameProfile{{
			ID:             "war3_124e",
			Name:           "War3 1.24e",
			DiscoveryPorts: []PortRange{{Proto: "udp", Start: 6112, End: 6112}},
		}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	err = eng.Start(context.Background(), RoomConfig{
		LocalName:    "Host",
		ActiveGameID: "war3_124e",
		DryRun:       true,
	})
	if err != nil {
		t.Fatalf("Engine.Start: %v", err)
	}
	st := eng.Status()
	if !st.Running || st.Room.LocalVIP != netip.MustParseAddr("10.66.0.1") {
		t.Fatalf("unexpected status: %+v", st)
	}
	if err := eng.Stop(context.Background()); err != nil {
		t.Fatalf("Engine.Stop: %v", err)
	}
}

type failingNIC struct{}

func (f *failingNIC) Open(context.Context, string, netip.Prefix, int, int) error {
	return context.Canceled
}
func (f *failingNIC) ReadPacket([]byte) (int, error) { return 0, context.Canceled }
func (f *failingNIC) WritePacket([]byte) error       { return context.Canceled }
func (f *failingNIC) Info() NICInfo                  { return NICInfo{} }
func (f *failingNIC) Close() error                   { return nil }

type countingMockNIC struct {
	opens int
	info  NICInfo
}

func (m *countingMockNIC) Open(_ context.Context, alias string, localPrefix netip.Prefix, mtu int, metric int) error {
	m.opens++
	m.info = NICInfo{Alias: alias, Prefix: localPrefix, MTU: mtu, Metric: metric, Mocked: true}
	return nil
}
func (m *countingMockNIC) ReadPacket([]byte) (int, error) { return 0, context.Canceled }
func (m *countingMockNIC) WritePacket([]byte) error       { return nil }
func (m *countingMockNIC) Info() NICInfo                  { return m.info }
func (m *countingMockNIC) Close() error                   { return nil }

func TestEngineDynamicDryRunSelection(t *testing.T) {
	hub, err := obs.NewHub(obs.Config{MinLevel: slog.LevelDebug})
	if err != nil {
		t.Fatal(err)
	}
	dryMock := &countingMockNIC{}
	eng, err := NewEngine(EngineDeps{
		Obs: hub,
		Probe: stubProbe{rep: SelfProbeReport{
			StableV6: "2408:8215:e21:5030:72f3:14d9:7257:b68c",
		}},
		Transport:  &stubTransport{},
		VNIC:       &failingNIC{},
		DryRunVNIC: dryMock,
		Games: stubGames{list: []GameProfile{{
			ID:             "war3_124e",
			Name:           "War3 1.24e",
			DiscoveryPorts: []PortRange{{Proto: "udp", Start: 6112, End: 6112}},
		}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Start(context.Background(), RoomConfig{ActiveGameID: "war3_124e", DryRun: false}); err == nil {
		t.Fatalf("expected failingNIC error when DryRun=false")
	}
	for i := 0; i < 2; i++ {
		if err := eng.Start(context.Background(), RoomConfig{ActiveGameID: "war3_124e", DryRun: true}); err != nil {
			t.Fatalf("DryRun start #%d failed: %v", i+1, err)
		}
		if !eng.Status().NIC.Mocked {
			t.Fatalf("expected Mocked NIC status when DryRun=true")
		}
		if err := eng.Stop(context.Background()); err != nil {
			t.Fatalf("stop #%d: %v", i+1, err)
		}
	}
	if dryMock.opens != 2 {
		t.Fatalf("expected DryRunVNIC opened twice, got %d", dryMock.opens)
	}
}

func TestEngineAddPeerClonedIdentityVsSelfJoinCode(t *testing.T) {
	hub, err := obs.NewHub(obs.Config{MinLevel: slog.LevelDebug})
	if err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(EngineDeps{
		Obs: hub,
		Probe: stubProbe{rep: SelfProbeReport{
			StableV6: "2408:8215:e21:5030:72f3:14d9:7257:b68c",
		}},
		Transport:  &stubTransport{},
		DryRunVNIC: &countingMockNIC{},
		Games: stubGames{list: []GameProfile{{
			ID:             "generic_lan",
			Name:           "Generic",
			DiscoveryPorts: []PortRange{{Proto: "udp", Start: 6112, End: 6112}},
		}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Start(context.Background(), RoomConfig{LocalName: "Host", ActiveGameID: "generic_lan", DryRun: true}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = eng.Stop(context.Background()) }()

	eng.mu.RLock()
	selfDesc := eng.localDesc
	eng.mu.RUnlock()

	// 1. Pasting exact own descriptor (same PeerID + same StableV6) -> "这是本机自己的加入码"
	err = eng.AddPeer(context.Background(), selfDesc)
	if err == nil || !strings.Contains(err.Error(), "这是本机自己的加入码") {
		t.Fatalf("expected self join-code error, got: %v", err)
	}

	// 2. Remote peer with different IPv6 but identical PeerID/PubKey (cloned v6lan_state.json) -> identity conflict explanation
	clonedRemote := selfDesc
	clonedRemote.Name = "Player"
	clonedRemote.Role = "peer"
	clonedRemote.VirtualIP = netip.MustParseAddr("10.66.0.2")
	clonedRemote.StableV6 = netip.MustParseAddr("2409:893d:e6a:836c:e7d5:3bee:85c8:2d4a")
	err = eng.AddPeer(context.Background(), clonedRemote)
	if err == nil || !strings.Contains(err.Error(), "节点身份冲突") || !strings.Contains(err.Error(), "2409:893d:e6a:836c:e7d5:3bee:85c8:2d4a") {
		t.Fatalf("expected cloned identity conflict error mentioning remote v6, got: %v", err)
	}
}

func TestResolveVirtualMTUAndModes(t *testing.T) {
	generic := GameProfile{ID: "generic_lan", VirtualMTU: 1500}
	openWorld := GameProfile{ID: "open_world", VirtualMTU: 1170}
	ron := GameProfile{ID: "ron_tp", RequiresMTU1500: true}

	if got := ResolveVirtualMTU(generic, RoomConfig{}); got != 1500 {
		t.Fatalf("expected universal 1500 default for generic_lan, got %d", got)
	}
	if got := ResolveVirtualMTU(openWorld, RoomConfig{MTUMode: "auto"}); got != 1170 {
		t.Fatalf("expected 1170 for open_world auto, got %d", got)
	}
	if got := ResolveVirtualMTU(ron, RoomConfig{MTUMode: "auto"}); got != 1500 {
		t.Fatalf("expected 1500 for ron_tp auto, got %d", got)
	}
	if got := ResolveVirtualMTU(generic, RoomConfig{MTUMode: "1170"}); got != 1170 {
		t.Fatalf("expected manual 1170 override, got %d", got)
	}
	if got := ResolveVirtualMTU(openWorld, RoomConfig{MTUMode: "1500"}); got != 1500 {
		t.Fatalf("expected manual 1500 override, got %d", got)
	}
}

func TestEngineDualHostRejectedAndPersistConcurrent(t *testing.T) {
	hub, err := obs.NewHub(obs.Config{MinLevel: slog.LevelDebug})
	if err != nil {
		t.Fatal(err)
	}
	tr := &stubTransport{}
	statePath := filepath.Join(t.TempDir(), "v6lan_state.json")
	eng, err := NewEngine(EngineDeps{
		Obs: hub,
		Probe: stubProbe{rep: SelfProbeReport{
			StableV6: "2408:8215:e21:5030:72f3:14d9:7257:b68c",
		}},
		Transport:  tr,
		DryRunVNIC: &countingMockNIC{},
		StatePath:  statePath,
		Games: stubGames{list: []GameProfile{
			{ID: "generic_lan", Name: "Generic", VirtualMTU: 1500, BroadcastAllPorts: true},
			{ID: "war3_124e", Name: "War3", VirtualMTU: 1500, DiscoveryPorts: []PortRange{{Proto: "udp", Start: 6112, End: 6112}}},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.Start(context.Background(), RoomConfig{
		LocalName:    "HostA",
		Role:         "host",
		LocalVIP:     netip.MustParseAddr("10.66.0.1"),
		ActiveGameID: "generic_lan",
		DryRun:       true,
	}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = eng.Stop(context.Background()) }()

	// Adding a second host claiming the same VIP 10.66.0.1 must fail loudly instead of quarantining.
	otherHost := PeerDescriptor{
		PeerID:    "hostB_id",
		Name:      "HostB",
		PubKeyB64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		StableV6:  netip.MustParseAddr("2409:893d:e6a:836c:e7d5:3bee:85c8:2d4a"),
		Port:      41000,
		VirtualIP: netip.MustParseAddr("10.66.0.1"),
		Role:      "host",
		GameID:    "generic_lan",
	}
	err = eng.AddPeer(context.Background(), otherHost)
	if err == nil || !strings.Contains(err.Error(), "房主") {
		t.Fatalf("expected dual-host rejection error, got: %v", err)
	}
	if got := len(tr.Peers()); got != 0 {
		t.Fatalf("dual-host peer must not be silently quarantined, got %d peers", got)
	}

	// SwitchGame must sync localDesc.GameID, call UpdateLocalGame, and trigger AnnounceSelf.
	if err := eng.SwitchGame(context.Background(), "war3_124e"); err != nil {
		t.Fatalf("SwitchGame: %v", err)
	}
	if tr.lastGame != "war3_124e" || tr.announceCnt < 1 {
		t.Fatalf("expected transport UpdateLocalGame('war3_124e') & AnnounceSelf, got game=%q announce=%d", tr.lastGame, tr.announceCnt)
	}
	eng.mu.RLock()
	localGame := eng.localDesc.GameID
	eng.mu.RUnlock()
	if localGame != "war3_124e" {
		t.Fatalf("expected localDesc.GameID == 'war3_124e', got %q", localGame)
	}

	// Stress concurrent persistState calls to verify Windows sharing-violation lock prevents Err 32.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			eng.persistState()
		}()
	}
	wg.Wait()
	if st, ok := loadPersistedState(statePath); !ok || st.Room.ActiveGameID != "war3_124e" {
		t.Fatalf("expected persisted state active_game_id='war3_124e', got ok=%v st=%+v", ok, st.Room)
	}
}

func TestStateStoreAtomicPIDTmp(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "v6lan_state.json")
	st := PersistedState{
		PrivKeyB64: "priv",
		PubKeyB64:  "pub",
		LastPort:   45678,
		Room:       RoomConfig{LocalName: "Player1", Role: "peer"},
	}
	if err := savePersistedState(path, st); err != nil {
		t.Fatalf("savePersistedState: %v", err)
	}
	loaded, ok := loadPersistedState(path)
	if !ok || loaded.LastPort != 45678 || loaded.Room.LocalName != "Player1" {
		t.Fatalf("loaded state mismatch: ok=%v st=%+v", ok, loaded)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "v6lan_state.json" {
		t.Fatalf("expected no leftover PID .tmp files, got %v", entries)
	}
}

type tcpCapableStubTransport struct {
	stubTransport
	useTCPVIP netip.Addr
}

func (s *tcpCapableStubTransport) PeerUsesTCP(vip netip.Addr) bool {
	return vip == s.useTCPVIP
}

func TestTCPModePreserves1440MSSWhileUDPCapsAt1068(t *testing.T) {
	hub, _ := obs.NewHub(obs.Config{MinLevel: slog.LevelDebug})
	repo := stubGames{list: []GameProfile{{ID: "file_transfer", Name: "Transfer", VirtualMTU: 1500}}}
	tr := &tcpCapableStubTransport{
		useTCPVIP: netip.MustParseAddr("10.66.0.2"),
	}
	eng, err := NewEngine(EngineDeps{Obs: hub, Games: repo, Transport: tr})
	if err != nil {
		t.Fatal(err)
	}
	eng.cfg.TransportProto = "auto"

	tcpPeer := netip.MustParseAddr("10.66.0.2")
	udpPeer := netip.MustParseAddr("10.66.0.3")
	if got := eng.tcpMSSLimitForPeer(tcpPeer); got != TCPOverlayMaxTCPMSS {
		t.Fatalf("expected TCPOverlayMaxTCPMSS (%d) when PeerUsesTCP=true, got %d", TCPOverlayMaxTCPMSS, got)
	}
	if got := eng.tcpMSSLimitForPeer(udpPeer); got != DefaultMaxTCPMSS {
		t.Fatalf("expected DefaultMaxTCPMSS (%d) for UDP peer, got %d", DefaultMaxTCPMSS, got)
	}

	eng.cfg.TransportProto = "tcp"
	if got := eng.tcpMSSLimitForPeer(udpPeer); got != TCPOverlayMaxTCPMSS {
		t.Fatalf("expected TCPOverlayMaxTCPMSS (%d) in forced TCP mode, got %d", TCPOverlayMaxTCPMSS, got)
	}
}
