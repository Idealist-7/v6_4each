package core

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"time"

	"v6_4each/internal/icmpx"
)

// DefaultSubnet is the shared /16 virtual LAN used across peers.
var DefaultSubnet = netip.MustParsePrefix("10.66.0.0/16")

// VIPSuggestionPlan describes one host-initiated auto-VIP assignment action.
type VIPSuggestionPlan struct {
	PeerID       string `json:"peer_id"`
	PeerName     string `json:"peer_name"`
	CurrentVIP   string `json:"current_vip"`
	SuggestedVIP string `json:"suggested_vip"`
	Reason       string `json:"reason"`
	Sent         bool   `json:"sent"`
}

// SuggestVIP returns the lowest free host address inside the active room subnet.
func (e *Engine) SuggestVIP() (netip.Addr, []string, error) {
	subnet, local := e.roomNetwork()
	if !isUsableV4Subnet(subnet) {
		return netip.Addr{}, nil, errors.New("房间子网无效")
	}
	var peers []PeerInfo
	if e.deps.Transport != nil {
		peers = e.deps.Transport.Peers()
	}
	takenMap, takenList := collectOccupiedVIPs(local, peers, true)
	addr, err := nextFreeSubnetAddr(subnet, takenMap)
	return addr, takenList, err
}

// AutoAssignVIPs assigns free virtual IPs to quarantined or duplicate-VIP peers
// in stable join order and pushes encrypted change suggestions to each peer.
func (e *Engine) AutoAssignVIPs(_ context.Context) ([]VIPSuggestionPlan, error) {
	if e.deps.Transport == nil {
		return nil, errors.New("transport plugin missing")
	}
	e.mu.RLock()
	running := e.running
	e.mu.RUnlock()
	if !running {
		return nil, errors.New("请先启动组网再自动分配虚拟 IP")
	}

	subnet, local := e.roomNetwork()
	peers := e.deps.Transport.Peers()
	sortPeersByJoinOrder(peers)

	owner, duplicates := partitionPeersByVIP(local, peers)
	reserved := make(map[netip.Addr]bool, len(duplicates))
	plan := make([]VIPSuggestionPlan, 0, len(duplicates))

	for _, p := range duplicates {
		cand, err := pickCandidateVIP(subnet, p.Telemetry.SuggestedVIP, owner, reserved)
		if err != nil {
			plan = append(plan, VIPSuggestionPlan{
				PeerID: p.PeerID, PeerName: p.Name,
				CurrentVIP: p.VirtualIP.String(), Reason: err.Error(),
			})
			continue
		}
		reserved[cand] = true
		row := VIPSuggestionPlan{
			PeerID:       p.PeerID,
			PeerName:     p.Name,
			CurrentVIP:   p.VirtualIP.String(),
			SuggestedVIP: cand.String(),
			Reason:       "虚拟 IP 与其他成员冲突，房主已为你分配新地址",
		}
		if err := e.deps.Transport.SendVIPSuggestion(p.PeerID, row.SuggestedVIP, row.Reason); err != nil {
			row.Reason = "发送建议失败: " + err.Error()
		} else {
			row.Sent = true
		}
		plan = append(plan, row)
	}

	if len(plan) > 0 {
		e.log.Info("auto-assigned virtual IPs", "count", len(plan))
		e.deps.Bus.Publish(Event{Topic: TopicVIPSuggested, Payload: plan})
	}
	return plan, nil
}

// ApplyVIPSuggestion switches LocalVIP to the host-recommended address,
// restarts the engine cleanly if running, and immediately pushes self-PEX.
func (e *Engine) ApplyVIPSuggestion(ctx context.Context) (EngineStatus, error) {
	if e.deps.Transport == nil {
		return EngineStatus{}, errors.New("transport plugin missing")
	}
	sugg := e.deps.Transport.PendingVIPSuggestion()
	if sugg == nil {
		return EngineStatus{}, errors.New("当前没有房主发来的虚拟 IP 建议")
	}
	newVIP, err := netip.ParseAddr(sugg.SuggestedVIP)
	if err != nil || !newVIP.Is4() {
		return EngineStatus{}, fmt.Errorf("房主建议的虚拟 IP 无效: %s", sugg.SuggestedVIP)
	}

	e.mu.RLock()
	cfg := e.cfg
	wasRunning := e.running
	e.mu.RUnlock()

	cfg.LocalVIP = newVIP
	if !cfg.Subnet.IsValid() {
		cfg.Subnet = DefaultSubnet
	}
	if cfg.Role == "host" {
		cfg.Role = "peer"
	}
	if wasRunning {
		if err := e.Stop(ctx); err != nil {
			return EngineStatus{}, err
		}
	}

	e.deps.Transport.ClearVIPSuggestion()
	e.mu.Lock()
	e.cfg.LocalVIP = newVIP
	e.cfg.Role = cfg.Role
	e.mu.Unlock()
	e.persistState()

	if wasRunning {
		if err := e.Start(ctx, cfg); err != nil {
			return EngineStatus{}, fmt.Errorf("按建议重启引擎失败: %w", err)
		}
		_ = e.deps.Transport.AnnounceSelf()
	}

	st := e.Status()
	e.deps.Bus.Publish(Event{Topic: TopicStatusChanged, Payload: st})
	return st, nil
}

// DismissVIPSuggestion clears any pending host VIP suggestion banner.
func (e *Engine) DismissVIPSuggestion() {
	if e.deps.Transport != nil {
		e.deps.Transport.ClearVIPSuggestion()
	}
	e.deps.Bus.Publish(Event{Topic: TopicStatusChanged, Payload: e.Status()})
}

// RunMatrixTest runs local tunnel probes and collects reachability rows from room peers.
func (e *Engine) RunMatrixTest(ctx context.Context, count int) ([]MatrixCell, error) {
	if e.deps.Transport == nil {
		return nil, errors.New("transport plugin missing")
	}
	rows, err := e.deps.Transport.RunMatrixTest(ctx, count)
	e.deps.Bus.Publish(Event{Topic: TopicMatrixUpdated, Payload: e.deps.Transport.MatrixSnapshot()})
	return rows, err
}

// MatrixSnapshot returns non-expired matrix reports.
func (e *Engine) MatrixSnapshot() []MatrixReport {
	if e.deps.Transport == nil {
		return nil
	}
	return e.deps.Transport.MatrixSnapshot()
}

// Topology returns the current decentralized mesh topology snapshot (nodes and LSDB edges).
func (e *Engine) Topology() TopologySnapshot {
	if e.deps.Transport == nil {
		return TopologySnapshot{At: time.Now()}
	}
	return e.deps.Transport.Topology()
}

// UpdateRoutingConfig updates decentralized mesh relay & congestion-bypass settings at runtime.
func (e *Engine) UpdateRoutingConfig(_ context.Context, cfg ResolvedRoutingConfig) ResolvedRoutingConfig {
	if cfg.MaxRelayHops < 1 {
		cfg.MaxRelayHops = 1
	}
	if cfg.MaxRelayHops > 3 {
		cfg.MaxRelayHops = 3
	}
	if cfg.RelayRateLimitKbps < 0 {
		cfg.RelayRateLimitKbps = 0
	}
	allow := cfg.AllowRelay
	bypass := cfg.AutoBypassDegraded
	limit := cfg.RelayRateLimitKbps

	e.mu.Lock()
	e.cfg.AllowRelay = &allow
	e.cfg.AutoBypassDegraded = &bypass
	e.cfg.MaxRelayHops = cfg.MaxRelayHops
	e.cfg.RelayRateLimitKbps = &limit
	if cfg.TransportProto != "" {
		e.cfg.TransportProto = NormalizeTransportProto(cfg.TransportProto)
		if e.localDesc.PeerID != "" {
			e.localDesc.TransportProto = e.cfg.TransportProto
		}
	}
	resolved := ResolveRoutingConfig(e.cfg)
	localDesc := e.localDesc
	e.mu.Unlock()

	if e.deps.Signaler != nil && cfg.TransportProto != "" && localDesc.PeerID != "" {
		if code, err := e.deps.Signaler.EncodeJoinCode(localDesc); err == nil {
			e.mu.Lock()
			e.joinCode = code
			e.mu.Unlock()
		}
	}

	if e.deps.Transport != nil {
		e.deps.Transport.UpdateRoutingConfig(resolved)
	}
	e.persistState()
	e.log.Info("updated mesh routing config",
		"allow_relay", resolved.AllowRelay,
		"auto_bypass_degraded", resolved.AutoBypassDegraded,
		"max_relay_hops", resolved.MaxRelayHops,
		"relay_rate_limit_kbps", resolved.RelayRateLimitKbps,
	)
	e.deps.Bus.Publish(Event{Topic: TopicStatusChanged, Payload: e.Status()})
	return resolved
}

// VnicEchoTest sends magic ICMPv4 echo probes over SendUnicast to verify virtual-IP routing.
func (e *Engine) VnicEchoTest(ctx context.Context, peerID string, attempts int) (PathTestResult, error) {
	if e.deps.Transport == nil {
		return PathTestResult{}, errors.New("transport plugin missing")
	}
	attempts = clampAttempts(attempts, 3, 5)

	e.mu.RLock()
	running := e.running
	localVIP := e.cfg.LocalVIP
	e.mu.RUnlock()
	if !running {
		return PathTestResult{}, errors.New("请先启动组网再验证游戏通路")
	}

	target, ok := e.findPeer(peerID)
	if !ok {
		return PathTestResult{}, fmt.Errorf("peer %s not found", peerID)
	}
	if target.Telemetry.VIPConflict || !target.VirtualIP.IsValid() {
		res := PathTestResult{
			PeerID:   peerID,
			PeerName: target.Name,
			Attempts: attempts,
			Verdict:  fmt.Sprintf("游戏通路未就绪 · 虚拟 IP 冲突待切换至 %s", target.Telemetry.SuggestedVIP),
		}
		e.recordPathTest(res)
		return res, nil
	}

	ident, runID := newProbeIDs()
	result := PathTestResult{PeerID: peerID, PeerName: target.Name, Attempts: attempts}
	var lastErr error

	for seq := 0; seq < attempts; seq++ {
		if ctx.Err() != nil {
			result.Verdict = "已取消"
			e.recordPathTest(result)
			return result, ctx.Err()
		}
		rtt, err := e.sendEchoProbe(ctx, localVIP, target.VirtualIP, icmpx.Probe{
			Ident: ident, Seq: uint16(seq), RunID: runID,
		})
		if err == nil {
			result.OK = true
			result.RTTMs = rtt
			break
		}
		lastErr = err
		if seq+1 < attempts {
			time.Sleep(150 * time.Millisecond)
		}
	}

	result.Verdict = formatPathVerdict(result, lastErr)
	e.recordPathTest(result)
	e.log.Info("game-path ICMP echo test", "peer", peerID, "ok", result.OK, "rtt_ms", result.RTTMs)
	e.deps.Bus.Publish(Event{Topic: TopicStatusChanged, Payload: e.Status()})
	return result, nil
}

// VnicEchoTestAll runs virtual-IP unicast probes sequentially across all peers.
func (e *Engine) VnicEchoTestAll(ctx context.Context, attempts int) ([]PathTestResult, error) {
	if e.deps.Transport == nil {
		return nil, errors.New("transport plugin missing")
	}
	peers := e.deps.Transport.Peers()
	out := make([]PathTestResult, 0, len(peers))
	for _, p := range peers {
		r, err := e.VnicEchoTest(ctx, p.PeerID, attempts)
		if err != nil {
			r = PathTestResult{PeerID: p.PeerID, PeerName: p.Name, Verdict: err.Error()}
			e.recordPathTest(r)
		}
		out = append(out, r)
	}
	return out, nil
}

func (e *Engine) roomNetwork() (netip.Prefix, netip.Addr) {
	e.mu.RLock()
	subnet := e.cfg.Subnet
	local := e.cfg.LocalVIP
	e.mu.RUnlock()
	if !subnet.IsValid() {
		subnet = DefaultSubnet
	}
	return subnet, local
}

func isUsableV4Subnet(subnet netip.Prefix) bool {
	return subnet.IsValid() && subnet.Addr().Is4() && subnet.Bits() < 31
}

func collectOccupiedVIPs(local netip.Addr, peers []PeerInfo, includeSuggested bool) (map[netip.Addr]bool, []string) {
	used := make(map[netip.Addr]bool, len(peers)+1)
	var list []string
	if local.IsValid() {
		used[local] = true
		list = append(list, local.String())
	}
	for _, p := range peers {
		if !p.Telemetry.VIPConflict && p.VirtualIP.IsValid() {
			used[p.VirtualIP] = true
			list = append(list, p.VirtualIP.String())
		}
		if includeSuggested && p.Telemetry.SuggestedVIP != "" {
			if sug, err := netip.ParseAddr(p.Telemetry.SuggestedVIP); err == nil && sug.Is4() {
				used[sug] = true
			}
		}
	}
	return used, list
}

func partitionPeersByVIP(local netip.Addr, peers []PeerInfo) (map[netip.Addr]bool, []PeerInfo) {
	owner := make(map[netip.Addr]bool, len(peers)+1)
	if local.IsValid() {
		owner[local] = true
	}
	var needMove []PeerInfo
	for _, p := range peers {
		if p.Telemetry.VIPConflict || !p.VirtualIP.IsValid() || owner[p.VirtualIP] {
			needMove = append(needMove, p)
			continue
		}
		owner[p.VirtualIP] = true
	}
	return owner, needMove
}

func sortPeersByJoinOrder(peers []PeerInfo) {
	sort.SliceStable(peers, func(i, j int) bool {
		if peers[i].Telemetry.VIPConflict != peers[j].Telemetry.VIPConflict {
			return !peers[i].Telemetry.VIPConflict
		}
		ai, aj := peers[i].Telemetry.AddedAt, peers[j].Telemetry.AddedAt
		if ai.IsZero() != aj.IsZero() {
			return aj.IsZero()
		}
		if !ai.IsZero() && !ai.Equal(aj) {
			return ai.Before(aj)
		}
		return peers[i].PeerID < peers[j].PeerID
	})
}

func pickCandidateVIP(subnet netip.Prefix, previousSuggested string, blocked ...map[netip.Addr]bool) (netip.Addr, error) {
	if previousSuggested != "" {
		if prev, err := netip.ParseAddr(previousSuggested); err == nil && prev.Is4() && !isAddrBlocked(prev, blocked...) {
			return prev, nil
		}
	}
	return nextFreeSubnetAddr(subnet, blocked...)
}

func nextFreeSubnetAddr(subnet netip.Prefix, blocked ...map[netip.Addr]bool) (netip.Addr, error) {
	if !isUsableV4Subnet(subnet) {
		return netip.Addr{}, errors.New("房间子网无效或过小")
	}
	size := uint64(1) << uint(32-subnet.Bits())
	b := subnet.Masked().Addr().As4()
	base := uint64(b[0])<<24 | uint64(b[1])<<16 | uint64(b[2])<<8 | uint64(b[3])
	// Reserve .0 (network), .1 (conventional host), and last address (broadcast).
	for off := uint64(2); off < size-1; off++ {
		c := base + off
		addr := netip.AddrFrom4([4]byte{byte(c >> 24), byte(c >> 16), byte(c >> 8), byte(c)})
		if !isAddrBlocked(addr, blocked...) {
			return addr, nil
		}
	}
	return netip.Addr{}, errors.New("房间子网已无可用虚拟 IP")
}

func isAddrBlocked(addr netip.Addr, sets ...map[netip.Addr]bool) bool {
	for _, s := range sets {
		if s != nil && s[addr] {
			return true
		}
	}
	return false
}

func (e *Engine) findPeer(peerID string) (PeerInfo, bool) {
	for _, p := range e.deps.Transport.Peers() {
		if p.PeerID == peerID {
			return p, true
		}
	}
	return PeerInfo{}, false
}

func clampAttempts(v, def, max int) int {
	if v <= 0 {
		return def
	}
	if v > max {
		return max
	}
	return v
}

func newProbeIDs() (uint16, uint32) {
	var b [4]byte
	_, _ = rand.Read(b[:])
	runID := binary.BigEndian.Uint32(b[:])
	ident := uint16(runID >> 16)
	if ident == 0 {
		ident = 1
	}
	return ident, runID
}

var errEchoTimeout = errors.New("echo timeout")

func (e *Engine) sendEchoProbe(ctx context.Context, localVIP, targetVIP netip.Addr, probe icmpx.Probe) (float64, error) {
	key := uint32(probe.Ident)<<16 | uint32(probe.Seq)
	ch := make(chan time.Time, 1)
	e.echoMu.Lock()
	e.pendingEcho[key] = ch
	e.echoMu.Unlock()
	defer func() {
		e.echoMu.Lock()
		delete(e.pendingEcho, key)
		e.echoMu.Unlock()
	}()

	sentAt := time.Now()
	pkt := icmpx.BuildEchoRequest(localVIP, targetVIP, probe, sentAt.UnixNano())
	if err := e.deps.Transport.SendUnicast(targetVIP, pkt); err != nil {
		return 0, err
	}

	timer := time.NewTimer(1500 * time.Millisecond)
	defer timer.Stop()
	select {
	case recvAt := <-ch:
		return float64(recvAt.Sub(sentAt).Microseconds()) / 1000.0, nil
	case <-timer.C:
		return 0, errEchoTimeout
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

func formatPathVerdict(res PathTestResult, lastErr error) string {
	if res.OK {
		return fmt.Sprintf("游戏通路 ✓ · 虚网单播回环 %.1f ms（VIP 路由与加密正常）", res.RTTMs)
	}
	if lastErr != nil && !errors.Is(lastErr, errEchoTimeout) {
		return "发送失败: " + lastErr.Error()
	}
	return "无虚网 ICMP 回应（若对端为手机测试 App 属正常现象，请看上方互通矩阵；若对端为电脑请确认对方已启动且无 VIP 冲突）"
}

func (e *Engine) resolveEcho(probe icmpx.Probe) {
	key := uint32(probe.Ident)<<16 | uint32(probe.Seq)
	e.echoMu.Lock()
	ch := e.pendingEcho[key]
	delete(e.pendingEcho, key)
	e.echoMu.Unlock()
	if ch != nil {
		select {
		case ch <- time.Now():
		default:
		}
	}
}

func (e *Engine) recordPathTest(r PathTestResult) {
	r.At = time.Now()
	e.pathTestMu.Lock()
	if e.pathTests == nil {
		e.pathTests = make(map[string]PathTestResult)
	}
	e.pathTests[r.PeerID] = r
	e.pathTestMu.Unlock()
}

func (e *Engine) pathTestSnapshot() []PathTestResult {
	e.pathTestMu.Lock()
	defer e.pathTestMu.Unlock()
	out := make([]PathTestResult, 0, len(e.pathTests))
	for id, r := range e.pathTests {
		if time.Since(r.At) > pathTestTTL {
			delete(e.pathTests, id)
			continue
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PeerName < out[j].PeerName })
	return out
}
