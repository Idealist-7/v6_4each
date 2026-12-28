package vnic

import (
	"context"
	"crypto/sha256"
	"log/slog"
	"net/netip"
	"sync"
	"time"

	"v6_4each/internal/core"
	"v6_4each/internal/obs"
)

const dedupWindow = 80 * time.Millisecond

type dedupRing struct {
	mu      sync.Mutex
	entries map[[32]byte]time.Time
}

func newDedupRing() *dedupRing {
	return &dedupRing{
		entries: make(map[[32]byte]time.Time),
	}
}

func (d *dedupRing) seenRecently(sport, dport uint16, payload []byte) bool {
	h := sha256.New()
	var ports [4]byte
	ports[0], ports[1] = byte(sport>>8), byte(sport)
	ports[2], ports[3] = byte(dport>>8), byte(dport)
	h.Write(ports[:])
	h.Write(payload)
	var key [32]byte
	copy(key[:], h.Sum(nil))

	now := time.Now()
	d.mu.Lock()
	defer d.mu.Unlock()
	for k, ts := range d.entries {
		if now.Sub(ts) > dedupWindow {
			delete(d.entries, k)
		}
	}
	if ts, ok := d.entries[key]; ok && now.Sub(ts) <= dedupWindow {
		return true
	}
	d.entries[key] = now
	return false
}

// baseBridge implements shared outbound broadcast capture, RoN DP8 deduplication,
// and inbound source-preserving broadcast injection across WinTun plugins.
type baseBridge struct {
	name             string
	hub              *obs.Hub
	log              *slog.Logger
	subnet           netip.Prefix
	injectAsDirected bool
	dedup            *dedupRing
}

func newBaseBridge(name string, hub *obs.Hub, subnet netip.Prefix, injectAsDirected bool) *baseBridge {
	return &baseBridge{
		name:             name,
		hub:              hub,
		log:              hub.Component("compat." + name),
		subnet:           subnet,
		injectAsDirected: injectAsDirected,
		dedup:            newDedupRing(),
	}
}

func (b *baseBridge) Name() string { return b.name }

func (b *baseBridge) ProcessOutbound(pkt []byte, game core.GameProfile, localVIP netip.Addr) (bool, []byte, bool) {
	info, ok := ParseIPv4UDP(pkt)
	if !ok {
		return false, nil, false
	}
	isMulticast := IsMulticastDiscovery(info.DstIP, info.DstPort, game)
	if !isMulticast && (!IsBroadcastIPv4(info.DstIP, b.subnet) || !game.MatchesDiscoveryPort(info.DstPort)) {
		return false, nil, false
	}
	// Deduplicate multi-NIC bursts (e.g. RoN DP8 enumerating across physical + virtual NICs).
	if b.dedup.seenRecently(info.SrcPort, info.DstPort, info.Payload) {
		if b.hub != nil && b.hub.Tap != nil {
			b.hub.Tap.RecordDiscovery("TAP-DROP", game.ID, netip.AddrFrom4(info.SrcIP).String(), netip.AddrFrom4(info.DstIP).String(), "dropped", "dedup", info.Payload, 0)
		}
		return true, nil, true
	}

	targetDst := [4]byte{255, 255, 255, 255}
	if isMulticast {
		targetDst = info.DstIP
	}
	// Normalize outbound source to localVIP and canonical destination.
	normalized := RewriteIPv4UDP(pkt, localVIP.As4(), targetDst)
	return true, normalized, false
}

func (b *baseBridge) PrepareInbound(pkt []byte, srcVIP netip.Addr, localVIP netip.Addr, game core.GameProfile) ([]byte, bool) {
	info, ok := ParseIPv4UDP(pkt)
	if !ok {
		return nil, false
	}
	isMulticast := IsMulticastDiscovery(info.DstIP, info.DstPort, game)
	if !isMulticast && (!IsBroadcastIPv4(info.DstIP, b.subnet) || !game.MatchesDiscoveryPort(info.DstPort)) {
		return nil, false
	}
	dst := [4]byte{255, 255, 255, 255}
	if isMulticast && localVIP.IsValid() && localVIP.Is4() {
		// Deliver to localVIP so Java MulticastSocket / LocalSend UDP socket bound on 0.0.0.0 receives it even without L3 IGMP join.
		dst = localVIP.As4()
	} else if b.injectAsDirected && b.subnet.IsValid() && b.subnet.Addr().Is4() {
		base := b.subnet.Masked().Addr().As4()
		dst = [4]byte{base[0], base[1], 255, 255}
	}
	// Preserve sender's reachable virtual IPv4 so game replies route back over the tunnel.
	return RewriteIPv4UDP(pkt, srcVIP.As4(), dst), true
}

// MetricWinTunBridge uses WinTun with low InterfaceMetric (zero DLL injection).
type MetricWinTunBridge struct {
	*baseBridge
}

// NewMetricWinTunBridge creates the zero-hook WinTun broadcast bridge plugin.
func NewMetricWinTunBridge(hub *obs.Hub, subnet netip.Prefix) *MetricWinTunBridge {
	return &MetricWinTunBridge{
		baseBridge: newBaseBridge("metric", hub, subnet, false),
	}
}

func (m *MetricWinTunBridge) Prepare(_ context.Context, nic core.VirtualNIC, game core.GameProfile, conflicts core.ConflictReport) error {
	if conflicts.HasTunConflict && game.BindMode == "wildcard_0.0.0.0" {
		m.log.Warn("active TUN proxy detected; wildcard 0.0.0.0 limited broadcasts (255.255.255.255) may be bypassed unless using sendto_redirect or Clash route-exclude-address",
			"proxy", conflicts.ProxyName, "game", game.ID)
	}
	m.log.Info("prepared metric broadcast bridge", "nic", nic.Info().Alias, "metric", nic.Info().Metric, "game", game.ID)
	return nil
}

func (m *MetricWinTunBridge) Teardown(_ context.Context) error { return nil }

// SendtoRedirectBridge implements HackerPI Route C hybrid mode: WinTun handles unicast + RoN DP8,
// while a minimal 1-function ws2_32 sendto redirect sends whitelisted 255.255.255.255 to 10.66.255.255,
// bypassing FlClash TUN metric 0 without touching recvfrom/OVERLAPPED/GetAdaptersInfo.
type SendtoRedirectBridge struct {
	*baseBridge
}

// NewSendtoRedirectBridge creates the FlClash-immune hybrid broadcast bridge plugin.
func NewSendtoRedirectBridge(hub *obs.Hub, subnet netip.Prefix) *SendtoRedirectBridge {
	return &SendtoRedirectBridge{
		baseBridge: newBaseBridge("sendto_redirect", hub, subnet, true),
	}
}

func (s *SendtoRedirectBridge) Prepare(_ context.Context, nic core.VirtualNIC, game core.GameProfile, conflicts core.ConflictReport) error {
	s.log.Info("prepared sendto_redirect hybrid bridge (bypasses FlClash TUN metric 0)",
		"nic", nic.Info().Alias,
		"directed_bcast", "10.66.255.255",
		"proxy_conflict", conflicts.ProxyName,
		"game", game.ID,
	)
	return nil
}

func (s *SendtoRedirectBridge) Teardown(_ context.Context) error { return nil }
