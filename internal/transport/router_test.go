package transport

import (
	"log/slog"
	"testing"
	"time"

	"v6_4each/internal/core"
	"v6_4each/internal/obs"
)

func TestRouterCrossRegionGeography(t *testing.T) {
	r := NewMeshRouter()
	now := time.Now()

	// Regions: Guangdong (A) -> Beijing (B) blocked directly.
	// Path 1 via Sichuan (C): A->C 40ms, C->B 45ms.
	// Path 2 via Shanghai (D): A->D 20ms, D->B 25ms (lowest latency).
	localA := map[string]LinkMetric{
		"C": {PeerID: "C", RTTMs: 40, LossPct: 0},
		"D": {PeerID: "D", RTTMs: 20, LossPct: 0},
	}
	r.IngestLSA(LinkStateAdv{From: "C", Seq: 1, Links: []LinkMetric{
		{PeerID: "A", RTTMs: 40},
		{PeerID: "B", RTTMs: 45},
	}}, now)
	r.IngestLSA(LinkStateAdv{From: "D", Seq: 1, Links: []LinkMetric{
		{PeerID: "A", RTTMs: 20},
		{PeerID: "B", RTTMs: 25},
	}}, now)

	plan, ok := r.ComputeBestPath("A", "B", localA, 2, now)
	if !ok {
		t.Fatal("expected valid cross-region relay path A->D->B")
	}
	if plan.NextHopID != "D" || plan.RelayHops != 1 || len(plan.FullPath) != 3 {
		t.Fatalf("expected path A->D->B (1 hop), got %+v", plan)
	}

	// Now D->B suffers 8% packet loss; router must prefer clean C route despite higher base RTT.
	r.IngestLSA(LinkStateAdv{From: "D", Seq: 2, Links: []LinkMetric{
		{PeerID: "A", RTTMs: 20},
		{PeerID: "B", RTTMs: 25, LossPct: 8.0},
	}}, now.Add(500*time.Millisecond))

	plan2, ok := r.ComputeBestPath("A", "B", localA, 2, now.Add(500*time.Millisecond))
	if !ok || plan2.NextHopID != "C" {
		t.Fatalf("expected loss-penalized router to switch to C, got ok=%v plan=%+v", ok, plan2)
	}
}

func TestRouterMultiHopAndLoopPrevention(t *testing.T) {
	r := NewMeshRouter()
	now := time.Now()

	// 5-node chain: A - B - C - D - E (3 intermediate relays).
	localA := map[string]LinkMetric{
		"B": {PeerID: "B", RTTMs: 12},
	}
	r.IngestLSA(LinkStateAdv{From: "B", Seq: 1, Links: []LinkMetric{{PeerID: "A", RTTMs: 12}, {PeerID: "C", RTTMs: 15}}}, now)
	r.IngestLSA(LinkStateAdv{From: "C", Seq: 1, Links: []LinkMetric{{PeerID: "B", RTTMs: 15}, {PeerID: "D", RTTMs: 18}}}, now)
	r.IngestLSA(LinkStateAdv{From: "D", Seq: 1, Links: []LinkMetric{{PeerID: "C", RTTMs: 18}, {PeerID: "E", RTTMs: 14}}}, now)
	r.IngestLSA(LinkStateAdv{From: "E", Seq: 1, Links: []LinkMetric{{PeerID: "D", RTTMs: 14}}}, now)

	// With maxRelayHops = 2, 3-hop chain A->B->C->D->E must not be selected.
	if plan, ok := r.ComputeBestPath("A", "E", localA, 2, now); ok {
		t.Fatalf("expected no path within 2 hops, got %+v", plan)
	}

	// With maxRelayHops = 3, A->B->C->D->E must be found cleanly.
	plan, ok := r.ComputeBestPath("A", "E", localA, 3, now)
	if !ok || plan.NextHopID != "B" || plan.RelayHops != 3 {
		t.Fatalf("expected 3-hop chain A->B->C->D->E, got ok=%v plan=%+v", ok, plan)
	}
	want := []string{"A", "B", "C", "D", "E"}
	if len(plan.FullPath) != len(want) {
		t.Fatalf("unexpected path length: %v", plan.FullPath)
	}
	for i := range want {
		if plan.FullPath[i] != want[i] {
			t.Fatalf("path[%d] = %s, want %s (full=%v)", i, plan.FullPath[i], want[i], plan.FullPath)
		}
	}

	// Failed next-hop cooldown must suppress B for 20s and recover after cooldown expires.
	r.MarkNextHopFailed("E", "B", now)
	if _, ok := r.ComputeBestPath("A", "E", localA, 3, now.Add(10*time.Second)); ok {
		t.Fatal("expected failed next hop B to stay in cooldown at +10s")
	}
	if planAfter, ok := r.ComputeBestPath("A", "E", localA, 3, now.Add(21*time.Second)); !ok || planAfter.NextHopID != "B" {
		t.Fatalf("expected next hop B eligible again after 20s cooldown, got ok=%v plan=%+v", ok, planAfter)
	}
}

func TestDegradedDirectBypassAndAntiFlap(t *testing.T) {
	goodRelay := RoutePlan{
		NextHopID:  "D",
		FullPath:   []string{"A", "D", "B"},
		RelayHops:  1,
		EstRTTMs:   45,
		EstLossPct: 0.2,
		TotalCost:  EdgeCost(20, 0, true) + EdgeCost(25, 0.2, false), // ~63
	}

	// Healthy direct path (50ms, 0% loss) must NOT be bypassed.
	if ShouldBypassDegraded(LinkMetric{PeerID: "B", RTTMs: 50, LossPct: 0}, goodRelay) {
		t.Fatal("must not bypass healthy direct link")
	}
	// Moderately slower direct path (95ms, 0% loss; <1.5x and <40ms delta) must NOT flap.
	if ShouldBypassDegraded(LinkMetric{PeerID: "B", RTTMs: 95, LossPct: 0}, goodRelay) {
		t.Fatal("must not bypass within hysteresis margin")
	}
	// Severely congested direct path (280ms, 0% loss) MUST trigger bypass.
	if !ShouldBypassDegraded(LinkMetric{PeerID: "B", RTTMs: 280, LossPct: 0}, goodRelay) {
		t.Fatal("expected severely congested direct path (280ms) to trigger bypass")
	}
	// High-loss direct path (8% loss vs 0.2% relay) MUST trigger bypass.
	if !ShouldBypassDegraded(LinkMetric{PeerID: "B", RTTMs: 40, LossPct: 8.0}, goodRelay) {
		t.Fatal("expected high-loss direct path (8%) to trigger bypass")
	}

	// Verify 10s sustained degradation hysteresis + 20s anti-flap hold-down on PureIPv6Transport.
	hub, _ := obs.NewHub(obs.Config{MinLevel: slog.LevelError})
	tr := NewPureIPv6Transport(hub)
	cfg := core.ResolveRoutingConfig(core.RoomConfig{})
	cfg.AutoBypassDegraded = true
	tr.UpdateRoutingConfig(cfg)

	now := time.Now()
	tr.mu.Lock()
	tr.localDesc.PeerID = "A"
	tr.peersByID["D"] = &peerSession{
		desc:      core.PeerDescriptor{PeerID: "D"},
		routeMode: core.RouteDirect,
		rttMs:     20,
	}
	tr.peersByID["D"].lastSeenNs.Store(now.UnixNano())
	tr.peersByID["B"] = &peerSession{
		desc:              core.PeerDescriptor{PeerID: "B"},
		routeMode:         core.RouteDirect,
		rttMs:             320,
		lossPct:           0,
		lastRouteSwitchAt: now.Add(-30 * time.Second),
	}
	tr.peersByID["B"].lastSeenNs.Store(now.UnixNano())
	tr.mu.Unlock()
	tr.router.IngestLSA(LinkStateAdv{From: "D", Seq: 1, Links: []LinkMetric{{PeerID: "B", RTTMs: 25}}}, now)

	// At t=0: starts degradation timer, must stay RouteDirect.
	tr.tickMaintenance(now)
	tr.mu.RLock()
	if tr.peersByID["B"].routeMode != core.RouteDirect {
		t.Fatalf("must wait 10s sustain before bypassing, got %s", tr.peersByID["B"].routeMode)
	}
	tr.mu.RUnlock()

	// At t+5s: still within 10s sustain, must stay RouteDirect.
	tr.peersByID["D"].lastSeenNs.Store(now.Add(5 * time.Second).UnixNano())
	tr.peersByID["B"].lastSeenNs.Store(now.Add(5 * time.Second).UnixNano())
	tr.tickMaintenance(now.Add(5 * time.Second))
	tr.mu.RLock()
	if tr.peersByID["B"].routeMode != core.RouteDirect {
		t.Fatalf("must still wait at +5s, got %s", tr.peersByID["B"].routeMode)
	}
	tr.mu.RUnlock()

	// At t+11s: sustained >= 10s -> must switch to bypassed relay via D!
	tBypass := now.Add(11 * time.Second)
	tr.peersByID["D"].lastSeenNs.Store(tBypass.UnixNano())
	tr.peersByID["B"].lastSeenNs.Store(tBypass.UnixNano())
	tr.tickMaintenance(tBypass)
	tr.mu.RLock()
	bSess := tr.peersByID["B"]
	if bSess.routeMode != core.RouteRelayed || !bSess.bypassed || bSess.relayViaID != "D" {
		t.Fatalf("expected bypassed relay via D at +11s, got mode=%s bypassed=%v via=%s", bSess.routeMode, bSess.bypassed, bSess.relayViaID)
	}
	// Anti-flap hold-down: direct packet arriving 5s after switch must NOT immediately flip back.
	if tr.needsFrameTransitionLocked(bSess, bSess.endpoint, "", true, tBypass.Add(5*time.Second)) {
		t.Fatal("expected 20s hold-down to block immediate flip-back from bypassed relay")
	}
	// After 21s hold-down expires, direct packet may re-promote cleanly.
	if !tr.needsFrameTransitionLocked(bSess, bSess.endpoint, "", true, tBypass.Add(21*time.Second)) {
		t.Fatal("expected direct promotion to become eligible after 20s hold-down")
	}
	tr.mu.RUnlock()
}

func TestLegacyReverseHintAndSymmetricLSDB(t *testing.T) {
	r := NewMeshRouter()
	now := time.Now()

	localA := map[string]LinkMetric{
		"B": {PeerID: "B", RTTMs: 15},
	}

	// Case 1: Empty LSDB, reverse hint only -> must route via B.
	r.RecordReverseHint("LegacyMac", "B", now)
	plan, ok := r.ComputeBestPath("A", "LegacyMac", localA, 2, now)
	if !ok || plan.NextHopID != "B" || plan.RelayHops != 1 {
		t.Fatalf("expected reverseHint fallback via B, got ok=%v plan=%+v", ok, plan)
	}

	// Case 2: B publishes LSA listing LegacyMac (LegacyMac never publishes LSA).
	r2 := NewMeshRouter()
	r2.IngestLSA(LinkStateAdv{From: "B", Seq: 1, Links: []LinkMetric{
		{PeerID: "A", RTTMs: 15},
		{PeerID: "LegacyMac", RTTMs: 22},
	}}, now)
	plan2, ok2 := r2.ComputeBestPath("A", "LegacyMac", localA, 2, now)
	if !ok2 || plan2.NextHopID != "B" || plan2.RelayHops != 1 {
		t.Fatalf("expected symmetric LSDB route to legacy peer via B, got ok=%v plan=%+v", ok2, plan2)
	}
}
