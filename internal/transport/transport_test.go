package transport

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"v6_4each/internal/core"
	"v6_4each/internal/obs"
)

func genPair(t testing.TB) ([32]byte, [32]byte) {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var priv, pub [32]byte
	copy(priv[:], k.Bytes())
	copy(pub[:], k.PublicKey().Bytes())
	return priv, pub
}

func TestObfuscatedHeaderRandomPaddingAndChunking(t *testing.T) {
	privA, pubA := genPair(t)
	privB, pubB := genPair(t)
	cA, err := NewSessionCrypto(privA, pubB)
	if err != nil {
		t.Fatal(err)
	}
	cB, err := NewSessionCrypto(privB, pubA)
	if err != nil {
		t.Fatal(err)
	}

	tagA := TagFromPubKey(pubA)
	f1 := SealFrame(cA, msgData, tagA, pubB, []byte("hello-war3"))
	f2 := SealFrame(cA, msgData, tagA, pubB, []byte("hello-war3"))

	// Two frames with identical plaintext must produce completely distinct outer headers & ciphertexts (no static magic/tag).
	if bytes.Equal(f1[:24], f2[:24]) {
		t.Fatal("expected distinct randomized outer headers per packet")
	}

	gotTag, seq, aad, ct, err := UnmaskHeader(f1, pubB)
	if err != nil || gotTag != tagA {
		t.Fatalf("UnmaskHeader failed: tag=%x err=%v", gotTag, err)
	}
	pt, err := cB.Open(seq, aad, ct)
	if err != nil || pt[0] != msgData || string(pt[1:]) != "hello-war3" {
		t.Fatalf("decrypt failed: err=%v pt=%x", err, pt)
	}
	if _, err := cB.Open(seq, aad, ct); err == nil {
		t.Fatal("expected replay protection error")
	}

	// Verify variable random padding on control packets
	lens := make(map[int]bool)
	for i := 0; i < 20; i++ {
		p := PackControlWithPadding([]byte("123456789012"))
		lens[len(p)] = true
		unpacked, err := UnpackControlWithPadding(p, 12)
		if err != nil || string(unpacked) != "123456789012" {
			t.Fatalf("unpack padding failed: %v", err)
		}
	}
	if len(lens) < 3 {
		t.Fatalf("expected variable padded sizes, got %v", lens)
	}

	// Verify MTU-1500 chunking stays within 1280 IPv6 PMTU
	big := bytes.Repeat([]byte{0x42}, 1500)
	chunks := ChunkPacket(big)
	if len(chunks) != 2 {
		t.Fatalf("expected 2 chunks for 1500B packet, got %d", len(chunks))
	}
	r := NewReassembler()
	if _, done, _ := r.Feed(chunks[1]); done {
		t.Fatal("should not finish on chunk 1 alone")
	}
	out, done, _ := r.Feed(chunks[0])
	if !done || !bytes.Equal(out, big) {
		t.Fatalf("reassembly mismatch: done=%v len=%d", done, len(out))
	}
}

func TestRandomHighPortAndAntiPCDNLimit(t *testing.T) {
	hub, _ := obs.NewHub(obs.Config{MinLevel: slog.LevelDebug})
	privA, pubA := genPair(t)
	tA := NewPureIPv6Transport(hub)
	defer tA.Close()

	lo := netip.IPv6Loopback()
	descA := core.PeerDescriptor{
		PeerID:    "A",
		PubKeyB64: base64.StdEncoding.EncodeToString(pubA[:]),
		StableV6:  lo,
		VirtualIP: netip.MustParseAddr("10.66.0.1"),
	}
	if err := tA.Start(context.Background(), lo, 0, privA, descA); err != nil {
		t.Fatal(err)
	}
	p := tA.BoundPort()
	if p < safePortMin || p > safePortMax || isReservedOrNoisyPort(p) {
		t.Fatalf("expected safe high port in %d..%d, got %d", safePortMin, safePortMax, p)
	}

	// Verify anti-PCDN peer cap
	for i := 0; i < maxPeersPerRoom; i++ {
		_, pk := genPair(t)
		err := tA.UpsertPeer(core.PeerDescriptor{
			PeerID:    fmt.Sprintf("P%d", i),
			PubKeyB64: base64.StdEncoding.EncodeToString(pk[:]),
			StableV6:  lo,
			Port:      40000 + uint16(i),
			VirtualIP: netip.MustParseAddr(fmt.Sprintf("10.66.0.%d", i+2)),
		})
		if err != nil {
			t.Fatalf("unexpected error adding peer %d: %v", i, err)
		}
	}
	_, extraPK := genPair(t)
	if err := tA.UpsertPeer(core.PeerDescriptor{
		PeerID:    "overflow",
		PubKeyB64: base64.StdEncoding.EncodeToString(extraPK[:]),
		StableV6:  lo,
		Port:      49999,
		VirtualIP: netip.MustParseAddr("10.66.0.99"),
	}); err == nil {
		t.Fatal("expected anti-PCDN maxPeersPerRoom enforcement")
	}
}

func TestPureIPv6TransportPunchAndMTU1500Loopback(t *testing.T) {
	hub, _ := obs.NewHub(obs.Config{MinLevel: slog.LevelDebug})
	privA, pubA := genPair(t)
	privB, pubB := genPair(t)

	tA := NewPureIPv6Transport(hub)
	tB := NewPureIPv6Transport(hub)
	defer tA.Close()
	defer tB.Close()

	lo := netip.IPv6Loopback()
	descA := core.PeerDescriptor{
		PeerID:    "A",
		Name:      "Host",
		PubKeyB64: base64.StdEncoding.EncodeToString(pubA[:]),
		StableV6:  lo,
		VirtualIP: netip.MustParseAddr("10.66.0.1"),
	}
	descB := core.PeerDescriptor{
		PeerID:    "B",
		Name:      "PlayerB",
		PubKeyB64: base64.StdEncoding.EncodeToString(pubB[:]),
		StableV6:  lo,
		VirtualIP: netip.MustParseAddr("10.66.0.2"),
	}

	if err := tA.Start(context.Background(), lo, 0, privA, descA); err != nil {
		t.Fatal(err)
	}
	if err := tB.Start(context.Background(), lo, 0, privB, descB); err != nil {
		t.Fatal(err)
	}
	descA.Port = tA.BoundPort()
	descB.Port = tB.BoundPort()

	gotCh := make(chan []byte, 4)
	tB.OnInboundPacket(func(_ string, srcVIP netip.Addr, pkt []byte) {
		if srcVIP == descA.VirtualIP {
			gotCh <- pkt
		}
	})

	if err := tA.UpsertPeer(descB); err != nil {
		t.Fatal(err)
	}
	if err := tB.UpsertPeer(descA); err != nil {
		t.Fatal(err)
	}

	ronFrame := bytes.Repeat([]byte{0x34}, 1480)
	if err := tA.SendUnicast(descB.VirtualIP, ronFrame); err != nil {
		t.Fatal(err)
	}

	select {
	case got := <-gotCh:
		if !bytes.Equal(got, ronFrame) {
			t.Fatalf("received frame len=%d != 1480", len(got))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for MTU 1500 IPv6 transport packet")
	}

	pingRep, err := tA.PingPeer(context.Background(), "B", 5)
	if err != nil {
		t.Fatalf("PingPeer failed: %v", err)
	}
	if pingRep.Sent != 5 || pingRep.Received != 5 || pingRep.LossPct != 0 {
		t.Fatalf("unexpected PingPeer report: %+v", pingRep)
	}

	// Verify live Rebind switches socket port cleanly and triggers peer endpoint roaming on B
	oldPortA := tA.BoundPort()
	newPortA, err := tA.Rebind(context.Background(), lo, 0)
	if err != nil || newPortA == 0 {
		t.Fatalf("Rebind failed: newPort=%d err=%v", newPortA, err)
	}
	_ = oldPortA
	roamed := false
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if tB.Peers()[0].Port == newPortA {
			roamed = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !roamed {
		t.Fatalf("expected peer B to roam to A's new port %d, got %d", newPortA, tB.Peers()[0].Port)
	}
	pingAfterRebind, err := tB.PingPeer(context.Background(), "A", 3)
	if err != nil || pingAfterRebind.Received != 3 {
		t.Fatalf("expected peer B to communicate with A after Rebind, got %+v err=%v", pingAfterRebind, err)
	}
}

func benchmarkSendUnicastPayload(b *testing.B, payloadSize int) {
	hub, _ := obs.NewHub(obs.Config{MinLevel: slog.LevelError})
	privA, pubA := genPair(b)
	privB, pubB := genPair(b)
	tA := NewPureIPv6Transport(hub)
	tB := NewPureIPv6Transport(hub)
	defer tA.Close()
	defer tB.Close()

	lo := netip.IPv6Loopback()
	descA := core.PeerDescriptor{PeerID: "A", Name: "A", PubKeyB64: base64.StdEncoding.EncodeToString(pubA[:]), StableV6: lo, VirtualIP: netip.MustParseAddr("10.66.0.1")}
	descB := core.PeerDescriptor{PeerID: "B", Name: "B", PubKeyB64: base64.StdEncoding.EncodeToString(pubB[:]), StableV6: lo, VirtualIP: netip.MustParseAddr("10.66.0.2")}
	if err := tA.Start(context.Background(), lo, 0, privA, descA); err != nil {
		b.Fatal(err)
	}
	if err := tB.Start(context.Background(), lo, 0, privB, descB); err != nil {
		b.Fatal(err)
	}
	descA.Port = tA.BoundPort()
	descB.Port = tB.BoundPort()
	tB.OnInboundPacket(func(string, netip.Addr, []byte) {})
	if err := tA.UpsertPeer(descB); err != nil {
		b.Fatal(err)
	}
	if err := tB.UpsertPeer(descA); err != nil {
		b.Fatal(err)
	}

	pkt := bytes.Repeat([]byte{0x45}, payloadSize)
	b.ReportAllocs()
	b.SetBytes(int64(payloadSize))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := tA.SendUnicast(descB.VirtualIP, pkt); err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
}

func BenchmarkTransportSendUnicast1170(b *testing.B) { benchmarkSendUnicastPayload(b, 1170) }
func BenchmarkTransportSendUnicast1480(b *testing.B) { benchmarkSendUnicastPayload(b, 1480) }

func TestSealIntoAndOpenInPlaceWireCompat(t *testing.T) {
	privA, pubA := genPair(t)
	privB, pubB := genPair(t)
	cA, err := NewSessionCrypto(privA, pubB)
	if err != nil {
		t.Fatal(err)
	}
	cB, err := NewSessionCrypto(privB, pubA)
	if err != nil {
		t.Fatal(err)
	}
	tagA := TagFromPubKey(pubA)

	// SealInto with 0x00 single-chunk prefix -> decrypted by OpenInPlace cleanly.
	var txBuf [4096]byte
	msg := []byte("ipv4-payload-test-12345")
	frame := SealInto(txBuf[:0], cA, msgData, tagA, pubB, 0x00, true, msg)

	sender, seq, aad, ct, err := UnmaskHeader(frame, pubB)
	if err != nil || sender != tagA {
		t.Fatalf("UnmaskHeader failed: sender=%x err=%v", sender, err)
	}
	plain, err := cB.OpenInPlace(seq, aad, ct)
	if err != nil {
		t.Fatalf("OpenInPlace failed: %v", err)
	}
	if plain[0] != msgData || plain[1] != 0x00 || !bytes.Equal(plain[2:], msg) {
		t.Fatalf("unexpected decrypted frame: %x", plain)
	}

	// SealRelayInto round-trip compatibility (legacy 0x05)
	tagRelay := TagFromPubKey(pubB)
	var relayBuf [4096]byte
	inner := SealFrame(cA, msgKeepalive, tagA, pubB, []byte("ping"))
	outer := SealRelayInto(relayBuf[:0], cA, tagA, pubB, tagRelay, inner)
	_, seq2, aad2, ct2, err := UnmaskHeader(outer, pubB)
	if err != nil {
		t.Fatal(err)
	}
	plain2, err := cB.OpenInPlace(seq2, aad2, ct2)
	if err != nil || plain2[0] != msgRelayEnvelope || !bytes.Equal(plain2[1:9], tagRelay[:]) || !bytes.Equal(plain2[9:], inner) {
		t.Fatalf("unexpected relay envelope output: err=%v plain=%x", err, plain2)
	}

	// SealRoutedRelayInto round-trip compatibility (multi-hop 0x0E)
	var routedBuf [4096]byte
	routed := SealRoutedRelayInto(routedBuf[:0], cA, tagA, pubB, 3, tagRelay, inner)
	_, seq3, aad3, ct3, err := UnmaskHeader(routed, pubB)
	if err != nil {
		t.Fatal(err)
	}
	plain3, err := cB.OpenInPlace(seq3, aad3, ct3)
	if err != nil || plain3[0] != msgRoutedRelay || plain3[1] != 3 || !bytes.Equal(plain3[2:10], tagRelay[:]) || !bytes.Equal(plain3[10:], inner) {
		t.Fatalf("unexpected routed relay output: err=%v plain=%x", err, plain3)
	}
}

func TestSelfHealingRoutingAndBestRelaySelection(t *testing.T) {
	hub, _ := obs.NewHub(obs.Config{MinLevel: slog.LevelError})
	_, pubSlow := genPair(t)
	_, pubFast := genPair(t)
	_, pubTarget := genPair(t)

	tr := NewPureIPv6Transport(hub)
	now := time.Now()

	tr.mu.Lock()
	tr.localDesc.PeerID = "self"
	tr.peersByID["slow"] = &peerSession{
		desc:      core.PeerDescriptor{PeerID: "slow", InboundOpen: true},
		pubKey:    pubSlow,
		routeMode: core.RouteDirect,
		rttMs:     145.0,
	}
	tr.peersByID["slow"].lastSeenNs.Store(now.UnixNano())

	tr.peersByID["fast"] = &peerSession{
		desc:      core.PeerDescriptor{PeerID: "fast", InboundOpen: true},
		pubKey:    pubFast,
		routeMode: core.RouteDirect,
		rttMs:     18.5,
	}
	tr.peersByID["fast"].lastSeenNs.Store(now.UnixNano())

	tr.peersByID["target"] = &peerSession{
		desc:      core.PeerDescriptor{PeerID: "target", InboundOpen: true},
		pubKey:    pubTarget,
		routeMode: core.RouteDirect,
	}
	tr.peersByID["target"].lastSeenNs.Store(now.Add(-peerLostThresh - time.Second).UnixNano())
	tr.mu.Unlock()

	tr.router.IngestLSA(LinkStateAdv{From: "slow", Seq: 1, Links: []LinkMetric{{PeerID: "target", RTTMs: 40}}}, now)
	tr.router.IngestLSA(LinkStateAdv{From: "fast", Seq: 1, Links: []LinkMetric{{PeerID: "target", RTTMs: 20}}}, now)

	tr.tickMaintenance(now)

	tr.mu.RLock()
	gotMode := tr.peersByID["target"].routeMode
	gotRelay := tr.peersByID["target"].relayViaID
	gotHops := tr.peersByID["target"].relayHops
	tr.mu.RUnlock()
	if gotMode != core.RouteRelayed || gotRelay != "fast" || gotHops != 1 {
		t.Fatalf("expected stale RouteDirect to heal onto lowest-cost relay 'fast' (1 hop), got mode=%s relay=%s hops=%d", gotMode, gotRelay, gotHops)
	}
}

func TestAsymmetricOneWayDirectNotPromotedToPunched(t *testing.T) {
	hub, _ := obs.NewHub(obs.Config{MinLevel: slog.LevelDebug})
	privA, pubA := genPair(t)
	privB, pubB := genPair(t)
	tA := NewPureIPv6Transport(hub)
	tB := NewPureIPv6Transport(hub)
	defer tA.Close()
	defer tB.Close()

	lo := netip.IPv6Loopback()
	descA := core.PeerDescriptor{PeerID: "A", Name: "Me", PubKeyB64: base64.StdEncoding.EncodeToString(pubA[:]), StableV6: lo, VirtualIP: netip.MustParseAddr("10.66.0.1")}
	descB := core.PeerDescriptor{PeerID: "B", Name: "player", PubKeyB64: base64.StdEncoding.EncodeToString(pubB[:]), StableV6: lo, VirtualIP: netip.MustParseAddr("10.66.0.2")}
	if err := tA.Start(context.Background(), lo, 0, privA, descA); err != nil {
		t.Fatal(err)
	}
	if err := tB.Start(context.Background(), lo, 0, privB, descB); err != nil {
		t.Fatal(err)
	}
	descA.Port = tA.BoundPort()
	descB.Port = tB.BoundPort()

	// Drop A -> B at B while allowing B -> A to reach A cleanly (one-way asymmetric failure).
	tagA := TagFromPubKey(pubA)
	tB.mu.Lock()
	tB.testDropDirect = map[PeerTag]bool{tagA: true}
	tB.mu.Unlock()

	if err := tA.UpsertPeer(descB); err != nil {
		t.Fatal(err)
	}
	if err := tB.UpsertPeer(descA); err != nil {
		t.Fatal(err)
	}

	// Send additional punches/data from B -> A so A definitely observes direct RX from B.
	for i := 0; i < 3; i++ {
		_ = tB.TriggerPunch("A")
		time.Sleep(50 * time.Millisecond)
	}

	peersA := tA.Peers()
	if len(peersA) != 1 {
		t.Fatalf("expected 1 peer on A, got %d", len(peersA))
	}
	if peersA[0].Telemetry.RouteMode == core.RoutePunched || peersA[0].Telemetry.RouteMode == core.RouteDirect {
		t.Fatalf("one-way direct traffic must NOT falsely promote to %s", peersA[0].Telemetry.RouteMode)
	}
	if peersA[0].Telemetry.RxPackets == 0 {
		t.Fatalf("expected A to have received B's one-way punch frames")
	}

	// Advance punchStartedAt past diagnostic delay and verify clear one-way diagnostic hint.
	tA.mu.Lock()
	if s := tA.peersByID["B"]; s != nil {
		s.punchStartedAt = time.Now().Add(-3 * time.Second)
	}
	tA.mu.Unlock()
	peersA = tA.Peers()
	if peersA[0].Telemetry.DiagCode != "asymmetric_direct_oneway" || !strings.Contains(peersA[0].Telemetry.DiagHint, "单向") && !strings.Contains(peersA[0].Telemetry.DiagHint, "回包未到达对方") {
		t.Fatalf("expected asymmetric_direct_oneway diagnostic, got code=%q hint=%q", peersA[0].Telemetry.DiagCode, peersA[0].Telemetry.DiagHint)
	}
	pingRep, err := tA.PingPeer(context.Background(), "B", 1)
	if err != nil || pingRep.Received != 0 {
		t.Fatalf("expected PingPeer 0 received during one-way drop, got rep=%+v err=%v", pingRep, err)
	}

	// Restore A -> B path and confirm bidirectional handshake establishes RoutePunched cleanly.
	tB.mu.Lock()
	tB.testDropDirect[tagA] = false
	tB.mu.Unlock()
	_ = tA.TriggerPunch("B")

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		pa := tA.Peers()[0].Telemetry.RouteMode
		pb := tB.Peers()[0].Telemetry.RouteMode
		if (pa == core.RoutePunched || pa == core.RouteDirect) && (pb == core.RoutePunched || pb == core.RouteDirect) {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("expected bidirectional handshake to recover after A->B unblocked, A=%s B=%s", tA.Peers()[0].Telemetry.RouteMode, tB.Peers()[0].Telemetry.RouteMode)
}

func TestAutoTransportFallsBackToTCPWhenUDPBlocked(t *testing.T) {
	hub, _ := obs.NewHub(obs.Config{MinLevel: slog.LevelDebug})
	privA, pubA := genPair(t)
	privB, pubB := genPair(t)
	tA := NewPureIPv6Transport(hub)
	tB := NewPureIPv6Transport(hub)
	defer tA.Close()
	defer tB.Close()

	lo := netip.IPv6Loopback()
	descA := core.PeerDescriptor{PeerID: "A", Name: "Alpha", PubKeyB64: base64.StdEncoding.EncodeToString(pubA[:]), StableV6: lo, VirtualIP: netip.MustParseAddr("10.66.0.1"), InboundOpen: true}
	descB := core.PeerDescriptor{PeerID: "B", Name: "Beta", PubKeyB64: base64.StdEncoding.EncodeToString(pubB[:]), StableV6: lo, VirtualIP: netip.MustParseAddr("10.66.0.2"), InboundOpen: true}
	if err := tA.Start(context.Background(), lo, 0, privA, descA); err != nil {
		t.Fatal(err)
	}
	if err := tB.Start(context.Background(), lo, 0, privB, descB); err != nil {
		t.Fatal(err)
	}
	descA.Port = tA.BoundPort()
	descB.Port = tB.BoundPort()

	// Simulate ISP filtering direct IPv6 UDP in both directions while TCP on same port works.
	tagA, tagB := TagFromPubKey(pubA), TagFromPubKey(pubB)
	tA.mu.Lock()
	tA.testDropUDP = map[PeerTag]bool{tagB: true}
	tA.mu.Unlock()
	tB.mu.Lock()
	tB.testDropUDP = map[PeerTag]bool{tagA: true}
	tB.mu.Unlock()

	gotCh := make(chan []byte, 4)
	tB.OnInboundPacket(func(_ string, _ netip.Addr, pkt []byte) {
		gotCh <- append([]byte(nil), pkt...)
	})

	if err := tA.UpsertPeer(descB); err != nil {
		t.Fatal(err)
	}
	if err := tB.UpsertPeer(descA); err != nil {
		t.Fatal(err)
	}

	// Verify auto fallback switches from UDP to IPv6 TCP within ~3.5s.
	deadline := time.Now().Add(5 * time.Second)
	var okA, okB bool
	for time.Now().Before(deadline) {
		pa := tA.Peers()[0]
		pb := tB.Peers()[0]
		okA = (pa.Telemetry.RouteMode == core.RouteDirect || pa.Telemetry.RouteMode == core.RoutePunched) && pa.Telemetry.TransportKind == "ipv6_tcp"
		okB = (pb.Telemetry.RouteMode == core.RouteDirect || pb.Telemetry.RouteMode == core.RoutePunched) && pb.Telemetry.TransportKind == "ipv6_tcp"
		if okA && okB {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if !okA || !okB {
		t.Fatalf("expected auto transport TCP fallback on both peers, A=%+v B=%+v", tA.Peers()[0].Telemetry, tB.Peers()[0].Telemetry)
	}

	// Verify unchunked 1480B IPv4 TCP-like payload crosses cleanly over TCP overlay.
	payload := make([]byte, 1480)
	payload[0] = 0x45
	payload[9] = 6
	payload[1479] = 0x5A
	if err := tA.SendUnicast(descB.VirtualIP, payload); err != nil {
		t.Fatalf("SendUnicast over TCP failed: %v", err)
	}
	select {
	case got := <-gotCh:
		if len(got) != len(payload) || got[1479] != 0x5A {
			t.Fatalf("unexpected TCP overlay payload len=%d tail=0x%02x", len(got), got[len(got)-1])
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for packet over auto IPv6 TCP overlay")
	}
}

func TestForcedTCPModeAndSimultaneousDialConvergence(t *testing.T) {
	hub, _ := obs.NewHub(obs.Config{MinLevel: slog.LevelDebug})
	privA, pubA := genPair(t)
	privB, pubB := genPair(t)
	tA := NewPureIPv6Transport(hub)
	tB := NewPureIPv6Transport(hub)
	defer tA.Close()
	defer tB.Close()

	tcpCfg := core.ResolveRoutingConfig(core.RoomConfig{TransportProto: "tcp"})
	tA.UpdateRoutingConfig(tcpCfg)
	tB.UpdateRoutingConfig(tcpCfg)

	lo := netip.IPv6Loopback()
	descA := core.PeerDescriptor{PeerID: "A", Name: "Alpha", PubKeyB64: base64.StdEncoding.EncodeToString(pubA[:]), StableV6: lo, VirtualIP: netip.MustParseAddr("10.66.0.1"), InboundOpen: true, TransportProto: "tcp"}
	descB := core.PeerDescriptor{PeerID: "B", Name: "Beta", PubKeyB64: base64.StdEncoding.EncodeToString(pubB[:]), StableV6: lo, VirtualIP: netip.MustParseAddr("10.66.0.2"), InboundOpen: true, TransportProto: "tcp"}
	if err := tA.Start(context.Background(), lo, 0, privA, descA); err != nil {
		t.Fatal(err)
	}
	if err := tB.Start(context.Background(), lo, 0, privB, descB); err != nil {
		t.Fatal(err)
	}
	descA.Port = tA.BoundPort()
	descB.Port = tB.BoundPort()

	// Block UDP too so only forced TCP overlay carries everything.
	tagA, tagB := TagFromPubKey(pubA), TagFromPubKey(pubB)
	tA.mu.Lock()
	tA.testDropUDP = map[PeerTag]bool{tagB: true}
	tA.mu.Unlock()
	tB.mu.Lock()
	tB.testDropUDP = map[PeerTag]bool{tagA: true}
	tB.mu.Unlock()

	if err := tA.UpsertPeer(descB); err != nil {
		t.Fatal(err)
	}
	if err := tB.UpsertPeer(descA); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		pa := tA.Peers()[0].Telemetry
		pb := tB.Peers()[0].Telemetry
		if pa.TransportKind == "ipv6_tcp" && pb.TransportKind == "ipv6_tcp" &&
			(pa.RouteMode == core.RouteDirect || pa.RouteMode == core.RoutePunched) &&
			(pb.RouteMode == core.RouteDirect || pb.RouteMode == core.RoutePunched) {
			rep, err := tA.PingPeer(context.Background(), "B", 3)
			if err != nil || rep.Received != 3 {
				t.Fatalf("expected PingPeer over forced TCP overlay 3/3, got %+v err=%v", rep, err)
			}
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("simultaneous forced TCP dial did not converge: A=%+v B=%+v", tA.Peers()[0].Telemetry, tB.Peers()[0].Telemetry)
}

func TestTCPOverlayPreservesInnerTCPOrderAndSustainedBurst(t *testing.T) {
	hub, _ := obs.NewHub(obs.Config{MinLevel: slog.LevelDebug})
	privA, pubA := genPair(t)
	privB, pubB := genPair(t)
	tA := NewPureIPv6Transport(hub)
	tB := NewPureIPv6Transport(hub)
	defer tA.Close()
	defer tB.Close()

	tcpCfg := core.ResolveRoutingConfig(core.RoomConfig{TransportProto: "tcp"})
	tA.UpdateRoutingConfig(tcpCfg)
	tB.UpdateRoutingConfig(tcpCfg)

	lo := netip.IPv6Loopback()
	descA := core.PeerDescriptor{PeerID: "A", Name: "Alpha", PubKeyB64: base64.StdEncoding.EncodeToString(pubA[:]), StableV6: lo, VirtualIP: netip.MustParseAddr("10.66.0.1"), InboundOpen: true, TransportProto: "tcp"}
	descB := core.PeerDescriptor{PeerID: "B", Name: "Beta", PubKeyB64: base64.StdEncoding.EncodeToString(pubB[:]), StableV6: lo, VirtualIP: netip.MustParseAddr("10.66.0.2"), InboundOpen: true, TransportProto: "tcp"}
	if err := tA.Start(context.Background(), lo, 0, privA, descA); err != nil {
		t.Fatal(err)
	}
	if err := tB.Start(context.Background(), lo, 0, privB, descB); err != nil {
		t.Fatal(err)
	}
	descA.Port = tA.BoundPort()
	descB.Port = tB.BoundPort()

	tcpCh := make(chan uint32, 1024)
	udpCh := make(chan uint32, 16)
	tB.OnInboundPacket(func(_ string, _ netip.Addr, pkt []byte) {
		if len(pkt) < 24 || pkt[0]>>4 != 4 {
			return
		}
		seq := binary.BigEndian.Uint32(pkt[20:24])
		if pkt[9] == 6 {
			tcpCh <- seq
		} else if pkt[9] == 17 {
			udpCh <- seq
		}
	})

	if err := tA.UpsertPeer(descB); err != nil {
		t.Fatal(err)
	}
	if err := tB.UpsertPeer(descA); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(3 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		if tA.PeerUsesTCP(descB.VirtualIP) && tB.PeerUsesTCP(descA.VirtualIP) {
			pa := tA.Peers()[0].Telemetry
			if pa.RouteMode == core.RouteDirect || pa.RouteMode == core.RoutePunched {
				ready = true
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !ready {
		t.Fatalf("TCP overlay did not become active in time: %+v", tA.Peers()[0].Telemetry)
	}

	// 1. Interleave 1440B (even) and 54B (odd <= 256B) inner TCP segments + interactive UDP.
	const mixedCount = 128
	for i := uint32(0); i < mixedCount; i++ {
		sz := 1440
		if i%2 == 1 {
			sz = 54
		}
		pkt := make([]byte, sz)
		pkt[0] = 0x45
		pkt[9] = 6
		binary.BigEndian.PutUint32(pkt[20:24], i)
		if err := tA.SendUnicast(descB.VirtualIP, pkt); err != nil {
			t.Fatalf("SendUnicast TCP #%d failed: %v", i, err)
		}
		if i%32 == 0 {
			upkt := make([]byte, 64)
			upkt[0] = 0x45
			upkt[9] = 17
			binary.BigEndian.PutUint32(upkt[20:24], i/32)
			if err := tA.SendUnicast(descB.VirtualIP, upkt); err != nil {
				t.Fatalf("SendUnicast UDP failed: %v", err)
			}
		}
	}

	for want := uint32(0); want < mixedCount; want++ {
		select {
		case got := <-tcpCh:
			if got != want {
				t.Fatalf("inner TCP out-of-order delivery: got seq %d, want %d", got, want)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out waiting for inner TCP seq %d/%d", want, mixedCount)
		}
	}
	for u := uint32(0); u < mixedCount/32; u++ {
		select {
		case <-udpCh:
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for interactive UDP #%d", u)
		}
	}

	// 2. Sustained 600 x 1480B burst (~888 KB) must deliver zero drops in strict FIFO order.
	const burstCount = 600
	pkt := make([]byte, 1480)
	pkt[0] = 0x45
	pkt[9] = 6
	for i := uint32(0); i < burstCount; i++ {
		binary.BigEndian.PutUint32(pkt[20:24], 1000+i)
		if err := tA.SendUnicast(descB.VirtualIP, pkt); err != nil {
			t.Fatalf("burst SendUnicast #%d failed: %v", i, err)
		}
	}
	for want := uint32(0); want < burstCount; want++ {
		select {
		case got := <-tcpCh:
			if got != 1000+want {
				t.Fatalf("burst TCP out-of-order: got %d, want %d", got, 1000+want)
			}
		case <-time.After(4 * time.Second):
			t.Fatalf("timed out waiting for burst packet %d/%d", want, burstCount)
		}
	}
}
