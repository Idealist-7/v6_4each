package transport

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"math/rand"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"v6_4each/internal/core"
	"v6_4each/internal/filedrop"
	"v6_4each/internal/obs"
)

func TestBulkCarrierLoopbackMultiTCPAndBBRUDPWithConcurrentTrackA(t *testing.T) {
	hub, err := obs.NewHub(obs.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()

	tA := NewPureIPv6Transport(hub)
	tB := NewPureIPv6Transport(hub)
	tA.disableAutoLAN = true
	tB.disableAutoLAN = true

	// Keep Track-A in pure UDP mode to prove Track-B 4-stream Multi-TCP still multiplexes cleanly on the same listenPort!
	cfg := core.ResolveRoutingConfig(core.RoomConfig{TransportProto: "udp"})
	tA.UpdateRoutingConfig(cfg)
	tB.UpdateRoutingConfig(cfg)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	loopV6 := netip.IPv6Loopback()
	vipA := netip.MustParseAddr("10.66.0.1")
	vipB := netip.MustParseAddr("10.66.0.2")
	privA, pubA := genPair(t)
	privB, pubB := genPair(t)

	descA := core.PeerDescriptor{
		PeerID:    "node-a",
		Name:      "NodeA",
		PubKeyB64: base64.StdEncoding.EncodeToString(pubA[:]),
		StableV6:  loopV6,
		VirtualIP: vipA,
		Role:      "host",
	}
	if err := tA.Start(ctx, loopV6, 0, privA, descA); err != nil {
		t.Fatalf("start tA: %v", err)
	}
	defer tA.Close()
	descA.Port = tA.BoundPort()

	descB := core.PeerDescriptor{
		PeerID:    "node-b",
		Name:      "NodeB",
		PubKeyB64: base64.StdEncoding.EncodeToString(pubB[:]),
		StableV6:  loopV6,
		VirtualIP: vipB,
		Role:      "join",
	}
	if err := tB.Start(ctx, loopV6, 0, privB, descB); err != nil {
		t.Fatalf("start tB: %v", err)
	}
	defer tB.Close()
	descB.Port = tB.BoundPort()

	if err := tA.UpsertPeer(descB); err != nil {
		t.Fatalf("tA.UpsertPeer: %v", err)
	}
	if err := tB.UpsertPeer(descA); err != nil {
		t.Fatalf("tB.UpsertPeer: %v", err)
	}

	// Wait until direct IPv6 UDP handshake confirms on both sides.
	waitConnected := func(tr *PureIPv6Transport, peerID string) {
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if snap, ok := tr.PeerSnapshot(peerID); ok && snap.Online {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for peer %s online", peerID)
	}
	waitConnected(tA, "node-b")
	waitConnected(tB, "node-a")

	// Track concurrent Track-A gaming packets received on B while Track-B transfers files!
	var gameRxCount atomic.Int64
	tB.OnInboundPacket(func(srcPeerID string, srcVIP netip.Addr, ipv4Packet []byte) {
		if srcPeerID == "node-a" && len(ipv4Packet) == 64 {
			gameRxCount.Add(1)
		}
	})

	stopGame := make(chan struct{})
	go func() {
		pkt := make([]byte, 64)
		pkt[0] = 0x45
		pkt[9] = 17 // UDP
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stopGame:
				return
			case <-ticker.C:
				_ = tA.SendUnicast(vipB, pkt)
			}
		}
	}()
	defer close(stopGame)

	srcDir := t.TempDir()
	dstDir := t.TempDir()
	cdc := filedrop.CDCConfig{MinSize: 16 * 1024, AvgSize: 32 * 1024, MaxSize: 64 * 1024}
	cfgA := filedrop.DefaultConfig(t.TempDir())
	cfgA.RequireConfirm = false
	cfgB := filedrop.DefaultConfig(dstDir)
	cfgB.RequireConfirm = false
	mgrA := filedrop.NewManagerWithCDC(hub, tA, cfgA, cdc)
	mgrB := filedrop.NewManagerWithCDC(hub, tB, cfgB, cdc)

	waitDone := func(mgr *filedrop.Manager, id string) filedrop.TransferSnapshot {
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			for _, s := range mgr.Transfers() {
				if s.ID == id {
					if s.State == "completed" {
						return s
					}
					if s.State == "failed" || s.State == "canceled" {
						t.Fatalf("transfer %s ended in %s: %s", id, s.State, s.Error)
					}
				}
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("transfer %s timed out", id)
		return filedrop.TransferSnapshot{}
	}

	// Build 512 KiB test file with mixed structured text + random binary.
	data := make([]byte, 512*1024)
	off := 0
	for i := 0; off < len(data)/2; i++ {
		off += copy(data[off:len(data)/2], fmt.Sprintf("frame=%06d payload=ok_stream_test\n", i))
	}
	_, _ = rand.New(rand.NewSource(777)).Read(data[len(data)/2:])

	// 1. Real IPv6 loopback 4-stream encrypted Multi-TCP transfer on the exact same listenPort!
	f1 := filepath.Join(srcDir, "e2e_multitcp.bin")
	if err := os.WriteFile(f1, data, 0o600); err != nil {
		t.Fatal(err)
	}
	tr1, err := mgrA.SendFile(ctx, "node-b", f1, filedrop.SendOptions{
		Mode:    filedrop.ModeMultiTCP,
		Streams: 4,
	})
	if err != nil {
		t.Fatalf("SendFile multi_tcp: %v", err)
	}
	doneA1 := waitDone(mgrA, tr1.ID)
	doneB1 := waitDone(mgrB, tr1.ID)
	if !strings.HasPrefix(doneA1.ActiveEngine, "multi_tcp") {
		t.Fatalf("expected multi_tcp engine, got %q", doneA1.ActiveEngine)
	}
	got1, err := os.ReadFile(doneB1.FilePath)
	if err != nil || sha256.Sum256(got1) != sha256.Sum256(data) {
		t.Fatalf("multi_tcp received file mismatch (err=%v)", err)
	}

	// 2. Real IPv6 loopback BBR-UDP + 16:1 Micro-FEC transfer on a fresh un-deduplicated file!
	data2 := make([]byte, 192*1024)
	_, _ = rand.New(rand.NewSource(888)).Read(data2)
	f2 := filepath.Join(srcDir, "e2e_bbrudp.bin")
	if err := os.WriteFile(f2, data2, 0o600); err != nil {
		t.Fatal(err)
	}
	tr2, err := mgrA.SendFile(ctx, "node-b", f2, filedrop.SendOptions{
		Mode: filedrop.ModeBBRUDP,
	})
	if err != nil {
		t.Fatalf("SendFile bbr_udp: %v", err)
	}
	doneA2 := waitDone(mgrA, tr2.ID)
	doneB2 := waitDone(mgrB, tr2.ID)
	if doneA2.ActiveEngine != "bbr_udp+fec" {
		t.Fatalf("expected bbr_udp+fec engine, got %q", doneA2.ActiveEngine)
	}
	got2, err := os.ReadFile(doneB2.FilePath)
	if err != nil || sha256.Sum256(got2) != sha256.Sum256(data2) {
		t.Fatalf("bbr_udp received file mismatch (err=%v)", err)
	}

	// Verify Track-A game packets flowed uninterrupted and LastGameTxAt was tracked!
	if gameRxCount.Load() == 0 {
		t.Fatalf("expected concurrent Track-A game packets to arrive uninterrupted")
	}
	snap, ok := tA.PeerSnapshot("node-b")
	if !ok || snap.LastGameTxAt.IsZero() {
		t.Fatalf("expected LastGameTxAt populated for ScavengerGuard, got %+v", snap)
	}
}
