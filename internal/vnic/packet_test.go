package vnic

import (
	"context"
	"encoding/binary"
	"log/slog"
	"net/netip"
	"testing"

	"v6_4each/internal/core"
	"v6_4each/internal/obs"
)

func buildFakeIPv4UDP(src, dst [4]byte, sport, dport uint16, payload []byte) []byte {
	total := 20 + 8 + len(payload)
	pkt := make([]byte, total)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(total))
	pkt[8] = 64
	pkt[9] = 17
	copy(pkt[12:16], src[:])
	copy(pkt[16:20], dst[:])
	binary.BigEndian.PutUint16(pkt[20:22], sport)
	binary.BigEndian.PutUint16(pkt[22:24], dport)
	binary.BigEndian.PutUint16(pkt[24:26], uint16(8+len(payload)))
	copy(pkt[28:], payload)
	return RewriteIPv4UDP(pkt, src, dst)
}

func TestRewriteAndBroadcastBridge(t *testing.T) {
	hub, _ := obs.NewHub(obs.Config{MinLevel: slog.LevelDebug})
	subnet := netip.MustParsePrefix("10.66.0.0/16")
	localVIP := netip.MustParseAddr("10.66.0.2")
	remoteVIP := netip.MustParseAddr("10.66.0.1")

	csGame := core.GameProfile{
		ID:              "cs16_p47",
		MinSubnetPrefix: 16,
		DiscoveryPorts:  []core.PortRange{{Proto: "udp", Start: 27015, End: 27020}},
	}
	ronGame := core.GameProfile{
		ID:             "ron_tp",
		DiscoveryPorts: []core.PortRange{{Proto: "udp", Start: 34987, End: 34987}},
	}

	// CS 1.6 packet redirected from 255.255.255.255 to 10.66.255.255 by SendtoRedirect hook
	bridge := NewSendtoRedirectBridge(hub, subnet)
	a2sQuery := append([]byte{0xff, 0xff, 0xff, 0xff, 0x54}, []byte("Source Engine Query\x00")...)
	rawOut := buildFakeIPv4UDP([4]byte{10, 66, 0, 2}, [4]byte{10, 66, 255, 255}, 63572, 27015, a2sQuery)

	isBcast, fanout, drop := bridge.ProcessOutbound(rawOut, csGame, localVIP)
	if !isBcast || drop {
		t.Fatalf("expected CS 1.6 broadcast fanout, got isBcast=%v drop=%v", isBcast, drop)
	}
	info, ok := ParseIPv4UDP(fanout)
	if !ok || info.DstIP != [4]byte{255, 255, 255, 255} || info.SrcIP != localVIP.As4() {
		t.Fatalf("unexpected normalized fanout header: %+v", info)
	}

	// Inbound injection preserves remote sender virtual IP and targets directed broadcast 10.66.255.255
	injected, ok := bridge.PrepareInbound(fanout, remoteVIP, localVIP, csGame)
	if !ok {
		t.Fatal("expected PrepareInbound ok")
	}
	inInfo, _ := ParseIPv4UDP(injected)
	if inInfo.SrcIP != remoteVIP.As4() || inInfo.DstIP != [4]byte{10, 66, 255, 255} {
		t.Fatalf("unexpected inbound header: %+v", inInfo)
	}

	// Verify IPv4 checksum == 0 after verification fold
	if sum := core.OnesComplementSum(0, injected[:20]); sum != 0xffff {
		t.Fatalf("bad IPv4 checksum: 0x%04x", sum)
	}

	// Verify RoN DP8 duplicate broadcast suppression
	ronPayload := []byte{0x00, 0x02, 0x81, 0x0e, 0x01, 0xfe}
	ron1 := buildFakeIPv4UDP([4]byte{10, 66, 0, 2}, [4]byte{255, 255, 255, 255}, 50001, 34987, ronPayload)
	ron2 := buildFakeIPv4UDP([4]byte{192, 168, 1, 6}, [4]byte{255, 255, 255, 255}, 50001, 34987, ronPayload)

	_, _, drop1 := bridge.ProcessOutbound(ron1, ronGame, localVIP)
	_, _, drop2 := bridge.ProcessOutbound(ron2, ronGame, localVIP)
	if drop1 || !drop2 {
		t.Fatalf("expected RoN first pass and second duplicate dropped, got drop1=%v drop2=%v", drop1, drop2)
	}
}

func TestMockNICReopenLifecycle(t *testing.T) {
	nic := NewMockNIC()
	pfx := netip.MustParsePrefix("10.66.0.1/16")
	for i := 0; i < 2; i++ {
		if err := nic.Open(context.Background(), "v6lan", pfx, 1500, 1); err != nil {
			t.Fatalf("open #%d failed: %v", i+1, err)
		}
		nic.InjectOutbound([]byte{0x45, 0x00, 0x00, 0x14})
		buf := make([]byte, 64)
		n, err := nic.ReadPacket(buf)
		if err != nil || n != 4 {
			t.Fatalf("read #%d got n=%d err=%v", i+1, n, err)
		}
		if err := nic.Close(); err != nil {
			t.Fatalf("close #%d failed: %v", i+1, err)
		}
	}
}

func TestMinecraftMulticastDiscoveryBridge(t *testing.T) {
	hub, _ := obs.NewHub(obs.Config{MinLevel: slog.LevelDebug})
	subnet := netip.MustParsePrefix("10.66.0.0/16")
	hostVIP := netip.MustParseAddr("10.66.0.1")
	peerVIP := netip.MustParseAddr("10.66.0.2")
	bridge := NewMetricWinTunBridge(hub, subnet)

	mcGame := core.GameProfile{
		ID:             "open_world",
		AllowMulticast: true,
		DiscoveryPorts: []core.PortRange{{Proto: "udp", Start: 4445, End: 4445}},
	}

	// 1. Minecraft Java Open-to-LAN multicast (224.0.2.60:4445) should be forwarded,
	//    while OS mDNS multicast (224.0.0.251:5353) must stay ignored.
	mcPkt := buildFakeIPv4UDP([4]byte{192, 168, 1, 5}, [4]byte{224, 0, 2, 60}, 51234, 4445, []byte("[MOTD]Test[/MOTD][AD]25565[/AD]"))
	isBcast, fanout, drop := bridge.ProcessOutbound(mcPkt, mcGame, hostVIP)
	if !isBcast || drop {
		t.Fatalf("expected Minecraft multicast forwarded, got isBcast=%v drop=%v", isBcast, drop)
	}
	mdnsPkt := buildFakeIPv4UDP([4]byte{192, 168, 1, 5}, [4]byte{224, 0, 0, 251}, 5353, 5353, []byte("mdns-noise"))
	if isB2, _, _ := bridge.ProcessOutbound(mdnsPkt, mcGame, hostVIP); isB2 {
		t.Fatalf("expected OS mDNS multicast ignored")
	}

	// 2. Peer receives rewritten unicast (src=hostVIP, dst=peerVIP) so MulticastSocket(4445) gets it.
	injected, ok := bridge.PrepareInbound(fanout, hostVIP, peerVIP, mcGame)
	if !ok {
		t.Fatal("expected PrepareInbound ok for Minecraft multicast")
	}
	info, ok := ParseIPv4UDP(injected)
	if !ok || info.SrcIP != hostVIP.As4() || info.DstIP != peerVIP.As4() || info.DstPort != 4445 {
		t.Fatalf("unexpected inbound Minecraft discovery packet: %+v", info)
	}
}

func TestLocalSendMulticastDiscoveryBridge(t *testing.T) {
	hub, _ := obs.NewHub(obs.Config{MinLevel: slog.LevelDebug})
	subnet := netip.MustParsePrefix("10.66.0.0/16")
	hostVIP := netip.MustParseAddr("10.66.0.1")
	peerVIP := netip.MustParseAddr("10.66.0.2")
	bridge := NewMetricWinTunBridge(hub, subnet)

	lsGame := core.GameProfile{
		ID:                 "file_transfer",
		AllowMulticast:     true,
		MulticastEndpoints: []string{"224.0.0.167:53317"},
		DiscoveryPorts:     []core.PortRange{{Proto: "udp", Start: 53317, End: 53317}},
	}

	// LocalSend multicast announcement (224.0.0.167:53317) must be forwarded; Minecraft multicast is rejected in file_transfer preset.
	lsPkt := buildFakeIPv4UDP([4]byte{192, 168, 31, 12}, [4]byte{224, 0, 0, 167}, 53317, 53317, []byte(`{"alias":"PC-A","port":53317}`))
	isBcast, fanout, drop := bridge.ProcessOutbound(lsPkt, lsGame, hostVIP)
	if !isBcast || drop {
		t.Fatalf("expected LocalSend multicast forwarded, got isBcast=%v drop=%v", isBcast, drop)
	}
	mcPkt := buildFakeIPv4UDP([4]byte{192, 168, 31, 12}, [4]byte{224, 0, 2, 60}, 51234, 4445, []byte("[MOTD]Test[/MOTD]"))
	if isB2, _, _ := bridge.ProcessOutbound(mcPkt, lsGame, hostVIP); isB2 {
		t.Fatalf("expected non-LocalSend multicast ignored in file_transfer preset")
	}

	injected, ok := bridge.PrepareInbound(fanout, hostVIP, peerVIP, lsGame)
	if !ok {
		t.Fatal("expected PrepareInbound ok for LocalSend multicast")
	}
	info, ok := ParseIPv4UDP(injected)
	if !ok || info.SrcIP != hostVIP.As4() || info.DstIP != peerVIP.As4() || info.DstPort != 53317 {
		t.Fatalf("unexpected inbound LocalSend discovery packet: %+v", info)
	}
}
