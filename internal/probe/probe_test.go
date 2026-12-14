//go:build windows

package probe

import (
	"context"
	"encoding/binary"
	"log/slog"
	"net/netip"
	"testing"

	"golang.org/x/sys/windows"

	"v6_4each/internal/core"
	"v6_4each/internal/obs"
)

func TestWindowsProbeReadOnly(t *testing.T) {
	hub, _ := obs.NewHub(obs.Config{MinLevel: slog.LevelDebug})
	p := NewWindowsProbe(hub)
	cr, err := p.DetectConflicts(context.Background())
	if err != nil {
		t.Fatalf("DetectConflicts: %v", err)
	}
	t.Logf("conflicts: hasTun=%v proxy=%q adapters=%d", cr.HasTunConflict, cr.ProxyName, len(cr.Adapters))

	addrs, err := p.ResolveAAAA(context.Background(), "stun.cloudflare.com", netip.MustParseAddr("2400:3200::1"))
	if err != nil {
		t.Logf("ResolveAAAA skipped/failed (offline?): %v", err)
		return
	}
	if len(addrs) == 0 {
		t.Fatal("expected AAAA from 2400:3200::1")
	}
	t.Logf("stun.cloudflare.com AAAA via 2400:3200::1: %v", addrs)
}

func TestWindowsProbeFiltersVirtualAndDeprecatedV6(t *testing.T) {
	cands := []v6Candidate{
		{
			alias: "Clash", desc: "Clash Tunnel",
			addr: netip.MustParseAddr("240e:1:2:3::1"), suffixOrigin: windows.IpSuffixOriginDhcp, dadState: windows.IpDadStatePreferred, preferredLifetime: 86400,
		},
		{
			alias: "Tailscale", desc: "Tailscale Tunnel",
			addr: netip.MustParseAddr("240e:1:2:3::2"), suffixOrigin: windows.IpSuffixOriginDhcp, dadState: windows.IpDadStatePreferred, preferredLifetime: 86400,
		},
		{
			alias: "vEthernet (WSL)", desc: "Hyper-V Virtual Ethernet Adapter",
			addr: netip.MustParseAddr("240e:1:2:3::3"), suffixOrigin: windows.IpSuffixOriginDhcp, dadState: windows.IpDadStatePreferred, preferredLifetime: 86400,
		},
		{
			alias: "WLAN", desc: "Intel Wi-Fi 6E AX211",
			addr: netip.MustParseAddr("240e:46d:5b10:3d21::1000"), suffixOrigin: windows.IpSuffixOriginDhcp, dadState: windows.IpDadStatePreferred, preferredLifetime: 0,
		},
		{
			alias: "WLAN", desc: "Intel Wi-Fi 6E AX211",
			addr: netip.MustParseAddr("240e:46d:5b10:3d21::2000"), suffixOrigin: windows.IpSuffixOriginDhcp, dadState: windows.IpDadStateTentative, preferredLifetime: 3600,
		},
		{
			alias: "WLAN", desc: "Intel Wi-Fi 6E AX211",
			addr: netip.MustParseAddr("240e:46d:5b10:3d21::3000"), suffixOrigin: windows.IpSuffixOriginRandom, dadState: windows.IpDadStatePreferred, preferredLifetime: 7200,
		},
		{
			alias: "WLAN", desc: "Intel Wi-Fi 6E AX211",
			addr: netip.MustParseAddr("240e:46d:5b10:3d21::4000"), suffixOrigin: windows.IpSuffixOriginDhcp, dadState: windows.IpDadStatePreferred, preferredLifetime: 1800,
		},
		{
			alias: "WLAN", desc: "Intel Wi-Fi 6E AX211",
			addr: netip.MustParseAddr("240e:46d:5b10:3d21::5000"), suffixOrigin: windows.IpSuffixOriginDhcp, dadState: windows.IpDadStatePreferred, preferredLifetime: 86400,
		},
	}

	got := filterAndSortV6Candidates(cands)
	if len(got) != 3 {
		t.Fatalf("expected 3 valid physical preferred addresses (2 stable + 1 temp), got %d: %+v", len(got), got)
	}
	if got[0].Address.String() != "240e:46d:5b10:3d21::5000" || !got[0].IsStable {
		t.Fatalf("expected highest PreferredLifetime stable address first, got %+v", got[0])
	}
	if got[1].Address.String() != "240e:46d:5b10:3d21::4000" || !got[1].IsStable {
		t.Fatalf("expected second stable address next, got %+v", got[1])
	}
	if got[2].Address.String() != "240e:46d:5b10:3d21::3000" || got[2].IsStable {
		t.Fatalf("expected temporary Random address last, got %+v", got[2])
	}
}

func TestWindowsProbeAllowsHyperVAndKVMGuestVMs(t *testing.T) {
	// Reproduces 2026-12-11 field report: Wuhan Hyper-V VM with China Mobile public IPv6
	// on "Microsoft Hyper-V Network Adapter" alongside host/tunnel noise.
	cands := []v6Candidate{
		{
			alias: "vEthernet (WSL)", desc: "Hyper-V Virtual Ethernet Adapter",
			addr: netip.MustParseAddr("2409:8a4c:1::1"), suffixOrigin: windows.IpSuffixOriginDhcp, dadState: windows.IpDadStatePreferred, preferredLifetime: 86400,
		},
		{
			alias: "vEthernet (Default Switch)", desc: "Hyper-V Virtual Ethernet Adapter",
			addr: netip.MustParseAddr("2409:8a4c:1::2"), suffixOrigin: windows.IpSuffixOriginDhcp, dadState: windows.IpDadStatePreferred, preferredLifetime: 86400,
		},
		{
			alias: "以太网", desc: "Microsoft Hyper-V Network Adapter",
			ifIndex: 5,
			addr:    netip.MustParseAddr("2409:8a4c:c15:5d51:7956:e1de:9ea2:ff38"),
			suffixOrigin: windows.IpSuffixOriginDhcp, dadState: windows.IpDadStatePreferred, preferredLifetime: 86400,
		},
		{
			alias: "Ethernet", desc: "Red Hat VirtIO Ethernet Adapter",
			ifIndex: 6,
			addr:    netip.MustParseAddr("2409:8a4c:c15:5d51::2"),
			suffixOrigin: windows.IpSuffixOriginRandom, dadState: windows.IpDadStatePreferred, preferredLifetime: 3600,
		},
	}

	got := filterAndSortV6Candidates(cands)
	if len(got) != 2 {
		t.Fatalf("expected 2 guest VM global IPv6 addresses, got %d: %+v", len(got), got)
	}
	if got[0].Address.String() != "2409:8a4c:c15:5d51:7956:e1de:9ea2:ff38" || !got[0].IsStable {
		t.Fatalf("expected Hyper-V guest NIC primary address first, got %+v", got[0])
	}
	if got[0].CarrierHint != "中国移动宽带" {
		t.Fatalf("expected China Mobile broadband carrier hint for 2409:8a4c..., got %q", got[0].CarrierHint)
	}

	// Stage 2 External vSwitch fallback: when host bridges physical NIC into "vEthernet (External)"
	extOnly := []v6Candidate{
		{
			alias: "vEthernet (WSL)", desc: "Hyper-V Virtual Ethernet Adapter",
			addr: netip.MustParseAddr("2409:8a4c:1::1"), suffixOrigin: windows.IpSuffixOriginDhcp, dadState: windows.IpDadStatePreferred, preferredLifetime: 86400,
		},
		{
			alias: "vEthernet (External)", desc: "Hyper-V Virtual Ethernet Adapter",
			addr: netip.MustParseAddr("2409:8a4c:c15:5d51::99"), suffixOrigin: windows.IpSuffixOriginDhcp, dadState: windows.IpDadStatePreferred, preferredLifetime: 86400,
		},
	}
	gotStage2 := filterAndSortV6CandidatesWithFilter(extOnly, isAlwaysExcludedV6Adapter)
	if len(gotStage2) != 1 || gotStage2[0].Address.String() != "2409:8a4c:c15:5d51::99" {
		t.Fatalf("expected external vSwitch fallback to keep vEthernet (External) only, got %+v", gotStage2)
	}
}

func TestSelectReachableV6PromotesWorkingCandidate(t *testing.T) {
	brokenStable := netip.MustParseAddr("2409:8a4c:c15:5d51:bec0:7605:d768:cc1a")
	workingTemp := netip.MustParseAddr("2409:8a4c:c15:5d51:7956:e1de:9ea2:ff38")
	cands := []core.V6AddressInfo{
		{Address: brokenStable, IsStable: true},
		{Address: workingTemp, IsStable: false},
	}

	probed := 0
	selected, res := selectReachableV6Candidate(cands, workingTemp, func(ip netip.Addr) candidateProbeResult {
		probed++
		if ip == workingTemp {
			return candidateProbeResult{outboundOK: true, outboundRTTMs: 42.5, stunOK: true, mappedEP: "[2409:8a4c:c15:5d51:7956:e1de:9ea2:ff38]:40123", portPreserved: true}
		}
		return candidateProbeResult{}
	})
	if probed != 2 {
		t.Fatalf("expected 2 probes before promoting working temp candidate, got %d", probed)
	}
	if selected.Address != workingTemp || !res.outboundOK || !res.portPreserved {
		t.Fatalf("expected workingTemp promoted, got selected=%v res=%+v", selected, res)
	}

	// When the primary stable address already passes outbound + port preservation, do not waste extra probes.
	probed = 0
	selected2, _ := selectReachableV6Candidate(cands, workingTemp, func(ip netip.Addr) candidateProbeResult {
		probed++
		return candidateProbeResult{outboundOK: true, portPreserved: true}
	})
	if probed != 1 || selected2.Address != brokenStable {
		t.Fatalf("expected short-circuit keeping primary stable with 1 probe, got probed=%d selected=%v", probed, selected2)
	}
}

func TestParseSTUNMappedAddressXorAndLegacy(t *testing.T) {
	wantIP := netip.MustParseAddr("2409:8a4c:c15:5d51:7956:e1de:9ea2:ff38")
	var wantPort uint16 = 45678
	magicAndTx := [16]byte{0x21, 0x12, 0xA4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}

	resp := make([]byte, 20+24)
	binary.BigEndian.PutUint16(resp[0:2], 0x0101)
	binary.BigEndian.PutUint16(resp[2:4], 24)
	copy(resp[4:20], magicAndTx[:])
	binary.BigEndian.PutUint16(resp[20:22], 0x0020) // XOR-MAPPED-ADDRESS
	binary.BigEndian.PutUint16(resp[22:24], 20)
	resp[25] = 0x02
	binary.BigEndian.PutUint16(resp[26:28], wantPort^0x2112)
	raw16 := wantIP.As16()
	for i := 0; i < 16; i++ {
		resp[28+i] = raw16[i] ^ magicAndTx[i]
	}

	gotIP, gotPort, ok := parseSTUNMappedAddress(resp, magicAndTx[:])
	if !ok || gotIP != wantIP || gotPort != wantPort {
		t.Fatalf("XOR-MAPPED-ADDRESS mismatch: got (%v, %d, ok=%v), want (%v, %d)", gotIP, gotPort, ok, wantIP, wantPort)
	}

	// Verify legacy MAPPED-ADDRESS (0x0001) fallback
	binary.BigEndian.PutUint16(resp[20:22], 0x0001)
	binary.BigEndian.PutUint16(resp[26:28], wantPort)
	copy(resp[28:44], raw16[:])
	gotIP, gotPort, ok = parseSTUNMappedAddress(resp, nil)
	if !ok || gotIP != wantIP || gotPort != wantPort {
		t.Fatalf("MAPPED-ADDRESS fallback mismatch: got (%v, %d, ok=%v)", gotIP, gotPort, ok)
	}
}

func TestClassifyConflictAdapterCoexistence(t *testing.T) {
	// FlClash / Mihomo taking IPv4 (metric 0) + IPv6 ::/0 default routes
	isTun, v4Conf, v6Conf := classifyConflictAdapter("FlClash", "Clash Meta TUN", "198.18.0.1", 0, true, true)
	if !isTun || !v4Conf || !v6Conf {
		t.Fatalf("expected FlClash v4+v6 conflict flagged, got isTun=%v v4=%v v6=%v", isTun, v4Conf, v6Conf)
	}
	// Physical Wi-Fi adapter with default v6 route must NOT be flagged as IPv6 TUN conflict
	isTun2, v4Conf2, v6Conf2 := classifyConflictAdapter("WLAN", "Intel Wi-Fi 6E AX211", "192.168.31.236", 25, true, true)
	if isTun2 || v4Conf2 || v6Conf2 {
		t.Fatalf("physical WLAN must not trigger TUN conflict, got isTun=%v v4=%v v6=%v", isTun2, v4Conf2, v6Conf2)
	}
}
