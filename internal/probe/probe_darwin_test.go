//go:build darwin

package probe

import (
	"context"
	"log/slog"
	"net"
	"strings"
	"testing"

	"v6_4each/internal/obs"
)

func TestDarwinProbeDetectConflicts(t *testing.T) {
	hub, err := obs.NewHub(obs.Config{MinLevel: slog.LevelDebug})
	if err != nil {
		t.Fatalf("NewHub: %v", err)
	}
	p := NewDarwinProbe(hub)
	cr, err := p.DetectConflicts(context.Background())
	if err != nil {
		t.Fatalf("DetectConflicts: %v", err)
	}
	t.Logf("conflicts: hasTun=%v proxy=%q adapters=%d recs=%d",
		cr.HasTunConflict, cr.ProxyName, len(cr.Adapters), len(cr.Recommendations))
	for _, a := range cr.Adapters {
		t.Logf("adapter %s idx=%d ipv4=%s tun=%v conflict=%v", a.InterfaceAlias, a.IfIndex, a.IPv4, a.IsTUN, a.IsProxyConflict)
	}
	for _, rec := range cr.Recommendations {
		t.Logf("recommendation: %s", rec)
	}

	idle, err := addressLessUtuns()
	if err != nil {
		t.Fatalf("addressLessUtuns: %v", err)
	}
	for _, a := range cr.Adapters {
		if idle[a.InterfaceAlias] {
			t.Errorf("address-less utun %s was flagged as a conflict", a.InterfaceAlias)
		}
		if strings.Contains(strings.ToLower(a.InterfaceAlias), "utun") && a.IPv4 == "" {
			t.Errorf("utun %s was flagged without an IPv4 address", a.InterfaceAlias)
		}
	}

	addrs, err := p.enumerateGlobalV6()
	if err != nil {
		t.Fatalf("enumerateGlobalV6: %v", err)
	}
	t.Logf("global v6: %d", len(addrs))
	for _, a := range addrs {
		t.Logf("v6 %s if=%s idx=%d stable=%v origin=%s carrier=%s",
			a.Address, a.InterfaceAlias, a.InterfaceIndex, a.IsStable, a.SuffixOrigin, a.CarrierHint)
	}
}

func addressLessUtuns() (map[string]bool, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	idle := map[string]bool{}
	for _, ifi := range ifaces {
		if !strings.Contains(strings.ToLower(ifi.Name), "utun") {
			continue
		}
		addrs, err := ifi.Addrs()
		if err != nil {
			return nil, err
		}
		has4 := false
		for _, addr := range addrs {
			ip, ok := ipFromAddr(addr)
			if ok && ip.Is4() {
				has4 = true
				break
			}
		}
		if !has4 {
			idle[ifi.Name] = true
		}
	}
	return idle, nil
}
