//go:build windows

package probe

import (
	"context"
	"log/slog"
	"net/netip"
	"testing"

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
