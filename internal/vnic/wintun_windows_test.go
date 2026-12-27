//go:build windows

package vnic

import (
	"log/slog"
	"strings"
	"sync"
	"testing"

	"golang.org/x/sys/windows"

	"v6_4each/internal/obs"
)

func TestWinTunCloseWriteNoRace(t *testing.T) {
	hub, _ := obs.NewHub(obs.Config{MinLevel: slog.LevelError})
	nic := NewWinTunNIC(hub)

	// Hammer WritePacket, ReadPacket, Info, and Close concurrently under -race
	// to guarantee the RLock/Lock discipline never panics or races.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			pkt := make([]byte, 64)
			for j := 0; j < 200; j++ {
				_ = nic.WritePacket(pkt)
				_ = nic.Info()
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for j := 0; j < 50; j++ {
			_ = nic.Close()
		}
	}()
	wg.Wait()
}

func TestFormatWinTunOpenErrorDistinguishesElevatedVsNonAdmin(t *testing.T) {
	// 1. Non-admin Access Denied reports elevated=false factually
	nonAdminErr := formatWinTunOpenError("v6lan", windows.ERROR_ACCESS_DENIED, false, "")
	if !strings.Contains(nonAdminErr.Error(), "elevated=false") || !strings.Contains(nonAdminErr.Error(), "一键以管理员重启") {
		t.Fatalf("unexpected non-admin error wording: %v", nonAdminErr)
	}

	// 2. Elevated Admin Access Denied must NEVER falsely claim non-admin; must surface neutral structured facts + native detail
	elevErr := formatWinTunOpenError("v6lan", windows.ERROR_ACCESS_DENIED, true, "Failed to install driver: Access is denied")
	if strings.Contains(elevErr.Error(), "elevated=false") || strings.Contains(elevErr.Error(), "联想") {
		t.Fatalf("elevated error must stay neutral and never misreport non-admin: %v", elevErr)
	}
	if !strings.Contains(elevErr.Error(), "elevated=true") ||
		!strings.Contains(elevErr.Error(), "DeviceInstall") ||
		!strings.Contains(elevErr.Error(), "Failed to install driver") {
		t.Fatalf("expected elevated neutral structured diagnosis + native log detail, got: %v", elevErr)
	}

	// 3. Missing DLL warns against running inside unextracted zip archive
	missErr := formatWinTunOpenError("v6lan", windows.ERROR_MOD_NOT_FOUND, true, "")
	if !strings.Contains(missErr.Error(), "完整解压") {
		t.Fatalf("expected zip extraction hint on missing DLL, got: %v", missErr)
	}
}

func TestNativeLogRingCaptureSinceMark(t *testing.T) {
	ring := &nativeLogRing{}
	_, _ = ring.Write([]byte("early boot line\n"))
	mark := ring.mark()
	_, _ = ring.Write([]byte("Failed to install driver (error 0x5)\n"))
	_, _ = ring.Write([]byte("Failed to create adapter\n"))

	got := ring.since(mark)
	if strings.Contains(got, "early boot") || !strings.Contains(got, "error 0x5") || !strings.Contains(got, "Failed to create adapter") {
		t.Fatalf("unexpected captured ring slice: %q", got)
	}
}
