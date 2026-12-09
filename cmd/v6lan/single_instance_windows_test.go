//go:build windows

package main

import (
	"path/filepath"
	"testing"
)

func TestSingleInstanceMutexGuard(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "v6lan_state.json")
	guard, already, err := acquireUIInstance(statePath, false)
	if err != nil || already || guard == nil {
		t.Fatalf("first acquireUIInstance failed: guard=%v already=%v err=%v", guard, already, err)
	}
	guard.WriteURL("http://127.0.0.1:17699")

	// Second acquisition on same statePath must detect existing instance cleanly.
	guard2, already2, err2 := acquireUIInstance(statePath, false)
	if err2 != nil || !already2 || guard2 != nil {
		t.Fatalf("expected second acquireUIInstance to report alreadyRunning=true, got guard=%v already=%v err=%v", guard2, already2, err2)
	}

	guard.Release()

	// After release, acquisition must succeed again cleanly.
	guard3, already3, err3 := acquireUIInstance(statePath, false)
	if err3 != nil || already3 || guard3 == nil {
		t.Fatalf("re-acquire after release failed: guard=%v already=%v err=%v", guard3, already3, err3)
	}
	guard3.Release()
}

func TestLoadAppIconsWindows(t *testing.T) {
	hSmall := loadSmallAppIcon()
	if hSmall == 0 {
		t.Fatal("expected non-zero small app HICON")
	}
	defer procDestroyIcon.Call(hSmall)

	hBig := loadBigAppIcon()
	if hBig == 0 {
		t.Fatal("expected non-zero big app HICON")
	}
	defer procDestroyIcon.Call(hBig)

	hFallback := createIconFromEmbeddedICO(24)
	if hFallback == 0 {
		t.Fatal("expected non-zero embedded ICO fallback HICON")
	}
	defer procDestroyIcon.Call(hFallback)
}

func TestAppendBrowserArgFlag(t *testing.T) {
	if got := appendBrowserArgFlag("", "--no-proxy-server"); got != "--no-proxy-server" {
		t.Fatalf("empty env gave %q", got)
	}
	if got := appendBrowserArgFlag("--disable-gpu", "--no-proxy-server"); got != "--disable-gpu --no-proxy-server" {
		t.Fatalf("append gave %q", got)
	}
	if got := appendBrowserArgFlag("--no-proxy-server --disable-gpu", "--no-proxy-server"); got != "--no-proxy-server --disable-gpu" {
		t.Fatalf("duplicate flag mutated env: %q", got)
	}
}
