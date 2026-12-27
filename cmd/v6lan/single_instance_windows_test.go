//go:build windows

package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func newMockShutdownServer(t *testing.T, onShutdown func()) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/api/shutdown", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
		go onShutdown()
	})
	mux.HandleFunc("/api/status", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	return httptest.NewServer(mux)
}

func TestSingleInstanceMutexGuard(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "v6lan_state.json")
	guard, already, err := acquireUIInstanceWithPrivilege(statePath, false, true)
	if err != nil || already || guard == nil {
		t.Fatalf("first acquireUIInstance failed: guard=%v already=%v err=%v", guard, already, err)
	}
	guard.WriteURL("http://127.0.0.1:17699")

	// Second acquisition on same statePath (when existing instance is already elevated) must detect existing instance cleanly.
	guard2, already2, err2 := acquireUIInstanceWithPrivilege(statePath, false, true)
	if err2 != nil || !already2 || guard2 != nil {
		t.Fatalf("expected second acquireUIInstance to report alreadyRunning=true, got guard=%v already=%v err=%v", guard2, already2, err2)
	}

	guard.Release()

	// After release, acquisition must succeed again cleanly.
	guard3, already3, err3 := acquireUIInstanceWithPrivilege(statePath, false, true)
	if err3 != nil || already3 || guard3 == nil {
		t.Fatalf("re-acquire after release failed: guard=%v already=%v err=%v", guard3, already3, err3)
	}
	guard3.Release()
}

func TestElevatedInstanceTakeoverReplacesNonAdminInstance(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "v6lan_state.json")
	oldNonAdmin, already, err := acquireUIInstanceWithPrivilege(statePath, false, false)
	if err != nil || already || oldNonAdmin == nil {
		t.Fatalf("non-admin acquire failed: %v", err)
	}

	// Spin up a tiny mock /api/shutdown server that releases oldNonAdmin when hit,
	// reproducing right-click "Run as Administrator" while a non-admin tray instance is running.
	srv := newMockShutdownServer(t, func() {
		oldNonAdmin.Release()
	})
	defer srv.Close()
	oldNonAdmin.WriteURL(srv.URL)

	elevGuard, alreadyElev, errElev := acquireUIInstanceWithPrivilege(statePath, false, true)
	if errElev != nil || alreadyElev || elevGuard == nil {
		t.Fatalf("expected elevated instance to take over non-admin instance, got guard=%v already=%v err=%v", elevGuard, alreadyElev, errElev)
	}
	defer elevGuard.Release()
	elevGuard.WriteURL(srv.URL)

	rec, ok := readUIInstanceRecord(instanceInfoPath(statePath))
	if !ok || !rec.Elevated {
		t.Fatalf("expected ui_instance.json to record Elevated=true after takeover, got ok=%v rec=%+v", ok, rec)
	}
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
