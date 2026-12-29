//go:build darwin

package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestAppBundlePath(t *testing.T) {
	got := appBundlePath("/Applications/v6_4Each.app/Contents/MacOS/v6lan")
	if got != "/Applications/v6_4Each.app" {
		t.Fatalf("bundle path = %q", got)
	}
	if appBundlePath("/Users/me/src/v6lan") != "" {
		t.Fatal("a loose binary is not a bundle")
	}
}

func TestNormalizeUIArgs(t *testing.T) {
	got := normalizeUIArgs(nil)
	if len(got) != 1 || got[0] != "ui" {
		t.Fatalf("empty args = %#v", got)
	}
	got = normalizeUIArgs([]string{"probe", "-port", "0"})
	if len(got) != 3 || got[0] != "probe" {
		t.Fatalf("subcommand args = %#v", got)
	}
}

func TestPrepareElevatedArgsKeepsUserState(t *testing.T) {
	got := prepareElevatedArgs([]string{"-psn_0_123"}, "/Users/me/Library/Application Support/v6_4Each/v6lan_state.json")
	want := []string{"ui", "-no-elevate", "-state", "/Users/me/Library/Application Support/v6_4Each/v6lan_state.json"}
	if len(got) != len(want) {
		t.Fatalf("args = %#v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("args = %#v", got)
		}
	}
	again := prepareElevatedArgs([]string{"ui", "-state", "/tmp/custom.json"}, "/Users/me/state.json")
	if countState(again) != 1 {
		t.Fatalf("state flag duplicated: %#v", again)
	}
}

func countState(args []string) int {
	n := 0
	for _, a := range args {
		if a == "-state" || strings.HasPrefix(a, "-state=") {
			n++
		}
	}
	return n
}

func TestHelperFileTrusted(t *testing.T) {
	if !helperFileTrusted(0, 0o755, true) {
		t.Fatal("root-owned, not group-writable, same bytes")
	}
	if helperFileTrusted(501, 0o755, true) {
		t.Fatal("a user-owned binary must not be trusted")
	}
	if helperFileTrusted(0, 0o775, true) {
		t.Fatal("a group-writable binary must not be trusted")
	}
	if helperFileTrusted(0, 0o755, false) {
		t.Fatal("a different binary must not be trusted")
	}
}

func TestPrivilegedInstallScript(t *testing.T) {
	script := privilegedInstallScript("/Applications/v6_4Each.app/Contents/MacOS/v6lan", "/tmp/Info.plist")
	if !strings.Contains(script, privilegedHelperBin) || !strings.Contains(script, "NOPASSWD:") {
		t.Fatalf("script missing the helper rule:\n%s", script)
	}
	if strings.Contains(script, "NOPASSWD: ALL") {
		t.Fatal("sudoers must name the helper only")
	}
	if !strings.Contains(script, "visudo -cf") || !strings.Contains(script, "rm -f") {
		t.Fatal("a rejected sudoers file must be removed")
	}
	if _, err := os.Stat("/Applications/v6_4Each.app/Contents/Resources/AppIcon.icns"); err == nil {
		if !strings.Contains(script, "AppIcon.icns") {
			t.Fatal("helper install must copy the app icon so the Dock process is not blank")
		}
	}
}

func TestSecondLaunchSeesHeldLock(t *testing.T) {
	if os.Getenv("V6_HOLD_LOCK") == "1" {
		f, err := os.OpenFile(os.Getenv("V6_LOCK_PATH"), os.O_CREATE|os.O_RDWR, 0o666)
		if err != nil {
			t.Fatal(err)
		}
		if err := unix.Flock(int(f.Fd()), unix.LOCK_EX); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(f, "http://127.0.0.1:17640"); err != nil {
			t.Fatal(err)
		}
		_ = f.Sync()
		time.Sleep(5 * time.Second)
		return
	}

	dir := t.TempDir()
	state := filepath.Join(dir, "v6lan_state.json")
	if held, url := runningUIURL(state); held || url != "" {
		t.Fatalf("missing lock reported held=%v url=%q", held, url)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestSecondLaunchSeesHeldLock$")
	cmd.Env = append(os.Environ(), "V6_HOLD_LOCK=1", "V6_LOCK_PATH="+instanceLockPath(state))
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill() }()

	deadline := time.Now().Add(2 * time.Second)
	var held bool
	var url string
	for time.Now().Before(deadline) {
		held, url = runningUIURL(state)
		if held {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !held || url != "http://127.0.0.1:17640" {
		t.Fatalf("second launch held=%v url=%q", held, url)
	}
}

func TestFocusRunningUI(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer srv.Close()
	if !focusRunningUI(srv.URL) {
		t.Fatal("focus should succeed")
	}
	if got != "/api/ui/focus" {
		t.Fatalf("path %s", got)
	}
	if focusRunningUI("not a url") {
		t.Fatal("reject a non-http address")
	}
}

func TestWritableDir(t *testing.T) {
	if !writableDir(filepath.Join(t.TempDir(), "logs")) {
		t.Fatal("a fresh directory should be writable")
	}
}
