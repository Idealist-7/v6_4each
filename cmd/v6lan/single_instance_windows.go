//go:build windows

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

type uiInstanceRecord struct {
	PID       int       `json:"pid"`
	URL       string    `json:"url"`
	Elevated  bool      `json:"elevated"`
	StartedAt time.Time `json:"started_at"`
}

type uiInstanceGuard struct {
	mutex    windows.Handle
	infoPath string
	elevated bool
}

func instanceInfoPath(statePath string) string {
	dir := filepath.Dir(statePath)
	if dir == "" || dir == "." {
		if cfgDir, err := os.UserConfigDir(); err == nil && cfgDir != "" {
			dir = filepath.Join(cfgDir, "v6_4Each")
		} else {
			dir = "."
		}
	}
	return filepath.Join(dir, "ui_instance.json")
}

func instanceMutexName(statePath string) string {
	clean := strings.ToLower(filepath.Clean(statePath))
	sum := sha256.Sum256([]byte("v6_4Each/ui/" + clean))
	return "Local\\v6_4Each_UI_" + hex.EncodeToString(sum[:4])
}

// acquireUIInstance ensures only one GUI instance owns the same statePath.
// Crucially, if an unprivileged (non-admin) background/tray instance is running and the user
// relaunches v6lan.exe via "Run as Administrator", the new elevated process gracefully shuts
// down and replaces the unprivileged instance instead of waking up the powerless non-admin window.
func acquireUIInstance(statePath string, autoOpen bool) (*uiInstanceGuard, bool, error) {
	return acquireUIInstanceWithPrivilege(statePath, autoOpen, isProcessElevated())
}

func acquireUIInstanceWithPrivilege(statePath string, autoOpen bool, curElevated bool) (*uiInstanceGuard, bool, error) {
	namePtr, err := windows.UTF16PtrFromString(instanceMutexName(statePath))
	if err != nil {
		return nil, false, err
	}
	h, err := windows.CreateMutex(nil, false, namePtr)
	if h == 0 {
		return nil, false, err
	}
	infoPath := instanceInfoPath(statePath)

	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		_ = windows.CloseHandle(h)
		rec, hasRec := readUIInstanceRecord(infoPath)

		// Elevated takeover: replace an existing non-admin instance so right-click "Run as Administrator"
		// actually runs with Administrator privileges rather than focusing the old unprivileged process.
		if curElevated && hasRec && !rec.Elevated {
			if rec.URL != "" {
				requestShutdownExistingUI(rec.URL)
			}
			for i := 0; i < 25; i++ {
				time.Sleep(100 * time.Millisecond)
				h2, err2 := windows.CreateMutex(nil, false, namePtr)
				if h2 != 0 && !errors.Is(err2, windows.ERROR_ALREADY_EXISTS) {
					return &uiInstanceGuard{mutex: h2, infoPath: infoPath, elevated: curElevated}, false, nil
				}
				if h2 != 0 {
					_ = windows.CloseHandle(h2)
				}
				if i == 11 && rec.PID > 0 && rec.PID != os.Getpid() {
					terminateSameExeProcess(rec.PID)
				}
			}
		}

		if hasRec && rec.URL != "" {
			if pingExistingUI(rec.URL) {
				focusedNative := focusExistingUI(rec.URL)
				if autoOpen && !focusedNative {
					currentPlatform().OpenAppWindow(rec.URL)
				}
				return nil, true, nil
			}
		}
		if autoOpen {
			showMessageBox(
				"v6_4Each 已在运行",
				"检测到另一个 v6_4Each 实例正在运行，请查看右下角系统托盘图标；如果无响应请在任务管理器结束旧的 v6lan.exe 后重试。",
				mbOK|mbIconWarning,
			)
		}
		return nil, true, nil
	}

	return &uiInstanceGuard{mutex: h, infoPath: infoPath, elevated: curElevated}, false, nil
}

func (g *uiInstanceGuard) WriteURL(url string) {
	if g == nil || g.infoPath == "" || url == "" {
		return
	}
	_ = os.MkdirAll(filepath.Dir(g.infoPath), 0o755)
	b, err := json.MarshalIndent(uiInstanceRecord{
		PID:       os.Getpid(),
		URL:       url,
		Elevated:  g.elevated,
		StartedAt: time.Now(),
	}, "", "  ")
	if err != nil {
		return
	}
	tmp := fmt.Sprintf("%s.%d.tmp", g.infoPath, os.Getpid())
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, g.infoPath)
	}
}

func (g *uiInstanceGuard) Release() {
	if g == nil {
		return
	}
	if g.infoPath != "" {
		_ = os.Remove(g.infoPath)
	}
	if g.mutex != 0 {
		_ = windows.CloseHandle(g.mutex)
		g.mutex = 0
	}
}

func readUIInstanceRecord(path string) (uiInstanceRecord, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return uiInstanceRecord{}, false
	}
	var rec uiInstanceRecord
	if err := json.Unmarshal(b, &rec); err != nil {
		return uiInstanceRecord{}, false
	}
	return rec, true
}

func pingExistingUI(baseURL string) bool {
	cli := &http.Client{Timeout: 800 * time.Millisecond}
	resp, err := cli.Get(strings.TrimRight(baseURL, "/") + "/api/status")
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func focusExistingUI(baseURL string) bool {
	cli := &http.Client{Timeout: 800 * time.Millisecond}
	resp, err := cli.Post(strings.TrimRight(baseURL, "/")+"/api/ui/focus", "application/json", nil)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	var body struct {
		FocusedNative bool `json:"focused_native"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&body)
	return body.FocusedNative
}

func requestShutdownExistingUI(baseURL string) {
	cli := &http.Client{Timeout: 800 * time.Millisecond}
	resp, err := cli.Post(strings.TrimRight(baseURL, "/")+"/api/shutdown", "application/json", nil)
	if err == nil && resp != nil {
		_ = resp.Body.Close()
	}
}

// terminateSameExeProcess safely terminates a stuck background instance of our own executable
// after graceful /api/shutdown timed out, verifying executable basename to guard against PID reuse.
func terminateSameExeProcess(pid int) {
	myExe, err := os.Executable()
	if err != nil || myExe == "" {
		return
	}
	myBase := strings.ToLower(filepath.Base(myExe))
	hProc, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil || hProc == 0 {
		return
	}
	defer windows.CloseHandle(hProc)

	var buf [windows.MAX_PATH]uint16
	sz := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(hProc, 0, &buf[0], &sz); err != nil {
		return
	}
	targetExe := windows.UTF16ToString(buf[:sz])
	if strings.ToLower(filepath.Base(targetExe)) != myBase {
		return
	}
	_ = windows.TerminateProcess(hProc, 0)
}
