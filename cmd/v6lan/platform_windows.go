//go:build windows

package main

import (
	"net/netip"
	"os"
	"os/exec"

	"v6_4each/internal/core"
	"v6_4each/internal/firewall"
	"v6_4each/internal/obs"
	"v6_4each/internal/probe"
	"v6_4each/internal/vnic"
	"v6_4each/internal/watcher"
)

type windowsPlatform struct{}

var _ platformHost = windowsPlatform{}

func currentPlatform() platformHost {
	return windowsPlatform{}
}

func (windowsPlatform) NewProbe(hub *obs.Hub) core.AddressProbe {
	return probe.NewWindowsProbe(hub)
}

func (windowsPlatform) NewNIC(hub *obs.Hub) core.VirtualNIC {
	return vnic.NewWinTunNIC(hub)
}

func (windowsPlatform) NewFirewall(hub *obs.Hub) core.FirewallProvider {
	return firewall.NewWindowsFirewallProvider(hub)
}

func (windowsPlatform) NewWatcher(hub *obs.Hub, prb core.AddressProbe) core.NetWatcher {
	type localV6Provider interface {
		LocalStableV6() (netip.Addr, error)
	}
	if p, ok := prb.(localV6Provider); ok {
		return watcher.NewWindowsNetWatcher(hub, p.LocalStableV6)
	}
	return watcher.NewPollingNetWatcher(hub, prb)
}

func (windowsPlatform) AttachConsole(sub string) {
	attachParentConsoleIfNeeded(sub)
}

func (windowsPlatform) IsElevated() bool {
	return isProcessElevated()
}

func (windowsPlatform) RelaunchElevated(args []string) error {
	return relaunchElevated(args)
}

func (windowsPlatform) AcquireUIInstance(statePath string, autoOpen bool) (platformInstanceGuard, bool, error) {
	guard, alreadyRunning, err := acquireUIInstance(statePath, autoOpen)
	if guard == nil {
		return noopInstanceGuard{}, alreadyRunning, err
	}
	return guard, alreadyRunning, err
}

func (windowsPlatform) OpenAppWindow(url string) {
	// Prefer native-looking Edge/Chrome --app window with isolated profile (no first-run/restore-tabs noise).
	profileDir := uiProfileDir()
	_ = os.MkdirAll(profileDir, 0o755)
	edgePaths := []string{
		`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`,
		`C:\Program Files\Microsoft\Edge\Application\msedge.exe`,
		`C:\Program Files\Google\Chrome\Application\chrome.exe`,
	}
	for _, p := range edgePaths {
		if _, err := os.Stat(p); err == nil {
			cmd := exec.Command(p,
				"--app="+url,
				"--window-size=1220,800",
				"--no-first-run",
				"--no-default-browser-check",
				"--no-proxy-server",
				"--user-data-dir="+profileDir,
			)
			_ = cmd.Start()
			return
		}
	}
	_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
}

func (windowsPlatform) StartDesktopWindow(url string, hideToTray bool, onFatalClose func()) (platformDesktopWindow, bool) {
	win, ok := StartDesktopWindow(url, hideToTray, onFatalClose)
	if !ok || win == nil {
		return nil, false
	}
	return win, true
}

func (windowsPlatform) StartTray(cb platformTrayCallbacks) platformTray {
	tray := StartWindowsTray(TrayCallbacks{
		OpenPanel:    cb.OpenPanel,
		IsRunning:    cb.IsRunning,
		ToggleEngine: cb.ToggleEngine,
		GetJoinCode:  cb.GetJoinCode,
		Quit:         cb.Quit,
	})
	if tray == nil {
		return nil
	}
	return tray
}

func (windowsPlatform) ShowError(title, body string) {
	showMessageBox(title, body, mbOK|mbIconError)
}
