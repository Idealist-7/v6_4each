//go:build windows

package main

import (
	"os"
	"os/exec"

	"v6_4each/internal/core"
	"v6_4each/internal/obs"
	"v6_4each/internal/probe"
	"v6_4each/internal/vnic"
)

func newPlatformProbe(hub *obs.Hub) core.AddressProbe {
	return probe.NewWindowsProbe(hub)
}

func newPlatformNIC(hub *obs.Hub) core.VirtualNIC {
	return vnic.NewWinTunNIC(hub)
}

func openAppWindow(url string) {
	// Prefer native-looking Edge/Chrome --app window (FlClash-like standalone window), fallback to explorer.
	edgePaths := []string{
		`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`,
		`C:\Program Files\Microsoft\Edge\Application\msedge.exe`,
		`C:\Program Files\Google\Chrome\Application\chrome.exe`,
	}
	for _, p := range edgePaths {
		if _, err := os.Stat(p); err == nil {
			_ = exec.Command(p, "--app="+url, "--window-size=1180,780").Start()
			return
		}
	}
	_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
}
