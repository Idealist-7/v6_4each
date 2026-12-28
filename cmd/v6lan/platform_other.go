//go:build !windows && !darwin

package main

import (
	"errors"
	"os"
	"os/exec"
	"runtime"

	"v6_4each/internal/core"
	"v6_4each/internal/firewall"
	"v6_4each/internal/obs"
	"v6_4each/internal/probe"
	"v6_4each/internal/vnic"
	"v6_4each/internal/watcher"
)

// genericPlatform is the default non-Windows fallback implementing our canonical platformHost contract.
// Dedicated OS backends (e.g. a future macOS utun/WKWebView backend) implement platformHost in
// platform_<os>.go and narrow this file's build tag accordingly.
type genericPlatform struct{}

var _ platformHost = genericPlatform{}

func currentPlatform() platformHost {
	return genericPlatform{}
}

func (genericPlatform) NewProbe(hub *obs.Hub) core.AddressProbe {
	return probe.NewGenericProbe(hub)
}

func (genericPlatform) NewNIC(_ *obs.Hub) core.VirtualNIC {
	return vnic.NewMockNIC()
}

func (genericPlatform) NewFirewall(hub *obs.Hub) core.FirewallProvider {
	return firewall.NewStubFirewallProvider(hub)
}

func (genericPlatform) NewWatcher(hub *obs.Hub, prb core.AddressProbe) core.NetWatcher {
	return watcher.NewPollingNetWatcher(hub, prb)
}

func (genericPlatform) AttachConsole(_ string) {}

func (genericPlatform) IsElevated() bool {
	return os.Geteuid() == 0
}

func (genericPlatform) RelaunchElevated(_ []string) error {
	return errors.New("automatic privilege elevation is not supported on this platform")
}

func (genericPlatform) AcquireUIInstance(_ string, _ bool) (platformInstanceGuard, bool, error) {
	return noopInstanceGuard{}, false, nil
}

func (genericPlatform) OpenAppWindow(url string) {
	if runtime.GOOS == "darwin" {
		_ = exec.Command("open", url).Start()
		return
	}
	_ = exec.Command("xdg-open", url).Start()
}

func (genericPlatform) StartDesktopWindow(_ string, _ bool, _ func()) (platformDesktopWindow, bool) {
	return nil, false
}

func (genericPlatform) StartTray(_ platformTrayCallbacks) platformTray {
	return nil
}

func (genericPlatform) ShowError(_, _ string) {}
