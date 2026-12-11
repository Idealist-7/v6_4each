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

// genericPlatform is the default cross-platform host implementing our canonical platformHost contract
// using OS-agnostic core fallbacks (GenericProbe, MockNIC, StubFirewallProvider, PollingNetWatcher).
// Platform branches (e.g. windows-dev or macos) add platform_<os>.go behind build tags to override it.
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
	switch runtime.GOOS {
	case "darwin":
		_ = exec.Command("open", url).Start()
	case "windows":
		_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	default:
		_ = exec.Command("xdg-open", url).Start()
	}
}

func (genericPlatform) StartDesktopWindow(_ string, _ bool, _ func()) (platformDesktopWindow, bool) {
	return nil, false
}

func (genericPlatform) StartTray(_ platformTrayCallbacks) platformTray {
	return nil
}

func (genericPlatform) ShowError(_, _ string) {}
