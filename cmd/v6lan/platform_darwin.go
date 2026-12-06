//go:build darwin

package main

import (
	"os/exec"

	"v6_4each/internal/core"
	"v6_4each/internal/obs"
	"v6_4each/internal/probe"
	"v6_4each/internal/vnic"
)

func newPlatformProbe(hub *obs.Hub) core.AddressProbe {
	return probe.NewDarwinProbe(hub)
}

func newPlatformNIC(hub *obs.Hub) core.VirtualNIC {
	return vnic.NewUtunNIC(hub)
}

func openAppWindow(url string) {
	_ = exec.Command("open", url).Start()
}
