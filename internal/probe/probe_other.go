//go:build !windows && !darwin

package probe

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"time"

	"v6_4each/internal/core"
	"v6_4each/internal/obs"
)

// GenericProbe provides an OS-agnostic fallback IPv6 + LAN IPv4 probe for non-Windows/non-Darwin builds.
type GenericProbe struct {
	hub *obs.Hub
}

// NewGenericProbe constructs an OS-agnostic fallback AddressProbe.
func NewGenericProbe(hub *obs.Hub) *GenericProbe {
	return &GenericProbe{hub: hub}
}

// InspectLocal discovers local global unicast IPv6 and RFC1918 LAN IPv4 addresses via Go stdlib.
func (p *GenericProbe) InspectLocal(_ context.Context, _ uint16) (core.SelfProbeReport, error) {
	rep := core.SelfProbeReport{
		ProbedAt:   time.Now(),
		IsAdmin:    os.Geteuid() == 0,
		InboundUDP: true,
	}

	ifaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			if core.IsExcludedVirtualAdapter(iface.Name) {
				continue
			}
			addrs, aErr := iface.Addrs()
			if aErr != nil {
				continue
			}
			for _, raw := range addrs {
				ipNet, ok := raw.(*net.IPNet)
				if !ok || ipNet.IP == nil || ipNet.IP.To4() != nil {
					continue
				}
				v6 := ipNet.IP.To16()
				if v6 == nil {
					continue
				}
				addr, ok := netip.AddrFromSlice(v6)
				if !ok || !addr.IsGlobalUnicast() || addr.IsPrivate() {
					continue
				}
				info := core.ClassifyCarrierV6(addr)
				rep.HasGlobalV6 = true
				rep.Addresses = append(rep.Addresses, core.V6AddressInfo{
					Address:        addr,
					InterfaceAlias: iface.Name,
					InterfaceIndex: iface.Index,
					IsStable:       true,
					SuffixOrigin:   "global",
					CarrierHint:    info.Carrier,
				})
				if rep.StableV6 == "" {
					rep.StableV6 = addr.String()
					rep.OutboundOK = true
					rep.PortPreserved = true
					rep.CarrierHint = info.Carrier
					rep.CarrierPool = core.FormatCarrierPoolSummary(info)
					rep.IsCellularV6 = info.Cellular
				}
			}
		}
	}

	lanAddrs, _ := core.EnumerateLocalLANIPv4()
	for _, la := range lanAddrs {
		rep.LANAddrs = append(rep.LANAddrs, la.String())
	}
	rep.LANOnlyCapable = len(rep.LANAddrs) > 0

	if !rep.HasGlobalV6 {
		return rep, errors.New("未检测到公网 IPv6 地址")
	}
	return rep, nil
}

// DetectConflicts returns an empty conflict report on generic non-Windows/non-Darwin hosts.
func (p *GenericProbe) DetectConflicts(_ context.Context) (core.ConflictReport, error) {
	return core.ConflictReport{}, nil
}

// ResolveAAAA resolves AAAA records for host using the standard library resolver.
func (p *GenericProbe) ResolveAAAA(ctx context.Context, host string, _ netip.Addr) ([]netip.Addr, error) {
	ips, err := net.DefaultResolver.LookupIP(ctx, "ip6", host)
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if a, ok := netip.AddrFromSlice(ip.To16()); ok && a.Is6() {
			out = append(out, a.Unmap())
		}
	}
	return out, nil
}
