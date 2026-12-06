//go:build windows

package probe

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"v6_4each/internal/core"
	"v6_4each/internal/obs"
)

// WindowsProbe implements AddressProbe using Win32 winipcfg APIs + explicit-bind IPv6 STUN/DNS.
type WindowsProbe struct {
	hub *obs.Hub
	log *slog.Logger
}

// NewWindowsProbe creates a Windows IPv6 and conflict auditor.
func NewWindowsProbe(hub *obs.Hub) *WindowsProbe {
	return &WindowsProbe{
		hub: hub,
		log: hub.Component("probe"),
	}
}

// InspectLocal audits admin rights, global stable/temp IPv6, FlClash conflicts, domestic outbound, and STUN port preservation.
func (p *WindowsProbe) InspectLocal(ctx context.Context, bindPort uint16) (core.SelfProbeReport, error) {
	rep := core.SelfProbeReport{
		IsAdmin:  isElevatedAdmin(),
		ProbedAt: time.Now(),
	}

	v6Addrs, err := p.enumerateGlobalV6()
	if err != nil {
		return rep, err
	}
	rep.Addresses = v6Addrs
	for _, a := range v6Addrs {
		rep.HasGlobalV6 = true
		if a.IsStable && rep.StableV6 == "" {
			rep.StableV6 = a.Address.String()
			rep.CarrierHint = a.CarrierHint
		} else if !a.IsStable && rep.TempV6 == "" {
			rep.TempV6 = a.Address.String()
		}
	}

	conflicts, err := p.DetectConflicts(ctx)
	if err == nil {
		rep.Conflicts = conflicts
	}

	if rep.StableV6 != "" {
		stableIP, _ := netip.ParseAddr(rep.StableV6)
		if rtt, ok := p.probeDomesticDNS(stableIP, bindPort); ok {
			rep.OutboundOK = true
			rep.OutboundRTTMs = rtt
		}
		if mapped, preserved, ok := p.probeSTUN(stableIP, bindPort); ok {
			rep.MappedEndpoint = mapped
			rep.PortPreserved = preserved
		}
	}

	// Verify AAAA hijack when a low-metric virtual TUN adapter is active
	if rep.Conflicts.HasTunConflict {
		if sysAddrs, _ := net.DefaultResolver.LookupNetIP(ctx, "ip6", "stun.cloudflare.com"); len(sysAddrs) == 0 {
			rep.Conflicts.StripsAAAA = true
			rep.Conflicts.Recommendations = append(rep.Conflicts.Recommendations,
				"系统默认 DNS 未返回 IPv6 AAAA 记录，域名解析已自动直连 2400:3200::1 绕过。")
		}
	}

	return rep, nil
}

// DetectConflicts inspects active IPv4 adapters and routes for low-metric virtual/TUN/VPN/accelerator
// adapters that hijack Windows default 255.255.255.255 limited broadcast routing.
func (p *WindowsProbe) DetectConflicts(_ context.Context) (core.ConflictReport, error) {
	var cr core.ConflictReport
	adapters, err := winipcfg.GetAdaptersAddresses(windows.AF_UNSPEC, winipcfg.GAAFlagIncludePrefix)
	if err != nil {
		return cr, fmt.Errorf("GetAdaptersAddresses: %w", err)
	}
	routes, _ := winipcfg.GetIPForwardTable2(windows.AF_INET)

	defaultRouteLUIDs := make(map[winipcfg.LUID]bool)
	for _, r := range routes {
		if r.DestinationPrefix.PrefixLength == 0 {
			defaultRouteLUIDs[r.InterfaceLUID] = true
		}
	}

	for _, a := range adapters {
		if a.OperStatus != winipcfg.IfOperStatusUp {
			continue
		}
		alias := a.FriendlyName()
		desc := a.Description()
		lower := strings.ToLower(alias + " " + desc)
		if strings.Contains(lower, "loopback") || strings.Contains(lower, "v6lan") {
			continue
		}
		ipv4 := firstIPv4(a)
		isTun := strings.Contains(lower, "clash") || strings.Contains(lower, "meta") ||
			strings.Contains(lower, "mihomo") || strings.Contains(lower, "sing") ||
			strings.Contains(lower, "v2ray") || strings.Contains(lower, "nekobox") ||
			strings.Contains(lower, "tun") || strings.Contains(lower, "tap") ||
			strings.Contains(lower, "wireguard") || strings.Contains(lower, "openvpn") ||
			strings.Contains(lower, "tailscale") || strings.Contains(lower, "zerotier") ||
			strings.Contains(lower, "uu") || strings.Contains(lower, "leigod") ||
			strings.Contains(lower, "xunyou") || strings.Contains(lower, "vpn") ||
			strings.Contains(lower, "wintun") || strings.HasPrefix(ipv4, "198.18.")
		// Any virtual adapter or suspiciously low-metric (<=5) adapter taking 0.0.0.0/0 steals 255.255.255.255.
		isConflict := (isTun || a.Ipv4Metric <= 5) && a.Ipv4Metric <= 5 && defaultRouteLUIDs[a.LUID]

		info := core.AdapterMetricInfo{
			InterfaceAlias:  alias,
			IfIndex:         int(a.IfIndex),
			Metric:          int(a.Ipv4Metric),
			IPv4:            ipv4,
			IsTUN:           isTun,
			IsProxyConflict: isConflict,
			HasDefaultRoute: defaultRouteLUIDs[a.LUID],
		}
		cr.Adapters = append(cr.Adapters, info)
		if isConflict {
			cr.HasTunConflict = true
			if cr.ProxyName == "" {
				cr.ProxyName = alias
			}
			cr.Recommendations = append(cr.Recommendations,
				fmt.Sprintf("检测到「%s」(%s, metric %d) 优先接管默认路由，可能拦截 255.255.255.255 游戏广播；建议切换 sendto_redirect 或暂关第三方代理/加速器。", alias, ipv4, a.Ipv4Metric))
		}
	}
	return cr, nil
}

// ResolveAAAA queries AAAA records directly against bypassDNS (e.g. 2400:3200::1) over UDP6,
// bypassing local TUN DNS hijackers (such as FlClash 198.18.0.2).
func (p *WindowsProbe) ResolveAAAA(ctx context.Context, host string, bypassDNS netip.Addr) ([]netip.Addr, error) {
	return resolveAAAA(ctx, host, bypassDNS)
}

func (p *WindowsProbe) enumerateGlobalV6() ([]core.V6AddressInfo, error) {
	adapters, err := winipcfg.GetAdaptersAddresses(windows.AF_INET6, winipcfg.GAAFlagIncludePrefix)
	if err != nil {
		return nil, err
	}
	var out []core.V6AddressInfo
	for _, a := range adapters {
		if a.OperStatus != winipcfg.IfOperStatusUp {
			continue
		}
		alias := a.FriendlyName()
		lower := strings.ToLower(alias + " " + a.Description())
		if strings.Contains(lower, "loopback") || strings.Contains(lower, "v6lan") || strings.Contains(lower, "clash") {
			continue
		}
		for u := a.FirstUnicastAddress; u != nil; u = u.Next {
			ip := u.Address.IP()
			if ip == nil {
				continue
			}
			addr, ok := netip.AddrFromSlice(ip)
			if !ok || !addr.Is6() {
				continue
			}
			addr = addr.Unmap()
			if !addr.IsGlobalUnicast() || addr.IsPrivate() {
				continue
			}
			isStable := u.SuffixOrigin != windows.IpSuffixOriginRandom
			out = append(out, core.V6AddressInfo{
				InterfaceAlias: alias,
				InterfaceIndex: int(a.IPv6IfIndex),
				Address:        addr,
				IsStable:       isStable,
				SuffixOrigin:   suffixOriginName(u.SuffixOrigin),
				CarrierHint:    detectCarrier(addr.String()),
			})
		}
	}
	return out, nil
}

func (p *WindowsProbe) probeDomesticDNS(stableV6 netip.Addr, port uint16) (float64, bool) {
	return probeDomesticDNS(stableV6, port)
}

func (p *WindowsProbe) probeSTUN(stableV6 netip.Addr, port uint16) (string, bool, bool) {
	return probeSTUN(stableV6, port)
}

func firstIPv4(a *winipcfg.IPAdapterAddresses) string {
	for u := a.FirstUnicastAddress; u != nil; u = u.Next {
		if ip := u.Address.IP(); ip != nil {
			if v4 := ip.To4(); v4 != nil {
				return v4.String()
			}
		}
	}
	return ""
}

func suffixOriginName(o int32) string {
	switch o {
	case windows.IpSuffixOriginRandom:
		return "Random"
	case windows.IpSuffixOriginLinkLayerAddress:
		return "Link"
	case windows.IpSuffixOriginDhcp:
		return "Dhcp"
	case windows.IpSuffixOriginManual:
		return "Manual"
	default:
		return fmt.Sprintf("Origin(%d)", o)
	}
}

func isElevatedAdmin() bool {
	var sid *windows.SID
	err := windows.AllocateAndInitializeSid(&windows.SECURITY_NT_AUTHORITY, 2,
		windows.SECURITY_BUILTIN_DOMAIN_RID, windows.DOMAIN_ALIAS_RID_ADMINS,
		0, 0, 0, 0, 0, 0, &sid)
	if err != nil {
		return false
	}
	defer windows.FreeSid(sid)
	member, err := windows.Token(0).IsMember(sid)
	return err == nil && member
}

var _ = os.ErrPermission
