//go:build windows

package probe

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"v6_4each/internal/core"
	"v6_4each/internal/obs"
)

var (
	domesticDNSv6   = netip.MustParseAddr("2400:3200::1") // AliDNS IPv6
	defaultSTUNHost = "2606:4700:49::"                    // Cloudflare STUN IPv6 literal (avoids FlClash DNS hijack)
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
			poolInfo := core.ClassifyCarrierV6(a.Address)
			rep.CarrierHint = poolInfo.Carrier
			rep.CarrierPool = core.FormatCarrierPoolSummary(poolInfo)
			rep.IsCellularV6 = poolInfo.Cellular
		} else if !a.IsStable && rep.TempV6 == "" {
			rep.TempV6 = a.Address.String()
		}
	}
	// If a host/VM only holds a temporary/privacy global IPv6 address (no permanent DHCP/EUI-64 address),
	// promote the preferred temporary address instead of falsely reporting "no IPv6 found".
	if rep.StableV6 == "" && len(v6Addrs) > 0 {
		first := v6Addrs[0].Address
		rep.StableV6 = first.String()
		poolInfo := core.ClassifyCarrierV6(first)
		rep.CarrierHint = poolInfo.Carrier
		rep.CarrierPool = core.FormatCarrierPoolSummary(poolInfo)
		rep.IsCellularV6 = poolInfo.Cellular
	}

	// Enumerate physical RFC1918 LAN IPv4 addresses for <1ms same-LAN direct & single-egress anchor support.
	if lanAddrs, _ := core.EnumerateLocalLANIPv4(); len(lanAddrs) > 0 {
		rep.LANAddrs = make([]string, 0, len(lanAddrs))
		for _, a := range lanAddrs {
			rep.LANAddrs = append(rep.LANAddrs, a.String())
		}
		rep.LANOnlyCapable = true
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
	if !bypassDNS.IsValid() {
		bypassDNS = domesticDNSv6
	}
	r := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Timeout: 3 * time.Second}
			return d.DialContext(ctx, "udp6", net.JoinHostPort(bypassDNS.String(), "53"))
		},
	}
	addrs, err := r.LookupNetIP(ctx, "ip6", host)
	if err != nil {
		return nil, err
	}
	return addrs, nil
}

type v6Candidate struct {
	alias             string
	desc              string
	ifIndex           int
	addr              netip.Addr
	suffixOrigin      int32
	dadState          int32
	preferredLifetime uint32
}

// alwaysExcludedV6AdapterTokens are VPN, proxy, tunnel, loopback, and host-internal NAT/WSL switch adapters
// that must never be selected as a host/VM's public IPv6 egress.
var alwaysExcludedV6AdapterTokens = []string{
	"loopback", "v6lan", "clash", "mihomo", "sing", "v2ray", "nekobox",
	"wireguard", "tailscale", "zerotier", "openvpn", "uu", "leigod",
	"xunyou", "wintun", "teredo", "isatap", "wsl", "default switch",
	"默认开关", "dockernat", "vmware virtual ethernet", "vmware network adapter",
	"vmnet", "virtualbox host-only", "vboxnet", "host-only",
}

// hostSwitchV6Tokens are Hyper-V host-side switch adapters (unlike guest VM NICs named
// "Microsoft Hyper-V Network Adapter", which represent the VM's primary physical/bridged Ethernet).
var hostSwitchV6Tokens = []string{
	"hyper-v virtual ethernet", "hyper-v 虚拟以太网", "hyper-v virtual switch", "vethernet",
}

func isAlwaysExcludedV6Adapter(alias, desc string) bool {
	lower := strings.ToLower(alias + " " + desc)
	for _, tok := range alwaysExcludedV6AdapterTokens {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	return false
}

func isExcludedV6Adapter(alias, desc string) bool {
	if isAlwaysExcludedV6Adapter(alias, desc) {
		return true
	}
	lower := strings.ToLower(alias + " " + desc)
	for _, tok := range hostSwitchV6Tokens {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	return false
}

func filterAndSortV6Candidates(cands []v6Candidate) []core.V6AddressInfo {
	return filterAndSortV6CandidatesWithFilter(cands, isExcludedV6Adapter)
}

func filterAndSortV6CandidatesWithFilter(cands []v6Candidate, excludeFn func(alias, desc string) bool) []core.V6AddressInfo {
	type scored struct {
		info              core.V6AddressInfo
		preferredLifetime uint32
	}
	var kept []scored
	for _, c := range cands {
		if excludeFn != nil && excludeFn(c.alias, c.desc) {
			continue
		}
		if !c.addr.IsValid() || !c.addr.Is6() {
			continue
		}
		addr := c.addr.Unmap()
		if !addr.IsGlobalUnicast() || addr.IsPrivate() {
			continue
		}
		if c.dadState != windows.IpDadStatePreferred || c.preferredLifetime == 0 {
			continue
		}
		isStable := c.suffixOrigin != windows.IpSuffixOriginRandom
		kept = append(kept, scored{
			info: core.V6AddressInfo{
				InterfaceAlias: c.alias,
				InterfaceIndex: c.ifIndex,
				Address:        addr,
				IsStable:       isStable,
				SuffixOrigin:   suffixOriginName(c.suffixOrigin),
				CarrierHint:    detectCarrier(addr.String()),
			},
			preferredLifetime: c.preferredLifetime,
		})
	}
	sort.Slice(kept, func(i, j int) bool {
		if kept[i].info.IsStable != kept[j].info.IsStable {
			return kept[i].info.IsStable
		}
		if kept[i].preferredLifetime != kept[j].preferredLifetime {
			return kept[i].preferredLifetime > kept[j].preferredLifetime
		}
		return kept[i].info.Address.String() < kept[j].info.Address.String()
	})
	out := make([]core.V6AddressInfo, len(kept))
	for i := range kept {
		out[i] = kept[i].info
	}
	return out
}

// LocalStableV6 returns the highest-priority preferred global stable IPv6 address using
// purely local Win32 adapter queries (zero DNS or STUN outbound network traffic).
func (p *WindowsProbe) LocalStableV6() (netip.Addr, error) {
	list, err := p.enumerateGlobalV6()
	if err != nil {
		return netip.Addr{}, err
	}
	for _, a := range list {
		if a.IsStable && a.Address.IsValid() {
			return a.Address, nil
		}
	}
	if len(list) > 0 && list[0].Address.IsValid() {
		return list[0].Address, nil
	}
	return netip.Addr{}, fmt.Errorf("no preferred global IPv6 address found")
}

func (p *WindowsProbe) enumerateGlobalV6() ([]core.V6AddressInfo, error) {
	adapters, err := winipcfg.GetAdaptersAddresses(windows.AF_INET6, winipcfg.GAAFlagIncludePrefix)
	if err != nil {
		return nil, err
	}
	var cands []v6Candidate
	for _, a := range adapters {
		if a.OperStatus != winipcfg.IfOperStatusUp {
			continue
		}
		alias := a.FriendlyName()
		desc := a.Description()
		for u := a.FirstUnicastAddress; u != nil; u = u.Next {
			ip := u.Address.IP()
			if ip == nil {
				continue
			}
			addr, ok := netip.AddrFromSlice(ip)
			if !ok || !addr.Is6() {
				continue
			}
			cands = append(cands, v6Candidate{
				alias:             alias,
				desc:              desc,
				ifIndex:           int(a.IPv6IfIndex),
				addr:              addr.Unmap(),
				suffixOrigin:      u.SuffixOrigin,
				dadState:          u.DadState,
				preferredLifetime: u.PreferredLifetime,
			})
		}
	}
	primary := filterAndSortV6Candidates(cands)
	if len(primary) > 0 {
		return primary, nil
	}

	// Stage 2 fallback: if the host bridged its physical NIC onto a Hyper-V External vSwitch
	// (e.g. "vEthernet (External)" / "Hyper-V Virtual Ethernet Adapter"), allow it ONLY if it
	// owns an active ::/0 IPv6 default route and is not a VPN/WSL/Default Switch/Host-Only adapter.
	routes, rErr := winipcfg.GetIPForwardTable2(windows.AF_INET6)
	if rErr != nil {
		return primary, nil
	}
	defaultV6IfIdx := make(map[int]bool)
	for _, rt := range routes {
		if rt.DestinationPrefix.PrefixLength == 0 {
			defaultV6IfIdx[int(rt.InterfaceIndex)] = true
		}
	}
	if len(defaultV6IfIdx) == 0 {
		return primary, nil
	}
	var gwCands []v6Candidate
	for _, c := range cands {
		if defaultV6IfIdx[c.ifIndex] {
			gwCands = append(gwCands, c)
		}
	}
	return filterAndSortV6CandidatesWithFilter(gwCands, isAlwaysExcludedV6Adapter), nil
}

func (p *WindowsProbe) probeDomesticDNS(stableV6 netip.Addr, port uint16) (float64, bool) {
	la := &net.UDPAddr{IP: net.ParseIP(stableV6.String()), Port: 0}
	ra := &net.UDPAddr{IP: net.ParseIP(domesticDNSv6.String()), Port: 53}
	c, err := net.DialUDP("udp6", la, ra)
	if err != nil {
		return 0, false
	}
	defer c.Close()
	q := []byte{
		0x56, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x02, 'q', 'q', 0x03, 'c', 'o', 'm', 0x00,
		0x00, 0x1c, 0x00, 0x01,
	}
	_ = c.SetDeadline(time.Now().Add(2500 * time.Millisecond))
	t0 := time.Now()
	if _, err := c.Write(q); err != nil {
		return 0, false
	}
	buf := make([]byte, 512)
	if _, err := c.Read(buf); err != nil {
		return 0, false
	}
	return float64(time.Since(t0).Microseconds()) / 1000.0, true
}

func (p *WindowsProbe) probeSTUN(stableV6 netip.Addr, port uint16) (string, bool, bool) {
	if port == 0 {
		var rb [2]byte
		_, _ = rand.Read(rb[:])
		port = uint16(32768 + uint32(binary.BigEndian.Uint16(rb[:]))%(59999-32768+1))
	}
	la := &net.UDPAddr{IP: net.ParseIP(stableV6.String()), Port: int(port)}
	ra := &net.UDPAddr{IP: net.ParseIP(defaultSTUNHost), Port: 3478}
	c, err := net.DialUDP("udp6", la, ra)
	if err != nil {
		// Fall back to ephemeral port if port is already bound by running transport.
		la.Port = 0
		c, err = net.DialUDP("udp6", la, ra)
		if err != nil {
			return "", false, false
		}
		port = uint16(c.LocalAddr().(*net.UDPAddr).Port)
	}
	defer c.Close()

	req := make([]byte, 20)
	binary.BigEndian.PutUint16(req[0:2], 0x0001)
	binary.BigEndian.PutUint32(req[4:8], 0x2112A442)
	_, _ = rand.Read(req[8:20])
	buf := make([]byte, 512)
	var n int
	var readErr error
	for attempt := 0; attempt < 2; attempt++ {
		if _, err := c.Write(req); err != nil {
			return "", false, false
		}
		_ = c.SetReadDeadline(time.Now().Add(650 * time.Millisecond))
		n, readErr = c.Read(buf)
		if readErr == nil && n >= 20 {
			break
		}
	}
	if readErr != nil || n < 20 {
		return "", false, false
	}
	pos := 20
	for pos+4 <= n {
		at := binary.BigEndian.Uint16(buf[pos : pos+2])
		al := int(binary.BigEndian.Uint16(buf[pos+2 : pos+4]))
		pos += 4
		if pos+al > n {
			break
		}
		val := buf[pos : pos+al]
		if at == 0x0020 && al >= 20 && val[1] == 0x02 {
			xport := binary.BigEndian.Uint16(val[2:4]) ^ 0x2112
			var xip [16]byte
			for i := 0; i < 16; i++ {
				xip[i] = val[4+i] ^ req[4+i]
			}
			mapped := netip.AddrFrom16(xip)
			preserved := mapped == stableV6 && xport == port
			return netip.AddrPortFrom(mapped, xport).String(), preserved, true
		}
		pos += (al + 3) &^ 3
	}
	return "", false, false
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

func detectCarrier(v6 string) string {
	if addr, err := netip.ParseAddr(v6); err == nil {
		return core.ClassifyCarrierV6(addr).Carrier
	}
	return "IPv6 网络"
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
