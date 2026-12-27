//go:build windows

package probe

import (
	"bytes"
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
	"sync"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

	"v6_4each/internal/core"
	"v6_4each/internal/obs"
)

var (
	domesticDNSv6          = netip.MustParseAddr("2400:3200::1") // AliDNS IPv6
	secondaryDomesticDNSv6 = netip.MustParseAddr("2402:4e00::")  // DNSPod IPv6
	defaultSTUNHost        = "2606:4700:49::"                    // Cloudflare STUN IPv6 literal (avoids FlClash DNS hijack)
)

// WindowsProbe implements AddressProbe using Win32 winipcfg APIs + explicit-bind IPv6 STUN/DNS.
type WindowsProbe struct {
	hub               *obs.Hub
	log               *slog.Logger
	mu                sync.RWMutex
	preferredVerified netip.Addr
}

type candidateProbeResult struct {
	outboundOK    bool
	outboundRTTMs float64
	stunOK        bool
	mappedEP      string
	portPreserved bool
}

func (r candidateProbeResult) rank() int {
	switch {
	case r.outboundOK && r.portPreserved:
		return 4
	case r.outboundOK && r.stunOK:
		return 3
	case r.outboundOK:
		return 2
	case r.stunOK:
		return 1
	default:
		return 0
	}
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

	// Verify outbound reachability and STUN port preservation across preferred candidates.
	// If the primary stable SLAAC address (e.g. RFC 7217) is blocked or unroutable on a Hyper-V VM
	// while the OS-selected or temporary privacy address (e.g. browser/speedtest address) works,
	// automatically promote the verified reachable address.
	if len(v6Addrs) > 0 {
		selected, best := selectReachableV6Candidate(v6Addrs, osDefaultOutboundV6(), func(cand netip.Addr) candidateProbeResult {
			var res candidateProbeResult
			if rtt, ok := p.probeOutboundV6(ctx, cand); ok {
				res.outboundOK = true
				res.outboundRTTMs = rtt
			}
			if mapped, preserved, ok := p.probeSTUN(ctx, cand, bindPort); ok {
				res.stunOK = true
				res.mappedEP = mapped
				res.portPreserved = preserved
			}
			return res
		})
		poolInfo := core.ClassifyCarrierV6(selected.Address)
		if selected.Address.String() != rep.StableV6 {
			p.log.Info("promoted verified reachable IPv6 candidate over unverified primary",
				"primary", rep.StableV6, "selected", selected.Address.String(),
				"outbound_ok", best.outboundOK, "port_preserved", best.portPreserved)
		}
		rep.StableV6 = selected.Address.String()
		rep.CarrierHint = poolInfo.Carrier
		rep.CarrierPool = core.FormatCarrierPoolSummary(poolInfo)
		rep.IsCellularV6 = poolInfo.Cellular
		rep.OutboundOK = best.outboundOK
		rep.OutboundRTTMs = best.outboundRTTMs
		rep.MappedEndpoint = best.mappedEP
		rep.PortPreserved = best.portPreserved

		p.mu.Lock()
		if best.outboundOK || best.stunOK {
			p.preferredVerified = selected.Address
		} else {
			p.preferredVerified = netip.Addr{}
		}
		p.mu.Unlock()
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

// DetectConflicts inspects active IPv4 & IPv6 routes for low-metric virtual/TUN/VPN/accelerator
// adapters that hijack Windows default 255.255.255.255 limited broadcast or ::/0 IPv6 routing.
func (p *WindowsProbe) DetectConflicts(_ context.Context) (core.ConflictReport, error) {
	var cr core.ConflictReport
	adapters, err := winipcfg.GetAdaptersAddresses(windows.AF_UNSPEC, winipcfg.GAAFlagIncludePrefix)
	if err != nil {
		return cr, fmt.Errorf("GetAdaptersAddresses: %w", err)
	}
	routes4, _ := winipcfg.GetIPForwardTable2(windows.AF_INET)
	routes6, _ := winipcfg.GetIPForwardTable2(windows.AF_INET6)

	defaultV4LUIDs := make(map[winipcfg.LUID]bool)
	for _, r := range routes4 {
		if r.DestinationPrefix.PrefixLength == 0 {
			defaultV4LUIDs[r.InterfaceLUID] = true
		}
	}
	defaultV6LUIDs := make(map[winipcfg.LUID]bool)
	for _, r := range routes6 {
		if r.DestinationPrefix.PrefixLength == 0 {
			defaultV6LUIDs[r.InterfaceLUID] = true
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
		isTun, isV4Conflict, isV6Conflict := classifyConflictAdapter(alias, desc, ipv4, a.Ipv4Metric, defaultV4LUIDs[a.LUID], defaultV6LUIDs[a.LUID])

		info := core.AdapterMetricInfo{
			InterfaceAlias:  alias,
			IfIndex:         int(a.IfIndex),
			Metric:          int(a.Ipv4Metric),
			IPv4:            ipv4,
			IsTUN:           isTun,
			IsProxyConflict: isV4Conflict || isV6Conflict,
			HasDefaultRoute: defaultV4LUIDs[a.LUID],
		}
		cr.Adapters = append(cr.Adapters, info)
		if isV4Conflict {
			cr.HasTunConflict = true
			if cr.ProxyName == "" {
				cr.ProxyName = alias
			}
			cr.Recommendations = append(cr.Recommendations,
				fmt.Sprintf("检测到「%s」(%s, metric %d) 优先接管 IPv4 默认路由；可保持代理继续运行（不影响正常工作与外网代理），建议开启 sendto_redirect 或复制 Clash 绕过规则。", alias, ipv4, a.Ipv4Metric))
		}
		if isV6Conflict {
			cr.HasIPv6TunConflict = true
			if cr.ProxyName == "" {
				cr.ProxyName = alias
			}
			cr.Recommendations = append(cr.Recommendations,
				fmt.Sprintf("检测到「%s」接管全局 IPv6 默认路由 (::/0)；无需关闭整个代理，请在代理设置中仅关闭「IPv6 路由/TUN IPv6」，保留 IPv4 代理即可共存直连。", alias))
		}
	}
	return cr, nil
}

func classifyConflictAdapter(alias, desc, ipv4 string, ipv4Metric uint32, hasDefaultV4, hasDefaultV6 bool) (isTun, isV4Conflict, isV6Conflict bool) {
	lower := strings.ToLower(alias + " " + desc)
	isTun = strings.Contains(lower, "clash") || strings.Contains(lower, "meta") ||
		strings.Contains(lower, "mihomo") || strings.Contains(lower, "sing") ||
		strings.Contains(lower, "v2ray") || strings.Contains(lower, "nekobox") ||
		strings.Contains(lower, "tun") || strings.Contains(lower, "tap") ||
		strings.Contains(lower, "wireguard") || strings.Contains(lower, "openvpn") ||
		strings.Contains(lower, "tailscale") || strings.Contains(lower, "zerotier") ||
		strings.Contains(lower, "uu") || strings.Contains(lower, "leigod") ||
		strings.Contains(lower, "xunyou") || strings.Contains(lower, "vpn") ||
		strings.Contains(lower, "wintun") || strings.HasPrefix(ipv4, "198.18.")
	// Low-metric virtual TUN adapters taking 0.0.0.0/0 swallow 255.255.255.255 limited broadcast.
	isV4Conflict = (isTun || ipv4Metric <= 5) && ipv4Metric <= 5 && hasDefaultV4
	// Only flag IPv6 default-route hijack for actual proxy/TUN virtual interfaces, not physical NICs.
	isV6Conflict = isTun && hasDefaultV6
	return isTun, isV4Conflict, isV6Conflict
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
// If InspectLocal previously verified a working candidate (e.g. a temporary/OS-default IPv6
// when the primary stable address failed outbound checks), preserve it while still present.
func (p *WindowsProbe) LocalStableV6() (netip.Addr, error) {
	list, err := p.enumerateGlobalV6()
	if err != nil {
		return netip.Addr{}, err
	}
	p.mu.RLock()
	verified := p.preferredVerified
	p.mu.RUnlock()
	if verified.IsValid() {
		for _, a := range list {
			if a.Address == verified {
				return verified, nil
			}
		}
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

func orderV6CandidatesForProbe(v6Addrs []core.V6AddressInfo, osSrc netip.Addr) []core.V6AddressInfo {
	if len(v6Addrs) == 0 {
		return nil
	}
	const maxCandidates = 4
	out := make([]core.V6AddressInfo, 0, min(len(v6Addrs), maxCandidates))
	seen := make(map[netip.Addr]bool, len(v6Addrs))
	add := func(info core.V6AddressInfo) {
		if len(out) >= maxCandidates || !info.Address.IsValid() || seen[info.Address] {
			return
		}
		seen[info.Address] = true
		out = append(out, info)
	}
	// Primary preference remains the first sorted stable/preferred address so join codes stay deterministic.
	add(v6Addrs[0])
	// Second check the OS default outbound source IPv6 (often the temporary address used by browsers/speedtests).
	if osSrc.IsValid() {
		for _, a := range v6Addrs {
			if a.Address == osSrc {
				add(a)
				break
			}
		}
	}
	for _, a := range v6Addrs[1:] {
		add(a)
	}
	return out
}

func selectReachableV6Candidate(
	v6Addrs []core.V6AddressInfo,
	osSrc netip.Addr,
	probeFn func(netip.Addr) candidateProbeResult,
) (core.V6AddressInfo, candidateProbeResult) {
	ordered := orderV6CandidatesForProbe(v6Addrs, osSrc)
	if len(ordered) == 0 {
		return core.V6AddressInfo{}, candidateProbeResult{}
	}
	bestInfo := ordered[0]
	bestRes := probeFn(ordered[0].Address)
	if bestRes.rank() >= 4 {
		return bestInfo, bestRes
	}
	for _, cand := range ordered[1:] {
		res := probeFn(cand.Address)
		if res.rank() > bestRes.rank() {
			bestInfo = cand
			bestRes = res
			if bestRes.rank() >= 4 {
				break
			}
		}
	}
	return bestInfo, bestRes
}

func osDefaultOutboundV6() netip.Addr {
	ra := &net.UDPAddr{IP: net.ParseIP(domesticDNSv6.String()), Port: 53}
	c, err := net.DialUDP("udp6", nil, ra)
	if err != nil {
		return netip.Addr{}
	}
	defer c.Close()
	ua, ok := c.LocalAddr().(*net.UDPAddr)
	if !ok || ua.IP == nil {
		return netip.Addr{}
	}
	addr, ok := netip.AddrFromSlice(ua.IP)
	if !ok {
		return netip.Addr{}
	}
	return addr.Unmap()
}

func (p *WindowsProbe) probeDomesticDNS(stableV6 netip.Addr, port uint16) (float64, bool) {
	_ = port
	return p.probeOutboundV6(context.Background(), stableV6)
}

func (p *WindowsProbe) probeOutboundV6(ctx context.Context, srcV6 netip.Addr) (float64, bool) {
	dnsTargets := []netip.Addr{domesticDNSv6, secondaryDomesticDNSv6}
	for _, target := range dnsTargets {
		if ctx.Err() != nil {
			return 0, false
		}
		if rtt, ok := probeUDP53Bound(srcV6, target); ok {
			return rtt, true
		}
	}
	// Fallback when routers/modems intercept or drop external UDP/53:
	// verify real L3 IPv6 reachability from srcV6 over domestic TCP/443 or TCP/53.
	tcpTargets := []netip.AddrPort{
		netip.AddrPortFrom(domesticDNSv6, 443),
		netip.AddrPortFrom(secondaryDomesticDNSv6, 443),
		netip.AddrPortFrom(domesticDNSv6, 53),
	}
	d := net.Dialer{
		LocalAddr: &net.TCPAddr{IP: net.ParseIP(srcV6.String())},
		Timeout:   1800 * time.Millisecond,
	}
	for _, ap := range tcpTargets {
		if ctx.Err() != nil {
			return 0, false
		}
		t0 := time.Now()
		c, err := d.DialContext(ctx, "tcp6", ap.String())
		if err == nil {
			_ = c.Close()
			return float64(time.Since(t0).Microseconds()) / 1000.0, true
		}
	}
	return 0, false
}

func probeUDP53Bound(srcV6, dnsServer netip.Addr) (float64, bool) {
	la := &net.UDPAddr{IP: net.ParseIP(srcV6.String()), Port: 0}
	ra := &net.UDPAddr{IP: net.ParseIP(dnsServer.String()), Port: 53}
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
	_ = c.SetDeadline(time.Now().Add(1500 * time.Millisecond))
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

func (p *WindowsProbe) probeSTUN(ctx context.Context, stableV6 netip.Addr, port uint16) (string, bool, bool) {
	if port == 0 {
		var rb [2]byte
		_, _ = rand.Read(rb[:])
		port = uint16(32768 + uint32(binary.BigEndian.Uint16(rb[:]))%(59999-32768+1))
	}

	// Probe with a connected 5-tuple DialUDP socket per target so stateful Windows Firewall
	// and Hyper-V filters pass STUN replies cleanly before transport firewall rules are created.
	targets := []*net.UDPAddr{
		{IP: net.ParseIP(defaultSTUNHost), Port: 3478},
		{IP: net.ParseIP(defaultSTUNHost), Port: 443},
	}
	for _, ra := range targets {
		if ctx.Err() != nil {
			return "", false, false
		}
		if mapped, preserved, ok := dialSTUNOnce(stableV6, port, ra, 1500*time.Millisecond); ok {
			return mapped, preserved, true
		}
	}

	// If Cloudflare literal UDP/3478 and UDP/443 both fail (e.g. carrier filtering),
	// try alternate IPv6 STUN servers resolved via domestic bypass DNS (preferring UDP/443).
	altHosts := []struct {
		host string
		port int
	}{
		{"stun.nextcloud.com", 443},
		{"stun.l.google.com", 19302},
	}
	for _, ah := range altHosts {
		if ctx.Err() != nil {
			break
		}
		rctx, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
		ips, rerr := p.ResolveAAAA(rctx, ah.host, domesticDNSv6)
		cancel()
		if rerr != nil {
			continue
		}
		for _, ip := range ips {
			if !ip.IsValid() || !ip.Is6() {
				continue
			}
			ra := &net.UDPAddr{IP: net.ParseIP(ip.String()), Port: ah.port}
			if mapped, preserved, ok := dialSTUNOnce(stableV6, port, ra, 1400*time.Millisecond); ok {
				return mapped, preserved, true
			}
			break
		}
	}
	return "", false, false
}

func dialSTUNOnce(stableV6 netip.Addr, port uint16, ra *net.UDPAddr, timeout time.Duration) (string, bool, bool) {
	la := &net.UDPAddr{IP: net.ParseIP(stableV6.String()), Port: int(port)}
	localPort := port
	c, err := net.DialUDP("udp6", la, ra)
	if err != nil {
		// Fall back to ephemeral port if port is already bound by running transport.
		la.Port = 0
		c, err = net.DialUDP("udp6", la, ra)
		if err != nil {
			return "", false, false
		}
		localPort = uint16(c.LocalAddr().(*net.UDPAddr).Port)
	}
	defer c.Close()

	req := make([]byte, 20)
	binary.BigEndian.PutUint16(req[0:2], 0x0001)
	binary.BigEndian.PutUint32(req[4:8], 0x2112A442)
	_, _ = rand.Read(req[8:20])
	if _, err := c.Write(req); err != nil {
		return "", false, false
	}
	_ = c.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 512)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return "", false, false
		}
		if n < 20 || !bytes.Equal(buf[8:20], req[8:20]) {
			continue
		}
		if mapped, xport, ok := parseSTUNMappedAddress(buf[:n], req[4:20]); ok {
			preserved := mapped == stableV6 && xport == localPort
			return netip.AddrPortFrom(mapped, xport).String(), preserved, true
		}
		return "", false, false
	}
}

func parseSTUNMappedAddress(resp, magicAndTx []byte) (netip.Addr, uint16, bool) {
	n := len(resp)
	pos := 20
	var fallbackAddr netip.Addr
	var fallbackPort uint16
	var hasFallback bool
	for pos+4 <= n {
		at := binary.BigEndian.Uint16(resp[pos : pos+2])
		al := int(binary.BigEndian.Uint16(resp[pos+2 : pos+4]))
		pos += 4
		if pos+al > n {
			break
		}
		val := resp[pos : pos+al]
		if at == 0x0020 && al >= 20 && val[1] == 0x02 && len(magicAndTx) >= 16 {
			xport := binary.BigEndian.Uint16(val[2:4]) ^ 0x2112
			var xip [16]byte
			for i := 0; i < 16; i++ {
				xip[i] = val[4+i] ^ magicAndTx[i]
			}
			return netip.AddrFrom16(xip).Unmap(), xport, true
		}
		if at == 0x0001 && al >= 20 && val[1] == 0x02 {
			var ip [16]byte
			copy(ip[:], val[4:20])
			fallbackAddr = netip.AddrFrom16(ip).Unmap()
			fallbackPort = binary.BigEndian.Uint16(val[2:4])
			hasFallback = true
		}
		pos += (al + 3) &^ 3
	}
	if hasFallback {
		return fallbackAddr, fallbackPort, true
	}
	return netip.Addr{}, 0, false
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
	if windows.GetCurrentProcessToken().IsElevated() {
		return true
	}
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
