package core

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
)

// CarrierPoolInfo classifies an IPv6 address into its carrier, cellular vs broadband plane,
// and /32 routing pool prefix so transport & UI can detect same-pool cellular UE-to-UE isolation.
type CarrierPoolInfo struct {
	Carrier  string `json:"carrier"`
	Cellular bool   `json:"cellular"`
	Pool32   string `json:"pool32,omitempty"`
}

var (
	prefixUnicomCell  = netip.MustParsePrefix("2408:8400::/22") // China Unicom 4G/5G cellular (2408:8400..2408:87ff)
	prefixUnicomFixed = netip.MustParsePrefix("2408:8200::/23") // China Unicom fixed broadband (2408:8200..2408:83ff)
	prefixMobileCell  = netip.MustParsePrefix("2409:8900::/24") // China Mobile 4G/5G cellular (2409:8900..2409:89ff)
	prefixMobileFixed = netip.MustParsePrefix("2409:8a00::/23") // China Mobile fixed broadband (2409:8a00..2409:8bff, incl. 2409:8a4c)
	prefixTelecomCell = netip.MustParsePrefix("240e:0400::/22") // China Telecom 4G/5G cellular (240e:0400..240e:07ff)
	prefixTelecomFix1 = netip.MustParsePrefix("240e:0300::/24") // China Telecom fixed broadband
	prefixTelecomFix2 = netip.MustParsePrefix("240e:0200::/24")
	prefixCERNET      = netip.MustParsePrefix("2001:da8::/32")

	prefixVirtualLAN = netip.MustParsePrefix("10.66.0.0/16")
	prefixClashFake  = netip.MustParsePrefix("198.18.0.0/15")
	prefixCGNAT      = netip.MustParsePrefix("100.64.0.0/10")
)

// ClassifyCarrierV6 identifies the carrier and cellular /32 pool for a global IPv6 address.
func ClassifyCarrierV6(addr netip.Addr) CarrierPoolInfo {
	if !addr.IsValid() || !addr.Is6() {
		return CarrierPoolInfo{Carrier: "IPv6 网络"}
	}
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return CarrierPoolInfo{Carrier: "局域网 IPv6"}
	}
	pool32 := netip.PrefixFrom(addr, 32).Masked().String()
	switch {
	case prefixUnicomCell.Contains(addr):
		return CarrierPoolInfo{Carrier: "中国联通 4G/5G", Cellular: true, Pool32: pool32}
	case prefixUnicomFixed.Contains(addr):
		return CarrierPoolInfo{Carrier: "中国联通宽带", Cellular: false, Pool32: pool32}
	case prefixMobileCell.Contains(addr):
		return CarrierPoolInfo{Carrier: "中国移动 4G/5G", Cellular: true, Pool32: pool32}
	case prefixMobileFixed.Contains(addr):
		return CarrierPoolInfo{Carrier: "中国移动宽带", Cellular: false, Pool32: pool32}
	case prefixTelecomCell.Contains(addr):
		return CarrierPoolInfo{Carrier: "中国电信 4G/5G", Cellular: true, Pool32: pool32}
	case prefixTelecomFix1.Contains(addr), prefixTelecomFix2.Contains(addr):
		return CarrierPoolInfo{Carrier: "中国电信宽带", Cellular: false, Pool32: pool32}
	case prefixCERNET.Contains(addr):
		return CarrierPoolInfo{Carrier: "教育网 CERNET", Cellular: false, Pool32: pool32}
	default:
		s := addr.String()
		switch {
		case strings.HasPrefix(s, "2408:"):
			return CarrierPoolInfo{Carrier: "中国联通", Pool32: pool32}
		case strings.HasPrefix(s, "2409:"):
			return CarrierPoolInfo{Carrier: "中国移动", Pool32: pool32}
		case strings.HasPrefix(s, "240e:"):
			return CarrierPoolInfo{Carrier: "中国电信", Pool32: pool32}
		default:
			return CarrierPoolInfo{Carrier: "IPv6 网络", Pool32: pool32}
		}
	}
}

// CheckSameCellularPool reports whether two global IPv6 endpoints sit inside the exact same
// cellular carrier /32 pool (where mobile UPF/PGW gateways frequently drop UE-to-UE direct traffic).
func CheckSameCellularPool(a, b netip.Addr) (same bool, carrier, pool32 string) {
	if !a.IsValid() || !b.IsValid() || !a.Is6() || !b.Is6() {
		return false, "", ""
	}
	ia := ClassifyCarrierV6(a)
	ib := ClassifyCarrierV6(b)
	if !ia.Cellular || !ib.Cellular || ia.Pool32 == "" || ia.Pool32 != ib.Pool32 {
		return false, "", ""
	}
	return true, ia.Carrier, ia.Pool32
}

// CheckSameIPv6OnLink reports whether two global IPv6 addresses share the same /64 on-link prefix
// (indicating they are likely behind the same router/LAN or hotspot).
func CheckSameIPv6OnLink(a, b netip.Addr) bool {
	if !a.IsValid() || !b.IsValid() || !a.Is6() || !b.Is6() {
		return false
	}
	a, b = a.Unmap(), b.Unmap()
	if !a.IsGlobalUnicast() || !b.IsGlobalUnicast() || a.IsPrivate() || b.IsPrivate() {
		return false
	}
	return netip.PrefixFrom(a, 64).Masked() == netip.PrefixFrom(b, 64).Masked()
}

var excludedLANAdapterTokens = []string{
	"loopback", "v6lan", "utun", "clash", "mihomo", "sing", "v2ray", "nekobox",
	"wireguard", "tailscale", "zerotier", "openvpn", "uu", "leigod", "xunyou",
	"wintun", "teredo", "isatap", "wsl", "default switch", "默认开关", "dockernat",
	"hyper-v virtual ethernet", "hyper-v 虚拟以太网", "hyper-v virtual switch",
	"vethernet", "vmware virtual ethernet", "vmware network adapter", "vmnet",
	"virtualbox host-only", "vboxnet", "host-only", "tap-win", "sectap",
	"km-test", "npcap", "vpn", "docker", "bridge", "awdl", "llw", "anpi",
}

// IsExcludedVirtualAdapter reports whether a network adapter name belongs to a virtual/proxy/tunnel NIC.
func IsExcludedVirtualAdapter(name string) bool {
	lower := strings.ToLower(name)
	for _, tok := range excludedLANAdapterTokens {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	return false
}

// IsUsablePrivateLANIPv4 reports whether addr is a real RFC1918 LAN IPv4 (excluding our 10.66.0.0/16
// virtual LAN, Clash 198.18.0.0/15 fake-ip, CGNAT, and link-local addresses).
func IsUsablePrivateLANIPv4(addr netip.Addr) bool {
	if !addr.IsValid() || !addr.Is4() {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() {
		return false
	}
	if prefixVirtualLAN.Contains(addr) || prefixClashFake.Contains(addr) || prefixCGNAT.Contains(addr) {
		return false
	}
	return true
}

// enumerateLocalLANIPv4Stdlib discovers physical local LAN RFC1918 IPv4 addresses and their subnet prefixes
// using purely OS-agnostic Go stdlib calls (used on macOS/Linux and as a fallback on Windows).
func enumerateLocalLANIPv4Stdlib() (addrs []netip.Addr, prefixes []netip.Prefix) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, nil
	}
	seenAddr := make(map[netip.Addr]bool)
	seenPref := make(map[netip.Prefix]bool)
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if IsExcludedVirtualAdapter(iface.Name) {
			continue
		}
		ifAddrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, raw := range ifAddrs {
			ipNet, ok := raw.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			v4 := ipNet.IP.To4()
			if v4 == nil {
				continue
			}
			addr, ok := netip.AddrFromSlice(v4)
			if !ok || !IsUsablePrivateLANIPv4(addr) {
				continue
			}
			ones, bits := ipNet.Mask.Size()
			if bits != 32 || ones < 8 || ones > 30 {
				ones = 24
			}
			pref := netip.PrefixFrom(addr, ones).Masked()
			if !seenAddr[addr] {
				seenAddr[addr] = true
				addrs = append(addrs, addr)
			}
			if !seenPref[pref] {
				seenPref[pref] = true
				prefixes = append(prefixes, pref)
			}
		}
	}
	sort.Slice(addrs, func(i, j int) bool { return lanIPv4Rank(addrs[i]) < lanIPv4Rank(addrs[j]) })
	sort.Slice(prefixes, func(i, j int) bool { return prefixes[i].String() < prefixes[j].String() })
	return addrs, prefixes
}

// lanIPv4Rank prioritizes conventional home/office LAN ranges (192.168.x.x -> 10.x.x.x -> 172.16-31.x.x).
func lanIPv4Rank(a netip.Addr) string {
	b := a.As4()
	switch {
	case b[0] == 192 && b[1] == 168:
		return "0-" + a.String()
	case b[0] == 10:
		return "1-" + a.String()
	default:
		return "2-" + a.String()
	}
}

// FormatLANAddrPorts encodes up to maxCount local LAN IPv4 addresses with the bound UDP port
// for inclusion in PeerDescriptor.LANAddrs / v6e:// join codes.
func FormatLANAddrPorts(addrs []netip.Addr, port uint16, maxCount int) []string {
	if port == 0 || len(addrs) == 0 {
		return nil
	}
	if maxCount <= 0 {
		maxCount = 2
	}
	out := make([]string, 0, min(len(addrs), maxCount))
	for _, a := range addrs {
		if !a.IsValid() || !a.Is4() {
			continue
		}
		out = append(out, netip.AddrPortFrom(a.Unmap(), port).String())
		if len(out) >= maxCount {
			break
		}
	}
	return out
}

// MatchPeerLANEndpoints filters a remote peer's advertised LANAddrs to those reachable on any of
// our local LAN prefixes (supporting both real RFC1918 LANs and loopback test harnesses).
func MatchPeerLANEndpoints(localPrefixes []netip.Prefix, peerLANs []string) []netip.AddrPort {
	if len(localPrefixes) == 0 || len(peerLANs) == 0 {
		return nil
	}
	seen := make(map[netip.AddrPort]bool)
	var matched []netip.AddrPort
	for _, raw := range peerLANs {
		ap, err := netip.ParseAddrPort(strings.TrimSpace(raw))
		if err != nil || !ap.IsValid() || !ap.Addr().Is4() || ap.Port() == 0 {
			continue
		}
		addr := ap.Addr().Unmap()
		if !IsUsablePrivateLANIPv4(addr) && !addr.IsLoopback() {
			continue
		}
		for _, pref := range localPrefixes {
			if pref.IsValid() && pref.Contains(addr) {
				clean := netip.AddrPortFrom(addr, ap.Port())
				if !seen[clean] {
					seen[clean] = true
					matched = append(matched, clean)
				}
				break
			}
		}
	}
	return matched
}

// FormatCarrierPoolSummary formats a human-readable summary such as "中国联通 4G/5G · 2408:8418::/32".
func FormatCarrierPoolSummary(info CarrierPoolInfo) string {
	if info.Pool32 == "" {
		return info.Carrier
	}
	return fmt.Sprintf("%s · %s", info.Carrier, info.Pool32)
}
