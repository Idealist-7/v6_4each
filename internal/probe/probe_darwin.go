//go:build darwin

package probe

import (
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"

	"v6_4each/internal/core"
	"v6_4each/internal/obs"
)

const (
	// in6IFFTemporary is IN6_IFF_TEMPORARY from netinet6/in6_var.h.
	// Privacy addresses must not become the room identity.
	in6IFFTemporary = 0x0080

	// siocgifaflagIn6 is SIOCGIFAFLAG_IN6: _IOWR('i', 73, struct in6_ifreq).
	// sizeof(struct in6_ifreq) is 288 on the current macOS SDK (16-byte name
	// plus a 272-byte union). golang.org/x/sys v0.50 has no wrapper for this ioctl.
	siocgifaflagIn6 = 0xc1206949
	sizeofIn6Ifreq  = 288
)

// clashFakeIP is the IPv4 range Clash/Mihomo use for fake-ip (198.18.0.0/15).
var clashFakeIP = netip.MustParsePrefix("198.18.0.0/15")

// DarwinProbe implements AddressProbe with the shared IPv6 STUN/DNS probes.
// Addresses come from net.Interfaces. IN6_IFF_TEMPORARY is read with
// SIOCGIFAFLAG_IN6 so the binary stays CGO_ENABLED=0.
type DarwinProbe struct {
	hub *obs.Hub
	log *slog.Logger
}

// NewDarwinProbe creates a Darwin IPv6 and conflict auditor. DetectConflicts does not require root.
func NewDarwinProbe(hub *obs.Hub) *DarwinProbe {
	return &DarwinProbe{
		hub: hub,
		log: hub.Component("probe"),
	}
}

// InspectLocal audits root, global stable/temp IPv6, utun and Clash fake-ip conflicts, domestic outbound, and STUN port preservation.
func (p *DarwinProbe) InspectLocal(ctx context.Context, bindPort uint16) (core.SelfProbeReport, error) {
	rep := core.SelfProbeReport{
		IsAdmin:  os.Geteuid() == 0,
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
			pool := core.ClassifyCarrierV6(a.Address)
			rep.CarrierHint = pool.Carrier
			rep.CarrierPool = core.FormatCarrierPoolSummary(pool)
			rep.IsCellularV6 = pool.Cellular
		} else if !a.IsStable && rep.TempV6 == "" {
			rep.TempV6 = a.Address.String()
		}
	}
	lanAddrs, _ := core.EnumerateLocalLANIPv4()
	for _, la := range lanAddrs {
		rep.LANAddrs = append(rep.LANAddrs, la.String())
	}
	rep.LANOnlyCapable = len(rep.LANAddrs) > 0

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

	// Verify AAAA hijack when another utun or Clash fake-ip interface is active.
	if rep.Conflicts.HasTunConflict {
		if sysAddrs, _ := net.DefaultResolver.LookupNetIP(ctx, "ip6", "stun.cloudflare.com"); len(sysAddrs) == 0 {
			rep.Conflicts.StripsAAAA = true
			rep.Conflicts.Recommendations = append(rep.Conflicts.Recommendations,
				"系统默认 DNS 未返回 IPv6 AAAA 记录，域名解析已自动直连 2400:3200::1 绕过。")
		}
	}

	return rep, nil
}

// DetectConflicts flags an active utun (one that has an IPv4 address) and any
// interface addressed in 198.18.0.0/15. macOS keeps several address-less utun
// interfaces up; those are not conflicts. The utun this process creates is
// named utunN and addressed in 10.66.0.0/16, so that prefix is not a
// third-party proxy. It does not require root.
func (p *DarwinProbe) DetectConflicts(_ context.Context) (core.ConflictReport, error) {
	addrs, err := hostAddrs()
	if err != nil {
		return core.ConflictReport{}, err
	}
	return conflictsFromHostAddrs(addrs), nil
}

func conflictsFromHostAddrs(addrs []hostAddr) core.ConflictReport {
	var cr core.ConflictReport
	type iface struct {
		name  string
		index int
		ipv4  string
		utun  bool
		fake  bool
	}
	byName := make(map[string]*iface)
	var order []string
	for _, a := range addrs {
		info := byName[a.name]
		if info == nil {
			info = &iface{
				name:  a.name,
				index: a.index,
				utun:  strings.Contains(strings.ToLower(a.name), "utun"),
			}
			byName[a.name] = info
			order = append(order, a.name)
		}
		if !a.ip.Is4() {
			continue
		}
		if info.ipv4 == "" {
			info.ipv4 = a.ip.String()
		}
		if clashFakeIP.Contains(a.ip) {
			info.fake = true
			info.ipv4 = a.ip.String()
		}
	}

	for _, name := range order {
		info := byName[name]
		// Fake-ip is a conflict on any interface. A utun counts only when a
		// tunnel has actually been given an IPv4 address. Our own virtual NIC
		// is one of those utuns; its address lives in the room subnet.
		if isOwnVirtualLAN(info.ipv4) {
			continue
		}
		if !info.fake && !(info.utun && info.ipv4 != "") {
			continue
		}
		cr.HasTunConflict = true
		if cr.ProxyName == "" {
			cr.ProxyName = info.name
		}
		cr.Adapters = append(cr.Adapters, core.AdapterMetricInfo{
			InterfaceAlias:  info.name,
			IfIndex:         info.index,
			IPv4:            info.ipv4,
			IsTUN:           true,
			IsProxyConflict: true,
		})
		cr.Recommendations = append(cr.Recommendations, darwinConflictRecommendation(info.name, info.ipv4, info.utun, info.fake))
	}
	return cr
}

// isOwnVirtualLAN reports whether ipv4 belongs to the utun this process
// installs. The kernel names that interface utunN, so the room subnet is the
// only stable way to tell it apart from a proxy TUN.
func isOwnVirtualLAN(ipv4 string) bool {
	ip, err := netip.ParseAddr(ipv4)
	return err == nil && core.DefaultSubnet.Contains(ip)
}

// ResolveAAAA queries AAAA records directly against bypassDNS (e.g. 2400:3200::1) over UDP6,
// bypassing local TUN DNS hijackers (such as FlClash 198.18.0.2).
func (p *DarwinProbe) ResolveAAAA(ctx context.Context, host string, bypassDNS netip.Addr) ([]netip.Addr, error) {
	return resolveAAAA(ctx, host, bypassDNS)
}

func (p *DarwinProbe) probeDomesticDNS(stableV6 netip.Addr, port uint16) (float64, bool) {
	return probeDomesticDNS(stableV6, port)
}

func (p *DarwinProbe) probeSTUN(stableV6 netip.Addr, port uint16) (string, bool, bool) {
	return probeSTUN(stableV6, port)
}

func (p *DarwinProbe) enumerateGlobalV6() ([]core.V6AddressInfo, error) {
	addrs, err := hostAddrs()
	if err != nil {
		return nil, err
	}
	var out []core.V6AddressInfo
	for _, a := range addrs {
		if a.flags&net.FlagLoopback != 0 {
			continue
		}
		lower := strings.ToLower(a.name)
		if strings.Contains(lower, "utun") || strings.Contains(lower, "clash") {
			continue
		}
		if !a.ip.Is6() || !a.ip.IsGlobalUnicast() || a.ip.IsPrivate() {
			continue
		}
		isStable := a.v6Flags < 0 || a.v6Flags&in6IFFTemporary == 0
		origin := "Stable"
		if !isStable {
			origin = "Random"
		}
		out = append(out, core.V6AddressInfo{
			InterfaceAlias: a.name,
			InterfaceIndex: a.index,
			Address:        a.ip,
			IsStable:       isStable,
			SuffixOrigin:   origin,
			CarrierHint:    detectCarrier(a.ip.String()),
		})
	}
	return out, nil
}

type hostAddr struct {
	name    string
	index   int
	flags   net.Flags
	ip      netip.Addr
	v6Flags int // SIOCGIFAFLAG_IN6 result; -1 when the address is not IPv6 or the ioctl failed
}

// hostAddrs lists interface addresses. Enumeration is pure Go; the privacy
// flag is filled by SIOCGIFAFLAG_IN6 and does not require root.
func hostAddrs() ([]hostAddr, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("interfaces: %w", err)
	}
	fd, sockErr := unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM, 0)
	if sockErr != nil {
		fd = -1
	} else {
		unix.CloseOnExec(fd)
		defer unix.Close(fd)
	}

	var out []hostAddr
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			return nil, fmt.Errorf("addrs %s: %w", iface.Name, err)
		}
		for _, addr := range addrs {
			ip, ok := ipFromAddr(addr)
			if !ok {
				continue
			}
			ha := hostAddr{
				name:    iface.Name,
				index:   iface.Index,
				flags:   iface.Flags,
				ip:      ip,
				v6Flags: -1,
			}
			if ip.Is6() && fd >= 0 {
				ha.v6Flags = v6AddrFlags(fd, iface.Name, ip, iface.Index)
			}
			out = append(out, ha)
		}
	}
	return out, nil
}

func ipFromAddr(addr net.Addr) (netip.Addr, bool) {
	var raw net.IP
	switch a := addr.(type) {
	case *net.IPNet:
		raw = a.IP
	case *net.IPAddr:
		raw = a.IP
	default:
		return netip.Addr{}, false
	}
	ip, ok := netip.AddrFromSlice(raw)
	if !ok {
		return netip.Addr{}, false
	}
	return ip.Unmap(), true
}

// v6AddrFlags asks the kernel for IN6_IFF_* on one address. The ioctl argument
// is struct in6_ifreq: a 16-byte name followed by a union whose first member
// is sockaddr_in6 on the way in and ifru_flags (int) on the way out.
func v6AddrFlags(fd int, name string, ip netip.Addr, ifindex int) int {
	if flags, ok := ioctlV6Flags(fd, name, ip, uint32(ifindex)); ok {
		return flags
	}
	if flags, ok := ioctlV6Flags(fd, name, ip, 0); ok {
		return flags
	}
	return -1
}

func ioctlV6Flags(fd int, name string, ip netip.Addr, scope uint32) (int, bool) {
	var ifr [sizeofIn6Ifreq]byte
	nb := []byte(name)
	if len(nb) >= unix.IFNAMSIZ {
		nb = nb[:unix.IFNAMSIZ-1]
	}
	copy(ifr[:unix.IFNAMSIZ], nb)

	off := unix.IFNAMSIZ
	ifr[off] = byte(unix.SizeofSockaddrInet6)
	ifr[off+1] = byte(unix.AF_INET6)
	addr := ip.As16()
	copy(ifr[off+8:off+24], addr[:])
	binary.LittleEndian.PutUint32(ifr[off+24:off+28], scope)

	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(siocgifaflagIn6), uintptr(unsafe.Pointer(&ifr[0])))
	if errno != 0 {
		return -1, false
	}
	return int(int32(binary.LittleEndian.Uint32(ifr[off : off+4]))), true
}

func darwinConflictRecommendation(name, ipv4 string, utun, fake bool) string {
	shown := ipv4
	if shown == "" {
		shown = "无 IPv4"
	}
	switch {
	case utun && fake:
		return fmt.Sprintf("检测到「%s」(%s) 为其他 utun 且落在 198.18.0.0/15（Clash 假 IP），可能劫持流量；建议暂关第三方代理/加速器。", name, shown)
	case fake:
		return fmt.Sprintf("检测到「%s」(%s) 使用 198.18.0.0/15 Clash 假 IP，可能劫持 DNS 与游戏流量；建议关闭 TUN/假 IP 或暂关代理。", name, shown)
	default:
		return fmt.Sprintf("检测到其他 utun 接口「%s」(%s)，可能与 v6lan 虚拟网卡冲突；建议暂关第三方代理/加速器。", name, shown)
	}
}

var _ core.AddressProbe = (*DarwinProbe)(nil)
