package transport

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"v6_4each/internal/core"
)

const (
	samePoolFallbackThresh = 2500 * time.Millisecond
	samePoolReprobeInt     = 60 * time.Second
)

// ConfigureLocalLANForTest overrides automatic LAN IPv4 interface enumeration in unit tests
// so loopback dual-stack & LAN-anchor single-egress topologies can be tested deterministically.
func (t *PureIPv6Transport) ConfigureLocalLANForTest(addrs []netip.Addr, prefixes []netip.Prefix, bindLoopback bool) {
	t.mu.Lock()
	t.disableAutoLAN = true
	t.bindLANLoopback = bindLoopback
	t.localLANAddrs = append([]netip.Addr(nil), addrs...)
	t.localLANPrefixes = append([]netip.Prefix(nil), prefixes...)
	t.mu.Unlock()
}

// LocalLANAddrs returns the advertised "ip:port" local LAN IPv4 endpoints currently bound.
func (t *PureIPv6Transport) LocalLANAddrs() []string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if len(t.localDesc.LANAddrs) == 0 {
		return nil
	}
	return append([]string(nil), t.localDesc.LANAddrs...)
}

// bindLANUDP4 binds the companion IPv4 LAN socket, preferring the exact same UDP port as IPv6
// so host firewall port allow rules cover both sockets automatically.
func bindLANUDP4(preferPort uint16, loopbackOnly bool) (*net.UDPConn, uint16, error) {
	bindIP := net.IPv4zero
	if loopbackOnly {
		bindIP = net.IPv4(127, 0, 0, 1)
	}
	if preferPort > 0 {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: bindIP, Port: int(preferPort)})
		if err == nil {
			_ = conn.SetReadBuffer(4 * 1024 * 1024)
			_ = conn.SetWriteBuffer(4 * 1024 * 1024)
			tuneUDPSocket(conn)
			return conn, preferPort, nil
		}
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: bindIP, Port: 0})
	if err != nil {
		return nil, 0, err
	}
	_ = conn.SetReadBuffer(4 * 1024 * 1024)
	_ = conn.SetWriteBuffer(4 * 1024 * 1024)
	tuneUDPSocket(conn)
	port := uint16(0)
	if ua, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		port = uint16(ua.Port)
	}
	return conn, port, nil
}

// writeFrameToAddr dispatches an encrypted frame over the matching UDPv6 or LAN UDPv4 socket.
func writeFrameToAddr(connV6, connV4 *net.UDPConn, frame []byte, target netip.AddrPort) (int, error) {
	if !target.IsValid() {
		return 0, errors.New("peer endpoint invalid")
	}
	if target.Addr().Is4() {
		if connV4 == nil {
			return 0, errors.New("lan ipv4 socket unavailable")
		}
		return connV4.WriteToUDPAddrPort(frame, target)
	}
	if connV6 == nil {
		return 0, errors.New("ipv6 socket unavailable")
	}
	return connV6.WriteToUDPAddrPort(frame, target)
}

func (t *PureIPv6Transport) isStartedLocked() bool {
	return t.conn != nil || t.lanConn != nil
}

// refreshPeerNetworkContextLocked updates same-LAN matching and same-cellular-pool detection
// whenever local addresses or peer descriptors change.
func (t *PureIPv6Transport) refreshPeerNetworkContextLocked(s *peerSession) {
	if s == nil {
		return
	}
	matched := core.MatchPeerLANEndpoints(t.localLANPrefixes, s.desc.LANAddrs)
	s.lanEndpoints = matched
	sameV6OnLink := core.CheckSameIPv6OnLink(t.localDesc.StableV6, s.desc.StableV6)
	s.sameLAN = len(matched) > 0 || sameV6OnLink

	samePool, carrier, pool32 := core.CheckSameCellularPool(t.localDesc.StableV6, s.desc.StableV6)
	s.sameCarrierPool = samePool
	if samePool {
		s.carrierPoolName = fmt.Sprintf("%s %s", carrier, pool32)
	} else {
		s.carrierPoolName = ""
	}

	// Pick initial direct endpoint: prefer matched LAN IPv4 when local has no IPv6 socket or peer has no IPv6.
	if (!s.endpoint.IsValid() || (t.conn == nil && s.endpoint.Addr().Is6())) && len(matched) > 0 {
		s.endpoint = matched[0]
	} else if !s.endpoint.IsValid() && s.desc.StableV6.IsValid() && s.desc.Port > 0 {
		s.endpoint = netip.AddrPortFrom(s.desc.StableV6, s.desc.Port)
	}
}

// canDirectReachLocked reports whether this node has a compatible local socket and target address
// to attempt direct UDP packets (false for LAN-only clients reaching remote IPv6 peers, or vice versa).
func (t *PureIPv6Transport) canDirectReachLocked(s *peerSession) bool {
	if s == nil {
		return false
	}
	if t.lanConn != nil && (len(s.lanEndpoints) > 0 || (s.endpoint.IsValid() && s.endpoint.Addr().Is4())) {
		return true
	}
	if t.conn != nil && s.endpoint.IsValid() && s.endpoint.Addr().Is6() && !s.endpoint.Addr().IsUnspecified() {
		return true
	}
	return false
}

// computePeerDiagLocked derives live transport kind and actionable isolation/LAN diagnostics.
func (t *PureIPv6Transport) computePeerDiagLocked(s *peerSession, now time.Time) (transportKind, diagCode, diagHint string) {
	switch s.routeMode {
	case core.RouteRelayed:
		transportKind = "mesh_relay"
		relayName := s.relayViaID
		relayOverLAN := false
		if rp := t.peersByID[s.relayViaID]; rp != nil {
			if rp.desc.Name != "" {
				relayName = rp.desc.Name
			}
			if rp.endpoint.IsValid() && rp.endpoint.Addr().Is4() {
				relayOverLAN = true
			}
		}
		if relayOverLAN {
			return transportKind, "lan_single_egress",
				fmt.Sprintf("正经同局域网出口节点「%s」统一分发对外通信（内网 <1ms + 单出口）", relayName)
		}
		if s.sameCarrierPool {
			return transportKind, "same_carrier_pool_isolation",
				fmt.Sprintf("同运营商蜂窝池（%s）终端隔离，已自动经「%s」绕行中继", s.carrierPoolName, relayName)
		}
		if s.sameLAN {
			return transportKind, "lan_ap_isolation",
				fmt.Sprintf("同局域网直连受阻（疑似 AP 隔离），已自动经「%s」中继", relayName)
		}
		return transportKind, "", ""

	case core.RouteDirect, core.RoutePunched:
		if s.endpoint.IsValid() && s.endpoint.Addr().Is4() {
			return "lan_v4", "lan_direct_optimal", "同局域网内网直连（<1ms · 不经过运营商出口）"
		}
		if tc, _ := t.chooseTCPConnForSessionLocked(s, now); tc != nil {
			return "ipv6_tcp", "ipv6_tcp_active", "已通过 IPv6 TCP 加密隧道直连（UDP 受限兜底或大文件传输优化）"
		}
		return "ipv6", "", ""

	default:
		transportKind = "ipv6"
		if s.endpoint.IsValid() && s.endpoint.Addr().Is4() {
			transportKind = "lan_v4"
		}
		stuck := s.routeMode == core.RouteUnreachable || (!s.punchStartedAt.IsZero() && now.Sub(s.punchStartedAt) >= relayFallbackThresh)
		if stuck && s.sameCarrierPool {
			return transportKind, "same_carrier_pool_isolation",
				fmt.Sprintf("检测到同运营商蜂窝池（%s）终端隔离：基站网关丢弃同池互访，建议换宽带/异网热点或接入异网队友做跳板", s.carrierPoolName)
		}
		if stuck && s.sameLAN {
			return transportKind, "lan_ap_isolation",
				"同局域网直连超时，可能被路由器或手机热点「AP 客户端隔离」拦截；请关闭 AP 隔离或接入外网队友中继"
		}
		if !s.directConfirmed && !s.lastDirectSeenTime().IsZero() && !s.punchStartedAt.IsZero() && now.Sub(s.punchStartedAt) >= 2*time.Second {
			return transportKind, "asymmetric_direct_oneway",
				"已收到对方直连包，但本机回包未到达对方（对方入站可能被防火墙 / Hyper-V / 运营商阻断，或所选 IPv6 地址不可回程）"
		}
		return transportKind, "", ""
	}
}
