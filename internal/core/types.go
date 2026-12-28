package core

import (
	"crypto/sha256"
	"net/netip"
	"strings"
	"time"
)

// PeerRouteMode identifies how packets currently travel to a peer over pure IPv6.
type PeerRouteMode string

const (
	RouteUnknown     PeerRouteMode = "unknown"
	RouteDirect      PeerRouteMode = "direct"      // Peer has open inbound IPv6 UDP
	RoutePunched     PeerRouteMode = "punched"     // Simultaneous UDP SPI hole punch succeeded
	RouteRelayed     PeerRouteMode = "relayed"     // Relayed via an open-inbound room member (no VPS)
	RouteUnreachable PeerRouteMode = "unreachable" // Timed out & stopped probing (anti-scanner guard)
)

// BroadcastDirection describes who sends limited broadcasts for a game.
type BroadcastDirection string

const (
	BcastClientToHost BroadcastDirection = "client_to_host"
	BcastBidirectional BroadcastDirection = "bidirectional"
	BcastPerNIC        BroadcastDirection = "bidirectional_per_nic"
)

// PortRange represents an inclusive UDP/TCP port range for discovery or game traffic.
type PortRange struct {
	Proto string `json:"proto"` // "udp"
	Start uint16 `json:"start"`
	End   uint16 `json:"end"`
}

// GameProfile declaratively defines a legacy LAN game's networking needs (from RESEARCH.md).
type GameProfile struct {
	ID                 string             `json:"id"`
	Name               string             `json:"name"`
	VersionHint        string             `json:"version_hint"`
	DiscoveryPorts     []PortRange        `json:"discovery_ports"`
	BroadcastAllPorts  bool               `json:"broadcast_all_ports,omitempty"` // Generic mode: relay all non-OS-noise UDP broadcasts
	AllowMulticast     bool               `json:"allow_multicast,omitempty"`     // Forward whitelisted LAN discovery multicast (e.g. MC 224.0.2.60:4445, LocalSend 224.0.0.167:53317)
	MulticastEndpoints []string           `json:"multicast_endpoints,omitempty"` // Explicit "ip:port" multicast groups allowed when AllowMulticast=true
	VirtualMTU         int                `json:"virtual_mtu,omitempty"`         // Preferred WinTun MTU (0 defaults to 1500)
	BroadcastDirection BroadcastDirection `json:"broadcast_direction"`
	MinSubnetPrefix    int                `json:"min_subnet_prefix"` // e.g. 16 for CS 1.6 sv_lan 1
	RequiresMTU1500    bool               `json:"requires_mtu_1500"` // true for RoN DP8 ~1.4KB frames
	BindMode           string             `json:"bind_mode"`         // "wildcard_0.0.0.0" | "per_adapter_ip"
	PreLaunchHint      string             `json:"pre_launch_hint"`
	ExecutableHint     string             `json:"executable_hint,omitempty"`
}

const (
	DefaultVirtualMTU = 1500
	LowFragVirtualMTU = 1170
)

func isOSBroadcastNoisePort(port uint16) bool {
	switch port {
	case 67, 68, 137, 138, 139, 546, 547, 1900, 3702, 5353, 5355:
		return true
	default:
		return false
	}
}

// MatchesDiscoveryPort reports whether the given UDP destination port belongs to this profile.
func (g GameProfile) MatchesDiscoveryPort(port uint16) bool {
	for _, r := range g.DiscoveryPorts {
		if port >= r.Start && port <= r.End {
			return true
		}
	}
	if g.BroadcastAllPorts && port > 0 {
		return !isOSBroadcastNoisePort(port)
	}
	return false
}

// MatchesMulticast reports whether dst/port matches a whitelisted discovery multicast endpoint.
func (g GameProfile) MatchesMulticast(dst [4]byte, port uint16) bool {
	if !g.AllowMulticast || port == 0 {
		return false
	}
	if len(g.MulticastEndpoints) > 0 {
		for _, ep := range g.MulticastEndpoints {
			ap, err := netip.ParseAddrPort(strings.TrimSpace(ep))
			if err != nil || !ap.Addr().Is4() {
				continue
			}
			if ap.Port() == port && ap.Addr().As4() == dst {
				return true
			}
		}
		return false
	}
	// Legacy profiles with AllowMulticast=true and no explicit endpoints default to Minecraft Java 224.0.2.60:4445.
	return port == 4445 && dst == [4]byte{224, 0, 2, 60}
}

// NormalizeTransportProto canonicalizes overlay transport protocol selection ("auto" | "udp" | "tcp").
func NormalizeTransportProto(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "udp":
		return "udp"
	case "tcp":
		return "tcp"
	default:
		return "auto"
	}
}

// V6AddressInfo describes a local global IPv6 address discovered on an active physical interface.
type V6AddressInfo struct {
	InterfaceAlias string     `json:"interface_alias"`
	InterfaceIndex int        `json:"if_index"`
	Address        netip.Addr `json:"address"`
	IsStable       bool       `json:"is_stable"`
	SuffixOrigin   string     `json:"suffix_origin"`
	CarrierHint    string     `json:"carrier_hint"` // 电信 / 移动 / 联通 / 其他
}

// AdapterMetricInfo summarizes an IPv4 interface relevant to limited broadcast (255.255.255.255) routing.
type AdapterMetricInfo struct {
	InterfaceAlias  string `json:"interface_alias"`
	IfIndex         int    `json:"if_index"`
	Metric          int    `json:"metric"`
	IPv4            string `json:"ipv4"`
	IsTUN           bool   `json:"is_tun"`
	IsProxyConflict bool   `json:"is_proxy_conflict"`
	HasDefaultRoute bool   `json:"has_default_route"`
}

// ConflictReport captures TUN proxy / DNS / multi-NIC conflicts (such as FlClash TUN metric 0).
type ConflictReport struct {
	HasTunConflict     bool                `json:"has_tun_conflict"`
	HasIPv6TunConflict bool                `json:"has_ipv6_tun_conflict,omitempty"`
	ProxyName          string              `json:"proxy_name,omitempty"`
	StripsAAAA         bool                `json:"strips_aaaa"`
	Adapters           []AdapterMetricInfo `json:"adapters"`
	Recommendations    []string            `json:"recommendations"`
}

// SelfProbeReport captures complete local IPv6 & LAN readiness before joining or hosting a room.
type SelfProbeReport struct {
	IsAdmin         bool            `json:"is_admin"`
	HasGlobalV6     bool            `json:"has_global_v6"`
	StableV6        string          `json:"stable_v6"`
	TempV6          string          `json:"temp_v6"`
	CarrierHint     string          `json:"carrier_hint"`
	CarrierPool     string          `json:"carrier_pool,omitempty"`
	IsCellularV6    bool            `json:"is_cellular_v6,omitempty"`
	LANAddrs        []string        `json:"lan_addrs,omitempty"`
	LANOnlyCapable  bool            `json:"lan_only_capable,omitempty"`
	Addresses       []V6AddressInfo `json:"addresses"`
	OutboundOK      bool            `json:"outbound_ok"`
	OutboundRTTMs   float64         `json:"outbound_rtt_ms"`
	PortPreserved   bool            `json:"port_preserved"`
	MappedEndpoint  string          `json:"mapped_endpoint"`
	InboundUDP      bool            `json:"inbound_udp"`
	FirewallEnabled bool            `json:"firewall_enabled"`
	Conflicts       ConflictReport  `json:"conflicts"`
	ProbedAt        time.Time       `json:"probed_at"`
}

// FirewallStatus reports Windows Defender Firewall state and active v6_4Each rules.
type FirewallStatus struct {
	DomainEnabled  bool     `json:"domain_enabled"`
	PrivateEnabled bool     `json:"private_enabled"`
	PublicEnabled  bool     `json:"public_enabled"`
	VNICCategory   string   `json:"vnic_category"`
	ActiveRules    []string `json:"active_rules"`
}

// PeerDescriptor is the portable exchange payload (encoded in v6e:// join codes or room sync).
type PeerDescriptor struct {
	PeerID      string     `json:"id"`
	Name        string     `json:"name"`
	PubKeyB64   string     `json:"pk"`
	StableV6    netip.Addr `json:"v6"`
	Port        uint16     `json:"p"`
	LANAddrs    []string   `json:"lan,omitempty"` // Optional same-LAN IPv4 "ip:port" endpoints for <1ms local direct & single-egress anchor
	VirtualIP   netip.Addr `json:"vip"`
	InboundOpen    bool       `json:"in"`
	TransportProto string     `json:"tp,omitempty"` // "auto" | "udp" | "tcp"
	RoomID         string     `json:"room,omitempty"`
	Role        string     `json:"role,omitempty"` // "host" | "peer"
	GameID      string     `json:"game,omitempty"`
}

// PeerTelemetry carries real-time transport state for a connected peer.
type PeerTelemetry struct {
	PeerID          string        `json:"peer_id"`
	RouteMode       PeerRouteMode `json:"route_mode"`
	TransportKind   string        `json:"transport_kind,omitempty"` // "ipv6" | "lan_v4" | "mesh_relay"
	RelayVia        string        `json:"relay_via,omitempty"`
	RelayHops       int           `json:"relay_hops,omitempty"`
	RelayPath       []string      `json:"relay_path,omitempty"`
	Bypassed        bool          `json:"bypassed,omitempty"`
	SameLAN         bool          `json:"same_lan,omitempty"`
	SameCarrierPool bool          `json:"same_carrier_pool,omitempty"`
	DiagCode        string        `json:"diag_code,omitempty"`
	DiagHint        string        `json:"diag_hint,omitempty"`
	Endpoint        string        `json:"endpoint"`
	RTTMs           float64       `json:"rtt_ms"`
	RTTVarMs        float64       `json:"rtt_var_ms,omitempty"`
	LossPct         float64       `json:"loss_pct"`
	TxPackets       uint64        `json:"tx_packets"`
	RxPackets       uint64        `json:"rx_packets"`
	TxBytes         uint64        `json:"tx_bytes"`
	RxBytes         uint64        `json:"rx_bytes"`
	LastSeen        time.Time     `json:"last_seen"`
	AddedAt         time.Time     `json:"added_at"`
	VIPConflict     bool          `json:"vip_conflict,omitempty"`
	SuggestedVIP    string        `json:"suggested_vip,omitempty"`
	ConflictReason  string        `json:"conflict_reason,omitempty"`
}

// PeerInfo combines identity, virtual LAN IP, and live telemetry for UI & routing.
type PeerInfo struct {
	PeerDescriptor
	Telemetry PeerTelemetry `json:"telemetry"`
}

// PeerPingReport summarizes an active multi-packet latency, jitter, and loss check to a peer.
type PeerPingReport struct {
	PeerID    string        `json:"peer_id"`
	PeerName  string        `json:"peer_name"`
	VIP       string        `json:"vip"`
	Endpoint  string        `json:"endpoint"`
	RouteMode PeerRouteMode `json:"route_mode"`
	Sent      int           `json:"sent"`
	Received  int           `json:"received"`
	LossPct   float64       `json:"loss_pct"`
	MinMs     float64       `json:"min_ms"`
	AvgMs     float64       `json:"avg_ms"`
	MaxMs     float64       `json:"max_ms"`
	JitterMs  float64       `json:"jitter_ms"`
	Verdict   string        `json:"verdict"`
}

// NICInfo describes the active virtual network adapter.
type NICInfo struct {
	Alias  string       `json:"alias"`
	Prefix netip.Prefix `json:"prefix"`
	MTU    int          `json:"mtu"`
	Metric int          `json:"metric"`
	Mocked bool         `json:"mocked"`
}

// RoomConfig defines session startup configuration.
type RoomConfig struct {
	RoomID             string       `json:"room_id"`
	LocalName          string       `json:"local_name"`
	Role               string       `json:"role"` // "host" | "peer"
	Subnet             netip.Prefix `json:"subnet"`
	LocalVIP           netip.Addr   `json:"local_vip"`
	ListenPort         uint16       `json:"listen_port"`
	ActiveGameID       string       `json:"active_game_id"`
	BridgeMode         string       `json:"bridge_mode"`                    // "auto" | "metric" | "sendto_redirect"
	TransportProto     string       `json:"transport_proto,omitempty"`      // "auto" | "udp" | "tcp"
	MTUMode            string       `json:"mtu_mode,omitempty"`             // "auto" | "1500" | "1170"
	DryRun             bool         `json:"dry_run"`
	AllowRelay         *bool        `json:"allow_relay,omitempty"`          // default true
	AutoBypassDegraded *bool        `json:"auto_bypass_degraded,omitempty"` // default false (opt-in to avoid relay storms)
	MaxRelayHops       int          `json:"max_relay_hops,omitempty"`        // default 2 (allowed 1..3)
	RelayRateLimitKbps *int         `json:"relay_rate_limit_kbps,omitempty"` // default 0 (unlimited / disabled)
}

// ResolvedRoutingConfig holds concrete effective mesh routing parameters.
type ResolvedRoutingConfig struct {
	AllowRelay         bool   `json:"allow_relay"`
	AutoBypassDegraded bool   `json:"auto_bypass_degraded"`
	MaxRelayHops       int    `json:"max_relay_hops"`
	RelayRateLimitKbps int    `json:"relay_rate_limit_kbps"`
	TransportProto     string `json:"transport_proto,omitempty"`
}

// ResolveRoutingConfig fills safe defaults for decentralized mesh routing parameters.
func ResolveRoutingConfig(cfg RoomConfig) ResolvedRoutingConfig {
	allow := true
	if cfg.AllowRelay != nil {
		allow = *cfg.AllowRelay
	}
	bypass := false
	if cfg.AutoBypassDegraded != nil {
		bypass = *cfg.AutoBypassDegraded
	}
	hops := cfg.MaxRelayHops
	if hops <= 0 {
		hops = 2
	}
	if hops > 3 {
		hops = 3
	}
	rate := 0
	if cfg.RelayRateLimitKbps != nil {
		rate = *cfg.RelayRateLimitKbps
		if rate < 0 {
			rate = 0
		}
	}
	return ResolvedRoutingConfig{
		AllowRelay:         allow,
		AutoBypassDegraded: bypass,
		MaxRelayHops:       hops,
		RelayRateLimitKbps: rate,
		TransportProto:     NormalizeTransportProto(cfg.TransportProto),
	}
}

// DefaultPeerVIP deterministically maps a peerID into 10.66.0.10..10.66.0.250 (241 slots)
// so multi-player peers avoid colliding on 10.66.0.2 out of the box.
func DefaultPeerVIP(peerID string) netip.Addr {
	if peerID == "" {
		return netip.AddrFrom4([4]byte{10, 66, 0, 2})
	}
	sum := sha256.Sum256([]byte("v6_4each/vip/" + peerID))
	slot := uint32(sum[0])<<8 | uint32(sum[1])
	octet := byte(10 + (slot % 241))
	return netip.AddrFrom4([4]byte{10, 66, 0, octet})
}

// TopologyNode represents one participant in the decentralized mesh graph.
type TopologyNode struct {
	PeerID      string        `json:"peer_id"`
	Name        string        `json:"name"`
	VIP         string        `json:"vip"`
	Role        string        `json:"role,omitempty"`
	Carrier     string        `json:"carrier,omitempty"`
	IsSelf      bool          `json:"is_self,omitempty"`
	Online      bool          `json:"online"`
	RouteMode   PeerRouteMode `json:"route_mode,omitempty"`
	RelayVia    string        `json:"relay_via,omitempty"`
	RelayHops   int           `json:"relay_hops,omitempty"`
	RelayPath   []string      `json:"relay_path,omitempty"`
	Bypassed    bool          `json:"bypassed,omitempty"`
	RTTMs       float64       `json:"rtt_ms,omitempty"`
	LossPct     float64       `json:"loss_pct,omitempty"`
	InboundOpen bool          `json:"inbound_open,omitempty"`
}

// TopologyEdge represents a measured link between two nodes in the mesh graph.
type TopologyEdge struct {
	From    string  `json:"from"`
	To      string  `json:"to"`
	RTTMs   float64 `json:"rtt_ms"`
	LossPct float64 `json:"loss_pct"`
	Direct  bool    `json:"direct"`
	Active  bool    `json:"active"`
}

// TopologySnapshot is a live graph snapshot for UI rendering and diagnostics.
type TopologySnapshot struct {
	SelfPeerID string         `json:"self_peer_id,omitempty"`
	Nodes      []TopologyNode `json:"nodes"`
	Edges      []TopologyEdge `json:"edges"`
	At         time.Time      `json:"at"`
}

// ResolveVirtualMTU determines the effective WinTun adapter MTU using explicit user preference
// when set, otherwise honoring the active game profile with 1500 as the universal default.
func ResolveVirtualMTU(game GameProfile, cfg RoomConfig) int {
	switch cfg.MTUMode {
	case "1170":
		return LowFragVirtualMTU
	case "1500":
		return DefaultVirtualMTU
	}
	if game.RequiresMTU1500 {
		return DefaultVirtualMTU
	}
	if game.VirtualMTU >= 576 {
		return game.VirtualMTU
	}
	return DefaultVirtualMTU
}

// EngineStatus is the comprehensive real-time state object served to the FlClash-style UI.
type EngineStatus struct {
	Running       bool            `json:"running"`
	Room          RoomConfig      `json:"room"`
	LocalJoinCode string          `json:"local_join_code"`
	SelfProbe     SelfProbeReport `json:"self_probe"`
	Firewall      FirewallStatus  `json:"firewall"`
	NIC           NICInfo         `json:"nic"`
	ActiveBridge  string          `json:"active_bridge"`
	ActiveGame    GameProfile     `json:"active_game"`
	Peers         []PeerInfo      `json:"peers"`
	StartedAt     time.Time       `json:"started_at"`
	Matrix        []MatrixReport        `json:"matrix"`
	PathTests     []PathTestResult      `json:"path_tests"`
	VIPSuggest    *VIPSuggestion        `json:"vip_suggest,omitempty"`
	Topology        *TopologySnapshot     `json:"topology,omitempty"`
	Routing         ResolvedRoutingConfig `json:"routing"`
	DefaultPeerIP   string                `json:"default_peer_vip,omitempty"`
	LANOnlyMode     bool                  `json:"lan_only_mode,omitempty"`
	LANAnchorActive bool                  `json:"lan_anchor_active,omitempty"`
}

// MatrixCell is one measured link from a reporting node to ToPeerID.
type MatrixCell struct {
	ToPeerID  string        `json:"to"`
	ToName    string        `json:"to_name"`
	ToVIP     string        `json:"to_vip"`
	OK        bool          `json:"ok"`
	RTTMs     float64       `json:"rtt_ms"`
	LossPct   float64       `json:"loss_pct"`
	Sent      int           `json:"sent"`
	Received  int           `json:"received"`
	RouteMode PeerRouteMode `json:"route_mode"`
	Reason    string        `json:"reason,omitempty"`
}

// MatrixReport is one node's row in the N x N connectivity matrix.
type MatrixReport struct {
	FromPeerID string       `json:"from"`
	FromName   string       `json:"from_name"`
	FromVIP    string       `json:"from_vip"`
	Rows       []MatrixCell `json:"rows"`
	At         time.Time    `json:"at"`
}

// PathTestResult records an application-layer virtual-IP unicast probe result.
type PathTestResult struct {
	PeerID   string    `json:"peer_id"`
	PeerName string    `json:"peer_name"`
	OK       bool      `json:"ok"`
	RTTMs    float64   `json:"rtt_ms"`
	Attempts int       `json:"attempts"`
	Verdict  string    `json:"verdict"`
	At       time.Time `json:"at"`
}

// VIPSuggestion holds a virtual IP change recommended by the room host.
type VIPSuggestion struct {
	SuggestedVIP string    `json:"suggested_vip"`
	FromPeerID   string    `json:"from_peer_id"`
	FromName     string    `json:"from_name"`
	Reason       string    `json:"reason"`
	At           time.Time `json:"at"`
}
