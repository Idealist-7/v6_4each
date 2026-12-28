package vnic

import (
	"encoding/binary"
	"net/netip"

	"v6_4each/internal/core"
)

// IPv4UDPInfo holds parsed header fields of an IPv4 UDP packet without copying payload.
type IPv4UDPInfo struct {
	IHL     int
	SrcIP   [4]byte
	DstIP   [4]byte
	SrcPort uint16
	DstPort uint16
	Payload []byte
}

// ParseIPv4UDP extracts IPv4 and UDP headers if pkt is a valid IPv4/UDP datagram.
func ParseIPv4UDP(pkt []byte) (IPv4UDPInfo, bool) {
	if len(pkt) < 28 || pkt[0]>>4 != 4 {
		return IPv4UDPInfo{}, false
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl+8 {
		return IPv4UDPInfo{}, false
	}
	if pkt[9] != 17 {
		return IPv4UDPInfo{}, false
	}
	totalLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if totalLen < ihl+8 || totalLen > len(pkt) {
		totalLen = len(pkt)
	}
	var info IPv4UDPInfo
	info.IHL = ihl
	copy(info.SrcIP[:], pkt[12:16])
	copy(info.DstIP[:], pkt[16:20])
	info.SrcPort = binary.BigEndian.Uint16(pkt[ihl : ihl+2])
	info.DstPort = binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4])
	info.Payload = pkt[ihl+8 : totalLen]
	return info, true
}

// IsBroadcastIPv4 reports whether dst is 255.255.255.255 or the directed broadcast of subnet.
func IsBroadcastIPv4(dst [4]byte, subnet netip.Prefix) bool {
	if dst == [4]byte{255, 255, 255, 255} {
		return true
	}
	if subnet.IsValid() && subnet.Addr().Is4() {
		base := subnet.Masked().Addr().As4()
		bits := subnet.Bits()
		if bits >= 0 && bits < 32 {
			mask := ^uint32(0) << (32 - bits)
			bcastVal := (binary.BigEndian.Uint32(base[:]) & mask) | ^mask
			var bcast [4]byte
			binary.BigEndian.PutUint32(bcast[:], bcastVal)
			if dst == bcast {
				return true
			}
		}
	}
	return false
}

// IsMinecraftDiscoveryMulticast reports whether dst/dport matches Minecraft Java LAN auto-discovery (224.0.2.60:4445).
func IsMinecraftDiscoveryMulticast(dst [4]byte, dport uint16) bool {
	return dport == 4445 && dst == [4]byte{224, 0, 2, 60}
}

// IsMulticastDiscovery reports whether dst/dport matches an allowed discovery multicast group
// for the active profile (e.g. Minecraft 224.0.2.60:4445 or LocalSend 224.0.0.167:53317).
func IsMulticastDiscovery(dst [4]byte, dport uint16, game core.GameProfile) bool {
	return game.MatchesMulticast(dst, dport)
}

// RewriteIPv4UDP clones pkt, overwrites source/destination IPv4 addresses, and recomputes
// both the IPv4 header checksum and full UDP pseudo-header checksum.
func RewriteIPv4UDP(pkt []byte, newSrc, newDst [4]byte) []byte {
	out := make([]byte, len(pkt))
	copy(out, pkt)

	ihl := int(out[0]&0x0f) * 4
	copy(out[12:16], newSrc[:])
	copy(out[16:20], newDst[:])

	// Recompute IPv4 header checksum
	out[10], out[11] = 0, 0
	ipSum := core.OnesComplementSum(0, out[:ihl])
	binary.BigEndian.PutUint16(out[10:12], ^ipSum)

	// Recompute UDP checksum over IPv4 pseudo-header
	udp := out[ihl:]
	udp[6], udp[7] = 0, 0
	var pseudo [12]byte
	copy(pseudo[0:4], newSrc[:])
	copy(pseudo[4:8], newDst[:])
	pseudo[8] = 0
	pseudo[9] = 17
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(udp)))

	uSum := core.OnesComplementSum(0, pseudo[:])
	uSum = core.OnesComplementSum(uSum, udp)
	finalUDP := ^uSum
	if finalUDP == 0 {
		finalUDP = 0xFFFF // RFC 768: 0x0000 means disabled, 0xFFFF represents 0
	}
	binary.BigEndian.PutUint16(udp[6:8], finalUDP)
	return out
}
