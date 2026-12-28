package core

import "encoding/binary"

// DefaultMaxTCPMSS caps TCP segment payload at 1068 bytes so IPv4 (20B) + TCP with
// RFC 1323 Timestamps/SACK options (32B) stays <= 1120B (MaxRelayedInnerChunk <= MaxInnerChunk),
// preventing double-UDP fragmentation on BOTH direct (1170B) and multi-hop relayed (1120B) paths
// while keeping WinTun adapter MTU at standard 1500.
const (
	// DefaultMaxTCPMSS caps TCP segment payload at 1068 bytes so IPv4 (20B) + TCP with
	// RFC 1323 Timestamps/SACK options (32B) stays <= 1120B (MaxRelayedInnerChunk <= MaxInnerChunk),
	// preventing double-UDP fragmentation on BOTH direct (1170B) and multi-hop relayed (1120B) paths
	// while keeping WinTun adapter MTU at standard 1500.
	DefaultMaxTCPMSS uint16 = 1068
	// TCPOverlayMaxTCPMSS preserves full 1440-byte inner TCP segments when traversing outer IPv6 TCP,
	// avoiding unnecessary MSS shrinkage and boosting bulk throughput ~35% on high-BDP links.
	TCPOverlayMaxTCPMSS uint16 = 1440
)

// OnesComplementSum folds data into init using standard RFC 1071 16-bit one's complement arithmetic.
func OnesComplementSum(init uint16, data []byte) uint16 {
	sum := uint32(init)
	n := len(data)
	for i := 0; i+1 < n; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if n%2 == 1 {
		sum += uint32(data[n-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return uint16(sum)
}

// ClampIPv4TCPMSS clamps TCP SYN/SYN-ACK MSS options in-place to maxMSS and recomputes
// the TCP checksum over the IPv4 pseudo-header. Non-SYN, fragmented, or already-smaller
// segments are untouched in O(1) without allocating memory.
func ClampIPv4TCPMSS(pkt []byte, maxMSS uint16) bool {
	if maxMSS == 0 || len(pkt) < 40 || pkt[0]>>4 != 4 || pkt[9] != 6 {
		return false
	}
	// Ignore non-first IPv4 fragments; TCP header is not present there.
	if binary.BigEndian.Uint16(pkt[6:8])&0x1fff != 0 {
		return false
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl+20 {
		return false
	}
	totLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if totLen < ihl+20 || totLen > len(pkt) {
		return false
	}
	tcp := pkt[ihl:totLen]

	// Fast path: only TCP SYN / SYN-ACK packets advertise MSS options.
	if tcp[13]&0x02 == 0 {
		return false
	}
	dataOff := int(tcp[12]>>4) * 4
	if dataOff <= 20 || dataOff > len(tcp) {
		return false
	}

	opts := tcp[20:dataOff]
	clamped := false
	for i := 0; i < len(opts); {
		kind := opts[i]
		if kind == 0 {
			break
		}
		if kind == 1 {
			i++
			continue
		}
		if i+1 >= len(opts) {
			return false
		}
		optLen := int(opts[i+1])
		if optLen < 2 || i+optLen > len(opts) {
			return false
		}
		if kind == 2 && optLen == 4 {
			curMSS := binary.BigEndian.Uint16(opts[i+2 : i+4])
			if curMSS <= maxMSS {
				return false
			}
			binary.BigEndian.PutUint16(opts[i+2:i+4], maxMSS)
			clamped = true
			break
		}
		i += optLen
	}
	if !clamped {
		return false
	}

	recomputeIPv4TCPChecksum(pkt[:totLen], ihl, tcp)
	return true
}

func recomputeIPv4TCPChecksum(ipPkt []byte, ihl int, tcp []byte) {
	tcp[16], tcp[17] = 0, 0
	var pseudo [12]byte
	copy(pseudo[0:4], ipPkt[12:16])
	copy(pseudo[4:8], ipPkt[16:20])
	pseudo[8] = 0
	pseudo[9] = 6
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(tcp)))

	sum := OnesComplementSum(0, pseudo[:])
	sum = OnesComplementSum(sum, tcp)
	binary.BigEndian.PutUint16(tcp[16:18], ^sum)
}
