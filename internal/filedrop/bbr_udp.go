package filedrop

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"
	"time"
)

const (
	bbrKindData   byte = 0x01
	bbrKindParity byte = 0x02
	bbrKindAck    byte = 0x03

	bbrDataHdrLen = 28
	bbrAckLen     = 42
	bbrShardSize  = 1024 // 1024 + 28 = 1052B <= 1120B safe single-packet IPv6 UDP payload
	fecStripeSize = 16   // 16 data shards + 1 XOR parity shard (~6.25% overhead, 0-RTT recovery of any 1 drop)
)

type bbrAckPacket struct {
	transferKey [16]byte
	chunkIndex  uint32
	complete    bool
	baseShard   uint16
	bitmap      uint64
	ackedShards uint16
	echoSentNs  int64
}

func makeTransferKey(id string) [16]byte {
	var k [16]byte
	copy(k[:], []byte(id))
	return k
}

func encodeBBRShard(kind byte, key [16]byte, chunkIdx uint32, shardIdx, totalShards uint16, codec uint8, payload []byte) []byte {
	pkt := make([]byte, bbrDataHdrLen+len(payload))
	pkt[0] = kind
	copy(pkt[1:17], key[:])
	binary.BigEndian.PutUint32(pkt[17:21], chunkIdx)
	binary.BigEndian.PutUint16(pkt[21:23], shardIdx)
	binary.BigEndian.PutUint16(pkt[23:25], totalShards)
	pkt[25] = codec
	binary.BigEndian.PutUint16(pkt[26:28], uint16(len(payload)))
	copy(pkt[28:], payload)
	return pkt
}

func encodeBBRAck(ack bbrAckPacket) []byte {
	pkt := make([]byte, bbrAckLen)
	pkt[0] = bbrKindAck
	copy(pkt[1:17], ack.transferKey[:])
	binary.BigEndian.PutUint32(pkt[17:21], ack.chunkIndex)
	if ack.complete {
		pkt[21] = 1
	}
	binary.BigEndian.PutUint16(pkt[22:24], ack.baseShard)
	binary.BigEndian.PutUint64(pkt[24:32], ack.bitmap)
	binary.BigEndian.PutUint16(pkt[32:34], ack.ackedShards)
	binary.BigEndian.PutUint64(pkt[34:42], uint64(ack.echoSentNs))
	return pkt
}

func decodeBBRAck(pkt []byte) (bbrAckPacket, bool) {
	if len(pkt) < bbrAckLen || pkt[0] != bbrKindAck {
		return bbrAckPacket{}, false
	}
	var ack bbrAckPacket
	copy(ack.transferKey[:], pkt[1:17])
	ack.chunkIndex = binary.BigEndian.Uint32(pkt[17:21])
	ack.complete = pkt[21] == 1
	ack.baseShard = binary.BigEndian.Uint16(pkt[22:24])
	ack.bitmap = binary.BigEndian.Uint64(pkt[24:32])
	ack.ackedShards = binary.BigEndian.Uint16(pkt[32:34])
	ack.echoSentNs = int64(binary.BigEndian.Uint64(pkt[34:42]))
	return ack, true
}

// buildXORParity computes a single XOR recovery shard over group (1..16 data shards),
// storing the XOR of each shard's length in the first 2 bytes so short final shards recover exactly.
func buildXORParity(group [][]byte) []byte {
	maxLen := 0
	for _, s := range group {
		if len(s) > maxLen {
			maxLen = len(s)
		}
	}
	parity := make([]byte, 2+maxLen)
	var lenXOR uint16
	for _, s := range group {
		lenXOR ^= uint16(len(s))
		for i, b := range s {
			parity[2+i] ^= b
		}
	}
	binary.BigEndian.PutUint16(parity[0:2], lenXOR)
	return parity
}

// udpChunkAssembler reassembles one compressed FastCDC chunk from BBR-UDP data & XOR parity shards.
type udpChunkAssembler struct {
	mu           sync.Mutex
	chunkIndex   uint32
	totalShards  int
	codec        uint8
	shards       [][]byte
	received     int
	parities     map[int][]byte // stripeID -> parity payload
	pktsSinceAck int
	lastAckAt    time.Time
	completed    bool
}

func newUDPChunkAssembler(chunkIdx uint32, totalShards int, codec uint8) *udpChunkAssembler {
	return &udpChunkAssembler{
		chunkIndex:  chunkIdx,
		totalShards: totalShards,
		codec:       codec,
		shards:      make([][]byte, totalShards),
		parities:    make(map[int][]byte),
	}
}

// ingest handles a DataShard or ParityShard and returns (reassembledBytes, codec, justCompleted, shouldAck).
func (a *udpChunkAssembler) ingest(kind byte, idx int, payload []byte) ([]byte, uint8, bool, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.completed {
		return nil, a.codec, false, true
	}

	if kind == bbrKindData {
		if idx < 0 || idx >= a.totalShards {
			return nil, a.codec, false, false
		}
		if a.shards[idx] == nil {
			cp := make([]byte, len(payload))
			copy(cp, payload)
			a.shards[idx] = cp
			a.received++
			a.tryRecoverStripeLocked(idx / fecStripeSize)
		}
	} else if kind == bbrKindParity {
		stripeID := idx
		if _, exists := a.parities[stripeID]; !exists && len(payload) >= 2 {
			cp := make([]byte, len(payload))
			copy(cp, payload)
			a.parities[stripeID] = cp
			a.tryRecoverStripeLocked(stripeID)
		}
	}

	a.pktsSinceAck++
	if a.received == a.totalShards {
		a.completed = true
		totalLen := 0
		for _, s := range a.shards {
			totalLen += len(s)
		}
		out := make([]byte, 0, totalLen)
		for _, s := range a.shards {
			out = append(out, s...)
		}
		return out, a.codec, true, true
	}

	now := time.Now()
	shouldAck := a.pktsSinceAck >= fecStripeSize || now.Sub(a.lastAckAt) >= 35*time.Millisecond
	if shouldAck {
		a.pktsSinceAck = 0
		a.lastAckAt = now
	}
	return nil, a.codec, false, shouldAck
}

func (a *udpChunkAssembler) tryRecoverStripeLocked(stripeID int) {
	parity, ok := a.parities[stripeID]
	if !ok || len(parity) < 2 {
		return
	}
	start := stripeID * fecStripeSize
	if start >= a.totalShards {
		return
	}
	end := start + fecStripeSize
	if end > a.totalShards {
		end = a.totalShards
	}
	missingIdx := -1
	missingCnt := 0
	for i := start; i < end; i++ {
		if a.shards[i] == nil {
			missingIdx = i
			missingCnt++
		}
	}
	if missingCnt != 1 {
		return
	}
	// Exactly 1 missing data shard in this stripe: recover instantly via XOR with 0 RTT retransmit wait!
	recLen := binary.BigEndian.Uint16(parity[0:2])
	for i := start; i < end; i++ {
		if i == missingIdx {
			continue
		}
		recLen ^= uint16(len(a.shards[i]))
	}
	if int(recLen) > len(parity)-2 || int(recLen) > bbrShardSize {
		return
	}
	rec := make([]byte, recLen)
	copy(rec, parity[2:2+recLen])
	for i := start; i < end; i++ {
		if i == missingIdx {
			continue
		}
		s := a.shards[i]
		limit := len(s)
		if limit > len(rec) {
			limit = len(rec)
		}
		for j := 0; j < limit; j++ {
			rec[j] ^= s[j]
		}
	}
	a.shards[missingIdx] = rec
	a.received++
}

func (a *udpChunkAssembler) snapshotAck(key [16]byte, complete bool) bbrAckPacket {
	a.mu.Lock()
	defer a.mu.Unlock()
	base := 0
	for base < a.totalShards && a.shards[base] != nil {
		base++
	}
	var bm uint64
	for bit := 0; bit < 64 && base+bit < a.totalShards; bit++ {
		if a.shards[base+bit] != nil {
			bm |= uint64(1) << bit
		}
	}
	return bbrAckPacket{
		transferKey: key,
		chunkIndex:  a.chunkIndex,
		complete:    complete || a.completed,
		baseShard:   uint16(base),
		bitmap:      bm,
	}
}

// sendChunkBBRUDP delivers one compressed chunk reliably over the carrier's UDP datagram path
// using UserSpaceBBR delivery-rate pacing, 16:1 XOR Micro-FEC, and Selective ACK retransmissions.
func (m *Manager) sendChunkBBRUDP(
	ctx context.Context,
	peerID string,
	key [16]byte,
	chunkIdx uint32,
	codec uint8,
	payload []byte,
	bbr *UserSpaceBBR,
	ackCh <-chan bbrAckPacket,
	gameGuard bool,
	onWire func(n int),
) error {
	if len(payload) == 0 {
		return errors.New("empty chunk payload")
	}
	totalShards := (len(payload) + bbrShardSize - 1) / bbrShardSize
	if totalShards > 65535 {
		return fmt.Errorf("chunk too large for BBR-UDP (%d shards)", totalShards)
	}
	acked := make([]bool, totalShards)
	ackedCount := 0
	sentTimes := make([]time.Time, totalShards)

	sendShard := func(idx int) error {
		start := idx * bbrShardSize
		end := start + bbrShardSize
		if end > len(payload) {
			end = len(payload)
		}
		if _, err := m.guard.WaitBudget(ctx, peerID, end-start+bbrDataHdrLen, gameGuard); err != nil {
			return err
		}
		if err := bbr.WaitPace(ctx, end-start+bbrDataHdrLen); err != nil {
			return err
		}
		pkt := encodeBBRShard(bbrKindData, key, chunkIdx, uint16(idx), uint16(totalShards), codec, payload[start:end])
		sentTimes[idx] = time.Now()
		if err := m.carrier.SendBulkDatagram(peerID, pkt); err != nil {
			return err
		}
		onWire(len(pkt))
		return nil
	}

	sendParity := func(stripeID int) error {
		start := stripeID * fecStripeSize
		end := start + fecStripeSize
		if end > totalShards {
			end = totalShards
		}
		group := make([][]byte, 0, end-start)
		for i := start; i < end; i++ {
			s0 := i * bbrShardSize
			s1 := s0 + bbrShardSize
			if s1 > len(payload) {
				s1 = len(payload)
			}
			group = append(group, payload[s0:s1])
		}
		parity := buildXORParity(group)
		if err := bbr.WaitPace(ctx, len(parity)+bbrDataHdrLen); err != nil {
			return err
		}
		pkt := encodeBBRShard(bbrKindParity, key, chunkIdx, uint16(stripeID), uint16(totalShards), codec, parity)
		if err := m.carrier.SendBulkDatagram(peerID, pkt); err != nil {
			return err
		}
		onWire(len(pkt))
		return nil
	}

	applyAck := func(ack bbrAckPacket) bool {
		if ack.chunkIndex != chunkIdx {
			return false
		}
		if ack.complete {
			return true
		}
		prevAcked := ackedCount
		base := int(ack.baseShard)
		if base > totalShards {
			base = totalShards
		}
		for i := 0; i < base; i++ {
			if !acked[i] {
				acked[i] = true
				ackedCount++
			}
		}
		for bit := 0; bit < 64 && base+bit < totalShards; bit++ {
			if (ack.bitmap&(uint64(1)<<bit)) != 0 && !acked[base+bit] {
				acked[base+bit] = true
				ackedCount++
			}
		}
		newlyAcked := ackedCount - prevAcked
		if newlyAcked > 0 {
			var rtt time.Duration
			if base > 0 && !sentTimes[base-1].IsZero() {
				rtt = time.Since(sentTimes[base-1])
			}
			win := rtt
			if win < 10*time.Millisecond {
				win = 10 * time.Millisecond
			}
			bbr.OnDelivery(int64(newlyAcked*bbrShardSize), win, rtt, 0)
		}
		return ackedCount >= totalShards
	}

	// Pass 1: emit all shards grouped into 16:1 XOR Micro-FEC stripes, draining inbound SACKs inline.
	numStripes := (totalShards + fecStripeSize - 1) / fecStripeSize
	for stripe := 0; stripe < numStripes; stripe++ {
		sStart := stripe * fecStripeSize
		sEnd := sStart + fecStripeSize
		if sEnd > totalShards {
			sEnd = totalShards
		}
		for i := sStart; i < sEnd; i++ {
			if err := sendShard(i); err != nil {
				return err
			}
			select {
			case ack := <-ackCh:
				if applyAck(ack) {
					return nil
				}
			default:
			}
		}
		if sEnd-sStart >= 2 {
			if err := sendParity(stripe); err != nil {
				return err
			}
		}
	}

	// Pass 2+: Selective ACK retransmission loop for any shards not recovered by FEC.
	deadline := time.NewTimer(18 * time.Second)
	defer deadline.Stop()
	retransmitTick := time.NewTicker(80 * time.Millisecond)
	defer retransmitTick.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return fmt.Errorf("BBR-UDP chunk %d timed out (%d/%d shards acked)", chunkIdx, ackedCount, totalShards)
		case ack := <-ackCh:
			if applyAck(ack) {
				return nil
			}
		case <-retransmitTick.C:
			resent := 0
			for i := 0; i < totalShards; i++ {
				if acked[i] {
					continue
				}
				if time.Since(sentTimes[i]) >= 90*time.Millisecond {
					if err := sendShard(i); err != nil {
						return err
					}
					resent++
					if resent >= 32 {
						break
					}
				}
			}
			if resent > 0 {
				lossEst := float64(resent) / float64(totalShards)
				bbr.OnDelivery(0, 0, 0, lossEst)
			}
		}
	}
}
