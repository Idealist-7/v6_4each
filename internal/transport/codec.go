package transport

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

const (
	msgData          byte = 0x01
	msgPunch         byte = 0x02
	msgPunchAck      byte = 0x03
	msgKeepalive     byte = 0x04
	msgRelayEnvelope byte = 0x05
	msgPingProbe     byte = 0x06
	msgPingAck       byte = 0x07
	msgPeerExchange  byte = 0x08
	msgMatrixRequest byte = 0x09
	msgMatrixAck     byte = 0x0A
	msgMatrixReport  byte = 0x0B
	msgVIPSuggest    byte = 0x0C
	msgPunchSync     byte = 0x0D
	msgRoutedRelay   byte = 0x0E
	msgLinkState     byte = 0x0F
	msgBulkCtrl      byte = 0x10
	msgBulkData      byte = 0x11

	// Wire layout (zero static magic bytes, zero cleartext tags, zero cleartext counters):
	//   [0:8]   8B CSPRNG random salt
	//   [8:16]  SenderTag XOR mask[0:8]
	//   [16:24] SeqCounter XOR mask[8:16]
	//   [24:]   AES-256-GCM([1B msgType][payload], AAD=pkt[0:24])
	wireHeaderLen = 24
)

var (
	errShortPacket = errors.New("packet too short")
	errBadPlain    = errors.New("malformed decrypted payload")
)

// PeerTag identifies a peer using the first 8 bytes of its X25519 public key.
type PeerTag [8]byte

// TagFromPubKey derives a PeerTag from a 32-byte public key.
func TagFromPubKey(pub [32]byte) PeerTag {
	var tag PeerTag
	copy(tag[:], pub[:8])
	return tag
}

const hdrMaskDomain = "v6_4each/hdr-mask/v2/"

func deriveHeaderMask(receiverPub [32]byte, salt8 []byte) [16]byte {
	var buf [len(hdrMaskDomain) + 32 + 8]byte
	copy(buf[:], hdrMaskDomain)
	copy(buf[len(hdrMaskDomain):], receiverPub[:])
	copy(buf[len(hdrMaskDomain)+32:], salt8[:8])
	sum := sha256.Sum256(buf[:])
	var out [16]byte
	copy(out[:], sum[:16])
	return out
}

func writeMaskedHeader(hdr []byte, sender PeerTag, receiverPub [32]byte, counter uint64) {
	_, _ = rand.Read(hdr[0:8])
	mask := deriveHeaderMask(receiverPub, hdr[0:8])
	for i := 0; i < 8; i++ {
		hdr[8+i] = sender[i] ^ mask[i]
	}
	var seqBytes [8]byte
	binary.BigEndian.PutUint64(seqBytes[:], counter)
	for i := 0; i < 8; i++ {
		hdr[16+i] = seqBytes[i] ^ mask[8+i]
	}
}

// SealFrame produces an obfuscated, DPI-resistant encrypted frame whose outer 24-byte header
// is indistinguishable from uniform random bytes on every packet.
func SealFrame(sc *SessionCrypto, msgType byte, sender PeerTag, receiverPub [32]byte, payload []byte) []byte {
	buf := make([]byte, wireHeaderLen+1+len(payload)+16)
	return SealInto(buf[:0], sc, msgType, sender, receiverPub, 0, false, payload)
}

// SealInto encrypts a frame directly inside dst (with dst zero-length and capacity >= wireHeaderLen+2+len(payload)+16)
// using in-place AES-256-GCM sealing to avoid intermediate heap allocations on the TX hot path.
func SealInto(dst []byte, sc *SessionCrypto, msgType byte, sender PeerTag, receiverPub [32]byte, prefixByte byte, hasPrefix bool, payload []byte) []byte {
	extra := 1
	if hasPrefix {
		extra = 2
	}
	totalCap := wireHeaderLen + extra + len(payload) + 16
	if cap(dst) < totalCap {
		dst = make([]byte, 0, totalCap)
	}
	buf := dst[:wireHeaderLen+extra+len(payload)]
	hdr := buf[:wireHeaderLen]

	counter := sc.NextCounter()
	writeMaskedHeader(hdr, sender, receiverPub, counter)

	plain := buf[wireHeaderLen:]
	plain[0] = msgType
	if hasPrefix {
		plain[1] = prefixByte
		copy(plain[2:], payload)
	} else {
		copy(plain[1:], payload)
	}
	ct := sc.SealWithCounterInto(plain[:0], counter, hdr, plain)
	return buf[:wireHeaderLen+len(ct)]
}

// SealRelayInto wraps an encrypted inner frame inside an authenticated relay envelope using dst.
func SealRelayInto(dst []byte, sc *SessionCrypto, sender PeerTag, receiverPub [32]byte, targetTag PeerTag, innerFrame []byte) []byte {
	totalCap := wireHeaderLen + 1 + 8 + len(innerFrame) + 16
	if cap(dst) < totalCap {
		dst = make([]byte, 0, totalCap)
	}
	buf := dst[:wireHeaderLen+1+8+len(innerFrame)]
	hdr := buf[:wireHeaderLen]

	counter := sc.NextCounter()
	writeMaskedHeader(hdr, sender, receiverPub, counter)

	plain := buf[wireHeaderLen:]
	plain[0] = msgRelayEnvelope
	copy(plain[1:9], targetTag[:])
	copy(plain[9:], innerFrame)
	ct := sc.SealWithCounterInto(plain[:0], counter, hdr, plain)
	return buf[:wireHeaderLen+len(ct)]
}

// SealRoutedRelayInto wraps an encrypted inner frame inside a hop-by-hop peelable multi-hop relay
// envelope (msgRoutedRelay 0x0E) carrying a decrementing TTL so 1..3 hop relays always add exactly
// 50 bytes of outer overhead (<= 1264B total IPv6 UDP wire packet when inner chunk <= 1120B).
func SealRoutedRelayInto(dst []byte, sc *SessionCrypto, sender PeerTag, receiverPub [32]byte, ttl uint8, targetTag PeerTag, innerFrame []byte) []byte {
	totalCap := wireHeaderLen + 1 + 1 + 8 + len(innerFrame) + 16
	if cap(dst) < totalCap {
		dst = make([]byte, 0, totalCap)
	}
	buf := dst[:wireHeaderLen+1+1+8+len(innerFrame)]
	hdr := buf[:wireHeaderLen]

	counter := sc.NextCounter()
	writeMaskedHeader(hdr, sender, receiverPub, counter)

	plain := buf[wireHeaderLen:]
	plain[0] = msgRoutedRelay
	plain[1] = ttl
	copy(plain[2:10], targetTag[:])
	copy(plain[10:], innerFrame)
	ct := sc.SealWithCounterInto(plain[:0], counter, hdr, plain)
	return buf[:wireHeaderLen+len(ct)]
}

// UnmaskHeader recovers the sender's PeerTag and sequence counter using the local node's public key.
func UnmaskHeader(pkt []byte, localPub [32]byte) (sender PeerTag, counter uint64, aad []byte, ct []byte, err error) {
	if len(pkt) < wireHeaderLen+1+16 {
		return PeerTag{}, 0, nil, nil, errShortPacket
	}
	mask := deriveHeaderMask(localPub, pkt[0:8])
	for i := 0; i < 8; i++ {
		sender[i] = pkt[8+i] ^ mask[i]
	}
	var seqBytes [8]byte
	for i := 0; i < 8; i++ {
		seqBytes[i] = pkt[16+i] ^ mask[8+i]
	}
	counter = binary.BigEndian.Uint64(seqBytes[:])
	return sender, counter, pkt[0:wireHeaderLen], pkt[wireHeaderLen:], nil
}

// PackControlWithPadding appends variable-length random padding (24..112B) to control packets
// so punch/keepalive probes have non-constant wire sizes.
func PackControlWithPadding(core []byte) []byte {
	var r [1]byte
	_, _ = rand.Read(r[:])
	padLen := 24 + int(r[0]%89) // 24..112 bytes random padding
	out := make([]byte, 1+len(core)+padLen)
	out[0] = byte(padLen)
	copy(out[1:], core)
	_, _ = rand.Read(out[1+len(core):])
	return out
}

// UnpackControlWithPadding strips variable random padding from control packets.
func UnpackControlWithPadding(padded []byte, coreLen int) ([]byte, error) {
	if len(padded) < 1+coreLen {
		return nil, errBadPlain
	}
	padLen := int(padded[0])
	if len(padded) != 1+coreLen+padLen {
		return nil, errBadPlain
	}
	return padded[1 : 1+coreLen], nil
}
