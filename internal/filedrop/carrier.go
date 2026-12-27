package filedrop

import (
	"context"
	"time"
)

// TransportMode selects the underlying bulk delivery engine for Track-B P2P file transfers.
type TransportMode string

const (
	ModeAuto     TransportMode = "auto"      // Try 4-stream encrypted TCP6 first; auto-fallback to BBR-UDP+FEC over punched UDP
	ModeMultiTCP TransportMode = "multi_tcp" // Force N parallel encrypted TCP6 streams (bypasses single-stream CUBIC collapse)
	ModeBBRUDP   TransportMode = "bbr_udp"   // Force user-space BBR-paced UDP + 16:1 XOR Micro-FEC (works through SPI UDP pinholes)
)

// NormalizeMode canonicalizes user transport mode selection.
func NormalizeMode(raw string) TransportMode {
	switch raw {
	case string(ModeMultiTCP), "tcp":
		return ModeMultiTCP
	case string(ModeBBRUDP), "udp", "bbr":
		return ModeBBRUDP
	default:
		return ModeAuto
	}
}

// BulkStream represents one authenticated, end-to-end encrypted full-duplex byte stream to a peer,
// multiplexed onto the existing listenPort via the 0xFFFF bulk stream preface.
type BulkStream interface {
	PeerID() string
	WriteFrame(payload []byte) error
	ReadFrame(maxLen int) ([]byte, error)
	Close() error
}

// PeerLinkSnapshot exposes live Track-A RTT and virtual NIC game activity to the ScavengerGuard pacer.
type PeerLinkSnapshot struct {
	PeerID       string
	Name         string
	Online       bool
	RTTMs        float64
	LossPct      float64
	LastGameTxAt time.Time
}

// BulkCarrier decouples the FileDrop engine from PureIPv6Transport without circular imports.
type BulkCarrier interface {
	SendBulkControl(peerID string, body []byte) error
	SendBulkDatagram(peerID string, body []byte) error
	DialBulkStream(ctx context.Context, peerID string, transferID string, streamIdx uint8) (BulkStream, error)
	PeerSnapshot(peerID string) (PeerLinkSnapshot, bool)
	OnBulkControl(fn func(peerID string, body []byte))
	OnBulkDatagram(fn func(peerID string, body []byte))
	OnBulkStream(fn func(peerID string, transferID string, streamIdx uint8, stream BulkStream))
}
