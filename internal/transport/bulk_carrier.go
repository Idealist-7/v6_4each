package transport

import (
	"context"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"v6_4each/internal/core"
	"v6_4each/internal/filedrop"
)

const (
	// bulkTCPPreface multiplexes Track-B parallel bulk streams onto the existing IPv6 TCP listenPort.
	// Track-A L3 overlay frames never exceed 8192 bytes, so 0xFFFF unambiguously identifies Track-B.
	bulkTCPPreface      = 0xFFFF
	bulkHelloMaxBytes   = 2048
	bulkStreamReadWait  = 45 * time.Second
	bulkStreamWriteWait = 30 * time.Second
	bulkStreamLabel     = "filedrop-stream-v1"
)

var _ filedrop.BulkCarrier = (*PureIPv6Transport)(nil)

type bulkStreamHello struct {
	TransferID string   `json:"id"`
	StreamIdx  uint8    `json:"si"`
	Salt       [16]byte `json:"sa"`
}

// encryptedBulkStream wraps one dedicated IPv6 TCP socket with an independent per-stream
// AES-256-GCM cipher and monotonic uint64 nonces (completely decoupled from Track-A replay state).
type encryptedBulkStream struct {
	peerID   string
	conn     net.Conn
	txAEAD   cipher.AEAD
	rxAEAD   cipher.AEAD
	txDirTag [4]byte
	rxDirTag [4]byte

	wmu   sync.Mutex
	txSeq uint64
	wbuf  []byte

	rmu   sync.Mutex
	rxSeq uint64
	rbuf  []byte
}

func (s *encryptedBulkStream) PeerID() string {
	return s.peerID
}

func (s *encryptedBulkStream) WriteFrame(payload []byte) error {
	s.wmu.Lock()
	defer s.wmu.Unlock()

	s.txSeq++
	var nonce [12]byte
	copy(nonce[0:4], s.txDirTag[:])
	binary.BigEndian.PutUint64(nonce[4:12], s.txSeq)

	ctLen := len(payload) + s.txAEAD.Overhead()
	need := 4 + ctLen
	if cap(s.wbuf) < need {
		s.wbuf = make([]byte, 0, need)
	}
	out := s.wbuf[:4]
	binary.BigEndian.PutUint32(out[0:4], uint32(ctLen))
	out = s.txAEAD.Seal(out, nonce[:], payload, nonce[:])
	s.wbuf = out

	_ = s.conn.SetWriteDeadline(time.Now().Add(bulkStreamWriteWait))
	for len(out) > 0 {
		n, err := s.conn.Write(out)
		if err != nil {
			return err
		}
		out = out[n:]
	}
	return nil
}

func (s *encryptedBulkStream) ReadFrame(maxLen int) ([]byte, error) {
	s.rmu.Lock()
	defer s.rmu.Unlock()

	_ = s.conn.SetReadDeadline(time.Now().Add(bulkStreamReadWait))
	var hdr [4]byte
	if _, err := io.ReadFull(s.conn, hdr[:]); err != nil {
		return nil, err
	}
	ctLen := int(binary.BigEndian.Uint32(hdr[:]))
	ov := s.rxAEAD.Overhead()
	if ctLen < ov || (maxLen > 0 && ctLen > maxLen+ov) {
		return nil, fmt.Errorf("invalid bulk stream frame length %d", ctLen)
	}
	if cap(s.rbuf) < ctLen {
		s.rbuf = make([]byte, ctLen)
	}
	ct := s.rbuf[:ctLen]
	if _, err := io.ReadFull(s.conn, ct); err != nil {
		return nil, err
	}

	s.rxSeq++
	var nonce [12]byte
	copy(nonce[0:4], s.rxDirTag[:])
	binary.BigEndian.PutUint64(nonce[4:12], s.rxSeq)

	plain, err := s.rxAEAD.Open(nil, nonce[:], ct, nonce[:])
	if err != nil {
		return nil, errAuthFailed
	}
	return plain, nil
}

func (s *encryptedBulkStream) Close() error {
	return s.conn.Close()
}

// OnBulkControl registers the Track-B control-plane callback.
func (t *PureIPv6Transport) OnBulkControl(fn func(peerID string, body []byte)) {
	t.mu.Lock()
	t.onBulkCtrl = fn
	t.mu.Unlock()
}

// OnBulkDatagram registers the Track-B BBR-UDP datagram callback.
func (t *PureIPv6Transport) OnBulkDatagram(fn func(peerID string, body []byte)) {
	t.mu.Lock()
	t.onBulkData = fn
	t.mu.Unlock()
}

// OnBulkStream registers the Track-B incoming parallel encrypted TCP stream callback.
func (t *PureIPv6Transport) OnBulkStream(fn func(peerID, transferID string, streamIdx uint8, stream filedrop.BulkStream)) {
	t.mu.Lock()
	t.onBulkStream = fn
	t.mu.Unlock()
}

// PeerSnapshot returns live Track-A RTT, loss, and game activity timestamps for ScavengerGuard.
func (t *PureIPv6Transport) PeerSnapshot(peerID string) (filedrop.PeerLinkSnapshot, bool) {
	now := time.Now()
	t.mu.RLock()
	s := t.peersByID[peerID]
	if s == nil {
		t.mu.RUnlock()
		return filedrop.PeerLinkSnapshot{}, false
	}
	online := !s.vipConflict && s.routeMode != core.RouteUnreachable &&
		!s.lastSeenTime().IsZero() && now.Sub(s.lastSeenTime()) < peerLostThresh
	snap := filedrop.PeerLinkSnapshot{
		PeerID:  s.desc.PeerID,
		Name:    s.desc.Name,
		Online:  online,
		RTTMs:   s.rttMs,
		LossPct: s.lossPct,
	}
	t.mu.RUnlock()

	if ns := t.lastGameTxNs.Load(); ns > 0 {
		snap.LastGameTxAt = time.Unix(0, ns)
	}
	return snap, true
}

// SendBulkControl sends a Track-B control message over the peer's encrypted session (direct/LAN/TCP/relay).
func (t *PureIPv6Transport) SendBulkControl(peerID string, body []byte) error {
	t.mu.RLock()
	s := t.peersByID[peerID]
	t.mu.RUnlock()
	if s == nil {
		return fmt.Errorf("peer %s not found", peerID)
	}
	return t.sendEncryptedToSession(s, msgBulkCtrl, body)
}

// SendBulkDatagram emits a Track-B BBR-UDP shard or SACK directly on the peer's punched UDP endpoint
// (avoiding TCP-over-TCP when direct UDP is available; falling back to session route if relayed).
func (t *PureIPv6Transport) SendBulkDatagram(peerID string, body []byte) error {
	now := time.Now()
	t.mu.RLock()
	s := t.peersByID[peerID]
	if s == nil {
		t.mu.RUnlock()
		return fmt.Errorf("peer %s not found", peerID)
	}
	conn := t.conn
	lanConn := t.lanConn
	localTag := t.localTag
	sc := s.crypto
	sPub := s.pubKey
	ep := s.endpoint
	relayed := s.routeMode == core.RouteRelayed
	t.mu.RUnlock()

	if sc == nil {
		return errors.New("session key not ready")
	}

	canDirectUDP := !relayed && ep.IsValid() && ((ep.Addr().Is6() && conn != nil) || (ep.Addr().Is4() && lanConn != nil))
	if !canDirectUDP {
		return t.sendEncryptedToSession(s, msgBulkData, body)
	}

	bufPtr := txFramePool.Get().(*[8192]byte)
	defer txFramePool.Put(bufPtr)
	frame := SealInto(bufPtr[:0], sc, msgBulkData, localTag, sPub, 0, false, body)
	n, err := writeFrameToAddr(conn, lanConn, frame, ep)
	if err == nil {
		s.recordTx(n, now)
	}
	return err
}

// DialBulkStream opens an independent encrypted TCP6 bulk stream multiplexed onto the peer's existing listenPort.
func (t *PureIPv6Transport) DialBulkStream(ctx context.Context, peerID, transferID string, streamIdx uint8) (filedrop.BulkStream, error) {
	t.mu.RLock()
	sess := t.peersByID[peerID]
	if sess == nil || sess.crypto == nil {
		t.mu.RUnlock()
		return nil, fmt.Errorf("peer %s session not ready", peerID)
	}
	targetV6 := sess.desc.StableV6
	targetPort := sess.desc.Port
	localV6 := t.localDesc.StableV6
	sc := sess.crypto
	localTag := t.localTag
	peerPub := sess.pubKey
	t.mu.RUnlock()

	if !targetV6.IsValid() || targetV6.IsUnspecified() || targetPort == 0 {
		return nil, errors.New("peer has no reachable IPv6 endpoint for multi-tcp bulk stream")
	}
	if !localV6.IsValid() || localV6.IsUnspecified() {
		return nil, errors.New("local IPv6 address not bound")
	}

	dialer := net.Dialer{
		Timeout: tcpDialTimeout,
		LocalAddr: &net.TCPAddr{
			IP: net.ParseIP(localV6.String()),
		},
	}
	targetAddr := net.JoinHostPort(targetV6.String(), fmt.Sprintf("%d", targetPort))
	conn, err := dialer.DialContext(ctx, "tcp6", targetAddr)
	if err != nil {
		return nil, err
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		tuneTCPSocket(tc)
	}

	var salt [16]byte
	if _, err := rand.Read(salt[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	helloBytes, err := json.Marshal(bulkStreamHello{
		TransferID: transferID,
		StreamIdx:  streamIdx,
		Salt:       salt,
	})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}

	sealedHello := SealFrame(sc, msgBulkCtrl, localTag, peerPub, helloBytes)
	if len(sealedHello) > bulkHelloMaxBytes {
		_ = conn.Close()
		return nil, errors.New("bulk stream hello too large")
	}

	preface := make([]byte, 4+len(sealedHello))
	binary.BigEndian.PutUint16(preface[0:2], bulkTCPPreface)
	binary.BigEndian.PutUint16(preface[2:4], uint16(len(sealedHello)))
	copy(preface[4:], sealedHello)

	_ = conn.SetWriteDeadline(time.Now().Add(tcpPreAuthDeadline))
	for out := preface; len(out) > 0; {
		n, wErr := conn.Write(out)
		if wErr != nil {
			_ = conn.Close()
			return nil, wErr
		}
		out = out[n:]
	}

	txAEAD, rxAEAD, err := sc.DeriveStreamAEAD(bulkStreamLabel, salt[:])
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return &encryptedBulkStream{
		peerID:   peerID,
		conn:     conn,
		txAEAD:   txAEAD,
		rxAEAD:   rxAEAD,
		txDirTag: sc.txDirTag,
		rxDirTag: sc.rxDirTag,
	}, nil
}

func (t *PureIPv6Transport) handleIncomingBulkTCPStream(ctx context.Context, conn net.Conn) {
	_ = conn.SetReadDeadline(time.Now().Add(tcpPreAuthDeadline))
	var helloLenHdr [2]byte
	if _, err := io.ReadFull(conn, helloLenHdr[:]); err != nil {
		_ = conn.Close()
		return
	}
	helloLen := int(binary.BigEndian.Uint16(helloLenHdr[:]))
	if helloLen < wireHeaderLen+1+16 || helloLen > bulkHelloMaxBytes {
		_ = conn.Close()
		return
	}
	buf := make([]byte, helloLen)
	if _, err := io.ReadFull(conn, buf); err != nil {
		_ = conn.Close()
		return
	}

	t.mu.RLock()
	localPub := t.localPub
	cb := t.onBulkStream
	t.mu.RUnlock()
	if cb == nil {
		_ = conn.Close()
		return
	}

	senderTag, counter, aad, ct, err := UnmaskHeader(buf, localPub)
	if err != nil {
		_ = conn.Close()
		return
	}

	t.mu.RLock()
	sess := t.byTag[senderTag]
	dropDirect := t.testDropDirect != nil && t.testDropDirect[senderTag]
	t.mu.RUnlock()
	if dropDirect || sess == nil || sess.crypto == nil {
		_ = conn.Close()
		return
	}

	plain, err := sess.crypto.OpenInPlace(counter, aad, ct)
	if err != nil || len(plain) < 2 || plain[0] != msgBulkCtrl {
		_ = conn.Close()
		return
	}

	var hello bulkStreamHello
	if err := json.Unmarshal(plain[1:], &hello); err != nil || hello.TransferID == "" {
		_ = conn.Close()
		return
	}

	txAEAD, rxAEAD, err := sess.crypto.DeriveStreamAEAD(bulkStreamLabel, hello.Salt[:])
	if err != nil {
		_ = conn.Close()
		return
	}

	stream := &encryptedBulkStream{
		peerID:   sess.desc.PeerID,
		conn:     conn,
		txAEAD:   txAEAD,
		rxAEAD:   rxAEAD,
		txDirTag: sess.crypto.txDirTag,
		rxDirTag: sess.crypto.rxDirTag,
	}
	if ctx.Err() != nil {
		_ = stream.Close()
		return
	}
	cb(sess.desc.PeerID, hello.TransferID, hello.StreamIdx, stream)
}
