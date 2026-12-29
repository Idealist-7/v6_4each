package transport

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"v6_4each/internal/core"
)

const (
	// MaxTCPInnerChunk allows full MTU-1500 IPv4 packets in one encrypted TCP overlay frame
	// without inner fragmentation (Outer TCP handles stream segmentation cleanly).
	MaxTCPInnerChunk = 1540

	tcpFallbackThresh  = 2 * time.Second
	tcpDialTimeout     = 3 * time.Second
	tcpDialCooldown    = 5 * time.Second
	tcpPreAuthDeadline = 3 * time.Second
	tcpIdleReadTimeout = 60 * time.Second
	tcpWriteTimeout    = 15 * time.Second
	tcpHiQueueCap      = 128
	tcpLoQueueCap      = 2048
	tcpSockBufBytes    = 4 * 1024 * 1024
	tcpCoalesceTarget  = 48 * 1024
)

func tuneTCPSocket(tc *net.TCPConn) {
	if tc == nil {
		return
	}
	_ = tc.SetNoDelay(true)
	_ = tc.SetKeepAlive(true)
	_ = tc.SetKeepAlivePeriod(15 * time.Second)
	_ = tc.SetReadBuffer(tcpSockBufBytes)
	_ = tc.SetWriteBuffer(tcpSockBufBytes)
}

type peerTCPConn struct {
	conn     net.Conn
	peerID   string
	outgoing bool
	closed   atomic.Bool
	hiCh     chan []byte
	loCh     chan []byte
	doneCh   chan struct{}
}

func newPeerTCPConn(conn net.Conn, peerID string, outgoing bool) *peerTCPConn {
	return &peerTCPConn{
		conn:     conn,
		peerID:   peerID,
		outgoing: outgoing,
		hiCh:     make(chan []byte, tcpHiQueueCap),
		loCh:     make(chan []byte, tcpLoQueueCap),
		doneCh:   make(chan struct{}),
	}
}

func (pc *peerTCPConn) startWriter() {
	go pc.writeLoop()
}

func (pc *peerTCPConn) sendFrame(frame []byte, highPriority bool) bool {
	if pc == nil || pc.closed.Load() || len(frame) == 0 || len(frame) > 8192 {
		return false
	}
	pkt := make([]byte, 2+len(frame))
	binary.BigEndian.PutUint16(pkt[0:2], uint16(len(frame)))
	copy(pkt[2:], frame)

	if highPriority {
		select {
		case <-pc.doneCh:
			return false
		case pc.hiCh <- pkt:
			return true
		default:
			return false
		}
	}
	select {
	case <-pc.doneCh:
		return false
	case pc.loCh <- pkt:
		return true
	default:
		// Non-blocking tail drop on bulk queue so bufferbloat never stalls tunnel loops or control latency.
		return false
	}
}

func (pc *peerTCPConn) writeLoop() {
	// Preallocate 64 KiB staging buffer so queued frames coalesce into a single kernel write
	// with zero artificial delay when the pipe is idle and zero heap churn under burst transfers.
	batch := make([]byte, 0, 64*1024)
	for {
		batch = batch[:0]
		var first []byte
		select {
		case <-pc.doneCh:
			return
		case first = <-pc.hiCh:
		default:
			select {
			case <-pc.doneCh:
				return
			case first = <-pc.hiCh:
			case first = <-pc.loCh:
			}
		}
		batch = append(batch, first...)

	drainMore:
		for len(batch) < tcpCoalesceTarget {
			select {
			case <-pc.doneCh:
				return
			case next := <-pc.hiCh:
				batch = append(batch, next...)
			default:
				select {
				case next := <-pc.loCh:
					batch = append(batch, next...)
				default:
					break drainMore
				}
			}
		}

		if !pc.writeRaw(batch) {
			pc.close()
			return
		}
	}
}

func (pc *peerTCPConn) writeRaw(pkt []byte) bool {
	_ = pc.conn.SetWriteDeadline(time.Now().Add(tcpWriteTimeout))
	for len(pkt) > 0 {
		n, err := pc.conn.Write(pkt)
		if err != nil {
			return false
		}
		pkt = pkt[n:]
	}
	return true
}

func (pc *peerTCPConn) close() {
	if pc == nil {
		return
	}
	if pc.closed.CompareAndSwap(false, true) {
		close(pc.doneCh)
		_ = pc.conn.Close()
	}
}

func readTCPFrame(conn net.Conn, buf []byte, timeout time.Duration) (int, error) {
	if timeout > 0 {
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
	} else {
		_ = conn.SetReadDeadline(time.Time{})
	}
	var lenHdr [2]byte
	if _, err := io.ReadFull(conn, lenHdr[:]); err != nil {
		return 0, err
	}
	n := int(binary.BigEndian.Uint16(lenHdr[:]))
	if n < wireHeaderLen+1+16 || n > len(buf) {
		return 0, fmt.Errorf("invalid tcp overlay frame length %d", n)
	}
	if _, err := io.ReadFull(conn, buf[:n]); err != nil {
		return 0, err
	}
	return n, nil
}

// isHighPriorityDataPayload keeps control-plane traffic, pings, DNS, and interactive game UDP
// responsive during bulk transfers, while keeping ALL inner IPv4 TCP segments (protocol 6)
// strictly FIFO on loCh so small TLS/ACK/tail packets never overtake bulk data and trigger OOO retransmits.
func isHighPriorityDataPayload(hasPrefix bool, payload []byte) bool {
	if !hasPrefix {
		return false
	}
	if len(payload) < 20 || payload[0]>>4 != 4 {
		return len(payload) <= 256
	}
	if payload[9] == 6 {
		return false
	}
	return payload[9] == 1 || len(payload) <= 512
}

// bindExplicitV6Pair binds both explicit IPv6 UDP and TCP sockets on the exact same port whenever possible.
func bindExplicitV6Pair(localStableV6 netip.Addr, listenPort uint16) (*net.UDPConn, *net.TCPListener, uint16, error) {
	if listenPort > 0 {
		udpConn, port, err := bindExplicitV6(localStableV6, listenPort)
		if err != nil {
			return nil, nil, 0, err
		}
		tcpLn, tcpErr := bindExplicitV6TCP(localStableV6, port)
		if tcpErr != nil {
			return udpConn, nil, port, tcpErr
		}
		return udpConn, tcpLn, port, nil
	}

	// Random high-port mode: find a random high port where BOTH udp6 and tcp6 bind cleanly.
	for attempt := 0; attempt < 12; attempt++ {
		udpConn, port, err := PickAndBindRandomHighPort(localStableV6)
		if err != nil {
			return nil, nil, 0, fmt.Errorf("random high-port bind [%s] failed: %w", localStableV6, err)
		}
		tcpLn, tcpErr := bindExplicitV6TCP(localStableV6, port)
		if tcpErr == nil {
			_ = udpConn.SetReadBuffer(4 * 1024 * 1024)
			_ = udpConn.SetWriteBuffer(4 * 1024 * 1024)
			tuneUDPSocket(udpConn)
			return udpConn, tcpLn, port, nil
		}
		_ = udpConn.Close()
	}

	// Fallback if TCP bind collides repeatedly: bind UDP alone and surface TCP warning cleanly.
	udpConn, port, err := bindExplicitV6(localStableV6, 0)
	if err != nil {
		return nil, nil, 0, err
	}
	tcpLn, tcpErr := bindExplicitV6TCP(localStableV6, port)
	return udpConn, tcpLn, port, tcpErr
}

func bindExplicitV6TCP(localStableV6 netip.Addr, port uint16) (*net.TCPListener, error) {
	ip := net.ParseIP(localStableV6.String())
	if ip == nil {
		return nil, fmt.Errorf("invalid IPv6 address: %v", localStableV6)
	}
	ln, err := net.ListenTCP("tcp6", &net.TCPAddr{IP: ip, Port: int(port)})
	if err != nil {
		return nil, fmt.Errorf("explicit TCP bind [%s]:%d failed: %w", localStableV6, port, err)
	}
	return ln, nil
}

func (s *peerSession) hasLiveTCP() bool {
	return s != nil && s.tcpConn != nil && !s.tcpConn.closed.Load()
}

func (s *peerSession) lastDirectUDPSeenTime() time.Time {
	if ns := s.lastDirectUDPSeenNs.Load(); ns > 0 {
		return time.Unix(0, ns)
	}
	return time.Time{}
}

func (s *peerSession) lastTCPSeenTime() time.Time {
	if ns := s.lastTCPSeenNs.Load(); ns > 0 {
		return time.Unix(0, ns)
	}
	return time.Time{}
}

func (t *PureIPv6Transport) tcpAcceptLoop(ctx context.Context, ln *net.TCPListener) {
	for {
		conn, err := ln.AcceptTCP()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		if ctx.Err() != nil {
			_ = conn.Close()
			return
		}
		tuneTCPSocket(conn)
		t.wg.Add(1)
		go func() {
			defer t.wg.Done()
			t.handleIncomingTCPConn(ctx, conn)
		}()
	}
}

func (t *PureIPv6Transport) handleIncomingTCPConn(ctx context.Context, conn net.Conn) {
	_ = conn.SetReadDeadline(time.Now().Add(tcpPreAuthDeadline))
	var lenHdr [2]byte
	if _, err := io.ReadFull(conn, lenHdr[:]); err != nil {
		_ = conn.Close()
		return
	}
	n := int(binary.BigEndian.Uint16(lenHdr[:]))
	if n == bulkTCPPreface {
		t.handleIncomingBulkTCPStream(ctx, conn)
		return
	}
	buf := make([]byte, 8192)
	if n < wireHeaderLen+1+16 || n > len(buf) {
		_ = conn.Close()
		return
	}
	if _, err := io.ReadFull(conn, buf[:n]); err != nil {
		_ = conn.Close()
		return
	}

	t.mu.RLock()
	localPub := t.localPub
	mode := core.NormalizeTransportProto(t.routingCfg.TransportProto)
	t.mu.RUnlock()
	if mode == "udp" {
		_ = conn.Close()
		return
	}

	senderTag, counter, aad, ct, err := UnmaskHeader(buf[:n], localPub)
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
	if err != nil || len(plain) < 1 {
		_ = conn.Close()
		return
	}

	pc := newPeerTCPConn(conn, sess.desc.PeerID, false)
	attached, oldPC := t.attachPeerTCP(sess, pc, time.Now())
	if oldPC != nil {
		oldPC.close()
	}
	if !attached {
		pc.close()
		return
	}
	pc.startWriter()

	t.log.Info("accepted encrypted IPv6 TCP overlay link", "peer", sess.desc.PeerID, "remote", conn.RemoteAddr().String())
	t.dispatchVerifiedFrame(sess, plain, n, netip.AddrPort{}, "", 0, true)
	t.tcpReadLoop(ctx, sess, pc, buf)
}

func (t *PureIPv6Transport) maybeDialPeerTCPLocked(sess *peerSession, now time.Time) {
	if sess == nil || sess.vipConflict || sess.crypto == nil || sess.tcpDialing {
		return
	}
	if !t.localDesc.StableV6.IsValid() || t.localDesc.StableV6.IsUnspecified() {
		return
	}
	if !sess.desc.StableV6.IsValid() || sess.desc.StableV6.IsUnspecified() || sess.desc.Port == 0 {
		return
	}
	localMode := core.NormalizeTransportProto(t.routingCfg.TransportProto)
	peerMode := core.NormalizeTransportProto(sess.desc.TransportProto)
	if localMode == "udp" {
		return
	}
	if localMode == "tcp" && sess.desc.TransportProto == "udp" {
		return
	}
	if sess.hasLiveTCP() {
		return
	}
	if !sess.lastTCPDialAt.IsZero() && now.Sub(sess.lastTCPDialAt) < tcpDialCooldown {
		return
	}
	ctx := t.runCtx
	if ctx == nil || ctx.Err() != nil {
		return
	}
	if !t.canDialTCPTargetLocked(sess, localMode, peerMode, now) {
		return
	}

	sess.tcpDialing = true
	sess.lastTCPDialAt = now
	targetAP := netip.AddrPortFrom(sess.desc.StableV6, sess.desc.Port)
	localIP := net.ParseIP(t.localDesc.StableV6.String())
	peerID := sess.desc.PeerID
	t.wg.Add(1)
	go func() {
		defer t.wg.Done()
		t.dialPeerTCP(ctx, peerID, localIP, targetAP)
	}()
}

func (t *PureIPv6Transport) canDialTCPTargetLocked(sess *peerSession, localMode, peerMode string, now time.Time) bool {
	if localMode == "tcp" || peerMode == "tcp" {
		return true
	}
	// Auto mode: avoid dialing IPv6 TCP while same-LAN IPv4 UDP is already live/confirmed.
	if sess.sameLAN && !sess.lastLANSeenTime().IsZero() && now.Sub(sess.lastLANSeenTime()) < relayFallbackThresh {
		return false
	}
	// Auto mode: dial IPv6 TCP fallback when direct UDP remains unconfirmed or one-way blocked.
	if !sess.directConfirmed && !sess.punchStartedAt.IsZero() && now.Sub(sess.punchStartedAt) >= tcpFallbackThresh {
		return true
	}
	return false
}

func (t *PureIPv6Transport) dialPeerTCP(ctx context.Context, peerID string, localIP net.IP, targetAP netip.AddrPort) {
	defer func() {
		t.mu.Lock()
		if s := t.peersByID[peerID]; s != nil {
			s.tcpDialing = false
		}
		t.mu.Unlock()
	}()

	dialer := net.Dialer{
		Timeout: tcpDialTimeout,
		LocalAddr: &net.TCPAddr{
			IP: localIP,
		},
	}
	conn, err := dialer.DialContext(ctx, "tcp6", targetAP.String())
	if err != nil {
		t.log.Debug("ipv6 tcp dial failed", "peer", peerID, "target", targetAP.String(), "err", err)
		return
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		tuneTCPSocket(tc)
	}

	t.mu.RLock()
	sess := t.peersByID[peerID]
	mode := core.NormalizeTransportProto(t.routingCfg.TransportProto)
	t.mu.RUnlock()
	if sess == nil || sess.crypto == nil || mode == "udp" || ctx.Err() != nil {
		_ = conn.Close()
		return
	}

	pc := newPeerTCPConn(conn, peerID, true)
	attached, oldPC := t.attachPeerTCP(sess, pc, time.Now())
	if oldPC != nil {
		oldPC.close()
	}
	if !attached {
		pc.close()
		return
	}
	pc.startWriter()

	t.log.Info("dialed encrypted IPv6 TCP overlay link", "peer", peerID, "target", targetAP.String())
	t.mu.Lock()
	if cur := t.peersByID[peerID]; cur != nil && cur.crypto != nil {
		bufPtr := txFramePool.Get().(*[8192]byte)
		punchFrame := SealInto(bufPtr[:0], cur.crypto, msgPunch, t.localTag, cur.pubKey, 0, false, makePunchPayload(cur))
		if pc.sendFrame(punchFrame, true) {
			cur.recordTx(len(punchFrame), time.Now())
		}
		txFramePool.Put(bufPtr)
	}
	t.mu.Unlock()

	buf := make([]byte, 8192)
	t.tcpReadLoop(ctx, sess, pc, buf)
}

func (t *PureIPv6Transport) attachPeerTCP(sess *peerSession, newPC *peerTCPConn, now time.Time) (bool, *peerTCPConn) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if sess == nil {
		return false, nil
	}
	old := sess.tcpConn
	if old != nil && !old.closed.Load() && old != newPC {
		// Deterministic simultaneous-dial convergence: smaller PeerTag keeps outgoing socket,
		// larger PeerTag keeps accepted socket, whenever the existing link is still fresh.
		lastTCP := sess.lastTCPSeenTime()
		oldFresh := lastTCP.IsZero() || now.Sub(lastTCP) < 6*time.Second
		if oldFresh {
			preferOutgoing := bytes.Compare(t.localTag[:], sess.tag[:]) < 0
			if old.outgoing == preferOutgoing && newPC.outgoing != preferOutgoing {
				return false, nil
			}
		}
	}
	sess.tcpConn = newPC
	return true, old
}

func (t *PureIPv6Transport) detachPeerTCP(sess *peerSession, pc *peerTCPConn) {
	if sess == nil || pc == nil {
		return
	}
	t.mu.Lock()
	if sess.tcpConn == pc {
		sess.tcpConn = nil
	}
	t.mu.Unlock()
	pc.close()
}

func (t *PureIPv6Transport) tcpReadLoop(ctx context.Context, sess *peerSession, pc *peerTCPConn, buf []byte) {
	defer t.detachPeerTCP(sess, pc)
	for {
		n, err := readTCPFrame(pc.conn, buf, tcpIdleReadTimeout)
		if err != nil {
			if !errors.Is(err, io.EOF) && ctx.Err() == nil && !pc.closed.Load() {
				t.log.Debug("ipv6 tcp link closed", "peer", sess.desc.PeerID, "err", err)
			}
			return
		}
		t.handleRawFrameWithOrigin(buf[:n], netip.AddrPort{}, "", 0, true)
	}
}

func (t *PureIPv6Transport) chooseTCPConnForSessionLocked(s *peerSession, now time.Time) (pc *peerTCPConn, allowUDP bool) {
	if s == nil {
		return nil, true
	}
	if s.routeMode == core.RouteRelayed {
		return nil, true
	}
	localMode := core.NormalizeTransportProto(t.routingCfg.TransportProto)
	if localMode == "udp" {
		return nil, true
	}
	hasTCP := s.hasLiveTCP()
	if localMode == "tcp" && s.desc.TransportProto != "udp" {
		if hasTCP {
			return s.tcpConn, false
		}
		// While TCP is dialing on dual-stack, fall back to UDP only when peer has no IPv6 (LAN-only).
		allow := !s.desc.StableV6.IsValid() || s.desc.StableV6.IsUnspecified()
		return nil, allow
	}
	if !hasTCP {
		return nil, true
	}
	// In "auto" mode: prefer same-LAN IPv4 UDP when healthy; otherwise prefer the proven IPv6 TCP link
	// whenever UDP hasn't confirmed or TCP was used more recently.
	if s.sameLAN && !s.lastLANSeenTime().IsZero() && now.Sub(s.lastLANSeenTime()) < relayFallbackThresh {
		return nil, true
	}
	tcpSeen := s.lastTCPSeenTime()
	udpSeen := s.lastDirectUDPSeenTime()
	if !s.directConfirmed || udpSeen.IsZero() || (!tcpSeen.IsZero() && !tcpSeen.Before(udpSeen)) || s.desc.TransportProto == "tcp" {
		return s.tcpConn, false
	}
	return nil, true
}

func (t *PureIPv6Transport) sendTCPControlLocked(s *peerSession, pc *peerTCPConn, msgType byte, paddedPayload []byte) bool {
	if pc == nil || pc.closed.Load() || s.crypto == nil {
		return false
	}
	bufPtr := txFramePool.Get().(*[8192]byte)
	frame := SealInto(bufPtr[:0], s.crypto, msgType, t.localTag, s.pubKey, 0, false, paddedPayload)
	ok := pc.sendFrame(frame, true)
	n := len(frame)
	txFramePool.Put(bufPtr)
	if ok {
		s.recordTx(n, time.Now())
		if msgType == msgPunch {
			s.lastPunchSent = time.Now()
		}
	}
	return ok
}

// PeerUsesTCP reports whether traffic for vip currently traverses the encrypted IPv6 TCP overlay,
// allowing Engine to preserve full 1440-byte TCP MSS without UDP-PMTU 1068B clamping.
func (t *PureIPv6Transport) PeerUsesTCP(vip netip.Addr) bool {
	now := time.Now()
	t.mu.RLock()
	defer t.mu.RUnlock()
	if core.NormalizeTransportProto(t.routingCfg.TransportProto) == "tcp" {
		return true
	}
	s := t.byVIP[vip]
	if s == nil {
		return false
	}
	tc, _ := t.chooseTCPConnForSessionLocked(s, now)
	return tc != nil
}
