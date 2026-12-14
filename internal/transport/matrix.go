package transport

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"v6_4each/internal/core"
)

const (
	matrixReportTTL   = 3 * time.Minute
	matrixMaxTargets  = maxPeersPerRoom + 1
	matrixDefaultPing = 4
	matrixMaxPing     = 20
)

type matrixRequest struct {
	ReqID   uint64   `json:"req_id"`
	Count   int      `json:"count"`
	Targets []string `json:"targets"`
}

type matrixAck struct {
	ReqID uint64 `json:"req_id"`
}

type matrixReport struct {
	ReqID uint64            `json:"req_id"`
	From  string            `json:"from"`
	Rows  []core.MatrixCell `json:"rows"`
}

type vipSuggest struct {
	SuggestedVIP string `json:"suggested_vip"`
	From         string `json:"from"`
	FromName     string `json:"from_name"`
	Reason       string `json:"reason"`
}

type matrixStore struct {
	mu     sync.Mutex
	rows   map[string]core.MatrixReport
	reqSeq uint64
}

func newMatrixStore() *matrixStore {
	return &matrixStore{rows: make(map[string]core.MatrixReport)}
}

func (m *matrixStore) put(rep core.MatrixReport) {
	if rep.FromPeerID == "" || len(rep.Rows) == 0 {
		return
	}
	m.mu.Lock()
	m.rows[rep.FromPeerID] = rep
	m.mu.Unlock()
}

func (m *matrixStore) remove(peerID string) {
	m.mu.Lock()
	delete(m.rows, peerID)
	m.mu.Unlock()
}

func (m *matrixStore) snapshot(now time.Time) []core.MatrixReport {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]core.MatrixReport, 0, len(m.rows))
	for id, rep := range m.rows {
		if now.Sub(rep.At) > matrixReportTTL {
			delete(m.rows, id)
			continue
		}
		out = append(out, rep)
	}
	return out
}

func (m *matrixStore) clear() {
	m.mu.Lock()
	m.rows = make(map[string]core.MatrixReport)
	m.mu.Unlock()
}

func (m *matrixStore) nextReqID() uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.reqSeq == 0 {
		var b [8]byte
		_, _ = rand.Read(b[:])
		m.reqSeq = binary.BigEndian.Uint64(b[:])
		if m.reqSeq == 0 {
			m.reqSeq = 1
		}
	}
	m.reqSeq++
	return m.reqSeq
}

func clampMatrixCount(count int) int {
	if count <= 0 {
		return matrixDefaultPing
	}
	if count > matrixMaxPing {
		return matrixMaxPing
	}
	return count
}

func filterMatrixTargets(raw []string, selfID string) []string {
	if len(raw) > matrixMaxTargets {
		raw = raw[:matrixMaxTargets]
	}
	out := make([]string, 0, len(raw))
	for _, id := range raw {
		if id != "" && id != selfID {
			out = append(out, id)
		}
	}
	return out
}

// RunMatrixTest measures local->peer links and asks every peer in the room to report its row.
func (t *PureIPv6Transport) RunMatrixTest(ctx context.Context, count int) ([]core.MatrixCell, error) {
	count = clampMatrixCount(count)
	self, peerIDs, err := t.roomMembership()
	if err != nil {
		return nil, err
	}

	ownRows, err := t.measureTargetCells(ctx, peerIDs, count)
	if len(ownRows) > 0 {
		t.matrix.put(core.MatrixReport{
			FromPeerID: self.PeerID,
			FromName:   self.Name,
			FromVIP:    self.VirtualIP.String(),
			Rows:       ownRows,
			At:         time.Now(),
		})
	}
	if err != nil {
		return ownRows, err
	}

	allNodes := append([]string{self.PeerID}, peerIDs...)
	if len(allNodes) > matrixMaxTargets {
		allNodes = allNodes[:matrixMaxTargets]
	}
	t.dispatchMatrixRequests(allNodes, count)
	return ownRows, nil
}

func (t *PureIPv6Transport) roomMembership() (core.PeerDescriptor, []string, error) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if !t.isStartedLocked() {
		return core.PeerDescriptor{}, nil, errors.New("transport not started (请先启动组网)")
	}
	peers := make([]string, 0, len(t.peersByID))
	for id := range t.peersByID {
		peers = append(peers, id)
	}
	return t.localDesc, peers, nil
}

func (t *PureIPv6Transport) dispatchMatrixRequests(allNodes []string, count int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for peerID, s := range t.peersByID {
		targets := filterMatrixTargets(allNodes, peerID)
		if len(targets) == 0 {
			continue
		}
		body, err := json.Marshal(matrixRequest{
			ReqID:   t.matrix.nextReqID(),
			Count:   count,
			Targets: targets,
		})
		if err != nil {
			continue
		}
		_ = t.sendEncryptedLocked(s, msgMatrixRequest, body)
	}
}

func (t *PureIPv6Transport) measureTargetCells(ctx context.Context, targets []string, count int) ([]core.MatrixCell, error) {
	rows := make([]core.MatrixCell, 0, len(targets))
	for _, id := range targets {
		if ctx.Err() != nil {
			return rows, ctx.Err()
		}
		rows = append(rows, t.pingToCell(ctx, id, count))
	}
	return rows, nil
}

func (t *PureIPv6Transport) pingToCell(ctx context.Context, peerID string, count int) core.MatrixCell {
	t.mu.RLock()
	s := t.peersByID[peerID]
	cell := core.MatrixCell{ToPeerID: peerID, Sent: count}
	if s != nil {
		cell.ToName = s.desc.Name
		cell.ToVIP = s.desc.VirtualIP.String()
		cell.RouteMode = s.routeMode
	}
	t.mu.RUnlock()

	if s == nil {
		cell.Reason = "not_in_table"
		return cell
	}
	rep, err := t.PingPeer(ctx, peerID, count)
	if err != nil {
		cell.Reason = err.Error()
		return cell
	}
	cell.Sent = rep.Sent
	cell.Received = rep.Received
	cell.LossPct = rep.LossPct
	cell.RTTMs = rep.AvgMs
	cell.RouteMode = rep.RouteMode
	cell.OK = rep.Received > 0
	if !cell.OK {
		cell.Reason = "probe_lost"
	}
	return cell
}

func (t *PureIPv6Transport) handleMatrixRequest(sess *peerSession, body []byte) {
	var req matrixRequest
	if err := json.Unmarshal(body, &req); err != nil || req.ReqID == 0 {
		return
	}
	count := clampMatrixCount(req.Count)
	ack, _ := json.Marshal(matrixAck{ReqID: req.ReqID})
	_ = t.sendEncryptedToSession(sess, msgMatrixAck, ack)

	t.mu.RLock()
	parent := t.runCtx
	selfID := t.localDesc.PeerID
	requester := sess.desc.PeerID
	t.mu.RUnlock()
	if parent == nil {
		parent = context.Background()
	}

	targets := filterMatrixTargets(req.Targets, selfID)
	go t.runAndReportMatrix(parent, requester, req.ReqID, targets, count)
}

func (t *PureIPv6Transport) runAndReportMatrix(parent context.Context, requester string, reqID uint64, targets []string, count int) {
	timeout := time.Duration(len(targets))*(time.Duration(count)*time.Second+2*time.Second) + 5*time.Second
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	rows, err := t.measureTargetCells(ctx, targets, count)
	if err != nil || len(rows) == 0 {
		return
	}

	t.mu.RLock()
	self := t.localDesc
	rs := t.peersByID[requester]
	t.mu.RUnlock()

	t.matrix.put(core.MatrixReport{
		FromPeerID: self.PeerID,
		FromName:   self.Name,
		FromVIP:    self.VirtualIP.String(),
		Rows:       rows,
		At:         time.Now(),
	})
	if rs == nil {
		return
	}
	repBytes, err := json.Marshal(matrixReport{ReqID: reqID, From: self.PeerID, Rows: rows})
	if err != nil || len(repBytes) > 8192 {
		return
	}
	_ = t.sendEncryptedToSession(rs, msgMatrixReport, repBytes)
}

func (t *PureIPv6Transport) handleMatrixReport(sess *peerSession, body []byte) {
	var rep matrixReport
	if err := json.Unmarshal(body, &rep); err != nil || len(rep.Rows) == 0 {
		return
	}
	if len(rep.Rows) > matrixMaxTargets {
		rep.Rows = rep.Rows[:matrixMaxTargets]
	}
	t.mu.RLock()
	from := sess.desc.PeerID
	name := sess.desc.Name
	vip := sess.desc.VirtualIP.String()
	t.mu.RUnlock()

	t.matrix.put(core.MatrixReport{
		FromPeerID: from,
		FromName:   name,
		FromVIP:    vip,
		Rows:       rep.Rows,
		At:         time.Now(),
	})
	t.notifyPeersChanged()
}

// MatrixSnapshot returns fresh matrix rows collected from local and remote peers.
func (t *PureIPv6Transport) MatrixSnapshot() []core.MatrixReport {
	return t.matrix.snapshot(time.Now())
}

// SendVIPSuggestion pushes a suggested virtual IP change to an authenticated peer.
func (t *PureIPv6Transport) SendVIPSuggestion(peerID, suggestedVIP, reason string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.isStartedLocked() {
		return errors.New("transport not started (请先启动组网)")
	}
	s := t.peersByID[peerID]
	if s == nil {
		return fmt.Errorf("peer %s not found", peerID)
	}
	return t.sendVIPSuggestionLocked(s, suggestedVIP, reason)
}

func (t *PureIPv6Transport) sendVIPSuggestionLocked(s *peerSession, suggestedVIP, reason string) error {
	if _, err := netip.ParseAddr(suggestedVIP); err != nil {
		return fmt.Errorf("invalid suggested vip %q", suggestedVIP)
	}
	s.suggestedVIP = suggestedVIP
	if reason != "" {
		s.conflictReason = reason
	}
	body, err := json.Marshal(vipSuggest{
		SuggestedVIP: suggestedVIP,
		From:         t.localDesc.PeerID,
		FromName:     t.localDesc.Name,
		Reason:       s.conflictReason,
	})
	if err != nil {
		return err
	}
	if err := t.sendEncryptedLocked(s, msgVIPSuggest, body); err != nil {
		return err
	}
	s.lastSuggestSent = time.Now()
	return nil
}

func (t *PureIPv6Transport) sendEncryptedLocked(s *peerSession, msgType byte, plain []byte) error {
	if !t.isStartedLocked() {
		return errors.New("transport not started")
	}
	if s.crypto == nil {
		return errors.New("session key not ready")
	}
	innerPtr := txFramePool.Get().(*[8192]byte)
	defer txFramePool.Put(innerPtr)
	frame := SealInto(innerPtr[:0], s.crypto, msgType, t.localTag, s.pubKey, 0, false, plain)
	dst := s.endpoint
	if s.routeMode == core.RouteRelayed && s.relayViaID != "" {
		if rp := t.peersByID[s.relayViaID]; rp != nil && rp.crypto != nil && rp.endpoint.IsValid() {
			outerPtr := txFramePool.Get().(*[8192]byte)
			defer txFramePool.Put(outerPtr)
			hops := s.relayHops
			if hops < 1 {
				hops = 1
			}
			if hops > 3 {
				hops = 3
			}
			if rp.supportsRoutedRelay || hops > 1 {
				frame = SealRoutedRelayInto(outerPtr[:0], rp.crypto, t.localTag, rp.pubKey, uint8(hops), s.tag, frame)
			} else {
				frame = SealRelayInto(outerPtr[:0], rp.crypto, t.localTag, rp.pubKey, s.tag, frame)
			}
			dst = rp.endpoint
			if tc, allowUDP := t.chooseTCPConnForSessionLocked(rp, time.Now()); tc != nil {
				if tc.sendFrame(frame, true) {
					s.recordTx(len(frame), time.Now())
					return nil
				}
				if !allowUDP {
					return nil
				}
			}
		}
	} else if tc, allowUDP := t.chooseTCPConnForSessionLocked(s, time.Now()); tc != nil {
		if tc.sendFrame(frame, true) {
			s.recordTx(len(frame), time.Now())
			return nil
		}
		if !allowUDP {
			return nil
		}
	} else if !allowUDP {
		return errors.New("ipv6 tcp link not ready")
	}
	n, err := writeFrameToAddr(t.conn, t.lanConn, frame, dst)
	if err == nil {
		s.recordTx(n, time.Now())
	}
	return err
}

func (t *PureIPv6Transport) handleVIPSuggest(sess *peerSession, body []byte) {
	var sugg vipSuggest
	if err := json.Unmarshal(body, &sugg); err != nil {
		return
	}
	if _, err := netip.ParseAddr(sugg.SuggestedVIP); err != nil {
		return
	}
	t.mu.RLock()
	selfVIP := t.localDesc.VirtualIP
	from := sess.desc.PeerID
	name := sess.desc.Name
	t.mu.RUnlock()
	if selfVIP.IsValid() && sugg.SuggestedVIP == selfVIP.String() {
		return
	}

	t.vipSuggestMu.Lock()
	t.vipSuggest = &core.VIPSuggestion{
		SuggestedVIP: sugg.SuggestedVIP,
		FromPeerID:   from,
		FromName:     name,
		Reason:       sugg.Reason,
		At:           time.Now(),
	}
	t.vipSuggestMu.Unlock()

	t.log.Warn("host suggested virtual IP change", "suggested_vip", sugg.SuggestedVIP, "from", from, "reason", sugg.Reason)
	t.notifyPeersChanged()
}

// PendingVIPSuggestion returns the latest un-applied host suggestion, if any.
func (t *PureIPv6Transport) PendingVIPSuggestion() *core.VIPSuggestion {
	t.vipSuggestMu.Lock()
	defer t.vipSuggestMu.Unlock()
	if t.vipSuggest == nil {
		return nil
	}
	cp := *t.vipSuggest
	return &cp
}

// ClearVIPSuggestion forgets the pending host VIP suggestion.
func (t *PureIPv6Transport) ClearVIPSuggestion() {
	t.vipSuggestMu.Lock()
	t.vipSuggest = nil
	t.vipSuggestMu.Unlock()
}
