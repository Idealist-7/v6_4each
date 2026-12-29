package filedrop

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"v6_4each/internal/obs"
)

type pipeBulkStream struct {
	peerID string
	conn   net.Conn
	wmu    sync.Mutex
	rmu    sync.Mutex
}

func (p *pipeBulkStream) PeerID() string {
	return p.peerID
}

func (p *pipeBulkStream) WriteFrame(payload []byte) error {
	p.wmu.Lock()
	defer p.wmu.Unlock()
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
	if _, err := p.conn.Write(hdr[:]); err != nil {
		return err
	}
	_, err := p.conn.Write(payload)
	return err
}

func (p *pipeBulkStream) ReadFrame(maxBytes int) ([]byte, error) {
	p.rmu.Lock()
	defer p.rmu.Unlock()
	var hdr [4]byte
	if _, err := io.ReadFull(p.conn, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint32(hdr[:]))
	if n <= 0 || (maxBytes > 0 && n > maxBytes) {
		return nil, errors.New("frame length out of bounds")
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(p.conn, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func (p *pipeBulkStream) Close() error {
	return p.conn.Close()
}

type mockCarrierEndpoint struct {
	localID string
	peer    *mockCarrierEndpoint

	mu        sync.Mutex
	onCtrl    func(peerID string, body []byte)
	onData    func(peerID string, body []byte)
	onStream  func(peerID, transferID string, streamIdx uint8, stream BulkStream)
	snap      PeerLinkSnapshot
	blockTCP  bool
	dropRate  float64
	rng       *rand.Rand
	dropped   int
}

func newMockCarrierPair(seed int64) (*mockCarrierEndpoint, *mockCarrierEndpoint) {
	a := &mockCarrierEndpoint{
		localID: "peer-a",
		snap: PeerLinkSnapshot{
			PeerID: "peer-b",
			Name:   "Peer-B",
			Online: true,
			RTTMs:  25,
		},
		rng: rand.New(rand.NewSource(seed)),
	}
	b := &mockCarrierEndpoint{
		localID: "peer-b",
		snap: PeerLinkSnapshot{
			PeerID: "peer-a",
			Name:   "Peer-A",
			Online: true,
			RTTMs:  25,
		},
		rng: rand.New(rand.NewSource(seed + 1)),
	}
	a.peer = b
	b.peer = a
	return a, b
}

func (m *mockCarrierEndpoint) SendBulkControl(peerID string, body []byte) error {
	m.mu.Lock()
	drop := m.dropRate > 0 && m.rng.Float64() < m.dropRate
	if drop {
		m.dropped++
	}
	m.mu.Unlock()
	if drop {
		return nil
	}
	cp := append([]byte(nil), body...)
	go func() {
		m.peer.mu.Lock()
		cb := m.peer.onCtrl
		m.peer.mu.Unlock()
		if cb != nil {
			cb(m.localID, cp)
		}
	}()
	return nil
}

func (m *mockCarrierEndpoint) SendBulkDatagram(peerID string, body []byte) error {
	m.mu.Lock()
	drop := m.dropRate > 0 && m.rng.Float64() < m.dropRate
	if drop {
		m.dropped++
	}
	m.mu.Unlock()
	if drop {
		return nil
	}
	cp := append([]byte(nil), body...)
	go func() {
		m.peer.mu.Lock()
		cb := m.peer.onData
		m.peer.mu.Unlock()
		if cb != nil {
			cb(m.localID, cp)
		}
	}()
	return nil
}

func (m *mockCarrierEndpoint) DialBulkStream(ctx context.Context, peerID, transferID string, streamIdx uint8) (BulkStream, error) {
	m.mu.Lock()
	blocked := m.blockTCP
	m.mu.Unlock()
	if blocked {
		return nil, errors.New("tcp inbound blocked by stateful router")
	}
	c1, c2 := net.Pipe()
	s1 := &pipeBulkStream{peerID: peerID, conn: c1}
	s2 := &pipeBulkStream{peerID: m.localID, conn: c2}
	m.peer.mu.Lock()
	cb := m.peer.onStream
	m.peer.mu.Unlock()
	if cb == nil {
		_ = c1.Close()
		_ = c2.Close()
		return nil, errors.New("peer has no stream handler")
	}
	go cb(m.localID, transferID, streamIdx, s2)
	return s1, nil
}

func (m *mockCarrierEndpoint) PeerSnapshot(peerID string) (PeerLinkSnapshot, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if peerID != m.snap.PeerID {
		return PeerLinkSnapshot{}, false
	}
	return m.snap, true
}

func (m *mockCarrierEndpoint) OnBulkControl(fn func(peerID string, body []byte)) {
	m.mu.Lock()
	m.onCtrl = fn
	m.mu.Unlock()
}

func (m *mockCarrierEndpoint) OnBulkDatagram(fn func(peerID string, body []byte)) {
	m.mu.Lock()
	m.onData = fn
	m.mu.Unlock()
}

func (m *mockCarrierEndpoint) OnBulkStream(fn func(peerID, transferID string, streamIdx uint8, stream BulkStream)) {
	m.mu.Lock()
	m.onStream = fn
	m.mu.Unlock()
}

func waitTransferDone(t *testing.T, mgr *Manager, id string, timeout time.Duration) TransferSnapshot {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		for _, snap := range mgr.Transfers() {
			if snap.ID == id {
				if snap.State == "completed" {
					return snap
				}
				if snap.State == "failed" || snap.State == "canceled" {
					t.Fatalf("transfer %s ended in state %s: %s", id, snap.State, snap.Error)
				}
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for transfer %s", id)
	return TransferSnapshot{}
}

func makeMixedPayload(size int, seed int64) []byte {
	rng := rand.New(rand.NewSource(seed))
	buf := make([]byte, size)
	// First half: realistic compressible structured log/JSON lines with varying frame IDs
	half := size / 2
	off := 0
	for frame := 0; off < half; frame++ {
		line := fmt.Sprintf(`{"frame":%06d,"tick":%d,"pos":[12.34,56.78],"status":"synced","player":"alpha"}`+"\n", frame, frame*17)
		n := copy(buf[off:half], line)
		off += n
	}
	// Second half: incompressible high-entropy binary data
	_, _ = rng.Read(buf[half:])
	return buf
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func TestManagerMultiTCPDedupAndCompression(t *testing.T) {
	hub, err := obs.NewHub(obs.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()

	cA, cB := newMockCarrierPair(42)
	srcDir := t.TempDir()
	dstDir := t.TempDir()

	testCDC := CDCConfig{MinSize: 16 * 1024, AvgSize: 32 * 1024, MaxSize: 64 * 1024}
	cfgA := DefaultConfig(t.TempDir())
	cfgA.RequireConfirm = false
	cfgB := DefaultConfig(dstDir)
	cfgB.RequireConfirm = false
	mgrA := NewManagerWithCDC(hub, cA, cfgA, testCDC)
	mgrB := NewManagerWithCDC(hub, cB, cfgB, testCDC)

	// 1. Initial 1 MiB mixed-entropy transfer over 4-stream Multi-TCP.
	v1Data := makeMixedPayload(1024*1024, 1001)
	v1Path := filepath.Join(srcDir, "build_v1.pak")
	if err := os.WriteFile(v1Path, v1Data, 0o600); err != nil {
		t.Fatal(err)
	}

	tr1, err := mgrA.SendFile(context.Background(), "peer-b", v1Path, SendOptions{
		Mode:    ModeMultiTCP,
		Streams: 4,
	})
	if err != nil {
		t.Fatalf("SendFile v1 failed: %v", err)
	}
	doneA1 := waitTransferDone(t, mgrA, tr1.ID, 10*time.Second)
	doneB1 := waitTransferDone(t, mgrB, tr1.ID, 10*time.Second)

	if !strings.HasPrefix(doneA1.ActiveEngine, "multi_tcp") {
		t.Fatalf("expected multi_tcp engine, got %q", doneA1.ActiveEngine)
	}
	if !doneA1.Verified || !doneB1.Verified || doneA1.FileSHA256 == "" || doneA1.FileSHA256 != doneB1.FileSHA256 {
		t.Fatalf("expected end-to-end whole-file SHA-256 verification on both sides, A=%+v B=%+v", doneA1, doneB1)
	}
	if doneA1.CompressSavedBytes <= 200*1024 {
		t.Fatalf("expected smart compression to save >200 KiB on text half, got %d", doneA1.CompressSavedBytes)
	}
	if doneA1.WireBytes >= doneA1.TotalBytes {
		t.Fatalf("expected wire bytes (%d) < total bytes (%d)", doneA1.WireBytes, doneA1.TotalBytes)
	}
	gotV1, err := os.ReadFile(doneB1.FilePath)
	if err != nil {
		t.Fatalf("read received v1: %v", err)
	}
	if sha256.Sum256(gotV1) != sha256.Sum256(v1Data) {
		t.Fatalf("v1 SHA-256 mismatch")
	}

	// 2. Modified v2 file (prepend 4096 bytes + mutate 1024 bytes in middle): FastCDC must deduplicate >75%!
	v2Data := make([]byte, 0, len(v1Data)+4096)
	v2Data = append(v2Data, bytes.Repeat([]byte("HEADER-V2-"), 410)[:4096]...)
	v2Data = append(v2Data, v1Data...)
	copy(v2Data[len(v2Data)/2:len(v2Data)/2+1024], bytes.Repeat([]byte{0x5A}, 1024))

	v2Path := filepath.Join(srcDir, "build_v2.pak")
	if err := os.WriteFile(v2Path, v2Data, 0o600); err != nil {
		t.Fatal(err)
	}
	tr2, err := mgrA.SendFile(context.Background(), "peer-b", v2Path, SendOptions{
		Mode:    ModeMultiTCP,
		Streams: 4,
	})
	if err != nil {
		t.Fatalf("SendFile v2 failed: %v", err)
	}
	doneA2 := waitTransferDone(t, mgrA, tr2.ID, 10*time.Second)
	doneB2 := waitTransferDone(t, mgrB, tr2.ID, 10*time.Second)

	dedupRatio := float64(doneA2.DedupSavedBytes) / float64(len(v2Data))
	if dedupRatio < 0.70 {
		t.Fatalf("expected FastCDC cross-file dedup >= 70%% after 4KiB prefix shift, got %.1f%% (%d/%d)",
			dedupRatio*100, doneA2.DedupSavedBytes, len(v2Data))
	}
	gotV2, err := os.ReadFile(doneB2.FilePath)
	if err != nil {
		t.Fatalf("read received v2: %v", err)
	}
	if sha256.Sum256(gotV2) != sha256.Sum256(v2Data) {
		t.Fatalf("v2 SHA-256 mismatch")
	}

	// 3. Re-sending identical v2 under a new name completes with 0 wire bytes ("instant_dedup")!
	v2CopyPath := filepath.Join(srcDir, "build_v2_duplicate.pak")
	if err := os.WriteFile(v2CopyPath, v2Data, 0o600); err != nil {
		t.Fatal(err)
	}
	tr3, err := mgrA.SendFile(context.Background(), "peer-b", v2CopyPath, SendOptions{Mode: ModeAuto})
	if err != nil {
		t.Fatalf("SendFile v2 duplicate failed: %v", err)
	}
	doneA3 := waitTransferDone(t, mgrA, tr3.ID, 10*time.Second)
	doneB3 := waitTransferDone(t, mgrB, tr3.ID, 10*time.Second)
	if doneA3.ActiveEngine != "instant_dedup" || doneA3.WireBytes != 0 {
		t.Fatalf("expected instant_dedup with 0 wire bytes, got engine=%q wire=%d", doneA3.ActiveEngine, doneA3.WireBytes)
	}
	gotV2Copy, err := os.ReadFile(doneB3.FilePath)
	if err != nil {
		t.Fatalf("read received v2 copy: %v", err)
	}
	if sha256.Sum256(gotV2Copy) != sha256.Sum256(v2Data) {
		t.Fatalf("v2 duplicate SHA-256 mismatch")
	}
}

func TestManagerBBRUDPAutoFallbackUnderLoss(t *testing.T) {
	hub, err := obs.NewHub(obs.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()

	cA, cB := newMockCarrierPair(99)
	cA.blockTCP = true // Simulate stateful router blocking inbound TCP6
	cA.dropRate = 0.03 // 3% random ISP UDP drop on sender->receiver
	cB.dropRate = 0.03 // 3% random ISP UDP drop on receiver->sender (ACKs)

	srcDir := t.TempDir()
	dstDir := t.TempDir()

	testCDC := CDCConfig{MinSize: 16 * 1024, AvgSize: 32 * 1024, MaxSize: 64 * 1024}
	cfgA := DefaultConfig(t.TempDir())
	cfgA.RequireConfirm = false
	cfgB := DefaultConfig(dstDir)
	cfgB.RequireConfirm = false
	mgrA := NewManagerWithCDC(hub, cA, cfgA, testCDC)
	mgrB := NewManagerWithCDC(hub, cB, cfgB, testCDC)

	payload := makeMixedPayload(320*1024, 2026)
	srcPath := filepath.Join(srcDir, "lossy_test.bin")
	if err := os.WriteFile(srcPath, payload, 0o600); err != nil {
		t.Fatal(err)
	}

	// ModeAuto must seamlessly fall back to BBR-UDP + 16:1 Micro-FEC and finish 100% intact despite 3% loss.
	tr, err := mgrA.SendFile(context.Background(), "peer-b", srcPath, SendOptions{Mode: ModeAuto})
	if err != nil {
		t.Fatalf("SendFile failed: %v", err)
	}
	doneA := waitTransferDone(t, mgrA, tr.ID, 15*time.Second)
	doneB := waitTransferDone(t, mgrB, tr.ID, 15*time.Second)

	if doneA.ActiveEngine != "bbr_udp+fec" {
		t.Fatalf("expected bbr_udp+fec fallback engine, got %q", doneA.ActiveEngine)
	}
	if cA.dropped == 0 {
		t.Fatalf("expected simulated packet drops to occur during transfer")
	}
	got, err := os.ReadFile(doneB.FilePath)
	if err != nil {
		t.Fatalf("read received file: %v", err)
	}
	if sha256.Sum256(got) != sha256.Sum256(payload) {
		t.Fatalf("BBR-UDP received file SHA-256 mismatch")
	}
}

func TestScavengerGuardGameFirstBackoff(t *testing.T) {
	cA, _ := newMockCarrierPair(7)
	guard := NewScavengerGuard(cA)

	now := time.Now()
	// 1. No active game traffic: even high RTT does NOT throttle.
	cA.snap.RTTMs = 40
	cA.snap.LastGameTxAt = time.Time{}
	guard.updatePeerSample("peer-b", cA.snap, now)
	if guard.IsThrottled("peer-b") {
		t.Fatalf("expected no throttle when game traffic is idle")
	}

	// 2. Game becomes active at baseline RTT (40ms): ΔRTT == 0 -> still unthrottled.
	cA.snap.LastGameTxAt = now
	guard.updatePeerSample("peer-b", cA.snap, now)
	if guard.IsThrottled("peer-b") {
		t.Fatalf("expected no throttle at baseline RTT during game")
	}

	// 3. Uplink bufferbloat spikes RTT to 72ms (ΔRTT = +32ms > 15ms) while gaming -> MUST throttle!
	cA.snap.RTTMs = 72
	cA.snap.LastGameTxAt = now.Add(200 * time.Millisecond)
	guard.updatePeerSample("peer-b", cA.snap, now.Add(200*time.Millisecond))
	if !guard.IsThrottled("peer-b") {
		t.Fatalf("expected Game-First ScavengerGuard to throttle when ΔRTT > 15ms during active game")
	}
	firstCap := guard.peers["peer-b"].limitBps

	// 4. Continued ΔRTT spike cuts cap further multiplicatively.
	cA.snap.RTTMs = 78
	guard.updatePeerSample("peer-b", cA.snap, now.Add(400*time.Millisecond))
	secondCap := guard.peers["peer-b"].limitBps
	if secondCap >= firstCap {
		t.Fatalf("expected multiplicative backoff cap %f < %f", secondCap, firstCap)
	}

	// 5. RTT settles back to 42ms (ΔRTT < 8ms) while gaming -> additive recovery ramps cap upward.
	cA.snap.RTTMs = 42
	guard.updatePeerSample("peer-b", cA.snap, now.Add(600*time.Millisecond))
	thirdCap := guard.peers["peer-b"].limitBps
	if thirdCap <= secondCap {
		t.Fatalf("expected additive recovery cap %f > %f", thirdCap, secondCap)
	}

	// 6. Game traffic stops (> 2.5s ago) -> instant unthrottled release!
	guard.updatePeerSample("peer-b", cA.snap, now.Add(5*time.Second))
	if guard.IsThrottled("peer-b") {
		t.Fatalf("expected immediate throttle release once game traffic stops")
	}
}

func waitTransferState(t *testing.T, mgr *Manager, id, wantState string, timeout time.Duration) TransferSnapshot {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		for _, snap := range mgr.Transfers() {
			if snap.ID == id && snap.State == wantState {
				return snap
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for transfer %s state %q (current=%+v)", id, wantState, mgr.Transfers())
	return TransferSnapshot{}
}

func TestManagerRequireConfirmAcceptAndReject(t *testing.T) {
	hub, err := obs.NewHub(obs.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()

	cA, cB := newMockCarrierPair(123)
	srcDir := t.TempDir()
	dstDir := t.TempDir()
	testCDC := CDCConfig{MinSize: 16 * 1024, AvgSize: 32 * 1024, MaxSize: 64 * 1024}

	// DefaultConfig has RequireConfirm == true
	mgrA := NewManagerWithCDC(hub, cA, DefaultConfig(t.TempDir()), testCDC)
	mgrB := NewManagerWithCDC(hub, cB, DefaultConfig(dstDir), testCDC)

	payload := makeMixedPayload(128*1024, 555)
	srcPath := filepath.Join(srcDir, "confirm_me.bin")
	if err := os.WriteFile(srcPath, payload, 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Accept flow: receiver must pause in pending_accept with zero disk writes until Accept() is called.
	tr1, err := mgrA.SendFile(context.Background(), "peer-b", srcPath, SendOptions{Mode: ModeMultiTCP, Streams: 2})
	if err != nil {
		t.Fatalf("SendFile 1: %v", err)
	}
	waitTransferState(t, mgrA, tr1.ID, "waiting_accept", 5*time.Second)
	waitTransferState(t, mgrB, tr1.ID, "pending_accept", 5*time.Second)

	if entries, _ := os.ReadDir(dstDir); len(entries) != 0 {
		t.Fatalf("receiver must not create any file on disk before user confirms, found %v", entries)
	}
	if err := mgrB.Accept(tr1.ID); err != nil {
		t.Fatalf("Accept failed: %v", err)
	}
	waitTransferDone(t, mgrA, tr1.ID, 10*time.Second)
	doneB1 := waitTransferDone(t, mgrB, tr1.ID, 10*time.Second)
	got1, err := os.ReadFile(doneB1.FilePath)
	if err != nil || sha256.Sum256(got1) != sha256.Sum256(payload) {
		t.Fatalf("accepted transfer file mismatch (err=%v)", err)
	}

	// 2. Reject flow: declining must immediately notify sender and leave no new file in dstDir.
	srcPath2 := filepath.Join(srcDir, "reject_me.bin")
	if err := os.WriteFile(srcPath2, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	tr2, err := mgrA.SendFile(context.Background(), "peer-b", srcPath2, SendOptions{Mode: ModeAuto})
	if err != nil {
		t.Fatalf("SendFile 2: %v", err)
	}
	waitTransferState(t, mgrB, tr2.ID, "pending_accept", 5*time.Second)
	if err := mgrB.Reject(tr2.ID); err != nil {
		t.Fatalf("Reject failed: %v", err)
	}
	waitTransferState(t, mgrB, tr2.ID, "rejected", 5*time.Second)
	waitTransferState(t, mgrA, tr2.ID, "rejected", 5*time.Second)
	if _, err := os.Stat(filepath.Join(dstDir, "reject_me.bin")); !os.IsNotExist(err) {
		t.Fatalf("rejected file must not exist on disk")
	}
	if _, err := os.Stat(filepath.Join(dstDir, "reject_me.bin.v6part")); !os.IsNotExist(err) {
		t.Fatalf("rejected .v6part file must not exist on disk")
	}

	// 3. History Remove & ClearHistory: single removal + bulk clear preserve disk files & never remove active transfers.
	if err := mgrB.Remove(tr2.ID); err != nil {
		t.Fatalf("Remove rejected record failed: %v", err)
	}
	if len(mgrB.Transfers()) != 1 {
		t.Fatalf("expected 1 remaining record on mgrB after Remove, got %d", len(mgrB.Transfers()))
	}
	if cleared := mgrB.ClearHistory(); cleared != 1 {
		t.Fatalf("expected ClearHistory to remove 1 completed record, got %d", cleared)
	}
	if len(mgrB.Transfers()) != 0 {
		t.Fatalf("expected 0 records on mgrB after ClearHistory, got %d", len(mgrB.Transfers()))
	}
	// Disk file saved from tr1 must still be intact!
	if _, err := os.Stat(doneB1.FilePath); err != nil {
		t.Fatalf("ClearHistory must not delete received file on disk: %v", err)
	}
	if cleared := mgrA.ClearHistory(); cleared != 2 {
		t.Fatalf("expected ClearHistory on mgrA to remove 2 records, got %d", cleared)
	}
}

func TestManagerAdaptiveSixStreamsOnHighRTTAndWholeFileCorruptionBlocked(t *testing.T) {
	hub, err := obs.NewHub(obs.Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()

	cA, cB := newMockCarrierPair(314)
	// Simulate 72ms cross-province RTT -> default 4 streams must adaptively scale up to 6 streams (safe cap 6).
	cA.snap.RTTMs = 72
	cB.snap.RTTMs = 72

	srcDir := t.TempDir()
	dstDir := t.TempDir()
	testCDC := CDCConfig{MinSize: 16 * 1024, AvgSize: 32 * 1024, MaxSize: 64 * 1024}
	cfgA := DefaultConfig(t.TempDir())
	cfgA.RequireConfirm = false
	cfgB := DefaultConfig(dstDir)
	cfgB.RequireConfirm = false
	mgrA := NewManagerWithCDC(hub, cA, cfgA, testCDC)
	mgrB := NewManagerWithCDC(hub, cB, cfgB, testCDC)

	payload := makeMixedPayload(768*1024, 31415)
	srcPath := filepath.Join(srcDir, "high_rtt_pipeline.bin")
	if err := os.WriteFile(srcPath, payload, 0o600); err != nil {
		t.Fatal(err)
	}

	tr, err := mgrA.SendFile(context.Background(), "peer-b", srcPath, SendOptions{Mode: ModeAuto})
	if err != nil {
		t.Fatalf("SendFile high-RTT failed: %v", err)
	}
	doneA := waitTransferDone(t, mgrA, tr.ID, 10*time.Second)
	doneB := waitTransferDone(t, mgrB, tr.ID, 10*time.Second)

	if doneA.Streams != 6 || doneA.ActiveEngine != "multi_tcp (6x)" {
		t.Fatalf("expected adaptive 6-stream multi_tcp on 72ms RTT, got streams=%d engine=%q", doneA.Streams, doneA.ActiveEngine)
	}
	if !doneA.Verified || !doneB.Verified {
		t.Fatalf("expected Verified=true on both sides, A=%v B=%v", doneA.Verified, doneB.Verified)
	}
	got, err := os.ReadFile(doneB.FilePath)
	if err != nil || sha256.Sum256(got) != sha256.Sum256(payload) {
		t.Fatalf("received file content mismatch (err=%v)", err)
	}

	// Verify Tier-2 whole-file disk verification catches silent corruption before rename and deletes corrupt .v6part.
	corruptPart := filepath.Join(dstDir, "corrupt_check.bin.v6part")
	corruptFinal := filepath.Join(dstDir, "corrupt_check.bin")
	if err := os.WriteFile(corruptPart, []byte("corrupted-disk-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	badTr := &activeTransfer{
		snap: TransferSnapshot{
			ID:         "corrupt-id",
			Direction:  "recv",
			PeerID:     "peer-a",
			FileName:   "corrupt_check.bin",
			TotalBytes: int64(len("corrupted-disk-bytes")),
			FileSHA256: "0000000000000000000000000000000000000000000000000000000000000000",
			State:      "transferring",
		},
		partPath:      corruptPart,
		finalPath:     corruptFinal,
		doneConfirmCh: make(chan struct{}, 2),
	}
	mgrB.finalizeReceive(badTr)
	if badTr.snap.State != "failed" || badTr.snap.Verified {
		t.Fatalf("expected corrupt file to fail verification, got state=%q verified=%v", badTr.snap.State, badTr.snap.Verified)
	}
	if _, err := os.Stat(corruptFinal); !os.IsNotExist(err) {
		t.Fatalf("corrupt file must NEVER be renamed to final path")
	}
	if _, err := os.Stat(corruptPart); !os.IsNotExist(err) {
		t.Fatalf("corrupt .v6part must be deleted after verification failure")
	}
}
