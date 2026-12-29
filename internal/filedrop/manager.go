package filedrop

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"v6_4each/internal/obs"
)

const (
	manifestBatchSize      = 48
	tcpFrameSliceSize      = 256 * 1024 // 256 KiB frames: 4x fewer AES-GCM seals & kernel syscalls
	tcpPipelineDepth       = 3          // Up to 3 chunks in-flight per TCP stream (eliminates RTT stop-and-wait bubbles)
	defaultStreams         = 4
	adaptiveHighRTTStreams = 6 // Auto-scale 4 -> 6 streams on high-RTT (>=55ms) cross-province links
	maxStreams             = 6
)

// Config holds user-configurable Track-B FileDrop settings.
type Config struct {
	SaveDir        string        `json:"save_dir"`
	Mode           TransportMode `json:"mode"`
	Streams        int           `json:"streams"`
	GameGuard      bool          `json:"game_guard"`
	EnableDedup    bool          `json:"enable_dedup"`
	EnableCompress bool          `json:"enable_compress"`
	RequireConfirm bool          `json:"require_confirm"`
}

// DefaultConfig returns sensible defaults with Game-First guard, FastCDC dedup, smart compression,
// and interactive receiver confirmation enabled.
func DefaultConfig(saveDir string) Config {
	return Config{
		SaveDir:        saveDir,
		Mode:           ModeAuto,
		Streams:        defaultStreams,
		GameGuard:      true,
		EnableDedup:    true,
		EnableCompress: true,
		RequireConfirm: true,
	}
}

// SendOptions overrides per-transfer behavior when invoking SendFile.
type SendOptions struct {
	Mode           TransportMode `json:"mode,omitempty"`
	Streams        int           `json:"streams,omitempty"`
	GameGuard      *bool         `json:"game_guard,omitempty"`
	EnableDedup    *bool         `json:"enable_dedup,omitempty"`
	EnableCompress *bool         `json:"enable_compress,omitempty"`
}

// TransferSnapshot is the UI/API-visible real-time state of one active or finished transfer.
type TransferSnapshot struct {
	ID                 string        `json:"id"`
	Direction          string        `json:"direction"` // "send" | "recv"
	PeerID             string        `json:"peer_id"`
	PeerName           string        `json:"peer_name"`
	FileName           string        `json:"file_name"`
	FilePath           string        `json:"file_path,omitempty"`
	TotalBytes         int64         `json:"total_bytes"`
	DoneBytes          int64         `json:"done_bytes"`
	WireBytes          int64         `json:"wire_bytes"`
	DedupSavedBytes    int64         `json:"dedup_saved_bytes"`
	CompressSavedBytes int64         `json:"compress_saved_bytes"`
	SpeedBps           float64       `json:"speed_bps"`
	EffectiveSpeedBps  float64       `json:"effective_speed_bps"`
	TransportMode      TransportMode `json:"transport_mode"`
	ActiveEngine       string        `json:"active_engine"` // "multi_tcp" | "bbr_udp" | "instant_dedup" | "negotiating"
	Streams            int           `json:"streams"`
	GameGuard          bool          `json:"game_guard"`
	GameGuardThrottled bool          `json:"game_guard_throttled"`
	EnableDedup        bool          `json:"enable_dedup"`
	EnableCompress     bool          `json:"enable_compress"`
	FileSHA256         string        `json:"file_sha256,omitempty"`
	Verified           bool          `json:"verified"`
	State              string        `json:"state"` // "scanning" | "offering" | "waiting_accept" | "pending_accept" | "preparing" | "transferring" | "verifying" | "completed" | "rejected" | "failed" | "canceled"
	Error              string        `json:"error,omitempty"`
	StartedAt          time.Time     `json:"started_at"`
	FinishedAt         time.Time     `json:"finished_at,omitempty"`
}

type ctrlEnvelope struct {
	Type           string        `json:"t"`
	TransferID     string        `json:"id"`
	FileName       string        `json:"fn,omitempty"`
	TotalBytes     int64         `json:"sz,omitempty"`
	TotalChunks    int           `json:"tc,omitempty"`
	FileSHA256     string        `json:"fsha,omitempty"`
	Verified       bool          `json:"vf,omitempty"`
	Mode           TransportMode `json:"m,omitempty"`
	Streams        int           `json:"st,omitempty"`
	EnableDedup    bool          `json:"dd,omitempty"`
	EnableCompress bool          `json:"cp,omitempty"`
	BatchIndex     int           `json:"bi,omitempty"`
	Chunks         []ChunkMeta   `json:"ch,omitempty"`
	MissingB64     string        `json:"mb,omitempty"`
	DedupBytes     int64         `json:"db,omitempty"`
	Rejected       bool          `json:"rj,omitempty"`
	Error          string        `json:"err,omitempty"`
}

type activeTransfer struct {
	mu                 sync.Mutex
	snap               TransferSnapshot
	key                [16]byte
	cancel             context.CancelFunc
	chunks             []ChunkMeta
	chunksReceivedMap  map[int]bool
	batchesTotal       int
	batchesGot         int
	srcPath            string
	partPath           string
	finalPath          string
	partFile           *os.File
	acceptCh           chan ctrlEnvelope
	acceptAckCh        chan struct{}
	batchAckCh         chan int
	doneAckCh          chan ctrlEnvelope
	doneConfirmCh      chan struct{}
	udpAckCh           chan bbrAckPacket
	udpAssemblers      map[uint32]*udpChunkAssembler
	writtenChunks      map[uint32]bool
	finalized          bool
	doneBytesAtomic    atomic.Int64
	wireBytesAtomic    atomic.Int64
	compSavedAtomic    atomic.Int64
	dedupBytesAtomic   atomic.Int64
	lastSpeedAt        time.Time
	transferStartAt    time.Time
	lastWireForSpeed   int64
	lastDoneForSpeed   int64
	fileWriteMu        sync.Mutex
}

// Manager orchestrates Track-B high-speed P2P file transfers completely outside WinTun.
type Manager struct {
	hub     *obs.Hub
	log     *slog.Logger
	carrier BulkCarrier
	guard   *ScavengerGuard
	basis   *BasisStore
	cdcCfg  CDCConfig

	mu        sync.RWMutex
	cfg       Config
	transfers map[string]*activeTransfer
	byKey     map[[16]byte]*activeTransfer
	onChange  func()
}

// NewManager constructs a Track-B FileDrop manager attached to carrier.
func NewManager(hub *obs.Hub, carrier BulkCarrier, cfg Config) *Manager {
	return NewManagerWithCDC(hub, carrier, cfg, DefaultCDCConfig())
}

// NewManagerWithCDC constructs a Manager with custom FastCDC chunk bounds (useful for tests).
func NewManagerWithCDC(hub *obs.Hub, carrier BulkCarrier, cfg Config, cdcCfg CDCConfig) *Manager {
	if cfg.Streams <= 0 {
		cfg.Streams = defaultStreams
	}
	if cfg.Streams > maxStreams {
		cfg.Streams = maxStreams
	}
	cfg.Mode = NormalizeMode(string(cfg.Mode))
	m := &Manager{
		hub:       hub,
		log:       hub.Component("filedrop"),
		carrier:   carrier,
		guard:     NewScavengerGuard(carrier),
		basis:     NewBasisStore(cdcCfg),
		cdcCfg:    cdcCfg,
		cfg:       cfg,
		transfers: make(map[string]*activeTransfer),
		byKey:     make(map[[16]byte]*activeTransfer),
	}
	if carrier != nil {
		carrier.OnBulkControl(m.handleControl)
		carrier.OnBulkDatagram(m.handleDatagram)
		carrier.OnBulkStream(m.handleIncomingBulkStream)
	}
	return m
}

// OnChange registers a notification callback invoked when transfer state changes.
func (m *Manager) OnChange(fn func()) {
	m.mu.Lock()
	m.onChange = fn
	m.mu.Unlock()
}

func (m *Manager) notify() {
	m.mu.RLock()
	fn := m.onChange
	m.mu.RUnlock()
	if fn != nil {
		fn()
	}
}

// Config returns current FileDrop defaults.
func (m *Manager) Config() Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cfg
}

// UpdateConfig updates persistent defaults for future transfers.
func (m *Manager) UpdateConfig(next Config) Config {
	if next.Streams <= 0 {
		next.Streams = defaultStreams
	}
	if next.Streams > maxStreams {
		next.Streams = maxStreams
	}
	next.Mode = NormalizeMode(string(next.Mode))
	m.mu.Lock()
	if strings.TrimSpace(next.SaveDir) != "" {
		m.cfg.SaveDir = strings.TrimSpace(next.SaveDir)
	}
	m.cfg.Mode = next.Mode
	m.cfg.Streams = next.Streams
	m.cfg.GameGuard = next.GameGuard
	m.cfg.EnableDedup = next.EnableDedup
	m.cfg.EnableCompress = next.EnableCompress
	m.cfg.RequireConfirm = next.RequireConfirm
	out := m.cfg
	m.mu.Unlock()
	return out
}

// Transfers returns snapshots of all transfers sorted newest-first.
func (m *Manager) Transfers() []TransferSnapshot {
	m.mu.RLock()
	list := make([]*activeTransfer, 0, len(m.transfers))
	for _, tr := range m.transfers {
		list = append(list, tr)
	}
	m.mu.RUnlock()

	now := time.Now()
	out := make([]TransferSnapshot, 0, len(list))
	for _, tr := range list {
		tr.mu.Lock()
		s := tr.snap
		s.DoneBytes = tr.doneBytesAtomic.Load()
		s.WireBytes = tr.wireBytesAtomic.Load()
		s.DedupSavedBytes = tr.dedupBytesAtomic.Load()
		s.CompressSavedBytes = tr.compSavedAtomic.Load()
		if s.State == "transferring" {
			dt := now.Sub(tr.lastSpeedAt).Seconds()
			if dt >= 0.4 {
				s.SpeedBps = float64(s.WireBytes-tr.lastWireForSpeed) / dt
				s.EffectiveSpeedBps = float64(s.DoneBytes-tr.lastDoneForSpeed) / dt
				tr.lastWireForSpeed = s.WireBytes
				tr.lastDoneForSpeed = s.DoneBytes
				tr.lastSpeedAt = now
				tr.snap.SpeedBps = s.SpeedBps
				tr.snap.EffectiveSpeedBps = s.EffectiveSpeedBps
			}
			s.GameGuardThrottled = m.guard.IsThrottled(s.PeerID)
		} else if s.State == "completed" && !s.FinishedAt.IsZero() {
			startRef := tr.transferStartAt
			if startRef.IsZero() {
				startRef = s.StartedAt
			}
			totSec := s.FinishedAt.Sub(startRef).Seconds()
			if totSec > 0.001 {
				s.SpeedBps = float64(s.WireBytes) / totSec
				s.EffectiveSpeedBps = float64(s.TotalBytes) / totSec
			}
			s.GameGuardThrottled = false
		}
		tr.mu.Unlock()
		out = append(out, s)
	}
	// Insertion sort newest-first
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j].StartedAt.After(out[j-1].StartedAt); j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// Cancel aborts an active transfer cleanly and notifies the remote peer.
func (m *Manager) Cancel(transferID string) error {
	m.mu.RLock()
	tr := m.transfers[transferID]
	m.mu.RUnlock()
	if tr == nil {
		return fmt.Errorf("transfer %s not found", transferID)
	}
	tr.mu.Lock()
	cancel := tr.cancel
	peerID := tr.snap.PeerID
	if tr.snap.State != "completed" && tr.snap.State != "failed" && tr.snap.State != "rejected" {
		tr.snap.State = "canceled"
		tr.snap.FinishedAt = time.Now()
	}
	tr.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	_ = m.sendCtrl(peerID, ctrlEnvelope{Type: "cancel", TransferID: transferID})
	m.notify()
	return nil
}

func isTerminalState(state string) bool {
	switch state {
	case "completed", "failed", "canceled", "rejected":
		return true
	default:
		return false
	}
}

// Remove deletes one finished/terminated history record from the transfer list without touching disk files.
func (m *Manager) Remove(transferID string) error {
	m.mu.Lock()
	tr := m.transfers[transferID]
	if tr == nil {
		m.mu.Unlock()
		return fmt.Errorf("transfer %s not found", transferID)
	}
	tr.mu.Lock()
	st := tr.snap.State
	tr.mu.Unlock()
	if !isTerminalState(st) {
		m.mu.Unlock()
		return errors.New("进行中或待确认的任务无法直接删除，请先取消或拒绝")
	}
	delete(m.transfers, transferID)
	delete(m.byKey, tr.key)
	m.mu.Unlock()
	m.notify()
	return nil
}

// ClearHistory removes all finished/terminated history records while keeping active and pending transfers intact.
func (m *Manager) ClearHistory() int {
	m.mu.Lock()
	removed := 0
	for id, tr := range m.transfers {
		tr.mu.Lock()
		st := tr.snap.State
		tr.mu.Unlock()
		if isTerminalState(st) {
			delete(m.transfers, id)
			delete(m.byKey, tr.key)
			removed++
		}
	}
	m.mu.Unlock()
	if removed > 0 {
		m.notify()
	}
	return removed
}

// Accept approves a pending incoming file transfer and begins local FastCDC check + data transfer.
func (m *Manager) Accept(transferID string) error {
	m.mu.RLock()
	tr := m.transfers[transferID]
	m.mu.RUnlock()
	if tr == nil {
		return fmt.Errorf("transfer %s not found", transferID)
	}
	tr.mu.Lock()
	if tr.snap.Direction != "recv" {
		tr.mu.Unlock()
		return errors.New("仅接收任务可确认接收")
	}
	if tr.snap.State != "pending_accept" {
		st := tr.snap.State
		tr.mu.Unlock()
		return fmt.Errorf("当前任务状态为 %s，无法重复确认", st)
	}
	tr.snap.State = "preparing"
	tr.mu.Unlock()
	m.notify()

	go m.prepareReceiveAndAccept(tr)
	return nil
}

// Reject declines a pending incoming file transfer and notifies the remote sender immediately.
func (m *Manager) Reject(transferID string) error {
	m.mu.RLock()
	tr := m.transfers[transferID]
	m.mu.RUnlock()
	if tr == nil {
		return fmt.Errorf("transfer %s not found", transferID)
	}
	tr.mu.Lock()
	if tr.snap.Direction != "recv" {
		tr.mu.Unlock()
		return errors.New("仅接收任务可执行拒绝")
	}
	if tr.snap.State != "pending_accept" && tr.snap.State != "offering" {
		st := tr.snap.State
		tr.mu.Unlock()
		return fmt.Errorf("当前任务状态为 %s，无法拒绝", st)
	}
	tr.snap.State = "rejected"
	tr.snap.Error = "已拒绝接收"
	tr.snap.FinishedAt = time.Now()
	peerID := tr.snap.PeerID
	cancel := tr.cancel
	tr.mu.Unlock()
	if cancel != nil {
		cancel()
	}

	rejectMsg := ctrlEnvelope{
		Type:       "accept",
		TransferID: transferID,
		Rejected:   true,
		Error:      "对方已拒绝接收该文件",
	}
	_ = m.sendCtrl(peerID, rejectMsg)
	go func() {
		for attempt := 0; attempt < 5; attempt++ {
			select {
			case <-tr.acceptAckCh:
				return
			case <-time.After(250 * time.Millisecond):
			}
			_ = m.sendCtrl(peerID, rejectMsg)
		}
	}()
	m.notify()
	return nil
}

// SendFile initiates an asynchronous Track-B P2P file transfer to peerID directly from localPath.
func (m *Manager) SendFile(ctx context.Context, peerID, localPath string, opts SendOptions) (TransferSnapshot, error) {
	if m.carrier == nil {
		return TransferSnapshot{}, errors.New("filedrop transport carrier unavailable")
	}
	info, err := os.Stat(localPath)
	if err != nil {
		return TransferSnapshot{}, fmt.Errorf("open source file: %w", err)
	}
	if info.IsDir() {
		return TransferSnapshot{}, errors.New("暂仅支持单文件直传（文件夹请先打包为压缩包或归档）")
	}
	if info.Size() == 0 {
		return TransferSnapshot{}, errors.New("不支持传输 0 字节空文件")
	}

	peerSnap, ok := m.carrier.PeerSnapshot(peerID)
	if !ok {
		return TransferSnapshot{}, fmt.Errorf("未找到目标队友 %s", peerID)
	}

	cfg := m.Config()
	mode := cfg.Mode
	if opts.Mode != "" {
		mode = NormalizeMode(string(opts.Mode))
	}
	streams := cfg.Streams
	if opts.Streams > 0 {
		streams = opts.Streams
		if streams > maxStreams {
			streams = maxStreams
		}
	}
	gameGuard := cfg.GameGuard
	if opts.GameGuard != nil {
		gameGuard = *opts.GameGuard
	}
	enableDedup := cfg.EnableDedup
	if opts.EnableDedup != nil {
		enableDedup = *opts.EnableDedup
	}
	enableCompress := cfg.EnableCompress
	if opts.EnableCompress != nil {
		enableCompress = *opts.EnableCompress
	}

	var idBytes [8]byte
	_, _ = rand.Read(idBytes[:])
	tid := hex.EncodeToString(idBytes[:])

	runCtx, cancel := context.WithCancel(context.Background())
	now := time.Now()
	tr := &activeTransfer{
		key: makeTransferKey(tid),
		snap: TransferSnapshot{
			ID:             tid,
			Direction:      "send",
			PeerID:         peerID,
			PeerName:       peerSnap.Name,
			FileName:       filepath.Base(localPath),
			FilePath:       localPath,
			TotalBytes:     info.Size(),
			TransportMode:  mode,
			ActiveEngine:   "negotiating",
			Streams:        streams,
			GameGuard:      gameGuard,
			EnableDedup:    enableDedup,
			EnableCompress: enableCompress,
			State:          "scanning",
			StartedAt:      now,
		},
		cancel:      cancel,
		srcPath:     localPath,
		acceptCh:    make(chan ctrlEnvelope, 2),
		batchAckCh:  make(chan int, 16),
		doneAckCh:   make(chan ctrlEnvelope, 2),
		udpAckCh:    make(chan bbrAckPacket, 256),
		lastSpeedAt: now,
	}

	initialSnap := tr.snap
	m.mu.Lock()
	m.transfers[tid] = tr
	m.byKey[tr.key] = tr
	m.mu.Unlock()
	m.notify()

	go m.runSendTransfer(runCtx, tr)
	return initialSnap, nil
}

func (m *Manager) runSendTransfer(ctx context.Context, tr *activeTransfer) {
	fail := func(err error) {
		tr.mu.Lock()
		if tr.snap.State != "canceled" {
			tr.snap.State = "failed"
			tr.snap.Error = err.Error()
			tr.snap.FinishedAt = time.Now()
		}
		tr.mu.Unlock()
		m.log.Warn("filedrop send failed", "id", tr.snap.ID, "file", tr.snap.FileName, "err", err)
		m.notify()
	}

	// 1. Scan source file with normalized FastCDC and single-pass whole-file SHA-256.
	f, err := os.Open(tr.srcPath)
	if err != nil {
		fail(err)
		return
	}
	defer f.Close()

	chunks, totalSize, fileSum, err := ChunkReaderWithHash(f, m.cdcCfg)
	if err != nil {
		fail(fmt.Errorf("FastCDC scan failed: %w", err))
		return
	}
	fileSHA := hex.EncodeToString(fileSum[:])
	tr.mu.Lock()
	tr.chunks = chunks
	tr.snap.TotalBytes = totalSize
	tr.snap.FileSHA256 = fileSHA
	tr.snap.State = "offering"
	peerID := tr.snap.PeerID
	mode := tr.snap.TransportMode
	streams := tr.snap.Streams
	enableDedup := tr.snap.EnableDedup
	enableCompress := tr.snap.EnableCompress
	gameGuard := tr.snap.GameGuard
	fileName := tr.snap.FileName
	tid := tr.snap.ID
	tr.mu.Unlock()
	m.notify()

	// 2. Send paginated Offer + Manifest batches over reliable control loop.
	numBatches := (len(chunks) + manifestBatchSize - 1) / manifestBatchSize
	startMsg := ctrlEnvelope{
		Type:           "offer_start",
		TransferID:     tid,
		FileName:       fileName,
		TotalBytes:     totalSize,
		TotalChunks:    len(chunks),
		FileSHA256:     fileSHA,
		Mode:           mode,
		Streams:        streams,
		EnableDedup:    enableDedup,
		EnableCompress: enableCompress,
	}
	if err := m.sendCtrlWithAck(ctx, peerID, startMsg, tr.batchAckCh, -1); err != nil {
		fail(fmt.Errorf("offer handshake failed: %w", err))
		return
	}
	for b := 0; b < numBatches; b++ {
		s0 := b * manifestBatchSize
		s1 := s0 + manifestBatchSize
		if s1 > len(chunks) {
			s1 = len(chunks)
		}
		batchMsg := ctrlEnvelope{
			Type:       "offer_batch",
			TransferID: tid,
			BatchIndex: b,
			Chunks:     chunks[s0:s1],
		}
		if err := m.sendCtrlWithAck(ctx, peerID, batchMsg, tr.batchAckCh, b); err != nil {
			fail(fmt.Errorf("manifest batch %d failed: %w", b, err))
			return
		}
	}

	// 3. Wait for receiver Accept or Reject (receiver may wait for explicit user confirmation).
	tr.mu.Lock()
	if tr.snap.State == "offering" {
		tr.snap.State = "waiting_accept"
	}
	tr.mu.Unlock()
	m.notify()

	var acc ctrlEnvelope
	select {
	case <-ctx.Done():
		fail(ctx.Err())
		return
	case acc = <-tr.acceptCh:
		_ = m.sendCtrl(peerID, ctrlEnvelope{Type: "accept_ack", TransferID: tid})
	case <-time.After(5 * time.Minute):
		_ = m.sendCtrl(peerID, ctrlEnvelope{Type: "cancel", TransferID: tid})
		fail(errors.New("等待对方确认接收超时（5 分钟内未响应）"))
		return
	}
	if acc.Rejected {
		reason := acc.Error
		if reason == "" {
			reason = "对方已拒绝接收该文件"
		}
		tr.mu.Lock()
		if tr.snap.State != "canceled" {
			tr.snap.State = "rejected"
			tr.snap.Error = reason
			tr.snap.FinishedAt = time.Now()
		}
		tr.mu.Unlock()
		m.log.Info("filedrop send rejected by peer", "id", tid, "file", fileName, "peer", peerID)
		m.notify()
		return
	}
	if acc.Error != "" {
		fail(errors.New(acc.Error))
		return
	}

	missing, err := decodeUint32List(acc.MissingB64)
	if err != nil {
		fail(fmt.Errorf("decode missing list: %w", err))
		return
	}
	tr.dedupBytesAtomic.Store(acc.DedupBytes)
	tr.doneBytesAtomic.Store(acc.DedupBytes)

	// Fast path: 100% deduplicated locally! Wait for receiver's whole-file SHA-256 verification.
	if len(missing) == 0 {
		tr.mu.Lock()
		tr.snap.ActiveEngine = "instant_dedup"
		tr.snap.State = "verifying"
		tr.mu.Unlock()
		m.notify()

		select {
		case doneMsg := <-tr.doneAckCh:
			_ = m.sendCtrl(peerID, ctrlEnvelope{Type: "done_ack", TransferID: tid})
			if doneMsg.Error != "" {
				fail(errors.New(doneMsg.Error))
				return
			}
			tr.mu.Lock()
			tr.snap.Verified = doneMsg.Verified || doneMsg.FileSHA256 == fileSHA
			tr.snap.State = "completed"
			tr.snap.FinishedAt = time.Now()
			tr.mu.Unlock()
		case <-time.After(90 * time.Second):
			tr.mu.Lock()
			tr.snap.State = "completed"
			tr.snap.FinishedAt = time.Now()
			tr.mu.Unlock()
		case <-ctx.Done():
			fail(ctx.Err())
			return
		}
		m.log.Info("filedrop instant local dedup completion", "id", tid, "file", fileName, "dedup_bytes", acc.DedupBytes, "verified", tr.snap.Verified)
		m.notify()
		return
	}

	// 4. Select & establish parallel data plane (4-6 Stream Pipelined Multi-TCP primary; BBR-UDP+FEC fallback only).
	var bulkStreams []BulkStream
	useTCP := mode == ModeMultiTCP || mode == ModeAuto
	if useTCP {
		dialCtx, dialCancel := context.WithTimeout(ctx, 3*time.Second)
		firstStream, dErr := m.carrier.DialBulkStream(dialCtx, peerID, tid, 0)
		dialCancel()
		if dErr == nil && firstStream != nil {
			bulkStreams = append(bulkStreams, firstStream)
			wantStreams := streams
			// On high-RTT cross-province links (>=55ms), safely scale default 4 streams up to 6 streams (capped at 6).
			if wantStreams == defaultStreams {
				if ps, ok := m.carrier.PeerSnapshot(peerID); ok && ps.RTTMs >= 55.0 {
					wantStreams = adaptiveHighRTTStreams
				}
			}
			if wantStreams > maxStreams {
				wantStreams = maxStreams
			}
			if wantStreams > len(missing) {
				wantStreams = len(missing)
			}
			var swg sync.WaitGroup
			var smu sync.Mutex
			for sIdx := 1; sIdx < wantStreams; sIdx++ {
				swg.Add(1)
				go func(idx uint8) {
					defer swg.Done()
					c2, cancel2 := context.WithTimeout(ctx, 2*time.Second)
					defer cancel2()
					if st, err := m.carrier.DialBulkStream(c2, peerID, tid, idx); err == nil && st != nil {
						smu.Lock()
						bulkStreams = append(bulkStreams, st)
						smu.Unlock()
					}
				}(uint8(sIdx))
			}
			swg.Wait()
		} else if mode == ModeMultiTCP {
			fail(fmt.Errorf("强制多流 TCP 建连失败（对方 IPv6 TCP 入站不可达，可改用「自动」或「BBR-UDP」模式）: %w", dErr))
			return
		} else {
			m.log.Info("multi-tcp dial unavailable; falling back to BBR-UDP + 16:1 Micro-FEC", "id", tid, "err", dErr)
		}
	}

	tr.mu.Lock()
	tr.snap.State = "transferring"
	if len(bulkStreams) > 0 {
		tr.snap.ActiveEngine = fmt.Sprintf("multi_tcp (%dx)", len(bulkStreams))
		tr.snap.Streams = len(bulkStreams)
	} else {
		tr.snap.ActiveEngine = "bbr_udp+fec"
		tr.snap.Streams = 1
	}
	nowTx := time.Now()
	tr.transferStartAt = nowTx
	tr.lastSpeedAt = nowTx
	tr.lastDoneForSpeed = tr.doneBytesAtomic.Load()
	tr.lastWireForSpeed = 0
	tr.mu.Unlock()
	m.notify()

	if len(bulkStreams) > 0 {
		defer func() {
			for _, s := range bulkStreams {
				_ = s.Close()
			}
		}()
		err = m.sendChunksMultiTCP(ctx, tr, f, bulkStreams, missing, enableCompress, gameGuard)
	} else {
		err = m.sendChunksBBRUDP(ctx, tr, f, missing, enableCompress, gameGuard)
	}
	if err != nil {
		fail(err)
		return
	}

	// 5. Wait for receiver's whole-file on-disk SHA-256 verification confirmation.
	tr.mu.Lock()
	if tr.snap.State == "transferring" {
		tr.snap.State = "verifying"
	}
	tr.mu.Unlock()
	m.notify()

	verified := false
	select {
	case doneMsg := <-tr.doneAckCh:
		_ = m.sendCtrl(peerID, ctrlEnvelope{Type: "done_ack", TransferID: tid})
		if doneMsg.Error != "" {
			fail(errors.New(doneMsg.Error))
			return
		}
		if doneMsg.FileSHA256 != "" && doneMsg.FileSHA256 != fileSHA {
			fail(fmt.Errorf("对端整文件 SHA-256 校验不一致（本端=%s 对端=%s）", fileSHA[:12], doneMsg.FileSHA256[:12]))
			return
		}
		verified = doneMsg.Verified || doneMsg.FileSHA256 == fileSHA
	case <-time.After(90 * time.Second):
		fail(errors.New("等待对端整文件 SHA-256 校验确认超时"))
		return
	case <-ctx.Done():
		fail(ctx.Err())
		return
	}

	tr.mu.Lock()
	tr.snap.Verified = verified
	tr.snap.State = "completed"
	tr.snap.FinishedAt = time.Now()
	tr.mu.Unlock()
	m.log.Info("filedrop send completed",
		"id", tid, "file", fileName, "engine", tr.snap.ActiveEngine, "verified", verified,
		"total", totalSize, "wire", tr.wireBytesAtomic.Load(),
		"dedup", tr.dedupBytesAtomic.Load(), "comp_saved", tr.compSavedAtomic.Load())
	m.notify()
}

type preparedChunk struct {
	idx     uint32
	origLen uint32
	codec   uint8
	payload []byte
}

type inflightChunk struct {
	idx     uint32
	origLen uint32
}

// sendChunksMultiTCP pipelines disk read-ahead, LZ4 compression, 256 KiB framed writes,
// and asynchronous per-stream ACK reading (up to 3 chunks in flight per stream) to eliminate
// RTT stop-and-wait bubbles while enforcing Tier-1 sender-side chunk SHA-256 verification.
func (m *Manager) sendChunksMultiTCP(
	ctx context.Context,
	tr *activeTransfer,
	f *os.File,
	streams []BulkStream,
	missing []uint32,
	enableCompress bool,
	gameGuard bool,
) error {
	workCh := make(chan uint32, len(missing))
	for _, idx := range missing {
		workCh <- idx
	}
	close(workCh)

	runCtx, cancelWorkers := context.WithCancel(ctx)
	defer cancelWorkers()

	var closeStreamsOnce sync.Once
	closeAllStreams := func() {
		closeStreamsOnce.Do(func() {
			for _, s := range streams {
				_ = s.Close()
			}
		})
	}

	var errMu sync.Mutex
	var firstErr error
	setErr := func(e error) {
		errMu.Lock()
		if firstErr == nil {
			firstErr = e
			cancelWorkers()
			closeAllStreams()
		}
		errMu.Unlock()
	}

	// Stage 1: Bounded read-ahead + sender source integrity verify + LZ4 compression workers.
	readyCap := len(streams) * 2
	if readyCap < 4 {
		readyCap = 4
	}
	readyCh := make(chan preparedChunk, readyCap)
	prefetchWorkers := 2
	if len(missing) < prefetchWorkers {
		prefetchWorkers = len(missing)
	}
	if prefetchWorkers < 1 {
		prefetchWorkers = 1
	}

	var prefWG sync.WaitGroup
	for w := 0; w < prefetchWorkers; w++ {
		prefWG.Add(1)
		go func() {
			defer prefWG.Done()
			for {
				select {
				case <-runCtx.Done():
					return
				case idx, ok := <-workCh:
					if !ok {
						return
					}
					if int(idx) >= len(tr.chunks) {
						continue
					}
					cm := tr.chunks[idx]
					raw := make([]byte, cm.Length)
					if _, err := f.ReadAt(raw, cm.Offset); err != nil && !errors.Is(err, io.EOF) {
						setErr(err)
						return
					}
					// Tier-1 sender integrity check: detect source file mutation mid-transfer immediately.
					if sha256.Sum256(raw) != cm.Hash {
						setErr(fmt.Errorf("源文件在传输过程中发生变动（块 #%d 校验不一致），已中止以防损坏", idx))
						return
					}
					payload, codec := CompressSmart(raw, enableCompress)
					if len(payload) < len(raw) {
						tr.compSavedAtomic.Add(int64(len(raw) - len(payload)))
					}
					select {
					case <-runCtx.Done():
						return
					case readyCh <- preparedChunk{
						idx:     idx,
						origLen: cm.Length,
						codec:   codec,
						payload: payload,
					}:
					}
				}
			}
		}()
	}
	go func() {
		prefWG.Wait()
		close(readyCh)
	}()

	// Stage 2: Parallel Multi-TCP streams with async ACK reader (up to tcpPipelineDepth chunks in flight per stream).
	peerID := tr.snap.PeerID
	var wg sync.WaitGroup
	for _, st := range streams {
		wg.Add(1)
		go func(stream BulkStream) {
			defer wg.Done()
			inflightCh := make(chan inflightChunk, tcpPipelineDepth)

			var ackWG sync.WaitGroup
			ackWG.Add(1)
			go func() {
				defer ackWG.Done()
				for item := range inflightCh {
					ackBuf, err := stream.ReadFrame(64)
					if err != nil {
						setErr(err)
						return
					}
					if len(ackBuf) < 5 || ackBuf[0] != 1 {
						setErr(fmt.Errorf("receiver rejected chunk %d", item.idx))
						return
					}
					gotIdx := binary.BigEndian.Uint32(ackBuf[1:5])
					if gotIdx != item.idx {
						setErr(fmt.Errorf("chunk ack order mismatch: got %d want %d", gotIdx, item.idx))
						return
					}
					tr.doneBytesAtomic.Add(int64(item.origLen))
				}
			}()

			for {
				select {
				case <-runCtx.Done():
					close(inflightCh)
					ackWG.Wait()
					return
				case pc, ok := <-readyCh:
					if !ok {
						close(inflightCh)
						ackWG.Wait()
						return
					}
					select {
					case <-runCtx.Done():
						close(inflightCh)
						ackWG.Wait()
						return
					case inflightCh <- inflightChunk{idx: pc.idx, origLen: pc.origLen}:
					}

					// Send chunk header: [1B kind=1][4B idx][1B codec][4B payloadLen]
					var hdr [10]byte
					hdr[0] = 0x01
					binary.BigEndian.PutUint32(hdr[1:5], pc.idx)
					hdr[5] = pc.codec
					binary.BigEndian.PutUint32(hdr[6:10], uint32(len(pc.payload)))
					if err := stream.WriteFrame(hdr[:]); err != nil {
						setErr(err)
						close(inflightCh)
						ackWG.Wait()
						return
					}
					tr.wireBytesAtomic.Add(int64(len(hdr)))

					// Stream payload in 256 KiB frames paced by Game-First ScavengerGuard.
					for off := 0; off < len(pc.payload); off += tcpFrameSliceSize {
						end := off + tcpFrameSliceSize
						if end > len(pc.payload) {
							end = len(pc.payload)
						}
						slice := pc.payload[off:end]
						if _, err := m.guard.WaitBudget(runCtx, peerID, len(slice), gameGuard); err != nil {
							setErr(err)
							close(inflightCh)
							ackWG.Wait()
							return
						}
						if err := stream.WriteFrame(slice); err != nil {
							setErr(err)
							close(inflightCh)
							ackWG.Wait()
							return
						}
						tr.wireBytesAtomic.Add(int64(len(slice)))
					}
				}
			}
		}(st)
	}
	wg.Wait()
	return firstErr
}

func (m *Manager) sendChunksBBRUDP(
	ctx context.Context,
	tr *activeTransfer,
	f *os.File,
	missing []uint32,
	enableCompress bool,
	gameGuard bool,
) error {
	peerID := tr.snap.PeerID
	initRTT := 40 * time.Millisecond
	if snap, ok := m.carrier.PeerSnapshot(peerID); ok && snap.RTTMs > 0 {
		initRTT = time.Duration(snap.RTTMs * float64(time.Millisecond))
	}
	bbr := NewUserSpaceBBR(initRTT)
	rawBuf := make([]byte, 0)

	for _, idx := range missing {
		if int(idx) >= len(tr.chunks) {
			continue
		}
		cm := tr.chunks[idx]
		if cap(rawBuf) < int(cm.Length) {
			rawBuf = make([]byte, cm.Length)
		}
		raw := rawBuf[:cm.Length]
		if _, err := f.ReadAt(raw, cm.Offset); err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		if sha256.Sum256(raw) != cm.Hash {
			return fmt.Errorf("源文件在传输过程中发生变动（块 #%d 校验不一致），已中止以防损坏", idx)
		}
		payload, codec := CompressSmart(raw, enableCompress)
		if len(payload) < len(raw) {
			tr.compSavedAtomic.Add(int64(len(raw) - len(payload)))
		}
		if err := m.sendChunkBBRUDP(ctx, peerID, tr.key, idx, codec, payload, bbr, tr.udpAckCh, gameGuard, func(n int) {
			tr.wireBytesAtomic.Add(int64(n))
		}); err != nil {
			return err
		}
		tr.doneBytesAtomic.Add(int64(cm.Length))
	}
	return nil
}

func (m *Manager) handleIncomingBulkStream(peerID, transferID string, _ uint8, stream BulkStream) {
	defer stream.Close()

	// Wait briefly if control accept is still finalizing transfer setup; reject unaccepted transfers.
	var tr *activeTransfer
	for i := 0; i < 30; i++ {
		m.mu.RLock()
		tr = m.transfers[transferID]
		m.mu.RUnlock()
		if tr != nil {
			tr.mu.Lock()
			st := tr.snap.State
			tr.mu.Unlock()
			if st == "transferring" {
				break
			}
			if st != "preparing" {
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if tr == nil || tr.snap.PeerID != peerID {
		return
	}

	tr.mu.Lock()
	if tr.snap.State != "transferring" {
		tr.mu.Unlock()
		return
	}
	if tr.snap.ActiveEngine == "negotiating" || tr.snap.ActiveEngine == "" {
		tr.snap.ActiveEngine = "multi_tcp"
	}
	tr.mu.Unlock()

	for {
		hdr, err := stream.ReadFrame(64)
		if err != nil {
			return
		}
		if len(hdr) < 10 || hdr[0] != 0x01 {
			return
		}
		idx := binary.BigEndian.Uint32(hdr[1:5])
		codec := hdr[5]
		payloadLen := int(binary.BigEndian.Uint32(hdr[6:10]))
		if payloadLen <= 0 || payloadLen > DefaultMaxChunk+65536 {
			return
		}

		payload := make([]byte, 0, payloadLen)
		for len(payload) < payloadLen {
			part, err := stream.ReadFrame(tcpFrameSliceSize + 64)
			if err != nil {
				return
			}
			payload = append(payload, part...)
			tr.wireBytesAtomic.Add(int64(len(part)))
		}
		if len(payload) > payloadLen {
			payload = payload[:payloadLen]
		}

		if err := m.commitReceivedChunk(tr, idx, codec, payload); err != nil {
			var nack [5]byte
			nack[0] = 0
			binary.BigEndian.PutUint32(nack[1:5], idx)
			_ = stream.WriteFrame(nack[:])
			return
		}
		var ack [5]byte
		ack[0] = 1
		binary.BigEndian.PutUint32(ack[1:5], idx)
		if err := stream.WriteFrame(ack[:]); err != nil {
			return
		}
	}
}

func (m *Manager) handleDatagram(peerID string, body []byte) {
	if len(body) < bbrDataHdrLen {
		return
	}
	kind := body[0]
	if kind == bbrKindAck {
		ack, ok := decodeBBRAck(body)
		if !ok {
			return
		}
		m.mu.RLock()
		tr := m.byKey[ack.transferKey]
		m.mu.RUnlock()
		if tr != nil {
			select {
			case tr.udpAckCh <- ack:
			default:
			}
		}
		return
	}

	if kind != bbrKindData && kind != bbrKindParity {
		return
	}
	var key [16]byte
	copy(key[:], body[1:17])
	chunkIdx := binary.BigEndian.Uint32(body[17:21])
	shardIdx := int(binary.BigEndian.Uint16(body[21:23]))
	totalShards := int(binary.BigEndian.Uint16(body[23:25]))
	codec := body[25]
	payLen := int(binary.BigEndian.Uint16(body[26:28]))
	if totalShards <= 0 || bbrDataHdrLen+payLen > len(body) {
		return
	}
	payload := body[bbrDataHdrLen : bbrDataHdrLen+payLen]

	m.mu.RLock()
	tr := m.byKey[key]
	m.mu.RUnlock()
	if tr == nil || tr.snap.PeerID != peerID {
		return
	}

	tr.mu.Lock()
	if tr.snap.State != "transferring" {
		tr.mu.Unlock()
		return
	}
	tr.wireBytesAtomic.Add(int64(len(body)))
	if tr.snap.ActiveEngine == "negotiating" || tr.snap.ActiveEngine == "" {
		tr.snap.ActiveEngine = "bbr_udp+fec"
	}
	if tr.writtenChunks[chunkIdx] {
		tr.mu.Unlock()
		ack := bbrAckPacket{transferKey: key, chunkIndex: chunkIdx, complete: true}
		_ = m.carrier.SendBulkDatagram(peerID, encodeBBRAck(ack))
		return
	}
	asm := tr.udpAssemblers[chunkIdx]
	if asm == nil {
		asm = newUDPChunkAssembler(chunkIdx, totalShards, codec)
		tr.udpAssemblers[chunkIdx] = asm
	}
	tr.mu.Unlock()

	reasm, outCodec, justDone, shouldAck := asm.ingest(kind, shardIdx, payload)
	if justDone {
		if err := m.commitReceivedChunk(tr, chunkIdx, outCodec, reasm); err != nil {
			m.log.Warn("BBR-UDP chunk verify failed; dropping assembler for retry", "id", tr.snap.ID, "chunk", chunkIdx, "err", err)
			tr.mu.Lock()
			delete(tr.udpAssemblers, chunkIdx)
			tr.mu.Unlock()
			return
		}
		tr.mu.Lock()
		delete(tr.udpAssemblers, chunkIdx)
		tr.mu.Unlock()
		ack := bbrAckPacket{transferKey: key, chunkIndex: chunkIdx, complete: true}
		_ = m.carrier.SendBulkDatagram(peerID, encodeBBRAck(ack))
		return
	}
	if shouldAck {
		ack := asm.snapshotAck(key, false)
		_ = m.carrier.SendBulkDatagram(peerID, encodeBBRAck(ack))
	}
}

func (m *Manager) commitReceivedChunk(tr *activeTransfer, idx uint32, codec uint8, wirePayload []byte) error {
	tr.mu.Lock()
	if int(idx) >= len(tr.chunks) {
		tr.mu.Unlock()
		return fmt.Errorf("invalid chunk index %d", idx)
	}
	if tr.writtenChunks[idx] {
		tr.mu.Unlock()
		return nil
	}
	cm := tr.chunks[idx]
	tr.mu.Unlock()

	raw, err := DecompressSmart(wirePayload, codec, int(cm.Length))
	if err != nil {
		return err
	}
	if uint32(len(raw)) != cm.Length {
		return fmt.Errorf("chunk %d length mismatch: got %d want %d", idx, len(raw), cm.Length)
	}
	if sha256.Sum256(raw) != cm.Hash {
		return fmt.Errorf("chunk %d SHA-256 mismatch", idx)
	}
	if len(wirePayload) < len(raw) {
		tr.compSavedAtomic.Add(int64(len(raw) - len(wirePayload)))
	}

	tr.fileWriteMu.Lock()
	if tr.partFile != nil {
		_, err = tr.partFile.WriteAt(raw, cm.Offset)
	}
	tr.fileWriteMu.Unlock()
	if err != nil {
		return err
	}

	tr.mu.Lock()
	if !tr.writtenChunks[idx] {
		tr.writtenChunks[idx] = true
		tr.doneBytesAtomic.Add(int64(cm.Length))
	}
	startFinalize := len(tr.writtenChunks) == len(tr.chunks) && !tr.finalized
	if startFinalize {
		tr.finalized = true
	}
	tr.mu.Unlock()

	if startFinalize {
		go m.finalizeReceive(tr)
	}
	return nil
}

// finalizeReceive performs Tier-2 whole-file on-disk SHA-256 + exact-size verification
// BEFORE atomically renaming .v6part to the final destination filename.
func (m *Manager) finalizeReceive(tr *activeTransfer) {
	tr.mu.Lock()
	if tr.snap.State == "completed" || tr.snap.State == "failed" || tr.snap.State == "canceled" {
		tr.mu.Unlock()
		return
	}
	tr.snap.State = "verifying"
	partPath := tr.partPath
	finalPath := tr.finalPath
	peerID := tr.snap.PeerID
	tid := tr.snap.ID
	expectedSHA := tr.snap.FileSHA256
	expectedBytes := tr.snap.TotalBytes
	tr.mu.Unlock()
	m.notify()

	sendDoneReliably := func(msg ctrlEnvelope) {
		_ = m.sendCtrl(peerID, msg)
		go func() {
			for attempt := 0; attempt < 6; attempt++ {
				select {
				case <-tr.doneConfirmCh:
					return
				case <-time.After(250 * time.Millisecond):
				}
				_ = m.sendCtrl(peerID, msg)
			}
		}()
	}

	failVerify := func(errMsg string, removeCorruptPart bool) {
		tr.fileWriteMu.Lock()
		if tr.partFile != nil {
			_ = tr.partFile.Close()
			tr.partFile = nil
		}
		tr.fileWriteMu.Unlock()
		if removeCorruptPart {
			_ = os.Remove(partPath)
		}
		tr.mu.Lock()
		tr.snap.State = "failed"
		tr.snap.Error = errMsg
		tr.snap.FinishedAt = time.Now()
		tr.mu.Unlock()
		sendDoneReliably(ctrlEnvelope{Type: "done", TransferID: tid, Error: errMsg})
		m.log.Error("filedrop whole-file integrity verification failed", "id", tid, "err", errMsg)
		m.notify()
	}

	// Flush to storage, re-read the entire .v6part file from disk, and verify exact size + whole-file SHA-256.
	var actualSHA string
	var actualBytes int64
	var verifyErr error
	tr.fileWriteMu.Lock()
	if tr.partFile != nil {
		_ = tr.partFile.Sync()
		if _, err := tr.partFile.Seek(0, io.SeekStart); err != nil {
			verifyErr = err
		} else {
			h := sha256.New()
			actualBytes, verifyErr = io.Copy(h, tr.partFile)
			if verifyErr == nil {
				actualSHA = hex.EncodeToString(h.Sum(nil))
			}
		}
		_ = tr.partFile.Close()
		tr.partFile = nil
	} else {
		f, err := os.Open(partPath)
		if err != nil {
			verifyErr = err
		} else {
			h := sha256.New()
			actualBytes, verifyErr = io.Copy(h, f)
			if verifyErr == nil {
				actualSHA = hex.EncodeToString(h.Sum(nil))
			}
			_ = f.Close()
		}
	}
	tr.fileWriteMu.Unlock()

	if verifyErr != nil {
		failVerify(fmt.Sprintf("落盘后读取校验失败: %v", verifyErr), false)
		return
	}
	if actualBytes != expectedBytes {
		failVerify(fmt.Sprintf("整文件大小校验失败（实际 %d 字节，预期 %d 字节），已拦截损坏文件", actualBytes, expectedBytes), true)
		return
	}
	if expectedSHA != "" && actualSHA != expectedSHA {
		failVerify(fmt.Sprintf("整文件 SHA-256 完整性校验失败（实际=%s 预期=%s），已拦截损坏文件", actualSHA[:12], expectedSHA[:12]), true)
		return
	}

	// Resolve filename collision cleanly without overwriting existing files unless exact resume target.
	target := uniqueSavePath(finalPath)
	if err := os.Rename(partPath, target); err != nil {
		failVerify(err.Error(), false)
		return
	}

	tr.mu.Lock()
	tr.snap.FilePath = target
	tr.snap.FileSHA256 = actualSHA
	tr.snap.Verified = true
	tr.snap.State = "completed"
	tr.snap.FinishedAt = time.Now()
	tr.mu.Unlock()

	// Index newly received file asynchronously into BasisStore for future FastCDC dedup.
	go m.basis.IndexFile(target)

	sendDoneReliably(ctrlEnvelope{
		Type:       "done",
		TransferID: tid,
		FileSHA256: actualSHA,
		Verified:   true,
	})
	m.log.Info("filedrop receive verified & completed",
		"id", tid, "path", target, "sha256", actualSHA[:16], "engine", tr.snap.ActiveEngine,
		"total", expectedBytes, "wire", tr.wireBytesAtomic.Load(),
		"dedup", tr.dedupBytesAtomic.Load(), "comp_saved", tr.compSavedAtomic.Load())
	m.notify()
}

func (m *Manager) handleControl(peerID string, body []byte) {
	var msg ctrlEnvelope
	if err := json.Unmarshal(body, &msg); err != nil || msg.TransferID == "" {
		return
	}
	switch msg.Type {
	case "offer_start":
		m.handleOfferStart(peerID, msg)
	case "offer_batch":
		m.handleOfferBatch(peerID, msg)
	case "batch_ack":
		m.mu.RLock()
		tr := m.transfers[msg.TransferID]
		m.mu.RUnlock()
		if tr != nil {
			select {
			case tr.batchAckCh <- msg.BatchIndex:
			default:
			}
		}
	case "accept_ack":
		m.mu.RLock()
		tr := m.transfers[msg.TransferID]
		m.mu.RUnlock()
		if tr != nil && tr.acceptAckCh != nil {
			select {
			case tr.acceptAckCh <- struct{}{}:
			default:
			}
		}
	case "accept":
		m.mu.RLock()
		tr := m.transfers[msg.TransferID]
		m.mu.RUnlock()
		if tr != nil {
			select {
			case tr.acceptCh <- msg:
			default:
			}
			_ = m.sendCtrl(peerID, ctrlEnvelope{Type: "accept_ack", TransferID: msg.TransferID})
		}
	case "done_ack":
		m.mu.RLock()
		tr := m.transfers[msg.TransferID]
		m.mu.RUnlock()
		if tr != nil && tr.doneConfirmCh != nil {
			select {
			case tr.doneConfirmCh <- struct{}{}:
			default:
			}
		}
	case "done":
		m.mu.RLock()
		tr := m.transfers[msg.TransferID]
		m.mu.RUnlock()
		if tr != nil {
			select {
			case tr.doneAckCh <- msg:
			default:
			}
			_ = m.sendCtrl(peerID, ctrlEnvelope{Type: "done_ack", TransferID: msg.TransferID})
		}
	case "cancel":
		m.mu.RLock()
		tr := m.transfers[msg.TransferID]
		m.mu.RUnlock()
		if tr != nil {
			tr.mu.Lock()
			if tr.snap.State != "completed" {
				tr.snap.State = "canceled"
				tr.snap.FinishedAt = time.Now()
			}
			cancel := tr.cancel
			tr.mu.Unlock()
			if cancel != nil {
				cancel()
			}
			tr.fileWriteMu.Lock()
			if tr.partFile != nil {
				_ = tr.partFile.Close()
				tr.partFile = nil
			}
			tr.fileWriteMu.Unlock()
			m.notify()
		}
	}
}

func (m *Manager) handleOfferStart(peerID string, msg ctrlEnvelope) {
	if msg.TotalChunks <= 0 || msg.TotalBytes <= 0 {
		return
	}
	safeName := sanitizeFileName(msg.FileName)
	saveDir := m.Config().SaveDir
	if saveDir == "" {
		saveDir = "."
	}
	_ = os.MkdirAll(saveDir, 0o755)

	peerName := peerID
	if snap, ok := m.carrier.PeerSnapshot(peerID); ok && snap.Name != "" {
		peerName = snap.Name
	}

	m.mu.Lock()
	tr, exists := m.transfers[msg.TransferID]
	if !exists {
		now := time.Now()
		_, cancel := context.WithCancel(context.Background())
		tr = &activeTransfer{
			key: makeTransferKey(msg.TransferID),
			snap: TransferSnapshot{
				ID:             msg.TransferID,
				Direction:      "recv",
				PeerID:         peerID,
				PeerName:       peerName,
				FileName:       safeName,
				TotalBytes:     msg.TotalBytes,
				TransportMode:  msg.Mode,
				ActiveEngine:   "negotiating",
				Streams:        msg.Streams,
				EnableDedup:    msg.EnableDedup,
				EnableCompress: msg.EnableCompress,
				FileSHA256:     msg.FileSHA256,
				State:          "offering",
				StartedAt:      now,
			},
			cancel:            cancel,
			chunks:            make([]ChunkMeta, msg.TotalChunks),
			chunksReceivedMap: make(map[int]bool),
			batchesTotal:      (msg.TotalChunks + manifestBatchSize - 1) / manifestBatchSize,
			finalPath:         filepath.Join(saveDir, safeName),
			partPath:          filepath.Join(saveDir, safeName+".v6part"),
			acceptAckCh:       make(chan struct{}, 2),
			doneConfirmCh:     make(chan struct{}, 2),
			udpAssemblers:     make(map[uint32]*udpChunkAssembler),
			writtenChunks:     make(map[uint32]bool),
			lastSpeedAt:       now,
		}
		m.transfers[msg.TransferID] = tr
		m.byKey[tr.key] = tr
	}
	m.mu.Unlock()
	_ = m.sendCtrl(peerID, ctrlEnvelope{Type: "batch_ack", TransferID: msg.TransferID, BatchIndex: -1})
	m.notify()
}

func (m *Manager) handleOfferBatch(peerID string, msg ctrlEnvelope) {
	m.mu.RLock()
	tr := m.transfers[msg.TransferID]
	m.mu.RUnlock()
	if tr == nil || tr.snap.PeerID != peerID {
		return
	}

	readyToAccept := false
	tr.mu.Lock()
	if !tr.chunksReceivedMap[msg.BatchIndex] {
		tr.chunksReceivedMap[msg.BatchIndex] = true
		for _, c := range msg.Chunks {
			if int(c.Index) < len(tr.chunks) {
				tr.chunks[c.Index] = c
			}
		}
		tr.batchesGot++
		if tr.batchesGot == tr.batchesTotal {
			readyToAccept = true
		}
	}
	tr.mu.Unlock()

	_ = m.sendCtrl(peerID, ctrlEnvelope{Type: "batch_ack", TransferID: msg.TransferID, BatchIndex: msg.BatchIndex})
	if readyToAccept {
		if m.Config().RequireConfirm {
			tr.mu.Lock()
			if tr.snap.State == "offering" {
				tr.snap.State = "pending_accept"
			}
			tr.mu.Unlock()
			m.notify()
			return
		}
		go m.prepareReceiveAndAccept(tr)
	}
}

func (m *Manager) prepareReceiveAndAccept(tr *activeTransfer) {
	cfg := m.Config()
	tr.mu.Lock()
	allowDedup := tr.snap.EnableDedup && cfg.EnableDedup
	partPath := tr.partPath
	chunks := tr.chunks
	totalBytes := tr.snap.TotalBytes
	peerID := tr.snap.PeerID
	tid := tr.snap.ID
	tr.mu.Unlock()

	if allowDedup {
		m.basis.RefreshDir(cfg.SaveDir)
	}
	var existingSize int64
	if st, err := os.Stat(partPath); err == nil {
		existingSize = st.Size()
	}
	f, err := os.OpenFile(partPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		_ = m.sendCtrl(peerID, ctrlEnvelope{Type: "accept", TransferID: tid, Error: err.Error()})
		return
	}
	if existingSize < totalBytes {
		_ = f.Truncate(totalBytes)
	}

	missing, savedBytes := m.basis.ReconstructLocalMatches(f, existingSize, chunks, allowDedup)
	missingSet := make(map[uint32]bool, len(missing))
	for _, idx := range missing {
		missingSet[idx] = true
	}

	tr.fileWriteMu.Lock()
	tr.partFile = f
	tr.fileWriteMu.Unlock()

	tr.mu.Lock()
	for _, c := range chunks {
		if !missingSet[c.Index] {
			tr.writtenChunks[c.Index] = true
		}
	}
	tr.dedupBytesAtomic.Store(savedBytes)
	tr.doneBytesAtomic.Store(savedBytes)
	nowRx := time.Now()
	tr.snap.State = "transferring"
	tr.transferStartAt = nowRx
	tr.lastSpeedAt = nowRx
	tr.lastDoneForSpeed = savedBytes
	tr.mu.Unlock()

	encodedMissing := encodeUint32List(missing)
	acceptMsg := ctrlEnvelope{
		Type:       "accept",
		TransferID: tid,
		MissingB64: encodedMissing,
		DedupBytes: savedBytes,
	}
	_ = m.sendCtrl(peerID, acceptMsg)

	if len(missing) == 0 {
		tr.mu.Lock()
		tr.snap.ActiveEngine = "instant_dedup"
		tr.finalized = true
		tr.mu.Unlock()
		go m.finalizeReceive(tr)
		return
	}
	m.notify()

	// Reliably retransmit accept if the first UDP control packet was dropped before data begins.
	go func() {
		for attempt := 0; attempt < 8; attempt++ {
			select {
			case <-tr.acceptAckCh:
				return
			case <-time.After(300 * time.Millisecond):
			}
			if tr.wireBytesAtomic.Load() > 0 {
				return
			}
			tr.mu.Lock()
			st := tr.snap.State
			tr.mu.Unlock()
			if st != "transferring" {
				return
			}
			_ = m.sendCtrl(peerID, acceptMsg)
		}
	}()
}

func (m *Manager) sendCtrl(peerID string, msg ctrlEnvelope) error {
	b, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	return m.carrier.SendBulkControl(peerID, b)
}

func (m *Manager) sendCtrlWithAck(ctx context.Context, peerID string, msg ctrlEnvelope, ackCh <-chan int, wantIdx int) error {
	for attempt := 0; attempt < 15; attempt++ {
		if err := m.sendCtrl(peerID, msg); err != nil {
			if attempt == 14 {
				return err
			}
		}
		timer := time.NewTimer(220 * time.Millisecond)
		for {
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case got := <-ackCh:
				if got == wantIdx {
					timer.Stop()
					return nil
				}
			case <-timer.C:
				goto retry
			}
		}
	retry:
	}
	return fmt.Errorf("control message %s timed out waiting for peer ack", msg.Type)
}

func encodeUint32List(list []uint32) string {
	if len(list) == 0 {
		return ""
	}
	raw := make([]byte, len(list)*4)
	for i, v := range list {
		binary.BigEndian.PutUint32(raw[i*4:i*4+4], v)
	}
	var buf bytes.Buffer
	fw, _ := flate.NewWriter(&buf, flate.BestSpeed)
	_, _ = fw.Write(raw)
	_ = fw.Close()
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

func decodeUint32List(b64 string) ([]uint32, error) {
	if b64 == "" {
		return nil, nil
	}
	comp, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, err
	}
	fr := flate.NewReader(bytes.NewReader(comp))
	defer fr.Close()
	raw, err := io.ReadAll(io.LimitReader(fr, 16*1024*1024))
	if err != nil {
		return nil, err
	}
	if len(raw)%4 != 0 {
		return nil, errors.New("corrupt missing-chunk index payload")
	}
	out := make([]uint32, len(raw)/4)
	for i := range out {
		out[i] = binary.BigEndian.Uint32(raw[i*4 : i*4+4])
	}
	return out, nil
}

func sanitizeFileName(name string) string {
	base := filepath.Base(strings.TrimSpace(name))
	if base == "" || base == "." || base == ".." || base == string(filepath.Separator) {
		return fmt.Sprintf("v6drop_%d.bin", time.Now().Unix())
	}
	repl := strings.NewReplacer(":", "_", "*", "_", "?", "_", "\"", "_", "<", "_", ">", "_", "|", "_")
	return repl.Replace(base)
}

func uniqueSavePath(path string) string {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return path
	}
	ext := filepath.Ext(path)
	stem := strings.TrimSuffix(path, ext)
	for i := 1; i < 1000; i++ {
		cand := fmt.Sprintf("%s (%d)%s", stem, i, ext)
		if _, err := os.Stat(cand); os.IsNotExist(err) {
			return cand
		}
	}
	return fmt.Sprintf("%s_%d%s", stem, time.Now().Unix(), ext)
}
