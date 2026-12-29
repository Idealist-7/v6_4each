package filedrop

import (
	"context"
	"sync"
	"time"
)

const (
	scavengerSampleInterval = 180 * time.Millisecond
	scavengerGameActiveWin  = 2500 * time.Millisecond
	scavengerHighDeltaMs    = 15.0
	scavengerLowDeltaMs     = 8.0
	scavengerMinBps         = 256 * 1024        // 256 KiB/s floor while actively yielding to game traffic
	scavengerInitialCapBps  = 2 * 1024 * 1024   // 2 MiB/s initial throttle step on ΔRTT spike
	scavengerRampStepBps    = 512 * 1024        // +512 KiB/s additive recovery when ΔRTT settles
	scavengerUnlimitedBps   = 64 * 1024 * 1024  // >= 64 MiB/s clears throttle back to unlimited
)

type peerGuardState struct {
	lastSample time.Time
	baseRTTMs  float64
	lastDelta  float64
	limitBps   float64
	throttled  bool
	nextSendAt time.Time
}

// ScavengerGuard implements LEDBAT-inspired ΔRTT game-first backoff: when Track-A virtual NIC
// carries live game traffic and peer RTT inflates above baseline, Track-B bulk transfer smoothly
// paces down so ISP/hotspot uplink bufferbloat never spikes multiplayer ping.
type ScavengerGuard struct {
	mu      sync.Mutex
	carrier BulkCarrier
	peers   map[string]*peerGuardState
}

// NewScavengerGuard constructs a Game-First ΔRTT pacer backed by carrier snapshots.
func NewScavengerGuard(carrier BulkCarrier) *ScavengerGuard {
	return &ScavengerGuard{
		carrier: carrier,
		peers:   make(map[string]*peerGuardState),
	}
}

// WaitBudget enforces game-first pacing if enabled and active game traffic experiences RTT inflation.
// Returns whether the transfer is currently throttled by Game-First guard.
func (g *ScavengerGuard) WaitBudget(ctx context.Context, peerID string, bytes int, enabled bool) (bool, error) {
	if !enabled || g == nil || g.carrier == nil || bytes <= 0 {
		return false, nil
	}
	now := time.Now()
	g.mu.Lock()
	st := g.peers[peerID]
	if st == nil {
		st = &peerGuardState{}
		g.peers[peerID] = st
	}
	needSample := st.lastSample.IsZero() || now.Sub(st.lastSample) >= scavengerSampleInterval
	if needSample {
		st.lastSample = now
	}
	g.mu.Unlock()

	if needSample {
		if snap, ok := g.carrier.PeerSnapshot(peerID); ok {
			g.updatePeerSample(peerID, snap, now)
		}
	}

	g.mu.Lock()
	st = g.peers[peerID]
	throttled := st.throttled
	limit := st.limitBps
	var sleepDur time.Duration
	if throttled && limit > 0 {
		dur := time.Duration(float64(bytes) / limit * float64(time.Second))
		if dur > 250*time.Millisecond {
			dur = 250 * time.Millisecond
		}
		if st.nextSendAt.Before(now) {
			st.nextSendAt = now
		}
		st.nextSendAt = st.nextSendAt.Add(dur)
		sleepDur = st.nextSendAt.Sub(now)
	}
	g.mu.Unlock()

	if sleepDur <= 0 {
		return throttled, nil
	}
	t := time.NewTimer(sleepDur)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return throttled, ctx.Err()
	case <-t.C:
		return throttled, nil
	}
}

func (g *ScavengerGuard) updatePeerSample(peerID string, snap PeerLinkSnapshot, now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	st := g.peers[peerID]
	if st == nil {
		st = &peerGuardState{}
		g.peers[peerID] = st
	}
	if snap.RTTMs > 0 {
		if st.baseRTTMs == 0 || snap.RTTMs < st.baseRTTMs {
			st.baseRTTMs = snap.RTTMs
		} else {
			// Gentle upward drift prevents stale ancient minRTT from locking forever after route shifts.
			st.baseRTTMs = st.baseRTTMs*0.995 + snap.RTTMs*0.005
		}
		st.lastDelta = snap.RTTMs - st.baseRTTMs
	}

	gameActive := !snap.LastGameTxAt.IsZero() && now.Sub(snap.LastGameTxAt) <= scavengerGameActiveWin
	if !gameActive {
		st.throttled = false
		st.limitBps = 0
		return
	}

	if st.lastDelta > scavengerHighDeltaMs {
		st.throttled = true
		if st.limitBps <= 0 {
			st.limitBps = scavengerInitialCapBps
		} else {
			st.limitBps *= 0.65
			if st.limitBps < scavengerMinBps {
				st.limitBps = scavengerMinBps
			}
		}
		return
	}
	if st.throttled && st.lastDelta < scavengerLowDeltaMs {
		st.limitBps += scavengerRampStepBps
		if st.limitBps >= scavengerUnlimitedBps {
			st.throttled = false
			st.limitBps = 0
		}
	}
}

// IsThrottled reports whether Game-First guard is currently throttling transfers to peerID.
func (g *ScavengerGuard) IsThrottled(peerID string) bool {
	if g == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if st := g.peers[peerID]; st != nil {
		return st.throttled
	}
	return false
}

// UserSpaceBBR implements delivery-rate + minRTT pacing for the BBR-UDP bulk transport.
// Unlike loss-based TCP CUBIC, it ignores isolated 1%-5% ISP/cellular random policing drops
// and paces smoothly at estimated bottleneck bandwidth unless real queueing delay inflates.
type UserSpaceBBR struct {
	mu           sync.Mutex
	inStartup    bool
	btlBwBps     float64 // Estimated bottleneck delivery bandwidth (bytes/sec)
	minRTT       time.Duration
	lastRTT      time.Duration
	cycleIdx     int
	lastCycleAt  time.Time
	stalledProbe int
	nextPaceAt   time.Time
}

var bbrProbeBWGains = [8]float64{1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0}

// NewUserSpaceBBR creates a BBR pacer initialized with safe domestic broadband/5G estimates.
func NewUserSpaceBBR(initialRTT time.Duration) *UserSpaceBBR {
	if initialRTT <= 0 || initialRTT > 500*time.Millisecond {
		initialRTT = 40 * time.Millisecond
	}
	return &UserSpaceBBR{
		inStartup:   true,
		btlBwBps:    4 * 1024 * 1024, // Start probing at 4 MiB/s
		minRTT:      initialRTT,
		lastRTT:     initialRTT,
		lastCycleAt: time.Now(),
	}
}

// OnDelivery updates BBR bandwidth and minRTT estimates from receiver ACK samples.
func (b *UserSpaceBBR) OnDelivery(deliveredBytes int64, window time.Duration, rtt time.Duration, lossRate float64) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if rtt > 0 && rtt < 2*time.Second {
		b.lastRTT = rtt
		if b.minRTT == 0 || rtt < b.minRTT {
			b.minRTT = rtt
		}
	}
	if deliveredBytes > 0 && window > 0 {
		rate := float64(deliveredBytes) / window.Seconds()
		if rate > b.btlBwBps {
			b.btlBwBps = rate
			b.stalledProbe = 0
		} else if b.inStartup {
			b.stalledProbe++
			if b.stalledProbe >= 3 {
				b.inStartup = false
			}
		} else {
			// Gentle decay so rate adapts down if true hotspot uplink shrinks.
			b.btlBwBps = b.btlBwBps*0.85 + rate*0.15
		}
	}

	// Only cut rate on severe congestion (sustained >15% loss or severe queue inflation),
	// deliberately ignoring isolated 1%-5% ISP/wireless random drops!
	if lossRate > 0.15 {
		b.btlBwBps *= 0.80
		b.inStartup = false
	}
	if b.btlBwBps < 256*1024 {
		b.btlBwBps = 256 * 1024
	}
	if b.btlBwBps > 200*1024*1024 {
		b.btlBwBps = 200 * 1024 * 1024
	}

	now := time.Now()
	cycleDur := b.minRTT
	if cycleDur < 20*time.Millisecond {
		cycleDur = 20 * time.Millisecond
	}
	if now.Sub(b.lastCycleAt) >= cycleDur {
		b.cycleIdx = (b.cycleIdx + 1) % len(bbrProbeBWGains)
		b.lastCycleAt = now
	}
}

// CurrentRateBps returns the active paced sending rate (btlBw * pacing_gain).
func (b *UserSpaceBBR) CurrentRateBps() float64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	gain := 1.0
	if b.inStartup {
		gain = 2.0
	} else {
		gain = bbrProbeBWGains[b.cycleIdx]
	}
	// If queueing RTT inflates > 1.35x minRTT, damp gain gently to drain bufferbloat.
	if b.minRTT > 0 && b.lastRTT > (b.minRTT*135)/100 && gain > 0.85 {
		gain = 0.85
	}
	return b.btlBwBps * gain
}

// WaitPace sleeps just enough to emit pktBytes smoothly at CurrentRateBps().
func (b *UserSpaceBBR) WaitPace(ctx context.Context, pktBytes int) error {
	rate := b.CurrentRateBps()
	if rate <= 0 || pktBytes <= 0 {
		return nil
	}
	now := time.Now()
	dur := time.Duration(float64(pktBytes) / rate * float64(time.Second))

	b.mu.Lock()
	if b.nextPaceAt.Before(now) {
		b.nextPaceAt = now
	}
	b.nextPaceAt = b.nextPaceAt.Add(dur)
	wait := b.nextPaceAt.Sub(now)
	b.mu.Unlock()

	if wait < 500*time.Microsecond {
		return nil
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
