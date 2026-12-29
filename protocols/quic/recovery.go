package quic

import (
	"math"
	"sort"
	"time"
)

const (
	kInitialRTT  = 333 * time.Millisecond
	kGranularity = 1 * time.Millisecond
)

// rttEstimator implements RFC 9002 §5 RTT estimation and §6.2 PTO computation.
type rttEstimator struct {
	hasSample   bool
	minRTT      time.Duration
	smoothedRTT time.Duration
	rttVar      time.Duration
	latestRTT   time.Duration
	maxAckDelay time.Duration
	ptoCount    uint32
}

func newRTTEstimator() *rttEstimator {
	return &rttEstimator{
		smoothedRTT: kInitialRTT,
		rttVar:      kInitialRTT / 2,
		maxAckDelay: 25 * time.Millisecond,
	}
}

func (r *rttEstimator) update(latest, ackDelay time.Duration, handshakeConfirmed bool) {
	if latest <= 0 {
		latest = time.Microsecond
	}
	r.latestRTT = latest
	if !r.hasSample {
		r.hasSample = true
		r.minRTT = latest
		r.smoothedRTT = latest
		r.rttVar = latest / 2
		return
	}
	if latest < r.minRTT {
		r.minRTT = latest
	}
	if handshakeConfirmed && ackDelay > r.maxAckDelay {
		ackDelay = r.maxAckDelay
	}
	adjusted := latest
	if latest >= r.minRTT+ackDelay {
		adjusted = latest - ackDelay
	}
	diff := r.smoothedRTT - adjusted
	if diff < 0 {
		diff = -diff
	}
	r.rttVar = (3*r.rttVar + diff) / 4
	r.smoothedRTT = (7*r.smoothedRTT + adjusted) / 8
}

// pto computes the current Probe Timeout duration for level (RFC 9002 §6.2.1).
func (r *rttEstimator) pto(level EncLevel) time.Duration {
	v := 4 * r.rttVar
	if v < kGranularity {
		v = kGranularity
	}
	base := r.smoothedRTT + v
	if level == EncApplication {
		base += r.maxAckDelay
	}
	mult := uint32(1)
	if r.ptoCount > 0 {
		if r.ptoCount > 5 {
			mult = 32
		} else {
			mult = 1 << r.ptoCount
		}
	}
	d := base * time.Duration(mult)
	if d < 50*time.Millisecond {
		d = 50 * time.Millisecond // avoid busy loops on loopback
	}
	if d > 5*time.Second {
		d = 5 * time.Second
	}
	return d
}

func (r *rttEstimator) rttMs() float64 {
	if !r.hasSample {
		return 0
	}
	return math.Round(float64(r.smoothedRTT.Microseconds())/10.0) / 100.0
}

type pnRange struct {
	low  uint64
	high uint64
}

// ackTracker tracks received packet numbers in one PN space and builds ACK frames.
type ackTracker struct {
	ranges            []pnRange // sorted ascending, disjoint, non-adjacent
	largestRecv       int64
	largestRecvAt     time.Time
	ackElicitingCount int
	needImmediateAck  bool
	seen              map[uint64]struct{}
}

func newAckTracker() *ackTracker {
	return &ackTracker{
		largestRecv: -1,
		seen:        make(map[uint64]struct{}),
	}
}

func (a *ackTracker) isDuplicate(pn uint64) bool {
	_, ok := a.seen[pn]
	return ok
}

func (a *ackTracker) record(pn uint64, ackEliciting bool, now time.Time) {
	a.seen[pn] = struct{}{}
	if len(a.seen) > 4096 {
		// Prune old PNs well below largestRecv to cap memory.
		cutoff := uint64(0)
		if a.largestRecv > 2048 {
			cutoff = uint64(a.largestRecv - 2048)
		}
		for k := range a.seen {
			if k < cutoff {
				delete(a.seen, k)
			}
		}
	}
	if int64(pn) > a.largestRecv {
		a.largestRecv = int64(pn)
		a.largestRecvAt = now
	}
	if ackEliciting {
		a.ackElicitingCount++
		a.needImmediateAck = true
	}
	// Insert into sorted disjoint ranges.
	a.ranges = append(a.ranges, pnRange{low: pn, high: pn})
	sort.Slice(a.ranges, func(i, j int) bool { return a.ranges[i].low < a.ranges[j].low })
	merged := a.ranges[:0]
	for _, r := range a.ranges {
		if len(merged) == 0 {
			merged = append(merged, r)
			continue
		}
		last := &merged[len(merged)-1]
		if r.low <= last.high+1 {
			if r.high > last.high {
				last.high = r.high
			}
		} else {
			merged = append(merged, r)
		}
	}
	if len(merged) > 32 {
		merged = merged[len(merged)-32:]
	}
	a.ranges = merged
}

func (a *ackTracker) shouldSendAck() bool {
	return a.needImmediateAck && len(a.ranges) > 0
}

func (a *ackTracker) buildAckFrame(now time.Time, ackDelayExp uint64, clearPending bool) (Frame, bool) {
	if len(a.ranges) == 0 {
		return Frame{}, false
	}
	top := a.ranges[len(a.ranges)-1]
	delayUs := uint64(0)
	if !a.largestRecvAt.IsZero() && now.After(a.largestRecvAt) {
		delayUs = uint64(now.Sub(a.largestRecvAt).Microseconds())
	}
	encodedDelay := delayUs >> ackDelayExp
	f := Frame{
		Type:       FrameAck,
		LargestAck: top.high,
		AckDelay:   encodedDelay,
		FirstRange: top.high - top.low,
	}
	prevSmallest := top.low
	for i := len(a.ranges) - 2; i >= 0; i-- {
		r := a.ranges[i]
		gap := prevSmallest - r.high - 2
		f.AckRanges = append(f.AckRanges, AckRange{
			Gap:    gap,
			Length: r.high - r.low,
		})
		prevSmallest = r.low
	}
	if clearPending {
		a.needImmediateAck = false
		a.ackElicitingCount = 0
	}
	return f, true
}

type sentPacket struct {
	pn           uint64
	sentAt       time.Time
	size         int
	ackEliciting bool
	frames       []Frame // retransmittable frames only
}

// pnSpace maintains RFC 9000/9002 per-space packet number, ACK, and retransmit state.
type pnSpace struct {
	level        EncLevel
	nextPN       uint64
	largestAcked int64
	sent         map[uint64]*sentPacket
	acks         *ackTracker
	discarded    bool
}

func newPNSpace(level EncLevel) *pnSpace {
	return &pnSpace{
		level:        level,
		largestAcked: -1,
		sent:         make(map[uint64]*sentPacket),
		acks:         newAckTracker(),
	}
}

func filterRetransmittable(frames []Frame) []Frame {
	var out []Frame
	for _, f := range frames {
		switch f.Type {
		case FramePadding, FrameAck, FrameAckECN, FramePing, FrameConnectionClose, FrameConnectionCloseApp:
			continue
		default:
			cp := f
			if len(f.Data) > 0 {
				cp.Data = append([]byte(nil), f.Data...)
			}
			if len(f.ConnID) > 0 {
				cp.ConnID = append([]byte(nil), f.ConnID...)
			}
			out = append(out, cp)
		}
	}
	return out
}

func (s *pnSpace) onPacketSent(pn uint64, size int, frames []Frame, now time.Time) {
	ae := AnyAckEliciting(frames)
	if !ae {
		return
	}
	s.sent[pn] = &sentPacket{
		pn:           pn,
		sentAt:       now,
		size:         size,
		ackEliciting: true,
		frames:       filterRetransmittable(frames),
	}
}

func expandAckRanges(f Frame) []pnRange {
	var out []pnRange
	largest := f.LargestAck
	smallest := largest - f.FirstRange
	out = append(out, pnRange{low: smallest, high: largest})
	for _, r := range f.AckRanges {
		if smallest < r.Gap+2 {
			break
		}
		rl := smallest - r.Gap - 2
		if r.Length > rl {
			break
		}
		rs := rl - r.Length
		out = append(out, pnRange{low: rs, high: rl})
		smallest = rs
	}
	return out
}

func (s *pnSpace) onAckReceived(f Frame, now time.Time, rtt *rttEstimator, peerAckDelayExp uint64, handshakeConfirmed bool) []*sentPacket {
	if int64(f.LargestAck) > s.largestAcked {
		s.largestAcked = int64(f.LargestAck)
	}
	ranges := expandAckRanges(f)
	var newlyAcked []*sentPacket
	var largestNewly *sentPacket
	for pn, pkt := range s.sent {
		acked := false
		for _, r := range ranges {
			if pn >= r.low && pn <= r.high {
				acked = true
				break
			}
		}
		if acked {
			delete(s.sent, pn)
			newlyAcked = append(newlyAcked, pkt)
			if largestNewly == nil || pkt.pn > largestNewly.pn {
				largestNewly = pkt
			}
		}
	}
	if largestNewly != nil && largestNewly.pn == f.LargestAck && largestNewly.ackEliciting {
		ackDelay := time.Duration(f.AckDelay<<peerAckDelayExp) * time.Microsecond
		if s.level == EncInitial {
			ackDelay = 0
		}
		rtt.update(now.Sub(largestNewly.sentAt), ackDelay, handshakeConfirmed)
	}
	if len(newlyAcked) > 0 {
		rtt.ptoCount = 0
	}
	return newlyAcked
}

func (s *pnSpace) oldestUnacked() *sentPacket {
	var oldest *sentPacket
	for _, pkt := range s.sent {
		if oldest == nil || pkt.sentAt.Before(oldest.sentAt) {
			oldest = pkt
		}
	}
	return oldest
}

// discard clears recovery state when Initial or Handshake keys are dropped (RFC 9002 §6.4).
func (s *pnSpace) discard() {
	s.discarded = true
	s.sent = make(map[uint64]*sentPacket)
}
