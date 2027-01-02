package bfd

import (
	"crypto/subtle"
	"fmt"
	"math/rand"
	"sync"
	"time"

	"protosim/core"
)

const maxTimelineEvents = 64

type sessionParams struct {
	LocalDiscr          uint32
	RemoteDiscr         uint32
	DetectMult          uint8
	DesiredMinTxUs      uint32
	RequiredMinRxUs     uint32
	RequiredMinEchoRxUs uint32
	ControlPlaneIndep   bool
	DemandMode          bool
	Passive             bool
	JitterEnabled       bool
	Auth                AuthConfig
}

// Session implements the RFC 5880 §6.8.6 BFD state machine, Poll/Final sequence,
// timer negotiation, and detection timer expiry.
// Callers synchronize concurrent access with an external mutex.
type Session struct {
	Key      string
	PeerAddr string

	State       uint8
	RemoteState uint8
	LocalDiag   uint8
	RemoteDiag  uint8

	LocalDiscr  uint32
	RemoteDiscr uint32

	DetectMult          uint8
	RemoteDetectMult    uint8
	DesiredMinTxUs      uint32
	RequiredMinRxUs     uint32
	ActiveTxUs          uint32 // Committed TX interval (held during Up Poll TX increase)
	ActiveRxUs          uint32 // Committed RX interval (held during Up Poll RX decrease)
	RemoteMinRxUs       uint32 // RFC 5880 §6.8.1 initialized to 1
	RemoteMinTxUs       uint32
	RequiredMinEchoRxUs uint32
	RemoteMinEchoRxUs   uint32

	EffectiveTxUs   uint32
	DetectionTimeUs uint64

	ControlPlaneIndep bool
	DemandMode        bool
	RemoteDemandMode  bool
	Passive           bool
	JitterEnabled     bool
	Auth              AuthConfig

	PollActive    bool
	PollStartedAt time.Time

	Flapping  bool
	FlapUntil time.Time

	LastRxAt time.Time
	LastTxAt time.Time
	NextTxAt time.Time

	TxCount      uint64
	RxCount      uint64
	DropCount    uint64
	PollCount    uint64
	TimeoutCount uint64

	Timeline []StateEvent

	rngMu sync.Mutex
	rng   *rand.Rand
}

func newSession(key, peerAddr string, p sessionParams) *Session {
	s := &Session{
		Key:                 key,
		PeerAddr:            peerAddr,
		State:               StateDown,
		RemoteState:         StateDown,
		LocalDiag:           DiagNone,
		LocalDiscr:          p.LocalDiscr,
		RemoteDiscr:         p.RemoteDiscr,
		DetectMult:          p.DetectMult,
		RemoteDetectMult:    p.DetectMult,
		DesiredMinTxUs:      p.DesiredMinTxUs,
		RequiredMinRxUs:     p.RequiredMinRxUs,
		ActiveTxUs:          p.DesiredMinTxUs,
		ActiveRxUs:          p.RequiredMinRxUs,
		RemoteMinRxUs:       1, // RFC 5880 §6.8.1
		RemoteMinTxUs:       p.DesiredMinTxUs,
		RequiredMinEchoRxUs: p.RequiredMinEchoRxUs,
		ControlPlaneIndep:   p.ControlPlaneIndep,
		DemandMode:          p.DemandMode,
		Passive:             p.Passive,
		JitterEnabled:       p.JitterEnabled,
		Auth:                p.Auth,
		Timeline:            make([]StateEvent, 0, 16),
		rng:                 rand.New(rand.NewSource(time.Now().UnixNano() ^ int64(p.LocalDiscr))),
	}
	s.recalcTimers()
	return s
}

func (s *Session) recordEvent(from, to, diag uint8, reason string) {
	ev := StateEvent{
		Time:          time.Now().Format("15:04:05.000"),
		FromState:     from,
		FromStateName: StateShort(from),
		ToState:       to,
		ToStateName:   StateShort(to),
		Diag:          diag,
		DiagName:      DiagShort(diag),
		Reason:        reason,
	}
	s.Timeline = append([]StateEvent{ev}, s.Timeline...)
	if len(s.Timeline) > maxTimelineEvents {
		s.Timeline = s.Timeline[:maxTimelineEvents]
	}
}

func (s *Session) recalcTimers() {
	effTx := s.ActiveTxUs
	if effTx < s.RemoteMinRxUs {
		effTx = s.RemoteMinRxUs
	}
	if effTx == 0 {
		effTx = defaultIntervalUs
	}
	s.EffectiveTxUs = effTx

	if s.DemandMode && s.State == StateUp && s.RemoteState == StateUp {
		mult := uint64(s.DetectMult)
		if mult == 0 {
			mult = 1
		}
		base := s.DesiredMinTxUs
		if base < s.RemoteMinRxUs {
			base = s.RemoteMinRxUs
		}
		s.DetectionTimeUs = mult * uint64(base)
	} else {
		mult := uint64(s.RemoteDetectMult)
		if mult == 0 {
			mult = uint64(s.DetectMult)
		}
		if mult == 0 {
			mult = 1
		}
		base := s.ActiveRxUs
		if base < s.RemoteMinTxUs {
			base = s.RemoteMinTxUs
		}
		if base < minIntervalUs {
			base = minIntervalUs
		}
		s.DetectionTimeUs = mult * uint64(base)
	}
}

// nextPeriodicDelay applies RFC 5880 §6.8.7 jitter:
// - DetectMult > 1: reduce interval by random 0..25% (75%..100%).
// - DetectMult == 1: interval between 75%..90%.
func (s *Session) nextPeriodicDelay() time.Duration {
	base := time.Duration(s.EffectiveTxUs) * time.Microsecond
	if base < time.Millisecond {
		base = time.Millisecond
	}
	if !s.JitterEnabled {
		if s.DetectMult == 1 {
			return (base * 85) / 100
		}
		return base
	}
	s.rngMu.Lock()
	r := s.rng.Float64()
	s.rngMu.Unlock()
	var factor float64
	if s.DetectMult == 1 {
		factor = 0.75 + r*0.15 // [0.75, 0.90)
	} else {
		factor = 0.75 + r*0.25 // [0.75, 1.00)
	}
	return time.Duration(float64(base) * factor)
}

func (s *Session) scheduleNextTx(now time.Time) {
	s.NextTxAt = now.Add(s.nextPeriodicDelay())
}

// shouldSendPeriodic checks RFC 5880 §6.8.7 suppression rules.
func (s *Session) shouldSendPeriodic() bool {
	if s.Passive && s.RemoteDiscr == 0 {
		return false
	}
	if s.RemoteMinRxUs == 0 && !s.PollActive {
		return false
	}
	if s.RemoteDemandMode && s.State == StateUp && s.RemoteState == StateUp && !s.PollActive {
		return false
	}
	return true
}

func (s *Session) buildPacket(final bool) ControlPacket {
	demand := s.DemandMode && s.State == StateUp && s.RemoteState == StateUp
	poll := s.PollActive && !final // RFC 5880 §6.5: P and F MUST NOT both be 1
	p := ControlPacket{
		Version:             Version1,
		Diag:                s.LocalDiag,
		State:               s.State,
		Poll:                poll,
		Final:               final,
		ControlPlaneIndep:   s.ControlPlaneIndep,
		AuthPresent:         s.Auth.AuthType != AuthNone,
		Demand:              demand,
		Multipoint:          false,
		DetectMult:          s.DetectMult,
		MyDiscr:             s.LocalDiscr,
		YourDiscr:           s.RemoteDiscr,
		DesiredMinTxUs:      s.DesiredMinTxUs,
		RequiredMinRxUs:     s.RequiredMinRxUs,
		RequiredMinEchoRxUs: s.RequiredMinEchoRxUs,
	}
	if s.Auth.AuthType == AuthSimplePassword && len(s.Auth.Password) > 0 {
		p.Auth = &AuthSection{
			Type:     AuthSimplePassword,
			Length:   uint8(3 + len(s.Auth.Password)),
			KeyID:    s.Auth.KeyID,
			Password: s.Auth.Password,
		}
	}
	return p
}

// verifyAuth enforces RFC 5880 §6.7 authentication checks in strict order.
func (s *Session) verifyAuth(pkt ControlPacket) (string, string) {
	if pkt.AuthPresent && s.Auth.AuthType == AuthNone {
		return "unexpected_auth", core.Tr("报文含认证节 (A=1)，但本端未启用认证", "packet carries Auth section (A=1), but local auth is disabled")
	}
	if !pkt.AuthPresent && s.Auth.AuthType != AuthNone {
		return "missing_auth", core.Tr("本端已启用认证，但报文未携带认证节 (A=0)", "local auth is enabled, but packet omits Auth section (A=0)")
	}
	if !pkt.AuthPresent {
		return "", ""
	}
	if pkt.Auth == nil {
		return "invalid_auth", core.Tr("认证节缺失或格式无效", "missing or malformed auth section")
	}
	if pkt.Auth.Type != s.Auth.AuthType {
		return "auth_type_mismatch", fmt.Sprintf(core.Tr("认证类型不匹配: 收到 %d，期望 %d", "auth type mismatch: got %d, expected %d"), pkt.Auth.Type, s.Auth.AuthType)
	}
	switch s.Auth.AuthType {
	case AuthSimplePassword:
		if pkt.Auth.KeyID != s.Auth.KeyID {
			return "auth_keyid_mismatch", fmt.Sprintf(core.Tr("认证 KeyID 不匹配: 收到 %d，期望 %d", "auth KeyID mismatch: got %d, expected %d"), pkt.Auth.KeyID, s.Auth.KeyID)
		}
		want := []byte(s.Auth.Password)
		if int(pkt.Auth.Length) != 3+len(want) {
			return "auth_len_mismatch", core.Tr("Simple Password 认证长度不匹配", "Simple Password auth length mismatch")
		}
		if subtle.ConstantTimeCompare(pkt.Auth.RawData, want) != 1 {
			return "auth_pw_mismatch", core.Tr("Simple Password 认证口令校验失败（已脱敏）", "Simple Password mismatch (redacted)")
		}
		return "", ""
	default:
		return "auth_unsupported", fmt.Sprintf(core.Tr("暂未实现该认证类型的主动验签: %s", "active verification not implemented for auth type: %s"), AuthTypeName(pkt.Auth.Type))
	}
}

type packetOutcome struct {
	Accepted      bool
	DiscardCode   string
	DiscardReason string
	StateChanged  bool
	FromState     uint8
	ToState       uint8
	NeedImmediate bool
	NeedFinal     bool
	PollCompleted bool
}

// applyControlPacket implements RFC 5880 §6.8.6 step-by-step.
func (s *Session) applyControlPacket(pkt ControlPacket, wireLen int, now time.Time) packetOutcome {
	out := packetOutcome{FromState: s.State, ToState: s.State}

	if code, msg := ValidateControlPacket(pkt, wireLen); code != "" {
		s.DropCount++
		out.DiscardCode = code
		out.DiscardReason = msg
		return out
	}
	if code, msg := s.verifyAuth(pkt); code != "" {
		s.DropCount++
		out.DiscardCode = code
		out.DiscardReason = msg
		return out
	}

	s.RxCount++
	prevRemoteTx := s.RemoteMinTxUs
	prevRemoteRx := s.RemoteMinRxUs
	prevRemoteState := s.RemoteState

	s.RemoteDiscr = pkt.MyDiscr
	s.RemoteState = pkt.State
	s.RemoteDiag = pkt.Diag
	s.RemoteDemandMode = pkt.Demand
	s.RemoteMinRxUs = pkt.RequiredMinRxUs
	s.RemoteMinTxUs = pkt.DesiredMinTxUs
	s.RemoteDetectMult = pkt.DetectMult
	s.RemoteMinEchoRxUs = pkt.RequiredMinEchoRxUs
	s.LastRxAt = now

	if s.PollActive && pkt.Final {
		s.PollActive = false
		// Commit held parameters per RFC 5880 §6.8.3.
		s.ActiveTxUs = s.DesiredMinTxUs
		s.ActiveRxUs = s.RequiredMinRxUs
		out.PollCompleted = true
	}

	s.recalcTimers()
	// If remote reduced RequiredMinRxInterval, honor faster TX immediately (§6.8.3).
	if pkt.RequiredMinRxUs > 0 && pkt.RequiredMinRxUs < prevRemoteRx && !s.RemoteDemandMode {
		next := now.Add(s.nextPeriodicDelay())
		if s.NextTxAt.IsZero() || next.Before(s.NextTxAt) {
			s.NextTxAt = next
		}
	}
	_ = prevRemoteTx

	// RFC 5880 §6.8.6: AdminDown discards state transition processing.
	if s.State == StateAdminDown {
		out.Accepted = true
		return out
	}

	oldState := s.State
	newState := s.State
	var reason string

	if pkt.State == StateAdminDown {
		if s.State != StateDown {
			s.LocalDiag = DiagNeighborSignaledDown
			newState = StateDown
			reason = core.Tr("收到对端 AdminDown，切换为 Down (Diag=3)", "received remote AdminDown, transitioned to Down (Diag=3)")
		}
	} else if s.Flapping {
		// Hold session Down while link flap fault is active.
		if s.State != StateDown {
			s.LocalDiag = DiagPathDown
			newState = StateDown
			reason = core.Tr("链路抖动模拟中，保持 Down (Diag=5)", "link flap active, holding Down (Diag=5)")
		}
	} else {
		switch s.State {
		case StateDown:
			switch pkt.State {
			case StateDown:
				newState = StateInit
				reason = core.Tr("三次握手: 收到 Down -> Init", "3-way handshake: received Down -> Init")
			case StateInit:
				newState = StateUp
				reason = core.Tr("三次握手: 收到 Init -> Up", "3-way handshake: received Init -> Up")
			}
		case StateInit:
			if pkt.State == StateInit || pkt.State == StateUp {
				newState = StateUp
				reason = fmt.Sprintf(core.Tr("三次握手: 收到 %s -> Up", "3-way handshake: received %s -> Up"), StateShort(pkt.State))
			}
		case StateUp:
			if pkt.State == StateDown {
				s.LocalDiag = DiagNeighborSignaledDown
				newState = StateDown
				reason = core.Tr("收到对端 Down，切换为 Down (Diag=3)", "received remote Down, transitioned to Down (Diag=3)")
			}
		}
	}

	s.State = newState
	s.recalcTimers()

	if newState != oldState {
		out.StateChanged = true
		out.ToState = newState
		out.NeedImmediate = true
		s.recordEvent(oldState, newState, s.LocalDiag, reason)
	} else if prevRemoteState != pkt.State && !s.Passive && s.State == StateDown && pkt.State == StateUp {
		// Wait: per RFC 5880, Down stays Down on receiving Up; nothing extra needed.
	}

	if pkt.Poll {
		out.NeedFinal = true
	}

	out.Accepted = true
	return out
}

// checkExpiry evaluates detection timer expiration (RFC 5880 §6.8.4) and flap recovery.
func (s *Session) checkExpiry(now time.Time) (timedOut bool, flapRecovered bool) {
	if s.Flapping && !s.FlapUntil.IsZero() && !now.Before(s.FlapUntil) {
		s.Flapping = false
		s.FlapUntil = time.Time{}
		s.LocalDiag = DiagNone
		s.recordEvent(s.State, s.State, DiagNone, core.Tr("链路抖动模拟结束，恢复握手", "link flap ended, resuming handshake"))
		flapRecovered = true
	}

	if s.State != StateInit && s.State != StateUp {
		return false, flapRecovered
	}
	if s.DetectionTimeUs == 0 {
		return false, flapRecovered
	}
	det := time.Duration(s.DetectionTimeUs) * time.Microsecond

	var expired bool
	if s.DemandMode && s.State == StateUp && s.RemoteState == StateUp {
		expired = s.PollActive && !s.PollStartedAt.IsZero() && now.Sub(s.PollStartedAt) >= det
	} else {
		expired = !s.LastRxAt.IsZero() && now.Sub(s.LastRxAt) >= det
	}
	if !expired {
		return false, flapRecovered
	}

	from := s.State
	s.State = StateDown
	s.LocalDiag = DiagControlDetectionExpired
	s.RemoteDiscr = 0     // RFC 5880 §6.8.1
	s.RemoteState = StateDown
	s.RemoteMinRxUs = 1   // RFC 5880 §6.8.18
	s.PollActive = false
	s.TimeoutCount++
	s.recalcTimers()
	s.recordEvent(from, StateDown, DiagControlDetectionExpired, core.Tr("控制检测定时器超时 (Diag=1)", "Control Detection Time Expired (Diag=1)"))
	return true, flapRecovered
}

// startPoll initiates an RFC 5880 §6.5 / §6.8.3 Poll sequence for dynamic parameter changes.
func (s *Session) startPoll(desiredTxUs, requiredRxUs uint32, detectMult uint8, now time.Time) {
	if desiredTxUs > 0 {
		desiredTxUs = clampIntervalUs(desiredTxUs, s.DesiredMinTxUs, false)
	} else {
		desiredTxUs = s.DesiredMinTxUs
	}
	requiredRxUs = clampIntervalUs(requiredRxUs, s.RequiredMinRxUs, true)
	if detectMult == 0 {
		detectMult = s.DetectMult
	}

	txIncreased := desiredTxUs > s.ActiveTxUs
	rxDecreased := requiredRxUs < s.ActiveRxUs

	s.DesiredMinTxUs = desiredTxUs
	s.RequiredMinRxUs = requiredRxUs
	s.DetectMult = detectMult

	// RFC 5880 §6.8.3: when Up, defer TX increase and RX decrease until Final is received.
	if s.State == StateUp {
		if !txIncreased {
			s.ActiveTxUs = desiredTxUs
		}
		if !rxDecreased {
			s.ActiveRxUs = requiredRxUs
		}
	} else {
		s.ActiveTxUs = desiredTxUs
		s.ActiveRxUs = requiredRxUs
	}

	s.PollActive = true
	s.PollStartedAt = now
	s.PollCount++
	s.recalcTimers()
	s.recordEvent(s.State, s.State, s.LocalDiag, fmt.Sprintf(core.Tr("发起 Poll (P=1): TX=%dus RX=%dus Mult=%d", "initiated Poll (P=1): TX=%dus RX=%dus Mult=%d"), desiredTxUs, requiredRxUs, detectMult))
}

func (s *Session) setAdminDown(down bool, diag uint8) (changed bool) {
	from := s.State
	if down {
		if diag == 0 {
			diag = DiagAdminDown
		}
		s.State = StateAdminDown
		s.LocalDiag = diag
		s.PollActive = false
		s.Flapping = false
		s.FlapUntil = time.Time{}
		s.recalcTimers()
		s.recordEvent(from, StateAdminDown, diag, core.Tr("手动置为 AdminDown", "manually set to AdminDown"))
		return true
	}
	if s.State == StateAdminDown {
		s.State = StateDown
		s.LocalDiag = DiagNone
		s.recalcTimers()
		s.recordEvent(from, StateDown, DiagNone, core.Tr("退出 AdminDown，恢复为 Down", "exited AdminDown, returned to Down"))
		return true
	}
	return false
}

func (s *Session) resetSession() {
	from := s.State
	s.State = StateDown
	s.RemoteState = StateDown
	s.RemoteDiscr = 0
	s.RemoteMinRxUs = 1
	s.LocalDiag = DiagNone
	s.RemoteDiag = DiagNone
	s.PollActive = false
	s.Flapping = false
	s.FlapUntil = time.Time{}
	s.ActiveTxUs = s.DesiredMinTxUs
	s.ActiveRxUs = s.RequiredMinRxUs
	s.LastRxAt = time.Time{}
	s.recalcTimers()
	s.recordEvent(from, StateDown, DiagNone, core.Tr("手动重置会话", "manually reset session"))
}

func (s *Session) startFlap(duration time.Duration, now time.Time) {
	if duration < 100*time.Millisecond {
		duration = 100 * time.Millisecond
	} else if duration > 10*time.Second {
		duration = 10 * time.Second
	}
	from := s.State
	s.Flapping = true
	s.FlapUntil = now.Add(duration)
	s.State = StateDown
	s.LocalDiag = DiagPathDown
	s.PollActive = false
	s.recalcTimers()
	s.recordEvent(from, StateDown, DiagPathDown, fmt.Sprintf(core.Tr("模拟链路抖动 Down (%dms)", "simulating link flap Down (%dms)"), duration.Milliseconds()))
}

func (s *Session) view() SessionView {
	tl := make([]StateEvent, len(s.Timeline))
	copy(tl, s.Timeline)
	lastRx := ""
	if !s.LastRxAt.IsZero() {
		lastRx = s.LastRxAt.Format("15:04:05.000")
	}
	lastTx := ""
	if !s.LastTxAt.IsZero() {
		lastTx = s.LastTxAt.Format("15:04:05.000")
	}
	return SessionView{
		Key:                 s.Key,
		PeerAddr:            s.PeerAddr,
		LocalDiscr:          s.LocalDiscr,
		RemoteDiscr:         s.RemoteDiscr,
		State:               s.State,
		StateName:           StateShort(s.State),
		RemoteState:         s.RemoteState,
		RemoteStateName:     StateShort(s.RemoteState),
		Diag:                s.LocalDiag,
		DiagName:            DiagName(s.LocalDiag),
		RemoteDiag:          s.RemoteDiag,
		RemoteDiagName:      DiagName(s.RemoteDiag),
		DetectMult:          s.DetectMult,
		RemoteDetectMult:    s.RemoteDetectMult,
		DesiredMinTxUs:      s.DesiredMinTxUs,
		RequiredMinRxUs:     s.RequiredMinRxUs,
		ActiveTxUs:          s.ActiveTxUs,
		ActiveRxUs:          s.ActiveRxUs,
		RemoteMinRxUs:       s.RemoteMinRxUs,
		RemoteMinTxUs:       s.RemoteMinTxUs,
		EffectiveTxUs:       s.EffectiveTxUs,
		DetectionTimeUs:     s.DetectionTimeUs,
		RequiredMinEchoRxUs: s.RequiredMinEchoRxUs,
		RemoteMinEchoRxUs:   s.RemoteMinEchoRxUs,
		ControlPlaneIndep:   s.ControlPlaneIndep,
		DemandMode:          s.DemandMode,
		RemoteDemandMode:    s.RemoteDemandMode,
		PollActive:          s.PollActive,
		Flapping:            s.Flapping,
		AuthType:            s.Auth.AuthType,
		AuthKeyID:           s.Auth.KeyID,
		TxCount:             s.TxCount,
		RxCount:             s.RxCount,
		DropCount:           s.DropCount,
		PollCount:           s.PollCount,
		TimeoutCount:        s.TimeoutCount,
		LastRxAt:            lastRx,
		LastTxAt:            lastTx,
		Timeline:            tl,
	}
}

func shouldLogControl(pkt ControlPacket, isErr, stateChanged bool, logEveryN int, counter *uint64) bool {
	if logEveryN <= 1 || isErr || stateChanged || pkt.Poll || pkt.Final || pkt.State != StateUp || pkt.Diag != DiagNone {
		return true
	}
	*counter++
	return (*counter-1)%uint64(logEveryN) == 0
}
