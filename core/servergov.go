package core

import (
	"errors"
	"fmt"
	"math"
	"math/rand"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Fault action constants shared across all protocol servers.
const (
	FaultDrop            = "drop"
	FaultCorruptChecksum = "corrupt_checksum"
	FaultTruncate        = "truncate"
	FaultDisconnect      = "disconnect"
	FaultErrorCode       = "error_code"
	FaultDelay           = "delay"
)

// FaultRule configures a single conditional fault-injection rule on a protocol server.
type FaultRule struct {
	ID        string `json:"id"`
	Enabled   bool   `json:"enabled"`
	Op        string `json:"op"`        // Protocol operation/FC/AFN/TypeID/Ctrl ("" or "*" = any)
	Target    string `json:"target"`    // Peer IP, address, CA:IOA, station, DI, etc. ("" or "*" = any)
	Action    string `json:"action"`    // drop | corrupt_checksum | truncate | disconnect | error_code | delay
	ErrorCode string `json:"errorCode"` // Protocol-specific error code (e.g. "46", "0x02", "0x04")
	DelayMs   int    `json:"delayMs"`   // Extra delay in milliseconds (0..30000)
	ProbPct   int    `json:"probPct"`   // 0 or 100 = always trigger; 1..99 = percentage chance
	Remaining int    `json:"remaining"` // 0 = unlimited; >0 = decrements each hit and disables at 0
	Note      string `json:"note"`
}

// SimRule configures a single generic waveform/toggle simulation rule.
type SimRule struct {
	ID         string  `json:"id"`
	Enabled    bool    `json:"enabled"`
	Target     string  `json:"target"`     // Protocol-specific target key (e.g. "waterLevel", "00000000", "1:1")
	Mode       string  `json:"mode"`       // sine | ramp | random | toggle
	Min        float64 `json:"min"`
	Max        float64 `json:"max"`
	Step       float64 `json:"step"`
	IntervalMs int     `json:"intervalMs"`
	AutoPush   bool    `json:"autoPush"`
}

// GovernanceConfig stores common server connection-control, fault-injection, and simulation settings.
type GovernanceConfig struct {
	MaxConnections     int         `json:"maxConnections"`
	IPWhitelistEnabled bool        `json:"ipWhitelistEnabled"`
	IPWhitelist        []string    `json:"ipWhitelist"`
	ResponseDelayMs    int         `json:"responseDelayMs"`
	DisabledOps        []string    `json:"disabledOps"`
	FaultRules         []FaultRule `json:"faultRules"`
	SimRules           []SimRule   `json:"simRules"`
}

// DefaultGovernanceConfig returns safe default governance settings.
func DefaultGovernanceConfig() GovernanceConfig {
	return GovernanceConfig{
		MaxConnections:     16,
		IPWhitelistEnabled: false,
		IPWhitelist:        []string{"127.0.0.1", "::1"},
		ResponseDelayMs:    0,
		DisabledOps:        []string{},
		FaultRules:         []FaultRule{},
		SimRules:           []SimRule{},
	}
}

// NormalizeGovernanceConfig clamps and sanitizes GovernanceConfig values.
func NormalizeGovernanceConfig(c GovernanceConfig) GovernanceConfig {
	if c.MaxConnections <= 0 {
		c.MaxConnections = 16
	} else if c.MaxConnections > 1024 {
		c.MaxConnections = 1024
	}
	if c.IPWhitelist == nil {
		c.IPWhitelist = []string{"127.0.0.1", "::1"}
	} else {
		cleaned := make([]string, 0, len(c.IPWhitelist))
		for _, ip := range c.IPWhitelist {
			if s := strings.TrimSpace(ip); s != "" {
				cleaned = append(cleaned, s)
			}
		}
		c.IPWhitelist = cleaned
	}
	if c.ResponseDelayMs < 0 {
		c.ResponseDelayMs = 0
	} else if c.ResponseDelayMs > 30000 {
		c.ResponseDelayMs = 30000
	}
	if c.DisabledOps == nil {
		c.DisabledOps = []string{}
	} else {
		ops := make([]string, 0, len(c.DisabledOps))
		for _, op := range c.DisabledOps {
			if s := strings.TrimSpace(op); s != "" {
				ops = append(ops, s)
			}
		}
		c.DisabledOps = ops
	}
	if c.FaultRules == nil {
		c.FaultRules = []FaultRule{}
	} else {
		out := make([]FaultRule, len(c.FaultRules))
		for i, r := range c.FaultRules {
			if r.ID == "" {
				r.ID = fmt.Sprintf("f-%d", i+1)
			}
			r.Op = strings.TrimSpace(r.Op)
			r.Target = strings.TrimSpace(r.Target)
			r.Action = strings.ToLower(strings.TrimSpace(r.Action))
			switch r.Action {
			case FaultDrop, FaultCorruptChecksum, FaultTruncate, FaultDisconnect, FaultErrorCode, FaultDelay:
			default:
				r.Action = FaultDrop
			}
			r.ErrorCode = strings.TrimSpace(r.ErrorCode)
			if r.DelayMs < 0 {
				r.DelayMs = 0
			} else if r.DelayMs > 30000 {
				r.DelayMs = 30000
			}
			if r.ProbPct < 0 {
				r.ProbPct = 0
			} else if r.ProbPct > 100 {
				r.ProbPct = 100
			}
			if r.Remaining < 0 {
				r.Remaining = 0
			}
			out[i] = r
		}
		c.FaultRules = out
	}
	if c.SimRules == nil {
		c.SimRules = []SimRule{}
	} else {
		out := make([]SimRule, len(c.SimRules))
		for i, r := range c.SimRules {
			if r.ID == "" {
				r.ID = fmt.Sprintf("s-%d", i+1)
			}
			r.Target = strings.TrimSpace(r.Target)
			r.Mode = strings.ToLower(strings.TrimSpace(r.Mode))
			switch r.Mode {
			case "sine", "ramp", "random", "toggle":
			default:
				r.Mode = "sine"
			}
			if r.Max < r.Min {
				r.Min, r.Max = r.Max, r.Min
			}
			if r.IntervalMs < 200 {
				r.IntervalMs = 200
			} else if r.IntervalMs > 60000 {
				r.IntervalMs = 60000
			}
			if r.Step == 0 {
				r.Step = 0.5
			}
			out[i] = r
		}
		c.SimRules = out
	}
	return c
}

// ConnInfo describes an active TCP/WS connection or recently active UDP peer.
type ConnInfo struct {
	ID          string `json:"id"`
	RemoteAddr  string `json:"remoteAddr"`
	Identity    string `json:"identity"`
	ConnectedAt string `json:"connectedAt"`
	LastActive  string `json:"lastActive"`
	RxFrames    uint64 `json:"rxFrames"`
	TxFrames    uint64 `json:"txFrames"`
	RxBytes     uint64 `json:"rxBytes"`
	TxBytes     uint64 `json:"txBytes"`
	Errors      uint64 `json:"errors"`
	Extra       string `json:"extra"`
}

// ServerGovStats summarizes aggregate server runtime counters.
type ServerGovStats struct {
	StartedAt     string `json:"startedAt"`
	UptimeSec     int64  `json:"uptimeSec"`
	ActiveConns   int    `json:"activeConns"`
	TotalRx       uint64 `json:"totalRx"`
	TotalTx       uint64 `json:"totalTx"`
	RxBytes       uint64 `json:"rxBytes"`
	TxBytes       uint64 `json:"txBytes"`
	TotalErrors   uint64 `json:"totalErrors"`
	DroppedFrames uint64 `json:"droppedFrames"`
	RejectedConns uint64 `json:"rejectedConns"`
	FaultHits     uint64 `json:"faultHits"`
	LastSummary   string `json:"lastSummary"`
}

// FaultOutcome describes a matched fault injection action for a request/frame.
type FaultOutcome struct {
	RuleID    string
	Action    string
	ErrorCode string
	Delay     time.Duration
	Note      string
}

type trackedConn struct {
	info    ConnInfo
	closeFn func()
	lastTs  time.Time
}

const maxTrackedUDPPeers = 128

// ServerGov provides reusable connection tracking, IP whitelist enforcement,
// statistics counters, and fault-injection rule evaluation for protocol servers.
type ServerGov struct {
	mu       sync.RWMutex
	cfg      GovernanceConfig
	started  time.Time
	conns    map[string]*trackedConn
	peers    map[string]*trackedConn
	lastMsg  atomic.Value
	totalRx  atomic.Uint64
	totalTx  atomic.Uint64
	rxBytes  atomic.Uint64
	txBytes  atomic.Uint64
	totalErr atomic.Uint64
	dropped  atomic.Uint64
	rejected atomic.Uint64
	faultHit atomic.Uint64
	rngMu    sync.Mutex
	rng      *rand.Rand
}

// NewServerGov constructs a ServerGov initialized with normalized config.
func NewServerGov(cfg GovernanceConfig) *ServerGov {
	return &ServerGov{
		cfg:   NormalizeGovernanceConfig(cfg),
		conns: make(map[string]*trackedConn),
		peers: make(map[string]*trackedConn),
		rng:   rand.New(rand.NewSource(time.Now().UnixNano())),
	}
}

// GetConfig returns a defensive copy of the governance config.
func (g *ServerGov) GetConfig() GovernanceConfig {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return cloneGovConfig(g.cfg)
}

// SetConfig replaces the governance config with a normalized defensive copy.
func (g *ServerGov) SetConfig(cfg GovernanceConfig) {
	n := NormalizeGovernanceConfig(cfg)
	g.mu.Lock()
	g.cfg = n
	g.mu.Unlock()
}

func cloneGovConfig(c GovernanceConfig) GovernanceConfig {
	out := c
	out.IPWhitelist = append([]string(nil), c.IPWhitelist...)
	out.DisabledOps = append([]string(nil), c.DisabledOps...)
	out.FaultRules = append([]FaultRule(nil), c.FaultRules...)
	out.SimRules = append([]SimRule(nil), c.SimRules...)
	return out
}

// MarkStarted records the server start timestamp.
func (g *ServerGov) MarkStarted() {
	g.mu.Lock()
	g.started = time.Now()
	g.mu.Unlock()
}

// MarkStopped clears the start timestamp and active connection map.
func (g *ServerGov) MarkStopped() {
	g.mu.Lock()
	g.started = time.Time{}
	g.conns = make(map[string]*trackedConn)
	g.mu.Unlock()
}

// ResetStats zeroes counters and clears cached UDP peers (active TCP conns stay intact).
func (g *ServerGov) ResetStats() {
	g.totalRx.Store(0)
	g.totalTx.Store(0)
	g.rxBytes.Store(0)
	g.txBytes.Store(0)
	g.totalErr.Store(0)
	g.dropped.Store(0)
	g.rejected.Store(0)
	g.faultHit.Store(0)
	g.lastMsg.Store("")
	g.mu.Lock()
	g.peers = make(map[string]*trackedConn)
	for _, tc := range g.conns {
		tc.info.RxFrames = 0
		tc.info.TxFrames = 0
		tc.info.RxBytes = 0
		tc.info.TxBytes = 0
		tc.info.Errors = 0
	}
	g.mu.Unlock()
}

func extractHostIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return strings.TrimSpace(remoteAddr)
	}
	return strings.TrimSpace(host)
}

// CheckTCPAccept verifies IP whitelist and maxConnections for an incoming TCP connection.
func (g *ServerGov) CheckTCPAccept(remoteAddr string) (bool, string) {
	g.mu.RLock()
	cfg := g.cfg
	cur := len(g.conns)
	g.mu.RUnlock()

	if cfg.IPWhitelistEnabled && len(cfg.IPWhitelist) > 0 {
		ip := extractHostIP(remoteAddr)
		allowed := false
		for _, entry := range cfg.IPWhitelist {
			if strings.EqualFold(entry, ip) || entry == "*" {
				allowed = true
				break
			}
		}
		if !allowed {
			g.rejected.Add(1)
			return false, fmt.Sprintf(Tr("IP %s 不在白名单中，已拒绝连接", "IP %s is not in whitelist; connection rejected"), ip)
		}
	}
	if cfg.MaxConnections > 0 && cur >= cfg.MaxConnections {
		g.rejected.Add(1)
		return false, fmt.Sprintf(Tr("已达最大连接数 %d，已拒绝连接 %s", "Max connections (%d) reached; rejected connection %s"), cfg.MaxConnections, remoteAddr)
	}
	return true, ""
}

// RegisterConn adds an active TCP/WS connection.
func (g *ServerGov) RegisterConn(id, remoteAddr, identity string, closeFn func()) {
	now := time.Now()
	ts := now.Format("15:04:05")
	g.mu.Lock()
	g.conns[id] = &trackedConn{
		info: ConnInfo{
			ID:          id,
			RemoteAddr:  remoteAddr,
			Identity:    identity,
			ConnectedAt: ts,
			LastActive:  ts,
		},
		closeFn: closeFn,
		lastTs:  now,
	}
	g.mu.Unlock()
}

// SetConnIdentity updates the protocol-level identity shown for a connection (e.g. station ID, VIN, phone).
func (g *ServerGov) SetConnIdentity(id, identity string) {
	g.mu.Lock()
	if tc, ok := g.conns[id]; ok {
		tc.info.Identity = identity
	}
	g.mu.Unlock()
}

// SetConnExtra updates optional extra status text for a connection.
func (g *ServerGov) SetConnExtra(id, extra string) {
	g.mu.Lock()
	if tc, ok := g.conns[id]; ok {
		tc.info.Extra = extra
	}
	g.mu.Unlock()
}

// UnregisterConn removes a closed TCP/WS connection.
func (g *ServerGov) UnregisterConn(id string) {
	g.mu.Lock()
	delete(g.conns, id)
	g.mu.Unlock()
}

// DisconnectConn closes a tracked connection by ID.
func (g *ServerGov) DisconnectConn(id string) error {
	g.mu.RLock()
	tc, ok := g.conns[id]
	var fn func()
	if ok {
		fn = tc.closeFn
	}
	g.mu.RUnlock()
	if !ok {
		return fmt.Errorf(Tr("未找到连接 %s", "Connection %s not found"), id)
	}
	if fn != nil {
		fn()
		return nil
	}
	return errors.New(Tr("该连接不支持主动断开", "This connection does not support active disconnect"))
}

// TouchConn updates per-connection counters for a TCP/WS connection.
func (g *ServerGov) TouchConn(id string, rxBytes, txBytes int, isErr bool) {
	now := time.Now()
	ts := now.Format("15:04:05")
	g.mu.Lock()
	if tc, ok := g.conns[id]; ok {
		tc.lastTs = now
		tc.info.LastActive = ts
		if rxBytes > 0 {
			tc.info.RxFrames++
			tc.info.RxBytes += uint64(rxBytes)
		}
		if txBytes > 0 {
			tc.info.TxFrames++
			tc.info.TxBytes += uint64(txBytes)
		}
		if isErr {
			tc.info.Errors++
		}
	}
	g.mu.Unlock()
}

// TouchPeer updates recent peer counters for connectionless UDP protocols.
func (g *ServerGov) TouchPeer(peer string, rxBytes, txBytes int, isErr bool) {
	if peer == "" {
		return
	}
	now := time.Now()
	ts := now.Format("15:04:05")
	g.mu.Lock()
	tc, ok := g.peers[peer]
	if !ok {
		if len(g.peers) >= maxTrackedUDPPeers {
			var oldestKey string
			var oldestTime time.Time
			for k, v := range g.peers {
				if oldestKey == "" || v.lastTs.Before(oldestTime) {
					oldestKey, oldestTime = k, v.lastTs
				}
			}
			delete(g.peers, oldestKey)
		}
		tc = &trackedConn{
			info: ConnInfo{
				ID:          peer,
				RemoteAddr:  peer,
				ConnectedAt: ts,
			},
		}
		g.peers[peer] = tc
	}
	tc.lastTs = now
	tc.info.LastActive = ts
	if rxBytes > 0 {
		tc.info.RxFrames++
		tc.info.RxBytes += uint64(rxBytes)
	}
	if txBytes > 0 {
		tc.info.TxFrames++
		tc.info.TxBytes += uint64(txBytes)
	}
	if isErr {
		tc.info.Errors++
	}
	g.mu.Unlock()
}

// SetPeerIdentity sets a protocol-level identity label on a UDP peer entry.
func (g *ServerGov) SetPeerIdentity(peer, identity string) {
	g.mu.Lock()
	if tc, ok := g.peers[peer]; ok {
		tc.info.Identity = identity
	}
	g.mu.Unlock()
}

func (g *ServerGov) IncRx(n int) {
	g.totalRx.Add(1)
	if n > 0 {
		g.rxBytes.Add(uint64(n))
	}
}
func (g *ServerGov) IncTx(n int) {
	g.totalTx.Add(1)
	if n > 0 {
		g.txBytes.Add(uint64(n))
	}
}
func (g *ServerGov) IncError()           { g.totalErr.Add(1) }
func (g *ServerGov) IncDropped()         { g.dropped.Add(1) }
func (g *ServerGov) IncRejected()        { g.rejected.Add(1) }
func (g *ServerGov) IncFaultHit()        { g.faultHit.Add(1) }
func (g *ServerGov) SetLastSummary(s string) { g.lastMsg.Store(s) }

// Snapshot returns current aggregate statistics and active TCP conns (or UDP peers if no TCP conns).
func (g *ServerGov) Snapshot(includeUDPPeers bool) (ServerGovStats, []ConnInfo) {
	g.mu.RLock()
	started := g.started
	list := make([]ConnInfo, 0, len(g.conns))
	for _, tc := range g.conns {
		list = append(list, tc.info)
	}
	activeConns := len(g.conns)
	if includeUDPPeers && len(g.peers) > 0 {
		for _, tc := range g.peers {
			list = append(list, tc.info)
		}
	}
	g.mu.RUnlock()

	sort.Slice(list, func(i, j int) bool {
		return list[i].LastActive > list[j].LastActive || (list[i].LastActive == list[j].LastActive && list[i].ID < list[j].ID)
	})

	lm, _ := g.lastMsg.Load().(string)
	var up int64
	startedStr := ""
	if !started.IsZero() {
		startedStr = started.Format("15:04:05")
		up = int64(time.Since(started).Seconds())
		if up < 0 {
			up = 0
		}
	}
	st := ServerGovStats{
		StartedAt:     startedStr,
		UptimeSec:     up,
		ActiveConns:   activeConns,
		TotalRx:       g.totalRx.Load(),
		TotalTx:       g.totalTx.Load(),
		RxBytes:       g.rxBytes.Load(),
		TxBytes:       g.txBytes.Load(),
		TotalErrors:   g.totalErr.Load(),
		DroppedFrames: g.dropped.Load(),
		RejectedConns: g.rejected.Load(),
		FaultHits:     g.faultHit.Load(),
		LastSummary:   lm,
	}
	return st, list
}

// ResponseDelay returns the configured global response delay.
func (g *ServerGov) ResponseDelay() time.Duration {
	g.mu.RLock()
	ms := g.cfg.ResponseDelayMs
	g.mu.RUnlock()
	if ms <= 0 {
		return 0
	}
	return time.Duration(ms) * time.Millisecond
}

// IsOpDisabled checks whether op matches any entry in DisabledOps (case-insensitive).
func (g *ServerGov) IsOpDisabled(op string) bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	norm := strings.ToLower(strings.TrimSpace(op))
	for _, d := range g.cfg.DisabledOps {
		if strings.ToLower(strings.TrimSpace(d)) == norm {
			return true
		}
	}
	return false
}

func matchField(pattern, value string) bool {
	p := strings.ToLower(strings.TrimSpace(pattern))
	if p == "" || p == "*" {
		return true
	}
	v := strings.ToLower(strings.TrimSpace(value))
	return p == v || strings.Contains(v, p)
}

// MatchFault evaluates enabled fault rules in order and returns the first match.
// If Remaining > 0 on the matched rule, it is decremented and the rule auto-disables at 0.
func (g *ServerGov) MatchFault(op, target string) (FaultOutcome, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for i := range g.cfg.FaultRules {
		r := &g.cfg.FaultRules[i]
		if !r.Enabled {
			continue
		}
		if !matchField(r.Op, op) || !matchField(r.Target, target) {
			continue
		}
		if r.ProbPct > 0 && r.ProbPct < 100 {
			g.rngMu.Lock()
			roll := g.rng.Intn(100)
			g.rngMu.Unlock()
			if roll >= r.ProbPct {
				continue
			}
		}
		if r.Remaining > 0 {
			r.Remaining--
			if r.Remaining == 0 {
				r.Enabled = false
			}
		}
		g.faultHit.Add(1)
		return FaultOutcome{
			RuleID:    r.ID,
			Action:    r.Action,
			ErrorCode: r.ErrorCode,
			Delay:     time.Duration(r.DelayMs) * time.Millisecond,
			Note:      r.Note,
		}, true
	}
	return FaultOutcome{}, false
}

// ApplyFrameFault returns a mutated copy of raw for corrupt_checksum or truncate faults.
// checksumIdxs specifies byte offsets to XOR with 0xFF (defaults to last byte if omitted).
func ApplyFrameFault(action string, raw []byte, checksumIdxs ...int) []byte {
	if len(raw) == 0 {
		return raw
	}
	out := append([]byte(nil), raw...)
	switch action {
	case FaultCorruptChecksum:
		if len(checksumIdxs) == 0 {
			out[len(out)-1] ^= 0xFF
			return out
		}
		for _, idx := range checksumIdxs {
			if idx >= 0 && idx < len(out) {
				out[idx] ^= 0xFF
			}
		}
		return out
	case FaultTruncate:
		n := len(out) / 2
		if n < 1 {
			n = 1
		}
		return out[:n]
	default:
		return out
	}
}

// EvalSimValue computes the next simulated value for a SimRule given the current value and tick counter.
func EvalSimValue(r SimRule, current float64, tick uint64) float64 {
	lo, hi := r.Min, r.Max
	if hi < lo {
		lo, hi = hi, lo
	}
	span := hi - lo
	switch r.Mode {
	case "toggle":
		if current > (lo+hi)/2 {
			return lo
		}
		return hi
	case "random":
		if span <= 0 {
			return lo
		}
		return lo + rand.Float64()*span
	case "ramp":
		step := r.Step
		if step == 0 {
			step = 0.5
		}
		next := current + step
		if next > hi || next < lo {
			next = lo
		}
		return next
	default: // sine
		if span <= 0 {
			return lo
		}
		mid := (lo + hi) / 2
		amp := span / 2
		return mid + amp*math.Sin(float64(tick)*0.35)
	}
}
