package dnp3

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"protosim/core"
)

// PointDef defines a single DNP3 outstation point.
type PointDef struct {
	Kind         string  `json:"kind"`      // "bi" | "dbi" | "bo" | "counter" | "ai" | "ao"
	Index        uint16  `json:"index"`     // 0-based index within its object group
	Name         string  `json:"name"`
	Class        int     `json:"class"`     // 0 (static only), 1, 2, or 3 (event class)
	StaticVar    byte    `json:"staticVar"` // default static variation (e.g. G30V5=5, G30V1=1)
	EventVar     byte    `json:"eventVar"`  // default event variation (e.g. G32V7=7, G2V2=2)
	BoolVal      bool    `json:"boolVal"`
	DbiVal       byte    `json:"dbiVal"`    // 0=indeterminate, 1=off, 2=on, 3=error
	UintVal      uint32  `json:"uintVal"`
	FloatVal     float64 `json:"floatVal"`
	FrozenUint   uint32  `json:"frozenUint"`
	FrozenFloat  float64 `json:"frozenFloat"`
	FrozenTimeMs int64   `json:"frozenTimeMs"`
	Flags        byte    `json:"flags"`
	Deadband     float64 `json:"deadband"`
	TimeMs       int64   `json:"timeMs"`
}

func (p *PointDef) normalize() {
	p.Kind = strings.ToLower(strings.TrimSpace(p.Kind))
	switch p.Kind {
	case "bi", "dbi", "bo", "counter", "ai", "ao":
	default:
		p.Kind = "ai"
	}
	if p.Class < 0 || p.Class > 3 {
		p.Class = 1
	}
	if p.Flags == 0 {
		p.Flags = FlagOnline
	}
	if p.StaticVar == 0 {
		switch p.Kind {
		case "bi", "dbi", "bo":
			p.StaticVar = 2
		case "counter":
			p.StaticVar = 1
		case "ai":
			p.StaticVar = 5
		case "ao":
			p.StaticVar = 3
		}
	}
	if p.EventVar == 0 {
		switch p.Kind {
		case "bi", "dbi":
			p.EventVar = 2
		case "counter":
			p.EventVar = 5
		case "ai":
			p.EventVar = 7
		}
	}
	if p.TimeMs == 0 {
		p.TimeMs = time.Now().UnixMilli()
	}
}

// DefaultDemoPoints returns substation demo points covering every DNP3 static/event/control group.
func DefaultDemoPoints() []PointDef {
	now := time.Now().UnixMilli()
	return []PointDef{
		{Kind: "bi", Index: 0, Name: "断路器位置", Class: 1, StaticVar: 2, EventVar: 2, BoolVal: true, Flags: FlagOnline | FlagStateBit, TimeMs: now},
		{Kind: "bi", Index: 1, Name: "隔离开关", Class: 1, StaticVar: 2, EventVar: 2, BoolVal: false, Flags: FlagOnline, TimeMs: now},
		{Kind: "bi", Index: 2, Name: "过流告警", Class: 1, StaticVar: 2, EventVar: 2, BoolVal: false, Flags: FlagOnline, TimeMs: now},
		{Kind: "bi", Index: 3, Name: "远方/就地", Class: 1, StaticVar: 2, EventVar: 2, BoolVal: true, Flags: FlagOnline | FlagStateBit, TimeMs: now},
		{Kind: "dbi", Index: 0, Name: "主变开关(双点)", Class: 1, StaticVar: 2, EventVar: 2, DbiVal: 2, Flags: FlagOnline | (2 << 6), TimeMs: now},
		{Kind: "dbi", Index: 1, Name: "接地刀闸(双点)", Class: 1, StaticVar: 2, EventVar: 2, DbiVal: 1, Flags: FlagOnline | (1 << 6), TimeMs: now},
		{Kind: "bo", Index: 0, Name: "遥控输出1(分合闸)", Class: 0, StaticVar: 2, BoolVal: false, Flags: FlagOnline, TimeMs: now},
		{Kind: "bo", Index: 1, Name: "遥控输出2(复归)", Class: 0, StaticVar: 2, BoolVal: false, Flags: FlagOnline, TimeMs: now},
		{Kind: "counter", Index: 0, Name: "正向有功电度", Class: 2, StaticVar: 1, EventVar: 5, UintVal: 123456, Flags: FlagOnline, TimeMs: now},
		{Kind: "counter", Index: 1, Name: "动作次数计数", Class: 2, StaticVar: 2, EventVar: 6, UintVal: 42, Flags: FlagOnline, TimeMs: now},
		{Kind: "ai", Index: 0, Name: "有功功率(int32)", Class: 3, StaticVar: 1, EventVar: 3, FloatVal: 1250, Deadband: 1, Flags: FlagOnline, TimeMs: now},
		{Kind: "ai", Index: 1, Name: "频率(int16 x100)", Class: 3, StaticVar: 2, EventVar: 4, FloatVal: 5000, Deadband: 1, Flags: FlagOnline, TimeMs: now},
		{Kind: "ai", Index: 2, Name: "A相电压(float32)", Class: 3, StaticVar: 5, EventVar: 7, FloatVal: 220.4, Deadband: 0.2, Flags: FlagOnline, TimeMs: now},
		{Kind: "ao", Index: 0, Name: "功率目标(int32)", Class: 0, StaticVar: 1, FloatVal: 1000, Flags: FlagOnline, TimeMs: now},
		{Kind: "ao", Index: 1, Name: "电压设定(float32)", Class: 0, StaticVar: 3, FloatVal: 220.0, Flags: FlagOnline, TimeMs: now},
	}
}

type pointKey struct {
	kind  string
	index uint16
}

// EventItem stores a queued DNP3 change event (G2/G4/G22/G23/G32/G33).
type EventItem struct {
	Seq      uint64
	Class    int
	Kind     string
	Index    uint16
	EventVar byte
	Frozen   bool
	BoolVal  bool
	DbiVal   byte
	UintVal  uint32
	FloatVal float64
	Flags    byte
	TimeMs   int64
}

// PointStore manages outstation static points and per-class event buffers.
type PointStore struct {
	mu       sync.RWMutex
	points   map[pointKey]*PointDef
	events   map[int][]EventItem // class 1..3
	maxEvt   int
	overflow bool
	nextSeq  uint64
}

func NewPointStore() *PointStore {
	s := &PointStore{
		points: make(map[pointKey]*PointDef),
		events: map[int][]EventItem{1: {}, 2: {}, 3: {}},
		maxEvt: 100,
	}
	s.LoadPoints(DefaultDemoPoints())
	return s
}

func (s *PointStore) SetMaxEvents(n int) {
	if n < 10 {
		n = 100
	}
	s.mu.Lock()
	s.maxEvt = n
	s.mu.Unlock()
}

func (s *PointStore) LoadPoints(list []PointDef) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.points = make(map[pointKey]*PointDef, len(list))
	for _, p := range list {
		cp := p
		cp.normalize()
		s.points[pointKey{kind: cp.Kind, index: cp.Index}] = &cp
	}
}

func (s *PointStore) ListPoints() []PointDef {
	s.mu.RLock()
	defer s.mu.RUnlock()
	order := map[string]int{"bi": 0, "dbi": 1, "bo": 2, "counter": 3, "ai": 4, "ao": 5}
	out := make([]PointDef, 0, len(s.points))
	for _, p := range s.points {
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool {
		oi, oj := order[out[i].Kind], order[out[j].Kind]
		if oi != oj {
			return oi < oj
		}
		return out[i].Index < out[j].Index
	})
	return out
}

func (s *PointStore) ListByKind(kind string) []PointDef {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]PointDef, 0)
	for _, p := range s.points {
		if p.Kind == kind {
			out = append(out, *p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Index < out[j].Index })
	return out
}

func (s *PointStore) Get(kind string, index uint16) (PointDef, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.points[pointKey{kind: kind, index: index}]
	if !ok {
		return PointDef{}, false
	}
	return *p, true
}

func (s *PointStore) Upsert(p PointDef, emitEvent bool) (PointDef, bool) {
	p.normalize()
	s.mu.Lock()
	defer s.mu.Unlock()
	k := pointKey{kind: p.Kind, index: p.Index}
	prev, existed := s.points[k]
	if p.Kind == "bi" || p.Kind == "bo" {
		if p.BoolVal {
			p.Flags |= FlagStateBit
		} else {
			p.Flags &^= FlagStateBit
		}
	} else if p.Kind == "dbi" {
		p.Flags = (p.Flags & 0x3F) | ((p.DbiVal & 0x03) << 6)
	}
	if p.TimeMs == 0 {
		p.TimeMs = time.Now().UnixMilli()
	}
	cp := p
	if existed {
		cp.FrozenUint = prev.FrozenUint
		cp.FrozenFloat = prev.FrozenFloat
		cp.FrozenTimeMs = prev.FrozenTimeMs
	}
	s.points[k] = &cp
	if emitEvent && cp.Class >= 1 && cp.Class <= 3 && cp.Kind != "bo" && cp.Kind != "ao" {
		s.enqueueEventLocked(EventItem{
			Class:    cp.Class,
			Kind:     cp.Kind,
			Index:    cp.Index,
			EventVar: cp.EventVar,
			BoolVal:  cp.BoolVal,
			DbiVal:   cp.DbiVal,
			UintVal:  cp.UintVal,
			FloatVal: cp.FloatVal,
			Flags:    cp.Flags,
			TimeMs:   cp.TimeMs,
		})
	}
	return cp, existed
}

func (s *PointStore) Delete(kind string, index uint16) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := pointKey{kind: strings.ToLower(kind), index: index}
	if _, ok := s.points[k]; !ok {
		return false
	}
	delete(s.points, k)
	return true
}

func (s *PointStore) enqueueEventLocked(ev EventItem) {
	if ev.Class < 1 || ev.Class > 3 {
		return
	}
	s.nextSeq++
	ev.Seq = s.nextSeq
	q := s.events[ev.Class]
	if len(q) >= s.maxEvt {
		q = q[1:]
		s.overflow = true
	}
	s.events[ev.Class] = append(q, ev)
}

// PeekClassFlags returns IIN1 class event bits and IIN2 overflow flag.
func (s *PointStore) PeekClassFlags() (iin1 byte, overflow bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.events[1]) > 0 {
		iin1 |= IIN1Class1Events
	}
	if len(s.events[2]) > 0 {
		iin1 |= IIN1Class2Events
	}
	if len(s.events[3]) > 0 {
		iin1 |= IIN1Class3Events
	}
	return iin1, s.overflow
}

// EventCounts returns queued event counts for classes 1, 2, 3.
func (s *PointStore) EventCounts() (c1, c2, c3 int, overflow bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.events[1]), len(s.events[2]), len(s.events[3]), s.overflow
}

// PopEvents removes up to maxCount events from class (0 means all classes 1..3 in order).
func (s *PointStore) PopEvents(class int, maxCount int) []EventItem {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []EventItem
	classes := []int{class}
	if class == 0 {
		classes = []int{1, 2, 3}
	}
	for _, cl := range classes {
		q := s.events[cl]
		if len(q) == 0 {
			continue
		}
		take := len(q)
		if maxCount > 0 && len(out)+take > maxCount {
			take = maxCount - len(out)
		}
		if take <= 0 {
			break
		}
		out = append(out, q[:take]...)
		s.events[cl] = append([]EventItem(nil), q[take:]...)
	}
	if len(s.events[1]) == 0 && len(s.events[2]) == 0 && len(s.events[3]) == 0 {
		s.overflow = false
	}
	return out
}

// PeekEvents copies up to maxCount events without deleting them (for CON=1 unsolicited confirmation).
func (s *PointStore) PeekEvents(class int, maxCount int) []EventItem {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []EventItem
	classes := []int{class}
	if class == 0 {
		classes = []int{1, 2, 3}
	}
	for _, cl := range classes {
		q := s.events[cl]
		for _, ev := range q {
			if maxCount > 0 && len(out) >= maxCount {
				return out
			}
			out = append(out, ev)
		}
	}
	return out
}

// AckEvents drops queued events whose Seq is in seqSet.
func (s *PointStore) AckEvents(seqSet map[uint64]bool) {
	if len(seqSet) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for cl := 1; cl <= 3; cl++ {
		var kept []EventItem
		for _, ev := range s.events[cl] {
			if !seqSet[ev.Seq] {
				kept = append(kept, ev)
			}
		}
		s.events[cl] = kept
	}
	if len(s.events[1]) == 0 && len(s.events[2]) == 0 && len(s.events[3]) == 0 {
		s.overflow = false
	}
}

func (s *PointStore) ClearEvents() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.events[1] = nil
	s.events[2] = nil
	s.events[3] = nil
	s.overflow = false
}

// Freeze snapshots counter or analog input points and optionally clears counters.
func (s *PointStore) Freeze(kind string, indices []uint16, clearAfter bool) {
	now := time.Now().UnixMilli()
	filter := len(indices) > 0
	set := make(map[uint16]bool, len(indices))
	for _, idx := range indices {
		set[idx] = true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.points {
		if p.Kind != kind {
			continue
		}
		if filter && !set[p.Index] {
			continue
		}
		p.FrozenUint = p.UintVal
		p.FrozenFloat = p.FloatVal
		p.FrozenTimeMs = now
		if p.Class >= 1 && p.Class <= 3 {
			s.enqueueEventLocked(EventItem{
				Class:    p.Class,
				Kind:     p.Kind,
				Index:    p.Index,
				EventVar: 5, // frozen event w/ time
				Frozen:   true,
				UintVal:  p.FrozenUint,
				FloatVal: p.FrozenFloat,
				Flags:    p.Flags,
				TimeMs:   now,
			})
		}
		if clearAfter && kind == "counter" {
			p.UintVal = 0
			p.TimeMs = now
		}
	}
}

// AssignClass sets the event class for matching points of a given kind.
func (s *PointStore) AssignClass(kind string, all bool, start, stop uint16, class int) int {
	if class < 0 || class > 3 {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := 0
	for _, p := range s.points {
		if p.Kind != kind {
			continue
		}
		if !all && (p.Index < start || p.Index > stop) {
			continue
		}
		p.Class = class
		changed++
	}
	return changed
}

func FormatPointValue(p PointDef) string {
	switch p.Kind {
	case "bi", "bo":
		if p.BoolVal {
			return "ON (1)"
		}
		return "OFF (0)"
	case "dbi":
		names := []string{core.Tr("中间态(0)", "Intermediate(0)"), core.Tr("分位(1)", "Off(1)"), core.Tr("合位(2)", "On(2)"), core.Tr("故障(3)", "Fault(3)")}
		return names[p.DbiVal&3]
	case "counter":
		return fmt.Sprintf("%d", p.UintVal)
	case "ai":
		if p.StaticVar >= 1 && p.StaticVar <= 4 {
			return fmt.Sprintf("%d", int64(p.FloatVal))
		}
		return fmt.Sprintf("%.3f", p.FloatVal)
	case "ao":
		if p.StaticVar == 1 || p.StaticVar == 2 {
			return fmt.Sprintf("%d", int64(p.FloatVal))
		}
		return fmt.Sprintf("%.3f", p.FloatVal)
	default:
		return fmt.Sprintf("%v", p.FloatVal)
	}
}
