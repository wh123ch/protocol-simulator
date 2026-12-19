package iec104

import (
	"fmt"
	"sort"
	"sync"
	"time"
)

// PointEntry represents a station point stored in the IEC 104 point table.
// Values for Kind:
// "sp" | "dp" | "st" | "bo" | "ps" | "me_nva" | "me_sva" | "me_short" | "it" | "ep_event" | "ep_start" | "ep_output"
type PointEntry struct {
	CA          uint16  `json:"ca"`
	IOA         uint32  `json:"ioa"`
	Kind        string  `json:"kind"`
	Name        string  `json:"name"`
	BoolVal     bool    `json:"boolVal"`
	DPI         uint8   `json:"dpi"`
	StepVal     int8    `json:"stepVal"`
	IntVal      int32   `json:"intVal"`
	FloatVal    float32 `json:"floatVal"`
	UintVal     uint32  `json:"uintVal"`
	CDn         uint16  `json:"cdn"`
	ElapsedMs   uint16  `json:"elapsedMs"`
	Qualifier   uint8   `json:"qualifier"`
	Quality     uint8   `json:"quality"`
	Group       uint8   `json:"group,omitempty"` // 0 = GI only, 1..16 = GI + group interrogation (QOI=20+Group)
	Writable    bool    `json:"writable"`        // Allows remote control/setpoint commands
	Description string  `json:"description,omitempty"`
	UpdatedAt   string  `json:"updatedAt,omitempty"`
}

func (p PointEntry) monitorTypeID(withTime bool) uint8 {
	if withTime {
		return p.monitorTypeIDForMode("cp56")
	}
	return p.monitorTypeIDForMode("none")
}

func (p PointEntry) monitorTypeIDForMode(mode string) uint8 {
	switch p.Kind {
	case "sp":
		switch mode {
		case "cp24":
			return M_SP_TA_1
		case "cp56":
			return M_SP_TB_1
		default:
			return M_SP_NA_1
		}
	case "dp":
		switch mode {
		case "cp24":
			return M_DP_TA_1
		case "cp56":
			return M_DP_TB_1
		default:
			return M_DP_NA_1
		}
	case "st":
		switch mode {
		case "cp24":
			return M_ST_TA_1
		case "cp56":
			return M_ST_TB_1
		default:
			return M_ST_NA_1
		}
	case "bo":
		switch mode {
		case "cp24":
			return M_BO_TA_1
		case "cp56":
			return M_BO_TB_1
		default:
			return M_BO_NA_1
		}
	case "ps":
		return M_PS_NA_1
	case "me_nva":
		switch mode {
		case "nd":
			return M_ME_ND_1
		case "cp24":
			return M_ME_TA_1
		case "cp56":
			return M_ME_TD_1
		default:
			return M_ME_NA_1
		}
	case "me_sva":
		switch mode {
		case "cp24":
			return M_ME_TB_1
		case "cp56":
			return M_ME_TE_1
		default:
			return M_ME_NB_1
		}
	case "me_short":
		switch mode {
		case "cp24":
			return M_ME_TC_1
		case "cp56":
			return M_ME_TF_1
		default:
			return M_ME_NC_1
		}
	case "it":
		switch mode {
		case "cp24":
			return M_IT_TA_1
		case "cp56":
			return M_IT_TB_1
		default:
			return M_IT_NA_1
		}
	case "ep_event":
		if mode == "cp24" {
			return M_EP_TA_1
		}
		return M_EP_TD_1
	case "ep_start":
		if mode == "cp24" {
			return M_EP_TB_1
		}
		return M_EP_TE_1
	case "ep_output":
		if mode == "cp24" {
			return M_EP_TC_1
		}
		return M_EP_TF_1
	default:
		return M_ME_NC_1
	}
}

func (p PointEntry) isGIEligible() bool {
	switch p.Kind {
	case "it", "ep_event", "ep_start", "ep_output":
		return false
	default:
		return true
	}
}

func (p PointEntry) toInfoObject(withTime bool) InfoObject {
	if withTime {
		return p.toInfoObjectForMode("cp56")
	}
	return p.toInfoObjectForMode("none")
}

func (p PointEntry) toInfoObjectForMode(mode string) InfoObject {
	now := time.Now()
	o := InfoObject{
		IOA:       p.IOA,
		BoolVal:   p.BoolVal,
		DPI:       p.DPI,
		StepVal:   p.StepVal,
		IntVal:    p.IntVal,
		FloatVal:  p.FloatVal,
		UintVal:   p.UintVal,
		CDn:       p.CDn,
		ElapsedMs: p.ElapsedMs,
		Qualifier: p.Qualifier,
		Quality:   p.Quality,
	}
	if p.Kind == "it" && o.Qualifier == 0 {
		o.Qualifier = p.Quality
	}
	needTime := mode == "cp24" || mode == "cp56" || p.Kind == "ep_event" || p.Kind == "ep_start" || p.Kind == "ep_output"
	if p.Kind == "ps" || mode == "nd" {
		needTime = false
	}
	if needTime {
		o.HasTime = true
		o.TimeMs = now.UnixMilli()
		if mode == "cp24" {
			o.TimeText = fmt.Sprintf("%02d:%02d.%03d", now.Minute(), now.Second(), now.Nanosecond()/1_000_000)
		} else {
			o.TimeText = now.Format("2006-01-02 15:04:05.000")
		}
	}
	return o
}

type pointKey struct {
	ca  uint16
	ioa uint32
}

// PointStore is a thread-safe station point database for IEC 104 server.
type PointStore struct {
	mu     sync.RWMutex
	points map[pointKey]PointEntry
}

func NewPointStore() *PointStore {
	ps := &PointStore{points: make(map[pointKey]PointEntry)}
	ps.LoadDemo()
	return ps
}

func (s *PointStore) LoadDemo() {
	now := time.Now().Format("15:04:05")
	demos := []PointEntry{
		// Single-point indications (遥信 YX) & Single commands (遥控 YK)
		{CA: 1, IOA: 1, Kind: "sp", Name: "1号断路器位置", BoolVal: true, Writable: true, Description: "可接受 C_SC_NA_1 单点遥控", UpdatedAt: now},
		{CA: 1, IOA: 2, Kind: "sp", Name: "2号断路器位置", BoolVal: false, Writable: true, Description: "可接受 C_SC_NA_1 单点遥控", UpdatedAt: now},
		{CA: 1, IOA: 3, Kind: "sp", Name: "母线接地告警", BoolVal: false, Writable: false, Description: "只读遥信", UpdatedAt: now},
		{CA: 1, IOA: 4, Kind: "sp", Name: "保护动作信号", BoolVal: false, Writable: false, Description: "只读遥信", UpdatedAt: now},
		// Double-point indications (双点遥信) & Double commands
		{CA: 1, IOA: 101, Kind: "dp", Name: "主变隔离开关", DPI: 2, Writable: true, Description: "1=分, 2=合，可接受 C_DC_NA_1", UpdatedAt: now},
		{CA: 1, IOA: 102, Kind: "dp", Name: "线路接地刀闸", DPI: 1, Writable: true, Description: "1=分, 2=合，可接受 C_DC_NA_1", UpdatedAt: now},
		// Measurements (遥测 YC)
		{CA: 1, IOA: 16385, Kind: "me_short", Name: "A相电压 Ua (kV)", FloatVal: 10.52, Writable: false, Description: "短浮点遥测 M_ME_NC_1", UpdatedAt: now},
		{CA: 1, IOA: 16386, Kind: "me_short", Name: "总有功功率 P (MW)", FloatVal: 124.8, Writable: true, Description: "支持 C_SE_NC_1 设点遥调", UpdatedAt: now},
		{CA: 1, IOA: 16387, Kind: "me_short", Name: "电网频率 f (Hz)", FloatVal: 50.01, Writable: false, Description: "短浮点遥测", UpdatedAt: now},
		{CA: 1, IOA: 16388, Kind: "me_sva", Name: "变压器档位", IntVal: 5, Writable: true, Description: "标度化遥测 M_ME_NB_1，支持 C_SE_NB_1", UpdatedAt: now},
		{CA: 1, IOA: 16389, Kind: "me_nva", Name: "负载率(归一化)", FloatVal: 0.625, Writable: true, Description: "归一化遥测 M_ME_NA_1，范围 -1..+1", UpdatedAt: now},
		// Integrated totals / counters (遥脉 YM)
		{CA: 1, IOA: 25601, Kind: "it", Name: "正向有功电能 (kWh)", IntVal: 128450, Group: 1, Writable: false, Description: "累计量 M_IT_NA_1 (计数第1组)", UpdatedAt: now},
		{CA: 1, IOA: 25602, Kind: "it", Name: "反向有功电能 (kWh)", IntVal: 320, Group: 1, Writable: false, Description: "累计量 M_IT_NA_1 (计数第1组)", UpdatedAt: now},
		// Extended IEC 104 types (Step, Bitstring, Packed SP, Protection events)
		{CA: 1, IOA: 201, Kind: "st", Name: "主变有载调压档位", StepVal: 3, Writable: true, Description: "步位置 M_ST_NA_1，支持 C_RC_NA/TA_1 升降步", UpdatedAt: now},
		{CA: 1, IOA: 301, Kind: "bo", Name: "保护压板状态字 (32位)", UintVal: 0x000500A3, Writable: true, Description: "32位比特串 M_BO_NA_1，支持 C_BO_NA/TA_1", UpdatedAt: now},
		{CA: 1, IOA: 401, Kind: "ps", Name: "成组遥信带变位检出", UintVal: 0x00A5, CDn: 0x0004, Writable: false, Description: "成组单点 M_PS_NA_1 (SCD)", UpdatedAt: now},
		{CA: 1, IOA: 501, Kind: "ep_event", Name: "继电保护动作事件", Qualifier: 0x02, ElapsedMs: 45, Writable: false, Description: "保护事件 M_EP_TA/TD_1 (SEP)", UpdatedAt: now},
		{CA: 1, IOA: 502, Kind: "ep_start", Name: "继电保护启动成组", Qualifier: 0x07, ElapsedMs: 120, Writable: false, Description: "保护启动 M_EP_TB/TE_1 (SPE+QDP)", UpdatedAt: now},
		{CA: 1, IOA: 503, Kind: "ep_output", Name: "继电保护出口成组", Qualifier: 0x03, ElapsedMs: 85, Writable: false, Description: "保护出口 M_EP_TC/TF_1 (OCI+QDP)", UpdatedAt: now},
	}
	s.mu.Lock()
	s.points = make(map[pointKey]PointEntry, len(demos))
	for _, p := range demos {
		s.points[pointKey{ca: p.CA, ioa: p.IOA}] = p
	}
	s.mu.Unlock()
}

func (s *PointStore) Snapshot() []PointEntry {
	s.mu.RLock()
	out := make([]PointEntry, 0, len(s.points))
	for _, p := range s.points {
		out = append(out, p)
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].CA != out[j].CA {
			return out[i].CA < out[j].CA
		}
		return out[i].IOA < out[j].IOA
	})
	return out
}

func (s *PointStore) ApplySnapshot(points []PointEntry) {
	s.mu.Lock()
	s.points = make(map[pointKey]PointEntry, len(points))
	for _, p := range points {
		if p.Kind == "" {
			p.Kind = "sp"
		}
		s.points[pointKey{ca: p.CA, ioa: p.IOA}] = p
	}
	s.mu.Unlock()
}

func (s *PointStore) Upsert(p PointEntry) error {
	if p.Kind == "" {
		return fmt.Errorf("点位类型不能为空")
	}
	switch p.Kind {
	case "sp", "dp", "st", "bo", "ps", "me_nva", "me_sva", "me_short", "it", "ep_event", "ep_start", "ep_output":
	default:
		return fmt.Errorf("不支持的点位类型: %s", p.Kind)
	}
	p.UpdatedAt = time.Now().Format("15:04:05")
	s.mu.Lock()
	s.points[pointKey{ca: p.CA, ioa: p.IOA}] = p
	s.mu.Unlock()
	return nil
}

func (s *PointStore) Delete(ca uint16, ioa uint32) bool {
	s.mu.Lock()
	k := pointKey{ca: ca, ioa: ioa}
	_, ok := s.points[k]
	if ok {
		delete(s.points, k)
	}
	s.mu.Unlock()
	return ok
}

func (s *PointStore) Get(ca uint16, ioa uint32) (PointEntry, bool) {
	s.mu.RLock()
	p, ok := s.points[pointKey{ca: ca, ioa: ioa}]
	s.mu.RUnlock()
	return p, ok
}

func (s *PointStore) HasCA(ca uint16) bool {
	if ca == 0xFFFF {
		return true
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for k := range s.points {
		if k.ca == ca {
			return true
		}
	}
	return false
}

func (s *PointStore) ListByCA(ca uint16) []PointEntry {
	s.mu.RLock()
	out := make([]PointEntry, 0)
	for k, p := range s.points {
		if ca == 0xFFFF || k.ca == ca {
			out = append(out, p)
		}
	}
	s.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].CA != out[j].CA {
			return out[i].CA < out[j].CA
		}
		return out[i].IOA < out[j].IOA
	})
	return out
}

func (s *PointStore) UpdateValue(ca uint16, ioa uint32, fn func(p *PointEntry)) (PointEntry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := pointKey{ca: ca, ioa: ioa}
	p, ok := s.points[k]
	if !ok {
		return PointEntry{}, false
	}
	fn(&p)
	p.UpdatedAt = time.Now().Format("15:04:05")
	s.points[k] = p
	return p, true
}
