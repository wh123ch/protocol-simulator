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
	Group         uint8   `json:"group,omitempty"`         // 0 = GI only, 1..16 = GI + group interrogation (QOI=20+Group)
	DefaultTypeID uint8   `json:"defaultTypeId,omitempty"` // Optional pinned monitor/protection TypeID (e.g. 2=CP24, 21=ND, 30=CP56)
	Writable      bool    `json:"writable"`                // Allows remote control/setpoint commands
	Description   string  `json:"description,omitempty"`
	UpdatedAt     string  `json:"updatedAt,omitempty"`
}

func typeIDTimeMode(tid uint8) string {
	switch tid {
	case M_SP_TA_1, M_DP_TA_1, M_ST_TA_1, M_BO_TA_1, M_ME_TA_1, M_ME_TB_1, M_ME_TC_1, M_IT_TA_1, M_EP_TA_1, M_EP_TB_1, M_EP_TC_1:
		return "cp24"
	case M_SP_TB_1, M_DP_TB_1, M_ST_TB_1, M_BO_TB_1, M_ME_TD_1, M_ME_TE_1, M_ME_TF_1, M_IT_TB_1, M_EP_TD_1, M_EP_TE_1, M_EP_TF_1:
		return "cp56"
	case M_ME_ND_1:
		return "nd"
	default:
		return "none"
	}
}

func (p PointEntry) effectiveMode(requested string) string {
	if requested == "default" {
		if p.DefaultTypeID > 0 {
			return typeIDTimeMode(p.DefaultTypeID)
		}
		if p.Kind == "ep_event" || p.Kind == "ep_start" || p.Kind == "ep_output" {
			return "cp56"
		}
		return "none"
	}
	return requested
}

func (p PointEntry) monitorTypeID(withTime bool) uint8 {
	if withTime {
		return p.monitorTypeIDForMode("cp56")
	}
	return p.monitorTypeIDForMode("none")
}

func (p PointEntry) monitorTypeIDForMode(mode string) uint8 {
	if mode == "default" {
		if p.DefaultTypeID > 0 {
			return p.DefaultTypeID
		}
		mode = p.effectiveMode(mode)
	}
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
	mode = p.effectiveMode(mode)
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
		// Single-point indications (T1, T2, T30) & Single commands (T45, T58)
		{CA: 1, IOA: 1, Kind: "sp", DefaultTypeID: M_SP_NA_1, Group: 1, Name: "1号断路器位置", BoolVal: true, Writable: true, Description: "T1 单点无时标，支持 T45/T58 单点遥控", UpdatedAt: now},
		{CA: 1, IOA: 2, Kind: "sp", DefaultTypeID: M_SP_TA_1, Group: 1, Name: "2号断路器位置 (CP24)", BoolVal: false, Writable: true, Description: "T2 单点短时标(兼容)，支持 T45/T58 单点遥控", UpdatedAt: now},
		{CA: 1, IOA: 3, Kind: "sp", DefaultTypeID: M_SP_TB_1, Group: 1, Name: "母线接地告警 (CP56)", BoolVal: false, Writable: false, Description: "T30 单点长时标，只读遥信", UpdatedAt: now},
		// Double-point indications (T3, T4, T31) & Double commands (T46, T59)
		{CA: 1, IOA: 101, Kind: "dp", DefaultTypeID: M_DP_NA_1, Group: 1, Name: "主变隔离开关", DPI: 2, Writable: true, Description: "T3 双点无时标，支持 T46/T59 双点遥控", UpdatedAt: now},
		{CA: 1, IOA: 102, Kind: "dp", DefaultTypeID: M_DP_TA_1, Group: 1, Name: "线路接地刀闸 (CP24)", DPI: 1, Writable: true, Description: "T4 双点短时标(兼容)，支持 T46/T59 双点遥控", UpdatedAt: now},
		{CA: 1, IOA: 103, Kind: "dp", DefaultTypeID: M_DP_TB_1, Group: 1, Name: "母联隔离开关 (CP56)", DPI: 2, Writable: true, Description: "T31 双点长时标，支持 T46/T59 双点遥控", UpdatedAt: now},
		// Step position (T5, T6, T32) & Regulating step commands (T47, T60)
		{CA: 1, IOA: 201, Kind: "st", DefaultTypeID: M_ST_NA_1, Group: 2, Name: "主变有载调压档位", StepVal: 3, Writable: true, Description: "T5 步位置无时标，支持 T47/T60 升降步命令", UpdatedAt: now},
		{CA: 1, IOA: 202, Kind: "st", DefaultTypeID: M_ST_TA_1, Group: 2, Name: "2号主变调压档位 (CP24)", StepVal: -1, Writable: true, Description: "T6 步位置短时标(兼容)，支持 T47/T60", UpdatedAt: now},
		{CA: 1, IOA: 203, Kind: "st", DefaultTypeID: M_ST_TB_1, Group: 2, Name: "站用变调压档位 (CP56)", StepVal: 5, Writable: true, Description: "T32 步位置长时标，支持 T47/T60", UpdatedAt: now},
		// 32-bit bitstring (T7, T8, T33) & Bitstring commands (T51, T64)
		{CA: 1, IOA: 301, Kind: "bo", DefaultTypeID: M_BO_NA_1, Group: 2, Name: "保护压板状态字 (32位)", UintVal: 0x000500A3, Writable: true, Description: "T7 比特串无时标，支持 T51/T64 比特串命令", UpdatedAt: now},
		{CA: 1, IOA: 302, Kind: "bo", DefaultTypeID: M_BO_TA_1, Group: 2, Name: "备用状态字 (CP24)", UintVal: 0x0000FF01, Writable: true, Description: "T8 比特串短时标(兼容)，支持 T51/T64", UpdatedAt: now},
		{CA: 1, IOA: 303, Kind: "bo", DefaultTypeID: M_BO_TB_1, Group: 2, Name: "联锁状态字 (CP56)", UintVal: 0x12345678, Writable: true, Description: "T33 比特串长时标，支持 T51/T64", UpdatedAt: now},
		// Packed single-point with status change detection (T20)
		{CA: 1, IOA: 401, Kind: "ps", DefaultTypeID: M_PS_NA_1, Group: 2, Name: "成组遥信带变位检出", UintVal: 0x00A5, CDn: 0x0004, Writable: false, Description: "T20 成组单点带变位检出 (SCD)", UpdatedAt: now},
		// Protection equipment events (SOE-only: T17, T18, T19, T38, T39, T40)
		{CA: 1, IOA: 501, Kind: "ep_event", DefaultTypeID: M_EP_TA_1, Name: "继电保护动作事件 (CP24)", Qualifier: 0x02, ElapsedMs: 45, Writable: false, Description: "T17 保护事件短时标(兼容，仅SOE上送)", UpdatedAt: now},
		{CA: 1, IOA: 502, Kind: "ep_start", DefaultTypeID: M_EP_TB_1, Name: "继电保护启动成组 (CP24)", Qualifier: 0x07, ElapsedMs: 120, Writable: false, Description: "T18 保护启动短时标(兼容，仅SOE上送)", UpdatedAt: now},
		{CA: 1, IOA: 503, Kind: "ep_output", DefaultTypeID: M_EP_TC_1, Name: "继电保护出口成组 (CP24)", Qualifier: 0x03, ElapsedMs: 85, Writable: false, Description: "T19 保护出口短时标(兼容，仅SOE上送)", UpdatedAt: now},
		{CA: 1, IOA: 504, Kind: "ep_event", DefaultTypeID: M_EP_TD_1, Name: "继电保护动作事件 (CP56)", Qualifier: 0x02, ElapsedMs: 42, Writable: false, Description: "T38 保护事件长时标 (仅SOE上送)", UpdatedAt: now},
		{CA: 1, IOA: 505, Kind: "ep_start", DefaultTypeID: M_EP_TE_1, Name: "继电保护启动成组 (CP56)", Qualifier: 0x07, ElapsedMs: 118, Writable: false, Description: "T39 保护启动长时标 (仅SOE上送)", UpdatedAt: now},
		{CA: 1, IOA: 506, Kind: "ep_output", DefaultTypeID: M_EP_TF_1, Name: "继电保护出口成组 (CP56)", Qualifier: 0x03, ElapsedMs: 80, Writable: false, Description: "T40 保护出口长时标 (仅SOE上送)", UpdatedAt: now},
		// Measured values: short float (T13, T14, T36), scaled (T11, T12, T35), normalized (T9, T10, T21, T34)
		{CA: 1, IOA: 16385, Kind: "me_short", DefaultTypeID: M_ME_NC_1, Group: 3, Name: "A相电压 Ua (kV)", FloatVal: 10.52, Writable: false, Description: "T13 短浮点遥测无时标", UpdatedAt: now},
		{CA: 1, IOA: 16386, Kind: "me_short", DefaultTypeID: M_ME_NC_1, Group: 3, Name: "总有功功率 P (MW)", FloatVal: 124.8, Writable: true, Description: "T13 短浮点，支持 T50/T63 设点与 T112 参数", UpdatedAt: now},
		{CA: 1, IOA: 16387, Kind: "me_short", DefaultTypeID: M_ME_TC_1, Group: 3, Name: "电网频率 f (Hz) (CP24)", FloatVal: 50.01, Writable: false, Description: "T14 短浮点短时标(兼容)", UpdatedAt: now},
		{CA: 1, IOA: 16388, Kind: "me_sva", DefaultTypeID: M_ME_NB_1, Group: 3, Name: "变压器档位 (标度化)", IntVal: 5, Writable: true, Description: "T11 标度化，支持 T49/T62 设点与 T111 参数", UpdatedAt: now},
		{CA: 1, IOA: 16389, Kind: "me_nva", DefaultTypeID: M_ME_NA_1, Group: 3, Name: "负载率 (归一化)", FloatVal: 0.625, Writable: true, Description: "T9 归一化，支持 T48/T61 设点与 T110 参数", UpdatedAt: now},
		{CA: 1, IOA: 16390, Kind: "me_nva", DefaultTypeID: M_ME_TA_1, Group: 3, Name: "功角 (归一化 CP24)", FloatVal: 0.25, Writable: true, Description: "T10 归一化短时标(兼容)，支持 T48/T61/T110", UpdatedAt: now},
		{CA: 1, IOA: 16391, Kind: "me_nva", DefaultTypeID: M_ME_ND_1, Group: 3, Name: "母线电压 (无品质归一化)", FloatVal: 0.875, Writable: false, Description: "T21 无品质描述符归一化值", UpdatedAt: now},
		{CA: 1, IOA: 16392, Kind: "me_nva", DefaultTypeID: M_ME_TD_1, Group: 3, Name: "无功占比 (归一化 CP56)", FloatVal: -0.125, Writable: true, Description: "T34 归一化长时标，支持 T48/T61/T110", UpdatedAt: now},
		{CA: 1, IOA: 16393, Kind: "me_sva", DefaultTypeID: M_ME_TB_1, Group: 3, Name: "绕组温度 (标度化 CP24)", IntVal: 68, Writable: true, Description: "T12 标度化短时标(兼容)，支持 T49/T62/T111", UpdatedAt: now},
		{CA: 1, IOA: 16394, Kind: "me_sva", DefaultTypeID: M_ME_TE_1, Group: 3, Name: "油温 (标度化 CP56)", IntVal: 55, Writable: true, Description: "T35 标度化长时标，支持 T49/T62/T111", UpdatedAt: now},
		{CA: 1, IOA: 16395, Kind: "me_short", DefaultTypeID: M_ME_TF_1, Group: 3, Name: "总无功功率 Q (CP56)", FloatVal: 32.4, Writable: true, Description: "T36 短浮点长时标，支持 T50/T63/T112", UpdatedAt: now},
		// Integrated totals / counters (T15, T16, T37)
		{CA: 1, IOA: 25601, Kind: "it", DefaultTypeID: M_IT_NA_1, Group: 1, Name: "正向有功电能 (kWh)", IntVal: 128450, Writable: false, Description: "T15 累计量无时标 (计数第1组)", UpdatedAt: now},
		{CA: 1, IOA: 25602, Kind: "it", DefaultTypeID: M_IT_TA_1, Group: 2, Name: "反向有功电能 (CP24)", IntVal: 320, Writable: false, Description: "T16 累计量短时标(兼容，计数第2组)", UpdatedAt: now},
		{CA: 1, IOA: 25603, Kind: "it", DefaultTypeID: M_IT_TB_1, Group: 3, Name: "正向无功电能 (CP56)", IntVal: 45210, Writable: false, Description: "T37 累计量长时标 (计数第3组)", UpdatedAt: now},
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
