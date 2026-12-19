package iec104

import (
	"fmt"
	"sort"
	"sync"
	"time"
)

// PointKind groups IEC 104 point types stored in the station table.
// Values: "sp" | "dp" | "me_nva" | "me_sva" | "me_short" | "it"
type PointEntry struct {
	CA          uint16  `json:"ca"`
	IOA         uint32  `json:"ioa"`
	Kind        string  `json:"kind"` // "sp" | "dp" | "me_nva" | "me_sva" | "me_short" | "it"
	Name        string  `json:"name"`
	BoolVal     bool    `json:"boolVal"`
	DPI         uint8   `json:"dpi"`
	IntVal      int32   `json:"intVal"`
	FloatVal    float32 `json:"floatVal"`
	Quality     uint8   `json:"quality"`
	Writable    bool    `json:"writable"` // Allows remote control/setpoint commands
	Description string  `json:"description,omitempty"`
	UpdatedAt   string  `json:"updatedAt,omitempty"`
}

func (p PointEntry) monitorTypeID(withTime bool) uint8 {
	switch p.Kind {
	case "sp":
		if withTime {
			return M_SP_TB_1
		}
		return M_SP_NA_1
	case "dp":
		if withTime {
			return M_DP_TB_1
		}
		return M_DP_NA_1
	case "me_nva":
		if withTime {
			return M_ME_TD_1
		}
		return M_ME_NA_1
	case "me_sva":
		if withTime {
			return M_ME_TE_1
		}
		return M_ME_NB_1
	case "me_short":
		if withTime {
			return M_ME_TF_1
		}
		return M_ME_NC_1
	case "it":
		if withTime {
			return M_IT_TB_1
		}
		return M_IT_NA_1
	default:
		return M_ME_NC_1
	}
}

func (p PointEntry) toInfoObject(withTime bool) InfoObject {
	now := time.Now()
	o := InfoObject{
		IOA:      p.IOA,
		BoolVal:  p.BoolVal,
		DPI:      p.DPI,
		IntVal:   p.IntVal,
		FloatVal: p.FloatVal,
		Quality:  p.Quality,
	}
	if p.Kind == "it" {
		o.Qualifier = p.Quality
	}
	if withTime {
		o.HasTime = true
		o.TimeMs = now.UnixMilli()
		o.TimeText = now.Format("2006-01-02 15:04:05.000")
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
		{CA: 1, IOA: 25601, Kind: "it", Name: "正向有功电能 (kWh)", IntVal: 128450, Writable: false, Description: "累计量 M_IT_NA_1", UpdatedAt: now},
		{CA: 1, IOA: 25602, Kind: "it", Name: "反向有功电能 (kWh)", IntVal: 320, Writable: false, Description: "累计量 M_IT_NA_1", UpdatedAt: now},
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
	case "sp", "dp", "me_nva", "me_sva", "me_short", "it":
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
