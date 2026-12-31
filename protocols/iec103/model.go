package iec103

import (
	"math"
	"time"
)

// SignalEntry models a single IEC 103 protection status or fault event point.
type SignalEntry struct {
	FUN      uint8  `json:"fun"`
	INF      uint8  `json:"inf"`
	Name     string `json:"name"`
	NameEn   string `json:"nameEn"`
	TypeID   uint8  `json:"typeId"` // 1 (TimeTagged) or 2 (RelTimeTagged)
	DPI      uint8  `json:"dpi"`    // 1=OFF, 2=ON
	InGI     bool   `json:"inGi"`
	Writable bool   `json:"writable"` // accepts ASDU 20 general command
	RET      uint16 `json:"ret"`
	FAN      uint16 `json:"fan"`
}

func (s SignalEntry) DisplayName(en bool) string {
	if en && s.NameEn != "" {
		return s.NameEn
	}
	return s.Name
}

// MeasGroupEntry models an ASDU 3 (measurands I) or ASDU 9 (measurands II) group.
type MeasGroupEntry struct {
	FUN    uint8     `json:"fun"`
	INF    uint8     `json:"inf"`
	TypeID uint8     `json:"typeId"` // 3 or 9
	Name   string    `json:"name"`
	Labels []string  `json:"labels"`
	Values []float64 `json:"values"` // normalized fraction of full scale (-1.0..+1.0)
	Units  []string  `json:"units"`
}

// GenericEntry models one IEC 103 generic service data item (FUN=254).
type GenericEntry struct {
	Group    uint8   `json:"group"`
	Entry    uint8   `json:"entry"` // 0 = group heading
	Name     string  `json:"name"`
	DataType string  `json:"dataType"` // "ascii" | "float32" | "uint16" | "uint8" | "int32"
	Value    string  `json:"value"`    // canonical string representation
	Unit     string  `json:"unit"`
	Writable bool    `json:"writable"`
	Min      float64 `json:"min,omitempty"`
	Max      float64 `json:"max,omitempty"`
}

// DisturbanceChannel models one analog waveform channel inside a disturbance record.
type DisturbanceChannel struct {
	ACC    uint8   `json:"acc"`
	Name   string  `json:"name"`
	RPV    float32 `json:"rpv"`
	RSV    float32 `json:"rsv"`
	RFA    float32 `json:"rfa"`
	Values []int16 `json:"values"`
}

// DisturbanceTagChange models a binary tag state transition at sample index TAP.
type DisturbanceTagChange struct {
	TAP uint16 `json:"tap"`
	FUN uint8  `json:"fun"`
	INF uint8  `json:"inf"`
	DPI uint8  `json:"dpi"`
}

// DisturbanceRecord models one stored fault/oscillography record (ASDU 23, 26..31).
type DisturbanceRecord struct {
	FAN       uint16                 `json:"fan"`
	NOF       uint16                 `json:"nof"`
	SOF       uint8                  `json:"sof"`
	TOV       uint8                  `json:"tov"`
	Interval  uint16                 `json:"intervalUs"` // µs between samples
	StartTime string                 `json:"startTime"`  // RFC3339
	Tags      []DisturbanceTagChange `json:"tags"`
	Channels  []DisturbanceChannel   `json:"channels"`
}

// DefaultSignals returns a typical microprocessor line protection relay signal table.
func DefaultSignals() []SignalEntry {
	return []SignalEntry{
		{FUN: FunDistance, INF: InfAutoRecloser, Name: "距离保护 自动重合闸投入", NameEn: "Distance Auto-Recloser Active", TypeID: TypeTimeTagged, DPI: DPIOn, InGI: true, Writable: true},
		{FUN: FunDistance, INF: InfTeleprotection, Name: "距离保护 纵联保护投入", NameEn: "Distance Teleprotection Active", TypeID: TypeTimeTagged, DPI: DPIOff, InGI: true, Writable: true},
		{FUN: FunDistance, INF: InfProtectionActive, Name: "距离保护 总投入", NameEn: "Distance Protection Active", TypeID: TypeTimeTagged, DPI: DPIOn, InGI: true, Writable: true},
		{FUN: FunDistance, INF: InfTestMode, Name: "距离保护 测试模式", NameEn: "Distance Test Mode", TypeID: TypeTimeTagged, DPI: DPIOff, InGI: true},
		{FUN: FunDistance, INF: InfChar1, Name: "距离保护 定值区 1", NameEn: "Distance Characteristic 1", TypeID: TypeTimeTagged, DPI: DPIOn, InGI: true, Writable: true},
		{FUN: FunDistance, INF: InfChar2, Name: "距离保护 定值区 2", NameEn: "Distance Characteristic 2", TypeID: TypeTimeTagged, DPI: DPIOff, InGI: true, Writable: true},
		{FUN: FunDistance, INF: InfTripCircuitSup, Name: "跳闸回路监视", NameEn: "Trip Circuit Supervision", TypeID: TypeTimeTagged, DPI: DPIOn, InGI: true},
		{FUN: FunDistance, INF: InfGroupWarning, Name: "装置总告警", NameEn: "Group Warning", TypeID: TypeTimeTagged, DPI: DPIOff, InGI: true},
		{FUN: FunDistance, INF: InfGeneralStart, Name: "距离保护 总启动", NameEn: "Distance General Start", TypeID: TypeRelTimeTagged, DPI: DPIOff, InGI: true, RET: 12, FAN: 1},
		{FUN: FunDistance, INF: InfGeneralTrip, Name: "距离保护 总跳闸", NameEn: "Distance General Trip", TypeID: TypeRelTimeTagged, DPI: DPIOff, InGI: false, RET: 45, FAN: 1},
		{FUN: FunDistance, INF: InfZone1, Name: "距离 I 段动作", NameEn: "Distance Zone 1 Trip", TypeID: TypeRelTimeTagged, DPI: DPIOff, InGI: false, RET: 42, FAN: 1},
		{FUN: FunOvercurrent, INF: InfProtectionActive, Name: "过流保护 投入", NameEn: "Overcurrent Protection Active", TypeID: TypeTimeTagged, DPI: DPIOn, InGI: true, Writable: true},
		{FUN: FunOvercurrent, INF: InfTripOvercurrent1, Name: "过流 I 段跳闸", NameEn: "Overcurrent I> Trip", TypeID: TypeRelTimeTagged, DPI: DPIOff, InGI: false, RET: 55, FAN: 1},
	}
}

// DefaultMeasGroups returns preset ASDU 3 and ASDU 9 measurand groups.
func DefaultMeasGroups() []MeasGroupEntry {
	return []MeasGroupEntry{
		{
			FUN: FunDistance, INF: InfMeasurandsIVPQ, TypeID: TypeMeasurands1,
			Name:   "ASDU 3 综合遥测 (I, V, P, Q)",
			Labels: []string{"I", "V", "P", "Q"},
			Values: []float64{0.420, 0.833, 0.360, 0.140},
			Units:  []string{"pu", "pu", "pu", "pu"},
		},
		{
			FUN: FunDistance, INF: InfMeasurandsIVPQf, TypeID: TypeMeasurands2,
			Name:   "ASDU 9 全量遥测 (IL1..3, VL1..3, P, Q, f)",
			Labels: []string{"IL1", "IL2", "IL3", "VL1E", "VL2E", "VL3E", "P", "Q", "f"},
			Values: []float64{0.415, 0.422, 0.418, 0.832, 0.834, 0.831, 0.358, 0.135, 0.833},
			Units:  []string{"pu", "pu", "pu", "pu", "pu", "pu", "pu", "pu", "pu"},
		},
	}
}

// DefaultGenericEntries returns preset generic service headings and relay settings (FUN=254).
func DefaultGenericEntries() []GenericEntry {
	return []GenericEntry{
		{Group: 1, Entry: 0, Name: "保护定值组", DataType: "ascii", Value: "Protection Settings", Writable: false},
		{Group: 1, Entry: 1, Name: "距离I段整定阻抗", DataType: "float32", Value: "12.500", Unit: "Ω", Writable: true, Min: 0.1, Max: 200},
		{Group: 1, Entry: 2, Name: "过流I段动作电流", DataType: "float32", Value: "4.200", Unit: "A", Writable: true, Min: 0.1, Max: 50},
		{Group: 1, Entry: 3, Name: "重合闸延时", DataType: "uint16", Value: "800", Unit: "ms", Writable: true, Min: 50, Max: 10000},
		{Group: 1, Entry: 4, Name: "当前定值区号", DataType: "uint8", Value: "1", Unit: "", Writable: true, Min: 1, Max: 4},
		{Group: 2, Entry: 0, Name: "装置参数组", DataType: "ascii", Value: "Device Parameters", Writable: false},
		{Group: 2, Entry: 1, Name: "装置型号", DataType: "ascii", Value: "PSL-621U", Unit: "", Writable: false},
		{Group: 2, Entry: 2, Name: "额定一次电流", DataType: "float32", Value: "1200.000", Unit: "A", Writable: false, Min: 1, Max: 10000},
	}
}

// DefaultDisturbances builds one realistic 50 Hz fault oscillography record (FAN=1, 4 channels, 50 samples @ 1 kHz).
func DefaultDisturbances() []DisturbanceRecord {
	const samples = 50
	const intervalUs = 1000 // 1 kHz -> 20 samples per 50 Hz cycle
	makeWave := func(preAmp, faultAmp, phaseDeg float64, sag bool) []int16 {
		out := make([]int16, samples)
		phase := phaseDeg * math.Pi / 180.0
		for i := 0; i < samples; i++ {
			t := float64(i) * float64(intervalUs) / 1e6
			amp := preAmp
			if i >= 10 && i < 42 {
				if sag {
					amp = faultAmp
				} else {
					amp = faultAmp
				}
			}
			val := amp * math.Sin(2*math.Pi*50*t+phase)
			if val > 0.99 {
				val = 0.99
			} else if val < -0.99 {
				val = -0.99
			}
			out[i] = int16(math.Round(val * 32767.0))
		}
		return out
	}

	t0 := time.Date(2026, 12, 1, 10, 30, 0, 0, time.Local)
	return []DisturbanceRecord{
		{
			FAN:       1,
			NOF:       1,
			SOF:       SOFTrip,
			TOV:       TOVInstantaneous,
			Interval:  intervalUs,
			StartTime: t0.Format(time.RFC3339),
			Tags: []DisturbanceTagChange{
				{TAP: 0, FUN: FunDistance, INF: InfGeneralStart, DPI: DPIOff},
				{TAP: 0, FUN: FunDistance, INF: InfGeneralTrip, DPI: DPIOff},
				{TAP: 10, FUN: FunDistance, INF: InfGeneralStart, DPI: DPIOn},
				{TAP: 22, FUN: FunDistance, INF: InfGeneralTrip, DPI: DPIOn},
				{TAP: 42, FUN: FunDistance, INF: InfGeneralTrip, DPI: DPIOff},
			},
			Channels: []DisturbanceChannel{
				{ACC: ACCIL1, Name: "IL1", RPV: 1200, RSV: 5, RFA: 1.0, Values: makeWave(0.18, 0.85, 0, false)},
				{ACC: ACCIL2, Name: "IL2", RPV: 1200, RSV: 5, RFA: 1.0, Values: makeWave(0.18, 0.22, -120, false)},
				{ACC: ACCIL3, Name: "IL3", RPV: 1200, RSV: 5, RFA: 1.0, Values: makeWave(0.18, 0.22, 120, false)},
				{ACC: ACCVL1E, Name: "VL1E", RPV: 127017, RSV: 57.735, RFA: 1.0, Values: makeWave(0.75, 0.25, 0, true)},
			},
		},
	}
}
