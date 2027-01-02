package iec102

import (
	"time"
)

// CounterChannel models one integrated energy counter channel on the RTU.
type CounterChannel struct {
	IOA         uint8   `json:"ioa"`
	Name        string  `json:"name"`
	NameEn      string  `json:"nameEn"`
	Unit        string  `json:"unit"`
	Value       uint32  `json:"value"`       // current cumulative reading (raw integer pulses/kWh*scale)
	StepPerTick uint32  `json:"stepPerTick"` // delta added on each 15-min interval roll
	Scale       float64 `json:"scale"`       // display multiplier (e.g. 0.01 -> 123456 = 1234.56 kWh)
	Quality     uint8   `json:"quality"`     // IV(7) CA(6) CY(5) SEQ(0..4)
}

func (c CounterChannel) DisplayName(en bool) string {
	if en && c.NameEn != "" {
		return c.NameEn
	}
	return c.Name
}

// HistoryPoint stores one channel reading inside a historical integration period.
type HistoryPoint struct {
	IOA     uint8  `json:"ioa"`
	Value   uint32 `json:"value"`
	Quality uint8  `json:"quality"`
}

// HistoryRecord stores one 15-minute (or billing) integration period snapshot.
type HistoryRecord struct {
	RAD       uint8          `json:"rad"`       // 1=Accounting(billing), 11=Operational period 1
	Family    string         `json:"family"`    // "accounting" | "operational"
	Timestamp string         `json:"timestamp"` // RFC3339 or "2006-01-02 15:04"
	Points    []HistoryPoint `json:"points"`
}

// SOERecord stores one single-point event (M_SP_TA_2) on the RTU.
type SOERecord struct {
	SPA       uint8  `json:"spa"`       // single-point address
	Name      string `json:"name"`      // localized label
	On        bool   `json:"on"`        // SPI (bit 0)
	Qualifier uint8  `json:"qualifier"` // SPQ (bits 1..7, 0..127)
	Timestamp string `json:"timestamp"` // RFC3339Nano
}

// DefaultChannels returns 8 standard substation energy metering channels:
// Active Import Total/Sharp/Peak/Flat/Valley, Active Export Total, Reactive Import/Export Total.
func DefaultChannels() []CounterChannel {
	return []CounterChannel{
		{IOA: 1, Name: "正向有功总", NameEn: "Active Import Total", Unit: "kWh", Value: 125480, StepPerTick: 120, Scale: 0.01, Quality: 0},
		{IOA: 2, Name: "正向有功尖", NameEn: "Active Import Sharp", Unit: "kWh", Value: 18420, StepPerTick: 18, Scale: 0.01, Quality: 0},
		{IOA: 3, Name: "正向有功峰", NameEn: "Active Import Peak", Unit: "kWh", Value: 41260, StepPerTick: 42, Scale: 0.01, Quality: 0},
		{IOA: 4, Name: "正向有功平", NameEn: "Active Import Flat", Unit: "kWh", Value: 39800, StepPerTick: 36, Scale: 0.01, Quality: 0},
		{IOA: 5, Name: "正向有功谷", NameEn: "Active Import Valley", Unit: "kWh", Value: 26000, StepPerTick: 24, Scale: 0.01, Quality: 0},
		{IOA: 6, Name: "反向有功总", NameEn: "Active Export Total", Unit: "kWh", Value: 6420, StepPerTick: 8, Scale: 0.01, Quality: 0},
		{IOA: 7, Name: "正向无功总", NameEn: "Reactive Import Total", Unit: "kvarh", Value: 32150, StepPerTick: 30, Scale: 0.01, Quality: 0},
		{IOA: 8, Name: "反向无功总", NameEn: "Reactive Export Total", Unit: "kvarh", Value: 4180, StepPerTick: 5, Scale: 0.01, Quality: 0},
	}
}

// DefaultHistory generates 12 pre-seeded 15-minute historical integration records
// for both operational (RAD=11) and accounting/billing (RAD=1) records.
func DefaultHistory(channels []CounterChannel) []HistoryRecord {
	if len(channels) == 0 {
		channels = DefaultChannels()
	}
	base := time.Now().Truncate(15 * time.Minute)
	const count = 12
	out := make([]HistoryRecord, 0, count*2)

	// Oldest -> newest so sequential multi-frame draining mirrors real meters.
	for i := count - 1; i >= 0; i-- {
		ts := base.Add(-time.Duration(i) * 15 * time.Minute)
		opPts := make([]HistoryPoint, len(channels))
		accPts := make([]HistoryPoint, len(channels))
		seq := uint8((count - i) % 32)
		for idx, ch := range channels {
			back := uint32(i) * ch.StepPerTick
			val := ch.Value
			if val > back {
				val -= back
			} else {
				val = 0
			}
			// Include one adjusted/carry sample flag on the oldest record for diagnostics.
			q := seq & QualitySeqMask
			if i == count-1 && ch.IOA == 6 {
				q |= QualityAdjusted
			}
			opPts[idx] = HistoryPoint{IOA: ch.IOA, Value: val, Quality: q}
			// Accounting (billing) records carry slightly offset cumulative meter values.
			accVal := val + 100000
			accPts[idx] = HistoryPoint{IOA: ch.IOA, Value: accVal, Quality: q}
		}
		out = append(out,
			HistoryRecord{
				RAD:       RecordPeriod1,
				Family:    "operational",
				Timestamp: ts.Format(time.RFC3339),
				Points:    opPts,
			},
			HistoryRecord{
				RAD:       RecordAccountingPeriod,
				Family:    "accounting",
				Timestamp: ts.Format(time.RFC3339),
				Points:    accPts,
			},
		)
	}
	return out
}

// DefaultSOEs returns initial single-point event entries (e.g. door open, CT alarm, power fail).
func DefaultSOEs() []SOERecord {
	now := time.Now()
	return []SOERecord{
		{SPA: 1, Name: "采集终端上电", On: true, Qualifier: 0, Timestamp: now.Add(-120 * time.Minute).Format(time.RFC3339Nano)},
		{SPA: 2, Name: "表计箱门开启告警", On: true, Qualifier: 0, Timestamp: now.Add(-75 * time.Minute).Format(time.RFC3339Nano)},
		{SPA: 2, Name: "表计箱门关闭复归", On: false, Qualifier: 0, Timestamp: now.Add(-70 * time.Minute).Format(time.RFC3339Nano)},
		{SPA: 3, Name: "1#电能表时钟同步完成", On: true, Qualifier: 0, Timestamp: now.Add(-30 * time.Minute).Format(time.RFC3339Nano)},
	}
}

func parseRecordTime(s string) (time.Time, bool) {
	if s == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02 15:04:05",
		"2006-01-02 15:04",
	} {
		if t, err := time.ParseInLocation(layout, s, time.Local); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}
