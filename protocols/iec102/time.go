package iec102

import (
	"fmt"
	"time"
)

const (
	SizeCP40 = 5
	SizeCP56 = 7
)

// CP40Time2a (TimeA) is the 5-octet binary time format of IEC 60870-5-102:
// minute+TIS+IV, hour+Res1+SU, day+weekday(1=Mon..7=Sun), month+ETI+PTI, year(0..99)+Res2.
type CP40Time2a struct {
	Minute     uint8 // 0..59 (6 bits)
	Hour       uint8 // 0..23 (5 bits)
	Day        uint8 // 1..31 (5 bits)
	Weekday    uint8 // 1=Monday..7=Sunday, 0=unused (3 bits)
	Month      uint8 // 1..12 (4 bits)
	Year       uint8 // 0..99 -> 2000..2099 (7 bits)
	Invalid    bool  // IV (byte 0, bit 7)
	TIS        bool  // Tariff information switch (byte 0, bit 6)
	SummerTime bool  // SU (byte 1, bit 7)
	ETI        uint8 // Energy tariff info 0..3 (byte 3, bits 4..5)
	PTI        uint8 // Power tariff info 0..3 (byte 3, bits 6..7)
	Res1       uint8 // Spare bits 5..6 of byte 1
	Res2       bool  // Spare bit 7 of byte 4
}

func locOrLocal(loc *time.Location) *time.Location {
	if loc == nil {
		return time.Local
	}
	return loc
}

// CP40FromTime converts t into CP40Time2a in loc (defaults to time.Local when nil).
func CP40FromTime(t time.Time, loc *time.Location) CP40Time2a {
	t = t.In(locOrLocal(loc))
	wd := uint8(t.Weekday())
	if wd == 0 {
		wd = 7
	}
	y := t.Year()
	inv := y < 2000 || y > 2099
	return CP40Time2a{
		Minute:     uint8(t.Minute() & 0x3F),
		Hour:       uint8(t.Hour() & 0x1F),
		Day:        uint8(t.Day() & 0x1F),
		Weekday:    wd & 0x07,
		Month:      uint8(t.Month() & 0x0F),
		Year:       uint8(((y % 100) + 100) % 100),
		Invalid:    inv,
		SummerTime: t.IsDST(),
	}
}

// Encode serializes CP40Time2a to 5 bytes.
func (t CP40Time2a) Encode() []byte {
	m := t.Minute & 0x3F
	if t.TIS {
		m |= 0x40
	}
	if t.Invalid {
		m |= 0x80
	}
	h := (t.Hour & 0x1F) | ((t.Res1 & 0x03) << 5)
	if t.SummerTime {
		h |= 0x80
	}
	d := (t.Day & 0x1F) | ((t.Weekday & 0x07) << 5)
	mo := (t.Month & 0x0F) | ((t.ETI & 0x03) << 4) | ((t.PTI & 0x03) << 6)
	y := t.Year & 0x7F
	if t.Res2 {
		y |= 0x80
	}
	return []byte{m, h, d, mo, y}
}

// DecodeCP40 decodes 5 bytes into CP40Time2a.
func DecodeCP40(b []byte) (CP40Time2a, error) {
	if len(b) < SizeCP40 {
		return CP40Time2a{}, fmt.Errorf("%w: CP40Time2a needs %d bytes, got %d", ErrASDUShort, SizeCP40, len(b))
	}
	return CP40Time2a{
		Minute:     b[0] & 0x3F,
		TIS:        b[0]&0x40 != 0,
		Invalid:    b[0]&0x80 != 0,
		Hour:       b[1] & 0x1F,
		Res1:       (b[1] >> 5) & 0x03,
		SummerTime: b[1]&0x80 != 0,
		Day:        b[2] & 0x1F,
		Weekday:    (b[2] >> 5) & 0x07,
		Month:      b[3] & 0x0F,
		ETI:        (b[3] >> 4) & 0x03,
		PTI:        (b[3] >> 6) & 0x03,
		Year:       b[4] & 0x7F,
		Res2:       b[4]&0x80 != 0,
	}, nil
}

// ToTime converts CP40Time2a into time.Time in loc. ok is false for invalid dates.
func (t CP40Time2a) ToTime(loc *time.Location) (time.Time, bool) {
	return civilTime(int(t.Year), int(t.Month), int(t.Day), int(t.Hour), int(t.Minute), 0, 0, t.SummerTime, locOrLocal(loc))
}

// IsZero reports whether all date/time digits are zero (wildcard / unspecified).
func (t CP40Time2a) IsZero() bool {
	return t.Year == 0 && t.Month == 0 && t.Day == 0 && t.Hour == 0 && t.Minute == 0
}

// String formats CP40Time2a cleanly as "YYYY-MM-DD HH:MM [flags]".
func (t CP40Time2a) String() string {
	s := fmt.Sprintf("20%02d-%02d-%02d %02d:%02d", t.Year, t.Month, t.Day, t.Hour, t.Minute)
	if t.SummerTime {
		s += " SU"
	}
	if t.Invalid {
		s += " IV"
	}
	if t.TIS {
		s += " TIS"
	}
	if t.ETI != 0 {
		s += fmt.Sprintf(" ETI=%d", t.ETI)
	}
	if t.PTI != 0 {
		s += fmt.Sprintf(" PTI=%d", t.PTI)
	}
	return s
}

// CP56Time2b (TimeB) is the 7-octet binary time format of IEC 60870-5-102:
// uint16 LE with ms (0..999) in bits 0..9 and second (0..59) in bits 10..15,
// followed by the 5 octets of CP40Time2a.
// Note: This differs from IEC 101/104 CP56Time2a which encodes sec*1000+ms.
type CP56Time2b struct {
	Millisecond uint16 // 0..999 (10 bits)
	Second      uint8  // 0..59 (6 bits)
	CP40Time2a
}

// CP56FromTime converts t into CP56Time2b in loc (defaults to time.Local when nil).
func CP56FromTime(t time.Time, loc *time.Location) CP56Time2b {
	t = t.In(locOrLocal(loc))
	return CP56Time2b{
		Millisecond: uint16((t.Nanosecond() / int(time.Millisecond)) & 0x3FF),
		Second:      uint8(t.Second() & 0x3F),
		CP40Time2a:  CP40FromTime(t, loc),
	}
}

// Encode serializes CP56Time2b to 7 bytes.
func (t CP56Time2b) Encode() []byte {
	w := (t.Millisecond & 0x3FF) | (uint16(t.Second&0x3F) << 10)
	out := make([]byte, 0, SizeCP56)
	out = append(out, byte(w&0xFF), byte(w>>8))
	out = append(out, t.CP40Time2a.Encode()...)
	return out
}

// DecodeCP56 decodes 7 bytes into CP56Time2b.
func DecodeCP56(b []byte) (CP56Time2b, error) {
	if len(b) < SizeCP56 {
		return CP56Time2b{}, fmt.Errorf("%w: CP56Time2b needs %d bytes, got %d", ErrASDUShort, SizeCP56, len(b))
	}
	w := uint16(b[0]) | (uint16(b[1]) << 8)
	cp40, err := DecodeCP40(b[2:7])
	if err != nil {
		return CP56Time2b{}, err
	}
	return CP56Time2b{
		Millisecond: w & 0x3FF,
		Second:      uint8(w >> 10),
		CP40Time2a:  cp40,
	}, nil
}

// ToTime converts CP56Time2b into time.Time in loc.
func (t CP56Time2b) ToTime(loc *time.Location) (time.Time, bool) {
	return civilTime(int(t.Year), int(t.Month), int(t.Day), int(t.Hour), int(t.Minute), int(t.Second), int(t.Millisecond), t.SummerTime, locOrLocal(loc))
}

// String formats CP56Time2b cleanly as "YYYY-MM-DD HH:MM:SS.mmm [flags]".
func (t CP56Time2b) String() string {
	s := fmt.Sprintf("20%02d-%02d-%02d %02d:%02d:%02d.%03d", t.Year, t.Month, t.Day, t.Hour, t.Minute, t.Second, t.Millisecond)
	if t.SummerTime {
		s += " SU"
	}
	if t.Invalid {
		s += " IV"
	}
	if t.TIS {
		s += " TIS"
	}
	return s
}

func civilTime(year, month, day, hour, minute, sec, ms int, su bool, loc *time.Location) (time.Time, bool) {
	tt := time.Date(2000+year, time.Month(month), day, hour, minute, sec, ms*int(time.Millisecond), loc)
	ok := year <= 99 && month >= 1 && month <= 12 && day >= 1 && hour <= 23 && minute <= 59 && sec <= 59 && ms <= 999 &&
		tt.Day() == day && int(tt.Month()) == month && tt.Hour() == hour
	if ok && tt.IsDST() != su {
		for _, d := range []time.Duration{time.Hour, -time.Hour} {
			alt := tt.Add(d)
			if alt.IsDST() == su && alt.Hour() == hour && alt.Minute() == minute {
				return alt, true
			}
		}
	}
	return tt, ok
}
