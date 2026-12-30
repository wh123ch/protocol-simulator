package fins

import (
	"encoding/binary"
	"errors"
	"time"

	"protosim/core"
)

// Additional Omron FINS bit-level memory area codes.
const (
	AreaWRBit byte = 0x31
	AreaHRBit byte = 0x32
)

func bitAreaToWord(code byte) (byte, bool) {
	switch code {
	case AreaDMBit:
		return AreaDMWord, true
	case AreaCIOBit:
		return AreaCIOWord, true
	case AreaWRBit:
		return AreaWRWord, true
	case AreaHRBit:
		return AreaHRWord, true
	default:
		return 0, false
	}
}

func parseBitAreaCode(s string) byte {
	switch s {
	case "DM", "D":
		return AreaDMBit
	case "CIO":
		return AreaCIOBit
	case "WR", "W":
		return AreaWRBit
	case "HR", "H":
		return AreaHRBit
	default:
		return AreaDMBit
	}
}

func toBCD(v int) byte {
	v %= 100
	return byte(((v / 10) << 4) | (v % 10))
}

func fromBCD(b byte) int {
	return int((b>>4)&0x0F)*10 + int(b&0x0F)
}

// SetRoute registers a remote DNA -> gateway node mapping for relay/routing checks.
func (s *Server) SetRoute(dna, gateway byte) {
	s.mu.Lock()
	if s.routes == nil {
		s.routes = make(map[byte]byte)
	}
	s.routes[dna] = gateway
	s.mu.Unlock()
}

// handleExtendedFINS handles bit-level 0101/0102, forced set/reset 2301/2302, clock 0701/0702.
func (s *Server) handleExtendedFINS(hdr []byte, mrc, src byte, raw []byte) ([]byte, bool) {
	switch {
	case mrc == 0x01 && src == 0x01 && len(raw) >= 18: // Bit-level Read
		wArea, isBit := bitAreaToWord(raw[12])
		if !isBit {
			return nil, false
		}
		addr := int(binary.BigEndian.Uint16(raw[13:15]))
		bitPos := int(raw[15])
		cnt := int(binary.BigEndian.Uint16(raw[16:18]))
		if bitPos > 15 {
			return append(hdr, 0x11, 0x03), true
		}
		s.mu.RLock()
		buf, ok := s.mem[wArea]
		if !ok || addr*16+bitPos+cnt > len(buf)*16 {
			s.mu.RUnlock()
			return append(hdr, 0x11, 0x01), true
		}
		out := append(hdr, 0x00, 0x00)
		for i := 0; i < cnt; i++ {
			tot := addr*16 + bitPos + i
			w := buf[tot/16]
			if w&(1<<(tot%16)) != 0 {
				out = append(out, 0x01)
			} else {
				out = append(out, 0x00)
			}
		}
		s.mu.RUnlock()
		return out, true

	case mrc == 0x01 && src == 0x02 && len(raw) >= 18: // Bit-level Write
		wArea, isBit := bitAreaToWord(raw[12])
		if !isBit {
			return nil, false
		}
		addr := int(binary.BigEndian.Uint16(raw[13:15]))
		bitPos := int(raw[15])
		cnt := int(binary.BigEndian.Uint16(raw[16:18]))
		data := raw[18:]
		if bitPos > 15 {
			return append(hdr, 0x11, 0x03), true
		}
		if len(data) < cnt {
			return append(hdr, 0x10, 0x02), true
		}
		s.mu.Lock()
		buf, ok := s.mem[wArea]
		if !ok || addr*16+bitPos+cnt > len(buf)*16 {
			s.mu.Unlock()
			return append(hdr, 0x11, 0x01), true
		}
		for i := 0; i < cnt; i++ {
			tot := addr*16 + bitPos + i
			bit := uint16(1 << (tot % 16))
			if data[i] != 0 {
				buf[tot/16] |= bit
			} else {
				buf[tot/16] &^= bit
			}
		}
		s.mu.Unlock()
		return append(hdr, 0x00, 0x00), true

	case mrc == 0x23 && src == 0x01 && len(raw) >= 14: // Forced Set/Reset
		cnt := int(binary.BigEndian.Uint16(raw[12:14]))
		if len(raw) < 14+cnt*6 {
			return append(hdr, 0x10, 0x02), true
		}
		s.mu.Lock()
		if s.forced == nil {
			s.forced = make(map[string]bool)
		}
		for i := 0; i < cnt; i++ {
			off := 14 + i*6
			spec := binary.BigEndian.Uint16(raw[off : off+2])
			area := raw[off+2]
			addr := int(binary.BigEndian.Uint16(raw[off+3 : off+5]))
			bp := int(raw[off+5])
			wArea, ok := bitAreaToWord(area)
			if !ok {
				wArea = area
			}
			buf, ok := s.mem[wArea]
			if !ok || addr >= len(buf) || bp > 15 {
				s.mu.Unlock()
				return append(hdr, 0x11, 0x01), true
			}
			bit := uint16(1 << bp)
			key := string([]byte{wArea, byte(addr >> 8), byte(addr), byte(bp)})
			switch spec {
			case 0x0001: // Force Set
				buf[addr] |= bit
				s.forced[key] = true
			case 0x0000: // Force Reset
				buf[addr] &^= bit
				s.forced[key] = false
			case 0x8000, 0x8001: // Release
				delete(s.forced, key)
			}
		}
		s.mu.Unlock()
		return append(hdr, 0x00, 0x00), true

	case mrc == 0x23 && src == 0x02: // Forced Set/Reset Cancel
		s.mu.Lock()
		s.forced = make(map[string]bool)
		s.mu.Unlock()
		return append(hdr, 0x00, 0x00), true

	case mrc == 0x07 && src == 0x01: // Clock Read
		s.mu.RLock()
		t := time.Now().Add(s.clockOffset)
		s.mu.RUnlock()
		out := append(hdr, 0x00, 0x00,
			toBCD(t.Year()%100), toBCD(int(t.Month())), toBCD(t.Day()),
			toBCD(t.Hour()), toBCD(t.Minute()), toBCD(t.Second()), toBCD(int(t.Weekday())),
		)
		return out, true

	case mrc == 0x07 && src == 0x02 && len(raw) >= 18: // Clock Write
		yy := 2000 + fromBCD(raw[12])
		mm := time.Month(fromBCD(raw[13]))
		dd := fromBCD(raw[14])
		hh := fromBCD(raw[15])
		mi := fromBCD(raw[16])
		ss := 0
		if len(raw) >= 18 {
			ss = fromBCD(raw[17])
		}
		target := time.Date(yy, mm, dd, hh, mi, ss, 0, time.Local)
		s.mu.Lock()
		s.clockOffset = target.Sub(time.Now())
		s.mu.Unlock()
		return append(hdr, 0x00, 0x00), true

	default:
		return nil, false
	}
}

// --- Client extension methods ---

func (c *Client) ReadBits(areaNameStr string, wordAddr uint16, bitPos byte, count uint16) ([]bool, error) {
	p := []byte{parseBitAreaCode(areaNameStr), byte(wordAddr >> 8), byte(wordAddr), bitPos, byte(count >> 8), byte(count)}
	data, err := c.exchange(0x01, 0x01, p)
	if err != nil {
		return nil, err
	}
	out := make([]bool, len(data))
	for i, b := range data {
		out[i] = b != 0
	}
	return out, nil
}

func (c *Client) WriteBits(areaNameStr string, wordAddr uint16, bitPos byte, vals []bool) error {
	p := []byte{parseBitAreaCode(areaNameStr), byte(wordAddr >> 8), byte(wordAddr), bitPos, byte(len(vals) >> 8), byte(len(vals))}
	for _, v := range vals {
		if v {
			p = append(p, 1)
		} else {
			p = append(p, 0)
		}
	}
	_, err := c.exchange(0x01, 0x02, p)
	return err
}

func (c *Client) ForceBit(areaNameStr string, wordAddr uint16, bitPos byte, set bool) error {
	spec := uint16(0x0000)
	if set {
		spec = 0x0001
	}
	p := []byte{0x00, 0x01, byte(spec >> 8), byte(spec), parseBitAreaCode(areaNameStr), byte(wordAddr >> 8), byte(wordAddr), bitPos}
	_, err := c.exchange(0x23, 0x01, p)
	return err
}

func (c *Client) ForceCancel() error {
	_, err := c.exchange(0x23, 0x02, nil)
	return err
}

func (c *Client) ReadClock() (time.Time, error) {
	d, err := c.exchange(0x07, 0x01, nil)
	if err != nil {
		return time.Time{}, err
	}
	if len(d) < 6 {
		return time.Time{}, errors.New(core.Tr("FINS 0701 时钟应答过短", "FINS 0701 clock response too short"))
	}
	return time.Date(2000+fromBCD(d[0]), time.Month(fromBCD(d[1])), fromBCD(d[2]),
		fromBCD(d[3]), fromBCD(d[4]), fromBCD(d[5]), 0, time.Local), nil
}

func (c *Client) WriteClock(t time.Time) error {
	p := []byte{
		toBCD(t.Year() % 100), toBCD(int(t.Month())), toBCD(t.Day()),
		toBCD(t.Hour()), toBCD(t.Minute()), toBCD(t.Second()), toBCD(int(t.Weekday())),
	}
	_, err := c.exchange(0x07, 0x02, p)
	return err
}
