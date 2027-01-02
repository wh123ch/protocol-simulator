package c37118

import (
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"strings"
	"time"
)

// CRC16CCITT computes IEEE C37.118.2 CRC-16-CCITT (FALSE):
// poly 0x1021, init 0xFFFF, non-reflected, xorout 0x0000.
// Standard check vector: CRC16CCITT([]byte("123456789")) == 0x29B1.
func CRC16CCITT(data []byte) uint16 {
	var crc uint16 = 0xFFFF
	for _, b := range data {
		crc ^= uint16(b) << 8
		for i := 0; i < 8; i++ {
			if crc&0x8000 != 0 {
				crc = (crc << 1) ^ 0x1021
			} else {
				crc <<= 1
			}
		}
	}
	return crc
}

// Header is the 14-byte common prefix of every IEEE C37.118.2 frame.
type Header struct {
	FrameType   uint8
	Version     uint8
	FrameSize   uint16
	IDCode      uint16
	SOC         uint32
	TimeQuality uint8  // raw byte (bits 6..4 leap second flags, bits 3..0 TQ code)
	FracSec     uint32 // 24-bit fractional second counter (0..TIME_BASE-1)
}

// TimeToSOCFrac converts a Go time.Time into C37.118 SOC + 24-bit FRACSEC.
func TimeToSOCFrac(t time.Time, timeBase uint32) (soc uint32, frac uint32) {
	if timeBase == 0 {
		timeBase = DefaultTimeBase
	}
	u := t.UTC()
	soc = uint32(u.Unix())
	frac = uint32((uint64(u.Nanosecond()) * uint64(timeBase)) / 1_000_000_000)
	if frac > 0x00FFFFFF {
		frac = 0x00FFFFFF
	}
	return soc, frac
}

// SOCFracToTime reconstructs a UTC time.Time from SOC, FRACSEC, and TIME_BASE.
func SOCFracToTime(soc, frac, timeBase uint32) time.Time {
	if timeBase == 0 {
		timeBase = DefaultTimeBase
	}
	ns := int64((uint64(frac&0x00FFFFFF) * 1_000_000_000) / uint64(timeBase))
	return time.Unix(int64(soc), ns).UTC()
}

// EncodeHeader serializes the 14-byte common header into dst (must be >= 14 bytes).
func EncodeHeader(dst []byte, h Header) {
	dst[0] = SyncByte
	dst[1] = ((h.FrameType & 0x07) << 4) | (h.Version & 0x0F)
	binary.BigEndian.PutUint16(dst[2:4], h.FrameSize)
	binary.BigEndian.PutUint16(dst[4:6], h.IDCode)
	binary.BigEndian.PutUint32(dst[6:10], h.SOC)
	fs := (uint32(h.TimeQuality) << 24) | (h.FracSec & 0x00FFFFFF)
	binary.BigEndian.PutUint32(dst[10:14], fs)
}

// ParseHeader decodes the 14-byte common header and verifies sync byte.
func ParseHeader(raw []byte) (Header, error) {
	if len(raw) < HeaderSize {
		return Header{}, ErrFrameTooShort
	}
	if raw[0] != SyncByte {
		return Header{}, ErrBadSync
	}
	fs := binary.BigEndian.Uint32(raw[10:14])
	return Header{
		FrameType:   (raw[1] >> 4) & 0x07,
		Version:     raw[1] & 0x0F,
		FrameSize:   binary.BigEndian.Uint16(raw[2:4]),
		IDCode:      binary.BigEndian.Uint16(raw[4:6]),
		SOC:         binary.BigEndian.Uint32(raw[6:10]),
		TimeQuality: uint8(fs >> 24),
		FracSec:     fs & 0x00FFFFFF,
	}, nil
}

// WrapFrame wraps payload with a 14-byte C37.118 header and 2-byte big-endian CRC-16-CCITT.
func WrapFrame(frameType, version uint8, idCode uint16, soc uint32, tq uint8, frac uint32, payload []byte) ([]byte, error) {
	total := HeaderSize + len(payload) + CRCSize
	if total > MaxFrameSize {
		return nil, fmt.Errorf("c37118: frame size %d exceeds %d", total, MaxFrameSize)
	}
	buf := make([]byte, total)
	EncodeHeader(buf[:HeaderSize], Header{
		FrameType:   frameType,
		Version:     version,
		FrameSize:   uint16(total),
		IDCode:      idCode,
		SOC:         soc,
		TimeQuality: tq,
		FracSec:     frac,
	})
	copy(buf[HeaderSize:], payload)
	crc := CRC16CCITT(buf[:total-CRCSize])
	binary.BigEndian.PutUint16(buf[total-CRCSize:], crc)
	return buf, nil
}

// VerifyFrame checks sync byte, minimum length, FRAMESIZE equality, and CRC-16-CCITT.
func VerifyFrame(raw []byte) (Header, []byte, error) {
	if len(raw) < MinFrameSize {
		return Header{}, nil, ErrFrameTooShort
	}
	h, err := ParseHeader(raw)
	if err != nil {
		return h, nil, err
	}
	if int(h.FrameSize) < MinFrameSize || int(h.FrameSize) != len(raw) {
		return h, nil, fmt.Errorf("%w: header=%d actual=%d", ErrBadFrameSize, h.FrameSize, len(raw))
	}
	want := CRC16CCITT(raw[:len(raw)-CRCSize])
	got := binary.BigEndian.Uint16(raw[len(raw)-CRCSize:])
	if got != want {
		return h, raw[HeaderSize : len(raw)-CRCSize], fmt.Errorf("%w: got=0x%04X want=0x%04X", ErrBadCRC, got, want)
	}
	return h, raw[HeaderSize : len(raw)-CRCSize], nil
}

// ReadTCPFrame reads a single C37.118 frame from a TCP stream using strict io.ReadFull
// framing: resyncs on non-0xAA bytes, reads SYNC (2B) -> FRAMESIZE (2B) -> remaining bytes.
// If leading garbage noise bytes were skipped before a valid 0xAA frame, skipped holds them.
// On bad FRAMESIZE or bad CRC, the raw bytes read are still returned alongside the error so
// callers can emit diagnostic logs with decoded Fields.
func ReadTCPFrame(r io.Reader) (raw []byte, skipped []byte, err error) {
	var b [1]byte
	for {
		if _, err = io.ReadFull(r, b[:]); err != nil {
			return nil, skipped, err
		}
		if b[0] == SyncByte {
			break
		}
		if len(skipped) < 128 {
			skipped = append(skipped, b[0])
		}
	}
	var hdr3 [3]byte
	if _, err = io.ReadFull(r, hdr3[:]); err != nil {
		return append([]byte{SyncByte}, hdr3[:]...), skipped, err
	}
	frameSize := int(binary.BigEndian.Uint16(hdr3[1:3]))
	if frameSize < MinFrameSize || frameSize > MaxFrameSize {
		bad := []byte{SyncByte, hdr3[0], hdr3[1], hdr3[2]}
		return bad, skipped, fmt.Errorf("%w: %d", ErrBadFrameSize, frameSize)
	}
	frame := make([]byte, frameSize)
	frame[0] = SyncByte
	copy(frame[1:4], hdr3[:])
	if _, err = io.ReadFull(r, frame[4:]); err != nil {
		return frame, skipped, err
	}
	if _, _, verr := VerifyFrame(frame); verr != nil {
		return frame, skipped, verr
	}
	return frame, skipped, nil
}

// --- Channel & PMU Configuration Models for CFG-1 / CFG-2 / CFG-3 ---

// PhasorDef describes a single phasor channel in a PMU block.
type PhasorDef struct {
	Name        string
	IsCurrent   bool    // false=Voltage(V), true=Current(A)
	ScaleFactor uint32  // CFG-2: 24-bit unsigned in 10^-5 V or A per bit (default 1000 => 0.01 V/bit)
	ScaleF32    float32 // CFG-3: float scale factor
	AngleOffDeg float32 // CFG-3: angle offset in degrees
}

// AnalogDef describes a single analog channel in a PMU block.
type AnalogDef struct {
	Name      string
	TypeCode  uint8   // 0=single point, 1=RMS, 2=peak, 65..255=user defined
	ScaleInt  int32   // CFG-2: signed 24-bit user-defined scaling word
	ScaleF32  float32 // CFG-3: float scale factor
	OffsetF32 float32 // CFG-3: float offset
}

// DigitalDef describes a 16-bit digital status word and its 16 bit labels.
type DigitalDef struct {
	Labels     [16]string
	NormalMask uint16
	ValidMask  uint16
}

// PMUConfig holds the complete configuration block of one PMU inside CFG-1/CFG-2/CFG-3.
type PMUConfig struct {
	StationName string
	IDCode      uint16
	Format      uint16 // FormatPolar | FormatPhasorF32 | FormatAnalogF32 | FormatFreqF32
	FNomHz      uint16 // 50 or 60
	CfgCount    uint16
	Phasors     []PhasorDef
	Analogs     []AnalogDef
	Digitals    []DigitalDef
	// Optional CFG-3 metadata.
	GlobalPMUID [GlobalPMUIDLen]byte
	Latitude    float32
	Longitude   float32
	Elevation   float32
	SvcClass    byte // 'P' or 'M'
	WindowUs    uint32
	GroupDlyUs  uint32
}

// ConfigFrame represents a decoded or outgoing CFG-1, CFG-2, or CFG-3 frame.
type ConfigFrame struct {
	Header   Header
	TimeBase uint32
	DataRate int16 // >0 fps, <0 seconds per frame (-2 => 1 frame per 2s)
	PMUs     []PMUConfig
}

func padASCII16(s string) []byte {
	out := make([]byte, ChanNameLen)
	for i := range out {
		out[i] = ' '
	}
	copy(out, []byte(s))
	return out
}

func trimASCII(b []byte) string {
	var sb strings.Builder
	sb.Grow(len(b))
	for _, c := range b {
		if c == 0 {
			continue
		}
		if c < 0x20 || c > 0x7E {
			sb.WriteByte('?')
		} else {
			sb.WriteByte(c)
		}
	}
	return strings.TrimSpace(sb.String())
}

// EncodeConfig12 serializes a CFG-1 (FrameTypeCFG1) or CFG-2 (FrameTypeCFG2) frame.
func EncodeConfig12(frameType uint8, idCode uint16, soc uint32, tq uint8, frac uint32, cfg *ConfigFrame) ([]byte, error) {
	if frameType != FrameTypeCFG1 && frameType != FrameTypeCFG2 {
		return nil, ErrUnknownType
	}
	tb := cfg.TimeBase
	if tb == 0 {
		tb = DefaultTimeBase
	}
	var p []byte
	var tmp4 [4]byte
	var tmp2 [2]byte
	binary.BigEndian.PutUint32(tmp4[:], tb&0x00FFFFFF)
	p = append(p, tmp4[:]...)
	binary.BigEndian.PutUint16(tmp2[:], uint16(len(cfg.PMUs)))
	p = append(p, tmp2[:]...)

	for _, pmu := range cfg.PMUs {
		p = append(p, padASCII16(pmu.StationName)...)
		binary.BigEndian.PutUint16(tmp2[:], pmu.IDCode)
		p = append(p, tmp2[:]...)
		binary.BigEndian.PutUint16(tmp2[:], pmu.Format&0x000F)
		p = append(p, tmp2[:]...)
		binary.BigEndian.PutUint16(tmp2[:], uint16(len(pmu.Phasors)))
		p = append(p, tmp2[:]...)
		binary.BigEndian.PutUint16(tmp2[:], uint16(len(pmu.Analogs)))
		p = append(p, tmp2[:]...)
		binary.BigEndian.PutUint16(tmp2[:], uint16(len(pmu.Digitals)))
		p = append(p, tmp2[:]...)

		for _, ph := range pmu.Phasors {
			p = append(p, padASCII16(ph.Name)...)
		}
		for _, an := range pmu.Analogs {
			p = append(p, padASCII16(an.Name)...)
		}
		for _, dg := range pmu.Digitals {
			for i := 0; i < 16; i++ {
				p = append(p, padASCII16(dg.Labels[i])...)
			}
		}
		for _, ph := range pmu.Phasors {
			var u uint32 = ph.ScaleFactor & 0x00FFFFFF
			if ph.IsCurrent {
				u |= 0x01000000
			}
			binary.BigEndian.PutUint32(tmp4[:], u)
			p = append(p, tmp4[:]...)
		}
		for _, an := range pmu.Analogs {
			u := (uint32(an.TypeCode) << 24) | (uint32(an.ScaleInt) & 0x00FFFFFF)
			binary.BigEndian.PutUint32(tmp4[:], u)
			p = append(p, tmp4[:]...)
		}
		for _, dg := range pmu.Digitals {
			binary.BigEndian.PutUint16(tmp2[:], dg.NormalMask)
			p = append(p, tmp2[:]...)
			binary.BigEndian.PutUint16(tmp2[:], dg.ValidMask)
			p = append(p, tmp2[:]...)
		}
		fnom := uint16(0)
		if pmu.FNomHz == 50 || pmu.FNomHz == 0 {
			fnom = FNom50Hz
		}
		binary.BigEndian.PutUint16(tmp2[:], fnom)
		p = append(p, tmp2[:]...)
		binary.BigEndian.PutUint16(tmp2[:], pmu.CfgCount)
		p = append(p, tmp2[:]...)
	}

	binary.BigEndian.PutUint16(tmp2[:], uint16(cfg.DataRate))
	p = append(p, tmp2[:]...)

	return WrapFrame(frameType, Version2005, idCode, soc, tq, frac, p)
}

// DecodeConfig12 parses a verified CFG-1 or CFG-2 frame.
func DecodeConfig12(raw []byte) (*ConfigFrame, error) {
	h, payload, err := VerifyFrame(raw)
	if err != nil {
		return nil, err
	}
	if h.FrameType != FrameTypeCFG1 && h.FrameType != FrameTypeCFG2 {
		return nil, ErrUnknownType
	}
	return parseConfig12Payload(h, payload)
}

func parseConfig12Payload(h Header, p []byte) (*ConfigFrame, error) {
	if len(p) < 8 {
		return nil, ErrFrameTooShort
	}
	off := 0
	tb := binary.BigEndian.Uint32(p[off:off+4]) & 0x00FFFFFF
	off += 4
	numPMU := int(binary.BigEndian.Uint16(p[off : off+2]))
	off += 2

	cfg := &ConfigFrame{Header: h, TimeBase: tb, PMUs: make([]PMUConfig, 0, numPMU)}
	for i := 0; i < numPMU; i++ {
		if off+26 > len(p) {
			return nil, ErrFrameTooShort
		}
		pmu := PMUConfig{
			StationName: trimASCII(p[off : off+ChanNameLen]),
		}
		off += ChanNameLen
		pmu.IDCode = binary.BigEndian.Uint16(p[off : off+2])
		off += 2
		pmu.Format = binary.BigEndian.Uint16(p[off:off+2]) & 0x000F
		off += 2
		phnmr := int(binary.BigEndian.Uint16(p[off : off+2]))
		off += 2
		annmr := int(binary.BigEndian.Uint16(p[off : off+2]))
		off += 2
		dgnmr := int(binary.BigEndian.Uint16(p[off : off+2]))
		off += 2

		need := (phnmr+annmr+dgnmr*16)*ChanNameLen + (phnmr+annmr+dgnmr)*4 + 4
		if off+need > len(p) {
			return nil, ErrFrameTooShort
		}

		pmu.Phasors = make([]PhasorDef, phnmr)
		for j := 0; j < phnmr; j++ {
			pmu.Phasors[j].Name = trimASCII(p[off : off+ChanNameLen])
			off += ChanNameLen
		}
		pmu.Analogs = make([]AnalogDef, annmr)
		for j := 0; j < annmr; j++ {
			pmu.Analogs[j].Name = trimASCII(p[off : off+ChanNameLen])
			off += ChanNameLen
		}
		pmu.Digitals = make([]DigitalDef, dgnmr)
		for j := 0; j < dgnmr; j++ {
			for b := 0; b < 16; b++ {
				pmu.Digitals[j].Labels[b] = trimASCII(p[off : off+ChanNameLen])
				off += ChanNameLen
			}
		}
		for j := 0; j < phnmr; j++ {
			u := binary.BigEndian.Uint32(p[off : off+4])
			off += 4
			pmu.Phasors[j].IsCurrent = (u >> 24) != 0
			pmu.Phasors[j].ScaleFactor = u & 0x00FFFFFF
			pmu.Phasors[j].ScaleF32 = float32(u&0x00FFFFFF) * 1e-5
		}
		for j := 0; j < annmr; j++ {
			u := binary.BigEndian.Uint32(p[off : off+4])
			off += 4
			pmu.Analogs[j].TypeCode = uint8(u >> 24)
			sc := int32(u & 0x00FFFFFF)
			if sc&0x00800000 != 0 {
				sc |= ^0x00FFFFFF
			}
			pmu.Analogs[j].ScaleInt = sc
			pmu.Analogs[j].ScaleF32 = 1
		}
		for j := 0; j < dgnmr; j++ {
			pmu.Digitals[j].NormalMask = binary.BigEndian.Uint16(p[off : off+2])
			pmu.Digitals[j].ValidMask = binary.BigEndian.Uint16(p[off+2 : off+4])
			off += 4
		}
		fnomWord := binary.BigEndian.Uint16(p[off : off+2])
		off += 2
		if fnomWord&FNom50Hz != 0 {
			pmu.FNomHz = 50
		} else {
			pmu.FNomHz = 60
		}
		pmu.CfgCount = binary.BigEndian.Uint16(p[off : off+2])
		off += 2
		cfg.PMUs = append(cfg.PMUs, pmu)
	}
	if off+2 > len(p) {
		return nil, ErrFrameTooShort
	}
	cfg.DataRate = int16(binary.BigEndian.Uint16(p[off : off+2]))
	return cfg, nil
}

// EncodeConfig3 serializes a non-fragmented IEEE C37.118.2-2011 CFG-3 frame (CONT_IDX = 0).
func EncodeConfig3(idCode uint16, soc uint32, tq uint8, frac uint32, cfg *ConfigFrame) ([]byte, error) {
	tb := cfg.TimeBase
	if tb == 0 {
		tb = DefaultTimeBase
	}
	writeVarStr := func(dst []byte, s string) []byte {
		b := []byte(s)
		if len(b) > 255 {
			b = b[:255]
		}
		dst = append(dst, byte(len(b)))
		return append(dst, b...)
	}
	var p []byte
	var tmp4 [4]byte
	var tmp2 [2]byte
	// CONT_IDX = 0 (non-fragmented)
	p = append(p, 0, 0)
	binary.BigEndian.PutUint32(tmp4[:], tb&0x00FFFFFF)
	p = append(p, tmp4[:]...)
	binary.BigEndian.PutUint16(tmp2[:], uint16(len(cfg.PMUs)))
	p = append(p, tmp2[:]...)

	for _, pmu := range cfg.PMUs {
		p = writeVarStr(p, pmu.StationName)
		binary.BigEndian.PutUint16(tmp2[:], pmu.IDCode)
		p = append(p, tmp2[:]...)
		p = append(p, pmu.GlobalPMUID[:]...)
		binary.BigEndian.PutUint16(tmp2[:], pmu.Format&0x000F)
		p = append(p, tmp2[:]...)
		binary.BigEndian.PutUint16(tmp2[:], uint16(len(pmu.Phasors)))
		p = append(p, tmp2[:]...)
		binary.BigEndian.PutUint16(tmp2[:], uint16(len(pmu.Analogs)))
		p = append(p, tmp2[:]...)
		binary.BigEndian.PutUint16(tmp2[:], uint16(len(pmu.Digitals)))
		p = append(p, tmp2[:]...)

		for _, ph := range pmu.Phasors {
			p = writeVarStr(p, ph.Name)
		}
		for _, an := range pmu.Analogs {
			p = writeVarStr(p, an.Name)
		}
		for _, dg := range pmu.Digitals {
			for i := 0; i < 16; i++ {
				p = writeVarStr(p, dg.Labels[i])
			}
		}
		for _, ph := range pmu.Phasors {
			var flags uint32 = 0x00000100 // Voltage positive sequence
			if ph.IsCurrent {
				flags = 0x00000900 // Current positive sequence (bit 3 of byte 2 = 0x08)
			}
			binary.BigEndian.PutUint32(tmp4[:], flags)
			p = append(p, tmp4[:]...)
			sc := ph.ScaleF32
			if sc == 0 {
				if ph.ScaleFactor > 0 {
					sc = float32(ph.ScaleFactor) * 1e-5
				} else {
					sc = 1
				}
			}
			binary.BigEndian.PutUint32(tmp4[:], math.Float32bits(sc))
			p = append(p, tmp4[:]...)
			binary.BigEndian.PutUint32(tmp4[:], math.Float32bits(ph.AngleOffDeg))
			p = append(p, tmp4[:]...)
		}
		for _, an := range pmu.Analogs {
			sc := an.ScaleF32
			if sc == 0 {
				sc = 1
			}
			binary.BigEndian.PutUint32(tmp4[:], math.Float32bits(sc))
			p = append(p, tmp4[:]...)
			binary.BigEndian.PutUint32(tmp4[:], math.Float32bits(an.OffsetF32))
			p = append(p, tmp4[:]...)
		}
		for _, dg := range pmu.Digitals {
			binary.BigEndian.PutUint16(tmp2[:], dg.NormalMask)
			p = append(p, tmp2[:]...)
			binary.BigEndian.PutUint16(tmp2[:], dg.ValidMask)
			p = append(p, tmp2[:]...)
		}
		lat, lon, elev := pmu.Latitude, pmu.Longitude, pmu.Elevation
		if lat == 0 && lon == 0 && elev == 0 {
			inf := float32(math.Inf(1))
			lat, lon, elev = inf, inf, inf
		}
		binary.BigEndian.PutUint32(tmp4[:], math.Float32bits(lat))
		p = append(p, tmp4[:]...)
		binary.BigEndian.PutUint32(tmp4[:], math.Float32bits(lon))
		p = append(p, tmp4[:]...)
		binary.BigEndian.PutUint32(tmp4[:], math.Float32bits(elev))
		p = append(p, tmp4[:]...)
		svc := pmu.SvcClass
		if svc == 0 {
			svc = 'M'
		}
		p = append(p, svc)
		binary.BigEndian.PutUint32(tmp4[:], pmu.WindowUs)
		p = append(p, tmp4[:]...)
		binary.BigEndian.PutUint32(tmp4[:], pmu.GroupDlyUs)
		p = append(p, tmp4[:]...)
		fnom := uint16(0)
		if pmu.FNomHz == 50 || pmu.FNomHz == 0 {
			fnom = FNom50Hz
		}
		binary.BigEndian.PutUint16(tmp2[:], fnom)
		p = append(p, tmp2[:]...)
		binary.BigEndian.PutUint16(tmp2[:], pmu.CfgCount)
		p = append(p, tmp2[:]...)
	}
	binary.BigEndian.PutUint16(tmp2[:], uint16(cfg.DataRate))
	p = append(p, tmp2[:]...)

	return WrapFrame(FrameTypeCFG3, Version2011, idCode, soc, tq, frac, p)
}

// DecodeConfig3 parses a verified non-fragmented CFG-3 frame.
func DecodeConfig3(raw []byte) (*ConfigFrame, error) {
	h, payload, err := VerifyFrame(raw)
	if err != nil {
		return nil, err
	}
	if h.FrameType != FrameTypeCFG3 {
		return nil, ErrUnknownType
	}
	return parseConfig3Payload(h, payload)
}

func parseConfig3Payload(h Header, p []byte) (*ConfigFrame, error) {
	if len(p) < 10 {
		return nil, ErrFrameTooShort
	}
	contIdx := binary.BigEndian.Uint16(p[0:2])
	if contIdx != 0 {
		return nil, ErrFragCFG3
	}
	off := 2
	tb := binary.BigEndian.Uint32(p[off:off+4]) & 0x00FFFFFF
	off += 4
	numPMU := int(binary.BigEndian.Uint16(p[off : off+2]))
	off += 2
	readVarStr := func() (string, error) {
		if off >= len(p) {
			return "", ErrFrameTooShort
		}
		n := int(p[off])
		off++
		if off+n > len(p) {
			return "", ErrFrameTooShort
		}
		s := trimASCII(p[off : off+n])
		off += n
		return s, nil
	}

	cfg := &ConfigFrame{Header: h, TimeBase: tb, PMUs: make([]PMUConfig, 0, numPMU)}
	for i := 0; i < numPMU; i++ {
		stn, err := readVarStr()
		if err != nil {
			return nil, err
		}
		if off+26 > len(p) {
			return nil, ErrFrameTooShort
		}
		pmu := PMUConfig{StationName: stn}
		pmu.IDCode = binary.BigEndian.Uint16(p[off : off+2])
		off += 2
		copy(pmu.GlobalPMUID[:], p[off:off+GlobalPMUIDLen])
		off += GlobalPMUIDLen
		pmu.Format = binary.BigEndian.Uint16(p[off:off+2]) & 0x000F
		off += 2
		phnmr := int(binary.BigEndian.Uint16(p[off : off+2]))
		off += 2
		annmr := int(binary.BigEndian.Uint16(p[off : off+2]))
		off += 2
		dgnmr := int(binary.BigEndian.Uint16(p[off : off+2]))
		off += 2

		pmu.Phasors = make([]PhasorDef, phnmr)
		for j := 0; j < phnmr; j++ {
			name, err := readVarStr()
			if err != nil {
				return nil, err
			}
			pmu.Phasors[j].Name = name
		}
		pmu.Analogs = make([]AnalogDef, annmr)
		for j := 0; j < annmr; j++ {
			name, err := readVarStr()
			if err != nil {
				return nil, err
			}
			pmu.Analogs[j].Name = name
		}
		pmu.Digitals = make([]DigitalDef, dgnmr)
		for j := 0; j < dgnmr; j++ {
			for b := 0; b < 16; b++ {
				lbl, err := readVarStr()
				if err != nil {
					return nil, err
				}
				pmu.Digitals[j].Labels[b] = lbl
			}
		}
		if off+phnmr*12+annmr*8+dgnmr*4+25 > len(p) {
			return nil, ErrFrameTooShort
		}
		for j := 0; j < phnmr; j++ {
			flags := binary.BigEndian.Uint32(p[off : off+4])
			pmu.Phasors[j].IsCurrent = (flags & 0x00000800) != 0
			sc := math.Float32frombits(binary.BigEndian.Uint32(p[off+4 : off+8]))
			pmu.Phasors[j].ScaleF32 = sc
			pmu.Phasors[j].ScaleFactor = uint32(math.Round(float64(sc) * 1e5))
			pmu.Phasors[j].AngleOffDeg = math.Float32frombits(binary.BigEndian.Uint32(p[off+8 : off+12]))
			off += 12
		}
		for j := 0; j < annmr; j++ {
			pmu.Analogs[j].ScaleF32 = math.Float32frombits(binary.BigEndian.Uint32(p[off : off+4]))
			pmu.Analogs[j].OffsetF32 = math.Float32frombits(binary.BigEndian.Uint32(p[off+4 : off+8]))
			pmu.Analogs[j].ScaleInt = 1
			off += 8
		}
		for j := 0; j < dgnmr; j++ {
			pmu.Digitals[j].NormalMask = binary.BigEndian.Uint16(p[off : off+2])
			pmu.Digitals[j].ValidMask = binary.BigEndian.Uint16(p[off+2 : off+4])
			off += 4
		}
		pmu.Latitude = math.Float32frombits(binary.BigEndian.Uint32(p[off : off+4]))
		pmu.Longitude = math.Float32frombits(binary.BigEndian.Uint32(p[off+4 : off+8]))
		pmu.Elevation = math.Float32frombits(binary.BigEndian.Uint32(p[off+8 : off+12]))
		off += 12
		pmu.SvcClass = p[off]
		off++
		pmu.WindowUs = binary.BigEndian.Uint32(p[off : off+4])
		pmu.GroupDlyUs = binary.BigEndian.Uint32(p[off+4 : off+8])
		off += 8
		fnomWord := binary.BigEndian.Uint16(p[off : off+2])
		off += 2
		if fnomWord&FNom50Hz != 0 {
			pmu.FNomHz = 50
		} else {
			pmu.FNomHz = 60
		}
		pmu.CfgCount = binary.BigEndian.Uint16(p[off : off+2])
		off += 2
		cfg.PMUs = append(cfg.PMUs, pmu)
	}
	if off+2 > len(p) {
		return nil, ErrFrameTooShort
	}
	cfg.DataRate = int16(binary.BigEndian.Uint16(p[off : off+2]))
	return cfg, nil
}

// --- Header Frame (Type=1) ---

func EncodeHeaderFrame(idCode uint16, soc uint32, tq uint8, frac uint32, text string) ([]byte, error) {
	return WrapFrame(FrameTypeHeader, Version2005, idCode, soc, tq, frac, []byte(text))
}

func DecodeHeaderFrame(raw []byte) (Header, string, error) {
	h, payload, err := VerifyFrame(raw)
	if err != nil {
		return h, "", err
	}
	if h.FrameType != FrameTypeHeader {
		return h, "", ErrUnknownType
	}
	return h, string(payload), nil
}

// --- Command Frame (Type=4) ---

func EncodeCommandFrame(idCode uint16, soc uint32, tq uint8, frac uint32, cmd uint16, extData []byte) ([]byte, error) {
	p := make([]byte, 2+len(extData))
	binary.BigEndian.PutUint16(p[0:2], cmd)
	copy(p[2:], extData)
	return WrapFrame(FrameTypeCMD, Version2005, idCode, soc, tq, frac, p)
}

func DecodeCommandFrame(raw []byte) (Header, uint16, []byte, error) {
	h, payload, err := VerifyFrame(raw)
	if err != nil {
		return h, 0, nil, err
	}
	if h.FrameType != FrameTypeCMD {
		return h, 0, nil, ErrUnknownType
	}
	if len(payload) < 2 {
		return h, 0, nil, ErrFrameTooShort
	}
	cmd := binary.BigEndian.Uint16(payload[0:2])
	var ext []byte
	if len(payload) > 2 {
		ext = append([]byte(nil), payload[2:]...)
	}
	return h, cmd, ext, nil
}

// --- Data Frame (Type=0) ---

// PhasorSample holds a phasor measurement in engineering units (polar magnitude + angle in radians).
type PhasorSample struct {
	Mag      float64
	AngleRad float64
	Real     float64
	Imag     float64
	Absent   bool
}

// PMUDataBlock holds measurements for one PMU in a Data Frame.
type PMUDataBlock struct {
	Stat     uint16
	Phasors  []PhasorSample
	FreqHz   float64
	DFreqHzS float64
	Analogs  []float64
	Digitals []uint16
}

// DataFrame represents a decoded or outgoing IEEE C37.118.2 Data Frame.
type DataFrame struct {
	Header Header
	Blocks []PMUDataBlock
}

// ExpectedDataPayloadSize returns the exact payload byte size implied by cfg.
func (cfg *ConfigFrame) ExpectedDataPayloadSize() int {
	if cfg == nil {
		return 0
	}
	total := 0
	for _, pmu := range cfg.PMUs {
		phSz := 4
		if pmu.Format&FormatPhasorF32 != 0 {
			phSz = 8
		}
		frSz := 4
		if pmu.Format&FormatFreqF32 != 0 {
			frSz = 8
		}
		anSz := 2
		if pmu.Format&FormatAnalogF32 != 0 {
			anSz = 4
		}
		total += 2 + len(pmu.Phasors)*phSz + frSz + len(pmu.Analogs)*anSz + len(pmu.Digitals)*2
	}
	return total
}

// EncodeDataFrame encodes blocks according to cfg's FORMAT flags and scaling factors.
func EncodeDataFrame(idCode uint16, soc uint32, tq uint8, frac uint32, cfg *ConfigFrame, blocks []PMUDataBlock) ([]byte, error) {
	if cfg == nil || len(cfg.PMUs) == 0 {
		return nil, ErrNoConfig
	}
	if len(blocks) != len(cfg.PMUs) {
		return nil, ErrCfgMismatch
	}
	isCFG3 := cfg.Header.FrameType == FrameTypeCFG3
	var p []byte
	var tmp2 [2]byte
	var tmp4 [4]byte

	for i, pmu := range cfg.PMUs {
		blk := blocks[i]
		if len(blk.Phasors) != len(pmu.Phasors) || len(blk.Analogs) != len(pmu.Analogs) || len(blk.Digitals) != len(pmu.Digitals) {
			return nil, ErrCfgMismatch
		}
		binary.BigEndian.PutUint16(tmp2[:], blk.Stat)
		p = append(p, tmp2[:]...)

		phFloat := pmu.Format&FormatPhasorF32 != 0
		phPolar := pmu.Format&FormatPolar != 0
		for j, ph := range blk.Phasors {
			mag, ang := ph.Mag, ph.AngleRad
			re, im := ph.Real, ph.Imag
			if mag != 0 || ang != 0 || (re == 0 && im == 0) {
				re = mag * math.Cos(ang)
				im = mag * math.Sin(ang)
			} else {
				mag = math.Hypot(re, im)
				ang = math.Atan2(im, re)
			}

			if phFloat {
				if phPolar {
					binary.BigEndian.PutUint32(tmp4[:], math.Float32bits(float32(mag)))
					p = append(p, tmp4[:]...)
					binary.BigEndian.PutUint32(tmp4[:], math.Float32bits(float32(ang)))
					p = append(p, tmp4[:]...)
				} else {
					binary.BigEndian.PutUint32(tmp4[:], math.Float32bits(float32(re)))
					p = append(p, tmp4[:]...)
					binary.BigEndian.PutUint32(tmp4[:], math.Float32bits(float32(im)))
					p = append(p, tmp4[:]...)
				}
			} else {
				def := pmu.Phasors[j]
				unitScale := float64(def.ScaleFactor) * 1e-5
				if isCFG3 && def.ScaleF32 > 0 {
					unitScale = float64(def.ScaleF32)
				}
				if unitScale <= 0 {
					unitScale = 1
				}
				if ph.Absent {
					if phPolar {
						p = append(p, 0x00, 0x00, 0x80, 0x00)
					} else {
						p = append(p, 0x80, 0x00, 0x80, 0x00)
					}
					continue
				}
				if phPolar {
					if isCFG3 {
						ang += float64(def.AngleOffDeg) * math.Pi / 180.0
					}
					mRaw := clampUint16(math.Round(mag / unitScale))
					aRaw := clampInt16(math.Round(ang * 10000.0))
					binary.BigEndian.PutUint16(tmp2[:], mRaw)
					p = append(p, tmp2[:]...)
					binary.BigEndian.PutUint16(tmp2[:], uint16(aRaw))
					p = append(p, tmp2[:]...)
				} else {
					rRaw := clampInt16(math.Round(re / unitScale))
					iRaw := clampInt16(math.Round(im / unitScale))
					binary.BigEndian.PutUint16(tmp2[:], uint16(rRaw))
					p = append(p, tmp2[:]...)
					binary.BigEndian.PutUint16(tmp2[:], uint16(iRaw))
					p = append(p, tmp2[:]...)
				}
			}
		}

		if pmu.Format&FormatFreqF32 != 0 {
			binary.BigEndian.PutUint32(tmp4[:], math.Float32bits(float32(blk.FreqHz)))
			p = append(p, tmp4[:]...)
			binary.BigEndian.PutUint32(tmp4[:], math.Float32bits(float32(blk.DFreqHzS)))
			p = append(p, tmp4[:]...)
		} else {
			fnom := float64(pmu.FNomHz)
			if fnom == 0 {
				fnom = 50
			}
			fDev := clampInt16(math.Round((blk.FreqHz - fnom) * 1000.0))
			df := clampInt16(math.Round(blk.DFreqHzS * 100.0))
			binary.BigEndian.PutUint16(tmp2[:], uint16(fDev))
			p = append(p, tmp2[:]...)
			binary.BigEndian.PutUint16(tmp2[:], uint16(df))
			p = append(p, tmp2[:]...)
		}

		anFloat := pmu.Format&FormatAnalogF32 != 0
		for j, val := range blk.Analogs {
			if anFloat {
				binary.BigEndian.PutUint32(tmp4[:], math.Float32bits(float32(val)))
				p = append(p, tmp4[:]...)
			} else {
				def := pmu.Analogs[j]
				v := val
				if isCFG3 && def.ScaleF32 != 0 {
					v = (val - float64(def.OffsetF32)) / float64(def.ScaleF32)
				}
				binary.BigEndian.PutUint16(tmp2[:], uint16(clampInt16(math.Round(v))))
				p = append(p, tmp2[:]...)
			}
		}

		for _, dw := range blk.Digitals {
			binary.BigEndian.PutUint16(tmp2[:], dw)
			p = append(p, tmp2[:]...)
		}
	}

	return WrapFrame(FrameTypeData, Version2005, idCode, soc, tq, frac, p)
}

// DecodeDataFrame decodes a verified Data Frame using cfg to interpret formats and scaling.
func DecodeDataFrame(raw []byte, cfg *ConfigFrame) (*DataFrame, error) {
	h, payload, err := VerifyFrame(raw)
	if err != nil {
		return nil, err
	}
	if h.FrameType != FrameTypeData {
		return nil, ErrUnknownType
	}
	return parseDataPayload(h, payload, cfg)
}

func parseDataPayload(h Header, p []byte, cfg *ConfigFrame) (*DataFrame, error) {
	if cfg == nil || len(cfg.PMUs) == 0 {
		return nil, ErrNoConfig
	}
	want := cfg.ExpectedDataPayloadSize()
	if len(p) != want {
		return nil, fmt.Errorf("%w: got=%d want=%d", ErrCfgMismatch, len(p), want)
	}
	isCFG3 := cfg.Header.FrameType == FrameTypeCFG3
	off := 0
	df := &DataFrame{Header: h, Blocks: make([]PMUDataBlock, 0, len(cfg.PMUs))}

	for _, pmu := range cfg.PMUs {
		blk := PMUDataBlock{
			Stat:     binary.BigEndian.Uint16(p[off : off+2]),
			Phasors:  make([]PhasorSample, len(pmu.Phasors)),
			Analogs:  make([]float64, len(pmu.Analogs)),
			Digitals: make([]uint16, len(pmu.Digitals)),
		}
		off += 2

		phFloat := pmu.Format&FormatPhasorF32 != 0
		phPolar := pmu.Format&FormatPolar != 0
		for j, def := range pmu.Phasors {
			var s PhasorSample
			if phFloat {
				a := float64(math.Float32frombits(binary.BigEndian.Uint32(p[off : off+4])))
				b := float64(math.Float32frombits(binary.BigEndian.Uint32(p[off+4 : off+8])))
				off += 8
				if phPolar {
					s.Mag, s.AngleRad = a, b
					s.Real = a * math.Cos(b)
					s.Imag = a * math.Sin(b)
				} else {
					s.Real, s.Imag = a, b
					s.Mag = math.Hypot(a, b)
					s.AngleRad = math.Atan2(b, a)
				}
			} else {
				unitScale := float64(def.ScaleFactor) * 1e-5
				if isCFG3 && def.ScaleF32 > 0 {
					unitScale = float64(def.ScaleF32)
				}
				if unitScale <= 0 {
					unitScale = 1
				}
				if phPolar {
					mRaw := binary.BigEndian.Uint16(p[off : off+2])
					aRaw := int16(binary.BigEndian.Uint16(p[off+2 : off+4]))
					off += 4
					if aRaw == AbsentInt16 {
						s.Absent = true
					} else {
						s.Mag = float64(mRaw) * unitScale
						s.AngleRad = float64(aRaw) / 10000.0
						if isCFG3 {
							s.AngleRad -= float64(def.AngleOffDeg) * math.Pi / 180.0
						}
						s.Real = s.Mag * math.Cos(s.AngleRad)
						s.Imag = s.Mag * math.Sin(s.AngleRad)
					}
				} else {
					rRaw := int16(binary.BigEndian.Uint16(p[off : off+2]))
					iRaw := int16(binary.BigEndian.Uint16(p[off+2 : off+4]))
					off += 4
					if rRaw == AbsentInt16 || iRaw == AbsentInt16 {
						s.Absent = true
					} else {
						s.Real = float64(rRaw) * unitScale
						s.Imag = float64(iRaw) * unitScale
						s.Mag = math.Hypot(s.Real, s.Imag)
						s.AngleRad = math.Atan2(s.Imag, s.Real)
						if isCFG3 {
							s.AngleRad -= float64(def.AngleOffDeg) * math.Pi / 180.0
							s.Real = s.Mag * math.Cos(s.AngleRad)
							s.Imag = s.Mag * math.Sin(s.AngleRad)
						}
					}
				}
			}
			blk.Phasors[j] = s
		}

		if pmu.Format&FormatFreqF32 != 0 {
			blk.FreqHz = float64(math.Float32frombits(binary.BigEndian.Uint32(p[off : off+4])))
			blk.DFreqHzS = float64(math.Float32frombits(binary.BigEndian.Uint32(p[off+4 : off+8])))
			off += 8
		} else {
			fnom := float64(pmu.FNomHz)
			if fnom == 0 {
				fnom = 50
			}
			fDev := int16(binary.BigEndian.Uint16(p[off : off+2]))
			dfRaw := int16(binary.BigEndian.Uint16(p[off+2 : off+4]))
			off += 4
			blk.FreqHz = fnom + float64(fDev)/1000.0
			blk.DFreqHzS = float64(dfRaw) / 100.0
		}

		anFloat := pmu.Format&FormatAnalogF32 != 0
		for j, def := range pmu.Analogs {
			if anFloat {
				blk.Analogs[j] = float64(math.Float32frombits(binary.BigEndian.Uint32(p[off : off+4])))
				off += 4
			} else {
				rawVal := int16(binary.BigEndian.Uint16(p[off : off+2]))
				off += 2
				if isCFG3 {
					blk.Analogs[j] = float64(rawVal)*float64(def.ScaleF32) + float64(def.OffsetF32)
				} else {
					blk.Analogs[j] = float64(rawVal)
				}
			}
		}

		for j := range blk.Digitals {
			blk.Digitals[j] = binary.BigEndian.Uint16(p[off : off+2])
			off += 2
		}

		df.Blocks = append(df.Blocks, blk)
	}
	return df, nil
}

func clampInt16(v float64) int16 {
	if v > 32767 {
		return 32767
	}
	if v < -32767 { // keep -32768 reserved for absent data
		return -32767
	}
	return int16(v)
}

func clampUint16(v float64) uint16 {
	if v > 65535 {
		return 65535
	}
	if v < 0 {
		return 0
	}
	return uint16(v)
}
