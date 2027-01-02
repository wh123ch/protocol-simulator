package nmea

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"

	"protosim/core"
)

const (
	aisLonNA = 0x6791AC0 // 181 degrees in 1/10000 min
	aisLatNA = 0x3412140 // 91 degrees in 1/10000 min
	aisSOGNA = 1023
	aisCOGNA = 3600
	aisHDGNA = 511
	aisROTNA = -128
	aisSecNA = 60

	sixbitTable = "@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_ !\"#$%&'()*+,-./0123456789:;<=>?"
)

// Armor6Bit converts a bit vector (MSB-first) into AIS 6-bit ASCII armoring.
// Inverse rule: val < 40 -> val + 48; val >= 40 -> val + 56.
func Armor6Bit(bits []byte, bitLen int) (payload string, fillBits int) {
	if bitLen <= 0 {
		return "", 0
	}
	numChars := (bitLen + 5) / 6
	fillBits = numChars*6 - bitLen
	var sb strings.Builder
	sb.Grow(numChars)
	for i := 0; i < numChars; i++ {
		start := i * 6
		n := 6
		if start+n > bitLen {
			n = bitLen - start
		}
		v := getUBits(bits, start, n)
		if n < 6 {
			v <<= uint(6 - n)
		}
		ch := byte(v) + 48
		if v >= 40 {
			ch += 8
		}
		sb.WriteByte(ch)
	}
	return sb.String(), fillBits
}

// Unarmor6Bit decodes an AIS 6-bit ASCII armored string per ITU-R M.1371 / AIVDM.adoc:
// subtract 48 from ASCII byte; if > 40 subtract 8. Trailing fillBits are removed from bitLen.
func Unarmor6Bit(payload string, fillBits int) (bits []byte, bitLen int, err error) {
	if fillBits < 0 || fillBits > 5 {
		return nil, 0, fmt.Errorf(core.Tr("无效填充位数 fillBits=%d (应为 0..5)", "Invalid fillBits=%d (expected 0..5)"), fillBits)
	}
	totalBits := len(payload) * 6
	if fillBits > totalBits {
		return nil, 0, errors.New(core.Tr("fillBits 超过载荷总比特数", "fillBits exceeds total payload bits"))
	}
	bitLen = totalBits - fillBits
	bits = make([]byte, (totalBits+7)/8)
	for i := 0; i < len(payload); i++ {
		ch := payload[i]
		if ch < '0' || ch > 'w' || (ch > 'W' && ch < '`') {
			return nil, 0, fmt.Errorf(core.Tr("AIS 载荷含非法装甲字符 0x%02X (%q) 位于偏移 %d", "Invalid AIS armor character 0x%02X (%q) at offset %d"), ch, ch, i)
		}
		v := int(ch) - 48
		if v > 40 {
			v -= 8
		}
		setUBits(bits, i*6, 6, uint64(v))
	}
	return bits, bitLen, nil
}

func getUBits(buf []byte, start, length int) uint64 {
	if length <= 0 {
		return 0
	}
	var out uint64
	for i := 0; i < length; i++ {
		pos := start + i
		byteIdx := pos >> 3
		if byteIdx >= len(buf) {
			out <<= 1
			continue
		}
		bit := (buf[byteIdx] >> uint(7-(pos&7))) & 1
		out = (out << 1) | uint64(bit)
	}
	return out
}

func getSBits(buf []byte, start, length int) int64 {
	if length <= 0 {
		return 0
	}
	u := getUBits(buf, start, length)
	signBit := uint64(1) << uint(length-1)
	if u&signBit != 0 {
		mask := ^uint64(0) << uint(length)
		return int64(u | mask)
	}
	return int64(u)
}

func setUBits(buf []byte, start, length int, val uint64) {
	for i := 0; i < length; i++ {
		pos := start + i
		byteIdx := pos >> 3
		if byteIdx >= len(buf) {
			return
		}
		bitPos := uint(7 - (pos & 7))
		shift := uint(length - 1 - i)
		if (val>>shift)&1 != 0 {
			buf[byteIdx] |= 1 << bitPos
		} else {
			buf[byteIdx] &^= 1 << bitPos
		}
	}
}

func setSBits(buf []byte, start, length int, val int64) {
	mask := uint64(1)<<uint(length) - 1
	setUBits(buf, start, length, uint64(val)&mask)
}

func sanitizeSixbitInput(s string, maxChars int) string {
	s = strings.ToUpper(strings.TrimSpace(s))
	var sb strings.Builder
	for i := 0; i < len(s) && sb.Len() < maxChars; i++ {
		c := s[i]
		if c >= '@' && c <= '_' && c != '@' {
			sb.WriteByte(c)
		} else if c >= ' ' && c <= '?' {
			sb.WriteByte(c)
		} else {
			sb.WriteByte(' ')
		}
	}
	return strings.TrimSpace(sb.String())
}

func charToSixbit(c byte) uint64 {
	if c >= '@' && c <= '_' {
		return uint64(c - '@')
	}
	if c >= ' ' && c <= '?' {
		return uint64(c - ' ' + 32)
	}
	return 32 // space
}

func setSixbitString(buf []byte, start, chars int, s string) {
	u := strings.ToUpper(s)
	for i := 0; i < chars; i++ {
		var code uint64
		if i < len(u) {
			code = charToSixbit(u[i])
		} else {
			code = 0 // '@' pad per ITU-R M.1371
		}
		setUBits(buf, start+i*6, 6, code)
	}
}

func getSixbitString(buf []byte, start, chars, bitLen int) string {
	if start >= bitLen {
		return ""
	}
	maxChars := (bitLen - start) / 6
	if chars > maxChars {
		chars = maxChars
	}
	out := make([]byte, 0, chars)
	for i := 0; i < chars; i++ {
		code := getUBits(buf, start+i*6, 6)
		ch := sixbitTable[code&0x3F]
		if ch == '@' {
			break // discard trailing '@' and any garbage after it per AIVDM.adoc
		}
		out = append(out, ch)
	}
	return strings.TrimRight(string(out), " ")
}

func encodeAISLon(lon float64, valid bool) int64 {
	if !valid || lon < -180 || lon > 180 {
		return aisLonNA
	}
	return int64(math.Round(lon * 600000.0))
}

func decodeAISLon(raw int64) (float64, bool) {
	if raw == aisLonNA || raw < -180*600000 || raw > 180*600000 {
		return 0, false
	}
	return float64(raw) / 600000.0, true
}

func encodeAISLat(lat float64, valid bool) int64 {
	if !valid || lat < -90 || lat > 90 {
		return aisLatNA
	}
	return int64(math.Round(lat * 600000.0))
}

func decodeAISLat(raw int64) (float64, bool) {
	if raw == aisLatNA || raw < -90*600000 || raw > 90*600000 {
		return 0, false
	}
	return float64(raw) / 600000.0, true
}

func encodeROT(rotDegMin float64, valid bool) int64 {
	if !valid {
		return aisROTNA
	}
	if rotDegMin == 0 {
		return 0
	}
	absVal := math.Abs(rotDegMin)
	enc := math.Round(4.733 * math.Sqrt(absVal))
	if enc > 126 {
		enc = 126
	}
	if rotDegMin < 0 {
		enc = -enc
	}
	return int64(enc)
}

func decodeROT(raw int64) (degMin float64, valid bool, indicatorOnly bool) {
	switch {
	case raw == aisROTNA:
		return 0, false, false
	case raw == 127:
		return 10, true, true
	case raw == -127:
		return -10, true, true
	case raw == 0:
		return 0, true, false
	default:
		v := float64(raw) / 4.733
		sq := v * v
		if raw < 0 {
			sq = -sq
		}
		return sq, true, false
	}
}

// AISMessage holds any decoded AIS payload (Types 1/2/3, 5, 18, 24A/B, or header-only fallback).
type AISMessage struct {
	Type           int     `json:"type"`
	Repeat         uint8   `json:"repeat"`
	MMSI           uint32  `json:"mmsi"`
	OwnShip        bool    `json:"ownShip"`
	Channel        string  `json:"channel"`
	BitLen         int     `json:"bitLen"`
	Supported      bool    `json:"supported"`
	PartNo         int     `json:"partNo"` // For Type 24: 0=A, 1=B, -1=N/A
	// Position fields (Types 1/2/3, 18)
	NavStatus      uint8   `json:"navStatus"`
	ROTRaw         int64   `json:"rotRaw"`
	ROT            float64 `json:"rot"`
	HasROT         bool    `json:"hasRot"`
	SOG            float64 `json:"sog"`
	HasSOG         bool    `json:"hasSog"`
	Accuracy       bool    `json:"accuracy"`
	Lon            float64 `json:"lon"`
	HasLon         bool    `json:"hasLon"`
	Lat            float64 `json:"lat"`
	HasLat         bool    `json:"hasLat"`
	COG            float64 `json:"cog"`
	HasCOG         bool    `json:"hasCog"`
	Heading        int     `json:"heading"`
	HasHeading     bool    `json:"hasHeading"`
	Second         uint8   `json:"second"`
	Maneuver       uint8   `json:"maneuver"`
	RAIM           bool    `json:"raim"`
	RadioStatus    uint32  `json:"radioStatus"`
	// Class B flags (Type 18)
	CSUnit         bool    `json:"csUnit"`
	Display        bool    `json:"display"`
	DSC            bool    `json:"dsc"`
	Band           bool    `json:"band"`
	Msg22          bool    `json:"msg22"`
	Assigned       bool    `json:"assigned"`
	// Static / Voyage fields (Types 5, 24)
	AISVersion     uint8   `json:"aisVersion"`
	IMO            uint32  `json:"imo"`
	Callsign       string  `json:"callsign"`
	VesselName     string  `json:"vesselName"`
	ShipType       uint8   `json:"shipType"`
	ToBow          uint16  `json:"toBow"`
	ToStern        uint16  `json:"toStern"`
	ToPort         uint8   `json:"toPort"`
	ToStarboard    uint8   `json:"toStarboard"`
	MothershipMMSI uint32  `json:"mothershipMmsi"`
	EPFD           uint8   `json:"epfd"`
	ETAMonth       uint8   `json:"etaMonth"`
	ETADay         uint8   `json:"etaDay"`
	ETAHour        uint8   `json:"etaHour"`
	ETAMinute      uint8   `json:"etaMinute"`
	Draught        float64 `json:"draught"`
	Destination    string  `json:"destination"`
	DTE            bool    `json:"dte"`
	VendorID       string  `json:"vendorId"`
	Model          uint8   `json:"model"`
	Serial         uint32  `json:"serial"`
}

// EncodeAISPosA encodes a Class A Position Report (Type 1/2/3, 168 bits).
func EncodeAISPosA(m AISMessage) (bits []byte, bitLen int) {
	msgType := m.Type
	if msgType != 2 && msgType != 3 {
		msgType = 1
	}
	bitLen = 168
	bits = make([]byte, bitLen/8)
	setUBits(bits, 0, 6, uint64(msgType))
	setUBits(bits, 6, 2, uint64(m.Repeat&3))
	setUBits(bits, 8, 30, uint64(m.MMSI))
	setUBits(bits, 38, 4, uint64(m.NavStatus&0x0F))
	setSBits(bits, 42, 8, encodeROT(m.ROT, m.HasROT))
	sog := uint64(aisSOGNA)
	if m.HasSOG {
		v := math.Round(m.SOG * 10.0)
		if v < 0 {
			v = 0
		} else if v > 1022 {
			v = 1022
		}
		sog = uint64(v)
	}
	setUBits(bits, 50, 10, sog)
	if m.Accuracy {
		setUBits(bits, 60, 1, 1)
	}
	setSBits(bits, 61, 28, encodeAISLon(m.Lon, m.HasLon))
	setSBits(bits, 89, 27, encodeAISLat(m.Lat, m.HasLat))
	cog := uint64(aisCOGNA)
	if m.HasCOG {
		cog = uint64(math.Round(normalizeDeg(m.COG)*10.0)) % 3600
	}
	setUBits(bits, 116, 12, cog)
	hdg := uint64(aisHDGNA)
	if m.HasHeading && m.Heading >= 0 && m.Heading <= 359 {
		hdg = uint64(m.Heading)
	}
	setUBits(bits, 128, 9, hdg)
	setUBits(bits, 137, 6, uint64(m.Second&0x3F))
	setUBits(bits, 143, 2, uint64(m.Maneuver&3))
	if m.RAIM {
		setUBits(bits, 148, 1, 1)
	}
	setUBits(bits, 149, 19, uint64(m.RadioStatus&0x7FFFF))
	return bits, bitLen
}

// EncodeAISStatic5 encodes a Class A Static & Voyage Related Data message (Type 5, 424 bits).
func EncodeAISStatic5(m AISMessage) (bits []byte, bitLen int) {
	bitLen = 424
	bits = make([]byte, bitLen/8)
	setUBits(bits, 0, 6, 5)
	setUBits(bits, 6, 2, uint64(m.Repeat&3))
	setUBits(bits, 8, 30, uint64(m.MMSI))
	setUBits(bits, 38, 2, uint64(m.AISVersion&3))
	setUBits(bits, 40, 30, uint64(m.IMO))
	setSixbitString(bits, 70, 7, m.Callsign)
	setSixbitString(bits, 112, 20, m.VesselName)
	setUBits(bits, 232, 8, uint64(m.ShipType))
	setUBits(bits, 240, 9, uint64(m.ToBow&0x1FF))
	setUBits(bits, 249, 9, uint64(m.ToStern&0x1FF))
	setUBits(bits, 258, 6, uint64(m.ToPort&0x3F))
	setUBits(bits, 264, 6, uint64(m.ToStarboard&0x3F))
	epfd := m.EPFD
	if epfd == 0 {
		epfd = 1 // GPS
	}
	setUBits(bits, 270, 4, uint64(epfd&0x0F))
	setUBits(bits, 274, 4, uint64(m.ETAMonth&0x0F))
	setUBits(bits, 278, 5, uint64(m.ETADay&0x1F))
	etaHr := m.ETAHour
	if etaHr == 0 && m.ETAMonth == 0 && m.ETADay == 0 {
		etaHr = 24
	}
	setUBits(bits, 283, 5, uint64(etaHr&0x1F))
	etaMin := m.ETAMinute
	if etaMin == 0 && m.ETAMonth == 0 && m.ETADay == 0 {
		etaMin = 60
	}
	setUBits(bits, 288, 6, uint64(etaMin&0x3F))
	draught := math.Round(m.Draught * 10.0)
	if draught < 0 {
		draught = 0
	} else if draught > 255 {
		draught = 255
	}
	setUBits(bits, 294, 8, uint64(draught))
	setSixbitString(bits, 302, 20, m.Destination)
	if m.DTE {
		setUBits(bits, 422, 1, 1)
	}
	return bits, bitLen
}

// EncodeAISPosB encodes a Class B CS Position Report (Type 18, 168 bits).
func EncodeAISPosB(m AISMessage) (bits []byte, bitLen int) {
	bitLen = 168
	bits = make([]byte, bitLen/8)
	setUBits(bits, 0, 6, 18)
	setUBits(bits, 6, 2, uint64(m.Repeat&3))
	setUBits(bits, 8, 30, uint64(m.MMSI))
	sog := uint64(aisSOGNA)
	if m.HasSOG {
		v := math.Round(m.SOG * 10.0)
		if v < 0 {
			v = 0
		} else if v > 1022 {
			v = 1022
		}
		sog = uint64(v)
	}
	setUBits(bits, 46, 10, sog)
	if m.Accuracy {
		setUBits(bits, 56, 1, 1)
	}
	setSBits(bits, 57, 28, encodeAISLon(m.Lon, m.HasLon))
	setSBits(bits, 85, 27, encodeAISLat(m.Lat, m.HasLat))
	cog := uint64(aisCOGNA)
	if m.HasCOG {
		cog = uint64(math.Round(normalizeDeg(m.COG)*10.0)) % 3600
	}
	setUBits(bits, 112, 12, cog)
	hdg := uint64(aisHDGNA)
	if m.HasHeading && m.Heading >= 0 && m.Heading <= 359 {
		hdg = uint64(m.Heading)
	}
	setUBits(bits, 124, 9, hdg)
	setUBits(bits, 133, 6, uint64(m.Second&0x3F))
	if m.CSUnit {
		setUBits(bits, 141, 1, 1)
	}
	if m.Display {
		setUBits(bits, 142, 1, 1)
	}
	if m.DSC {
		setUBits(bits, 143, 1, 1)
	}
	if m.Band {
		setUBits(bits, 144, 1, 1)
	}
	if m.Msg22 {
		setUBits(bits, 145, 1, 1)
	}
	if m.Assigned {
		setUBits(bits, 146, 1, 1)
	}
	if m.RAIM {
		setUBits(bits, 147, 1, 1)
	}
	setUBits(bits, 148, 20, uint64(m.RadioStatus&0xFFFFF))
	return bits, bitLen
}

// EncodeAISStatic24A encodes a Type 24 Part A Static Data Report (160 bits per common spec; 168 optional).
func EncodeAISStatic24A(m AISMessage) (bits []byte, bitLen int) {
	bitLen = 160
	bits = make([]byte, bitLen/8)
	setUBits(bits, 0, 6, 24)
	setUBits(bits, 6, 2, uint64(m.Repeat&3))
	setUBits(bits, 8, 30, uint64(m.MMSI))
	setUBits(bits, 38, 2, 0) // Part A
	setSixbitString(bits, 40, 20, m.VesselName)
	return bits, bitLen
}

// EncodeAISStatic24B encodes a Type 24 Part B Static Data Report (168 bits).
func EncodeAISStatic24B(m AISMessage) (bits []byte, bitLen int) {
	bitLen = 168
	bits = make([]byte, bitLen/8)
	setUBits(bits, 0, 6, 24)
	setUBits(bits, 6, 2, uint64(m.Repeat&3))
	setUBits(bits, 8, 30, uint64(m.MMSI))
	setUBits(bits, 38, 2, 1) // Part B
	setUBits(bits, 40, 8, uint64(m.ShipType))
	setSixbitString(bits, 48, 3, m.VendorID)
	setUBits(bits, 66, 4, uint64(m.Model&0x0F))
	setUBits(bits, 70, 20, uint64(m.Serial&0xFFFFF))
	setSixbitString(bits, 90, 7, m.Callsign)
	if isAuxiliaryCraftMMSI(m.MMSI) && m.MothershipMMSI > 0 {
		setUBits(bits, 132, 30, uint64(m.MothershipMMSI))
	} else {
		setUBits(bits, 132, 9, uint64(m.ToBow&0x1FF))
		setUBits(bits, 141, 9, uint64(m.ToStern&0x1FF))
		setUBits(bits, 150, 6, uint64(m.ToPort&0x3F))
		setUBits(bits, 156, 6, uint64(m.ToStarboard&0x3F))
	}
	return bits, bitLen
}

func isAuxiliaryCraftMMSI(mmsi uint32) bool {
	return mmsi >= 980000000 && mmsi <= 989999999
}

// DecodeAISPayload parses an unarmored AIS bit vector (Types 1/2/3, 5, 18, 24 A/B).
func DecodeAISPayload(bits []byte, bitLen int) (*AISMessage, error) {
	if bitLen < 38 {
		return nil, fmt.Errorf(core.Tr("AIS 载荷过短 (%d bits < 38)", "AIS payload too short (%d bits < 38)"), bitLen)
	}
	m := &AISMessage{
		Type:   int(getUBits(bits, 0, 6)),
		Repeat: uint8(getUBits(bits, 6, 2)),
		MMSI:   uint32(getUBits(bits, 8, 30)),
		BitLen: bitLen,
		PartNo: -1,
	}

	switch m.Type {
	case 1, 2, 3:
		if bitLen < 168 {
			return m, fmt.Errorf(core.Tr("AIS Type %d 长度不足 (%d bits < 168)", "AIS Type %d too short (%d bits < 168)"), m.Type, bitLen)
		}
		m.Supported = true
		m.NavStatus = uint8(getUBits(bits, 38, 4))
		m.ROTRaw = getSBits(bits, 42, 8)
		m.ROT, m.HasROT, _ = decodeROT(m.ROTRaw)
		if sog := getUBits(bits, 50, 10); sog < aisSOGNA {
			m.SOG = float64(sog) / 10.0
			m.HasSOG = true
		}
		m.Accuracy = getUBits(bits, 60, 1) == 1
		m.Lon, m.HasLon = decodeAISLon(getSBits(bits, 61, 28))
		m.Lat, m.HasLat = decodeAISLat(getSBits(bits, 89, 27))
		if cog := getUBits(bits, 116, 12); cog < aisCOGNA {
			m.COG = float64(cog) / 10.0
			m.HasCOG = true
		}
		if hdg := int(getUBits(bits, 128, 9)); hdg < aisHDGNA && hdg <= 359 {
			m.Heading = hdg
			m.HasHeading = true
		} else {
			m.Heading = aisHDGNA
		}
		m.Second = uint8(getUBits(bits, 137, 6))
		m.Maneuver = uint8(getUBits(bits, 143, 2))
		m.RAIM = getUBits(bits, 148, 1) == 1
		m.RadioStatus = uint32(getUBits(bits, 149, 19))
		return m, nil

	case 5:
		// Permissive >= 420 bits per AIVDM.adoc / driver_ais.c
		if bitLen < 420 {
			return m, fmt.Errorf(core.Tr("AIS Type 5 长度不足 (%d bits < 420)", "AIS Type 5 too short (%d bits < 420)"), bitLen)
		}
		m.Supported = true
		m.AISVersion = uint8(getUBits(bits, 38, 2))
		m.IMO = uint32(getUBits(bits, 40, 30))
		m.Callsign = getSixbitString(bits, 70, 7, bitLen)
		m.VesselName = getSixbitString(bits, 112, 20, bitLen)
		st := uint8(getUBits(bits, 232, 8))
		if st > 99 {
			st = 0
		}
		m.ShipType = st
		m.ToBow = uint16(getUBits(bits, 240, 9))
		m.ToStern = uint16(getUBits(bits, 249, 9))
		m.ToPort = uint8(getUBits(bits, 258, 6))
		m.ToStarboard = uint8(getUBits(bits, 264, 6))
		m.EPFD = uint8(getUBits(bits, 270, 4))
		m.ETAMonth = uint8(getUBits(bits, 274, 4))
		m.ETADay = uint8(getUBits(bits, 278, 5))
		m.ETAHour = uint8(getUBits(bits, 283, 5))
		m.ETAMinute = uint8(getUBits(bits, 288, 6))
		m.Draught = float64(getUBits(bits, 294, 8)) / 10.0
		m.Destination = getSixbitString(bits, 302, 20, bitLen)
		if bitLen > 422 {
			m.DTE = getUBits(bits, 422, 1) == 1
		}
		return m, nil

	case 18:
		if bitLen < 168 {
			return m, fmt.Errorf(core.Tr("AIS Type 18 长度不足 (%d bits < 168)", "AIS Type 18 too short (%d bits < 168)"), bitLen)
		}
		m.Supported = true
		if sog := getUBits(bits, 46, 10); sog < aisSOGNA {
			m.SOG = float64(sog) / 10.0
			m.HasSOG = true
		}
		m.Accuracy = getUBits(bits, 56, 1) == 1
		m.Lon, m.HasLon = decodeAISLon(getSBits(bits, 57, 28))
		m.Lat, m.HasLat = decodeAISLat(getSBits(bits, 85, 27))
		if cog := getUBits(bits, 112, 12); cog < aisCOGNA {
			m.COG = float64(cog) / 10.0
			m.HasCOG = true
		}
		if hdg := int(getUBits(bits, 124, 9)); hdg < aisHDGNA && hdg <= 359 {
			m.Heading = hdg
			m.HasHeading = true
		} else {
			m.Heading = aisHDGNA
		}
		m.Second = uint8(getUBits(bits, 133, 6))
		m.CSUnit = getUBits(bits, 141, 1) == 1
		m.Display = getUBits(bits, 142, 1) == 1
		m.DSC = getUBits(bits, 143, 1) == 1
		m.Band = getUBits(bits, 144, 1) == 1
		m.Msg22 = getUBits(bits, 145, 1) == 1
		m.Assigned = getUBits(bits, 146, 1) == 1
		m.RAIM = getUBits(bits, 147, 1) == 1
		m.RadioStatus = uint32(getUBits(bits, 148, 20))
		return m, nil

	case 24:
		if bitLen < 40 {
			return m, fmt.Errorf(core.Tr("AIS Type 24 长度不足 (%d bits < 40)", "AIS Type 24 too short (%d bits < 40)"), bitLen)
		}
		m.PartNo = int(getUBits(bits, 38, 2))
		switch m.PartNo {
		case 0: // Part A: 160 or 168 bits
			if bitLen < 160 {
				return m, fmt.Errorf(core.Tr("AIS Type 24 Part A 长度不足 (%d bits < 160)", "AIS Type 24 Part A too short (%d bits < 160)"), bitLen)
			}
			m.Supported = true
			m.VesselName = getSixbitString(bits, 40, 20, bitLen)
			return m, nil
		case 1: // Part B: 168 bits
			if bitLen < 168 {
				return m, fmt.Errorf(core.Tr("AIS Type 24 Part B 长度不足 (%d bits < 168)", "AIS Type 24 Part B too short (%d bits < 168)"), bitLen)
			}
			m.Supported = true
			st := uint8(getUBits(bits, 40, 8))
			if st > 99 {
				st = 0
			}
			m.ShipType = st
			m.VendorID = getSixbitString(bits, 48, 3, bitLen)
			m.Model = uint8(getUBits(bits, 66, 4))
			m.Serial = uint32(getUBits(bits, 70, 20))
			m.Callsign = getSixbitString(bits, 90, 7, bitLen)
			if isAuxiliaryCraftMMSI(m.MMSI) {
				m.MothershipMMSI = uint32(getUBits(bits, 132, 30))
			} else {
				m.ToBow = uint16(getUBits(bits, 132, 9))
				m.ToStern = uint16(getUBits(bits, 141, 9))
				m.ToPort = uint8(getUBits(bits, 150, 6))
				m.ToStarboard = uint8(getUBits(bits, 156, 6))
			}
			return m, nil
		default:
			return m, fmt.Errorf(core.Tr("AIS Type 24 非法 PartNo=%d", "Invalid AIS Type 24 PartNo=%d"), m.PartNo)
		}

	default:
		// Header-only fallback for unsupported AIS message types
		return m, nil
	}
}

// BuildAISSentences armors bits into one or more !AIVDM / !AIVDO sentences,
// strictly keeping every sentence <= 82 bytes (including CRLF).
func BuildAISSentences(talker, msgName, channel string, seqID int, bits []byte, bitLen int) []string {
	if len(talker) != 2 {
		talker = "AI"
	}
	msgName = strings.ToUpper(strings.TrimSpace(msgName))
	if msgName != "VDO" {
		msgName = "VDM"
	}
	if channel == "" {
		channel = "A"
	}
	payload, fillBits := Armor6Bit(bits, bitLen)

	// Single-part check: "!AIVDM,1,1,,A,<payload>,<fill>*XX\r\n" -> overhead 22 bytes
	const singleMax = MaxSentenceLen - 22 // 60 chars
	if len(payload) <= singleMax {
		body := fmt.Sprintf("%s%s,1,1,,%s,%s,%d", strings.ToUpper(talker), msgName, channel, payload, fillBits)
		return []string{WrapSentence('!', body)}
	}

	// Multi-part: split cleanly at 56 chars (matches AIVDM.adoc Type 5 split; 78B total <= 82B).
	const chunkLen = 56
	total := (len(payload) + chunkLen - 1) / chunkLen
	seqStr := strconv.Itoa(seqID % 10)
	out := make([]string, 0, total)
	for i := 0; i < total; i++ {
		start := i * chunkLen
		end := start + chunkLen
		fill := 0
		if end >= len(payload) {
			end = len(payload)
			fill = fillBits
		}
		body := fmt.Sprintf("%s%s,%d,%d,%s,%s,%s,%d",
			strings.ToUpper(talker), msgName, total, i+1, seqStr, channel, payload[start:end], fill)
		out = append(out, WrapSentence('!', body))
	}
	return out
}

// VesselToAISMessages produces encoded !AIVDM/!AIVDO sentences for a vessel.
// mode: "pos" (Type 1 or 18), "static" (Type 5 or 24 A/B), or "both".
func VesselToAISMessages(v AISVessel, seqID int, mode string, sec uint8) []string {
	msgName := "VDM"
	if v.OwnShip {
		msgName = "VDO"
	}
	ch := v.Channel
	if ch == "" {
		ch = "A"
	}
	var out []string
	wantPos := mode == "" || mode == "pos" || mode == "both"
	wantStatic := mode == "static" || mode == "both"

	if v.Class == "B" {
		if wantPos {
			bits, bl := EncodeAISPosB(AISMessage{
				Type:       18,
				MMSI:       v.MMSI,
				SOG:        v.SOG,
				HasSOG:     true,
				Accuracy:   v.Accuracy,
				Lon:        v.Lon,
				HasLon:     true,
				Lat:        v.Lat,
				HasLat:     true,
				COG:        v.COG,
				HasCOG:     true,
				Heading:    v.Heading,
				HasHeading: v.Heading >= 0 && v.Heading <= 359,
				Second:     sec,
				CSUnit:     true,
			})
			out = append(out, BuildAISSentences("AI", msgName, ch, seqID, bits, bl)...)
		}
		if wantStatic {
			bitsA, blA := EncodeAISStatic24A(AISMessage{
				Type:       24,
				MMSI:       v.MMSI,
				VesselName: v.Name,
			})
			out = append(out, BuildAISSentences("AI", msgName, ch, seqID, bitsA, blA)...)
			bitsB, blB := EncodeAISStatic24B(AISMessage{
				Type:        24,
				MMSI:        v.MMSI,
				ShipType:    v.ShipType,
				VendorID:    v.VendorID,
				Model:       v.Model,
				Serial:      v.Serial,
				Callsign:    v.Callsign,
				ToBow:       v.ToBow,
				ToStern:     v.ToStern,
				ToPort:      v.ToPort,
				ToStarboard: v.ToStarboard,
			})
			out = append(out, BuildAISSentences("AI", msgName, ch, seqID, bitsB, blB)...)
		}
		return out
	}

	// Class A
	if wantPos {
		bits, bl := EncodeAISPosA(AISMessage{
			Type:       1,
			MMSI:       v.MMSI,
			NavStatus:  v.NavStatus,
			ROT:        v.ROT,
			HasROT:     true,
			SOG:        v.SOG,
			HasSOG:     true,
			Accuracy:   v.Accuracy,
			Lon:        v.Lon,
			HasLon:     true,
			Lat:        v.Lat,
			HasLat:     true,
			COG:        v.COG,
			HasCOG:     true,
			Heading:    v.Heading,
			HasHeading: v.Heading >= 0 && v.Heading <= 359,
			Second:     sec,
		})
		out = append(out, BuildAISSentences("AI", msgName, ch, seqID, bits, bl)...)
	}
	if wantStatic {
		bits, bl := EncodeAISStatic5(AISMessage{
			Type:        5,
			MMSI:        v.MMSI,
			IMO:         v.IMO,
			Callsign:    v.Callsign,
			VesselName:  v.Name,
			ShipType:    v.ShipType,
			ToBow:       v.ToBow,
			ToStern:     v.ToStern,
			ToPort:      v.ToPort,
			ToStarboard: v.ToStarboard,
			EPFD:        1,
			Draught:     v.Draught,
			Destination: v.Dest,
			DTE:         false,
		})
		out = append(out, BuildAISSentences("AI", msgName, ch, seqID, bits, bl)...)
	}
	return out
}

// ---- Multi-part AIS Reassembler ----

type reasmKey struct {
	header  string
	seqID   string
	channel string
	total   int
}

type reasmBucket struct {
	parts     map[int]string
	fillBits  int
	createdAt time.Time
}

// AISReassembler accumulates multi-part !AIVDM / !AIVDO encapsulation sentences.
type AISReassembler struct {
	mu      sync.Mutex
	buckets map[reasmKey]*reasmBucket
	ttl     time.Duration
}

func NewAISReassembler() *AISReassembler {
	return &AISReassembler{
		buckets: make(map[reasmKey]*reasmBucket),
		ttl:     15 * time.Second,
	}
}

func (r *AISReassembler) PendingCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pruneLocked(time.Now())
	return len(r.buckets)
}

func (r *AISReassembler) Reset() {
	r.mu.Lock()
	r.buckets = make(map[reasmKey]*reasmBucket)
	r.mu.Unlock()
}

func (r *AISReassembler) pruneLocked(now time.Time) {
	for k, b := range r.buckets {
		if now.Sub(b.createdAt) > r.ttl {
			delete(r.buckets, k)
		}
	}
}

// Push feeds one parsed !xxVDM / !xxVDO Sentence into the reassembler.
// Returns (msg, complete, note, err). When complete==false and err==nil, more fragments are awaited.
func (r *AISReassembler) Push(s *Sentence) (*AISMessage, bool, string, error) {
	if s == nil || len(s.Fields) < 7 {
		return nil, false, "", errors.New(core.Tr("AIS 语句字段不足 (<7)", "AIS sentence has fewer than 7 fields"))
	}
	total, err1 := strconv.Atoi(fieldAt(s.Fields, 1))
	frag, err2 := strconv.Atoi(fieldAt(s.Fields, 2))
	if err1 != nil || err2 != nil || total < 1 || frag < 1 || frag > total || total > 10 {
		return nil, false, "", fmt.Errorf(core.Tr("AIS 分片编号非法: %s/%s", "Invalid AIS fragment numbering: %s/%s"), fieldAt(s.Fields, 2), fieldAt(s.Fields, 1))
	}
	seqID := fieldAt(s.Fields, 3)
	channel := strings.ToUpper(fieldAt(s.Fields, 4))
	payload := strings.TrimSpace(s.Fields[5])
	fillStr := fieldAt(s.Fields, 6)
	fillBits := 0
	if fillStr != "" {
		fb, err := strconv.Atoi(fillStr)
		if err != nil {
			return nil, false, "", fmt.Errorf(core.Tr("AIS fillBits 非法: %q", "Invalid AIS fillBits: %q"), fillStr)
		}
		fillBits = fb
	}
	isOwn := strings.HasSuffix(s.Header, "VDO")

	if total == 1 {
		bits, bitLen, err := Unarmor6Bit(payload, fillBits)
		if err != nil {
			return nil, false, "", err
		}
		msg, derr := DecodeAISPayload(bits, bitLen)
		if msg != nil {
			msg.OwnShip = isOwn
			msg.Channel = channel
		}
		return msg, true, fmt.Sprintf("1/1 ch=%s fill=%d", channel, fillBits), derr
	}

	key := reasmKey{header: s.Header, seqID: seqID, channel: channel, total: total}
	r.mu.Lock()
	now := time.Now()
	r.pruneLocked(now)
	b, ok := r.buckets[key]
	if !ok {
		b = &reasmBucket{parts: make(map[int]string), createdAt: now}
		r.buckets[key] = b
	}
	b.parts[frag] = payload
	if frag == total {
		b.fillBits = fillBits
	}
	if len(b.parts) < total {
		got := len(b.parts)
		r.mu.Unlock()
		note := fmt.Sprintf(core.Tr("分片 %d/%d seq=%s ch=%s (已收 %d/%d)", "frag %d/%d seq=%s ch=%s (got %d/%d)"), frag, total, seqID, channel, got, total)
		return nil, false, note, nil
	}
	var combined strings.Builder
	for i := 1; i <= total; i++ {
		p, exists := b.parts[i]
		if !exists {
			r.mu.Unlock()
			return nil, false, fmt.Sprintf("waiting frag %d/%d", i, total), nil
		}
		combined.WriteString(p)
	}
	finalFill := b.fillBits
	delete(r.buckets, key)
	r.mu.Unlock()

	bits, bitLen, err := Unarmor6Bit(combined.String(), finalFill)
	if err != nil {
		return nil, false, fmt.Sprintf("%d/%d seq=%s", frag, total, seqID), err
	}
	msg, derr := DecodeAISPayload(bits, bitLen)
	if msg != nil {
		msg.OwnShip = isOwn
		msg.Channel = channel
	}
	note := fmt.Sprintf(core.Tr("分片重组完成 %d/%d seq=%s ch=%s fill=%d", "reassembled %d/%d seq=%s ch=%s fill=%d"), frag, total, seqID, channel, finalFill)
	return msg, true, note, derr
}
