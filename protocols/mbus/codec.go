package mbus

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"protosim/core"
)

// VariableHeader is the 12-byte fixed header carried by CI=0x72/0x76 responses.
type VariableHeader struct {
	IDBCD        [4]byte // Little-endian 8-digit BCD identification number
	Manufacturer [2]byte // Little-endian packed 3-letter ASCII ID
	Version      uint8
	Medium       uint8
	AccessNo     uint8
	Status       uint8
	Signature    [2]byte
}

// IDString returns the 8-digit uppercase BCD identification string (MSB first).
func (h VariableHeader) IDString() string {
	return core.DecodeBCDDigits(h.IDBCD[:], true)
}

// ManufacturerCode decodes the 3-letter FLAG manufacturer string (e.g. "KAM", "SEN").
func (h VariableHeader) ManufacturerCode() string {
	return DecodeManufacturer(h.Manufacturer[0], h.Manufacturer[1])
}

// SecondaryAddress returns the 16-hex-char libmbus secondary address: ID(8) + MfgLE(4) + Ver(2) + Med(2).
func (h VariableHeader) SecondaryAddress() string {
	return fmt.Sprintf("%s%02X%02X%02X%02X", h.IDString(), h.Manufacturer[0], h.Manufacturer[1], h.Version, h.Medium)
}

// Encode serializes VariableHeader to 12 bytes.
func (h VariableHeader) Encode() []byte {
	out := make([]byte, VarHeaderLen)
	copy(out[0:4], h.IDBCD[:])
	copy(out[4:6], h.Manufacturer[:])
	out[6] = h.Version
	out[7] = h.Medium
	out[8] = h.AccessNo
	out[9] = h.Status
	copy(out[10:12], h.Signature[:])
	return out
}

// DecodeVariableHeader decodes the 12-byte variable data header.
func DecodeVariableHeader(b []byte) (VariableHeader, error) {
	if len(b) < VarHeaderLen {
		return VariableHeader{}, fmt.Errorf(core.Tr("可变数据头过短: %d < 12", "Variable data header too short: %d < 12"), len(b))
	}
	var h VariableHeader
	copy(h.IDBCD[:], b[0:4])
	copy(h.Manufacturer[:], b[4:6])
	h.Version = b[6]
	h.Medium = b[7]
	h.AccessNo = b[8]
	h.Status = b[9]
	copy(h.Signature[:], b[10:12])
	return h, nil
}

// EncodeManufacturer packs a 3-letter ASCII manufacturer code (A-Z) into 2 little-endian bytes.
func EncodeManufacturer(code string) ([2]byte, error) {
	s := strings.ToUpper(strings.TrimSpace(code))
	if len(s) != 3 {
		return [2]byte{}, fmt.Errorf(core.Tr("厂商码必须为 3 个大写英文字母: %q", "Manufacturer code must be 3 ASCII letters: %q"), code)
	}
	for i := 0; i < 3; i++ {
		if s[i] < 'A' || s[i] > 'Z' {
			return [2]byte{}, fmt.Errorf(core.Tr("厂商码字符非法: %q", "Invalid manufacturer character in %q"), code)
		}
	}
	id := (uint16(s[0]-64) << 10) | (uint16(s[1]-64) << 5) | uint16(s[2]-64)
	if id < 0x0421 || id > 0x6B5A {
		return [2]byte{}, fmt.Errorf(core.Tr("厂商码超出有效范围: %q", "Manufacturer code out of range: %q"), code)
	}
	return [2]byte{byte(id & 0xFF), byte(id >> 8)}, nil
}

// DecodeManufacturer unpacks 2 little-endian bytes into a 3-letter ASCII manufacturer code.
func DecodeManufacturer(b0, b1 byte) string {
	id := uint16(b0) | uint16(b1)<<8
	c0 := byte(((id >> 10) & 0x1F) + 64)
	c1 := byte(((id >> 5) & 0x1F) + 64)
	c2 := byte((id & 0x1F) + 64)
	for _, c := range []byte{c0, c1, c2} {
		if c < 'A' || c > 'Z' {
			return fmt.Sprintf("%02X%02X", b0, b1)
		}
	}
	return string([]byte{c0, c1, c2})
}

// EncodeIDBCD encodes an 8-digit BCD ID (or hex with 'F' wildcards) into 4 LE bytes.
func EncodeIDBCD(id string) ([4]byte, error) {
	clean := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(id), " ", ""))
	if len(clean) == 0 || len(clean) > 8 {
		return [4]byte{}, fmt.Errorf(core.Tr("表计 ID 长度需为 1..8 位 BCD: %q", "Meter ID must be 1..8 BCD digits: %q"), id)
	}
	for i := 0; i < len(clean); i++ {
		c := clean[i]
		if !((c >= '0' && c <= '9') || c == 'F') {
			return [4]byte{}, fmt.Errorf(core.Tr("表计 ID 含非法字符: %q", "Invalid character in meter ID: %q"), id)
		}
	}
	b := core.EncodeBCDDigits(clean, 4, true)
	var out [4]byte
	copy(out[:], b)
	return out, nil
}

// BuildSecondaryBytes returns the 8-byte wire identity (ID LE BCD + Mfg LE + Version + Medium).
func BuildSecondaryBytes(idDigits, mfgCode string, version, medium uint8) ([8]byte, error) {
	var out [8]byte
	idb, err := EncodeIDBCD(idDigits)
	if err != nil {
		return out, err
	}
	mfg, err := EncodeManufacturer(mfgCode)
	if err != nil {
		return out, err
	}
	copy(out[0:4], idb[:])
	copy(out[4:6], mfg[:])
	out[6] = version
	out[7] = medium
	return out, nil
}

// ParseSecondaryMask converts a 16-hex-char secondary address mask (supporting 'F' wildcards)
// into the 8-byte CI=0x52 wire payload, matching libmbus mbus_frame_select_secondary_pack.
func ParseSecondaryMask(mask string) ([8]byte, error) {
	var out [8]byte
	s := strings.ToUpper(strings.NewReplacer(" ", "", "-", "", ":", "").Replace(strings.TrimSpace(mask)))
	if len(s) != 16 {
		return out, fmt.Errorf(core.Tr("二级地址掩码必须为 16 位十六进制字符（支持 F 通配）: %q", "Secondary address mask must be 16 hex chars (F wildcard supported): %q"), mask)
	}
	for i := 0; i < 16; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F')) {
			return out, fmt.Errorf(core.Tr("二级地址掩码含非法字符: %q", "Invalid hex char in secondary mask: %q"), mask)
		}
	}
	// Bytes 0..3: ID BCD in little-endian byte order (chars 0..7 are MSB-first).
	idb := core.EncodeBCDDigits(s[0:8], 4, true)
	copy(out[0:4], idb)
	// Bytes 4..5: Manufacturer raw wire order (chars 8..11).
	rawRest, err := core.ParseHexString(s[8:16])
	if err != nil || len(rawRest) != 4 {
		return out, fmt.Errorf(core.Tr("解析二级地址掩码失败: %q", "Failed to parse secondary mask: %q"), mask)
	}
	copy(out[4:8], rawRest)
	return out, nil
}

// FormatSecondaryMask formats an 8-byte CI=0x52 payload back into a 16-char uppercase hex string.
func FormatSecondaryMask(b []byte) string {
	if len(b) < 8 {
		return core.FormatHexBytes(b)
	}
	return fmt.Sprintf("%s%02X%02X%02X%02X", core.DecodeBCDDigits(b[0:4], true), b[4], b[5], b[6], b[7])
}

// MatchesSecondaryMask returns true if slaveID matches mask nibble-by-nibble with 0xF wildcard.
func MatchesSecondaryMask(slaveID [8]byte, mask []byte) bool {
	if len(mask) != 8 {
		return false
	}
	for i := 0; i < 8; i++ {
		mHi, mLo := mask[i]>>4, mask[i]&0x0F
		sHi, sLo := slaveID[i]>>4, slaveID[i]&0x0F
		if mHi != 0x0F && mHi != sHi {
			return false
		}
		if mLo != 0x0F && mLo != sLo {
			return false
		}
	}
	return true
}

// FixedData represents the 16-byte fixed data structure (CI=0x73/0x77).
type FixedData struct {
	IDBCD    [4]byte
	TxCnt    uint8
	Status   uint8
	Cnt1Type uint8
	Cnt2Type uint8
	Cnt1Val  [4]byte
	Cnt2Val  [4]byte
}

// DecodeFixedData parses a 16-byte fixed data payload.
func DecodeFixedData(b []byte) (FixedData, error) {
	if len(b) < FixedDataLen {
		return FixedData{}, fmt.Errorf(core.Tr("固定数据长度不足: %d < 16", "Fixed data too short: %d < 16"), len(b))
	}
	var fd FixedData
	copy(fd.IDBCD[:], b[0:4])
	fd.TxCnt = b[4]
	fd.Status = b[5]
	fd.Cnt1Type = b[6]
	fd.Cnt2Type = b[7]
	copy(fd.Cnt1Val[:], b[8:12])
	copy(fd.Cnt2Val[:], b[12:16])
	return fd, nil
}

// CounterValues decodes both counters according to Status bit 7 (0=BCD, 1=Int32 LE).
func (fd FixedData) CounterValues() (int64, int64) {
	if fd.Status&0x80 != 0 {
		return int64(int32(binary.LittleEndian.Uint32(fd.Cnt1Val[:]))),
			int64(int32(binary.LittleEndian.Uint32(fd.Cnt2Val[:])))
	}
	return DecodeBCDInt(fd.Cnt1Val[:]), DecodeBCDInt(fd.Cnt2Val[:])
}

// EncodeBCDInt encodes a signed integer into n LE packed BCD bytes (top nibble 0xF for negative).
func EncodeBCDInt(val int64, n int) ([]byte, error) {
	if n <= 0 || n > 6 {
		return nil, fmt.Errorf(core.Tr("BCD 字节数非法: %d", "Invalid BCD length: %d"), n)
	}
	neg := val < 0
	if neg {
		val = -val
	}
	out := make([]byte, n)
	for i := 0; i < n; i++ {
		lo := val % 10
		val /= 10
		hi := val % 10
		val /= 10
		out[i] = byte((hi << 4) | lo)
	}
	if neg {
		out[n-1] = (out[n-1] & 0x0F) | 0xF0
	}
	return out, nil
}

// DecodeBCDInt decodes n LE packed BCD bytes into a signed decimal integer.
func DecodeBCDInt(b []byte) int64 {
	if len(b) == 0 || len(b) > 6 {
		return 0
	}
	var val int64
	for i := len(b) - 1; i >= 0; i-- {
		hi := b[i] >> 4
		lo := b[i] & 0x0F
		val *= 10
		if hi < 0x0A {
			val += int64(hi)
		}
		val *= 10
		if lo < 0x0A {
			val += int64(lo)
		}
	}
	if b[len(b)-1]>>4 == 0x0F {
		val = -val
	}
	return val
}

// DecodeSignedInt decodes 1..8 LE two's-complement bytes.
func DecodeSignedInt(b []byte) int64 {
	if len(b) == 0 {
		return 0
	}
	if len(b) > 8 {
		b = b[:8]
	}
	var u uint64
	for i := len(b) - 1; i >= 0; i-- {
		u = (u << 8) | uint64(b[i])
	}
	shift := uint(64 - len(b)*8)
	return int64(u<<shift) >> shift
}

// EncodeSignedInt encodes v into n (1..8) LE two's-complement bytes.
func EncodeSignedInt(v int64, n int) []byte {
	out := make([]byte, n)
	u := uint64(v)
	for i := 0; i < n; i++ {
		out[i] = byte(u >> (8 * i))
	}
	return out
}

// DecodeCP16Date decodes EN 13757-3 Data Type G (2B date).
func DecodeCP16Date(b []byte) (string, bool) {
	if len(b) < 2 || (b[0] == 0xFF && b[1] == 0xFF) {
		return "", false
	}
	day := int(b[0] & 0x1F)
	mon := int(b[1] & 0x0F)
	year := 2000 + int(((b[0]&0xE0)>>5)|((b[1]&0xF0)>>1))
	return fmt.Sprintf("%04d-%02d-%02d", year, mon, day), true
}

// EncodeCP16Date encodes t as EN 13757-3 Data Type G (2B date).
func EncodeCP16Date(t time.Time) []byte {
	yy := t.Year() % 100
	b0 := byte(t.Day()&0x1F) | byte((yy&0x07)<<5)
	b1 := byte(int(t.Month())&0x0F) | byte(((yy>>3)&0x0F)<<4)
	return []byte{b0, b1}
}

// DecodeCP32DateTime decodes EN 13757-3 Data Type F (4B date+time).
func DecodeCP32DateTime(b []byte) (string, bool) {
	if len(b) < 4 || b[0]&0x80 != 0 {
		return "", false
	}
	min := int(b[0] & 0x3F)
	hour := int(b[1] & 0x1F)
	day := int(b[2] & 0x1F)
	mon := int(b[3] & 0x0F)
	year := int(((b[2] & 0xE0) >> 5) | ((b[3] & 0xF0) >> 1))
	hy := int((b[1] & 0x60) >> 5)
	if hy == 0 && year <= 80 {
		hy = 1
	}
	return fmt.Sprintf("%04d-%02d-%02d %02d:%02d:00", 1900+100*hy+year, mon, day, hour, min), true
}

// EncodeCP32DateTime encodes t as EN 13757-3 Data Type F (4B date+time).
func EncodeCP32DateTime(t time.Time) []byte {
	yy := t.Year() - 2000
	hy := 1
	if yy < 0 {
		yy = t.Year() - 1900
		hy = 0
	} else if yy >= 100 {
		yy %= 100
		hy = 2
	}
	b0 := byte(t.Minute() & 0x3F)
	b1 := byte(t.Hour()&0x1F) | byte((hy&0x03)<<5)
	b2 := byte(t.Day()&0x1F) | byte((yy&0x07)<<5)
	b3 := byte(int(t.Month())&0x0F) | byte(((yy>>3)&0x0F)<<4)
	return []byte{b0, b1, b2, b3}
}

// DecodeCP48DateTime decodes EN 13757-3 Data Type I (6B date+time with seconds).
func DecodeCP48DateTime(b []byte) (string, bool) {
	if len(b) < 6 || b[1]&0x80 != 0 {
		return "", false
	}
	sec := int(b[0] & 0x3F)
	min := int(b[1] & 0x3F)
	hour := int(b[2] & 0x1F)
	day := int(b[3] & 0x1F)
	mon := int(b[4] & 0x0F)
	year := 2000 + int(((b[3]&0xE0)>>5)|((b[4]&0xF0)>>1))
	return fmt.Sprintf("%04d-%02d-%02d %02d:%02d:%02d", year, mon, day, hour, min, sec), true
}

// EncodeCP48DateTime encodes t as EN 13757-3 Data Type I (6B date+time).
func EncodeCP48DateTime(t time.Time) []byte {
	yy := t.Year() % 100
	return []byte{
		byte(t.Second() & 0x3F),
		byte(t.Minute() & 0x3F),
		byte(t.Hour() & 0x1F),
		byte(t.Day()&0x1F) | byte((yy&0x07)<<5),
		byte(int(t.Month())&0x0F) | byte(((yy>>3)&0x0F)<<4),
		0x00,
	}
}

// VIFInfo describes the physical quantity, unit, exponent, and date semantics of a VIB.
type VIFInfo struct {
	Label    string
	Unit     string
	Exponent int
	HasExp   bool
	IsDate   bool
	IsTimeDT bool
}

func scalePrefix(exp int) string {
	switch exp {
	case 0:
		return ""
	case -3:
		return "m"
	case -6:
		return "µ"
	case 1:
		return "10 "
	case 2:
		return "100 "
	case 3:
		return "k"
	case 4:
		return "10k "
	case 5:
		return "100k "
	case 6:
		return "M"
	case 9:
		return "G"
	default:
		return fmt.Sprintf("1e%d ", exp)
	}
}

func durationUnit(nn byte) string {
	switch nn & 0x03 {
	case 0:
		return "s"
	case 1:
		return "min"
	case 2:
		return "h"
	default:
		return "d"
	}
}

func durationUnitPP(pp byte) string {
	switch pp & 0x03 {
	case 0:
		return "h"
	case 1:
		return "d"
	case 2:
		return "mo"
	default:
		return "yr"
	}
}

// LookupVIFInfo resolves a primary VIF (and optional first VIFE / custom ASCII VIF).
func LookupVIFInfo(vif byte, vifes []byte, customVIF string) VIFInfo {
	if vif == VIFExtFB && len(vifes) > 0 {
		return lookupVIFExtFB(vifes[0] & VIFMask)
	}
	if vif == VIFExtFD && len(vifes) > 0 {
		return lookupVIFExtFD(vifes[0] & VIFMask)
	}
	if (vif&VIFMask) == VIFCustomASCII {
		return VIFInfo{Label: customVIF, Unit: customVIF}
	}
	if vif == VIFExtFC {
		if len(vifes) > 0 && (vifes[0]&0x78) == 0x70 {
			exp := int(vifes[0]&0x07) - 6
			return VIFInfo{Label: customVIF, Unit: customVIF, Exponent: exp, HasExp: true}
		}
		return VIFInfo{Label: customVIF, Unit: customVIF}
	}

	v := vif & VIFMask
	switch {
	case v <= 0x07:
		exp := int(v&0x07) - 3
		return VIFInfo{Label: core.Tr("能量", "Energy"), Unit: "Wh", Exponent: exp, HasExp: true}
	case v <= 0x0F:
		exp := int(v & 0x07)
		return VIFInfo{Label: core.Tr("能量", "Energy"), Unit: "J", Exponent: exp, HasExp: true}
	case v <= 0x17:
		exp := int(v&0x07) - 6
		return VIFInfo{Label: core.Tr("体积", "Volume"), Unit: "m³", Exponent: exp, HasExp: true}
	case v <= 0x1F:
		exp := int(v&0x07) - 3
		return VIFInfo{Label: core.Tr("质量", "Mass"), Unit: "kg", Exponent: exp, HasExp: true}
	case v <= 0x23:
		return VIFInfo{Label: core.Tr("开机时间", "On time"), Unit: durationUnit(v)}
	case v <= 0x27:
		return VIFInfo{Label: core.Tr("运行时间", "Operating time"), Unit: durationUnit(v)}
	case v <= 0x2F:
		exp := int(v&0x07) - 3
		return VIFInfo{Label: core.Tr("功率", "Power"), Unit: "W", Exponent: exp, HasExp: true}
	case v <= 0x37:
		exp := int(v & 0x07)
		return VIFInfo{Label: core.Tr("功率", "Power"), Unit: "J/h", Exponent: exp, HasExp: true}
	case v <= 0x3F:
		exp := int(v&0x07) - 6
		return VIFInfo{Label: core.Tr("体积流量", "Volume flow"), Unit: "m³/h", Exponent: exp, HasExp: true}
	case v <= 0x47:
		exp := int(v&0x07) - 7
		return VIFInfo{Label: core.Tr("体积流量", "Volume flow"), Unit: "m³/min", Exponent: exp, HasExp: true}
	case v <= 0x4F:
		exp := int(v&0x07) - 9
		return VIFInfo{Label: core.Tr("体积流量", "Volume flow"), Unit: "m³/s", Exponent: exp, HasExp: true}
	case v <= 0x57:
		exp := int(v&0x07) - 3
		return VIFInfo{Label: core.Tr("质量流量", "Mass flow"), Unit: "kg/h", Exponent: exp, HasExp: true}
	case v <= 0x5B:
		exp := int(v&0x03) - 3
		return VIFInfo{Label: core.Tr("供水温度", "Flow temp"), Unit: "°C", Exponent: exp, HasExp: true}
	case v <= 0x5F:
		exp := int(v&0x03) - 3
		return VIFInfo{Label: core.Tr("回水温度", "Return temp"), Unit: "°C", Exponent: exp, HasExp: true}
	case v <= 0x63:
		exp := int(v&0x03) - 3
		return VIFInfo{Label: core.Tr("温差", "Temp diff"), Unit: "K", Exponent: exp, HasExp: true}
	case v <= 0x67:
		exp := int(v&0x03) - 3
		return VIFInfo{Label: core.Tr("外部温度", "External temp"), Unit: "°C", Exponent: exp, HasExp: true}
	case v <= 0x6B:
		exp := int(v&0x03) - 3
		return VIFInfo{Label: core.Tr("压力", "Pressure"), Unit: "bar", Exponent: exp, HasExp: true}
	case v == 0x6C:
		return VIFInfo{Label: core.Tr("日期", "Date"), Unit: "date", IsDate: true}
	case v == 0x6D:
		return VIFInfo{Label: core.Tr("日期时间", "Date & Time"), Unit: "datetime", IsTimeDT: true}
	case v == 0x6E:
		return VIFInfo{Label: core.Tr("热分配单位", "H.C.A. units"), Unit: "HCA"}
	case v >= 0x70 && v <= 0x73:
		return VIFInfo{Label: core.Tr("平均时长", "Averaging duration"), Unit: durationUnit(v)}
	case v >= 0x74 && v <= 0x77:
		return VIFInfo{Label: core.Tr("实际时长", "Actuality duration"), Unit: durationUnit(v)}
	case v == 0x78:
		return VIFInfo{Label: core.Tr("出厂编号", "Fabrication No."), Unit: ""}
	case v == 0x7A:
		return VIFInfo{Label: core.Tr("总线主地址", "Bus address"), Unit: ""}
	case v == 0x7F:
		return VIFInfo{Label: core.Tr("厂商自定义", "Manufacturer specific"), Unit: ""}
	default:
		return VIFInfo{Label: fmt.Sprintf("VIF=0x%02X", vif), Unit: ""}
	}
}

func lookupVIFExtFB(v byte) VIFInfo {
	switch {
	case v <= 0x01:
		return VIFInfo{Label: core.Tr("能量", "Energy"), Unit: "MWh", Exponent: int(v&1) - 1, HasExp: true}
	case v == 0x08 || v == 0x09:
		return VIFInfo{Label: core.Tr("能量", "Energy"), Unit: "GJ", Exponent: int(v&1) - 1, HasExp: true}
	case v == 0x10 || v == 0x11:
		return VIFInfo{Label: core.Tr("体积", "Volume"), Unit: "m³", Exponent: int(v&1) + 2, HasExp: true}
	case v == 0x18 || v == 0x19:
		return VIFInfo{Label: core.Tr("质量", "Mass"), Unit: "t", Exponent: int(v&1) + 2, HasExp: true}
	case v == 0x28 || v == 0x29:
		return VIFInfo{Label: core.Tr("功率", "Power"), Unit: "MW", Exponent: int(v&1) - 1, HasExp: true}
	case v == 0x30 || v == 0x31:
		return VIFInfo{Label: core.Tr("功率", "Power"), Unit: "GJ/h", Exponent: int(v&1) - 1, HasExp: true}
	case v >= 0x58 && v <= 0x5B:
		return VIFInfo{Label: core.Tr("供水温度", "Flow temp"), Unit: "°F", Exponent: int(v&3) - 3, HasExp: true}
	case v >= 0x5C && v <= 0x5F:
		return VIFInfo{Label: core.Tr("回水温度", "Return temp"), Unit: "°F", Exponent: int(v&3) - 3, HasExp: true}
	case v >= 0x60 && v <= 0x63:
		return VIFInfo{Label: core.Tr("温差", "Temp diff"), Unit: "°F", Exponent: int(v&3) - 3, HasExp: true}
	case v >= 0x64 && v <= 0x67:
		return VIFInfo{Label: core.Tr("外部温度", "External temp"), Unit: "°F", Exponent: int(v&3) - 3, HasExp: true}
	default:
		return VIFInfo{Label: fmt.Sprintf("FB:0x%02X", v), Unit: ""}
	}
}

func lookupVIFExtFD(v byte) VIFInfo {
	switch {
	case v <= 0x03:
		return VIFInfo{Label: core.Tr("信用额度", "Credit"), Unit: "cur", Exponent: int(v&3) - 3, HasExp: true}
	case v <= 0x07:
		return VIFInfo{Label: core.Tr("借记额度", "Debit"), Unit: "cur", Exponent: int(v&3) - 3, HasExp: true}
	case v == 0x08:
		return VIFInfo{Label: core.Tr("访问序号", "Access number"), Unit: ""}
	case v == 0x09:
		return VIFInfo{Label: core.Tr("介质", "Medium"), Unit: ""}
	case v == 0x0A:
		return VIFInfo{Label: core.Tr("厂商", "Manufacturer"), Unit: ""}
	case v == 0x0C:
		return VIFInfo{Label: core.Tr("型号/版本", "Model/Version"), Unit: ""}
	case v == 0x0D:
		return VIFInfo{Label: core.Tr("硬件版本", "Hardware version"), Unit: ""}
	case v == 0x0E:
		return VIFInfo{Label: core.Tr("固件版本", "Firmware version"), Unit: ""}
	case v == 0x0F:
		return VIFInfo{Label: core.Tr("软件版本", "Software version"), Unit: ""}
	case v == 0x10:
		return VIFInfo{Label: core.Tr("客户位置", "Customer location"), Unit: ""}
	case v == 0x11:
		return VIFInfo{Label: core.Tr("客户名称", "Customer"), Unit: ""}
	case v == 0x17:
		return VIFInfo{Label: core.Tr("错误标志", "Error flags"), Unit: ""}
	case v == 0x1C:
		return VIFInfo{Label: core.Tr("波特率", "Baudrate"), Unit: "bps"}
	case v == 0x30:
		return VIFInfo{Label: core.Tr("费率起始时间", "Tariff start"), Unit: "datetime", IsTimeDT: true}
	case v == 0x3A:
		return VIFInfo{Label: core.Tr("无量纲", "Dimensionless"), Unit: ""}
	case v >= 0x40 && v <= 0x4F:
		return VIFInfo{Label: core.Tr("电压", "Voltage"), Unit: "V", Exponent: int(v&0x0F) - 9, HasExp: true}
	case v >= 0x50 && v <= 0x5F:
		return VIFInfo{Label: core.Tr("电流", "Current"), Unit: "A", Exponent: int(v&0x0F) - 12, HasExp: true}
	case v == 0x60:
		return VIFInfo{Label: core.Tr("复位计数", "Reset counter"), Unit: ""}
	case v >= 0x6C && v <= 0x6F:
		return VIFInfo{Label: core.Tr("电池运行时间", "Battery operating time"), Unit: durationUnitPP(v)}
	case v == 0x70:
		return VIFInfo{Label: core.Tr("换电池时间", "Battery change time"), Unit: "datetime", IsTimeDT: true}
	default:
		return VIFInfo{Label: fmt.Sprintf("FD:0x%02X", v), Unit: ""}
	}
}

// DIFDataLength returns the fixed data payload length implied by a DIF byte (0 for LVAR 0x0D).
func DIFDataLength(dif byte) int {
	switch dif & DIFDataMask {
	case 0x0, 0x8:
		return 0
	case 0x1, 0x9:
		return 1
	case 0x2, 0xA:
		return 2
	case 0x3, 0xB:
		return 3
	case 0x4, 0x5, 0xC:
		return 4
	case 0x6, 0xE:
		return 6
	case 0x7, 0xF:
		return 8
	default: // 0xD variable length
		return 0
	}
}

// DataRecord is a JSON-safe decoded EN 13757-3 variable data record (zero raw []byte).
type DataRecord struct {
	Index      int     `json:"index"`
	DIF        uint8   `json:"dif"`
	DIFHex     string  `json:"difHex"`
	DIFEs      string  `json:"difes,omitempty"`
	VIF        uint8   `json:"vif"`
	VIFHex     string  `json:"vifHex"`
	VIFEs      string  `json:"vifes,omitempty"`
	Function   string  `json:"function"`
	Storage    uint64  `json:"storage"`
	Tariff     uint64  `json:"tariff"`
	Device     uint64  `json:"device"`
	DataType   string  `json:"dataType"`
	Quantity   string  `json:"quantity"`
	Unit       string  `json:"unit"`
	Exponent   int     `json:"exponent"`
	RawHex     string  `json:"rawHex"`
	RawValue   string  `json:"rawValue"`
	Value      string  `json:"value"`
	NumericVal float64 `json:"numericVal"`
	IsNumeric  bool    `json:"isNumeric"`
}

// DecodeDataRecords parses DIF/DIFE + VIF/VIFE + Value sequences from a variable data body
// (after the 12-byte header for CI=0x72, or from offset 0 for CI=0x78 / CI=0x51).
func DecodeDataRecords(data []byte) (records []DataRecord, moreFollow bool, err error) {
	i := 0
	idx := 0
	for i < len(data) {
		dif := data[i]
		if dif == DIFIdleFiller {
			i++
			continue
		}
		if dif == DIFMfgSpecific || dif == DIFMoreRecords {
			if dif == DIFMoreRecords {
				moreFollow = true
			}
			i++
			rest := data[i:]
			label := core.Tr("厂商扩展数据", "Manufacturer specific data")
			if dif == DIFMoreRecords {
				label = core.Tr("后续仍有更多帧", "More records follow")
			}
			records = append(records, DataRecord{
				Index:    idx,
				DIF:      dif,
				DIFHex:   fmt.Sprintf("0x%02X", dif),
				Quantity: label,
				DataType: "raw",
				RawHex:   core.FormatHexBytes(rest),
				RawValue: core.FormatHexBytes(rest),
				Value:    core.FormatHexBytes(rest),
			})
			break
		}

		// Read DIFE chain.
		var difes []byte
		i++
		ext := dif & DIFExtBit
		for ext != 0 {
			if i >= len(data) {
				return records, moreFollow, errors.New(core.Tr("DIFE 提前结束", "Premature end at DIFE"))
			}
			if len(difes) >= MaxDIFEs {
				return records, moreFollow, errors.New(core.Tr("DIFE 超过上限 10", "Too many DIFEs (>10)"))
			}
			b := data[i]
			i++
			difes = append(difes, b)
			ext = b & DIFExtBit
		}

		if i >= len(data) {
			return records, moreFollow, errors.New(core.Tr("缺少 VIF 字节", "Premature end before VIF"))
		}

		// Read VIF + VIFE chain.
		vif := data[i]
		i++
		var vifes []byte
		vext := vif & VIFExtBit
		for vext != 0 {
			if i >= len(data) {
				return records, moreFollow, errors.New(core.Tr("VIFE 提前结束", "Premature end at VIFE"))
			}
			if len(vifes) >= MaxVIFEs {
				return records, moreFollow, errors.New(core.Tr("VIFE 超过上限 10", "Too many VIFEs (>10)"))
			}
			b := data[i]
			i++
			vifes = append(vifes, b)
			vext = b & VIFExtBit
		}

		customVIF := ""
		if (vif&VIFMask) == VIFCustomASCII {
			if i >= len(data) {
				return records, moreFollow, errors.New(core.Tr("自定义 VIF 长度缺失", "Premature end at custom VIF length"))
			}
			vlen := int(data[i])
			i++
			if i+vlen > len(data) {
				return records, moreFollow, errors.New(core.Tr("自定义 VIF 提前结束", "Premature end at custom VIF"))
			}
			customVIF = string(core.ReverseBytesCopy(data[i : i+vlen]))
			i += vlen
		}

		// Determine data length.
		var rawVal []byte
		dTypeCode := dif & DIFDataMask
		if dTypeCode == 0x0D {
			if i >= len(data) {
				return records, moreFollow, errors.New(core.Tr("变长 LVAR 字节缺失", "Premature end at LVAR"))
			}
			lvar := data[i]
			i++
			dlen := lvarDataLen(lvar)
			if i+dlen > len(data) {
				return records, moreFollow, errors.New(core.Tr("变长记录数据提前结束", "Premature end at variable-length data"))
			}
			rawVal = make([]byte, 1+dlen)
			rawVal[0] = lvar
			copy(rawVal[1:], data[i:i+dlen])
			i += dlen
		} else {
			dlen := DIFDataLength(dif)
			if i+dlen > len(data) {
				return records, moreFollow, errors.New(core.Tr("记录数据提前结束", "Premature end at record data"))
			}
			rawVal = data[i : i+dlen]
			i += dlen
		}

		// Compute storage, tariff, device unit.
		storage := uint64((dif & DIFStorageLSB) >> 6)
		var tariff, device uint64
		for k, d := range difes {
			storage |= uint64(d&0x0F) << uint(1+4*k)
			tariff |= uint64((d&0x30)>>4) << uint(2*k)
			device |= uint64((d&0x40)>>6) << uint(k)
		}

		info := LookupVIFInfo(vif, vifes, customVIF)
		dtype, rawStr, dispVal, numVal, isNum := decodeRecordValue(dif, vif, vifes, rawVal, info)

		records = append(records, DataRecord{
			Index:      idx,
			DIF:        dif,
			DIFHex:     fmt.Sprintf("0x%02X", dif),
			DIFEs:      core.FormatHexBytes(difes),
			VIF:        vif,
			VIFHex:     fmt.Sprintf("0x%02X", vif),
			VIFEs:      core.FormatHexBytes(vifes),
			Function:   FunctionFieldName(dif),
			Storage:    storage,
			Tariff:     tariff,
			Device:     device,
			DataType:   dtype,
			Quantity:   info.Label,
			Unit:       info.Unit,
			Exponent:   info.Exponent,
			RawHex:     core.FormatHexBytes(rawVal),
			RawValue:   rawStr,
			Value:      dispVal,
			NumericVal: numVal,
			IsNumeric:  isNum,
		})
		idx++
	}
	return records, moreFollow, nil
}

func lvarDataLen(lvar byte) int {
	switch {
	case lvar <= 0xBF:
		return int(lvar)
	case lvar >= 0xC0 && lvar <= 0xC9:
		return int(lvar - 0xC0)
	case lvar >= 0xD0 && lvar <= 0xD9:
		return int(lvar - 0xD0)
	case lvar >= 0xE0 && lvar <= 0xEF:
		return int(lvar - 0xE0)
	case lvar >= 0xF0 && lvar <= 0xF4:
		return int(lvar-0xEC) * 4
	case lvar == 0xF5:
		return 48
	case lvar == 0xF6:
		return 64
	default:
		return 0
	}
}

func decodeRecordValue(dif, vif byte, vifes []byte, raw []byte, info VIFInfo) (dtype, rawStr, dispVal string, numVal float64, isNum bool) {
	code := dif & DIFDataMask
	applyScale := func(v float64) (string, float64) {
		if !info.HasExp || info.Exponent == 0 {
			return formatFloatClean(v), v
		}
		scaled := v * math.Pow10(info.Exponent)
		dec := 0
		if info.Exponent < 0 {
			dec = -info.Exponent
		}
		if dec > 6 {
			dec = 6
		}
		return strconv.FormatFloat(scaled, 'f', dec, 64), scaled
	}

	switch code {
	case 0x0:
		return "none", "", "", 0, false
	case 0x8:
		return "selection", "", "", 0, false
	case 0x1, 0x2, 0x3, 0x4, 0x6, 0x7:
		if code == 0x2 && info.IsDate {
			if ds, ok := DecodeCP16Date(raw); ok {
				return "date(CP16)", ds, ds, 0, false
			}
			return "date(CP16)", core.FormatHexBytes(raw), core.Tr("无效日期", "Invalid date"), 0, false
		}
		if (code == 0x4 || code == 0x6) && info.IsTimeDT {
			var ds string
			var ok bool
			if code == 0x4 {
				ds, ok = DecodeCP32DateTime(raw)
			} else {
				ds, ok = DecodeCP48DateTime(raw)
			}
			if ok {
				return fmt.Sprintf("datetime(CP%d)", len(raw)*8), ds, ds, 0, false
			}
			return fmt.Sprintf("datetime(CP%d)", len(raw)*8), core.FormatHexBytes(raw), core.Tr("无效时间", "Invalid time"), 0, false
		}
		iv := DecodeSignedInt(raw)
		rstr := strconv.FormatInt(iv, 10)
		dstr, scaled := applyScale(float64(iv))
		return fmt.Sprintf("int%d", len(raw)*8), rstr, dstr, scaled, true

	case 0x5:
		if len(raw) < 4 {
			return "real32", "", "", 0, false
		}
		f32 := math.Float32frombits(binary.LittleEndian.Uint32(raw))
		fv := float64(f32)
		rstr := strconv.FormatFloat(fv, 'f', -1, 32)
		dstr, scaled := applyScale(fv)
		if !info.HasExp || info.Exponent == 0 {
			dstr = rstr
		}
		return "real32", rstr, dstr, scaled, true

	case 0x9, 0xA, 0xB, 0xC, 0xE:
		digits := len(raw) * 2
		if (dif & DIFFunctionMask) == 0x30 {
			hs := core.DecodeBCDDigits(raw, true)
			return fmt.Sprintf("bcd%d(hex)", digits), hs, hs, 0, false
		}
		bv := DecodeBCDInt(raw)
		rstr := strconv.FormatInt(bv, 10)
		dstr, scaled := applyScale(float64(bv))
		return fmt.Sprintf("bcd%d", digits), rstr, dstr, scaled, true

	case 0xD:
		if len(raw) == 0 {
			return "lvar", "", "", 0, false
		}
		lvar := raw[0]
		body := raw[1:]
		if lvar <= 0xBF {
			s := string(core.ReverseBytesCopy(body))
			return "ascii", s, s, 0, false
		}
		hs := core.FormatHexBytes(core.ReverseBytesCopy(body))
		return "lvar-bin", hs, hs, 0, false

	default:
		hs := core.FormatHexBytes(raw)
		return "raw", hs, hs, 0, false
	}
}

func formatFloatClean(v float64) string {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return fmt.Sprintf("%v", v)
	}
	if v == math.Trunc(v) && math.Abs(v) < 1e15 {
		return strconv.FormatInt(int64(v), 10)
	}
	return strconv.FormatFloat(v, 'f', -1, 64)
}

// EncodeRecordBytes serializes a MeterRecordConfig into DIF + VIF + Value bytes.
func EncodeRecordBytes(r MeterRecordConfig, now time.Time) ([]byte, error) {
	var out []byte
	out = append(out, r.DIF)
	out = append(out, r.VIF)
	if r.VIF == VIFExtFB || r.VIF == VIFExtFD {
		out = append(out, r.VIFE)
	}

	info := LookupVIFInfo(r.VIF, []byte{r.VIFE}, "")
	scaledRaw := r.Value
	if info.HasExp && info.Exponent != 0 {
		scaledRaw = r.Value / math.Pow10(info.Exponent)
	}

	switch r.DIF & DIFDataMask {
	case 0x0, 0x8:
		return out, nil
	case 0x1, 0x2, 0x3, 0x4, 0x6, 0x7:
		if (r.DIF&DIFDataMask) == 0x2 && info.IsDate {
			out = append(out, EncodeCP16Date(now)...)
			return out, nil
		}
		if (r.DIF&DIFDataMask) == 0x4 && info.IsTimeDT {
			out = append(out, EncodeCP32DateTime(now)...)
			return out, nil
		}
		if (r.DIF&DIFDataMask) == 0x6 && info.IsTimeDT {
			out = append(out, EncodeCP48DateTime(now)...)
			return out, nil
		}
		n := DIFDataLength(r.DIF)
		out = append(out, EncodeSignedInt(int64(math.Round(scaledRaw)), n)...)
		return out, nil
	case 0x5:
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], math.Float32bits(float32(scaledRaw)))
		out = append(out, b[:]...)
		return out, nil
	case 0x9, 0xA, 0xB, 0xC, 0xE:
		n := DIFDataLength(r.DIF)
		bcd, err := EncodeBCDInt(int64(math.Round(scaledRaw)), n)
		if err != nil {
			return nil, err
		}
		out = append(out, bcd...)
		return out, nil
	case 0xD:
		s := r.TextValue
		if len(s) > 32 {
			s = s[:32]
		}
		out = append(out, byte(len(s)))
		out = append(out, core.ReverseBytesCopy([]byte(s))...)
		return out, nil
	default:
		return nil, fmt.Errorf(core.Tr("不支持的记录 DIF: 0x%02X", "Unsupported record DIF: 0x%02X"), r.DIF)
	}
}

// EncodeSetPrimaryPayload builds CI=0x51 payload [0x01, 0x7A, newAddr] per libmbus mbus_set_primary_address.
func EncodeSetPrimaryPayload(newAddr uint8) ([]byte, error) {
	if newAddr > MaxPrimaryAddr {
		return nil, fmt.Errorf(core.Tr("主地址超出有效范围 0..250: %d", "Primary address out of range 0..250: %d"), newAddr)
	}
	return []byte{0x01, 0x7A, newAddr}, nil
}

// ParseSetPrimaryPayload detects a [0x01, 0x7A, newAddr] primary-address write inside CI=0x51 data.
func ParseSetPrimaryPayload(data []byte) (uint8, bool) {
	if len(data) == 3 && data[0] == 0x01 && data[1] == 0x7A {
		return data[2], true
	}
	return 0, false
}

// BuildVariableResponse encodes a Slave RSP_UD CI=0x72 long frame for a meter.
func BuildVariableResponse(m MeterConfig, acd, dfc bool, now time.Time) ([]byte, error) {
	idb, err := EncodeIDBCD(m.ID)
	if err != nil {
		return nil, err
	}
	mfg, err := EncodeManufacturer(m.Manufacturer)
	if err != nil {
		return nil, err
	}
	hdr := VariableHeader{
		IDBCD:        idb,
		Manufacturer: mfg,
		Version:      m.Version,
		Medium:       m.Medium,
		AccessNo:     m.AccessNo,
		Status:       m.Status,
	}
	payload := hdr.Encode()
	for _, rec := range m.Records {
		rb, rerr := EncodeRecordBytes(rec, now)
		if rerr != nil {
			return nil, rerr
		}
		if len(payload)+len(rb) > MaxPayloadLen {
			break
		}
		payload = append(payload, rb...)
	}
	addr := m.PrimaryAddr
	return EncodeLongFrame(MakeSecondaryCtrl(acd, dfc), addr, CIRespVariable, payload)
}
