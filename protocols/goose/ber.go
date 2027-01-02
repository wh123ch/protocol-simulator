package goose

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"time"

	"protosim/core"
)

// encodeBERLength encodes a definite ASN.1 BER length field.
func encodeBERLength(n int) []byte {
	if n < 0 {
		n = 0
	}
	if n < 0x80 {
		return []byte{byte(n)}
	}
	if n <= 0xFF {
		return []byte{0x81, byte(n)}
	}
	if n <= 0xFFFF {
		return []byte{0x82, byte(n >> 8), byte(n)}
	}
	if n <= 0xFFFFFF {
		return []byte{0x83, byte(n >> 16), byte(n >> 8), byte(n)}
	}
	return []byte{0x84, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}
}

// decodeBERLength decodes a definite ASN.1 BER length field starting at offset.
// Returns (length, nextOffset, error).
func decodeBERLength(buf []byte, off int) (int, int, error) {
	if off >= len(buf) {
		return 0, off, errors.New(core.Tr("BER 长度字节越界", "BER length byte out of bounds"))
	}
	b := buf[off]
	off++
	if b&0x80 == 0 {
		return int(b), off, nil
	}
	numOctets := int(b & 0x7F)
	if numOctets == 0 {
		return 0, off, errors.New(core.Tr("不支持不定长 BER 编码 (0x80)", "Indefinite BER length (0x80) is not supported"))
	}
	if numOctets > 4 {
		return 0, off, fmt.Errorf(core.Tr("BER 长度字节数过大: %d", "BER length octet count too large: %d"), numOctets)
	}
	if off+numOctets > len(buf) {
		return 0, off, errors.New(core.Tr("BER 多字节长度越界", "BER multi-byte length out of bounds"))
	}
	val := 0
	for i := 0; i < numOctets; i++ {
		val = (val << 8) | int(buf[off+i])
	}
	if val < 0 || off+numOctets+val > len(buf) {
		return 0, off, fmt.Errorf(core.Tr("BER 内容长度 %d 超出剩余 %d 字节", "BER content length %d exceeds remaining %d bytes"), val, len(buf)-(off+numOctets))
	}
	return val, off + numOctets, nil
}

func appendBERTLV(dst []byte, tag byte, val []byte) []byte {
	dst = append(dst, tag)
	dst = append(dst, encodeBERLength(len(val))...)
	return append(dst, val...)
}

// encodeBERUint encodes a non-negative integer using minimal big-endian BER octets,
// prepending 0x00 if the MSB is set so decoders never treat it as negative.
func encodeBERUint(v uint64) []byte {
	if v == 0 {
		return []byte{0x00}
	}
	var tmp [8]byte
	binary.BigEndian.PutUint64(tmp[:], v)
	i := 0
	for i < 7 && tmp[i] == 0 {
		i++
	}
	if tmp[i]&0x80 != 0 {
		out := make([]byte, 1+(8-i))
		out[0] = 0x00
		copy(out[1:], tmp[i:])
		return out
	}
	return append([]byte(nil), tmp[i:]...)
}

// encodeBERInt encodes a signed integer using minimal two's-complement big-endian BER octets.
func encodeBERInt(v int64) []byte {
	var tmp [8]byte
	binary.BigEndian.PutUint64(tmp[:], uint64(v))
	i := 0
	for i < 7 {
		if (tmp[i] == 0x00 && tmp[i+1]&0x80 == 0) || (tmp[i] == 0xFF && tmp[i+1]&0x80 != 0) {
			i++
			continue
		}
		break
	}
	return append([]byte(nil), tmp[i:]...)
}

func decodeBERUint(b []byte) (uint64, error) {
	if len(b) == 0 {
		return 0, errors.New(core.Tr("BER 无符号整数为空", "BER unsigned integer is empty"))
	}
	// Strip single leading sign-guard zero byte if present (up to 9 bytes for uint64).
	if len(b) > 9 || (len(b) == 9 && b[0] != 0) {
		return 0, fmt.Errorf(core.Tr("BER 无符号整数字节过长: %d", "BER unsigned integer too long: %d bytes"), len(b))
	}
	var v uint64
	for _, x := range b {
		v = (v << 8) | uint64(x)
	}
	return v, nil
}

func decodeBERInt(b []byte) (int64, error) {
	if len(b) == 0 || len(b) > 8 {
		return 0, fmt.Errorf(core.Tr("BER 有符号整数长度非法: %d", "Invalid BER signed integer length: %d"), len(b))
	}
	var v int64
	if b[0]&0x80 != 0 {
		v = -1
	}
	for _, x := range b {
		v = (v << 8) | int64(x)
	}
	return v, nil
}

func encodeBERBool(b bool) []byte {
	if b {
		return []byte{0x01} // libiec61850 uses 0x01 for true; decoders accept any non-zero byte.
	}
	return []byte{0x00}
}

func decodeBERBool(b []byte) bool {
	return len(b) > 0 && b[0] != 0
}

// encodeBERBitString encodes a string of '0'/'1' characters into MMS BER BIT STRING content
// (1-byte trailing unused-bit padding count followed by big-endian bit octets).
func encodeBERBitString(bits string) ([]byte, error) {
	clean := make([]byte, 0, len(bits))
	for i := 0; i < len(bits); i++ {
		switch bits[i] {
		case '0', '1':
			clean = append(clean, bits[i])
		case ' ', '_', '-':
		default:
			return nil, fmt.Errorf(core.Tr("BitString 包含非法字符 %q", "BitString contains invalid character %q"), bits[i])
		}
	}
	if len(clean) == 0 {
		return []byte{0x00}, nil
	}
	numBytes := (len(clean) + 7) / 8
	padding := byte(numBytes*8 - len(clean))
	out := make([]byte, 1+numBytes)
	out[0] = padding
	for i, ch := range clean {
		if ch == '1' {
			out[1+i/8] |= 1 << (7 - uint(i%8))
		}
	}
	return out, nil
}

func decodeBERBitString(b []byte) (string, error) {
	if len(b) == 0 {
		return "", errors.New(core.Tr("BitString 内容为空", "BitString content is empty"))
	}
	padding := int(b[0])
	if padding > 7 {
		return "", fmt.Errorf(core.Tr("BitString 填充位数非法: %d", "Invalid BitString padding bits: %d"), padding)
	}
	if len(b) == 1 {
		if padding != 0 {
			return "", fmt.Errorf(core.Tr("空 BitString 填充位数必须为 0，收到 %d", "Empty BitString must have 0 padding bits, got %d"), padding)
		}
		return "", nil
	}
	totalBits := (len(b)-1)*8 - padding
	out := make([]byte, totalBits)
	for i := 0; i < totalBits; i++ {
		if (b[1+i/8]>>(7-uint(i%8)))&1 == 1 {
			out[i] = '1'
		} else {
			out[i] = '0'
		}
	}
	return string(out), nil
}

func encodeBERFloat32(v float32) []byte {
	var out [5]byte
	out[0] = 0x08 // exponent width = 8 bits (IEEE 754 binary32)
	binary.BigEndian.PutUint32(out[1:5], math.Float32bits(v))
	return out[:]
}

func encodeBERFloat64(v float64) []byte {
	var out [9]byte
	out[0] = 0x0B // exponent width = 11 bits (IEEE 754 binary64)
	binary.BigEndian.PutUint64(out[1:9], math.Float64bits(v))
	return out[:]
}

func decodeBERFloat(b []byte) (val float64, isDouble bool, err error) {
	switch len(b) {
	case 5:
		if b[0] != 0x08 {
			return 0, false, fmt.Errorf(core.Tr("Float32 阶码宽度非法: %d (期望 8)", "Invalid Float32 exponent width: %d (expected 8)"), b[0])
		}
		return float64(math.Float32frombits(binary.BigEndian.Uint32(b[1:5]))), false, nil
	case 9:
		if b[0] != 0x0B {
			return 0, true, fmt.Errorf(core.Tr("Float64 阶码宽度非法: %d (期望 11)", "Invalid Float64 exponent width: %d (expected 11)"), b[0])
		}
		return math.Float64frombits(binary.BigEndian.Uint64(b[1:9])), true, nil
	default:
		return 0, false, fmt.Errorf(core.Tr("FloatingPoint 长度非法: %d (期望 5 或 9)", "Invalid FloatingPoint length: %d (expected 5 or 9)"), len(b))
	}
}

// encodeUTCTime8 encodes millisecond Unix timestamp + quality byte into IEC 61850-8-1 8-byte UtcTime.
// Fraction = round(msPart * 2^24 / 1000).
func encodeUTCTime8(ms uint64, qual uint8) [8]byte {
	var out [8]byte
	sec := uint32(ms / 1000)
	remMs := ms % 1000
	frac := uint32((remMs * (1 << 24)) / 1000)
	binary.BigEndian.PutUint32(out[0:4], sec)
	out[4] = byte(frac >> 16)
	out[5] = byte(frac >> 8)
	out[6] = byte(frac)
	out[7] = qual
	return out
}

func decodeUTCTime8(b []byte) (ms uint64, qual uint8, err error) {
	if len(b) != 8 {
		return 0, 0, fmt.Errorf(core.Tr("UtcTime 长度必须为 8 字节，收到 %d", "UtcTime must be 8 bytes, got %d"), len(b))
	}
	sec := uint64(binary.BigEndian.Uint32(b[0:4]))
	frac := uint64(b[4])<<16 | uint64(b[5])<<8 | uint64(b[6])
	remMs := (frac * 1000) >> 24
	return sec*1000 + remMs, b[7], nil
}

func formatUTCTimeISO(ms uint64) string {
	if ms == 0 {
		return "1970-01-01T00:00:00.000Z"
	}
	t := time.UnixMilli(int64(ms)).UTC()
	return t.Format("2006-01-02T15:04:05.000Z")
}

// parseUTCTimeString accepts RFC3339/RFC3339Nano, empty (now), or decimal Unix milliseconds.
func parseUTCTimeString(s string) (uint64, error) {
	if s == "" {
		return uint64(time.Now().UnixMilli()), nil
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		if t.UnixMilli() < 0 {
			return 0, nil
		}
		return uint64(t.UnixMilli()), nil
	}
	if t, err := time.Parse("2006-01-02T15:04:05.000Z", s); err == nil {
		return uint64(t.UnixMilli()), nil
	}
	var ms uint64
	if _, err := fmt.Sscanf(s, "%d", &ms); err == nil {
		return ms, nil
	}
	return 0, fmt.Errorf(core.Tr("无法解析 UTC 时间: %q", "Cannot parse UTC time: %q"), s)
}
