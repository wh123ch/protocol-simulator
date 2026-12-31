package s7plus

import (
	"errors"
	"fmt"

	"protosim/core"
)

// OMS+ variable-length quantity (VLQ) encoding verified against Thomas Wiens'
// packet-s7comm_plus.c (tvb_get_varuint32 / tvb_get_varint32 / tvb_get_varuint64 / tvb_get_varint64)
// and real S7-1200/S7-1511 packet captures.
//
// Key differences from Protobuf LEB128 / ZigZag:
//   - Big-endian 7-bit groups (most significant group first; bit 0x80 = continuation).
//   - Signed variants (varint32 / varint64) store the sign bit in bit 6 (0x40) of the FIRST octet
//     and sign-extend with one's-complement preload (0xFFFFFFC0 / 0xFFFFFFFFFFFFFFC0).
//   - 64-bit variants use 7 bits for octets 1..8 and ALL 8 bits for octet 9 when octet 8 has 0x80.

var errVLQTruncated = errors.New(core.Tr("VLQ 变长整型数据不完整", "Truncated VLQ integer"))

// ReadVarUint32 decodes a big-endian 7-bit unsigned VLQ (max 5 octets).
func ReadVarUint32(buf []byte, off int) (uint32, int, error) {
	var val uint32
	var n int
	for counter := 1; counter <= 5; counter++ {
		if off >= len(buf) {
			return 0, 0, errors.New(core.Tr("VLQ varuint32 数据不完整", "Truncated VLQ varuint32"))
		}
		octet := buf[off]
		off++
		n++
		val <<= 7
		cont := octet & 0x80
		val += uint32(octet & 0x7F)
		if cont == 0 {
			return val, n, nil
		}
	}
	return val, n, nil
}

// AppendVarUint32 encodes v as big-endian 7-bit unsigned VLQ (1..5 octets).
func AppendVarUint32(dst []byte, v uint32) []byte {
	var tmp [5]byte
	n := 0
	tmp[n] = byte(v & 0x7F)
	n++
	v >>= 7
	for v > 0 && n < 5 {
		tmp[n] = byte((v & 0x7F) | 0x80)
		n++
		v >>= 7
	}
	for i := n - 1; i >= 0; i-- {
		dst = append(dst, tmp[i])
	}
	return dst
}

// ReadVarInt32 decodes a signed big-endian 7-bit VLQ (max 5 octets; sign bit = 0x40 on octet 1).
func ReadVarInt32(buf []byte, off int) (int32, int, error) {
	var val uint32
	var n int
	for counter := 1; counter <= 5; counter++ {
		if off >= len(buf) {
			return 0, 0, errors.New(core.Tr("VLQ varint32 数据不完整", "Truncated VLQ varint32"))
		}
		octet := buf[off]
		off++
		n++
		cont := octet & 0x80
		if counter == 1 && (octet&0x40) != 0 {
			octet &^= 0x40
			val = 0xFFFFFFC0
		} else {
			val <<= 7
		}
		val += uint32(octet & 0x7F)
		if cont == 0 {
			return int32(val), n, nil
		}
	}
	return int32(val), n, nil
}

// AppendVarInt32 encodes a signed 32-bit integer matching tvb_get_varint32 exactly.
func AppendVarInt32(dst []byte, v int32) []byte {
	if v >= 0 {
		u := uint32(v)
		// Single octet only holds 6 value bits (0..63); higher values need a leading byte with bit6=0.
		if u <= 0x3F {
			return append(dst, byte(u))
		}
		var tmp [5]byte
		n := 0
		tmp[n] = byte(u & 0x7F)
		n++
		u >>= 7
		for u > 0 {
			tmp[n] = byte((u & 0x7F) | 0x80)
			n++
			u >>= 7
		}
		// Ensure top octet does not accidentally have sign bit 0x40 set.
		if (tmp[n-1] & 0x40) != 0 {
			if n < 5 {
				tmp[n] = 0x80
				n++
			}
		}
		for i := n - 1; i >= 0; i-- {
			dst = append(dst, tmp[i])
		}
		return dst
	}
	// Negative: preload is 0xFFFFFFC0 shifted left by 7*(n-1), i.e. top bits are all 1s.
	u := uint32(v)
	var tmp [5]byte
	n := 0
	tmp[n] = byte(u & 0x7F)
	n++
	rem := int32(u) >> 7 // arithmetic shift preserves sign
	for !(rem == -1 && (tmp[n-1]&0x40) != 0) && n < 5 {
		tmp[n] = byte((uint32(rem) & 0x7F) | 0x80)
		n++
		rem >>= 7
	}
	// Guarantee sign bit 0x40 is set on first emitted octet.
	tmp[n-1] |= 0x40
	for i := n - 1; i >= 0; i-- {
		dst = append(dst, tmp[i])
	}
	return dst
}

// ReadVarUint64 decodes an unsigned 64-bit VLQ (max 9 octets; 9th octet carries all 8 bits).
func ReadVarUint64(buf []byte, off int) (uint64, int, error) {
	var val uint64
	var n int
	var cont byte
	for counter := 1; counter <= 8; counter++ {
		if off >= len(buf) {
			return 0, 0, errors.New(core.Tr("VLQ varuint64 数据不完整", "Truncated VLQ varuint64"))
		}
		octet := buf[off]
		off++
		n++
		val <<= 7
		cont = octet & 0x80
		val += uint64(octet & 0x7F)
		if cont == 0 {
			return val, n, nil
		}
	}
	if cont != 0 {
		if off >= len(buf) {
			return 0, 0, errors.New(core.Tr("VLQ varuint64 第 9 字节缺失", "Missing 9th octet of VLQ varuint64"))
		}
		octet := buf[off]
		n++
		val <<= 8
		val += uint64(octet)
	}
	return val, n, nil
}

// AppendVarUint64 encodes v matching tvb_get_varuint64 (9th byte carries full 8 bits when needed).
func AppendVarUint64(dst []byte, v uint64) []byte {
	// If value requires more than 56 bits (8*7), use full 9-octet layout: 8x7 bits (all cont=1) + 8-bit last octet.
	if v >= (uint64(1) << 56) {
		var out [9]byte
		out[8] = byte(v & 0xFF)
		v >>= 8
		for i := 7; i >= 0; i-- {
			out[i] = byte((v & 0x7F) | 0x80)
			v >>= 7
		}
		return append(dst, out[:]...)
	}
	var tmp [8]byte
	n := 0
	tmp[n] = byte(v & 0x7F)
	n++
	v >>= 7
	for v > 0 {
		tmp[n] = byte((v & 0x7F) | 0x80)
		n++
		v >>= 7
	}
	for i := n - 1; i >= 0; i-- {
		dst = append(dst, tmp[i])
	}
	return dst
}

// ReadVarInt64 decodes a signed 64-bit VLQ (max 9 octets; sign bit = 0x40 on octet 1, 9th octet = 8 bits).
func ReadVarInt64(buf []byte, off int) (int64, int, error) {
	var val uint64
	var n int
	var cont byte
	for counter := 1; counter <= 8; counter++ {
		if off >= len(buf) {
			return 0, 0, errors.New(core.Tr("VLQ varint64 数据不完整", "Truncated VLQ varint64"))
		}
		octet := buf[off]
		off++
		n++
		cont = octet & 0x80
		if counter == 1 && (octet&0x40) != 0 {
			octet &^= 0x40
			val = 0xFFFFFFFFFFFFFFC0
		} else {
			val <<= 7
		}
		val += uint64(octet & 0x7F)
		if cont == 0 {
			return int64(val), n, nil
		}
	}
	if cont != 0 {
		if off >= len(buf) {
			return 0, 0, errors.New(core.Tr("VLQ varint64 第 9 字节缺失", "Missing 9th octet of VLQ varint64"))
		}
		octet := buf[off]
		n++
		val <<= 8
		val += uint64(octet)
	}
	return int64(val), n, nil
}

// AppendVarInt64 encodes v matching tvb_get_varint64 exactly.
func AppendVarInt64(dst []byte, v int64) []byte {
	// 55 signed bits fit in 8 octets (6+7*7 = 55). Beyond that, emit 9 octets (6+7*7+8 = 63 + sign).
	const max8 int64 = (1 << 55) - 1
	const min8 int64 = -(1 << 55)
	if v > max8 || v < min8 {
		var out [9]byte
		u := uint64(v)
		out[8] = byte(u & 0xFF)
		u >>= 8
		for i := 7; i >= 1; i-- {
			out[i] = byte((u & 0x7F) | 0x80)
			u >>= 7
		}
		if v < 0 {
			out[0] = byte((u & 0x3F) | 0xC0)
		} else {
			out[0] = byte((u & 0x3F) | 0x80)
		}
		return append(dst, out[:]...)
	}
	if v >= 0 {
		u := uint64(v)
		if u <= 0x3F {
			return append(dst, byte(u))
		}
		var tmp [8]byte
		n := 0
		tmp[n] = byte(u & 0x7F)
		n++
		u >>= 7
		for u > 0 {
			tmp[n] = byte((u & 0x7F) | 0x80)
			n++
			u >>= 7
		}
		if (tmp[n-1]&0x40) != 0 && n < 8 {
			tmp[n] = 0x80
			n++
		}
		for i := n - 1; i >= 0; i-- {
			dst = append(dst, tmp[i])
		}
		return dst
	}
	var tmp [8]byte
	n := 0
	rem := v
	tmp[n] = byte(uint64(rem) & 0x7F)
	n++
	rem >>= 7
	for !(rem == -1 && (tmp[n-1]&0x40) != 0) && n < 8 {
		tmp[n] = byte((uint64(rem) & 0x7F) | 0x80)
		n++
		rem >>= 7
	}
	tmp[n-1] |= 0x40
	for i := n - 1; i >= 0; i-- {
		dst = append(dst, tmp[i])
	}
	return dst
}

func vlqErr(label string, err error) error {
	return fmt.Errorf(core.Tr("解析 %s 失败: %w", "Failed to decode %s: %w"), label, err)
}
