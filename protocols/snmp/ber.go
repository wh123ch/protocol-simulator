package snmp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"protosim/core"
)

// ASN.1 BER tags for SNMP (RFC 1157 / RFC 3416).
const (
	TagInteger     byte = 0x02
	TagOctetString byte = 0x04
	TagNull        byte = 0x05
	TagOID         byte = 0x06
	TagSequence    byte = 0x30

	TagIPAddress byte = 0x40
	TagCounter32 byte = 0x41
	TagGauge32   byte = 0x42
	TagTimeTicks byte = 0x43
	TagOpaque    byte = 0x44
	TagCounter64 byte = 0x46

	TagNoSuchObject   byte = 0x80
	TagNoSuchInstance byte = 0x81
	TagEndOfMibView   byte = 0x82

	PduGetRequest     byte = 0xA0
	PduGetNextRequest byte = 0xA1
	PduResponse       byte = 0xA2
	PduSetRequest     byte = 0xA3
	PduTrapV1         byte = 0xA4
	PduGetBulkRequest byte = 0xA5
	PduInformRequest  byte = 0xA6
	PduTrapV2         byte = 0xA7
	PduReport         byte = 0xA8
)

type berTLV struct {
	Tag   byte
	Value []byte
}

func encodeBERLength(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	var tmp [8]byte
	i := len(tmp)
	for n > 0 {
		i--
		tmp[i] = byte(n & 0xFF)
		n >>= 8
	}
	k := len(tmp) - i
	out := make([]byte, 1+k)
	out[0] = 0x80 | byte(k)
	copy(out[1:], tmp[i:])
	return out
}

func encodeTLV(tag byte, val []byte) []byte {
	lb := encodeBERLength(len(val))
	out := make([]byte, 1+len(lb)+len(val))
	out[0] = tag
	copy(out[1:], lb)
	copy(out[1+len(lb):], val)
	return out
}

func decodeTLV(b []byte, off int) (berTLV, int, error) {
	if off+2 > len(b) {
		return berTLV{}, off, errors.New(core.Tr("BER TLV 截断", "BER TLV truncated"))
	}
	tag := b[off]
	off++
	first := b[off]
	off++
	var l int
	if first < 0x80 {
		l = int(first)
	} else {
		nb := int(first & 0x7F)
		if nb == 0 || nb > 4 || off+nb > len(b) {
			return berTLV{}, off, errors.New(core.Tr("BER 长度字段非法", "Invalid BER length field"))
		}
		for i := 0; i < nb; i++ {
			l = (l << 8) | int(b[off+i])
		}
		off += nb
	}
	if off+l > len(b) {
		return berTLV{}, off, fmt.Errorf(core.Tr("BER 值越界 (tag=0x%02X len=%d)", "BER value out of bounds (tag=0x%02X len=%d)"), tag, l)
	}
	return berTLV{Tag: tag, Value: b[off : off+l]}, off + l, nil
}

func encodeSignedInt(tag byte, v int64) []byte {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(v))
	i := 0
	for i < 7 {
		if (buf[i] == 0x00 && (buf[i+1]&0x80) == 0) || (buf[i] == 0xFF && (buf[i+1]&0x80) != 0) {
			i++
		} else {
			break
		}
	}
	return encodeTLV(tag, buf[i:])
}

func decodeSignedInt(v []byte) int64 {
	if len(v) == 0 {
		return 0
	}
	var res int64
	if (v[0] & 0x80) != 0 {
		res = -1
	}
	for _, b := range v {
		res = (res << 8) | int64(b)
	}
	return res
}

func encodeUnsignedInt(tag byte, v uint64) []byte {
	var buf [9]byte
	binary.BigEndian.PutUint64(buf[1:], v)
	i := 1
	for i < 8 && buf[i] == 0 {
		i++
	}
	if (buf[i] & 0x80) != 0 {
		i--
	}
	return encodeTLV(tag, buf[i:])
}

func decodeUnsignedInt(v []byte) uint64 {
	var res uint64
	for _, b := range v {
		res = (res << 8) | uint64(b)
	}
	return res
}

func parseOIDInts(s string) ([]uint32, error) {
	s = strings.TrimPrefix(strings.TrimSpace(s), ".")
	if s == "" {
		return nil, errors.New(core.Tr("OID 不能为空", "OID cannot be empty"))
	}
	parts := strings.Split(s, ".")
	out := make([]uint32, 0, len(parts))
	for _, p := range parts {
		n, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			return nil, fmt.Errorf(core.Tr("非法 OID 分段: %s", "Invalid OID arc: %s"), p)
		}
		out = append(out, uint32(n))
	}
	if len(out) < 2 {
		return nil, errors.New(core.Tr("OID 至少需要两段", "OID requires at least two arcs"))
	}
	return out, nil
}

func encodeOID(s string) ([]byte, error) {
	parts, err := parseOIDInts(s)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	writeBase128(&buf, parts[0]*40+parts[1])
	for _, p := range parts[2:] {
		writeBase128(&buf, p)
	}
	return encodeTLV(TagOID, buf.Bytes()), nil
}

func writeBase128(buf *bytes.Buffer, v uint32) {
	var tmp [5]byte
	i := len(tmp) - 1
	tmp[i] = byte(v & 0x7F)
	v >>= 7
	for v > 0 {
		i--
		tmp[i] = byte(v&0x7F) | 0x80
		v >>= 7
	}
	buf.Write(tmp[i:])
}

func decodeOID(v []byte) (string, error) {
	if len(v) == 0 {
		return "", errors.New(core.Tr("OID 为空", "OID is empty"))
	}
	var nums []uint32
	var acc uint32
	first := true
	for _, b := range v {
		acc = (acc << 7) | uint32(b&0x7F)
		if (b & 0x80) == 0 {
			if first {
				if acc < 40 {
					nums = append(nums, 0, acc)
				} else if acc < 80 {
					nums = append(nums, 1, acc-40)
				} else {
					nums = append(nums, 2, acc-80)
				}
				first = false
			} else {
				nums = append(nums, acc)
			}
			acc = 0
		}
	}
	parts := make([]string, len(nums))
	for i, n := range nums {
		parts[i] = strconv.FormatUint(uint64(n), 10)
	}
	return strings.Join(parts, "."), nil
}

func compareOID(a, b string) int {
	ai, errA := parseOIDInts(a)
	bi, errB := parseOIDInts(b)
	if errA != nil || errB != nil {
		return strings.Compare(a, b)
	}
	n := len(ai)
	if len(bi) < n {
		n = len(bi)
	}
	for i := 0; i < n; i++ {
		if ai[i] < bi[i] {
			return -1
		}
		if ai[i] > bi[i] {
			return 1
		}
	}
	switch {
	case len(ai) < len(bi):
		return -1
	case len(ai) > len(bi):
		return 1
	default:
		return 0
	}
}

func encodeTypedValue(typ, val string) (byte, []byte, error) {
	switch strings.ToUpper(strings.TrimSpace(typ)) {
	case "INT", "INTEGER":
		n, err := strconv.ParseInt(strings.TrimSpace(val), 10, 64)
		if err != nil {
			return 0, nil, err
		}
		return TagInteger, encodeSignedInt(TagInteger, n), nil
	case "COUNTER32":
		n, err := strconv.ParseUint(strings.TrimSpace(val), 10, 32)
		if err != nil {
			return 0, nil, err
		}
		return TagCounter32, encodeUnsignedInt(TagCounter32, n), nil
	case "GAUGE32":
		n, err := strconv.ParseUint(strings.TrimSpace(val), 10, 32)
		if err != nil {
			return 0, nil, err
		}
		return TagGauge32, encodeUnsignedInt(TagGauge32, n), nil
	case "TIMETICKS":
		n, err := strconv.ParseUint(strings.TrimSpace(val), 10, 32)
		if err != nil {
			return 0, nil, err
		}
		return TagTimeTicks, encodeUnsignedInt(TagTimeTicks, n), nil
	case "COUNTER64":
		n, err := strconv.ParseUint(strings.TrimSpace(val), 10, 64)
		if err != nil {
			return 0, nil, err
		}
		return TagCounter64, encodeUnsignedInt(TagCounter64, n), nil
	case "IP", "IPADDRESS":
		ip := net.ParseIP(strings.TrimSpace(val)).To4()
		if ip == nil {
			return 0, nil, fmt.Errorf(core.Tr("非法 IPv4: %s", "Invalid IPv4: %s"), val)
		}
		return TagIPAddress, encodeTLV(TagIPAddress, ip), nil
	case "OID":
		b, err := encodeOID(val)
		if err != nil {
			return 0, nil, err
		}
		return TagOID, b, nil
	case "NULL":
		return TagNull, encodeTLV(TagNull, nil), nil
	default:
		return TagOctetString, encodeTLV(TagOctetString, []byte(val)), nil
	}
}

func tagToTypeName(tag byte) string {
	switch tag {
	case TagInteger:
		return "INT"
	case TagOctetString:
		return "STRING"
	case TagNull:
		return "NULL"
	case TagOID:
		return "OID"
	case TagIPAddress:
		return "IP"
	case TagCounter32:
		return "COUNTER32"
	case TagGauge32:
		return "GAUGE32"
	case TagTimeTicks:
		return "TIMETICKS"
	case TagCounter64:
		return "COUNTER64"
	case TagNoSuchObject:
		return "noSuchObject"
	case TagNoSuchInstance:
		return "noSuchInstance"
	case TagEndOfMibView:
		return "endOfMibView"
	default:
		return fmt.Sprintf("0x%02X", tag)
	}
}

func formatVarBindValue(tag byte, raw []byte) string {
	switch tag {
	case TagInteger:
		return strconv.FormatInt(decodeSignedInt(raw), 10)
	case TagCounter32, TagGauge32, TagTimeTicks, TagCounter64:
		return strconv.FormatUint(decodeUnsignedInt(raw), 10)
	case TagIPAddress:
		if len(raw) == 4 {
			return net.IP(raw).String()
		}
		return formatHex(raw)
	case TagOID:
		if s, err := decodeOID(raw); err == nil {
			return s
		}
		return formatHex(raw)
	case TagNull:
		return "NULL"
	case TagNoSuchObject:
		return "noSuchObject"
	case TagNoSuchInstance:
		return "noSuchInstance"
	case TagEndOfMibView:
		return "endOfMibView"
	default:
		printable := true
		for _, c := range raw {
			if c < 32 || c > 126 {
				printable = false
				break
			}
		}
		if printable {
			return string(raw)
		}
		return formatHex(raw)
	}
}

func formatHex(b []byte) string {
	if len(b) > 256 {
		b = b[:256]
	}
	var sb strings.Builder
	const h = "0123456789ABCDEF"
	for i, v := range b {
		if i > 0 {
			sb.WriteByte(' ')
		}
		sb.WriteByte(h[v>>4])
		sb.WriteByte(h[v&0x0F])
	}
	return sb.String()
}
