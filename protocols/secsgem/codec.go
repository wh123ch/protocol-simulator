package secsgem

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"

	"protosim/core"
)

const DefaultPort = 5000

// HSMS SType codes (SEMI E37).
const (
	STypeData        byte = 0
	STypeSelectReq   byte = 1
	STypeSelectRsp   byte = 2
	STypeDeselectReq byte = 3
	STypeDeselectRsp byte = 4
	STypeLinktestReq byte = 5
	STypeLinktestRsp byte = 6
	STypeRejectReq   byte = 7
	STypeSeparateReq byte = 9
)

// SECS-II 6-bit format codes (SEMI E5). Wire byte = (code<<2) | numLenBytes.
const (
	FmtList    byte = 0x00 // 0x01
	FmtBinary  byte = 0x08 // 0x21
	FmtBoolean byte = 0x09 // 0x25
	FmtASCII   byte = 0x10 // 0x41
	FmtI8      byte = 0x18 // 0x61
	FmtI1      byte = 0x19 // 0x65
	FmtI2      byte = 0x1A // 0x69
	FmtI4      byte = 0x1C // 0x71
	FmtF8      byte = 0x20 // 0x81
	FmtF4      byte = 0x24 // 0x91
	FmtU8      byte = 0x28 // 0xA1
	FmtU1      byte = 0x29 // 0xA5
	FmtU2      byte = 0x2A // 0xA9
	FmtU4      byte = 0x2C // 0xB1
)

type HSMSMessage struct {
	SessionID   uint16
	HeaderByte2 byte // W-bit (0x80) | Stream (0x7F)
	HeaderByte3 byte // Function (or SelectStatus / RejectReason)
	PType       byte
	SType       byte
	SystemBytes uint32
	Body        []byte
}

func (m HSMSMessage) Stream() byte   { return m.HeaderByte2 & 0x7F }
func (m HSMSMessage) Function() byte { return m.HeaderByte3 }
func (m HSMSMessage) WBit() bool     { return m.HeaderByte2&0x80 != 0 }

func EncodeHSMS(m HSMSMessage) []byte {
	msgLen := 10 + len(m.Body)
	out := make([]byte, 4+msgLen)
	binary.BigEndian.PutUint32(out[0:4], uint32(msgLen))
	binary.BigEndian.PutUint16(out[4:6], m.SessionID)
	out[6] = m.HeaderByte2
	out[7] = m.HeaderByte3
	out[8] = m.PType
	out[9] = m.SType
	binary.BigEndian.PutUint32(out[10:14], m.SystemBytes)
	copy(out[14:], m.Body)
	return out
}

func ReadHSMS(r io.Reader) (HSMSMessage, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return HSMSMessage{}, err
	}
	msgLen := int(binary.BigEndian.Uint32(lenBuf[:]))
	if msgLen < 10 || msgLen > 16*1024*1024 {
		return HSMSMessage{}, fmt.Errorf(core.Tr("无效 HSMS 消息长度: %d", "Invalid HSMS message length: %d"), msgLen)
	}
	buf := make([]byte, msgLen)
	if _, err := io.ReadFull(r, buf); err != nil {
		return HSMSMessage{}, err
	}
	return HSMSMessage{
		SessionID:   binary.BigEndian.Uint16(buf[0:2]),
		HeaderByte2: buf[2],
		HeaderByte3: buf[3],
		PType:       buf[4],
		SType:       buf[5],
		SystemBytes: binary.BigEndian.Uint32(buf[6:10]),
		Body:        buf[10:],
	}, nil
}

// Item is a generic SECS-II data item.
type Item struct {
	Type  string `json:"type"` // L, A, B, BOOL, U1, U2, U4, U8, I1, I2, I4, I8, F4, F8
	Value string `json:"value,omitempty"`
	Items []Item `json:"items,omitempty"`
}

func L(items ...Item) Item        { return Item{Type: "L", Items: items} }
func A(s string) Item             { return Item{Type: "A", Value: s} }
func B(val byte) Item             { return Item{Type: "B", Value: fmt.Sprintf("%02X", val)} }
func Bool(v bool) Item            { if v { return Item{Type: "BOOL", Value: "true"} }; return Item{Type: "BOOL", Value: "false"} }
func U1(v byte) Item              { return Item{Type: "U1", Value: strconv.Itoa(int(v))} }
func U2(v uint16) Item            { return Item{Type: "U2", Value: strconv.Itoa(int(v))} }
func U4(v uint32) Item            { return Item{Type: "U4", Value: strconv.FormatUint(uint64(v), 10)} }
func I4(v int32) Item             { return Item{Type: "I4", Value: strconv.FormatInt(int64(v), 10)} }
func F4(v float32) Item           { return Item{Type: "F4", Value: strconv.FormatFloat(float64(v), 'f', 3, 32)} }
func F8(v float64) Item           { return Item{Type: "F8", Value: strconv.FormatFloat(v, 'f', 4, 64)} }

func appendItemHeader(dst []byte, fmtCode byte, length int) []byte {
	switch {
	case length <= 0xFF:
		return append(dst, (fmtCode<<2)|1, byte(length))
	case length <= 0xFFFF:
		return append(dst, (fmtCode<<2)|2, byte(length>>8), byte(length))
	default:
		return append(dst, (fmtCode<<2)|3, byte(length>>16), byte(length>>8), byte(length))
	}
}

func EncodeItem(it Item) []byte {
	switch strings.ToUpper(it.Type) {
	case "L":
		out := appendItemHeader(nil, FmtList, len(it.Items))
		for _, c := range it.Items {
			out = append(out, EncodeItem(c)...)
		}
		return out
	case "A":
		raw := []byte(it.Value)
		return append(appendItemHeader(nil, FmtASCII, len(raw)), raw...)
	case "B":
		hx := strings.ReplaceAll(strings.TrimSpace(it.Value), " ", "")
		if len(hx)%2 != 0 {
			hx = "0" + hx
		}
		raw := make([]byte, len(hx)/2)
		for i := range raw {
			var v byte
			fmt.Sscanf(hx[i*2:i*2+2], "%02x", &v)
			raw[i] = v
		}
		return append(appendItemHeader(nil, FmtBinary, len(raw)), raw...)
	case "BOOL", "BOOLEAN":
		b := byte(0)
		if strings.EqualFold(it.Value, "true") || it.Value == "1" {
			b = 1
		}
		return append(appendItemHeader(nil, FmtBoolean, 1), b)
	case "U1":
		n, _ := strconv.ParseUint(it.Value, 10, 8)
		return append(appendItemHeader(nil, FmtU1, 1), byte(n))
	case "U2":
		n, _ := strconv.ParseUint(it.Value, 10, 16)
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], uint16(n))
		return append(appendItemHeader(nil, FmtU2, 2), b[:]...)
	case "U4":
		n, _ := strconv.ParseUint(it.Value, 10, 32)
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(n))
		return append(appendItemHeader(nil, FmtU4, 4), b[:]...)
	case "U8":
		n, _ := strconv.ParseUint(it.Value, 10, 64)
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], n)
		return append(appendItemHeader(nil, FmtU8, 8), b[:]...)
	case "I1":
		n, _ := strconv.ParseInt(it.Value, 10, 8)
		return append(appendItemHeader(nil, FmtI1, 1), byte(n))
	case "I2":
		n, _ := strconv.ParseInt(it.Value, 10, 16)
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], uint16(n))
		return append(appendItemHeader(nil, FmtI2, 2), b[:]...)
	case "I4":
		n, _ := strconv.ParseInt(it.Value, 10, 32)
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(n))
		return append(appendItemHeader(nil, FmtI4, 4), b[:]...)
	case "I8":
		n, _ := strconv.ParseInt(it.Value, 10, 64)
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], uint64(n))
		return append(appendItemHeader(nil, FmtI8, 8), b[:]...)
	case "F4":
		f, _ := strconv.ParseFloat(it.Value, 32)
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], math.Float32bits(float32(f)))
		return append(appendItemHeader(nil, FmtF4, 4), b[:]...)
	case "F8":
		f, _ := strconv.ParseFloat(it.Value, 64)
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], math.Float64bits(f))
		return append(appendItemHeader(nil, FmtF8, 8), b[:]...)
	default:
		raw := []byte(it.Value)
		return append(appendItemHeader(nil, FmtASCII, len(raw)), raw...)
	}
}

func DecodeItem(b []byte) (Item, int, error) {
	if len(b) < 2 {
		return Item{}, 0, errors.New(core.Tr("SECS-II Item 越界", "SECS-II Item out of bounds"))
	}
	fmtCode := b[0] >> 2
	nl := int(b[0] & 0x03)
	if nl == 0 || 1+nl > len(b) {
		return Item{}, 0, errors.New(core.Tr("SECS-II 长度字节无效", "Invalid SECS-II length byte"))
	}
	ln := 0
	for i := 0; i < nl; i++ {
		ln = (ln << 8) | int(b[1+i])
	}
	pos := 1 + nl
	if fmtCode == FmtList {
		items := make([]Item, 0, ln)
		for i := 0; i < ln; i++ {
			sub, n, err := DecodeItem(b[pos:])
			if err != nil {
				return Item{}, 0, err
			}
			items = append(items, sub)
			pos += n
		}
		return Item{Type: "L", Items: items}, pos, nil
	}
	if pos+ln > len(b) {
		return Item{}, 0, errors.New(core.Tr("SECS-II 数据截断", "SECS-II data truncated"))
	}
	data := b[pos : pos+ln]
	pos += ln
	switch fmtCode {
	case FmtASCII:
		return Item{Type: "A", Value: string(data)}, pos, nil
	case FmtBinary:
		return Item{Type: "B", Value: fmt.Sprintf("% X", data)}, pos, nil
	case FmtBoolean:
		v := "false"
		if len(data) > 0 && data[0] != 0 {
			v = "true"
		}
		return Item{Type: "BOOL", Value: v}, pos, nil
	case FmtU1:
		return Item{Type: "U1", Value: strconv.Itoa(int(data[0]))}, pos, nil
	case FmtU2:
		return Item{Type: "U2", Value: strconv.Itoa(int(binary.BigEndian.Uint16(data)))}, pos, nil
	case FmtU4:
		return Item{Type: "U4", Value: strconv.FormatUint(uint64(binary.BigEndian.Uint32(data)), 10)}, pos, nil
	case FmtU8:
		return Item{Type: "U8", Value: strconv.FormatUint(binary.BigEndian.Uint64(data), 10)}, pos, nil
	case FmtI1:
		return Item{Type: "I1", Value: strconv.Itoa(int(int8(data[0])))}, pos, nil
	case FmtI2:
		return Item{Type: "I2", Value: strconv.Itoa(int(int16(binary.BigEndian.Uint16(data))))}, pos, nil
	case FmtI4:
		return Item{Type: "I4", Value: strconv.FormatInt(int64(int32(binary.BigEndian.Uint32(data))), 10)}, pos, nil
	case FmtI8:
		return Item{Type: "I8", Value: strconv.FormatInt(int64(binary.BigEndian.Uint64(data)), 10)}, pos, nil
	case FmtF4:
		return Item{Type: "F4", Value: fmt.Sprintf("%.3f", math.Float32frombits(binary.BigEndian.Uint32(data)))}, pos, nil
	case FmtF8:
		return Item{Type: "F8", Value: fmt.Sprintf("%.4f", math.Float64frombits(binary.BigEndian.Uint64(data)))}, pos, nil
	default:
		return Item{Type: fmt.Sprintf("0x%02X", fmtCode), Value: fmt.Sprintf("% X", data)}, pos, nil
	}
}

func FormatSML(it Item, indent int) string {
	pad := strings.Repeat("  ", indent)
	if it.Type == "L" {
		if len(it.Items) == 0 {
			return pad + "<L [0]>"
		}
		var sb strings.Builder
		sb.WriteString(fmt.Sprintf("%s<L [%d]\n", pad, len(it.Items)))
		for _, c := range it.Items {
			sb.WriteString(FormatSML(c, indent+1) + "\n")
		}
		sb.WriteString(pad + ">")
		return sb.String()
	}
	if it.Type == "A" {
		return fmt.Sprintf("%s<A %q>", pad, it.Value)
	}
	return fmt.Sprintf("%s<%s %s>", pad, it.Type, it.Value)
}

func DescribeHSMS(m HSMSMessage) (fc, summary string) {
	switch m.SType {
	case STypeSelectReq:
		return "SELECT.REQ", fmt.Sprintf("Select.req sess=%d sys=0x%08X", m.SessionID, m.SystemBytes)
	case STypeSelectRsp:
		return "SELECT.RSP", fmt.Sprintf("Select.rsp status=%d sys=0x%08X", m.HeaderByte3, m.SystemBytes)
	case STypeLinktestReq:
		return "LINKTEST.REQ", fmt.Sprintf("Linktest.req sys=0x%08X", m.SystemBytes)
	case STypeLinktestRsp:
		return "LINKTEST.RSP", fmt.Sprintf("Linktest.rsp sys=0x%08X", m.SystemBytes)
	case STypeRejectReq:
		return "REJECT", fmt.Sprintf("Reject.req reason=%d", m.HeaderByte3)
	case STypeSeparateReq:
		return "SEPARATE", "Separate.req"
	case STypeData:
		w := ""
		if m.WBit() {
			w = " W"
		}
		fc = fmt.Sprintf("S%dF%d", m.Stream(), m.Function())
		return fc, fmt.Sprintf("%s%s sess=%d sys=0x%08X len=%d", fc, w, m.SessionID, m.SystemBytes, len(m.Body))
	default:
		return fmt.Sprintf("STYPE%d", m.SType), fmt.Sprintf("SType=%d", m.SType)
	}
}
