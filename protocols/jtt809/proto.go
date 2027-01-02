package jtt809

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
	"unicode/utf8"

	"protosim/core"
)

const (
	ProtocolID           = "jtt809"
	ProtocolName         = "JT/T 809"
	ProtocolVersionStr   = "2011 / 2019"
	DefaultPort          = 8090
	ServerConfigFileName = "jtt809-server.json"

	Version2011 = "2011"
	Version2019 = "2019"

	FrameHead byte = 0x5B
	FrameTail byte = 0x5D

	HeaderLen2011 = 22
	HeaderLen2019 = 30
	FixedLen2011  = 1 + HeaderLen2011 + 2 + 1 // 26
	FixedLen2019  = 1 + HeaderLen2019 + 2 + 1 // 34
	MaxFrameLen   = 65536

	DefaultEncryptM1  uint32 = 10000000
	DefaultEncryptIA1 uint32 = 20000000
	DefaultEncryptIC1 uint32 = 30000000
	DefaultEncryptKey uint32 = 123456
)

// Business message IDs (JT/T 809-2011 / 2019).
const (
	MsgUpConnectReq         uint16 = 0x1001
	MsgUpConnectRsp         uint16 = 0x1002
	MsgUpDisconnectReq      uint16 = 0x1003
	MsgUpDisconnectRsp      uint16 = 0x1004
	MsgUpLinkTestReq        uint16 = 0x1005
	MsgUpLinkTestRsp        uint16 = 0x1006
	MsgUpDisconnectInform   uint16 = 0x1007
	MsgUpCloseLinkInform    uint16 = 0x1008
	MsgDownConnectReq       uint16 = 0x9001
	MsgDownConnectRsp       uint16 = 0x9002
	MsgDownDisconnectReq    uint16 = 0x9003
	MsgDownDisconnectRsp    uint16 = 0x9004
	MsgDownLinkTestReq      uint16 = 0x9005
	MsgDownLinkTestRsp      uint16 = 0x9006
	MsgDownDisconnectInform uint16 = 0x9007
	MsgDownCloseLinkInform  uint16 = 0x9008

	MsgUpExgMsg        uint16 = 0x1200
	MsgDownExgMsg      uint16 = 0x9200
	MsgUpPlatformMsg   uint16 = 0x1300
	MsgDownPlatformMsg uint16 = 0x9300
	MsgUpWarnMsg       uint16 = 0x1400
	MsgDownWarnMsg     uint16 = 0x9400
)

// Sub-business message IDs.
const (
	SubUpExgRegister         uint16 = 0x1201
	SubUpExgRealLocation     uint16 = 0x1202
	SubUpExgHistoryLocation  uint16 = 0x1203
	SubUpExgReturnStartupAck uint16 = 0x1205
	SubUpExgReturnEndAck     uint16 = 0x1206

	SubUpPlatformPostQueryAck uint16 = 0x1301
	SubUpPlatformInfoAck      uint16 = 0x1302

	SubDownPlatformPostQueryReq uint16 = 0x9301
	SubDownPlatformInfoReq      uint16 = 0x9302

	SubUpWarnUrgeTodoAck uint16 = 0x1401
	SubUpWarnAdptInfo    uint16 = 0x1402

	SubDownWarnUrgeTodoReq uint16 = 0x9401
	SubDownWarnInformTips  uint16 = 0x9402
)

// EncryptOptions holds JT/T 809 LCG/XOR stream cipher constants.
// Formula (verified against SmallChi/JT809 JT809EncryptImpl.cs):
//
//	if key == 0 { key = 1 }
//	if m1 == 0 { m1 = 1 }
//	for i := range data {
//	    key = ia1*(key%m1) + ic1 // uint32 wrap-around
//	    out[i] = data[i] ^ byte((key>>20)&0xFF)
//	}
type EncryptOptions struct {
	M1  uint32
	IA1 uint32
	IC1 uint32
}

// Frame represents a decoded JT/T 809 wire frame.
type Frame struct {
	MsgLength   uint32
	MsgSN       uint32
	MsgID       uint16
	CenterID    uint32
	Version     [3]byte
	EncryptFlag byte
	EncryptKey  uint32
	Timestamp   uint64 // 2019 only (UTC seconds)
	Is2019      bool
	Body        []byte // decrypted if EncryptFlag == 1
	Raw         []byte
	Unescaped   []byte
	EscapeCount int
	CRCByte     uint16
	CRCExpected uint16
	CRCValid    bool
	HasHeader   bool
}

// CRC16CCITT computes CRC-16/CCITT-FALSE (poly 0x1021, init 0xFFFF, no reflection, no xorout).
// Standard test vector: "123456789" -> 0x29B1.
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

// Escape applies JT/T 809 byte stuffing to inner payload (header + body + CRC16).
//
//	0x5B -> 0x5A 0x01
//	0x5A -> 0x5A 0x02
//	0x5D -> 0x5E 0x01
//	0x5E -> 0x5E 0x02
func Escape(src []byte) []byte {
	out := make([]byte, 0, len(src)+8)
	for _, b := range src {
		switch b {
		case 0x5B:
			out = append(out, 0x5A, 0x01)
		case 0x5A:
			out = append(out, 0x5A, 0x02)
		case 0x5D:
			out = append(out, 0x5E, 0x01)
		case 0x5E:
			out = append(out, 0x5E, 0x02)
		default:
			out = append(out, b)
		}
	}
	return out
}

// Unescape reverses JT/T 809 byte stuffing and returns the number of escaped sequences decoded.
func Unescape(src []byte) ([]byte, int, error) {
	out := make([]byte, 0, len(src))
	count := 0
	for i := 0; i < len(src); i++ {
		b := src[i]
		if b == 0x5A {
			if i+1 >= len(src) {
				return nil, count, errors.New(core.Tr("转义序列 0x5A 不完整", "Incomplete 0x5A escape sequence"))
			}
			i++
			switch src[i] {
			case 0x01:
				out = append(out, 0x5B)
				count++
			case 0x02:
				out = append(out, 0x5A)
				count++
			default:
				return nil, count, fmt.Errorf(core.Tr("非法转义序列 0x5A 0x%02X", "Invalid escape sequence 0x5A 0x%02X"), src[i])
			}
		} else if b == 0x5E {
			if i+1 >= len(src) {
				return nil, count, errors.New(core.Tr("转义序列 0x5E 不完整", "Incomplete 0x5E escape sequence"))
			}
			i++
			switch src[i] {
			case 0x01:
				out = append(out, 0x5D)
				count++
			case 0x02:
				out = append(out, 0x5E)
				count++
			default:
				return nil, count, fmt.Errorf(core.Tr("非法转义序列 0x5E 0x%02X", "Invalid escape sequence 0x5E 0x%02X"), src[i])
			}
		} else {
			out = append(out, b)
		}
	}
	return out, count, nil
}

// CryptBody applies the symmetric JT/T 809 LCG/XOR stream cipher.
// key = ia1 * (key % m1) + ic1 (uint32 wrapping), XOR with (key >> 20) & 0xFF.
func CryptBody(data []byte, opts EncryptOptions, key uint32) []byte {
	if len(data) == 0 {
		return nil
	}
	if key == 0 {
		key = 1
	}
	m1 := opts.M1
	if m1 == 0 {
		m1 = 1
	}
	out := make([]byte, len(data))
	for i, b := range data {
		key = opts.IA1*(key%m1) + opts.IC1
		out[i] = b ^ byte((key>>20)&0xFF)
	}
	return out
}

// ExtractFrame extracts one complete 0x5B...0x5D frame from buf.
// Returns (frame, dropBytes). dropBytes > 0 means buf[:dropBytes] should be discarded.
func ExtractFrame(buf []byte) ([]byte, int) {
	start := bytes.IndexByte(buf, FrameHead)
	if start < 0 {
		return nil, len(buf)
	}
	if start > 0 {
		// Drop leading noise before 0x5B.
		return nil, start
	}
	for i := 1; i < len(buf); i++ {
		if buf[i] == FrameHead {
			// Corrupt unclosed frame: discard up to the newer 0x5B.
			return nil, i
		}
		if buf[i] == FrameTail {
			if i == 1 {
				// Empty 0x5B 0x5D marker: skip both bytes and keep scanning.
				return nil, 2
			}
			frame := make([]byte, i+1)
			copy(frame, buf[:i+1])
			return frame, i + 1
		}
		if i >= MaxFrameLen {
			return nil, i + 1
		}
	}
	return nil, 0
}

// StreamDecoder buffers arbitrary TCP byte streams and yields complete JT/T 809 frames.
type StreamDecoder struct {
	buf []byte
}

// Feed appends chunk and returns all complete frames extracted so far.
func (d *StreamDecoder) Feed(chunk []byte) [][]byte {
	if len(chunk) > 0 {
		d.buf = append(d.buf, chunk...)
	}
	var out [][]byte
	for len(d.buf) > 0 {
		frame, drop := ExtractFrame(d.buf)
		if drop > 0 {
			if drop >= len(d.buf) {
				d.buf = nil
			} else {
				rem := make([]byte, len(d.buf)-drop)
				copy(rem, d.buf[drop:])
				d.buf = rem
			}
		}
		if len(frame) > 0 {
			out = append(out, frame)
		}
		if drop == 0 {
			break
		}
	}
	if len(d.buf) > MaxFrameLen*2 {
		d.buf = d.buf[len(d.buf)-MaxFrameLen:]
	}
	return out
}

// EncodeFrame builds, optionally encrypts, CRCs, escapes, and wraps a JT/T 809 wire frame.
func EncodeFrame(msgID uint16, msgSN uint32, centerID uint32, encrypt bool, encryptKey uint32, opts EncryptOptions, is2019 bool, body []byte) []byte {
	var encFlag byte
	wireBody := body
	if encrypt && len(body) > 0 {
		encFlag = 1
		wireBody = CryptBody(body, opts, encryptKey)
	}
	hdrLen := HeaderLen2011
	if is2019 {
		hdrLen = HeaderLen2019
	}
	totalLen := uint32(1 + hdrLen + len(wireBody) + 2 + 1)
	inner := make([]byte, hdrLen+len(wireBody)+2)
	binary.BigEndian.PutUint32(inner[0:4], totalLen)
	binary.BigEndian.PutUint32(inner[4:8], msgSN)
	binary.BigEndian.PutUint16(inner[8:10], msgID)
	binary.BigEndian.PutUint32(inner[10:14], centerID)
	inner[14], inner[15], inner[16] = 0x01, 0x00, 0x00
	inner[17] = encFlag
	binary.BigEndian.PutUint32(inner[18:22], encryptKey)
	if is2019 {
		binary.BigEndian.PutUint64(inner[22:30], uint64(time.Now().Unix()))
	}
	copy(inner[hdrLen:], wireBody)
	crc := CRC16CCITT(inner[:hdrLen+len(wireBody)])
	binary.BigEndian.PutUint16(inner[hdrLen+len(wireBody):], crc)

	esc := Escape(inner)
	out := make([]byte, 0, len(esc)+2)
	out = append(out, FrameHead)
	out = append(out, esc...)
	out = append(out, FrameTail)
	return out
}

// DecodeFrame validates framing, unescapes, checks CRC-16, parses header, and optionally decrypts body.
func DecodeFrame(raw []byte, opts EncryptOptions, is2019 bool) (Frame, error) {
	f := Frame{Raw: raw, Is2019: is2019}
	if len(raw) < 2 || raw[0] != FrameHead || raw[len(raw)-1] != FrameTail {
		return f, errors.New(core.Tr("缺少 0x5B/0x5D 帧头帧尾标识", "Missing 0x5B/0x5D frame delimiters"))
	}
	inner, escCnt, err := Unescape(raw[1 : len(raw)-1])
	f.EscapeCount = escCnt
	if err != nil {
		return f, err
	}
	unesc := make([]byte, 0, len(inner)+2)
	unesc = append(unesc, FrameHead)
	unesc = append(unesc, inner...)
	unesc = append(unesc, FrameTail)
	f.Unescaped = unesc

	hdrLen := HeaderLen2011
	fixedLen := FixedLen2011
	if is2019 {
		hdrLen = HeaderLen2019
		fixedLen = FixedLen2019
	}
	if len(unesc) < fixedLen {
		return f, fmt.Errorf(core.Tr("JT/T 809 帧过短: %dB (最小 %dB)", "JT/T 809 frame too short: %dB (min %dB)"), len(unesc), fixedLen)
	}
	data := inner[:len(inner)-2]
	gotCRC := binary.BigEndian.Uint16(inner[len(inner)-2:])
	wantCRC := CRC16CCITT(data)
	f.CRCByte = gotCRC
	f.CRCExpected = wantCRC
	f.CRCValid = gotCRC == wantCRC

	f.MsgLength = binary.BigEndian.Uint32(data[0:4])
	f.MsgSN = binary.BigEndian.Uint32(data[4:8])
	f.MsgID = binary.BigEndian.Uint16(data[8:10])
	f.CenterID = binary.BigEndian.Uint32(data[10:14])
	copy(f.Version[:], data[14:17])
	f.EncryptFlag = data[17]
	f.EncryptKey = binary.BigEndian.Uint32(data[18:22])
	if is2019 {
		f.Timestamp = binary.BigEndian.Uint64(data[22:30])
	}
	f.HasHeader = true

	rawBody := data[hdrLen:]
	if len(rawBody) > 0 {
		if f.EncryptFlag == 1 {
			f.Body = CryptBody(rawBody, opts, f.EncryptKey)
		} else {
			f.Body = append([]byte(nil), rawBody...)
		}
	}

	if int(f.MsgLength) != len(unesc) {
		return f, fmt.Errorf(core.Tr("MSG_LENGTH 不匹配: 声明=%dB 实际=%dB", "MSG_LENGTH mismatch: declared=%dB actual=%dB"), f.MsgLength, len(unesc))
	}
	if !f.CRCValid {
		return f, fmt.Errorf(core.Tr("CRC16 校验失败: 收到 0x%04X 期望 0x%04X", "CRC-16 mismatch: got 0x%04X expected 0x%04X"), gotCRC, wantCRC)
	}
	return f, nil
}

// --- Minimal Pure-Go GBK Plate Prefix Table (verified against .NET CodePage 936) ---

var plateUTF8ToGBK = map[rune][2]byte{
	'京': {0xBE, 0xA9}, '津': {0xBD, 0xF2}, '沪': {0xBB, 0xA6}, '渝': {0xD3, 0xE5},
	'冀': {0xBC, 0xBD}, '晋': {0xBD, 0xFA}, '辽': {0xC1, 0xC9}, '吉': {0xBC, 0xAA},
	'黑': {0xBA, 0xDA}, '苏': {0xCB, 0xD5}, '浙': {0xD5, 0xE3}, '皖': {0xCD, 0xEE},
	'闽': {0xC3, 0xF6}, '赣': {0xB8, 0xD3}, '鲁': {0xC2, 0xB3}, '豫': {0xD4, 0xA5},
	'鄂': {0xB6, 0xF5}, '湘': {0xCF, 0xE6}, '粤': {0xD4, 0xC1}, '琼': {0xC7, 0xED},
	'川': {0xB4, 0xA8}, '贵': {0xB9, 0xF3}, '云': {0xD4, 0xC6}, '陕': {0xC9, 0xC2},
	'甘': {0xB8, 0xCA}, '青': {0xC7, 0xE0}, '蒙': {0xC3, 0xC9}, '桂': {0xB9, 0xF0},
	'藏': {0xB2, 0xD8}, '宁': {0xC4, 0xFE}, '新': {0xD0, 0xC2}, '港': {0xB8, 0xDB},
	'澳': {0xB0, 0xC4}, '台': {0xCC, 0xA8}, '警': {0xBE, 0xAF}, '学': {0xD1, 0xA7},
	'使': {0xCA, 0xB9}, '领': {0xC1, 0xEC}, '挂': {0xB9, 0xD2},
}

var plateGBKToUTF8 = func() map[[2]byte]rune {
	m := make(map[[2]byte]rune, len(plateUTF8ToGBK))
	for r, gb := range plateUTF8ToGBK {
		m[gb] = r
	}
	return m
}()

// EncodeFixedString encodes s into a fixed-length zero-padded byte slice.
// Common Chinese vehicle plate runes are encoded as standard GBK 2-byte pairs;
// other non-ASCII runes pass through as UTF-8 (zero external deps, CGO_ENABLED=0).
func EncodeFixedString(s string, length int) []byte {
	buf := make([]byte, 0, len(s)+4)
	for _, r := range s {
		if r < 0x80 {
			buf = append(buf, byte(r))
		} else if gb, ok := plateUTF8ToGBK[r]; ok {
			buf = append(buf, gb[0], gb[1])
		} else {
			buf = append(buf, string(r)...)
		}
	}
	out := make([]byte, length)
	copy(out, buf)
	return out
}

// DecodeFixedString trims NUL padding, decodes GBK plate prefix bytes when present,
// and falls back to UTF-8 or HEX notation for non-UTF-8 sequences.
func DecodeFixedString(raw []byte) string {
	b := bytes.Trim(raw, "\x00 ")
	if len(b) == 0 {
		return ""
	}
	var sb strings.Builder
	allKnown := true
	for i := 0; i < len(b); {
		if b[i] < 0x80 {
			sb.WriteByte(b[i])
			i++
			continue
		}
		if i+1 < len(b) {
			if r, ok := plateGBKToUTF8[[2]byte{b[i], b[i+1]}]; ok {
				sb.WriteRune(r)
				i += 2
				continue
			}
		}
		allKnown = false
		break
	}
	if allKnown {
		return sb.String()
	}
	if utf8.Valid(b) {
		return string(b)
	}
	return "HEX:" + strings.ReplaceAll(core.FormatHexBytes(b), " ", "")
}

func encodeVarText(s string) []byte {
	return []byte(s)
}

func decodeVarText(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	if utf8.Valid(b) {
		return string(b)
	}
	return DecodeFixedString(b)
}

// --- Link Management Bodies ---

type UpConnectReq struct {
	UserID       uint32
	Password     string
	CenterID     uint32 // 2019 only
	DownLinkIP   string
	DownLinkPort uint16
}

func BuildUpConnectReq(userID uint32, password string, centerID uint32, downLinkIP string, downLinkPort uint16, is2019 bool) []byte {
	n := 46
	if is2019 {
		n = 50
	}
	b := make([]byte, n)
	binary.BigEndian.PutUint32(b[0:4], userID)
	copy(b[4:12], EncodeFixedString(password, 8))
	off := 12
	if is2019 {
		binary.BigEndian.PutUint32(b[off:off+4], centerID)
		off += 4
	}
	copy(b[off:off+32], EncodeFixedString(downLinkIP, 32))
	binary.BigEndian.PutUint16(b[off+32:off+34], downLinkPort)
	return b
}

func ParseUpConnectReq(body []byte, is2019 bool) (UpConnectReq, error) {
	want := 46
	if is2019 {
		want = 50
	}
	if len(body) < want {
		return UpConnectReq{}, fmt.Errorf(core.Tr("UP_CONNECT_REQ 长度不足: %dB (期望 %dB)", "UP_CONNECT_REQ too short: %dB (expected %dB)"), len(body), want)
	}
	req := UpConnectReq{
		UserID:   binary.BigEndian.Uint32(body[0:4]),
		Password: string(bytes.Trim(body[4:12], "\x00 ")),
	}
	off := 12
	if is2019 {
		req.CenterID = binary.BigEndian.Uint32(body[off : off+4])
		off += 4
	}
	req.DownLinkIP = DecodeFixedString(body[off : off+32])
	req.DownLinkPort = binary.BigEndian.Uint16(body[off+32 : off+34])
	return req, nil
}

func BuildUpConnectRsp(result byte, verifyCode uint32) []byte {
	b := make([]byte, 5)
	b[0] = result
	binary.BigEndian.PutUint32(b[1:5], verifyCode)
	return b
}

type UpDisconnectReq struct {
	UserID   uint32
	Password string
}

func BuildUpDisconnectReq(userID uint32, password string) []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint32(b[0:4], userID)
	copy(b[4:12], EncodeFixedString(password, 8))
	return b
}

func ParseUpDisconnectReq(body []byte) (UpDisconnectReq, error) {
	if len(body) < 12 {
		return UpDisconnectReq{}, fmt.Errorf(core.Tr("UP_DISCONNECT_REQ 长度不足: %dB (期望 12B)", "UP_DISCONNECT_REQ too short: %dB (expected 12B)"), len(body))
	}
	return UpDisconnectReq{
		UserID:   binary.BigEndian.Uint32(body[0:4]),
		Password: string(bytes.Trim(body[4:12], "\x00 ")),
	}, nil
}

// --- Dynamic Exchange (0x1200) ---

type ExgEnvelope struct {
	VehicleNo    string
	VehicleColor byte
	SubType      uint16
	SubBody      []byte
}

func BuildExgEnvelope(plate string, color byte, subType uint16, subBody []byte, is2019 bool) []byte {
	skipLen := !is2019 && (subType == SubUpExgReturnStartupAck || subType == SubUpExgReturnEndAck)
	if skipLen {
		b := make([]byte, 24+len(subBody))
		copy(b[0:21], EncodeFixedString(plate, 21))
		b[21] = color
		binary.BigEndian.PutUint16(b[22:24], subType)
		copy(b[24:], subBody)
		return b
	}
	b := make([]byte, 28+len(subBody))
	copy(b[0:21], EncodeFixedString(plate, 21))
	b[21] = color
	binary.BigEndian.PutUint16(b[22:24], subType)
	binary.BigEndian.PutUint32(b[24:28], uint32(len(subBody)))
	copy(b[28:], subBody)
	return b
}

func ParseExgEnvelope(body []byte) (ExgEnvelope, error) {
	if len(body) < 24 {
		return ExgEnvelope{}, fmt.Errorf(core.Tr("UP_EXG_MSG 长度不足: %dB", "UP_EXG_MSG too short: %dB"), len(body))
	}
	env := ExgEnvelope{
		VehicleNo:    DecodeFixedString(body[0:21]),
		VehicleColor: body[21],
		SubType:      binary.BigEndian.Uint16(body[22:24]),
	}
	if len(body) == 24 {
		return env, nil
	}
	if len(body) < 28 {
		return env, fmt.Errorf(core.Tr("UP_EXG_MSG 子业务长度字段越界: %dB", "UP_EXG_MSG missing sub-length: %dB"), len(body))
	}
	subLen := int(binary.BigEndian.Uint32(body[24:28]))
	if 28+subLen > len(body) {
		return env, fmt.Errorf(core.Tr("UP_EXG_MSG 子业务数据截断: 声明=%dB 剩余=%dB", "UP_EXG_MSG truncated: declared=%dB remain=%dB"), subLen, len(body)-28)
	}
	env.SubBody = body[28 : 28+subLen]
	return env, nil
}

type RegisterSub struct {
	PlatformID string
	ProducerID string
	Model      string
	IMEI       string // 2019 only
	TerminalID string
	SIM        string
}

func BuildRegisterSub(reg RegisterSub, is2019 bool) []byte {
	if is2019 {
		// Per JT809_0x1200_0x1201.cs: 2019 is 11+11+30+15+30+13 = 110 bytes.
		b := make([]byte, 110)
		copy(b[0:11], EncodeFixedString(reg.PlatformID, 11))
		copy(b[11:22], EncodeFixedString(reg.ProducerID, 11))
		copy(b[22:52], EncodeFixedString(reg.Model, 30))
		copy(b[52:67], EncodeFixedString(reg.IMEI, 15))
		copy(b[67:97], EncodeFixedString(strings.ToUpper(reg.TerminalID), 30))
		copy(b[97:110], EncodeFixedString(reg.SIM, 13))
		return b
	}
	// JT/T 809-2011 supplement (20B model): 11+11+20+7+12 = 61 bytes.
	b := make([]byte, 61)
	copy(b[0:11], EncodeFixedString(reg.PlatformID, 11))
	copy(b[11:22], EncodeFixedString(reg.ProducerID, 11))
	copy(b[22:42], EncodeFixedString(reg.Model, 20))
	copy(b[42:49], EncodeFixedString(strings.ToUpper(reg.TerminalID), 7))
	sim := reg.SIM
	if len(sim) < 12 {
		sim = strings.Repeat("0", 12-len(sim)) + sim
	}
	copy(b[49:61], EncodeFixedString(sim, 12))
	return b
}

func ParseRegisterSub(body []byte, is2019 bool) (RegisterSub, error) {
	if is2019 {
		if len(body) < 110 {
			return RegisterSub{}, fmt.Errorf(core.Tr("2019 版 0x1201 注册体不足 110B (实际 %dB)", "2019 0x1201 register body < 110B (got %dB)"), len(body))
		}
		return RegisterSub{
			PlatformID: DecodeFixedString(body[0:11]),
			ProducerID: DecodeFixedString(body[11:22]),
			Model:      DecodeFixedString(body[22:52]),
			IMEI:       DecodeFixedString(body[52:67]),
			TerminalID: strings.ToUpper(DecodeFixedString(body[67:97])),
			SIM:        DecodeFixedString(body[97:110]),
		}, nil
	}
	modelLen := 20
	if len(body) == 49 {
		modelLen = 8
	}
	want := 11 + 11 + modelLen + 7 + 12
	if len(body) < want {
		return RegisterSub{}, fmt.Errorf(core.Tr("2011 版 0x1201 注册体不足 %dB (实际 %dB)", "2011 0x1201 register body < %dB (got %dB)"), want, len(body))
	}
	off := 22
	model := DecodeFixedString(body[off : off+modelLen])
	off += modelLen
	termID := strings.ToUpper(DecodeFixedString(body[off : off+7]))
	off += 7
	sim := DecodeFixedString(body[off : off+12])
	return RegisterSub{
		PlatformID: DecodeFixedString(body[0:11]),
		ProducerID: DecodeFixedString(body[11:22]),
		Model:      model,
		TerminalID: termID,
		SIM:        sim,
	}, nil
}

type LocationData struct {
	Encrypt   byte
	Lon       float64
	Lat       float64
	Speed1    uint16
	Speed2    uint16
	Mileage   uint32
	Direction uint16
	Altitude  uint16
	State     uint32
	Alarm     uint32
	TimeStr   string
}

func BuildLocationSub(loc LocationData, t time.Time, is2019 bool) []byte {
	if is2019 {
		// Embed JT/T 808-2019 basic 28B 0x0200 location block.
		gnss := make([]byte, 28)
		binary.BigEndian.PutUint32(gnss[0:4], loc.Alarm)
		binary.BigEndian.PutUint32(gnss[4:8], loc.State)
		binary.BigEndian.PutUint32(gnss[8:12], uint32(math.Round(math.Abs(loc.Lat)*1e6)))
		binary.BigEndian.PutUint32(gnss[12:16], uint32(math.Round(math.Abs(loc.Lon)*1e6)))
		binary.BigEndian.PutUint16(gnss[16:18], loc.Altitude)
		binary.BigEndian.PutUint16(gnss[18:20], loc.Speed1*10)
		binary.BigEndian.PutUint16(gnss[20:22], loc.Direction)
		copy(gnss[22:28], core.TimeToBCD6(t))
		b := make([]byte, 1+4+len(gnss)+45)
		b[0] = loc.Encrypt
		binary.BigEndian.PutUint32(b[1:5], uint32(len(gnss)))
		copy(b[5:5+len(gnss)], gnss)
		// PlatformId1..3 (11B each) + Alarm1..3 (4B each) = 45B
		off := 5 + len(gnss)
		copy(b[off:off+11], EncodeFixedString("PROTOSIM", 11))
		binary.BigEndian.PutUint32(b[off+11:off+15], loc.Alarm)
		return b
	}
	// JT/T 809-2011: 36 bytes (DD MM YYYY hh mm ss, LON before LAT, integer km/h).
	b := make([]byte, 36)
	b[0] = loc.Encrypt
	b[1] = byte(t.Day())
	b[2] = byte(t.Month())
	binary.BigEndian.PutUint16(b[3:5], uint16(t.Year()))
	b[5] = byte(t.Hour())
	b[6] = byte(t.Minute())
	b[7] = byte(t.Second())
	binary.BigEndian.PutUint32(b[8:12], uint32(math.Round(math.Abs(loc.Lon)*1e6)))
	binary.BigEndian.PutUint32(b[12:16], uint32(math.Round(math.Abs(loc.Lat)*1e6)))
	binary.BigEndian.PutUint16(b[16:18], loc.Speed1)
	binary.BigEndian.PutUint16(b[18:20], loc.Speed2)
	binary.BigEndian.PutUint32(b[20:24], loc.Mileage)
	binary.BigEndian.PutUint16(b[24:26], loc.Direction)
	binary.BigEndian.PutUint16(b[26:28], loc.Altitude)
	binary.BigEndian.PutUint32(b[28:32], loc.State)
	binary.BigEndian.PutUint32(b[32:36], loc.Alarm)
	return b
}

func ParseLocationSub(body []byte, is2019 bool) (LocationData, error) {
	if is2019 {
		if len(body) < 5 {
			return LocationData{}, fmt.Errorf(core.Tr("2019 版 0x1202 定位体过短: %dB", "2019 0x1202 location body too short: %dB"), len(body))
		}
		enc := body[0]
		gnssLen := int(binary.BigEndian.Uint32(body[1:5]))
		if 5+gnssLen > len(body) || gnssLen < 28 {
			return LocationData{}, fmt.Errorf(core.Tr("2019 版 0x1202 内嵌 GNSS 数据异常: %dB", "2019 0x1202 invalid GNSS length: %dB"), gnssLen)
		}
		g := body[5 : 5+gnssLen]
		tb := core.DecodeBCDDigits(g[22:28], false)
		tstr := tb
		if len(tb) == 12 {
			tstr = fmt.Sprintf("20%s-%s-%s %s:%s:%s", tb[0:2], tb[2:4], tb[4:6], tb[6:8], tb[8:10], tb[10:12])
		}
		return LocationData{
			Encrypt:   enc,
			Alarm:     binary.BigEndian.Uint32(g[0:4]),
			State:     binary.BigEndian.Uint32(g[4:8]),
			Lat:       float64(binary.BigEndian.Uint32(g[8:12])) / 1e6,
			Lon:       float64(binary.BigEndian.Uint32(g[12:16])) / 1e6,
			Altitude:  binary.BigEndian.Uint16(g[16:18]),
			Speed1:    binary.BigEndian.Uint16(g[18:20]) / 10,
			Direction: binary.BigEndian.Uint16(g[20:22]),
			TimeStr:   tstr,
		}, nil
	}
	if len(body) < 36 {
		return LocationData{}, fmt.Errorf(core.Tr("2011 版 0x1202 定位体不足 36B (实际 %dB)", "2011 0x1202 location body < 36B (got %dB)"), len(body))
	}
	day, month := body[1], body[2]
	year := binary.BigEndian.Uint16(body[3:5])
	hour, min, sec := body[5], body[6], body[7]
	return LocationData{
		Encrypt:   body[0],
		TimeStr:   fmt.Sprintf("%04d-%02d-%02d %02d:%02d:%02d", year, month, day, hour, min, sec),
		Lon:       float64(binary.BigEndian.Uint32(body[8:12])) / 1e6,
		Lat:       float64(binary.BigEndian.Uint32(body[12:16])) / 1e6,
		Speed1:    binary.BigEndian.Uint16(body[16:18]),
		Speed2:    binary.BigEndian.Uint16(body[18:20]),
		Mileage:   binary.BigEndian.Uint32(body[20:24]),
		Direction: binary.BigEndian.Uint16(body[24:26]),
		Altitude:  binary.BigEndian.Uint16(body[26:28]),
		State:     binary.BigEndian.Uint32(body[28:32]),
		Alarm:     binary.BigEndian.Uint32(body[32:36]),
	}, nil
}

func BuildHistoryLocationSub(locs []LocationData, t time.Time, is2019 bool) []byte {
	if len(locs) > 5 {
		locs = locs[:5]
	}
	var buf bytes.Buffer
	buf.WriteByte(byte(len(locs)))
	for i, loc := range locs {
		buf.Write(BuildLocationSub(loc, t.Add(time.Duration(i)*time.Second), is2019))
	}
	return buf.Bytes()
}

func ParseHistoryLocationSub(body []byte, is2019 bool) ([]LocationData, error) {
	if len(body) < 1 {
		return nil, errors.New(core.Tr("0x1203 补报定位体为空", "0x1203 history location body is empty"))
	}
	cnt := int(body[0])
	off := 1
	out := make([]LocationData, 0, cnt)
	for i := 0; i < cnt; i++ {
		if is2019 {
			if off+5 > len(body) {
				break
			}
			gl := int(binary.BigEndian.Uint32(body[off+1 : off+5]))
			itemLen := 5 + gl + 45
			if off+itemLen > len(body) {
				break
			}
			loc, err := ParseLocationSub(body[off:off+itemLen], true)
			if err != nil {
				return out, err
			}
			out = append(out, loc)
			off += itemLen
		} else {
			if off+36 > len(body) {
				break
			}
			loc, err := ParseLocationSub(body[off:off+36], false)
			if err != nil {
				return out, err
			}
			out = append(out, loc)
			off += 36
		}
	}
	return out, nil
}

// --- Platform Exchange (0x1300 / 0x9300) ---

type SubEnvelope struct {
	VehicleNo    string
	VehicleColor byte
	SubType      uint16
	SubBody      []byte
}

func BuildPlatformEnvelope(subType uint16, subBody []byte) []byte {
	b := make([]byte, 6+len(subBody))
	binary.BigEndian.PutUint16(b[0:2], subType)
	binary.BigEndian.PutUint32(b[2:6], uint32(len(subBody)))
	copy(b[6:], subBody)
	return b
}

func ParsePlatformEnvelope(body []byte) (SubEnvelope, error) {
	if len(body) < 6 {
		return SubEnvelope{}, fmt.Errorf(core.Tr("平台交互消息长度不足: %dB", "Platform message too short: %dB"), len(body))
	}
	subType := binary.BigEndian.Uint16(body[0:2])
	subLen := int(binary.BigEndian.Uint32(body[2:6]))
	if 6+subLen > len(body) {
		return SubEnvelope{}, fmt.Errorf(core.Tr("平台交互子业务截断: 声明=%dB 剩余=%dB", "Platform sub-body truncated: declared=%dB remain=%dB"), subLen, len(body)-6)
	}
	return SubEnvelope{SubType: subType, SubBody: body[6 : 6+subLen]}, nil
}

type PostQueryReq struct {
	ObjectType byte
	ObjectID   string
	AnswerTime byte
	InfoID     uint32
	Content    string
}

func BuildPostQueryReq(objectType byte, objectID string, answerTime byte, infoID uint32, content string, is2019 bool) []byte {
	txt := encodeVarText(content)
	var buf bytes.Buffer
	if is2019 {
		buf.WriteByte(objectType)
		buf.Write(EncodeFixedString(objectID, 20))
		buf.WriteByte(answerTime)
	}
	var hdr [8]byte
	binary.BigEndian.PutUint32(hdr[0:4], infoID)
	binary.BigEndian.PutUint32(hdr[4:8], uint32(len(txt)))
	buf.Write(hdr[:])
	buf.Write(txt)
	return buf.Bytes()
}

func ParsePostQueryReq(body []byte, is2019 bool) (PostQueryReq, error) {
	var q PostQueryReq
	off := 0
	if is2019 {
		if len(body) < 30 {
			return q, fmt.Errorf(core.Tr("2019 版 0x9301 长度不足: %dB", "2019 0x9301 too short: %dB"), len(body))
		}
		q.ObjectType = body[0]
		q.ObjectID = DecodeFixedString(body[1:21])
		q.AnswerTime = body[21]
		off = 22
	}
	if len(body) < off+8 {
		return q, fmt.Errorf(core.Tr("0x9301 长度不足: %dB", "0x9301 too short: %dB"), len(body))
	}
	q.InfoID = binary.BigEndian.Uint32(body[off : off+4])
	n := int(binary.BigEndian.Uint32(body[off+4 : off+8]))
	off += 8
	if off+n > len(body) {
		return q, errors.New(core.Tr("0x9301 内容长度越界", "0x9301 content truncated"))
	}
	q.Content = decodeVarText(body[off : off+n])
	return q, nil
}

type PostQueryAck struct {
	ObjectType byte
	Responder  string
	Tel        string
	ObjectID   string
	InfoID     uint32
	Content    string
}

func BuildPostQueryAck(objectType byte, objectID string, infoID uint32, responder, tel, content string, is2019 bool) []byte {
	txt := encodeVarText(content)
	var buf bytes.Buffer
	buf.WriteByte(objectType)
	if is2019 {
		buf.Write(EncodeFixedString(responder, 16))
		buf.Write(EncodeFixedString(tel, 20))
		buf.Write(EncodeFixedString(objectID, 20))
		var src [6]byte
		binary.BigEndian.PutUint16(src[0:2], SubDownPlatformPostQueryReq)
		binary.BigEndian.PutUint32(src[2:6], infoID)
		buf.Write(src[:])
	} else {
		buf.Write(EncodeFixedString(objectID, 12))
		var idb [4]byte
		binary.BigEndian.PutUint32(idb[:], infoID)
		buf.Write(idb[:])
	}
	var lb [4]byte
	binary.BigEndian.PutUint32(lb[:], uint32(len(txt)))
	buf.Write(lb[:])
	buf.Write(txt)
	return buf.Bytes()
}

func ParsePostQueryAck(body []byte, is2019 bool) (PostQueryAck, error) {
	var a PostQueryAck
	if len(body) < 1 {
		return a, errors.New(core.Tr("0x1301 为空", "0x1301 empty"))
	}
	a.ObjectType = body[0]
	off := 1
	if is2019 {
		if len(body) < 1+16+20+20+6+4 {
			return a, errors.New(core.Tr("2019 版 0x1301 长度不足", "2019 0x1301 too short"))
		}
		a.Responder = DecodeFixedString(body[off : off+16])
		off += 16
		a.Tel = DecodeFixedString(body[off : off+20])
		off += 20
		a.ObjectID = DecodeFixedString(body[off : off+20])
		off += 22 // skip SourceDataType
		a.InfoID = binary.BigEndian.Uint32(body[off : off+4])
		off += 4
	} else {
		if len(body) < 1+12+4+4 {
			return a, errors.New(core.Tr("2011 版 0x1301 长度不足", "2011 0x1301 too short"))
		}
		a.ObjectID = DecodeFixedString(body[off : off+12])
		off += 12
		a.InfoID = binary.BigEndian.Uint32(body[off : off+4])
		off += 4
	}
	n := int(binary.BigEndian.Uint32(body[off : off+4]))
	off += 4
	if off+n > len(body) {
		return a, errors.New(core.Tr("0x1301 应答内容截断", "0x1301 content truncated"))
	}
	a.Content = decodeVarText(body[off : off+n])
	return a, nil
}

type PlatformInfoReq struct {
	ObjectType byte
	ObjectID   string
	InfoID     uint32
	Content    string
}

func BuildPlatformInfoReq(objectType byte, objectID string, infoID uint32, content string) []byte {
	txt := encodeVarText(content)
	b := make([]byte, 1+12+4+4+len(txt))
	b[0] = objectType
	copy(b[1:13], EncodeFixedString(objectID, 12))
	binary.BigEndian.PutUint32(b[13:17], infoID)
	binary.BigEndian.PutUint32(b[17:21], uint32(len(txt)))
	copy(b[21:], txt)
	return b
}

func ParsePlatformInfoReq(body []byte) (PlatformInfoReq, error) {
	if len(body) < 21 {
		return PlatformInfoReq{}, fmt.Errorf(core.Tr("0x9302 长度不足: %dB", "0x9302 too short: %dB"), len(body))
	}
	n := int(binary.BigEndian.Uint32(body[17:21]))
	if 21+n > len(body) {
		return PlatformInfoReq{}, errors.New(core.Tr("0x9302 内容截断", "0x9302 content truncated"))
	}
	return PlatformInfoReq{
		ObjectType: body[0],
		ObjectID:   DecodeFixedString(body[1:13]),
		InfoID:     binary.BigEndian.Uint32(body[13:17]),
		Content:    decodeVarText(body[21 : 21+n]),
	}, nil
}

// --- Warning Exchange (0x1400 / 0x9400) ---

func BuildWarnEnvelope(plate string, color byte, subType uint16, subBody []byte, is2019 bool) []byte {
	if is2019 {
		b := make([]byte, 6+len(subBody))
		binary.BigEndian.PutUint16(b[0:2], subType)
		binary.BigEndian.PutUint32(b[2:6], uint32(len(subBody)))
		copy(b[6:], subBody)
		return b
	}
	b := make([]byte, 28+len(subBody))
	copy(b[0:21], EncodeFixedString(plate, 21))
	b[21] = color
	binary.BigEndian.PutUint16(b[22:24], subType)
	binary.BigEndian.PutUint32(b[24:28], uint32(len(subBody)))
	copy(b[28:], subBody)
	return b
}

func ParseWarnEnvelope(body []byte, is2019 bool) (SubEnvelope, error) {
	if is2019 {
		return ParsePlatformEnvelope(body)
	}
	env, err := ParseExgEnvelope(body)
	return SubEnvelope(env), err
}

type WarnInfo struct {
	WarnSrc      byte
	WarnType     uint16
	WarnTime     string
	VehicleNo    string
	VehicleColor byte
	InfoID       uint32
	Content      string
}

func BuildWarnAdptInfo(warnSrc byte, warnType uint16, t time.Time, plate string, color byte, infoID uint32, content string, is2019 bool) []byte {
	txt := encodeVarText(content)
	if is2019 {
		// 11(srcPlat)+2(type)+8(time)+8(start)+8(end)+21(plate)+1(color)+11(dstPlat)+4(lineID)+4(len)+txt
		b := make([]byte, 78+len(txt))
		copy(b[0:11], EncodeFixedString("PROTOSIM", 11))
		binary.BigEndian.PutUint16(b[11:13], warnType)
		u := uint64(t.Unix())
		binary.BigEndian.PutUint64(b[13:21], u)
		binary.BigEndian.PutUint64(b[21:29], u)
		binary.BigEndian.PutUint64(b[29:37], u)
		copy(b[37:58], EncodeFixedString(plate, 21))
		b[58] = color
		binary.BigEndian.PutUint32(b[70:74], infoID)
		binary.BigEndian.PutUint32(b[74:78], uint32(len(txt)))
		copy(b[78:], txt)
		return b
	}
	b := make([]byte, 19+len(txt))
	b[0] = warnSrc
	binary.BigEndian.PutUint16(b[1:3], warnType)
	binary.BigEndian.PutUint64(b[3:11], uint64(t.Unix()))
	binary.BigEndian.PutUint32(b[11:15], infoID)
	binary.BigEndian.PutUint32(b[15:19], uint32(len(txt)))
	copy(b[19:], txt)
	return b
}

func ParseWarnAdptInfo(body []byte, is2019 bool) (WarnInfo, error) {
	if is2019 {
		if len(body) < 78 {
			return WarnInfo{}, fmt.Errorf(core.Tr("2019 版 0x1402 长度不足: %dB", "2019 0x1402 too short: %dB"), len(body))
		}
		n := int(binary.BigEndian.Uint32(body[74:78]))
		if 78+n > len(body) {
			return WarnInfo{}, errors.New(core.Tr("2019 版 0x1402 内容截断", "2019 0x1402 content truncated"))
		}
		ts := binary.BigEndian.Uint64(body[13:21])
		return WarnInfo{
			WarnSrc:      0x02,
			WarnType:     binary.BigEndian.Uint16(body[11:13]),
			WarnTime:     time.Unix(int64(ts), 0).Format("2006-01-02 15:04:05"),
			VehicleNo:    DecodeFixedString(body[37:58]),
			VehicleColor: body[58],
			InfoID:       binary.BigEndian.Uint32(body[70:74]),
			Content:      decodeVarText(body[78 : 78+n]),
		}, nil
	}
	if len(body) < 19 {
		return WarnInfo{}, fmt.Errorf(core.Tr("2011 版 0x1402 长度不足: %dB", "2011 0x1402 too short: %dB"), len(body))
	}
	n := int(binary.BigEndian.Uint32(body[15:19]))
	if 19+n > len(body) {
		return WarnInfo{}, errors.New(core.Tr("2011 版 0x1402 内容截断", "2011 0x1402 content truncated"))
	}
	ts := binary.BigEndian.Uint64(body[3:11])
	return WarnInfo{
		WarnSrc:  body[0],
		WarnType: binary.BigEndian.Uint16(body[1:3]),
		WarnTime: time.Unix(int64(ts), 0).Format("2006-01-02 15:04:05"),
		InfoID:   binary.BigEndian.Uint32(body[11:15]),
		Content:  decodeVarText(body[19 : 19+n]),
	}, nil
}

type WarnUrgeReq struct {
	WarnSrc       byte
	WarnType      uint16
	WarnTime      string
	SupervisionID uint32
	EndTime       string
	Level         byte
	Supervisor    string
	Tel           string
	Email         string
}

func BuildWarnUrgeReq(warnSrc byte, warnType uint16, warnTime time.Time, supID uint32, endTime time.Time, level byte, supervisor, tel, email string) []byte {
	b := make([]byte, 92)
	b[0] = warnSrc
	binary.BigEndian.PutUint16(b[1:3], warnType)
	binary.BigEndian.PutUint64(b[3:11], uint64(warnTime.Unix()))
	binary.BigEndian.PutUint32(b[11:15], supID)
	binary.BigEndian.PutUint64(b[15:23], uint64(endTime.Unix()))
	b[23] = level
	copy(b[24:40], EncodeFixedString(supervisor, 16))
	copy(b[40:60], EncodeFixedString(tel, 20))
	copy(b[60:92], EncodeFixedString(email, 32))
	return b
}

func ParseWarnUrgeReq(body []byte) (WarnUrgeReq, error) {
	if len(body) < 92 {
		return WarnUrgeReq{}, fmt.Errorf(core.Tr("0x9401 长度不足: %dB (期望 92B)", "0x9401 too short: %dB (expected 92B)"), len(body))
	}
	return WarnUrgeReq{
		WarnSrc:       body[0],
		WarnType:      binary.BigEndian.Uint16(body[1:3]),
		WarnTime:      time.Unix(int64(binary.BigEndian.Uint64(body[3:11])), 0).Format("2006-01-02 15:04:05"),
		SupervisionID: binary.BigEndian.Uint32(body[11:15]),
		EndTime:       time.Unix(int64(binary.BigEndian.Uint64(body[15:23])), 0).Format("2006-01-02 15:04:05"),
		Level:         body[23],
		Supervisor:    DecodeFixedString(body[24:40]),
		Tel:           DecodeFixedString(body[40:60]),
		Email:         DecodeFixedString(body[60:92]),
	}, nil
}

type WarnUrgeAck struct {
	SupervisionID uint32
	Result        byte
}

func BuildWarnUrgeAck(supID uint32, result byte) []byte {
	b := make([]byte, 5)
	binary.BigEndian.PutUint32(b[0:4], supID)
	b[4] = result
	return b
}

func ParseWarnUrgeAck(body []byte) (WarnUrgeAck, error) {
	if len(body) < 5 {
		return WarnUrgeAck{}, fmt.Errorf(core.Tr("0x1401 长度不足: %dB (期望 5B)", "0x1401 too short: %dB (expected 5B)"), len(body))
	}
	return WarnUrgeAck{SupervisionID: binary.BigEndian.Uint32(body[0:4]), Result: body[4]}, nil
}

func BuildWarnInformTips(warnSrc byte, warnType uint16, t time.Time, plate string, color byte, content string, is2019 bool) []byte {
	txt := encodeVarText(content)
	if is2019 {
		b := make([]byte, 74+len(txt))
		copy(b[0:11], EncodeFixedString("PROTOSIM", 11))
		binary.BigEndian.PutUint16(b[11:13], warnType)
		u := uint64(t.Unix())
		binary.BigEndian.PutUint64(b[13:21], u)
		binary.BigEndian.PutUint64(b[21:29], u)
		binary.BigEndian.PutUint64(b[29:37], u)
		copy(b[37:58], EncodeFixedString(plate, 21))
		b[58] = color
		binary.BigEndian.PutUint32(b[70:74], uint32(len(txt)))
		copy(b[74:], txt)
		return b
	}
	b := make([]byte, 15+len(txt))
	b[0] = warnSrc
	binary.BigEndian.PutUint16(b[1:3], warnType)
	binary.BigEndian.PutUint64(b[3:11], uint64(t.Unix()))
	binary.BigEndian.PutUint32(b[11:15], uint32(len(txt)))
	copy(b[15:], txt)
	return b
}

func ParseWarnInformTips(body []byte, is2019 bool) (WarnInfo, error) {
	if is2019 {
		if len(body) < 74 {
			return WarnInfo{}, fmt.Errorf(core.Tr("2019 版 0x9402 长度不足: %dB", "2019 0x9402 too short: %dB"), len(body))
		}
		n := int(binary.BigEndian.Uint32(body[70:74]))
		if 74+n > len(body) {
			return WarnInfo{}, errors.New(core.Tr("2019 版 0x9402 内容截断", "2019 0x9402 content truncated"))
		}
		return WarnInfo{
			WarnSrc:      0x03,
			WarnType:     binary.BigEndian.Uint16(body[11:13]),
			WarnTime:     time.Unix(int64(binary.BigEndian.Uint64(body[13:21])), 0).Format("2006-01-02 15:04:05"),
			VehicleNo:    DecodeFixedString(body[37:58]),
			VehicleColor: body[58],
			Content:      decodeVarText(body[74 : 74+n]),
		}, nil
	}
	if len(body) < 15 {
		return WarnInfo{}, fmt.Errorf(core.Tr("2011 版 0x9402 长度不足: %dB", "2011 0x9402 too short: %dB"), len(body))
	}
	n := int(binary.BigEndian.Uint32(body[11:15]))
	if 15+n > len(body) {
		return WarnInfo{}, errors.New(core.Tr("2011 版 0x9402 内容截断", "2011 0x9402 content truncated"))
	}
	return WarnInfo{
		WarnSrc:  body[0],
		WarnType: binary.BigEndian.Uint16(body[1:3]),
		WarnTime: time.Unix(int64(binary.BigEndian.Uint64(body[3:11])), 0).Format("2006-01-02 15:04:05"),
		Content:  decodeVarText(body[15 : 15+n]),
	}, nil
}
