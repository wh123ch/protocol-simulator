package trdp

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"strconv"
	"strings"
	"unicode/utf16"

	"protosim/core"
)

const (
	ProtocolVersion uint16 = 0x0100
	PDHeaderLen            = 40
	MDHeaderLen            = 116

	MsgPr = "Pr" // PD Request
	MsgPp = "Pp" // PD Reply
	MsgPd = "Pd" // PD Data
	MsgPe = "Pe" // PD Error

	MsgMn = "Mn" // MD Notification (no reply)
	MsgMr = "Mr" // MD Request
	MsgMp = "Mp" // MD Reply (no confirm)
	MsgMq = "Mq" // MD Reply Query (requires confirm Mc)
	MsgMc = "Mc" // MD Confirm
	MsgMe = "Me" // MD Error

	// IEC 61375-2-3 SDTv2 / SC-32 constants (packet-trdp.c:91-93).
	SDTv2DefaultSID uint32 = 0xFFFFFFFF
	SDTv2Version    uint16 = 0x0002
	SDTv2SC32Poly          = 0xC8DF352F // reflected form of 0xF4ACFB13

	// Standard MD ReplyStatus values.
	ReplyOK             int32 = 0
	ReplyBadTopo        int32 = -2
	ReplyUnknownComID   int32 = -4
	ReplyConfirmTimeout int32 = -8
	ReplyBadSDT         int32 = -10
)

var sc32Table = crc32.MakeTable(SDTv2SC32Poly)

// CRC32SC32Seed matches Wireshark crc32_sc32_seed with polynomial 0xF4ACFB13 (reflected 0xC8DF352F).
func CRC32SC32Seed(data []byte, seed uint32) uint32 {
	crc := seed
	for _, b := range data {
		crc = sc32Table[byte(crc)^b] ^ (crc >> 8)
	}
	return ^crc
}

// MakeSDTv2SID matches packet-trdp.c:1612 ComId_make_SID.
func MakeSDTv2SID(smi uint32, cstUUID [16]byte, stc uint32) uint32 {
	var in [32]byte
	binary.BigEndian.PutUint32(in[0:4], smi)
	binary.BigEndian.PutUint16(in[6:8], SDTv2Version)
	copy(in[8:24], cstUUID[:])
	binary.BigEndian.PutUint32(in[24:28], stc)
	return CRC32SC32Seed(in[:], SDTv2DefaultSID)
}

// AppendSDTv2 appends 4B big-endian SSC + 4B big-endian SC-32 safety code.
func AppendSDTv2(payload []byte, ssc, sid uint32) []byte {
	out := make([]byte, len(payload)+8)
	copy(out, payload)
	binary.BigEndian.PutUint32(out[len(payload):len(payload)+4], ssc)
	sc := CRC32SC32Seed(out[:len(payload)+4], sid)
	binary.BigEndian.PutUint32(out[len(payload)+4:], sc)
	return out
}

// VerifySDTv2 checks the trailing 4B SSC + 4B SC-32 safety code.
func VerifySDTv2(raw []byte, sid uint32) (payload []byte, ssc uint32, ok bool) {
	if len(raw) < 8 {
		return nil, 0, false
	}
	n := len(raw) - 8
	ssc = binary.BigEndian.Uint32(raw[n : n+4])
	got := binary.BigEndian.Uint32(raw[n+4:])
	exp := CRC32SC32Seed(raw[:n+4], sid)
	return raw[:n], ssc, got == exp
}

// MarshalDataset encodes typed IEC 61375-2-3 fields in Big-Endian network order.
func MarshalDataset(fields []DatasetField) ([]byte, error) {
	var buf bytes.Buffer
	for _, f := range fields {
		t := strings.ToUpper(strings.TrimSpace(f.Type))
		v := strings.TrimSpace(f.Value)
		switch t {
		case "BOOL8":
			if v == "1" || strings.EqualFold(v, "true") {
				buf.WriteByte(1)
			} else {
				buf.WriteByte(0)
			}
		case "CHAR8":
			if len(v) > 0 {
				buf.WriteByte(v[0])
			} else {
				buf.WriteByte(0)
			}
		case "INT8":
			n, err := strconv.ParseInt(v, 10, 8)
			if err != nil {
				return nil, err
			}
			buf.WriteByte(byte(int8(n)))
		case "UINT8":
			n, err := strconv.ParseUint(v, 10, 8)
			if err != nil {
				return nil, err
			}
			buf.WriteByte(byte(n))
		case "INT16":
			n, err := strconv.ParseInt(v, 10, 16)
			if err != nil {
				return nil, err
			}
			_ = binary.Write(&buf, binary.BigEndian, int16(n))
		case "UINT16":
			n, err := strconv.ParseUint(v, 10, 16)
			if err != nil {
				return nil, err
			}
			_ = binary.Write(&buf, binary.BigEndian, uint16(n))
		case "INT32":
			n, err := strconv.ParseInt(v, 10, 32)
			if err != nil {
				return nil, err
			}
			_ = binary.Write(&buf, binary.BigEndian, int32(n))
		case "UINT32":
			n, err := strconv.ParseUint(v, 10, 32)
			if err != nil {
				return nil, err
			}
			_ = binary.Write(&buf, binary.BigEndian, uint32(n))
		case "INT64":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return nil, err
			}
			_ = binary.Write(&buf, binary.BigEndian, n)
		case "UINT64":
			n, err := strconv.ParseUint(v, 10, 64)
			if err != nil {
				return nil, err
			}
			_ = binary.Write(&buf, binary.BigEndian, n)
		case "REAL32":
			fv, err := strconv.ParseFloat(v, 32)
			if err != nil {
				return nil, err
			}
			_ = binary.Write(&buf, binary.BigEndian, math.Float32bits(float32(fv)))
		case "REAL64":
			fv, err := strconv.ParseFloat(v, 64)
			if err != nil {
				return nil, err
			}
			_ = binary.Write(&buf, binary.BigEndian, math.Float64bits(fv))
		case "UTF16":
			u16 := utf16.Encode([]rune(f.Value))
			for _, c := range u16 {
				_ = binary.Write(&buf, binary.BigEndian, c)
			}
		default:
			return nil, fmt.Errorf(core.Tr("未知 TRDP 字段类型: %s", "Unknown TRDP field type: %s"), f.Type)
		}
	}
	return buf.Bytes(), nil
}

// UnmarshalDataset decodes raw Big-Endian bytes using the declared field schema.
func UnmarshalDataset(fields []DatasetField, raw []byte) ([]DatasetField, error) {
	out := make([]DatasetField, 0, len(fields))
	off := 0
	for _, f := range fields {
		t := strings.ToUpper(strings.TrimSpace(f.Type))
		cp := f
		switch t {
		case "BOOL8":
			if off+1 > len(raw) {
				return out, errors.New(core.Tr("dataset 越界 (BOOL8)", "dataset out of bounds (BOOL8)"))
			}
			cp.Value = strconv.FormatBool(raw[off] != 0)
			off++
		case "CHAR8":
			if off+1 > len(raw) {
				return out, errors.New(core.Tr("dataset 越界 (CHAR8)", "dataset out of bounds (CHAR8)"))
			}
			cp.Value = string(raw[off : off+1])
			off++
		case "INT8":
			if off+1 > len(raw) {
				return out, errors.New(core.Tr("dataset 越界 (INT8)", "dataset out of bounds (INT8)"))
			}
			cp.Value = strconv.Itoa(int(int8(raw[off])))
			off++
		case "UINT8":
			if off+1 > len(raw) {
				return out, errors.New(core.Tr("dataset 越界 (UINT8)", "dataset out of bounds (UINT8)"))
			}
			cp.Value = strconv.Itoa(int(raw[off]))
			off++
		case "INT16":
			if off+2 > len(raw) {
				return out, errors.New(core.Tr("dataset 越界 (INT16)", "dataset out of bounds (INT16)"))
			}
			cp.Value = strconv.Itoa(int(int16(binary.BigEndian.Uint16(raw[off : off+2]))))
			off += 2
		case "UINT16":
			if off+2 > len(raw) {
				return out, errors.New(core.Tr("dataset 越界 (UINT16)", "dataset out of bounds (UINT16)"))
			}
			cp.Value = strconv.FormatUint(uint64(binary.BigEndian.Uint16(raw[off:off+2])), 10)
			off += 2
		case "INT32":
			if off+4 > len(raw) {
				return out, errors.New(core.Tr("dataset 越界 (INT32)", "dataset out of bounds (INT32)"))
			}
			cp.Value = strconv.FormatInt(int64(int32(binary.BigEndian.Uint32(raw[off:off+4]))), 10)
			off += 4
		case "UINT32":
			if off+4 > len(raw) {
				return out, errors.New(core.Tr("dataset 越界 (UINT32)", "dataset out of bounds (UINT32)"))
			}
			cp.Value = strconv.FormatUint(uint64(binary.BigEndian.Uint32(raw[off:off+4])), 10)
			off += 4
		case "INT64":
			if off+8 > len(raw) {
				return out, errors.New(core.Tr("dataset 越界 (INT64)", "dataset out of bounds (INT64)"))
			}
			cp.Value = strconv.FormatInt(int64(binary.BigEndian.Uint64(raw[off:off+8])), 10)
			off += 8
		case "UINT64":
			if off+8 > len(raw) {
				return out, errors.New(core.Tr("dataset 越界 (UINT64)", "dataset out of bounds (UINT64)"))
			}
			cp.Value = strconv.FormatUint(binary.BigEndian.Uint64(raw[off:off+8]), 10)
			off += 8
		case "REAL32":
			if off+4 > len(raw) {
				return out, errors.New(core.Tr("dataset 越界 (REAL32)", "dataset out of bounds (REAL32)"))
			}
			cp.Value = strconv.FormatFloat(float64(math.Float32frombits(binary.BigEndian.Uint32(raw[off:off+4]))), 'f', 3, 32)
			off += 4
		case "REAL64":
			if off+8 > len(raw) {
				return out, errors.New(core.Tr("dataset 越界 (REAL64)", "dataset out of bounds (REAL64)"))
			}
			cp.Value = strconv.FormatFloat(math.Float64frombits(binary.BigEndian.Uint64(raw[off:off+8])), 'f', 6, 64)
			off += 8
		default:
			cp.Value = formatHex(raw[off:])
			off = len(raw)
		}
		out = append(out, cp)
	}
	return out, nil
}

// PDPacket represents an IEC 61375-2-3 Process Data PDU (40B header, FCS LE @ 36).
type PDPacket struct {
	SeqCounter   uint32
	Version      uint16
	MsgType      string
	ComID        uint32
	EtbTopoCnt   uint32
	OpTrnTopoCnt uint32
	ReplyComID   uint32
	ReplyIP      uint32
	Dataset      []byte
}

// MDPacket represents an IEC 61375-2-3 Message Data PDU (116B header, FCS LE @ 112).
type MDPacket struct {
	SeqCounter   uint32
	Version      uint16
	MsgType      string
	ComID        uint32
	EtbTopoCnt   uint32
	OpTrnTopoCnt uint32
	ReplyStatus  int32
	SessionID    [16]byte
	ReplyTimeout uint32
	SourceURI    string
	DestURI      string
	Dataset      []byte
}

func newSessionID() [16]byte {
	var id [16]byte
	_, _ = rand.Read(id[:])
	return id
}

func paddedLen(n int) int {
	if rem := n % 4; rem != 0 {
		return n + (4 - rem)
	}
	return n
}

func encodePD(p PDPacket) []byte {
	if p.Version == 0 {
		p.Version = ProtocolVersion
	}
	pad := paddedLen(len(p.Dataset))
	buf := make([]byte, PDHeaderLen+pad)
	binary.BigEndian.PutUint32(buf[0:4], p.SeqCounter)
	binary.BigEndian.PutUint16(buf[4:6], p.Version)
	copy(buf[6:8], p.MsgType)
	binary.BigEndian.PutUint32(buf[8:12], p.ComID)
	binary.BigEndian.PutUint32(buf[12:16], p.EtbTopoCnt)
	binary.BigEndian.PutUint32(buf[16:20], p.OpTrnTopoCnt)
	binary.BigEndian.PutUint32(buf[20:24], uint32(len(p.Dataset)))
	binary.BigEndian.PutUint32(buf[28:32], p.ReplyComID)
	binary.BigEndian.PutUint32(buf[32:36], p.ReplyIP)
	fcs := crc32.ChecksumIEEE(buf[:36])
	binary.LittleEndian.PutUint32(buf[36:40], fcs)
	copy(buf[PDHeaderLen:], p.Dataset)
	return buf
}

func decodePD(raw []byte) (PDPacket, error) {
	if len(raw) < PDHeaderLen {
		return PDPacket{}, errors.New(core.Tr("TRDP PD 报文不足 40 字节", "TRDP PD packet shorter than 40 bytes"))
	}
	ver := binary.BigEndian.Uint16(raw[4:6])
	if ver != ProtocolVersion {
		return PDPacket{}, fmt.Errorf(core.Tr("TRDP 协议版本不匹配: 0x%04X (期望 0x0100)", "TRDP protocol version mismatch: 0x%04X (expected 0x0100)"), ver)
	}
	gotFCS := binary.LittleEndian.Uint32(raw[36:40])
	expFCS := crc32.ChecksumIEEE(raw[:36])
	if gotFCS != expFCS {
		return PDPacket{}, fmt.Errorf(core.Tr("TRDP PD headerFcs CRC32 校验失败: got=0x%08X exp=0x%08X", "TRDP PD headerFcs CRC32 mismatch: got=0x%08X exp=0x%08X"), gotFCS, expFCS)
	}
	dsLen := int(binary.BigEndian.Uint32(raw[20:24]))
	if PDHeaderLen+dsLen > len(raw) {
		return PDPacket{}, errors.New(core.Tr("TRDP PD datasetLength 越界", "TRDP PD datasetLength out of bounds"))
	}
	return PDPacket{
		SeqCounter:   binary.BigEndian.Uint32(raw[0:4]),
		Version:      ver,
		MsgType:      string(raw[6:8]),
		ComID:        binary.BigEndian.Uint32(raw[8:12]),
		EtbTopoCnt:   binary.BigEndian.Uint32(raw[12:16]),
		OpTrnTopoCnt: binary.BigEndian.Uint32(raw[16:20]),
		ReplyComID:   binary.BigEndian.Uint32(raw[28:32]),
		ReplyIP:      binary.BigEndian.Uint32(raw[32:36]),
		Dataset:      append([]byte(nil), raw[PDHeaderLen:PDHeaderLen+dsLen]...),
	}, nil
}

func encodeMD(m MDPacket) []byte {
	if m.Version == 0 {
		m.Version = ProtocolVersion
	}
	pad := paddedLen(len(m.Dataset))
	buf := make([]byte, MDHeaderLen+pad)
	binary.BigEndian.PutUint32(buf[0:4], m.SeqCounter)
	binary.BigEndian.PutUint16(buf[4:6], m.Version)
	copy(buf[6:8], m.MsgType)
	binary.BigEndian.PutUint32(buf[8:12], m.ComID)
	binary.BigEndian.PutUint32(buf[12:16], m.EtbTopoCnt)
	binary.BigEndian.PutUint32(buf[16:20], m.OpTrnTopoCnt)
	binary.BigEndian.PutUint32(buf[20:24], uint32(len(m.Dataset)))
	binary.BigEndian.PutUint32(buf[24:28], uint32(m.ReplyStatus))
	copy(buf[28:44], m.SessionID[:])
	binary.BigEndian.PutUint32(buf[44:48], m.ReplyTimeout)
	copy(buf[48:80], []byte(m.SourceURI))
	copy(buf[80:112], []byte(m.DestURI))
	fcs := crc32.ChecksumIEEE(buf[:112])
	binary.LittleEndian.PutUint32(buf[112:116], fcs)
	copy(buf[MDHeaderLen:], m.Dataset)
	return buf
}

func decodeMDHeader(hdr []byte) (MDPacket, uint32, error) {
	if len(hdr) < MDHeaderLen {
		return MDPacket{}, 0, errors.New(core.Tr("TRDP MD 报文头不足 116 字节", "TRDP MD header shorter than 116 bytes"))
	}
	ver := binary.BigEndian.Uint16(hdr[4:6])
	if ver != ProtocolVersion {
		return MDPacket{}, 0, fmt.Errorf(core.Tr("TRDP 协议版本不匹配: 0x%04X", "TRDP protocol version mismatch: 0x%04X"), ver)
	}
	gotFCS := binary.LittleEndian.Uint32(hdr[112:116])
	expFCS := crc32.ChecksumIEEE(hdr[:112])
	if gotFCS != expFCS {
		return MDPacket{}, 0, fmt.Errorf(core.Tr("TRDP MD headerFcs CRC32 校验失败: got=0x%08X exp=0x%08X", "TRDP MD headerFcs CRC32 mismatch: got=0x%08X exp=0x%08X"), gotFCS, expFCS)
	}
	var sid [16]byte
	copy(sid[:], hdr[28:44])
	dsLen := binary.BigEndian.Uint32(hdr[20:24])
	return MDPacket{
		SeqCounter:   binary.BigEndian.Uint32(hdr[0:4]),
		Version:      ver,
		MsgType:      string(hdr[6:8]),
		ComID:        binary.BigEndian.Uint32(hdr[8:12]),
		EtbTopoCnt:   binary.BigEndian.Uint32(hdr[12:16]),
		OpTrnTopoCnt: binary.BigEndian.Uint32(hdr[16:20]),
		ReplyStatus:  int32(binary.BigEndian.Uint32(hdr[24:28])),
		SessionID:    sid,
		ReplyTimeout: binary.BigEndian.Uint32(hdr[44:48]),
		SourceURI:    strings.TrimRight(string(hdr[48:80]), "\x00"),
		DestURI:      strings.TrimRight(string(hdr[80:112]), "\x00"),
	}, dsLen, nil
}

func decodeMD(raw []byte) (MDPacket, error) {
	m, dsLen, err := decodeMDHeader(raw)
	if err != nil {
		return m, err
	}
	if MDHeaderLen+int(dsLen) > len(raw) {
		return m, errors.New(core.Tr("TRDP MD datasetLength 越界", "TRDP MD datasetLength out of bounds"))
	}
	m.Dataset = append([]byte(nil), raw[MDHeaderLen:MDHeaderLen+int(dsLen)]...)
	return m, nil
}

func readTCPMD(r io.Reader) (MDPacket, []byte, error) {
	hdr := make([]byte, MDHeaderLen)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return MDPacket{}, nil, err
	}
	m, dsLen, err := decodeMDHeader(hdr)
	if err != nil {
		return m, hdr, err
	}
	if dsLen > 65536 {
		return m, hdr, fmt.Errorf(core.Tr("TRDP MD dataset 过大: %d", "TRDP MD dataset too large: %d"), dsLen)
	}
	pad := paddedLen(int(dsLen))
	body := make([]byte, pad)
	if pad > 0 {
		if _, err := io.ReadFull(r, body); err != nil {
			return m, hdr, err
		}
	}
	m.Dataset = append([]byte(nil), body[:dsLen]...)
	return m, append(hdr, body...), nil
}

func parseUUID16(s string) [16]byte {
	var u [16]byte
	clean := strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(s))
	if b, err := hex.DecodeString(clean); err == nil {
		copy(u[:], b)
	}
	return u
}

func formatHex(b []byte) string {
	if len(b) > 256 {
		b = b[:256]
	}
	if len(b) == 0 {
		return ""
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

func parseHexBytes(s string) ([]byte, error) {
	cleaned := strings.NewReplacer(" ", "", ":", "", "-", "", "\t", "", "\r", "", "\n", "").Replace(strings.TrimSpace(s))
	if cleaned == "" {
		return nil, nil
	}
	if len(cleaned)%2 != 0 {
		return nil, errors.New(core.Tr("十六进制长度必须为偶数", "Hex string length must be even"))
	}
	return hex.DecodeString(cleaned)
}
