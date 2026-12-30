package dnp3

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"time"

	"protosim/core"
)

// Data Link Layer constants (IEEE 1815-2012 §9).
const (
	LinkStart0 byte = 0x05
	LinkStart1 byte = 0x64

	LinkCtrlDIR byte = 0x80 // 1 = Master->Outstation, 0 = Outstation->Master
	LinkCtrlPRM byte = 0x40 // 1 = Primary, 0 = Secondary
	LinkCtrlFCB byte = 0x20 // Primary: Frame Count Bit
	LinkCtrlDFC byte = 0x20 // Secondary: Data Flow Control
	LinkCtrlFCV byte = 0x10 // Primary: Frame Count Valid
	LinkCtrlFC  byte = 0x0F

	LinkPriResetStates     byte = 0x00
	LinkPriResetUser       byte = 0x01 // deprecated in 2012
	LinkPriTestStates      byte = 0x02
	LinkPriConfirmedData   byte = 0x03
	LinkPriUnconfirmedData byte = 0x04
	LinkPriReqLinkStatus   byte = 0x09

	LinkSecACK          byte = 0x00
	LinkSecNACK         byte = 0x01
	LinkSecLinkStatus   byte = 0x0B
	LinkSecNotSupported byte = 0x0F

	LinkMaxUserData   = 250 // 1 transport header + max 249 payload bytes
	LinkBlockSize     = 16
	TransportMaxChunk = 249
	BroadcastAddr     = uint16(0xFFFF)
)

// Transport Header bits (IEEE 1815-2012 §8).
const (
	TransFIN byte = 0x80
	TransFIR byte = 0x40
	TransSEQ byte = 0x3F
)

// Application Control bits (IEEE 1815-2012 §4.2.1).
const (
	AppCtrlFIR byte = 0x80
	AppCtrlFIN byte = 0x40
	AppCtrlCON byte = 0x20
	AppCtrlUNS byte = 0x10
	AppCtrlSEQ byte = 0x0F
)

// Application Function Codes (IEEE 1815-2012 Table 4-2).
const (
	FCCONFIRM            byte = 0
	FCREAD               byte = 1
	FCWRITE              byte = 2
	FCSELECT             byte = 3
	FCOPERATE            byte = 4
	FCDIRECTOPERATE      byte = 5
	FCDIRECTOPERATENR    byte = 6
	FCIMMFREEZE          byte = 7
	FCIMMFREEZENR        byte = 8
	FCFREEZECLEAR        byte = 9
	FCFREEZECLEARNR      byte = 10
	FCCOLDRESTART        byte = 13
	FCWARMRESTART        byte = 14
	FCENABLEUNSOLICITED  byte = 20
	FCDISABLEUNSOLICITED byte = 21
	FCASSIGNCLASS        byte = 22
	FCDELAYMEASURE       byte = 23
	FCRECORDCURRENTTIME  byte = 24
	FCRESPONSE           byte = 129
	FCUNSOLICITED        byte = 130
)

// Internal Indications bits (IEEE 1815-2012 Table 4-3).
const (
	IIN1Broadcast     byte = 0x01
	IIN1Class1Events  byte = 0x02
	IIN1Class2Events  byte = 0x04
	IIN1Class3Events  byte = 0x08
	IIN1NeedTime      byte = 0x10
	IIN1LocalControl  byte = 0x20
	IIN1DeviceTrouble byte = 0x40
	IIN1DeviceRestart byte = 0x80

	IIN2NoFuncCode    byte = 0x01
	IIN2ObjectUnknown byte = 0x02
	IIN2ParamError    byte = 0x04
	IIN2EventOverflow byte = 0x08
	IIN2AlreadyExec   byte = 0x10
	IIN2ConfigCorrupt byte = 0x20
)

// Object Qualifier Codes (IEEE 1815-2012 §4.2.2.7).
const (
	QualStartStop8  byte = 0x00
	QualStartStop16 byte = 0x01
	QualStartStop32 byte = 0x02
	QualAllObjects  byte = 0x06
	QualCount8      byte = 0x07
	QualCount16     byte = 0x08
	QualIdx8Cnt8    byte = 0x17
	QualIdx8Cnt16   byte = 0x18
	QualIdx16Cnt8   byte = 0x27
	QualIdx16Cnt16  byte = 0x28
)

// Point Quality Flag bits.
const (
	FlagOnline     byte = 0x01
	FlagRestart    byte = 0x02
	FlagCommLost   byte = 0x04
	FlagRemoteForc byte = 0x08
	FlagLocalForce byte = 0x10
	FlagOverRange  byte = 0x20 // analog
	FlagChatter    byte = 0x20 // binary
	FlagRefErr     byte = 0x40 // analog
	FlagStateBit   byte = 0x80 // binary input / output value
)

// Control Status codes (IEEE 1815-2012 Table 4-6 / G12V1 / G41).
const (
	CtrlSuccess      byte = 0
	CtrlTimeout      byte = 1
	CtrlNoSelect     byte = 2
	CtrlFormatError  byte = 3
	CtrlNotSupported byte = 4
	CtrlAlreadyAct   byte = 5
	CtrlHardwareErr  byte = 6
	CtrlLocal        byte = 7
	CtrlOutOfRange   byte = 12
)

// CROB Control Code OpTypes (bits 3..0) and Trip/Close (bits 7..6).
const (
	CROBOpNUL      byte = 0x00
	CROBOpPulseOn  byte = 0x01
	CROBOpPulseOff byte = 0x02
	CROBOpLatchOn  byte = 0x03
	CROBOpLatchOff byte = 0x04
	CROBTCCMask    byte = 0xC0
	CROBTCCClose   byte = 0x40
	CROBTCCTrip    byte = 0x80
)

// Precomputed reflected DNP3 CRC-16 table (polynomial 0x3D65, reflected 0xA6BC).
var crcTable [256]uint16

func init() {
	const poly uint16 = 0xA6BC
	for i := 0; i < 256; i++ {
		c := uint16(i)
		for b := 0; b < 8; b++ {
			if c&1 != 0 {
				c = (c >> 1) ^ poly
			} else {
				c >>= 1
			}
		}
		crcTable[i] = c
	}
}

// CalcCRC16 computes the IEEE 1815 DNP3 CRC-16 (init 0x0000, reflected 0xA6BC, xorout 0xFFFF).
func CalcCRC16(data []byte) uint16 {
	var crc uint16
	for _, b := range data {
		idx := byte(crc) ^ b
		crc = (crc >> 8) ^ crcTable[idx]
	}
	return ^crc
}

// LinkFrame represents a decoded DNP3 Data Link FT3 frame.
type LinkFrame struct {
	Dir  bool
	PRM  bool
	FCB  bool // also DFC when !PRM
	FCV  bool
	FC   byte
	Dst  uint16
	Src  uint16
	Data []byte // up to 250 bytes (includes transport byte when present)
}

func (f LinkFrame) ControlByte() byte {
	var c byte = f.FC & LinkCtrlFC
	if f.Dir {
		c |= LinkCtrlDIR
	}
	if f.PRM {
		c |= LinkCtrlPRM
	}
	if f.FCB {
		c |= LinkCtrlFCB
	}
	if f.FCV {
		c |= LinkCtrlFCV
	}
	return c
}

// EncodeLinkFrame encodes a DNP3 Data Link FT3 frame with header and 16-byte chunk CRCs.
func EncodeLinkFrame(f LinkFrame) ([]byte, error) {
	if len(f.Data) > LinkMaxUserData {
		return nil, fmt.Errorf(core.Tr("DNP3 链路层数据超长 (%d > %d)", "DNP3 link layer data too long (%d > %d)"), len(f.Data), LinkMaxUserData)
	}
	length := byte(5 + len(f.Data))
	hdr := make([]byte, 8)
	hdr[0] = LinkStart0
	hdr[1] = LinkStart1
	hdr[2] = length
	hdr[3] = f.ControlByte()
	binary.LittleEndian.PutUint16(hdr[4:6], f.Dst)
	binary.LittleEndian.PutUint16(hdr[6:8], f.Src)

	hdrCRC := CalcCRC16(hdr)
	out := make([]byte, 0, 10+len(f.Data)+((len(f.Data)+15)/16)*2)
	out = append(out, hdr...)
	out = append(out, byte(hdrCRC), byte(hdrCRC>>8))

	for off := 0; off < len(f.Data); off += LinkBlockSize {
		end := off + LinkBlockSize
		if end > len(f.Data) {
			end = len(f.Data)
		}
		block := f.Data[off:end]
		crc := CalcCRC16(block)
		out = append(out, block...)
		out = append(out, byte(crc), byte(crc>>8))
	}
	return out, nil
}

// ReadLinkFrame reads and CRC-verifies one DNP3 Data Link FT3 frame from r.
func ReadLinkFrame(r io.Reader) (LinkFrame, []byte, error) {
	var raw []byte
	var syncBuf [1]byte
	// Scan for 0x05 0x64 start bytes.
	got05 := false
	for {
		if _, err := io.ReadFull(r, syncBuf[:]); err != nil {
			return LinkFrame{}, nil, err
		}
		if got05 && syncBuf[0] == LinkStart1 {
			break
		}
		got05 = syncBuf[0] == LinkStart0
	}
	rest := make([]byte, 8) // len(1) + ctrl(1) + dst(2) + src(2) + crc(2)
	if _, err := io.ReadFull(r, rest); err != nil {
		return LinkFrame{}, nil, err
	}
	hdr := make([]byte, 8)
	hdr[0] = LinkStart0
	hdr[1] = LinkStart1
	copy(hdr[2:8], rest[0:6])
	wantCRC := binary.LittleEndian.Uint16(rest[6:8])
	gotCRC := CalcCRC16(hdr)
	raw = append(raw, hdr...)
	raw = append(raw, rest[6:8]...)
	if gotCRC != wantCRC {
		return LinkFrame{}, raw, fmt.Errorf(core.Tr("DNP3 帧头 CRC 校验失败: got 0x%04X, want 0x%04X", "DNP3 header CRC check failed: got 0x%04X, want 0x%04X"), gotCRC, wantCRC)
	}
	length := int(hdr[2])
	if length < 5 {
		return LinkFrame{}, raw, fmt.Errorf(core.Tr("DNP3 链路层长度字段非法: %d", "Invalid DNP3 link layer length field: %d"), length)
	}
	userLen := length - 5
	data := make([]byte, 0, userLen)
	rem := userLen
	for rem > 0 {
		blkLen := rem
		if blkLen > LinkBlockSize {
			blkLen = LinkBlockSize
		}
		blk := make([]byte, blkLen+2)
		if _, err := io.ReadFull(r, blk); err != nil {
			return LinkFrame{}, raw, err
		}
		raw = append(raw, blk...)
		payload := blk[:blkLen]
		wCRC := binary.LittleEndian.Uint16(blk[blkLen : blkLen+2])
		gCRC := CalcCRC16(payload)
		if gCRC != wCRC {
			return LinkFrame{}, raw, fmt.Errorf(core.Tr("DNP3 数据块 CRC 校验失败: got 0x%04X, want 0x%04X", "DNP3 data block CRC check failed: got 0x%04X, want 0x%04X"), gCRC, wCRC)
		}
		data = append(data, payload...)
		rem -= blkLen
	}
	ctrl := hdr[3]
	return LinkFrame{
		Dir:  ctrl&LinkCtrlDIR != 0,
		PRM:  ctrl&LinkCtrlPRM != 0,
		FCB:  ctrl&LinkCtrlFCB != 0,
		FCV:  ctrl&LinkCtrlFCV != 0,
		FC:   ctrl & LinkCtrlFC,
		Dst:  binary.LittleEndian.Uint16(hdr[4:6]),
		Src:  binary.LittleEndian.Uint16(hdr[6:8]),
		Data: data,
	}, raw, nil
}

// SegmentTransport splits an APDU into <=250-byte transport segments (header + payload).
func SegmentTransport(apdu []byte, startSeq byte) (segments [][]byte, nextSeq byte) {
	seq := startSeq & TransSEQ
	if len(apdu) == 0 {
		hdr := TransFIR | TransFIN | seq
		return [][]byte{{hdr}}, (seq + 1) & TransSEQ
	}
	for off := 0; off < len(apdu); off += TransportMaxChunk {
		end := off + TransportMaxChunk
		if end > len(apdu) {
			end = len(apdu)
		}
		var hdr byte = seq
		if off == 0 {
			hdr |= TransFIR
		}
		if end == len(apdu) {
			hdr |= TransFIN
		}
		seg := make([]byte, 1+(end-off))
		seg[0] = hdr
		copy(seg[1:], apdu[off:end])
		segments = append(segments, seg)
		seq = (seq + 1) & TransSEQ
	}
	return segments, seq
}

// TransportAssembler reassembles incoming transport segments into full APDUs.
type TransportAssembler struct {
	active  bool
	nextSeq byte
	buf     []byte
}

func (a *TransportAssembler) Push(seg []byte) (apdu []byte, done bool, err error) {
	if len(seg) < 1 {
		return nil, false, errors.New(core.Tr("传输层报文为空", "Transport layer packet is empty"))
	}
	hdr := seg[0]
	fir := hdr&TransFIR != 0
	fin := hdr&TransFIN != 0
	seq := hdr & TransSEQ
	payload := seg[1:]

	if fir {
		a.buf = append(a.buf[:0], payload...)
		a.active = !fin
		a.nextSeq = (seq + 1) & TransSEQ
		if fin {
			out := make([]byte, len(a.buf))
			copy(out, a.buf)
			a.buf = a.buf[:0]
			return out, true, nil
		}
		return nil, false, nil
	}
	if !a.active {
		return nil, false, errors.New(core.Tr("收到非首片传输层帧但无进行中重组", "Received non-first transport frame with no active reassembly"))
	}
	if seq != a.nextSeq {
		a.active = false
		a.buf = a.buf[:0]
		return nil, false, fmt.Errorf(core.Tr("传输层序号失步: got %d, want %d", "Transport sequence out of sync: got %d, want %d"), seq, a.nextSeq)
	}
	a.buf = append(a.buf, payload...)
	a.nextSeq = (seq + 1) & TransSEQ
	if len(a.buf) > 65536 {
		a.active = false
		a.buf = a.buf[:0]
		return nil, false, errors.New(core.Tr("APDU 重组长度超限", "APDU reassembly length exceeded limit"))
	}
	if fin {
		out := make([]byte, len(a.buf))
		copy(out, a.buf)
		a.buf = a.buf[:0]
		a.active = false
		return out, true, nil
	}
	return nil, false, nil
}

// AppPDU represents a parsed Application Layer request or response fragment.
type AppPDU struct {
	FIR      bool
	FIN      bool
	CON      bool
	UNS      bool
	SEQ      byte
	FC       byte
	IsResp   bool
	IIN1     byte
	IIN2     byte
	Objects  []byte // raw object headers + data
	RawBytes []byte
}

func MakeAppCtrl(fir, fin, con, uns bool, seq byte) byte {
	ac := seq & AppCtrlSEQ
	if fir {
		ac |= AppCtrlFIR
	}
	if fin {
		ac |= AppCtrlFIN
	}
	if con {
		ac |= AppCtrlCON
	}
	if uns {
		ac |= AppCtrlUNS
	}
	return ac
}

func EncodeAppRequest(seq byte, fc byte, con bool, objects []byte) []byte {
	out := make([]byte, 2+len(objects))
	out[0] = MakeAppCtrl(true, true, con, false, seq)
	out[1] = fc
	copy(out[2:], objects)
	return out
}

func EncodeAppResponse(seq byte, fc byte, con, uns bool, iin1, iin2 byte, objects []byte) []byte {
	out := make([]byte, 4+len(objects))
	out[0] = MakeAppCtrl(true, true, con, uns, seq)
	out[1] = fc
	out[2] = iin1
	out[3] = iin2
	copy(out[4:], objects)
	return out
}

func ParseAppPDU(raw []byte, isResp bool) (AppPDU, error) {
	if len(raw) < 2 {
		return AppPDU{}, errors.New(core.Tr("应用层报文过短", "Application layer PDU too short"))
	}
	ac := raw[0]
	p := AppPDU{
		FIR:      ac&AppCtrlFIR != 0,
		FIN:      ac&AppCtrlFIN != 0,
		CON:      ac&AppCtrlCON != 0,
		UNS:      ac&AppCtrlUNS != 0,
		SEQ:      ac & AppCtrlSEQ,
		FC:       raw[1],
		IsResp:   isResp,
		RawBytes: append([]byte(nil), raw...),
	}
	if isResp {
		if len(raw) < 4 {
			return AppPDU{}, errors.New(core.Tr("DNP3 应答头不足 4 字节 (缺少 IIN)", "DNP3 response header shorter than 4 bytes (missing IIN)"))
		}
		p.IIN1 = raw[2]
		p.IIN2 = raw[3]
		p.Objects = raw[4:]
	} else {
		p.Objects = raw[2:]
	}
	return p, nil
}

// ObjectHeader encodes a DNP3 object header prefix (group, variation, qualifier + range).
func EncodeObjHeader(group, variation, qual byte, start, stop, count uint32) []byte {
	out := []byte{group, variation, qual}
	switch qual {
	case QualStartStop8:
		out = append(out, byte(start), byte(stop))
	case QualStartStop16:
		var b [4]byte
		binary.LittleEndian.PutUint16(b[0:2], uint16(start))
		binary.LittleEndian.PutUint16(b[2:4], uint16(stop))
		out = append(out, b[:]...)
	case QualStartStop32:
		var b [8]byte
		binary.LittleEndian.PutUint32(b[0:4], start)
		binary.LittleEndian.PutUint32(b[4:8], stop)
		out = append(out, b[:]...)
	case QualAllObjects:
		// no range bytes
	case QualCount8, QualIdx8Cnt8, QualIdx16Cnt8:
		out = append(out, byte(count))
	case QualCount16, QualIdx8Cnt16, QualIdx16Cnt16:
		var b [2]byte
		binary.LittleEndian.PutUint16(b[:], uint16(count))
		out = append(out, b[:]...)
	}
	return out
}

// ReadObjRange decodes a DNP3 object header prefix starting at data[off].
func ReadObjRange(data []byte, off int) (group, variation, qual byte, start, stop, count uint32, next int, err error) {
	if off+3 > len(data) {
		return 0, 0, 0, 0, 0, 0, off, errors.New(core.Tr("对象头不足 3 字节", "Object header shorter than 3 bytes"))
	}
	group = data[off]
	variation = data[off+1]
	qual = data[off+2]
	next = off + 3
	switch qual {
	case QualStartStop8:
		if next+2 > len(data) {
			return 0, 0, 0, 0, 0, 0, off, errors.New(core.Tr("限定码 0x00 缺少起止索引", "Qualifier 0x00 missing start/stop indices"))
		}
		start = uint32(data[next])
		stop = uint32(data[next+1])
		next += 2
		if stop < start {
			return 0, 0, 0, 0, 0, 0, off, errors.New(core.Tr("起止范围 stop < start", "Range error: stop < start"))
		}
		count = stop - start + 1
	case QualStartStop16:
		if next+4 > len(data) {
			return 0, 0, 0, 0, 0, 0, off, errors.New(core.Tr("限定码 0x01 缺少起止索引", "Qualifier 0x01 missing start/stop indices"))
		}
		start = uint32(binary.LittleEndian.Uint16(data[next : next+2]))
		stop = uint32(binary.LittleEndian.Uint16(data[next+2 : next+4]))
		next += 4
		if stop < start {
			return 0, 0, 0, 0, 0, 0, off, errors.New(core.Tr("起止范围 stop < start", "Range error: stop < start"))
		}
		count = stop - start + 1
	case QualStartStop32:
		if next+8 > len(data) {
			return 0, 0, 0, 0, 0, 0, off, errors.New(core.Tr("限定码 0x02 缺少起止索引", "Qualifier 0x02 missing start/stop indices"))
		}
		start = binary.LittleEndian.Uint32(data[next : next+4])
		stop = binary.LittleEndian.Uint32(data[next+4 : next+8])
		next += 8
		if stop < start {
			return 0, 0, 0, 0, 0, 0, off, errors.New(core.Tr("起止范围 stop < start", "Range error: stop < start"))
		}
		count = stop - start + 1
	case QualAllObjects:
		count = 0
	case QualCount8, QualIdx8Cnt8, QualIdx16Cnt8:
		if next+1 > len(data) {
			return 0, 0, 0, 0, 0, 0, off, errors.New(core.Tr("限定码缺少 1 字节数量", "Qualifier missing 1-byte count"))
		}
		count = uint32(data[next])
		next++
	case QualCount16, QualIdx8Cnt16, QualIdx16Cnt16:
		if next+2 > len(data) {
			return 0, 0, 0, 0, 0, 0, off, errors.New(core.Tr("限定码缺少 2 字节数量", "Qualifier missing 2-byte count"))
		}
		count = uint32(binary.LittleEndian.Uint16(data[next : next+2]))
		next += 2
	default:
		return 0, 0, 0, 0, 0, 0, off, fmt.Errorf(core.Tr("不支持的对象限定码 0x%02X", "Unsupported object qualifier 0x%02X"), qual)
	}
	return group, variation, qual, start, stop, count, next, nil
}

// PrefixIndexSize returns index prefix byte width encoded by qualifier (0, 1, or 2).
func PrefixIndexSize(qual byte) int {
	switch qual & 0x70 {
	case 0x10:
		return 1
	case 0x20:
		return 2
	case 0x30:
		return 4
	default:
		return 0
	}
}

func AppendIndex(buf []byte, qual byte, idx uint32) []byte {
	switch PrefixIndexSize(qual) {
	case 1:
		return append(buf, byte(idx))
	case 2:
		var b [2]byte
		binary.LittleEndian.PutUint16(b[:], uint16(idx))
		return append(buf, b[:]...)
	case 4:
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], idx)
		return append(buf, b[:]...)
	default:
		return buf
	}
}

func ReadIndex(data []byte, off int, qual byte) (uint32, int, error) {
	sz := PrefixIndexSize(qual)
	if sz == 0 {
		return 0, off, nil
	}
	if off+sz > len(data) {
		return 0, off, errors.New(core.Tr("对象索引前缀越界", "Object index prefix out of bounds"))
	}
	switch sz {
	case 1:
		return uint32(data[off]), off + 1, nil
	case 2:
		return uint32(binary.LittleEndian.Uint16(data[off : off+2])), off + 2, nil
	case 4:
		return binary.LittleEndian.Uint32(data[off : off+4]), off + 4, nil
	default:
		return 0, off, nil
	}
}

// --- Time helpers (48-bit ms since Unix epoch UTC, LE) ---

func EncodeDNPTime(ms int64) []byte {
	if ms < 0 {
		ms = 0
	}
	v := uint64(ms)
	return []byte{
		byte(v),
		byte(v >> 8),
		byte(v >> 16),
		byte(v >> 24),
		byte(v >> 32),
		byte(v >> 40),
	}
}

func DecodeDNPTime(b []byte) int64 {
	if len(b) < 6 {
		return 0
	}
	v := uint64(b[0]) |
		uint64(b[1])<<8 |
		uint64(b[2])<<16 |
		uint64(b[3])<<24 |
		uint64(b[4])<<32 |
		uint64(b[5])<<40
	return int64(v)
}

func FormatDNPTime(ms int64) string {
	if ms <= 0 {
		return ""
	}
	return time.UnixMilli(ms).Format("2006-01-02 15:04:05.000")
}

// --- CROB (Group 12 Variation 1, 11 bytes) ---

type CROB struct {
	Code    byte   `json:"code"`
	Count   byte   `json:"count"`
	OnTime  uint32 `json:"onTime"`
	OffTime uint32 `json:"offTime"`
	Status  byte   `json:"status"`
}

func EncodeCROB(c CROB) []byte {
	b := make([]byte, 11)
	b[0] = c.Code
	b[1] = c.Count
	binary.LittleEndian.PutUint32(b[2:6], c.OnTime)
	binary.LittleEndian.PutUint32(b[6:10], c.OffTime)
	b[10] = c.Status
	return b
}

func DecodeCROB(b []byte) (CROB, error) {
	if len(b) < 11 {
		return CROB{}, errors.New(core.Tr("G12V1 CROB 不足 11 字节", "G12V1 CROB shorter than 11 bytes"))
	}
	return CROB{
		Code:    b[0],
		Count:   b[1],
		OnTime:  binary.LittleEndian.Uint32(b[2:6]),
		OffTime: binary.LittleEndian.Uint32(b[6:10]),
		Status:  b[10],
	}, nil
}

// --- Analog Output Block (Group 41 Variations 1..4) ---

type AOCommand struct {
	Variation byte
	IntVal    int32
	FloatVal  float64
	Status    byte
}

func EncodeAOB(c AOCommand) []byte {
	switch c.Variation {
	case 1:
		b := make([]byte, 5)
		binary.LittleEndian.PutUint32(b[0:4], uint32(c.IntVal))
		b[4] = c.Status
		return b
	case 2:
		b := make([]byte, 3)
		binary.LittleEndian.PutUint16(b[0:2], uint16(int16(c.IntVal)))
		b[2] = c.Status
		return b
	case 3:
		b := make([]byte, 5)
		binary.LittleEndian.PutUint32(b[0:4], math.Float32bits(float32(c.FloatVal)))
		b[4] = c.Status
		return b
	case 4:
		b := make([]byte, 9)
		binary.LittleEndian.PutUint64(b[0:8], math.Float64bits(c.FloatVal))
		b[8] = c.Status
		return b
	default:
		return nil
	}
}

func DecodeAOB(variation byte, b []byte) (AOCommand, int, error) {
	switch variation {
	case 1:
		if len(b) < 5 {
			return AOCommand{}, 0, errors.New(core.Tr("G41V1 不足 5 字节", "G41V1 shorter than 5 bytes"))
		}
		return AOCommand{Variation: 1, IntVal: int32(binary.LittleEndian.Uint32(b[0:4])), FloatVal: float64(int32(binary.LittleEndian.Uint32(b[0:4]))), Status: b[4]}, 5, nil
	case 2:
		if len(b) < 3 {
			return AOCommand{}, 0, errors.New(core.Tr("G41V2 不足 3 字节", "G41V2 shorter than 3 bytes"))
		}
		v := int16(binary.LittleEndian.Uint16(b[0:2]))
		return AOCommand{Variation: 2, IntVal: int32(v), FloatVal: float64(v), Status: b[2]}, 3, nil
	case 3:
		if len(b) < 5 {
			return AOCommand{}, 0, errors.New(core.Tr("G41V3 不足 5 字节", "G41V3 shorter than 5 bytes"))
		}
		fv := math.Float32frombits(binary.LittleEndian.Uint32(b[0:4]))
		return AOCommand{Variation: 3, FloatVal: float64(fv), IntVal: int32(fv), Status: b[4]}, 5, nil
	case 4:
		if len(b) < 9 {
			return AOCommand{}, 0, errors.New(core.Tr("G41V4 不足 9 字节", "G41V4 shorter than 9 bytes"))
		}
		fv := math.Float64frombits(binary.LittleEndian.Uint64(b[0:8]))
		return AOCommand{Variation: 4, FloatVal: fv, IntVal: int32(fv), Status: b[8]}, 9, nil
	default:
		return AOCommand{}, 0, fmt.Errorf(core.Tr("不支持的 G41 变体: %d", "Unsupported G41 variation: %d"), variation)
	}
}

// --- Static / Event Object Size Helpers ---

func StaticObjectSize(group, variation byte) (int, bool) {
	switch group {
	case 1, 3, 10:
		if variation == 2 {
			return 1, true
		}
	case 2:
		switch variation {
		case 1:
			return 1, true
		case 2:
			return 7, true
		case 3:
			return 3, true
		}
	case 4:
		switch variation {
		case 1:
			return 1, true
		case 2:
			return 7, true
		case 3:
			return 3, true
		}
	case 12:
		if variation == 1 {
			return 11, true
		}
	case 20:
		switch variation {
		case 1:
			return 5, true
		case 2:
			return 3, true
		case 5:
			return 4, true
		case 6:
			return 2, true
		}
	case 21:
		switch variation {
		case 1:
			return 5, true
		case 2:
			return 3, true
		case 5:
			return 11, true
		case 6:
			return 9, true
		case 9:
			return 4, true
		case 10:
			return 2, true
		}
	case 22, 23:
		switch variation {
		case 1:
			return 5, true
		case 2:
			return 3, true
		case 5:
			return 11, true
		case 6:
			return 9, true
		}
	case 30:
		switch variation {
		case 1:
			return 5, true
		case 2:
			return 3, true
		case 3:
			return 4, true
		case 4:
			return 2, true
		case 5:
			return 5, true
		case 6:
			return 9, true
		}
	case 31:
		switch variation {
		case 1:
			return 5, true
		case 2:
			return 3, true
		case 3:
			return 11, true
		case 4:
			return 9, true
		case 5:
			return 4, true
		case 6:
			return 2, true
		case 7:
			return 5, true
		}
	case 32, 33:
		switch variation {
		case 1:
			return 5, true
		case 2:
			return 3, true
		case 3:
			return 11, true
		case 4:
			return 9, true
		case 5:
			return 5, true
		case 6:
			return 9, true
		case 7:
			return 11, true
		case 8:
			return 15, true
		}
	case 40:
		switch variation {
		case 1:
			return 5, true
		case 2:
			return 3, true
		case 3:
			return 5, true
		case 4:
			return 9, true
		}
	case 41:
		switch variation {
		case 1, 3:
			return 5, true
		case 2:
			return 3, true
		case 4:
			return 9, true
		}
	case 50:
		if variation == 1 || variation == 3 {
			return 6, true
		}
	case 52:
		if variation == 1 || variation == 2 {
			return 2, true
		}
	case 60:
		return 0, true
	case 80:
		if variation == 1 {
			return 1, true
		}
	}
	return 0, false
}

// --- Human-readable descriptions & hex helpers ---

func FormatHex(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	if len(b) > 256 {
		b = b[:256]
	}
	s := strings.ToUpper(hex.EncodeToString(b))
	var out strings.Builder
	for i := 0; i < len(s); i += 2 {
		if i > 0 {
			out.WriteByte(' ')
		}
		out.WriteString(s[i : i+2])
	}
	return out.String()
}

func ParseHex(s string) ([]byte, error) {
	cleaned := strings.NewReplacer(" ", "", "\t", "", "\r", "", "\n", "", "0x", "", "0X", "", ",", "", "-", "").Replace(s)
	if len(cleaned) == 0 {
		return nil, nil
	}
	if len(cleaned)%2 != 0 {
		return nil, errors.New(core.Tr("十六进制字符串长度必须为偶数", "Hex string length must be even"))
	}
	return hex.DecodeString(cleaned)
}

func LinkFuncName(prm bool, fc byte) string {
	if prm {
		switch fc {
		case LinkPriResetStates:
			return "RESET_LINK_STATES"
		case LinkPriTestStates:
			return "TEST_LINK_STATES"
		case LinkPriConfirmedData:
			return "CONFIRMED_USER_DATA"
		case LinkPriUnconfirmedData:
			return "UNCONFIRMED_USER_DATA"
		case LinkPriReqLinkStatus:
			return "REQUEST_LINK_STATUS"
		default:
			return fmt.Sprintf("PRI_FC_%d", fc)
		}
	}
	switch fc {
	case LinkSecACK:
		return "ACK"
	case LinkSecNACK:
		return "NACK"
	case LinkSecLinkStatus:
		return "LINK_STATUS"
	case LinkSecNotSupported:
		return "NOT_SUPPORTED"
	default:
		return fmt.Sprintf("SEC_FC_%d", fc)
	}
}

func AppFuncName(fc byte) string {
	switch fc {
	case FCCONFIRM:
		return "CONFIRM"
	case FCREAD:
		return "READ"
	case FCWRITE:
		return "WRITE"
	case FCSELECT:
		return "SELECT"
	case FCOPERATE:
		return "OPERATE"
	case FCDIRECTOPERATE:
		return "DIRECT_OPERATE"
	case FCDIRECTOPERATENR:
		return "DIRECT_OPERATE_NR"
	case FCIMMFREEZE:
		return "IMMEDIATE_FREEZE"
	case FCIMMFREEZENR:
		return "IMM_FREEZE_NR"
	case FCFREEZECLEAR:
		return "FREEZE_AND_CLEAR"
	case FCFREEZECLEARNR:
		return "FREEZE_CLEAR_NR"
	case FCCOLDRESTART:
		return "COLD_RESTART"
	case FCWARMRESTART:
		return "WARM_RESTART"
	case FCENABLEUNSOLICITED:
		return "ENABLE_UNSOLICITED"
	case FCDISABLEUNSOLICITED:
		return "DISABLE_UNSOLICITED"
	case FCASSIGNCLASS:
		return "ASSIGN_CLASS"
	case FCDELAYMEASURE:
		return "DELAY_MEASURE"
	case FCRECORDCURRENTTIME:
		return "RECORD_CURRENT_TIME"
	case FCRESPONSE:
		return "RESPONSE"
	case FCUNSOLICITED:
		return "UNSOLICITED_RESPONSE"
	default:
		return fmt.Sprintf("FC_%d", fc)
	}
}

func ControlStatusName(code byte) string {
	switch code {
	case CtrlSuccess:
		return "SUCCESS"
	case CtrlTimeout:
		return "TIMEOUT"
	case CtrlNoSelect:
		return "NO_SELECT"
	case CtrlFormatError:
		return "FORMAT_ERROR"
	case CtrlNotSupported:
		return "NOT_SUPPORTED"
	case CtrlAlreadyAct:
		return "ALREADY_ACTIVE"
	case CtrlHardwareErr:
		return "HARDWARE_ERROR"
	case CtrlLocal:
		return "LOCAL"
	case CtrlOutOfRange:
		return "OUT_OF_RANGE"
	default:
		return fmt.Sprintf("STATUS_%d", code)
	}
}

func DescribeIIN(iin1, iin2 byte) string {
	var flags []string
	if iin1&IIN1Broadcast != 0 {
		flags = append(flags, "BROADCAST")
	}
	if iin1&IIN1Class1Events != 0 {
		flags = append(flags, "CLASS1")
	}
	if iin1&IIN1Class2Events != 0 {
		flags = append(flags, "CLASS2")
	}
	if iin1&IIN1Class3Events != 0 {
		flags = append(flags, "CLASS3")
	}
	if iin1&IIN1NeedTime != 0 {
		flags = append(flags, "NEED_TIME")
	}
	if iin1&IIN1LocalControl != 0 {
		flags = append(flags, "LOCAL")
	}
	if iin1&IIN1DeviceTrouble != 0 {
		flags = append(flags, "TROUBLE")
	}
	if iin1&IIN1DeviceRestart != 0 {
		flags = append(flags, "RESTART")
	}
	if iin2&IIN2NoFuncCode != 0 {
		flags = append(flags, "NO_FUNC")
	}
	if iin2&IIN2ObjectUnknown != 0 {
		flags = append(flags, "OBJ_UNKNOWN")
	}
	if iin2&IIN2ParamError != 0 {
		flags = append(flags, "PARAM_ERR")
	}
	if iin2&IIN2EventOverflow != 0 {
		flags = append(flags, "EVT_OVERFLOW")
	}
	if iin2&IIN2AlreadyExec != 0 {
		flags = append(flags, "ALREADY_EXEC")
	}
	if iin2&IIN2ConfigCorrupt != 0 {
		flags = append(flags, "CFG_CORRUPT")
	}
	if len(flags) == 0 {
		return "NONE"
	}
	return strings.Join(flags, "|")
}

func GroupVarName(g, v byte) string {
	switch g {
	case 1:
		return fmt.Sprintf("BI G1V%d", v)
	case 2:
		return fmt.Sprintf("BI_EVT G2V%d", v)
	case 3:
		return fmt.Sprintf("DBI G3V%d", v)
	case 4:
		return fmt.Sprintf("DBI_EVT G4V%d", v)
	case 10:
		return fmt.Sprintf("BO G10V%d", v)
	case 12:
		return fmt.Sprintf("CROB G12V%d", v)
	case 20:
		return fmt.Sprintf("CNT G20V%d", v)
	case 21:
		return fmt.Sprintf("FCNT G21V%d", v)
	case 22:
		return fmt.Sprintf("CNT_EVT G22V%d", v)
	case 23:
		return fmt.Sprintf("FCNT_EVT G23V%d", v)
	case 30:
		return fmt.Sprintf("AI G30V%d", v)
	case 31:
		return fmt.Sprintf("FAI G31V%d", v)
	case 32:
		return fmt.Sprintf("AI_EVT G32V%d", v)
	case 33:
		return fmt.Sprintf("FAI_EVT G33V%d", v)
	case 40:
		return fmt.Sprintf("AO G40V%d", v)
	case 41:
		return fmt.Sprintf("AOB G41V%d", v)
	case 50:
		return fmt.Sprintf("TIME G50V%d", v)
	case 52:
		return fmt.Sprintf("DELAY G52V%d", v)
	case 60:
		return fmt.Sprintf("CLASS%d G60V%d", v-1, v)
	case 80:
		return fmt.Sprintf("IIN G80V%d", v)
	default:
		return fmt.Sprintf("G%dV%d", g, v)
	}
}
