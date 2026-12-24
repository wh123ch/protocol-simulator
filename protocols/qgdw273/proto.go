// Package qgdw273 implements the Q/GDW 273-2009 Appendix A master-substation
// protection fault information communication protocol over TCP (port 2404).
package qgdw273

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"time"
)

const (
	ProtocolID           = "qgdw273"
	DefaultPort          = 2404
	ServerConfigFileName = "qgdw273-server.json"
	DefaultFilesDirName  = "qgdw273-files"

	StartByte   byte = 0x68
	MaxFrameLen      = 2048
	MinAPDULen       = 4
	MaxAPDULen       = 2045 // 2048 - 1 (start) - 2 (length)
	MaxASDULen       = 2041 // 2045 - 4 (control field)
	SeqMod           = 32768
)

// U-frame control byte 0 masks/values (Table A.60).
const (
	UStartDTAct byte = 0x07
	UStartDTCon byte = 0x0B
	UStopDTAct  byte = 0x13
	UStopDTCon  byte = 0x23
	UTestFRAct  byte = 0x43
	UTestFRCon  byte = 0x83
)

// ASDU Type IDs (Tables A.5, A.6, A.7-A.57).
const (
	TypASDU1   byte = 0x01 // M_TM_TA_3: alerts/self-check/binary change/comm/run status
	TypASDU2   byte = 0x02 // M_TMR_TA_3: protection action event
	TypASDU4   byte = 0x04 // M_TME_TA_3: fault distance value
	TypASDU6   byte = 0x06 // C_SYN_TA_3: broadcast time synchronization (M->S)
	TypASDU7   byte = 0x07 // C_IGI_NA_3: general interrogation (M->S)
	TypASDU8   byte = 0x08 // M_TGI_NA_3: end of general interrogation (S->M)
	TypASDU10  byte = 0x0A // M_GD_NA_3 / C_GD_NA_3: generic data (read resp, write cmd/resp, fault qty)
	TypASDU11  byte = 0x0B // Generic directory of single entry (S->M)
	TypASDU12  byte = 0x0C // Brief disturbance report (S->M)
	TypASDU13  byte = 0x0D // Summon disturbance file (M->S)
	TypASDU14  byte = 0x0E // Disturbance file data chunk (S->M)
	TypASDU15  byte = 0x0F // Summon disturbance file list (M->S)
	TypASDU16  byte = 0x10 // Disturbance file list resp (S->M; note PDF Table A.43 typo prints 11H)
	TypASDU17  byte = 0x11 // Summon device fault history (M->S)
	TypASDU18  byte = 0x12 // Device fault history resp (S->M)
	TypASDU21  byte = 0x15 // C_GC_NA_3: generic read command (M->S)
	TypASDU42  byte = 0x2A // M_DP_NA_3: double-point status list (S->M)
	TypASDU101 byte = 0x65 // Summon general file list (M->S)
	TypASDU102 byte = 0x66 // General file list resp (S->M)
	TypASDU103 byte = 0x67 // Summon general file (M->S)
	TypASDU104 byte = 0x68 // General file data chunk (S->M)
	TypASDU105 byte = 0x69 // Fault archive report notification (S->M)
)

// Cause of Transmission (COT) values.
const (
	COTSpontaneous   byte = 0x01 // 自发/突发
	COTTestMode      byte = 0x07 // 检修/测试模式 (A.3.3.2(4))
	COTTimeSync      byte = 0x08 // 广播对时
	COTGI            byte = 0x09 // 总召唤
	COTGIEnd         byte = 0x0A // 总召唤结束
	COTHistory       byte = 0x14 // 20: 召唤故障历史
	COTGenWriteCmd   byte = 0x28 // 40: 通用分类写命令 / 执行确认 (表 A.33/A.35/A.36)
	COTGenWriteNeg   byte = 0x29 // 41: 通用分类写命令否定确认
	COTGenRead       byte = 0x2A // 42: 通用分类读命令/应答
	COTGenNoData     byte = 0x2B // 43: 无所请求数据 (表 A.4)
	COTGenWriteCon   byte = 0x2C // 44: 通用分类写确认 (表 A.34)
	COTFileList      byte = 0x2D // 45: 召唤/应答文件列表
	COTFileData      byte = 0x2E // 46: 召唤/应答文件内容
	COTCancel        byte = 0xFC // 252: 取消操作 (A.5.10)
)

// Function Types (FUN).
const (
	FUNSubstation   byte = 0x00 // 子站自身 (配置改变 INF=1)
	FUNFileList     byte = 0xA2 // 162: 录波/通用文件列表
	FUNFileData     byte = 0xA3 // 163: 录波/通用文件传输
	FUNRunStatus    byte = 0xFB // 251: 装置运行状态 (检修/正常)
	FUNSettingChg   byte = 0xFC // 252: 装置定值变化
	FUNCommStatus   byte = 0xFD // 253: 装置通信状态
	FUNGeneric      byte = 0xFE // 254: 通用分类服务
	FUNGlobal       byte = 0xFF // 255: 全局
)

// Information Numbers (INF) for generic & file services.
const (
	INFConfigChange  byte = 0x01 // FUN=0, INF=1: 配置改变
	INFDistLocal     byte = 0x00 // 本地录波/一般文件
	INFDistSimple    byte = 0x01 // 本地简化录波
	INFDistDevice    byte = 0x02 // 直接从装置获取
	INFReadGroupDirs byte = 0xF0 // 读全部组标题
	INFReadGroupAll  byte = 0xF1 // 读一组全部条目
	INFReadEntryDir  byte = 0xF3 // 读单条目全部目录
	INFReadEntryOne  byte = 0xF4 // 读单条目值/属性/描述
	INFWritePrepare  byte = 0xF9 // 带确认的写条目 (预置)
	INFWriteExecute  byte = 0xFA // 带执行的写条目 (执行)
)

// Kind of Description (KOD).
const (
	KODAll       byte = 0x00 // 全部目录
	KODActual    byte = 0x01 // 实际值
	KODDesc      byte = 0x0A // 10: 描述
	KODAttr      byte = 0x67 // 103: 属性结构 (Q/GDW 273 扩展)
	KODDBActual  byte = 0xA8 // 168: 从子站数据库取定值实际值 (表 A.31 扩展)
)

// Generic Data Description (GDD) DataTypes.
const (
	DTOs8ASCII byte = 1  // OS8ASCII 字符串
	DTUI       byte = 3  // 无符号整数 (LE)
	DTI        byte = 4  // 有符号整数 (LE)
	DTR3223    byte = 7  // IEEE 754 float32 (LE)
	DTBinTime  byte = 14 // 二进制时间 CP56Time2a
	DTFailCode byte = 22 // 通用分类失败回答码 (表 A.4)
	DTStruct   byte = 23 // 数据结构 (嵌套 GDD+GID)
)

// APCIFrameKind distinguishes I/S/U frames.
type APCIFrameKind string

const (
	FrameI APCIFrameKind = "I"
	FrameS APCIFrameKind = "S"
	FrameU APCIFrameKind = "U"
)

// APDU represents a decoded Q/GDW 273-2009 APDU frame.
type APDU struct {
	Kind APCIFrameKind
	NS   uint16
	NR   uint16
	UCtl byte
	ASDU []byte
	Raw  []byte
}

// ASDUAddr encodes Table A.3 (low byte: settingGroup[7:3] | cpuNo[2:0], high byte: devAddr).
type ASDUAddr struct {
	DevAddr      byte
	CPUNo        byte
	SettingGroup byte
}

// Encode encodes ASDUAddr into 2 wire bytes [low, high].
func (a ASDUAddr) Encode() (byte, byte) {
	lo := ((a.SettingGroup & 0x1F) << 3) | (a.CPUNo & 0x07)
	return lo, a.DevAddr
}

// DecodeASDUAddr decodes 2 wire bytes [low, high] into ASDUAddr.
func DecodeASDUAddr(lo, hi byte) ASDUAddr {
	return ASDUAddr{
		DevAddr:      hi,
		CPUNo:        lo & 0x07,
		SettingGroup: (lo >> 3) & 0x1F,
	}
}

func (a ASDUAddr) String() string {
	return fmt.Sprintf("装置=%d/CPU=%d/定值区=%d", a.DevAddr, a.CPUNo, a.SettingGroup)
}

// ReadAPDU reads one Q/GDW 273-2009 APDU frame from r.
// Strictly enforces start char 0x68, 13-bit LE length (high 5 bits zero), and max 2048B.
func ReadAPDU(r io.Reader) ([]byte, error) {
	hdr := make([]byte, 3)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return nil, err
	}
	if hdr[0] != StartByte {
		return nil, fmt.Errorf("起始字节非法: 0x%02X (期望 0x68)", hdr[0])
	}
	if hdr[2]&0xF8 != 0 {
		return nil, fmt.Errorf("长度高字节保留位非零: 0x%02X (高5位必须为0)", hdr[2])
	}
	apduLen := int(hdr[1]) | (int(hdr[2]&0x07) << 8)
	if apduLen < MinAPDULen || apduLen > MaxAPDULen {
		return nil, fmt.Errorf("APDU 长度越界: %d (规范范围 %d~%d)", apduLen, MinAPDULen, MaxAPDULen)
	}
	raw := make([]byte, 3+apduLen)
	copy(raw[:3], hdr)
	if _, err := io.ReadFull(r, raw[3:]); err != nil {
		return nil, err
	}
	return raw, nil
}

// EncodeAPDU wraps a 4-byte control field and optional ASDU in 0x68 + 13-bit LE length.
func EncodeAPDU(ctrl [4]byte, asdu []byte) ([]byte, error) {
	apduLen := 4 + len(asdu)
	if apduLen > MaxAPDULen {
		return nil, fmt.Errorf("ASDU 超出单帧上限: %d > %d 字节", len(asdu), MaxASDULen)
	}
	raw := make([]byte, 3+apduLen)
	raw[0] = StartByte
	raw[1] = byte(apduLen & 0xFF)
	raw[2] = byte((apduLen >> 8) & 0x07)
	copy(raw[3:7], ctrl[:])
	if len(asdu) > 0 {
		copy(raw[7:], asdu)
	}
	return raw, nil
}

// EncodeUFrame builds a U-format APDU.
func EncodeUFrame(ctl byte) []byte {
	raw, _ := EncodeAPDU([4]byte{ctl, 0, 0, 0}, nil)
	return raw
}

// EncodeSFrame builds an S-format APDU carrying receive sequence nr.
func EncodeSFrame(nr uint16) []byte {
	nr &= 0x7FFF
	ctrl := [4]byte{0x01, 0x00, byte((nr << 1) & 0xFE), byte((nr >> 7) & 0xFF)}
	raw, _ := EncodeAPDU(ctrl, nil)
	return raw
}

// EncodeIFrame builds an I-format APDU carrying ns, nr and asdu.
func EncodeIFrame(ns, nr uint16, asdu []byte) ([]byte, error) {
	ns &= 0x7FFF
	nr &= 0x7FFF
	ctrl := [4]byte{
		byte((ns << 1) & 0xFE),
		byte((ns >> 7) & 0xFF),
		byte((nr << 1) & 0xFE),
		byte((nr >> 7) & 0xFF),
	}
	return EncodeAPDU(ctrl, asdu)
}

// DecodeAPDU parses a raw APDU frame.
func DecodeAPDU(raw []byte) (APDU, error) {
	if len(raw) < 7 {
		return APDU{}, fmt.Errorf("报文过短: %d 字节 (最小 7 字节)", len(raw))
	}
	if raw[0] != StartByte {
		return APDU{}, fmt.Errorf("起始字节非法: 0x%02X (期望 0x68)", raw[0])
	}
	if raw[2]&0xF8 != 0 {
		return APDU{}, fmt.Errorf("长度高字节保留位非零: 0x%02X", raw[2])
	}
	apduLen := int(raw[1]) | (int(raw[2]&0x07) << 8)
	if apduLen < MinAPDULen || apduLen > MaxAPDULen {
		return APDU{}, fmt.Errorf("APDU 长度越界: %d", apduLen)
	}
	if len(raw) != 3+apduLen {
		return APDU{}, fmt.Errorf("帧长不匹配: 实际 %d 字节, 期望 %d 字节", len(raw), 3+apduLen)
	}
	c0, c1, c2, c3 := raw[3], raw[4], raw[5], raw[6]
	out := APDU{Raw: raw}
	switch {
	case c0&0x01 == 0:
		out.Kind = FrameI
		out.NS = uint16(c0>>1) | (uint16(c1) << 7)
		out.NR = uint16(c2>>1) | (uint16(c3) << 7)
		out.ASDU = raw[7:]
	case c0&0x03 == 0x01:
		if apduLen != 4 {
			return APDU{}, fmt.Errorf("S 帧 APDU 长度必须为 4, 实际 %d", apduLen)
		}
		out.Kind = FrameS
		out.NR = uint16(c2>>1) | (uint16(c3) << 7)
	default:
		if apduLen != 4 {
			return APDU{}, fmt.Errorf("U 帧 APDU 长度必须为 4, 实际 %d", apduLen)
		}
		out.Kind = FrameU
		out.UCtl = c0
	}
	return out, nil
}

// SeqDiff returns (b - a) mod 32768.
func SeqDiff(a, b uint16) uint16 {
	return (b - a) & 0x7FFF
}

// EncodeCP56Time2a encodes t into 7-byte CP56Time2a (Table A.18).
func EncodeCP56Time2a(t time.Time) [7]byte {
	var b [7]byte
	if t.IsZero() {
		return b
	}
	ms := t.Second()*1000 + t.Nanosecond()/1e6
	binary.LittleEndian.PutUint16(b[0:2], uint16(ms))
	b[2] = byte(t.Minute() & 0x3F)
	b[3] = byte(t.Hour() & 0x1F)
	dow := int(t.Weekday())
	if dow == 0 {
		dow = 7 // Sunday = 7 per IEC 60870-5-4
	}
	b[4] = byte((dow<<5)&0xE0) | byte(t.Day()&0x1F)
	b[5] = byte(int(t.Month()) & 0x0F)
	yy := t.Year()
	if yy >= 2000 && yy <= 2069 {
		yy -= 2000
	} else if yy >= 1970 && yy <= 1999 {
		yy -= 1900
	} else {
		yy = yy % 100
		if yy < 0 {
			yy = 0
		}
	}
	b[6] = byte(yy & 0x7F)
	return b
}

// DecodeCP56Time2a decodes 7-byte CP56Time2a (Table A.18). Returns zero time if all zeros.
func DecodeCP56Time2a(b []byte) (time.Time, bool, bool) {
	if len(b) < 7 {
		return time.Time{}, true, false
	}
	allZero := true
	for i := 0; i < 7; i++ {
		if b[i] != 0 {
			allZero = false
			break
		}
	}
	if allZero {
		return time.Time{}, false, false
	}
	ms := int(binary.LittleEndian.Uint16(b[0:2]))
	invalid := (b[2] & 0x80) != 0
	minute := int(b[2] & 0x3F)
	su := (b[3] & 0x80) != 0
	hour := int(b[3] & 0x1F)
	day := int(b[4] & 0x1F)
	month := int(b[5] & 0x0F)
	yy := int(b[6] & 0x7F)
	year := 2000 + yy
	if yy >= 70 {
		year = 1900 + yy
	}
	if month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || ms > 59999 {
		return time.Time{}, true, su
	}
	sec := ms / 1000
	nsec := (ms % 1000) * 1e6
	return time.Date(year, time.Month(month), day, hour, minute, sec, nsec, time.Local), invalid, su
}

func formatCP56(b []byte) string {
	t, inv, _ := DecodeCP56Time2a(b)
	if t.IsZero() {
		if inv {
			return "非法时标"
		}
		return "0 (未指定)"
	}
	s := t.Format("2006-01-02 15:04:05.000")
	if inv {
		s += " [IV无效]"
	}
	return s
}

func putFixedStr(dst []byte, s string) {
	for i := range dst {
		dst[i] = 0
	}
	copy(dst, []byte(s))
}

func getFixedStr(src []byte) string {
	end := len(src)
	for i, b := range src {
		if b == 0 {
			end = i
			break
		}
	}
	return string(src[:end])
}

// matchWildcard matches pattern containing '*' and '?' (Table A.49) case-insensitively.
func matchWildcard(pattern, name string) bool {
	p := strings.ToLower(strings.TrimSpace(pattern))
	if p == "" || p == "*" {
		return true
	}
	s := strings.ToLower(strings.TrimSpace(name))
	pr, sr := []rune(p), []rune(s)
	pi, si, star, match := 0, 0, -1, 0
	for si < len(sr) {
		if pi < len(pr) && (pr[pi] == '?' || pr[pi] == sr[si]) {
			pi++
			si++
		} else if pi < len(pr) && pr[pi] == '*' {
			star = pi
			match = si
			pi++
		} else if star != -1 {
			pi = star + 1
			match++
			si = match
		} else {
			return false
		}
	}
	for pi < len(pr) && pr[pi] == '*' {
		pi++
	}
	return pi == len(pr)
}

// GenericItem represents one GIN/KOD/GDD/GID entry in ASDU10/ASDU11.
type GenericItem struct {
	Group    byte   `json:"group"`
	Entry    byte   `json:"entry"`
	KOD      byte   `json:"kod"`
	DataType byte   `json:"dataType"`
	DataSize byte   `json:"dataSize"`
	DataNum  byte   `json:"dataNum"`
	GID      []byte `json:"-"`
	Value    any    `json:"value,omitempty"`
}

func (it GenericItem) encode() []byte {
	size := it.DataSize
	if size == 0 && len(it.GID) > 0 && len(it.GID) <= 255 {
		size = byte(len(it.GID))
	}
	num := it.DataNum
	if num == 0 {
		num = 1
	}
	out := make([]byte, 0, 6+len(it.GID))
	out = append(out, it.Group, it.Entry, it.KOD, it.DataType, size, num)
	out = append(out, it.GID...)
	return out
}

func (it GenericItem) encodeDirOnly() []byte {
	size := it.DataSize
	if size == 0 && len(it.GID) > 0 && len(it.GID) <= 255 {
		size = byte(len(it.GID))
	}
	num := it.DataNum
	if num == 0 {
		num = 1
	}
	out := make([]byte, 0, 4+len(it.GID))
	out = append(out, it.KOD, it.DataType, size, num)
	out = append(out, it.GID...)
	return out
}

// encodeNestedGDD encodes a child element inside a DataType=23 structure.
func encodeNestedGDD(dt byte, gid []byte) []byte {
	out := make([]byte, 0, 3+len(gid))
	out = append(out, dt, byte(len(gid)), 1)
	out = append(out, gid...)
	return out
}

func encodeUI(v uint32, size int) []byte {
	switch size {
	case 1:
		return []byte{byte(v)}
	case 2:
		b := make([]byte, 2)
		binary.LittleEndian.PutUint16(b, uint16(v))
		return b
	default:
		b := make([]byte, 4)
		binary.LittleEndian.PutUint32(b, v)
		return b
	}
}

func encodeF32(v float32) []byte {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, math.Float32bits(v))
	return b
}

func decodeGIDValue(dt byte, size byte, gid []byte) any {
	switch dt {
	case DTOs8ASCII:
		return strings.TrimRight(string(gid), "\x00")
	case DTUI:
		switch len(gid) {
		case 1:
			return uint32(gid[0])
		case 2:
			return uint32(binary.LittleEndian.Uint16(gid))
		case 4:
			return binary.LittleEndian.Uint32(gid)
		default:
			return fmt.Sprintf("%X", gid)
		}
	case DTI:
		switch len(gid) {
		case 1:
			return int32(int8(gid[0]))
		case 2:
			return int32(int16(binary.LittleEndian.Uint16(gid)))
		case 4:
			return int32(binary.LittleEndian.Uint32(gid))
		default:
			return fmt.Sprintf("%X", gid)
		}
	case DTR3223:
		if len(gid) >= 4 {
			return math.Float32frombits(binary.LittleEndian.Uint32(gid[:4]))
		}
		return float32(0)
	case DTBinTime:
		if len(gid) >= 14 {
			return formatCP56(gid[:7]) + " / 接收:" + formatCP56(gid[7:14])
		}
		if len(gid) >= 7 {
			return formatCP56(gid[:7])
		}
		return fmt.Sprintf("%X", gid)
	case DTFailCode:
		if len(gid) > 0 {
			if gid[0] == 2 {
				return "2 (无所请求的数据)"
			}
			return fmt.Sprintf("%d (失败码)", gid[0])
		}
		return "失败"
	case DTStruct:
		return decodeNestedStruct(gid)
	default:
		return fmt.Sprintf("DT=%d Size=%d Hex=%X", dt, size, gid)
	}
}

func decodeNestedStruct(data []byte) []map[string]any {
	var out []map[string]any
	pos := 0
	for pos+3 <= len(data) {
		dt, sz, num := data[pos], int(data[pos+1]), int(data[pos+2]&0x7F)
		pos += 3
		n := sz * num
		if num == 0 {
			n = sz
		}
		if pos+n > len(data) {
			break
		}
		sub := data[pos : pos+n]
		pos += n
		out = append(out, map[string]any{
			"dt":    dt,
			"size":  sz,
			"value": decodeGIDValue(dt, byte(sz), sub),
		})
	}
	return out
}

func parseASDU10Items(asdu []byte) (rii byte, ngd byte, cont bool, items []GenericItem, err error) {
	if len(asdu) < 9 {
		return 0, 0, false, nil, errors.New("ASDU10 过短")
	}
	rii = asdu[7]
	rawNGD := asdu[8]
	cont = (rawNGD & 0x80) != 0
	count := int(rawNGD & 0x3F)
	ngd = byte(count)
	pos := 9
	for i := 0; i < count; i++ {
		if pos+6 > len(asdu) {
			return rii, ngd, cont, items, fmt.Errorf("ASDU10 第 %d 项头越界", i+1)
		}
		it := GenericItem{
			Group:    asdu[pos],
			Entry:    asdu[pos+1],
			KOD:      asdu[pos+2],
			DataType: asdu[pos+3],
			DataSize: asdu[pos+4],
			DataNum:  asdu[pos+5],
		}
		pos += 6
		num := int(it.DataNum & 0x7F)
		if num == 0 {
			num = 1
		}
		total := int(it.DataSize) * num
		if it.DataType == DTStruct {
			// Per Table A.68/A.70/A.72, DataSize carries total nested byte length.
			total = int(it.DataSize)
		}
		if pos+total > len(asdu) {
			return rii, ngd, cont, items, fmt.Errorf("ASDU10 第 %d 项数据越界 (需 %d, 剩 %d)", i+1, total, len(asdu)-pos)
		}
		it.GID = append([]byte(nil), asdu[pos:pos+total]...)
		it.Value = decodeGIDValue(it.DataType, it.DataSize, it.GID)
		pos += total
		items = append(items, it)
	}
	return rii, ngd, cont, items, nil
}

func buildASDU10Frames(addr ASDUAddr, cot, inf, rii byte, items []GenericItem) [][]byte {
	lo, hi := addr.Encode()
	if len(items) == 0 {
		asdu := []byte{TypASDU10, 0x81, cot, lo, hi, FUNGeneric, inf, rii, 0x00}
		return [][]byte{asdu}
	}
	const hdrLen = 9
	maxPayload := MaxASDULen - hdrLen
	var frames [][]byte
	idx := 0
	for idx < len(items) {
		var chunk []byte
		count := 0
		for idx < len(items) && count < 63 {
			enc := items[idx].encode()
			if len(enc) > maxPayload {
				enc = enc[:maxPayload]
			}
			if count > 0 && len(chunk)+len(enc) > maxPayload {
				break
			}
			chunk = append(chunk, enc...)
			idx++
			count++
		}
		ngd := byte(count)
		if idx < len(items) {
			ngd |= 0x80 // CONT bit per A.5.1.2
		}
		asdu := make([]byte, 0, hdrLen+len(chunk))
		asdu = append(asdu, TypASDU10, 0x81, cot, lo, hi, FUNGeneric, inf, rii, ngd)
		asdu = append(asdu, chunk...)
		frames = append(frames, asdu)
	}
	return frames
}

// BuildNoDataASDU10 builds Table A.4 response (COT=43, DataType=22, GID=2).
func BuildNoDataASDU10(addr ASDUAddr, rii, group, entry, kod byte) []byte {
	lo, hi := addr.Encode()
	return []byte{
		TypASDU10, 0x81, COTGenNoData, lo, hi,
		FUNGeneric, INFReadGroupAll, rii, 1,
		group, entry, kod,
		DTFailCode, 1, 1, 2,
	}
}

// BuildASDU11 builds single-entry generic directory response (Table A.14).
func BuildASDU11(addr ASDUAddr, rii, group, entry byte, items []GenericItem) []byte {
	lo, hi := addr.Encode()
	out := make([]byte, 0, 11+len(items)*16)
	out = append(out, TypASDU11, 0x81, COTGenRead, lo, hi, FUNGeneric, INFReadEntryDir, rii, group, entry, byte(len(items)&0x3F))
	for _, it := range items {
		out = append(out, it.encodeDirOnly()...)
	}
	return out
}

// BuildASDU21 builds generic read command (Tables A.7, A.9, A.11, A.13, A.15, A.27, A.29, A.31).
func BuildASDU21(addr ASDUAddr, cot, inf, rii, group, entry, kod byte) []byte {
	lo, hi := addr.Encode()
	if inf == INFReadGroupDirs {
		return []byte{TypASDU21, 0x81, cot, lo, hi, FUNGeneric, inf, rii, 0x00}
	}
	return []byte{TypASDU21, 0x81, cot, lo, hi, FUNGeneric, inf, rii, 0x01, group, entry, kod}
}

// BuildASDU1 builds Table A.19 alert/self-check/binary change/status frame.
func BuildASDU1(addr ASDUAddr, cot, fun, inf, dpi byte, eventTime, recvTime time.Time, sin byte) []byte {
	lo, hi := addr.Encode()
	et := EncodeCP56Time2a(eventTime)
	rt := EncodeCP56Time2a(recvTime)
	asdu := make([]byte, 0, 23)
	asdu = append(asdu, TypASDU1, 0x81, cot, lo, hi, fun, inf, dpi)
	asdu = append(asdu, et[:]...)
	asdu = append(asdu, rt[:]...)
	asdu = append(asdu, sin)
	return asdu
}

// BuildASDU2 builds Table A.20 protection action event frame.
func BuildASDU2(addr ASDUAddr, cot, fun, inf, dpi byte, retMs, fan uint16, eventTime, recvTime time.Time, sin byte) []byte {
	lo, hi := addr.Encode()
	et := EncodeCP56Time2a(eventTime)
	rt := EncodeCP56Time2a(recvTime)
	asdu := make([]byte, 0, 27)
	asdu = append(asdu, TypASDU2, 0x81, cot, lo, hi, fun, inf, dpi)
	b := make([]byte, 4)
	binary.LittleEndian.PutUint16(b[0:2], retMs)
	binary.LittleEndian.PutUint16(b[2:4], fan)
	asdu = append(asdu, b...)
	asdu = append(asdu, et[:]...)
	asdu = append(asdu, rt[:]...)
	asdu = append(asdu, sin)
	return asdu
}

// BuildASDU4 builds fault location frame (M_TME_TA_3, Table A.6).
func BuildASDU4(addr ASDUAddr, cot, fun, inf byte, scl float32, retMs, fan uint16, eventTime time.Time, sin byte) []byte {
	lo, hi := addr.Encode()
	et := EncodeCP56Time2a(eventTime)
	asdu := make([]byte, 0, 23)
	asdu = append(asdu, TypASDU4, 0x81, cot, lo, hi, fun, inf)
	asdu = append(asdu, encodeF32(scl)...)
	b := make([]byte, 4)
	binary.LittleEndian.PutUint16(b[0:2], retMs)
	binary.LittleEndian.PutUint16(b[2:4], fan)
	asdu = append(asdu, b...)
	asdu = append(asdu, et[:]...)
	asdu = append(asdu, sin)
	return asdu
}

// BuildASDU6 builds Table A.17 broadcast time sync command.
func BuildASDU6(t time.Time) []byte {
	ts := EncodeCP56Time2a(t)
	asdu := make([]byte, 0, 14)
	asdu = append(asdu, TypASDU6, 0x81, COTTimeSync, 0x00, 0xFF, FUNGlobal, 0x00)
	asdu = append(asdu, ts[:]...)
	return asdu
}

// BuildASDU7 builds Table A.37 general interrogation command.
func BuildASDU7(devAddr, scn byte) []byte {
	return []byte{TypASDU7, 0x81, COTGI, 0x00, devAddr, FUNGlobal, 0x00, scn}
}

// BuildASDU8 builds Table A.39 end-of-GI frame.
func BuildASDU8(devAddr, scn byte) []byte {
	return []byte{TypASDU8, 0x81, COTGIEnd, 0x00, devAddr, FUNGlobal, 0x00, scn}
}

// DPIItem represents one entry inside ASDU42.
type DPIItem struct {
	FUN byte `json:"fun"`
	INF byte `json:"inf"`
	DPI byte `json:"dpi"`
}

// BuildASDU42Frames packs DPI items into one or more ASDU42 frames (Table A.38).
func BuildASDU42Frames(addr ASDUAddr, items []DPIItem, scn byte) [][]byte {
	lo, hi := addr.Encode()
	maxItems := (MaxASDULen - 6) / 3
	if maxItems > 127 {
		maxItems = 127
	}
	if len(items) == 0 {
		return nil
	}
	var frames [][]byte
	for i := 0; i < len(items); i += maxItems {
		end := i + maxItems
		if end > len(items) {
			end = len(items)
		}
		chunk := items[i:end]
		asdu := make([]byte, 0, 6+len(chunk)*3)
		asdu = append(asdu, TypASDU42, byte(len(chunk)&0x7F), COTGI, lo, hi)
		for _, it := range chunk {
			asdu = append(asdu, it.FUN, it.INF, it.DPI)
		}
		asdu = append(asdu, scn)
		frames = append(frames, asdu)
	}
	return frames
}

// DisturbanceReport holds Table A.22 fields for ASDU12.
type DisturbanceReport struct {
	DevAddr       byte       `json:"devAddr"`
	FUN           byte       `json:"fun"`
	INF           byte       `json:"inf"`
	FPT           byte       `json:"fpt"`
	JPT           byte       `json:"jpt"`
	SCL           float32    `json:"scl"`
	RecloseDPI    byte       `json:"recloseDpi"`
	RecloseTimeMs uint16     `json:"recloseTimeMs"`
	Phasors       [24]float32 `json:"phasors"` // 12 complex values: (amp, angle) pairs -> 96B
	FaultTime     time.Time  `json:"faultTime"`
	WaveFileName  string     `json:"waveFileName"`
	BayName       string     `json:"bayName"`
	RecvTime      time.Time  `json:"recvTime"`
}

// BuildASDU12 encodes a Table A.22 brief disturbance report.
func BuildASDU12(r DisturbanceReport, cot byte) []byte {
	lo, hi := (ASDUAddr{DevAddr: r.DevAddr}).Encode()
	asdu := make([]byte, 0, 233)
	asdu = append(asdu, TypASDU12, 0x81, cot, lo, hi, r.FUN, r.INF, r.FPT, r.JPT)
	asdu = append(asdu, encodeF32(r.SCL)...)
	rc := make([]byte, 2)
	binary.LittleEndian.PutUint16(rc, r.RecloseTimeMs)
	asdu = append(asdu, r.RecloseDPI, rc[0], rc[1])
	for _, f := range r.Phasors {
		asdu = append(asdu, encodeF32(f)...)
	}
	ft := EncodeCP56Time2a(r.FaultTime)
	asdu = append(asdu, ft[:]...)
	var fname [64]byte
	putFixedStr(fname[:], r.WaveFileName)
	asdu = append(asdu, fname[:]...)
	var bname [40]byte
	putFixedStr(bname[:], r.BayName)
	asdu = append(asdu, bname[:]...)
	rt := EncodeCP56Time2a(r.RecvTime)
	asdu = append(asdu, rt[:]...)
	return asdu
}

// DistFileEntry represents one item in ASDU16 (Table A.43).
type DistFileEntry struct {
	FileName     string    `json:"fileName"`
	FaultTime    time.Time `json:"faultTime"`
	FileSize     uint32    `json:"fileSize"`
	DeviceFileNo uint32    `json:"deviceFileNo"`
	FaultSummary string    `json:"faultSummary"`
}

const distFileEntrySize = 64 + 7 + 4 + 4 + 50 // 129B

// BuildASDU15 builds Table A.42 summon disturbance file list command.
func BuildASDU15(cot, inf, rii byte, startTime, endTime time.Time) []byte {
	st := EncodeCP56Time2a(startTime)
	et := EncodeCP56Time2a(endTime)
	out := make([]byte, 0, 22)
	out = append(out, TypASDU15, 0x81, cot, 0x00, 0x00, FUNFileList, inf, rii)
	out = append(out, st[:]...)
	out = append(out, et[:]...)
	return out
}

// BuildASDU16Frames packs disturbance file list into one or more ASDU16 (0x10) frames.
func BuildASDU16Frames(inf, rii byte, startTime, endTime time.Time, entries []DistFileEntry) [][]byte {
	st := EncodeCP56Time2a(startTime)
	et := EncodeCP56Time2a(endTime)
	const hdrLen = 25 // 8 + 1(endFlag) + 2(fileNum) + 7 + 7
	maxItems := (MaxASDULen - hdrLen) / distFileEntrySize
	if maxItems < 1 {
		maxItems = 1
	}
	if len(entries) == 0 {
		out := make([]byte, 0, hdrLen)
		out = append(out, TypASDU16, 0x81, COTFileList, 0x00, 0x00, FUNFileList, inf, rii, 0, 0, 0)
		out = append(out, st[:]...)
		out = append(out, et[:]...)
		return [][]byte{out}
	}
	var frames [][]byte
	for i := 0; i < len(entries); i += maxItems {
		end := i + maxItems
		endFlag := byte(1)
		if end >= len(entries) {
			end = len(entries)
			endFlag = 0
		}
		chunk := entries[i:end]
		out := make([]byte, 0, hdrLen+len(chunk)*distFileEntrySize)
		var fn [2]byte
		binary.LittleEndian.PutUint16(fn[:], uint16(len(chunk)))
		out = append(out, TypASDU16, 0x81, COTFileList, 0x00, 0x00, FUNFileList, inf, rii, endFlag, fn[0], fn[1])
		out = append(out, st[:]...)
		out = append(out, et[:]...)
		for _, e := range chunk {
			var rec [distFileEntrySize]byte
			putFixedStr(rec[0:64], e.FileName)
			ft := EncodeCP56Time2a(e.FaultTime)
			copy(rec[64:71], ft[:])
			binary.LittleEndian.PutUint32(rec[71:75], e.FileSize)
			binary.LittleEndian.PutUint32(rec[75:79], e.DeviceFileNo)
			putFixedStr(rec[79:129], e.FaultSummary)
			out = append(out, rec[:]...)
		}
		frames = append(frames, out)
	}
	return frames
}

// BuildASDU13 builds Table A.44 summon disturbance file command.
func BuildASDU13(cot, inf, rii byte, fileName string, startPos, devFileNo uint32) []byte {
	out := make([]byte, 8+64+8)
	out[0], out[1], out[2] = TypASDU13, 0x81, cot
	out[3], out[4] = 0x00, 0x00
	out[5], out[6], out[7] = FUNFileData, inf, rii
	putFixedStr(out[8:72], fileName)
	binary.LittleEndian.PutUint32(out[72:76], startPos)
	binary.LittleEndian.PutUint32(out[76:80], devFileNo)
	return out
}

// DistSubFile holds one extension component in a Table A.46 bundle.
type DistSubFile struct {
	Ext  string
	Data []byte
}

// PackDisturbanceBundle packs Table A.46 file data structure (64B name + 7B time + 2B count + entries).
func PackDisturbanceBundle(baseName string, faultTime time.Time, parts []DistSubFile) []byte {
	total := 64 + 7 + 2
	for _, p := range parts {
		total += 10 + 4 + len(p.Data)
	}
	out := make([]byte, 0, total)
	var name [64]byte
	putFixedStr(name[:], baseName)
	out = append(out, name[:]...)
	ft := EncodeCP56Time2a(faultTime)
	out = append(out, ft[:]...)
	var cnt [2]byte
	binary.LittleEndian.PutUint16(cnt[:], uint16(len(parts)))
	out = append(out, cnt[:]...)
	for _, p := range parts {
		var ext [10]byte
		putFixedStr(ext[:], p.Ext)
		out = append(out, ext[:]...)
		var sz [4]byte
		binary.LittleEndian.PutUint32(sz[:], uint32(len(p.Data)))
		out = append(out, sz[:]...)
		out = append(out, p.Data...)
	}
	return out
}

// UnpackDisturbanceBundle unpacks Table A.46 bundle into baseName, faultTime, and sub-files.
func UnpackDisturbanceBundle(buf []byte) (string, time.Time, []DistSubFile, error) {
	if len(buf) < 73 {
		return "", time.Time{}, nil, errors.New("录波打包数据过短")
	}
	baseName := getFixedStr(buf[0:64])
	ft, _, _ := DecodeCP56Time2a(buf[64:71])
	count := int(binary.LittleEndian.Uint16(buf[71:73]))
	pos := 73
	parts := make([]DistSubFile, 0, count)
	for i := 0; i < count; i++ {
		if pos+14 > len(buf) {
			return "", time.Time{}, nil, fmt.Errorf("录波第 %d 个子文件头越界", i+1)
		}
		ext := getFixedStr(buf[pos : pos+10])
		sz := int(binary.LittleEndian.Uint32(buf[pos+10 : pos+14]))
		pos += 14
		if sz < 0 || pos+sz > len(buf) {
			return "", time.Time{}, nil, fmt.Errorf("录波子文件 %s 数据越界 (需 %d, 剩 %d)", ext, sz, len(buf)-pos)
		}
		parts = append(parts, DistSubFile{Ext: ext, Data: append([]byte(nil), buf[pos:pos+sz]...)})
		pos += sz
	}
	return baseName, ft, parts, nil
}

// BuildASDU14Frames splits a Table A.46 bundle starting at startPos into ASDU14 frames.
func BuildASDU14Frames(inf, rii byte, bundle []byte, startPos uint32) [][]byte {
	const hdrLen = 13 // 8 + 1(endFlag) + 4(startPos)
	maxChunk := MaxASDULen - hdrLen
	if int(startPos) >= len(bundle) {
		out := make([]byte, hdrLen)
		out[0], out[1], out[2] = TypASDU14, 0x81, COTFileData
		out[5], out[6], out[7] = FUNFileData, inf, rii
		out[8] = 0
		binary.LittleEndian.PutUint32(out[9:13], startPos)
		return [][]byte{out}
	}
	var frames [][]byte
	for off := int(startPos); off < len(bundle); off += maxChunk {
		end := off + maxChunk
		endFlag := byte(1)
		if end >= len(bundle) {
			end = len(bundle)
			endFlag = 0
		}
		out := make([]byte, hdrLen+(end-off))
		out[0], out[1], out[2] = TypASDU14, 0x81, COTFileData
		out[5], out[6], out[7] = FUNFileData, inf, rii
		out[8] = endFlag
		binary.LittleEndian.PutUint32(out[9:13], uint32(off))
		copy(out[13:], bundle[off:end])
		frames = append(frames, out)
	}
	return frames
}

// GenFileEntry represents one item in ASDU102 (Table A.48).
type GenFileEntry struct {
	FileName string    `json:"fileName"`
	ModTime  time.Time `json:"modTime"`
	FileSize uint32    `json:"fileSize"`
}

const genFileEntrySize = 100 + 7 + 4 // 111B

// BuildASDU101 builds Table A.47 summon general file list command.
func BuildASDU101(cot, rii byte, startTime, endTime time.Time, pattern string) []byte {
	st := EncodeCP56Time2a(startTime)
	et := EncodeCP56Time2a(endTime)
	out := make([]byte, 8+14+100)
	out[0], out[1], out[2] = TypASDU101, 0x81, cot
	out[5], out[6], out[7] = FUNFileList, INFDistLocal, rii
	copy(out[8:15], st[:])
	copy(out[15:22], et[:])
	putFixedStr(out[22:122], pattern)
	return out
}

// BuildASDU102Frames packs general file entries into ASDU102 frames (Table A.48).
func BuildASDU102Frames(rii byte, startTime, endTime time.Time, entries []GenFileEntry) [][]byte {
	st := EncodeCP56Time2a(startTime)
	et := EncodeCP56Time2a(endTime)
	const hdrLen = 25
	maxItems := (MaxASDULen - hdrLen) / genFileEntrySize
	if len(entries) == 0 {
		out := make([]byte, hdrLen)
		out[0], out[1], out[2] = TypASDU102, 0x81, COTFileList
		out[5], out[6], out[7] = FUNFileList, INFDistLocal, rii
		copy(out[11:18], st[:])
		copy(out[18:25], et[:])
		return [][]byte{out}
	}
	var frames [][]byte
	for i := 0; i < len(entries); i += maxItems {
		end := i + maxItems
		endFlag := byte(1)
		if end >= len(entries) {
			end = len(entries)
			endFlag = 0
		}
		chunk := entries[i:end]
		out := make([]byte, 0, hdrLen+len(chunk)*genFileEntrySize)
		var fn [2]byte
		binary.LittleEndian.PutUint16(fn[:], uint16(len(chunk)))
		out = append(out, TypASDU102, 0x81, COTFileList, 0, 0, FUNFileList, INFDistLocal, rii, endFlag, fn[0], fn[1])
		out = append(out, st[:]...)
		out = append(out, et[:]...)
		for _, e := range chunk {
			var rec [genFileEntrySize]byte
			putFixedStr(rec[0:100], e.FileName)
			mt := EncodeCP56Time2a(e.ModTime)
			copy(rec[100:107], mt[:])
			binary.LittleEndian.PutUint32(rec[107:111], e.FileSize)
			out = append(out, rec[:]...)
		}
		frames = append(frames, out)
	}
	return frames
}

// BuildASDU103 builds Table A.50 summon general file command.
func BuildASDU103(cot, rii byte, fileName string, startPos uint32) []byte {
	out := make([]byte, 8+100+4)
	out[0], out[1], out[2] = TypASDU103, 0x81, cot
	out[5], out[6], out[7] = FUNFileData, INFDistLocal, rii
	putFixedStr(out[8:108], fileName)
	binary.LittleEndian.PutUint32(out[108:112], startPos)
	return out
}

// PackGeneralFileBundle packs Table A.52 (100B name + 7B time + 4B size + content).
func PackGeneralFileBundle(name string, modTime time.Time, content []byte) []byte {
	out := make([]byte, 111+len(content))
	putFixedStr(out[0:100], name)
	mt := EncodeCP56Time2a(modTime)
	copy(out[100:107], mt[:])
	binary.LittleEndian.PutUint32(out[107:111], uint32(len(content)))
	copy(out[111:], content)
	return out
}

// UnpackGeneralFileBundle unpacks Table A.52 bundle.
func UnpackGeneralFileBundle(buf []byte) (string, time.Time, []byte, error) {
	if len(buf) < 111 {
		return "", time.Time{}, nil, errors.New("一般文件打包数据过短")
	}
	name := getFixedStr(buf[0:100])
	mt, _, _ := DecodeCP56Time2a(buf[100:107])
	sz := int(binary.LittleEndian.Uint32(buf[107:111]))
	if sz < 0 || 111+sz > len(buf) {
		return "", time.Time{}, nil, fmt.Errorf("一般文件长度越界 (声明 %d, 实际 %d)", sz, len(buf)-111)
	}
	return name, mt, append([]byte(nil), buf[111:111+sz]...), nil
}

// BuildASDU104Frames splits a Table A.52 bundle starting at startPos into ASDU104 frames.
func BuildASDU104Frames(rii byte, bundle []byte, startPos uint32) [][]byte {
	const hdrLen = 13
	maxChunk := MaxASDULen - hdrLen
	if int(startPos) >= len(bundle) {
		out := make([]byte, hdrLen)
		out[0], out[1], out[2] = TypASDU104, 0x81, COTFileData
		out[5], out[6], out[7] = FUNFileData, INFDistLocal, rii
		out[8] = 0
		binary.LittleEndian.PutUint32(out[9:13], startPos)
		return [][]byte{out}
	}
	var frames [][]byte
	for off := int(startPos); off < len(bundle); off += maxChunk {
		end := off + maxChunk
		endFlag := byte(1)
		if end >= len(bundle) {
			end = len(bundle)
			endFlag = 0
		}
		out := make([]byte, hdrLen+(end-off))
		out[0], out[1], out[2] = TypASDU104, 0x81, COTFileData
		out[5], out[6], out[7] = FUNFileData, INFDistLocal, rii
		out[8] = endFlag
		binary.LittleEndian.PutUint32(out[9:13], uint32(off))
		copy(out[13:], bundle[off:end])
		frames = append(frames, out)
	}
	return frames
}

// BuildASDU17 builds Table A.53 summon device fault history command.
func BuildASDU17(addr ASDUAddr, cot, inf, eventType byte, startTime, endTime time.Time) []byte {
	lo, hi := addr.Encode()
	st := EncodeCP56Time2a(startTime)
	et := EncodeCP56Time2a(endTime)
	out := make([]byte, 0, 22)
	out = append(out, TypASDU17, 0x81, cot, lo, hi, FUNGlobal, inf, eventType)
	out = append(out, st[:]...)
	out = append(out, et[:]...)
	return out
}

// HistoryFaultQty represents one fault quantity attached to an ASDU18 record (Table A.56 bytes 24+).
type HistoryFaultQty struct {
	Group    byte    `json:"group"`
	Item     byte    `json:"item"`
	KOD      byte    `json:"kod"`
	DataType byte    `json:"dataType"`
	Value    float32 `json:"value"`
}

// HistoryRecord represents one fault history record (Table A.56).
type HistoryRecord struct {
	DevAddr    byte              `json:"devAddr"`
	FaultType  byte              `json:"faultType"` // 1=保护动作带故障量, 2=自检, 3=开关量变位
	FUN        byte              `json:"fun"`
	INF        byte              `json:"inf"`
	DPI        byte              `json:"dpi"`
	RETMs      uint16            `json:"retMs"`
	FAN        uint16            `json:"fan"`
	FaultTime  time.Time         `json:"faultTime"`
	RecvTime   time.Time         `json:"recvTime"`
	FaultQties []HistoryFaultQty `json:"faultQties"`
}

func encodeHistoryRecord(r HistoryRecord) []byte {
	out := make([]byte, 0, 23+len(r.FaultQties)*10)
	out = append(out, r.FaultType, r.FUN, r.INF, r.DPI)
	var b4 [4]byte
	binary.LittleEndian.PutUint16(b4[0:2], r.RETMs)
	binary.LittleEndian.PutUint16(b4[2:4], r.FAN)
	out = append(out, b4[:]...)
	ft := EncodeCP56Time2a(r.FaultTime)
	rt := EncodeCP56Time2a(r.RecvTime)
	out = append(out, ft[:]...)
	out = append(out, rt[:]...)
	out = append(out, byte(len(r.FaultQties)))
	for _, q := range r.FaultQties {
		dt := q.DataType
		if dt == 0 {
			dt = DTR3223
		}
		kod := q.KOD
		if kod == 0 {
			kod = KODActual
		}
		out = append(out, q.Group, q.Item, kod, dt, 4, 1)
		out = append(out, encodeF32(q.Value)...)
	}
	return out
}

// BuildASDU18Frames packs fault history records into ASDU18 frames (Table A.55/A.56).
func BuildASDU18Frames(addr ASDUAddr, inf byte, startTime, endTime time.Time, recs []HistoryRecord) [][]byte {
	lo, hi := addr.Encode()
	st := EncodeCP56Time2a(startTime)
	et := EncodeCP56Time2a(endTime)
	const hdrLen = 23 // 7 + 1(endFlag) + 7 + 7 + 1(count)
	if len(recs) == 0 {
		out := make([]byte, hdrLen)
		out[0], out[1], out[2] = TypASDU18, 0x81, COTGI
		out[3], out[4] = lo, hi
		out[5], out[6] = FUNGlobal, inf
		out[7] = 0
		copy(out[8:15], st[:])
		copy(out[15:22], et[:])
		out[22] = 0
		return [][]byte{out}
	}
	var frames [][]byte
	idx := 0
	for idx < len(recs) {
		var body []byte
		count := 0
		for idx < len(recs) && count < 255 {
			enc := encodeHistoryRecord(recs[idx])
			if count > 0 && hdrLen+len(body)+len(enc) > MaxASDULen {
				break
			}
			body = append(body, enc...)
			idx++
			count++
		}
		endFlag := byte(0)
		if idx < len(recs) {
			endFlag = 1
		}
		out := make([]byte, 0, hdrLen+len(body))
		out = append(out, TypASDU18, 0x81, COTGI, lo, hi, FUNGlobal, inf, endFlag)
		out = append(out, st[:]...)
		out = append(out, et[:]...)
		out = append(out, byte(count))
		out = append(out, body...)
		frames = append(frames, out)
	}
	return frames
}

// BuildASDU105 builds Table A.57 fault archive report notification.
func BuildASDU105(fileNames []string, reportTime time.Time) []byte {
	if len(fileNames) > 19 {
		fileNames = fileNames[:19]
	}
	out := make([]byte, 8+len(fileNames)*100+7)
	out[0], out[1], out[2] = TypASDU105, 0x81, COTSpontaneous
	out[3], out[4] = 0x00, 0x00
	out[5], out[6] = FUNGlobal, 0x00
	out[7] = byte(len(fileNames))
	pos := 8
	for _, fn := range fileNames {
		putFixedStr(out[pos:pos+100], fn)
		pos += 100
	}
	ts := EncodeCP56Time2a(reportTime)
	copy(out[pos:pos+7], ts[:])
	return out
}

// Human-readable Chinese label helpers.

func UCtrlLabel(ctl byte) string {
	switch ctl {
	case UStartDTAct:
		return "STARTDT act (激活链路)"
	case UStartDTCon:
		return "STARTDT con (确认激活)"
	case UStopDTAct:
		return "STOPDT act (停止链路)"
	case UStopDTCon:
		return "STOPDT con (确认停止)"
	case UTestFRAct:
		return "TESTFR act (测试链路)"
	case UTestFRCon:
		return "TESTFR con (确认测试)"
	default:
		return fmt.Sprintf("未知 U 帧 (0x%02X)", ctl)
	}
}

func TypeLabel(typ byte) string {
	switch typ {
	case TypASDU1:
		return "ASDU1 告警/自检/状态变位"
	case TypASDU2:
		return "ASDU2 保护动作事件"
	case TypASDU4:
		return "ASDU4 故障测距值"
	case TypASDU6:
		return "ASDU6 广播对时"
	case TypASDU7:
		return "ASDU7 总召唤"
	case TypASDU8:
		return "ASDU8 总召唤结束"
	case TypASDU10:
		return "ASDU10 通用分类数据/写/故障量"
	case TypASDU11:
		return "ASDU11 通用分类单条目目录"
	case TypASDU12:
		return "ASDU12 简要录波报告"
	case TypASDU13:
		return "ASDU13 召唤录波文件"
	case TypASDU14:
		return "ASDU14 上送录波文件"
	case TypASDU15:
		return "ASDU15 召唤录波文件列表"
	case TypASDU16:
		return "ASDU16 上送录波文件列表"
	case TypASDU17:
		return "ASDU17 召唤故障历史信息"
	case TypASDU18:
		return "ASDU18 上送故障历史信息"
	case TypASDU21:
		return "ASDU21 通用分类读命令"
	case TypASDU42:
		return "ASDU42 双点状态列表"
	case TypASDU101:
		return "ASDU101 召唤一般文件列表"
	case TypASDU102:
		return "ASDU102 上送一般文件列表"
	case TypASDU103:
		return "ASDU103 召唤一般文件"
	case TypASDU104:
		return "ASDU104 上送一般文件"
	case TypASDU105:
		return "ASDU105 故障归档报告通知"
	default:
		return fmt.Sprintf("ASDU%d (0x%02X)", typ, typ)
	}
}

func COTLabel(cot byte) string {
	switch cot {
	case COTSpontaneous:
		return "1 (自发/突发)"
	case COTTestMode:
		return "7 (检修/测试模式)"
	case COTTimeSync:
		return "8 (时间同步)"
	case COTGI:
		return "9 (总召唤/历史响应)"
	case COTGIEnd:
		return "10 (总召唤结束)"
	case COTHistory:
		return "20 (召唤故障历史)"
	case COTGenWriteCmd:
		return "40 (通用分类写命令/执行确认)"
	case COTGenWriteNeg:
		return "41 (通用分类写否定确认)"
	case COTGenRead:
		return "42 (通用分类读命令/应答)"
	case COTGenNoData:
		return "43 (无所请求数据)"
	case COTGenWriteCon:
		return "44 (通用分类写确认)"
	case COTFileList:
		return "45 (文件列表召唤/应答)"
	case COTFileData:
		return "46 (文件数据召唤/应答)"
	case COTCancel:
		return "252 (取消操作)"
	default:
		return fmt.Sprintf("%d (0x%02X)", cot, cot)
	}
}

func FUNLabel(fun byte) string {
	switch fun {
	case FUNSubstation:
		return "0 (子站自身)"
	case FUNFileList:
		return "162 (0xA2 文件列表)"
	case FUNFileData:
		return "163 (0xA3 文件传输)"
	case FUNRunStatus:
		return "251 (运行状态)"
	case FUNSettingChg:
		return "252 (定值变化)"
	case FUNCommStatus:
		return "253 (通信状态)"
	case FUNGeneric:
		return "254 (0xFE 通用分类服务)"
	case FUNGlobal:
		return "255 (0xFF 全局)"
	default:
		return fmt.Sprintf("%d (0x%02X)", fun, fun)
	}
}

func KODLabel(kod byte) string {
	switch kod {
	case KODAll:
		return "0x00 (全部目录)"
	case KODActual:
		return "0x01 (实际值)"
	case KODDesc:
		return "0x0A (描述)"
	case KODAttr:
		return "0x67 (属性结构)"
	case KODDBActual:
		return "0xA8 (子站数据库定值)"
	default:
		return fmt.Sprintf("0x%02X", kod)
	}
}

func DataTypeLabel(dt byte) string {
	switch dt {
	case DTOs8ASCII:
		return "1 (OS8ASCII)"
	case DTUI:
		return "3 (UI 无符号整数)"
	case DTI:
		return "4 (I 有符号整数)"
	case DTR3223:
		return "7 (R32.23 短实数)"
	case DTBinTime:
		return "14 (CP56Time2a 时标)"
	case DTFailCode:
		return "22 (通用分类失败码)"
	case DTStruct:
		return "23 (数据结构)"
	default:
		return fmt.Sprintf("%d", dt)
	}
}

func DPILabel(dpi byte) string {
	switch dpi {
	case 1:
		return "1 (OFF/开/复归/检修)"
	case 2:
		return "2 (ON/合/动作/正常)"
	default:
		return fmt.Sprintf("%d (状态不确定)", dpi)
	}
}

func FPTLabel(fpt byte) string {
	if fpt&0x80 == 0 {
		return "无效"
	}
	var parts []string
	if fpt&0x01 != 0 {
		parts = append(parts, "A")
	}
	if fpt&0x02 != 0 {
		parts = append(parts, "B")
	}
	if fpt&0x04 != 0 {
		parts = append(parts, "C")
	}
	if len(parts) == 0 {
		parts = append(parts, "未知相")
	}
	zone := "区内"
	if fpt&0x10 != 0 {
		zone = "区外"
	}
	gnd := "非接地"
	if fpt&0x08 != 0 {
		gnd = "接地"
	}
	return fmt.Sprintf("%s相 %s %s故障", strings.Join(parts, ""), zone, gnd)
}

func JPTLabel(jpt byte) string {
	if jpt&0x80 == 0 {
		return "无效"
	}
	var parts []string
	if jpt&0x01 != 0 {
		parts = append(parts, "A")
	}
	if jpt&0x02 != 0 {
		parts = append(parts, "B")
	}
	if jpt&0x04 != 0 {
		parts = append(parts, "C")
	}
	if len(parts) == 0 {
		return "无跳闸"
	}
	return strings.Join(parts, "") + "相跳闸"
}

func isMonitorOnlyType(typ byte) bool {
	switch typ {
	case TypASDU1, TypASDU2, TypASDU4, TypASDU8, TypASDU11, TypASDU12,
		TypASDU14, TypASDU16, TypASDU18, TypASDU42, TypASDU102, TypASDU104, TypASDU105:
		return true
	}
	return false
}

func isControlOnlyType(typ byte) bool {
	switch typ {
	case TypASDU6, TypASDU7, TypASDU13, TypASDU15, TypASDU17, TypASDU21, TypASDU101, TypASDU103:
		return true
	}
	return false
}

func asduSummary(asdu []byte) string {
	if len(asdu) < 5 {
		return "ASDU 过短"
	}
	typ, cot := asdu[0], asdu[2]
	addr := DecodeASDUAddr(asdu[3], asdu[4])
	base := fmt.Sprintf("%s COT=%s Dev=%d", TypeLabel(typ), COTLabel(cot), addr.DevAddr)
	if len(asdu) >= 7 {
		base += fmt.Sprintf(" FUN=%d INF=0x%02X", asdu[5], asdu[6])
	}
	return base
}
