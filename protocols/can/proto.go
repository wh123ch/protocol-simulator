// Package can implements the reusable Classic CAN / CAN FD frame model,
// Lawicel SLCAN ASCII serial codec (Linux drivers/net/can/slcan/slcan-core.c),
// and a peer-to-peer CAN SLCAN simulator (server ECU/rule engine + client sender/monitor).
package can

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"protosim/core"
)

const (
	// Standard Linux SocketCAN can_id flag bits (include/uapi/linux/can.h:52-74).
	CAN_EFF_FLAG uint32 = 0x80000000
	CAN_RTR_FLAG uint32 = 0x40000000
	CAN_ERR_FLAG uint32 = 0x20000000
	CAN_SFF_MASK uint32 = 0x000007FF
	CAN_EFF_MASK uint32 = 0x1FFFFFFF
	CAN_ERR_MASK uint32 = 0x1FFFFFFF

	// CAN FD flags (include/uapi/linux/can.h:160-162).
	CANFD_BRS uint8 = 0x01
	CANFD_ESI uint8 = 0x02
	CANFD_FDF uint8 = 0x04

	// Bus error state thresholds (include/uapi/linux/can/error.h:48-51).
	ErrWarningThreshold = 96
	ErrPassiveThreshold = 128
	BusOffThreshold     = 256

	// CAN_ERR_* classes (include/uapi/linux/can/error.h).
	ErrTxTimeout uint32 = 0x00000001
	ErrLostArb   uint32 = 0x00000002
	ErrCtrl      uint32 = 0x00000004
	ErrProt      uint32 = 0x00000008
	ErrTrx       uint32 = 0x00000010
	ErrAck       uint32 = 0x00000020
	ErrBusOff    uint32 = 0x00000040
	ErrBusError  uint32 = 0x00000080
	ErrRestarted uint32 = 0x00000100
	ErrCnt       uint32 = 0x00000200
)

// dlc2lenTable matches Linux drivers/net/can/dev/length.c:9-13.
var dlc2lenTable = [16]int{0, 1, 2, 3, 4, 5, 6, 7, 8, 12, 16, 20, 24, 32, 48, 64}

// DLC2Len converts a Classic/FD DLC (0..15) to payload byte length.
func DLC2Len(dlc byte) int {
	if dlc > 15 {
		return 64
	}
	return dlc2lenTable[dlc]
}

// Len2DLC converts a payload byte length (0..64) to the smallest CAN FD DLC.
func Len2DLC(length int) byte {
	for dlc, n := range dlc2lenTable {
		if length <= n {
			return byte(dlc)
		}
	}
	return 15
}

// Frame is the shared CAN frame model reused by can, canopen, and devicenet.
type Frame struct {
	ID     uint32 // 11-bit (0..0x7FF) or 29-bit (0..0x1FFFFFFF), without flag bits
	IsExt  bool   // 29-bit Extended Frame Format (CAN_EFF_FLAG)
	IsRTR  bool   // Remote Transmission Request (CAN_RTR_FLAG), no payload bytes
	IsErr  bool   // Error message frame (CAN_ERR_FLAG)
	IsFD   bool   // CAN FD frame (not emitted by Classic slcan-core.c)
	BRS    bool
	ESI    bool
	DLC    byte   // Optional explicit DLC (0..15); defaults to len(Data) when 0 and Data empty/matching
	Data   []byte // Up to 8 bytes for Classic CAN (64 for FD)
	ErrStr string // Optional SLCAN 'e' error string
	RxCnt  int    // Optional SLCAN 's' REC
	TxCnt  int    // Optional SLCAN 's' TEC
	State  byte   // Optional SLCAN 's' state char: 'a','w','p','b'
}

// SocketCANID returns the packed 32-bit can_id with EFF/RTR/ERR flags.
func (f Frame) SocketCANID() uint32 {
	id := f.ID
	if f.IsExt {
		id = (id & CAN_EFF_MASK) | CAN_EFF_FLAG
	} else {
		id &= CAN_SFF_MASK
	}
	if f.IsRTR {
		id |= CAN_RTR_FLAG
	}
	if f.IsErr {
		id |= CAN_ERR_FLAG
	}
	return id
}

// FrameFromSocketCANID unpacks flags and raw ID.
func FrameFromSocketCANID(canID uint32, data []byte) Frame {
	f := Frame{
		IsExt: canID&CAN_EFF_FLAG != 0,
		IsRTR: canID&CAN_RTR_FLAG != 0,
		IsErr: canID&CAN_ERR_FLAG != 0,
		Data:  append([]byte(nil), data...),
		DLC:   byte(len(data)),
	}
	if f.IsExt {
		f.ID = canID & CAN_EFF_MASK
	} else {
		f.ID = canID & CAN_SFF_MASK
	}
	return f
}

// SLCANBitrateCmd returns the standard S0..S8 command for Classic CAN bitrates
// (slcan_attach.c:74-83, slcan-core.c:112-115).
var SLCANBitrateTable = map[int]string{
	10000:   "S0",
	20000:   "S1",
	50000:   "S2",
	100000:  "S3",
	125000:  "S4",
	250000:  "S5",
	500000:  "S6",
	800000:  "S7",
	1000000: "S8",
}

func BitrateCmd(bps int) (string, error) {
	if cmd, ok := SLCANBitrateTable[bps]; ok {
		return cmd + "\r", nil
	}
	return "", fmt.Errorf(core.Tr("SLCAN 不支持的标准速率: %d bps (支持 S0..S8: 10k..1000k)", "Unsupported SLCAN standard bitrate: %d bps (supported S0..S8: 10k..1000k)"), bps)
}

func ParseBitrateCode(cmd string) (int, bool) {
	s := strings.TrimSuffix(strings.TrimSpace(cmd), "\r")
	for bps, c := range SLCANBitrateTable {
		if c == s {
			return bps, true
		}
	}
	return 0, false
}

// EncodeSLCAN serializes a Classic CAN frame to Lawicel SLCAN ASCII terminated by '\r'
// (slcan-core.c:146-245). Sends uppercase hex per slcan spec.
func EncodeSLCAN(f Frame) (string, error) {
	if f.IsErr {
		if f.ErrStr != "" {
			return fmt.Sprintf("e%d%s\r", len(f.ErrStr), f.ErrStr), nil
		}
		if f.State != 0 {
			return fmt.Sprintf("s%c%03d%03d\r", f.State, f.RxCnt, f.TxCnt), nil
		}
		return "e1a\r", nil
	}
	if f.IsFD {
		return "", errors.New(core.Tr("Linux 内核 slcan-core.c 仅支持 Classic CAN 2.0A/B，不支持 CAN FD 扩展命令", "Linux slcan-core.c only supports Classic CAN 2.0A/B, not CAN FD extensions"))
	}
	dlc := f.DLC
	if !f.IsRTR {
		if len(f.Data) > 8 {
			return "", fmt.Errorf(core.Tr("Classic CAN 载荷长度 %d 超过 8 字节", "Classic CAN payload length %d exceeds 8 bytes"), len(f.Data))
		}
		dlc = byte(len(f.Data))
	} else if dlc > 8 {
		return "", fmt.Errorf(core.Tr("RTR DLC %d 超过 8", "RTR DLC %d exceeds 8"), dlc)
	}
	var sb strings.Builder
	if f.IsRTR {
		if f.IsExt {
			if f.ID > CAN_EFF_MASK {
				return "", fmt.Errorf(core.Tr("扩展帧 ID 0x%X 越界", "Extended frame ID 0x%X out of range"), f.ID)
			}
			fmt.Fprintf(&sb, "R%08X%d\r", f.ID, dlc)
		} else {
			if f.ID > CAN_SFF_MASK {
				return "", fmt.Errorf(core.Tr("标准帧 ID 0x%X 越界", "Standard frame ID 0x%X out of range"), f.ID)
			}
			fmt.Fprintf(&sb, "r%03X%d\r", f.ID, dlc)
		}
		return sb.String(), nil
	}
	if f.IsExt {
		if f.ID > CAN_EFF_MASK {
			return "", fmt.Errorf(core.Tr("扩展帧 ID 0x%X 越界", "Extended frame ID 0x%X out of range"), f.ID)
		}
		fmt.Fprintf(&sb, "T%08X%d", f.ID, dlc)
	} else {
		if f.ID > CAN_SFF_MASK {
			return "", fmt.Errorf(core.Tr("标准帧 ID 0x%X 越界", "Standard frame ID 0x%X out of range"), f.ID)
		}
		fmt.Fprintf(&sb, "t%03X%d", f.ID, dlc)
	}
	for _, b := range f.Data {
		fmt.Fprintf(&sb, "%02X", b)
	}
	sb.WriteByte('\r')
	return sb.String(), nil
}

// DecodeSLCAN parses one SLCAN ASCII line (with or without trailing '\r').
// Accepts both uppercase and lowercase hex (slcan-core.c:480-528).
// Returns isCtrl=true for control commands (S0..S8, s<btr>, O, L, C, F).
func DecodeSLCAN(line string) (f Frame, isCtrl bool, ctrlCmd string, err error) {
	line = strings.TrimRight(line, "\r\n\a")
	if line == "" {
		return Frame{}, false, "", errors.New(core.Tr("空 SLCAN 帧", "Empty SLCAN frame"))
	}
	lead := line[0]
	switch lead {
	case 'O', 'L', 'C', 'F', 'V', 'N':
		return Frame{}, true, line, nil
	case 'S':
		if len(line) == 2 && line[1] >= '0' && line[1] <= '8' {
			return Frame{}, true, line, nil
		}
		return Frame{}, false, "", fmt.Errorf(core.Tr("非法 SLCAN 速率命令: %q", "Invalid SLCAN bitrate command: %q"), line)
	case 's':
		// Distinguish slcan-core.c async status frame: s<a|w|p|b><rxcnt:3><txcnt:3> (len=8)
		// from BTR command s<btr> (slcand.c:242-246)
		if len(line) == 8 && (line[1] == 'a' || line[1] == 'w' || line[1] == 'p' || line[1] == 'b') {
			rx, e1 := strconv.Atoi(line[2:5])
			tx, e2 := strconv.Atoi(line[5:8])
			if e1 == nil && e2 == nil {
				return Frame{IsErr: true, State: line[1], RxCnt: rx, TxCnt: tx}, false, "", nil
			}
		}
		return Frame{}, true, line, nil
	case 'e':
		// Error frame: e<len:1 digit><codes...> (slcan-core.c:247-340)
		if len(line) < 2 || line[1] < '0' || line[1] > '9' {
			return Frame{}, false, "", fmt.Errorf(core.Tr("非法 SLCAN 错误帧: %q", "Invalid SLCAN error frame: %q"), line)
		}
		n := int(line[1] - '0')
		if len(line) < 2+n {
			return Frame{}, false, "", fmt.Errorf(core.Tr("SLCAN 错误帧长度不足: %q", "SLCAN error frame too short: %q"), line)
		}
		return Frame{IsErr: true, ErrStr: line[2 : 2+n]}, false, "", nil
	case 't', 'T', 'r', 'R':
		isExt := lead == 'T' || lead == 'R'
		isRTR := lead == 'r' || lead == 'R'
		idLen := 3
		if isExt {
			idLen = 8
		}
		if len(line) < 1+idLen+1 {
			return Frame{}, false, "", fmt.Errorf(core.Tr("SLCAN 帧过短: %q", "SLCAN frame too short: %q"), line)
		}
		idVal, e := strconv.ParseUint(line[1:1+idLen], 16, 32)
		if e != nil {
			return Frame{}, false, "", fmt.Errorf(core.Tr("SLCAN ID 非法: %q", "Invalid SLCAN ID: %q"), line[1:1+idLen])
		}
		dlcCh := line[1+idLen]
		if dlcCh < '0' || dlcCh > '8' {
			return Frame{}, false, "", fmt.Errorf(core.Tr("SLCAN DLC 非法 (须为 0..8): %q", "Invalid SLCAN DLC (must be 0..8): %q"), string(dlcCh))
		}
		dlc := dlcCh - '0'
		f = Frame{
			ID:    uint32(idVal),
			IsExt: isExt,
			IsRTR: isRTR,
			DLC:   dlc,
		}
		if isExt && f.ID > CAN_EFF_MASK {
			return Frame{}, false, "", fmt.Errorf(core.Tr("扩展帧 ID 0x%X 超过 29-bit", "Extended frame ID 0x%X exceeds 29 bits"), f.ID)
		}
		if !isExt && f.ID > CAN_SFF_MASK {
			return Frame{}, false, "", fmt.Errorf(core.Tr("标准帧 ID 0x%X 超过 11-bit", "Standard frame ID 0x%X exceeds 11 bits"), f.ID)
		}
		if !isRTR {
			hexPart := line[1+idLen+1:]
			if len(hexPart) != int(dlc)*2 {
				return Frame{}, false, "", fmt.Errorf(core.Tr("SLCAN 载荷长度不匹配: DLC=%d 需要 %d hex 字符, 实际 %d", "SLCAN payload length mismatch: DLC=%d expects %d hex chars, got %d"), dlc, int(dlc)*2, len(hexPart))
			}
			data, e := hex.DecodeString(hexPart)
			if e != nil {
				return Frame{}, false, "", fmt.Errorf(core.Tr("SLCAN 载荷 hex 非法: %w", "Invalid SLCAN payload hex: %w"), e)
			}
			f.Data = data
		}
		return f, false, "", nil
	default:
		return Frame{}, false, "", fmt.Errorf(core.Tr("未知 SLCAN 前导字符 %q: %q", "Unknown SLCAN prefix %q: %q"), string(lead), line)
	}
}

func FormatFrameHex(b []byte) string {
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

func ParseHexBytes(s string) ([]byte, error) {
	cleaned := strings.NewReplacer(" ", "", ":", "", "-", "", "\t", "", "\r", "", "\n", "").Replace(strings.TrimSpace(s))
	if cleaned == "" {
		return nil, nil
	}
	if len(cleaned)%2 != 0 {
		return nil, errors.New(core.Tr("十六进制长度必须为偶数", "Hex string length must be even"))
	}
	return hex.DecodeString(cleaned)
}

func slcanStateText(ch byte) string {
	switch ch {
	case 'a':
		return core.Tr("Error Active (主动错误)", "Error Active")
	case 'w':
		return core.Tr("Error Warning (错误警告, >=96)", "Error Warning (>=96)")
	case 'p':
		return core.Tr("Error Passive (被动错误, >=128)", "Error Passive (>=128)")
	case 'b':
		return core.Tr("Bus-Off (总线关闭, >=256)", "Bus-Off (>=256)")
	default:
		return string(ch)
	}
}

func slcanErrCodeText(ch byte) string {
	switch ch {
	case 'a':
		return "ACK error"
	case 'b':
		return "Bit0 error"
	case 'B':
		return "Bit1 error"
	case 'c':
		return "CRC error"
	case 'f':
		return "Form error"
	case 'o':
		return "RX overrun"
	case 'O':
		return "TX overrun"
	case 's':
		return "Stuff error"
	default:
		return string(ch)
	}
}

// FrameSummary formats a compact one-line summary for logging.
func FrameSummary(f Frame) string {
	if f.IsErr {
		if f.State != 0 {
			return fmt.Sprintf(core.Tr("CAN 状态帧 %s RX=%d TX=%d", "CAN status frame %s RX=%d TX=%d"), slcanStateText(f.State), f.RxCnt, f.TxCnt)
		}
		var desc []string
		for i := 0; i < len(f.ErrStr); i++ {
			desc = append(desc, slcanErrCodeText(f.ErrStr[i]))
		}
		return fmt.Sprintf(core.Tr("CAN 错误帧 [%s]", "CAN error frame [%s]"), strings.Join(desc, ", "))
	}
	kind := "STD"
	idFmt := fmt.Sprintf("0x%03X", f.ID)
	if f.IsExt {
		kind = "EXT"
		idFmt = fmt.Sprintf("0x%08X", f.ID)
	}
	if f.IsRTR {
		return fmt.Sprintf("CAN %s RTR ID=%s DLC=%d", kind, idFmt, f.DLC)
	}
	return fmt.Sprintf("CAN %s ID=%s DLC=%d [%s]", kind, idFmt, f.DLC, FormatFrameHex(f.Data))
}
