package moxanport

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"protosim/core"
)

// Protocol metadata and default RealCOM dual-channel TCP ports (verified from mxaddsvr.c:214-215,252).
const (
	ProtocolID     = "moxa-nport"
	ProtocolName   = "Moxa NPort (RealCOM)"
	ProtocolVer    = "RealCOM / ASPP (npreal2)"
	DefaultPort    = 950
	DefaultCmdPort = 966
)

// ASPP command constants verified verbatim from npreal2-kernel_5.x.x/npreal2d.h:23-48 and npreal2.c:204-234.
// Note: 0x26 is ASPP_CMD_NOTIFY (ASPP_NOTIFY), 0x27 is ASPP_CMD_POLLING, 0x28 is ASPP_CMD_ALIVE.
const (
	CmdIOCTL        byte = 0x10 // 16: ASPP_CMD_IOCTL
	CmdFlowCtrl     byte = 0x11 // 17: ASPP_CMD_FLOWCTRL
	CmdLineCtrl     byte = 0x12 // 18: ASPP_CMD_LINECTRL
	CmdLStatus      byte = 0x13 // 19: ASPP_CMD_LSTATUS
	CmdFlush        byte = 0x14 // 20: ASPP_CMD_FLUSH
	CmdIQueue       byte = 0x15 // 21: ASPP_CMD_IQUEUE
	CmdOQueue       byte = 0x16 // 22: ASPP_CMD_OQUEUE
	CmdSetBaud      byte = 0x17 // 23: ASPP_CMD_SETBAUD
	CmdXonXoff      byte = 0x18 // 24: ASPP_CMD_XONXOFF
	CmdPortReset    byte = 0x20 // 32: ASPP_CMD_PORT_RESET
	CmdStartBreak   byte = 0x21 // 33: ASPP_CMD_START_BREAK
	CmdStopBreak    byte = 0x22 // 34: ASPP_CMD_STOP_BREAK
	CmdStartNotify  byte = 0x24 // 36: ASPP_CMD_START_NOTIFY
	CmdStopNotify   byte = 0x25 // 37: ASPP_CMD_STOP_NOTIFY
	CmdNotify       byte = 0x26 // 38: ASPP_CMD_NOTIFY / ASPP_NOTIFY
	CmdPolling      byte = 0x27 // 39: ASPP_CMD_POLLING
	CmdAlive        byte = 0x28 // 40: ASPP_CMD_ALIVE
	CmdHost         byte = 0x2B // 43: ASPP_CMD_HOST
	CmdPortInit     byte = 0x2C // 44: ASPP_CMD_PORT_INIT
	CmdResentTime   byte = 0x2E // 46: ASPP_CMD_RESENT_TIME
	CmdWaitOQueue   byte = 0x2F // 47: ASPP_CMD_WAIT_OQUEUE
	CmdTxFIFO       byte = 0x30 // 48: ASPP_CMD_TX_FIFO
	CmdSetXon       byte = 0x33 // 51: ASPP_CMD_SETXON
	CmdSetXoff      byte = 0x34 // 52: ASPP_CMD_SETXOFF
)

// ASPP_FLUSH_* modes verified from npreal2.c:236-238.
const (
	FlushRX  byte = 0 // ASPP_FLUSH_RX_BUFFER
	FlushTX  byte = 1 // ASPP_FLUSH_TX_BUFFER
	FlushAll byte = 2 // ASPP_FLUSH_ALL_BUFFER
)

// ASPP_NOTIFY_* event bitmask verified from npreal2.c:206-211.
const (
	NotifyParity    byte = 0x01 // ASPP_NOTIFY_PARITY
	NotifyFraming   byte = 0x02 // ASPP_NOTIFY_FRAMING
	NotifyHWOverrun byte = 0x04 // ASPP_NOTIFY_HW_OVERRUN
	NotifySWOverrun byte = 0x08 // ASPP_NOTIFY_SW_OVERRUN
	NotifyBreak     byte = 0x10 // ASPP_NOTIFY_BREAK
	NotifyMSRChange byte = 0x20 // ASPP_NOTIFY_MSR_CHG
)

// MSR byte bitmask inside ASPP_CMD_NOTIFY (npreal2.c:4181-4186 + standard 16550 UART RI bit).
const (
	MSRCTS byte = 0x10
	MSRDSR byte = 0x20
	MSRRI  byte = 0x40
	MSRDCD byte = 0x80
)

// ASPP_IOCTL_* mode byte constants verified from npreal2.c:260-272.
const (
	Bits5 byte = 0
	Bits6 byte = 1
	Bits7 byte = 2
	Bits8 byte = 3

	Stop1 byte = 0
	Stop2 byte = 4

	ParityNone  byte = 0
	ParityEven  byte = 8
	ParityOdd   byte = 16
	ParityMark  byte = 24
	ParitySpace byte = 32
)

// Baud rate index table verified from npreal2.c:240-258.
var baudIndexToRate = map[byte]int{
	0:  300,
	1:  600,
	2:  1200,
	3:  2400,
	4:  4800,
	5:  7200,
	6:  9600,
	7:  19200,
	8:  38400,
	9:  57600,
	10: 115200,
	11: 230400,
	12: 460800,
	13: 921600,
	14: 150,
	15: 134,
	16: 110,
	17: 75,
	18: 50,
}

// BaudRateToIndex maps a standard baud rate to its ASPP_IOCTL_B* index, or 0xFF for custom baud.
func BaudRateToIndex(baud int) byte {
	for idx, rate := range baudIndexToRate {
		if rate == baud {
			return idx
		}
	}
	return 0xFF
}

// IndexToBaudRate maps an ASPP_IOCTL_B* index to its bps rate. Returns (rate, true) if recognized.
func IndexToBaudRate(idx byte) (int, bool) {
	r, ok := baudIndexToRate[idx]
	return r, ok
}

// EncodeMode encodes dataBits (5..8), parity ("N"/"E"/"O"/"M"/"S"), and stopBits ("1"/"2") into the ASPP mode byte.
func EncodeMode(dataBits int, parity, stopBits string) byte {
	var m byte
	switch dataBits {
	case 5:
		m = Bits5
	case 6:
		m = Bits6
	case 7:
		m = Bits7
	default:
		m = Bits8
	}
	if strings.TrimSpace(stopBits) == "2" {
		m |= Stop2
	} else {
		m |= Stop1
	}
	switch strings.ToUpper(strings.TrimSpace(parity)) {
	case "E", "EVEN":
		m |= ParityEven
	case "O", "ODD":
		m |= ParityOdd
	case "M", "MARK":
		m |= ParityMark
	case "S", "SPACE":
		m |= ParitySpace
	default:
		m |= ParityNone
	}
	return m
}

// DecodeMode unpacks an ASPP mode byte into dataBits, parity letter, and stopBits string.
func DecodeMode(mode byte) (dataBits int, parity, stopBits string) {
	switch mode & 0x03 {
	case Bits5:
		dataBits = 5
	case Bits6:
		dataBits = 6
	case Bits7:
		dataBits = 7
	default:
		dataBits = 8
	}
	if mode&Stop2 != 0 {
		stopBits = "2"
	} else {
		stopBits = "1"
	}
	switch mode & 0x38 {
	case ParityEven:
		parity = "E"
	case ParityOdd:
		parity = "O"
	case ParityMark:
		parity = "M"
	case ParitySpace:
		parity = "S"
	default:
		parity = "N"
	}
	return dataBits, parity, stopBits
}

// CmdName returns the canonical ASPP macro name for cmd.
func CmdName(cmd byte) string {
	switch cmd {
	case CmdIOCTL:
		return "ASPP_CMD_IOCTL"
	case CmdFlowCtrl:
		return "ASPP_CMD_FLOWCTRL"
	case CmdLineCtrl:
		return "ASPP_CMD_LINECTRL"
	case CmdLStatus:
		return "ASPP_CMD_LSTATUS"
	case CmdFlush:
		return "ASPP_CMD_FLUSH"
	case CmdIQueue:
		return "ASPP_CMD_IQUEUE"
	case CmdOQueue:
		return "ASPP_CMD_OQUEUE"
	case CmdSetBaud:
		return "ASPP_CMD_SETBAUD"
	case CmdXonXoff:
		return "ASPP_CMD_XONXOFF"
	case CmdPortReset:
		return "ASPP_CMD_PORT_RESET"
	case CmdStartBreak:
		return "ASPP_CMD_START_BREAK"
	case CmdStopBreak:
		return "ASPP_CMD_STOP_BREAK"
	case CmdStartNotify:
		return "ASPP_CMD_START_NOTIFY"
	case CmdStopNotify:
		return "ASPP_CMD_STOP_NOTIFY"
	case CmdNotify:
		return "ASPP_CMD_NOTIFY"
	case CmdPolling:
		return "ASPP_CMD_POLLING"
	case CmdAlive:
		return "ASPP_CMD_ALIVE"
	case CmdHost:
		return "ASPP_CMD_HOST"
	case CmdPortInit:
		return "ASPP_CMD_PORT_INIT"
	case CmdResentTime:
		return "ASPP_CMD_RESENT_TIME"
	case CmdWaitOQueue:
		return "ASPP_CMD_WAIT_OQUEUE"
	case CmdTxFIFO:
		return "ASPP_CMD_TX_FIFO"
	case CmdSetXon:
		return "ASPP_CMD_SETXON"
	case CmdSetXoff:
		return "ASPP_CMD_SETXOFF"
	default:
		return fmt.Sprintf("ASPP_0x%02X", cmd)
	}
}

// CmdShortOp returns a concise operation token suitable for FrameLog.FC and fault rule matching.
func CmdShortOp(cmd byte) string {
	switch cmd {
	case CmdIOCTL:
		return "IOCTL"
	case CmdFlowCtrl:
		return "FLOWCTRL"
	case CmdLineCtrl:
		return "LINECTRL"
	case CmdLStatus:
		return "LSTATUS"
	case CmdFlush:
		return "FLUSH"
	case CmdIQueue:
		return "IQUEUE"
	case CmdOQueue:
		return "OQUEUE"
	case CmdSetBaud:
		return "SETBAUD"
	case CmdXonXoff:
		return "XONXOFF"
	case CmdPortReset:
		return "PORT_RESET"
	case CmdStartBreak:
		return "START_BREAK"
	case CmdStopBreak:
		return "STOP_BREAK"
	case CmdStartNotify:
		return "START_NOTIFY"
	case CmdStopNotify:
		return "STOP_NOTIFY"
	case CmdNotify:
		return "NOTIFY"
	case CmdPolling:
		return "POLLING"
	case CmdAlive:
		return "ALIVE"
	case CmdHost:
		return "HOST"
	case CmdPortInit:
		return "PORT_INIT"
	case CmdResentTime:
		return "RESENT_TIME"
	case CmdWaitOQueue:
		return "WAIT_OQUEUE"
	case CmdTxFIFO:
		return "TX_FIFO"
	case CmdSetXon:
		return "SETXON"
	case CmdSetXoff:
		return "SETXOFF"
	default:
		return fmt.Sprintf("CMD_%02X", cmd)
	}
}

// FlushModeName returns a localized label for ASPP_FLUSH_* mode.
func FlushModeName(mode byte) string {
	switch mode {
	case FlushRX:
		return core.Tr("RX 接收缓冲区 (0)", "RX Buffer (0)")
	case FlushTX:
		return core.Tr("TX 发送缓冲区 (1)", "TX Buffer (1)")
	case FlushAll:
		return core.Tr("ALL 全部缓冲区 (2)", "ALL Buffers (2)")
	default:
		return fmt.Sprintf(core.Tr("未知 (%d)", "Unknown (%d)"), mode)
	}
}

// EncodeMSR packs CTS/DSR/RI/DCD booleans into the 16550 UART MSR byte used in ASPP_CMD_NOTIFY.
func EncodeMSR(dsr, cts, dcd, ri bool) byte {
	var b byte
	if cts {
		b |= MSRCTS
	}
	if dsr {
		b |= MSRDSR
	}
	if ri {
		b |= MSRRI
	}
	if dcd {
		b |= MSRDCD
	}
	return b
}

// DecodeMSR unpacks the 16550 UART MSR byte into DSR/CTS/DCD/RI booleans.
func DecodeMSR(b byte) (dsr, cts, dcd, ri bool) {
	return b&MSRDSR != 0, b&MSRCTS != 0, b&MSRDCD != 0, b&MSRRI != 0
}

// DescribeNotifyEvents renders human-readable flag names for ASPP_NOTIFY_* bitmask.
func DescribeNotifyEvents(mask byte) string {
	var parts []string
	if mask&NotifyParity != 0 {
		parts = append(parts, "PARITY")
	}
	if mask&NotifyFraming != 0 {
		parts = append(parts, "FRAMING")
	}
	if mask&NotifyHWOverrun != 0 {
		parts = append(parts, "HW_OVERRUN")
	}
	if mask&NotifySWOverrun != 0 {
		parts = append(parts, "SW_OVERRUN")
	}
	if mask&NotifyBreak != 0 {
		parts = append(parts, "BREAK")
	}
	if mask&NotifyMSRChange != 0 {
		parts = append(parts, "MSR_CHG")
	}
	if len(parts) == 0 {
		return "NONE"
	}
	return strings.Join(parts, "|")
}

// DescribeMSR renders human-readable MSR flags.
func DescribeMSR(msr byte) string {
	dsr, cts, dcd, ri := DecodeMSR(msr)
	var parts []string
	if dsr {
		parts = append(parts, "DSR")
	}
	if cts {
		parts = append(parts, "CTS")
	}
	if dcd {
		parts = append(parts, "DCD")
	}
	if ri {
		parts = append(parts, "RI")
	}
	if len(parts) == 0 {
		return "NONE"
	}
	return strings.Join(parts, "|")
}

// LineParams holds serial line configuration exchanged over ASPP.
type LineParams struct {
	BaudRate int    `json:"baudRate"`
	DataBits int    `json:"dataBits"`
	Parity   string `json:"parity"`
	StopBits string `json:"stopBits"`
	DTR      bool   `json:"dtr"`
	RTS      bool   `json:"rts"`
	HWCTS    bool   `json:"hwCts"`
	HWDSR    bool   `json:"hwDsr"`
	IXON     bool   `json:"ixon"`
	IXOFF    bool   `json:"ixoff"`
	XonChar  byte   `json:"xonChar"`
	XoffChar byte   `json:"xoffChar"`
	TxFIFO   byte   `json:"txFifo"`
}

// DefaultLineParams returns standard 9600 8N1 defaults.
func DefaultLineParams() LineParams {
	return LineParams{
		BaudRate: 9600,
		DataBits: 8,
		Parity:   "N",
		StopBits: "1",
		DTR:      true,
		RTS:      true,
		XonChar:  0x11,
		XoffChar: 0x13,
		TxFIFO:   16,
	}
}

// ModemLines holds the virtual modem input signals reported by the NPort server.
type ModemLines struct {
	DSR bool `json:"dsr"`
	CTS bool `json:"cts"`
	DCD bool `json:"dcd"`
	RI  bool `json:"ri"`
}

// ASPPFrame represents a single parsed ASPP control command or response packet.
type ASPPFrame struct {
	Cmd     byte
	Payload []byte
	Raw     []byte
}

func boolToByte(v bool) byte {
	if v {
		return 1
	}
	return 0
}

// EncodeTLVRequest builds [cmd, len, payload...].
func EncodeTLVRequest(cmd byte, payload []byte) []byte {
	out := make([]byte, 2+len(payload))
	out[0] = cmd
	out[1] = byte(len(payload))
	copy(out[2:], payload)
	return out
}

// EncodeOKReply builds the standard 3-byte ASPP ACK [cmd, 'O', 'K'].
func EncodeOKReply(cmd byte) []byte {
	return []byte{cmd, 'O', 'K'}
}

// EncodePortInitReq builds the 10-byte ASPP_CMD_PORT_INIT request verified in npreal2.c:2340-2389.
func EncodePortInitReq(p LineParams) []byte {
	baudIdx := BaudRateToIndex(p.BaudRate)
	mode := EncodeMode(p.DataBits, p.Parity, p.StopBits)
	return EncodeTLVRequest(CmdPortInit, []byte{
		baudIdx,
		mode,
		boolToByte(p.DTR),
		boolToByte(p.RTS),
		boolToByte(p.HWCTS),
		boolToByte(p.HWDSR),
		boolToByte(p.IXON),
		boolToByte(p.IXOFF),
	})
}

// EncodePortInitReply builds the 5-byte ASPP_CMD_PORT_INIT reply [0x2C, 0x03, dsr, cts, dcd].
func EncodePortInitReply(m ModemLines) []byte {
	return []byte{CmdPortInit, 0x03, boolToByte(m.DSR), boolToByte(m.CTS), boolToByte(m.DCD)}
}

// EncodePortInitInvalidBaudReply signals invalid baud rate per npreal2.c:2421-2429.
func EncodePortInitInvalidBaudReply() []byte {
	return []byte{CmdPortInit, 0x03, 0xFF, 0xFF, 0xFF}
}

// EncodeIOCTLReq builds [0x10, 0x02, baudIdx, mode].
func EncodeIOCTLReq(baudRate, dataBits int, parity, stopBits string) []byte {
	return EncodeTLVRequest(CmdIOCTL, []byte{
		BaudRateToIndex(baudRate),
		EncodeMode(dataBits, parity, stopBits),
	})
}

// EncodeFlowCtrlReq builds [0x11, 0x04, hwCts, hwDsr, ixon, ixoff].
func EncodeFlowCtrlReq(hwCTS, hwDSR, ixon, ixoff bool) []byte {
	return EncodeTLVRequest(CmdFlowCtrl, []byte{
		boolToByte(hwCTS),
		boolToByte(hwDSR),
		boolToByte(ixon),
		boolToByte(ixoff),
	})
}

// EncodeLineCtrlReq builds the 4-byte ASPP_CMD_LINECTRL request verified in npreal2.c:4622-4630.
func EncodeLineCtrlReq(dtr, rts bool) []byte {
	return EncodeTLVRequest(CmdLineCtrl, []byte{boolToByte(dtr), boolToByte(rts)})
}

// EncodeLStatusReq builds [0x13, 0x00].
func EncodeLStatusReq() []byte { return EncodeTLVRequest(CmdLStatus, nil) }

// EncodeLStatusReply builds the 5-byte reply [0x13, 0x03, dsr, cts, dcd] (npreal2d.c:2224 len1=5).
func EncodeLStatusReply(m ModemLines) []byte {
	return []byte{CmdLStatus, 0x03, boolToByte(m.DSR), boolToByte(m.CTS), boolToByte(m.DCD)}
}

// EncodeFlushReq builds [0x14, 0x01, mode] verified in npreal2.c:1255-1256.
func EncodeFlushReq(mode byte) []byte {
	return EncodeTLVRequest(CmdFlush, []byte{mode})
}

// EncodeQueueReply builds [cmd, 0x02, lo, hi] for IQUEUE/OQUEUE/WAIT_OQUEUE (npreal2d.c:2219-2221).
func EncodeQueueReply(cmd byte, count uint16) []byte {
	out := []byte{cmd, 0x02, 0, 0}
	binary.LittleEndian.PutUint16(out[2:4], count)
	return out
}

// EncodeSetBaudReq builds [0x17, 0x04, baud_LE32] verified in npreal2.c:2458-2459.
func EncodeSetBaudReq(baud uint32) []byte {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], baud)
	return EncodeTLVRequest(CmdSetBaud, b[:])
}

// EncodeXonXoffReq builds [0x18, 0x02, vstart, vstop] verified in npreal2.c:2503-2505.
func EncodeXonXoffReq(xon, xoff byte) []byte {
	return EncodeTLVRequest(CmdXonXoff, []byte{xon, xoff})
}

// EncodeWaitOQueueReq builds [0x2F, 0x04, timeout_LE32] verified in npreal2.c:4546-4547.
func EncodeWaitOQueueReq(timeout uint32) []byte {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], timeout)
	return EncodeTLVRequest(CmdWaitOQueue, b[:])
}

// EncodeTxFIFOReq builds [0x30, 0x01, fifoSize] verified in npreal2.c:4492-4494.
func EncodeTxFIFOReq(fifo byte) []byte {
	return EncodeTLVRequest(CmdTxFIFO, []byte{fifo})
}

// EncodePolling builds [0x27, 0x01, seq] verified in npreal2d.c:2203-2212.
func EncodePolling(seq byte) []byte {
	return []byte{CmdPolling, 0x01, seq}
}

// EncodeAlive builds [0x28, 0x01, seq] verified in npreal2d.c:2209-2212.
func EncodeAlive(seq byte) []byte {
	return []byte{CmdAlive, 0x01, seq}
}

// EncodeNotify builds the 4-byte ASPP_CMD_NOTIFY push [0x26, eventMask, msr, lsr]
// (npreal2d.c:2218 len1=4, npreal2.c:4175-4187).
func EncodeNotify(eventMask byte, m ModemLines, lsr byte) []byte {
	return []byte{CmdNotify, eventMask, EncodeMSR(m.DSR, m.CTS, m.DCD, m.RI), lsr}
}

// ExtractRequestFrame pops one client->server ASPP TLV frame [cmd, len, payload[len]].
// Returns (frame, consumed). If incomplete, returns (nil, 0).
func ExtractRequestFrame(buf []byte) (*ASPPFrame, int) {
	if len(buf) < 2 {
		return nil, 0
	}
	cmd := buf[0]
	plen := int(buf[1])
	// Guard against obviously corrupt stream framing.
	if plen > 128 {
		raw := []byte{cmd}
		return &ASPPFrame{Cmd: cmd, Raw: raw}, 1
	}
	total := 2 + plen
	if len(buf) < total {
		return nil, 0
	}
	raw := make([]byte, total)
	copy(raw, buf[:total])
	payload := make([]byte, plen)
	copy(payload, raw[2:total])
	return &ASPPFrame{Cmd: cmd, Payload: payload, Raw: raw}, total
}

// ResponseFrameLen returns the fixed wire length of server->client ASPP packets
// per npreal2d.c:2203-2244 and redund.c:1992-2023. Returns 0 for unknown opcode.
func ResponseFrameLen(cmd byte) int {
	switch cmd {
	case CmdNotify, CmdWaitOQueue, CmdOQueue, CmdIQueue:
		return 4
	case CmdLStatus, CmdPortInit:
		return 5
	case CmdPolling, CmdAlive,
		CmdFlowCtrl, CmdIOCTL, CmdSetBaud, CmdLineCtrl,
		CmdStartBreak, CmdStopBreak, CmdStartNotify, CmdStopNotify,
		CmdFlush, CmdHost, CmdTxFIFO, CmdXonXoff,
		CmdSetXon, CmdSetXoff, CmdPortReset, CmdResentTime:
		return 3
	default:
		return 0
	}
}

// ExtractResponseFrame pops one server->client ASPP packet from a TCP stream.
func ExtractResponseFrame(buf []byte) (*ASPPFrame, int) {
	if len(buf) == 0 {
		return nil, 0
	}
	cmd := buf[0]
	want := ResponseFrameLen(cmd)
	if want == 0 {
		raw := []byte{cmd}
		return &ASPPFrame{Cmd: cmd, Raw: raw}, 1
	}
	if len(buf) < want {
		return nil, 0
	}
	raw := make([]byte, want)
	copy(raw, buf[:want])
	payload := make([]byte, want-1)
	copy(payload, raw[1:want])
	return &ASPPFrame{Cmd: cmd, Payload: payload, Raw: raw}, want
}

// EffectiveCmdPort resolves cmdPort=0 to port+16 (default 950 -> 966).
func EffectiveCmdPort(dataPort, cmdPort int) (int, error) {
	if dataPort <= 0 || dataPort > 65535 {
		return 0, fmt.Errorf(core.Tr("无效的数据端口: %d", "Invalid data port: %d"), dataPort)
	}
	if cmdPort > 0 {
		if cmdPort > 65535 {
			return 0, fmt.Errorf(core.Tr("无效的控制端口: %d", "Invalid command port: %d"), cmdPort)
		}
		if cmdPort == dataPort {
			return 0, errors.New(core.Tr("控制端口不能与数据端口相同", "Command port must differ from data port"))
		}
		return cmdPort, nil
	}
	auto := dataPort + 16
	if auto > 65535 {
		auto = dataPort - 16
	}
	if auto <= 0 || auto == dataPort {
		return 0, errors.New(core.Tr("无法自动推导有效的控制端口，请手动指定 cmdPort", "Cannot derive a valid command port; please specify cmdPort"))
	}
	return auto, nil
}

// SanitizeText renders arbitrary serial bytes safely for logs and UI tables.
func SanitizeText(b []byte) string {
	var sb strings.Builder
	for _, c := range b {
		switch {
		case c == '\r':
			sb.WriteString(`\r`)
		case c == '\n':
			sb.WriteString(`\n`)
		case c == '\t':
			sb.WriteString(`\t`)
		case c >= 32 && c <= 126:
			sb.WriteByte(c)
		default:
			fmt.Fprintf(&sb, `<%02X>`, c)
		}
	}
	return sb.String()
}

// FormatSerialBrief formats e.g. "9600 8N1".
func FormatSerialBrief(baud, dataBits int, parity, stopBits string) string {
	p := strings.ToUpper(strings.TrimSpace(parity))
	if p == "" {
		p = "N"
	}
	sb := strings.TrimSpace(stopBits)
	if sb == "" {
		sb = "1"
	}
	return fmt.Sprintf("%d %d%s%s", baud, dataBits, p, sb)
}
