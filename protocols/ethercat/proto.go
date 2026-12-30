package ethercat

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"protosim/core"
)

// EtherCAT Frame Header constants (packet-ethercat-frame.h:27-31, packet-ethercat-frame.c:38-46, 137-139).
const (
	EtherTypeECAT     uint16 = 0x88A4
	DefaultPort       int    = 34980 // 0x88A4 registered for UDP & TCP in Wireshark
	ECATFrameTypeCmd  uint16 = 1
	ECATFrameTypeADS  uint16 = 2
	ECATFrameTypeRAW  uint16 = 3
	ECATFrameTypeNV   uint16 = 4
	ECATFrameTypeMbx  uint16 = 5
	ECATMaxLRWData           = 1486 // ethercattype.h:54
	ECATDatagramHdr          = 10
	ECATDatagramWKC          = 2
	ECATFollowsFlag   uint16 = 0x8000
	ECATCircFlag      uint16 = 0x4000
	ECATLenMask       uint16 = 0x07FF
	ECATEpochUnixDiff int64  = 946684800 // 2000-01-01 - 1970-01-01 seconds (ethercatdc.c:272)
	ECATNodeOffset    uint16 = 0x1000    // ethercatconfig.h:19
)

// EtherCAT Datagram commands (ethercattype.h:222-255, packet-ecat-datagram.c:447-558).
const (
	CmdNOP  byte = 0x00
	CmdAPRD byte = 0x01
	CmdAPWR byte = 0x02
	CmdAPRW byte = 0x03
	CmdFPRD byte = 0x04
	CmdFPWR byte = 0x05
	CmdFPRW byte = 0x06
	CmdBRD  byte = 0x07
	CmdBWR  byte = 0x08
	CmdBRW  byte = 0x09
	CmdLRD  byte = 0x0A
	CmdLWR  byte = 0x0B
	CmdLRW  byte = 0x0C
	CmdARMW byte = 0x0D
	CmdFRMW byte = 0x0E
)

// Key ESC register addresses (ethercattype.h:391-447, packet-ecat-datagram.c:1086-1197).
const (
	RegType        uint16 = 0x0000
	RegRevision    uint16 = 0x0001
	RegBuild       uint16 = 0x0002
	RegFMMUCnt     uint16 = 0x0004
	RegSMCnt       uint16 = 0x0005
	RegDPRAMSize   uint16 = 0x0006
	RegPortDes     uint16 = 0x0007
	RegESCSup      uint16 = 0x0008
	RegStAdr       uint16 = 0x0010
	RegAlias       uint16 = 0x0012
	RegDLCtl       uint16 = 0x0100
	RegDLPort      uint16 = 0x0101
	RegDLAlias     uint16 = 0x0103
	RegDLStat      uint16 = 0x0110
	RegALCtl       uint16 = 0x0120
	RegALStat      uint16 = 0x0130
	RegALStatCode  uint16 = 0x0134
	RegPDICtl      uint16 = 0x0140
	RegIRQMask     uint16 = 0x0200
	RegALEvent     uint16 = 0x0220
	RegRXErr       uint16 = 0x0300
	RegWDStatus    uint16 = 0x0440
	RegEEPCfg      uint16 = 0x0500
	RegEEPCtl      uint16 = 0x0502
	RegEEPAdr      uint16 = 0x0504
	RegEEPDat      uint16 = 0x0508
	RegFMMU0       uint16 = 0x0600
	RegSM0         uint16 = 0x0800
	RegSM0Stat     uint16 = 0x0805
	RegSM1         uint16 = 0x0808
	RegSM1Stat     uint16 = 0x080D
	RegSM2         uint16 = 0x0810
	RegSM3         uint16 = 0x0818
	RegDCTime0     uint16 = 0x0900
	RegDCSysTime   uint16 = 0x0910
	RegDCSOF       uint16 = 0x0918
	RegDCSysOffset uint16 = 0x0920
	RegDCSysDelay  uint16 = 0x0928
	RegDCCUC       uint16 = 0x0980
	RegDCSyncAct   uint16 = 0x0981
	RegDCStart0    uint16 = 0x0990
	RegDCCycle0    uint16 = 0x09A0
	RegDCCycle1    uint16 = 0x09A4

	// Default DPRAM layout inside virtual ESC (ethercatconfig.c:572-583).
	MbxSM0Addr uint16 = 0x1000 // Master -> Slave Receive Mailbox
	MbxSM0Len  uint16 = 0x0080
	MbxSM1Addr uint16 = 0x1080 // Slave -> Master Send Mailbox
	MbxSM1Len  uint16 = 0x0080
	PDOSM2Addr uint16 = 0x1100 // Outputs (Master -> Slave)
	PDOSM3Addr uint16 = 0x1180 // Inputs (Slave -> Master)

	// SII word offsets (ethercattype.h:299-309).
	SIIWordManuf    uint16 = 0x0008
	SIIWordID       uint16 = 0x000A
	SIIWordRev      uint16 = 0x000C
	SIIWordRxMbxAdr uint16 = 0x0018
	SIIWordTxMbxAdr uint16 = 0x001A
	SIIWordMbxProto uint16 = 0x001C

	// EEPROM commands (ethercattype.h:258-270).
	EEPCmdNOP    uint16 = 0x0000
	EEPCmdRead   uint16 = 0x0100
	EEPCmdWrite  uint16 = 0x0201
	EEPCmdReload uint16 = 0x0300
	EEPStatBusy  uint16 = 0x8000
	EEPStatR64   uint16 = 0x0040
)

// ESM States (ethercattype.h:155-171, soes_esc.h:72-77).
const (
	StateNone   uint8 = 0x00
	StateInit   uint8 = 0x01
	StatePreOp  uint8 = 0x02
	StateBoot   uint8 = 0x03
	StateSafeOp uint8 = 0x04
	StateOp     uint8 = 0x08
	StateAck    uint8 = 0x10
	StateError  uint8 = 0x10
)

// AL Status Codes (ethercatprint.c:96-152, soes_esc.h:106-157).
const (
	ALErrNone              uint16 = 0x0000
	ALErrUnspecified       uint16 = 0x0001
	ALErrNoMemory          uint16 = 0x0002
	ALErrInvalidStateChg   uint16 = 0x0011
	ALErrUnknownState      uint16 = 0x0012
	ALErrBootNotSupported  uint16 = 0x0013
	ALErrNoValidFirmware   uint16 = 0x0014
	ALErrInvalidBootMbxCfg uint16 = 0x0015
	ALErrInvalidMbxCfg     uint16 = 0x0016
	ALErrInvalidSMCfg      uint16 = 0x0017
	ALErrNoValidInputs     uint16 = 0x0018
	ALErrNoValidOutputs    uint16 = 0x0019
	ALErrSyncError         uint16 = 0x001A
	ALErrWatchdog          uint16 = 0x001B
	ALErrInvalidSMType     uint16 = 0x001C
	ALErrInvalidOutputSM   uint16 = 0x001D
	ALErrInvalidInputSM    uint16 = 0x001E
	ALErrInvalidDCConfig   uint16 = 0x0030
)

// Mailbox protocol types (packet-ecatmb.h:31-37).
const (
	MbxTypeErr byte = 0x00
	MbxTypeAoE byte = 0x01
	MbxTypeEoE byte = 0x02
	MbxTypeCoE byte = 0x03
	MbxTypeFoE byte = 0x04
	MbxTypeSoE byte = 0x05
	MbxTypeVoE byte = 0x0F

	MbxErrSyntax      uint16 = 0x0001
	MbxErrUnsupported uint16 = 0x0002
	MbxErrChannel     uint16 = 0x0003
	MbxErrService     uint16 = 0x0004
	MbxErrHeader      uint16 = 0x0005
	MbxErrTooShort    uint16 = 0x0006
	MbxErrNoMemory    uint16 = 0x0007
	MbxErrSize        uint16 = 0x0008
)

// CoE services & SDO constants (packet-ecatmb.h:168-246, ethercattype.h:332-366).
const (
	CoEServiceEMCY    uint16 = 1
	CoEServiceSDOReq  uint16 = 2
	CoEServiceSDORes  uint16 = 3
	CoEServiceTxPDO   uint16 = 4
	CoEServiceRxPDO   uint16 = 5
	CoEServiceSDOInfo uint16 = 8

	SDOInfoListReq  byte = 1
	SDOInfoListRes  byte = 2
	SDOInfoObjReq   byte = 3
	SDOInfoObjRes   byte = 4
	SDOInfoEntryReq byte = 5
	SDOInfoEntryRes byte = 6
	SDOInfoErrRes   byte = 7

	SDOCmdAbort byte = 0x80

	// Common SDO Abort codes (ethercatprint.c:61-93, soes_esc.h:169-203).
	AbortToggle         uint32 = 0x05030000
	AbortTimeout        uint32 = 0x05040000
	AbortInvalidCmd     uint32 = 0x05040001
	AbortUnsupported    uint32 = 0x06010000
	AbortWriteOnly      uint32 = 0x06010001
	AbortReadOnly       uint32 = 0x06010002
	AbortCANotSupported uint32 = 0x06010004
	AbortNoObject       uint32 = 0x06020000
	AbortTypeMismatch   uint32 = 0x06070010
	AbortDataTooLong    uint32 = 0x06070012
	AbortDataTooShort   uint32 = 0x06070013
	AbortNoSubIndex     uint32 = 0x06090011
	AbortValueExceeded  uint32 = 0x06090030
	AbortGeneral        uint32 = 0x08000000
	AbortWrongState     uint32 = 0x08000022
	AbortNoData         uint32 = 0x08000024
)

// FoE opcodes & SOES/SOEM 0x8000+ error codes (packet-ecatmb.h:341-363, soes_esc.h:269-281).
const (
	FoEOpRRQ  byte = 1
	FoEOpWRQ  byte = 2
	FoEOpData byte = 3
	FoEOpAck  byte = 4
	FoEOpErr  byte = 5
	FoEOpBusy byte = 6

	FoEErrNotDefined uint32 = 0x8000
	FoEErrNotFound   uint32 = 0x8001
	FoEErrAccess     uint32 = 0x8002
	FoEErrDiskFull   uint32 = 0x8003
	FoEErrIllegal    uint32 = 0x8004
	FoEErrPacketNo   uint32 = 0x8005
	FoEErrExists     uint32 = 0x8006
	FoEErrNoUser     uint32 = 0x8007
	FoEErrBootOnly   uint32 = 0x8008
	FoEErrNotInBoot  uint32 = 0x8009
	FoEErrNoRights   uint32 = 0x800A
	FoEErrProgError  uint32 = 0x800B
	FoEMaxChunk             = 112 // fits comfortably inside default 128B SM0/SM1 mailbox (128-6-6=116)
)

// SoE opcodes & element flags (ethercattype.h:380-388, ethercatsoe.h:19-32).
const (
	SoEOpReadReq  byte = 1
	SoEOpReadRes  byte = 2
	SoEOpWriteReq byte = 3
	SoEOpWriteRes byte = 4
	SoEOpNotify   byte = 5
	SoEOpEmcy     byte = 6

	SoEElemDataState byte = 0x01
	SoEElemName      byte = 0x02
	SoEElemAttr      byte = 0x04
	SoEElemUnit      byte = 0x08
	SoEElemMin       byte = 0x10
	SoEElemMax       byte = 0x20
	SoEElemValue     byte = 0x40
)

// EoE frame types & result codes (ethercateoe.h:99-120).
const (
	EoEFragData       uint16 = 0
	EoETimeStampRes   uint16 = 1
	EoESetIPReq       uint16 = 2
	EoESetIPRes       uint16 = 3
	EoESetFilterReq   uint16 = 4
	EoESetFilterRes   uint16 = 5
	EoEGetIPReq       uint16 = 6
	EoEGetIPRes       uint16 = 7
	EoEResultSuccess  uint16 = 0x0000
	EoEResultUnsup    uint16 = 0x0002
	EoEParamMac       uint32 = 0x01
	EoEParamIP        uint32 = 0x02
	EoEParamSubnet    uint32 = 0x04
	EoEParamGateway   uint32 = 0x08
	EoEParamDNS       uint32 = 0x10
	EoEParamDNSName   uint32 = 0x20
)

// Datagram represents a single EtherCAT sub-datagram.
type Datagram struct {
	Cmd         byte
	Idx         byte
	ADP         uint16
	ADO         uint16
	Circulating bool
	MoreFollows bool
	Irpt        uint16
	Data        []byte
	WKC         uint16
}

// Frame represents a complete EtherCAT frame (2B header + 1+ datagrams).
type Frame struct {
	Type      uint16 // 1=Command
	Datagrams []Datagram
}

// EncodeFrame serializes an EtherCAT frame (little-endian).
func EncodeFrame(f Frame) ([]byte, error) {
	if f.Type == 0 {
		f.Type = ECATFrameTypeCmd
	}
	if len(f.Datagrams) == 0 {
		return nil, errors.New(core.Tr("EtherCAT 帧至少需要 1 个子数据报", "EtherCAT frame requires at least 1 datagram"))
	}
	total := 0
	for _, dg := range f.Datagrams {
		if len(dg.Data) > int(ECATLenMask) {
			return nil, fmt.Errorf(core.Tr("子数据报数据长度 %d 超过 2047", "Datagram data length %d exceeds 2047"), len(dg.Data))
		}
		total += ECATDatagramHdr + len(dg.Data) + ECATDatagramWKC
	}
	if total > int(ECATLenMask) {
		return nil, fmt.Errorf(core.Tr("EtherCAT 帧总长度 %d 超过 2047", "EtherCAT frame total length %d exceeds 2047"), total)
	}
	out := make([]byte, 2+total)
	hdr := (uint16(f.Type&0x0F) << 12) | uint16(total&0x07FF)
	binary.LittleEndian.PutUint16(out[0:2], hdr)
	off := 2
	for i, dg := range f.Datagrams {
		out[off] = dg.Cmd
		out[off+1] = dg.Idx
		binary.LittleEndian.PutUint16(out[off+2:off+4], dg.ADP)
		binary.LittleEndian.PutUint16(out[off+4:off+6], dg.ADO)
		dlen := uint16(len(dg.Data) & 0x07FF)
		if dg.Circulating {
			dlen |= ECATCircFlag
		}
		if i < len(f.Datagrams)-1 || dg.MoreFollows {
			dlen |= ECATFollowsFlag
		}
		binary.LittleEndian.PutUint16(out[off+6:off+8], dlen)
		binary.LittleEndian.PutUint16(out[off+8:off+10], dg.Irpt)
		copy(out[off+10:], dg.Data)
		off += 10 + len(dg.Data)
		binary.LittleEndian.PutUint16(out[off:off+2], dg.WKC)
		off += 2
	}
	return out, nil
}

// DecodeFrame parses a complete EtherCAT frame (UDP datagram or TCP frame).
func DecodeFrame(raw []byte) (Frame, error) {
	if len(raw) < 2 {
		return Frame{}, errors.New(core.Tr("EtherCAT 帧不足 2 字节", "EtherCAT frame shorter than 2 bytes"))
	}
	hdr := binary.LittleEndian.Uint16(raw[0:2])
	length := int(hdr & ECATLenMask)
	ftype := (hdr >> 12) & 0x0F
	if 2+length > len(raw) {
		return Frame{}, fmt.Errorf(core.Tr("EtherCAT 帧长度越界: 声明 %d B, 实际 %d B", "EtherCAT frame length out of bounds: declared %d B, actual %d B"), length, len(raw)-2)
	}
	f := Frame{Type: ftype}
	end := 2 + length
	off := 2
	for off < end {
		if off+ECATDatagramHdr+ECATDatagramWKC > end {
			return Frame{}, errors.New(core.Tr("EtherCAT 子数据报头尾不完整", "Incomplete EtherCAT datagram header/footer"))
		}
		dlenWord := binary.LittleEndian.Uint16(raw[off+6 : off+8])
		dlen := int(dlenWord & ECATLenMask)
		if off+ECATDatagramHdr+dlen+ECATDatagramWKC > end {
			return Frame{}, fmt.Errorf(core.Tr("EtherCAT 子数据报载荷越界: %d B", "EtherCAT datagram payload out of bounds: %d B"), dlen)
		}
		dg := Datagram{
			Cmd:         raw[off],
			Idx:         raw[off+1],
			ADP:         binary.LittleEndian.Uint16(raw[off+2 : off+4]),
			ADO:         binary.LittleEndian.Uint16(raw[off+4 : off+6]),
			Circulating: dlenWord&ECATCircFlag != 0,
			MoreFollows: dlenWord&ECATFollowsFlag != 0,
			Irpt:        binary.LittleEndian.Uint16(raw[off+8 : off+10]),
			Data:        append([]byte(nil), raw[off+10:off+10+dlen]...),
			WKC:         binary.LittleEndian.Uint16(raw[off+10+dlen : off+12+dlen]),
		}
		f.Datagrams = append(f.Datagrams, dg)
		off += 12 + dlen
		if !dg.MoreFollows {
			break
		}
	}
	if len(f.Datagrams) == 0 {
		return Frame{}, errors.New(core.Tr("EtherCAT 帧未包含子数据报", "EtherCAT frame contains no datagrams"))
	}
	return f, nil
}

// MailboxHeader is the 6-byte EtherCAT Mailbox Header (packet-ecatmb.h:47-67).
type MailboxHeader struct {
	Length      uint16
	Address     uint16
	Channel     byte
	Priority    byte
	Type        byte
	Counter     byte
	Unsupported bool
}

func EncodeMailboxHeader(h MailboxHeader) []byte {
	out := make([]byte, 6)
	binary.LittleEndian.PutUint16(out[0:2], h.Length)
	binary.LittleEndian.PutUint16(out[2:4], h.Address)
	ctrl := uint16(h.Channel&0x3F) |
		(uint16(h.Priority&0x03) << 6) |
		(uint16(h.Type&0x0F) << 8) |
		(uint16(h.Counter&0x07) << 12)
	if h.Unsupported {
		ctrl |= 0x8000
	}
	binary.LittleEndian.PutUint16(out[4:6], ctrl)
	return out
}

func DecodeMailboxHeader(b []byte) (MailboxHeader, error) {
	if len(b) < 6 {
		return MailboxHeader{}, errors.New(core.Tr("Mailbox 头不足 6 字节", "Mailbox header shorter than 6 bytes"))
	}
	ctrl := binary.LittleEndian.Uint16(b[4:6])
	return MailboxHeader{
		Length:      binary.LittleEndian.Uint16(b[0:2]),
		Address:     binary.LittleEndian.Uint16(b[2:4]),
		Channel:     byte(ctrl & 0x3F),
		Priority:    byte((ctrl >> 6) & 0x03),
		Type:        byte((ctrl >> 8) & 0x0F),
		Counter:     byte((ctrl >> 12) & 0x07),
		Unsupported: ctrl&0x8000 != 0,
	}, nil
}

func cmdName(cmd byte) string {
	switch cmd {
	case CmdNOP:
		return "NOP"
	case CmdAPRD:
		return "APRD"
	case CmdAPWR:
		return "APWR"
	case CmdAPRW:
		return "APRW"
	case CmdFPRD:
		return "FPRD"
	case CmdFPWR:
		return "FPWR"
	case CmdFPRW:
		return "FPRW"
	case CmdBRD:
		return "BRD"
	case CmdBWR:
		return "BWR"
	case CmdBRW:
		return "BRW"
	case CmdLRD:
		return "LRD"
	case CmdLWR:
		return "LWR"
	case CmdLRW:
		return "LRW"
	case CmdARMW:
		return "ARMW"
	case CmdFRMW:
		return "FRMW"
	default:
		return fmt.Sprintf("CMD(0x%02X)", cmd)
	}
}

func stateName(st uint8) string {
	base := st & 0x0F
	s := map[uint8]string{
		StateInit:   "INIT",
		StatePreOp:  "PRE_OP",
		StateBoot:   "BOOT",
		StateSafeOp: "SAFE_OP",
		StateOp:     "OP",
	}[base]
	if s == "" {
		s = fmt.Sprintf("0x%02X", base)
	}
	if st&StateError != 0 {
		s += "+ERR"
	}
	return s
}

func alStatusCodeText(code uint16) string {
	m := map[uint16]string{
		0x0000: core.Tr("No error (正常)", "No error"),
		0x0001: core.Tr("Unspecified error (未指定错误)", "Unspecified error"),
		0x0002: core.Tr("No memory (内存不足)", "No memory"),
		0x0011: core.Tr("Invalid requested state change (非法状态迁移)", "Invalid requested state change"),
		0x0012: core.Tr("Unknown requested state (未知状态)", "Unknown requested state"),
		0x0013: "Bootstrap not supported",
		0x0014: "No valid firmware",
		0x0015: "Invalid bootstrap mailbox configuration",
		0x0016: core.Tr("Invalid mailbox configuration (SM0/SM1 邮箱配置错误)", "Invalid mailbox configuration (SM0/SM1)"),
		0x0017: "Invalid sync manager configuration",
		0x0018: "No valid inputs available",
		0x0019: "No valid outputs",
		0x001A: "Synchronization error",
		0x001B: "Sync manager watchdog",
		0x001C: "Invalid sync manager types",
		0x001D: core.Tr("Invalid output configuration (SM2 错误)", "Invalid output configuration (SM2)"),
		0x001E: core.Tr("Invalid input configuration (SM3 错误)", "Invalid input configuration (SM3)"),
		0x0030: "Invalid DC SYNC configuration",
		0x0043: "MBX_COE error",
		0x0044: "MBX_FOE error",
		0x0045: "MBX_SOE error",
		0x0050: "EEPROM no access",
		0x0051: "EEPROM error",
	}
	if txt, ok := m[code]; ok {
		return fmt.Sprintf("0x%04X %s", code, txt)
	}
	return fmt.Sprintf("0x%04X", code)
}

func sdoAbortText(code uint32) string {
	m := map[uint32]string{
		0x00000000: "No error",
		0x05030000: "Toggle bit not changed",
		0x05040000: "SDO protocol timeout",
		0x05040001: "Invalid command specifier",
		0x06010000: "Unsupported access",
		0x06010001: "Read of write-only object",
		0x06010002: "Write of read-only object",
		0x06010004: "Complete access not supported",
		0x06020000: "Object does not exist",
		0x06070010: "Data type/length mismatch",
		0x06070012: "Data type too high",
		0x06070013: "Data type too low",
		0x06090011: "Subindex does not exist",
		0x06090030: "Value range exceeded",
		0x08000000: "General error",
		0x08000022: "Present device state forbids access",
		0x08000024: "No data available",
	}
	if txt, ok := m[code]; ok {
		return fmt.Sprintf("0x%08X %s", code, txt)
	}
	return fmt.Sprintf("0x%08X", code)
}

func foeErrorText(code uint32) string {
	m := map[uint32]string{
		0x8000: "Not defined",
		0x8001: "File not found",
		0x8002: "Access denied",
		0x8003: "Disk full",
		0x8004: "Illegal operation",
		0x8005: "Incorrect packet number",
		0x8006: "File already exists",
		0x8007: "No such user",
		0x8008: "Only permitted in BOOT state",
		0x8009: "Not permitted in BOOT state",
		0x800A: "No rights / bad password",
		0x800B: "Program error",
		0x800C: "Checksum error",
	}
	if txt, ok := m[code]; ok {
		return fmt.Sprintf("0x%04X %s", code, txt)
	}
	return fmt.Sprintf("0x%04X", code)
}

func mbxTypeName(t byte) string {
	switch t {
	case MbxTypeErr:
		return "ERR"
	case MbxTypeAoE:
		return "AoE"
	case MbxTypeEoE:
		return "EoE"
	case MbxTypeCoE:
		return "CoE"
	case MbxTypeFoE:
		return "FoE"
	case MbxTypeSoE:
		return "SoE"
	case MbxTypeVoE:
		return "VoE"
	default:
		return fmt.Sprintf("Type%d", t)
	}
}

func formatIDN(idn uint16) string {
	prefix := "S"
	if idn&0x8000 != 0 {
		prefix = "P"
	}
	return fmt.Sprintf("%s-%d-%04d", prefix, (idn>>12)&0x07, idn&0x0FFF)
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
