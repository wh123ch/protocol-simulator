// Package c37118 implements the IEEE Std C37.118.2-2011 Synchrophasor
// protocol for power systems (PMU/PDC server and PDC client) over TCP and UDP.
package c37118

import (
	"errors"
	"fmt"

	"protosim/core"
)

const (
	ProtocolID           = "c37118"
	DefaultTCPPort       = 4712
	DefaultUDPPort       = 4713
	ServerConfigFileName = "c37118-server.json"

	TransportTCP  = "tcp"
	TransportUDP  = "udp"
	TransportBoth = "both"

	// Sync byte 0 is always 0xAA.
	SyncByte byte = 0xAA

	// Standard frame header (14B) + CRC (2B).
	HeaderSize    = 14
	CRCSize       = 2
	MinFrameSize  = HeaderSize + CRCSize // 16 bytes
	MaxFrameSize  = 65535
	ChanNameLen   = 16
	GlobalPMUIDLen = 16

	// Frame types encoded in bits 6..4 of SYNC byte 1.
	FrameTypeData   uint8 = 0
	FrameTypeHeader uint8 = 1
	FrameTypeCFG1   uint8 = 2
	FrameTypeCFG2   uint8 = 3
	FrameTypeCMD    uint8 = 4
	FrameTypeCFG3   uint8 = 5

	// Standard version values encoded in bits 3..0 of SYNC byte 1.
	Version2005 uint8 = 1
	Version2011 uint8 = 2

	// Command codes (Table 15, IEEE C37.118.2-2011).
	CmdDataOff  uint16 = 0x0001
	CmdDataOn   uint16 = 0x0002
	CmdSendHDR  uint16 = 0x0003
	CmdSendCFG1 uint16 = 0x0004
	CmdSendCFG2 uint16 = 0x0005
	CmdSendCFG3 uint16 = 0x0006
	CmdExtended uint16 = 0x0008

	// FORMAT word bits in CFG-1 / CFG-2 / CFG-3.
	FormatPolar     uint16 = 0x0001 // 0=rectangular, 1=polar
	FormatPhasorF32 uint16 = 0x0002 // 0=int16, 1=float32
	FormatAnalogF32 uint16 = 0x0004 // 0=int16, 1=float32
	FormatFreqF32   uint16 = 0x0008 // 0=int16, 1=float32

	// FNOM nominal frequency bit.
	FNom50Hz uint16 = 0x0001 // 1=50Hz, 0=60Hz

	// STAT word masks (Data Frame).
	StatDataErrMask  uint16 = 0xC000 // bits 15..14
	StatPMUSyncBit   uint16 = 0x2000 // bit 13: 1=not synced
	StatDataSortBit  uint16 = 0x1000 // bit 12: 1=by arrival
	StatTriggerBit   uint16 = 0x0800 // bit 11: 1=trigger detected
	StatCfgChangeBit uint16 = 0x0400 // bit 10: 1=cfg change pending
	StatDataModBit   uint16 = 0x0200 // bit 9:  1=modified by post-processing
	StatTQMask       uint16 = 0x01C0 // bits 8..6
	StatUnlockedMask uint16 = 0x0030 // bits 5..4
	StatTrigReasMask uint16 = 0x000F // bits 3..0

	// Common preset STAT error flags for fault injection.
	StatErrPMUNoInfo uint16 = 0x4000 // bits 15..14 = 01
	StatErrTestMode  uint16 = 0x8000 // bits 15..14 = 10
	StatErrInvalid   uint16 = 0xC000 // bits 15..14 = 11

	// PHUNIT MSB: 0 = Voltage, 1 = Current.
	PhUnitVoltage uint8 = 0
	PhUnitCurrent uint8 = 1

	// Default TIME_BASE (1 us resolution).
	DefaultTimeBase uint32 = 1000000

	// Absent data sentinel for 16-bit signed phasor fields.
	AbsentInt16 int16 = -32768
)

var (
	ErrFrameTooShort = errors.New("c37118: frame shorter than 16 bytes")
	ErrBadSync       = errors.New("c37118: invalid sync byte (expected 0xAA)")
	ErrBadFrameSize  = errors.New("c37118: invalid framesize")
	ErrBadCRC        = errors.New("c37118: CRC-16-CCITT mismatch")
	ErrUnknownType   = errors.New("c37118: unknown frame type")
	ErrNoConfig      = errors.New("c37118: no CFG-2/CFG-3 available to decode data frame")
	ErrCfgMismatch   = errors.New("c37118: data frame payload size does not match config")
	ErrFragCFG3      = errors.New("c37118: fragmented CFG-3 (CONT_IDX != 0) is not supported")
)

func FrameTypeShort(t uint8) string {
	switch t {
	case FrameTypeData:
		return "DATA"
	case FrameTypeHeader:
		return "HDR"
	case FrameTypeCFG1:
		return "CFG-1"
	case FrameTypeCFG2:
		return "CFG-2"
	case FrameTypeCMD:
		return "CMD"
	case FrameTypeCFG3:
		return "CFG-3"
	default:
		return fmt.Sprintf("TYPE-%d", t)
	}
}

func FrameTypeName(t uint8) string {
	switch t {
	case FrameTypeData:
		return core.Tr("数据帧 (Data Frame)", "Data Frame")
	case FrameTypeHeader:
		return core.Tr("头信息帧 (Header Frame)", "Header Frame")
	case FrameTypeCFG1:
		return core.Tr("配置帧 1 (CFG-1)", "Configuration Frame 1 (CFG-1)")
	case FrameTypeCFG2:
		return core.Tr("配置帧 2 (CFG-2)", "Configuration Frame 2 (CFG-2)")
	case FrameTypeCMD:
		return core.Tr("命令帧 (Command Frame)", "Command Frame")
	case FrameTypeCFG3:
		return core.Tr("配置帧 3 (CFG-3)", "Configuration Frame 3 (CFG-3)")
	default:
		return fmt.Sprintf(core.Tr("未知帧类型 (%d)", "Unknown frame type (%d)"), t)
	}
}

func CmdShort(cmd uint16) string {
	switch cmd {
	case CmdDataOff:
		return "CMD-OFF"
	case CmdDataOn:
		return "CMD-ON"
	case CmdSendHDR:
		return "CMD-HDR"
	case CmdSendCFG1:
		return "CMD-CFG1"
	case CmdSendCFG2:
		return "CMD-CFG2"
	case CmdSendCFG3:
		return "CMD-CFG3"
	case CmdExtended:
		return "CMD-EXT"
	default:
		return fmt.Sprintf("CMD-0x%04X", cmd)
	}
}

func CmdName(cmd uint16) string {
	switch cmd {
	case CmdDataOff:
		return core.Tr("关闭数据发送 (Turn off data)", "Turn off data transmission")
	case CmdDataOn:
		return core.Tr("开启数据发送 (Turn on data)", "Turn on data transmission")
	case CmdSendHDR:
		return core.Tr("请求 HDR 头信息帧 (Send HDR)", "Send HDR frame")
	case CmdSendCFG1:
		return core.Tr("请求 CFG-1 能力配置帧 (Send CFG-1)", "Send CFG-1 frame")
	case CmdSendCFG2:
		return core.Tr("请求 CFG-2 当前配置帧 (Send CFG-2)", "Send CFG-2 frame")
	case CmdSendCFG3:
		return core.Tr("请求 CFG-3 扩展配置帧 (Send CFG-3)", "Send CFG-3 frame")
	case CmdExtended:
		return core.Tr("扩展命令帧 (Extended frame)", "Extended frame")
	default:
		if cmd >= 0x0100 && cmd <= 0x0FFF {
			return fmt.Sprintf(core.Tr("用户自定义命令 (0x%04X)", "User-defined command (0x%04X)"), cmd)
		}
		return fmt.Sprintf(core.Tr("保留命令码 (0x%04X)", "Reserved command (0x%04X)"), cmd)
	}
}

func TimeQualityName(tq uint8) string {
	switch tq & 0x0F {
	case 0x0:
		return core.Tr("正常锁定 UTC", "Normal, clock locked")
	case 0x1:
		return core.Tr("未锁定 (<1 ns)", "Unlocked (<1 ns)")
	case 0x2:
		return core.Tr("未锁定 (<10 ns)", "Unlocked (<10 ns)")
	case 0x3:
		return core.Tr("未锁定 (<100 ns)", "Unlocked (<100 ns)")
	case 0x4:
		return core.Tr("未锁定 (<1 µs)", "Unlocked (<1 µs)")
	case 0x5:
		return core.Tr("未锁定 (<10 µs)", "Unlocked (<10 µs)")
	case 0x6:
		return core.Tr("未锁定 (<100 µs)", "Unlocked (<100 µs)")
	case 0x7:
		return core.Tr("未锁定 (<1 ms)", "Unlocked (<1 ms)")
	case 0x8:
		return core.Tr("未锁定 (<10 ms)", "Unlocked (<10 ms)")
	case 0x9:
		return core.Tr("未锁定 (<100 ms)", "Unlocked (<100 ms)")
	case 0xA:
		return core.Tr("未锁定 (<1 s)", "Unlocked (<1 s)")
	case 0xB:
		return core.Tr("未锁定 (<10 s)", "Unlocked (<10 s)")
	case 0xF:
		return core.Tr("时钟故障，时间不可靠", "Clock failure, time unreliable")
	default:
		return fmt.Sprintf(core.Tr("保留 (0x%X)", "Reserved (0x%X)"), tq&0x0F)
	}
}

func StatErrorDesc(stat uint16) string {
	switch (stat & StatDataErrMask) >> 14 {
	case 0:
		return core.Tr("正常数据", "Good measurement data")
	case 1:
		return core.Tr("PMU 错误（无详情）", "PMU error (no info)")
	case 2:
		return core.Tr("测试模式/缺失数据", "Test mode / absent data")
	case 3:
		return core.Tr("PMU 错误（数据无效）", "PMU error (do not use)")
	default:
		return ""
	}
}

func AnalogTypeName(kind uint8) string {
	switch kind {
	case 0:
		return core.Tr("单点采样", "Single point-on-wave")
	case 1:
		return core.Tr("有效值 RMS", "RMS of analog input")
	case 2:
		return core.Tr("峰值 Peak", "Peak of analog input")
	case 3, 4:
		return core.Tr("未定义", "Undefined")
	default:
		if kind >= 65 {
			return core.Tr("用户自定义", "User defined")
		}
		return core.Tr("保留", "Reserved")
	}
}

func FormatBitsSummary(format uint16) string {
	phNot := core.Tr("直角坐标", "Rect")
	if format&FormatPolar != 0 {
		phNot = core.Tr("极坐标", "Polar")
	}
	phTyp := "int16"
	if format&FormatPhasorF32 != 0 {
		phTyp = "float32"
	}
	anTyp := "int16"
	if format&FormatAnalogF32 != 0 {
		anTyp = "float32"
	}
	frTyp := "int16"
	if format&FormatFreqF32 != 0 {
		frTyp = "float32"
	}
	return fmt.Sprintf("PH:%s/%s AN:%s FR:%s", phTyp, phNot, anTyp, frTyp)
}
