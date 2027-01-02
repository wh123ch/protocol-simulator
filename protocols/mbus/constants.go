// Package mbus implements the wired M-Bus (Meter-Bus) protocol per
// EN 13757-2 (FT 1.2 link layer) and EN 13757-3 (application layer).
//
// It supports both standard wired serial mode (default 2400 8E1) and
// M-Bus-over-TCP transparent FT 1.2 gateway mode (default port 10001).
package mbus

import (
	"errors"
	"fmt"

	"protosim/core"
)

const (
	ProtocolID           = "mbus"
	DefaultPort          = 10001
	ServerConfigFileName = "mbus-server.json"

	TransportTCP    = "tcp"
	TransportSerial = "serial"

	// FT 1.2 delimiters (EN 13757-2 / libmbus mbus-protocol.h).
	StartACK   byte = 0xE5
	StartShort byte = 0x10
	StartLong  byte = 0x68
	StopByte   byte = 0x16

	// MaxPayloadLen is the maximum application data length after CI (L = 3 + len(data) <= 255).
	MaxPayloadLen = 252
	VarHeaderLen  = 12
	FixedDataLen  = 16

	// Addressing constants (EN 13757-2 / EN 13757-3).
	MaxPrimaryAddr        uint8 = 250
	AddrSecondary         uint8 = 0xFD // 253: network layer / secondary addressing
	AddrBroadcastReply    uint8 = 0xFE // 254: broadcast with reply
	AddrBroadcastNoReply  uint8 = 0xFF // 255: broadcast without reply

	// Control field bit masks.
	CtrlDIR byte = 0x40 // 1 = Master->Slave, 0 = Slave->Master
	CtrlFCB byte = 0x20 // Master->Slave: Frame Count Bit
	CtrlACD byte = 0x20 // Slave->Master: Access Demand
	CtrlFCV byte = 0x10 // Master->Slave: Frame Count Valid
	CtrlDFC byte = 0x10 // Slave->Master: Data Flow Control (busy)
	CtrlFC  byte = 0x0F

	// Primary (Master -> Slave) control field base values.
	CtrlSNDNKE byte = 0x40 // Initialization of slave
	CtrlSNDUD  byte = 0x53 // Send user data (FCV=1, FCB=0; 0x73 when FCB=1)
	CtrlREQUD1 byte = 0x5A // Request Class 1 data / alarm (FCV=1, FCB=0; 0x7A when FCB=1)
	CtrlREQUD2 byte = 0x5B // Request Class 2 data / meter readout (FCV=1, FCB=0; 0x7B when FCB=1)

	// Secondary (Slave -> Master) control field base value.
	CtrlRSPUD byte = 0x08 // Respond user data (0x18 DFC, 0x28 ACD, 0x38 ACD+DFC)

	// Control Information (CI) codes: Master -> Slave.
	CIAppReset      byte = 0x50 // Application reset (optional 1B subcode)
	CIDataSend      byte = 0x51 // Mode 1 data send (e.g. 0x01 0x7A <newPrimaryAddr>)
	CISelectSlave   byte = 0x52 // Mode 1 secondary address selection
	CISyncAction    byte = 0x54 // Synchronize action
	CIDataSendMSB   byte = 0x55 // Mode 2 data send
	CISelectMSB     byte = 0x56 // Mode 2 secondary address selection
	CIBaud300       byte = 0xB8
	CIBaud600       byte = 0xB9
	CIBaud1200      byte = 0xBA
	CIBaud2400      byte = 0xBB
	CIBaud4800      byte = 0xBC
	CIBaud9600      byte = 0xBD
	CIBaud19200     byte = 0xBE
	CIBaud38400     byte = 0xBF

	// Control Information (CI) codes: Slave -> Master.
	CIErrorGeneral  byte = 0x70 // General application error (1B error code)
	CIStatusAlarm   byte = 0x71 // Report of alarm status
	CIRespVariable  byte = 0x72 // Mode 1 variable data respond (12B fixed header + records)
	CIRespFixed     byte = 0x73 // Mode 1 fixed data respond (16B)
	CIRespVarMSB    byte = 0x76 // Mode 2 variable data respond
	CIRespFixedMSB  byte = 0x77 // Mode 2 fixed data respond
	CIRespVarNoHdr  byte = 0x78 // Variable data respond without 12B fixed header

	// Special DIF bytes.
	DIFExtBit        byte = 0x80
	DIFStorageLSB    byte = 0x40
	DIFFunctionMask  byte = 0x30
	DIFDataMask      byte = 0x0F
	DIFMfgSpecific   byte = 0x0F
	DIFMoreRecords   byte = 0x1F
	DIFIdleFiller    byte = 0x2F

	// VIF extension bit & tables.
	VIFExtBit        byte = 0x80
	VIFMask          byte = 0x7F
	VIFExtFB         byte = 0xFB
	VIFExtFC         byte = 0xFC
	VIFExtFD         byte = 0xFD
	VIFCustomASCII   byte = 0x7C
	VIFMfgSpecific   byte = 0x7F
	VIFMfgSpecificE  byte = 0xFF

	// Max DIFE/VIFE chain lengths (EN 13757-3 / libmbus).
	MaxDIFEs = 10
	MaxVIFEs = 10

	// Common medium codes (EN 13757-3 / libmbus).
	MediumOther       byte = 0x00
	MediumOil         byte = 0x01
	MediumElectricity byte = 0x02
	MediumGas         byte = 0x03
	MediumHeatOutlet  byte = 0x04
	MediumSteam       byte = 0x05
	MediumHotWater    byte = 0x06
	MediumWater       byte = 0x07
	MediumHeatCost    byte = 0x08
	MediumComprAir    byte = 0x09
	MediumCoolOutlet  byte = 0x0A
	MediumCoolInlet   byte = 0x0B
	MediumHeatInlet   byte = 0x0C
	MediumHeatCool    byte = 0x0D
	MediumBusSystem   byte = 0x0E
	MediumUnknown     byte = 0x0F
	MediumColdWater   byte = 0x16
	MediumDualWater   byte = 0x17
	MediumPressure    byte = 0x18
	MediumRoomSensor  byte = 0x1B

	// General application error codes (CI=0x70).
	ErrCodeUnspecified    byte = 0x00
	ErrCodeUnimplemented  byte = 0x01
	ErrCodeBufferTooLong  byte = 0x02
	ErrCodeTooManyRecords byte = 0x03
	ErrCodePrematureEnd   byte = 0x04
	ErrCodeTooManyDIFEs   byte = 0x05
	ErrCodeTooManyVIFEs   byte = 0x06
	ErrCodeReserved       byte = 0x07
	ErrCodeAppBusy        byte = 0x08
	ErrCodeTooManyReads   byte = 0x09
)

// Sentinel framing/protocol errors.
var (
	ErrFrameEmpty    = errors.New("mbus: empty frame")
	ErrFrameHeader   = errors.New("mbus: invalid frame header")
	ErrFrameStop     = errors.New("mbus: invalid stop byte")
	ErrFrameChecksum = errors.New("mbus: checksum mismatch")
	ErrFrameTooLong  = errors.New("mbus: frame payload too long")
	ErrCollision     = errors.New("mbus: secondary address collision")
	ErrNoResponse    = errors.New("mbus: no matching slave response")
)

// SimulatedCollisionBytes models garbled bus bytes emitted when >1 slave matches a wildcard mask.
var SimulatedCollisionBytes = []byte{0xFF, 0x00}

// CFieldOp classifies the primary/secondary C-field ignoring FCB/ACD/DFC bits.
func CFieldOp(c byte) string {
	if c&CtrlDIR != 0 {
		switch c & 0x4F {
		case 0x40:
			return "SND_NKE"
		case 0x43:
			return "SND_UD"
		case 0x4A:
			return "REQ_UD1"
		case 0x4B:
			return "REQ_UD2"
		default:
			return fmt.Sprintf("M2S_0x%02X", c)
		}
	}
	if c&CtrlFC == 0x08 {
		return "RSP_UD"
	}
	return fmt.Sprintf("S2M_0x%02X", c)
}

// CFuncName returns a localized description of an M-Bus C-field byte.
func CFuncName(c byte) string {
	if c&CtrlDIR != 0 {
		switch c & 0x4F {
		case 0x40:
			return core.Tr("SND_NKE 链路初始化", "SND_NKE Link Init")
		case 0x43:
			return core.Tr("SND_UD 发送用户数据", "SND_UD Send User Data")
		case 0x4A:
			return core.Tr("REQ_UD1 请求1级数据/告警", "REQ_UD1 Request Class 1 / Alarm")
		case 0x4B:
			return core.Tr("REQ_UD2 请求2级数据/抄表", "REQ_UD2 Request Class 2 / Readout")
		default:
			return fmt.Sprintf(core.Tr("主站控制码 0x%02X", "Master C-Field 0x%02X"), c)
		}
	}
	if c&CtrlFC == 0x08 {
		return core.Tr("RSP_UD 响应用户数据", "RSP_UD Respond User Data")
	}
	return fmt.Sprintf(core.Tr("从站控制码 0x%02X", "Slave C-Field 0x%02X"), c)
}

// CIName returns a localized description of an M-Bus CI-field byte.
func CIName(ci byte) string {
	switch ci {
	case CIAppReset:
		return core.Tr("应用复位 (0x50)", "Application Reset (0x50)")
	case CIDataSend:
		return core.Tr("数据发送 Mode1 (0x51)", "Data Send Mode1 (0x51)")
	case CISelectSlave:
		return core.Tr("二级地址选择 Mode1 (0x52)", "Select Secondary Mode1 (0x52)")
	case CISyncAction:
		return core.Tr("同步动作 (0x54)", "Synchronize Action (0x54)")
	case CIDataSendMSB:
		return core.Tr("数据发送 Mode2 (0x55)", "Data Send Mode2 (0x55)")
	case CISelectMSB:
		return core.Tr("二级地址选择 Mode2 (0x56)", "Select Secondary Mode2 (0x56)")
	case CIBaud300:
		return core.Tr("设置波特率 300 (0xB8)", "Set Baudrate 300 (0xB8)")
	case CIBaud600:
		return core.Tr("设置波特率 600 (0xB9)", "Set Baudrate 600 (0xB9)")
	case CIBaud1200:
		return core.Tr("设置波特率 1200 (0xBA)", "Set Baudrate 1200 (0xBA)")
	case CIBaud2400:
		return core.Tr("设置波特率 2400 (0xBB)", "Set Baudrate 2400 (0xBB)")
	case CIBaud4800:
		return core.Tr("设置波特率 4800 (0xBC)", "Set Baudrate 4800 (0xBC)")
	case CIBaud9600:
		return core.Tr("设置波特率 9600 (0xBD)", "Set Baudrate 9600 (0xBD)")
	case CIBaud19200:
		return core.Tr("设置波特率 19200 (0xBE)", "Set Baudrate 19200 (0xBE)")
	case CIBaud38400:
		return core.Tr("设置波特率 38400 (0xBF)", "Set Baudrate 38400 (0xBF)")
	case CIErrorGeneral:
		return core.Tr("通用应用错误 (0x70)", "General Application Error (0x70)")
	case CIStatusAlarm:
		return core.Tr("告警状态报告 (0x71)", "Alarm Status Report (0x71)")
	case CIRespVariable:
		return core.Tr("可变数据响应 Mode1 (0x72)", "Variable Data Respond Mode1 (0x72)")
	case CIRespFixed:
		return core.Tr("固定数据响应 Mode1 (0x73)", "Fixed Data Respond Mode1 (0x73)")
	case CIRespVarMSB:
		return core.Tr("可变数据响应 Mode2 (0x76)", "Variable Data Respond Mode2 (0x76)")
	case CIRespFixedMSB:
		return core.Tr("固定数据响应 Mode2 (0x77)", "Fixed Data Respond Mode2 (0x77)")
	case CIRespVarNoHdr:
		return core.Tr("无头可变数据响应 (0x78)", "Headerless Variable Data (0x78)")
	default:
		return fmt.Sprintf("CI=0x%02X", ci)
	}
}

// BaudFromCI converts CI=0xB8..0xBF into baud rate, returning ok=false otherwise.
func BaudFromCI(ci byte) (int, bool) {
	switch ci {
	case CIBaud300:
		return 300, true
	case CIBaud600:
		return 600, true
	case CIBaud1200:
		return 1200, true
	case CIBaud2400:
		return 2400, true
	case CIBaud4800:
		return 4800, true
	case CIBaud9600:
		return 9600, true
	case CIBaud19200:
		return 19200, true
	case CIBaud38400:
		return 38400, true
	default:
		return 0, false
	}
}

// MediumName returns a localized M-Bus medium description.
func MediumName(m byte) string {
	switch m {
	case MediumOther:
		return core.Tr("其他", "Other")
	case MediumOil:
		return core.Tr("燃油", "Oil")
	case MediumElectricity:
		return core.Tr("电表", "Electricity")
	case MediumGas:
		return core.Tr("燃气表", "Gas")
	case MediumHeatOutlet:
		return core.Tr("热量表(回水)", "Heat: Outlet")
	case MediumSteam:
		return core.Tr("蒸汽", "Steam")
	case MediumHotWater:
		return core.Tr("热水表", "Hot Water (30-90°C)")
	case MediumWater:
		return core.Tr("水表", "Water")
	case MediumHeatCost:
		return core.Tr("热分配表", "Heat Cost Allocator")
	case MediumComprAir:
		return core.Tr("压缩空气", "Compressed Air")
	case MediumCoolOutlet:
		return core.Tr("冷量表(回水)", "Cooling: Outlet")
	case MediumCoolInlet:
		return core.Tr("冷量表(供水)", "Cooling: Inlet")
	case MediumHeatInlet:
		return core.Tr("热量表(供水)", "Heat: Inlet")
	case MediumHeatCool:
		return core.Tr("冷热量表", "Heat/Cooling")
	case MediumBusSystem:
		return core.Tr("总线/系统", "Bus/System")
	case MediumUnknown:
		return core.Tr("未知介质", "Unknown")
	case MediumColdWater:
		return core.Tr("冷水表", "Cold Water")
	case MediumDualWater:
		return core.Tr("双水表", "Dual Water")
	case MediumPressure:
		return core.Tr("压力表", "Pressure")
	case MediumRoomSensor:
		return core.Tr("室温传感器", "Ambient Sensor")
	default:
		return fmt.Sprintf("0x%02X", m)
	}
}

// ErrorCodeName returns a localized description of a CI=0x70 error code.
func ErrorCodeName(code byte) string {
	switch code {
	case ErrCodeUnspecified:
		return core.Tr("未指定错误 (0x00)", "Unspecified error (0x00)")
	case ErrCodeUnimplemented:
		return core.Tr("未实现的 CI 域 (0x01)", "Unimplemented CI-field (0x01)")
	case ErrCodeBufferTooLong:
		return core.Tr("缓冲过长被截断 (0x02)", "Buffer too long, truncated (0x02)")
	case ErrCodeTooManyRecords:
		return core.Tr("记录数过多 (0x03)", "Too many records (0x03)")
	case ErrCodePrematureEnd:
		return core.Tr("记录提前结束 (0x04)", "Premature end of record (0x04)")
	case ErrCodeTooManyDIFEs:
		return core.Tr("DIFE 超过 10 字节 (0x05)", "More than 10 DIFEs (0x05)")
	case ErrCodeTooManyVIFEs:
		return core.Tr("VIFE 超过 10 字节 (0x06)", "More than 10 VIFEs (0x06)")
	case ErrCodeReserved:
		return core.Tr("保留错误码 (0x07)", "Reserved (0x07)")
	case ErrCodeAppBusy:
		return core.Tr("应用忙 (0x08)", "Application busy (0x08)")
	case ErrCodeTooManyReads:
		return core.Tr("抄读次数超限 (0x09)", "Too many readouts (0x09)")
	default:
		return fmt.Sprintf(core.Tr("未知应用错误 (0x%02X)", "Unknown error (0x%02X)"), code)
	}
}

// FunctionFieldName returns the localized DIF function field label.
func FunctionFieldName(dif byte) string {
	switch dif & DIFFunctionMask {
	case 0x00:
		return core.Tr("瞬时值", "Instantaneous")
	case 0x10:
		return core.Tr("最大值", "Maximum")
	case 0x20:
		return core.Tr("最小值", "Minimum")
	case 0x30:
		return core.Tr("错误态值", "Error state")
	default:
		return ""
	}
}

// AddrLabel returns a localized label for an M-Bus primary/special address.
func AddrLabel(a uint8) string {
	switch a {
	case AddrSecondary:
		return core.Tr("253 (0xFD 二级寻址)", "253 (0xFD Secondary)")
	case AddrBroadcastReply:
		return core.Tr("254 (0xFE 广播-应答)", "254 (0xFE Broadcast-Reply)")
	case AddrBroadcastNoReply:
		return core.Tr("255 (0xFF 广播-无应答)", "255 (0xFF Broadcast-NoReply)")
	default:
		return fmt.Sprintf("%d (0x%02X)", a, a)
	}
}

func boolBit(b bool) int {
	if b {
		return 1
	}
	return 0
}
