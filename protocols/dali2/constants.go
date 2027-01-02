package dali2

import (
	"errors"

	"protosim/core"
)

const (
	ProtocolID           = "dali2"
	ProtocolName         = "DALI-2"
	DefaultPort          = 50200
	ServerConfigFileName = "dali2-server.json"

	TransportTCP    = "tcp"
	TransportSerial = "serial"
)

// TCP Gateway framing constants: 0xAA <bits> <b0> [b1] [b2] <xor>
// xor = bits ^ b0 ^ ... (excludes sync header 0xAA).
const (
	TCPFrameSync byte = 0xAA

	BitsSilence   byte = 0x00 // 0B payload: gateway marker for bus silence (NO)
	BitsBackward  byte = 0x08 // 1B payload: 8-bit backward answer frame
	BitsCollision byte = 0x09 // 1B payload: 8-bit backward framing error (multi-YES collision)
	BitsForward16 byte = 0x10 // 2B payload: 16-bit forward frame (IEC 62386-102)
	BitsForward24 byte = 0x18 // 3B payload: 24-bit forward frame (IEC 62386-103)
)

// Common DALI byte constants.
const (
	DALIYes  byte = 0xFF
	DALIMask byte = 0xFF

	AddrBroadcastDAPC        byte = 0xFE
	AddrBroadcastCmd         byte = 0xFF
	AddrUnaddressedDAPC      byte = 0xFC
	AddrUnaddressedCmd       byte = 0xFD
	DevAddrBroadcast         byte = 0xFF
	DevAddrUnaddressed       byte = 0xFD
	DevInstDevice            byte = 0xFE
	DevInstFeatureDevice     byte = 0xFC
	DevInstBroadcast         byte = 0xFF
	DevInstFeatureBroadcast  byte = 0xFD
	MaxLuminaires                 = 64
	MaxGroups                     = 16
	MaxScenes                     = 16
	DefaultSendTwiceWindowMs      = 100
)

// IEC 62386-102 Table 15 standard control gear commands (S=1, non-special address byte).
const (
	CmdOff                    byte = 0x00
	CmdUp                     byte = 0x01
	CmdDown                   byte = 0x02
	CmdStepUp                 byte = 0x03
	CmdStepDown               byte = 0x04
	CmdRecallMaxLevel         byte = 0x05
	CmdRecallMinLevel         byte = 0x06
	CmdStepDownAndOff         byte = 0x07
	CmdOnAndStepUp            byte = 0x08
	CmdEnableDAPCSequence     byte = 0x09
	CmdGoToLastActiveLevel    byte = 0x0A
	CmdContinuousUp           byte = 0x0B
	CmdContinuousDown         byte = 0x0C
	CmdGoToSceneBase          byte = 0x10 // 0x10..0x1F
	CmdReset                  byte = 0x20
	CmdStoreActualLevelInDTR0 byte = 0x21
	CmdSavePersistentVars     byte = 0x22
	CmdSetOperatingMode       byte = 0x23
	CmdResetMemoryBank        byte = 0x24
	CmdIdentifyDevice         byte = 0x25
	CmdSetMaxLevel            byte = 0x2A
	CmdSetMinLevel            byte = 0x2B
	CmdSetSystemFailureLevel  byte = 0x2C
	CmdSetPowerOnLevel        byte = 0x2D
	CmdSetFadeTime            byte = 0x2E
	CmdSetFadeRate            byte = 0x2F
	CmdSetExtendedFadeTime    byte = 0x30
	CmdSetSceneBase           byte = 0x40 // 0x40..0x4F
	CmdRemoveFromSceneBase    byte = 0x50 // 0x50..0x5F
	CmdAddToGroupBase         byte = 0x60 // 0x60..0x6F
	CmdRemoveFromGroupBase    byte = 0x70 // 0x70..0x7F
	CmdSetShortAddress        byte = 0x80
	CmdEnableWriteMemory      byte = 0x81

	// Query commands (0x90..0xC5).
	CmdQueryStatus              byte = 0x90
	CmdQueryControlGearPresent  byte = 0x91
	CmdQueryLampFailure         byte = 0x92
	CmdQueryLampPowerOn         byte = 0x93
	CmdQueryLimitError          byte = 0x94
	CmdQueryResetState          byte = 0x95
	CmdQueryMissingShortAddress byte = 0x96
	CmdQueryVersionNumber       byte = 0x97
	CmdQueryContentDTR0         byte = 0x98
	CmdQueryDeviceType          byte = 0x99
	CmdQueryPhysicalMinimum     byte = 0x9A
	CmdQueryPowerFailure        byte = 0x9B
	CmdQueryContentDTR1         byte = 0x9C
	CmdQueryContentDTR2         byte = 0x9D
	CmdQueryOperatingMode       byte = 0x9E
	CmdQueryLightSourceType     byte = 0x9F
	CmdQueryActualLevel         byte = 0xA0
	CmdQueryMaxLevel            byte = 0xA1
	CmdQueryMinLevel            byte = 0xA2
	CmdQueryPowerOnLevel        byte = 0xA3
	CmdQuerySystemFailureLevel  byte = 0xA4
	CmdQueryFadeTimeFadeRate    byte = 0xA5
	CmdQueryMfgSpecificMode     byte = 0xA6
	CmdQueryNextDeviceType      byte = 0xA7
	CmdQueryExtendedFadeTime    byte = 0xA8
	CmdQueryControlGearFailure  byte = 0xAA
	CmdQuerySceneLevelBase      byte = 0xB0 // 0xB0..0xBF
	CmdQueryGroups0To7          byte = 0xC0
	CmdQueryGroups8To15         byte = 0xC1
	CmdQueryRandomAddrH         byte = 0xC2
	CmdQueryRandomAddrM         byte = 0xC3
	CmdQueryRandomAddrL         byte = 0xC4
	CmdReadMemoryLocation       byte = 0xC5
)

// IEC 62386-102 Table 16 special commands (high byte = opcode, low byte = param).
const (
	SpecialTerminate              byte = 0xA1
	SpecialDTR0                   byte = 0xA3
	SpecialInitialise             byte = 0xA5
	SpecialRandomise              byte = 0xA7
	SpecialCompare                byte = 0xA9
	SpecialWithdraw               byte = 0xAB
	SpecialPing                   byte = 0xAD
	SpecialSearchAddrH            byte = 0xB1
	SpecialSearchAddrM            byte = 0xB3
	SpecialSearchAddrL            byte = 0xB5
	SpecialProgramShortAddr       byte = 0xB7
	SpecialVerifyShortAddr        byte = 0xB9
	SpecialQueryShortAddr         byte = 0xBB
	SpecialEnableDeviceType       byte = 0xC1
	SpecialDTR1                   byte = 0xC3
	SpecialDTR2                   byte = 0xC5
	SpecialWriteMemoryLoc         byte = 0xC7
	SpecialWriteMemoryLocNoReply  byte = 0xC9
)

// IEC 62386-103 Table 21 common device-level opcodes (instanceByte = 0xFE).
const (
	DevCmdIdentifyDevice         byte = 0x00
	DevCmdResetPowerCycleSeen    byte = 0x01
	DevCmdReset                  byte = 0x10
	DevCmdResetMemoryBank        byte = 0x11
	DevCmdSetShortAddress        byte = 0x14
	DevCmdEnableWriteMemory      byte = 0x15
	DevCmdSavePersistentVars     byte = 0x21
	DevCmdQueryDeviceStatus      byte = 0x30
	DevCmdQueryAppCtrlError      byte = 0x31
	DevCmdQueryInputDeviceError  byte = 0x32
	DevCmdQueryMissingShortAddr  byte = 0x33
	DevCmdQueryVersionNumber     byte = 0x34
	DevCmdQueryNumberOfInstances byte = 0x35
	DevCmdQueryContentDTR0       byte = 0x36
	DevCmdQueryContentDTR1       byte = 0x37
	DevCmdQueryContentDTR2       byte = 0x38
	DevCmdQueryRandomAddrH       byte = 0x39
	DevCmdQueryRandomAddrM       byte = 0x3A
	DevCmdQueryRandomAddrL       byte = 0x3B
)

// Status byte bits for QUERY_STATUS (0x90).
const (
	StatusBallastFailure   byte = 1 << 0
	StatusLampFailure      byte = 1 << 1
	StatusLampPowerOn      byte = 1 << 2
	StatusLimitError       byte = 1 << 3
	StatusFadeRunning      byte = 1 << 4
	StatusResetState       byte = 1 << 5
	StatusMissingShortAddr byte = 1 << 6
	StatusPowerFailure     byte = 1 << 7
)

// Protocol frame errors.
var (
	ErrChecksum   = errors.New(core.Tr("网关帧 XOR 校验错误", "Gateway frame XOR checksum mismatch"))
	ErrBadFrame   = errors.New(core.Tr("无效的 DALI-2 帧格式", "Invalid DALI-2 frame format"))
	ErrShortFrame = errors.New(core.Tr("DALI-2 帧长度不足", "DALI-2 frame too short"))
)
