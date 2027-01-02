// Package osdp implements the SIA OSDP v2.2 (IEC 60839-11-5) pure-serial
// RS-485 access-control protocol (PD server + CP client) with AES-128 Secure
// Channel support, aligned with osdp-dev/libosdp reference sources.
package osdp

import (
	"encoding/hex"
	"fmt"
	"strings"

	"protosim/core"
)

const (
	ProtocolID           = "osdp"
	ServerConfigFileName = "osdp-server.json"

	PacketMark byte = 0xFF
	PacketSOM  byte = 0x53

	MinPacketLen = 6    // SOM(1) + ADDR(1) + LEN(2) + CTRL(1) + ID(1) [+ chk(1)] -> actually 7 with chk, header+id=6
	MaxPacketLen = 1440 // generous bound aligned with typical OSDP RX buffer

	AddrMask      byte = 0x7F
	AddrReplyFlag byte = 0x80
	AddrBroadcast byte = 0x7F

	CtrlSQNMask byte = 0x03
	CtrlCRCFlag byte = 0x04
	CtrlSCBFlag byte = 0x08

	// Command IDs (CP -> PD)
	CmdPoll         byte = 0x60
	CmdID           byte = 0x61
	CmdCAP          byte = 0x62
	CmdLSTAT        byte = 0x64
	CmdISTAT        byte = 0x65
	CmdOSTAT        byte = 0x66
	CmdRSTAT        byte = 0x67
	CmdOUT          byte = 0x68
	CmdLED          byte = 0x69
	CmdBUZ          byte = 0x6A
	CmdTEXT         byte = 0x6B
	CmdTDSET        byte = 0x6D
	CmdCOMSET       byte = 0x6E
	CmdBIOREAD      byte = 0x73
	CmdBIOMATCH     byte = 0x74
	CmdKEYSET       byte = 0x75
	CmdCHLNG        byte = 0x76
	CmdSCRYPT       byte = 0x77
	CmdACURXSIZE    byte = 0x7B
	CmdFileTransfer byte = 0x7C
	CmdMFG          byte = 0x80
	CmdAbort        byte = 0xA2

	// Reply IDs (PD -> CP)
	ReplyACK    byte = 0x40
	ReplyNAK    byte = 0x41
	ReplyPDID   byte = 0x45
	ReplyPDCAP  byte = 0x46
	ReplyLSTATR byte = 0x48
	ReplyISTATR byte = 0x49
	ReplyOSTATR byte = 0x4A
	ReplyRSTATR byte = 0x4B
	ReplyRAW    byte = 0x50
	ReplyFMT    byte = 0x51
	ReplyKEYPAD byte = 0x53
	ReplyCOM    byte = 0x54
	ReplyBIORDR byte = 0x57
	ReplyBIOMTR byte = 0x58
	ReplyCCRYPT byte = 0x76
	ReplyRMAC_I byte = 0x78
	ReplyBUSY   byte = 0x79
	ReplyFTSTAT byte = 0x7A
	ReplyMFGREP byte = 0x90

	// Secure Channel Block (SCB) types
	SCS11 byte = 0x11 // CP -> PD: CHLNG
	SCS12 byte = 0x12 // PD -> CP: CCRYPT
	SCS13 byte = 0x13 // CP -> PD: SCRYPT
	SCS14 byte = 0x14 // PD -> CP: RMAC_I
	SCS15 byte = 0x15 // CP -> PD: MAC only (no encryption)
	SCS16 byte = 0x16 // PD -> CP: MAC only (no encryption)
	SCS17 byte = 0x17 // CP -> PD: AES-128-CBC encrypted + MAC
	SCS18 byte = 0x18 // PD -> CP: AES-128-CBC encrypted + MAC

	// NAK codes (osdp.h.ref)
	NAKNone       byte = 0x00
	NAKMsgChk     byte = 0x01
	NAKCmdLen     byte = 0x02
	NAKCmdUnknown byte = 0x03
	NAKSeqNum     byte = 0x04
	NAKSCUnsup    byte = 0x05
	NAKSCCond     byte = 0x06
	NAKBioType    byte = 0x07
	NAKBioFmt     byte = 0x08
	NAKRecord     byte = 0x09

	// Capability function codes
	CapContactStatus byte = 1
	CapOutputControl byte = 2
	CapCardDataFmt   byte = 3
	CapLEDControl    byte = 4
	CapAudibleOutput byte = 5
	CapTextOutput    byte = 6
	CapTimeKeeping   byte = 7
	CapCheckChar     byte = 8
	CapCommSecurity  byte = 9
	CapRxBufSize     byte = 10
	CapMaxCombined   byte = 11
	CapSmartCard     byte = 12
	CapReaders       byte = 13
	CapBiometrics    byte = 14
	CapSecurePIN     byte = 15
	CapOSDPVersion   byte = 16

	// LED colors
	LEDColorNone    byte = 0
	LEDColorRed     byte = 1
	LEDColorGreen   byte = 2
	LEDColorAmber   byte = 3
	LEDColorBlue    byte = 4
	LEDColorMagenta byte = 5
	LEDColorCyan    byte = 6
	LEDColorWhite   byte = 7

	// Card format codes (osdp_RAW)
	CardFmtUnspecified byte = 0
	CardFmtWiegand     byte = 1

	// SCBK-D default install key (0x30..0x3F)
	SCBKDefaultHex = "303132333435363738393A3B3C3D3E3F"
)

// SCBKDefault returns a fresh copy of the standard OSDP v2.2 default key SCBK-D.
func SCBKDefault() [16]byte {
	return [16]byte{
		0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
		0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F,
	}
}

func IsValidBaudRate(b int) bool {
	switch b {
	case 9600, 19200, 38400, 57600, 115200, 230400:
		return true
	default:
		return false
	}
}

func ParseKey16Hex(s string) ([16]byte, error) {
	var out [16]byte
	raw, err := core.ParseHexString(s)
	if err != nil {
		return out, err
	}
	if len(raw) != 16 {
		return out, fmt.Errorf(core.Tr("密钥长度必须为 16 字节 (32 位 HEX)，实际 %d 字节", "Key must be 16 bytes (32 hex chars), got %d bytes"), len(raw))
	}
	copy(out[:], raw)
	return out, nil
}

func FormatKey16Hex(k [16]byte) string {
	return strings.ToUpper(hex.EncodeToString(k[:]))
}

func IsAllZeroKey(k [16]byte) bool {
	var z [16]byte
	return k == z
}

func IsDefaultSCBK(k [16]byte) bool {
	return k == SCBKDefault()
}

func IsUsableSCBK(k [16]byte) bool {
	return !IsAllZeroKey(k) && !IsDefaultSCBK(k)
}

func CmdName(id byte) string {
	switch id {
	case CmdPoll:
		return "POLL"
	case CmdID:
		return "ID"
	case CmdCAP:
		return "CAP"
	case CmdLSTAT:
		return "LSTAT"
	case CmdISTAT:
		return "ISTAT"
	case CmdOSTAT:
		return "OSTAT"
	case CmdRSTAT:
		return "RSTAT"
	case CmdOUT:
		return "OUT"
	case CmdLED:
		return "LED"
	case CmdBUZ:
		return "BUZ"
	case CmdTEXT:
		return "TEXT"
	case CmdTDSET:
		return "TDSET"
	case CmdCOMSET:
		return "COMSET"
	case CmdBIOREAD:
		return "BIOREAD"
	case CmdBIOMATCH:
		return "BIOMATCH"
	case CmdKEYSET:
		return "KEYSET"
	case CmdCHLNG:
		return "CHLNG"
	case CmdSCRYPT:
		return "SCRYPT"
	case CmdACURXSIZE:
		return "ACURXSIZE"
	case CmdFileTransfer:
		return "FILETRANSFER"
	case CmdMFG:
		return "MFG"
	case CmdAbort:
		return "ABORT"
	default:
		return fmt.Sprintf("CMD_0x%02X", id)
	}
}

func ReplyName(id byte) string {
	switch id {
	case ReplyACK:
		return "ACK"
	case ReplyNAK:
		return "NAK"
	case ReplyPDID:
		return "PDID"
	case ReplyPDCAP:
		return "PDCAP"
	case ReplyLSTATR:
		return "LSTATR"
	case ReplyISTATR:
		return "ISTATR"
	case ReplyOSTATR:
		return "OSTATR"
	case ReplyRSTATR:
		return "RSTATR"
	case ReplyRAW:
		return "RAW"
	case ReplyFMT:
		return "FMT"
	case ReplyKEYPAD:
		return "KEYPAD"
	case ReplyCOM:
		return "COM"
	case ReplyBIORDR:
		return "BIOREADR"
	case ReplyBIOMTR:
		return "BIOMATCHR"
	case ReplyCCRYPT:
		return "CCRYPT"
	case ReplyRMAC_I:
		return "RMAC_I"
	case ReplyBUSY:
		return "BUSY"
	case ReplyFTSTAT:
		return "FTSTAT"
	case ReplyMFGREP:
		return "MFGREP"
	default:
		return fmt.Sprintf("REPLY_0x%02X", id)
	}
}

func SCSName(t byte) string {
	switch t {
	case SCS11:
		return core.Tr("SCS_11 (CHLNG 挑战)", "SCS_11 (CHLNG)")
	case SCS12:
		return core.Tr("SCS_12 (CCRYPT 应答)", "SCS_12 (CCRYPT)")
	case SCS13:
		return core.Tr("SCS_13 (SCRYPT 认证)", "SCS_13 (SCRYPT)")
	case SCS14:
		return core.Tr("SCS_14 (RMAC_I 确认)", "SCS_14 (RMAC_I)")
	case SCS15:
		return core.Tr("SCS_15 (命令仅 MAC)", "SCS_15 (CMD MAC only)")
	case SCS16:
		return core.Tr("SCS_16 (应答仅 MAC)", "SCS_16 (REPLY MAC only)")
	case SCS17:
		return core.Tr("SCS_17 (命令加密+MAC)", "SCS_17 (CMD ENC+MAC)")
	case SCS18:
		return core.Tr("SCS_18 (应答加密+MAC)", "SCS_18 (REPLY ENC+MAC)")
	default:
		return fmt.Sprintf("SCS_0x%02X", t)
	}
}

func NAKReason(code byte) string {
	switch code {
	case NAKNone:
		return core.Tr("0x00 无错误", "0x00 No error")
	case NAKMsgChk:
		return core.Tr("0x01 校验错误 (CRC/Checksum)", "0x01 Message check error (bad CRC/checksum)")
	case NAKCmdLen:
		return core.Tr("0x02 命令长度错误", "0x02 Command length error")
	case NAKCmdUnknown:
		return core.Tr("0x03 未知或不支持的命令", "0x03 Unknown/unsupported command")
	case NAKSeqNum:
		return core.Tr("0x04 序列号错误", "0x04 Sequence number error")
	case NAKSCUnsup:
		return core.Tr("0x05 不支持安全信道或密钥验证失败", "0x05 Secure Channel unsupported or auth failed")
	case NAKSCCond:
		return core.Tr("0x06 安全控制块错误或未满足安全条件", "0x06 Unsupported SCB or SC conditions not met")
	case NAKBioType:
		return core.Tr("0x07 不支持的生物特征类型", "0x07 Bio type not supported")
	case NAKBioFmt:
		return core.Tr("0x08 不支持的生物特征格式", "0x08 Bio format not supported")
	case NAKRecord:
		return core.Tr("0x09 无法处理命令记录/参数非法", "0x09 Unable to process command record")
	default:
		return fmt.Sprintf(core.Tr("0x%02X 未知 NAK 码", "0x%02X Unknown NAK code"), code)
	}
}

func CapName(code byte) string {
	switch code {
	case CapContactStatus:
		return core.Tr("输入触点监测", "ContactStatusMonitoring")
	case CapOutputControl:
		return core.Tr("输出继电器控制", "OutputControl")
	case CapCardDataFmt:
		return core.Tr("卡数据格式", "CardDataFormat")
	case CapLEDControl:
		return core.Tr("LED 控制", "LEDControl")
	case CapAudibleOutput:
		return core.Tr("蜂鸣器输出", "AudibleOutput")
	case CapTextOutput:
		return core.Tr("文本显示", "TextOutput")
	case CapTimeKeeping:
		return core.Tr("时钟保持", "TimeKeeping")
	case CapCheckChar:
		return core.Tr("CRC-16 校验支持", "CheckCharacterSupport")
	case CapCommSecurity:
		return core.Tr("AES-128 安全信道", "CommunicationSecurity")
	case CapRxBufSize:
		return core.Tr("接收缓冲区大小", "ReceiveBufferSize")
	case CapMaxCombined:
		return core.Tr("最大分片合并长度", "LargestCombinedMessageSize")
	case CapSmartCard:
		return core.Tr("智能卡透明模式", "SmartCardSupport")
	case CapReaders:
		return core.Tr("读卡器数量", "Readers")
	case CapBiometrics:
		return core.Tr("生物特征", "Biometrics")
	case CapSecurePIN:
		return core.Tr("安全 PIN 输入", "SecurePinEntry")
	case CapOSDPVersion:
		return core.Tr("OSDP 版本", "OsdpVersion")
	default:
		return fmt.Sprintf("Cap(%d)", code)
	}
}

func LEDColorName(c byte) string {
	switch c {
	case LEDColorNone:
		return core.Tr("灭(None)", "Off(None)")
	case LEDColorRed:
		return core.Tr("红(Red)", "Red")
	case LEDColorGreen:
		return core.Tr("绿(Green)", "Green")
	case LEDColorAmber:
		return core.Tr("琥珀(Amber)", "Amber")
	case LEDColorBlue:
		return core.Tr("蓝(Blue)", "Blue")
	case LEDColorMagenta:
		return core.Tr("品红(Magenta)", "Magenta")
	case LEDColorCyan:
		return core.Tr("青(Cyan)", "Cyan")
	case LEDColorWhite:
		return core.Tr("白(White)", "White")
	default:
		return fmt.Sprintf("Color(%d)", c)
	}
}

// PDIDConfig describes the static identification returned by osdp_PDID (0x45).
type PDIDConfig struct {
	VendorCode   uint32 `json:"vendorCode"`   // 3-byte OUI (stored LE on wire)
	Model        uint8  `json:"model"`        // 1-byte model
	Version      uint8  `json:"version"`      // 1-byte hardware/model version
	SerialNumber uint32 `json:"serialNumber"` // 4-byte LE serial
	FirmwareVer  uint32 `json:"firmwareVer"`  // 3-byte BE (major<<16 | minor<<8 | build)
}

func DefaultPDID() PDIDConfig {
	return PDIDConfig{
		VendorCode:   0x001122,
		Model:        0x01,
		Version:      0x02,
		SerialNumber: 0x01020304,
		FirmwareVer:  0x020200, // 2.2.0
	}
}

// PDCapEntry represents a 3-byte capability entry returned in osdp_PDCAP (0x46).
type PDCapEntry struct {
	FunctionCode    uint8 `json:"functionCode"`
	ComplianceLevel uint8 `json:"complianceLevel"`
	NumItems        uint8 `json:"numItems"`
}

func DefaultPDCaps(numInputs, numOutputs, numLEDs, numReaders int, scCapable bool) []PDCapEntry {
	sec := uint8(0)
	if scCapable {
		sec = 1
	}
	return []PDCapEntry{
		{CapContactStatus, 1, uint8(numInputs)},
		{CapOutputControl, 1, uint8(numOutputs)},
		{CapCardDataFmt, 1, 1},
		{CapLEDControl, 2, uint8(numLEDs)},
		{CapAudibleOutput, 2, 1},
		{CapTextOutput, 1, 1},
		{CapTimeKeeping, 0, 0},
		{CapCheckChar, 1, 0},
		{CapCommSecurity, sec, 0},
		{CapRxBufSize, byte(MaxPacketLen & 0xFF), byte((MaxPacketLen >> 8) & 0xFF)},
		{CapReaders, 0, uint8(numReaders)},
		{CapOSDPVersion, 2, 0}, // SIA OSDP 2.2
	}
}

// ServerConfig configures the pure-serial OSDP Peripheral Device (PD / Reader).
type ServerConfig struct {
	core.SerialConfig
	PDAddress         uint8                 `json:"pdAddress"`         // 0..126
	AllowBroadcast    bool                  `json:"allowBroadcast"`    // reply to 0x7F for ID/CAP (and POLL if desired)
	IncludeMarkByte   bool                  `json:"includeMarkByte"`   // prepend 0xFF mark byte when replying
	UseCRC            bool                  `json:"useCrc"`            // true = CRC-16-CCITT, false = legacy 8-bit checksum
	SCSupported       bool                  `json:"scSupported"`       // advertise & accept Secure Channel
	InstallMode       bool                  `json:"installMode"`       // allow SCBK-D handshake & KEYSET provisioning
	RequireSC         bool                  `json:"requireSc"`         // reject plaintext non-handshake commands (NAK 0x06)
	SCBKHex           string                `json:"scbkHex"`           // 32-char hex custom SCBK (empty = unset)
	SkipSeqCheck      bool                  `json:"skipSeqCheck"`      // tolerant debug option
	RedactCardData    bool                  `json:"redactCardData"`    // redact raw card data in frame logs
	NumInputs         int                   `json:"numInputs"`         // default 4
	NumOutputs        int                   `json:"numOutputs"`        // default 2
	NumLEDs           int                   `json:"numLeds"`           // default 2
	NumReaders        int                   `json:"numReaders"`        // default 1
	PDID              PDIDConfig            `json:"pdid"`
	Governance        core.GovernanceConfig `json:"governance"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		SerialConfig:    core.DefaultSerialConfig(9600, 8, "N", "1", 1000),
		PDAddress:       0,
		AllowBroadcast:  true,
		IncludeMarkByte: true,
		UseCRC:          true,
		SCSupported:     true,
		InstallMode:     true,
		RequireSC:       false,
		SCBKHex:         "",
		SkipSeqCheck:    false,
		RedactCardData:  true,
		NumInputs:       4,
		NumOutputs:      2,
		NumLEDs:         2,
		NumReaders:      1,
		PDID:            DefaultPDID(),
		Governance:      core.DefaultGovernanceConfig(),
	}
}

func (c *ServerConfig) normalize() {
	c.SerialConfig = core.NormalizeSerialConfig(c.SerialConfig, 9600, 8, "N", "1", 1000)
	if c.PDAddress > 126 {
		c.PDAddress = 0
	}
	if c.NumInputs < 1 {
		c.NumInputs = 4
	} else if c.NumInputs > 32 {
		c.NumInputs = 32
	}
	if c.NumOutputs < 1 {
		c.NumOutputs = 2
	} else if c.NumOutputs > 32 {
		c.NumOutputs = 32
	}
	if c.NumLEDs < 1 {
		c.NumLEDs = 2
	} else if c.NumLEDs > 8 {
		c.NumLEDs = 8
	}
	if c.NumReaders < 1 {
		c.NumReaders = 1
	} else if c.NumReaders > 8 {
		c.NumReaders = 8
	}
	c.SCBKHex = strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(c.SCBKHex), " ", ""))
	if c.PDID.VendorCode == 0 && c.PDID.Model == 0 && c.PDID.SerialNumber == 0 {
		c.PDID = DefaultPDID()
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

type ServerFileConfig struct {
	Version int          `json:"version"`
	Server  ServerConfig `json:"server"`
}

func DefaultServerFileConfig() ServerFileConfig {
	return ServerFileConfig{Version: 1, Server: DefaultServerConfig()}
}

func (fc *ServerFileConfig) normalize() {
	if fc.Version <= 0 {
		fc.Version = 1
	}
	fc.Server.normalize()
}

// ClientConfig configures the pure-serial OSDP Control Panel (CP / ACU).
type ClientConfig struct {
	core.SerialConfig
	PDAddress       uint8  `json:"pdAddress"`       // target PD address 0..126
	IncludeMarkByte bool   `json:"includeMarkByte"` // prepend 0xFF mark byte
	UseCRC          bool   `json:"useCrc"`          // true = CRC-16-CCITT, false = 8-bit checksum
	AutoSC          bool   `json:"autoSc"`          // establish SC automatically after opening serial port
	UseSCBKD        bool   `json:"useScbkd"`        // use default SCBK-D (0x30..0x3F)
	SCBKHex         string `json:"scbkHex"`         // custom 16B SCBK hex
	RedactCardData  bool   `json:"redactCardData"`  // redact raw card bytes in frame logs
	PollIntervalMs  int    `json:"pollIntervalMs"`  // optional auto POLL interval (0 = manual)
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		SerialConfig:    core.DefaultSerialConfig(9600, 8, "N", "1", 1000),
		PDAddress:       0,
		IncludeMarkByte: true,
		UseCRC:          true,
		AutoSC:          false,
		UseSCBKD:        true,
		SCBKHex:         "",
		RedactCardData:  true,
		PollIntervalMs:  0,
	}
}

func (c *ClientConfig) normalize() {
	c.SerialConfig = core.NormalizeSerialConfig(c.SerialConfig, 9600, 8, "N", "1", 1000)
	if c.PDAddress > 126 {
		c.PDAddress = 0
	}
	if c.PollIntervalMs < 0 {
		c.PollIntervalMs = 0
	} else if c.PollIntervalMs > 60000 {
		c.PollIntervalMs = 60000
	}
	c.SCBKHex = strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(c.SCBKHex), " ", ""))
}

// LEDState describes the last applied LED state on the simulated PD.
type LEDState struct {
	Reader       uint8  `json:"reader"`
	LEDNumber    uint8  `json:"ledNumber"`
	TempCtrl     uint8  `json:"tempCtrl"`
	TempOnCount  uint8  `json:"tempOnCount"`
	TempOffCount uint8  `json:"tempOffCount"`
	TempOnColor  uint8  `json:"tempOnColor"`
	TempOffColor uint8  `json:"tempOffColor"`
	TempTimer    uint16 `json:"tempTimer"`
	PermCtrl     uint8  `json:"permCtrl"`
	PermOnCount  uint8  `json:"permOnCount"`
	PermOffCount uint8  `json:"permOffCount"`
	PermOnColor  uint8  `json:"permOnColor"`
	PermOffColor uint8  `json:"permOffColor"`
	UpdatedAt    string `json:"updatedAt"`
}

// BuzzerState describes the last buzzer command received by the PD.
type BuzzerState struct {
	Reader    uint8  `json:"reader"`
	ToneCode  uint8  `json:"toneCode"`
	OnCount   uint8  `json:"onCount"`
	OffCount  uint8  `json:"offCount"`
	RepCount  uint8  `json:"repCount"`
	UpdatedAt string `json:"updatedAt"`
}

// TextState describes the last LCD/display text command received by the PD.
type TextState struct {
	Reader      uint8  `json:"reader"`
	ControlCode uint8  `json:"controlCode"`
	TempTime    uint8  `json:"tempTime"`
	Row         uint8  `json:"row"`
	Col         uint8  `json:"col"`
	Text        string `json:"text"`
	UpdatedAt   string `json:"updatedAt"`
}

// QueuedEvent represents a simulated card swipe (RAW) or keypad press (KEYPAD)
// queued on the PD to be returned on the next osdp_POLL (or formatted for UI).
type QueuedEvent struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"` // "raw" | "keypad"
	ReaderNo  uint8  `json:"readerNo"`
	Format    uint8  `json:"format,omitempty"`
	BitLength uint16 `json:"bitLength,omitempty"`
	DataHex   string `json:"dataHex,omitempty"`
	Keys      string `json:"keys,omitempty"`
	CreatedAt string `json:"createdAt"`
}

// ClientEvent is a decoded unsolicited or queried status/event entry shown in OsdpClient.vue.
type ClientEvent struct {
	Time    string `json:"time"`
	Kind    string `json:"kind"` // "RAW" | "FMT" | "KEYPAD" | "LSTATR" | "ISTATR" | "OSTATR" | "RSTATR" | "PDID" | "PDCAP" | "COM" | "SC" | "NAK" | "BUSY"
	Summary string `json:"summary"`
	Detail  string `json:"detail"`
}
