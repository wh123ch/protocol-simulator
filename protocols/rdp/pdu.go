package rdp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"unicode/utf16"

	"protosim/core"
)

// TS_SECURITY_HEADER flags (MS-RDPBCGR 2.2.8.1.1.2.1).
const (
	SecExchangePkt       uint16 = 0x0001
	SecEncrypt           uint16 = 0x0008
	SecInfoPkt           uint16 = 0x0040
	SecLicensePkt        uint16 = 0x0080
	SecLicenseEncryptCS  uint16 = 0x0280
	SecSecureChecksum    uint16 = 0x0800
)

// TS_INFO_PACKET flags (MS-RDPBCGR 2.2.1.11.1.1).
const (
	InfoMouse              uint32 = 0x00000001
	InfoDisableCtrlAltDel  uint32 = 0x00000002
	InfoAutoLogon          uint32 = 0x00000008
	InfoUnicode            uint32 = 0x00000010
	InfoMaximizeShell      uint32 = 0x00000020
	InfoLogonNotify        uint32 = 0x00000040
	InfoCompression        uint32 = 0x00000080
	InfoEnableWindowsKey   uint32 = 0x00000100
	InfoRemoteConsoleAudio uint32 = 0x00002000
	InfoRAIL               uint32 = 0x00008000
	InfoLogonNormal        uint32 = InfoMouse | InfoDisableCtrlAltDel | InfoUnicode | InfoMaximizeShell // 0x33
)

// Licensing constants (MS-RDPBCGR 2.2.1.12).
const (
	LicenseMsgErrorAlert      byte   = 0xFF
	LicensePreambleVer30      byte   = 0x03
	LicenseErrValidClient     uint32 = 0x00000007
	LicenseStateNoTransition  uint32 = 0x00000002
	LicenseBlobError          uint16 = 0x0004
)

// TS_SHARECONTROLHEADER pduType (low 4 bits; high 12 bits hold version 0x0010).
const (
	PDUTypeMask               uint16 = 0x000F
	PDUVersion1               uint16 = 0x0010
	PDUTypeDemandActive       uint16 = 0x1
	PDUTypeConfirmActive      uint16 = 0x3
	PDUTypeDeactivateAll      uint16 = 0x6
	PDUTypeData               uint16 = 0x7
	PDUTypeServerRedir        uint16 = 0xA
	FlowControlMarker         uint16 = 0x8000
)

// TS_SHAREDATAHEADER pduType2 (MS-RDPBCGR 2.2.8.1.1.1.2).
const (
	StreamLow                 byte = 0x01
	PDUType2Update            byte = 2
	PDUType2Control           byte = 20
	PDUType2Pointer           byte = 27
	PDUType2Input             byte = 28
	PDUType2Synchronize       byte = 31
	PDUType2RefreshRect       byte = 33
	PDUType2PlaySound         byte = 34
	PDUType2SuppressOutput    byte = 35
	PDUType2ShutdownRequest   byte = 36
	PDUType2ShutdownDenied    byte = 37
	PDUType2SaveSessionInfo   byte = 38
	PDUType2FontList          byte = 39
	PDUType2FontMap           byte = 40
	PDUType2PersistentKeyList byte = 43
	PDUType2SetErrorInfo      byte = 47
	PDUType2MonitorLayout     byte = 55
	PDUType2FrameAck          byte = 56
)

// Control PDU actions (MS-RDPBCGR 2.2.1.15.1).
const (
	CtrlRequestControl uint16 = 1
	CtrlGrantControl   uint16 = 2
	CtrlDetach         uint16 = 3
	CtrlCooperate      uint16 = 4
)

// Set Error Info PDU errorInfo codes (MS-RDPBCGR 2.2.5.1.1).
const (
	ErrInfoNone                       uint32 = 0x0000
	ErrInfoRPCInitiatedDisconnect     uint32 = 0x0001
	ErrInfoRPCInitiatedLogoff         uint32 = 0x0002
	ErrInfoIdleTimeout                uint32 = 0x0003
	ErrInfoLogonTimeout               uint32 = 0x0004
	ErrInfoDisconnectedByOther        uint32 = 0x0005
	ErrInfoOutOfMemory                uint32 = 0x0006
	ErrInfoServerDeniedConnection     uint32 = 0x0007
	ErrInfoServerInsufficientPriv     uint32 = 0x0009
	ErrInfoLogoffByUser               uint32 = 0x000C
)

// Slow-Path input event message types (MS-RDPBCGR 2.2.8.1.1.3.1.1).
const (
	InputSynchronize uint16 = 0x0000
	InputScancode    uint16 = 0x0004
	InputUnicode     uint16 = 0x0005
	InputMouse       uint16 = 0x8001
	InputMouseX      uint16 = 0x8002
)

// Keyboard / Mouse / Sync flags.
const (
	KbdFlagExtended  uint16 = 0x0100
	KbdFlagExtended1 uint16 = 0x0200
	KbdFlagDown      uint16 = 0x4000
	KbdFlagRelease   uint16 = 0x8000

	PtrFlagHWheel        uint16 = 0x0400
	PtrFlagWheel         uint16 = 0x0200
	PtrFlagWheelNegative uint16 = 0x0100
	PtrFlagMove          uint16 = 0x0800
	PtrFlagButton1       uint16 = 0x1000
	PtrFlagButton2       uint16 = 0x2000
	PtrFlagButton3       uint16 = 0x4000
	PtrFlagDown          uint16 = 0x8000

	PtrXFlagDown    uint16 = 0x8000
	PtrXFlagButton1 uint16 = 0x0001
	PtrXFlagButton2 uint16 = 0x0002

	SyncScrollLock uint32 = 0x0001
	SyncNumLock    uint32 = 0x0002
	SyncCapsLock   uint32 = 0x0004
	SyncKanaLock   uint32 = 0x0008
)

// Fast-Path Input & Output constants (MS-RDPBCGR 2.2.8.1.2 / 2.2.9.1.2).
const (
	FPInputEventScancode byte = 0x0
	FPInputEventMouse    byte = 0x1
	FPInputEventMouseX   byte = 0x2
	FPInputEventSync     byte = 0x3
	FPInputEventUnicode  byte = 0x4
	FPInputEventQoE      byte = 0x6

	FPKbdFlagRelease   byte = 0x01
	FPKbdFlagExtended  byte = 0x02
	FPKbdFlagExtended1 byte = 0x04

	FPOutputActionFastPath byte = 0x0
	FPUpdateTypeOrders     byte = 0x0
	FPUpdateTypeBitmap     byte = 0x1
	FPUpdateTypePalette    byte = 0x2
	FPUpdateTypeSync       byte = 0x3
	FPUpdateTypeSurfCmds   byte = 0x4
	FPUpdateTypePtrNull    byte = 0x5
	FPUpdateTypePtrDefault byte = 0x6
	FPUpdateTypePtrPos     byte = 0x8
	FPUpdateTypeColor      byte = 0x9
	FPUpdateTypeCached     byte = 0xA
	FPUpdateTypePointer    byte = 0xB

	FPFragSingle byte = 0x0
	FPFragLast   byte = 0x1
	FPFragFirst  byte = 0x2
	FPFragNext   byte = 0x3
)

// ValidClientLicenseBytes is the exact 20-byte TLS-mode STATUS_VALID_CLIENT userData:
// 4B TS_SECURITY_HEADER (SEC_LICENSE_PKT) + 16B LICENSE_ERROR_MESSAGE.
var ValidClientLicenseBytes = [20]byte{
	0x80, 0x00, 0x00, 0x00, // SEC_LICENSE_PKT
	0xFF, 0x03, 0x10, 0x00, // ERROR_ALERT, PREAMBLE_VERSION_3_0, wMsgSize=16
	0x07, 0x00, 0x00, 0x00, // STATUS_VALID_CLIENT
	0x02, 0x00, 0x00, 0x00, // ST_NO_TRANSITION
	0x04, 0x00, 0x00, 0x00, // BB_ERROR_BLOB, wBlobLen=0
}

// --- UTF-16LE helpers ---

func encodeUTF16LE(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, len(u)*2)
	for i, v := range u {
		binary.LittleEndian.PutUint16(b[i*2:i*2+2], v)
	}
	return b
}

func decodeUTF16LE(b []byte) string {
	n := len(b) / 2
	u := make([]uint16, 0, n)
	for i := 0; i < n; i++ {
		v := binary.LittleEndian.Uint16(b[i*2 : i*2+2])
		if v == 0 {
			break
		}
		u = append(u, v)
	}
	return string(utf16.Decode(u))
}

func writeUTF16Fixed(dst []byte, s string) {
	u := utf16.Encode([]rune(s))
	maxChars := len(dst)/2 - 1
	if maxChars < 0 {
		return
	}
	if len(u) > maxChars {
		u = u[:maxChars]
	}
	for i, v := range u {
		binary.LittleEndian.PutUint16(dst[i*2:i*2+2], v)
	}
}

func readUTF16Fixed(src []byte) string {
	return decodeUTF16LE(src)
}

// --- Stage 5: Client Info PDU & Licensing Error Message ---

// ClientInfo represents a decoded TS_INFO_PACKET + optional extended fields.
type ClientInfo struct {
	HasSecHeader   bool
	SecFlags       uint16
	SecFlagsHi     uint16
	CodePage       uint32
	Flags          uint32
	CbDomain       uint16
	CbUserName     uint16
	CbPassword     uint16
	CbAltShell     uint16
	CbWorkingDir   uint16
	Domain         string
	UserName       string
	Password       string // NEVER logged or returned to UI in plaintext!
	AlternateShell string
	WorkingDir     string
	ClientAddrFam  uint16
	ClientAddr     string
	PerfFlags      uint32
}

// LicenseError represents a decoded Licensing Error Message PDU.
type LicenseError struct {
	HasSecHeader    bool
	SecFlags        uint16
	SecFlagsHi      uint16
	MsgType         byte
	PreambleVersion byte
	MsgSize         uint16
	ErrorCode       uint32
	StateTransition uint32
	BlobType        uint16
	BlobLen         uint16
}

// BuildClientInfoPDU builds TLS-mode Client Info PDU userData (ALWAYS includes 4B SEC_INFO_PKT header).
func BuildClientInfoPDU(info ClientInfo) []byte {
	flags := info.Flags
	if flags == 0 {
		flags = InfoLogonNormal | InfoEnableWindowsKey
		if info.Password != "" {
			flags |= InfoAutoLogon
		}
	}
	unicode := flags&InfoUnicode != 0
	encStr := func(s string) ([]byte, int) {
		if unicode {
			b := encodeUTF16LE(s)
			return append(b, 0, 0), len(b)
		}
		b := []byte(s)
		return append(b, 0), len(b)
	}
	domB, domLen := encStr(info.Domain)
	usrB, usrLen := encStr(info.UserName)
	pwdB, pwdLen := encStr(info.Password)
	shlB, shlLen := encStr(info.AlternateShell)
	wdB, wdLen := encStr(info.WorkingDir)

	var buf bytes.Buffer
	// 4B TS_SECURITY_HEADER (SEC_INFO_PKT = 0x0040)
	_ = binary.Write(&buf, binary.LittleEndian, SecInfoPkt)
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0))

	_ = binary.Write(&buf, binary.LittleEndian, info.CodePage)
	_ = binary.Write(&buf, binary.LittleEndian, flags)
	_ = binary.Write(&buf, binary.LittleEndian, uint16(domLen))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(usrLen))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(pwdLen))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(shlLen))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(wdLen))
	buf.Write(domB)
	buf.Write(usrB)
	buf.Write(pwdB)
	buf.Write(shlB)
	buf.Write(wdB)

	// TS_EXTENDED_INFO_PACKET (minimal valid extended info)
	addr := info.ClientAddr
	if addr == "" {
		addr = "127.0.0.1"
	}
	addrB, _ := encStr(addr)
	dirB, _ := encStr("C:\\Windows\\System32\\mstscax.dll")
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0x0002)) // AF_INET
	_ = binary.Write(&buf, binary.LittleEndian, uint16(len(addrB)))
	buf.Write(addrB)
	_ = binary.Write(&buf, binary.LittleEndian, uint16(len(dirB)))
	buf.Write(dirB)
	var tz [172]byte
	buf.Write(tz[:])
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0)) // clientSessionId
	_ = binary.Write(&buf, binary.LittleEndian, info.PerfFlags)
	return buf.Bytes()
}

// ParseClientInfoPDU parses a Client Info PDU userData buffer.
// In TLS mode expectSecHdr MUST be true (4B SEC_INFO_PKT header precedes TS_INFO_PACKET).
func ParseClientInfoPDU(userData []byte, expectSecHdr bool) (*ClientInfo, error) {
	info := &ClientInfo{}
	off := 0
	if expectSecHdr {
		if len(userData) < 4 {
			return nil, errors.New(core.Tr("Client Info PDU 缺少 4B TS_SECURITY_HEADER", "Client Info PDU missing 4B TS_SECURITY_HEADER"))
		}
		info.HasSecHeader = true
		info.SecFlags = binary.LittleEndian.Uint16(userData[0:2])
		info.SecFlagsHi = binary.LittleEndian.Uint16(userData[2:4])
		if info.SecFlags&SecInfoPkt == 0 {
			return nil, fmt.Errorf(core.Tr("Client Info PDU 安全头未置位 SEC_INFO_PKT: 0x%04X", "Client Info PDU security header missing SEC_INFO_PKT: 0x%04X"), info.SecFlags)
		}
		off = 4
	}
	if off+18 > len(userData) {
		return nil, errors.New(core.Tr("TS_INFO_PACKET 固定头越界", "TS_INFO_PACKET header truncated"))
	}
	info.CodePage = binary.LittleEndian.Uint32(userData[off : off+4])
	info.Flags = binary.LittleEndian.Uint32(userData[off+4 : off+8])
	info.CbDomain = binary.LittleEndian.Uint16(userData[off+8 : off+10])
	info.CbUserName = binary.LittleEndian.Uint16(userData[off+10 : off+12])
	info.CbPassword = binary.LittleEndian.Uint16(userData[off+12 : off+14])
	info.CbAltShell = binary.LittleEndian.Uint16(userData[off+14 : off+16])
	info.CbWorkingDir = binary.LittleEndian.Uint16(userData[off+16 : off+18])
	off += 18

	unicode := info.Flags&InfoUnicode != 0
	nullLen := 1
	if unicode {
		nullLen = 2
	}
	readStr := func(cb uint16) (string, error) {
		if off+int(cb) > len(userData) {
			return "", fmt.Errorf(core.Tr("TS_INFO_PACKET 字符串越界 (cb=%d)", "TS_INFO_PACKET string truncated (cb=%d)"), cb)
		}
		raw := userData[off : off+int(cb)]
		off += int(cb)
		if off+nullLen <= len(userData) {
			off += nullLen
		}
		if unicode {
			return decodeUTF16LE(raw), nil
		}
		return strings.TrimRight(string(raw), "\x00"), nil
	}
	var err error
	if info.Domain, err = readStr(info.CbDomain); err != nil {
		return nil, err
	}
	if info.UserName, err = readStr(info.CbUserName); err != nil {
		return nil, err
	}
	if info.Password, err = readStr(info.CbPassword); err != nil {
		return nil, err
	}
	if info.AlternateShell, err = readStr(info.CbAltShell); err != nil {
		return nil, err
	}
	if info.WorkingDir, err = readStr(info.CbWorkingDir); err != nil {
		return nil, err
	}
	// Optional TS_EXTENDED_INFO_PACKET
	if off+4 <= len(userData) {
		info.ClientAddrFam = binary.LittleEndian.Uint16(userData[off : off+2])
		cbAddr := int(binary.LittleEndian.Uint16(userData[off+2 : off+4]))
		off += 4
		if cbAddr > 0 && off+cbAddr <= len(userData) {
			if unicode {
				info.ClientAddr = decodeUTF16LE(userData[off : off+cbAddr])
			} else {
				info.ClientAddr = strings.TrimRight(string(userData[off:off+cbAddr]), "\x00")
			}
			off += cbAddr
		}
		if off+2 <= len(userData) {
			cbDir := int(binary.LittleEndian.Uint16(userData[off : off+2]))
			off += 2 + cbDir
		}
		if off+172+8 <= len(userData) {
			off += 172 + 4
			info.PerfFlags = binary.LittleEndian.Uint32(userData[off : off+4])
		}
	}
	return info, nil
}

// BuildLicenseErrorPDU builds a TLS-mode Licensing Error Message PDU userData.
// With includeSecHdr=true and STATUS_VALID_CLIENT, returns exact 20 bytes matching ValidClientLicenseBytes.
func BuildLicenseErrorPDU(errorCode, stateTransition uint32, includeSecHdr bool) []byte {
	var buf bytes.Buffer
	if includeSecHdr {
		_ = binary.Write(&buf, binary.LittleEndian, SecLicensePkt)
		_ = binary.Write(&buf, binary.LittleEndian, uint16(0))
	}
	buf.WriteByte(LicenseMsgErrorAlert)
	buf.WriteByte(LicensePreambleVer30)
	_ = binary.Write(&buf, binary.LittleEndian, uint16(16))
	_ = binary.Write(&buf, binary.LittleEndian, errorCode)
	_ = binary.Write(&buf, binary.LittleEndian, stateTransition)
	_ = binary.Write(&buf, binary.LittleEndian, LicenseBlobError)
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0))
	return buf.Bytes()
}

// ParseLicenseErrorPDU parses a Licensing Error Message userData buffer.
func ParseLicenseErrorPDU(userData []byte) (*LicenseError, error) {
	le := &LicenseError{}
	off := 0
	if len(userData) >= 20 && binary.LittleEndian.Uint16(userData[0:2])&SecLicensePkt != 0 {
		le.HasSecHeader = true
		le.SecFlags = binary.LittleEndian.Uint16(userData[0:2])
		le.SecFlagsHi = binary.LittleEndian.Uint16(userData[2:4])
		off = 4
	}
	if off+16 > len(userData) {
		return nil, errors.New(core.Tr("License Error PDU 过短", "License Error PDU too short"))
	}
	le.MsgType = userData[off]
	le.PreambleVersion = userData[off+1]
	le.MsgSize = binary.LittleEndian.Uint16(userData[off+2 : off+4])
	le.ErrorCode = binary.LittleEndian.Uint32(userData[off+4 : off+8])
	le.StateTransition = binary.LittleEndian.Uint32(userData[off+8 : off+12])
	le.BlobType = binary.LittleEndian.Uint16(userData[off+12 : off+14])
	le.BlobLen = binary.LittleEndian.Uint16(userData[off+14 : off+16])
	return le, nil
}

// --- ShareControl & ShareData Headers (NO TS_SECURITY_HEADER in TLS mode!) ---

// ShareControlHeader represents the 6-byte TS_SHARECONTROLHEADER.
type ShareControlHeader struct {
	TotalLength   uint16
	PDUType       uint16 // low 4 bits
	PDUVersion    uint16 // high 12 bits
	PDUSource     uint16
	IsFlowControl bool
	Payload       []byte
}

func EncodeShareControl(pduType uint16, pduSource uint16, payload []byte) []byte {
	total := uint16(6 + len(payload))
	out := make([]byte, total)
	binary.LittleEndian.PutUint16(out[0:2], total)
	binary.LittleEndian.PutUint16(out[2:4], (pduType&PDUTypeMask)|PDUVersion1)
	binary.LittleEndian.PutUint16(out[4:6], pduSource)
	copy(out[6:], payload)
	return out
}

func ParseShareControl(userData []byte) (*ShareControlHeader, error) {
	if len(userData) < 6 {
		return nil, errors.New(core.Tr("ShareControl 头部过短", "ShareControl header too short"))
	}
	total := binary.LittleEndian.Uint16(userData[0:2])
	if total == FlowControlMarker {
		return &ShareControlHeader{TotalLength: total, IsFlowControl: true}, nil
	}
	if int(total) < 6 || int(total) > len(userData) {
		return nil, fmt.Errorf(core.Tr("ShareControl totalLength 无效: %d (实收 %d)", "Invalid ShareControl totalLength: %d (have %d)"), total, len(userData))
	}
	rawType := binary.LittleEndian.Uint16(userData[2:4])
	return &ShareControlHeader{
		TotalLength: total,
		PDUType:     rawType & PDUTypeMask,
		PDUVersion:  rawType &^ PDUTypeMask,
		PDUSource:   binary.LittleEndian.Uint16(userData[4:6]),
		Payload:     userData[6:total],
	}, nil
}

// ShareDataHeader represents TS_SHAREDATAHEADER (12 bytes LE).
type ShareDataHeader struct {
	ShareID            uint32
	Pad1               byte
	StreamID           byte
	UncompressedLength uint16
	PDUType2           byte
	CompressedType     byte
	CompressedLength   uint16
	Payload            []byte
}

func EncodeShareDataPDU(shareID uint32, pduSource uint16, pduType2 byte, payload []byte) []byte {
	sd := make([]byte, 12+len(payload))
	binary.LittleEndian.PutUint32(sd[0:4], shareID)
	sd[4] = 0x00
	sd[5] = StreamLow
	binary.LittleEndian.PutUint16(sd[6:8], uint16(4+len(payload)))
	sd[8] = pduType2
	sd[9] = 0x00
	binary.LittleEndian.PutUint16(sd[10:12], 0)
	copy(sd[12:], payload)
	return EncodeShareControl(PDUTypeData, pduSource, sd)
}

func ParseShareDataHeader(scPayload []byte) (*ShareDataHeader, error) {
	if len(scPayload) < 12 {
		return nil, errors.New(core.Tr("ShareData 头部过短", "ShareData header too short"))
	}
	return &ShareDataHeader{
		ShareID:            binary.LittleEndian.Uint32(scPayload[0:4]),
		Pad1:               scPayload[4],
		StreamID:           scPayload[5],
		UncompressedLength: binary.LittleEndian.Uint16(scPayload[6:8]),
		PDUType2:           scPayload[8],
		CompressedType:     scPayload[9],
		CompressedLength:   binary.LittleEndian.Uint16(scPayload[10:12]),
		Payload:            scPayload[12:],
	}, nil
}

// --- Stage 7 & 8 Slow-Path ShareData PDU builders ---

func EncodeSynchronizePayload(targetUser uint16) []byte {
	var b [4]byte
	binary.LittleEndian.PutUint16(b[0:2], 1) // SYNCMSGTYPE_SYNC
	binary.LittleEndian.PutUint16(b[2:4], targetUser)
	return b[:]
}

func EncodeControlPayload(action, grantID uint16, controlID uint32) []byte {
	var b [8]byte
	binary.LittleEndian.PutUint16(b[0:2], action)
	binary.LittleEndian.PutUint16(b[2:4], grantID)
	binary.LittleEndian.PutUint32(b[4:8], controlID)
	return b[:]
}

func EncodeFontListPayload() []byte {
	var b [8]byte
	binary.LittleEndian.PutUint16(b[0:2], 0)      // numberFonts
	binary.LittleEndian.PutUint16(b[2:4], 0)      // totalNumFonts
	binary.LittleEndian.PutUint16(b[4:6], 0x0003) // FONTLIST_FIRST | LAST
	binary.LittleEndian.PutUint16(b[6:8], 0x0032) // entrySize
	return b[:]
}

func EncodeFontMapPayload() []byte {
	var b [8]byte
	binary.LittleEndian.PutUint16(b[0:2], 0)      // numberEntries
	binary.LittleEndian.PutUint16(b[2:4], 0)      // totalNumEntries
	binary.LittleEndian.PutUint16(b[4:6], 0x0003) // FONTMAP_FIRST | LAST
	binary.LittleEndian.PutUint16(b[6:8], 0x0004) // entrySize
	return b[:]
}

func EncodeSetErrorInfoPayload(code uint32) []byte {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[0:4], code)
	return b[:]
}

func EncodeRefreshRectPayload(left, top, right, bottom uint16) []byte {
	var b [12]byte
	b[0] = 1
	binary.LittleEndian.PutUint16(b[4:6], left)
	binary.LittleEndian.PutUint16(b[6:8], top)
	binary.LittleEndian.PutUint16(b[8:10], right)
	binary.LittleEndian.PutUint16(b[10:12], bottom)
	return b[:]
}

// --- Input Events (Slow-Path & Fast-Path) ---

// InputEvent is a normalized input event shared by Slow-Path and Fast-Path codecs.
type InputEvent struct {
	Kind        string // "sync" | "scancode" | "unicode" | "mouse" | "mousex" | "qoe"
	Flags       uint16
	KeyCode     uint16
	Unicode     uint16
	X           uint16
	Y           uint16
	ToggleFlags uint32
	TimestampMS uint32
}

// EncodeSlowPathInputPayload encodes one or more InputEvents for PDUTYPE2_INPUT (0x1C).
func EncodeSlowPathInputPayload(events []InputEvent) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, uint16(len(events)))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0)) // pad2Octets
	for _, ev := range events {
		_ = binary.Write(&buf, binary.LittleEndian, uint32(0)) // eventTime
		switch ev.Kind {
		case "sync":
			_ = binary.Write(&buf, binary.LittleEndian, InputSynchronize)
			_ = binary.Write(&buf, binary.LittleEndian, uint16(0))
			_ = binary.Write(&buf, binary.LittleEndian, ev.ToggleFlags)
		case "scancode":
			_ = binary.Write(&buf, binary.LittleEndian, InputScancode)
			_ = binary.Write(&buf, binary.LittleEndian, ev.Flags)
			_ = binary.Write(&buf, binary.LittleEndian, ev.KeyCode&0xFF)
			_ = binary.Write(&buf, binary.LittleEndian, uint16(0))
		case "unicode":
			_ = binary.Write(&buf, binary.LittleEndian, InputUnicode)
			_ = binary.Write(&buf, binary.LittleEndian, ev.Flags)
			_ = binary.Write(&buf, binary.LittleEndian, ev.Unicode)
			_ = binary.Write(&buf, binary.LittleEndian, uint16(0))
		case "mouse":
			_ = binary.Write(&buf, binary.LittleEndian, InputMouse)
			_ = binary.Write(&buf, binary.LittleEndian, ev.Flags)
			_ = binary.Write(&buf, binary.LittleEndian, ev.X)
			_ = binary.Write(&buf, binary.LittleEndian, ev.Y)
		case "mousex":
			_ = binary.Write(&buf, binary.LittleEndian, InputMouseX)
			_ = binary.Write(&buf, binary.LittleEndian, ev.Flags)
			_ = binary.Write(&buf, binary.LittleEndian, ev.X)
			_ = binary.Write(&buf, binary.LittleEndian, ev.Y)
		}
	}
	return buf.Bytes()
}

// ParseSlowPathInputPayload decodes a PDUTYPE2_INPUT payload.
func ParseSlowPathInputPayload(payload []byte) ([]InputEvent, error) {
	if len(payload) < 4 {
		return nil, errors.New(core.Tr("Slow-Path Input 载荷过短", "Slow-Path Input payload too short"))
	}
	cnt := int(binary.LittleEndian.Uint16(payload[0:2]))
	off := 4
	events := make([]InputEvent, 0, cnt)
	for i := 0; i < cnt && off+12 <= len(payload); i++ {
		msgType := binary.LittleEndian.Uint16(payload[off+4 : off+6])
		body := payload[off+6 : off+12]
		off += 12
		switch msgType {
		case InputSynchronize:
			events = append(events, InputEvent{Kind: "sync", ToggleFlags: binary.LittleEndian.Uint32(body[2:6])})
		case InputScancode:
			events = append(events, InputEvent{
				Kind:    "scancode",
				Flags:   binary.LittleEndian.Uint16(body[0:2]),
				KeyCode: binary.LittleEndian.Uint16(body[2:4]) & 0xFF,
			})
		case InputUnicode:
			events = append(events, InputEvent{
				Kind:    "unicode",
				Flags:   binary.LittleEndian.Uint16(body[0:2]),
				Unicode: binary.LittleEndian.Uint16(body[2:4]),
			})
		case InputMouse:
			events = append(events, InputEvent{
				Kind:  "mouse",
				Flags: binary.LittleEndian.Uint16(body[0:2]),
				X:     binary.LittleEndian.Uint16(body[2:4]),
				Y:     binary.LittleEndian.Uint16(body[4:6]),
			})
		case InputMouseX:
			events = append(events, InputEvent{
				Kind:  "mousex",
				Flags: binary.LittleEndian.Uint16(body[0:2]),
				X:     binary.LittleEndian.Uint16(body[2:4]),
				Y:     binary.LittleEndian.Uint16(body[4:6]),
			})
		}
	}
	return events, nil
}

func encodeFastPathLen(totalLen int) []byte {
	if totalLen <= 127 {
		return []byte{byte(totalLen)}
	}
	return []byte{byte(0x80 | (totalLen >> 8)), byte(totalLen & 0xFF)}
}

func decodeFastPathHeader(frame []byte) (hdrByte byte, pduLen int, lenBytes int, body []byte, err error) {
	if len(frame) < 2 {
		return 0, 0, 0, nil, errors.New(core.Tr("Fast-Path 帧过短", "Fast-Path frame too short"))
	}
	hdrByte = frame[0]
	if frame[1]&0x80 != 0 {
		if len(frame) < 3 {
			return 0, 0, 0, nil, errors.New(core.Tr("Fast-Path 双字节长度越界", "Fast-Path 2-byte length truncated"))
		}
		pduLen = (int(frame[1]&0x7F) << 8) | int(frame[2])
		lenBytes = 2
	} else {
		pduLen = int(frame[1])
		lenBytes = 1
	}
	if pduLen > len(frame) || pduLen < 1+lenBytes {
		return 0, 0, 0, nil, fmt.Errorf(core.Tr("Fast-Path 长度无效: %d (实收 %d)", "Invalid Fast-Path length: %d (have %d)"), pduLen, len(frame))
	}
	return hdrByte, pduLen, lenBytes, frame[1+lenBytes : pduLen], nil
}

// EncodeFastPathInputPDU builds a TS_FP_INPUT_PDU frame (TLS mode: flags=0).
func EncodeFastPathInputPDU(events []InputEvent) []byte {
	var body bytes.Buffer
	for _, ev := range events {
		switch ev.Kind {
		case "scancode":
			var ef byte
			if ev.Flags&KbdFlagRelease != 0 {
				ef |= FPKbdFlagRelease
			}
			if ev.Flags&KbdFlagExtended != 0 {
				ef |= FPKbdFlagExtended
			}
			if ev.Flags&KbdFlagExtended1 != 0 {
				ef |= FPKbdFlagExtended1
			}
			body.WriteByte((FPInputEventScancode << 5) | ef)
			body.WriteByte(byte(ev.KeyCode & 0xFF))
		case "unicode":
			var ef byte
			if ev.Flags&KbdFlagRelease != 0 {
				ef |= FPKbdFlagRelease
			}
			body.WriteByte((FPInputEventUnicode << 5) | ef)
			_ = binary.Write(&body, binary.LittleEndian, ev.Unicode)
		case "mouse":
			body.WriteByte(FPInputEventMouse << 5)
			_ = binary.Write(&body, binary.LittleEndian, ev.Flags)
			_ = binary.Write(&body, binary.LittleEndian, ev.X)
			_ = binary.Write(&body, binary.LittleEndian, ev.Y)
		case "mousex":
			body.WriteByte(FPInputEventMouseX << 5)
			_ = binary.Write(&body, binary.LittleEndian, ev.Flags)
			_ = binary.Write(&body, binary.LittleEndian, ev.X)
			_ = binary.Write(&body, binary.LittleEndian, ev.Y)
		case "sync":
			body.WriteByte((FPInputEventSync << 5) | byte(ev.ToggleFlags&0x0F))
		}
	}
	numEv := len(events)
	var b0 byte
	var extCnt []byte
	if numEv >= 1 && numEv <= 15 {
		b0 = byte(numEv << 2) // action=0, numEvents=numEv, flags=0
	} else {
		b0 = 0x00
		extCnt = []byte{byte(numEv)}
	}
	payloadLen := len(extCnt) + body.Len()
	totalLen := 1 + 1 + payloadLen
	if totalLen > 127 {
		totalLen = 1 + 2 + payloadLen
	}
	var out bytes.Buffer
	out.Grow(totalLen)
	out.WriteByte(b0)
	out.Write(encodeFastPathLen(totalLen))
	out.Write(extCnt)
	out.Write(body.Bytes())
	return out.Bytes()
}

// ParseFastPathInputPDU decodes a TS_FP_INPUT_PDU frame.
func ParseFastPathInputPDU(frame []byte) ([]InputEvent, int, int, error) {
	b0, pduLen, lenBytes, body, err := decodeFastPathHeader(frame)
	if err != nil {
		return nil, 0, 0, err
	}
	numEvents := int((b0 >> 2) & 0x0F)
	off := 0
	if numEvents == 0 {
		if off >= len(body) {
			return nil, pduLen, lenBytes, errors.New(core.Tr("Fast-Path Input 缺少扩展 numEvents", "Fast-Path Input missing extended numEvents"))
		}
		numEvents = int(body[off])
		off++
	}
	events := make([]InputEvent, 0, numEvents)
	for i := 0; i < numEvents && off < len(body); i++ {
		eh := body[off]
		off++
		code := eh >> 5
		ef := eh & 0x1F
		switch code {
		case FPInputEventScancode:
			if off >= len(body) {
				return events, pduLen, lenBytes, errors.New(core.Tr("Fast-Path Scancode 越界", "Fast-Path Scancode truncated"))
			}
			var kf uint16
			if ef&FPKbdFlagRelease != 0 {
				kf |= KbdFlagRelease
			} else {
				kf |= KbdFlagDown
			}
			if ef&FPKbdFlagExtended != 0 {
				kf |= KbdFlagExtended
			}
			if ef&FPKbdFlagExtended1 != 0 {
				kf |= KbdFlagExtended1
			}
			events = append(events, InputEvent{Kind: "scancode", Flags: kf, KeyCode: uint16(body[off])})
			off++
		case FPInputEventUnicode:
			if off+2 > len(body) {
				return events, pduLen, lenBytes, errors.New(core.Tr("Fast-Path Unicode 越界", "Fast-Path Unicode truncated"))
			}
			var kf uint16
			if ef&FPKbdFlagRelease != 0 {
				kf |= KbdFlagRelease
			} else {
				kf |= KbdFlagDown
			}
			events = append(events, InputEvent{Kind: "unicode", Flags: kf, Unicode: binary.LittleEndian.Uint16(body[off : off+2])})
			off += 2
		case FPInputEventMouse:
			if off+6 > len(body) {
				return events, pduLen, lenBytes, errors.New(core.Tr("Fast-Path Mouse 越界", "Fast-Path Mouse truncated"))
			}
			events = append(events, InputEvent{
				Kind:  "mouse",
				Flags: binary.LittleEndian.Uint16(body[off : off+2]),
				X:     binary.LittleEndian.Uint16(body[off+2 : off+4]),
				Y:     binary.LittleEndian.Uint16(body[off+4 : off+6]),
			})
			off += 6
		case FPInputEventMouseX:
			if off+6 > len(body) {
				return events, pduLen, lenBytes, errors.New(core.Tr("Fast-Path MouseX 越界", "Fast-Path MouseX truncated"))
			}
			events = append(events, InputEvent{
				Kind:  "mousex",
				Flags: binary.LittleEndian.Uint16(body[off : off+2]),
				X:     binary.LittleEndian.Uint16(body[off+2 : off+4]),
				Y:     binary.LittleEndian.Uint16(body[off+4 : off+6]),
			})
			off += 6
		case FPInputEventSync:
			events = append(events, InputEvent{Kind: "sync", ToggleFlags: uint32(ef & 0x0F)})
		case FPInputEventQoE:
			if off+4 > len(body) {
				return events, pduLen, lenBytes, errors.New(core.Tr("Fast-Path QoE 越界", "Fast-Path QoE truncated"))
			}
			events = append(events, InputEvent{Kind: "qoe", TimestampMS: binary.LittleEndian.Uint32(body[off : off+4])})
			off += 4
		default:
			return events, pduLen, lenBytes, fmt.Errorf(core.Tr("未知 Fast-Path Input eventCode: %d", "Unknown Fast-Path Input eventCode: %d"), code)
		}
	}
	return events, pduLen, lenBytes, nil
}

// FastPathOutputUpdate represents a decoded TS_FP_UPDATE_PDU entry.
type FastPathOutputUpdate struct {
	Flags         byte
	PDULen        int
	LenBytes      int
	UpdateCode    byte
	Fragmentation byte
	Compression   byte
	Size          uint16
	Data          []byte
}

// EncodeFastPathOutputPDU builds a single uncompressed Fast-Path Output Update PDU.
func EncodeFastPathOutputPDU(updateCode byte, updateData []byte) []byte {
	payloadLen := 1 + 2 + len(updateData) // updateHeader + size(2B) + data
	totalLen := 1 + 1 + payloadLen
	if totalLen > 127 {
		totalLen = 1 + 2 + payloadLen
	}
	out := make([]byte, 0, totalLen)
	out = append(out, FPOutputActionFastPath)
	out = append(out, encodeFastPathLen(totalLen)...)
	out = append(out, (updateCode&0x0F)|(FPFragSingle<<4))
	var sz [2]byte
	binary.LittleEndian.PutUint16(sz[:], uint16(len(updateData)))
	out = append(out, sz[:]...)
	out = append(out, updateData...)
	return out
}

// ParseFastPathOutputPDU decodes a single-update TS_FP_UPDATE_PDU.
func ParseFastPathOutputPDU(frame []byte) (*FastPathOutputUpdate, error) {
	b0, pduLen, lenBytes, body, err := decodeFastPathHeader(frame)
	if err != nil {
		return nil, err
	}
	if len(body) < 1 {
		return nil, errors.New(core.Tr("Fast-Path Output 缺少 updateHeader", "Fast-Path Output missing updateHeader"))
	}
	uh := body[0]
	off := 1
	comp := (uh >> 6) & 0x03
	if comp&0x02 != 0 {
		off++ // skip compressionFlags
	}
	if off+2 > len(body) {
		return nil, errors.New(core.Tr("Fast-Path Output 缺少 size 字段", "Fast-Path Output missing size field"))
	}
	sz := binary.LittleEndian.Uint16(body[off : off+2])
	off += 2
	if off+int(sz) > len(body) {
		return nil, fmt.Errorf(core.Tr("Fast-Path Output updateData 越界: 需 %dB 实有 %dB", "Fast-Path Output updateData truncated: need %dB, have %dB"), sz, len(body)-off)
	}
	return &FastPathOutputUpdate{
		Flags:         (b0 >> 6) & 0x03,
		PDULen:        pduLen,
		LenBytes:      lenBytes,
		UpdateCode:    uh & 0x0F,
		Fragmentation: (uh >> 4) & 0x03,
		Compression:   comp,
		Size:          sz,
		Data:          body[off : off+int(sz)],
	}, nil
}

// --- Display name helpers ---

func shareControlTypeName(t uint16) string {
	switch t {
	case PDUTypeDemandActive:
		return "DEMANDACTIVEPDU"
	case PDUTypeConfirmActive:
		return "CONFIRMACTIVEPDU"
	case PDUTypeDeactivateAll:
		return "DEACTIVATEALLPDU"
	case PDUTypeData:
		return "DATAPDU"
	case PDUTypeServerRedir:
		return "SERVER_REDIR_PKT"
	default:
		return fmt.Sprintf("PDUTYPE(0x%X)", t)
	}
}

func shareDataTypeName(t byte) string {
	switch t {
	case PDUType2Update:
		return "UPDATE"
	case PDUType2Control:
		return "CONTROL"
	case PDUType2Pointer:
		return "POINTER"
	case PDUType2Input:
		return "INPUT"
	case PDUType2Synchronize:
		return "SYNCHRONIZE"
	case PDUType2RefreshRect:
		return "REFRESH_RECT"
	case PDUType2PlaySound:
		return "PLAY_SOUND"
	case PDUType2SuppressOutput:
		return "SUPPRESS_OUTPUT"
	case PDUType2ShutdownRequest:
		return "SHUTDOWN_REQUEST"
	case PDUType2ShutdownDenied:
		return "SHUTDOWN_DENIED"
	case PDUType2FontList:
		return "FONTLIST"
	case PDUType2FontMap:
		return "FONTMAP"
	case PDUType2PersistentKeyList:
		return "PERSISTENT_KEY_LIST"
	case PDUType2SetErrorInfo:
		return "SET_ERROR_INFO"
	case PDUType2MonitorLayout:
		return "MONITOR_LAYOUT"
	case PDUType2FrameAck:
		return "FRAME_ACK"
	default:
		return fmt.Sprintf("PDUTYPE2(%d)", t)
	}
}

func controlActionName(a uint16) string {
	switch a {
	case CtrlRequestControl:
		return "REQUEST_CONTROL (1)"
	case CtrlGrantControl:
		return "GRANT_CONTROL (2)"
	case CtrlDetach:
		return "DETACH (3)"
	case CtrlCooperate:
		return "COOPERATE (4)"
	default:
		return fmt.Sprintf("ACTION(%d)", a)
	}
}

func ErrInfoString(code uint32) string {
	switch code {
	case ErrInfoNone:
		return "ERRINFO_NONE"
	case ErrInfoRPCInitiatedDisconnect:
		return core.Tr("ERRINFO_RPC_INITIATED_DISCONNECT (服务端断开)", "ERRINFO_RPC_INITIATED_DISCONNECT (server disconnect)")
	case ErrInfoRPCInitiatedLogoff:
		return core.Tr("ERRINFO_RPC_INITIATED_LOGOFF (服务端注销)", "ERRINFO_RPC_INITIATED_LOGOFF (server logoff)")
	case ErrInfoIdleTimeout:
		return core.Tr("ERRINFO_IDLE_TIMEOUT (空闲超时断开)", "ERRINFO_IDLE_TIMEOUT (idle timeout)")
	case ErrInfoLogonTimeout:
		return core.Tr("ERRINFO_LOGON_TIMEOUT (登录超时)", "ERRINFO_LOGON_TIMEOUT (logon timeout)")
	case ErrInfoDisconnectedByOther:
		return core.Tr("ERRINFO_DISCONNECTED_BY_OTHERCONNECTION (被其他连接顶掉)", "ERRINFO_DISCONNECTED_BY_OTHERCONNECTION (replaced)")
	case ErrInfoOutOfMemory:
		return "ERRINFO_OUT_OF_MEMORY"
	case ErrInfoServerDeniedConnection:
		return core.Tr("ERRINFO_SERVER_DENIED_CONNECTION (认证失败或被拒绝)", "ERRINFO_SERVER_DENIED_CONNECTION (auth failed or denied)")
	case ErrInfoServerInsufficientPriv:
		return "ERRINFO_SERVER_INSUFFICIENT_PRIVILEGES"
	case ErrInfoLogoffByUser:
		return core.Tr("ERRINFO_LOGOFF_BY_USER (用户注销)", "ERRINFO_LOGOFF_BY_USER (user logoff)")
	default:
		return fmt.Sprintf("ERRINFO(0x%08X)", code)
	}
}

func fpUpdateCodeName(code byte) string {
	switch code {
	case FPUpdateTypeOrders:
		return "ORDERS"
	case FPUpdateTypeBitmap:
		return "BITMAP"
	case FPUpdateTypePalette:
		return "PALETTE"
	case FPUpdateTypeSync:
		return "SYNCHRONIZE"
	case FPUpdateTypeSurfCmds:
		return "SURFCMDS"
	case FPUpdateTypePtrNull:
		return "PTR_NULL"
	case FPUpdateTypePtrDefault:
		return "PTR_DEFAULT"
	case FPUpdateTypePtrPos:
		return "PTR_POSITION"
	case FPUpdateTypeColor:
		return "COLOR"
	case FPUpdateTypeCached:
		return "CACHED"
	case FPUpdateTypePointer:
		return "POINTER"
	default:
		return fmt.Sprintf("UPDATE(%d)", code)
	}
}
