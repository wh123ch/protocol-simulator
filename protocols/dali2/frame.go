package dali2

import (
	"errors"
	"fmt"
	"strings"

	"protosim/core"
)

// Frame represents a single logical DALI-2 frame carried over TCP or Serial gateway.
type Frame struct {
	Bits byte   // BitsSilence, BitsBackward, BitsCollision, BitsForward16, BitsForward24
	Data []byte // 0, 1, 2, or 3 DALI logical bytes (MSB first)
	Raw  []byte // wire bytes (TCP frame or ASCII line bytes)
}

func (f Frame) IsSilence() bool   { return f.Bits == BitsSilence }
func (f Frame) IsCollision() bool { return f.Bits == BitsCollision }
func (f Frame) IsBackward() bool  { return f.Bits == BitsBackward || f.Bits == BitsCollision || f.Bits == BitsSilence }
func (f Frame) IsForward16() bool { return f.Bits == BitsForward16 && len(f.Data) == 2 }
func (f Frame) IsForward24() bool { return f.Bits == BitsForward24 && len(f.Data) == 3 }

func payloadLenForBits(bits byte) (int, bool) {
	switch bits {
	case BitsSilence:
		return 0, true
	case BitsBackward, BitsCollision:
		return 1, true
	case BitsForward16:
		return 2, true
	case BitsForward24:
		return 3, true
	default:
		return 0, false
	}
}

// NewSilenceFrame constructs a gateway NO / bus silence marker (AA 00 00).
func NewSilenceFrame() Frame {
	return Frame{Bits: BitsSilence}
}

// NewBackwardFrame constructs an 8-bit backward answer frame.
func NewBackwardFrame(val byte) Frame {
	return Frame{Bits: BitsBackward, Data: []byte{val}}
}

// NewCollisionFrame constructs an 8-bit multi-YES collision marker.
func NewCollisionFrame() Frame {
	return Frame{Bits: BitsCollision, Data: []byte{DALIYes}}
}

// NewForward16Frame constructs a 16-bit IEC 62386-102 forward frame.
func NewForward16Frame(b0, b1 byte) Frame {
	return Frame{Bits: BitsForward16, Data: []byte{b0, b1}}
}

// NewForward24Frame constructs a 24-bit IEC 62386-103 forward frame.
func NewForward24Frame(b0, b1, b2 byte) Frame {
	return Frame{Bits: BitsForward24, Data: []byte{b0, b1, b2}}
}

// EncodeTCPFrame encodes a logical Frame into `0xAA <bits> <payload...> <xor>`.
func EncodeTCPFrame(f Frame) ([]byte, error) {
	plen, ok := payloadLenForBits(f.Bits)
	if !ok {
		return nil, fmt.Errorf(core.Tr("不支持的 DALI 位宽标记: 0x%02X", "Unsupported DALI bits tag: 0x%02X"), f.Bits)
	}
	if len(f.Data) != plen {
		return nil, fmt.Errorf(core.Tr("DALI 帧载荷长度不匹配: 期望 %d 字节，实际 %d 字节", "DALI frame payload length mismatch: expected %d byte(s), got %d"), plen, len(f.Data))
	}
	out := make([]byte, 3+plen)
	out[0] = TCPFrameSync
	out[1] = f.Bits
	copy(out[2:], f.Data)
	out[2+plen] = core.XOR8(out[1 : 2+plen])
	return out, nil
}

// DecodeTCPFrame decodes a single complete TCP gateway frame.
func DecodeTCPFrame(raw []byte) (Frame, error) {
	if len(raw) < 3 {
		return Frame{Raw: append([]byte(nil), raw...)}, ErrShortFrame
	}
	if raw[0] != TCPFrameSync {
		return Frame{Raw: append([]byte(nil), raw...)}, ErrBadFrame
	}
	plen, ok := payloadLenForBits(raw[1])
	if !ok {
		return Frame{Bits: raw[1], Raw: append([]byte(nil), raw...)}, ErrBadFrame
	}
	want := 3 + plen
	if len(raw) != want {
		return Frame{Bits: raw[1], Raw: append([]byte(nil), raw...)}, ErrBadFrame
	}
	f := Frame{
		Bits: raw[1],
		Data: append([]byte(nil), raw[2:2+plen]...),
		Raw:  append([]byte(nil), raw...),
	}
	calc := core.XOR8(raw[1 : 2+plen])
	if raw[2+plen] != calc {
		return f, ErrChecksum
	}
	return f, nil
}

// ExtractTCPFrame finds and extracts the next TCP gateway frame from buf,
// supporting coalesced packets, byte-by-byte fragmentation, and noise resync.
// Returns (raw, consumed, err, needMore).
func ExtractTCPFrame(buf []byte) ([]byte, int, error, bool) {
	if len(buf) == 0 {
		return nil, 0, nil, true
	}
	if buf[0] != TCPFrameSync {
		// Drop leading garbage until next sync byte.
		for i := 1; i < len(buf); i++ {
			if buf[i] == TCPFrameSync {
				return nil, i, nil, false
			}
		}
		return nil, len(buf), nil, false
	}
	if len(buf) < 2 {
		return nil, 0, nil, true
	}
	plen, ok := payloadLenForBits(buf[1])
	if !ok {
		// False sync byte in noise stream; drop 1 byte to resync.
		return nil, 1, nil, false
	}
	total := 3 + plen
	if len(buf) < total {
		return nil, 0, nil, true
	}
	raw := make([]byte, total)
	copy(raw, buf[:total])
	calc := core.XOR8(raw[1 : 2+plen])
	if raw[2+plen] != calc {
		return raw, total, ErrChecksum, false
	}
	return raw, total, nil, false
}

// EncodeSerialLine encodes a logical Frame as a CRLF-terminated ASCII HEX line.
// Forward 16-bit: "FE05\r\n", Forward 24-bit: "01FE30\r\n", Backward 8-bit: "FF\r\n",
// Silence: "NO\r\n", Collision: "COLL\r\n".
func EncodeSerialLine(f Frame) ([]byte, error) {
	switch f.Bits {
	case BitsSilence:
		return []byte("NO\r\n"), nil
	case BitsCollision:
		return []byte("COLL\r\n"), nil
	case BitsBackward:
		if len(f.Data) != 1 {
			return nil, ErrBadFrame
		}
		return []byte(fmt.Sprintf("%02X\r\n", f.Data[0])), nil
	case BitsForward16:
		if len(f.Data) != 2 {
			return nil, ErrBadFrame
		}
		return []byte(fmt.Sprintf("%02X%02X\r\n", f.Data[0], f.Data[1])), nil
	case BitsForward24:
		if len(f.Data) != 3 {
			return nil, ErrBadFrame
		}
		return []byte(fmt.Sprintf("%02X%02X%02X\r\n", f.Data[0], f.Data[1], f.Data[2])), nil
	default:
		return nil, fmt.Errorf(core.Tr("不支持的串口帧类型: 0x%02X", "Unsupported serial frame bits: 0x%02X"), f.Bits)
	}
}

// DecodeSerialLine parses a single ASCII HEX gateway line (without trailing CR/LF required).
func DecodeSerialLine(line string) (Frame, error) {
	raw := []byte(line)
	s := strings.TrimSpace(line)
	if s == "" {
		return Frame{Raw: raw}, ErrBadFrame
	}
	up := strings.ToUpper(s)
	if up == "NO" || up == "SILENCE" || up == "NONE" {
		return Frame{Bits: BitsSilence, Raw: raw}, nil
	}
	if up == "COLL" || up == "COLLISION" || strings.HasPrefix(up, "COLL ") || strings.HasPrefix(up, "!") {
		return Frame{Bits: BitsCollision, Data: []byte{DALIYes}, Raw: raw}, nil
	}
	b, err := core.ParseHexString(s)
	if err != nil {
		return Frame{Raw: raw}, fmt.Errorf("%w: %v", ErrBadFrame, err)
	}
	switch len(b) {
	case 1:
		return Frame{Bits: BitsBackward, Data: b, Raw: raw}, nil
	case 2:
		return Frame{Bits: BitsForward16, Data: b, Raw: raw}, nil
	case 3:
		return Frame{Bits: BitsForward24, Data: b, Raw: raw}, nil
	default:
		return Frame{Raw: raw}, fmt.Errorf(core.Tr("%w: 期望 1/2/3 字节 HEX，收到 %d 字节", "%w: expected 1/2/3-byte HEX, got %d byte(s)"), ErrBadFrame, len(b))
	}
}

// ExtractSerialLine extracts one CR/LF-terminated ASCII line from buf.
func ExtractSerialLine(buf []byte) ([]byte, int, error, bool) {
	idx := -1
	for i, c := range buf {
		if c == '\n' || c == '\r' {
			idx = i
			break
		}
	}
	if idx < 0 {
		// Prevent unbounded buffer growth on noise without newline.
		if len(buf) > 256 {
			return append([]byte(nil), buf...), len(buf), ErrBadFrame, false
		}
		return nil, 0, nil, true
	}
	consumed := idx + 1
	for consumed < len(buf) && (buf[consumed] == '\r' || buf[consumed] == '\n') {
		consumed++
	}
	if idx == 0 {
		return nil, consumed, nil, false
	}
	lineBytes := append([]byte(nil), buf[:idx]...)
	if strings.TrimSpace(string(lineBytes)) == "" {
		return nil, consumed, nil, false
	}
	if _, err := DecodeSerialLine(string(lineBytes)); err != nil {
		return lineBytes, consumed, err, false
	}
	return lineBytes, consumed, nil, false
}

// GearAddrKind classifies a 16-bit IEC 62386-102 address byte.
type GearAddrKind string

const (
	GearAddrShort       GearAddrKind = "short"
	GearAddrGroup       GearAddrKind = "group"
	GearAddrUnaddressed GearAddrKind = "unaddressed"
	GearAddrBroadcast   GearAddrKind = "broadcast"
	GearAddrSpecial     GearAddrKind = "special"
)

// EncodeGearAddr encodes a control gear address byte (IEC 62386-102 §7.2).
// isCmd=false sets selector bit S=0 (DAPC); isCmd=true sets S=1 (command).
func EncodeGearAddr(kind string, addr int, isCmd bool) (byte, error) {
	s := byte(0)
	if isCmd {
		s = 1
	}
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "short", "":
		if addr < 0 || addr > 63 {
			return 0, fmt.Errorf(core.Tr("短地址超出范围 (0..63): %d", "Short address out of range (0..63): %d"), addr)
		}
		return byte(addr<<1) | s, nil
	case "group":
		if addr < 0 || addr > 15 {
			return 0, fmt.Errorf(core.Tr("组地址超出范围 (0..15): %d", "Group address out of range (0..15): %d"), addr)
		}
		return 0x80 | byte(addr<<1) | s, nil
	case "unaddressed":
		return AddrUnaddressedDAPC | s, nil
	case "broadcast":
		return AddrBroadcastDAPC | s, nil
	default:
		return 0, fmt.Errorf(core.Tr("未知寻址类型: %s", "Unknown addressing mode: %s"), kind)
	}
}

// EncodeDeviceAddr encodes a 24-bit IEC 62386-103 control device address byte.
func EncodeDeviceAddr(kind string, addr int) (byte, error) {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "short", "":
		if addr < 0 || addr > 63 {
			return 0, fmt.Errorf(core.Tr("设备短地址超出范围 (0..63): %d", "Device short address out of range (0..63): %d"), addr)
		}
		return byte(addr<<1) | 1, nil
	case "group":
		if addr < 0 || addr > 31 {
			return 0, fmt.Errorf(core.Tr("设备组地址超出范围 (0..31): %d", "Device group address out of range (0..31): %d"), addr)
		}
		return 0x80 | byte(addr<<1) | 1, nil
	case "unaddressed":
		return DevAddrUnaddressed, nil
	case "broadcast":
		return DevAddrBroadcast, nil
	default:
		return 0, fmt.Errorf(core.Tr("未知设备寻址类型: %s", "Unknown device addressing mode: %s"), kind)
	}
}

// EncodeDAPC builds a 16-bit Direct Arc Power Control frame.
func EncodeDAPC(addrKind string, addr int, level byte) (Frame, error) {
	ab, err := EncodeGearAddr(addrKind, addr, false)
	if err != nil {
		return Frame{}, err
	}
	return NewForward16Frame(ab, level), nil
}

// EncodeGearCmd builds a 16-bit standard control gear command frame.
func EncodeGearCmd(addrKind string, addr int, opcode byte) (Frame, error) {
	ab, err := EncodeGearAddr(addrKind, addr, true)
	if err != nil {
		return Frame{}, err
	}
	return NewForward16Frame(ab, opcode), nil
}

// EncodeSpecialCmd builds a 16-bit special command frame (Table 16).
func EncodeSpecialCmd(specialOpcode, param byte) Frame {
	return NewForward16Frame(specialOpcode, param)
}

// EncodeDeviceCmd builds a 24-bit Part 103 control device command frame.
func EncodeDeviceCmd(addrKind string, addr int, instanceByte, opcode byte) (Frame, error) {
	ab, err := EncodeDeviceAddr(addrKind, addr)
	if err != nil {
		return Frame{}, err
	}
	return NewForward24Frame(ab, instanceByte, opcode), nil
}

// IsSpecialCommand reports whether a 16-bit forward frame's high byte is a Table 16 special command.
func IsSpecialCommand(b0 byte) bool {
	if b0&1 == 0 {
		return false
	}
	if b0 == AddrUnaddressedCmd || b0 == AddrBroadcastCmd {
		return false
	}
	// Short: 0x01..0x7F odd; Group: 0x81..0x9F odd; Special: 0xA1..0xFB odd.
	return b0 >= 0xA1 && b0 <= 0xFB
}

// DecodedGear16 holds parsed metadata for a 16-bit control gear forward frame.
type DecodedGear16 struct {
	AddrByte  byte
	DataByte  byte
	AddrKind  GearAddrKind
	AddrValue int // short 0..63 or group 0..15
	IsDAPC    bool
	IsSpecial bool
	IsQuery   bool
	SendTwice bool
	OpName    string
	FC        string // short governance/log code
}

// DecodeGear16 decodes a 16-bit IEC 62386-102 forward frame.
func DecodeGear16(b0, b1 byte) DecodedGear16 {
	d := DecodedGear16{AddrByte: b0, DataByte: b1}
	if b0&1 == 0 {
		d.IsDAPC = true
		d.OpName = "DAPC"
		d.FC = "DAPC"
		switch {
		case b0&0x80 == 0:
			d.AddrKind = GearAddrShort
			d.AddrValue = int(b0 >> 1)
		case b0&0xE0 == 0x80:
			d.AddrKind = GearAddrGroup
			d.AddrValue = int((b0 >> 1) & 0x0F)
		case b0 == AddrUnaddressedDAPC:
			d.AddrKind = GearAddrUnaddressed
		case b0 == AddrBroadcastDAPC:
			d.AddrKind = GearAddrBroadcast
		default:
			d.AddrKind = GearAddrSpecial
			d.IsDAPC = false
			d.OpName = fmt.Sprintf("RESERVED_0x%02X", b0)
			d.FC = fmt.Sprintf("0x%02X", b0)
		}
		return d
	}

	// Command / Special selector (S=1).
	if IsSpecialCommand(b0) {
		d.IsSpecial = true
		d.AddrKind = GearAddrSpecial
		d.OpName, d.FC, d.IsQuery, d.SendTwice = specialCmdMeta(b0)
		return d
	}

	switch {
	case b0&0x80 == 0:
		d.AddrKind = GearAddrShort
		d.AddrValue = int(b0 >> 1)
	case b0&0xE0 == 0x80:
		d.AddrKind = GearAddrGroup
		d.AddrValue = int((b0 >> 1) & 0x0F)
	case b0 == AddrUnaddressedCmd:
		d.AddrKind = GearAddrUnaddressed
	case b0 == AddrBroadcastCmd:
		d.AddrKind = GearAddrBroadcast
	default:
		d.AddrKind = GearAddrSpecial
	}
	d.OpName, d.FC, d.IsQuery, d.SendTwice = standardCmdMeta(b1)
	return d
}

// FrameExpectsResponse reports whether a forward frame can elicit an 8-bit backward answer.
func FrameExpectsResponse(f Frame) (bool, byte) {
	if f.IsForward16() {
		d := DecodeGear16(f.Data[0], f.Data[1])
		if d.IsSpecial {
			return d.IsQuery, f.Data[0]
		}
		return d.IsQuery, f.Data[1]
	}
	if f.IsForward24() {
		d := DecodeDevice24(f.Data[0], f.Data[1], f.Data[2])
		return d.IsQuery, f.Data[2]
	}
	return false, 0
}

// IsSendTwiceFrame reports whether a forward frame requires twice-within-100ms per IEC 62386.
func IsSendTwiceFrame(f Frame) bool {
	if f.IsForward16() {
		return DecodeGear16(f.Data[0], f.Data[1]).SendTwice
	}
	if f.IsForward24() {
		return DecodeDevice24(f.Data[0], f.Data[1], f.Data[2]).SendTwice
	}
	return false
}

func standardCmdMeta(op byte) (name, fc string, isQuery, sendTwice bool) {
	switch {
	case op == CmdOff:
		return "OFF", "OFF", false, false
	case op == CmdUp:
		return "UP", "UP", false, false
	case op == CmdDown:
		return "DOWN", "DOWN", false, false
	case op == CmdStepUp:
		return "STEP_UP", "STEP_UP", false, false
	case op == CmdStepDown:
		return "STEP_DOWN", "STEP_DOWN", false, false
	case op == CmdRecallMaxLevel:
		return "RECALL_MAX_LEVEL", "RECALL_MAX", false, false
	case op == CmdRecallMinLevel:
		return "RECALL_MIN_LEVEL", "RECALL_MIN", false, false
	case op == CmdStepDownAndOff:
		return "STEP_DOWN_AND_OFF", "STEP_DOWN_OFF", false, false
	case op == CmdOnAndStepUp:
		return "ON_AND_STEP_UP", "ON_STEP_UP", false, false
	case op == CmdEnableDAPCSequence:
		return "ENABLE_DAPC_SEQUENCE", "DAPC_SEQ", false, false
	case op == CmdGoToLastActiveLevel:
		return "GO_TO_LAST_ACTIVE_LEVEL", "LAST_ACTIVE", false, false
	case op == CmdContinuousUp:
		return "CONTINUOUS_UP", "CONT_UP", false, false
	case op == CmdContinuousDown:
		return "CONTINUOUS_DOWN", "CONT_DOWN", false, false
	case op >= CmdGoToSceneBase && op <= CmdGoToSceneBase+15:
		n := op & 0x0F
		return fmt.Sprintf("GOTO_SCENE(%d)", n), "GOTO_SCENE", false, false
	case op == CmdReset:
		return "RESET", "RESET", false, true
	case op == CmdStoreActualLevelInDTR0:
		return "STORE_ACTUAL_LEVEL_IN_DTR0", "STORE_DTR0", false, true
	case op == CmdSavePersistentVars:
		return "SAVE_PERSISTENT_VARIABLES", "SAVE_VARS", false, true
	case op == CmdSetOperatingMode:
		return "SET_OPERATING_MODE", "SET_MODE", false, true
	case op == CmdResetMemoryBank:
		return "RESET_MEMORY_BANK", "RESET_BANK", false, true
	case op == CmdIdentifyDevice:
		return "IDENTIFY_DEVICE", "IDENTIFY", false, true
	case op == CmdSetMaxLevel:
		return "SET_MAX_LEVEL", "SET_MAX", false, true
	case op == CmdSetMinLevel:
		return "SET_MIN_LEVEL", "SET_MIN", false, true
	case op == CmdSetSystemFailureLevel:
		return "SET_SYSTEM_FAILURE_LEVEL", "SET_SYSFAIL", false, true
	case op == CmdSetPowerOnLevel:
		return "SET_POWER_ON_LEVEL", "SET_PWRON", false, true
	case op == CmdSetFadeTime:
		return "SET_FADE_TIME", "SET_FADE_TIME", false, true
	case op == CmdSetFadeRate:
		return "SET_FADE_RATE", "SET_FADE_RATE", false, true
	case op == CmdSetExtendedFadeTime:
		return "SET_EXTENDED_FADE_TIME", "SET_EXT_FADE", false, true
	case op >= CmdSetSceneBase && op <= CmdSetSceneBase+15:
		n := op & 0x0F
		return fmt.Sprintf("SET_SCENE(%d)", n), "SET_SCENE", false, true
	case op >= CmdRemoveFromSceneBase && op <= CmdRemoveFromSceneBase+15:
		n := op & 0x0F
		return fmt.Sprintf("REMOVE_FROM_SCENE(%d)", n), "RM_SCENE", false, true
	case op >= CmdAddToGroupBase && op <= CmdAddToGroupBase+15:
		n := op & 0x0F
		return fmt.Sprintf("ADD_TO_GROUP(%d)", n), "ADD_GROUP", false, true
	case op >= CmdRemoveFromGroupBase && op <= CmdRemoveFromGroupBase+15:
		n := op & 0x0F
		return fmt.Sprintf("REMOVE_FROM_GROUP(%d)", n), "RM_GROUP", false, true
	case op == CmdSetShortAddress:
		return "SET_SHORT_ADDRESS", "SET_SHORT_ADDR", false, true
	case op == CmdEnableWriteMemory:
		return "ENABLE_WRITE_MEMORY", "EN_WRITE_MEM", false, true
	case op == CmdQueryStatus:
		return "QUERY_STATUS", "QUERY_STATUS", true, false
	case op == CmdQueryControlGearPresent:
		return "QUERY_CONTROL_GEAR_PRESENT", "QUERY_PRESENT", true, false
	case op == CmdQueryLampFailure:
		return "QUERY_LAMP_FAILURE", "QUERY_LAMP_FAIL", true, false
	case op == CmdQueryLampPowerOn:
		return "QUERY_LAMP_POWER_ON", "QUERY_LAMP_ON", true, false
	case op == CmdQueryLimitError:
		return "QUERY_LIMIT_ERROR", "QUERY_LIMIT_ERR", true, false
	case op == CmdQueryResetState:
		return "QUERY_RESET_STATE", "QUERY_RESET", true, false
	case op == CmdQueryMissingShortAddress:
		return "QUERY_MISSING_SHORT_ADDRESS", "QUERY_MISS_ADDR", true, false
	case op == CmdQueryVersionNumber:
		return "QUERY_VERSION_NUMBER", "QUERY_VER", true, false
	case op == CmdQueryContentDTR0:
		return "QUERY_CONTENT_DTR0", "QUERY_DTR0", true, false
	case op == CmdQueryDeviceType:
		return "QUERY_DEVICE_TYPE", "QUERY_DEV_TYPE", true, false
	case op == CmdQueryPhysicalMinimum:
		return "QUERY_PHYSICAL_MINIMUM", "QUERY_PHYS_MIN", true, false
	case op == CmdQueryPowerFailure:
		return "QUERY_POWER_FAILURE", "QUERY_PWR_FAIL", true, false
	case op == CmdQueryContentDTR1:
		return "QUERY_CONTENT_DTR1", "QUERY_DTR1", true, false
	case op == CmdQueryContentDTR2:
		return "QUERY_CONTENT_DTR2", "QUERY_DTR2", true, false
	case op == CmdQueryOperatingMode:
		return "QUERY_OPERATING_MODE", "QUERY_MODE", true, false
	case op == CmdQueryLightSourceType:
		return "QUERY_LIGHT_SOURCE_TYPE", "QUERY_LIGHT_TYPE", true, false
	case op == CmdQueryActualLevel:
		return "QUERY_ACTUAL_LEVEL", "QUERY_ACTUAL", true, false
	case op == CmdQueryMaxLevel:
		return "QUERY_MAX_LEVEL", "QUERY_MAX", true, false
	case op == CmdQueryMinLevel:
		return "QUERY_MIN_LEVEL", "QUERY_MIN", true, false
	case op == CmdQueryPowerOnLevel:
		return "QUERY_POWER_ON_LEVEL", "QUERY_PWRON", true, false
	case op == CmdQuerySystemFailureLevel:
		return "QUERY_SYSTEM_FAILURE_LEVEL", "QUERY_SYSFAIL", true, false
	case op == CmdQueryFadeTimeFadeRate:
		return "QUERY_FADE_TIME_FADE_RATE", "QUERY_FADE", true, false
	case op == CmdQueryMfgSpecificMode:
		return "QUERY_MFG_SPECIFIC_MODE", "QUERY_MFG_MODE", true, false
	case op == CmdQueryNextDeviceType:
		return "QUERY_NEXT_DEVICE_TYPE", "QUERY_NEXT_DT", true, false
	case op == CmdQueryExtendedFadeTime:
		return "QUERY_EXTENDED_FADE_TIME", "QUERY_EXT_FADE", true, false
	case op == CmdQueryControlGearFailure:
		return "QUERY_CONTROL_GEAR_FAILURE", "QUERY_GEAR_FAIL", true, false
	case op >= CmdQuerySceneLevelBase && op <= CmdQuerySceneLevelBase+15:
		n := op & 0x0F
		return fmt.Sprintf("QUERY_SCENE_LEVEL(%d)", n), "QUERY_SCENE", true, false
	case op == CmdQueryGroups0To7:
		return "QUERY_GROUPS_0_7", "QUERY_GRP_0_7", true, false
	case op == CmdQueryGroups8To15:
		return "QUERY_GROUPS_8_15", "QUERY_GRP_8_15", true, false
	case op == CmdQueryRandomAddrH:
		return "QUERY_RANDOM_ADDRESS_H", "QUERY_RND_H", true, false
	case op == CmdQueryRandomAddrM:
		return "QUERY_RANDOM_ADDRESS_M", "QUERY_RND_M", true, false
	case op == CmdQueryRandomAddrL:
		return "QUERY_RANDOM_ADDRESS_L", "QUERY_RND_L", true, false
	case op == CmdReadMemoryLocation:
		return "READ_MEMORY_LOCATION", "READ_MEM", true, false
	default:
		return fmt.Sprintf("CMD_0x%02X", op), fmt.Sprintf("0x%02X", op), false, false
	}
}

func specialCmdMeta(op byte) (name, fc string, isQuery, sendTwice bool) {
	switch op {
	case SpecialTerminate:
		return "TERMINATE", "TERMINATE", false, false
	case SpecialDTR0:
		return "DTR0", "DTR0", false, false
	case SpecialInitialise:
		return "INITIALISE", "INITIALISE", false, true
	case SpecialRandomise:
		return "RANDOMISE", "RANDOMISE", false, true
	case SpecialCompare:
		return "COMPARE", "COMPARE", true, false
	case SpecialWithdraw:
		return "WITHDRAW", "WITHDRAW", false, false
	case SpecialPing:
		return "PING", "PING", false, false
	case SpecialSearchAddrH:
		return "SEARCHADDRH", "SEARCHADDRH", false, false
	case SpecialSearchAddrM:
		return "SEARCHADDRM", "SEARCHADDRM", false, false
	case SpecialSearchAddrL:
		return "SEARCHADDRL", "SEARCHADDRL", false, false
	case SpecialProgramShortAddr:
		return "PROGRAM_SHORT_ADDR", "PROG_SHORT_ADDR", false, false
	case SpecialVerifyShortAddr:
		return "VERIFY_SHORT_ADDR", "VERIFY_SHORT_ADDR", true, false
	case SpecialQueryShortAddr:
		return "QUERY_SHORT_ADDR", "QUERY_SHORT_ADDR", true, false
	case SpecialEnableDeviceType:
		return "ENABLE_DEVICE_TYPE", "EN_DEV_TYPE", false, false
	case SpecialDTR1:
		return "DTR1", "DTR1", false, false
	case SpecialDTR2:
		return "DTR2", "DTR2", false, false
	case SpecialWriteMemoryLoc:
		return "WRITE_MEMORY_LOCATION", "WRITE_MEM", true, false
	case SpecialWriteMemoryLocNoReply:
		return "WRITE_MEMORY_LOCATION_NO_REPLY", "WRITE_MEM_NR", false, false
	default:
		return fmt.Sprintf("SPECIAL_0x%02X", op), fmt.Sprintf("SP_0x%02X", op), false, false
	}
}

// DecodedDevice24 holds parsed metadata for a 24-bit IEC 62386-103 forward frame.
type DecodedDevice24 struct {
	AddrByte     byte
	InstanceByte byte
	Opcode       byte
	IsCommand    bool // bit 16 = 1 command, bit 16 = 0 event message
	AddrLabel    string
	AddrKind     string
	AddrValue    int
	InstLabel    string
	OpName       string
	FC           string
	IsQuery      bool
	SendTwice    bool
}

// DecodeDevice24 decodes a 24-bit IEC 62386-103 forward frame.
func DecodeDevice24(b0, b1, b2 byte) DecodedDevice24 {
	d := DecodedDevice24{
		AddrByte:     b0,
		InstanceByte: b1,
		Opcode:       b2,
		IsCommand:    b0&1 == 1,
	}
	if !d.IsCommand {
		// Part 103 event message (bit 16 == 0).
		d.AddrKind = "event"
		d.AddrLabel = core.Tr("事件上报帧 (Event)", "Event Message")
		d.InstLabel = fmt.Sprintf("0x%02X", b1)
		d.OpName = fmt.Sprintf("EVENT_0x%02X", b2)
		d.FC = "P103_EVENT"
		return d
	}
	switch {
	case b0&0x80 == 0:
		d.AddrKind = "short"
		d.AddrValue = int(b0 >> 1)
		d.AddrLabel = fmt.Sprintf(core.Tr("设备短地址 %d", "Device Short %d"), d.AddrValue)
	case b0&0xC0 == 0x80:
		d.AddrKind = "group"
		d.AddrValue = int((b0 >> 1) & 0x1F)
		d.AddrLabel = fmt.Sprintf(core.Tr("设备组 %d", "Device Group %d"), d.AddrValue)
	case b0 == DevAddrUnaddressed:
		d.AddrKind = "unaddressed"
		d.AddrLabel = core.Tr("未编址设备广播", "Unaddressed Devices")
	case b0 == DevAddrBroadcast:
		d.AddrKind = "broadcast"
		d.AddrLabel = core.Tr("全部设备广播", "All Control Devices")
	default:
		d.AddrKind = "special"
		d.AddrLabel = fmt.Sprintf("0x%02X", b0)
	}
	d.InstLabel = formatInstanceByte(b1)
	if b1 == DevInstDevice {
		d.OpName, d.FC, d.IsQuery, d.SendTwice = deviceCmdMeta(b2)
	} else {
		d.OpName = fmt.Sprintf("INST_CMD_0x%02X", b2)
		d.FC = "P103_INST"
	}
	return d
}

func formatInstanceByte(b byte) string {
	switch {
	case b == DevInstDevice:
		return core.Tr("0xFE 设备本身", "0xFE Device")
	case b == DevInstFeatureDevice:
		return core.Tr("0xFC 设备特征", "0xFC Feature Device")
	case b == DevInstBroadcast:
		return core.Tr("0xFF 全部实例广播", "0xFF All Instances")
	case b == DevInstFeatureBroadcast:
		return core.Tr("0xFD 特征实例广播", "0xFD Feature Broadcast")
	case b&0xE0 == 0x00:
		return fmt.Sprintf(core.Tr("实例号 #%d", "Instance #%d"), b&0x1F)
	case b&0xE0 == 0x80:
		return fmt.Sprintf(core.Tr("实例组 %d", "Instance Group %d"), b&0x1F)
	case b&0xE0 == 0xC0:
		return fmt.Sprintf(core.Tr("实例类型 %d", "Instance Type %d"), b&0x1F)
	default:
		return fmt.Sprintf("0x%02X", b)
	}
}

func deviceCmdMeta(op byte) (name, fc string, isQuery, sendTwice bool) {
	switch op {
	case DevCmdIdentifyDevice:
		return "IDENTIFY_DEVICE", "P103_IDENTIFY", false, true
	case DevCmdResetPowerCycleSeen:
		return "RESET_POWER_CYCLE_SEEN", "P103_RST_PWR", false, true
	case DevCmdReset:
		return "RESET", "P103_RESET", false, true
	case DevCmdResetMemoryBank:
		return "RESET_MEMORY_BANK", "P103_RST_BANK", false, true
	case DevCmdSetShortAddress:
		return "SET_SHORT_ADDRESS", "P103_SET_ADDR", false, true
	case DevCmdEnableWriteMemory:
		return "ENABLE_WRITE_MEMORY", "P103_EN_WRMEM", false, true
	case DevCmdSavePersistentVars:
		return "SAVE_PERSISTENT_VARIABLES", "P103_SAVE", false, true
	case DevCmdQueryDeviceStatus:
		return "QUERY_DEVICE_STATUS", "P103_Q_STATUS", true, false
	case DevCmdQueryAppCtrlError:
		return "QUERY_APP_CTRL_ERROR", "P103_Q_APP_ERR", true, false
	case DevCmdQueryInputDeviceError:
		return "QUERY_INPUT_DEV_ERROR", "P103_Q_IN_ERR", true, false
	case DevCmdQueryMissingShortAddr:
		return "QUERY_MISSING_SHORT_ADDR", "P103_Q_MISS_ADDR", true, false
	case DevCmdQueryVersionNumber:
		return "QUERY_VERSION_NUMBER", "P103_Q_VER", true, false
	case DevCmdQueryNumberOfInstances:
		return "QUERY_NUMBER_OF_INSTANCES", "P103_Q_INST_CNT", true, false
	case DevCmdQueryContentDTR0:
		return "QUERY_CONTENT_DTR0", "P103_Q_DTR0", true, false
	case DevCmdQueryContentDTR1:
		return "QUERY_CONTENT_DTR1", "P103_Q_DTR1", true, false
	case DevCmdQueryContentDTR2:
		return "QUERY_CONTENT_DTR2", "P103_Q_DTR2", true, false
	case DevCmdQueryRandomAddrH:
		return "QUERY_RANDOM_ADDR_H", "P103_Q_RND_H", true, false
	case DevCmdQueryRandomAddrM:
		return "QUERY_RANDOM_ADDR_M", "P103_Q_RND_M", true, false
	case DevCmdQueryRandomAddrL:
		return "QUERY_RANDOM_ADDR_L", "P103_Q_RND_L", true, false
	default:
		return fmt.Sprintf("DEV_CMD_0x%02X", op), fmt.Sprintf("P103_0x%02X", op), false, false
	}
}

// FormatGearAddr returns a localized description of a 16-bit gear address target.
func FormatGearAddr(d DecodedGear16) string {
	switch d.AddrKind {
	case GearAddrShort:
		return fmt.Sprintf(core.Tr("短地址 %d", "Short Addr %d"), d.AddrValue)
	case GearAddrGroup:
		return fmt.Sprintf(core.Tr("组地址 G%d", "Group G%d"), d.AddrValue)
	case GearAddrUnaddressed:
		return core.Tr("未编址广播 (0xFC/0xFD)", "Unaddressed Broadcast (0xFC/0xFD)")
	case GearAddrBroadcast:
		return core.Tr("全网广播 (0xFE/0xFF)", "All Broadcast (0xFE/0xFF)")
	default:
		return core.Tr("特殊广播命令", "Special Command")
	}
}

// FormatStatusBitmap formats a QUERY_STATUS (0x90) byte into human-readable flags.
func FormatStatusBitmap(b byte) string {
	var flags []string
	if b&StatusBallastFailure != 0 {
		flags = append(flags, core.Tr("驱动故障", "GearFail"))
	}
	if b&StatusLampFailure != 0 {
		flags = append(flags, core.Tr("光源故障", "LampFail"))
	}
	if b&StatusLampPowerOn != 0 {
		flags = append(flags, core.Tr("已点亮", "LampOn"))
	}
	if b&StatusLimitError != 0 {
		flags = append(flags, core.Tr("限幅错误", "LimitErr"))
	}
	if b&StatusFadeRunning != 0 {
		flags = append(flags, core.Tr("淡变中", "Fading"))
	}
	if b&StatusResetState != 0 {
		flags = append(flags, core.Tr("复位态", "ResetState"))
	}
	if b&StatusMissingShortAddr != 0 {
		flags = append(flags, core.Tr("无短地址", "NoShortAddr"))
	}
	if b&StatusPowerFailure != 0 {
		flags = append(flags, core.Tr("掉电标志", "PowerFail"))
	}
	if len(flags) == 0 {
		return core.Tr("正常/灭灯", "OK/Off")
	}
	return strings.Join(flags, ", ")
}

// FormatGroupsBitmap formats QUERY_GROUPS_0_7 / QUERY_GROUPS_8_15 byte.
func FormatGroupsBitmap(b byte, base int) string {
	var members []string
	for i := 0; i < 8; i++ {
		if b&(1<<uint(i)) != 0 {
			members = append(members, fmt.Sprintf("G%d", base+i))
		}
	}
	if len(members) == 0 {
		return core.Tr("无成员组", "None")
	}
	return strings.Join(members, ", ")
}

// ParseRawDALIFrame parses a raw hex string of 1, 2, or 3 logical DALI bytes.
func ParseRawDALIFrame(hexStr string) (Frame, error) {
	b, err := core.ParseHexString(hexStr)
	if err != nil {
		return Frame{}, err
	}
	switch len(b) {
	case 1:
		return NewBackwardFrame(b[0]), nil
	case 2:
		return NewForward16Frame(b[0], b[1]), nil
	case 3:
		return NewForward24Frame(b[0], b[1], b[2]), nil
	default:
		return Frame{}, errors.New(core.Tr("原始帧须为 1 字节(后向)/2 字节(16-bit)/3 字节(24-bit) HEX", "Raw frame must be 1B (backward), 2B (16-bit), or 3B (24-bit) HEX"))
	}
}
