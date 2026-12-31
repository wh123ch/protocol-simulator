// Package pcworx implements a Phoenix Contact PCWorx (TCP 1962) simulator
// strictly scoped to the publicly verified discovery/handshake subset documented
// in Digital Bond Redpoint's pcworx-info.nse.
//
// Proprietary PCWorx commands (project download, online debugging, ladder/variable
// modification, PLC run/stop control) are intentionally NOT implemented or fabricated.
package pcworx

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"

	"protosim/core"
)

const (
	ProtocolID   = "pcworx"
	ProtocolName = "PCWorx"
	ProtocolVer  = "PC Worx Info Sub-Set (TCP 1962)"
	DefaultPort  = 1962

	// Wire markers observed in pcworx-info.nse.
	MarkerRequest  byte = 0x01
	MarkerResponse byte = 0x81

	// Sub-command codes verified from pcworx-info.nse.
	SubCmdInit1       byte = 0x01
	SubCmdInit2       byte = 0x05
	SubCmdInfoRequest byte = 0x06

	// Exact verified hex frames / templates from pcworx-info.nse.
	VerifiedInit1Hex         = "0101001a0000000078800003000c494245544830314e305f4d00"
	VerifiedInit2PrefixHex   = "0105001600010000788000"
	VerifiedInit2SuffixHex   = "00000006000402950000"
	VerifiedInfoReqPrefixHex = "0106000e00020000000000"
	VerifiedInfoReqSuffixHex = "0400"

	DefaultClientName = "IBETH01N0_M"

	// Default sample PLC identity values taken verbatim from pcworx-info.nse output comments.
	DefaultPLCType         = "ILC 330 ETH"
	DefaultModelNumber     = "2737193"
	DefaultFirmwareVersion = "3.95T"
	DefaultFirmwareDate    = "Mar  2 2012"
	DefaultFirmwareTime    = "09:39:02"

	// Verified 0-indexed byte offsets (Lua bin.unpack is 1-indexed).
	OffsetInit1RespSID      = 17  // Lua position 18
	OffsetReqSID            = 11  // Init2 / InfoRequest sid byte
	OffsetInfoRespPLCType   = 30  // Lua position 31
	OffsetInfoRespFWVersion = 66  // Lua position 67
	OffsetInfoRespFWDate    = 79  // Lua position 80
	OffsetInfoRespFWTime    = 91  // Lua position 92
	OffsetInfoRespModelNo   = 152 // Lua position 153

	// Simulator response lengths (padded to satisfy verified offsets).
	Init1RespLen      = 22  // 0x0016 (>= 18 bytes so offset 17 holds sid)
	Init2RespLen      = 14  // 0x000E
	MinInfoRespLen    = 192 // 0x00C0 (holds Model Number starting at offset 152)
	MaxFrameLen       = 4096
	MinHeaderLen      = 4
	slotPLCTypeMax    = OffsetInfoRespFWVersion - OffsetInfoRespPLCType // 36 bytes incl. NUL
	slotFWVersionMax  = OffsetInfoRespFWDate - OffsetInfoRespFWVersion  // 13 bytes incl. NUL
	slotFWDateMax     = OffsetInfoRespFWTime - OffsetInfoRespFWDate     // 12 bytes incl. NUL ("Mar  2 2012\0")
	slotFWTimeMax     = OffsetInfoRespModelNo - OffsetInfoRespFWTime    // 61 bytes incl. NUL
	minSlotModelNoMax = MinInfoRespLen - OffsetInfoRespModelNo          // 40 bytes incl. NUL
)

// PLCIdentity holds the editable PLC identification strings returned by InfoResponse.
type PLCIdentity struct {
	PLCType         string `json:"plcType"`
	ModelNumber     string `json:"modelNumber"`
	FirmwareVersion string `json:"firmwareVersion"`
	FirmwareDate    string `json:"firmwareDate"`
	FirmwareTime    string `json:"firmwareTime"`
}

// DefaultPLCIdentity returns the sample identity documented in pcworx-info.nse.
func DefaultPLCIdentity() PLCIdentity {
	return PLCIdentity{
		PLCType:         DefaultPLCType,
		ModelNumber:     DefaultModelNumber,
		FirmwareVersion: DefaultFirmwareVersion,
		FirmwareDate:    DefaultFirmwareDate,
		FirmwareTime:    DefaultFirmwareTime,
	}
}

func (id *PLCIdentity) normalize() {
	id.PLCType = trimToBytes(strings.TrimSpace(id.PLCType), slotPLCTypeMax-1)
	if id.PLCType == "" {
		id.PLCType = DefaultPLCType
	}
	id.ModelNumber = trimToBytes(strings.TrimSpace(id.ModelNumber), 255)
	if id.ModelNumber == "" {
		id.ModelNumber = DefaultModelNumber
	}
	id.FirmwareVersion = trimToBytes(strings.TrimSpace(id.FirmwareVersion), slotFWVersionMax-1)
	if id.FirmwareVersion == "" {
		id.FirmwareVersion = DefaultFirmwareVersion
	}
	// Preserve double-space inside "Mar  2 2012" by trimming only outer spaces.
	id.FirmwareDate = trimToBytes(strings.TrimSpace(id.FirmwareDate), slotFWDateMax-1)
	if id.FirmwareDate == "" {
		id.FirmwareDate = DefaultFirmwareDate
	}
	id.FirmwareTime = trimToBytes(strings.TrimSpace(id.FirmwareTime), slotFWTimeMax-1)
	if id.FirmwareTime == "" {
		id.FirmwareTime = DefaultFirmwareTime
	}
}

func trimToBytes(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	return s[:maxBytes]
}

// Frame represents a decoded length-prefixed PCWorx TCP frame.
// Note: RawHex stores formatted hex; no raw []byte is exported in JSON structs.
type Frame struct {
	Marker byte
	SubCmd byte
	Length uint16
	Seq    uint16
	Raw    []byte
}

// ShortOp returns the concise operation label used for FrameLog.FC and fault rule matching.
func ShortOp(marker, subCmd byte) string {
	isResp := marker == MarkerResponse
	switch subCmd {
	case SubCmdInit1:
		if isResp {
			return "INIT1_RESP"
		}
		return "INIT1"
	case SubCmdInit2:
		if isResp {
			return "INIT2_RESP"
		}
		return "INIT2"
	case SubCmdInfoRequest:
		if isResp {
			return "INFO_RESP"
		}
		return "INFO_REQ"
	default:
		if isResp {
			return fmt.Sprintf("RESP_0x%02X", subCmd)
		}
		return fmt.Sprintf("CMD_0x%02X", subCmd)
	}
}

// SubCmdName returns a bilingual human-readable description for a PCWorx sub-command.
func SubCmdName(marker, subCmd byte) string {
	switch subCmd {
	case SubCmdInit1:
		if marker == MarkerResponse {
			return core.Tr("初始化握手阶段 1 应答 (Init1Resp)", "Init1 Handshake Response")
		}
		return core.Tr("初始化握手阶段 1 (Init1)", "Init1 Handshake Request")
	case SubCmdInit2:
		if marker == MarkerResponse {
			return core.Tr("初始化握手阶段 2 应答 (Init2Resp)", "Init2 Handshake Response")
		}
		return core.Tr("初始化握手阶段 2 (Init2)", "Init2 Handshake Request")
	case SubCmdInfoRequest:
		if marker == MarkerResponse {
			return core.Tr("设备信息查询应答 (InfoResponse)", "Device Info Response")
		}
		return core.Tr("设备信息查询请求 (InfoRequest)", "Device Info Request")
	default:
		return core.Tr(
			fmt.Sprintf("未公开/未知子命令 (0x%02X)", subCmd),
			fmt.Sprintf("Undocumented/Unknown Sub-Command (0x%02X)", subCmd),
		)
	}
}

func mustDecodeHex(h string) []byte {
	b, err := hex.DecodeString(h)
	if err != nil {
		panic("pcworx: invalid constant hex: " + err.Error())
	}
	return b
}

// EncodeInit1 returns the exact 26-byte Init1 packet from pcworx-info.nse.
func EncodeInit1() []byte {
	return mustDecodeHex(VerifiedInit1Hex)
}

// EncodeInit2 builds the exact 22-byte Init2 packet from pcworx-info.nse with sid at offset 11.
func EncodeInit2(sid byte) []byte {
	prefix := mustDecodeHex(VerifiedInit2PrefixHex)
	suffix := mustDecodeHex(VerifiedInit2SuffixHex)
	out := make([]byte, 0, len(prefix)+1+len(suffix))
	out = append(out, prefix...)
	out = append(out, sid)
	out = append(out, suffix...)
	return out
}

// EncodeInfoRequest builds the exact 14-byte InfoRequest packet from pcworx-info.nse with sid at offset 11.
func EncodeInfoRequest(sid byte) []byte {
	prefix := mustDecodeHex(VerifiedInfoReqPrefixHex)
	suffix := mustDecodeHex(VerifiedInfoReqSuffixHex)
	out := make([]byte, 0, len(prefix)+1+len(suffix))
	out = append(out, prefix...)
	out = append(out, sid)
	out = append(out, suffix...)
	return out
}

// EncodeInit1Response builds a simulator-compatible Init1 response placing sid at
// 0-indexed offset 17 (Lua bin.unpack 1-indexed position 18).
func EncodeInit1Response(seq uint16, sid byte) []byte {
	out := make([]byte, Init1RespLen)
	out[0] = MarkerResponse
	out[1] = SubCmdInit1
	binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
	binary.BigEndian.PutUint16(out[4:6], seq)
	out[8] = 0x78
	out[9] = 0x80
	out[OffsetInit1RespSID] = sid
	return out
}

// EncodeInit2Response builds a simulator-compatible Init2 response echoing seq and sid.
func EncodeInit2Response(seq uint16, sid byte) []byte {
	out := make([]byte, Init2RespLen)
	out[0] = MarkerResponse
	out[1] = SubCmdInit2
	binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
	binary.BigEndian.PutUint16(out[4:6], seq)
	out[8] = 0x78
	out[9] = 0x80
	out[OffsetReqSID] = sid
	return out
}

// EncodeInfoResponse builds an InfoResponse packet starting with 0x81 and placing
// NUL-terminated ASCII identity strings at the exact pcworx-info.nse offsets.
func EncodeInfoResponse(seq uint16, sid byte, id PLCIdentity) []byte {
	id.normalize()
	modelSlot := minSlotModelNoMax
	if len(id.ModelNumber)+1 > modelSlot {
		modelSlot = len(id.ModelNumber) + 1
	}
	totalLen := OffsetInfoRespModelNo + modelSlot
	if totalLen > MaxFrameLen {
		totalLen = MaxFrameLen
		modelSlot = totalLen - OffsetInfoRespModelNo
	}
	out := make([]byte, totalLen)
	out[0] = MarkerResponse
	out[1] = SubCmdInfoRequest
	binary.BigEndian.PutUint16(out[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(out[4:6], seq)
	out[OffsetReqSID] = sid

	writeCString(out, OffsetInfoRespPLCType, slotPLCTypeMax, id.PLCType)
	writeCString(out, OffsetInfoRespFWVersion, slotFWVersionMax, id.FirmwareVersion)
	writeCString(out, OffsetInfoRespFWDate, slotFWDateMax, id.FirmwareDate)
	writeCString(out, OffsetInfoRespFWTime, slotFWTimeMax, id.FirmwareTime)
	writeCString(out, OffsetInfoRespModelNo, modelSlot, id.ModelNumber)
	return out
}

func writeCString(dst []byte, offset, maxLen int, s string) {
	if offset < 0 || maxLen <= 0 || offset+maxLen > len(dst) {
		return
	}
	n := len(s)
	if n > maxLen-1 {
		n = maxLen - 1
	}
	copy(dst[offset:offset+n], s[:n])
	dst[offset+n] = 0x00
}

func readCString(b []byte, offset int) string {
	if offset < 0 || offset >= len(b) {
		return ""
	}
	end := offset
	for end < len(b) && b[end] != 0x00 {
		end++
	}
	return string(b[offset:end])
}

// ParseFrameHeader parses a raw PCWorx frame of at least 4 bytes.
func ParseFrameHeader(raw []byte) *Frame {
	if len(raw) < MinHeaderLen {
		return nil
	}
	f := &Frame{
		Marker: raw[0],
		SubCmd: raw[1],
		Length: binary.BigEndian.Uint16(raw[2:4]),
		Raw:    append([]byte(nil), raw...),
	}
	if len(raw) >= 6 {
		f.Seq = binary.BigEndian.Uint16(raw[4:6])
	}
	return f
}

// ParseInit1ClientName extracts the NUL-terminated client identifier from an Init1 frame (e.g. "IBETH01N0_M").
func ParseInit1ClientName(raw []byte) string {
	if len(raw) < 14 {
		return ""
	}
	nameLen := int(binary.BigEndian.Uint16(raw[12:14]))
	if nameLen <= 0 || 14+nameLen > len(raw) {
		return readCString(raw, 14)
	}
	return readCString(raw[:14+nameLen], 14)
}

// ParseInit1ResponseSID extracts the single-byte session ID from offset 17 (Lua position 18).
func ParseInit1ResponseSID(raw []byte) (byte, error) {
	if len(raw) <= OffsetInit1RespSID {
		return 0, fmt.Errorf(
			core.Tr("Init1 响应过短 (%d B)，无法读取偏移 17 (Lua 18) 的 Session ID", "Init1 response too short (%d B) to read Session ID at offset 17 (Lua 18)"),
			len(raw),
		)
	}
	return raw[OffsetInit1RespSID], nil
}

// ParseInfoResponse validates the 0x81 marker and extracts the 5 verified PLC identity strings.
func ParseInfoResponse(raw []byte) (PLCIdentity, error) {
	if len(raw) == 0 {
		return PLCIdentity{}, errors.New(core.Tr("InfoResponse 为空", "InfoResponse is empty"))
	}
	if raw[0] != MarkerResponse {
		return PLCIdentity{}, fmt.Errorf(
			core.Tr("InfoResponse 首字节无效: 期望 0x81，实际 0x%02X", "Invalid InfoResponse marker: expected 0x81, got 0x%02X"),
			raw[0],
		)
	}
	if len(raw) <= OffsetInfoRespModelNo {
		return PLCIdentity{}, fmt.Errorf(
			core.Tr("InfoResponse 过短 (%d B)，无法提取偏移 152 (Lua 153) 的 Model Number", "InfoResponse too short (%d B) to extract Model Number at offset 152 (Lua 153)"),
			len(raw),
		)
	}
	return PLCIdentity{
		PLCType:         readCString(raw, OffsetInfoRespPLCType),
		FirmwareVersion: readCString(raw, OffsetInfoRespFWVersion),
		FirmwareDate:    readCString(raw, OffsetInfoRespFWDate),
		FirmwareTime:    readCString(raw, OffsetInfoRespFWTime),
		ModelNumber:     readCString(raw, OffsetInfoRespModelNo),
	}, nil
}

// ExtractFrame extracts one complete length-prefixed PCWorx frame from a TCP byte stream.
// Returns (frame, consumed). consumed == 0 means wait for more bytes.
func ExtractFrame(buf []byte, expectMarker byte) (*Frame, int) {
	if len(buf) == 0 {
		return nil, 0
	}
	if expectMarker != 0 && buf[0] != expectMarker {
		// Drop one out-of-sync byte to resynchronize.
		return nil, 1
	}
	if len(buf) < MinHeaderLen {
		return nil, 0
	}
	totalLen := int(binary.BigEndian.Uint16(buf[2:4]))
	if totalLen < MinHeaderLen || totalLen > MaxFrameLen {
		return nil, 1
	}
	if len(buf) < totalLen {
		return nil, 0
	}
	raw := make([]byte, totalLen)
	copy(raw, buf[:totalLen])
	return ParseFrameHeader(raw), totalLen
}

// ReadFrame reads a single length-prefixed PCWorx frame from conn using big-endian length at [2..3].
func ReadFrame(conn net.Conn) ([]byte, error) {
	var hdr [MinHeaderLen]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, err
	}
	totalLen := int(binary.BigEndian.Uint16(hdr[2:4]))
	if totalLen < MinHeaderLen || totalLen > MaxFrameLen {
		return nil, fmt.Errorf(
			core.Tr("非法 PCWorx 帧长度: %d (首字节 0x%02X)", "Invalid PCWorx frame length: %d (marker 0x%02X)"),
			totalLen, hdr[0],
		)
	}
	out := make([]byte, totalLen)
	copy(out[:MinHeaderLen], hdr[:])
	if totalLen > MinHeaderLen {
		if _, err := io.ReadFull(conn, out[MinHeaderLen:]); err != nil {
			return nil, err
		}
	}
	return out, nil
}
