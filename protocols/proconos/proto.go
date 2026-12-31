// Package proconos implements the publicly verified KW-Software / Phoenix Contact
// ProConOS device-info query subset (TCP 20547) per Digital Bond's proconos-info.nse.
// Proprietary engineering, download, RUN/STOP, debug, and memory commands are NOT
// defined in the public reference and are intentionally NOT fabricated.
package proconos

import (
	"bytes"
	"errors"
	"fmt"
	"strings"

	"protosim/core"
)

const (
	ProtocolID   = "proconos"
	ProtocolName = "ProConOS"
	ProtocolVer  = "ProConOS Info Sub-Set (TCP 20547)"
	DefaultPort  = 20547

	// Verified magic byte from proconos-info.nse (Lua 1-based offset 1 -> Go 0-based offset 0).
	MagicByte byte = 0xCC

	// Verified fixed 10-byte info request packet from proconos-info.nse:
	// local req_info = bin.pack("H","cc01000b4002000047ee")
	InfoRequestLen = 10
	InfoRequestHex = "CC 01 00 0B 40 02 00 00 47 EE"

	// Default 11 header bytes at Go 0-based offsets [1..11] (Lua 2..12).
	// Their internal semantics are NOT defined or checked by proconos-info.nse.
	RespHeaderOffset = 1
	RespHeaderLen    = 11
	DefaultHeaderHex = "01 00 00 00 00 00 00 00 00 00 00"

	// Verified response string start offsets (Lua 1-based -> Go 0-based):
	//   Ladder Logic Runtime: Lua 13 -> Go 12 (slot [12..43], 32 bytes incl. NUL)
	//   PLC Type:             Lua 45 -> Go 44 (slot [44..76], 33 bytes incl. NUL)
	//   Project Name:         Lua 78 -> Go 77 (sequential NUL-terminated)
	//   Boot Project:         immediately after Project Name NUL terminator
	//   Project Source Code:  immediately after Boot Project NUL terminator
	RespRuntimeOffset  = 12
	RespRuntimeSlotLen = RespPLCTypeOffset - RespRuntimeOffset // 32 bytes (max 31 chars + NUL)
	RespPLCTypeOffset  = 44
	RespPLCTypeSlotLen = RespProjectOffset - RespPLCTypeOffset // 33 bytes (max 32 chars + NUL)
	RespProjectOffset  = 77
	MinInfoRespHeader  = RespProjectOffset + 3 // magic + header + fixed slots + 3 NUL terminators
)

var infoRequestFixed = [InfoRequestLen]byte{
	0xCC, 0x01, 0x00, 0x0B, 0x40, 0x02, 0x00, 0x00, 0x47, 0xEE,
}

var defaultHeaderBytes = [RespHeaderLen]byte{
	0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
}

// DeviceInfo stores the five verified NUL-terminated response fields parsed by proconos-info.nse.
type DeviceInfo struct {
	LadderLogicRuntime string `json:"ladderLogicRuntime"`
	PLCType            string `json:"plcType"`
	ProjectName        string `json:"projectName"`
	BootProject        string `json:"bootProject"`
	SourceCode         string `json:"sourceCode"`
}

// DefaultDeviceInfo returns the sample device info strings documented in proconos-info.nse @xmloutput.
func DefaultDeviceInfo() DeviceInfo {
	return DeviceInfo{
		LadderLogicRuntime: "ProConOS V3.0.1040 Oct 29 2002",
		PLCType:            "ADAM5510KW 1.24 Build 005",
		ProjectName:        "510-projec",
		BootProject:        "510-project",
		SourceCode:         "Exist",
	}
}

// DefaultHeaderBytes returns a copy of the default 11-byte unverified response header [1..11].
func DefaultHeaderBytes() [RespHeaderLen]byte {
	return defaultHeaderBytes
}

// InfoRequestBytes returns a fresh copy of the verified 10-byte info query frame.
func InfoRequestBytes() []byte {
	out := make([]byte, InfoRequestLen)
	copy(out, infoRequestFixed[:])
	return out
}

// IsInfoRequest reports whether raw matches the exact 10-byte proconos-info.nse request frame.
func IsInfoRequest(raw []byte) bool {
	return len(raw) == InfoRequestLen && bytes.Equal(raw, infoRequestFixed[:])
}

// IsInfoRequestPrefix reports whether raw is a strict non-empty prefix of the 10-byte request frame.
func IsInfoRequestPrefix(raw []byte) bool {
	return len(raw) > 0 && len(raw) < InfoRequestLen && bytes.Equal(raw, infoRequestFixed[:len(raw)])
}

func sanitizeCString(s string, maxBytes int) string {
	cleaned := strings.ReplaceAll(s, "\x00", "")
	if maxBytes > 0 && len(cleaned) > maxBytes {
		cleaned = cleaned[:maxBytes]
	}
	return cleaned
}

// NormalizeDeviceInfo strips embedded NUL bytes and caps fixed-slot strings so they cannot
// overwrite the next fixed response offset (offset 44 or offset 77).
func NormalizeDeviceInfo(info DeviceInfo) DeviceInfo {
	return DeviceInfo{
		LadderLogicRuntime: sanitizeCString(info.LadderLogicRuntime, RespRuntimeSlotLen-1),
		PLCType:            sanitizeCString(info.PLCType, RespPLCTypeSlotLen-1),
		ProjectName:        sanitizeCString(info.ProjectName, 255),
		BootProject:        sanitizeCString(info.BootProject, 255),
		SourceCode:         sanitizeCString(info.SourceCode, 255),
	}
}

// ParseHeaderHex parses the optional 11-byte unverified response header [1..11].
// An empty string returns the default 11-byte header.
func ParseHeaderHex(s string) ([RespHeaderLen]byte, error) {
	if strings.TrimSpace(s) == "" {
		return defaultHeaderBytes, nil
	}
	b, err := core.ParseHexString(s)
	if err != nil {
		return defaultHeaderBytes, fmt.Errorf(core.Tr("响应头 HEX 无效: %w", "Invalid response header HEX: %w"), err)
	}
	if len(b) != RespHeaderLen {
		return defaultHeaderBytes, fmt.Errorf(
			core.Tr("响应头 [1..11] 必须为 %d 字节，当前为 %d 字节", "Response header [1..11] must be %d bytes, got %d"),
			RespHeaderLen, len(b),
		)
	}
	var out [RespHeaderLen]byte
	copy(out[:], b)
	return out, nil
}

// InfoResponse represents a decoded ProConOS info response along with exact byte spans.
type InfoResponse struct {
	Magic     byte       `json:"magic"`
	HeaderHex string     `json:"headerHex"`
	Info      DeviceInfo `json:"info"`
	TotalLen  int        `json:"totalLen"`

	HasMagic       bool
	HasHeader      bool
	HasRuntime     bool
	RuntimeStart   int
	RuntimeEnd     int // inclusive of terminating NUL when HasRuntime is true
	HasPLCType     bool
	PLCTypeStart   int
	PLCTypeEnd     int
	HasProjectName bool
	ProjectStart   int
	ProjectEnd     int
	HasBootProject bool
	BootStart      int
	BootEnd        int
	HasSourceCode  bool
	SourceStart    int
	SourceEnd      int
}

// EncodeInfoResponse encodes a ProConOS info response conforming byte-for-byte to
// proconos-info.nse unpack offsets (0xCC @0, 11B header @1..11, runtime @12,
// plcType @44, sequential projectName/bootProject/sourceCode @77).
func EncodeInfoResponse(info DeviceInfo, header [RespHeaderLen]byte) []byte {
	n := NormalizeDeviceInfo(info)
	totalLen := RespProjectOffset + len(n.ProjectName) + 1 + len(n.BootProject) + 1 + len(n.SourceCode) + 1
	buf := make([]byte, totalLen)
	buf[0] = MagicByte
	copy(buf[RespHeaderOffset:RespHeaderOffset+RespHeaderLen], header[:])
	copy(buf[RespRuntimeOffset:], n.LadderLogicRuntime)
	copy(buf[RespPLCTypeOffset:], n.PLCType)

	pos := RespProjectOffset
	copy(buf[pos:], n.ProjectName)
	pos += len(n.ProjectName) + 1 // byte at pos-1 stays 0x00
	copy(buf[pos:], n.BootProject)
	pos += len(n.BootProject) + 1
	copy(buf[pos:], n.SourceCode)
	return buf
}

func readCStringAt(raw []byte, start int) (val string, endExcl int, ok bool) {
	if start < 0 || start >= len(raw) {
		return "", start, false
	}
	idx := bytes.IndexByte(raw[start:], 0x00)
	if idx < 0 {
		return "", len(raw), false
	}
	return string(raw[start : start+idx]), start + idx + 1, true
}

// DecodeInfoResponse parses a ProConOS info response following proconos-info.nse offsets.
// Even when an error is returned (e.g. truncated frame), the returned InfoResponse carries
// any fields successfully decoded before the error so the frame inspector stays informative.
func DecodeInfoResponse(raw []byte) (*InfoResponse, error) {
	resp := &InfoResponse{TotalLen: len(raw)}
	if len(raw) == 0 {
		return resp, errors.New(core.Tr("响应为空帧", "Empty response frame"))
	}
	resp.Magic = raw[0]
	resp.HasMagic = true
	if raw[0] != MagicByte {
		return resp, fmt.Errorf(
			core.Tr("起始字节不匹配: 期望 0x%02X，实收 0x%02X", "Magic mismatch: expected 0x%02X, got 0x%02X"),
			MagicByte, raw[0],
		)
	}
	if len(raw) >= RespRuntimeOffset {
		resp.HeaderHex = core.FormatHexBytes(raw[RespHeaderOffset : RespHeaderOffset+RespHeaderLen])
		resp.HasHeader = true
	} else {
		if len(raw) > 1 {
			resp.HeaderHex = core.FormatHexBytes(raw[1:])
		}
		return resp, fmt.Errorf(
			core.Tr("响应长度不足，缺少偏移 12 之前的头部字节 (实收 %d B)", "Response truncated before offset 12 (got %d B)"),
			len(raw),
		)
	}

	if val, endExcl, ok := readCStringAt(raw, RespRuntimeOffset); ok {
		resp.Info.LadderLogicRuntime = val
		resp.HasRuntime = true
		resp.RuntimeStart = RespRuntimeOffset
		resp.RuntimeEnd = endExcl
	} else {
		return resp, fmt.Errorf(
			core.Tr("Ladder Logic Runtime (偏移 12) 缺少 NUL 结束符或被截断 (实收 %d B)", "Ladder Logic Runtime (offset 12) missing NUL terminator or truncated (got %d B)"),
			len(raw),
		)
	}

	if val, endExcl, ok := readCStringAt(raw, RespPLCTypeOffset); ok {
		resp.Info.PLCType = val
		resp.HasPLCType = true
		resp.PLCTypeStart = RespPLCTypeOffset
		resp.PLCTypeEnd = endExcl
	} else {
		return resp, fmt.Errorf(
			core.Tr("PLC Type (偏移 44) 缺少 NUL 结束符或被截断 (实收 %d B)", "PLC Type (offset 44) missing NUL terminator or truncated (got %d B)"),
			len(raw),
		)
	}

	pos := RespProjectOffset
	if val, endExcl, ok := readCStringAt(raw, pos); ok {
		resp.Info.ProjectName = val
		resp.HasProjectName = true
		resp.ProjectStart = pos
		resp.ProjectEnd = endExcl
		pos = endExcl
	} else {
		return resp, fmt.Errorf(
			core.Tr("Project Name (偏移 77) 缺少 NUL 结束符或被截断 (实收 %d B)", "Project Name (offset 77) missing NUL terminator or truncated (got %d B)"),
			len(raw),
		)
	}

	if val, endExcl, ok := readCStringAt(raw, pos); ok {
		resp.Info.BootProject = val
		resp.HasBootProject = true
		resp.BootStart = pos
		resp.BootEnd = endExcl
		pos = endExcl
	} else {
		return resp, fmt.Errorf(
			core.Tr("Boot Project (偏移 %d) 缺少 NUL 结束符或被截断 (实收 %d B)", "Boot Project (offset %d) missing NUL terminator or truncated (got %d B)"),
			pos, len(raw),
		)
	}

	if val, endExcl, ok := readCStringAt(raw, pos); ok {
		resp.Info.SourceCode = val
		resp.HasSourceCode = true
		resp.SourceStart = pos
		resp.SourceEnd = endExcl
	} else {
		return resp, fmt.Errorf(
			core.Tr("Project Source Code (偏移 %d) 缺少 NUL 结束符或被截断 (实收 %d B)", "Project Source Code (offset %d) missing NUL terminator or truncated (got %d B)"),
			pos, len(raw),
		)
	}

	return resp, nil
}
