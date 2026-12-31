package vnc

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"

	"protosim/core"
)

// RFB version strings (fixed 12 bytes per RFC 6143 §7.1.1).
const (
	VersionStr38 = "RFB 003.008\n"
	VersionStr37 = "RFB 003.007\n"
	VersionStr33 = "RFB 003.003\n"
	VersionLen   = 12
)

// Security types (RFC 6143 §7.1.2, §7.2, §8.1 & rfbproto.rst).
const (
	SecInvalid   byte = 0
	SecNone      byte = 1
	SecVNCAuth   byte = 2
	SecRSAAES    byte = 5
	SecRSAAESTwo byte = 6
	SecRSAAESUn  byte = 13
	SecTight     byte = 16
	SecTLS       byte = 18
	SecVeNCrypt  byte = 19
	SecSASL      byte = 20
	SecXVP       byte = 22
	SecARD       byte = 30
	SecMSLogonII byte = 113
)

// SecurityResult codes (RFC 6143 §7.1.3 & rfbproto.rst).
const (
	SecResultOK              uint32 = 0
	SecResultFailed          uint32 = 1
	SecResultTooManyAttempts uint32 = 2
)

// Client-to-Server message types (RFC 6143 §7.5 & §8.2).
const (
	MsgC2SSetPixelFormat           byte = 0
	MsgC2SSetEncodings             byte = 2
	MsgC2SFramebufferUpdateRequest byte = 3
	MsgC2SKeyEvent                 byte = 4
	MsgC2SPointerEvent             byte = 5
	MsgC2SClientCutText            byte = 6
	MsgC2SEnableContinuousUpdates  byte = 150
	MsgC2SClientFence              byte = 248
	MsgC2SXVP                      byte = 250
	MsgC2SSetDesktopSize           byte = 251
	MsgC2STight                    byte = 252
	MsgC2SGII                      byte = 253
	MsgC2SQEMU                     byte = 255
)

// Server-to-Client message types (RFC 6143 §7.6 & §8.3).
const (
	MsgS2CFramebufferUpdate      byte = 0
	MsgS2CSetColourMapEntries    byte = 1
	MsgS2CBell                   byte = 2
	MsgS2CServerCutText          byte = 3
	MsgS2CEndOfContinuousUpdates byte = 150
	MsgS2CServerFence            byte = 248
	MsgS2CXVP                    byte = 250
	MsgS2CTight                  byte = 252
	MsgS2CGII                    byte = 253
	MsgS2CQEMU                   byte = 255
)

// Encoding types (RFC 6143 §7.7, §7.8, §8.4 & rfbproto.rst). Signed 32-bit BE.
const (
	EncRaw                  int32 = 0
	EncCopyRect             int32 = 1
	EncRRE                  int32 = 2
	EncCoRRE                int32 = 4
	EncHextile              int32 = 5
	EncZlib                 int32 = 6
	EncTight                int32 = 7
	EncZlibHex              int32 = 8
	EncTRLE                 int32 = 15
	EncZRLE                 int32 = 16
	EncZYWRLE               int32 = 17
	EncJPEG                 int32 = 21
	EncOpenH264             int32 = 50
	EncDesktopSize          int32 = -223
	EncLastRect             int32 = -224
	EncCursor               int32 = -239
	EncXCursor              int32 = -240
	EncTightPNG             int32 = -260
	EncDesktopName          int32 = -307
	EncExtendedDesktopSize  int32 = -308
	EncFence                int32 = -312
	EncContinuousUpdates    int32 = -313
	EncCursorWithAlpha      int32 = -314
	EncExtendedMouseButtons int32 = -316
	EncExtendedClipboard    int32 = -1063131698 // int32(0xC0A1E5CE)
)

// Defensive limits (referencing packet-vnc.c & spec §7.4).
const (
	MaxNameLen        = 4096
	MaxReasonLen      = 4096
	MaxCutTextLen     = 1 << 20 // 1 MiB
	MaxEncodings      = 256
	MaxRects          = 5000
	MaxRRESubrects    = 10000
	MaxColorMapColors = 10000
	MaxFBWidth        = 4096
	MaxFBHeight       = 4096
	MaxZRLEUncomp     = 16 << 20 // 16 MiB per rectangle
	MaxZRLEComp       = 16 << 20 // 16 MiB compressed payload
	MaxLogTextPreview = 128
	MaxCursorDim      = 256
)

// ProtocolVersion represents a parsed RFB 12-byte handshake version.
type ProtocolVersion struct {
	Major      int
	Minor      int
	Terminator byte
	Raw        string
}

// VersionString formats the canonical 12-byte RFB version string.
func FormatVersion(major, minor int) string {
	return fmt.Sprintf("RFB %03d.%03d\n", major, minor)
}

// EffectiveMinor applies RFC 6143 §6 fallback: only 3.7 and 3.8 use their
// respective handshake variants; every other 3.x version falls back to 3.3.
func EffectiveMinor(minor int) int {
	if minor == 8 {
		return 8
	}
	if minor == 7 {
		return 7
	}
	return 3
}

// ParseVersion parses a 12-byte RFB ProtocolVersion string.
// Tolerates gtk-vnc's historical 0x00 terminator quirk (sets hasQuirk=true).
func ParseVersion(raw []byte) (v ProtocolVersion, hasQuirk bool, err error) {
	if len(raw) != VersionLen {
		return v, false, fmt.Errorf(core.Tr("RFB 版本串长度非法: %dB (期望 12B)", "Invalid RFB version length: %dB (expected 12B)"), len(raw))
	}
	if string(raw[0:4]) != "RFB " || raw[7] != '.' {
		return v, false, errors.New(core.Tr("RFB 版本串格式非法 (期望 'RFB xxx.yyy\\n')", "Invalid RFB version format (expected 'RFB xxx.yyy\\n')"))
	}
	term := raw[11]
	if term != '\n' {
		if term == 0x00 {
			hasQuirk = true
		} else {
			return v, false, fmt.Errorf(core.Tr("RFB 版本串终止符非法: 0x%02X (期望 0x0A)", "Invalid RFB version terminator: 0x%02X (expected 0x0A)"), term)
		}
	}
	maj, ok1 := parse3Digits(raw[4:7])
	min, ok2 := parse3Digits(raw[8:11])
	if !ok1 || !ok2 {
		return v, false, errors.New(core.Tr("RFB 版本号数字非法", "Invalid RFB version digits"))
	}
	if maj != 3 {
		return v, hasQuirk, fmt.Errorf(core.Tr("不支持的 RFB 主版本: %d (仅支持 3.x)", "Unsupported RFB major version: %d (only 3.x supported)"), maj)
	}
	return ProtocolVersion{
		Major:      maj,
		Minor:      min,
		Terminator: term,
		Raw:        string(raw),
	}, hasQuirk, nil
}

func parse3Digits(b []byte) (int, bool) {
	val := 0
	for _, c := range b {
		if c < '0' || c > '9' {
			return 0, false
		}
		val = val*10 + int(c-'0')
	}
	return val, true
}

// ReadVersion reads exactly 12 bytes and parses ProtocolVersion.
func ReadVersion(r io.Reader) (ProtocolVersion, []byte, bool, error) {
	raw := make([]byte, VersionLen)
	n, err := io.ReadFull(r, raw)
	if err != nil {
		return ProtocolVersion{}, raw[:n], false, err
	}
	v, quirk, perr := ParseVersion(raw)
	return v, raw, quirk, perr
}

// PixelFormat describes the 16-byte RFB PIXEL_FORMAT structure (RFC 6143 §7.4).
type PixelFormat struct {
	BitsPerPixel uint8  `json:"bitsPerPixel"`
	Depth        uint8  `json:"depth"`
	BigEndian    bool   `json:"bigEndian"`
	TrueColor    bool   `json:"trueColor"`
	RedMax       uint16 `json:"redMax"`
	GreenMax     uint16 `json:"greenMax"`
	BlueMax      uint16 `json:"blueMax"`
	RedShift     uint8  `json:"redShift"`
	GreenShift   uint8  `json:"greenShift"`
	BlueShift    uint8  `json:"blueShift"`
}

// DefaultPixelFormat returns 32bpp/24depth little-endian BGRX (CPIXEL=3B).
func DefaultPixelFormat() PixelFormat {
	return PixelFormat{
		BitsPerPixel: 32,
		Depth:        24,
		BigEndian:    false,
		TrueColor:    true,
		RedMax:       255,
		GreenMax:     255,
		BlueMax:      255,
		RedShift:     16,
		GreenShift:   8,
		BlueShift:    0,
	}
}

// PixelFormatFromPreset maps preset names to canonical PixelFormat values.
func PixelFormatFromPreset(preset string) PixelFormat {
	switch strings.ToLower(strings.TrimSpace(preset)) {
	case "bgrx32_be", "rgbx32_be":
		return PixelFormat{
			BitsPerPixel: 32, Depth: 24, BigEndian: true, TrueColor: true,
			RedMax: 255, GreenMax: 255, BlueMax: 255,
			RedShift: 8, GreenShift: 16, BlueShift: 24,
		}
	case "rgb565_le", "16bpp":
		return PixelFormat{
			BitsPerPixel: 16, Depth: 16, BigEndian: false, TrueColor: true,
			RedMax: 31, GreenMax: 63, BlueMax: 31,
			RedShift: 11, GreenShift: 5, BlueShift: 0,
		}
	case "rgb565_be":
		return PixelFormat{
			BitsPerPixel: 16, Depth: 16, BigEndian: true, TrueColor: true,
			RedMax: 31, GreenMax: 63, BlueMax: 31,
			RedShift: 11, GreenShift: 5, BlueShift: 0,
		}
	case "rgb332", "8bpp":
		return PixelFormat{
			BitsPerPixel: 8, Depth: 8, BigEndian: false, TrueColor: true,
			RedMax: 7, GreenMax: 7, BlueMax: 3,
			RedShift: 5, GreenShift: 2, BlueShift: 0,
		}
	case "colormap8", "cmap8":
		return PixelFormat{
			BitsPerPixel: 8, Depth: 8, BigEndian: false, TrueColor: false,
		}
	default: // "bgrx32_le" / "32bpp"
		return DefaultPixelFormat()
	}
}

// PixelFormatPresetName returns a short preset identifier matching pf, or "custom".
func PixelFormatPresetName(pf PixelFormat) string {
	switch {
	case pf.BitsPerPixel == 32 && pf.TrueColor && !pf.BigEndian && pf.RedMax == 255 && pf.GreenMax == 255 && pf.BlueMax == 255 && pf.RedShift == 16 && pf.GreenShift == 8 && pf.BlueShift == 0:
		return "bgrx32_le"
	case pf.BitsPerPixel == 32 && pf.TrueColor && pf.BigEndian && pf.RedMax == 255 && pf.GreenMax == 255 && pf.BlueMax == 255 && pf.RedShift == 8 && pf.GreenShift == 16 && pf.BlueShift == 24:
		return "bgrx32_be"
	case pf.BitsPerPixel == 16 && pf.TrueColor && !pf.BigEndian && pf.RedMax == 31 && pf.GreenMax == 63 && pf.BlueMax == 31 && pf.RedShift == 11 && pf.GreenShift == 5 && pf.BlueShift == 0:
		return "rgb565_le"
	case pf.BitsPerPixel == 16 && pf.TrueColor && pf.BigEndian && pf.RedMax == 31 && pf.GreenMax == 63 && pf.BlueMax == 31 && pf.RedShift == 11 && pf.GreenShift == 5 && pf.BlueShift == 0:
		return "rgb565_be"
	case pf.BitsPerPixel == 8 && pf.TrueColor && pf.RedMax == 7 && pf.GreenMax == 7 && pf.BlueMax == 3 && pf.RedShift == 5 && pf.GreenShift == 2 && pf.BlueShift == 0:
		return "rgb332"
	case pf.BitsPerPixel == 8 && !pf.TrueColor:
		return "colormap8"
	default:
		return "custom"
	}
}

// ShortLabel returns a compact display label such as "32bpp BGRX LE".
func (pf PixelFormat) ShortLabel() string {
	if !pf.TrueColor {
		return fmt.Sprintf("%dbpp ColorMap", pf.BitsPerPixel)
	}
	end := "LE"
	if pf.BigEndian {
		end = "BE"
	}
	switch PixelFormatPresetName(pf) {
	case "bgrx32_le":
		return "32bpp BGRX LE"
	case "bgrx32_be":
		return "32bpp XRGB/BGRX BE"
	case "rgb565_le":
		return "16bpp RGB565 LE"
	case "rgb565_be":
		return "16bpp RGB565 BE"
	case "rgb332":
		return "8bpp RGB332"
	default:
		return fmt.Sprintf("%dbpp d%d %s", pf.BitsPerPixel, pf.Depth, end)
	}
}

// Validate checks RFC 6143 §7.4 constraints.
func (pf PixelFormat) Validate() error {
	switch pf.BitsPerPixel {
	case 8, 16, 32:
	default:
		return fmt.Errorf(core.Tr("不支持的 bits-per-pixel: %d (仅允许 8/16/32)", "Unsupported bits-per-pixel: %d (allowed: 8/16/32)"), pf.BitsPerPixel)
	}
	if pf.Depth == 0 || pf.Depth > pf.BitsPerPixel {
		return fmt.Errorf(core.Tr("无效 depth: %d (须在 1..%d 之间)", "Invalid depth: %d (must be in 1..%d)"), pf.Depth, pf.BitsPerPixel)
	}
	if pf.TrueColor {
		if pf.RedMax == 0 || pf.GreenMax == 0 || pf.BlueMax == 0 {
			return errors.New(core.Tr("真彩模式下 RedMax/GreenMax/BlueMax 不能为 0", "True-color RedMax/GreenMax/BlueMax cannot be 0"))
		}
	}
	return nil
}

// BytesPerPixel returns bitsPerPixel / 8.
func (pf PixelFormat) BytesPerPixel() int {
	return int(pf.BitsPerPixel) / 8
}

// cpixelInfo determines TRLE/ZRLE CPIXEL byte width and byte offset in the
// 4-byte wire representation (RFC 6143 §7.7.5 & rfbproto.rst L3619).
// Note: when both low 3 bytes and high 3 bytes qualify, low 3 bytes are used
// (i.e. value fits in bits 0..23 -> lowest 3 bytes in pixel numeric value).
func (pf PixelFormat) cpixelInfo() (size int, fitsLow bool, fitsHigh bool) {
	bpp := pf.BytesPerPixel()
	if pf.TrueColor && pf.BitsPerPixel == 32 && pf.Depth <= 24 {
		rm := uint32(pf.RedMax) << pf.RedShift
		gm := uint32(pf.GreenMax) << pf.GreenShift
		bm := uint32(pf.BlueMax) << pf.BlueShift
		mask := rm | gm | bm
		fitsLow = (mask & 0xFF000000) == 0
		fitsHigh = (mask & 0x000000FF) == 0
		if fitsLow || fitsHigh {
			return 3, fitsLow, fitsHigh
		}
	}
	return bpp, false, false
}

// BytesPerCPixel returns 3 when CPIXEL compression applies, otherwise BytesPerPixel.
func (pf PixelFormat) BytesPerCPixel() int {
	n, _, _ := pf.cpixelInfo()
	return n
}

// EncodePixelFormat serializes pf into exactly 16 bytes.
func EncodePixelFormat(pf PixelFormat) [16]byte {
	var b [16]byte
	b[0] = pf.BitsPerPixel
	b[1] = pf.Depth
	if pf.BigEndian {
		b[2] = 1
	}
	if pf.TrueColor {
		b[3] = 1
	}
	binary.BigEndian.PutUint16(b[4:6], pf.RedMax)
	binary.BigEndian.PutUint16(b[6:8], pf.GreenMax)
	binary.BigEndian.PutUint16(b[8:10], pf.BlueMax)
	b[10] = pf.RedShift
	b[11] = pf.GreenShift
	b[12] = pf.BlueShift
	// b[13:16] padding stays 0
	return b
}

// DecodePixelFormat parses a 16-byte PIXEL_FORMAT block.
func DecodePixelFormat(b []byte) (PixelFormat, error) {
	if len(b) < 16 {
		return PixelFormat{}, errors.New(core.Tr("PIXEL_FORMAT 长度不足 16B", "PIXEL_FORMAT shorter than 16B"))
	}
	pf := PixelFormat{
		BitsPerPixel: b[0],
		Depth:        b[1],
		BigEndian:    b[2] != 0,
		TrueColor:    b[3] != 0,
		RedMax:       binary.BigEndian.Uint16(b[4:6]),
		GreenMax:     binary.BigEndian.Uint16(b[6:8]),
		BlueMax:      binary.BigEndian.Uint16(b[8:10]),
		RedShift:     b[10],
		GreenShift:   b[11],
		BlueShift:    b[12],
	}
	return pf, nil
}

// ColorMapEntry represents one 16-bit RGB palette entry (RFC 6143 §7.6.2).
type ColorMapEntry struct {
	R uint16
	G uint16
	B uint16
}

// DefaultColorMap216 returns a 216-entry 6×6×6 web-safe color cube (indices 0..215)
// plus 40 gray ramp entries (216..255) for 8bpp non-true-color sessions.
func DefaultColorMap216() []ColorMapEntry {
	cm := make([]ColorMapEntry, 256)
	idx := 0
	for r := 0; r < 6; r++ {
		for g := 0; g < 6; g++ {
			for b := 0; b < 6; b++ {
				cm[idx] = ColorMapEntry{
					R: uint16(r * 65535 / 5),
					G: uint16(g * 65535 / 5),
					B: uint16(b * 65535 / 5),
				}
				idx++
			}
		}
	}
	for i := 0; i < 40; i++ {
		v := uint16(i * 65535 / 39)
		cm[idx] = ColorMapEntry{R: v, G: v, B: v}
		idx++
	}
	return cm
}

// PackRGBAPixel converts an 8-bit (r, g, b) triple into wire PIXEL bytes for pf.
func PackRGBAPixel(r, g, b uint8, pf PixelFormat, dst []byte) {
	var p uint32
	if pf.TrueColor {
		rv := (uint32(r)*uint32(pf.RedMax) + 127) / 255
		gv := (uint32(g)*uint32(pf.GreenMax) + 127) / 255
		bv := (uint32(b)*uint32(pf.BlueMax) + 127) / 255
		p = (rv << pf.RedShift) | (gv << pf.GreenShift) | (bv << pf.BlueShift)
	} else {
		// Map to 6x6x6 web-safe cube index (0..215).
		ri := (uint32(r)*5 + 127) / 255
		gi := (uint32(g)*5 + 127) / 255
		bi := (uint32(b)*5 + 127) / 255
		p = ri*36 + gi*6 + bi
	}
	switch pf.BitsPerPixel {
	case 8:
		dst[0] = byte(p)
	case 16:
		if pf.BigEndian {
			binary.BigEndian.PutUint16(dst[:2], uint16(p))
		} else {
			binary.LittleEndian.PutUint16(dst[:2], uint16(p))
		}
	default:
		if pf.BigEndian {
			binary.BigEndian.PutUint32(dst[:4], p)
		} else {
			binary.LittleEndian.PutUint32(dst[:4], p)
		}
	}
}

// PackRGBACPixel converts an 8-bit (r, g, b) triple into wire CPIXEL bytes for pf.
func PackRGBACPixel(r, g, b uint8, pf PixelFormat, dst []byte) {
	n, fitsLow, _ := pf.cpixelInfo()
	if n != 3 {
		PackRGBAPixel(r, g, b, pf, dst)
		return
	}
	var full [4]byte
	PackRGBAPixel(r, g, b, pf, full[:])
	// Per RFC 6143 §7.7.5 / rfbproto.rst: extract the 3 active bytes in wire order.
	// If BigEndian:
	//   fitsLow  (bits 0..23)  -> full[1:4]
	//   fitsHigh (bits 8..31)  -> full[0:3]
	// If LittleEndian:
	//   fitsLow  (bits 0..23)  -> full[0:3]
	//   fitsHigh (bits 8..31)  -> full[1:4]
	if pf.BigEndian {
		if fitsLow {
			copy(dst[:3], full[1:4])
		} else {
			copy(dst[:3], full[0:3])
		}
	} else {
		if fitsLow {
			copy(dst[:3], full[0:3])
		} else {
			copy(dst[:3], full[1:4])
		}
	}
}

// UnpackPixelToRGBA converts wire PIXEL bytes into 8-bit (r, g, b, 255).
func UnpackPixelToRGBA(src []byte, pf PixelFormat, cmap []ColorMapEntry) (r, g, b, a uint8) {
	var p uint32
	switch pf.BitsPerPixel {
	case 8:
		p = uint32(src[0])
	case 16:
		if pf.BigEndian {
			p = uint32(binary.BigEndian.Uint16(src[:2]))
		} else {
			p = uint32(binary.LittleEndian.Uint16(src[:2]))
		}
	default:
		if pf.BigEndian {
			p = binary.BigEndian.Uint32(src[:4])
		} else {
			p = binary.LittleEndian.Uint32(src[:4])
		}
	}
	return unpackValueToRGBA(p, pf, cmap)
}

// UnpackCPixelToRGBA converts wire CPIXEL bytes into 8-bit (r, g, b, 255).
func UnpackCPixelToRGBA(src []byte, pf PixelFormat, cmap []ColorMapEntry) (r, g, b, a uint8) {
	n, fitsLow, _ := pf.cpixelInfo()
	if n != 3 {
		return UnpackPixelToRGBA(src, pf, cmap)
	}
	var full [4]byte
	if pf.BigEndian {
		if fitsLow {
			copy(full[1:4], src[:3])
		} else {
			copy(full[0:3], src[:3])
		}
	} else {
		if fitsLow {
			copy(full[0:3], src[:3])
		} else {
			copy(full[1:4], src[:3])
		}
	}
	return UnpackPixelToRGBA(full[:], pf, cmap)
}

func unpackValueToRGBA(p uint32, pf PixelFormat, cmap []ColorMapEntry) (r, g, b, a uint8) {
	if !pf.TrueColor {
		idx := int(p)
		if idx >= 0 && idx < len(cmap) {
			e := cmap[idx]
			return uint8(e.R >> 8), uint8(e.G >> 8), uint8(e.B >> 8), 255
		}
		v := uint8(p)
		return v, v, v, 255
	}
	rv := (p >> pf.RedShift) & uint32(pf.RedMax)
	gv := (p >> pf.GreenShift) & uint32(pf.GreenMax)
	bv := (p >> pf.BlueShift) & uint32(pf.BlueMax)
	r = uint8((rv*255 + uint32(pf.RedMax)/2) / uint32(pf.RedMax))
	g = uint8((gv*255 + uint32(pf.GreenMax)/2) / uint32(pf.GreenMax))
	b = uint8((bv*255 + uint32(pf.BlueMax)/2) / uint32(pf.BlueMax))
	return r, g, b, 255
}

// ConvertRGBARectToPixels converts an RGBA subrectangle from srcRGBA into packed wire PIXEL bytes.
func ConvertRGBARectToPixels(srcRGBA []byte, srcW, rx, ry, rw, rh int, pf PixelFormat) []byte {
	bpp := pf.BytesPerPixel()
	out := make([]byte, rw*rh*bpp)
	for y := 0; y < rh; y++ {
		srcRow := ((ry + y) * srcW + rx) * 4
		dstRow := y * rw * bpp
		for x := 0; x < rw; x++ {
			so := srcRow + x*4
			PackRGBAPixel(srcRGBA[so], srcRGBA[so+1], srcRGBA[so+2], pf, out[dstRow+x*bpp:])
		}
	}
	return out
}

// ConvertRGBARectToCPixels converts an RGBA subrectangle into packed wire CPIXEL bytes.
func ConvertRGBARectToCPixels(srcRGBA []byte, srcW, rx, ry, rw, rh int, pf PixelFormat) []byte {
	cp := pf.BytesPerCPixel()
	out := make([]byte, rw*rh*cp)
	for y := 0; y < rh; y++ {
		srcRow := ((ry + y) * srcW + rx) * 4
		dstRow := y * rw * cp
		for x := 0; x < rw; x++ {
			so := srcRow + x*4
			PackRGBACPixel(srcRGBA[so], srcRGBA[so+1], srcRGBA[so+2], pf, out[dstRow+x*cp:])
		}
	}
	return out
}

// ServerInitMsg represents RFC 6143 §7.3.2 ServerInit.
type ServerInitMsg struct {
	Width       uint16
	Height      uint16
	PixelFormat PixelFormat
	DesktopName string
}

// EncodeServerInit encodes ServerInit into wire bytes.
func EncodeServerInit(msg ServerInitMsg) []byte {
	nameBytes := []byte(msg.DesktopName)
	if len(nameBytes) > MaxNameLen {
		nameBytes = nameBytes[:MaxNameLen]
	}
	buf := make([]byte, 24+len(nameBytes))
	binary.BigEndian.PutUint16(buf[0:2], msg.Width)
	binary.BigEndian.PutUint16(buf[2:4], msg.Height)
	pfBytes := EncodePixelFormat(msg.PixelFormat)
	copy(buf[4:20], pfBytes[:])
	binary.BigEndian.PutUint32(buf[20:24], uint32(len(nameBytes)))
	copy(buf[24:], nameBytes)
	return buf
}

// ReadServerInit reads ServerInit from r and returns both parsed struct and raw bytes.
func ReadServerInit(r io.Reader) (ServerInitMsg, []byte, error) {
	hdr := make([]byte, 24)
	n, err := io.ReadFull(r, hdr)
	if err != nil {
		return ServerInitMsg{}, hdr[:n], err
	}
	w := binary.BigEndian.Uint16(hdr[0:2])
	h := binary.BigEndian.Uint16(hdr[2:4])
	pf, err := DecodePixelFormat(hdr[4:20])
	if err != nil {
		return ServerInitMsg{}, hdr, err
	}
	nameLen := binary.BigEndian.Uint32(hdr[20:24])
	if nameLen > MaxNameLen {
		return ServerInitMsg{}, hdr, fmt.Errorf(core.Tr("桌面名称长度超限: %dB (上限 %dB)", "Desktop name too long: %dB (max %dB)"), nameLen, MaxNameLen)
	}
	raw := make([]byte, 24+int(nameLen))
	copy(raw[:24], hdr)
	if nameLen > 0 {
		m, err := io.ReadFull(r, raw[24:])
		if err != nil {
			return ServerInitMsg{}, raw[:24+m], err
		}
	}
	return ServerInitMsg{
		Width:       w,
		Height:      h,
		PixelFormat: pf,
		DesktopName: string(raw[24:]),
	}, raw, nil
}

// C2S encoders.
func EncodeSetPixelFormat(pf PixelFormat) []byte {
	var b [20]byte
	b[0] = MsgC2SSetPixelFormat
	pfb := EncodePixelFormat(pf)
	copy(b[4:20], pfb[:])
	return b[:]
}

func EncodeSetEncodings(encs []int32) []byte {
	if len(encs) > MaxEncodings {
		encs = encs[:MaxEncodings]
	}
	b := make([]byte, 4+len(encs)*4)
	b[0] = MsgC2SSetEncodings
	binary.BigEndian.PutUint16(b[2:4], uint16(len(encs)))
	for i, e := range encs {
		binary.BigEndian.PutUint32(b[4+i*4:8+i*4], uint32(e))
	}
	return b
}

func EncodeFBUpdateRequest(incremental bool, x, y, w, h uint16) []byte {
	var b [10]byte
	b[0] = MsgC2SFramebufferUpdateRequest
	if incremental {
		b[1] = 1
	}
	binary.BigEndian.PutUint16(b[2:4], x)
	binary.BigEndian.PutUint16(b[4:6], y)
	binary.BigEndian.PutUint16(b[6:8], w)
	binary.BigEndian.PutUint16(b[8:10], h)
	return b[:]
}

func EncodeKeyEvent(down bool, keysym uint32) []byte {
	var b [8]byte
	b[0] = MsgC2SKeyEvent
	if down {
		b[1] = 1
	}
	binary.BigEndian.PutUint32(b[4:8], keysym)
	return b[:]
}

func EncodePointerEvent(buttonMask uint8, x, y uint16) []byte {
	var b [6]byte
	b[0] = MsgC2SPointerEvent
	b[1] = buttonMask
	binary.BigEndian.PutUint16(b[2:4], x)
	binary.BigEndian.PutUint16(b[4:6], y)
	return b[:]
}

// EncodeCutText encodes ClientCutText (msgType=6) or ServerCutText (msgType=3).
// Normalizes CRLF/CR to LF per RFC 6143 §7.5.6 / §7.6.4.
func EncodeCutText(msgType byte, text string) []byte {
	norm := strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n")
	raw := []byte(norm)
	if len(raw) > MaxCutTextLen {
		raw = raw[:MaxCutTextLen]
	}
	b := make([]byte, 8+len(raw))
	b[0] = msgType
	binary.BigEndian.PutUint32(b[4:8], uint32(len(raw)))
	copy(b[8:], raw)
	return b
}

// S2C encoders.
func EncodeSecurityOffer(types []byte, reason string) []byte {
	if len(types) == 0 {
		rb := []byte(reason)
		if len(rb) > MaxReasonLen {
			rb = rb[:MaxReasonLen]
		}
		b := make([]byte, 5+len(rb))
		b[0] = 0
		binary.BigEndian.PutUint32(b[1:5], uint32(len(rb)))
		copy(b[5:], rb)
		return b
	}
	b := make([]byte, 1+len(types))
	b[0] = byte(len(types))
	copy(b[1:], types)
	return b
}

func EncodeSecurityOffer33(secType uint32, reason string) []byte {
	if secType == uint32(SecInvalid) {
		rb := []byte(reason)
		if len(rb) > MaxReasonLen {
			rb = rb[:MaxReasonLen]
		}
		b := make([]byte, 8+len(rb))
		binary.BigEndian.PutUint32(b[0:4], 0)
		binary.BigEndian.PutUint32(b[4:8], uint32(len(rb)))
		copy(b[8:], rb)
		return b
	}
	var b [4]byte
	binary.BigEndian.PutUint32(b[0:4], secType)
	return b[:]
}

func EncodeSecurityResult(code uint32, includeReason bool, reason string) []byte {
	if code == SecResultOK || !includeReason {
		var b [4]byte
		binary.BigEndian.PutUint32(b[0:4], code)
		return b[:]
	}
	rb := []byte(reason)
	if len(rb) > MaxReasonLen {
		rb = rb[:MaxReasonLen]
	}
	b := make([]byte, 8+len(rb))
	binary.BigEndian.PutUint32(b[0:4], code)
	binary.BigEndian.PutUint32(b[4:8], uint32(len(rb)))
	copy(b[8:], rb)
	return b
}

func EncodeBell() []byte {
	return []byte{MsgS2CBell}
}

func EncodeSetColourMapEntries(first uint16, colors []ColorMapEntry) []byte {
	if len(colors) > MaxColorMapColors {
		colors = colors[:MaxColorMapColors]
	}
	b := make([]byte, 6+len(colors)*6)
	b[0] = MsgS2CSetColourMapEntries
	binary.BigEndian.PutUint16(b[2:4], first)
	binary.BigEndian.PutUint16(b[4:6], uint16(len(colors)))
	for i, c := range colors {
		off := 6 + i*6
		binary.BigEndian.PutUint16(b[off:off+2], c.R)
		binary.BigEndian.PutUint16(b[off+2:off+4], c.G)
		binary.BigEndian.PutUint16(b[off+4:off+6], c.B)
	}
	return b
}

// RectHeader encodes a 12-byte FramebufferUpdate rectangle header.
func EncodeRectHeader(x, y, w, h uint16, enc int32) [12]byte {
	var b [12]byte
	binary.BigEndian.PutUint16(b[0:2], x)
	binary.BigEndian.PutUint16(b[2:4], y)
	binary.BigEndian.PutUint16(b[4:6], w)
	binary.BigEndian.PutUint16(b[6:8], h)
	binary.BigEndian.PutUint32(b[8:12], uint32(enc))
	return b
}

// ReadReason reads a U32 length-prefixed ASCII/UTF-8 reason string.
func ReadReason(r io.Reader) (string, []byte, error) {
	var lb [4]byte
	n, err := io.ReadFull(r, lb[:])
	if err != nil {
		return "", lb[:n], err
	}
	ln := binary.BigEndian.Uint32(lb[:])
	if ln > MaxReasonLen {
		return "", lb[:], fmt.Errorf(core.Tr("原因字符串长度超限: %dB", "Reason string too long: %dB"), ln)
	}
	raw := make([]byte, 4+int(ln))
	copy(raw[:4], lb[:])
	if ln > 0 {
		m, err := io.ReadFull(r, raw[4:])
		if err != nil {
			return "", raw[:4+m], err
		}
	}
	return string(raw[4:]), raw, nil
}

// SecurityTypeName returns the localized display name for an RFB security type.
func SecurityTypeName(t byte) string {
	switch t {
	case SecInvalid:
		return core.Tr("Invalid (无效/握手失败)", "Invalid (handshake failed)")
	case SecNone:
		return core.Tr("None (无认证)", "None (no auth)")
	case SecVNCAuth:
		return core.Tr("VNC Authentication (DES 质询响应)", "VNC Authentication (DES challenge-response)")
	case SecRSAAES, SecRSAAESTwo, SecRSAAESUn:
		return core.Tr("RSA-AES (扩展，未实现)", "RSA-AES (extension, unsupported)")
	case SecTight:
		return core.Tr("Tight (扩展安全类型，未实现)", "Tight (extension, unsupported)")
	case SecTLS:
		return core.Tr("TLS (扩展，未实现)", "TLS (extension, unsupported)")
	case SecVeNCrypt:
		return core.Tr("VeNCrypt (TLS 扩展，未实现)", "VeNCrypt (TLS extension, unsupported)")
	case SecSASL:
		return core.Tr("SASL (扩展，未实现)", "SASL (extension, unsupported)")
	case SecXVP:
		return core.Tr("xvp Auth (扩展，未实现)", "xvp Auth (extension, unsupported)")
	case SecARD:
		return core.Tr("DH / ARD (扩展，未实现)", "DH / ARD (extension, unsupported)")
	case SecMSLogonII:
		return core.Tr("MSLogonII (扩展，未实现)", "MSLogonII (extension, unsupported)")
	default:
		return fmt.Sprintf(core.Tr("未知安全类型 (%d)", "Unknown security type (%d)"), t)
	}
}

// EncodingName returns the name of an RFB encoding/pseudo-encoding type.
func EncodingName(enc int32) string {
	switch enc {
	case EncRaw:
		return "Raw"
	case EncCopyRect:
		return "CopyRect"
	case EncRRE:
		return "RRE"
	case EncCoRRE:
		return "CoRRE"
	case EncHextile:
		return "Hextile"
	case EncZlib:
		return "zlib"
	case EncTight:
		return "Tight"
	case EncZlibHex:
		return "zlibhex"
	case EncTRLE:
		return "TRLE"
	case EncZRLE:
		return "ZRLE"
	case EncZYWRLE:
		return "ZYWRLE"
	case EncJPEG:
		return "JPEG"
	case EncOpenH264:
		return "Open H.264"
	case EncDesktopSize:
		return "DesktopSize (pseudo)"
	case EncLastRect:
		return "LastRect (pseudo)"
	case EncCursor:
		return "Cursor (pseudo)"
	case EncXCursor:
		return "X Cursor (pseudo)"
	case EncTightPNG:
		return "Tight PNG"
	case EncDesktopName:
		return "DesktopName (pseudo)"
	case EncExtendedDesktopSize:
		return "ExtendedDesktopSize (pseudo)"
	case EncFence:
		return "Fence (pseudo)"
	case EncContinuousUpdates:
		return "ContinuousUpdates (pseudo)"
	case EncCursorWithAlpha:
		return "CursorWithAlpha (pseudo)"
	case EncExtendedMouseButtons:
		return "ExtendedMouseButtons (pseudo)"
	case EncExtendedClipboard:
		return "ExtendedClipboard (pseudo)"
	default:
		return fmt.Sprintf(core.Tr("未知编码 (%d)", "Unknown (%d)"), enc)
	}
}

// KeysymName maps common X11 keysyms to short readable labels.
func KeysymName(ks uint32) string {
	if ks >= 0x20 && ks <= 0x7E {
		if ks == 0x20 {
			return "Space"
		}
		return string(rune(ks))
	}
	if ks&0xFF000000 == 0x01000000 {
		return fmt.Sprintf("U+%04X", ks&0x00FFFFFF)
	}
	switch ks {
	case 0xFF08:
		return "BackSpace"
	case 0xFF09:
		return "Tab"
	case 0xFE20:
		return "ISO_Left_Tab"
	case 0xFF0D:
		return "Return"
	case 0xFF1B:
		return "Escape"
	case 0xFF50:
		return "Home"
	case 0xFF51:
		return "Left"
	case 0xFF52:
		return "Up"
	case 0xFF53:
		return "Right"
	case 0xFF54:
		return "Down"
	case 0xFF55:
		return "PageUp"
	case 0xFF56:
		return "PageDown"
	case 0xFF57:
		return "End"
	case 0xFF63:
		return "Insert"
	case 0xFFFF:
		return "Delete"
	case 0xFFE1:
		return "Shift_L"
	case 0xFFE2:
		return "Shift_R"
	case 0xFFE3:
		return "Control_L"
	case 0xFFE4:
		return "Control_R"
	case 0xFFE7:
		return "Meta_L"
	case 0xFFE8:
		return "Meta_R"
	case 0xFFE9:
		return "Alt_L"
	case 0xFFEA:
		return "Alt_R"
	default:
		if ks >= 0xFFBE && ks <= 0xFFC9 {
			return fmt.Sprintf("F%d", ks-0xFFBE+1)
		}
		return fmt.Sprintf("0x%04X", ks)
	}
}

// ParseC2SMsgHeader Helper to read the remaining bytes of a C2S message after reading type byte.
func ReadFullC2SMsg(r io.Reader, msgType byte) ([]byte, error) {
	switch msgType {
	case MsgC2SSetPixelFormat:
		buf := make([]byte, 20)
		buf[0] = msgType
		n, err := io.ReadFull(r, buf[1:])
		return buf[:1+n], err
	case MsgC2SSetEncodings:
		var hdr [4]byte
		hdr[0] = msgType
		n, err := io.ReadFull(r, hdr[1:])
		if err != nil {
			return hdr[:1+n], err
		}
		count := int(binary.BigEndian.Uint16(hdr[2:4]))
		if count > MaxEncodings {
			return hdr[:], fmt.Errorf(core.Tr("SetEncodings 编码数量超限: %d (上限 %d)", "SetEncodings count too large: %d (max %d)"), count, MaxEncodings)
		}
		buf := make([]byte, 4+count*4)
		copy(buf[:4], hdr[:])
		if count > 0 {
			m, err := io.ReadFull(r, buf[4:])
			if err != nil {
				return buf[:4+m], err
			}
		}
		return buf, nil
	case MsgC2SFramebufferUpdateRequest:
		buf := make([]byte, 10)
		buf[0] = msgType
		n, err := io.ReadFull(r, buf[1:])
		return buf[:1+n], err
	case MsgC2SKeyEvent:
		buf := make([]byte, 8)
		buf[0] = msgType
		n, err := io.ReadFull(r, buf[1:])
		return buf[:1+n], err
	case MsgC2SPointerEvent:
		buf := make([]byte, 6)
		buf[0] = msgType
		n, err := io.ReadFull(r, buf[1:])
		return buf[:1+n], err
	case MsgC2SClientCutText:
		var hdr [8]byte
		hdr[0] = msgType
		n, err := io.ReadFull(r, hdr[1:])
		if err != nil {
			return hdr[:1+n], err
		}
		ln := binary.BigEndian.Uint32(hdr[4:8])
		if ln > MaxCutTextLen {
			return hdr[:], fmt.Errorf(core.Tr("ClientCutText 长度超限: %dB (上限 %dB)", "ClientCutText too large: %dB (max %dB)"), ln, MaxCutTextLen)
		}
		buf := make([]byte, 8+int(ln))
		copy(buf[:8], hdr[:])
		if ln > 0 {
			m, err := io.ReadFull(r, buf[8:])
			if err != nil {
				return buf[:8+m], err
			}
		}
		return buf, nil
	default:
		return []byte{msgType}, fmt.Errorf(core.Tr("不支持的 C2S 消息类型: %d", "Unsupported C2S message type: %d"), msgType)
	}
}

// ParseSetEncodings extracts the int32 slice from a raw SetEncodings frame.
func ParseSetEncodings(raw []byte) ([]int32, error) {
	if len(raw) < 4 {
		return nil, errors.New(core.Tr("SetEncodings 长度不足", "SetEncodings truncated"))
	}
	cnt := int(binary.BigEndian.Uint16(raw[2:4]))
	if len(raw) < 4+cnt*4 {
		return nil, errors.New(core.Tr("SetEncodings 编码列表截断", "SetEncodings list truncated"))
	}
	out := make([]int32, cnt)
	for i := 0; i < cnt; i++ {
		out[i] = int32(binary.BigEndian.Uint32(raw[4+i*4 : 8+i*4]))
	}
	return out, nil
}

// WriteAll writes all bytes of b, avoiding short writes.
func WriteAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}

// EncodeFBUpdateHeader writes the 4-byte FramebufferUpdate header.
func EncodeFBUpdateHeader(numRects uint16) [4]byte {
	var b [4]byte
	b[0] = MsgS2CFramebufferUpdate
	binary.BigEndian.PutUint16(b[2:4], numRects)
	return b
}

// ClampRect intersects (x,y,w,h) with (fbW, fbH).
func ClampRect(x, y, w, h, fbW, fbH int) (cx, cy, cw, ch int) {
	if x < 0 {
		w += x
		x = 0
	}
	if y < 0 {
		h += y
		y = 0
	}
	if x >= fbW || y >= fbH || w <= 0 || h <= 0 {
		return 0, 0, 0, 0
	}
	if x+w > fbW {
		w = fbW - x
	}
	if y+h > fbH {
		h = fbH - y
	}
	return x, y, w, h
}

// Ensure bytes package stays referenced if refactored.
var _ = bytes.NewReader
