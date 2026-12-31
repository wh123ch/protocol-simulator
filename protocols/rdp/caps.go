package rdp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"protosim/core"
)

// Capability set types (MS-RDPBCGR 2.2.1.13.1.1.1 / xrdp_ms-rdpbcgr.h).
const (
	CapsTypeGeneral            uint16 = 0x0001
	CapsTypeBitmap             uint16 = 0x0002
	CapsTypeOrder              uint16 = 0x0003
	CapsTypeBitmapCache        uint16 = 0x0004
	CapsTypeControl            uint16 = 0x0005 // C->S only!
	CapsTypeActivation         uint16 = 0x0007 // C->S only!
	CapsTypePointer            uint16 = 0x0008
	CapsTypeShare              uint16 = 0x0009
	CapsTypeColorCache         uint16 = 0x000A
	CapsTypeSound              uint16 = 0x000C // C->S only!
	CapsTypeInput              uint16 = 0x000D
	CapsTypeFont               uint16 = 0x000E
	CapsTypeBrush              uint16 = 0x000F // C->S only!
	CapsTypeGlyphCache         uint16 = 0x0010 // C->S only!
	CapsTypeOffscreenCache     uint16 = 0x0011 // C->S only!
	CapsTypeBitmapCacheHost    uint16 = 0x0012 // S->C only
	CapsTypeBitmapCacheRev2    uint16 = 0x0013 // C->S only!
	CapsTypeVirtualChannel     uint16 = 0x0014
	CapsTypeCompDesk           uint16 = 0x0019
	CapsTypeMultifragment      uint16 = 0x001A
	CapsTypeLargePointer       uint16 = 0x001B
	CapsTypeSurfaceCommands    uint16 = 0x001C
	CapsTypeBitmapCodecs       uint16 = 0x001D
	CapsTypeFrameAck           uint16 = 0x001E

	CapsProtocolVersion uint16 = 0x0200

	// General capability extraFlags
	ExtraFlagFastPathOutput  uint16 = 0x0001
	ExtraFlagLongCredentials uint16 = 0x0004
	ExtraFlagAutoReconnect   uint16 = 0x0008
	ExtraFlagNoBmpCompHdr    uint16 = 0x0400

	// Order capability flags
	OrderFlagNegotiate  uint16 = 0x0002
	OrderFlagZeroBounds uint16 = 0x0008

	// Input capability flags
	InputFlagScancodes     uint16 = 0x0001
	InputFlagMouseX        uint16 = 0x0004
	InputFlagFastPath      uint16 = 0x0008
	InputFlagUnicode       uint16 = 0x0010
	InputFlagFastPath2     uint16 = 0x0020
	InputFlagMouseHWheel   uint16 = 0x0100
	InputFlagQoETimestamps uint16 = 0x0200

	FontSupportFontList uint16 = 0x0001
	VCChunkLength       uint32 = 1600
)

// CapabilitySet holds one encoded capability block including its 4B header.
type CapabilitySet struct {
	Type uint16
	Raw  []byte // starts with [type:2B LE][length:2B LE]
}

// CapsConfig defines parameters for building Demand Active / Confirm Active capability sets.
type CapsConfig struct {
	Width          uint16
	Height         uint16
	BPP            uint16
	FastPathOutput bool
	FastPathInput  bool
	NodeID         uint16
}

// CapSummary provides a structured UI-friendly view of one capability set.
type CapSummary struct {
	Type    string `json:"type"`
	TypeHex string `json:"typeHex"`
	Length  int    `json:"length"`
	Detail  string `json:"detail"`
}

func capHeader(t uint16, totalLen uint16) []byte {
	b := make([]byte, totalLen)
	binary.LittleEndian.PutUint16(b[0:2], t)
	binary.LittleEndian.PutUint16(b[2:4], totalLen)
	return b
}

func buildGeneralCap(cfg CapsConfig) CapabilitySet {
	b := capHeader(CapsTypeGeneral, 24)
	binary.LittleEndian.PutUint16(b[4:6], 0x0001)              // osMajorType = WINDOWS
	binary.LittleEndian.PutUint16(b[6:8], 0x0003)              // osMinorType = WINDOWS_NT
	binary.LittleEndian.PutUint16(b[8:10], CapsProtocolVersion) // MUST be 0x0200
	extra := ExtraFlagNoBmpCompHdr | ExtraFlagLongCredentials
	if cfg.FastPathOutput {
		extra |= ExtraFlagFastPathOutput
	}
	binary.LittleEndian.PutUint16(b[14:16], extra)
	b[22] = 1 // refreshRectSupport
	b[23] = 1 // suppressOutputSupport
	return CapabilitySet{Type: CapsTypeGeneral, Raw: b}
}

func buildBitmapCap(cfg CapsConfig) CapabilitySet {
	b := capHeader(CapsTypeBitmap, 28)
	bpp := cfg.BPP
	if bpp == 0 {
		bpp = 32
	}
	w, h := cfg.Width, cfg.Height
	if w == 0 {
		w = 800
	}
	if h == 0 {
		h = 600
	}
	binary.LittleEndian.PutUint16(b[4:6], bpp)
	binary.LittleEndian.PutUint16(b[6:8], 1)   // receive1Bpp
	binary.LittleEndian.PutUint16(b[8:10], 1)  // receive4Bpp
	binary.LittleEndian.PutUint16(b[10:12], 1) // receive8Bpp
	binary.LittleEndian.PutUint16(b[12:14], w)
	binary.LittleEndian.PutUint16(b[14:16], h)
	binary.LittleEndian.PutUint16(b[18:20], 1) // desktopResizeFlag
	binary.LittleEndian.PutUint16(b[20:22], 1) // bitmapCompressionFlag
	binary.LittleEndian.PutUint16(b[24:26], 1) // multipleRectangleSupport
	return CapabilitySet{Type: CapsTypeBitmap, Raw: b}
}

// buildOrderCap sets orderSupport[32] to ALL ZEROS so clients use Bitmap Update.
func buildOrderCap() CapabilitySet {
	b := capHeader(CapsTypeOrder, 88)
	binary.LittleEndian.PutUint16(b[28:30], OrderFlagNegotiate|OrderFlagZeroBounds)
	// b[32:64] orderSupport[32] intentionally all 0x00
	binary.LittleEndian.PutUint32(b[68:72], 480*480) // desktopSaveSize
	return CapabilitySet{Type: CapsTypeOrder, Raw: b}
}

func buildPointerCap() CapabilitySet {
	b := capHeader(CapsTypePointer, 10)
	binary.LittleEndian.PutUint16(b[4:6], 1)  // colorPointerFlag
	binary.LittleEndian.PutUint16(b[6:8], 20) // colorPointerCacheSize
	binary.LittleEndian.PutUint16(b[8:10], 20)
	return CapabilitySet{Type: CapsTypePointer, Raw: b}
}

func buildShareCap(nodeID uint16) CapabilitySet {
	b := capHeader(CapsTypeShare, 8)
	binary.LittleEndian.PutUint16(b[4:6], nodeID)
	return CapabilitySet{Type: CapsTypeShare, Raw: b}
}

func buildInputCap(cfg CapsConfig) CapabilitySet {
	b := capHeader(CapsTypeInput, 88)
	flags := InputFlagScancodes | InputFlagMouseX | InputFlagUnicode | InputFlagMouseHWheel
	if cfg.FastPathInput {
		flags |= InputFlagFastPath | InputFlagFastPath2
	}
	binary.LittleEndian.PutUint16(b[4:6], flags)
	binary.LittleEndian.PutUint32(b[8:12], 0x00000409) // keyboardLayout
	binary.LittleEndian.PutUint32(b[12:16], 4)         // keyboardType
	binary.LittleEndian.PutUint32(b[20:24], 12)        // keyboardFunctionKey
	return CapabilitySet{Type: CapsTypeInput, Raw: b}
}

func buildFontCap() CapabilitySet {
	b := capHeader(CapsTypeFont, 8)
	binary.LittleEndian.PutUint16(b[4:6], FontSupportFontList)
	return CapabilitySet{Type: CapsTypeFont, Raw: b}
}

func buildVirtualChannelCap() CapabilitySet {
	b := capHeader(CapsTypeVirtualChannel, 12)
	binary.LittleEndian.PutUint32(b[4:8], 0) // uncompressed
	binary.LittleEndian.PutUint32(b[8:12], VCChunkLength)
	return CapabilitySet{Type: CapsTypeVirtualChannel, Raw: b}
}

func buildSoundCap() CapabilitySet {
	b := capHeader(CapsTypeSound, 8)
	binary.LittleEndian.PutUint16(b[4:6], 1) // SOUND_BEEPS_FLAG
	return CapabilitySet{Type: CapsTypeSound, Raw: b}
}

func buildControlCap() CapabilitySet {
	b := capHeader(CapsTypeControl, 12)
	binary.LittleEndian.PutUint16(b[6:8], 0x0002) // controlInterest = REQUESTCONTROL
	binary.LittleEndian.PutUint16(b[8:10], 0x0002)
	return CapabilitySet{Type: CapsTypeControl, Raw: b}
}

func buildActivationCap() CapabilitySet {
	return CapabilitySet{Type: CapsTypeActivation, Raw: capHeader(CapsTypeActivation, 12)}
}

// BuildServerCapabilities constructs ONLY bidirectional / S->C capability sets.
// Strictly excludes C->S-only sets (SOUND, CONTROL, ACTIVATION, BITMAPCACHE*, BRUSH, GLYPHCACHE).
func BuildServerCapabilities(cfg CapsConfig) []CapabilitySet {
	nodeID := cfg.NodeID
	if nodeID == 0 {
		nodeID = MCSOriginatorID
	}
	return []CapabilitySet{
		buildGeneralCap(cfg),
		buildBitmapCap(cfg),
		buildOrderCap(),
		buildPointerCap(),
		buildShareCap(nodeID),
		buildInputCap(cfg),
		buildFontCap(),
		buildVirtualChannelCap(),
	}
}

// BuildClientCapabilities constructs client Confirm Active capability sets.
func BuildClientCapabilities(cfg CapsConfig) []CapabilitySet {
	return []CapabilitySet{
		buildGeneralCap(cfg),
		buildBitmapCap(cfg),
		buildOrderCap(),
		buildControlCap(),
		buildActivationCap(),
		buildPointerCap(),
		buildShareCap(0),
		buildSoundCap(),
		buildInputCap(cfg),
		buildFontCap(),
		buildVirtualChannelCap(),
	}
}

// DemandActivePDU represents a decoded Demand Active PDU body (without ShareControl header).
type DemandActivePDU struct {
	ShareID         uint32
	SourceDesc      string
	NumCapabilities uint16
	Caps            []CapabilitySet
	SessionID       uint32
}

// ConfirmActivePDU represents a decoded Confirm Active PDU body (without ShareControl header).
type ConfirmActivePDU struct {
	ShareID         uint32
	OriginatorID    uint16
	SourceDesc      string
	NumCapabilities uint16
	Caps            []CapabilitySet
}

// EncodeDemandActivePDU encodes a Demand Active ShareControl PDU (NO TS_SECURITY_HEADER).
func EncodeDemandActivePDU(shareID uint32, pduSource uint16, sourceDesc string, caps []CapabilitySet) []byte {
	src := append([]byte(sourceDesc), 0)
	if sourceDesc == "" {
		src = []byte("RDP\x00")
	}
	var capsBuf bytes.Buffer
	_ = binary.Write(&capsBuf, binary.LittleEndian, uint16(len(caps)))
	_ = binary.Write(&capsBuf, binary.LittleEndian, uint16(0)) // pad2Octets
	for _, c := range caps {
		capsBuf.Write(c.Raw)
	}
	var body bytes.Buffer
	_ = binary.Write(&body, binary.LittleEndian, shareID)
	_ = binary.Write(&body, binary.LittleEndian, uint16(len(src)))
	_ = binary.Write(&body, binary.LittleEndian, uint16(capsBuf.Len()))
	body.Write(src)
	body.Write(capsBuf.Bytes())
	_ = binary.Write(&body, binary.LittleEndian, uint32(0)) // sessionId
	return EncodeShareControl(PDUTypeDemandActive, pduSource, body.Bytes())
}

// EncodeConfirmActivePDU encodes a Confirm Active ShareControl PDU (NO TS_SECURITY_HEADER, NO sessionId).
func EncodeConfirmActivePDU(shareID uint32, pduSource uint16, sourceDesc string, caps []CapabilitySet) []byte {
	src := append([]byte(sourceDesc), 0)
	if sourceDesc == "" {
		src = []byte("RDP\x00")
	}
	var capsBuf bytes.Buffer
	_ = binary.Write(&capsBuf, binary.LittleEndian, uint16(len(caps)))
	_ = binary.Write(&capsBuf, binary.LittleEndian, uint16(0))
	for _, c := range caps {
		capsBuf.Write(c.Raw)
	}
	var body bytes.Buffer
	_ = binary.Write(&body, binary.LittleEndian, shareID)
	_ = binary.Write(&body, binary.LittleEndian, MCSOriginatorID)
	_ = binary.Write(&body, binary.LittleEndian, uint16(len(src)))
	_ = binary.Write(&body, binary.LittleEndian, uint16(capsBuf.Len()))
	body.Write(src)
	body.Write(capsBuf.Bytes())
	return EncodeShareControl(PDUTypeConfirmActive, pduSource, body.Bytes())
}

func parseCapSets(data []byte, count uint16) ([]CapabilitySet, error) {
	caps := make([]CapabilitySet, 0, count)
	off := 0
	for i := uint16(0); i < count && off+4 <= len(data); i++ {
		ct := binary.LittleEndian.Uint16(data[off : off+2])
		cl := int(binary.LittleEndian.Uint16(data[off+2 : off+4]))
		if cl < 4 || off+cl > len(data) {
			return caps, fmt.Errorf(core.Tr("能力集 0x%04X 长度越界: %d", "Capability set 0x%04X length invalid: %d"), ct, cl)
		}
		raw := make([]byte, cl)
		copy(raw, data[off:off+cl])
		caps = append(caps, CapabilitySet{Type: ct, Raw: raw})
		off += cl
	}
	return caps, nil
}

// ParseDemandActivePDU parses a Demand Active body (after ShareControl header).
func ParseDemandActivePDU(payload []byte) (*DemandActivePDU, error) {
	if len(payload) < 12 {
		return nil, errors.New(core.Tr("Demand Active PDU 过短", "Demand Active PDU too short"))
	}
	shareID := binary.LittleEndian.Uint32(payload[0:4])
	lenSrc := int(binary.LittleEndian.Uint16(payload[4:6]))
	lenComb := int(binary.LittleEndian.Uint16(payload[6:8]))
	off := 8
	if off+lenSrc+4 > len(payload) {
		return nil, errors.New(core.Tr("Demand Active sourceDescriptor 越界", "Demand Active sourceDescriptor truncated"))
	}
	src := strings.TrimRight(string(payload[off:off+lenSrc]), "\x00")
	off += lenSrc
	numCaps := binary.LittleEndian.Uint16(payload[off : off+2])
	off += 4 // numCapabilities + pad2Octets
	end := len(payload)
	if lenComb >= 4 && off-4+lenComb <= len(payload) {
		end = off - 4 + lenComb
	}
	caps, err := parseCapSets(payload[off:end], numCaps)
	if err != nil {
		return nil, err
	}
	var sessID uint32
	if end+4 <= len(payload) {
		sessID = binary.LittleEndian.Uint32(payload[end : end+4])
	}
	return &DemandActivePDU{
		ShareID:         shareID,
		SourceDesc:      src,
		NumCapabilities: numCaps,
		Caps:            caps,
		SessionID:       sessID,
	}, nil
}

// ParseConfirmActivePDU parses a Confirm Active body (after ShareControl header).
func ParseConfirmActivePDU(payload []byte) (*ConfirmActivePDU, error) {
	if len(payload) < 14 {
		return nil, errors.New(core.Tr("Confirm Active PDU 过短", "Confirm Active PDU too short"))
	}
	shareID := binary.LittleEndian.Uint32(payload[0:4])
	origID := binary.LittleEndian.Uint16(payload[4:6])
	lenSrc := int(binary.LittleEndian.Uint16(payload[6:8]))
	lenComb := int(binary.LittleEndian.Uint16(payload[8:10]))
	off := 10
	if off+lenSrc+4 > len(payload) {
		return nil, errors.New(core.Tr("Confirm Active sourceDescriptor 越界", "Confirm Active sourceDescriptor truncated"))
	}
	src := strings.TrimRight(string(payload[off:off+lenSrc]), "\x00")
	off += lenSrc
	numCaps := binary.LittleEndian.Uint16(payload[off : off+2])
	off += 4
	end := len(payload)
	if lenComb >= 4 && off-4+lenComb <= len(payload) {
		end = off - 4 + lenComb
	}
	caps, err := parseCapSets(payload[off:end], numCaps)
	if err != nil {
		return nil, err
	}
	return &ConfirmActivePDU{
		ShareID:         shareID,
		OriginatorID:    origID,
		SourceDesc:      src,
		NumCapabilities: numCaps,
		Caps:            caps,
	}, nil
}

func capTypeName(t uint16) string {
	switch t {
	case CapsTypeGeneral:
		return "GENERAL"
	case CapsTypeBitmap:
		return "BITMAP"
	case CapsTypeOrder:
		return "ORDER"
	case CapsTypeBitmapCache:
		return "BITMAPCACHE"
	case CapsTypeControl:
		return "CONTROL"
	case CapsTypeActivation:
		return "ACTIVATION"
	case CapsTypePointer:
		return "POINTER"
	case CapsTypeShare:
		return "SHARE"
	case CapsTypeColorCache:
		return "COLORCACHE"
	case CapsTypeSound:
		return "SOUND"
	case CapsTypeInput:
		return "INPUT"
	case CapsTypeFont:
		return "FONT"
	case CapsTypeBrush:
		return "BRUSH"
	case CapsTypeGlyphCache:
		return "GLYPHCACHE"
	case CapsTypeOffscreenCache:
		return "OFFSCREENCACHE"
	case CapsTypeBitmapCacheHost:
		return "BITMAPCACHE_HOSTSUPPORT"
	case CapsTypeBitmapCacheRev2:
		return "BITMAPCACHE_REV2"
	case CapsTypeVirtualChannel:
		return "VIRTUALCHANNEL"
	case CapsTypeCompDesk:
		return "COMPDESK"
	case CapsTypeMultifragment:
		return "MULTIFRAGMENTUPDATE"
	case CapsTypeLargePointer:
		return "LARGE_POINTER"
	case CapsTypeSurfaceCommands:
		return "SURFACE_COMMANDS"
	case CapsTypeBitmapCodecs:
		return "BITMAP_CODECS"
	case CapsTypeFrameAck:
		return "FRAME_ACKNOWLEDGE"
	default:
		return fmt.Sprintf("CAP(0x%04X)", t)
	}
}

// SummarizeCapabilities extracts key parameters for fields.go and client capability probe UI.
func SummarizeCapabilities(caps []CapabilitySet) []CapSummary {
	out := make([]CapSummary, 0, len(caps))
	for _, c := range caps {
		detail := ""
		b := c.Raw
		switch c.Type {
		case CapsTypeGeneral:
			if len(b) >= 24 {
				osMaj := binary.LittleEndian.Uint16(b[4:6])
				osMin := binary.LittleEndian.Uint16(b[6:8])
				pv := binary.LittleEndian.Uint16(b[8:10])
				extra := binary.LittleEndian.Uint16(b[14:16])
				detail = fmt.Sprintf("OS=%d.%d ver=0x%04X extra=0x%04X fpOut=%v noBmpHdr=%v",
					osMaj, osMin, pv, extra, extra&ExtraFlagFastPathOutput != 0, extra&ExtraFlagNoBmpCompHdr != 0)
			}
		case CapsTypeBitmap:
			if len(b) >= 22 {
				bpp := binary.LittleEndian.Uint16(b[4:6])
				w := binary.LittleEndian.Uint16(b[12:14])
				h := binary.LittleEndian.Uint16(b[14:16])
				comp := binary.LittleEndian.Uint16(b[20:22])
				detail = fmt.Sprintf("%dx%d %dbpp comp=%d", w, h, bpp, comp)
			}
		case CapsTypeOrder:
			if len(b) >= 64 {
				nonZero := 0
				for _, v := range b[32:64] {
					if v != 0 {
						nonZero++
					}
				}
				detail = fmt.Sprintf("orderSupportNonZero=%d/32", nonZero)
			}
		case CapsTypePointer:
			if len(b) >= 10 {
				detail = fmt.Sprintf("color=%d cache=%d/%d", binary.LittleEndian.Uint16(b[4:6]), binary.LittleEndian.Uint16(b[6:8]), binary.LittleEndian.Uint16(b[8:10]))
			}
		case CapsTypeShare:
			if len(b) >= 6 {
				detail = fmt.Sprintf("nodeId=%d", binary.LittleEndian.Uint16(b[4:6]))
			}
		case CapsTypeInput:
			if len(b) >= 6 {
				f := binary.LittleEndian.Uint16(b[4:6])
				detail = fmt.Sprintf("flags=0x%04X scancode=%v unicode=%v fpIn=%v",
					f, f&InputFlagScancodes != 0, f&InputFlagUnicode != 0, f&InputFlagFastPath != 0)
			}
		case CapsTypeFont:
			if len(b) >= 6 {
				detail = fmt.Sprintf("fontFlags=0x%04X", binary.LittleEndian.Uint16(b[4:6]))
			}
		case CapsTypeVirtualChannel:
			if len(b) >= 12 {
				detail = fmt.Sprintf("flags=0x%X chunk=%d", binary.LittleEndian.Uint32(b[4:8]), binary.LittleEndian.Uint32(b[8:12]))
			} else if len(b) >= 8 {
				detail = fmt.Sprintf("flags=0x%X", binary.LittleEndian.Uint32(b[4:8]))
			}
		}
		out = append(out, CapSummary{
			Type:    capTypeName(c.Type),
			TypeHex: fmt.Sprintf("0x%04X", c.Type),
			Length:  len(c.Raw),
			Detail:  detail,
		})
	}
	return out
}

// HasFastPathOutput returns true if CAPSTYPE_GENERAL advertises FASTPATH_OUTPUT_SUPPORTED.
func HasFastPathOutput(caps []CapabilitySet) bool {
	for _, c := range caps {
		if c.Type == CapsTypeGeneral && len(c.Raw) >= 16 {
			return binary.LittleEndian.Uint16(c.Raw[14:16])&ExtraFlagFastPathOutput != 0
		}
	}
	return false
}

// HasFastPathInput returns true if CAPSTYPE_INPUT advertises FASTPATH_INPUT.
func HasFastPathInput(caps []CapabilitySet) bool {
	for _, c := range caps {
		if c.Type == CapsTypeInput && len(c.Raw) >= 6 {
			return binary.LittleEndian.Uint16(c.Raw[4:6])&(InputFlagFastPath|InputFlagFastPath2) != 0
		}
	}
	return false
}
