// Package dds implements the OMG DDSI-RTPS v2.5 wire protocol over UDP
// (SPDP/SEDP discovery, QoS RxO matching, DATA/HEARTBEAT/ACKNACK/GAP/INFO_TS/INFO_DST).
package dds

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"protosim/core"
)

const (
	ProtocolID           = "dds"
	DefaultDomainID      = 0
	DefaultPort          = 7400 // PB + DG*0 + d0
	DefaultMulticastIP   = "239.255.0.1"
	ServerConfigFileName = "dds-server.json"

	PortBase = 7400 // PB
	PortDG   = 250  // DG
	PortPG   = 2    // PG
	PortD0   = 0    // d0: metatraffic multicast
	PortD1   = 10   // d1: metatraffic unicast
	PortD2   = 1    // d2: user multicast
	PortD3   = 11   // d3: user unicast

	RTPSMagic = "RTPS"
	HeaderLen = 20
	VerMajor  = 2
	VerMinor  = 5

	// Submessage IDs (OMG DDSI-RTPS v2.5 §9.4.5.1, p.165)
	SubHeaderExt     byte = 0x00 // RTPS_HE
	SubPad           byte = 0x01
	SubAckNack       byte = 0x06
	SubHeartbeat     byte = 0x07
	SubGap           byte = 0x08
	SubInfoTS        byte = 0x09
	SubInfoSRC       byte = 0x0C
	SubInfoReplyIP4  byte = 0x0D
	SubInfoDST       byte = 0x0E
	SubInfoReply     byte = 0x0F
	SubNackFrag      byte = 0x12
	SubHeartbeatFrag byte = 0x13
	SubData          byte = 0x15
	SubDataFrag      byte = 0x16

	// Submessage common flags
	FlagEndian byte = 0x01 // E: 1=Little-Endian
	FlagFinal  byte = 0x02 // ACKNACK/HEARTBEAT F flag
	FlagLive   byte = 0x04 // HEARTBEAT L flag
	FlagInvTS  byte = 0x02 // INFO_TS I flag
	FlagQos    byte = 0x02 // DATA Q (InlineQos)
	FlagData   byte = 0x04 // DATA D (SerializedPayload)
	FlagKey    byte = 0x08 // DATA K (Key)

	// Encapsulation schemes (4B: [0]=0x00, [1]=scheme, [2..3]=options)
	EncapCDRLE   uint16 = 0x0001
	EncapPLCDRLE uint16 = 0x0003

	// Locator kinds
	LocatorKindUDPv4 uint32 = 1

	// BuiltinEndpointSet default bitmask (SPDP+SEDP+ParticipantMessageLiveliness)
	BuiltinEndpointSetDefault uint32 = 0x00000C3F

	// Parameter IDs (OMG DDSI-RTPS v2.5 Table 9.12)
	PIDPad                     uint16 = 0x0000
	PIDSentinel                uint16 = 0x0001
	PIDParticipantLeaseDur     uint16 = 0x0002
	PIDTopicName               uint16 = 0x0005
	PIDTypeName                uint16 = 0x0007
	PIDProtocolVersion         uint16 = 0x0015
	PIDVendorID                uint16 = 0x0016
	PIDReliability             uint16 = 0x001A
	PIDLiveliness              uint16 = 0x001B
	PIDDurability              uint16 = 0x001D
	PIDOwnership               uint16 = 0x001F
	PIDDeadline                uint16 = 0x0023
	PIDPartition               uint16 = 0x0029
	PIDDefaultUnicastLocator   uint16 = 0x0031
	PIDMetaUnicastLocator      uint16 = 0x0032
	PIDMetaMulticastLocator    uint16 = 0x0033
	PIDHistory                 uint16 = 0x0040
	PIDDefaultMulticastLocator uint16 = 0x0048
	PIDParticipantGUID         uint16 = 0x0050
	PIDBuiltinEndpointSet      uint16 = 0x0058
	PIDEndpointGUID            uint16 = 0x005A
	PIDKeyHash                 uint16 = 0x0070
	PIDStatusInfo              uint16 = 0x0071

	// QoS enum values
	ReliabilityBestEffort uint32 = 1
	ReliabilityReliable   uint32 = 2
	DurabilityVolatile    uint32 = 0
	DurabilityTransLocal  uint32 = 1
	DurabilityTransient   uint32 = 2
	DurabilityPersistent  uint32 = 3
	HistoryKeepLast       uint32 = 0
	HistoryKeepAll        uint32 = 1
	OwnershipShared       uint32 = 0
	OwnershipExclusive    uint32 = 1
	LivelinessAuto        uint32 = 0
	LivelinessManualPart  uint32 = 1
	LivelinessManualTopic uint32 = 2

	StatusInfoDisposed     uint32 = 0x00000001
	StatusInfoUnregistered uint32 = 0x00000002
	StatusInfoFiltered     uint32 = 0x00000004
)

// Standard VendorId for experimental ProtoSim implementation.
var VendorIDProtoSim = [2]byte{0x01, 0xFF}

// Built-in RTPS EntityIds (OMG DDSI-RTPS v2.5 Table 9.2).
var (
	EntityIDUnknown      = [4]byte{0x00, 0x00, 0x00, 0x00}
	EntityIDParticipant  = [4]byte{0x00, 0x00, 0x01, 0xC1}
	EntityIDSEDPTopicsW  = [4]byte{0x00, 0x00, 0x02, 0xC2}
	EntityIDSEDPTopicsR  = [4]byte{0x00, 0x00, 0x02, 0xC7}
	EntityIDSPDPWriter   = [4]byte{0x00, 0x01, 0x00, 0xC2}
	EntityIDSPDPReader   = [4]byte{0x00, 0x01, 0x00, 0xC7}
	EntityIDSEDPPubW     = [4]byte{0x00, 0x00, 0x03, 0xC2}
	EntityIDSEDPPubR     = [4]byte{0x00, 0x00, 0x03, 0xC7}
	EntityIDSEDPSubW     = [4]byte{0x00, 0x00, 0x04, 0xC2}
	EntityIDSEDPSubR     = [4]byte{0x00, 0x00, 0x04, 0xC7}
	EntityIDP2PMsgWriter = [4]byte{0x00, 0x02, 0x00, 0xC2}
	EntityIDP2PMsgReader = [4]byte{0x00, 0x02, 0x00, 0xC7}
)

// PortMap computes standard RTPS UDP ports for domainId & participantId.
type PortMap struct {
	MetaMulticast int `json:"metaMulticast"`
	MetaUnicast   int `json:"metaUnicast"`
	UserMulticast int `json:"userMulticast"`
	UserUnicast   int `json:"userUnicast"`
}

func ComputePorts(domainID, participantID int) PortMap {
	if domainID < 0 {
		domainID = 0
	}
	if participantID < 0 {
		participantID = 0
	}
	return PortMap{
		MetaMulticast: PortBase + PortDG*domainID + PortD0,
		MetaUnicast:   PortBase + PortDG*domainID + PortD1 + PortPG*participantID,
		UserMulticast: PortBase + PortDG*domainID + PortD2,
		UserUnicast:   PortBase + PortDG*domainID + PortD3 + PortPG*participantID,
	}
}

func NewGuidPrefix(participantID byte) [12]byte {
	var p [12]byte
	p[0], p[1] = VendorIDProtoSim[0], VendorIDProtoSim[1]
	p[2] = participantID
	_, _ = rand.Read(p[3:])
	return p
}

func UserWriterEntityID(idx uint32) [4]byte {
	return [4]byte{byte((idx >> 16) & 0xFF), byte((idx >> 8) & 0xFF), byte(idx & 0xFF), 0x02} // 0x02 = user writer w/ key or 0x03 no key
}

func UserReaderEntityID(idx uint32) [4]byte {
	return [4]byte{byte((idx >> 16) & 0xFF), byte((idx >> 8) & 0xFF), byte(idx & 0xFF), 0x04} // 0x04 = user reader
}

func FormatGUID(prefix [12]byte, entity [4]byte) string {
	return fmt.Sprintf("%s:%s", strings.ToUpper(hex.EncodeToString(prefix[:])), strings.ToUpper(hex.EncodeToString(entity[:])))
}

// Header is the 20-byte RTPS header.
type Header struct {
	Major      byte
	Minor      byte
	VendorID   [2]byte
	GuidPrefix [12]byte
}

// Submessage represents one parsed RTPS submessage.
type Submessage struct {
	ID    byte
	Flags byte
	Body  []byte
}

// Message represents a complete RTPS UDP datagram.
type Message struct {
	Header      Header
	Submessages []Submessage
}

// SequenceNumberSet encodes base + bitmap used by ACKNACK and GAP.
type SequenceNumberSet struct {
	Base    uint64
	NumBits uint32
	Missing []uint64 // concrete missing SNs derived from bitmap
}

func encodeSN(dst []byte, sn uint64) {
	hi := int32(sn >> 32)
	lo := uint32(sn & 0xFFFFFFFF)
	binary.LittleEndian.PutUint32(dst[0:4], uint32(hi))
	binary.LittleEndian.PutUint32(dst[4:8], lo)
}

func decodeSN(src []byte) uint64 {
	hi := int32(binary.LittleEndian.Uint32(src[0:4]))
	lo := binary.LittleEndian.Uint32(src[4:8])
	if hi < 0 {
		return 0
	}
	return (uint64(hi) << 32) | uint64(lo)
}

func encodeSNSet(base uint64, missing []uint64) []byte {
	var maxOff uint32
	valid := make([]uint32, 0, len(missing))
	for _, sn := range missing {
		if sn >= base && sn-base < 256 {
			off := uint32(sn - base)
			valid = append(valid, off)
			if off+1 > maxOff {
				maxOff = off + 1
			}
		}
	}
	words := (maxOff + 31) / 32
	out := make([]byte, 12+int(words)*4)
	encodeSN(out[0:8], base)
	binary.LittleEndian.PutUint32(out[8:12], maxOff)
	for _, off := range valid {
		wi := off / 32
		bi := 31 - (off % 32) // MSB-first per RTPS §9.4.2.6
		cur := binary.LittleEndian.Uint32(out[12+wi*4 : 16+wi*4])
		cur |= 1 << bi
		binary.LittleEndian.PutUint32(out[12+wi*4:16+wi*4], cur)
	}
	return out
}

func decodeSNSet(src []byte) (SequenceNumberSet, int, error) {
	if len(src) < 12 {
		return SequenceNumberSet{}, 0, errors.New(core.Tr("SequenceNumberSet 过短", "SequenceNumberSet too short"))
	}
	base := decodeSN(src[0:8])
	numBits := binary.LittleEndian.Uint32(src[8:12])
	if numBits > 256 {
		numBits = 256
	}
	words := int((numBits + 31) / 32)
	need := 12 + words*4
	if len(src) < need {
		return SequenceNumberSet{}, 0, errors.New(core.Tr("SequenceNumberSet 位图越界", "SequenceNumberSet bitmap out of bounds"))
	}
	var missing []uint64
	for i := uint32(0); i < numBits; i++ {
		wi := int(i / 32)
		bi := 31 - (i % 32)
		w := binary.LittleEndian.Uint32(src[12+wi*4 : 16+wi*4])
		if (w & (1 << bi)) != 0 {
			missing = append(missing, base+uint64(i))
		}
	}
	return SequenceNumberSet{Base: base, NumBits: numBits, Missing: missing}, need, nil
}

// EncodeMessage serializes an RTPS header plus submessages into a UDP datagram.
func EncodeMessage(prefix [12]byte, subs ...Submessage) []byte {
	total := HeaderLen
	for _, sm := range subs {
		total += 4 + len(sm.Body)
	}
	out := make([]byte, 0, total)
	out = append(out, RTPSMagic...)
	out = append(out, VerMajor, VerMinor, VendorIDProtoSim[0], VendorIDProtoSim[1])
	out = append(out, prefix[:]...)
	for i, sm := range subs {
		bodyLen := len(sm.Body)
		pad := (4 - (bodyLen % 4)) % 4
		if i == len(subs)-1 {
			pad = 0
		}
		var sh [4]byte
		sh[0] = sm.ID
		sh[1] = sm.Flags | FlagEndian
		binary.LittleEndian.PutUint16(sh[2:4], uint16(bodyLen+pad))
		out = append(out, sh[:]...)
		out = append(out, sm.Body...)
		for p := 0; p < pad; p++ {
			out = append(out, 0)
		}
	}
	return out
}

// DecodeMessage parses a raw RTPS UDP datagram.
func DecodeMessage(raw []byte) (Message, error) {
	if len(raw) < HeaderLen {
		return Message{}, fmt.Errorf(core.Tr("RTPS 报文过短: %d 字节 (最小 %d)", "RTPS packet too short: %d bytes (min %d)"), len(raw), HeaderLen)
	}
	if string(raw[0:4]) != RTPSMagic {
		return Message{}, fmt.Errorf(core.Tr("RTPS 魔数非法: %q (期望 %q)", "Invalid RTPS magic: %q (expected %q)"), string(raw[0:4]), RTPSMagic)
	}
	var msg Message
	msg.Header.Major = raw[4]
	msg.Header.Minor = raw[5]
	msg.Header.VendorID = [2]byte{raw[6], raw[7]}
	copy(msg.Header.GuidPrefix[:], raw[8:20])

	pos := HeaderLen
	for pos+4 <= len(raw) {
		id := raw[pos]
		flags := raw[pos+1]
		var nextLen uint16
		if (flags & FlagEndian) != 0 {
			nextLen = binary.LittleEndian.Uint16(raw[pos+2 : pos+4])
		} else {
			nextLen = binary.BigEndian.Uint16(raw[pos+2 : pos+4])
		}
		pos += 4
		if nextLen == 0 {
			// Per RTPS v2.5 §9.4.5.1.3 (p.166): octetsToNextHeader=0 on PAD or INFO_TS
			// means the next submessage starts immediately after this 4-byte header (or end).
			if id == SubPad || id == SubInfoTS {
				msg.Submessages = append(msg.Submessages, Submessage{ID: id, Flags: flags})
				continue
			}
			if pos < len(raw) {
				if id == SubData && (flags&FlagData != 0) && (flags&FlagKey != 0) {
					return msg, errors.New(core.Tr("DATA 子消息标志非法: D=1 与 K=1 不可同时置位 (§9.4.5.4)", "Invalid DATA submessage flags: D=1 and K=1 cannot both be set (§9.4.5.4)"))
				}
				msg.Submessages = append(msg.Submessages, Submessage{ID: id, Flags: flags, Body: raw[pos:]})
				break
			}
		}
		if pos+int(nextLen) > len(raw) {
			return msg, fmt.Errorf(core.Tr("子消息 0x%02X 长度越界 (声明 %d, 剩余 %d)", "Submessage 0x%02X length out of bounds (declared %d, remaining %d)"), id, nextLen, len(raw)-pos)
		}
		if id == SubData && (flags&FlagData != 0) && (flags&FlagKey != 0) {
			return msg, errors.New(core.Tr("DATA 子消息标志非法: D=1 与 K=1 不可同时置位 (§9.4.5.4)", "Invalid DATA submessage flags: D=1 and K=1 cannot both be set (§9.4.5.4)"))
		}
		msg.Submessages = append(msg.Submessages, Submessage{ID: id, Flags: flags, Body: raw[pos : pos+int(nextLen)]})
		pos += int(nextLen)
	}
	return msg, nil
}

// Submessage builders

func MakeInfoTS(t time.Time) Submessage {
	if t.IsZero() {
		return Submessage{ID: SubInfoTS, Flags: FlagEndian | FlagInvTS}
	}
	b := make([]byte, 8)
	binary.LittleEndian.PutUint32(b[0:4], uint32(t.Unix()))
	frac := uint32((uint64(t.Nanosecond()) << 32) / 1e9)
	binary.LittleEndian.PutUint32(b[4:8], frac)
	return Submessage{ID: SubInfoTS, Flags: FlagEndian, Body: b}
}

func MakeInfoDST(dstPrefix [12]byte) Submessage {
	b := make([]byte, 12)
	copy(b, dstPrefix[:])
	return Submessage{ID: SubInfoDST, Flags: FlagEndian, Body: b}
}

func MakeHeartbeat(readerID, writerID [4]byte, firstSN, lastSN uint64, count uint32, finalFlag, liveFlag bool) Submessage {
	flags := FlagEndian
	if finalFlag {
		flags |= FlagFinal
	}
	if liveFlag {
		flags |= FlagLive
	}
	b := make([]byte, 28)
	copy(b[0:4], readerID[:])
	copy(b[4:8], writerID[:])
	encodeSN(b[8:16], firstSN)
	encodeSN(b[16:24], lastSN)
	binary.LittleEndian.PutUint32(b[24:28], count)
	return Submessage{ID: SubHeartbeat, Flags: flags, Body: b}
}

func MakeAckNack(readerID, writerID [4]byte, base uint64, missing []uint64, count uint32, finalFlag bool) Submessage {
	flags := FlagEndian
	if finalFlag {
		flags |= FlagFinal
	}
	sns := encodeSNSet(base, missing)
	b := make([]byte, 8+len(sns)+4)
	copy(b[0:4], readerID[:])
	copy(b[4:8], writerID[:])
	copy(b[8:8+len(sns)], sns)
	binary.LittleEndian.PutUint32(b[8+len(sns):], count)
	return Submessage{ID: SubAckNack, Flags: flags, Body: b}
}

func MakeGap(readerID, writerID [4]byte, gapStart uint64, extraMissing []uint64) Submessage {
	sns := encodeSNSet(gapStart+1, extraMissing)
	b := make([]byte, 16+len(sns))
	copy(b[0:4], readerID[:])
	copy(b[4:8], writerID[:])
	encodeSN(b[8:16], gapStart)
	copy(b[16:], sns)
	return Submessage{ID: SubGap, Flags: FlagEndian, Body: b}
}

func MakeData(readerID, writerID [4]byte, sn uint64, inlineQoS, payload []byte, isKey bool) Submessage {
	flags := FlagEndian
	if len(inlineQoS) > 0 {
		flags |= FlagQos
	}
	if len(payload) > 0 {
		if isKey {
			flags |= FlagKey
		} else {
			flags |= FlagData
		}
	}
	b := make([]byte, 20, 20+len(inlineQoS)+len(payload))
	binary.LittleEndian.PutUint16(b[0:2], 0)  // extraFlags
	binary.LittleEndian.PutUint16(b[2:4], 16) // octetsToInlineQos
	copy(b[4:8], readerID[:])
	copy(b[8:12], writerID[:])
	encodeSN(b[12:20], sn)
	b = append(b, inlineQoS...)
	b = append(b, payload...)
	return Submessage{ID: SubData, Flags: flags, Body: b}
}

// Parameter List (PL_CDR_LE) helpers

type Param struct {
	ID  uint16
	Val []byte
}

func appendParam(buf []byte, id uint16, val []byte) []byte {
	padded := (len(val) + 3) &^ 3
	var hdr [4]byte
	binary.LittleEndian.PutUint16(hdr[0:2], id)
	binary.LittleEndian.PutUint16(hdr[2:4], uint16(padded))
	buf = append(buf, hdr[:]...)
	buf = append(buf, val...)
	for i := len(val); i < padded; i++ {
		buf = append(buf, 0)
	}
	return buf
}

func encodeCDRString(s string) []byte {
	raw := append([]byte(s), 0)
	padded := (len(raw) + 3) &^ 3
	out := make([]byte, 4+padded)
	binary.LittleEndian.PutUint32(out[0:4], uint32(len(raw)))
	copy(out[4:], raw)
	return out
}

func decodeCDRString(b []byte) string {
	if len(b) < 4 {
		return ""
	}
	n := int(binary.LittleEndian.Uint32(b[0:4]))
	if n <= 0 || 4+n > len(b) {
		n = len(b) - 4
	}
	return strings.TrimRight(string(b[4:4+n]), "\x00")
}

func encodeLocatorUDPv4(ipStr string, port int) []byte {
	out := make([]byte, 24)
	binary.LittleEndian.PutUint32(out[0:4], LocatorKindUDPv4)
	binary.LittleEndian.PutUint32(out[4:8], uint32(port))
	ip := net.ParseIP(ipStr).To4()
	if ip != nil {
		copy(out[20:24], ip)
	}
	return out
}

func decodeLocatorUDPv4(b []byte) (string, int) {
	if len(b) < 24 {
		return "", 0
	}
	port := int(binary.LittleEndian.Uint32(b[4:8]))
	ip := net.IPv4(b[20], b[21], b[22], b[23]).String()
	return ip, port
}

func encodeDuration(sec int32) []byte {
	out := make([]byte, 8)
	binary.LittleEndian.PutUint32(out[0:4], uint32(sec))
	return out
}

func encodeQoSPair(kind uint32, sec int32) []byte {
	out := make([]byte, 12)
	binary.LittleEndian.PutUint32(out[0:4], kind)
	binary.LittleEndian.PutUint32(out[4:8], uint32(sec))
	return out
}

func encodeHistoryQoS(kind uint32, depth int32) []byte {
	out := make([]byte, 8)
	binary.LittleEndian.PutUint32(out[0:4], kind)
	binary.LittleEndian.PutUint32(out[4:8], uint32(depth))
	return out
}

func encodeParameterList(withEncap bool, params []Param) []byte {
	var out []byte
	if withEncap {
		out = append(out, 0x00, byte(EncapPLCDRLE), 0x00, 0x00)
	}
	for _, p := range params {
		out = appendParam(out, p.ID, p.Val)
	}
	var end [4]byte
	binary.LittleEndian.PutUint16(end[0:2], PIDSentinel)
	out = append(out, end[:]...)
	return out
}

func parseParameterList(buf []byte) ([]Param, uint16, error) {
	ps, encap, _, err := parseParameterListEnd(buf)
	return ps, encap, err
}

func parseParameterListEnd(buf []byte) ([]Param, uint16, int, error) {
	if len(buf) < 4 {
		return nil, 0, 0, errors.New(core.Tr("参数列表过短", "Parameter list too short"))
	}
	encap := binary.BigEndian.Uint16(buf[0:2])
	pos := 4
	if encap != EncapPLCDRLE && encap != 0x0002 {
		// Raw inlineQoS ParameterList without encapsulation header
		encap = 0
		pos = 0
	}
	var out []Param
	for pos+4 <= len(buf) {
		pid := binary.LittleEndian.Uint16(buf[pos : pos+2])
		plen := int(binary.LittleEndian.Uint16(buf[pos+2 : pos+4]))
		pos += 4
		if pid == PIDSentinel {
			if pos+plen <= len(buf) {
				pos += plen
			}
			return out, encap, pos, nil
		}
		if pos+plen > len(buf) {
			return out, encap, pos, fmt.Errorf(core.Tr("PID 0x%04X 长度越界 (%d)", "PID 0x%04X length out of bounds (%d)"), pid, plen)
		}
		out = append(out, Param{ID: pid, Val: buf[pos : pos+plen]})
		pos += plen
	}
	return out, encap, pos, nil
}

// WrapCDRPayload wraps UTF-8 bytes (e.g. JSON sample) in CDR_LE encapsulation.
func WrapCDRPayload(data []byte) []byte {
	s := encodeCDRString(string(data))
	out := make([]byte, 4+len(s))
	out[0], out[1] = 0x00, byte(EncapCDRLE)
	copy(out[4:], s)
	return out
}

// UnwrapCDRPayload extracts the payload string from CDR_LE encapsulation.
func UnwrapCDRPayload(buf []byte) string {
	if len(buf) < 4 {
		return ""
	}
	if buf[0] == 0x00 && buf[1] == byte(EncapCDRLE) {
		return decodeCDRString(buf[4:])
	}
	return strings.TrimRight(string(buf[4:]), "\x00")
}

// BuildSPDPDataPayload creates a PL_CDR_LE SPDP Participant announcement payload.
func BuildSPDPDataPayload(prefix [12]byte, metaIP string, metaPort, userPort int, mcastIP string, mcastPort, leaseSec int32) []byte {
	guid := make([]byte, 16)
	copy(guid[0:12], prefix[:])
	copy(guid[12:16], EntityIDParticipant[:])
	ep := make([]byte, 4)
	binary.LittleEndian.PutUint32(ep, BuiltinEndpointSetDefault)
	params := []Param{
		{ID: PIDProtocolVersion, Val: []byte{VerMajor, VerMinor, 0, 0}},
		{ID: PIDVendorID, Val: []byte{VendorIDProtoSim[0], VendorIDProtoSim[1], 0, 0}},
		{ID: PIDParticipantGUID, Val: guid},
		{ID: PIDParticipantLeaseDur, Val: encodeDuration(leaseSec)},
		{ID: PIDBuiltinEndpointSet, Val: ep},
		{ID: PIDMetaUnicastLocator, Val: encodeLocatorUDPv4(metaIP, metaPort)},
		{ID: PIDDefaultUnicastLocator, Val: encodeLocatorUDPv4(metaIP, userPort)},
		{ID: PIDMetaMulticastLocator, Val: encodeLocatorUDPv4(mcastIP, int(mcastPort))},
		{ID: PIDDefaultMulticastLocator, Val: encodeLocatorUDPv4(mcastIP, int(mcastPort+1))},
	}
	return encodeParameterList(true, params)
}

// BuildSEDPDataPayload creates a PL_CDR_LE SEDP Publication/Subscription announcement payload.
func BuildSEDPDataPayload(prefix [12]byte, entity [4]byte, topic, typeName string, q QoSPolicy, ucastIP string, ucastPort int) []byte {
	guid := make([]byte, 16)
	copy(guid[0:12], prefix[:])
	copy(guid[12:16], entity[:])
	rel := ReliabilityBestEffort
	if strings.EqualFold(q.Reliability, "RELIABLE") {
		rel = ReliabilityReliable
	}
	dur := DurabilityVolatile
	switch strings.ToUpper(q.Durability) {
	case "TRANSIENT_LOCAL":
		dur = DurabilityTransLocal
	case "TRANSIENT":
		dur = DurabilityTransient
	case "PERSISTENT":
		dur = DurabilityPersistent
	}
	hist := HistoryKeepLast
	if strings.EqualFold(q.HistoryKind, "KEEP_ALL") {
		hist = HistoryKeepAll
	}
	own := OwnershipShared
	if strings.EqualFold(q.Ownership, "EXCLUSIVE") {
		own = OwnershipExclusive
	}
	live := LivelinessAuto
	if strings.EqualFold(q.Liveliness, "MANUAL_BY_TOPIC") {
		live = LivelinessManualTopic
	} else if strings.EqualFold(q.Liveliness, "MANUAL_BY_PARTICIPANT") {
		live = LivelinessManualPart
	}
	depth := int32(q.HistoryDepth)
	if depth <= 0 {
		depth = 10
	}
	ownBytes := make([]byte, 4)
	binary.LittleEndian.PutUint32(ownBytes, own)
	params := []Param{
		{ID: PIDProtocolVersion, Val: []byte{VerMajor, VerMinor, 0, 0}},
		{ID: PIDVendorID, Val: []byte{VendorIDProtoSim[0], VendorIDProtoSim[1], 0, 0}},
		{ID: PIDEndpointGUID, Val: guid},
		{ID: PIDTopicName, Val: encodeCDRString(topic)},
		{ID: PIDTypeName, Val: encodeCDRString(typeName)},
		{ID: PIDReliability, Val: encodeQoSPair(rel, 1)},
		{ID: PIDDurability, Val: encodeQoSPair(dur, 0)},
		{ID: PIDHistory, Val: encodeHistoryQoS(hist, depth)},
		{ID: PIDOwnership, Val: ownBytes},
		{ID: PIDLiveliness, Val: encodeQoSPair(live, 10)},
		{ID: PIDDeadline, Val: encodeDuration(int32(q.DeadlineMs / 1000))},
		{ID: PIDDefaultUnicastLocator, Val: encodeLocatorUDPv4(ucastIP, ucastPort)},
	}
	if strings.TrimSpace(q.Partition) != "" {
		part := make([]byte, 4)
		binary.LittleEndian.PutUint32(part, 1)
		part = append(part, encodeCDRString(q.Partition)...)
		params = append(params, Param{ID: PIDPartition, Val: part})
	}
	return encodeParameterList(true, params)
}

func MakeStatusInlineQoS(statusInfo uint32) []byte {
	var si [4]byte
	binary.BigEndian.PutUint32(si[:], statusInfo)
	return encodeParameterList(false, []Param{{ID: PIDStatusInfo, Val: si[:]}})
}

// QoSPolicy describes DDS Topic/Endpoint QoS parameters.
type QoSPolicy struct {
	Reliability  string `json:"reliability"`  // BEST_EFFORT | RELIABLE
	Durability   string `json:"durability"`   // VOLATILE | TRANSIENT_LOCAL | TRANSIENT | PERSISTENT
	HistoryKind  string `json:"historyKind"`  // KEEP_LAST | KEEP_ALL
	HistoryDepth int    `json:"historyDepth"` // e.g. 10
	Liveliness   string `json:"liveliness"`   // AUTOMATIC | MANUAL_BY_PARTICIPANT | MANUAL_BY_TOPIC
	Ownership    string `json:"ownership"`    // SHARED | EXCLUSIVE
	DeadlineMs   int    `json:"deadlineMs"`
	Partition    string `json:"partition"`
}

func DefaultQoS() QoSPolicy {
	return QoSPolicy{
		Reliability:  "RELIABLE",
		Durability:   "TRANSIENT_LOCAL",
		HistoryKind:  "KEEP_LAST",
		HistoryDepth: 10,
		Liveliness:   "AUTOMATIC",
		Ownership:    "SHARED",
		DeadlineMs:   5000,
		Partition:    "",
	}
}

func durabilityRank(d string) int {
	switch strings.ToUpper(d) {
	case "TRANSIENT_LOCAL":
		return 1
	case "TRANSIENT":
		return 2
	case "PERSISTENT":
		return 3
	default:
		return 0
	}
}

// CheckQoSCompatible implements DDS Request-vs-Offered (RxO) compatibility check.
func CheckQoSCompatible(offered, requested QoSPolicy) (bool, string) {
	if strings.EqualFold(requested.Reliability, "RELIABLE") && !strings.EqualFold(offered.Reliability, "RELIABLE") {
		return false, core.Tr("INCOMPATIBLE_QOS: Reliability 不兼容 (订阅要求 RELIABLE，发布为 BEST_EFFORT)", "INCOMPATIBLE_QOS: Reliability incompatible (reader requires RELIABLE, writer offers BEST_EFFORT)")
	}
	if durabilityRank(requested.Durability) > durabilityRank(offered.Durability) {
		return false, fmt.Sprintf(core.Tr("INCOMPATIBLE_QOS: Durability 不兼容 (订阅=%s > 发布=%s)", "INCOMPATIBLE_QOS: Durability incompatible (reader=%s > writer=%s)"), requested.Durability, offered.Durability)
	}
	if requested.Ownership != "" && offered.Ownership != "" && !strings.EqualFold(requested.Ownership, offered.Ownership) {
		return false, fmt.Sprintf(core.Tr("INCOMPATIBLE_QOS: Ownership 不一致 (订阅=%s, 发布=%s)", "INCOMPATIBLE_QOS: Ownership mismatch (reader=%s, writer=%s)"), requested.Ownership, offered.Ownership)
	}
	if strings.TrimSpace(requested.Partition) != strings.TrimSpace(offered.Partition) {
		return false, fmt.Sprintf(core.Tr("PARTITION 不匹配 (订阅=%q, 发布=%q)", "PARTITION mismatch (reader=%q, writer=%q)"), requested.Partition, offered.Partition)
	}
	return true, "COMPATIBLE"
}

// Label helpers for logs and field descriptions.

func SubmessageLabel(id byte) string {
	switch id {
	case SubHeaderExt:
		return core.Tr("RTPS_HE (扩展报头)", "RTPS_HE (Header Extension)")
	case SubPad:
		return core.Tr("PAD (填充)", "PAD (Padding)")
	case SubAckNack:
		return core.Tr("ACKNACK (确认/重传请求)", "ACKNACK (Ack/Nack)")
	case SubHeartbeat:
		return core.Tr("HEARTBEAT (序号心跳)", "HEARTBEAT (Sequence Heartbeat)")
	case SubGap:
		return core.Tr("GAP (序号跳过)", "GAP (Sequence Gap)")
	case SubInfoTS:
		return core.Tr("INFO_TS (时间戳)", "INFO_TS (Timestamp)")
	case SubInfoSRC:
		return core.Tr("INFO_SRC (源参与者)", "INFO_SRC (Source Participant)")
	case SubInfoReplyIP4:
		return core.Tr("INFO_REPLY_IP4 (IPv4应答地址)", "INFO_REPLY_IP4 (IPv4 Reply Locator)")
	case SubInfoDST:
		return core.Tr("INFO_DST (目标参与者)", "INFO_DST (Destination Participant)")
	case SubInfoReply:
		return core.Tr("INFO_REPLY (应答地址)", "INFO_REPLY (Reply Locator)")
	case SubNackFrag:
		return core.Tr("NACK_FRAG (分片重传请求)", "NACK_FRAG (Fragment Nack)")
	case SubHeartbeatFrag:
		return core.Tr("HEARTBEAT_FRAG (分片心跳)", "HEARTBEAT_FRAG (Fragment Heartbeat)")
	case SubData:
		return core.Tr("DATA (数据/发现载荷)", "DATA (Data/Discovery Payload)")
	case SubDataFrag:
		return core.Tr("DATA_FRAG (分片数据)", "DATA_FRAG (Fragmented Data)")
	default:
		return fmt.Sprintf("SubMsg(0x%02X)", id)
	}
}

func EntityIDLabel(e [4]byte) string {
	switch e {
	case EntityIDUnknown:
		return "ENTITYID_UNKNOWN"
	case EntityIDParticipant:
		return "PARTICIPANT"
	case EntityIDSEDPTopicsW:
		return "SEDP_BUILTIN_TOPICS_WRITER"
	case EntityIDSEDPTopicsR:
		return "SEDP_BUILTIN_TOPICS_READER"
	case EntityIDSPDPWriter:
		return "SPDP_BUILTIN_PARTICIPANT_WRITER"
	case EntityIDSPDPReader:
		return "SPDP_BUILTIN_PARTICIPANT_READER"
	case EntityIDSEDPPubW:
		return "SEDP_BUILTIN_PUBLICATIONS_WRITER"
	case EntityIDSEDPPubR:
		return "SEDP_BUILTIN_PUBLICATIONS_READER"
	case EntityIDSEDPSubW:
		return "SEDP_BUILTIN_SUBSCRIPTIONS_WRITER"
	case EntityIDSEDPSubR:
		return "SEDP_BUILTIN_SUBSCRIPTIONS_READER"
	case EntityIDP2PMsgWriter:
		return "P2P_PARTICIPANT_MSG_WRITER"
	case EntityIDP2PMsgReader:
		return "P2P_PARTICIPANT_MSG_READER"
	default:
		return strings.ToUpper(hex.EncodeToString(e[:]))
	}
}

func PIDLabel(pid uint16) string {
	switch pid {
	case PIDPad:
		return "PID_PAD"
	case PIDSentinel:
		return "PID_SENTINEL"
	case PIDParticipantLeaseDur:
		return "PID_PARTICIPANT_LEASE_DURATION"
	case PIDTopicName:
		return "PID_TOPIC_NAME"
	case PIDTypeName:
		return "PID_TYPE_NAME"
	case PIDProtocolVersion:
		return "PID_PROTOCOL_VERSION"
	case PIDVendorID:
		return "PID_VENDORID"
	case PIDReliability:
		return "PID_RELIABILITY"
	case PIDLiveliness:
		return "PID_LIVELINESS"
	case PIDDurability:
		return "PID_DURABILITY"
	case PIDOwnership:
		return "PID_OWNERSHIP"
	case PIDDeadline:
		return "PID_DEADLINE"
	case PIDPartition:
		return "PID_PARTITION"
	case PIDDefaultUnicastLocator:
		return "PID_DEFAULT_UNICAST_LOCATOR"
	case PIDMetaUnicastLocator:
		return "PID_METATRAFFIC_UNICAST_LOCATOR"
	case PIDMetaMulticastLocator:
		return "PID_METATRAFFIC_MULTICAST_LOCATOR"
	case PIDHistory:
		return "PID_HISTORY"
	case PIDDefaultMulticastLocator:
		return "PID_DEFAULT_MULTICAST_LOCATOR"
	case PIDParticipantGUID:
		return "PID_PARTICIPANT_GUID"
	case PIDBuiltinEndpointSet:
		return "PID_BUILTIN_ENDPOINT_SET"
	case PIDEndpointGUID:
		return "PID_ENDPOINT_GUID"
	case PIDKeyHash:
		return "PID_KEY_HASH"
	case PIDStatusInfo:
		return "PID_STATUS_INFO"
	default:
		return fmt.Sprintf("PID(0x%04X)", pid)
	}
}

func msgSummary(msg Message) string {
	names := make([]string, 0, len(msg.Submessages))
	for _, sm := range msg.Submessages {
		label := SubmessageLabel(sm.ID)
		if sm.ID == SubData && len(sm.Body) >= 20 {
			var wid [4]byte
			copy(wid[:], sm.Body[8:12])
			sn := decodeSN(sm.Body[12:20])
			switch wid {
			case EntityIDSPDPWriter:
				label = fmt.Sprintf("DATA(p) SN=%d", sn)
			case EntityIDSEDPPubW:
				label = fmt.Sprintf("DATA(w) SN=%d", sn)
			case EntityIDSEDPSubW:
				label = fmt.Sprintf("DATA(r) SN=%d", sn)
			default:
				label = fmt.Sprintf("DATA SN=%d", sn)
			}
		} else if sm.ID == SubHeartbeat && len(sm.Body) >= 28 {
			label = fmt.Sprintf("HB [%d..%d]", decodeSN(sm.Body[8:16]), decodeSN(sm.Body[16:24]))
		} else if sm.ID == SubAckNack && len(sm.Body) >= 20 {
			sns, _, err := decodeSNSet(sm.Body[8:])
			if err == nil {
				label = fmt.Sprintf("ACKNACK base=%d miss=%d", sns.Base, len(sns.Missing))
			}
		}
		names = append(names, label)
	}
	if len(names) == 0 {
		return core.Tr("RTPS 空消息", "RTPS empty message")
	}
	return strings.Join(names, " + ")
}
