package someip

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"

	"protosim/core"
)

// Header represents the 16-byte big-endian SOME/IP message header.
type Header struct {
	ServiceID        uint16 `json:"serviceId"`
	MethodID         uint16 `json:"methodId"`
	Length           uint32 `json:"length"` // bytes after Length field: 8 + len(Payload)
	ClientID         uint16 `json:"clientId"`
	SessionID        uint16 `json:"sessionId"`
	ProtocolVersion  byte   `json:"protocolVersion"`
	InterfaceVersion byte   `json:"interfaceVersion"`
	MessageType      byte   `json:"messageType"`
	ReturnCode       byte   `json:"returnCode"`
}

// TPHeader represents the 4-byte SOME/IP-TP segmentation header present when MessageType&0x20 != 0.
type TPHeader struct {
	Offset       uint32 `json:"offset"` // byte offset (multiple of 16)
	MoreSegments bool   `json:"moreSegments"`
}

// Message is a decoded SOME/IP frame.
type Message struct {
	Header  Header
	TP      *TPHeader
	Payload []byte // payload AFTER the 4B TP header if TP != nil
}

// EncodeHeader serializes a 16-byte SOME/IP header into dst (must have len >= 16).
func EncodeHeader(dst []byte, h Header) {
	binary.BigEndian.PutUint16(dst[0:2], h.ServiceID)
	binary.BigEndian.PutUint16(dst[2:4], h.MethodID)
	binary.BigEndian.PutUint32(dst[4:8], h.Length)
	binary.BigEndian.PutUint16(dst[8:10], h.ClientID)
	binary.BigEndian.PutUint16(dst[10:12], h.SessionID)
	dst[12] = h.ProtocolVersion
	dst[13] = h.InterfaceVersion
	dst[14] = h.MessageType
	dst[15] = h.ReturnCode
}

// DecodeHeader parses the first 16 bytes of src as a SOME/IP header.
func DecodeHeader(src []byte) (Header, error) {
	if len(src) < HeaderLen {
		return Header{}, fmt.Errorf(core.Tr("SOME/IP 报头长度不足: 仅 %d 字节 (需 16B)", "SOME/IP header too short: %d bytes (need 16B)"), len(src))
	}
	return Header{
		ServiceID:        binary.BigEndian.Uint16(src[0:2]),
		MethodID:         binary.BigEndian.Uint16(src[2:4]),
		Length:           binary.BigEndian.Uint32(src[4:8]),
		ClientID:         binary.BigEndian.Uint16(src[8:10]),
		SessionID:        binary.BigEndian.Uint16(src[10:12]),
		ProtocolVersion:  src[12],
		InterfaceVersion: src[13],
		MessageType:      src[14],
		ReturnCode:       src[15],
	}, nil
}

// EncodeTPHeader encodes the 4-byte SOME/IP-TP header.
func EncodeTPHeader(tp TPHeader) [TPHeaderLen]byte {
	var out [TPHeaderLen]byte
	v := tp.Offset & TPOffsetMask
	if tp.MoreSegments {
		v |= TPMoreSegmentsMask
	}
	binary.BigEndian.PutUint32(out[:], v)
	return out
}

// DecodeTPHeader decodes the 4-byte SOME/IP-TP header.
func DecodeTPHeader(src []byte) (TPHeader, error) {
	if len(src) < TPHeaderLen {
		return TPHeader{}, fmt.Errorf(core.Tr("SOME/IP-TP 报头长度不足: %d B", "SOME/IP-TP header too short: %d B"), len(src))
	}
	v := binary.BigEndian.Uint32(src[0:4])
	return TPHeader{
		Offset:       v & TPOffsetMask,
		MoreSegments: v&TPMoreSegmentsMask != 0,
	}, nil
}

// EncodeMessage encodes a SOME/IP message (computing Length automatically).
func EncodeMessage(msg Message) []byte {
	h := msg.Header
	if h.ProtocolVersion == 0 {
		h.ProtocolVersion = SOMEIPProtoVer
	}
	tpBytes := 0
	if msg.TP != nil {
		h.MessageType |= MsgTypeTPMask
		tpBytes = TPHeaderLen
	}
	h.Length = uint32(HeaderPart2Len + tpBytes + len(msg.Payload))
	out := make([]byte, HeaderLen+tpBytes+len(msg.Payload))
	EncodeHeader(out[0:HeaderLen], h)
	off := HeaderLen
	if msg.TP != nil {
		tp := EncodeTPHeader(*msg.TP)
		copy(out[off:off+TPHeaderLen], tp[:])
		off += TPHeaderLen
	}
	copy(out[off:], msg.Payload)
	return out
}

// DecodeMessage decodes a single complete SOME/IP frame with strict length validation.
func DecodeMessage(raw []byte) (*Message, error) {
	h, err := DecodeHeader(raw)
	if err != nil {
		return nil, err
	}
	if h.Length < HeaderPart2Len {
		return nil, fmt.Errorf(core.Tr("SOME/IP Length 非法 (%d < 8)", "Invalid SOME/IP Length (%d < 8)"), h.Length)
	}
	if h.Length > MaxLengthField {
		return nil, fmt.Errorf(core.Tr("SOME/IP Length 超出上限 (%d > %d)", "SOME/IP Length exceeds cap (%d > %d)"), h.Length, MaxLengthField)
	}
	total := HeaderPart1Len + int(h.Length)
	if len(raw) < total {
		return nil, fmt.Errorf(core.Tr("SOME/IP 报文被截断: 实际 %d B, 期望 %d B", "SOME/IP frame truncated: got %d B, want %d B"), len(raw), total)
	}
	body := raw[HeaderLen:total]
	msg := &Message{Header: h}
	if h.MessageType&MsgTypeTPMask != 0 {
		tp, terr := DecodeTPHeader(body)
		if terr != nil {
			return nil, terr
		}
		msg.TP = &tp
		msg.Payload = append([]byte(nil), body[TPHeaderLen:]...)
	} else {
		msg.Payload = append([]byte(nil), body...)
	}
	return msg, nil
}

// ReadTCPMessage reads exactly one SOME/IP frame from a TCP stream using io.ReadFull,
// cleanly handling TCP coalescing and byte-by-byte fragmentation.
// Returns both the parsed Message and exact raw frame bytes.
func ReadTCPMessage(r io.Reader, maxLen uint32) (*Message, []byte, error) {
	if maxLen == 0 {
		maxLen = MaxLengthField
	}
	var hdrBuf [HeaderLen]byte
	if _, err := io.ReadFull(r, hdrBuf[:]); err != nil {
		return nil, nil, err
	}
	h, err := DecodeHeader(hdrBuf[:])
	if err != nil {
		return nil, hdrBuf[:], err
	}
	if h.Length < HeaderPart2Len {
		return nil, append([]byte(nil), hdrBuf[:]...), fmt.Errorf(core.Tr("SOME/IP Length 非法 (%d < 8)", "Invalid SOME/IP Length (%d < 8)"), h.Length)
	}
	if h.Length > maxLen {
		return nil, append([]byte(nil), hdrBuf[:]...), fmt.Errorf(core.Tr("SOME/IP Length 超出上限 (%d > %d)", "SOME/IP Length exceeds limit (%d > %d)"), h.Length, maxLen)
	}
	payloadLen := int(h.Length) - HeaderPart2Len
	raw := make([]byte, HeaderLen+payloadLen)
	copy(raw[0:HeaderLen], hdrBuf[:])
	if payloadLen > 0 {
		if _, err := io.ReadFull(r, raw[HeaderLen:]); err != nil {
			return nil, raw[:HeaderLen], err
		}
	}
	msg := &Message{Header: h}
	body := raw[HeaderLen:]
	if h.MessageType&MsgTypeTPMask != 0 {
		if len(body) < TPHeaderLen {
			return nil, raw, errors.New(core.Tr("SOME/IP-TP 报文缺少 4B TP 报头", "SOME/IP-TP frame missing 4B TP header"))
		}
		tp, terr := DecodeTPHeader(body)
		if terr != nil {
			return nil, raw, terr
		}
		msg.TP = &tp
		msg.Payload = append([]byte(nil), body[TPHeaderLen:]...)
	} else {
		msg.Payload = append([]byte(nil), body...)
	}
	return msg, raw, nil
}

// SplitDatagramMessages splits one UDP datagram that may contain 1 or more
// concatenated SOME/IP messages (matching Wireshark udp_dissect_pdus).
func SplitDatagramMessages(dgram []byte) ([][]byte, error) {
	if len(dgram) < HeaderLen {
		return nil, fmt.Errorf(core.Tr("UDP 数据报过短 (%d B < 16B)", "UDP datagram too short (%d B < 16B)"), len(dgram))
	}
	var frames [][]byte
	off := 0
	for off < len(dgram) {
		rem := len(dgram) - off
		if rem < HeaderLen {
			return frames, fmt.Errorf(core.Tr("UDP 数据报末尾残留不完整报头 (%d B)", "Trailing incomplete header in UDP datagram (%d B)"), rem)
		}
		length := binary.BigEndian.Uint32(dgram[off+4 : off+8])
		if length < HeaderPart2Len {
			return frames, fmt.Errorf(core.Tr("SOME/IP Length 非法 (%d < 8)", "Invalid SOME/IP Length (%d < 8)"), length)
		}
		if length > MaxLengthField {
			return frames, fmt.Errorf(core.Tr("SOME/IP Length 超出上限 (%d)", "SOME/IP Length exceeds cap (%d)"), length)
		}
		total := HeaderPart1Len + int(length)
		if total > rem {
			return frames, fmt.Errorf(core.Tr("UDP 数据报截断: 实际剩余 %d B, 期望 %d B", "UDP datagram truncated: remaining %d B, want %d B"), rem, total)
		}
		frame := append([]byte(nil), dgram[off:off+total]...)
		frames = append(frames, frame)
		off += total
	}
	return frames, nil
}

// --- SOME/IP-SD Codec ---

// SDEntry represents a 16-byte SOME/IP-SD Service or Eventgroup entry.
type SDEntry struct {
	Type              byte   `json:"type"`
	IndexFirstOpt     byte   `json:"indexFirstOpt"`
	IndexSecondOpt    byte   `json:"indexSecondOpt"`
	NumFirstOpt       byte   `json:"numFirstOpt"`  // 0..15
	NumSecondOpt      byte   `json:"numSecondOpt"` // 0..15
	ServiceID         uint16 `json:"serviceId"`
	InstanceID        uint16 `json:"instanceId"`
	MajorVersion      byte   `json:"majorVersion"`
	TTL               uint32 `json:"ttl"` // 24-bit unsigned seconds (0 = Stop/Nack)
	MinorVersion      uint32 `json:"minorVersion"`
	InitialDataReq    bool   `json:"initialDataReq"`
	Counter           byte   `json:"counter"` // 0..15
	EventgroupID      uint16 `json:"eventgroupId"`
}

// IsServiceEntry reports whether e uses the Service Entry layout (Type < 4).
func (e SDEntry) IsServiceEntry() bool {
	return e.Type < 4
}

// IsEventgroupEntry reports whether e uses the Eventgroup Entry layout (4 <= Type < 8).
func (e SDEntry) IsEventgroupEntry() bool {
	return e.Type >= 4 && e.Type < 8
}

// SDOption represents a SOME/IP-SD option entry.
type SDOption struct {
	Type     byte     `json:"type"`
	IP       string   `json:"ip,omitempty"`       // IPv4/IPv6 string for endpoint/multicast/SD options
	L4Proto  byte     `json:"l4Proto,omitempty"`  // 6=TCP, 17=UDP
	Port     uint16   `json:"port,omitempty"`
	Priority uint16   `json:"priority,omitempty"` // Load Balancing
	Weight   uint16   `json:"weight,omitempty"`   // Load Balancing
	Config   []string `json:"config,omitempty"`   // Configuration key=value elements
	RawHex   string   `json:"rawHex,omitempty"`   // Unknown option raw bytes as hex (no raw []byte!)
	rawData  []byte
}

// SDMessage represents the decoded body of a SOME/IP-SD frame.
type SDMessage struct {
	Flags   byte       `json:"flags"`
	Entries []SDEntry  `json:"entries"`
	Options []SDOption `json:"options"`
}

// NewIPv4EndpointOption builds an IPv4 Endpoint (0x04) option.
func NewIPv4EndpointOption(ip string, l4Proto byte, port uint16) SDOption {
	return SDOption{Type: SDOptionIPv4Endpoint, IP: ip, L4Proto: l4Proto, Port: port}
}

// NewIPv6EndpointOption builds an IPv6 Endpoint (0x06) option.
func NewIPv6EndpointOption(ip string, l4Proto byte, port uint16) SDOption {
	return SDOption{Type: SDOptionIPv6Endpoint, IP: ip, L4Proto: l4Proto, Port: port}
}

// NewLoadBalancingOption builds a Load Balancing (0x02) option.
func NewLoadBalancingOption(priority, weight uint16) SDOption {
	return SDOption{Type: SDOptionLoadBalancing, Priority: priority, Weight: weight}
}

// NewConfigOption builds a Configuration (0x01) option.
func NewConfigOption(kvs ...string) SDOption {
	return SDOption{Type: SDOptionConfiguration, Config: append([]string(nil), kvs...)}
}

// EncodeSDPayload encodes Flags(1) + Reserved(3) + EntriesLen(4) + Entries + OptionsLen(4) + Options.
func EncodeSDPayload(sd SDMessage) ([]byte, error) {
	entriesBuf := make([]byte, len(sd.Entries)*SDEntryLen)
	for i, e := range sd.Entries {
		off := i * SDEntryLen
		entriesBuf[off] = e.Type
		entriesBuf[off+1] = e.IndexFirstOpt
		entriesBuf[off+2] = e.IndexSecondOpt
		entriesBuf[off+3] = ((e.NumFirstOpt & 0x0F) << 4) | (e.NumSecondOpt & 0x0F)
		binary.BigEndian.PutUint16(entriesBuf[off+4:off+6], e.ServiceID)
		binary.BigEndian.PutUint16(entriesBuf[off+6:off+8], e.InstanceID)
		entriesBuf[off+8] = e.MajorVersion
		ttl := e.TTL & 0xFFFFFF
		entriesBuf[off+9] = byte(ttl >> 16)
		entriesBuf[off+10] = byte(ttl >> 8)
		entriesBuf[off+11] = byte(ttl)
		if e.IsServiceEntry() {
			binary.BigEndian.PutUint32(entriesBuf[off+12:off+16], e.MinorVersion)
		} else {
			entriesBuf[off+12] = 0
			b := e.Counter & SDEventCounterMask
			if e.InitialDataReq {
				b |= SDEventInitFlagMask
			}
			entriesBuf[off+13] = b
			binary.BigEndian.PutUint16(entriesBuf[off+14:off+16], e.EventgroupID)
		}
	}

	var optsBuf []byte
	for _, opt := range sd.Options {
		enc, err := encodeSDOption(opt)
		if err != nil {
			return nil, err
		}
		optsBuf = append(optsBuf, enc...)
	}

	out := make([]byte, 4+4+len(entriesBuf)+4+len(optsBuf))
	out[0] = sd.Flags
	// out[1:4] reserved = 0
	binary.BigEndian.PutUint32(out[4:8], uint32(len(entriesBuf)))
	copy(out[8:8+len(entriesBuf)], entriesBuf)
	optOff := 8 + len(entriesBuf)
	binary.BigEndian.PutUint32(out[optOff:optOff+4], uint32(len(optsBuf)))
	copy(out[optOff+4:], optsBuf)
	return out, nil
}

func encodeSDOption(opt SDOption) ([]byte, error) {
	switch opt.Type {
	case SDOptionIPv4Endpoint, SDOptionIPv4Multicast, SDOptionIPv4SDEndpoint:
		parsed := net.ParseIP(opt.IP)
		ip4 := parsed.To4()
		if ip4 == nil {
			ip4 = net.IPv4(127, 0, 0, 1).To4()
		}
		buf := make([]byte, SDOptionIPv4Len)
		// Length field excludes first 3 bytes (Length 2B + Type 1B): 12 - 3 = 9
		binary.BigEndian.PutUint16(buf[0:2], 9)
		buf[2] = opt.Type
		buf[3] = 0 // reserved
		copy(buf[4:8], ip4)
		buf[8] = 0 // reserved2
		buf[9] = opt.L4Proto
		binary.BigEndian.PutUint16(buf[10:12], opt.Port)
		return buf, nil

	case SDOptionIPv6Endpoint, SDOptionIPv6Multicast, SDOptionIPv6SDEndpoint:
		parsed := net.ParseIP(opt.IP)
		ip6 := parsed.To16()
		if ip6 == nil {
			ip6 = net.IPv6loopback.To16()
		}
		buf := make([]byte, SDOptionIPv6Len)
		// Length = 24 - 3 = 21
		binary.BigEndian.PutUint16(buf[0:2], 21)
		buf[2] = opt.Type
		buf[3] = 0 // reserved
		copy(buf[4:20], ip6)
		buf[20] = 0 // reserved2
		buf[21] = opt.L4Proto
		binary.BigEndian.PutUint16(buf[22:24], opt.Port)
		return buf, nil

	case SDOptionLoadBalancing:
		buf := make([]byte, SDOptionLBLen)
		binary.BigEndian.PutUint16(buf[0:2], 5)
		buf[2] = opt.Type
		buf[3] = 0
		binary.BigEndian.PutUint16(buf[4:6], opt.Priority)
		binary.BigEndian.PutUint16(buf[6:8], opt.Weight)
		return buf, nil

	case SDOptionConfiguration:
		var strs []byte
		for _, elem := range opt.Config {
			if len(elem) > 255 {
				return nil, fmt.Errorf(core.Tr("SD Configuration 选项元素超长 (%d > 255)", "SD Configuration element too long (%d > 255)"), len(elem))
			}
			if len(elem) == 0 {
				continue
			}
			strs = append(strs, byte(len(elem)))
			strs = append(strs, []byte(elem)...)
		}
		strs = append(strs, 0) // terminator
		buf := make([]byte, 4+len(strs))
		binary.BigEndian.PutUint16(buf[0:2], uint16(1+len(strs)))
		buf[2] = opt.Type
		buf[3] = 0
		copy(buf[4:], strs)
		return buf, nil

	default:
		data := opt.rawData
		if len(data) == 0 && opt.RawHex != "" {
			if b, err := core.ParseHexString(opt.RawHex); err == nil {
				data = b
			}
		}
		buf := make([]byte, 4+len(data))
		binary.BigEndian.PutUint16(buf[0:2], uint16(1+len(data)))
		buf[2] = opt.Type
		buf[3] = 0
		copy(buf[4:], data)
		return buf, nil
	}
}

// DecodeSDPayload parses a SOME/IP-SD payload (starting at Flags byte).
func DecodeSDPayload(payload []byte) (*SDMessage, error) {
	if len(payload) < SDMinPayloadLen {
		return nil, fmt.Errorf(core.Tr("SOME/IP-SD 载荷过短 (%d B < 12B)", "SOME/IP-SD payload too short (%d B < 12B)"), len(payload))
	}
	sd := &SDMessage{Flags: payload[0]}
	entriesLen := binary.BigEndian.Uint32(payload[4:8])
	if entriesLen%SDEntryLen != 0 {
		return nil, fmt.Errorf(core.Tr("SOME/IP-SD Entries 长度不是 16 的倍数 (%d)", "SOME/IP-SD entries length not a multiple of 16 (%d)"), entriesLen)
	}
	if uint64(8)+uint64(entriesLen)+4 > uint64(len(payload)) {
		return nil, fmt.Errorf(core.Tr("SOME/IP-SD Entries 数组越界 (entriesLen=%d, payload=%d)", "SOME/IP-SD entries array out of bounds (entriesLen=%d, payload=%d)"), entriesLen, len(payload))
	}

	numEntries := int(entriesLen) / SDEntryLen
	sd.Entries = make([]SDEntry, 0, numEntries)
	for i := 0; i < numEntries; i++ {
		off := 8 + i*SDEntryLen
		e := SDEntry{
			Type:           payload[off],
			IndexFirstOpt:  payload[off+1],
			IndexSecondOpt: payload[off+2],
			NumFirstOpt:    (payload[off+3] >> 4) & 0x0F,
			NumSecondOpt:   payload[off+3] & 0x0F,
			ServiceID:      binary.BigEndian.Uint16(payload[off+4 : off+6]),
			InstanceID:     binary.BigEndian.Uint16(payload[off+6 : off+8]),
			MajorVersion:   payload[off+8],
			TTL:            (uint32(payload[off+9]) << 16) | (uint32(payload[off+10]) << 8) | uint32(payload[off+11]),
		}
		if e.IsServiceEntry() {
			e.MinorVersion = binary.BigEndian.Uint32(payload[off+12 : off+16])
		} else {
			e.InitialDataReq = payload[off+13]&SDEventInitFlagMask != 0
			e.Counter = payload[off+13] & SDEventCounterMask
			e.EventgroupID = binary.BigEndian.Uint16(payload[off+14 : off+16])
		}
		sd.Entries = append(sd.Entries, e)
	}

	optLenOff := 8 + int(entriesLen)
	optsLen := binary.BigEndian.Uint32(payload[optLenOff : optLenOff+4])
	optStart := optLenOff + 4
	if uint64(optStart)+uint64(optsLen) > uint64(len(payload)) {
		return nil, fmt.Errorf(core.Tr("SOME/IP-SD Options 数组截断 (optsLen=%d, 剩余=%d)", "SOME/IP-SD options array truncated (optsLen=%d, rem=%d)"), optsLen, len(payload)-optStart)
	}
	optEnd := optStart + int(optsLen)
	pos := optStart
	for pos < optEnd {
		if len(sd.Options) >= SDMaxOptions {
			return nil, errors.New(core.Tr("SOME/IP-SD 选项数量超过上限 (271)", "SOME/IP-SD option count exceeds limit (271)"))
		}
		if optEnd-pos < SDOptionMinLen {
			return nil, fmt.Errorf(core.Tr("SOME/IP-SD 选项长度不足 (%d B)", "SOME/IP-SD option too short (%d B)"), optEnd-pos)
		}
		optFieldLen := int(binary.BigEndian.Uint16(payload[pos : pos+2]))
		realLen := optFieldLen + 3
		if pos+realLen > optEnd {
			return nil, fmt.Errorf(core.Tr("SOME/IP-SD 选项越界 (len=%d, 剩余=%d)", "SOME/IP-SD option out of bounds (len=%d, rem=%d)"), realLen, optEnd-pos)
		}
		optType := payload[pos+2]
		opt := SDOption{Type: optType}
		switch optType {
		case SDOptionIPv4Endpoint, SDOptionIPv4Multicast, SDOptionIPv4SDEndpoint:
			if realLen != SDOptionIPv4Len {
				return nil, fmt.Errorf(core.Tr("IPv4 选项长度非法 (%d != 12)", "Invalid IPv4 option length (%d != 12)"), realLen)
			}
			opt.IP = net.IP(payload[pos+4 : pos+8]).String()
			opt.L4Proto = payload[pos+9]
			opt.Port = binary.BigEndian.Uint16(payload[pos+10 : pos+12])

		case SDOptionIPv6Endpoint, SDOptionIPv6Multicast, SDOptionIPv6SDEndpoint:
			if realLen != SDOptionIPv6Len {
				return nil, fmt.Errorf(core.Tr("IPv6 选项长度非法 (%d != 24)", "Invalid IPv6 option length (%d != 24)"), realLen)
			}
			opt.IP = net.IP(payload[pos+4 : pos+20]).String()
			opt.L4Proto = payload[pos+21]
			opt.Port = binary.BigEndian.Uint16(payload[pos+22 : pos+24])

		case SDOptionLoadBalancing:
			if realLen != SDOptionLBLen {
				return nil, fmt.Errorf(core.Tr("LoadBalancing 选项长度非法 (%d != 8)", "Invalid LoadBalancing option length (%d != 8)"), realLen)
			}
			opt.Priority = binary.BigEndian.Uint16(payload[pos+4 : pos+6])
			opt.Weight = binary.BigEndian.Uint16(payload[pos+6 : pos+8])

		case SDOptionConfiguration:
			cfgPos := pos + 4
			cfgEnd := pos + realLen
			for cfgPos < cfgEnd {
				elemLen := int(payload[cfgPos])
				cfgPos++
				if elemLen == 0 {
					break
				}
				if cfgPos+elemLen > cfgEnd {
					return nil, errors.New(core.Tr("Configuration 选项字符串越界", "Configuration option string out of bounds"))
				}
				opt.Config = append(opt.Config, string(payload[cfgPos:cfgPos+elemLen]))
				cfgPos += elemLen
			}

		default:
			if realLen > 4 {
				opt.rawData = append([]byte(nil), payload[pos+4:pos+realLen]...)
				opt.RawHex = toHexUpper(opt.rawData)
			}
		}
		sd.Options = append(sd.Options, opt)
		pos += realLen
	}
	return sd, nil
}

// EncodeSDMessage wraps an SDMessage in a canonical SOME/IP-SD frame.
func EncodeSDMessage(sessionID uint16, sd SDMessage) ([]byte, error) {
	payload, err := EncodeSDPayload(sd)
	if err != nil {
		return nil, err
	}
	return EncodeMessage(Message{
		Header: Header{
			ServiceID:        SDServiceID,
			MethodID:         SDMethodID,
			ClientID:         SDClientID,
			SessionID:        sessionID,
			ProtocolVersion:  SOMEIPProtoVer,
			InterfaceVersion: SDInterfaceVersion,
			MessageType:      MsgTypeNotification,
			ReturnCode:       RetOK,
		},
		Payload: payload,
	}), nil
}

// DecodeSDMessage validates a SOME/IP message is SD and decodes its SD payload.
func DecodeSDMessage(msg *Message) (*SDMessage, error) {
	if msg == nil || !IsSDHeader(msg.Header) {
		return nil, errors.New(core.Tr("非 SOME/IP-SD 报文", "Not a SOME/IP-SD frame"))
	}
	return DecodeSDPayload(msg.Payload)
}

func toHexUpper(b []byte) string {
	const hexDigits = "0123456789ABCDEF"
	out := make([]byte, len(b)*2)
	for i, v := range b {
		out[i*2] = hexDigits[v>>4]
		out[i*2+1] = hexDigits[v&0x0F]
	}
	return string(out)
}
