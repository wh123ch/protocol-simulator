package ipsec

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"

	"protosim/core"
)

type V2Header struct {
	SPIi        [8]byte
	SPIr        [8]byte
	NextPayload byte
	MjVer       byte
	MnVer       byte
	ExchType    byte
	Flags       byte
	MsgID       uint32
	Length      uint32
}

type V2Payload struct {
	Type     byte
	Critical bool
	Data     []byte
}

type V2Message struct {
	Header   V2Header
	Payloads []V2Payload
}

type V2Attribute struct {
	Type   uint16
	AF     bool // true = TV (2B value), false = TLV
	Value  uint16
	RawVal []byte
}

type V2Transform struct {
	Type  byte
	ID    uint16
	Attrs []V2Attribute
}

func (t V2Transform) KeyBits() int {
	for _, a := range t.Attrs {
		if a.Type == TAttrKeyLength && a.AF {
			return int(a.Value)
		}
	}
	return 0
}

type V2Proposal struct {
	Num        byte
	ProtoID    byte
	SPI        []byte
	Transforms []V2Transform
}

type V2ID struct {
	Type     byte
	Reserved [3]byte
	Data     []byte
}

func (id V2ID) Body() []byte {
	out := make([]byte, 4+len(id.Data))
	out[0] = id.Type
	copy(out[1:4], id.Reserved[:])
	copy(out[4:], id.Data)
	return out
}

type V2Auth struct {
	Method byte
	Data   []byte
}

type V2Notify struct {
	ProtoID byte
	SPISize byte
	Type    uint16
	SPI     []byte
	Data    []byte
}

type V2Delete struct {
	ProtoID byte
	SPISize byte
	SPIs    [][]byte
}

type V2TrafficSelector struct {
	Type      byte // 7=IPv4, 8=IPv6
	IPProto   byte // 0=ANY
	StartPort uint16
	EndPort   uint16
	StartAddr net.IP
	EndAddr   net.IP
}

func EncodeV2Header(h V2Header) []byte {
	buf := make([]byte, HeaderLen)
	copy(buf[0:8], h.SPIi[:])
	copy(buf[8:16], h.SPIr[:])
	buf[16] = h.NextPayload
	mj := h.MjVer
	if mj == 0 {
		mj = 2
	}
	buf[17] = (mj << 4) | (h.MnVer & 0x0F)
	buf[18] = h.ExchType
	buf[19] = h.Flags
	binary.BigEndian.PutUint32(buf[20:24], h.MsgID)
	binary.BigEndian.PutUint32(buf[24:28], h.Length)
	return buf
}

func DecodeV2Header(raw []byte) (V2Header, error) {
	if len(raw) < HeaderLen {
		return V2Header{}, fmt.Errorf(core.Tr("IKEv2 报文头过短: %dB", "IKEv2 header too short: %dB"), len(raw))
	}
	var h V2Header
	copy(h.SPIi[:], raw[0:8])
	copy(h.SPIr[:], raw[8:16])
	h.NextPayload = raw[16]
	h.MjVer = raw[17] >> 4
	h.MnVer = raw[17] & 0x0F
	h.ExchType = raw[18]
	h.Flags = raw[19]
	h.MsgID = binary.BigEndian.Uint32(raw[20:24])
	h.Length = binary.BigEndian.Uint32(raw[24:28])
	if h.Length < HeaderLen || int(h.Length) > len(raw) {
		return h, fmt.Errorf(core.Tr("IKEv2 Length 字段非法: 声明 %dB, 实际 %dB", "Invalid IKEv2 Length field: declared %dB, actual %dB"), h.Length, len(raw))
	}
	return h, nil
}

func EncodeV2Payloads(payloads []V2Payload) (firstType byte, body []byte) {
	if len(payloads) == 0 {
		return V2PayloadNone, nil
	}
	firstType = payloads[0].Type
	for i, p := range payloads {
		next := V2PayloadNone
		if i+1 < len(payloads) {
			next = payloads[i+1].Type
		}
		var gh [GenHdrLen]byte
		gh[0] = next
		if p.Critical {
			gh[1] = 0x80
		}
		binary.BigEndian.PutUint16(gh[2:4], uint16(GenHdrLen+len(p.Data)))
		body = append(body, gh[:]...)
		body = append(body, p.Data...)
	}
	return firstType, body
}

func DecodeV2Payloads(firstType byte, body []byte) ([]V2Payload, error) {
	var out []V2Payload
	cur := firstType
	off := 0
	for cur != V2PayloadNone {
		if off+GenHdrLen > len(body) {
			return out, fmt.Errorf(core.Tr("IKEv2 载荷 %s 头越界 (off=%d len=%d)", "IKEv2 payload %s header out of bounds (off=%d len=%d)"), V2PayloadName(cur), off, len(body))
		}
		next := body[off]
		crit := (body[off+1] & 0x80) != 0
		plen := int(binary.BigEndian.Uint16(body[off+2 : off+4]))
		if plen < GenHdrLen || off+plen > len(body) {
			return out, fmt.Errorf(core.Tr("IKEv2 载荷 %s 长度越界 (plen=%d rem=%d)", "IKEv2 payload %s length out of bounds (plen=%d rem=%d)"), V2PayloadName(cur), plen, len(body)-off)
		}
		data := append([]byte(nil), body[off+GenHdrLen:off+plen]...)
		out = append(out, V2Payload{Type: cur, Critical: crit, Data: data})
		off += plen
		cur = next
	}
	return out, nil
}

func EncodeV2Message(h V2Header, payloads []V2Payload) []byte {
	first, body := EncodeV2Payloads(payloads)
	h.NextPayload = first
	h.MjVer = 2
	h.MnVer = 0
	h.Length = uint32(HeaderLen + len(body))
	return append(EncodeV2Header(h), body...)
}

func DecodeV2Message(raw []byte) (*V2Message, error) {
	h, err := DecodeV2Header(raw)
	if err != nil {
		return nil, err
	}
	ps, err := DecodeV2Payloads(h.NextPayload, raw[HeaderLen:h.Length])
	if err != nil {
		return &V2Message{Header: h, Payloads: ps}, err
	}
	return &V2Message{Header: h, Payloads: ps}, nil
}

func (m *V2Message) Find(pt byte) (V2Payload, bool) {
	for _, p := range m.Payloads {
		if p.Type == pt {
			return p, true
		}
	}
	return V2Payload{}, false
}

func (m *V2Message) FindAll(pt byte) []V2Payload {
	var out []V2Payload
	for _, p := range m.Payloads {
		if p.Type == pt {
			out = append(out, p)
		}
	}
	return out
}

// --- SA / Proposal / Transform ---

func EncodeV2SA(proposals []V2Proposal) []byte {
	var out []byte
	for i, pr := range proposals {
		var tBuf []byte
		for j, tr := range pr.Transforms {
			var aBuf []byte
			for _, a := range tr.Attrs {
				if a.AF {
					var ab [4]byte
					binary.BigEndian.PutUint16(ab[0:2], 0x8000|a.Type)
					binary.BigEndian.PutUint16(ab[2:4], a.Value)
					aBuf = append(aBuf, ab[:]...)
				} else {
					var ab [4]byte
					binary.BigEndian.PutUint16(ab[0:2], a.Type&0x7FFF)
					binary.BigEndian.PutUint16(ab[2:4], uint16(len(a.RawVal)))
					aBuf = append(aBuf, ab[:]...)
					aBuf = append(aBuf, a.RawVal...)
				}
			}
			var th [8]byte
			if j+1 < len(pr.Transforms) {
				th[0] = 3
			}
			binary.BigEndian.PutUint16(th[2:4], uint16(8+len(aBuf)))
			th[4] = tr.Type
			binary.BigEndian.PutUint16(th[6:8], tr.ID)
			tBuf = append(tBuf, th[:]...)
			tBuf = append(tBuf, aBuf...)
		}
		var ph [8]byte
		if i+1 < len(proposals) {
			ph[0] = 2
		}
		binary.BigEndian.PutUint16(ph[2:4], uint16(8+len(pr.SPI)+len(tBuf)))
		ph[4] = pr.Num
		ph[5] = pr.ProtoID
		ph[6] = byte(len(pr.SPI))
		ph[7] = byte(len(pr.Transforms))
		out = append(out, ph[:]...)
		out = append(out, pr.SPI...)
		out = append(out, tBuf...)
	}
	return out
}

func DecodeV2SA(data []byte) ([]V2Proposal, error) {
	var out []V2Proposal
	off := 0
	for off < len(data) {
		if off+8 > len(data) {
			return nil, errors.New(core.Tr("IKEv2 Proposal 头越界", "IKEv2 Proposal header out of bounds"))
		}
		last := data[off]
		pLen := int(binary.BigEndian.Uint16(data[off+2 : off+4]))
		if pLen < 8 || off+pLen > len(data) {
			return nil, fmt.Errorf(core.Tr("IKEv2 Proposal 长度非法: %d", "Invalid IKEv2 Proposal length: %d"), pLen)
		}
		pNum := data[off+4]
		protoID := data[off+5]
		spiSize := int(data[off+6])
		numTr := int(data[off+7])
		if 8+spiSize > pLen {
			return nil, errors.New(core.Tr("IKEv2 Proposal SPI 越界", "IKEv2 Proposal SPI out of bounds"))
		}
		spi := append([]byte(nil), data[off+8:off+8+spiSize]...)
		pr := V2Proposal{Num: pNum, ProtoID: protoID, SPI: spi}
		tOff := off + 8 + spiSize
		tEnd := off + pLen
		for j := 0; j < numTr; j++ {
			if tOff+8 > tEnd {
				return nil, errors.New(core.Tr("IKEv2 Transform 头越界", "IKEv2 Transform header out of bounds"))
			}
			tLen := int(binary.BigEndian.Uint16(data[tOff+2 : tOff+4]))
			if tLen < 8 || tOff+tLen > tEnd {
				return nil, errors.New(core.Tr("IKEv2 Transform 长度非法", "Invalid IKEv2 Transform length"))
			}
			tr := V2Transform{
				Type: data[tOff+4],
				ID:   binary.BigEndian.Uint16(data[tOff+6 : tOff+8]),
			}
			aOff := tOff + 8
			for aOff < tOff+tLen {
				if aOff+4 > tOff+tLen {
					return nil, errors.New(core.Tr("IKEv2 Transform Attribute 越界", "IKEv2 Transform Attribute out of bounds"))
				}
				rawType := binary.BigEndian.Uint16(data[aOff : aOff+2])
				af := (rawType & 0x8000) != 0
				aType := rawType & 0x7FFF
				if af {
					tr.Attrs = append(tr.Attrs, V2Attribute{Type: aType, AF: true, Value: binary.BigEndian.Uint16(data[aOff+2 : aOff+4])})
					aOff += 4
				} else {
					aLen := int(binary.BigEndian.Uint16(data[aOff+2 : aOff+4]))
					if aOff+4+aLen > tOff+tLen {
						return nil, errors.New(core.Tr("IKEv2 TLV Attribute 越界", "IKEv2 TLV Attribute out of bounds"))
					}
					tr.Attrs = append(tr.Attrs, V2Attribute{Type: aType, AF: false, RawVal: append([]byte(nil), data[aOff+4:aOff+4+aLen]...)})
					aOff += 4 + aLen
				}
			}
			pr.Transforms = append(pr.Transforms, tr)
			tOff += tLen
		}
		out = append(out, pr)
		off += pLen
		if last == 0 {
			break
		}
	}
	return out, nil
}

func MakeKeyLenAttr(bits int) []V2Attribute {
	return []V2Attribute{{Type: TAttrKeyLength, AF: true, Value: uint16(bits)}}
}

// --- KE, ID, AUTH, Notify, Delete, TS ---

func EncodeV2KE(method uint16, pub []byte) []byte {
	out := make([]byte, 4+len(pub))
	binary.BigEndian.PutUint16(out[0:2], method)
	copy(out[4:], pub)
	return out
}

func DecodeV2KE(data []byte) (method uint16, pub []byte, err error) {
	if len(data) < 4 {
		return 0, nil, errors.New(core.Tr("IKEv2 KE 载荷过短", "IKEv2 KE payload too short"))
	}
	return binary.BigEndian.Uint16(data[0:2]), append([]byte(nil), data[4:]...), nil
}

func EncodeV2ID(id V2ID) []byte { return id.Body() }

func DecodeV2ID(data []byte) (V2ID, error) {
	if len(data) < 4 {
		return V2ID{}, errors.New(core.Tr("IKEv2 ID 载荷过短", "IKEv2 ID payload too short"))
	}
	var id V2ID
	id.Type = data[0]
	copy(id.Reserved[:], data[1:4])
	id.Data = append([]byte(nil), data[4:]...)
	return id, nil
}

func ParseV2IDString(s string) V2ID {
	s = strings.TrimSpace(s)
	if s == "" {
		return V2ID{Type: IDFQDN, Data: []byte("protosim.local")}
	}
	if ip := net.ParseIP(s); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return V2ID{Type: IDIPv4Addr, Data: append([]byte(nil), v4...)}
		}
		return V2ID{Type: IDIPv6Addr, Data: append([]byte(nil), ip.To16()...)}
	}
	if strings.Contains(s, "@") {
		return V2ID{Type: IDRFC822Addr, Data: []byte(s)}
	}
	return V2ID{Type: IDFQDN, Data: []byte(s)}
}

func FormatV2ID(id V2ID) string {
	switch id.Type {
	case IDIPv4Addr:
		if len(id.Data) == 4 {
			return net.IP(id.Data).String()
		}
	case IDIPv6Addr:
		if len(id.Data) == 16 {
			return net.IP(id.Data).String()
		}
	case IDFQDN, IDRFC822Addr, IDKeyID:
		return string(id.Data)
	}
	return fmt.Sprintf("type=%d:%X", id.Type, id.Data)
}

func EncodeV2Auth(method byte, data []byte) []byte {
	out := make([]byte, 4+len(data))
	out[0] = method
	copy(out[4:], data)
	return out
}

func DecodeV2Auth(data []byte) (V2Auth, error) {
	if len(data) < 4 {
		return V2Auth{}, errors.New(core.Tr("IKEv2 AUTH 载荷过短", "IKEv2 AUTH payload too short"))
	}
	return V2Auth{Method: data[0], Data: append([]byte(nil), data[4:]...)}, nil
}

func EncodeV2Notify(n V2Notify) []byte {
	out := make([]byte, 4+len(n.SPI)+len(n.Data))
	out[0] = n.ProtoID
	out[1] = byte(len(n.SPI))
	binary.BigEndian.PutUint16(out[2:4], n.Type)
	copy(out[4:], n.SPI)
	copy(out[4+len(n.SPI):], n.Data)
	return out
}

func DecodeV2Notify(data []byte) (V2Notify, error) {
	if len(data) < 4 {
		return V2Notify{}, errors.New(core.Tr("IKEv2 Notify 载荷过短", "IKEv2 Notify payload too short"))
	}
	spiSize := int(data[1])
	if 4+spiSize > len(data) {
		return V2Notify{}, errors.New(core.Tr("IKEv2 Notify SPI 越界", "IKEv2 Notify SPI out of bounds"))
	}
	return V2Notify{
		ProtoID: data[0],
		SPISize: data[1],
		Type:    binary.BigEndian.Uint16(data[2:4]),
		SPI:     append([]byte(nil), data[4:4+spiSize]...),
		Data:    append([]byte(nil), data[4+spiSize:]...),
	}, nil
}

func EncodeV2Delete(d V2Delete) []byte {
	spiSize := 0
	if len(d.SPIs) > 0 {
		spiSize = len(d.SPIs[0])
	}
	out := make([]byte, 4+len(d.SPIs)*spiSize)
	out[0] = d.ProtoID
	out[1] = byte(spiSize)
	binary.BigEndian.PutUint16(out[2:4], uint16(len(d.SPIs)))
	for i, s := range d.SPIs {
		copy(out[4+i*spiSize:], s)
	}
	return out
}

func DecodeV2Delete(data []byte) (V2Delete, error) {
	if len(data) < 4 {
		return V2Delete{}, errors.New(core.Tr("IKEv2 Delete 载荷过短", "IKEv2 Delete payload too short"))
	}
	spiSize := int(data[1])
	n := int(binary.BigEndian.Uint16(data[2:4]))
	if 4+spiSize*n > len(data) {
		return V2Delete{}, errors.New(core.Tr("IKEv2 Delete SPI 越界", "IKEv2 Delete SPI out of bounds"))
	}
	d := V2Delete{ProtoID: data[0], SPISize: data[1]}
	for i := 0; i < n; i++ {
		d.SPIs = append(d.SPIs, append([]byte(nil), data[4+i*spiSize:4+(i+1)*spiSize]...))
	}
	return d, nil
}

func EncodeV2TS(list []V2TrafficSelector) []byte {
	out := make([]byte, 4)
	out[0] = byte(len(list))
	for _, ts := range list {
		if ts.Type == TSIPv6Range || (ts.Type == 0 && ts.StartAddr.To4() == nil) {
			var b [40]byte
			b[0] = TSIPv6Range
			b[1] = ts.IPProto
			binary.BigEndian.PutUint16(b[2:4], 40)
			binary.BigEndian.PutUint16(b[4:6], ts.StartPort)
			binary.BigEndian.PutUint16(b[6:8], ts.EndPort)
			copy(b[8:24], ts.StartAddr.To16())
			copy(b[24:40], ts.EndAddr.To16())
			out = append(out, b[:]...)
		} else {
			var b [16]byte
			b[0] = TSIPv4Range
			b[1] = ts.IPProto
			binary.BigEndian.PutUint16(b[2:4], 16)
			binary.BigEndian.PutUint16(b[4:6], ts.StartPort)
			binary.BigEndian.PutUint16(b[6:8], ts.EndPort)
			copy(b[8:12], ts.StartAddr.To4())
			copy(b[12:16], ts.EndAddr.To4())
			out = append(out, b[:]...)
		}
	}
	return out
}

func DecodeV2TS(data []byte) ([]V2TrafficSelector, error) {
	if len(data) < 4 {
		return nil, errors.New(core.Tr("IKEv2 TS 载荷过短", "IKEv2 TS payload too short"))
	}
	cnt := int(data[0])
	off := 4
	var out []V2TrafficSelector
	for i := 0; i < cnt; i++ {
		if off+8 > len(data) {
			return nil, errors.New(core.Tr("IKEv2 TS 条目越界", "IKEv2 TS entry out of bounds"))
		}
		typ := data[off]
		proto := data[off+1]
		sLen := int(binary.BigEndian.Uint16(data[off+2 : off+4]))
		sp := binary.BigEndian.Uint16(data[off+4 : off+6])
		ep := binary.BigEndian.Uint16(data[off+6 : off+8])
		if off+sLen > len(data) {
			return nil, errors.New(core.Tr("IKEv2 TS 长度非法", "Invalid IKEv2 TS length"))
		}
		ts := V2TrafficSelector{Type: typ, IPProto: proto, StartPort: sp, EndPort: ep}
		if typ == TSIPv4Range && sLen == 16 {
			ts.StartAddr = net.IPv4(data[off+8], data[off+9], data[off+10], data[off+11]).To4()
			ts.EndAddr = net.IPv4(data[off+12], data[off+13], data[off+14], data[off+15]).To4()
		} else if typ == TSIPv6Range && sLen == 40 {
			ts.StartAddr = append(net.IP(nil), data[off+8:off+24]...)
			ts.EndAddr = append(net.IP(nil), data[off+24:off+40]...)
		} else {
			return nil, fmt.Errorf(core.Tr("不支持的 IKEv2 TS 类型/长度: %d/%d", "Unsupported IKEv2 TS type/length: %d/%d"), typ, sLen)
		}
		out = append(out, ts)
		off += sLen
	}
	return out, nil
}

// --- IKEv2 SK (46) & SKF (53) Encryption / Decryption (RFC 7296 §3.14, RFC 5282, RFC 7383) ---

// SealV2Encrypted encrypts inner payloads into a complete IKEv2 message ending with SK (or SKF).
// unenc are optional unencrypted payloads placed BEFORE SK (e.g. PS payload for RFC 8019 IKE_AUTH).
func SealV2Encrypted(h V2Header, unenc []V2Payload, innerNext byte, innerPlain []byte, encr EncrSpec, encKeyMat []byte, integ IntegSpec, intKey []byte, fragNum, fragTotal uint16) ([]byte, error) {
	isFrag := fragTotal > 0
	skType := V2PayloadSK
	skPrefixLen := 0
	if isFrag {
		skType = V2PayloadSKF
		skPrefixLen = 4
	}
	iv := make([]byte, encr.IVLen)
	if encr.IVLen > 0 {
		if _, err := rand.Read(iv); err != nil {
			return nil, err
		}
	}
	// Build plaintext = innerPlain || Padding || PadLen
	var padLen int
	if !encr.AEAD && encr.BlockSize > 1 {
		rem := (len(innerPlain) + 1) % encr.BlockSize
		if rem != 0 {
			padLen = encr.BlockSize - rem
		}
	}
	pt := make([]byte, len(innerPlain)+padLen+1)
	copy(pt, innerPlain)
	pt[len(pt)-1] = byte(padLen)

	skNext := innerNext
	if isFrag && fragNum > 1 {
		skNext = V2PayloadNone // RFC 7383 §2.5: FragNum > 1 MUST set NextPayload = 0
	}

	firstUnenc, unencBytes := EncodeV2Payloads(unenc)
	// Fix last unencrypted payload's NextPayload to point to skType.
	if len(unenc) == 0 {
		firstUnenc = skType
	} else {
		// Patch NextPayload of the last payload inside unencBytes.
		off := 0
		for i := 0; i < len(unenc)-1; i++ {
			off += GenHdrLen + len(unenc[i].Data)
		}
		unencBytes[off] = skType
	}

	h.NextPayload = firstUnenc
	h.MjVer = 2
	h.MnVer = 0

	if encr.AEAD {
		skLen := GenHdrLen + skPrefixLen + len(iv) + len(pt) + encr.TagLen
		h.Length = uint32(HeaderLen + len(unencBytes) + skLen)
		hdrBytes := EncodeV2Header(h)
		var skHdr []byte
		skHdr = make([]byte, GenHdrLen+skPrefixLen)
		skHdr[0] = skNext
		binary.BigEndian.PutUint16(skHdr[2:4], uint16(skLen))
		if isFrag {
			binary.BigEndian.PutUint16(skHdr[4:6], fragNum)
			binary.BigEndian.PutUint16(skHdr[6:8], fragTotal)
		}
		// RFC 5282 §5.1 / RFC 7383 §2.5: AAD = IKE Hdr || Unenc || SK(F) Header (incl. FragNum/Total)
		aad := make([]byte, 0, len(hdrBytes)+len(unencBytes)+len(skHdr))
		aad = append(aad, hdrBytes...)
		aad = append(aad, unencBytes...)
		aad = append(aad, skHdr...)

		ct, err := AEADSeal(encr, encKeyMat, iv, pt, aad)
		if err != nil {
			return nil, err
		}
		out := make([]byte, 0, int(h.Length))
		out = append(out, aad...)
		out = append(out, iv...)
		out = append(out, ct...)
		return out, nil
	}

	// Non-AEAD ENC + INTEG
	ct, err := EncryptRaw(encr, encKeyMat, iv, pt)
	if err != nil {
		return nil, err
	}
	skLen := GenHdrLen + skPrefixLen + len(iv) + len(ct) + integ.TagLen
	h.Length = uint32(HeaderLen + len(unencBytes) + skLen)
	hdrBytes := EncodeV2Header(h)
	skHdr := make([]byte, GenHdrLen+skPrefixLen)
	skHdr[0] = skNext
	binary.BigEndian.PutUint16(skHdr[2:4], uint16(skLen))
	if isFrag {
		binary.BigEndian.PutUint16(skHdr[4:6], fragNum)
		binary.BigEndian.PutUint16(skHdr[6:8], fragTotal)
	}
	msgNoICV := make([]byte, 0, int(h.Length))
	msgNoICV = append(msgNoICV, hdrBytes...)
	msgNoICV = append(msgNoICV, unencBytes...)
	msgNoICV = append(msgNoICV, skHdr...)
	msgNoICV = append(msgNoICV, iv...)
	msgNoICV = append(msgNoICV, ct...)
	icv, err := ComputeInteg(integ, intKey, msgNoICV)
	if err != nil {
		return nil, err
	}
	return append(msgNoICV, icv...), nil
}

// OpenV2Encrypted verifies & decrypts the trailing SK (46) or SKF (53) payload of raw.
// Returns innerNext, innerPlain, unencPayloads, isFrag, fragNum, fragTotal, err.
func OpenV2Encrypted(raw []byte, encr EncrSpec, encKeyMat []byte, integ IntegSpec, intKey []byte) (innerNext byte, innerPlain []byte, unenc []V2Payload, isFrag bool, fragNum, fragTotal uint16, err error) {
	h, err := DecodeV2Header(raw)
	if err != nil {
		return 0, nil, nil, false, 0, 0, err
	}
	body := raw[HeaderLen:h.Length]
	// Walk unencrypted payloads until SK or SKF.
	cur := h.NextPayload
	off := 0
	for cur != V2PayloadNone && cur != V2PayloadSK && cur != V2PayloadSKF {
		if off+GenHdrLen > len(body) {
			return 0, nil, nil, false, 0, 0, errors.New(core.Tr("未加密载荷头越界", "Unencrypted payload header out of bounds"))
		}
		next := body[off]
		crit := (body[off+1] & 0x80) != 0
		plen := int(binary.BigEndian.Uint16(body[off+2 : off+4]))
		if plen < GenHdrLen || off+plen > len(body) {
			return 0, nil, nil, false, 0, 0, errors.New(core.Tr("未加密载荷长度越界", "Unencrypted payload length out of bounds"))
		}
		unenc = append(unenc, V2Payload{Type: cur, Critical: crit, Data: append([]byte(nil), body[off+GenHdrLen:off+plen]...)})
		off += plen
		cur = next
	}
	if cur != V2PayloadSK && cur != V2PayloadSKF {
		return 0, nil, unenc, false, 0, 0, errors.New(core.Tr("报文不含 SK/SKF 加密载荷", "Message does not contain SK/SKF encrypted payload"))
	}
	skStart := HeaderLen + off
	if skStart+GenHdrLen > int(h.Length) {
		return 0, nil, unenc, false, 0, 0, errors.New(core.Tr("SK/SKF 载荷头越界", "SK/SKF payload header out of bounds"))
	}
	skNext := raw[skStart]
	skLen := int(binary.BigEndian.Uint16(raw[skStart+2 : skStart+4]))
	if skStart+skLen != int(h.Length) {
		return 0, nil, unenc, false, 0, 0, errors.New(core.Tr("SK/SKF 必须为最后一个载荷", "SK/SKF must be the last payload"))
	}
	prefixLen := 0
	if cur == V2PayloadSKF {
		isFrag = true
		prefixLen = 4
		if skLen < GenHdrLen+4 {
			return 0, nil, unenc, true, 0, 0, errors.New(core.Tr("SKF 载荷过短", "SKF payload too short"))
		}
		fragNum = binary.BigEndian.Uint16(raw[skStart+4 : skStart+6])
		fragTotal = binary.BigEndian.Uint16(raw[skStart+6 : skStart+8])
		if fragNum == 0 || fragTotal == 0 || fragNum > fragTotal {
			return 0, nil, unenc, true, fragNum, fragTotal, errors.New(core.Tr("SKF 分片编号非法", "Invalid SKF fragment number"))
		}
	}
	ivStart := skStart + GenHdrLen + prefixLen
	if ivStart+encr.IVLen > int(h.Length) {
		return 0, nil, unenc, isFrag, fragNum, fragTotal, errors.New(core.Tr("SK IV 越界", "SK IV out of bounds"))
	}
	iv := raw[ivStart : ivStart+encr.IVLen]
	ctStart := ivStart + encr.IVLen

	var pt []byte
	if encr.AEAD {
		aad := raw[:ivStart]
		ct := raw[ctStart:h.Length]
		pt, err = AEADOpen(encr, encKeyMat, iv, ct, aad)
		if err != nil {
			return 0, nil, unenc, isFrag, fragNum, fragTotal, fmt.Errorf(core.Tr("AEAD 验签/解密失败: %w", "AEAD verify/decrypt failed: %w"), err)
		}
	} else {
		if int(h.Length)-ctStart < integ.TagLen {
			return 0, nil, unenc, isFrag, fragNum, fragTotal, errors.New(core.Tr("SK 密文短于 ICV", "SK ciphertext shorter than ICV"))
		}
		icvStart := int(h.Length) - integ.TagLen
		wantICV, ierr := ComputeInteg(integ, intKey, raw[:icvStart])
		if ierr != nil {
			return 0, nil, unenc, isFrag, fragNum, fragTotal, ierr
		}
		if !ctEqual(wantICV, raw[icvStart:h.Length]) {
			return 0, nil, unenc, isFrag, fragNum, fragTotal, errors.New(core.Tr("SK 完整性校验 (ICV) 失败", "SK integrity check (ICV) failed"))
		}
		pt, err = DecryptRaw(encr, encKeyMat, iv, raw[ctStart:icvStart])
		if err != nil {
			return 0, nil, unenc, isFrag, fragNum, fragTotal, err
		}
	}
	if len(pt) == 0 {
		return 0, nil, unenc, isFrag, fragNum, fragTotal, errors.New(core.Tr("SK 明文为空，缺少 Pad Length", "SK plaintext empty, missing Pad Length"))
	}
	padLen := int(pt[len(pt)-1])
	if padLen+1 > len(pt) {
		return 0, nil, unenc, isFrag, fragNum, fragTotal, fmt.Errorf(core.Tr("SK Pad Length 非法: %d (pt=%d)", "Invalid SK Pad Length: %d (pt=%d)"), padLen, len(pt))
	}
	return skNext, append([]byte(nil), pt[:len(pt)-1-padLen]...), unenc, isFrag, fragNum, fragTotal, nil
}

// SealV2MaybeFragmented splits plain payloads across SKF fragments per RFC 7383 when exceeding maxFragBytes.
func SealV2MaybeFragmented(h V2Header, unenc []V2Payload, inner []V2Payload, encr EncrSpec, encKeyMat []byte, integ IntegSpec, intKey []byte, enableFrag bool, maxFragPayload int) ([][]byte, error) {
	first, plain := EncodeV2Payloads(inner)
	if !enableFrag || maxFragPayload <= 0 {
		msg, err := SealV2Encrypted(h, unenc, first, plain, encr, encKeyMat, integ, intKey, 0, 0)
		if err != nil {
			return nil, err
		}
		return [][]byte{msg}, nil
	}
	// Estimate overhead; only fragment if serialized SK message exceeds maxFragPayload.
	overhead := HeaderLen + GenHdrLen + encr.IVLen + encr.TagLen + integ.TagLen + encr.BlockSize + 4
	if overhead+len(plain) <= maxFragPayload {
		msg, err := SealV2Encrypted(h, unenc, first, plain, encr, encKeyMat, integ, intKey, 0, 0)
		if err != nil {
			return nil, err
		}
		return [][]byte{msg}, nil
	}
	chunkSize := maxFragPayload - overhead - 4 // 4B SKF FragNum+Total
	if chunkSize < 64 {
		chunkSize = 64
	}
	total := (len(plain) + chunkSize - 1) / chunkSize
	if total < 1 {
		total = 1
	}
	var out [][]byte
	for i := 0; i < total; i++ {
		s := i * chunkSize
		e := s + chunkSize
		if e > len(plain) {
			e = len(plain)
		}
		var fragUnenc []V2Payload
		if i == 0 {
			fragUnenc = unenc // RFC 7383 §2.5.3: unencrypted payloads only in Frag 1
		}
		f, err := SealV2Encrypted(h, fragUnenc, first, plain[s:e], encr, encKeyMat, integ, intKey, uint16(i+1), uint16(total))
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, nil
}

func ctEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := range a {
		v |= a[i] ^ b[i]
	}
	return v == 0
}
