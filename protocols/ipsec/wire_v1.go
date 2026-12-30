package ipsec

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"net"

	"protosim/core"
)

type V1Header struct {
	CKYI        [8]byte
	CKYR        [8]byte
	NextPayload byte
	MjVer       byte
	MnVer       byte
	ExchType    byte
	Flags       byte
	MsgID       uint32
	Length      uint32
}

type V1Payload struct {
	Type byte
	Data []byte
}

type V1Message struct {
	Header   V1Header
	Payloads []V1Payload
}

type V1Attribute struct {
	Type   uint16
	AF     bool // true=TV (B), false=TLV (V)
	Value  uint16
	RawVal []byte
}

type V1Transform struct {
	Num   byte
	ID    byte
	Attrs []V1Attribute
}

func (t V1Transform) GetUint(attrType uint16) (uint32, bool) {
	for _, a := range t.Attrs {
		if a.Type == attrType {
			if a.AF {
				return uint32(a.Value), true
			}
			var v uint32
			for _, b := range a.RawVal {
				v = (v << 8) | uint32(b)
			}
			return v, true
		}
	}
	return 0, false
}

type V1Proposal struct {
	Num        byte
	ProtoID    byte
	SPI        []byte
	Transforms []V1Transform
}

type V1SA struct {
	DOI       uint32
	Situation uint32
	Proposals []V1Proposal
}

type V1ID struct {
	Type    byte
	ProtoID byte
	Port    uint16
	Data    []byte
}

func (id V1ID) Body() []byte {
	out := make([]byte, 4+len(id.Data))
	out[0] = id.Type
	out[1] = id.ProtoID
	binary.BigEndian.PutUint16(out[2:4], id.Port)
	copy(out[4:], id.Data)
	return out
}

type V1Notify struct {
	DOI     uint32
	ProtoID byte
	Type    uint16
	SPI     []byte
	Data    []byte
}

type V1Delete struct {
	DOI     uint32
	ProtoID byte
	SPIs    [][]byte
}

func EncodeV1Header(h V1Header) []byte {
	buf := make([]byte, HeaderLen)
	copy(buf[0:8], h.CKYI[:])
	copy(buf[8:16], h.CKYR[:])
	buf[16] = h.NextPayload
	buf[17] = 0x10 // MjVer=1, MnVer=0
	buf[18] = h.ExchType
	buf[19] = h.Flags
	binary.BigEndian.PutUint32(buf[20:24], h.MsgID)
	binary.BigEndian.PutUint32(buf[24:28], h.Length)
	return buf
}

func DecodeV1Header(raw []byte) (V1Header, error) {
	if len(raw) < HeaderLen {
		return V1Header{}, fmt.Errorf(core.Tr("ISAKMP 报文头过短: %dB", "ISAKMP header too short: %dB"), len(raw))
	}
	var h V1Header
	copy(h.CKYI[:], raw[0:8])
	copy(h.CKYR[:], raw[8:16])
	h.NextPayload = raw[16]
	h.MjVer = raw[17] >> 4
	h.MnVer = raw[17] & 0x0F
	h.ExchType = raw[18]
	h.Flags = raw[19]
	h.MsgID = binary.BigEndian.Uint32(raw[20:24])
	h.Length = binary.BigEndian.Uint32(raw[24:28])
	if h.Length < HeaderLen || int(h.Length) > len(raw) {
		return h, fmt.Errorf(core.Tr("ISAKMP Length 字段非法: 声明 %dB, 实际 %dB", "Invalid ISAKMP Length field: declared %dB, actual %dB"), h.Length, len(raw))
	}
	return h, nil
}

func EncodeV1Payloads(ps []V1Payload) (first byte, body []byte) {
	if len(ps) == 0 {
		return V1PayloadNone, nil
	}
	first = ps[0].Type
	for i, p := range ps {
		next := V1PayloadNone
		if i+1 < len(ps) {
			next = ps[i+1].Type
		}
		var gh [GenHdrLen]byte
		gh[0] = next
		binary.BigEndian.PutUint16(gh[2:4], uint16(GenHdrLen+len(p.Data)))
		body = append(body, gh[:]...)
		body = append(body, p.Data...)
	}
	return first, body
}

func DecodeV1Payloads(first byte, body []byte) ([]V1Payload, error) {
	var out []V1Payload
	cur := first
	off := 0
	for cur != V1PayloadNone {
		if off+GenHdrLen > len(body) {
			return out, fmt.Errorf(core.Tr("ISAKMP 载荷 %s 头越界", "ISAKMP payload %s header out of bounds"), V1PayloadName(cur))
		}
		next := body[off]
		plen := int(binary.BigEndian.Uint16(body[off+2 : off+4]))
		if plen < GenHdrLen || off+plen > len(body) {
			return out, fmt.Errorf(core.Tr("ISAKMP 载荷 %s 长度非法: %d", "ISAKMP payload %s invalid length: %d"), V1PayloadName(cur), plen)
		}
		out = append(out, V1Payload{Type: cur, Data: append([]byte(nil), body[off+GenHdrLen:off+plen]...)})
		off += plen
		cur = next
	}
	return out, nil
}

func EncodeV1Message(h V1Header, ps []V1Payload) []byte {
	first, body := EncodeV1Payloads(ps)
	h.NextPayload = first
	h.MjVer, h.MnVer = 1, 0
	h.Length = uint32(HeaderLen + len(body))
	return append(EncodeV1Header(h), body...)
}

func DecodeV1Message(raw []byte) (*V1Message, error) {
	h, err := DecodeV1Header(raw)
	if err != nil {
		return nil, err
	}
	ps, err := DecodeV1Payloads(h.NextPayload, raw[HeaderLen:h.Length])
	if err != nil {
		return &V1Message{Header: h, Payloads: ps}, err
	}
	return &V1Message{Header: h, Payloads: ps}, nil
}

func (m *V1Message) Find(pt byte) (V1Payload, bool) {
	for _, p := range m.Payloads {
		if p.Type == pt {
			return p, true
		}
	}
	return V1Payload{}, false
}

func (m *V1Message) FindAll(pt byte) []V1Payload {
	var out []V1Payload
	for _, p := range m.Payloads {
		if p.Type == pt {
			out = append(out, p)
		}
	}
	return out
}

// SealV1Encrypted encrypts body with CBC using RFC 2409 App B zero padding.
// Returns wire message AND nextIV (last ciphertext block) for Phase 1 / Phase 2 IV chaining.
func SealV1Encrypted(h V1Header, ps []V1Payload, encr EncrSpec, ka, iv []byte) (wire []byte, nextIV []byte, err error) {
	blk, err := newBlockCipher(encr, ka)
	if err != nil {
		return nil, nil, err
	}
	bs := blk.BlockSize()
	if len(iv) != bs {
		return nil, nil, fmt.Errorf(core.Tr("IKEv1 IV 长度错误: got %d, want %d", "IKEv1 invalid IV length: got %d, want %d"), len(iv), bs)
	}
	first, plain := EncodeV1Payloads(ps)
	padLen := 0
	if rem := len(plain) % bs; rem != 0 {
		padLen = bs - rem
	}
	padded := make([]byte, len(plain)+padLen)
	copy(padded, plain) // RFC 2409 App B: zero-pad
	ct := make([]byte, len(padded))
	cipher.NewCBCEncrypter(blk, iv).CryptBlocks(ct, padded)

	h.NextPayload = first
	h.MjVer, h.MnVer = 1, 0
	h.Flags |= V1FlagEncryption
	h.Length = uint32(HeaderLen + len(ct))
	wire = append(EncodeV1Header(h), ct...)
	if len(ct) >= bs {
		nextIV = append([]byte(nil), ct[len(ct)-bs:]...)
	} else {
		nextIV = append([]byte(nil), iv...)
	}
	return wire, nextIV, nil
}

// OpenV1Encrypted decrypts an E=1 ISAKMP message and returns payloads + candidate nextIV (commit only after auth!).
func OpenV1Encrypted(raw []byte, encr EncrSpec, ka, iv []byte) (msg *V1Message, nextIV []byte, err error) {
	h, err := DecodeV1Header(raw)
	if err != nil {
		return nil, nil, err
	}
	if h.Flags&V1FlagEncryption == 0 {
		return nil, nil, errors.New(core.Tr("ISAKMP 消息未置 E 加密标志", "ISAKMP message does not have E encryption flag set"))
	}
	blk, err := newBlockCipher(encr, ka)
	if err != nil {
		return nil, nil, err
	}
	bs := blk.BlockSize()
	ct := raw[HeaderLen:h.Length]
	if len(ct) == 0 || len(ct)%bs != 0 {
		return nil, nil, fmt.Errorf(core.Tr("ISAKMP 密文长度未对齐块长 %dB (%d)", "ISAKMP ciphertext length not aligned to block size %dB (%d)"), bs, len(ct))
	}
	if len(iv) != bs {
		return nil, nil, fmt.Errorf(core.Tr("IKEv1 IV 长度错误: got %d, want %d", "IKEv1 invalid IV length: got %d, want %d"), len(iv), bs)
	}
	pt := make([]byte, len(ct))
	cipher.NewCBCDecrypter(blk, iv).CryptBlocks(pt, ct)
	ps, err := DecodeV1Payloads(h.NextPayload, pt)
	if err != nil {
		return nil, nil, err
	}
	nextIV = append([]byte(nil), ct[len(ct)-bs:]...)
	return &V1Message{Header: h, Payloads: ps}, nextIV, nil
}

// RawAfterFirstPayload extracts the exact serialized unpadded bytes of payloads following the first payload (for QM HASH(1/2)).
func RawAfterFirstPayload(first byte, payloads []V1Payload) ([]byte, error) {
	if len(payloads) < 2 {
		return nil, nil
	}
	_, all := EncodeV1Payloads(payloads)
	firstLen := GenHdrLen + len(payloads[0].Data)
	if firstLen > len(all) {
		return nil, errors.New(core.Tr("载荷边界异常", "Payload boundary error"))
	}
	return all[firstLen:], nil
}

// EncodeV1SA encodes DOI=1, Situation=SIT_IDENTITY_ONLY SA body.
func EncodeV1SA(sa V1SA) []byte {
	var out [8]byte
	doi := sa.DOI
	if doi == 0 {
		doi = V1DOIIPsec
	}
	sit := sa.Situation
	if sit == 0 {
		sit = V1SitIdentityOnly
	}
	binary.BigEndian.PutUint32(out[0:4], doi)
	binary.BigEndian.PutUint32(out[4:8], sit)
	buf := append([]byte(nil), out[:]...)
	for i, pr := range sa.Proposals {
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
				th[0] = V1PayloadT
			}
			binary.BigEndian.PutUint16(th[2:4], uint16(8+len(aBuf)))
			th[4] = tr.Num
			th[5] = tr.ID
			tBuf = append(tBuf, th[:]...)
			tBuf = append(tBuf, aBuf...)
		}
		var ph [8]byte
		if i+1 < len(sa.Proposals) {
			ph[0] = V1PayloadP
		}
		binary.BigEndian.PutUint16(ph[2:4], uint16(8+len(pr.SPI)+len(tBuf)))
		ph[4] = pr.Num
		ph[5] = pr.ProtoID
		ph[6] = byte(len(pr.SPI))
		ph[7] = byte(len(pr.Transforms))
		buf = append(buf, ph[:]...)
		buf = append(buf, pr.SPI...)
		buf = append(buf, tBuf...)
	}
	return buf
}

func DecodeV1SA(data []byte) (V1SA, error) {
	if len(data) < 8 {
		return V1SA{}, errors.New(core.Tr("IKEv1 SA 载荷过短", "IKEv1 SA payload too short"))
	}
	sa := V1SA{
		DOI:       binary.BigEndian.Uint32(data[0:4]),
		Situation: binary.BigEndian.Uint32(data[4:8]),
	}
	off := 8
	for off+8 <= len(data) {
		nextP := data[off]
		pLen := int(binary.BigEndian.Uint16(data[off+2 : off+4]))
		if pLen < 8 || off+pLen > len(data) {
			return sa, errors.New(core.Tr("IKEv1 Proposal 长度非法", "Invalid IKEv1 Proposal length"))
		}
		spiLen := int(data[off+6])
		numTr := int(data[off+7])
		if 8+spiLen > pLen {
			return sa, errors.New(core.Tr("IKEv1 Proposal SPI 越界", "IKEv1 Proposal SPI out of bounds"))
		}
		pr := V1Proposal{
			Num:     data[off+4],
			ProtoID: data[off+5],
			SPI:     append([]byte(nil), data[off+8:off+8+spiLen]...),
		}
		tOff := off + 8 + spiLen
		tEnd := off + pLen
		for j := 0; j < numTr; j++ {
			if tOff+8 > tEnd {
				return sa, errors.New(core.Tr("IKEv1 Transform 头越界", "IKEv1 Transform header out of bounds"))
			}
			tLen := int(binary.BigEndian.Uint16(data[tOff+2 : tOff+4]))
			if tLen < 8 || tOff+tLen > tEnd {
				return sa, errors.New(core.Tr("IKEv1 Transform 长度非法", "Invalid IKEv1 Transform length"))
			}
			tr := V1Transform{Num: data[tOff+4], ID: data[tOff+5]}
			aOff := tOff + 8
			for aOff < tOff+tLen {
				if aOff+4 > tOff+tLen {
					return sa, errors.New(core.Tr("IKEv1 Attribute 越界", "IKEv1 Attribute out of bounds"))
				}
				rt := binary.BigEndian.Uint16(data[aOff : aOff+2])
				af := (rt & 0x8000) != 0
				at := rt & 0x7FFF
				if af {
					tr.Attrs = append(tr.Attrs, V1Attribute{Type: at, AF: true, Value: binary.BigEndian.Uint16(data[aOff+2 : aOff+4])})
					aOff += 4
				} else {
					al := int(binary.BigEndian.Uint16(data[aOff+2 : aOff+4]))
					if aOff+4+al > tOff+tLen {
						return sa, errors.New(core.Tr("IKEv1 TLV Attribute 越界", "IKEv1 TLV Attribute out of bounds"))
					}
					tr.Attrs = append(tr.Attrs, V1Attribute{Type: at, AF: false, RawVal: append([]byte(nil), data[aOff+4:aOff+4+al]...)})
					aOff += 4 + al
				}
			}
			pr.Transforms = append(pr.Transforms, tr)
			tOff += tLen
		}
		sa.Proposals = append(sa.Proposals, pr)
		off += pLen
		if nextP == 0 {
			break
		}
	}
	return sa, nil
}

func V1AttrTV(t, v uint16) V1Attribute {
	return V1Attribute{Type: t, AF: true, Value: v}
}

func V1AttrLife(typeAttr, durAttr uint16, seconds uint32) []V1Attribute {
	if seconds <= 0xFFFF {
		return []V1Attribute{V1AttrTV(typeAttr, V1LifeSeconds), V1AttrTV(durAttr, uint16(seconds))}
	}
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], seconds)
	return []V1Attribute{V1AttrTV(typeAttr, V1LifeSeconds), {Type: durAttr, AF: false, RawVal: b[:]}}
}

func DecodeV1ID(data []byte) (V1ID, error) {
	if len(data) < 4 {
		return V1ID{}, errors.New(core.Tr("IKEv1 ID 载荷过短", "IKEv1 ID payload too short"))
	}
	return V1ID{
		Type:    data[0],
		ProtoID: data[1],
		Port:    binary.BigEndian.Uint16(data[2:4]),
		Data:    append([]byte(nil), data[4:]...),
	}, nil
}

func EncodeV1Notify(n V1Notify) []byte {
	doi := n.DOI
	if doi == 0 {
		doi = V1DOIIPsec
	}
	out := make([]byte, 8+len(n.SPI)+len(n.Data))
	binary.BigEndian.PutUint32(out[0:4], doi)
	out[4] = n.ProtoID
	out[5] = byte(len(n.SPI))
	binary.BigEndian.PutUint16(out[6:8], n.Type)
	copy(out[8:], n.SPI)
	copy(out[8+len(n.SPI):], n.Data)
	return out
}

func DecodeV1Notify(data []byte) (V1Notify, error) {
	if len(data) < 8 {
		return V1Notify{}, errors.New(core.Tr("IKEv1 Notify 载荷过短", "IKEv1 Notify payload too short"))
	}
	spiLen := int(data[5])
	if 8+spiLen > len(data) {
		return V1Notify{}, errors.New(core.Tr("IKEv1 Notify SPI 越界", "IKEv1 Notify SPI out of bounds"))
	}
	return V1Notify{
		DOI:     binary.BigEndian.Uint32(data[0:4]),
		ProtoID: data[4],
		Type:    binary.BigEndian.Uint16(data[6:8]),
		SPI:     append([]byte(nil), data[8:8+spiLen]...),
		Data:    append([]byte(nil), data[8+spiLen:]...),
	}, nil
}

func EncodeV1Delete(d V1Delete) []byte {
	doi := d.DOI
	if doi == 0 {
		doi = V1DOIIPsec
	}
	spiLen := 0
	if len(d.SPIs) > 0 {
		spiLen = len(d.SPIs[0])
	}
	out := make([]byte, 8+len(d.SPIs)*spiLen)
	binary.BigEndian.PutUint32(out[0:4], doi)
	out[4] = d.ProtoID
	out[5] = byte(spiLen)
	binary.BigEndian.PutUint16(out[6:8], uint16(len(d.SPIs)))
	for i, s := range d.SPIs {
		copy(out[8+i*spiLen:], s)
	}
	return out
}

func DecodeV1Delete(data []byte) (V1Delete, error) {
	if len(data) < 8 {
		return V1Delete{}, errors.New(core.Tr("IKEv1 Delete 载荷过短", "IKEv1 Delete payload too short"))
	}
	spiLen := int(data[5])
	n := int(binary.BigEndian.Uint16(data[6:8]))
	if 8+spiLen*n > len(data) {
		return V1Delete{}, errors.New(core.Tr("IKEv1 Delete SPI 越界", "IKEv1 Delete SPI out of bounds"))
	}
	d := V1Delete{DOI: binary.BigEndian.Uint32(data[0:4]), ProtoID: data[4]}
	for i := 0; i < n; i++ {
		d.SPIs = append(d.SPIs, append([]byte(nil), data[8+i*spiLen:8+(i+1)*spiLen]...))
	}
	return d, nil
}

func EncodeV1NATOA(ip net.IP) []byte {
	if v4 := ip.To4(); v4 != nil {
		out := make([]byte, 8)
		out[0] = IDIPv4Addr
		copy(out[4:8], v4)
		return out
	}
	out := make([]byte, 20)
	out[0] = IDIPv6Addr
	copy(out[4:20], ip.To16())
	return out
}

func DecodeV1NATOA(data []byte) (net.IP, error) {
	if len(data) < 8 {
		return nil, errors.New(core.Tr("NAT-OA 过短", "NAT-OA payload too short"))
	}
	if data[0] == IDIPv4Addr && len(data) == 8 {
		return net.IPv4(data[4], data[5], data[6], data[7]).To4(), nil
	}
	if data[0] == IDIPv6Addr && len(data) == 20 {
		return append(net.IP(nil), data[4:20]...), nil
	}
	return nil, errors.New(core.Tr("NAT-OA 格式非法", "Invalid NAT-OA format"))
}

// ParseCIDRToV1ID encodes a CIDR (e.g. 10.0.1.0/24) or host IP into IKEv1 IDci/IDcr.
func ParseCIDRToV1ID(cidrOrIP string, proto byte, port uint16) V1ID {
	_, ipnet, err := net.ParseCIDR(cidrOrIP)
	if err == nil {
		if v4 := ipnet.IP.To4(); v4 != nil {
			mask := net.IP(ipnet.Mask).To4()
			return V1ID{Type: IDIPv4Subnet, ProtoID: proto, Port: port, Data: append(append([]byte(nil), v4...), mask...)}
		}
		return V1ID{Type: IDIPv6Subnet, ProtoID: proto, Port: port, Data: append(append([]byte(nil), ipnet.IP.To16()...), ipnet.Mask...)}
	}
	if ip := net.ParseIP(cidrOrIP); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return V1ID{Type: IDIPv4Addr, ProtoID: proto, Port: port, Data: append([]byte(nil), v4...)}
		}
		return V1ID{Type: IDIPv6Addr, ProtoID: proto, Port: port, Data: append([]byte(nil), ip.To16()...)}
	}
	return V1ID{Type: IDIPv4Subnet, ProtoID: proto, Port: port, Data: []byte{0, 0, 0, 0, 0, 0, 0, 0}}
}

func V1IDToV2TS(id V1ID) V2TrafficSelector {
	ts := V2TrafficSelector{Type: TSIPv4Range, IPProto: id.ProtoID, StartPort: 0, EndPort: 65535}
	if id.Port != 0 {
		ts.StartPort, ts.EndPort = id.Port, id.Port
	}
	switch id.Type {
	case IDIPv4Addr:
		if len(id.Data) == 4 {
			ip := net.IPv4(id.Data[0], id.Data[1], id.Data[2], id.Data[3]).To4()
			ts.StartAddr, ts.EndAddr = ip, ip
		}
	case IDIPv4Subnet:
		if len(id.Data) == 8 {
			s, e := subnetToRange4(id.Data[0:4], id.Data[4:8])
			ts.StartAddr, ts.EndAddr = s, e
		}
	case IDIPv4Range:
		if len(id.Data) == 8 {
			ts.StartAddr = net.IPv4(id.Data[0], id.Data[1], id.Data[2], id.Data[3]).To4()
			ts.EndAddr = net.IPv4(id.Data[4], id.Data[5], id.Data[6], id.Data[7]).To4()
		}
	case IDIPv6Addr:
		if len(id.Data) == 16 {
			ts.Type = TSIPv6Range
			ip := append(net.IP(nil), id.Data...)
			ts.StartAddr, ts.EndAddr = ip, ip
		}
	case IDIPv6Subnet:
		if len(id.Data) == 32 {
			ts.Type = TSIPv6Range
			s, e := subnetToRange16(id.Data[0:16], id.Data[16:32])
			ts.StartAddr, ts.EndAddr = s, e
		}
	default:
		ts.StartAddr = net.IPv4(0, 0, 0, 0).To4()
		ts.EndAddr = net.IPv4(255, 255, 255, 255).To4()
	}
	return ts
}

func subnetToRange4(ip, mask []byte) (net.IP, net.IP) {
	s := net.IPv4(ip[0]&mask[0], ip[1]&mask[1], ip[2]&mask[2], ip[3]&mask[3]).To4()
	e := net.IPv4(s[0]|^mask[0], s[1]|^mask[1], s[2]|^mask[2], s[3]|^mask[3]).To4()
	return s, e
}

func subnetToRange16(ip, mask []byte) (net.IP, net.IP) {
	s := make(net.IP, 16)
	e := make(net.IP, 16)
	for i := 0; i < 16; i++ {
		s[i] = ip[i] & mask[i]
		e[i] = s[i] | ^mask[i]
	}
	return s, e
}
