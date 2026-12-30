package ipsec

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"

	"protosim/core"
)

// DescribeIPsecFields decodes any IPsec wire frame (IKETCP, Non-ESP marker, Keepalive,
// ESP, AH, IKEv2 incl. SK/SKF, IKEv1/ISAKMP, or truncated/invalid frames) into non-empty Fields.
func DescribeIPsecFields(raw []byte) []core.FieldDetail {
	if len(raw) == 0 {
		return []core.FieldDetail{{Name: "Empty", Raw: "", Value: core.Tr("空报文", "Empty packet")}}
	}
	// RFC 9329 IKETCP 6-byte magic stream prefix
	if len(raw) == 6 && string(raw) == TCPMagicText {
		return []core.FieldDetail{
			{Name: "RFC 9329 Magic", Raw: strings.ToUpper(hex.EncodeToString(raw)), Value: core.Tr(`"IKETCP" (TCP 封装流起始标识)`, `"IKETCP" (TCP encapsulation stream prefix)`)},
		}
	}
	// RFC 3948 1-byte NAT-Keepalive
	if len(raw) == 1 && raw[0] == 0xFF {
		return []core.FieldDetail{
			{Name: "NAT-Keepalive", Raw: "FF", Value: core.Tr("RFC 3948 单字节保活 (1B)", "RFC 3948 1-byte keepalive (1B)")},
		}
	}

	var fs []core.FieldDetail
	data := raw

	// Strip optional RFC 9329 2B length header if it matches exact total length.
	if len(data) >= 2 {
		decl := int(binary.BigEndian.Uint16(data[0:2]))
		if decl == len(data) && decl >= 2 && !(len(data) >= HeaderLen && (data[17]>>4 == 1 || data[17]>>4 == 2)) {
			fs = append(fs, core.FieldDetail{
				Name:  "TCP Length (RFC 9329)",
				Raw:   fmt.Sprintf("%04X", decl),
				Value: fmt.Sprintf(core.Tr("%d B (含自身 2B)", "%d B (incl. 2B header)"), decl),
			})
			data = data[2:]
			if len(data) == 0 {
				return append(fs, core.FieldDetail{Name: "Empty Frame", Raw: "", Value: core.Tr("Length=2 空帧（静默忽略）", "Length=2 empty frame (silently ignored)")})
			}
			if len(data) == 1 && data[0] == 0xFF {
				return append(fs, core.FieldDetail{Name: "NAT-Keepalive", Raw: "FF", Value: core.Tr("TCP 封装下忽略", "Ignored under TCP encapsulation")})
			}
		}
	}

	// Non-ESP marker (4 zero bytes) before IKE
	if len(data) >= 4 && data[0] == 0 && data[1] == 0 && data[2] == 0 && data[3] == 0 {
		fs = append(fs, core.FieldDetail{Name: "Non-ESP Marker", Raw: "00000000", Value: core.Tr("RFC 3948/9329 IKE 指示头 (4B)", "RFC 3948/9329 IKE marker (4B)")})
		data = data[4:]
	}

	if len(data) < HeaderLen {
		// Might be an ESP packet (SPI != 0, >= 8B)
		if len(data) >= 8 {
			spi := binary.BigEndian.Uint32(data[0:4])
			seq := binary.BigEndian.Uint32(data[4:8])
			return append(fs,
				core.FieldDetail{Name: "ESP SPI", Raw: fmt.Sprintf("%08X", spi), Value: fmt.Sprintf("0x%08X", spi)},
				core.FieldDetail{Name: "ESP SeqNum (low 32b)", Raw: fmt.Sprintf("%08X", seq), Value: fmt.Sprintf("%d", seq)},
				core.FieldDetail{Name: "ESP Payload+ICV", Raw: fmt.Sprintf("%d B", len(data)-8), Value: core.Tr("密文与完整性校验值", "Ciphertext and ICV")},
			)
		}
		return append(fs, core.FieldDetail{Name: "Short Frame", Raw: strings.ToUpper(hex.EncodeToString(data)), Value: fmt.Sprintf(core.Tr("%d B (不足 28B IKE 头)", "%d B (shorter than 28B IKE header)"), len(data))})
	}

	ver := data[17] >> 4
	if ver == 2 {
		return append(fs, describeV2(data)...)
	}
	if ver == 1 {
		return append(fs, describeV1(data)...)
	}
	// IPv4 packet starting with AH? Check SPI fallback for ESP (most ESP frames are >= 28B!).
	if data[0]>>4 == 4 && len(data) >= 32 && data[9] == IPProtoAH {
		ihl := int(data[0]&0x0F) * 4
		if len(data) >= ihl+12 {
			return append(fs,
				core.FieldDetail{Name: "IPv4 + AH (Proto 51)", Raw: fmt.Sprintf("IHL=%d", ihl), Value: fmt.Sprintf("NextHdr=%d PayLen=%d", data[ihl], data[ihl+1])},
				core.FieldDetail{Name: "AH SPI", Raw: fmt.Sprintf("%08X", binary.BigEndian.Uint32(data[ihl+4:ihl+8])), Value: fmt.Sprintf("Seq=%d", binary.BigEndian.Uint32(data[ihl+8:ihl+12]))},
			)
		}
	}
	// Treat as ESP frame (SPI != 0).
	spi := binary.BigEndian.Uint32(data[0:4])
	seq := binary.BigEndian.Uint32(data[4:8])
	return append(fs,
		core.FieldDetail{Name: "ESP SPI", Raw: fmt.Sprintf("%08X", spi), Value: fmt.Sprintf("0x%08X", spi)},
		core.FieldDetail{Name: "ESP SeqNum (low 32b)", Raw: fmt.Sprintf("%08X", seq), Value: fmt.Sprintf("%d", seq)},
		core.FieldDetail{Name: "ESP Payload+ICV", Raw: fmt.Sprintf("%d B", len(data)-8), Value: core.Tr("RFC 4303 加密载荷与 ICV", "RFC 4303 encrypted payload and ICV")},
	)
}

func describeV2(raw []byte) []core.FieldDetail {
	h, err := DecodeV2Header(raw)
	if err != nil {
		return []core.FieldDetail{
			{Name: "IKEv2 Header (Invalid)", Raw: strings.ToUpper(hex.EncodeToString(raw[:minInt(len(raw), HeaderLen)])), Value: err.Error()},
		}
	}
	var flags []string
	if h.Flags&V2FlagInitiator != 0 {
		flags = append(flags, "I")
	}
	if h.Flags&V2FlagResponse != 0 {
		flags = append(flags, "R")
	}
	if h.Flags&V2FlagVersion != 0 {
		flags = append(flags, "V")
	}
	fs := []core.FieldDetail{
		{Name: "Version", Raw: fmt.Sprintf("%d.%d", h.MjVer, h.MnVer), Value: "IKEv2 (RFC 7296)"},
		{Name: "SPIi", Raw: strings.ToUpper(hex.EncodeToString(h.SPIi[:])), Value: "Initiator SPI"},
		{Name: "SPIr", Raw: strings.ToUpper(hex.EncodeToString(h.SPIr[:])), Value: "Responder SPI"},
		{Name: "Exchange", Raw: fmt.Sprintf("%d", h.ExchType), Value: V2ExchangeName(h.ExchType)},
		{Name: "Flags", Raw: fmt.Sprintf("0x%02X", h.Flags), Value: strings.Join(flags, "|")},
		{Name: "Message ID", Raw: fmt.Sprintf("%08X", h.MsgID), Value: fmt.Sprintf("%d", h.MsgID)},
		{Name: "Length", Raw: fmt.Sprintf("%d", h.Length), Value: fmt.Sprintf("%d B (Next=%s)", h.Length, V2PayloadName(h.NextPayload))},
	}
	ps, perr := DecodeV2Payloads(h.NextPayload, raw[HeaderLen:h.Length])
	for _, p := range ps {
		val := fmt.Sprintf("len=%dB", len(p.Data))
		if p.Critical {
			val += " [C=1]"
		}
		switch p.Type {
		case V2PayloadNotify:
			if n, nerr := DecodeV2Notify(p.Data); nerr == nil {
				val = NotifyName(n.Type, false)
				if len(n.Data) > 0 {
					val += fmt.Sprintf(" (%dB)", len(n.Data))
				}
			}
		case V2PayloadKE:
			if m, pub, kerr := DecodeV2KE(p.Data); kerr == nil {
				name := fmt.Sprintf("group=%d", m)
				if ks, ok := LookupKEByID(m); ok {
					name = ks.Name
				}
				val = fmt.Sprintf("%s (%dB)", name, len(pub))
			}
		case V2PayloadIDi, V2PayloadIDr:
			if id, ierr := DecodeV2ID(p.Data); ierr == nil {
				val = FormatV2ID(id)
			}
		case V2PayloadAUTH:
			if a, aerr := DecodeV2Auth(p.Data); aerr == nil {
				val = fmt.Sprintf("method=%d (%dB)", a.Method, len(a.Data))
			}
		case V2PayloadSKF:
			if len(p.Data) >= 4 {
				val = fmt.Sprintf("Frag %d/%d (%dB)", binary.BigEndian.Uint16(p.Data[0:2]), binary.BigEndian.Uint16(p.Data[2:4]), len(p.Data))
			}
		case V2PayloadSA:
			if props, serr := DecodeV2SA(p.Data); serr == nil {
				val = fmt.Sprintf("%d proposal(s)", len(props))
			}
		case V2PayloadTSi, V2PayloadTSr:
			if tss, terr := DecodeV2TS(p.Data); terr == nil {
				val = FormatTSList(tss)
			}
		case V2PayloadDelete:
			if d, derr := DecodeV2Delete(p.Data); derr == nil {
				val = fmt.Sprintf("proto=%d spiCount=%d", d.ProtoID, len(d.SPIs))
			}
		}
		fs = append(fs, core.FieldDetail{Name: "Payload " + V2PayloadName(p.Type), Raw: fmt.Sprintf("Type=%d", p.Type), Value: val})
	}
	if perr != nil {
		fs = append(fs, core.FieldDetail{Name: "Parse Warning", Raw: "", Value: perr.Error()})
	}
	return fs
}

func describeV1(raw []byte) []core.FieldDetail {
	h, err := DecodeV1Header(raw)
	if err != nil {
		return []core.FieldDetail{
			{Name: "ISAKMP Header (Invalid)", Raw: strings.ToUpper(hex.EncodeToString(raw[:minInt(len(raw), HeaderLen)])), Value: err.Error()},
		}
	}
	var flags []string
	if h.Flags&V1FlagEncryption != 0 {
		flags = append(flags, "E")
	}
	if h.Flags&V1FlagCommit != 0 {
		flags = append(flags, "C")
	}
	if h.Flags&V1FlagAuthOnly != 0 {
		flags = append(flags, "A")
	}
	fs := []core.FieldDetail{
		{Name: "Version", Raw: fmt.Sprintf("%d.%d", h.MjVer, h.MnVer), Value: "IKEv1 / ISAKMP (RFC 2408/2409)"},
		{Name: "CKY-I", Raw: strings.ToUpper(hex.EncodeToString(h.CKYI[:])), Value: "Initiator Cookie"},
		{Name: "CKY-R", Raw: strings.ToUpper(hex.EncodeToString(h.CKYR[:])), Value: "Responder Cookie"},
		{Name: "Exchange", Raw: fmt.Sprintf("%d", h.ExchType), Value: V1ExchangeName(h.ExchType)},
		{Name: "Flags", Raw: fmt.Sprintf("0x%02X", h.Flags), Value: strings.Join(flags, "|")},
		{Name: "Message ID", Raw: fmt.Sprintf("%08X", h.MsgID), Value: fmt.Sprintf("0x%08X", h.MsgID)},
		{Name: "Length", Raw: fmt.Sprintf("%d", h.Length), Value: fmt.Sprintf("%d B (Next=%s)", h.Length, V1PayloadName(h.NextPayload))},
	}
	if h.Flags&V1FlagEncryption != 0 {
		fs = append(fs, core.FieldDetail{Name: "Encrypted Body", Raw: fmt.Sprintf("%d B", int(h.Length)-HeaderLen), Value: core.Tr("CBC 密文载荷", "CBC encrypted payload")})
		return fs
	}
	ps, perr := DecodeV1Payloads(h.NextPayload, raw[HeaderLen:h.Length])
	for _, p := range ps {
		val := fmt.Sprintf("len=%dB", len(p.Data))
		if p.Type == V1PayloadN {
			if n, nerr := DecodeV1Notify(p.Data); nerr == nil {
				val = NotifyName(n.Type, true)
			}
		} else if p.Type == V1PayloadVID {
			if len(p.Data) == len(VIDRFC3947) && hex.EncodeToString(p.Data) == hex.EncodeToString(VIDRFC3947) {
				val = "RFC 3947 NAT-T"
			} else if len(p.Data) == len(VIDDPD) && hex.EncodeToString(p.Data) == hex.EncodeToString(VIDDPD) {
				val = "RFC 3706 DPD"
			}
		}
		fs = append(fs, core.FieldDetail{Name: "Payload " + V1PayloadName(p.Type), Raw: fmt.Sprintf("Type=%d", p.Type), Value: val})
	}
	if perr != nil {
		fs = append(fs, core.FieldDetail{Name: "Parse Warning", Raw: "", Value: perr.Error()})
	}
	return fs
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
