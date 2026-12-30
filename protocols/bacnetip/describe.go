package bacnetip

import (
	"encoding/binary"
	"fmt"

	"protosim/core"
)

// DescribeFields decodes a BACnet/IP packet into structured FieldDetail rows for the GUI log inspector.
func DescribeFields(raw []byte) []core.FieldDetail {
	var fields []core.FieldDetail
	if len(raw) < 4 {
		return fields
	}
	bvlcLen := binary.BigEndian.Uint16(raw[2:4])
	fields = append(fields,
		core.FieldDetail{Name: "BVLC.Type", Raw: fmt.Sprintf("0x%02X", raw[0]), Value: "BACnet/IP (Annex J)"},
		core.FieldDetail{Name: "BVLC.Function", Raw: fmt.Sprintf("0x%02X", raw[1]), Value: BVLCFuncName(raw[1])},
		core.FieldDetail{Name: "BVLC.Length", Raw: fmt.Sprintf("0x%04X", bvlcLen), Value: fmt.Sprintf(core.Tr("%d 字节", "%d bytes"), bvlcLen)},
	)
	bf, err := DecodeBVLC(raw)
	if err != nil {
		fields = append(fields, core.FieldDetail{Name: "Error", Raw: "", Value: err.Error()})
		return fields
	}
	switch bf.Function {
	case BVLCResult:
		if len(bf.Payload) >= 2 {
			code := binary.BigEndian.Uint16(bf.Payload[:2])
			fields = append(fields, core.FieldDetail{Name: "BVLC.Result", Raw: fmt.Sprintf("0x%04X", code), Value: bvlcResultText(code)})
		}
		return fields
	case BVLCRegisterForeignDevice:
		if len(bf.Payload) >= 2 {
			ttl := binary.BigEndian.Uint16(bf.Payload[:2])
			fields = append(fields, core.FieldDetail{Name: "FDT.TTL", Raw: fmt.Sprintf("0x%04X", ttl), Value: fmt.Sprintf(core.Tr("%d 秒", "%d s"), ttl)})
		}
		return fields
	case BVLCForwardedNPDU:
		fields = append(fields, core.FieldDetail{Name: "BVLC.OrigAddr", Raw: "", Value: fmt.Sprintf("%s:%d", bf.OrigIP, bf.OrigPort)})
	case BVLCOriginalUnicastNPDU, BVLCOriginalBroadcastNPDU, BVLCDistributeBroadcastToNet:
	default:
		fields = append(fields, core.FieldDetail{Name: "BVLC.Payload", Raw: fmt.Sprintf("%d B", len(bf.Payload)), Value: fmt.Sprintf("% X", bf.Payload)})
		return fields
	}

	npdu, err := DecodeNPDU(bf.Payload)
	if err != nil {
		return fields
	}
	ctrl := bf.Payload[1]
	fields = append(fields,
		core.FieldDetail{Name: "NPDU.Version", Raw: "0x01", Value: "1"},
		core.FieldDetail{Name: "NPDU.Control", Raw: fmt.Sprintf("0x%02X", ctrl), Value: fmt.Sprintf("Reply=%v Dest=%v Src=%v Prio=%d", npdu.ExpectingReply, npdu.HasDest, npdu.HasSrc, npdu.Priority)},
	)
	if npdu.HasDest {
		fields = append(fields, core.FieldDetail{Name: "NPDU.DNET", Raw: fmt.Sprintf("0x%04X", npdu.DNET), Value: fmt.Sprintf("%d (Hop=%d)", npdu.DNET, npdu.HopCount)})
	}
	if npdu.HasSrc {
		fields = append(fields, core.FieldDetail{Name: "NPDU.SNET", Raw: fmt.Sprintf("0x%04X", npdu.SNET), Value: fmt.Sprintf("%d", npdu.SNET)})
	}
	if len(npdu.APDU) == 0 {
		return fields
	}
	apdu := npdu.APDU
	ptype := apdu[0] & 0xF0
	switch ptype {
	case PDUConfirmedRequest:
		off := 2
		if apdu[0]&0x08 != 0 {
			off += 2
		}
		fields = append(fields, core.FieldDetail{Name: "APDU.Type", Raw: fmt.Sprintf("0x%02X", apdu[0]), Value: "Confirmed-Request"})
		if len(apdu) > off+1 {
			fields = append(fields,
				core.FieldDetail{Name: "APDU.InvokeID", Raw: fmt.Sprintf("0x%02X", apdu[off]), Value: fmt.Sprintf("%d", apdu[off])},
				core.FieldDetail{Name: "APDU.Service", Raw: fmt.Sprintf("0x%02X", apdu[off+1]), Value: ServiceName(true, apdu[off+1])},
			)
		}
	case PDUUnconfirmedRequest:
		fields = append(fields, core.FieldDetail{Name: "APDU.Type", Raw: fmt.Sprintf("0x%02X", apdu[0]), Value: "Unconfirmed-Request"})
		if len(apdu) >= 2 {
			fields = append(fields, core.FieldDetail{Name: "APDU.Service", Raw: fmt.Sprintf("0x%02X", apdu[1]), Value: ServiceName(false, apdu[1])})
		}
	case PDUSimpleACK:
		fields = append(fields, core.FieldDetail{Name: "APDU.Type", Raw: fmt.Sprintf("0x%02X", apdu[0]), Value: "Simple-ACK"})
		if len(apdu) >= 3 {
			fields = append(fields,
				core.FieldDetail{Name: "APDU.InvokeID", Raw: fmt.Sprintf("0x%02X", apdu[1]), Value: fmt.Sprintf("%d", apdu[1])},
				core.FieldDetail{Name: "APDU.Service", Raw: fmt.Sprintf("0x%02X", apdu[2]), Value: ServiceName(true, apdu[2])},
			)
		}
	case PDUComplexACK:
		fields = append(fields, core.FieldDetail{Name: "APDU.Type", Raw: fmt.Sprintf("0x%02X", apdu[0]), Value: "Complex-ACK"})
		if len(apdu) >= 3 {
			fields = append(fields,
				core.FieldDetail{Name: "APDU.InvokeID", Raw: fmt.Sprintf("0x%02X", apdu[1]), Value: fmt.Sprintf("%d", apdu[1])},
				core.FieldDetail{Name: "APDU.Service", Raw: fmt.Sprintf("0x%02X", apdu[2]), Value: ServiceName(true, apdu[2])},
			)
		}
	case PDUError:
		fields = append(fields, core.FieldDetail{Name: "APDU.Type", Raw: fmt.Sprintf("0x%02X", apdu[0]), Value: "Error"})
		if len(apdu) >= 3 {
			fields = append(fields,
				core.FieldDetail{Name: "APDU.InvokeID", Raw: fmt.Sprintf("0x%02X", apdu[1]), Value: fmt.Sprintf("%d", apdu[1])},
				core.FieldDetail{Name: "APDU.Service", Raw: fmt.Sprintf("0x%02X", apdu[2]), Value: ServiceName(true, apdu[2])},
			)
		}
	}
	return fields
}

func bvlcResultText(code uint16) string {
	switch code {
	case BVLCResultSuccess:
		return "Successful completion"
	case BVLCResultWriteBDTNAK:
		return "Write-BDT NAK"
	case BVLCResultReadBDTNAK:
		return "Read-BDT NAK"
	case BVLCResultRegisterForeignDevNAK:
		return "Register-Foreign-Device NAK"
	case BVLCResultReadFDTNAK:
		return "Read-FDT NAK"
	case BVLCResultDeleteFDTNAK:
		return "Delete-FDT-Entry NAK"
	case BVLCResultDistributeBroadcastNAK:
		return "Distribute-Broadcast NAK"
	default:
		return fmt.Sprintf("0x%04X", code)
	}
}
