package ethercat

import (
	"encoding/binary"
	"fmt"
	"strings"

	"protosim/core"
)

// DescribeFrameFields breaks down an EtherCAT frame header, all chained datagrams,
// known ESC registers, and Mailbox payloads (CoE/FoE/SoE/EoE).
func DescribeFrameFields(raw []byte) []core.FieldDetail {
	f, err := DecodeFrame(raw)
	if err != nil {
		return []core.FieldDetail{{Name: "EtherCAT", Raw: formatHex(raw), Value: err.Error()}}
	}
	hdr := binary.LittleEndian.Uint16(raw[0:2])
	typeStr := map[uint16]string{
		1: "EtherCAT Command", 2: "ADS", 3: "RAW-IO", 4: "NV", 5: "Mailbox",
	}[f.Type]
	if typeStr == "" {
		typeStr = fmt.Sprintf("Type=%d", f.Type)
	}
	out := []core.FieldDetail{
		{Name: "FrameHeader", Raw: fmt.Sprintf("0x%04X", hdr), Value: fmt.Sprintf("Type=%s (%d) Length=%dB", typeStr, f.Type, hdr&ECATLenMask)},
	}
	for i, dg := range f.Datagrams {
		pfx := ""
		if len(f.Datagrams) > 1 {
			pfx = fmt.Sprintf("[%d] ", i)
		}
		addrStr := fmt.Sprintf("ADP=0x%04X ADO=0x%04X", dg.ADP, dg.ADO)
		if dg.Cmd == CmdLRD || dg.Cmd == CmdLWR || dg.Cmd == CmdLRW {
			lad := (uint32(dg.ADO) << 16) | uint32(dg.ADP)
			addrStr = fmt.Sprintf("LAD=0x%08X", lad)
		}
		flags := ""
		if dg.Circulating {
			flags += " Circ"
		}
		if dg.MoreFollows {
			flags += " More"
		}
		out = append(out,
			core.FieldDetail{Name: pfx + "Cmd", Raw: fmt.Sprintf("0x%02X Idx=%d", dg.Cmd, dg.Idx), Value: cmdName(dg.Cmd)},
			core.FieldDetail{Name: pfx + "Address", Raw: addrStr, Value: fmt.Sprintf("Len=%dB%s WKC=%d", len(dg.Data), flags, dg.WKC)},
		)
		if len(dg.Data) > 0 {
			val := fmt.Sprintf("%d B", len(dg.Data))
			if dg.ADO == RegALCtl && len(dg.Data) >= 2 {
				val = "ALControl=" + stateName(dg.Data[0])
			} else if dg.ADO == RegALStat && len(dg.Data) >= 2 {
				val = "ALStatus=" + stateName(dg.Data[0])
			} else if dg.ADO == RegALStatCode && len(dg.Data) >= 2 {
				val = "ALStatusCode=" + alStatusCodeText(binary.LittleEndian.Uint16(dg.Data[0:2]))
			}
			out = append(out, core.FieldDetail{Name: pfx + "Data", Raw: formatHex(dg.Data), Value: val})
		}
		// Deep decode Mailbox frames when targeting SM0/SM1 (0x1000..0x10FF)
		if (dg.ADO == MbxSM0Addr || dg.ADO == MbxSM1Addr) && len(dg.Data) >= 6 {
			if mh, merr := DecodeMailboxHeader(dg.Data); merr == nil {
				out = append(out, core.FieldDetail{
					Name:  pfx + "Mailbox",
					Raw:   fmt.Sprintf("Len=%d Addr=0x%04X Cnt=%d", mh.Length, mh.Address, mh.Counter),
					Value: fmt.Sprintf("Type=%s (%d) Prio=%d Ch=%d", mbxTypeName(mh.Type), mh.Type, mh.Priority, mh.Channel),
				})
				body := dg.Data[6:]
				if int(mh.Length) <= len(body) {
					body = body[:mh.Length]
				}
				out = append(out, describeMailboxBody(pfx, mh.Type, body)...)
			}
		}
	}
	return out
}

func describeMailboxBody(pfx string, mtype byte, body []byte) []core.FieldDetail {
	switch mtype {
	case MbxTypeErr:
		if len(body) >= 4 {
			return []core.FieldDetail{{Name: pfx + "MBX Error", Raw: formatHex(body[:4]), Value: fmt.Sprintf("Detail=0x%04X", binary.LittleEndian.Uint16(body[2:4]))}}
		}
	case MbxTypeCoE:
		if len(body) < 2 {
			return nil
		}
		cw := binary.LittleEndian.Uint16(body[0:2])
		svc := (cw >> 12) & 0x0F
		svcName := map[uint16]string{1: "EMCY", 2: "SDOReq", 3: "SDORes", 4: "TxPDO", 5: "RxPDO", 8: "SDOInfo"}[svc]
		if svcName == "" {
			svcName = fmt.Sprintf("Svc=%d", svc)
		}
		res := []core.FieldDetail{{Name: pfx + "CoE", Raw: fmt.Sprintf("0x%04X", cw), Value: fmt.Sprintf("%s Num=%d", svcName, cw&0x01FF)}}
		p := body[2:]
		if (svc == CoEServiceSDOReq || svc == CoEServiceSDORes) && len(p) >= 4 {
			cs := p[0]
			idx := binary.LittleEndian.Uint16(p[1:3])
			sub := p[3]
			desc := fmt.Sprintf("CS=0x%02X OD=0x%04X:%02X", cs, idx, sub)
			if cs == SDOCmdAbort && len(p) >= 8 {
				desc += " Abort=" + sdoAbortText(binary.LittleEndian.Uint32(p[4:8]))
			}
			res = append(res, core.FieldDetail{Name: pfx + "SDO", Raw: formatHex(p), Value: desc})
		} else if svc == CoEServiceSDOInfo && len(p) >= 4 {
			op := p[0] & 0x7F
			frags := binary.LittleEndian.Uint16(p[2:4])
			res = append(res, core.FieldDetail{Name: pfx + "SDOInfo", Raw: fmt.Sprintf("Op=%d Frags=%d", op, frags), Value: fmt.Sprintf("Opcode %d", op)})
		} else if svc == CoEServiceEMCY && len(p) >= 3 {
			res = append(res, core.FieldDetail{Name: pfx + "EMCY", Raw: formatHex(p), Value: fmt.Sprintf("ErrCode=0x%04X ErrReg=0x%02X", binary.LittleEndian.Uint16(p[0:2]), p[2])})
		}
		return res
	case MbxTypeFoE:
		if len(body) >= 6 {
			op := body[0]
			dw := binary.LittleEndian.Uint32(body[2:6])
			opName := map[byte]string{1: "RRQ", 2: "WRQ", 3: "DATA", 4: "ACK", 5: "ERROR", 6: "BUSY"}[op]
			val := fmt.Sprintf("%s Data=0x%08X", opName, dw)
			if op == FoEOpErr {
				val = "ERROR " + foeErrorText(dw)
			} else if op == FoEOpRRQ || op == FoEOpWRQ {
				val = fmt.Sprintf("%s File=%q", opName, strings.TrimRight(string(body[6:]), "\x00"))
			}
			return []core.FieldDetail{{Name: pfx + "FoE", Raw: formatHex(body[:6]), Value: val}}
		}
	case MbxTypeSoE:
		if len(body) >= 4 {
			ctrl := body[0]
			elem := body[1]
			idn := binary.LittleEndian.Uint16(body[2:4])
			return []core.FieldDetail{{Name: pfx + "SoE", Raw: fmt.Sprintf("Ctrl=0x%02X Elem=0x%02X", ctrl, elem), Value: fmt.Sprintf("Op=%d Drive=%d IDN=%s", ctrl&0x07, (ctrl>>5)&0x07, formatIDN(idn))}}
		}
	case MbxTypeEoE:
		if len(body) >= 4 {
			fi1 := binary.LittleEndian.Uint16(body[0:2])
			fi2 := binary.LittleEndian.Uint16(body[2:4])
			return []core.FieldDetail{{Name: pfx + "EoE", Raw: fmt.Sprintf("FI1=0x%04X FI2=0x%04X", fi1, fi2), Value: fmt.Sprintf("Type=%d Port=%d", fi1&0x0F, (fi1>>4)&0x0F)}}
		}
	}
	return nil
}
