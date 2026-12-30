// Package profibus implements PROFIBUS FDL (Layer 2) and DP-V0 (Layer 7)
// over pure RS-485/UART 8E1 serial ports (per pyprofibus fdl.py, dp.py, dp_master.py, phy_serial.py).
package profibus

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"protosim/core"
)

// FDL Frame delimiters (fdl.py:143-150).
const (
	SD1 byte = 0x10 // Fixed length 6B, no DU
	SD2 byte = 0x68 // Variable length DU, LE+6 bytes (3<=LE<=249)
	SD3 byte = 0xA2 // Fixed length 14B, 8B DAE+SAE+DU
	SD4 byte = 0xDC // Token frame 3B, no FCS/ED
	SC  byte = 0xE5 // Short ack 1B, no FCS/ED
	ED  byte = 0x16 // End delimiter

	AddrMask  byte = 0x7F
	AddrExt   byte = 0x80
	AddrMCast byte = 0x7F // 127 broadcast/multicast

	AEExt     byte = 0x80
	AESegment byte = 0x40
	AEAddrMsk byte = 0x3F
)

// Frame Control (FC) bits & function codes (fdl.py:164-202).
const (
	FCReq byte = 0x40
	FCFCB byte = 0x20
	FCFCV byte = 0x10

	FCReqMask byte = 0x0F
	FCTimeEv  byte = 0x00
	FCSDAlo   byte = 0x03
	FCSDNlo   byte = 0x04
	FCSDAhi   byte = 0x05
	FCSDNhi   byte = 0x06
	FCDDB     byte = 0x07
	FCFDLStat byte = 0x09
	FCTE      byte = 0x0A
	FCCE      byte = 0x0B
	FCSRDlo   byte = 0x0C
	FCSRDhi   byte = 0x0D
	FCIdent   byte = 0x0E
	FCLSAP    byte = 0x0F

	FCSTypeMask byte = 0x30
	FCSlave     byte = 0x00
	FCMNRdy     byte = 0x10
	FCMRdy      byte = 0x20
	FCMTR       byte = 0x30

	FCResMask byte = 0x0F
	FCOK      byte = 0x00
	FCUE      byte = 0x01
	FCRR      byte = 0x02
	FCRS      byte = 0x03
	FCDL      byte = 0x08
	FCNR      byte = 0x09
	FCDH      byte = 0x0A
	FCRDL     byte = 0x0C
	FCRDH     byte = 0x0D
)

// DP-V0 / DP-V1 SAPs (dp.py:62-82).
const (
	SSAP_MS2 byte = 50
	SSAP_MS1 byte = 51
	SSAP_MM  byte = 54
	SSAP_MS0 byte = 62

	DSAP_RESOURCE_MAN   byte = 49
	DSAP_ALARM          byte = 50
	DSAP_SERVER         byte = 51
	DSAP_EXT_USER_PRM   byte = 53
	DSAP_SET_SLAVE_ADR  byte = 55
	DSAP_RD_INP         byte = 56
	DSAP_RD_OUTP        byte = 57
	DSAP_GLOBAL_CONTROL byte = 58
	DSAP_GET_CFG        byte = 59
	DSAP_SLAVE_DIAG     byte = 60
	DSAP_SET_PRM        byte = 61
	DSAP_CHK_CFG        byte = 62
)

// Slave_Diag Station_Status bits (dp.py:251-273).
const (
	DiagB0NonExistent byte = 0x01
	DiagB0NotReady    byte = 0x02
	DiagB0CfgFault    byte = 0x04
	DiagB0ExtDiag     byte = 0x08
	DiagB0NotSupp     byte = 0x10
	DiagB0InvalidResp byte = 0x20
	DiagB0PrmFault    byte = 0x40
	DiagB0MasterLock  byte = 0x80

	DiagB1PrmReq     byte = 0x01
	DiagB1StatDiag   byte = 0x02
	DiagB1Always1    byte = 0x04 // Mandatory 1 per spec
	DiagB1WdOn       byte = 0x08
	DiagB1FreezeMode byte = 0x10
	DiagB1SyncMode   byte = 0x20
	DiagB1Deact      byte = 0x80

	DiagB2ExtOverflow byte = 0x80
)

// Set_Prm Station_Status flags (dp.py:365-380).
const (
	PrmWdOn      byte = 0x08
	PrmFreezeReq byte = 0x10
	PrmSyncReq   byte = 0x20
	PrmUnlockReq byte = 0x40
	PrmLockReq   byte = 0x80
)

// Global_Control commands (dp.py:591-647).
const (
	GCClearData byte = 0x02
	GCUnfreeze  byte = 0x04
	GCFreeze    byte = 0x08
	GCUnsync    byte = 0x10
	GCSync      byte = 0x20
)

// FDLFrame represents any PROFIBUS FDL telegram (SD1/SD2/SD3/SD4/SC).
type FDLFrame struct {
	SD  byte
	DA  byte
	SA  byte
	FC  byte
	DAE []byte // last byte has bit7=0
	SAE []byte // last byte has bit7=0
	DU  []byte
}

func (f FDLFrame) HasDSAP() bool { return len(f.DAE) > 0 && f.DAE[0]&AESegment == 0 }
func (f FDLFrame) HasSSAP() bool { return len(f.SAE) > 0 && f.SAE[0]&AESegment == 0 }
func (f FDLFrame) DSAP() byte {
	if len(f.DAE) == 0 {
		return 0xFF
	}
	return f.DAE[0] & AEAddrMsk
}
func (f FDLFrame) SSAP() byte {
	if len(f.SAE) == 0 {
		return 0xFF
	}
	return f.SAE[0] & AEAddrMsk
}

func calcFCS(data []byte) byte {
	var sum byte
	for _, b := range data {
		sum += b
	}
	return sum
}

// EncodeFDL serializes an FDL frame into raw bytes with FCS and ED.
func EncodeFDL(f FDLFrame) ([]byte, error) {
	switch f.SD {
	case SC:
		return []byte{SC}, nil
	case SD4:
		return []byte{SD4, f.DA & AddrMask, f.SA & AddrMask}, nil
	case SD1:
		da := f.DA & AddrMask
		sa := f.SA & AddrMask
		fcs := calcFCS([]byte{da, sa, f.FC})
		return []byte{SD1, da, sa, f.FC, fcs, ED}, nil
	case SD2:
		da := f.DA & AddrMask
		sa := f.SA & AddrMask
		var body []byte
		if len(f.DAE) > 0 {
			da |= AddrExt
		}
		if len(f.SAE) > 0 {
			sa |= AddrExt
		}
		body = append(body, da, sa, f.FC)
		body = append(body, f.DAE...)
		body = append(body, f.SAE...)
		body = append(body, f.DU...)
		if len(body) < 3 || len(body) > 249 {
			return nil, fmt.Errorf(core.Tr("FDL SD2 长度 LE=%d 越界 (须为 3..249)", "FDL SD2 length LE=%d out of range (must be 3..249)"), len(body))
		}
		le := byte(len(body))
		out := make([]byte, 0, len(body)+6)
		out = append(out, SD2, le, le, SD2)
		out = append(out, body...)
		out = append(out, calcFCS(body), ED)
		return out, nil
	case SD3:
		da := f.DA & AddrMask
		sa := f.SA & AddrMask
		var payload []byte
		if len(f.DAE) > 0 {
			da |= AddrExt
		}
		if len(f.SAE) > 0 {
			sa |= AddrExt
		}
		payload = append(payload, f.DAE...)
		payload = append(payload, f.SAE...)
		payload = append(payload, f.DU...)
		if len(payload) != 8 {
			return nil, fmt.Errorf(core.Tr("FDL SD3 固定载荷长度须为 8B, 实际 %dB", "FDL SD3 fixed payload must be 8B, got %dB"), len(payload))
		}
		body := append([]byte{da, sa, f.FC}, payload...)
		out := make([]byte, 0, 14)
		out = append(out, SD3)
		out = append(out, body...)
		out = append(out, calcFCS(body), ED)
		return out, nil
	default:
		return nil, fmt.Errorf(core.Tr("不支持的 FDL SD 定界符: 0x%02X", "Unsupported FDL SD delimiter: 0x%02X"), f.SD)
	}
}

// ExtractFDLFrame attempts to extract one complete FDL frame from the head of buf.
// Returns (frame, consumedBytes, needMore, err). If garbage precedes a valid delimiter,
// consumedBytes skips the garbage so callers can resync cleanly.
func ExtractFDLFrame(buf []byte) (FDLFrame, int, bool, error) {
	if len(buf) == 0 {
		return FDLFrame{}, 0, true, nil
	}
	// Skip leading noise bytes until a valid SD/SC delimiter
	start := 0
	for start < len(buf) {
		switch buf[start] {
		case SC, SD1, SD2, SD3, SD4:
			goto found
		default:
			start++
		}
	}
	return FDLFrame{}, start, true, nil
found:
	if start > 0 {
		return FDLFrame{}, start, false, fmt.Errorf(core.Tr("丢弃 %d 字节前导噪声", "Discarded %d leading noise bytes"), start)
	}
	sd := buf[0]
	switch sd {
	case SC:
		return FDLFrame{SD: SC}, 1, false, nil
	case SD4:
		if len(buf) < 3 {
			return FDLFrame{}, 0, true, nil
		}
		return FDLFrame{SD: SD4, DA: buf[1], SA: buf[2]}, 3, false, nil
	case SD1:
		if len(buf) < 6 {
			return FDLFrame{}, 0, true, nil
		}
		if buf[5] != ED {
			return FDLFrame{}, 1, false, errors.New(core.Tr("FDL SD1 缺少结束符 0x16", "FDL SD1 missing end delimiter 0x16"))
		}
		if got, want := buf[4], calcFCS(buf[1:4]); got != want {
			return FDLFrame{}, 6, false, fmt.Errorf(core.Tr("FDL SD1 FCS 校验错: got=0x%02X want=0x%02X", "FDL SD1 FCS checksum error: got=0x%02X want=0x%02X"), got, want)
		}
		return FDLFrame{SD: SD1, DA: buf[1] & AddrMask, SA: buf[2] & AddrMask, FC: buf[3]}, 6, false, nil
	case SD2:
		if len(buf) < 4 {
			return FDLFrame{}, 0, true, nil
		}
		le, ler := int(buf[1]), int(buf[2])
		if le != ler || le < 3 || le > 249 || buf[3] != SD2 {
			return FDLFrame{}, 1, false, fmt.Errorf(core.Tr("FDL SD2 头非法: LE=%d LEr=%d SD2'=0x%02X", "Invalid FDL SD2 header: LE=%d LEr=%d SD2'=0x%02X"), le, ler, buf[3])
		}
		total := le + 6
		if len(buf) < total {
			return FDLFrame{}, 0, true, nil
		}
		if buf[total-1] != ED {
			return FDLFrame{}, 1, false, errors.New(core.Tr("FDL SD2 缺少结束符 0x16", "FDL SD2 missing end delimiter 0x16"))
		}
		body := buf[4 : 4+le]
		if got, want := buf[4+le], calcFCS(body); got != want {
			return FDLFrame{}, total, false, fmt.Errorf(core.Tr("FDL SD2 FCS 校验错: got=0x%02X want=0x%02X", "FDL SD2 FCS checksum error: got=0x%02X want=0x%02X"), got, want)
		}
		return parseBody(SD2, body), total, false, nil
	case SD3:
		if len(buf) < 14 {
			return FDLFrame{}, 0, true, nil
		}
		if buf[13] != ED {
			return FDLFrame{}, 1, false, errors.New(core.Tr("FDL SD3 缺少结束符 0x16", "FDL SD3 missing end delimiter 0x16"))
		}
		body := buf[1:12]
		if got, want := buf[12], calcFCS(body); got != want {
			return FDLFrame{}, 14, false, fmt.Errorf(core.Tr("FDL SD3 FCS 校验错: got=0x%02X want=0x%02X", "FDL SD3 FCS checksum error: got=0x%02X want=0x%02X"), got, want)
		}
		return parseBody(SD3, body), 14, false, nil
	}
	return FDLFrame{}, 1, false, errors.New(core.Tr("未知 FDL 定界符", "Unknown FDL delimiter"))
}

func parseBody(sd byte, body []byte) FDLFrame {
	f := FDLFrame{
		SD: sd,
		DA: body[0] & AddrMask,
		SA: body[1] & AddrMask,
		FC: body[2],
	}
	hasDAE := body[0]&AddrExt != 0
	hasSAE := body[1]&AddrExt != 0
	off := 3
	if hasDAE {
		for off < len(body) {
			b := body[off]
			f.DAE = append(f.DAE, b)
			off++
			if b&AEExt == 0 {
				break
			}
		}
	}
	if hasSAE {
		for off < len(body) {
			b := body[off]
			f.SAE = append(f.SAE, b)
			off++
			if b&AEExt == 0 {
				break
			}
		}
	}
	if off < len(body) {
		f.DU = append([]byte(nil), body[off:]...)
	}
	return f
}

// SlaveDiag represents DP-V0 Slave_Diag response payload (6B+ BE Ident_Number).
type SlaveDiag struct {
	B0          byte
	B1          byte
	B2          byte
	MasterAdd   byte
	IdentNumber uint16
	ExtDiag     []byte
}

func EncodeSlaveDiag(d SlaveDiag) []byte {
	b1 := d.B1 | DiagB1Always1 // bit 2 ALWAYS 1
	out := make([]byte, 6+len(d.ExtDiag))
	out[0] = d.B0
	out[1] = b1
	out[2] = d.B2
	out[3] = d.MasterAdd
	binary.BigEndian.PutUint16(out[4:6], d.IdentNumber)
	copy(out[6:], d.ExtDiag)
	return out
}

func DecodeSlaveDiag(du []byte) (SlaveDiag, error) {
	if len(du) < 6 {
		return SlaveDiag{}, fmt.Errorf(core.Tr("Slave_Diag 长度不足 6B: %d", "Slave_Diag shorter than 6B: %d"), len(du))
	}
	return SlaveDiag{
		B0:          du[0],
		B1:          du[1],
		B2:          du[2],
		MasterAdd:   du[3],
		IdentNumber: binary.BigEndian.Uint16(du[4:6]),
		ExtDiag:     append([]byte(nil), du[6:]...),
	}, nil
}

func (d SlaveDiag) IsReadyDataEx() bool {
	return (d.B0&0x47) == 0 && (d.B1&DiagB1PrmReq) == 0 && (d.B1&DiagB1Always1) != 0
}

// SetPrm represents DP-V0 Set_Prm request payload (7B + optional User_Prm_Data).
type SetPrm struct {
	StationStatus byte
	WDFact1       byte
	WDFact2       byte
	MinTSDR       byte
	IdentNumber   uint16
	GroupIdent    byte
	UserPrmData   []byte
}

func EncodeSetPrm(p SetPrm) []byte {
	out := make([]byte, 7+len(p.UserPrmData))
	out[0] = p.StationStatus
	out[1] = p.WDFact1
	out[2] = p.WDFact2
	out[3] = p.MinTSDR
	binary.BigEndian.PutUint16(out[4:6], p.IdentNumber)
	out[6] = p.GroupIdent
	copy(out[7:], p.UserPrmData)
	return out
}

func DecodeSetPrm(du []byte) (SetPrm, error) {
	if len(du) < 7 {
		return SetPrm{}, fmt.Errorf(core.Tr("Set_Prm 长度不足 7B: %d", "Set_Prm shorter than 7B: %d"), len(du))
	}
	return SetPrm{
		StationStatus: du[0],
		WDFact1:       du[1],
		WDFact2:       du[2],
		MinTSDR:       du[3],
		IdentNumber:   binary.BigEndian.Uint16(du[4:6]),
		GroupIdent:    du[6],
		UserPrmData:   append([]byte(nil), du[7:]...),
	}, nil
}

// CalcChkCfgSizes parses compact & special Chk_Cfg identifier bytes per dp.py:459-559
// and standard IEC 61158 special format rules (0x40=In, 0x80=Out, 0xC0=Out+In).
func CalcChkCfgSizes(cfg []byte) (inBytes, outBytes int, err error) {
	if len(cfg) == 0 {
		return 0, 0, errors.New(core.Tr("Chk_Cfg 载荷为空", "Chk_Cfg payload is empty"))
	}
	i := 0
	for i < len(cfg) {
		id := cfg[i]
		i++
		dir := id & 0x30
		if dir != 0 { // Compact format
			unit := 1
			if id&0x40 != 0 {
				unit = 2 // Word
			}
			cnt := int(id&0x0F) + 1
			sz := cnt * unit
			switch dir {
			case 0x10:
				inBytes += sz
			case 0x20:
				outBytes += sz
			case 0x30:
				inBytes += sz
				outBytes += sz
			}
			continue
		}
		// Special format
		nrVendor := int(id & 0x0F)
		switch id & 0xC0 {
		case 0x00:
			// Empty placeholder
		case 0x40: // Input length byte follows
			if i >= len(cfg) {
				return 0, 0, errors.New(core.Tr("Chk_Cfg 特殊格式缺少 Input 长度字节", "Chk_Cfg special format missing Input length byte"))
			}
			lb := cfg[i]
			i++
			unit := 1
			if lb&0x40 != 0 {
				unit = 2
			}
			inBytes += (int(lb&0x3F) + 1) * unit
		case 0x80: // Output length byte follows
			if i >= len(cfg) {
				return 0, 0, errors.New(core.Tr("Chk_Cfg 特殊格式缺少 Output 长度字节", "Chk_Cfg special format missing Output length byte"))
			}
			lb := cfg[i]
			i++
			unit := 1
			if lb&0x40 != 0 {
				unit = 2
			}
			outBytes += (int(lb&0x3F) + 1) * unit
		case 0xC0: // Output then Input length bytes follow
			if i+1 >= len(cfg) {
				return 0, 0, errors.New(core.Tr("Chk_Cfg 特殊格式缺少 Out/In 长度字节", "Chk_Cfg special format missing Out/In length bytes"))
			}
			lbOut, lbIn := cfg[i], cfg[i+1]
			i += 2
			uOut, uIn := 1, 1
			if lbOut&0x40 != 0 {
				uOut = 2
			}
			if lbIn&0x40 != 0 {
				uIn = 2
			}
			outBytes += (int(lbOut&0x3F) + 1) * uOut
			inBytes += (int(lbIn&0x3F) + 1) * uIn
		}
		if i+nrVendor > len(cfg) {
			return 0, 0, errors.New(core.Tr("Chk_Cfg 厂商专用字节越界", "Chk_Cfg vendor-specific bytes out of bounds"))
		}
		i += nrVendor
	}
	return inBytes, outBytes, nil
}

func fcSummary(fc byte) string {
	if fc&FCReq != 0 {
		fn := map[byte]string{
			FCTimeEv: "TIME_EV", FCSDAlo: "SDA_LO", FCSDNlo: "SDN_LO",
			FCSDAhi: "SDA_HI", FCSDNhi: "SDN_HI", FCDDB: "DDB",
			FCFDLStat: "FDL_STAT", FCTE: "TE", FCCE: "CE",
			FCSRDlo: "SRD_LO", FCSRDhi: "SRD_HI", FCIdent: "IDENT", FCLSAP: "LSAP",
		}[fc&FCReqMask]
		if fn == "" {
			fn = fmt.Sprintf("REQ(0x%X)", fc&FCReqMask)
		}
		return fn
	}
	st := map[byte]string{FCSlave: "SLAVE", FCMNRdy: "MNRDY", FCMRdy: "MRDY", FCMTR: "MTR"}[fc&FCSTypeMask]
	fn := map[byte]string{
		FCOK: "OK", FCUE: "UE", FCRR: "RR", FCRS: "RS",
		FCDL: "DL", FCNR: "NR", FCDH: "DH", FCRDL: "RDL", FCRDH: "RDH",
	}[fc&FCResMask]
	if fn == "" {
		fn = fmt.Sprintf("RES(0x%X)", fc&FCResMask)
	}
	return st + ":" + fn
}

func sapName(sap byte) string {
	switch sap {
	case 55:
		return "SET_SLAVE_ADR(55)"
	case 56:
		return "RD_INP(56)"
	case 57:
		return "RD_OUTP(57)"
	case 58:
		return "GLOBAL_CONTROL(58)"
	case 59:
		return "GET_CFG(59)"
	case 60:
		return "SLAVE_DIAG(60)"
	case 61:
		return "SET_PRM(61)"
	case 62:
		return "MS0/CHK_CFG(62)"
	default:
		return fmt.Sprintf("SAP(%d)", sap)
	}
}

func formatHex(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	var sb strings.Builder
	const h = "0123456789ABCDEF"
	for i, v := range b {
		if i > 0 {
			sb.WriteByte(' ')
		}
		sb.WriteByte(h[v>>4])
		sb.WriteByte(h[v&0x0F])
	}
	return sb.String()
}

func parseHex(s string) ([]byte, error) {
	cleaned := strings.NewReplacer(" ", "", ":", "", "-", "", "\t", "", "\r", "", "\n", "").Replace(strings.TrimSpace(s))
	if cleaned == "" {
		return nil, nil
	}
	if len(cleaned)%2 != 0 {
		return nil, errors.New(core.Tr("十六进制长度必须为偶数", "Hex string length must be even"))
	}
	return hex.DecodeString(cleaned)
}
