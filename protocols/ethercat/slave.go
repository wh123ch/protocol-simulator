package ethercat

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// ODEntry represents a single CoE Object Dictionary entry (index:subindex).
type ODEntry struct {
	Index    uint16 `json:"index"`
	SubIndex uint8  `json:"subIndex"`
	Name     string `json:"name"`
	DataType uint16 `json:"dataType"` // 0x0006=U16, 0x0007=U32, 0x0009=VISIBLE_STRING
	Writable bool   `json:"writable"`
	Data     []byte `json:"-"`
	Text     string `json:"text"`
}

// SoEParam represents an SoE IDN parameter.
type SoEParam struct {
	IDN   uint16 `json:"idn"`
	Name  string `json:"name"`
	Value []byte `json:"-"`
	Hex   string `json:"hex"`
}

// EoEIPParams holds virtual EoE IP configuration.
type EoEIPParams struct {
	MAC     [6]byte `json:"mac"`
	IP      [4]byte `json:"ip"`      // standard a.b.c.d
	Subnet  [4]byte `json:"subnet"`
	Gateway [4]byte `json:"gateway"`
	DNS     [4]byte `json:"dns"`
	DNSName string  `json:"dnsName"`
}

type escSlave struct {
	cfg       SlaveConfig
	mem       [0x2000]byte // 0x0000..0x0FFF ESC regs, 0x1000..0x1FFF DPRAM/MBX/PDO
	sii       [512]byte    // 256 words EEPROM
	od        map[uint32]*ODEntry
	soes      map[uint16]*SoEParam
	eoe       EoEIPParams
	mbxOut    [][]byte
	mbxCnt    byte
	fileDir   string
	sdoDlIdx  uint16
	sdoDlSub  uint8
	sdoDlBuf  []byte
	sdoDlSize int
	sdoDlTog  byte
	sdoUlBuf  []byte
	sdoUlOff  int
	sdoUlTog  byte
	foeMode   byte
	foeFile   string
	foeBuf    []byte
	foeOff    int
	foePkt    uint32
	dcOffset  int64
}

func odKey(idx uint16, sub uint8) uint32 { return uint32(idx)<<8 | uint32(sub) }

func newESCSlave(cfg SlaveConfig, fileDir string) *escSlave {
	s := &escSlave{
		cfg:     cfg,
		od:      make(map[uint32]*ODEntry),
		soes:    make(map[uint16]*SoEParam),
		fileDir: fileDir,
		eoe: EoEIPParams{
			MAC:     [6]byte{0x02, 0xEC, 0xA7, 0x00, 0x00, byte(cfg.Position + 1)},
			IP:      [4]byte{192, 168, 100, byte(10 + cfg.Position)},
			Subnet:  [4]byte{255, 255, 255, 0},
			Gateway: [4]byte{192, 168, 100, 1},
			DNSName: fmt.Sprintf("ecat-slave-%d", cfg.Position),
		},
	}

	// Populate ESC info registers (0x0000..0x0009).
	s.mem[RegType] = 0x11
	s.mem[RegRevision] = 0x01
	binary.LittleEndian.PutUint16(s.mem[RegBuild:], 0x0001)
	s.mem[RegFMMUCnt] = 8
	s.mem[RegSMCnt] = 8
	s.mem[RegDPRAMSize] = 8
	s.mem[RegPortDes] = 0x03
	if cfg.HasDC {
		binary.LittleEndian.PutUint16(s.mem[RegESCSup:], 0x000C) // DC + 64-bit DC
	}
	binary.LittleEndian.PutUint16(s.mem[RegAlias:], cfg.Alias)
	binary.LittleEndian.PutUint16(s.mem[RegDLStat:], 0x0013) // Operation + PDI WD OK + Port0 link
	binary.LittleEndian.PutUint16(s.mem[RegALStat:], uint16(StateInit))
	s.mem[RegWDStatus] = 0x01

	// Default SM0/SM1 mailbox & SM2/SM3 PDO registers.
	inBytes, _ := parseHexBytes(cfg.InputHex)
	outBytes, _ := parseHexBytes(cfg.OutputHex)
	s.writeSM(0, MbxSM0Addr, MbxSM0Len, 0x26, 0x01)
	s.writeSM(1, MbxSM1Addr, MbxSM1Len, 0x22, 0x01)
	s.writeSM(2, PDOSM2Addr, uint16(len(outBytes)), 0x44, 0x01)
	s.writeSM(3, PDOSM3Addr, uint16(len(inBytes)), 0x00, 0x01)
	copy(s.mem[PDOSM2Addr:], outBytes)
	copy(s.mem[PDOSM3Addr:], inBytes)

	// Populate SII EEPROM words (ethercattype.h:299-309).
	s.putSIIU32(SIIWordManuf, cfg.VendorID)
	s.putSIIU32(SIIWordID, cfg.ProductCode)
	s.putSIIU32(SIIWordRev, cfg.RevisionNo)
	s.putSIIU32(0x000E, cfg.SerialNo)
	s.putSIIU16(SIIWordRxMbxAdr, MbxSM0Addr)
	s.putSIIU16(SIIWordRxMbxAdr+1, MbxSM0Len)
	s.putSIIU16(SIIWordTxMbxAdr, MbxSM1Addr)
	s.putSIIU16(SIIWordTxMbxAdr+1, MbxSM1Len)
	s.putSIIU16(SIIWordMbxProto, 0x001E) // EoE|CoE|FoE|SoE

	// Seed CoE Object Dictionary.
	s.putODU32(0x1000, 0, "Device Type", false, 0x00001389)
	s.putODStr(0x1008, 0, "Manufacturer Device Name", cfg.Name)
	s.putODStr(0x1009, 0, "Hardware Version", "1.0")
	s.putODStr(0x100A, 0, "Software Version", "1.4.0")
	s.putODU8(0x1018, 0, "Identity Count", false, 4)
	s.putODU32(0x1018, 1, "Vendor ID", false, cfg.VendorID)
	s.putODU32(0x1018, 2, "Product Code", false, cfg.ProductCode)
	s.putODU32(0x1018, 3, "Revision Number", false, cfg.RevisionNo)
	s.putODU32(0x1018, 4, "Serial Number", false, cfg.SerialNo)
	s.putODU8(0x1600, 0, "RxPDO Mapping Count", true, 1)
	s.putODU32(0x1600, 1, "RxPDO Map 1", true, 0x70000110)
	s.putODU8(0x1A00, 0, "TxPDO Mapping Count", true, 1)
	s.putODU32(0x1A00, 1, "TxPDO Map 1", true, 0x60000110)
	s.putODU8(0x6000, 0, "Inputs Count", false, 2)
	s.putODBytes(0x6000, 1, "AI/DI Input Value", 0x0006, false, pad2(inBytes))
	s.putODU16(0x6000, 2, "Status Word", false, 0x0001)
	s.putODU8(0x7000, 0, "Outputs Count", false, 2)
	s.putODBytes(0x7000, 1, "AO/DO Output Value", 0x0006, true, pad2(outBytes))
	s.putODU16(0x7000, 2, "Control Word", true, 0x0000)

	// Seed SoE IDNs.
	s.soes[16] = &SoEParam{IDN: 16, Name: "AT Configuration", Value: []byte{0x01, 0x00}, Hex: "01 00"}
	s.soes[24] = &SoEParam{IDN: 24, Name: "MDT Configuration", Value: []byte{0x02, 0x00}, Hex: "02 00"}
	s.soes[0x8001] = &SoEParam{IDN: 0x8001, Name: "Velocity Loop Gain", Value: []byte{0xE8, 0x03}, Hex: "E8 03"}

	return s
}

func pad2(b []byte) []byte {
	out := make([]byte, 2)
	copy(out, b)
	return out
}

func (s *escSlave) writeSM(idx int, addr, length uint16, ctrl, act byte) {
	off := int(RegSM0) + idx*8
	binary.LittleEndian.PutUint16(s.mem[off:off+2], addr)
	binary.LittleEndian.PutUint16(s.mem[off+2:off+4], length)
	s.mem[off+4] = ctrl
	s.mem[off+5] = 0
	s.mem[off+6] = act
	s.mem[off+7] = 0
}

func (s *escSlave) putSIIU16(word uint16, v uint16) {
	off := int(word) * 2
	if off+2 <= len(s.sii) {
		binary.LittleEndian.PutUint16(s.sii[off:off+2], v)
	}
}

func (s *escSlave) putSIIU32(word uint16, v uint32) {
	off := int(word) * 2
	if off+4 <= len(s.sii) {
		binary.LittleEndian.PutUint32(s.sii[off:off+4], v)
	}
}

func (s *escSlave) putODBytes(idx uint16, sub uint8, name string, dt uint16, writable bool, data []byte) {
	s.od[odKey(idx, sub)] = &ODEntry{Index: idx, SubIndex: sub, Name: name, DataType: dt, Writable: writable, Data: append([]byte(nil), data...), Text: formatHex(data)}
}
func (s *escSlave) putODU8(idx uint16, sub uint8, name string, writable bool, v uint8) {
	s.putODBytes(idx, sub, name, 0x0005, writable, []byte{v})
}
func (s *escSlave) putODU16(idx uint16, sub uint8, name string, writable bool, v uint16) {
	b := make([]byte, 2)
	binary.LittleEndian.PutUint16(b, v)
	s.putODBytes(idx, sub, name, 0x0006, writable, b)
}
func (s *escSlave) putODU32(idx uint16, sub uint8, name string, writable bool, v uint32) {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, v)
	s.putODBytes(idx, sub, name, 0x0007, writable, b)
}
func (s *escSlave) putODStr(idx uint16, sub uint8, name, val string) {
	s.od[odKey(idx, sub)] = &ODEntry{Index: idx, SubIndex: sub, Name: name, DataType: 0x0009, Writable: false, Data: []byte(val), Text: val}
}

func (s *escSlave) stationAddr() uint16 {
	return binary.LittleEndian.Uint16(s.mem[RegStAdr : RegStAdr+2])
}

func (s *escSlave) alStatus() uint8 {
	return s.mem[RegALStat]
}

func (s *escSlave) alStatusCode() uint16 {
	return binary.LittleEndian.Uint16(s.mem[RegALStatCode : RegALStatCode+2])
}

func (s *escSlave) setALStatus(st uint8, code uint16) {
	binary.LittleEndian.PutUint16(s.mem[RegALStat:RegALStat+2], uint16(st))
	binary.LittleEndian.PutUint16(s.mem[RegALStatCode:RegALStatCode+2], code)
}

func (s *escSlave) currentDCNs() uint64 {
	ns := time.Now().UnixNano() - ECATEpochUnixDiff*1_000_000_000 + s.dcOffset
	if ns < 0 {
		ns = 0
	}
	return uint64(ns)
}

// writeALControl enforces SOES/ETG.1000 ESM state transition matrix (soes_esc.c:1120-1290).
func (s *escSlave) writeALControl(val uint16) {
	req := uint8(val & 0x001F)
	cur := s.mem[RegALStat] & 0x001F
	ack := (req & StateAck) != 0
	target := req & 0x0F
	curBase := cur & 0x0F

	if ack || target == StateInit {
		cur = curBase
	}
	if (cur&StateError) != 0 && !ack {
		return // remain in error until acknowledged
	}
	if target == curBase {
		s.setALStatus(target, ALErrNone)
		return
	}
	valid := false
	switch (uint16(target) << 4) | uint16(curBase) {
	case 0x21, 0x31, 0x12, 0x42, 0x13, 0x14, 0x24, 0x84, 0x18, 0x28, 0x48:
		valid = true
	}
	if !valid {
		s.setALStatus(curBase|StateError, ALErrInvalidStateChg)
		return
	}
	s.setALStatus(target, ALErrNone)
}

func (s *escSlave) handleEEPControl(ctl uint16) {
	cmd := ctl & 0x0300
	wordAddr := binary.LittleEndian.Uint16(s.mem[RegEEPAdr : RegEEPAdr+2])
	byteOff := int(wordAddr) * 2
	switch cmd {
	case EEPCmdRead:
		if byteOff+8 <= len(s.sii) {
			copy(s.mem[RegEEPDat:RegEEPDat+8], s.sii[byteOff:byteOff+8])
		} else if byteOff+4 <= len(s.sii) {
			copy(s.mem[RegEEPDat:RegEEPDat+4], s.sii[byteOff:byteOff+4])
		}
		binary.LittleEndian.PutUint16(s.mem[RegEEPCtl:RegEEPCtl+2], EEPStatR64|0x0100)
	case EEPCmdWrite & 0x0300:
		if byteOff+2 <= len(s.sii) {
			copy(s.sii[byteOff:byteOff+2], s.mem[RegEEPDat:RegEEPDat+2])
		}
		binary.LittleEndian.PutUint16(s.mem[RegEEPCtl:RegEEPCtl+2], 0x0200)
	default:
		binary.LittleEndian.PutUint16(s.mem[RegEEPCtl:RegEEPCtl+2], EEPStatR64)
	}
}

func (s *escSlave) readPhysical(ado uint16, length int) []byte {
	if ado == RegDCSysTime || ado == RegDCSOF {
		b := make([]byte, 8)
		binary.LittleEndian.PutUint64(b, s.currentDCNs())
		if length <= 8 {
			return b[:length]
		}
		return b
	}
	if ado == MbxSM1Addr && len(s.mbxOut) > 0 {
		pkt := s.mbxOut[0]
		s.mbxOut = s.mbxOut[1:]
		if len(s.mbxOut) == 0 {
			s.mem[RegSM1Stat] &^= 0x08
		}
		out := make([]byte, length)
		copy(out, pkt)
		return out
	}
	out := make([]byte, length)
	if int(ado) < len(s.mem) {
		copy(out, s.mem[ado:])
	}
	return out
}

func (s *escSlave) writePhysical(ado uint16, data []byte) {
	if ado == RegDCTime0 {
		// Latch port timestamp registers on BWR/APWR/FPWR to 0x0900
		now32 := uint32(s.currentDCNs() & 0xFFFFFFFF)
		binary.LittleEndian.PutUint32(s.mem[RegDCTime0:RegDCTime0+4], now32)
		binary.LittleEndian.PutUint32(s.mem[RegDCTime0+4:RegDCTime0+8], now32+150)
		binary.LittleEndian.PutUint64(s.mem[RegDCSOF:RegDCSOF+8], s.currentDCNs())
		return
	}
	if ado == RegDCSysOffset && len(data) >= 8 {
		s.dcOffset = int64(binary.LittleEndian.Uint64(data[0:8]))
	}
	if ado == MbxSM0Addr {
		if int(ado)+len(data) <= len(s.mem) {
			copy(s.mem[ado:], data)
		}
		s.mem[RegSM0Stat] |= 0x08
		s.handleMailboxWrite(data)
		return
	}
	if int(ado)+len(data) <= len(s.mem) {
		copy(s.mem[ado:], data)
	}
	if ado <= RegALCtl && ado+uint16(len(data)) >= RegALCtl+2 {
		s.writeALControl(binary.LittleEndian.Uint16(s.mem[RegALCtl : RegALCtl+2]))
	}
	if ado <= RegEEPCtl && ado+uint16(len(data)) >= RegEEPCtl+2 {
		s.handleEEPControl(binary.LittleEndian.Uint16(s.mem[RegEEPCtl : RegEEPCtl+2]))
	}
	if ado == PDOSM2Addr && len(data) > 0 {
		s.cfg.OutputHex = formatHex(data)
		s.putODBytes(0x7000, 1, "AO/DO Output Value", 0x0006, true, pad2(data))
	}
}

func (s *escSlave) processLogical(cmd byte, lad uint32, data []byte) (wkcInc uint16) {
	var didRead, didWrite bool
	for n := 0; n < 8; n++ {
		off := int(RegFMMU0) + n*16
		if s.mem[off+12] != 0x01 { // FMMUactive
			continue
		}
		logStart := binary.LittleEndian.Uint32(s.mem[off : off+4])
		logLen := int(binary.LittleEndian.Uint16(s.mem[off+4 : off+6]))
		physStart := int(binary.LittleEndian.Uint16(s.mem[off+8 : off+10]))
		fmmuType := s.mem[off+11] // 1=Read (slave->master Input), 2=Write (master->slave Output)
		if logLen <= 0 || physStart+logLen > len(s.mem) {
			continue
		}
		reqStart := lad
		reqEnd := lad + uint32(len(data))
		mapEnd := logStart + uint32(logLen)
		if reqEnd <= logStart || reqStart >= mapEnd {
			continue
		}
		ovStart := reqStart
		if logStart > ovStart {
			ovStart = logStart
		}
		ovEnd := reqEnd
		if mapEnd < ovEnd {
			ovEnd = mapEnd
		}
		cnt := int(ovEnd - ovStart)
		dataOff := int(ovStart - reqStart)
		physOff := physStart + int(ovStart-logStart)

		if (cmd == CmdLRD || cmd == CmdLRW) && fmmuType == 0x01 {
			copy(data[dataOff:dataOff+cnt], s.mem[physOff:physOff+cnt])
			didRead = true
		}
		if (cmd == CmdLWR || cmd == CmdLRW) && fmmuType == 0x02 {
			copy(s.mem[physOff:physOff+cnt], data[dataOff:dataOff+cnt])
			if physOff == int(PDOSM2Addr) {
				s.cfg.OutputHex = formatHex(data[dataOff : dataOff+cnt])
				s.putODBytes(0x7000, 1, "AO/DO Output Value", 0x0006, true, pad2(data[dataOff:dataOff+cnt]))
			}
			didWrite = true
		}
	}
	if cmd == CmdLRW {
		if didRead {
			wkcInc += 1
		}
		if didWrite {
			wkcInc += 2
		}
	} else if didRead || didWrite {
		wkcInc = 1
	}
	return wkcInc
}

func (s *escSlave) queueMbx(mtype byte, payload []byte) {
	s.mbxCnt++
	if s.mbxCnt == 0 || s.mbxCnt > 7 {
		s.mbxCnt = 1
	}
	hdr := EncodeMailboxHeader(MailboxHeader{
		Length:  uint16(len(payload)),
		Address: s.stationAddr(),
		Type:    mtype,
		Counter: s.mbxCnt,
	})
	pkt := append(hdr, payload...)
	s.mbxOut = append(s.mbxOut, pkt)
	s.mem[RegSM1Stat] |= 0x08
	s.mem[RegSM0Stat] &^= 0x08
}

func (s *escSlave) handleMailboxWrite(raw []byte) {
	mh, err := DecodeMailboxHeader(raw)
	if err != nil {
		s.queueMbxErr(MbxErrSyntax)
		return
	}
	if int(mh.Length)+6 > len(raw) {
		s.queueMbxErr(MbxErrSize)
		return
	}
	body := raw[6 : 6+mh.Length]
	switch mh.Type {
	case MbxTypeCoE:
		s.handleCoE(body)
	case MbxTypeFoE:
		s.handleFoE(body)
	case MbxTypeSoE:
		s.handleSoE(body)
	case MbxTypeEoE:
		s.handleEoE(body)
	default:
		s.queueMbxErr(MbxErrUnsupported)
	}
}

func (s *escSlave) queueMbxErr(detail uint16) {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint16(b[0:2], 0x0001)
	binary.LittleEndian.PutUint16(b[2:4], detail)
	s.queueMbx(MbxTypeErr, b)
}

func (s *escSlave) handleCoE(body []byte) {
	if len(body) < 3 {
		s.queueMbxErr(MbxErrTooShort)
		return
	}
	cw := binary.LittleEndian.Uint16(body[0:2])
	svc := (cw >> 12) & 0x0F
	p := body[2:]
	switch svc {
	case CoEServiceSDOReq:
		s.handleSDOReq(p)
	case CoEServiceSDOInfo:
		s.handleSDOInfo(p)
	default:
		s.queueMbxErr(MbxErrService)
	}
}

func (s *escSlave) queueCoERes(svc uint16, payload []byte) {
	out := make([]byte, 2+len(payload))
	binary.LittleEndian.PutUint16(out[0:2], svc<<12)
	copy(out[2:], payload)
	s.queueMbx(MbxTypeCoE, out)
}

func (s *escSlave) queueSDOAbort(idx uint16, sub uint8, code uint32) {
	p := make([]byte, 8)
	p[0] = SDOCmdAbort
	binary.LittleEndian.PutUint16(p[1:3], idx)
	p[3] = sub
	binary.LittleEndian.PutUint32(p[4:8], code)
	s.queueCoERes(CoEServiceSDORes, p)
}

func (s *escSlave) handleSDOReq(p []byte) {
	if len(p) < 1 {
		return
	}
	cs := p[0]
	ccs := cs >> 5
	switch ccs {
	case 2: // Initiate Upload
		if len(p) < 4 {
			s.queueSDOAbort(0, 0, AbortInvalidCmd)
			return
		}
		idx := binary.LittleEndian.Uint16(p[1:3])
		sub := p[3]
		ent, ok := s.od[odKey(idx, sub)]
		if !ok {
			if s.hasODIndex(idx) {
				s.queueSDOAbort(idx, sub, AbortNoSubIndex)
			} else {
				s.queueSDOAbort(idx, sub, AbortNoObject)
			}
			return
		}
		if len(ent.Data) <= 4 {
			res := make([]byte, 8)
			res[0] = 0x43 | byte((4-len(ent.Data))<<2)
			binary.LittleEndian.PutUint16(res[1:3], idx)
			res[3] = sub
			copy(res[4:8], ent.Data)
			s.queueCoERes(CoEServiceSDORes, res)
		} else {
			s.sdoUlBuf = append([]byte(nil), ent.Data...)
			s.sdoUlOff = 0
			s.sdoUlTog = 0
			res := make([]byte, 8)
			res[0] = 0x41
			binary.LittleEndian.PutUint16(res[1:3], idx)
			res[3] = sub
			binary.LittleEndian.PutUint32(res[4:8], uint32(len(ent.Data)))
			s.queueCoERes(CoEServiceSDORes, res)
		}

	case 3: // Upload Segment
		tog := cs & 0x10
		if tog != s.sdoUlTog {
			s.queueSDOAbort(0, 0, AbortToggle)
			return
		}
		rem := len(s.sdoUlBuf) - s.sdoUlOff
		if rem < 0 {
			rem = 0
		}
		n := rem
		last := byte(0)
		if n > 7 {
			n = 7
		} else {
			last = 1
		}
		res := make([]byte, 8)
		res[0] = tog | byte((7-n)<<1) | last
		copy(res[1:1+n], s.sdoUlBuf[s.sdoUlOff:s.sdoUlOff+n])
		s.sdoUlOff += n
		s.sdoUlTog ^= 0x10
		s.queueCoERes(CoEServiceSDORes, res)

	case 1: // Initiate Download
		if len(p) < 8 {
			s.queueSDOAbort(0, 0, AbortInvalidCmd)
			return
		}
		idx := binary.LittleEndian.Uint16(p[1:3])
		sub := p[3]
		ent, ok := s.od[odKey(idx, sub)]
		if !ok {
			s.queueSDOAbort(idx, sub, AbortNoObject)
			return
		}
		if !ent.Writable {
			s.queueSDOAbort(idx, sub, AbortReadOnly)
			return
		}
		if cs&0x02 != 0 { // Expedited
			n := 4 - int((cs>>2)&0x03)
			if cs&0x01 == 0 {
				n = 4
			}
			ent.Data = append([]byte(nil), p[4:4+n]...)
			ent.Text = formatHex(ent.Data)
			if idx == 0x7000 && sub == 1 {
				copy(s.mem[PDOSM2Addr:], ent.Data)
				s.cfg.OutputHex = ent.Text
			}
			res := make([]byte, 8)
			res[0] = 0x60
			binary.LittleEndian.PutUint16(res[1:3], idx)
			res[3] = sub
			s.queueCoERes(CoEServiceSDORes, res)
		} else {
			total := int(binary.LittleEndian.Uint32(p[4:8]))
			s.sdoDlIdx, s.sdoDlSub, s.sdoDlSize, s.sdoDlTog = idx, sub, total, 0
			s.sdoDlBuf = nil
			if len(p) > 8 {
				s.sdoDlBuf = append(s.sdoDlBuf, p[8:]...)
				if len(s.sdoDlBuf) >= total {
					ent.Data = s.sdoDlBuf[:total]
					ent.Text = formatHex(ent.Data)
				}
			}
			res := make([]byte, 8)
			res[0] = 0x60
			binary.LittleEndian.PutUint16(res[1:3], idx)
			res[3] = sub
			s.queueCoERes(CoEServiceSDORes, res)
		}

	case 0: // Download Segment
		tog := cs & 0x10
		if tog != s.sdoDlTog {
			s.queueSDOAbort(s.sdoDlIdx, s.sdoDlSub, AbortToggle)
			return
		}
		n := 7 - int((cs>>1)&0x07)
		if n > 0 && 1+n <= len(p) {
			s.sdoDlBuf = append(s.sdoDlBuf, p[1:1+n]...)
		}
		if cs&0x01 != 0 {
			if ent, ok := s.od[odKey(s.sdoDlIdx, s.sdoDlSub)]; ok {
				ent.Data = append([]byte(nil), s.sdoDlBuf...)
				ent.Text = formatHex(ent.Data)
			}
		}
		res := make([]byte, 8)
		res[0] = 0x20 | tog
		s.sdoDlTog ^= 0x10
		s.queueCoERes(CoEServiceSDORes, res)

	default:
		s.queueSDOAbort(0, 0, AbortInvalidCmd)
	}
}

func (s *escSlave) hasODIndex(idx uint16) bool {
	for _, e := range s.od {
		if e.Index == idx {
			return true
		}
	}
	return false
}

func (s *escSlave) uniqueODIndices() []uint16 {
	seen := map[uint16]bool{}
	var out []uint16
	for _, e := range s.od {
		if !seen[e.Index] {
			seen[e.Index] = true
			out = append(out, e.Index)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func (s *escSlave) handleSDOInfo(p []byte) {
	if len(p) < 4 {
		return
	}
	op := p[0] & 0x7F
	switch op {
	case SDOInfoListReq:
		indices := s.uniqueODIndices()
		var buf bytes.Buffer
		buf.Write([]byte{SDOInfoListRes, 0, 0, 0})
		_ = binary.Write(&buf, binary.LittleEndian, uint16(1)) // ListType=All
		for _, id := range indices {
			_ = binary.Write(&buf, binary.LittleEndian, id)
		}
		s.queueCoERes(CoEServiceSDOInfo, buf.Bytes())
	case SDOInfoObjReq:
		if len(p) < 6 {
			return
		}
		idx := binary.LittleEndian.Uint16(p[4:6])
		var maxSub uint8
		var name string
		var dt uint16 = 0x0007
		found := false
		for _, e := range s.od {
			if e.Index == idx {
				found = true
				if e.SubIndex >= maxSub {
					maxSub = e.SubIndex
				}
				if e.SubIndex == 0 || name == "" {
					name = e.Name
					dt = e.DataType
				}
			}
		}
		if !found {
			s.queueSDOInfoErr(AbortNoObject)
			return
		}
		var buf bytes.Buffer
		buf.Write([]byte{SDOInfoObjRes, 0, 0, 0})
		_ = binary.Write(&buf, binary.LittleEndian, idx)
		_ = binary.Write(&buf, binary.LittleEndian, dt)
		buf.WriteByte(maxSub)
		objCode := byte(7)
		if maxSub > 0 {
			objCode = 9
		}
		buf.WriteByte(objCode)
		buf.WriteString(name)
		s.queueCoERes(CoEServiceSDOInfo, buf.Bytes())
	case SDOInfoEntryReq:
		if len(p) < 8 {
			return
		}
		idx := binary.LittleEndian.Uint16(p[4:6])
		sub := p[6]
		ent, ok := s.od[odKey(idx, sub)]
		if !ok {
			s.queueSDOInfoErr(AbortNoSubIndex)
			return
		}
		var buf bytes.Buffer
		buf.Write([]byte{SDOInfoEntryRes, 0, 0, 0})
		_ = binary.Write(&buf, binary.LittleEndian, idx)
		buf.WriteByte(sub)
		buf.WriteByte(0x01) // ValueInfo: ObjAccess
		_ = binary.Write(&buf, binary.LittleEndian, ent.DataType)
		_ = binary.Write(&buf, binary.LittleEndian, uint16(len(ent.Data)*8))
		acc := uint16(0x07)
		if ent.Writable {
			acc = 0x3F
		}
		_ = binary.Write(&buf, binary.LittleEndian, acc)
		buf.WriteString(ent.Name)
		s.queueCoERes(CoEServiceSDOInfo, buf.Bytes())
	}
}

func (s *escSlave) queueSDOInfoErr(code uint32) {
	b := make([]byte, 8)
	b[0] = SDOInfoErrRes
	binary.LittleEndian.PutUint32(b[4:8], code)
	s.queueCoERes(CoEServiceSDOInfo, b)
}

func (s *escSlave) handleFoE(body []byte) {
	if len(body) < 6 {
		s.queueFoEErr(FoEErrIllegal, "FoE header too short")
		return
	}
	op := body[0]
	dw := binary.LittleEndian.Uint32(body[2:6])
	switch op {
	case FoEOpRRQ:
		name := filepath.Base(strings.TrimRight(string(body[6:]), "\x00"))
		if name == "" || name == "." {
			s.queueFoEErr(FoEErrNotFound, "empty filename")
			return
		}
		data, err := os.ReadFile(filepath.Join(s.fileDir, name))
		if err != nil {
			s.queueFoEErr(FoEErrNotFound, "file not found: "+name)
			return
		}
		s.foeMode = FoEOpRRQ
		s.foeFile = name
		s.foeBuf = data
		s.foeOff = 0
		s.foePkt = 1
		s.sendNextFoEData()
	case FoEOpAck:
		if s.foeMode != FoEOpRRQ {
			return
		}
		if s.foeOff < len(s.foeBuf) || (len(s.foeBuf) > 0 && s.foeOff == len(s.foeBuf) && len(s.foeBuf)%FoEMaxChunk == 0) {
			s.sendNextFoEData()
		} else {
			s.foeMode = 0
		}
	case FoEOpWRQ:
		name := filepath.Base(strings.TrimRight(string(body[6:]), "\x00"))
		if name == "" || name == "." {
			s.queueFoEErr(FoEErrIllegal, "invalid filename")
			return
		}
		s.foeMode = FoEOpWRQ
		s.foeFile = name
		s.foeBuf = nil
		s.foePkt = 0
		s.queueFoEAck(0)
		s.foePkt = 1
	case FoEOpData:
		if s.foeMode != FoEOpWRQ {
			s.queueFoEErr(FoEErrIllegal, "not in WRQ state")
			return
		}
		if dw != s.foePkt {
			s.queueFoEErr(FoEErrPacketNo, fmt.Sprintf("expected pkt %d got %d", s.foePkt, dw))
			return
		}
		chunk := body[6:]
		s.foeBuf = append(s.foeBuf, chunk...)
		s.queueFoEAck(s.foePkt)
		s.foePkt++
		if len(chunk) < FoEMaxChunk {
			if s.fileDir != "" {
				_ = os.MkdirAll(s.fileDir, 0o755)
				_ = os.WriteFile(filepath.Join(s.fileDir, s.foeFile), s.foeBuf, 0o644)
			}
			s.foeMode = 0
		}
	}
}

func (s *escSlave) sendNextFoEData() {
	rem := len(s.foeBuf) - s.foeOff
	if rem > FoEMaxChunk {
		rem = FoEMaxChunk
	}
	b := make([]byte, 6+rem)
	b[0] = FoEOpData
	binary.LittleEndian.PutUint32(b[2:6], s.foePkt)
	if rem > 0 {
		copy(b[6:], s.foeBuf[s.foeOff:s.foeOff+rem])
	}
	s.foeOff += rem
	s.foePkt++
	s.queueMbx(MbxTypeFoE, b)
	if rem < FoEMaxChunk {
		s.foeMode = 0
	}
}

func (s *escSlave) queueFoEAck(pkt uint32) {
	b := make([]byte, 6)
	b[0] = FoEOpAck
	binary.LittleEndian.PutUint32(b[2:6], pkt)
	s.queueMbx(MbxTypeFoE, b)
}

func (s *escSlave) queueFoEErr(code uint32, msg string) {
	b := make([]byte, 6+len(msg))
	b[0] = FoEOpErr
	binary.LittleEndian.PutUint32(b[2:6], code)
	copy(b[6:], msg)
	s.queueMbx(MbxTypeFoE, b)
	s.foeMode = 0
}

func (s *escSlave) handleSoE(body []byte) {
	if len(body) < 4 {
		return
	}
	op := body[0] & 0x07
	elem := body[1]
	idn := binary.LittleEndian.Uint16(body[2:4])
	drive := body[0] & 0xE0
	switch op {
	case SoEOpReadReq:
		prm, ok := s.soes[idn]
		if !ok {
			res := make([]byte, 6)
			res[0] = drive | 0x10 | SoEOpReadRes
			res[1] = elem
			binary.LittleEndian.PutUint16(res[2:4], idn)
			binary.LittleEndian.PutUint16(res[4:6], 0x1001) // No IDN
			s.queueMbx(MbxTypeSoE, res)
			return
		}
		res := make([]byte, 4+len(prm.Value))
		res[0] = drive | SoEOpReadRes
		res[1] = elem
		binary.LittleEndian.PutUint16(res[2:4], idn)
		copy(res[4:], prm.Value)
		s.queueMbx(MbxTypeSoE, res)
	case SoEOpWriteReq:
		prm, ok := s.soes[idn]
		if !ok {
			res := make([]byte, 6)
			res[0] = drive | 0x10 | SoEOpWriteRes
			res[1] = elem
			binary.LittleEndian.PutUint16(res[2:4], idn)
			binary.LittleEndian.PutUint16(res[4:6], 0x1001)
			s.queueMbx(MbxTypeSoE, res)
			return
		}
		prm.Value = append([]byte(nil), body[4:]...)
		prm.Hex = formatHex(prm.Value)
		res := make([]byte, 4)
		res[0] = drive | SoEOpWriteRes
		res[1] = elem
		binary.LittleEndian.PutUint16(res[2:4], idn)
		s.queueMbx(MbxTypeSoE, res)
	}
}

func (s *escSlave) handleEoE(body []byte) {
	if len(body) < 4 {
		return
	}
	fi1 := binary.LittleEndian.Uint16(body[0:2])
	ft := fi1 & 0x0F
	port := fi1 & 0xF0
	switch ft {
	case EoESetIPReq:
		if len(body) >= 4+58 {
			flags := binary.LittleEndian.Uint32(body[4:8])
			p := body[8:]
			if flags&EoEParamMac != 0 {
				copy(s.eoe.MAC[:], p[0:6])
			}
			// Reversed IPv4 order per ethercateoe.c:24-44
			if flags&EoEParamIP != 0 {
				s.eoe.IP = [4]byte{p[9], p[8], p[7], p[6]}
			}
			if flags&EoEParamSubnet != 0 {
				s.eoe.Subnet = [4]byte{p[13], p[12], p[11], p[10]}
			}
			if flags&EoEParamGateway != 0 {
				s.eoe.Gateway = [4]byte{p[17], p[16], p[15], p[14]}
			}
			if flags&EoEParamDNS != 0 {
				s.eoe.DNS = [4]byte{p[21], p[20], p[19], p[18]}
			}
			if flags&EoEParamDNSName != 0 {
				s.eoe.DNSName = strings.TrimRight(string(p[22:54]), "\x00")
			}
		}
		res := make([]byte, 4)
		binary.LittleEndian.PutUint16(res[0:2], EoESetIPRes|port)
		binary.LittleEndian.PutUint16(res[2:4], EoEResultSuccess)
		s.queueMbx(MbxTypeEoE, res)
	case EoEGetIPReq:
		res := make([]byte, 4+58)
		binary.LittleEndian.PutUint16(res[0:2], EoEGetIPRes|port)
		binary.LittleEndian.PutUint16(res[2:4], EoEResultSuccess)
		binary.LittleEndian.PutUint32(res[4:8], 0x3F)
		copy(res[8:14], s.eoe.MAC[:])
		res[14], res[15], res[16], res[17] = s.eoe.IP[3], s.eoe.IP[2], s.eoe.IP[1], s.eoe.IP[0]
		res[18], res[19], res[20], res[21] = s.eoe.Subnet[3], s.eoe.Subnet[2], s.eoe.Subnet[1], s.eoe.Subnet[0]
		res[22], res[23], res[24], res[25] = s.eoe.Gateway[3], s.eoe.Gateway[2], s.eoe.Gateway[1], s.eoe.Gateway[0]
		res[26], res[27], res[28], res[29] = s.eoe.DNS[3], s.eoe.DNS[2], s.eoe.DNS[1], s.eoe.DNS[0]
		copy(res[30:62], s.eoe.DNSName)
		s.queueMbx(MbxTypeEoE, res)
	default:
		res := make([]byte, 4)
		binary.LittleEndian.PutUint16(res[0:2], EoESetIPRes|port)
		binary.LittleEndian.PutUint16(res[2:4], EoEResultUnsup)
		s.queueMbx(MbxTypeEoE, res)
	}
}
