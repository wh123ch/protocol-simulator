package canopen

import (
	"encoding/binary"
	"fmt"
	"time"

	"protosim/protocols/can"
)

type coNode struct {
	cfg           NodeConfig
	od            odStore
	nmtState      byte
	ngToggle      byte
	lastHB        time.Time
	emcyHistory   []uint32
	pendingRPDO1  []byte // double-buffer for synchronous RPDO1
	lssSelected   bool
	lssSelStage   int // 0..3 matching Vendor/Product/Rev/Serial
	lssPendingID  byte
	lssPendingBPS int
	// SDO upload/download state (Segmented & Block)
	sdoUlIdx   uint16
	sdoUlSub   uint8
	sdoUlBuf   []byte
	sdoUlOff   int
	sdoUlTog   byte
	sdoUlBlk   bool
	sdoUlBlkSz int
	sdoUlCRC   bool
	sdoDlIdx   uint16
	sdoDlSub   uint8
	sdoDlBuf   []byte
	sdoDlSize  int
	sdoDlTog   byte
	sdoDlBlk   bool
	sdoDlBlkSz int
	sdoDlCRC   bool
	sdoDlSeq   byte
}

func newCONode(cfg NodeConfig) *coNode {
	return &coNode{
		cfg:      cfg,
		od:       newDefaultOD(cfg),
		nmtState: NMTStatePreOp, // after Boot-up
	}
}

func (n *coNode) sdoAbort(idx uint16, sub uint8, code uint32) can.Frame {
	d := make([]byte, 8)
	d[0] = 0x80
	binary.LittleEndian.PutUint16(d[1:3], idx)
	d[3] = sub
	binary.LittleEndian.PutUint32(d[4:8], code)
	return can.Frame{ID: COBID_TSDO + uint32(n.cfg.NodeID), DLC: 8, Data: d}
}

func (n *coNode) bootupFrame() can.Frame {
	return can.Frame{ID: COBID_HB + uint32(n.cfg.NodeID), DLC: 1, Data: []byte{NMTStateInit}}
}

func (n *coNode) hbFrame() can.Frame {
	return can.Frame{ID: COBID_HB + uint32(n.cfg.NodeID), DLC: 1, Data: []byte{n.nmtState}}
}

func (n *coNode) tpdo1Frame() can.Frame {
	ent := n.od[odKey(0x6000, 1)]
	d := make([]byte, 2)
	if ent != nil {
		copy(d, ent.Data)
	}
	return can.Frame{ID: COBID_TPDO1 + uint32(n.cfg.NodeID), DLC: byte(len(d)), Data: d}
}

func (n *coNode) emcyFrame(errCode uint16, errReg byte, infoCode uint32) can.Frame {
	// Record in OD 0x1001 & 0x1003 FIFO
	if er := n.od[odKey(0x1001, 0)]; er != nil {
		er.Data = []byte{errReg}
		er.Hex = formatHex(er.Data)
	}
	val := uint32(errCode) | (uint32(errReg) << 16)
	n.emcyHistory = append([]uint32{val}, n.emcyHistory...)
	if len(n.emcyHistory) > 8 {
		n.emcyHistory = n.emcyHistory[:8]
	}
	if cnt := n.od[odKey(0x1003, 0)]; cnt != nil {
		cnt.Data = []byte{byte(len(n.emcyHistory))}
		cnt.Hex = formatHex(cnt.Data)
	}
	for i, hv := range n.emcyHistory {
		b := make([]byte, 4)
		binary.LittleEndian.PutUint32(b, hv)
		n.od[odKey(0x1003, byte(i+1))] = &ODEntry{Index: 0x1003, SubIndex: byte(i + 1), Name: fmt.Sprintf("Error Field %d", i+1), DataType: 0x0007, Data: b, Hex: formatHex(b)}
	}

	d := make([]byte, 8)
	binary.LittleEndian.PutUint16(d[0:2], errCode)
	d[2] = errReg
	d[3] = 0 // errorBit
	binary.LittleEndian.PutUint32(d[4:8], infoCode)
	return can.Frame{ID: COBID_EMCY + uint32(n.cfg.NodeID), DLC: 8, Data: d}
}

func (n *coNode) handleFrame(f can.Frame) []can.Frame {
	if f.IsExt || f.IsErr {
		return nil
	}
	if f.ID == COBID_NMT && len(f.Data) >= 2 {
		target := f.Data[1]
		if target != 0 && target != n.cfg.NodeID {
			return nil
		}
		switch f.Data[0] {
		case NMTCmdStart:
			n.nmtState = NMTStateOp
		case NMTCmdStop:
			n.nmtState = NMTStateStopped
		case NMTCmdPreOp:
			n.nmtState = NMTStatePreOp
		case NMTCmdResetNode:
			n.od = newDefaultOD(n.cfg)
			n.nmtState = NMTStatePreOp
			return []can.Frame{n.bootupFrame()}
		case NMTCmdResetComm:
			n.nmtState = NMTStatePreOp
			return []can.Frame{n.bootupFrame()}
		}
		return nil
	}
	if f.ID == COBID_SYNC && n.nmtState == NMTStateOp {
		// Commit buffered synchronous RPDO1 & transmit TPDO1 if sync type (1..240)
		if len(n.pendingRPDO1) > 0 {
			n.applyRPDO1(n.pendingRPDO1)
			n.pendingRPDO1 = nil
		}
		return []can.Frame{n.tpdo1Frame()}
	}
	if f.ID == COBID_HB+uint32(n.cfg.NodeID) && f.IsRTR {
		// Node Guarding RTR response: bit7 toggle + bits6..0 state
		b := (n.ngToggle << 7) | (n.nmtState & 0x7F)
		n.ngToggle ^= 1
		return []can.Frame{{ID: COBID_HB + uint32(n.cfg.NodeID), DLC: 1, Data: []byte{b}}}
	}
	if f.ID == COBID_RPDO1+uint32(n.cfg.NodeID) && n.nmtState == NMTStateOp {
		tt := byte(255)
		if e := n.od[odKey(0x1400, 2)]; e != nil && len(e.Data) > 0 {
			tt = e.Data[0]
		}
		if tt <= 240 {
			n.pendingRPDO1 = append([]byte(nil), f.Data...)
		} else {
			n.applyRPDO1(f.Data)
		}
		return nil
	}
	if f.ID == COBID_RSDO+uint32(n.cfg.NodeID) && len(f.Data) == 8 && (n.nmtState == NMTStatePreOp || n.nmtState == NMTStateOp) {
		return n.handleSDO(f.Data)
	}
	if f.ID == COBID_LSS_M && len(f.Data) == 8 {
		return n.handleLSS(f.Data)
	}
	return nil
}

func (n *coNode) applyRPDO1(data []byte) {
	if ent := n.od[odKey(0x6200, 1)]; ent != nil && len(data) > 0 {
		ent.Data = []byte{data[0]}
		ent.Hex = formatHex(ent.Data)
	}
}

func (n *coNode) handleSDO(d []byte) []can.Frame {
	if n.sdoDlBlk {
		// If client aborted
		if d[0] == 0x80 {
			n.sdoDlBlk = false
			return nil
		}
		// End block download request: ccs=6, cs=1 -> 0xC1 | (nnn<<1)
		if d[0]&0xE1 == 0xC1 && n.sdoDlSeq == 0xFF {
			nnn := int((d[0] >> 2) & 0x07)
			if nnn > 0 && len(n.sdoDlBuf) >= nnn {
				n.sdoDlBuf = n.sdoDlBuf[:len(n.sdoDlBuf)-nnn]
			}
			if n.sdoDlSize > 0 && len(n.sdoDlBuf) > n.sdoDlSize {
				n.sdoDlBuf = n.sdoDlBuf[:n.sdoDlSize]
			}
			if n.sdoDlCRC {
				wantCRC := binary.LittleEndian.Uint16(d[1:3])
				gotCRC := CRC16CCITT(n.sdoDlBuf)
				if wantCRC != gotCRC {
					n.sdoDlBlk = false
					return []can.Frame{n.sdoAbort(n.sdoDlIdx, n.sdoDlSub, AbortCRCError)}
				}
			}
			if ent, ok := n.od[odKey(n.sdoDlIdx, n.sdoDlSub)]; ok {
				ent.Data = append([]byte(nil), n.sdoDlBuf...)
				ent.Hex = formatHex(ent.Data)
			}
			n.sdoDlBlk = false
			return []can.Frame{{ID: COBID_TSDO + uint32(n.cfg.NodeID), DLC: 8, Data: []byte{0xA1, 0, 0, 0, 0, 0, 0, 0}}}
		}
		// Sub-block data frame: bit7=c, bits6..0=seqno (1..127)
		if n.sdoDlSeq != 0xFF {
			c := d[0]&0x80 != 0
			seq := d[0] & 0x7F
			if seq != n.sdoDlSeq {
				n.sdoDlBlk = false
				return []can.Frame{n.sdoAbort(n.sdoDlIdx, n.sdoDlSub, AbortInvalidSeqNo)}
			}
			n.sdoDlBuf = append(n.sdoDlBuf, d[1:8]...)
			if c || int(seq) >= n.sdoDlBlkSz {
				ack := []byte{0xA2, seq, byte(n.sdoDlBlkSz), 0, 0, 0, 0, 0}
				if c {
					n.sdoDlSeq = 0xFF // wait for end block download
				} else {
					n.sdoDlSeq = 1
				}
				return []can.Frame{{ID: COBID_TSDO + uint32(n.cfg.NodeID), DLC: 8, Data: ack}}
			}
			n.sdoDlSeq++
			return nil
		}
	}

	cs := d[0]
	ccs := cs >> 5
	switch ccs {
	case 4: // Abort
		n.sdoDlBlk, n.sdoUlBlk = false, false
		return nil

	case 2: // Initiate Upload
		idx := binary.LittleEndian.Uint16(d[1:3])
		sub := d[3]
		ent, ok := n.od[odKey(idx, sub)]
		if !ok {
			if n.od.hasIndex(idx) {
				return []can.Frame{n.sdoAbort(idx, sub, AbortNoSubIndex)}
			}
			return []can.Frame{n.sdoAbort(idx, sub, AbortNoObject)}
		}
		res := make([]byte, 8)
		if len(ent.Data) <= 4 {
			res[0] = 0x43 | byte((4-len(ent.Data))<<2)
			binary.LittleEndian.PutUint16(res[1:3], idx)
			res[3] = sub
			copy(res[4:8], ent.Data)
		} else {
			n.sdoUlIdx, n.sdoUlSub = idx, sub
			n.sdoUlBuf = append([]byte(nil), ent.Data...)
			n.sdoUlOff, n.sdoUlTog = 0, 0
			res[0] = 0x41
			binary.LittleEndian.PutUint16(res[1:3], idx)
			res[3] = sub
			binary.LittleEndian.PutUint32(res[4:8], uint32(len(ent.Data)))
		}
		return []can.Frame{{ID: COBID_TSDO + uint32(n.cfg.NodeID), DLC: 8, Data: res}}

	case 3: // Upload Segment
		tog := cs & 0x10
		if tog != n.sdoUlTog {
			return []can.Frame{n.sdoAbort(n.sdoUlIdx, n.sdoUlSub, AbortToggle)}
		}
		rem := len(n.sdoUlBuf) - n.sdoUlOff
		if rem < 0 {
			rem = 0
		}
		cnt := rem
		last := byte(0)
		if cnt > 7 {
			cnt = 7
		} else {
			last = 1
		}
		res := make([]byte, 8)
		res[0] = tog | byte((7-cnt)<<1) | last
		copy(res[1:1+cnt], n.sdoUlBuf[n.sdoUlOff:n.sdoUlOff+cnt])
		n.sdoUlOff += cnt
		n.sdoUlTog ^= 0x10
		return []can.Frame{{ID: COBID_TSDO + uint32(n.cfg.NodeID), DLC: 8, Data: res}}

	case 1: // Initiate Download
		idx := binary.LittleEndian.Uint16(d[1:3])
		sub := d[3]
		ent, ok := n.od[odKey(idx, sub)]
		if !ok {
			if n.od.hasIndex(idx) {
				return []can.Frame{n.sdoAbort(idx, sub, AbortNoSubIndex)}
			}
			return []can.Frame{n.sdoAbort(idx, sub, AbortNoObject)}
		}
		if !ent.Writable {
			return []can.Frame{n.sdoAbort(idx, sub, AbortWriteReadOnly)}
		}
		if cs&0x02 != 0 { // Expedited
			cnt := 4 - int((cs>>2)&0x03)
			if cs&0x01 == 0 {
				cnt = 4
			}
			val := append([]byte(nil), d[4:4+cnt]...)
			if idx == 0x1003 && sub == 0 && len(val) > 0 && val[0] == 0 {
				n.emcyHistory = nil
				if er := n.od[odKey(0x1001, 0)]; er != nil {
					er.Data = []byte{0}
					er.Hex = "00"
				}
			}
			ent.Data = val
			ent.Hex = formatHex(val)
		} else {
			n.sdoDlIdx, n.sdoDlSub = idx, sub
			n.sdoDlSize = int(binary.LittleEndian.Uint32(d[4:8]))
			n.sdoDlBuf, n.sdoDlTog = nil, 0
		}
		res := make([]byte, 8)
		res[0] = 0x60
		binary.LittleEndian.PutUint16(res[1:3], idx)
		res[3] = sub
		return []can.Frame{{ID: COBID_TSDO + uint32(n.cfg.NodeID), DLC: 8, Data: res}}

	case 0: // Download Segment
		tog := cs & 0x10
		if tog != n.sdoDlTog {
			return []can.Frame{n.sdoAbort(n.sdoDlIdx, n.sdoDlSub, AbortToggle)}
		}
		cnt := 7 - int((cs>>1)&0x07)
		if cnt > 0 {
			n.sdoDlBuf = append(n.sdoDlBuf, d[1:1+cnt]...)
		}
		if cs&0x01 != 0 {
			if ent, ok := n.od[odKey(n.sdoDlIdx, n.sdoDlSub)]; ok {
				ent.Data = append([]byte(nil), n.sdoDlBuf...)
				ent.Hex = formatHex(ent.Data)
			}
		}
		n.sdoDlTog ^= 0x10
		return []can.Frame{{ID: COBID_TSDO + uint32(n.cfg.NodeID), DLC: 8, Data: []byte{0x20 | tog, 0, 0, 0, 0, 0, 0, 0}}}

	case 5: // Block Upload (client -> server)
		subCmd := cs & 0x03
		if subCmd == 0 { // Initiate Block Upload
			idx := binary.LittleEndian.Uint16(d[1:3])
			sub := d[3]
			blkSz := int(d[4])
			if blkSz < 1 || blkSz > 127 {
				return []can.Frame{n.sdoAbort(idx, sub, AbortInvalidBlkSize)}
			}
			ent, ok := n.od[odKey(idx, sub)]
			if !ok {
				return []can.Frame{n.sdoAbort(idx, sub, AbortNoObject)}
			}
			n.sdoUlIdx, n.sdoUlSub = idx, sub
			n.sdoUlBuf = append([]byte(nil), ent.Data...)
			n.sdoUlOff, n.sdoUlBlk, n.sdoUlBlkSz = 0, true, blkSz
			n.sdoUlCRC = cs&0x04 != 0
			res := make([]byte, 8)
			res[0] = 0xC6 // scs=6, CRC+size
			binary.LittleEndian.PutUint16(res[1:3], idx)
			res[3] = sub
			binary.LittleEndian.PutUint32(res[4:8], uint32(len(ent.Data)))
			return []can.Frame{{ID: COBID_TSDO + uint32(n.cfg.NodeID), DLC: 8, Data: res}}
		}
		if subCmd == 3 || subCmd == 2 { // Start upload / Block response
			if subCmd == 2 && n.sdoUlOff >= len(n.sdoUlBuf) {
				// Send end block upload with CRC16
				nnn := (7 - (len(n.sdoUlBuf) % 7)) % 7
				crc := CRC16CCITT(n.sdoUlBuf)
				end := make([]byte, 8)
				end[0] = 0xC1 | byte(nnn<<2)
				binary.LittleEndian.PutUint16(end[1:3], crc)
				return []can.Frame{{ID: COBID_TSDO + uint32(n.cfg.NodeID), DLC: 8, Data: end}}
			}
			var out []can.Frame
			for seq := 1; seq <= n.sdoUlBlkSz && n.sdoUlOff < len(n.sdoUlBuf); seq++ {
				cnt := len(n.sdoUlBuf) - n.sdoUlOff
				last := byte(0)
				if cnt > 7 {
					cnt = 7
				} else {
					last = 0x80
				}
				pkt := make([]byte, 8)
				pkt[0] = last | byte(seq)
				copy(pkt[1:1+cnt], n.sdoUlBuf[n.sdoUlOff:n.sdoUlOff+cnt])
				n.sdoUlOff += cnt
				out = append(out, can.Frame{ID: COBID_TSDO + uint32(n.cfg.NodeID), DLC: 8, Data: pkt})
			}
			return out
		}
		if subCmd == 1 { // End Block Upload ACK
			n.sdoUlBlk = false
		}
		return nil

	case 6: // Initiate Block Download
		if cs&0x01 == 0 {
			idx := binary.LittleEndian.Uint16(d[1:3])
			sub := d[3]
			ent, ok := n.od[odKey(idx, sub)]
			if !ok {
				return []can.Frame{n.sdoAbort(idx, sub, AbortNoObject)}
			}
			if !ent.Writable {
				return []can.Frame{n.sdoAbort(idx, sub, AbortWriteReadOnly)}
			}
			n.sdoDlIdx, n.sdoDlSub = idx, sub
			n.sdoDlCRC = cs&0x04 != 0
			n.sdoDlSize = int(binary.LittleEndian.Uint32(d[4:8]))
			n.sdoDlBuf = nil
			n.sdoDlBlk, n.sdoDlBlkSz, n.sdoDlSeq = true, 127, 1
			res := make([]byte, 8)
			res[0] = 0xA4
			binary.LittleEndian.PutUint16(res[1:3], idx)
			res[3] = sub
			res[4] = byte(n.sdoDlBlkSz)
			return []can.Frame{{ID: COBID_TSDO + uint32(n.cfg.NodeID), DLC: 8, Data: res}}
		}
	}
	return []can.Frame{n.sdoAbort(0, 0, AbortInvalidCmd)}
}

func (n *coNode) handleLSS(d []byte) []can.Frame {
	reply := func(cs, errCode, spec byte) []can.Frame {
		out := make([]byte, 8)
		out[0], out[1], out[2] = cs, errCode, spec
		return []can.Frame{{ID: COBID_LSS_S, DLC: 8, Data: out}}
	}
	replyU32 := func(cs byte, v uint32) []can.Frame {
		out := make([]byte, 8)
		out[0] = cs
		binary.LittleEndian.PutUint32(out[1:5], v)
		return []can.Frame{{ID: COBID_LSS_S, DLC: 8, Data: out}}
	}

	switch d[0] {
	case LSSSwitchGlobal:
		n.lssSelected = d[1] == 1
		n.lssSelStage = 0
	case LSSSwitchSelVendor:
		if binary.LittleEndian.Uint32(d[1:5]) == n.cfg.VendorID {
			n.lssSelStage = 1
		} else {
			n.lssSelStage = 0
		}
	case LSSSwitchSelProduct:
		if n.lssSelStage == 1 && binary.LittleEndian.Uint32(d[1:5]) == n.cfg.ProductCode {
			n.lssSelStage = 2
		} else {
			n.lssSelStage = 0
		}
	case LSSSwitchSelRev:
		if n.lssSelStage == 2 && binary.LittleEndian.Uint32(d[1:5]) == n.cfg.RevisionNo {
			n.lssSelStage = 3
		} else {
			n.lssSelStage = 0
		}
	case LSSSwitchSelSerial:
		if n.lssSelStage == 3 && binary.LittleEndian.Uint32(d[1:5]) == n.cfg.SerialNo {
			n.lssSelected = true
			n.lssSelStage = 0
			return reply(LSSSwitchSelResp, 0, 0)
		}
		n.lssSelStage = 0
	case LSSCfgNodeID:
		if !n.lssSelected {
			return nil
		}
		nid := d[1]
		if nid < 1 || (nid > 127 && nid != NodeIDUnassigned) {
			return reply(LSSCfgNodeID, 0x01, 0)
		}
		n.lssPendingID = nid
		n.cfg.NodeID = nid
		return reply(LSSCfgNodeID, 0x00, 0)
	case LSSCfgBitTiming:
		if !n.lssSelected {
			return nil
		}
		tbl := map[byte]int{0: 1000000, 1: 800000, 2: 500000, 3: 250000, 4: 125000, 6: 50000, 7: 20000, 8: 10000}
		bps, ok := tbl[d[2]]
		if !ok {
			return reply(LSSCfgBitTiming, 0x01, 0)
		}
		n.lssPendingBPS = bps
		return reply(LSSCfgBitTiming, 0x00, 0)
	case LSSStoreCfg:
		if !n.lssSelected {
			return nil
		}
		return reply(LSSStoreCfg, 0x00, 0)
	case LSSInquireVendor:
		if n.lssSelected {
			return replyU32(LSSInquireVendor, n.cfg.VendorID)
		}
	case LSSInquireProduct:
		if n.lssSelected {
			return replyU32(LSSInquireProduct, n.cfg.ProductCode)
		}
	case LSSInquireRev:
		if n.lssSelected {
			return replyU32(LSSInquireRev, n.cfg.RevisionNo)
		}
	case LSSInquireSerial:
		if n.lssSelected {
			return replyU32(LSSInquireSerial, n.cfg.SerialNo)
		}
	case LSSInquireNodeID:
		if n.lssSelected {
			return reply(LSSInquireNodeID, n.cfg.NodeID, 0)
		}
	case LSSIdentNonCfgReq:
		if n.cfg.NodeID == NodeIDUnassigned {
			return reply(LSSIdentNonCfgResp, 0, 0)
		}
	case LSSFastscan:
		idNum := binary.LittleEndian.Uint32(d[1:5])
		bitCheck := d[5]
		lssSub := d[6]
		lssNext := d[7]
		vals := [4]uint32{n.cfg.VendorID, n.cfg.ProductCode, n.cfg.RevisionNo, n.cfg.SerialNo}
		if lssSub > 3 {
			return nil
		}
		myVal := vals[lssSub]
		if bitCheck == 0x80 {
			// Reset / confirm scan
			n.lssSelected = true
			return reply(LSSIdentSlave, 0, 0)
		}
		if bitCheck <= 31 {
			mask := ^uint32(0) << bitCheck
			if (myVal & mask) == (idNum & mask) {
				if lssSub == 3 && bitCheck == 0 && lssNext == 0 {
					n.lssSelected = true
				}
				return reply(LSSIdentSlave, 0, 0)
			}
		}
	}
	return nil
}
