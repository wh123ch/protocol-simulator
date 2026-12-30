package profinetio

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"strings"
	"time"

	"protosim/core"
)

const (
	// Verified block types (packet-dcerpc-pn-io.c:1385-1623).
	BlkExpectedIdentData uint16 = 0x0012
	BlkRealIdentData     uint16 = 0x0013
	BlkARData            uint16 = 0x0018
	BlkAPIData           uint16 = 0x001A
	BlkIOCRBlockReq      uint16 = 0x0102
	BlkAlarmCRBlockReq   uint16 = 0x0103
	BlkExpectedSubReq    uint16 = 0x0104
	BlkIOCRBlockRes      uint16 = 0x8102
	BlkAlarmCRBlockRes   uint16 = 0x8103
	BlkModuleDiffBlock   uint16 = 0x8104

	// Standard PNIO Read Record Indices.
	IdxDiagChannelSubslot uint16 = 0x800A
	IdxDiagAllSubslot     uint16 = 0x800C
	IdxExpectedIdent      uint16 = 0xE000
	IdxRealIdentAPI       uint16 = 0xE001
	IdxRealIdentDev       uint16 = 0xF000
	IdxDiagAllDevice      uint16 = 0xF00A
	IdxDiagAllDevExt      uint16 = 0xF80C
	IdxARData             uint16 = 0xF820
	IdxAPIData            uint16 = 0xF821
	IdxLogBookData        uint16 = 0xF830
	IdxPDRealData         uint16 = 0xF841

	// Alarm types (verified against packet-dcerpc-pn-io.c pn_io_alarm_type[]).
	AlarmTypeDiagnosis  uint16 = 0x0001
	AlarmTypeDiagnostic uint16 = AlarmTypeDiagnosis // alias for clarity
	AlarmTypeProcess    uint16 = 0x0002
	AlarmTypePull       uint16 = 0x0003
	AlarmTypePlug       uint16 = 0x0004
	AlarmTypeStatus     uint16 = 0x0005
	AlarmTypeUpdate     uint16 = 0x0006

	// SubmoduleState FormatIndicator & IdentInfo (packet-dcerpc-pn-io.c:22020-22065).
	SubStateFormatInd uint16 = 0x8000
	SubStateIdentOK   uint16 = SubStateFormatInd | (0 << 11) // 0x8000
	SubStateIdentSU   uint16 = SubStateFormatInd | (1 << 11) // 0x8800 Substitute
	SubStateIdentWR   uint16 = SubStateFormatInd | (2 << 11) // 0x9000 Wrong
	SubStateIdentNO   uint16 = SubStateFormatInd | (3 << 11) // 0x9800 Missing
)

// AlarmEntry describes a PROFINET IO alarm raised or received.
type AlarmEntry struct {
	Seq       uint16 `json:"seq"`
	Slot      uint16 `json:"slot"`
	Subslot   uint16 `json:"subslot"`
	AlarmType uint16 `json:"alarmType"`
	Message   string `json:"message"`
	Acked     bool   `json:"acked"`
	Time      string `json:"time"`
}

func alarmTypeName(t uint16) string {
	switch t {
	case AlarmTypeDiagnosis:
		return "Diagnosis (0x0001)"
	case AlarmTypeProcess:
		return "Process (0x0002)"
	case AlarmTypePull:
		return "Pull (0x0003)"
	case AlarmTypePlug:
		return "Plug (0x0004)"
	case AlarmTypeStatus:
		return "Status (0x0005)"
	case AlarmTypeUpdate:
		return "Update (0x0006)"
	default:
		return fmt.Sprintf("0x%04X", t)
	}
}

func encodeIOCRBlockReq(iocrType, iocrRef, frameID uint16, dataLen uint16, slotItems []SlotConfig) []byte {
	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, iocrType)         // 1=Input, 2=Output
	_ = binary.Write(&body, binary.BigEndian, iocrRef)          // IOCRReference
	_ = binary.Write(&body, binary.BigEndian, uint16(0x8892))   // LT
	_ = binary.Write(&body, binary.BigEndian, uint32(0x00000004)) // RT_CLASS_UDP
	if dataLen < 40 {
		dataLen = 40
	}
	_ = binary.Write(&body, binary.BigEndian, dataLen)
	_ = binary.Write(&body, binary.BigEndian, frameID)
	_ = binary.Write(&body, binary.BigEndian, uint16(32)) // SendClockFactor (1ms)
	_ = binary.Write(&body, binary.BigEndian, uint16(1))  // ReductionRatio
	_ = binary.Write(&body, binary.BigEndian, uint16(1))  // Phase
	_ = binary.Write(&body, binary.BigEndian, uint16(0))  // Sequence
	_ = binary.Write(&body, binary.BigEndian, uint32(0xFFFFFFFF)) // FrameSendOffset
	_ = binary.Write(&body, binary.BigEndian, uint16(3))  // WatchdogFactor
	_ = binary.Write(&body, binary.BigEndian, uint16(3))  // DataHoldFactor
	_ = binary.Write(&body, binary.BigEndian, uint16(0xC000)) // IOCRTagHeader
	body.Write(make([]byte, 6))                           // MulticastMAC
	_ = binary.Write(&body, binary.BigEndian, uint16(1))  // NumberOfAPIs
	_ = binary.Write(&body, binary.BigEndian, uint32(0))  // API 0
	_ = binary.Write(&body, binary.BigEndian, uint16(len(slotItems)))
	var off uint16
	for _, sl := range slotItems {
		_ = binary.Write(&body, binary.BigEndian, sl.Slot)
		_ = binary.Write(&body, binary.BigEndian, sl.Subslot)
		_ = binary.Write(&body, binary.BigEndian, off)
		off += 2
	}
	_ = binary.Write(&body, binary.BigEndian, uint16(len(slotItems))) // NumberOfIOCS
	for _, sl := range slotItems {
		_ = binary.Write(&body, binary.BigEndian, sl.Slot)
		_ = binary.Write(&body, binary.BigEndian, sl.Subslot)
		_ = binary.Write(&body, binary.BigEndian, off)
		off++
	}
	return wrapBlock(BlkIOCRBlockReq, body.Bytes())
}

func encodeIOCRBlockRes(iocrType, iocrRef, frameID uint16) []byte {
	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, iocrType)
	_ = binary.Write(&body, binary.BigEndian, iocrRef)
	_ = binary.Write(&body, binary.BigEndian, frameID)
	return wrapBlock(BlkIOCRBlockRes, body.Bytes())
}

func encodeAlarmCRBlockReq(localRef uint16) []byte {
	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, uint16(0x0001)) // AlarmCRType
	_ = binary.Write(&body, binary.BigEndian, uint16(0x8892)) // LT
	_ = binary.Write(&body, binary.BigEndian, uint32(0x00000002)) // RTA_CLASS_UDP
	_ = binary.Write(&body, binary.BigEndian, uint16(1))      // RTATimeoutFactor
	_ = binary.Write(&body, binary.BigEndian, uint16(3))      // RTARetries
	_ = binary.Write(&body, binary.BigEndian, localRef)       // LocalAlarmReference
	_ = binary.Write(&body, binary.BigEndian, uint16(1432))   // MaxAlarmDataLength
	_ = binary.Write(&body, binary.BigEndian, uint16(0xC000)) // TagHeaderHigh
	_ = binary.Write(&body, binary.BigEndian, uint16(0xA000)) // TagHeaderLow
	return wrapBlock(BlkAlarmCRBlockReq, body.Bytes())
}

func encodeAlarmCRBlockRes(alarmCRType, localRef uint16) []byte {
	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, alarmCRType)
	_ = binary.Write(&body, binary.BigEndian, localRef)
	_ = binary.Write(&body, binary.BigEndian, uint16(1432)) // MaxAlarmDataLength
	return wrapBlock(BlkAlarmCRBlockRes, body.Bytes())
}

// encodeARServerBlockRes builds BlockType 0x8106 aligned to 4 bytes (packet-dcerpc-pn-io.c:15533-15555).
func encodeARServerBlockRes(stationName string) []byte {
	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, uint16(len(stationName)))
	body.WriteString(stationName)
	for body.Len()%4 != 0 {
		body.WriteByte(0)
	}
	return wrapBlock(BlkARServerBlockRes, body.Bytes())
}

// encodeExpectedSubmoduleBlockReq builds spec BlockType 0x0104 (packet-dcerpc-pn-io.c:16450-16630).
func encodeExpectedSubmoduleBlockReq(items []expSubslot) []byte {
	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, uint16(len(items))) // NumberOfAPIs (1 per entry for clarity)
	for _, e := range items {
		_ = binary.Write(&body, binary.BigEndian, e.API)
		_ = binary.Write(&body, binary.BigEndian, e.Slot)
		_ = binary.Write(&body, binary.BigEndian, e.ModID)
		_ = binary.Write(&body, binary.BigEndian, uint16(0)) // ModuleProperties
		_ = binary.Write(&body, binary.BigEndian, uint16(1)) // NumberOfSubmodules
		_ = binary.Write(&body, binary.BigEndian, e.Subslot)
		_ = binary.Write(&body, binary.BigEndian, e.SubID)
		_ = binary.Write(&body, binary.BigEndian, uint16(0)) // SubmoduleProperties
		// Input DataDescription
		_ = binary.Write(&body, binary.BigEndian, uint16(1)) // 1=Input
		_ = binary.Write(&body, binary.BigEndian, uint16(0)) // length
		body.WriteByte(1)                                    // LengthIOCS
		body.WriteByte(1)                                    // LengthIOPS
	}
	return wrapBlock(BlkExpectedSubReq, body.Bytes())
}

// encodeAlarmNotificationBlock builds BlockType 0x0001 (High) or 0x0002 (Low) per packet-dcerpc-pn-io.c:7525-7575.
func encodeAlarmNotificationBlock(blkType uint16, e AlarmEntry) []byte {
	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, e.AlarmType)
	_ = binary.Write(&body, binary.BigEndian, uint32(0)) // API
	_ = binary.Write(&body, binary.BigEndian, e.Slot)
	_ = binary.Write(&body, binary.BigEndian, e.Subslot)
	_ = binary.Write(&body, binary.BigEndian, uint32(0x00000001)) // ModuleIdentNumber
	_ = binary.Write(&body, binary.BigEndian, uint32(0x00000001)) // SubmoduleIdentNumber
	spec := (e.Seq & 0x07FF) | 0x2000 // SubmoduleDiagnosisState
	if e.AlarmType == AlarmTypeDiagnosis {
		spec |= 0x0800 // ChannelDiagnosis
	}
	_ = binary.Write(&body, binary.BigEndian, spec)
	if e.Message != "" {
		_ = binary.Write(&body, binary.BigEndian, uint16(0x8000)) // UserStructureIdentifier (ChannelDiagnosis/Text)
		body.WriteString(e.Message)
	}
	return wrapBlock(blkType, body.Bytes())
}

// encodeAlarmAckBlock builds BlockType 0x8001 (High) or 0x8002 (Low) per packet-dcerpc-pn-io.c dissect_Alarm_ack_block.
func encodeAlarmAckBlock(blkType uint16, alarmType uint16, slot, subslot, alarmSpec uint16, status uint32) []byte {
	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, alarmType)
	_ = binary.Write(&body, binary.BigEndian, uint32(0)) // API
	_ = binary.Write(&body, binary.BigEndian, slot)
	_ = binary.Write(&body, binary.BigEndian, subslot)
	_ = binary.Write(&body, binary.BigEndian, alarmSpec)
	_ = binary.Write(&body, binary.BigEndian, status)
	return wrapBlock(blkType, body.Bytes())
}

type expSubslot struct {
	API     uint32
	Slot    uint16
	Subslot uint16
	ModID   uint32
	SubID   uint32
}

type iocrReqInfo struct {
	Type    uint16
	Ref     uint16
	FrameID uint16
}

func parseExpectedSubmoduleBlock(body []byte) []expSubslot {
	if len(body) < 2 {
		return nil
	}
	numAPIs := int(binary.BigEndian.Uint16(body[0:2]))
	off := 2
	var out []expSubslot
	for i := 0; i < numAPIs; i++ {
		if off+14 > len(body) {
			break
		}
		api := binary.BigEndian.Uint32(body[off : off+4])
		slot := binary.BigEndian.Uint16(body[off+4 : off+6])
		modID := binary.BigEndian.Uint32(body[off+6 : off+10])
		// modProps := binary.BigEndian.Uint16(body[off+10 : off+12])
		numSubs := int(binary.BigEndian.Uint16(body[off+12 : off+14]))
		off += 14
		for j := 0; j < numSubs; j++ {
			if off+8 > len(body) {
				break
			}
			subslot := binary.BigEndian.Uint16(body[off : off+2])
			subID := binary.BigEndian.Uint32(body[off+2 : off+6])
			subProps := binary.BigEndian.Uint16(body[off+6 : off+8])
			off += 8
			descCount := 1
			if (subProps & 0x0003) == 0x0003 { // Input + Output
				descCount = 2
			}
			for k := 0; k < descCount; k++ {
				if off+6 > len(body) {
					break
				}
				off += 6 // DataDescription(2)+SubmoduleDataLength(2)+LengthIOCS(1)+LengthIOPS(1)
			}
			out = append(out, expSubslot{API: api, Slot: slot, Subslot: subslot, ModID: modID, SubID: subID})
		}
	}
	return out
}

func parseConnectBlocks(pnioIn []byte) (arUUID [16]byte, sessKey uint16, station string, iocrs []iocrReqInfo, hasAlarm bool, alarmRef uint16, expected []expSubslot, err error) {
	off := 0
	foundAR := false
	for off < len(pnioIn) {
		bt, body, next, perr := parseBlock(pnioIn[off:])
		if perr != nil {
			if !foundAR {
				return arUUID, 0, "", nil, false, 0, nil, perr
			}
			break
		}
		switch bt {
		case BlkARBlockReq:
			arUUID, sessKey, station, err = decodeARBlockReq(body)
			if err != nil {
				return
			}
			foundAR = true
		case BlkIOCRBlockReq:
			if len(body) >= 4 {
				info := iocrReqInfo{
					Type: binary.BigEndian.Uint16(body[0:2]),
					Ref:  binary.BigEndian.Uint16(body[2:4]),
				}
				if len(body) >= 14 {
					info.FrameID = binary.BigEndian.Uint16(body[12:14])
				}
				iocrs = append(iocrs, info)
			}
		case BlkAlarmCRBlockReq:
			if len(body) >= 12 {
				hasAlarm = true
				alarmRef = binary.BigEndian.Uint16(body[10:12])
			} else if len(body) >= 4 {
				hasAlarm = true
				alarmRef = binary.BigEndian.Uint16(body[2:4])
			}
		case BlkExpectedSubReq:
			expected = append(expected, parseExpectedSubmoduleBlock(body)...)
		}
		off += next
	}
	if !foundAR {
		err = errors.New(core.Tr("缺少 ARBlockReq (0x0101)", "Missing ARBlockReq (0x0101)"))
	}
	return
}

// encodeModuleDiffBlock builds BlockType 0x8104 reporting real module match vs missing (0x9800 FormatIndicator=1, IdentInfo=3 NO).
func encodeModuleDiffBlock(expected []expSubslot, slots map[string]*SlotConfig) []byte {
	var body bytes.Buffer
	// Group by API 0 for simplicity while supporting multiple entries across APIs
	type modEntry struct {
		slot uint16
		mod  uint32
		subs []expSubslot
	}
	var apis []uint32
	apiMap := map[uint32][]*modEntry{}
	for _, e := range expected {
		list, ok := apiMap[e.API]
		if !ok {
			apis = append(apis, e.API)
		}
		var me *modEntry
		for _, m := range list {
			if m.slot == e.Slot {
				me = m
				break
			}
		}
		if me == nil {
			me = &modEntry{slot: e.Slot, mod: e.ModID}
			apiMap[e.API] = append(apiMap[e.API], me)
		}
		me.subs = append(me.subs, e)
	}
	_ = binary.Write(&body, binary.BigEndian, uint16(len(apis)))
	for _, api := range apis {
		mods := apiMap[api]
		_ = binary.Write(&body, binary.BigEndian, api)
		_ = binary.Write(&body, binary.BigEndian, uint16(len(mods)))
		for _, m := range mods {
			anyPresent := false
			for _, sub := range m.subs {
				if _, ok := slots[slotKey(api, m.slot, sub.Subslot)]; ok {
					anyPresent = true
					break
				}
			}
			modState := uint16(0x0002) // ProperModule
			if !anyPresent {
				modState = 0x0000 // NoModule
			}
			_ = binary.Write(&body, binary.BigEndian, m.slot)
			_ = binary.Write(&body, binary.BigEndian, m.mod)
			_ = binary.Write(&body, binary.BigEndian, modState)
			_ = binary.Write(&body, binary.BigEndian, uint16(len(m.subs)))
			for _, sub := range m.subs {
				subState := SubStateIdentOK
				if _, ok := slots[slotKey(api, m.slot, sub.Subslot)]; !ok {
					subState = SubStateIdentNO
				}
				_ = binary.Write(&body, binary.BigEndian, sub.Subslot)
				_ = binary.Write(&body, binary.BigEndian, sub.SubID)
				_ = binary.Write(&body, binary.BigEndian, subState)
			}
		}
	}
	return wrapBlock(BlkModuleDiffBlock, body.Bytes())
}

func (s *Server) buildExtendedRecordLocked(idx uint16) ([]byte, bool) {
	switch idx {
	case IdxRealIdentDev, IdxRealIdentAPI, IdxExpectedIdent:
		var lines []string
		for _, sl := range s.slots {
			lines = append(lines, fmt.Sprintf("API=%d,Slot=%d,Sub=%d,Name=%s,IOPS=0x%02X", sl.API, sl.Slot, sl.Subslot, sl.Name, sl.IOPS))
		}
		blkType := BlkRealIdentData
		if idx == IdxExpectedIdent {
			blkType = BlkExpectedIdentData
		}
		return wrapBlock(blkType, []byte(strings.Join(lines, ";"))), true
	case IdxARData:
		var lines []string
		for _, a := range s.ars {
			lines = append(lines, fmt.Sprintf("AR=%s,Station=%s,State=%s", a.ARUUID, a.StationName, a.State))
		}
		return wrapBlock(BlkARData, []byte(strings.Join(lines, ";"))), true
	case IdxAPIData:
		return wrapBlock(BlkAPIData, []byte(fmt.Sprintf("API=0;Slots=%d", len(s.slots)))), true
	case IdxLogBookData:
		return []byte(fmt.Sprintf("Station=%s;Time=%s;Alarms=%d", s.cfg.StationName, time.Now().Format(time.RFC3339), len(s.alarms))), true
	case IdxPDRealData:
		return []byte(fmt.Sprintf("Station=%s;OrderID=%s;RT_CLASS_UDP:%d", s.cfg.StationName, s.cfg.OrderID, s.cfg.RTPort)), true
	case IdxDiagChannelSubslot, IdxDiagAllSubslot, IdxDiagAllDevice, IdxDiagAllDevExt:
		var active []string
		for _, al := range s.alarms {
			if !al.Acked {
				active = append(active, fmt.Sprintf("Seq=%d Slot=%d/%d Type=%s %s", al.Seq, al.Slot, al.Subslot, alarmTypeName(al.AlarmType), al.Message))
			}
		}
		if len(active) == 0 {
			return []byte("OK:NO_ACTIVE_DIAGNOSIS"), true
		}
		return []byte(strings.Join(active, " | ")), true
	default:
		return nil, false
	}
}

// GSDMLSummary holds parsed metadata from a PROFINET GSDML XML file.
type GSDMLSummary struct {
	VendorID string   `json:"vendorId"`
	DeviceID string   `json:"deviceId"`
	Modules  []string `json:"modules"`
}

func ParseGSDML(xmlContent string) (GSDMLSummary, error) {
	dec := xml.NewDecoder(strings.NewReader(xmlContent))
	var out GSDMLSummary
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		if se, ok := tok.(xml.StartElement); ok {
			switch se.Name.Local {
			case "DeviceIdentity":
				for _, a := range se.Attr {
					if a.Name.Local == "VendorID" {
						out.VendorID = a.Value
					} else if a.Name.Local == "DeviceID" {
						out.DeviceID = a.Value
					}
				}
			case "ModuleItem":
				for _, a := range se.Attr {
					if a.Name.Local == "ID" || a.Name.Local == "ModuleIdentNumber" {
						out.Modules = append(out.Modules, a.Name.Local+"="+a.Value)
					}
				}
			}
		}
	}
	return out, nil
}
