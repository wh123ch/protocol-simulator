package profinetio

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"fmt"
	"strings"
	"time"
)

const (
	// Additional verified block types (packet-dcerpc-pn-io.c:1393-1596).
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

	// Alarm types (IEC 61158-6-10).
	AlarmTypeProcess    uint16 = 0x0001
	AlarmTypeDiagnostic uint16 = 0x0002
	AlarmTypePlug       uint16 = 0x0005
	AlarmTypePull       uint16 = 0x0006
)

type AlarmEntry struct {
	Seq       uint16 `json:"seq"`
	Slot      uint16 `json:"slot"`
	Subslot   uint16 `json:"subslot"`
	AlarmType uint16 `json:"alarmType"`
	Message   string `json:"message"`
	Acked     bool   `json:"acked"`
	Time      string `json:"time"`
}

func encodeIOCRBlockRes(iocrType, iocrRef, frameID uint16) []byte {
	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, iocrType)
	_ = binary.Write(&body, binary.BigEndian, iocrRef)
	_ = binary.Write(&body, binary.BigEndian, frameID)
	return wrapBlock(BlkIOCRBlockRes, body.Bytes())
}

func encodeAlarmCRBlockRes(alarmCRType, localRef uint16) []byte {
	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, alarmCRType)
	_ = binary.Write(&body, binary.BigEndian, localRef)
	_ = binary.Write(&body, binary.BigEndian, uint16(1432)) // MaxAlarmDataLength
	return wrapBlock(BlkAlarmCRBlockRes, body.Bytes())
}

type expSubslot struct {
	API     uint32
	Slot    uint16
	Subslot uint16
	ModID   uint32
	SubID   uint32
}

func parseConnectBlocks(pnioIn []byte) (arUUID [16]byte, sessKey uint16, station string, hasIOCR bool, iocrType, iocrRef uint16, hasAlarm bool, alarmRef uint16, expected []expSubslot, err error) {
	off := 0
	foundAR := false
	for off < len(pnioIn) {
		bt, body, next, perr := parseBlock(pnioIn[off:])
		if perr != nil {
			if !foundAR {
				return arUUID, 0, "", false, 0, 0, false, 0, nil, perr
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
				hasIOCR = true
				iocrType = binary.BigEndian.Uint16(body[0:2])
				iocrRef = binary.BigEndian.Uint16(body[2:4])
			}
		case BlkAlarmCRBlockReq:
			if len(body) >= 4 {
				hasAlarm = true
				alarmRef = binary.BigEndian.Uint16(body[2:4])
			}
		case BlkExpectedSubReq:
			if len(body) >= 12 {
				api := binary.BigEndian.Uint32(body[2:6])
				slot := binary.BigEndian.Uint16(body[6:8])
				modID := binary.BigEndian.Uint32(body[8:12])
				expected = append(expected, expSubslot{API: api, Slot: slot, Subslot: 1, ModID: modID, SubID: 1})
			}
		}
		off += next
	}
	if !foundAR {
		err = fmt.Errorf("缺少 ARBlockReq (0x0101)")
	}
	return
}

// encodeModuleDiffBlock builds BlockType 0x8104 reporting real module match vs missing (0x0003).
func encodeModuleDiffBlock(expected []expSubslot, slots map[string]*SlotConfig) []byte {
	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, uint16(1))          // NumberOfAPIs
	_ = binary.Write(&body, binary.BigEndian, uint32(0))          // API=0
	_ = binary.Write(&body, binary.BigEndian, uint16(len(expected))) // NumberOfModules
	for _, e := range expected {
		_ = binary.Write(&body, binary.BigEndian, e.Slot)
		_ = binary.Write(&body, binary.BigEndian, e.ModID)
		_, ok := slots[slotKey(e.API, e.Slot, e.Subslot)]
		modState := uint16(0x0002) // ProperModule = 0x0002, NoModule = 0x0000 in IEC 61158-6-10 Table 559
		subState := uint16(0x0000) // OK
		if !ok {
			modState = 0x0000 // NoModule
			subState = 0x0003 // Missing
		}
		_ = binary.Write(&body, binary.BigEndian, modState)
		_ = binary.Write(&body, binary.BigEndian, uint16(1)) // NumberOfSubmodules
		_ = binary.Write(&body, binary.BigEndian, e.Subslot)
		_ = binary.Write(&body, binary.BigEndian, e.SubID)
		_ = binary.Write(&body, binary.BigEndian, subState)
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
		return []byte(fmt.Sprintf("Station=%s;OrderID=%s;RT=UDP:%d", s.cfg.StationName, s.cfg.OrderID, s.cfg.RTPort)), true
	case IdxDiagChannelSubslot, IdxDiagAllSubslot, IdxDiagAllDevice, IdxDiagAllDevExt:
		var active []string
		for _, al := range s.alarms {
			if !al.Acked {
				active = append(active, fmt.Sprintf("Seq=%d Slot=%d/%d Type=0x%04X %s", al.Seq, al.Slot, al.Subslot, al.AlarmType, al.Message))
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
