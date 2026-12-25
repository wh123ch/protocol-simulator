package canopen

import (
	"encoding/binary"
	"sort"
)

// ODEntry represents one CANopen Object Dictionary entry (index:subIndex).
type ODEntry struct {
	Index    uint16 `json:"index"`
	SubIndex uint8  `json:"subIndex"`
	Name     string `json:"name"`
	DataType uint16 `json:"dataType"` // CO_driver.h:122-132
	Writable bool   `json:"writable"`
	Data     []byte `json:"-"`
	Hex      string `json:"hex"`
	Text     string `json:"text"`
}

func odKey(idx uint16, sub uint8) uint32 { return uint32(idx)<<8 | uint32(sub) }

type odStore map[uint32]*ODEntry

func newDefaultOD(cfg NodeConfig) odStore {
	od := make(odStore)
	put := func(idx uint16, sub uint8, name string, dt uint16, wr bool, b []byte, txt string) {
		od[odKey(idx, sub)] = &ODEntry{Index: idx, SubIndex: sub, Name: name, DataType: dt, Writable: wr, Data: append([]byte(nil), b...), Hex: formatHex(b), Text: txt}
	}
	u8 := func(idx uint16, sub uint8, name string, wr bool, v uint8) {
		put(idx, sub, name, 0x0005, wr, []byte{v}, "")
	}
	u16 := func(idx uint16, sub uint8, name string, wr bool, v uint16) {
		b := make([]byte, 2)
		binary.LittleEndian.PutUint16(b, v)
		put(idx, sub, name, 0x0006, wr, b, "")
	}
	u32 := func(idx uint16, sub uint8, name string, wr bool, v uint32) {
		b := make([]byte, 4)
		binary.LittleEndian.PutUint32(b, v)
		put(idx, sub, name, 0x0007, wr, b, "")
	}
	str := func(idx uint16, sub uint8, name string, v string) {
		put(idx, sub, name, 0x0009, false, []byte(v), v)
	}

	u32(0x1000, 0, "Device Type", false, 0x00000191) // CiA 401 IO
	u8(0x1001, 0, "Error Register", false, 0x00)
	u8(0x1003, 0, "Pre-defined Error Field Count", true, 0)
	u32(0x1005, 0, "COB-ID SYNC", true, COBID_SYNC)
	u32(0x1006, 0, "Communication Cycle Period (us)", true, 0)
	u32(0x1007, 0, "Synchronous Window Length (us)", true, 0)
	str(0x1008, 0, "Manufacturer Device Name", cfg.Name)
	str(0x1009, 0, "Manufacturer Hardware Version", "1.0.0")
	str(0x100A, 0, "Manufacturer Software Version", "4.0.0")
	u32(0x1014, 0, "COB-ID EMCY", true, COBID_EMCY+uint32(cfg.NodeID))
	u16(0x1015, 0, "Inhibit Time EMCY (100us)", true, 0)
	u16(0x1017, 0, "Producer Heartbeat Time (ms)", true, cfg.HeartbeatMs)
	u8(0x1018, 0, "Identity Object Count", false, 4)
	u32(0x1018, 1, "Vendor ID", false, cfg.VendorID)
	u32(0x1018, 2, "Product Code", false, cfg.ProductCode)
	u32(0x1018, 3, "Revision Number", false, cfg.RevisionNo)
	u32(0x1018, 4, "Serial Number", false, cfg.SerialNo)
	u8(0x1019, 0, "Synchronous Counter Overflow", true, cfg.SyncCntOvf)

	// RPDO1 comm (0x1400) & mapping (0x1600)
	u8(0x1400, 0, "RPDO1 Comm Param Count", false, 2)
	u32(0x1400, 1, "RPDO1 COB-ID", true, COBID_RPDO1+uint32(cfg.NodeID))
	u8(0x1400, 2, "RPDO1 Transmission Type", true, 255)
	u8(0x1600, 0, "RPDO1 Map Count", true, 1)
	u32(0x1600, 1, "RPDO1 Map 1 (0x6200:01 8b)", true, 0x62000108)

	// TPDO1 comm (0x1800) & mapping (0x1A00)
	u8(0x1800, 0, "TPDO1 Comm Param Count", false, 5)
	u32(0x1800, 1, "TPDO1 COB-ID", true, COBID_TPDO1+uint32(cfg.NodeID))
	u8(0x1800, 2, "TPDO1 Transmission Type", true, 255)
	u16(0x1800, 3, "TPDO1 Inhibit Time (100us)", true, 0)
	u16(0x1800, 5, "TPDO1 Event Timer (ms)", true, 0)
	u8(0x1A00, 0, "TPDO1 Map Count", true, 1)
	u32(0x1A00, 1, "TPDO1 Map 1 (0x6000:01 16b)", true, 0x60000110)

	// Vendor & CiA 401 IO objects
	u32(0x2000, 0, "Manufacturer Parameter", true, 0x12345678)
	u8(0x6000, 0, "Read Input 16-bit Count", false, 1)
	u16(0x6000, 1, "Analog/Digital Input Ch1", false, 0x00A5)
	u8(0x6200, 0, "Write Output 8-bit Count", false, 1)
	u8(0x6200, 1, "Digital Output Ch1", true, 0x00)
	return od
}

func (od odStore) hasIndex(idx uint16) bool {
	for _, e := range od {
		if e.Index == idx {
			return true
		}
	}
	return false
}

func (od odStore) sortedList() []*ODEntry {
	out := make([]*ODEntry, 0, len(od))
	for _, e := range od {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Index != out[j].Index {
			return out[i].Index < out[j].Index
		}
		return out[i].SubIndex < out[j].SubIndex
	})
	return out
}
