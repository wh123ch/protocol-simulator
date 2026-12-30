package modbustcp

import (
	"errors"
	"fmt"
	"sort"
	"sync"

	"protosim/core"
)

// TableType identifies one of the four primary Modbus data tables (AP V1.1b3 §4.3).
type TableType string

const (
	TableCoils          TableType = "coils"
	TableDiscreteInputs TableType = "discrete_inputs"
	TableHoldingRegs    TableType = "holding_registers"
	TableInputRegs      TableType = "input_registers"

	TableSize = 65536
)

var AllTables = []TableType{
	TableCoils,
	TableDiscreteInputs,
	TableHoldingRegs,
	TableInputRegs,
}

func IsBitTable(t TableType) bool {
	return t == TableCoils || t == TableDiscreteInputs
}

// AddressRange defines the inclusive PDU address range [Start, End] allowed for a table.
type AddressRange struct {
	Start uint16 `json:"start"`
	End   uint16 `json:"end"`
}

// SlaveData stores four independent 65536-element tables for one logical Unit ID.
type SlaveData struct {
	mu             sync.RWMutex
	unitID         uint8
	coils          [TableSize]bool
	discreteInputs [TableSize]bool
	holdingRegs    [TableSize]uint16
	inputRegs      [TableSize]uint16
	ranges         map[TableType]AddressRange
	labels         map[string]string
	deviceID       DeviceIDConfig
}

func NewSlaveData(unitID uint8) *SlaveData {
	return &SlaveData{
		unitID: unitID,
		ranges: map[TableType]AddressRange{
			TableCoils:          {Start: 0, End: 65535},
			TableDiscreteInputs: {Start: 0, End: 65535},
			TableHoldingRegs:    {Start: 0, End: 65535},
			TableInputRegs:      {Start: 0, End: 65535},
		},
		labels:   make(map[string]string),
		deviceID: DefaultDeviceIDConfig(),
	}
}

func labelKey(table TableType, addr uint16) string {
	return fmt.Sprintf("%s:%d", table, addr)
}

func (s *SlaveData) checkRangeLocked(table TableType, start uint16, qty int) bool {
	if qty <= 0 {
		return false
	}
	end := int(start) + qty - 1
	if end >= TableSize {
		return false
	}
	r, ok := s.ranges[table]
	if !ok {
		return true
	}
	return int(start) >= int(r.Start) && end <= int(r.End)
}

func (s *SlaveData) SetRange(table TableType, start, end uint16) error {
	if start > end {
		return fmt.Errorf(core.Tr("起始地址 %d 不能大于结束地址 %d", "Start address %d cannot exceed end address %d"), start, end)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ranges[table] = AddressRange{Start: start, End: end}
	return nil
}

func (s *SlaveData) GetRanges() map[TableType]AddressRange {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[TableType]AddressRange, len(s.ranges))
	for k, v := range s.ranges {
		out[k] = v
	}
	return out
}

func (s *SlaveData) GetDeviceID() DeviceIDConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	objs := make([]DeviceObject, len(s.deviceID.Objects))
	copy(objs, s.deviceID.Objects)
	return DeviceIDConfig{Objects: objs}
}

func (s *SlaveData) SetDeviceID(cfg DeviceIDConfig) {
	s.mu.Lock()
	defer s.mu.Unlock()
	objs := make([]DeviceObject, len(cfg.Objects))
	copy(objs, cfg.Objects)
	s.deviceID = DeviceIDConfig{Objects: objs}
}

func (s *SlaveData) ReadBits(table TableType, start uint16, qty int) ([]bool, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.checkRangeLocked(table, start, qty) {
		return nil, false
	}
	out := make([]bool, qty)
	base := int(start)
	switch table {
	case TableCoils:
		copy(out, s.coils[base:base+qty])
	case TableDiscreteInputs:
		copy(out, s.discreteInputs[base:base+qty])
	default:
		return nil, false
	}
	return out, true
}

func (s *SlaveData) ReadRegs(table TableType, start uint16, qty int) ([]uint16, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.checkRangeLocked(table, start, qty) {
		return nil, false
	}
	out := make([]uint16, qty)
	base := int(start)
	switch table {
	case TableHoldingRegs:
		copy(out, s.holdingRegs[base:base+qty])
	case TableInputRegs:
		copy(out, s.inputRegs[base:base+qty])
	default:
		return nil, false
	}
	return out, true
}

func (s *SlaveData) WriteSingleCoil(addr uint16, val bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.checkRangeLocked(TableCoils, addr, 1) {
		return false
	}
	s.coils[addr] = val
	return true
}

func (s *SlaveData) WriteMultiCoils(start uint16, vals []bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.checkRangeLocked(TableCoils, start, len(vals)) {
		return false
	}
	base := int(start)
	copy(s.coils[base:base+len(vals)], vals)
	return true
}

func (s *SlaveData) WriteSingleReg(addr, val uint16) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.checkRangeLocked(TableHoldingRegs, addr, 1) {
		return false
	}
	s.holdingRegs[addr] = val
	return true
}

func (s *SlaveData) WriteMultiRegs(start uint16, vals []uint16) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.checkRangeLocked(TableHoldingRegs, start, len(vals)) {
		return false
	}
	base := int(start)
	copy(s.holdingRegs[base:base+len(vals)], vals)
	return true
}

// MaskWriteReg applies AP §6.16: Result = (Current AND AndMask) OR (OrMask AND (NOT AndMask)).
func (s *SlaveData) MaskWriteReg(addr, andMask, orMask uint16) (uint16, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.checkRangeLocked(TableHoldingRegs, addr, 1) {
		return 0, false
	}
	cur := s.holdingRegs[addr]
	res := (cur & andMask) | (orMask &^ andMask)
	s.holdingRegs[addr] = res
	return res, true
}

// ReadWriteMultiRegs executes write before read atomically (AP §6.17).
func (s *SlaveData) ReadWriteMultiRegs(readStart uint16, readQty int, writeStart uint16, writeVals []uint16) ([]uint16, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.checkRangeLocked(TableHoldingRegs, readStart, readQty) {
		return nil, false
	}
	if !s.checkRangeLocked(TableHoldingRegs, writeStart, len(writeVals)) {
		return nil, false
	}
	wb := int(writeStart)
	copy(s.holdingRegs[wb:wb+len(writeVals)], writeVals)
	out := make([]uint16, readQty)
	rb := int(readStart)
	copy(out, s.holdingRegs[rb:rb+readQty])
	return out, true
}

// ReadFIFOQueue reads the holding register at ptrAddr as count, then count following holding registers (AP §6.18).
// Returns (values, errCode): 0 on success, ExcIllegalDataAddress (02), or ExcIllegalDataValue (03) if count > 31.
func (s *SlaveData) ReadFIFOQueue(ptrAddr uint16) ([]uint16, byte) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.checkRangeLocked(TableHoldingRegs, ptrAddr, 1) {
		return nil, ExcIllegalDataAddress
	}
	count := int(s.holdingRegs[ptrAddr])
	if count > MaxFIFOCount {
		return nil, ExcIllegalDataValue
	}
	if count == 0 {
		return []uint16{}, 0
	}
	if int(ptrAddr)+1 >= TableSize || !s.checkRangeLocked(TableHoldingRegs, ptrAddr+1, count) {
		return nil, ExcIllegalDataAddress
	}
	out := make([]uint16, count)
	base := int(ptrAddr) + 1
	copy(out, s.holdingRegs[base:base+count])
	return out, 0
}

// Direct UI helpers bypass address range restriction so engineers can pre-populate any table (including read-only inputs).

func (s *SlaveData) SetCellDirect(table TableType, addr uint16, val uint16) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch table {
	case TableCoils:
		s.coils[addr] = val != 0
	case TableDiscreteInputs:
		s.discreteInputs[addr] = val != 0
	case TableHoldingRegs:
		s.holdingRegs[addr] = val
	case TableInputRegs:
		s.inputRegs[addr] = val
	}
}

func (s *SlaveData) GetCellDirect(table TableType, addr uint16) uint16 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	switch table {
	case TableCoils:
		if s.coils[addr] {
			return 1
		}
		return 0
	case TableDiscreteInputs:
		if s.discreteInputs[addr] {
			return 1
		}
		return 0
	case TableHoldingRegs:
		return s.holdingRegs[addr]
	case TableInputRegs:
		return s.inputRegs[addr]
	default:
		return 0
	}
}

func (s *SlaveData) SetLabel(table TableType, addr uint16, label string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := labelKey(table, addr)
	if label == "" {
		delete(s.labels, k)
	} else {
		s.labels[k] = label
	}
}

// CellRow represents one row returned to the GUI table viewer.
type CellRow struct {
	Address uint16 `json:"address"`
	Value   uint16 `json:"value"`
	Label   string `json:"label,omitempty"`
}

func (s *SlaveData) ReadRowsDirect(table TableType, start uint16, count int) []CellRow {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if count <= 0 {
		return []CellRow{}
	}
	if int(start)+count > TableSize {
		count = TableSize - int(start)
	}
	rows := make([]CellRow, count)
	for i := 0; i < count; i++ {
		addr := uint16(int(start) + i)
		var v uint16
		switch table {
		case TableCoils:
			if s.coils[addr] {
				v = 1
			}
		case TableDiscreteInputs:
			if s.discreteInputs[addr] {
				v = 1
			}
		case TableHoldingRegs:
			v = s.holdingRegs[addr]
		case TableInputRegs:
			v = s.inputRegs[addr]
		}
		rows[i] = CellRow{
			Address: addr,
			Value:   v,
			Label:   s.labels[labelKey(table, addr)],
		}
	}
	return rows
}

// SlaveSnapshot is a sparse JSON-serializable snapshot of non-zero data, ranges, labels, and device ID.
type SlaveSnapshot struct {
	UnitID   uint8                      `json:"unitId"`
	Ranges   map[TableType]AddressRange `json:"ranges"`
	Coils    map[uint16]bool            `json:"coils,omitempty"`
	Discrete map[uint16]bool            `json:"discreteInputs,omitempty"`
	Holding  map[uint16]uint16          `json:"holdingRegisters,omitempty"`
	Input    map[uint16]uint16          `json:"inputRegisters,omitempty"`
	Labels   map[string]string          `json:"labels,omitempty"`
	DeviceID DeviceIDConfig             `json:"deviceId"`
}

func (s *SlaveData) ExportSnapshot() SlaveSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	snap := SlaveSnapshot{
		UnitID:   s.unitID,
		Ranges:   make(map[TableType]AddressRange, len(s.ranges)),
		Coils:    make(map[uint16]bool),
		Discrete: make(map[uint16]bool),
		Holding:  make(map[uint16]uint16),
		Input:    make(map[uint16]uint16),
		Labels:   make(map[string]string, len(s.labels)),
		DeviceID: DeviceIDConfig{Objects: append([]DeviceObject(nil), s.deviceID.Objects...)},
	}
	for k, v := range s.ranges {
		snap.Ranges[k] = v
	}
	for k, v := range s.labels {
		snap.Labels[k] = v
	}
	for i := 0; i < TableSize; i++ {
		if s.coils[i] {
			snap.Coils[uint16(i)] = true
		}
		if s.discreteInputs[i] {
			snap.Discrete[uint16(i)] = true
		}
		if s.holdingRegs[i] != 0 {
			snap.Holding[uint16(i)] = s.holdingRegs[i]
		}
		if s.inputRegs[i] != 0 {
			snap.Input[uint16(i)] = s.inputRegs[i]
		}
	}
	return snap
}

func (s *SlaveData) ImportSnapshot(snap SlaveSnapshot) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.coils = [TableSize]bool{}
	s.discreteInputs = [TableSize]bool{}
	s.holdingRegs = [TableSize]uint16{}
	s.inputRegs = [TableSize]uint16{}
	if len(snap.Ranges) > 0 {
		for k, v := range snap.Ranges {
			if v.Start <= v.End {
				s.ranges[k] = v
			}
		}
	}
	for a, v := range snap.Coils {
		s.coils[a] = v
	}
	for a, v := range snap.Discrete {
		s.discreteInputs[a] = v
	}
	for a, v := range snap.Holding {
		s.holdingRegs[a] = v
	}
	for a, v := range snap.Input {
		s.inputRegs[a] = v
	}
	s.labels = make(map[string]string, len(snap.Labels))
	for k, v := range snap.Labels {
		s.labels[k] = v
	}
	if len(snap.DeviceID.Objects) > 0 {
		s.deviceID = DeviceIDConfig{Objects: append([]DeviceObject(nil), snap.DeviceID.Objects...)}
	}
}

// DataStore holds multiple SlaveData instances keyed by Unit ID.
type DataStore struct {
	mu     sync.RWMutex
	slaves map[uint8]*SlaveData
}

func NewDataStore() *DataStore {
	ds := &DataStore{
		slaves: make(map[uint8]*SlaveData),
	}
	s1 := NewSlaveData(1)
	seedDemoSlave(s1)
	ds.slaves[1] = s1
	return ds
}

func seedDemoSlave(s *SlaveData) {
	SeedDemoSlave(s)
}

// SeedDemoSlave populates a slave with sample coils, inputs, holding registers, FIFO queue, and labels.
func SeedDemoSlave(s *SlaveData) {
	s.SetCellDirect(TableCoils, 0, 1)
	s.SetCellDirect(TableCoils, 2, 1)
	s.SetCellDirect(TableCoils, 5, 1)
	s.SetLabel(TableCoils, 0, core.Tr("运行指示灯", "Run Indicator"))
	s.SetLabel(TableCoils, 1, core.Tr("远程启停", "Remote Start/Stop"))
	s.SetLabel(TableCoils, 2, core.Tr("冷却风扇", "Cooling Fan"))
	s.SetLabel(TableCoils, 5, core.Tr("故障复位", "Fault Reset"))

	s.SetCellDirect(TableDiscreteInputs, 0, 1)
	s.SetCellDirect(TableDiscreteInputs, 1, 1)
	s.SetCellDirect(TableDiscreteInputs, 3, 1)
	s.SetLabel(TableDiscreteInputs, 0, core.Tr("电源正常", "Power OK"))
	s.SetLabel(TableDiscreteInputs, 1, core.Tr("门禁闭合", "Door Closed"))
	s.SetLabel(TableDiscreteInputs, 2, core.Tr("急停触发", "E-Stop Active"))
	s.SetLabel(TableDiscreteInputs, 3, core.Tr("远程就绪", "Remote Ready"))

	s.SetCellDirect(TableHoldingRegs, 0, 250)  // 25.0 °C
	s.SetCellDirect(TableHoldingRegs, 1, 5000) // 50.00 Hz
	s.SetCellDirect(TableHoldingRegs, 2, 2200) // 220.0 V
	s.SetCellDirect(TableHoldingRegs, 3, 0x1234)
	s.SetCellDirect(TableHoldingRegs, 4, 0xABCD)
	// Sample FIFO queue at address 10: count=3, entries=100, 200, 300
	s.SetCellDirect(TableHoldingRegs, 10, 3)
	s.SetCellDirect(TableHoldingRegs, 11, 100)
	s.SetCellDirect(TableHoldingRegs, 12, 200)
	s.SetCellDirect(TableHoldingRegs, 13, 300)
	s.SetLabel(TableHoldingRegs, 0, core.Tr("温度设定(×0.1℃)", "Temp Setpoint (×0.1°C)"))
	s.SetLabel(TableHoldingRegs, 1, core.Tr("频率设定(×0.01Hz)", "Freq Setpoint (×0.01Hz)"))
	s.SetLabel(TableHoldingRegs, 2, core.Tr("电压目标(×0.1V)", "Voltage Target (×0.1V)"))
	s.SetLabel(TableHoldingRegs, 3, core.Tr("测试字H", "Test Word H"))
	s.SetLabel(TableHoldingRegs, 4, core.Tr("测试字L", "Test Word L"))
	s.SetLabel(TableHoldingRegs, 10, core.Tr("FIFO队列长度", "FIFO Queue Count"))
	s.SetLabel(TableHoldingRegs, 11, core.Tr("FIFO元素0", "FIFO Item 0"))
	s.SetLabel(TableHoldingRegs, 12, core.Tr("FIFO元素1", "FIFO Item 1"))
	s.SetLabel(TableHoldingRegs, 13, core.Tr("FIFO元素2", "FIFO Item 2"))

	s.SetCellDirect(TableInputRegs, 0, 238)  // 23.8 °C
	s.SetCellDirect(TableInputRegs, 1, 4998) // 49.98 Hz
	s.SetCellDirect(TableInputRegs, 2, 2205) // 220.5 V
	s.SetCellDirect(TableInputRegs, 3, 152)  // 15.2 A
	s.SetLabel(TableInputRegs, 0, core.Tr("实测温度(×0.1℃)", "Measured Temp (×0.1°C)"))
	s.SetLabel(TableInputRegs, 1, core.Tr("实测频率(×0.01Hz)", "Measured Freq (×0.01Hz)"))
	s.SetLabel(TableInputRegs, 2, core.Tr("实测电压(×0.1V)", "Measured Voltage (×0.1V)"))
	s.SetLabel(TableInputRegs, 3, core.Tr("实测电流(×0.1A)", "Measured Current (×0.1A)"))
}

func (d *DataStore) GetOrCreate(unitID uint8) *SlaveData {
	d.mu.RLock()
	s, ok := d.slaves[unitID]
	d.mu.RUnlock()
	if ok {
		return s
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if s, ok = d.slaves[unitID]; ok {
		return s
	}
	s = NewSlaveData(unitID)
	d.slaves[unitID] = s
	return s
}

func (d *DataStore) Get(unitID uint8) (*SlaveData, bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	s, ok := d.slaves[unitID]
	return s, ok
}

func (d *DataStore) FallbackSlave() *SlaveData {
	d.mu.RLock()
	if s, ok := d.slaves[1]; ok {
		d.mu.RUnlock()
		return s
	}
	var ids []int
	for id := range d.slaves {
		ids = append(ids, int(id))
	}
	if len(ids) > 0 {
		sort.Ints(ids)
		s := d.slaves[uint8(ids[0])]
		d.mu.RUnlock()
		return s
	}
	d.mu.RUnlock()
	return d.GetOrCreate(1)
}

func (d *DataStore) Add(unitID uint8) *SlaveData {
	d.mu.Lock()
	defer d.mu.Unlock()
	if s, ok := d.slaves[unitID]; ok {
		return s
	}
	s := NewSlaveData(unitID)
	d.slaves[unitID] = s
	return s
}

func (d *DataStore) Remove(unitID uint8) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.slaves) <= 1 {
		return errors.New(core.Tr("至少需要保留一个从站", "At least one slave must be kept"))
	}
	delete(d.slaves, unitID)
	return nil
}

func (d *DataStore) ListIDs() []uint8 {
	d.mu.RLock()
	defer d.mu.RUnlock()
	ids := make([]uint8, 0, len(d.slaves))
	for id := range d.slaves {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return ids
}

func (d *DataStore) ExportAll() []SlaveSnapshot {
	ids := d.ListIDs()
	out := make([]SlaveSnapshot, 0, len(ids))
	for _, id := range ids {
		if s, ok := d.Get(id); ok {
			out = append(out, s.ExportSnapshot())
		}
	}
	return out
}

func (d *DataStore) ImportAll(snaps []SlaveSnapshot) error {
	if len(snaps) == 0 {
		return errors.New(core.Tr("导入数据为空", "Import data is empty"))
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	next := make(map[uint8]*SlaveData, len(snaps))
	for _, snap := range snaps {
		s := NewSlaveData(snap.UnitID)
		s.ImportSnapshot(snap)
		next[snap.UnitID] = s
	}
	d.slaves = next
	return nil
}
