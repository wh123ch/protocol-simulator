package modbustcp

import "encoding/binary"

// HandlePDU executes a Modbus request PDU against slave data strictly following
// AP V1.1b3 §4.5 validation order:
//  1. Function code supported -> 0x01 ILLEGAL FUNCTION
//  2. Length / Quantity / ByteCount / Value -> 0x03 ILLEGAL DATA VALUE
//  3. Starting address and range -> 0x02 ILLEGAL DATA ADDRESS
//  4. Execution -> 0x04 SERVER DEVICE FAILURE
func HandlePDU(pdu []byte, slave *SlaveData, disabledFCs map[byte]bool) ([]byte, *ModbusError) {
	if len(pdu) == 0 {
		return nil, &ModbusError{FC: 0x00, Code: ExcIllegalFunction}
	}
	fc := pdu[0]
	if disabledFCs != nil && disabledFCs[fc] {
		return nil, &ModbusError{FC: fc, Code: ExcIllegalFunction}
	}
	if slave == nil {
		return nil, &ModbusError{FC: fc, Code: ExcServerDeviceFailure}
	}

	switch fc {
	case FCReadCoils:
		return handleReadBits(pdu, slave, TableCoils)
	case FCReadDiscreteInputs:
		return handleReadBits(pdu, slave, TableDiscreteInputs)
	case FCReadHoldingRegisters:
		return handleReadRegs(pdu, slave, TableHoldingRegs)
	case FCReadInputRegisters:
		return handleReadRegs(pdu, slave, TableInputRegs)
	case FCWriteSingleCoil:
		return handleWriteSingleCoil(pdu, slave)
	case FCWriteSingleRegister:
		return handleWriteSingleReg(pdu, slave)
	case FCWriteMultipleCoils:
		return handleWriteMultiCoils(pdu, slave)
	case FCWriteMultipleRegisters:
		return handleWriteMultiRegs(pdu, slave)
	case FCMaskWriteRegister:
		return handleMaskWriteReg(pdu, slave)
	case FCReadWriteMultipleRegisters:
		return handleReadWriteMultiRegs(pdu, slave)
	case FCReadFIFOQueue:
		return handleReadFIFOQueue(pdu, slave)
	case FCEncapsulatedInterface:
		return handleEncapsulatedInterface(pdu, slave)
	default:
		return nil, &ModbusError{FC: fc, Code: ExcIllegalFunction}
	}
}

func handleReadBits(pdu []byte, slave *SlaveData, table TableType) ([]byte, *ModbusError) {
	fc := pdu[0]
	if len(pdu) != 5 {
		return nil, &ModbusError{FC: fc, Code: ExcIllegalDataValue}
	}
	start := binary.BigEndian.Uint16(pdu[1:3])
	qty := int(binary.BigEndian.Uint16(pdu[3:5]))
	if qty < 1 || qty > MaxReadBits {
		return nil, &ModbusError{FC: fc, Code: ExcIllegalDataValue}
	}
	bits, ok := slave.ReadBits(table, start, qty)
	if !ok {
		return nil, &ModbusError{FC: fc, Code: ExcIllegalDataAddress}
	}
	packed := PackBits(bits)
	rsp := make([]byte, 2+len(packed))
	rsp[0] = fc
	rsp[1] = byte(len(packed))
	copy(rsp[2:], packed)
	return rsp, nil
}

func handleReadRegs(pdu []byte, slave *SlaveData, table TableType) ([]byte, *ModbusError) {
	fc := pdu[0]
	if len(pdu) != 5 {
		return nil, &ModbusError{FC: fc, Code: ExcIllegalDataValue}
	}
	start := binary.BigEndian.Uint16(pdu[1:3])
	qty := int(binary.BigEndian.Uint16(pdu[3:5]))
	if qty < 1 || qty > MaxReadRegs {
		return nil, &ModbusError{FC: fc, Code: ExcIllegalDataValue}
	}
	regs, ok := slave.ReadRegs(table, start, qty)
	if !ok {
		return nil, &ModbusError{FC: fc, Code: ExcIllegalDataAddress}
	}
	rsp := make([]byte, 2+qty*2)
	rsp[0] = fc
	rsp[1] = byte(qty * 2)
	for i, v := range regs {
		binary.BigEndian.PutUint16(rsp[2+i*2:4+i*2], v)
	}
	return rsp, nil
}

func handleWriteSingleCoil(pdu []byte, slave *SlaveData) ([]byte, *ModbusError) {
	fc := pdu[0]
	if len(pdu) != 5 {
		return nil, &ModbusError{FC: fc, Code: ExcIllegalDataValue}
	}
	addr := binary.BigEndian.Uint16(pdu[1:3])
	val := binary.BigEndian.Uint16(pdu[3:5])
	if val != 0x0000 && val != 0xFF00 {
		return nil, &ModbusError{FC: fc, Code: ExcIllegalDataValue}
	}
	if !slave.WriteSingleCoil(addr, val == 0xFF00) {
		return nil, &ModbusError{FC: fc, Code: ExcIllegalDataAddress}
	}
	rsp := make([]byte, 5)
	copy(rsp, pdu)
	return rsp, nil
}

func handleWriteSingleReg(pdu []byte, slave *SlaveData) ([]byte, *ModbusError) {
	fc := pdu[0]
	if len(pdu) != 5 {
		return nil, &ModbusError{FC: fc, Code: ExcIllegalDataValue}
	}
	addr := binary.BigEndian.Uint16(pdu[1:3])
	val := binary.BigEndian.Uint16(pdu[3:5])
	if !slave.WriteSingleReg(addr, val) {
		return nil, &ModbusError{FC: fc, Code: ExcIllegalDataAddress}
	}
	rsp := make([]byte, 5)
	copy(rsp, pdu)
	return rsp, nil
}

func handleWriteMultiCoils(pdu []byte, slave *SlaveData) ([]byte, *ModbusError) {
	fc := pdu[0]
	if len(pdu) < 6 {
		return nil, &ModbusError{FC: fc, Code: ExcIllegalDataValue}
	}
	start := binary.BigEndian.Uint16(pdu[1:3])
	qty := int(binary.BigEndian.Uint16(pdu[3:5]))
	byteCount := int(pdu[5])
	expectedBytes := (qty + 7) / 8
	if qty < 1 || qty > MaxWriteBits || byteCount != expectedBytes || len(pdu) != 6+byteCount {
		return nil, &ModbusError{FC: fc, Code: ExcIllegalDataValue}
	}
	bits := UnpackBits(pdu[6:], qty)
	if !slave.WriteMultiCoils(start, bits) {
		return nil, &ModbusError{FC: fc, Code: ExcIllegalDataAddress}
	}
	rsp := make([]byte, 5)
	rsp[0] = fc
	binary.BigEndian.PutUint16(rsp[1:3], start)
	binary.BigEndian.PutUint16(rsp[3:5], uint16(qty))
	return rsp, nil
}

func handleWriteMultiRegs(pdu []byte, slave *SlaveData) ([]byte, *ModbusError) {
	fc := pdu[0]
	if len(pdu) < 6 {
		return nil, &ModbusError{FC: fc, Code: ExcIllegalDataValue}
	}
	start := binary.BigEndian.Uint16(pdu[1:3])
	qty := int(binary.BigEndian.Uint16(pdu[3:5]))
	byteCount := int(pdu[5])
	if qty < 1 || qty > MaxWriteRegs || byteCount != qty*2 || len(pdu) != 6+byteCount {
		return nil, &ModbusError{FC: fc, Code: ExcIllegalDataValue}
	}
	vals := make([]uint16, qty)
	for i := 0; i < qty; i++ {
		vals[i] = binary.BigEndian.Uint16(pdu[6+i*2 : 8+i*2])
	}
	if !slave.WriteMultiRegs(start, vals) {
		return nil, &ModbusError{FC: fc, Code: ExcIllegalDataAddress}
	}
	rsp := make([]byte, 5)
	rsp[0] = fc
	binary.BigEndian.PutUint16(rsp[1:3], start)
	binary.BigEndian.PutUint16(rsp[3:5], uint16(qty))
	return rsp, nil
}

func handleMaskWriteReg(pdu []byte, slave *SlaveData) ([]byte, *ModbusError) {
	fc := pdu[0]
	if len(pdu) != 7 {
		return nil, &ModbusError{FC: fc, Code: ExcIllegalDataValue}
	}
	addr := binary.BigEndian.Uint16(pdu[1:3])
	andMask := binary.BigEndian.Uint16(pdu[3:5])
	orMask := binary.BigEndian.Uint16(pdu[5:7])
	if _, ok := slave.MaskWriteReg(addr, andMask, orMask); !ok {
		return nil, &ModbusError{FC: fc, Code: ExcIllegalDataAddress}
	}
	rsp := make([]byte, 7)
	copy(rsp, pdu)
	return rsp, nil
}

func handleReadWriteMultiRegs(pdu []byte, slave *SlaveData) ([]byte, *ModbusError) {
	fc := pdu[0]
	if len(pdu) < 10 {
		return nil, &ModbusError{FC: fc, Code: ExcIllegalDataValue}
	}
	readStart := binary.BigEndian.Uint16(pdu[1:3])
	readQty := int(binary.BigEndian.Uint16(pdu[3:5]))
	writeStart := binary.BigEndian.Uint16(pdu[5:7])
	writeQty := int(binary.BigEndian.Uint16(pdu[7:9]))
	writeByteCount := int(pdu[9])
	if readQty < 1 || readQty > MaxReadRegs ||
		writeQty < 1 || writeQty > MaxReadWriteWriteRegs ||
		writeByteCount != writeQty*2 ||
		len(pdu) != 10+writeByteCount {
		return nil, &ModbusError{FC: fc, Code: ExcIllegalDataValue}
	}
	writeVals := make([]uint16, writeQty)
	for i := 0; i < writeQty; i++ {
		writeVals[i] = binary.BigEndian.Uint16(pdu[10+i*2 : 12+i*2])
	}
	readVals, ok := slave.ReadWriteMultiRegs(readStart, readQty, writeStart, writeVals)
	if !ok {
		return nil, &ModbusError{FC: fc, Code: ExcIllegalDataAddress}
	}
	rsp := make([]byte, 2+readQty*2)
	rsp[0] = fc
	rsp[1] = byte(readQty * 2)
	for i, v := range readVals {
		binary.BigEndian.PutUint16(rsp[2+i*2:4+i*2], v)
	}
	return rsp, nil
}

func handleReadFIFOQueue(pdu []byte, slave *SlaveData) ([]byte, *ModbusError) {
	fc := pdu[0]
	if len(pdu) != 3 {
		return nil, &ModbusError{FC: fc, Code: ExcIllegalDataValue}
	}
	ptrAddr := binary.BigEndian.Uint16(pdu[1:3])
	vals, errCode := slave.ReadFIFOQueue(ptrAddr)
	if errCode != 0 {
		return nil, &ModbusError{FC: fc, Code: errCode}
	}
	byteCount := uint16(2 + len(vals)*2)
	rsp := make([]byte, 5+len(vals)*2)
	rsp[0] = fc
	binary.BigEndian.PutUint16(rsp[1:3], byteCount)
	binary.BigEndian.PutUint16(rsp[3:5], uint16(len(vals)))
	for i, v := range vals {
		binary.BigEndian.PutUint16(rsp[5+i*2:7+i*2], v)
	}
	return rsp, nil
}

func handleEncapsulatedInterface(pdu []byte, slave *SlaveData) ([]byte, *ModbusError) {
	fc := pdu[0]
	if len(pdu) < 2 {
		return nil, &ModbusError{FC: fc, Code: ExcIllegalDataValue}
	}
	mei := pdu[1]
	if mei != MEIReadDeviceID {
		return nil, &ModbusError{FC: fc, Code: ExcIllegalFunction}
	}
	if len(pdu) != 4 {
		return nil, &ModbusError{FC: fc, Code: ExcIllegalDataValue}
	}
	readCode := pdu[2]
	reqObjID := pdu[3]
	if readCode < 0x01 || readCode > 0x04 {
		return nil, &ModbusError{FC: fc, Code: ExcIllegalDataValue}
	}

	devID := slave.GetDeviceID()
	all := devID.sortedObjects()
	conformity := devID.ConformityLevel()

	if readCode == 0x04 {
		for _, obj := range all {
			if obj.ID == reqObjID {
				val := []byte(obj.Value)
				if len(val) > MaxPDUSize-9 {
					val = val[:MaxPDUSize-9]
				}
				rsp := make([]byte, 7+2+len(val))
				rsp[0] = fc
				rsp[1] = mei
				rsp[2] = readCode
				rsp[3] = conformity
				rsp[4] = 0x00 // More follows
				rsp[5] = 0x00 // Next Object ID
				rsp[6] = 0x01 // Number of objects
				rsp[7] = obj.ID
				rsp[8] = byte(len(val))
				copy(rsp[9:], val)
				return rsp, nil
			}
		}
		return nil, &ModbusError{FC: fc, Code: ExcIllegalDataAddress}
	}

	// Stream access: filter by requested category (01: <=0x02, 02: <=0x7F, 03: all).
	var eligible []DeviceObject
	for _, obj := range all {
		switch readCode {
		case 0x01:
			if obj.ID <= 0x02 {
				eligible = append(eligible, obj)
			}
		case 0x02:
			if obj.ID <= 0x7F {
				eligible = append(eligible, obj)
			}
		case 0x03:
			eligible = append(eligible, obj)
		}
	}
	if len(eligible) == 0 {
		return nil, &ModbusError{FC: fc, Code: ExcServerDeviceFailure}
	}

	// Per AP §6.21: if Object ID does not match any known object, restart at index 0.
	startIdx := 0
	for i, obj := range eligible {
		if obj.ID == reqObjID {
			startIdx = i
			break
		}
	}

	rsp := make([]byte, 7, MaxPDUSize)
	rsp[0] = fc
	rsp[1] = mei
	rsp[2] = readCode
	rsp[3] = conformity
	rsp[4] = 0x00
	rsp[5] = 0x00
	numObjs := byte(0)

	for i := startIdx; i < len(eligible); i++ {
		val := []byte(eligible[i].Value)
		if len(val) > MaxPDUSize-9 {
			val = val[:MaxPDUSize-9]
		}
		if len(rsp)+2+len(val) > MaxPDUSize {
			rsp[4] = 0xFF
			rsp[5] = eligible[i].ID
			break
		}
		rsp = append(rsp, eligible[i].ID, byte(len(val)))
		rsp = append(rsp, val...)
		numObjs++
	}
	rsp[6] = numObjs
	return rsp, nil
}
