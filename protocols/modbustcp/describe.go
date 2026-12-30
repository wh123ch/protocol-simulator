package modbustcp

import (
	"encoding/binary"
	"fmt"
	"strings"

	"protosim/core"
)

// DescribeADU produces a concise summary and field-by-field breakdown of a Modbus-TCP ADU.
func DescribeADU(adu ADU, isRequest bool) (string, []core.FieldDetail, bool) {
	fields := []core.FieldDetail{
		{Name: "MBAP.TransactionID", Raw: fmt.Sprintf("%04X", adu.TransactionID), Value: fmt.Sprintf("%d", adu.TransactionID)},
		{Name: "MBAP.ProtocolID", Raw: fmt.Sprintf("%04X", adu.ProtocolID), Value: protoDesc(adu.ProtocolID)},
		{Name: "MBAP.Length", Raw: fmt.Sprintf("%04X", adu.Length), Value: fmt.Sprintf(core.Tr("%d 字节 (UnitID + PDU)", "%d bytes (UnitID + PDU)"), adu.Length)},
		{Name: "MBAP.UnitID", Raw: fmt.Sprintf("%02X", adu.UnitID), Value: fmt.Sprintf("%d", adu.UnitID)},
	}
	if len(adu.PDU) == 0 {
		return core.Tr("空 PDU", "Empty PDU"), fields, true
	}

	fc := adu.PDU[0]
	fields = append(fields, core.FieldDetail{
		Name:  "PDU.FunctionCode",
		Raw:   fmt.Sprintf("%02X", fc),
		Value: FunctionCodeName(fc),
	})

	if fc&0x80 != 0 {
		if len(adu.PDU) >= 2 {
			code := adu.PDU[1]
			fields = append(fields, core.FieldDetail{
				Name:  "PDU.ExceptionCode",
				Raw:   fmt.Sprintf("%02X", code),
				Value: ExceptionCodeName(code),
			})
			return fmt.Sprintf(core.Tr("异常应答 FC=0x%02X 码=0x%02X (%s)", "Exception response FC=0x%02X code=0x%02X (%s)"), fc, code, ExceptionCodeName(code)), fields, true
		}
		return fmt.Sprintf(core.Tr("异常应答 FC=0x%02X (缺少异常码)", "Exception response FC=0x%02X (missing exception code)"), fc), fields, true
	}

	if isRequest {
		return describeRequest(adu.PDU, fields)
	}
	return describeResponse(adu.PDU, fields)
}

func protoDesc(pid uint16) string {
	if pid == 0 {
		return "0 (Modbus)"
	}
	return fmt.Sprintf(core.Tr("%d (非Modbus!)", "%d (non-Modbus!)"), pid)
}

func describeRequest(pdu []byte, fields []core.FieldDetail) (string, []core.FieldDetail, bool) {
	fc := pdu[0]
	switch fc {
	case FCReadCoils, FCReadDiscreteInputs, FCReadHoldingRegisters, FCReadInputRegisters:
		if len(pdu) == 5 {
			addr := binary.BigEndian.Uint16(pdu[1:3])
			qty := binary.BigEndian.Uint16(pdu[3:5])
			fields = append(fields,
				core.FieldDetail{Name: "StartingAddress", Raw: FormatHex(pdu[1:3]), Value: fmt.Sprintf("%d (0x%04X)", addr, addr)},
				core.FieldDetail{Name: "Quantity", Raw: FormatHex(pdu[3:5]), Value: fmt.Sprintf("%d", qty)},
			)
			return fmt.Sprintf(core.Tr("%s 地址=%d 数量=%d", "%s addr=%d qty=%d"), FunctionCodeName(fc), addr, qty), fields, false
		}
	case FCWriteSingleCoil:
		if len(pdu) == 5 {
			addr := binary.BigEndian.Uint16(pdu[1:3])
			val := binary.BigEndian.Uint16(pdu[3:5])
			desc := fmt.Sprintf(core.Tr("0x%04X (非法)", "0x%04X (invalid)"), val)
			if val == 0xFF00 {
				desc = "ON (0xFF00)"
			} else if val == 0x0000 {
				desc = "OFF (0x0000)"
			}
			fields = append(fields,
				core.FieldDetail{Name: "OutputAddress", Raw: FormatHex(pdu[1:3]), Value: fmt.Sprintf("%d (0x%04X)", addr, addr)},
				core.FieldDetail{Name: "OutputValue", Raw: FormatHex(pdu[3:5]), Value: desc},
			)
			return fmt.Sprintf(core.Tr("写单个线圈 地址=%d 值=%s", "Write Single Coil addr=%d val=%s"), addr, desc), fields, false
		}
	case FCWriteSingleRegister:
		if len(pdu) == 5 {
			addr := binary.BigEndian.Uint16(pdu[1:3])
			val := binary.BigEndian.Uint16(pdu[3:5])
			fields = append(fields,
				core.FieldDetail{Name: "RegisterAddress", Raw: FormatHex(pdu[1:3]), Value: fmt.Sprintf("%d (0x%04X)", addr, addr)},
				core.FieldDetail{Name: "RegisterValue", Raw: FormatHex(pdu[3:5]), Value: fmt.Sprintf("%d (0x%04X)", val, val)},
			)
			return fmt.Sprintf(core.Tr("写单个寄存器 地址=%d 值=%d (0x%04X)", "Write Single Register addr=%d val=%d (0x%04X)"), addr, val, val), fields, false
		}
	case FCWriteMultipleCoils:
		if len(pdu) >= 6 {
			addr := binary.BigEndian.Uint16(pdu[1:3])
			qty := binary.BigEndian.Uint16(pdu[3:5])
			bc := pdu[5]
			fields = append(fields,
				core.FieldDetail{Name: "StartingAddress", Raw: FormatHex(pdu[1:3]), Value: fmt.Sprintf("%d (0x%04X)", addr, addr)},
				core.FieldDetail{Name: "Quantity", Raw: FormatHex(pdu[3:5]), Value: fmt.Sprintf("%d", qty)},
				core.FieldDetail{Name: "ByteCount", Raw: fmt.Sprintf("%02X", bc), Value: fmt.Sprintf("%d", bc)},
				core.FieldDetail{Name: "OutputsValue", Raw: FormatHex(pdu[6:]), Value: formatBitPreview(pdu[6:], int(qty))},
			)
			return fmt.Sprintf(core.Tr("写多个线圈 地址=%d 数量=%d", "Write Multiple Coils addr=%d qty=%d"), addr, qty), fields, false
		}
	case FCWriteMultipleRegisters:
		if len(pdu) >= 6 {
			addr := binary.BigEndian.Uint16(pdu[1:3])
			qty := binary.BigEndian.Uint16(pdu[3:5])
			bc := pdu[5]
			fields = append(fields,
				core.FieldDetail{Name: "StartingAddress", Raw: FormatHex(pdu[1:3]), Value: fmt.Sprintf("%d (0x%04X)", addr, addr)},
				core.FieldDetail{Name: "Quantity", Raw: FormatHex(pdu[3:5]), Value: fmt.Sprintf("%d", qty)},
				core.FieldDetail{Name: "ByteCount", Raw: fmt.Sprintf("%02X", bc), Value: fmt.Sprintf("%d", bc)},
				core.FieldDetail{Name: "RegistersValue", Raw: FormatHex(pdu[6:]), Value: formatRegPreview(pdu[6:])},
			)
			return fmt.Sprintf(core.Tr("写多个寄存器 地址=%d 数量=%d", "Write Multiple Registers addr=%d qty=%d"), addr, qty), fields, false
		}
	case FCMaskWriteRegister:
		if len(pdu) == 7 {
			addr := binary.BigEndian.Uint16(pdu[1:3])
			andM := binary.BigEndian.Uint16(pdu[3:5])
			orM := binary.BigEndian.Uint16(pdu[5:7])
			fields = append(fields,
				core.FieldDetail{Name: "ReferenceAddress", Raw: FormatHex(pdu[1:3]), Value: fmt.Sprintf("%d", addr)},
				core.FieldDetail{Name: "And_Mask", Raw: FormatHex(pdu[3:5]), Value: fmt.Sprintf("0x%04X", andM)},
				core.FieldDetail{Name: "Or_Mask", Raw: FormatHex(pdu[5:7]), Value: fmt.Sprintf("0x%04X", orM)},
			)
			return fmt.Sprintf(core.Tr("掩码写寄存器 地址=%d AND=0x%04X OR=0x%04X", "Mask Write Register addr=%d AND=0x%04X OR=0x%04X"), addr, andM, orM), fields, false
		}
	case FCReadWriteMultipleRegisters:
		if len(pdu) >= 10 {
			rAddr := binary.BigEndian.Uint16(pdu[1:3])
			rQty := binary.BigEndian.Uint16(pdu[3:5])
			wAddr := binary.BigEndian.Uint16(pdu[5:7])
			wQty := binary.BigEndian.Uint16(pdu[7:9])
			bc := pdu[9]
			fields = append(fields,
				core.FieldDetail{Name: "ReadStartAddr", Raw: FormatHex(pdu[1:3]), Value: fmt.Sprintf("%d", rAddr)},
				core.FieldDetail{Name: "QuantityToRead", Raw: FormatHex(pdu[3:5]), Value: fmt.Sprintf("%d", rQty)},
				core.FieldDetail{Name: "WriteStartAddr", Raw: FormatHex(pdu[5:7]), Value: fmt.Sprintf("%d", wAddr)},
				core.FieldDetail{Name: "QuantityToWrite", Raw: FormatHex(pdu[7:9]), Value: fmt.Sprintf("%d", wQty)},
				core.FieldDetail{Name: "WriteByteCount", Raw: fmt.Sprintf("%02X", bc), Value: fmt.Sprintf("%d", bc)},
				core.FieldDetail{Name: "WriteValues", Raw: FormatHex(pdu[10:]), Value: formatRegPreview(pdu[10:])},
			)
			return fmt.Sprintf(core.Tr("读写多寄存器 读[%d..%d] 写[%d..%d]", "Read/Write Multiple Regs read[%d..%d] write[%d..%d]"), rAddr, rAddr+rQty-1, wAddr, wAddr+wQty-1), fields, false
		}
	case FCReadFIFOQueue:
		if len(pdu) == 3 {
			ptr := binary.BigEndian.Uint16(pdu[1:3])
			fields = append(fields, core.FieldDetail{Name: "FIFOPointerAddr", Raw: FormatHex(pdu[1:3]), Value: fmt.Sprintf("%d (0x%04X)", ptr, ptr)})
			return fmt.Sprintf(core.Tr("读FIFO队列 指针地址=%d", "Read FIFO Queue pointer=%d"), ptr), fields, false
		}
	case FCEncapsulatedInterface:
		if len(pdu) == 4 && pdu[1] == MEIReadDeviceID {
			fields = append(fields,
				core.FieldDetail{Name: "MEI_Type", Raw: fmt.Sprintf("%02X", pdu[1]), Value: "14 (Read Device Identification)"},
				core.FieldDetail{Name: "ReadDevIdCode", Raw: fmt.Sprintf("%02X", pdu[2]), Value: readDevIDCodeName(pdu[2])},
				core.FieldDetail{Name: "ObjectID", Raw: fmt.Sprintf("%02X", pdu[3]), Value: DeviceObjectName(pdu[3])},
			)
			return fmt.Sprintf(core.Tr("读设备标识 级别=%d 对象=0x%02X", "Read Device ID code=%d object=0x%02X"), pdu[2], pdu[3]), fields, false
		}
	}
	if len(pdu) > 1 {
		fields = append(fields, core.FieldDetail{Name: "PDU.Data", Raw: FormatHex(pdu[1:]), Value: fmt.Sprintf(core.Tr("%d 字节", "%d bytes"), len(pdu)-1)})
	}
	return fmt.Sprintf(core.Tr("%s (数据 %d 字节)", "%s (%d bytes data)"), FunctionCodeName(fc), len(pdu)-1), fields, false
}

func describeResponse(pdu []byte, fields []core.FieldDetail) (string, []core.FieldDetail, bool) {
	fc := pdu[0]
	switch fc {
	case FCReadCoils, FCReadDiscreteInputs:
		if len(pdu) >= 2 {
			bc := pdu[1]
			fields = append(fields,
				core.FieldDetail{Name: "ByteCount", Raw: fmt.Sprintf("%02X", bc), Value: fmt.Sprintf("%d", bc)},
				core.FieldDetail{Name: "Status", Raw: FormatHex(pdu[2:]), Value: formatBitPreview(pdu[2:], int(bc)*8)},
			)
			return fmt.Sprintf(core.Tr("%s 应答 %d 字节", "%s resp %d bytes"), FunctionCodeName(fc), bc), fields, false
		}
	case FCReadHoldingRegisters, FCReadInputRegisters, FCReadWriteMultipleRegisters:
		if len(pdu) >= 2 {
			bc := pdu[1]
			fields = append(fields,
				core.FieldDetail{Name: "ByteCount", Raw: fmt.Sprintf("%02X", bc), Value: fmt.Sprintf("%d", bc)},
				core.FieldDetail{Name: "Registers", Raw: FormatHex(pdu[2:]), Value: formatRegPreview(pdu[2:])},
			)
			return fmt.Sprintf(core.Tr("%s 应答 %d 个寄存器", "%s resp %d regs"), FunctionCodeName(fc), bc/2), fields, false
		}
	case FCWriteSingleCoil:
		if len(pdu) == 5 {
			addr := binary.BigEndian.Uint16(pdu[1:3])
			val := binary.BigEndian.Uint16(pdu[3:5])
			desc := "OFF"
			if val == 0xFF00 {
				desc = "ON"
			}
			fields = append(fields,
				core.FieldDetail{Name: "OutputAddress", Raw: FormatHex(pdu[1:3]), Value: fmt.Sprintf("%d", addr)},
				core.FieldDetail{Name: "OutputValue", Raw: FormatHex(pdu[3:5]), Value: desc},
			)
			return fmt.Sprintf(core.Tr("写单个线圈应答 地址=%d %s", "Write Single Coil resp addr=%d %s"), addr, desc), fields, false
		}
	case FCWriteSingleRegister:
		if len(pdu) == 5 {
			addr := binary.BigEndian.Uint16(pdu[1:3])
			val := binary.BigEndian.Uint16(pdu[3:5])
			fields = append(fields,
				core.FieldDetail{Name: "RegisterAddress", Raw: FormatHex(pdu[1:3]), Value: fmt.Sprintf("%d", addr)},
				core.FieldDetail{Name: "RegisterValue", Raw: FormatHex(pdu[3:5]), Value: fmt.Sprintf("%d (0x%04X)", val, val)},
			)
			return fmt.Sprintf(core.Tr("写单个寄存器应答 地址=%d 值=%d", "Write Single Register resp addr=%d val=%d"), addr, val), fields, false
		}
	case FCWriteMultipleCoils, FCWriteMultipleRegisters:
		if len(pdu) == 5 {
			addr := binary.BigEndian.Uint16(pdu[1:3])
			qty := binary.BigEndian.Uint16(pdu[3:5])
			fields = append(fields,
				core.FieldDetail{Name: "StartingAddress", Raw: FormatHex(pdu[1:3]), Value: fmt.Sprintf("%d", addr)},
				core.FieldDetail{Name: "Quantity", Raw: FormatHex(pdu[3:5]), Value: fmt.Sprintf("%d", qty)},
			)
			return fmt.Sprintf(core.Tr("%s 应答 地址=%d 数量=%d", "%s resp addr=%d qty=%d"), FunctionCodeName(fc), addr, qty), fields, false
		}
	case FCMaskWriteRegister:
		if len(pdu) == 7 {
			addr := binary.BigEndian.Uint16(pdu[1:3])
			andM := binary.BigEndian.Uint16(pdu[3:5])
			orM := binary.BigEndian.Uint16(pdu[5:7])
			fields = append(fields,
				core.FieldDetail{Name: "ReferenceAddress", Raw: FormatHex(pdu[1:3]), Value: fmt.Sprintf("%d", addr)},
				core.FieldDetail{Name: "And_Mask", Raw: FormatHex(pdu[3:5]), Value: fmt.Sprintf("0x%04X", andM)},
				core.FieldDetail{Name: "Or_Mask", Raw: FormatHex(pdu[5:7]), Value: fmt.Sprintf("0x%04X", orM)},
			)
			return fmt.Sprintf(core.Tr("掩码写应答 地址=%d AND=0x%04X OR=0x%04X", "Mask Write resp addr=%d AND=0x%04X OR=0x%04X"), addr, andM, orM), fields, false
		}
	case FCReadFIFOQueue:
		if len(pdu) >= 5 {
			bc := binary.BigEndian.Uint16(pdu[1:3])
			cnt := binary.BigEndian.Uint16(pdu[3:5])
			fields = append(fields,
				core.FieldDetail{Name: "ByteCount", Raw: FormatHex(pdu[1:3]), Value: fmt.Sprintf("%d", bc)},
				core.FieldDetail{Name: "FIFOCount", Raw: FormatHex(pdu[3:5]), Value: fmt.Sprintf("%d", cnt)},
				core.FieldDetail{Name: "Values", Raw: FormatHex(pdu[5:]), Value: formatRegPreview(pdu[5:])},
			)
			return fmt.Sprintf(core.Tr("读FIFO队列应答 %d 项", "Read FIFO Queue resp %d items"), cnt), fields, false
		}
	case FCEncapsulatedInterface:
		if len(pdu) >= 7 && pdu[1] == MEIReadDeviceID {
			fields = append(fields,
				core.FieldDetail{Name: "MEI_Type", Raw: "0E", Value: "Read Device Identification"},
				core.FieldDetail{Name: "ReadDevIdCode", Raw: fmt.Sprintf("%02X", pdu[2]), Value: readDevIDCodeName(pdu[2])},
				core.FieldDetail{Name: "ConformityLevel", Raw: fmt.Sprintf("%02X", pdu[3]), Value: fmt.Sprintf("0x%02X", pdu[3])},
				core.FieldDetail{Name: "MoreFollows", Raw: fmt.Sprintf("%02X", pdu[4]), Value: fmt.Sprintf("%v", pdu[4] == 0xFF)},
				core.FieldDetail{Name: "NextObjectID", Raw: fmt.Sprintf("%02X", pdu[5]), Value: fmt.Sprintf("0x%02X", pdu[5])},
				core.FieldDetail{Name: "NumberOfObjects", Raw: fmt.Sprintf("%02X", pdu[6]), Value: fmt.Sprintf("%d", pdu[6])},
			)
			pos := 7
			for i := 0; i < int(pdu[6]) && pos+2 <= len(pdu); i++ {
				id := pdu[pos]
				ln := int(pdu[pos+1])
				pos += 2
				if pos+ln > len(pdu) {
					break
				}
				val := string(pdu[pos : pos+ln])
				pos += ln
				fields = append(fields, core.FieldDetail{
					Name:  fmt.Sprintf("Obj[0x%02X] %s", id, DeviceObjectName(id)),
					Raw:   fmt.Sprintf("len=%d", ln),
					Value: val,
				})
			}
			return fmt.Sprintf(core.Tr("读设备标识应答 %d 个对象", "Read Device ID resp %d objects"), pdu[6]), fields, false
		}
	}
	if len(pdu) > 1 {
		fields = append(fields, core.FieldDetail{Name: "PDU.Data", Raw: FormatHex(pdu[1:]), Value: fmt.Sprintf(core.Tr("%d 字节", "%d bytes"), len(pdu)-1)})
	}
	return fmt.Sprintf(core.Tr("%s 应答 (%d 字节)", "%s resp (%d bytes)"), FunctionCodeName(fc), len(pdu)-1), fields, false
}

func readDevIDCodeName(c byte) string {
	switch c {
	case 0x01:
		return core.Tr("01 基本标识(流式)", "01 Basic Device ID (stream)")
	case 0x02:
		return core.Tr("02 常规标识(流式)", "02 Regular Device ID (stream)")
	case 0x03:
		return core.Tr("03 扩展标识(流式)", "03 Extended Device ID (stream)")
	case 0x04:
		return core.Tr("04 单个对象访问", "04 Specific Identification Object")
	default:
		return fmt.Sprintf(core.Tr("0x%02X (非法)", "0x%02X (invalid)"), c)
	}
}

func formatBitPreview(data []byte, count int) string {
	if count > 24 {
		count = 24
	}
	var b strings.Builder
	for i := 0; i < count && i/8 < len(data); i++ {
		if i > 0 && i%8 == 0 {
			b.WriteByte(' ')
		}
		if (data[i/8] & (1 << uint(i%8))) != 0 {
			b.WriteByte('1')
		} else {
			b.WriteByte('0')
		}
	}
	if len(data)*8 > count {
		b.WriteString("...")
	}
	return b.String()
}

func formatRegPreview(data []byte) string {
	n := len(data) / 2
	limit := n
	if limit > 8 {
		limit = 8
	}
	parts := make([]string, 0, limit+1)
	for i := 0; i < limit; i++ {
		v := binary.BigEndian.Uint16(data[i*2 : i*2+2])
		parts = append(parts, fmt.Sprintf("%d", v))
	}
	if n > limit {
		parts = append(parts, fmt.Sprintf(core.Tr("...共%d个", "...%d total"), n))
	}
	return strings.Join(parts, ", ")
}
