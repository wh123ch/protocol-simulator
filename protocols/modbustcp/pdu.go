package modbustcp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sort"

	"protosim/core"
)

// Public Modbus-TCP function codes (AP V1.1b3 §5.1).
const (
	FCReadCoils                  byte = 0x01
	FCReadDiscreteInputs         byte = 0x02
	FCReadHoldingRegisters       byte = 0x03
	FCReadInputRegisters         byte = 0x04
	FCWriteSingleCoil            byte = 0x05
	FCWriteSingleRegister        byte = 0x06
	FCWriteMultipleCoils         byte = 0x0F
	FCWriteMultipleRegisters     byte = 0x10
	FCMaskWriteRegister          byte = 0x16
	FCReadWriteMultipleRegisters byte = 0x17
	FCReadFIFOQueue              byte = 0x18
	FCEncapsulatedInterface      byte = 0x2B
	MEIReadDeviceID              byte = 0x0E
)

// Modbus exception codes (AP V1.1b3 §7).
const (
	ExcIllegalFunction         byte = 0x01
	ExcIllegalDataAddress      byte = 0x02
	ExcIllegalDataValue        byte = 0x03
	ExcServerDeviceFailure     byte = 0x04
	ExcAcknowledge             byte = 0x05
	ExcServerDeviceBusy        byte = 0x06
	ExcMemoryParityError       byte = 0x08
	ExcGatewayPathUnavailable  byte = 0x0A
	ExcGatewayTargetNoResponse byte = 0x0B
)

// Protocol quantity limits (AP V1.1b3 §6).
const (
	MaxReadBits           = 2000 // 0x07D0
	MaxWriteBits          = 1968 // 0x07B0
	MaxReadRegs           = 125  // 0x007D
	MaxWriteRegs          = 123  // 0x007B
	MaxReadWriteWriteRegs = 121  // 0x0079
	MaxFIFOCount          = 31
)

// AllSupportedFCs lists all public TCP function codes implemented by this simulator.
var AllSupportedFCs = []byte{
	FCReadCoils,
	FCReadDiscreteInputs,
	FCReadHoldingRegisters,
	FCReadInputRegisters,
	FCWriteSingleCoil,
	FCWriteSingleRegister,
	FCWriteMultipleCoils,
	FCWriteMultipleRegisters,
	FCMaskWriteRegister,
	FCReadWriteMultipleRegisters,
	FCReadFIFOQueue,
	FCEncapsulatedInterface,
}

// ModbusError represents a Modbus exception response.
type ModbusError struct {
	FC   byte
	Code byte
}

func (e *ModbusError) Error() string {
	return fmt.Sprintf(core.Tr("Modbus 异常 FC=0x%02X, 异常码=0x%02X (%s)", "Modbus exception FC=0x%02X, code=0x%02X (%s)"), e.FC, e.Code, ExceptionCodeName(e.Code))
}

// ExceptionPDU encodes an exception response PDU: (FC + 0x80) || ExceptionCode.
func (e *ModbusError) ExceptionPDU() []byte {
	return []byte{e.FC | 0x80, e.Code}
}

// FunctionCodeName returns a human-readable Chinese/English name for a function code.
func FunctionCodeName(fc byte) string {
	base := fc & 0x7F
	var name string
	switch base {
	case FCReadCoils:
		name = core.Tr("读线圈", "Read Coils")
	case FCReadDiscreteInputs:
		name = core.Tr("读离散输入", "Read Discrete Inputs")
	case FCReadHoldingRegisters:
		name = core.Tr("读保持寄存器", "Read Holding Registers")
	case FCReadInputRegisters:
		name = core.Tr("读输入寄存器", "Read Input Registers")
	case FCWriteSingleCoil:
		name = core.Tr("写单个线圈", "Write Single Coil")
	case FCWriteSingleRegister:
		name = core.Tr("写单个寄存器", "Write Single Register")
	case 0x07:
		name = core.Tr("读异常状态(仅串口)", "Read Exception Status (Serial only)")
	case 0x08:
		name = core.Tr("诊断(仅串口)", "Diagnostics (Serial only)")
	case 0x0B:
		name = core.Tr("获取通信事件计数(仅串口)", "Get Comm Event Counter (Serial only)")
	case 0x0C:
		name = core.Tr("获取通信事件日志(仅串口)", "Get Comm Event Log (Serial only)")
	case FCWriteMultipleCoils:
		name = core.Tr("写多个线圈", "Write Multiple Coils")
	case FCWriteMultipleRegisters:
		name = core.Tr("写多个寄存器", "Write Multiple Registers")
	case 0x11:
		name = core.Tr("报告从站ID(仅串口)", "Report Server ID (Serial only)")
	case 0x14:
		name = core.Tr("读文件记录", "Read File Record")
	case 0x15:
		name = core.Tr("写文件记录", "Write File Record")
	case FCMaskWriteRegister:
		name = core.Tr("掩码写寄存器", "Mask Write Register")
	case FCReadWriteMultipleRegisters:
		name = core.Tr("读写多个寄存器", "Read/Write Multiple Registers")
	case FCReadFIFOQueue:
		name = core.Tr("读FIFO队列", "Read FIFO Queue")
	case FCEncapsulatedInterface:
		name = core.Tr("封装接口传输/读设备标识", "Encapsulated Interface / Read Device ID")
	default:
		if base >= 65 && base <= 72 || base >= 100 && base <= 110 {
			name = core.Tr("用户自定义功能码", "User-Defined Function Code")
		} else {
			name = core.Tr("未知/保留功能码", "Unknown/Reserved Function Code")
		}
	}
	if fc&0x80 != 0 {
		return name + core.Tr(" [异常]", " [Exception]")
	}
	return name
}

// ExceptionCodeName returns a readable description of a Modbus exception code.
func ExceptionCodeName(code byte) string {
	switch code {
	case ExcIllegalFunction:
		return core.Tr("非法功能码 (ILLEGAL FUNCTION)", "ILLEGAL FUNCTION")
	case ExcIllegalDataAddress:
		return core.Tr("非法数据地址 (ILLEGAL DATA ADDRESS)", "ILLEGAL DATA ADDRESS")
	case ExcIllegalDataValue:
		return core.Tr("非法数据值 (ILLEGAL DATA VALUE)", "ILLEGAL DATA VALUE")
	case ExcServerDeviceFailure:
		return core.Tr("服务端设备故障 (SERVER DEVICE FAILURE)", "SERVER DEVICE FAILURE")
	case ExcAcknowledge:
		return core.Tr("已确认 (ACKNOWLEDGE)", "ACKNOWLEDGE")
	case ExcServerDeviceBusy:
		return core.Tr("服务端忙 (SERVER DEVICE BUSY)", "SERVER DEVICE BUSY")
	case ExcMemoryParityError:
		return core.Tr("内存奇偶校验错误 (MEMORY PARITY ERROR)", "MEMORY PARITY ERROR")
	case ExcGatewayPathUnavailable:
		return core.Tr("网关路径不可用 (GATEWAY PATH UNAVAILABLE)", "GATEWAY PATH UNAVAILABLE")
	case ExcGatewayTargetNoResponse:
		return core.Tr("网关目标设备无响应 (GATEWAY TARGET NO RESPONSE)", "GATEWAY TARGET NO RESPONSE")
	default:
		return fmt.Sprintf(core.Tr("未知异常码 (0x%02X)", "Unknown exception code (0x%02X)"), code)
	}
}

// PackBits packs booleans into bytes, LSB of first byte is bits[0], high bits of last byte zero-padded.
func PackBits(bits []bool) []byte {
	byteCount := (len(bits) + 7) / 8
	out := make([]byte, byteCount)
	for i, v := range bits {
		if v {
			out[i/8] |= 1 << uint(i%8)
		}
	}
	return out
}

// UnpackBits unpacks count booleans from packed bytes, LSB first.
func UnpackBits(data []byte, count int) []bool {
	out := make([]bool, count)
	for i := 0; i < count; i++ {
		if i/8 < len(data) {
			out[i] = (data[i/8] & (1 << uint(i%8))) != 0
		}
	}
	return out
}

// DeviceObject represents one identification object for FC 0x2B/0x0E.
type DeviceObject struct {
	ID    uint8  `json:"id"`
	Value string `json:"value"`
}

// DeviceIDConfig holds configurable objects returned by Read Device Identification (FC 0x2B / MEI 0x0E).
type DeviceIDConfig struct {
	Objects []DeviceObject `json:"objects"`
}

// DefaultDeviceIDConfig returns mandatory Basic + Regular device identification objects.
func DefaultDeviceIDConfig() DeviceIDConfig {
	return DeviceIDConfig{
		Objects: []DeviceObject{
			{ID: 0x00, Value: "ProtoSim"},
			{ID: 0x01, Value: "MBTCP-SIM-01"},
			{ID: 0x02, Value: "V1.0.0"},
			{ID: 0x04, Value: "Modbus-TCP Simulator"},
			{ID: 0x05, Value: "Standard-Go-Wails"},
		},
	}
}

// DeviceObjectName returns the standard name for a device ID object ID.
func DeviceObjectName(id uint8) string {
	switch id {
	case 0x00:
		return "VendorName"
	case 0x01:
		return "ProductCode"
	case 0x02:
		return "MajorMinorRevision"
	case 0x03:
		return "VendorUrl"
	case 0x04:
		return "ProductName"
	case 0x05:
		return "ModelName"
	case 0x06:
		return "UserApplicationName"
	default:
		if id >= 0x80 {
			return fmt.Sprintf("Private_0x%02X", id)
		}
		return fmt.Sprintf("Object_0x%02X", id)
	}
}

func (c DeviceIDConfig) sortedObjects() []DeviceObject {
	objs := make([]DeviceObject, len(c.Objects))
	copy(objs, c.Objects)
	sort.Slice(objs, func(i, j int) bool { return objs[i].ID < objs[j].ID })
	return objs
}

// ConformityLevel reports conformity level per AP §6.21 (always with 0x80 since individual access is supported).
func (c DeviceIDConfig) ConformityLevel() byte {
	level := byte(0x01)
	for _, o := range c.Objects {
		if o.ID >= 0x03 && o.ID <= 0x7F && level < 0x02 {
			level = 0x02
		}
		if o.ID >= 0x80 {
			level = 0x03
		}
	}
	return level | 0x80
}

// --- Client Request Builders ---

func BuildReadBitsReq(fc byte, start, qty uint16) ([]byte, error) {
	if fc != FCReadCoils && fc != FCReadDiscreteInputs {
		return nil, fmt.Errorf(core.Tr("无效的读位功能码: 0x%02X", "Invalid read-bits function code: 0x%02X"), fc)
	}
	if qty < 1 || qty > MaxReadBits {
		return nil, fmt.Errorf(core.Tr("数量超出范围 (1..%d): %d", "Quantity out of range (1..%d): %d"), MaxReadBits, qty)
	}
	pdu := make([]byte, 5)
	pdu[0] = fc
	binary.BigEndian.PutUint16(pdu[1:3], start)
	binary.BigEndian.PutUint16(pdu[3:5], qty)
	return pdu, nil
}

func BuildReadRegsReq(fc byte, start, qty uint16) ([]byte, error) {
	if fc != FCReadHoldingRegisters && fc != FCReadInputRegisters {
		return nil, fmt.Errorf(core.Tr("无效的读寄存器功能码: 0x%02X", "Invalid read-registers function code: 0x%02X"), fc)
	}
	if qty < 1 || qty > MaxReadRegs {
		return nil, fmt.Errorf(core.Tr("数量超出范围 (1..%d): %d", "Quantity out of range (1..%d): %d"), MaxReadRegs, qty)
	}
	pdu := make([]byte, 5)
	pdu[0] = fc
	binary.BigEndian.PutUint16(pdu[1:3], start)
	binary.BigEndian.PutUint16(pdu[3:5], qty)
	return pdu, nil
}

func BuildWriteSingleCoilReq(addr uint16, on bool) []byte {
	pdu := make([]byte, 5)
	pdu[0] = FCWriteSingleCoil
	binary.BigEndian.PutUint16(pdu[1:3], addr)
	if on {
		binary.BigEndian.PutUint16(pdu[3:5], 0xFF00)
	} else {
		binary.BigEndian.PutUint16(pdu[3:5], 0x0000)
	}
	return pdu
}

func BuildWriteSingleRegReq(addr, val uint16) []byte {
	pdu := make([]byte, 5)
	pdu[0] = FCWriteSingleRegister
	binary.BigEndian.PutUint16(pdu[1:3], addr)
	binary.BigEndian.PutUint16(pdu[3:5], val)
	return pdu
}

func BuildWriteMultiCoilsReq(start uint16, values []bool) ([]byte, error) {
	qty := len(values)
	if qty < 1 || qty > MaxWriteBits {
		return nil, fmt.Errorf(core.Tr("写入线圈数量超出范围 (1..%d): %d", "Write coils quantity out of range (1..%d): %d"), MaxWriteBits, qty)
	}
	packed := PackBits(values)
	pdu := make([]byte, 6+len(packed))
	pdu[0] = FCWriteMultipleCoils
	binary.BigEndian.PutUint16(pdu[1:3], start)
	binary.BigEndian.PutUint16(pdu[3:5], uint16(qty))
	pdu[5] = byte(len(packed))
	copy(pdu[6:], packed)
	return pdu, nil
}

func BuildWriteMultiRegsReq(start uint16, values []uint16) ([]byte, error) {
	qty := len(values)
	if qty < 1 || qty > MaxWriteRegs {
		return nil, fmt.Errorf(core.Tr("写入寄存器数量超出范围 (1..%d): %d", "Write registers quantity out of range (1..%d): %d"), MaxWriteRegs, qty)
	}
	pdu := make([]byte, 6+qty*2)
	pdu[0] = FCWriteMultipleRegisters
	binary.BigEndian.PutUint16(pdu[1:3], start)
	binary.BigEndian.PutUint16(pdu[3:5], uint16(qty))
	pdu[5] = byte(qty * 2)
	for i, v := range values {
		binary.BigEndian.PutUint16(pdu[6+i*2:8+i*2], v)
	}
	return pdu, nil
}

func BuildMaskWriteRegReq(addr, andMask, orMask uint16) []byte {
	pdu := make([]byte, 7)
	pdu[0] = FCMaskWriteRegister
	binary.BigEndian.PutUint16(pdu[1:3], addr)
	binary.BigEndian.PutUint16(pdu[3:5], andMask)
	binary.BigEndian.PutUint16(pdu[5:7], orMask)
	return pdu
}

func BuildReadWriteMultiRegsReq(readStart, readQty, writeStart uint16, writeValues []uint16) ([]byte, error) {
	if readQty < 1 || readQty > MaxReadRegs {
		return nil, fmt.Errorf(core.Tr("读取数量超出范围 (1..%d): %d", "Read quantity out of range (1..%d): %d"), MaxReadRegs, readQty)
	}
	wQty := len(writeValues)
	if wQty < 1 || wQty > MaxReadWriteWriteRegs {
		return nil, fmt.Errorf(core.Tr("写入数量超出范围 (1..%d): %d", "Write quantity out of range (1..%d): %d"), MaxReadWriteWriteRegs, wQty)
	}
	pdu := make([]byte, 10+wQty*2)
	pdu[0] = FCReadWriteMultipleRegisters
	binary.BigEndian.PutUint16(pdu[1:3], readStart)
	binary.BigEndian.PutUint16(pdu[3:5], readQty)
	binary.BigEndian.PutUint16(pdu[5:7], writeStart)
	binary.BigEndian.PutUint16(pdu[7:9], uint16(wQty))
	pdu[9] = byte(wQty * 2)
	for i, v := range writeValues {
		binary.BigEndian.PutUint16(pdu[10+i*2:12+i*2], v)
	}
	return pdu, nil
}

func BuildReadFIFOQueueReq(ptrAddr uint16) []byte {
	pdu := make([]byte, 3)
	pdu[0] = FCReadFIFOQueue
	binary.BigEndian.PutUint16(pdu[1:3], ptrAddr)
	return pdu
}

func BuildReadDeviceIDReq(readDevIDCode, objectID uint8) ([]byte, error) {
	if readDevIDCode < 0x01 || readDevIDCode > 0x04 {
		return nil, fmt.Errorf(core.Tr("ReadDeviceIDCode 非法 (1..4): %d", "Invalid ReadDeviceIDCode (1..4): %d"), readDevIDCode)
	}
	return []byte{FCEncapsulatedInterface, MEIReadDeviceID, readDevIDCode, objectID}, nil
}

// --- Client Response Parsing ---

// ParsedResponse holds a decoded Modbus response PDU (positive confirmation or exception confirmation).
type ParsedResponse struct {
	FC              byte           `json:"fc"`
	IsException     bool           `json:"isException"`
	ExceptionCode   byte           `json:"exceptionCode"`
	ExceptionName   string         `json:"exceptionName,omitempty"`
	StartAddress    uint16         `json:"startAddress,omitempty"`
	Quantity        uint16         `json:"quantity,omitempty"`
	Bits            []bool         `json:"bits,omitempty"`
	Registers       []uint16       `json:"registers,omitempty"`
	WriteValue      uint16         `json:"writeValue,omitempty"`
	AndMask         uint16         `json:"andMask,omitempty"`
	OrMask          uint16         `json:"orMask,omitempty"`
	ConformityLevel byte           `json:"conformityLevel"`
	MoreFollows     bool           `json:"moreFollows"`
	NextObjectID    byte           `json:"nextObjectId"`
	DeviceObjects   []DeviceObject `json:"deviceObjects,omitempty"`
	RawPDUHex       string         `json:"rawPduHex"`
}

// ParseResponse validates and decodes a response PDU against its request PDU.
// Per TCP §4.4.1.3:
// - Exception response (reqFC | 0x80) returns ParsedResponse{IsException: true}, nil (positive confirmation).
// - Mismatched FC or malformed payload returns an error (negative confirmation).
func ParseResponse(reqPDU, rspPDU []byte) (*ParsedResponse, error) {
	if len(reqPDU) == 0 {
		return nil, errors.New(core.Tr("请求 PDU 为空", "Request PDU is empty"))
	}
	if len(rspPDU) == 0 {
		return nil, errors.New(core.Tr("应答 PDU 为空", "Response PDU is empty"))
	}
	reqFC := reqPDU[0]
	rspFC := rspPDU[0]

	if rspFC == (reqFC | 0x80) {
		if len(rspPDU) != 2 {
			return nil, fmt.Errorf(core.Tr("异常应答长度错误: %d", "Invalid exception response length: %d"), len(rspPDU))
		}
		code := rspPDU[1]
		return &ParsedResponse{
			FC:            rspFC,
			IsException:   true,
			ExceptionCode: code,
			ExceptionName: ExceptionCodeName(code),
			RawPDUHex:     FormatHex(rspPDU),
		}, nil
	}

	if rspFC != reqFC {
		return nil, fmt.Errorf(core.Tr("应答功能码不匹配: 期望 0x%02X, 实际 0x%02X", "Response function code mismatch: expected 0x%02X, got 0x%02X"), reqFC, rspFC)
	}

	pr := &ParsedResponse{
		FC:        rspFC,
		RawPDUHex: FormatHex(rspPDU),
	}

	switch rspFC {
	case FCReadCoils, FCReadDiscreteInputs:
		if len(rspPDU) < 2 {
			return nil, errors.New(core.Tr("读位应答长度不足", "Read-bits response too short"))
		}
		byteCount := int(rspPDU[1])
		if len(rspPDU) != 2+byteCount {
			return nil, fmt.Errorf(core.Tr("读位应答字节数不匹配: ByteCount=%d, 实际=%d", "Read-bits response byte count mismatch: ByteCount=%d, actual=%d"), byteCount, len(rspPDU)-2)
		}
		count := byteCount * 8
		if len(reqPDU) >= 5 {
			reqAddr := binary.BigEndian.Uint16(reqPDU[1:3])
			reqQty := int(binary.BigEndian.Uint16(reqPDU[3:5]))
			expectedBytes := (reqQty + 7) / 8
			if byteCount != expectedBytes {
				return nil, fmt.Errorf(core.Tr("读位应答 ByteCount 与请求数量不符: 期望 %d, 实际 %d", "Read-bits response ByteCount mismatch: expected %d, got %d"), expectedBytes, byteCount)
			}
			count = reqQty
			pr.StartAddress = reqAddr
			pr.Quantity = uint16(reqQty)
		}
		pr.Bits = UnpackBits(rspPDU[2:], count)

	case FCReadHoldingRegisters, FCReadInputRegisters:
		if len(rspPDU) < 2 {
			return nil, errors.New(core.Tr("读寄存器应答长度不足", "Read-registers response too short"))
		}
		byteCount := int(rspPDU[1])
		if byteCount%2 != 0 || len(rspPDU) != 2+byteCount {
			return nil, fmt.Errorf(core.Tr("读寄存器应答字节数非法: ByteCount=%d, 实际=%d", "Invalid read-registers response byte count: ByteCount=%d, actual=%d"), byteCount, len(rspPDU)-2)
		}
		if len(reqPDU) >= 5 {
			pr.StartAddress = binary.BigEndian.Uint16(reqPDU[1:3])
			reqQty := int(binary.BigEndian.Uint16(reqPDU[3:5]))
			if byteCount != reqQty*2 {
				return nil, fmt.Errorf(core.Tr("读寄存器应答 ByteCount 与请求数量不符: 期望 %d, 实际 %d", "Read-registers response ByteCount mismatch: expected %d, got %d"), reqQty*2, byteCount)
			}
		}
		qty := byteCount / 2
		pr.Quantity = uint16(qty)
		pr.Registers = make([]uint16, qty)
		for i := 0; i < qty; i++ {
			pr.Registers[i] = binary.BigEndian.Uint16(rspPDU[2+i*2 : 4+i*2])
		}

	case FCWriteSingleCoil, FCWriteSingleRegister:
		if len(rspPDU) != 5 {
			return nil, fmt.Errorf(core.Tr("写单个应答长度错误: %d", "Invalid write-single response length: %d"), len(rspPDU))
		}
		pr.StartAddress = binary.BigEndian.Uint16(rspPDU[1:3])
		pr.WriteValue = binary.BigEndian.Uint16(rspPDU[3:5])
		pr.Quantity = 1
		if rspFC == FCWriteSingleCoil {
			if pr.WriteValue != 0x0000 && pr.WriteValue != 0xFF00 {
				return nil, fmt.Errorf(core.Tr("写单个线圈应答值非法: 0x%04X", "Invalid write-single-coil response value: 0x%04X"), pr.WriteValue)
			}
			pr.Bits = []bool{pr.WriteValue == 0xFF00}
		} else {
			pr.Registers = []uint16{pr.WriteValue}
		}

	case FCWriteMultipleCoils, FCWriteMultipleRegisters:
		if len(rspPDU) != 5 {
			return nil, fmt.Errorf(core.Tr("写多个应答长度错误: %d", "Invalid write-multiple response length: %d"), len(rspPDU))
		}
		pr.StartAddress = binary.BigEndian.Uint16(rspPDU[1:3])
		pr.Quantity = binary.BigEndian.Uint16(rspPDU[3:5])

	case FCMaskWriteRegister:
		if len(rspPDU) != 7 {
			return nil, fmt.Errorf(core.Tr("掩码写应答长度错误: %d", "Invalid mask-write response length: %d"), len(rspPDU))
		}
		pr.StartAddress = binary.BigEndian.Uint16(rspPDU[1:3])
		pr.AndMask = binary.BigEndian.Uint16(rspPDU[3:5])
		pr.OrMask = binary.BigEndian.Uint16(rspPDU[5:7])

	case FCReadWriteMultipleRegisters:
		if len(rspPDU) < 2 {
			return nil, errors.New(core.Tr("读写多寄存器应答长度不足", "Read/write-multiple-registers response too short"))
		}
		byteCount := int(rspPDU[1])
		if byteCount%2 != 0 || len(rspPDU) != 2+byteCount {
			return nil, fmt.Errorf(core.Tr("读写多寄存器应答字节数非法: ByteCount=%d, 实际=%d", "Invalid read/write-multiple-registers response byte count: ByteCount=%d, actual=%d"), byteCount, len(rspPDU)-2)
		}
		if len(reqPDU) >= 5 {
			pr.StartAddress = binary.BigEndian.Uint16(reqPDU[1:3])
			reqReadQty := int(binary.BigEndian.Uint16(reqPDU[3:5]))
			if byteCount != reqReadQty*2 {
				return nil, fmt.Errorf(core.Tr("读写多寄存器应答 ByteCount 不符: 期望 %d, 实际 %d", "Read/write-multiple-registers response ByteCount mismatch: expected %d, got %d"), reqReadQty*2, byteCount)
			}
		}
		qty := byteCount / 2
		pr.Quantity = uint16(qty)
		pr.Registers = make([]uint16, qty)
		for i := 0; i < qty; i++ {
			pr.Registers[i] = binary.BigEndian.Uint16(rspPDU[2+i*2 : 4+i*2])
		}

	case FCReadFIFOQueue:
		if len(rspPDU) < 5 {
			return nil, fmt.Errorf(core.Tr("读FIFO应答长度不足: %d", "Read-FIFO response too short: %d"), len(rspPDU))
		}
		byteCount := int(binary.BigEndian.Uint16(rspPDU[1:3]))
		fifoCount := int(binary.BigEndian.Uint16(rspPDU[3:5]))
		if len(rspPDU) != 3+byteCount || byteCount != 2+fifoCount*2 {
			return nil, fmt.Errorf(core.Tr("读FIFO应答字节数不匹配: ByteCount=%d, FIFOCount=%d", "Read-FIFO response byte count mismatch: ByteCount=%d, FIFOCount=%d"), byteCount, fifoCount)
		}
		if fifoCount > MaxFIFOCount {
			return nil, fmt.Errorf(core.Tr("FIFO 数量超过上限 %d: %d", "FIFO count exceeds limit %d: %d"), MaxFIFOCount, fifoCount)
		}
		if len(reqPDU) >= 3 {
			pr.StartAddress = binary.BigEndian.Uint16(reqPDU[1:3])
		}
		pr.Quantity = uint16(fifoCount)
		pr.Registers = make([]uint16, fifoCount)
		for i := 0; i < fifoCount; i++ {
			pr.Registers[i] = binary.BigEndian.Uint16(rspPDU[5+i*2 : 7+i*2])
		}

	case FCEncapsulatedInterface:
		if len(rspPDU) >= 7 && rspPDU[1] == MEIReadDeviceID {
			pr.ConformityLevel = rspPDU[3]
			pr.MoreFollows = rspPDU[4] == 0xFF
			pr.NextObjectID = rspPDU[5]
			numObjs := int(rspPDU[6])
			pos := 7
			objs := make([]DeviceObject, 0, numObjs)
			for i := 0; i < numObjs; i++ {
				if pos+2 > len(rspPDU) {
					return nil, errors.New(core.Tr("设备标识对象头越界", "Device ID object header out of bounds"))
				}
				id := rspPDU[pos]
				objLen := int(rspPDU[pos+1])
				pos += 2
				if pos+objLen > len(rspPDU) {
					return nil, errors.New(core.Tr("设备标识对象数据越界", "Device ID object data out of bounds"))
				}
				objs = append(objs, DeviceObject{
					ID:    id,
					Value: string(rspPDU[pos : pos+objLen]),
				})
				pos += objLen
			}
			if pos != len(rspPDU) {
				return nil, errors.New(core.Tr("设备标识应答存在多余字节", "Device ID response has trailing bytes"))
			}
			pr.DeviceObjects = objs
		}
	}
	return pr, nil
}
