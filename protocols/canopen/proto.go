// Package canopen implements CiA 301 / CiA 305 CANopen over the shared SLCAN
// Classic CAN serial bus layer (protocols/can).
package canopen

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"protosim/core"
)

// Pre-defined Connection Set COB-IDs (CO_driver.h:396-416).
const (
	COBID_NMT   uint32 = 0x000
	COBID_GFC   uint32 = 0x001
	COBID_SYNC  uint32 = 0x080
	COBID_EMCY  uint32 = 0x080 // + nodeID
	COBID_TIME  uint32 = 0x100
	COBID_TPDO1 uint32 = 0x180
	COBID_RPDO1 uint32 = 0x200
	COBID_TPDO2 uint32 = 0x280
	COBID_RPDO2 uint32 = 0x300
	COBID_TPDO3 uint32 = 0x380
	COBID_RPDO3 uint32 = 0x400
	COBID_TPDO4 uint32 = 0x480
	COBID_RPDO4 uint32 = 0x500
	COBID_TSDO  uint32 = 0x580 // + nodeID (Server -> Client)
	COBID_RSDO  uint32 = 0x600 // + nodeID (Client -> Server)
	COBID_HB    uint32 = 0x700 // + nodeID
	COBID_LSS_S uint32 = 0x7E4 // Slave -> Master
	COBID_LSS_M uint32 = 0x7E5 // Master -> Slave

	NodeIDUnassigned byte = 0xFF // CO_LSS.h:198
)

// NMT Commands & States (CO_NMT_Heartbeat.h).
const (
	NMTCmdStart     byte = 0x01
	NMTCmdStop      byte = 0x02
	NMTCmdPreOp     byte = 0x80
	NMTCmdResetNode byte = 0x81
	NMTCmdResetComm byte = 0x82

	NMTStateInit    byte = 0x00
	NMTStateStopped byte = 0x04
	NMTStateOp      byte = 0x05
	NMTStatePreOp   byte = 0x7F
)

// LSS CS codes (CO_LSS.h, packet-canopen.c:587-737).
const (
	LSSSwitchGlobal     byte = 0x04
	LSSCfgNodeID        byte = 0x11
	LSSCfgBitTiming     byte = 0x13
	LSSActivateBitTime  byte = 0x15
	LSSStoreCfg         byte = 0x17
	LSSSwitchSelVendor  byte = 0x40
	LSSSwitchSelProduct byte = 0x41
	LSSSwitchSelRev     byte = 0x42
	LSSSwitchSelSerial  byte = 0x43
	LSSSwitchSelResp    byte = 0x44
	LSSIdentSlave       byte = 0x4F
	LSSIdentNonCfgReq   byte = 0x4C
	LSSIdentNonCfgResp  byte = 0x50
	LSSFastscan         byte = 0x51
	LSSInquireVendor    byte = 0x5A
	LSSInquireProduct   byte = 0x5B
	LSSInquireRev       byte = 0x5C
	LSSInquireSerial    byte = 0x5D
	LSSInquireNodeID    byte = 0x5E
)

// SDO Abort Codes — full 32 entries per CO_SDOserver.h:296-335.
const (
	AbortNone            uint32 = 0x00000000
	AbortToggle          uint32 = 0x05030000
	AbortTimeout         uint32 = 0x05040000
	AbortInvalidCmd      uint32 = 0x05040001
	AbortInvalidBlkSize  uint32 = 0x05040002
	AbortInvalidSeqNo    uint32 = 0x05040003
	AbortCRCError        uint32 = 0x05040004
	AbortOutOfMemory     uint32 = 0x05040005
	AbortUnsupported     uint32 = 0x06010000
	AbortReadWriteOnly   uint32 = 0x06010001
	AbortWriteReadOnly   uint32 = 0x06010002
	AbortNoObject        uint32 = 0x06020000
	AbortPDOMapError     uint32 = 0x06040041
	AbortPDOLengthError  uint32 = 0x06040042
	AbortParamIncompat   uint32 = 0x06040043
	AbortInternalIncomp  uint32 = 0x06040047
	AbortHardwareError   uint32 = 0x06060000
	AbortTypeMismatch    uint32 = 0x06070010
	AbortDataTooLong     uint32 = 0x06070012
	AbortDataTooShort    uint32 = 0x06070013
	AbortNoSubIndex      uint32 = 0x06090011
	AbortValueExceeded   uint32 = 0x06090030
	AbortValueTooHigh    uint32 = 0x06090031
	AbortValueTooLow     uint32 = 0x06090032
	AbortMaxLessMin      uint32 = 0x06090036
	AbortResourceUnavail uint32 = 0x060A0023
	AbortGeneral         uint32 = 0x08000000
	AbortCannotTransfer  uint32 = 0x08000020
	AbortLocalControl    uint32 = 0x08000021
	AbortDeviceState     uint32 = 0x08000022
	AbortODUnavailable   uint32 = 0x08000023
	AbortNoData          uint32 = 0x08000024
)

var sdoAbortDesc = map[uint32]string{
	AbortNone:            "No error",
	AbortToggle:          "Toggle bit not alternated",
	AbortTimeout:         "SDO protocol timed out",
	AbortInvalidCmd:      "Client/server command specifier invalid",
	AbortInvalidBlkSize:  "Invalid block size",
	AbortInvalidSeqNo:    "Invalid sequence number",
	AbortCRCError:        "CRC error",
	AbortOutOfMemory:     "Out of memory",
	AbortUnsupported:     "Unsupported access to an object",
	AbortReadWriteOnly:   "Attempt to read a write-only object",
	AbortWriteReadOnly:   "Attempt to write a read-only object",
	AbortNoObject:        "Object does not exist in OD",
	AbortPDOMapError:     "Object cannot be mapped to PDO",
	AbortPDOLengthError:  "Number/length exceeds PDO length",
	AbortParamIncompat:   "General parameter incompatibility",
	AbortInternalIncomp:  "General internal incompatibility",
	AbortHardwareError:   "Access failed due to hardware error",
	AbortTypeMismatch:    "Data type/length mismatch",
	AbortDataTooLong:     "Data type length too high",
	AbortDataTooShort:    "Data type length too low",
	AbortNoSubIndex:      "Sub-index does not exist",
	AbortValueExceeded:   "Invalid value for parameter",
	AbortValueTooHigh:    "Value of parameter written too high",
	AbortValueTooLow:     "Value of parameter written too low",
	AbortMaxLessMin:      "Maximum value is less than minimum",
	AbortResourceUnavail: "Resource not available",
	AbortGeneral:         "General error",
	AbortCannotTransfer:  "Data cannot be transferred or stored",
	AbortLocalControl:    "Cannot transfer due to local control",
	AbortDeviceState:     "Cannot transfer due to device state",
	AbortODUnavailable:   "Object dictionary dynamic generation failed",
	AbortNoData:          "No data available",
}

func SDOAbortText(code uint32) string {
	if s, ok := sdoAbortDesc[code]; ok {
		return fmt.Sprintf("0x%08X %s", code, s)
	}
	return fmt.Sprintf("0x%08X", code)
}

func NMTStateText(st byte) string {
	switch st & 0x7F {
	case NMTStateInit:
		return "Initializing/Boot-up (0x00)"
	case NMTStateStopped:
		return "Stopped (0x04)"
	case NMTStateOp:
		return "Operational (0x05)"
	case NMTStatePreOp:
		return "Pre-Operational (0x7F)"
	default:
		return fmt.Sprintf("0x%02X", st)
	}
}

func NMTCmdText(cmd byte) string {
	switch cmd {
	case NMTCmdStart:
		return "Start Remote Node (0x01)"
	case NMTCmdStop:
		return "Stop Remote Node (0x02)"
	case NMTCmdPreOp:
		return "Enter Pre-Operational (0x80)"
	case NMTCmdResetNode:
		return "Reset Node (0x81)"
	case NMTCmdResetComm:
		return "Reset Communication (0x82)"
	default:
		return fmt.Sprintf("0x%02X", cmd)
	}
}

// CRC16CCITT computes CANopen SDO Block CRC per CANopenNode crc16-ccitt.c:
// polynomial 0x1021, non-reflected MSB-first, init 0x0000.
func CRC16CCITT(data []byte) uint16 {
	var crc uint16 = 0x0000
	for _, b := range data {
		crc ^= uint16(b) << 8
		for i := 0; i < 8; i++ {
			if crc&0x8000 != 0 {
				crc = (crc << 1) ^ 0x1021
			} else {
				crc <<= 1
			}
		}
	}
	return crc
}

// EncodeTIME encodes current UTC time as CiA 301 TIME (6B LE: ms since midnight + days since 1984-01-01).
func EncodeTIME(t time.Time) []byte {
	t = t.UTC()
	epoch1984 := time.Date(1984, 1, 1, 0, 0, 0, 0, time.UTC)
	days := uint16(t.Sub(epoch1984) / (24 * time.Hour))
	midnight := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
	ms := uint32(t.Sub(midnight)/time.Millisecond) & 0x0FFFFFFF
	out := make([]byte, 6)
	binary.LittleEndian.PutUint32(out[0:4], ms)
	binary.LittleEndian.PutUint16(out[4:6], days)
	return out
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
