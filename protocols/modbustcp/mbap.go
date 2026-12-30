package modbustcp

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"

	"protosim/core"
)

const (
	DefaultPort    = 502
	MBAPHeaderSize = 7
	ProtocolID     = 0x0000
	MaxPDUSize     = 253
	MaxADUSize     = MBAPHeaderSize + MaxPDUSize // 260 bytes
	MinMBAPLength  = 2                           // 1-byte UnitID + 1-byte FC
	MaxMBAPLength  = 1 + MaxPDUSize              // 254 bytes
)

var (
	// ErrInvalidMBAPLength indicates a framing violation requiring the TCP connection to close.
	ErrInvalidMBAPLength = errors.New("非法的 MBAP Length 字段")
	// ErrUnexpectedProtocolID indicates ProtocolID != 0; per TCP §4.4.2.2 the frame was drained and should be discarded.
	ErrUnexpectedProtocolID = errors.New("MBAP Protocol Identifier 不为 0x0000")
	// ErrPDUTooLarge indicates a PDU exceeds the 253-byte Modbus limit.
	ErrPDUTooLarge = errors.New("PDU 长度超过 253 字节限制")
)

// ADU represents a complete Modbus-TCP Application Data Unit (7-byte MBAP header + PDU).
type ADU struct {
	TransactionID uint16
	ProtocolID    uint16
	Length        uint16
	UnitID        uint8
	PDU           []byte
}

// EncodeADU wraps a PDU in a 7-byte big-endian MBAP header.
func EncodeADU(txID uint16, unitID uint8, pdu []byte) ([]byte, error) {
	if len(pdu) == 0 {
		return nil, errors.New(core.Tr("PDU 不能为空", "PDU cannot be empty"))
	}
	if len(pdu) > MaxPDUSize {
		return nil, fmt.Errorf("%w: %d", ErrPDUTooLarge, len(pdu))
	}
	mbapLen := uint16(1 + len(pdu))
	buf := make([]byte, MBAPHeaderSize+len(pdu))
	binary.BigEndian.PutUint16(buf[0:2], txID)
	binary.BigEndian.PutUint16(buf[2:4], ProtocolID)
	binary.BigEndian.PutUint16(buf[4:6], mbapLen)
	buf[6] = unitID
	copy(buf[7:], pdu)
	return buf, nil
}

// ReadADU reads one complete Modbus-TCP ADU from r, handling TCP fragmentation and coalescing.
// It returns the parsed ADU, exact raw wire bytes, and any error.
// If ProtocolID != 0 but Length is valid, the body is still drained so the stream stays synchronized,
// and ErrUnexpectedProtocolID is returned alongside the parsed ADU and raw bytes.
func ReadADU(r io.Reader) (ADU, []byte, error) {
	var hdr [MBAPHeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return ADU{}, nil, err
	}
	txID := binary.BigEndian.Uint16(hdr[0:2])
	protoID := binary.BigEndian.Uint16(hdr[2:4])
	length := binary.BigEndian.Uint16(hdr[4:6])
	unitID := hdr[6]

	if length < MinMBAPLength || length > MaxMBAPLength {
		return ADU{
			TransactionID: txID,
			ProtocolID:    protoID,
			Length:        length,
			UnitID:        unitID,
		}, hdr[:], fmt.Errorf(core.Tr("%w: %d (合法范围 %d..%d)", "%w: %d (valid range %d..%d)"), ErrInvalidMBAPLength, length, MinMBAPLength, MaxMBAPLength)
	}

	pduLen := int(length) - 1
	raw := make([]byte, MBAPHeaderSize+pduLen)
	copy(raw[0:MBAPHeaderSize], hdr[:])
	if _, err := io.ReadFull(r, raw[MBAPHeaderSize:]); err != nil {
		return ADU{}, nil, err
	}

	adu := ADU{
		TransactionID: txID,
		ProtocolID:    protoID,
		Length:        length,
		UnitID:        unitID,
		PDU:           raw[MBAPHeaderSize:],
	}
	if protoID != ProtocolID {
		return adu, raw, fmt.Errorf("%w: 0x%04X", ErrUnexpectedProtocolID, protoID)
	}
	return adu, raw, nil
}

// FormatHex returns uppercase space-separated hex bytes.
func FormatHex(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	s := strings.ToUpper(hex.EncodeToString(data))
	var b strings.Builder
	b.Grow(len(data)*3 - 1)
	for i := 0; i < len(s); i += 2 {
		if i > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(s[i : i+2])
	}
	return b.String()
}

// ParseHexString parses a hex string ignoring spaces, dashes, colons, commas, and 0x prefixes.
func ParseHexString(input string) ([]byte, error) {
	cleaned := strings.TrimSpace(input)
	replacer := strings.NewReplacer(" ", "", "\t", "", "\r", "", "\n", "", "-", "", ":", "", ",", "", "0x", "", "0X", "")
	cleaned = replacer.Replace(cleaned)
	if len(cleaned) == 0 {
		return nil, errors.New(core.Tr("十六进制报文不能为空", "Hex payload cannot be empty"))
	}
	if len(cleaned)%2 != 0 {
		return nil, errors.New(core.Tr("十六进制字符串长度必须为偶数", "Hex string length must be even"))
	}
	return hex.DecodeString(cleaned)
}
