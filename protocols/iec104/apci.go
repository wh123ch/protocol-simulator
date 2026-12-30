package iec104

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"

	"protosim/core"
)

const (
	DefaultPort       = 2404
	StartByte    byte = 0x68
	APCIHeaderLen     = 6
	MinAPDULen        = 4   // length byte minimum (4 control bytes)
	MaxAPDULen        = 253 // length byte maximum (4 control + 249 ASDU)
	MaxASDULen        = 249
	SeqMod            = 32768
)

// FrameFormat identifies the APCI frame format.
type FrameFormat uint8

const (
	FrameI FrameFormat = iota
	FrameS
	FrameU
)

// U-frame control function codes (byte 2 of APDU).
const (
	UStartDTAct byte = 0x07
	UStartDTCon byte = 0x0B
	UStopDTAct  byte = 0x13
	UStopDTCon  byte = 0x23
	UTestFRAct  byte = 0x43
	UTestFRCon  byte = 0x83
)

// APDU represents one decoded IEC 60870-5-104 APDU (APCI + optional ASDU).
type APDU struct {
	Format FrameFormat
	SendNo int    // I-frame N(S), 0..32767
	RecvNo int    // I/S-frame N(R), 0..32767
	UFunc  byte   // U-frame byte[2]
	ASDU   []byte // I-frame payload (0..249 bytes)
	Raw    []byte // Complete wire bytes starting with 0x68
}

func SeqNext(seq int) int {
	return (seq + 1) % SeqMod
}

// SeqDistance returns forward distance from a to b modulo 32768.
func SeqDistance(a, b int) int {
	d := (b - a) % SeqMod
	if d < 0 {
		d += SeqMod
	}
	return d
}

// SeqAckValid reports whether ackNR lies in [oldestExpected, sendNext] (circular mod 32768).
func SeqAckValid(oldestUnacked, sendNext, ackNR int) bool {
	if ackNR < 0 || ackNR >= SeqMod {
		return false
	}
	window := SeqDistance(oldestUnacked, sendNext)
	dist := SeqDistance(oldestUnacked, ackNR)
	return dist <= window
}

func EncodeUFrame(uFunc byte) []byte {
	return []byte{StartByte, 0x04, uFunc, 0x00, 0x00, 0x00}
}

func EncodeSFrame(recvNo int) []byte {
	nr := recvNo % SeqMod
	return []byte{
		StartByte,
		0x04,
		0x01,
		0x00,
		byte((nr % 128) * 2),
		byte(nr / 128),
	}
}

func EncodeIFrame(sendNo, recvNo int, asdu []byte) ([]byte, error) {
	if len(asdu) > MaxASDULen {
		return nil, fmt.Errorf(core.Tr("ASDU 长度超出规范上限 %d: %d", "ASDU length exceeds spec limit %d: %d"), MaxASDULen, len(asdu))
	}
	ns := sendNo % SeqMod
	nr := recvNo % SeqMod
	out := make([]byte, APCIHeaderLen+len(asdu))
	out[0] = StartByte
	out[1] = byte(4 + len(asdu))
	out[2] = byte((ns % 128) * 2)
	out[3] = byte(ns / 128)
	out[4] = byte((nr % 128) * 2)
	out[5] = byte(nr / 128)
	copy(out[6:], asdu)
	return out, nil
}

func DecodeAPDU(raw []byte) (APDU, error) {
	if len(raw) < APCIHeaderLen {
		return APDU{}, fmt.Errorf(core.Tr("APDU 长度不足 6 字节: %d", "APDU length less than 6 bytes: %d"), len(raw))
	}
	if raw[0] != StartByte {
		return APDU{}, fmt.Errorf(core.Tr("APDU 启动字节非法: 0x%02X", "Invalid APDU start byte: 0x%02X"), raw[0])
	}
	apduLen := int(raw[1])
	if apduLen < MinAPDULen || apduLen > MaxAPDULen {
		return APDU{}, fmt.Errorf(core.Tr("APDU 长度字段非法: %d", "Invalid APDU length field: %d"), apduLen)
	}
	if len(raw) < 2+apduLen {
		return APDU{}, fmt.Errorf(core.Tr("APDU 数据不完整: need=%d got=%d", "Incomplete APDU data: need=%d got=%d"), 2+apduLen, len(raw))
	}
	frame := raw[:2+apduLen]
	b2 := frame[2]
	apdu := APDU{Raw: frame}
	switch {
	case (b2 & 0x01) == 0:
		apdu.Format = FrameI
		apdu.SendNo = (int(frame[2]) + int(frame[3])*256) >> 1
		apdu.RecvNo = (int(frame[4]) + int(frame[5])*256) >> 1
		if len(frame) > APCIHeaderLen {
			apdu.ASDU = make([]byte, len(frame)-APCIHeaderLen)
			copy(apdu.ASDU, frame[APCIHeaderLen:])
		}
	case (b2 & 0x03) == 0x01:
		apdu.Format = FrameS
		apdu.RecvNo = (int(frame[4]) + int(frame[5])*256) >> 1
	case (b2 & 0x03) == 0x03:
		apdu.Format = FrameU
		apdu.UFunc = b2
	default:
		return APDU{}, fmt.Errorf(core.Tr("未知 APCI 控制域: 0x%02X", "Unknown APCI control field: 0x%02X"), b2)
	}
	return apdu, nil
}

// ReadAPDU reads one complete APDU from r, handling TCP fragmentation and resyncing on 0x68.
func ReadAPDU(r io.Reader) (APDU, error) {
	var hdr [2]byte
	for {
		if _, err := io.ReadFull(r, hdr[:1]); err != nil {
			return APDU{}, err
		}
		if hdr[0] == StartByte {
			break
		}
	}
	if _, err := io.ReadFull(r, hdr[1:2]); err != nil {
		return APDU{}, err
	}
	apduLen := int(hdr[1])
	if apduLen < MinAPDULen || apduLen > MaxAPDULen {
		return APDU{}, fmt.Errorf(core.Tr("APDU 长度字段越界: %d", "APDU length field out of range: %d"), apduLen)
	}
	raw := make([]byte, 2+apduLen)
	raw[0] = hdr[0]
	raw[1] = hdr[1]
	if _, err := io.ReadFull(r, raw[2:]); err != nil {
		return APDU{}, err
	}
	return DecodeAPDU(raw)
}

func UFuncName(u byte) string {
	switch u {
	case UStartDTAct:
		return "STARTDT act"
	case UStartDTCon:
		return "STARTDT con"
	case UStopDTAct:
		return "STOPDT act"
	case UStopDTCon:
		return "STOPDT con"
	case UTestFRAct:
		return "TESTFR act"
	case UTestFRCon:
		return "TESTFR con"
	default:
		return fmt.Sprintf("U(0x%02X)", u)
	}
}

func FormatHex(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	var sb strings.Builder
	sb.Grow(len(b)*3 - 1)
	for i, v := range b {
		if i > 0 {
			sb.WriteByte(' ')
		}
		const hx = "0123456789ABCDEF"
		sb.WriteByte(hx[v>>4])
		sb.WriteByte(hx[v&0x0F])
	}
	return sb.String()
}

func ParseHexString(s string) ([]byte, error) {
	cleaned := strings.NewReplacer(" ", "", "\t", "", "\r", "", "\n", "", "-", "", ":", "", "0x", "", "0X", "").Replace(strings.TrimSpace(s))
	if cleaned == "" {
		return nil, errors.New(core.Tr("Hex 字符串为空", "Hex string is empty"))
	}
	if len(cleaned)%2 != 0 {
		return nil, errors.New(core.Tr("Hex 字符串长度必须为偶数", "Hex string length must be even"))
	}
	return hex.DecodeString(cleaned)
}
