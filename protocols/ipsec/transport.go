package ipsec

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"

	"protosim/core"
)

// PacketKind distinguishes demultiplexed UDP-4500 / TCP-4500 packets.
type PacketKind int

const (
	KindIKE       PacketKind = 1
	KindESP       PacketKind = 2
	KindKeepalive PacketKind = 3
	KindEmpty     PacketKind = 4 // RFC 9329 Length == 2
)

var nonESPMarker = [4]byte{0x00, 0x00, 0x00, 0x00}

// WrapNonESPMarker prepends the 4-zero Non-ESP marker for UDP/TCP 4500 IKE frames (RFC 3948 §2.2 / RFC 9329 §3).
func WrapNonESPMarker(ike []byte) []byte {
	out := make([]byte, 4+len(ike))
	copy(out[4:], ike)
	return out
}

// Demux4500 demultiplexes an RFC 3948 / RFC 9329 payload (after TCP 2B length header is stripped).
func Demux4500(data []byte) (PacketKind, []byte) {
	if len(data) == 0 {
		return KindEmpty, nil
	}
	if len(data) == 1 && data[0] == 0xFF {
		return KindKeepalive, data
	}
	if len(data) >= 4 && data[0] == 0 && data[1] == 0 && data[2] == 0 && data[3] == 0 {
		return KindIKE, data[4:]
	}
	return KindESP, data
}

// --- RFC 9329 TCP Encapsulation (default TCP port 4500; AH NOT supported) ---

// WriteTCPMagic writes the mandatory 6-byte "IKETCP" stream prefix sent by the TCP Originator (RFC 9329 §4).
func WriteTCPMagic(w io.Writer) error {
	_, err := w.Write([]byte(TCPMagicText))
	return err
}

// ReadAndVerifyTCPMagic reads and verifies "IKETCP" without echoing it (RFC 9329 §4 / §6.1).
func ReadAndVerifyTCPMagic(r io.Reader) error {
	var magic [6]byte
	if _, err := io.ReadFull(r, magic[:]); err != nil {
		return fmt.Errorf(core.Tr("读取 RFC 9329 IKETCP 流前缀失败: %w", "Failed to read RFC 9329 IKETCP stream prefix: %w"), err)
	}
	if string(magic[:]) != TCPMagicText {
		return fmt.Errorf(core.Tr("非法 RFC 9329 TCP 前缀: %X (期望 %X 'IKETCP')", "Invalid RFC 9329 TCP prefix: %X (expected %X 'IKETCP')"), magic[:], []byte(TCPMagicText))
	}
	return nil
}

// EncodeTCPFrame encodes a payload with RFC 9329 §3 2-byte BE length prefix INCLUDING the 2 length bytes themselves.
func EncodeTCPFrame(kind PacketKind, payload []byte) ([]byte, error) {
	var body []byte
	switch kind {
	case KindIKE:
		body = WrapNonESPMarker(payload)
	case KindESP:
		body = payload
	case KindKeepalive:
		body = []byte{0xFF}
	default:
		body = nil
	}
	totalLen := 2 + len(body)
	if totalLen > 0xFFFF {
		return nil, fmt.Errorf(core.Tr("RFC 9329 TCP 帧超过 65535B 上限: %d", "RFC 9329 TCP frame exceeds 65535B limit: %d"), totalLen)
	}
	frame := make([]byte, totalLen)
	binary.BigEndian.PutUint16(frame[0:2], uint16(totalLen))
	copy(frame[2:], body)
	return frame, nil
}

// ReadTCPFrame reads one RFC 9329 framed packet. Length 0 or 1 is a fatal error requiring connection close.
func ReadTCPFrame(r io.Reader) (kind PacketKind, payload []byte, rawFrame []byte, err error) {
	var lenBuf [2]byte
	if _, err = io.ReadFull(r, lenBuf[:]); err != nil {
		return 0, nil, nil, err
	}
	totalLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if totalLen < 2 {
		return 0, nil, lenBuf[:], fmt.Errorf(core.Tr("RFC 9329 致命帧长度错误: Length=%d (必须 >=2)", "RFC 9329 fatal frame length error: Length=%d (must be >=2)"), totalLen)
	}
	bodyLen := totalLen - 2
	body := make([]byte, bodyLen)
	if bodyLen > 0 {
		if _, err = io.ReadFull(r, body); err != nil {
			return 0, nil, nil, err
		}
	}
	rawFrame = append(lenBuf[:], body...)
	if bodyLen == 0 {
		return KindEmpty, nil, rawFrame, nil
	}
	kind, payload = Demux4500(body)
	return kind, payload, rawFrame, nil
}

// IsNATKeepalive returns true if raw is RFC 3948 1-byte 0xFF keepalive.
func IsNATKeepalive(raw []byte) bool {
	return len(raw) == 1 && raw[0] == 0xFF
}

// WriteUDPWithOptionalMarker writes an IKE packet over UDP, prepending the 4-zero marker if port4500 is true.
func WriteUDPWithOptionalMarker(conn *net.UDPConn, dst *net.UDPAddr, ike []byte, useMarker bool) error {
	if conn == nil || dst == nil {
		return errors.New(core.Tr("UDP 连接或目标地址为空", "UDP connection or destination address is nil"))
	}
	out := ike
	if useMarker {
		out = WrapNonESPMarker(ike)
	}
	_, err := conn.WriteToUDP(out, dst)
	return err
}
