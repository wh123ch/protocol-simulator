package oracle

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"protosim/core"
)

// TNS Packet Types verified from Wireshark packet-tns.c.
const (
	TNSHeaderLen = 8

	TNSTypeConnect   byte = 1
	TNSTypeAccept    byte = 2
	TNSTypeAck       byte = 3
	TNSTypeRefuse    byte = 4
	TNSTypeRedirect  byte = 5
	TNSTypeData      byte = 6
	TNSTypeNull      byte = 7
	TNSTypeAbort     byte = 9
	TNSTypeResend    byte = 11
	TNSTypeMarker    byte = 12
	TNSTypeAttention byte = 13
	TNSTypeControl   byte = 14

	// TTC Function Codes carried inside TNS Data packets.
	TTCFuncPRO    byte = 0x01
	TTCFuncDTY    byte = 0x02
	TTCFuncSQL    byte = 0x03
	TTCFuncLogoff byte = 0x09
	TTCFuncAuth   byte = 0x76

	TNSVersion    uint16 = 316 // 0x013C
	TNSCompatVer  uint16 = 314 // 0x013A
	TNSFlagEOF    uint16 = 0x0040
	TNSFlagNormal uint16 = 0x0000
)

func tnsTypeName(t byte) string {
	switch t {
	case TNSTypeConnect:
		return "Connect"
	case TNSTypeAccept:
		return "Accept"
	case TNSTypeAck:
		return "Ack"
	case TNSTypeRefuse:
		return "Refuse"
	case TNSTypeRedirect:
		return "Redirect"
	case TNSTypeData:
		return "Data"
	case TNSTypeNull:
		return "Null"
	case TNSTypeAbort:
		return "Abort"
	case TNSTypeResend:
		return "Resend"
	case TNSTypeMarker:
		return "Marker"
	default:
		return fmt.Sprintf("TNS-%d", t)
	}
}

type TNSPacket struct {
	Type byte
	Body []byte
}

func encodeTNSPacket(pType byte, body []byte) []byte {
	total := TNSHeaderLen + len(body)
	buf := make([]byte, total)
	binary.BigEndian.PutUint16(buf[0:2], uint16(total))
	buf[4] = pType
	copy(buf[TNSHeaderLen:], body)
	return buf
}

func readTNSPacket(r io.Reader) (TNSPacket, []byte, error) {
	hdr := make([]byte, TNSHeaderLen)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return TNSPacket{}, nil, err
	}
	total := int(binary.BigEndian.Uint16(hdr[0:2]))
	if total < TNSHeaderLen || total > 65535 {
		return TNSPacket{}, hdr, fmt.Errorf(core.Tr("TNS 报文长度非法: %d", "Invalid TNS packet length: %d"), total)
	}
	bodyLen := total - TNSHeaderLen
	body := make([]byte, bodyLen)
	if bodyLen > 0 {
		if _, err := io.ReadFull(r, body); err != nil {
			return TNSPacket{}, hdr, err
		}
	}
	return TNSPacket{Type: hdr[4], Body: body}, append(hdr, body...), nil
}

// encodeConnect builds a Wireshark-accurate TNS Connect (1) packet per packet-tns.c:8444.
func encodeConnect(host string, port int, serviceName string, sdu uint16) []byte {
	if sdu == 0 {
		sdu = 8192
	}
	desc := fmt.Sprintf("(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST=%s)(PORT=%d))(CONNECT_DATA=(SERVICE_NAME=%s)))", host, port, serviceName)
	const cdOffset = 8 + 26 + 16 // header(8) + fixed(26) + trace(16) = 50
	body := make([]byte, 26+16+len(desc))
	binary.BigEndian.PutUint16(body[0:2], TNSVersion)
	binary.BigEndian.PutUint16(body[2:4], TNSCompatVer)
	binary.BigEndian.PutUint16(body[4:6], 0x0C41) // ServiceOptions
	binary.BigEndian.PutUint16(body[6:8], sdu)
	binary.BigEndian.PutUint16(body[8:10], 65535) // MaxTDU
	binary.BigEndian.PutUint16(body[10:12], 0x4F98)
	binary.BigEndian.PutUint16(body[12:14], 0)
	binary.BigEndian.PutUint16(body[14:16], 0x0001) // ValueOfOne
	binary.BigEndian.PutUint16(body[16:18], uint16(len(desc)))
	binary.BigEndian.PutUint16(body[18:20], uint16(cdOffset))
	binary.BigEndian.PutUint32(body[20:24], 2048) // ConnectDataMax
	body[24] = 0x01                               // Flags0
	body[25] = 0x01                               // Flags1
	// bytes 26..41 trace fields = 0
	copy(body[42:], desc)
	return encodeTNSPacket(TNSTypeConnect, body)
}

func decodeConnect(body []byte) (version uint16, sdu uint16, connectData string, err error) {
	if len(body) < 26 {
		return 0, 0, "", errors.New(core.Tr("TNS Connect 报文不足 26 字节", "TNS Connect packet shorter than 26 bytes"))
	}
	version = binary.BigEndian.Uint16(body[0:2])
	sdu = binary.BigEndian.Uint16(body[6:8])
	cdLen := int(binary.BigEndian.Uint16(body[16:18]))
	cdOff := int(binary.BigEndian.Uint16(body[18:20])) - TNSHeaderLen
	if cdLen > 0 && cdOff >= 0 && cdOff+cdLen <= len(body) {
		connectData = string(body[cdOff : cdOff+cdLen])
	} else if len(body) > 26 {
		connectData = string(body[26:])
	}
	return version, sdu, connectData, nil
}

// encodeAccept builds a Wireshark-accurate TNS Accept (2) packet per packet-tns.c:8559.
func encodeAccept(version, sdu uint16, acceptData string) []byte {
	const dataOffset = 8 + 16
	body := make([]byte, 16+len(acceptData))
	binary.BigEndian.PutUint16(body[0:2], version)
	binary.BigEndian.PutUint16(body[2:4], 0x0001) // ServiceOptions
	binary.BigEndian.PutUint16(body[4:6], sdu)
	binary.BigEndian.PutUint16(body[6:8], 65535)
	binary.BigEndian.PutUint16(body[8:10], 0x0001) // ValueOfOne
	binary.BigEndian.PutUint16(body[10:12], uint16(len(acceptData)))
	binary.BigEndian.PutUint16(body[12:14], dataOffset)
	body[14] = 0x01
	body[15] = 0x01
	copy(body[16:], acceptData)
	return encodeTNSPacket(TNSTypeAccept, body)
}

// encodeRefuse builds a Wireshark-accurate TNS Refuse (4) packet per packet-tns.c:8620.
func encodeRefuse(reasonUser, reasonSys byte, errText string) []byte {
	body := make([]byte, 4+len(errText))
	body[0] = reasonUser
	body[1] = reasonSys
	binary.BigEndian.PutUint16(body[2:4], uint16(len(errText)))
	copy(body[4:], errText)
	return encodeTNSPacket(TNSTypeRefuse, body)
}

func decodeRefuse(body []byte) string {
	if len(body) < 4 {
		return core.Tr("连接被拒绝", "Connection refused")
	}
	n := int(binary.BigEndian.Uint16(body[2:4]))
	if 4+n <= len(body) {
		return string(body[4 : 4+n])
	}
	return string(body[4:])
}

func encodeData(flags uint16, funcCode byte, payload []byte) []byte {
	body := make([]byte, 3+len(payload))
	binary.BigEndian.PutUint16(body[0:2], flags)
	body[2] = funcCode
	copy(body[3:], payload)
	return encodeTNSPacket(TNSTypeData, body)
}

func decodeData(body []byte) (flags uint16, funcCode byte, payload []byte, err error) {
	if len(body) < 3 {
		return 0, 0, nil, errors.New(core.Tr("TNS Data 报文不足 3 字节", "TNS Data packet shorter than 3 bytes"))
	}
	return binary.BigEndian.Uint16(body[0:2]), body[2], body[3:], nil
}

func encodeMarker(markerType, data byte) []byte {
	return encodeTNSPacket(TNSTypeMarker, []byte{markerType, data})
}

var reService = regexp.MustCompile(`(?i)\((?:SERVICE_NAME|SID)\s*=\s*([^)]+)\)`)

func extractServiceName(desc string) string {
	m := reService.FindStringSubmatch(desc)
	if len(m) >= 2 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

func formatHex(b []byte) string {
	if len(b) > 256 {
		b = b[:256]
	}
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
