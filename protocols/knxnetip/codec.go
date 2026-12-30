package knxnetip

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"strconv"
	"strings"

	"protosim/core"
)

const (
	DefaultPort       = 3671
	DefaultMulticast  = "224.0.23.12"
	HeaderLen         = 0x06
	ProtocolVersion10 = 0x10
)

// KNXnet/IP Service Type IDs (03_08_02/04/05).
const (
	SvcSearchReq          uint16 = 0x0201
	SvcSearchRes          uint16 = 0x0202
	SvcDescriptionReq     uint16 = 0x0203
	SvcDescriptionRes     uint16 = 0x0204
	SvcConnectReq         uint16 = 0x0205
	SvcConnectRes         uint16 = 0x0206
	SvcConnectionStateReq uint16 = 0x0207
	SvcConnectionStateRes uint16 = 0x0208
	SvcDisconnectReq      uint16 = 0x0209
	SvcDisconnectRes      uint16 = 0x020A
	SvcTunnellingReq      uint16 = 0x0420
	SvcTunnellingAck      uint16 = 0x0421
	SvcRoutingInd         uint16 = 0x0530
	SvcRoutingLostMsg     uint16 = 0x0531
)

// Connection types & status codes.
const (
	ConnTypeTunnel uint8 = 0x04
	LayerLink      uint8 = 0x02
	LayerBusmon    uint8 = 0x80

	ErrNoError              uint8 = 0x00
	ErrConnectionID         uint8 = 0x21
	ErrConnectionType       uint8 = 0x22
	ErrConnectionOption     uint8 = 0x23
	ErrNoMoreConnections    uint8 = 0x24
	ErrDataConnection       uint8 = 0x26
	ErrKnxConnection        uint8 = 0x27
	ErrTunnellingLayer      uint8 = 0x29
)

// cEMI Message Codes & APCI.
const (
	CEMILDataReq uint8 = 0x11
	CEMILDataCon uint8 = 0x2E
	CEMILDataInd uint8 = 0x29

	APCIGroupValueRead     uint16 = 0x0000
	APCIGroupValueResponse uint16 = 0x0040
	APCIGroupValueWrite    uint16 = 0x0080
)

// HPAI represents Host Protocol Address Information (8 bytes).
type HPAI struct {
	Proto uint8 // 0x01=UDP, 0x02=TCP
	IP    net.IP
	Port  uint16
}

func EncodeHPAI(h HPAI) []byte {
	out := make([]byte, 8)
	out[0] = 0x08
	if h.Proto == 0 {
		h.Proto = 0x01
	}
	out[1] = h.Proto
	ip4 := h.IP.To4()
	if ip4 == nil {
		ip4 = net.IPv4zero.To4()
	}
	copy(out[2:6], ip4)
	binary.BigEndian.PutUint16(out[6:8], h.Port)
	return out
}

func DecodeHPAI(b []byte) (HPAI, int, error) {
	if len(b) < 8 || b[0] != 0x08 {
		return HPAI{}, 0, errors.New(core.Tr("无效 HPAI", "Invalid HPAI"))
	}
	return HPAI{
		Proto: b[1],
		IP:    net.IPv4(b[2], b[3], b[4], b[5]),
		Port:  binary.BigEndian.Uint16(b[6:8]),
	}, 8, nil
}

func EncodeFrame(serviceType uint16, body []byte) []byte {
	total := 6 + len(body)
	out := make([]byte, total)
	out[0] = HeaderLen
	out[1] = ProtocolVersion10
	binary.BigEndian.PutUint16(out[2:4], serviceType)
	binary.BigEndian.PutUint16(out[4:6], uint16(total))
	copy(out[6:], body)
	return out
}

func DecodeFrame(raw []byte) (serviceType uint16, body []byte, err error) {
	if len(raw) < 6 {
		return 0, nil, errors.New(core.Tr("KNXnet/IP 报文过短", "KNXnet/IP packet too short"))
	}
	if raw[0] != HeaderLen {
		return 0, nil, fmt.Errorf(core.Tr("无效 HeaderLength: 0x%02X", "Invalid HeaderLength: 0x%02X"), raw[0])
	}
	if raw[1] != ProtocolVersion10 {
		return 0, nil, fmt.Errorf(core.Tr("不支持的 KNXnet/IP 版本: 0x%02X", "Unsupported KNXnet/IP version: 0x%02X"), raw[1])
	}
	total := int(binary.BigEndian.Uint16(raw[4:6]))
	if total < 6 || total > len(raw) {
		return 0, nil, fmt.Errorf(core.Tr("TotalLength 异常: %d (实际 %d)", "Invalid TotalLength: %d (actual %d)"), total, len(raw))
	}
	return binary.BigEndian.Uint16(raw[2:4]), raw[6:total], nil
}

func ServiceName(svc uint16) string {
	switch svc {
	case SvcSearchReq:
		return "SEARCH_REQ"
	case SvcSearchRes:
		return "SEARCH_RES"
	case SvcDescriptionReq:
		return "DESCRIPTION_REQ"
	case SvcDescriptionRes:
		return "DESCRIPTION_RES"
	case SvcConnectReq:
		return "CONNECT_REQ"
	case SvcConnectRes:
		return "CONNECT_RES"
	case SvcConnectionStateReq:
		return "CONNECTIONSTATE_REQ"
	case SvcConnectionStateRes:
		return "CONNECTIONSTATE_RES"
	case SvcDisconnectReq:
		return "DISCONNECT_REQ"
	case SvcDisconnectRes:
		return "DISCONNECT_RES"
	case SvcTunnellingReq:
		return "TUNNELLING_REQ"
	case SvcTunnellingAck:
		return "TUNNELLING_ACK"
	case SvcRoutingInd:
		return "ROUTING_IND"
	case SvcRoutingLostMsg:
		return "ROUTING_LOST_MSG"
	default:
		return fmt.Sprintf("0x%04X", svc)
	}
}

// ParseGroupAddr converts "main/middle/sub" or "main/sub" to 16-bit address.
func ParseGroupAddr(s string) (uint16, error) {
	parts := strings.Split(strings.TrimSpace(s), "/")
	if len(parts) == 3 {
		a, e1 := strconv.Atoi(parts[0])
		b, e2 := strconv.Atoi(parts[1])
		c, e3 := strconv.Atoi(parts[2])
		if e1 != nil || e2 != nil || e3 != nil || a < 0 || a > 31 || b < 0 || b > 7 || c < 0 || c > 255 {
			return 0, fmt.Errorf(core.Tr("无效 3 级组地址: %s", "Invalid 3-level group address: %s"), s)
		}
		return uint16((a<<11)|(b<<8)|c), nil
	}
	if len(parts) == 2 {
		a, e1 := strconv.Atoi(parts[0])
		b, e2 := strconv.Atoi(parts[1])
		if e1 != nil || e2 != nil || a < 0 || a > 31 || b < 0 || b > 2047 {
			return 0, fmt.Errorf(core.Tr("无效 2 级组地址: %s", "Invalid 2-level group address: %s"), s)
		}
		return uint16((a<<11)|b), nil
	}
	return 0, fmt.Errorf(core.Tr("组地址格式应为 main/middle/sub: %s", "Group address format must be main/middle/sub: %s"), s)
}

func FormatGroupAddr(addr uint16) string {
	return fmt.Sprintf("%d/%d/%d", (addr>>11)&0x1F, (addr>>8)&0x07, addr&0xFF)
}

// ParseIndividualAddr converts "area.line.device" to 16-bit address.
func ParseIndividualAddr(s string) (uint16, error) {
	parts := strings.Split(strings.TrimSpace(s), ".")
	if len(parts) != 3 {
		return 0, fmt.Errorf(core.Tr("个体地址格式应为 area.line.device: %s", "Individual address format must be area.line.device: %s"), s)
	}
	a, e1 := strconv.Atoi(parts[0])
	b, e2 := strconv.Atoi(parts[1])
	c, e3 := strconv.Atoi(parts[2])
	if e1 != nil || e2 != nil || e3 != nil || a < 0 || a > 15 || b < 0 || b > 15 || c < 0 || c > 255 {
		return 0, fmt.Errorf(core.Tr("个体地址越界: %s", "Individual address out of range: %s"), s)
	}
	return uint16((a<<12)|(b<<8)|c), nil
}

func FormatIndividualAddr(addr uint16) string {
	return fmt.Sprintf("%d.%d.%d", (addr>>12)&0x0F, (addr>>8)&0x0F, addr&0xFF)
}

// CEMILData represents a KNX cEMI L_Data frame.
type CEMILData struct {
	MsgCode uint8
	Ctrl1   uint8
	Ctrl2   uint8
	SrcAddr uint16
	DstAddr uint16 // group if Ctrl2&0x80 != 0
	APCI    uint16 // 0x0000 Read, 0x0040 Response, 0x0080 Write
	Compact bool   // true if payload <= 6 bits stored in APCI byte 2
	Data    []byte // payload (if Compact: single byte with 0..63 value)
}

func (c CEMILData) IsGroup() bool { return c.Ctrl2&0x80 != 0 }

func EncodeCEMI(c CEMILData) []byte {
	ctrl1 := c.Ctrl1
	if ctrl1 == 0 {
		ctrl1 = 0xBC // standard frame, no repeat, normal priority, no ack req
	}
	ctrl2 := c.Ctrl2
	if ctrl2 == 0 {
		ctrl2 = 0xE0 // group address, hop count 6
	}
	var apdu []byte
	if c.Compact || len(c.Data) == 0 {
		val := uint8(0)
		if len(c.Data) > 0 {
			val = c.Data[0] & 0x3F
		}
		apdu = []byte{byte((c.APCI >> 8) & 0x03), byte(c.APCI&0xC0) | val}
	} else {
		apdu = make([]byte, 2+len(c.Data))
		apdu[0] = byte((c.APCI >> 8) & 0x03)
		apdu[1] = byte(c.APCI & 0xC0)
		copy(apdu[2:], c.Data)
	}
	npduLen := byte(len(apdu) - 1)
	out := make([]byte, 0, 11+len(apdu))
	out = append(out, c.MsgCode, 0x00, ctrl1, ctrl2)
	var a [2]byte
	binary.BigEndian.PutUint16(a[:], c.SrcAddr)
	out = append(out, a[:]...)
	binary.BigEndian.PutUint16(a[:], c.DstAddr)
	out = append(out, a[:]...)
	out = append(out, npduLen)
	out = append(out, apdu...)
	return out
}

func DecodeCEMI(b []byte) (CEMILData, error) {
	if len(b) < 10 {
		return CEMILData{}, errors.New(core.Tr("cEMI 帧过短", "cEMI frame too short"))
	}
	msgCode := b[0]
	addLen := int(b[1])
	off := 2 + addLen
	if off+9 > len(b) {
		return CEMILData{}, errors.New(core.Tr("cEMI 头部截断", "cEMI header truncated"))
	}
	ctrl1 := b[off]
	ctrl2 := b[off+1]
	src := binary.BigEndian.Uint16(b[off+2 : off+4])
	dst := binary.BigEndian.Uint16(b[off+4 : off+6])
	npduLen := int(b[off+6])
	apduStart := off + 7
	apduEnd := apduStart + npduLen + 1
	if apduEnd > len(b) || npduLen < 1 {
		return CEMILData{}, errors.New(core.Tr("cEMI APDU 截断", "cEMI APDU truncated"))
	}
	apdu := b[apduStart:apduEnd]
	apci := uint16(apdu[0]&0x03)<<8 | uint16(apdu[1]&0xC0)
	c := CEMILData{MsgCode: msgCode, Ctrl1: ctrl1, Ctrl2: ctrl2, SrcAddr: src, DstAddr: dst, APCI: apci}
	if len(apdu) == 2 {
		c.Compact = true
		c.Data = []byte{apdu[1] & 0x3F}
	} else {
		c.Compact = false
		c.Data = append([]byte(nil), apdu[2:]...)
	}
	return c, nil
}

// --- DPT Encoding / Decoding ---

func EncodeDPT(dpt, value string) (compact bool, data []byte, err error) {
	val := strings.TrimSpace(value)
	switch dpt {
	case "1.001", "1", "bool":
		if strings.EqualFold(val, "true") || val == "1" || strings.EqualFold(val, "on") {
			return true, []byte{1}, nil
		}
		return true, []byte{0}, nil
	case "5.001": // scaling 0..100%
		var f float64
		if _, err := fmt.Sscanf(val, "%f", &f); err != nil {
			return false, nil, err
		}
		if f < 0 {
			f = 0
		}
		if f > 100 {
			f = 100
		}
		return false, []byte{byte(math.Round(f * 255.0 / 100.0))}, nil
	case "5.010", "20.102": // uint8
		n, err := strconv.Atoi(val)
		if err != nil || n < 0 || n > 255 {
			return false, nil, fmt.Errorf(core.Tr("DPT %s 需要 0~255", "DPT %s requires 0..255"), dpt)
		}
		return false, []byte{byte(n)}, nil
	case "9.001": // 2-byte float: (0.01*M)*2^E
		var f float64
		if _, err := fmt.Sscanf(val, "%f", &f); err != nil {
			return false, nil, err
		}
		m := f * 100.0
		exp := 0
		for (m < -2048 || m > 2047) && exp < 15 {
			m /= 2
			exp++
		}
		mi := int(math.Round(m))
		sign := 0
		if mi < 0 {
			sign = 1
			mi = (mi + 2048) & 0x7FF
		}
		raw := uint16((sign << 15) | ((exp & 0x0F) << 11) | (mi & 0x7FF))
		return false, []byte{byte(raw >> 8), byte(raw)}, nil
	case "14.056", "14": // 4-byte IEEE-754 float32
		var f float64
		if _, err := fmt.Sscanf(val, "%f", &f); err != nil {
			return false, nil, err
		}
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], math.Float32bits(float32(f)))
		return false, b[:], nil
	case "16.001": // 14-byte ASCII string
		out := make([]byte, 14)
		copy(out, []byte(val))
		return false, out, nil
	default:
		return false, []byte{0}, nil
	}
}

func DecodeDPT(dpt string, compact bool, data []byte) string {
	if len(data) == 0 {
		return ""
	}
	switch dpt {
	case "1.001", "1", "bool":
		if data[0]&0x01 != 0 {
			return "1"
		}
		return "0"
	case "5.001":
		return fmt.Sprintf("%.1f", float64(data[0])*100.0/255.0)
	case "5.010", "20.102":
		return fmt.Sprintf("%d", data[0])
	case "9.001":
		if len(data) < 2 {
			return ""
		}
		raw := binary.BigEndian.Uint16(data[:2])
		sign := (raw >> 15) & 1
		exp := int((raw >> 11) & 0x0F)
		m := int(raw & 0x07FF)
		if sign == 1 {
			m = m - 2048
		}
		v := (0.01 * float64(m)) * math.Pow(2, float64(exp))
		return fmt.Sprintf("%.2f", v)
	case "14.056", "14":
		if len(data) < 4 {
			return ""
		}
		return fmt.Sprintf("%.3f", math.Float32frombits(binary.BigEndian.Uint32(data[:4])))
	case "16.001":
		return strings.TrimRight(string(data), "\x00")
	default:
		_ = compact
		return fmt.Sprintf("% X", data)
	}
}

// BuildDIBDeviceInfo encodes a 54-byte KNXnet/IP Device Information DIB (0x36).
func BuildDIBDeviceInfo(physAddr uint16, friendlyName string) []byte {
	out := make([]byte, 54)
	out[0] = 54   // structure length
	out[1] = 0x01 // DESCRIPTION_TYPE = DEVICE_INFO
	out[2] = 0x02 // KNX medium = TP1
	out[3] = 0x00 // device status
	binary.BigEndian.PutUint16(out[4:6], physAddr)
	binary.BigEndian.PutUint16(out[6:8], 0x0001) // project installation id
	copy(out[8:14], []byte{0x00, 0xFA, 0x00, 0x00, 0x00, 0x01})
	copy(out[14:18], []byte{224, 0, 23, 12}) // routing multicast
	copy(out[18:24], []byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01})
	copy(out[24:54], []byte(friendlyName))
	return out
}

// BuildDIBSuppSvcFamilies declares Core (0x02), Tunneling (0x04), Routing (0x05).
func BuildDIBSuppSvcFamilies() []byte {
	return []byte{0x08, 0x02, 0x02, 0x01, 0x04, 0x01, 0x05, 0x01}
}

func DescribeFrame(raw []byte) (fc, summary string) {
	svc, body, err := DecodeFrame(raw)
	if err != nil {
		return "BAD", err.Error()
	}
	fc = ServiceName(svc)
	switch svc {
	case SvcTunnellingReq:
		if len(body) >= 4 {
			ch, seq := body[1], body[2]
			if c, err := DecodeCEMI(body[4:]); err == nil {
				apciName := "DATA"
				switch c.APCI {
				case APCIGroupValueRead:
					apciName = "Read"
				case APCIGroupValueResponse:
					apciName = "Resp"
				case APCIGroupValueWrite:
					apciName = "Write"
				}
				return fc, fmt.Sprintf("ch=%d seq=%d msg=0x%02X %s %s->%s", ch, seq, c.MsgCode, apciName, FormatIndividualAddr(c.SrcAddr), FormatGroupAddr(c.DstAddr))
			}
			return fc, fmt.Sprintf("ch=%d seq=%d", ch, seq)
		}
	case SvcTunnellingAck:
		if len(body) >= 4 {
			return fc, fmt.Sprintf("ch=%d seq=%d status=0x%02X", body[1], body[2], body[3])
		}
	case SvcRoutingInd:
		if c, err := DecodeCEMI(body); err == nil {
			return fc, fmt.Sprintf("msg=0x%02X %s->%s", c.MsgCode, FormatIndividualAddr(c.SrcAddr), FormatGroupAddr(c.DstAddr))
		}
	case SvcConnectRes:
		if len(body) >= 2 {
			return fc, fmt.Sprintf("ch=%d status=0x%02X", body[0], body[1])
		}
	case SvcConnectionStateReq, SvcDisconnectReq:
		if len(body) >= 1 {
			return fc, fmt.Sprintf("ch=%d", body[0])
		}
	case SvcConnectionStateRes, SvcDisconnectRes:
		if len(body) >= 2 {
			return fc, fmt.Sprintf("ch=%d status=0x%02X", body[0], body[1])
		}
	}
	return fc, fmt.Sprintf("%s len=%d", fc, len(body))
}
