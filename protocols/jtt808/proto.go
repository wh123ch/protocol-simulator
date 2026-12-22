package jtt808

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"

	"protosim/core"
)

const (
	ProtocolID           = "jtt808"
	DefaultPort          = 7600
	ServerConfigFileName = "jtt808-server.json"
	FrameFlag            = 0x7E
	EscapeFlag           = 0x7D
)

const (
	MsgTermGeneralResp  uint16 = 0x0001
	MsgTermHeartbeat    uint16 = 0x0002
	MsgTermUnregister   uint16 = 0x0003
	MsgTermRegister     uint16 = 0x0100
	MsgTermAuth         uint16 = 0x0102
	MsgQueryParamsResp  uint16 = 0x0104
	MsgLocationReport   uint16 = 0x0200
	MsgQueryLocResp     uint16 = 0x0201
	MsgPlatGeneralResp  uint16 = 0x8001
	MsgPlatRegisterResp uint16 = 0x8100
	MsgSetParams        uint16 = 0x8103
	MsgQueryParams      uint16 = 0x8104
	MsgQueryLocation    uint16 = 0x8201
	MsgTempTrackCtrl    uint16 = 0x8202
)

type Frame struct {
	MsgID    uint16
	Version  uint8 // 0 = 2013, 1 = 2019
	Is2019   bool
	Phone    string
	Serial   uint16
	Body     []byte
	Raw      []byte
	BCCValid bool
}

func Escape(raw []byte) []byte {
	out := make([]byte, 0, len(raw)+4)
	for _, b := range raw {
		switch b {
		case EscapeFlag:
			out = append(out, EscapeFlag, 0x01)
		case FrameFlag:
			out = append(out, EscapeFlag, 0x02)
		default:
			out = append(out, b)
		}
	}
	return out
}

func Unescape(raw []byte) ([]byte, error) {
	out := make([]byte, 0, len(raw))
	for i := 0; i < len(raw); i++ {
		if raw[i] == EscapeFlag {
			if i+1 >= len(raw) {
				return nil, errors.New("转义序列不完整")
			}
			i++
			switch raw[i] {
			case 0x01:
				out = append(out, EscapeFlag)
			case 0x02:
				out = append(out, FrameFlag)
			default:
				return nil, fmt.Errorf("非法转义字节 0x7D 0x%02X", raw[i])
			}
		} else {
			out = append(out, raw[i])
		}
	}
	return out, nil
}

func EncodeFrame(msgID uint16, phone string, serial uint16, body []byte, is2019 bool) []byte {
	var hdr []byte
	props := uint16(len(body) & 0x03FF)
	if is2019 {
		props |= 0x4000 // bit14 = 2019 version flag
		hdr = make([]byte, 17)
		binary.BigEndian.PutUint16(hdr[0:2], msgID)
		binary.BigEndian.PutUint16(hdr[2:4], props)
		hdr[4] = 0x01 // protocol version 1
		copy(hdr[5:15], core.EncodeBCDDigits(phone, 10, false))
		binary.BigEndian.PutUint16(hdr[15:17], serial)
	} else {
		hdr = make([]byte, 12)
		binary.BigEndian.PutUint16(hdr[0:2], msgID)
		binary.BigEndian.PutUint16(hdr[2:4], props)
		copy(hdr[4:10], core.EncodeBCDDigits(phone, 6, false))
		binary.BigEndian.PutUint16(hdr[10:12], serial)
	}
	payload := append(hdr, body...)
	bcc := core.XOR8(payload)
	payload = append(payload, bcc)
	esc := Escape(payload)
	frame := make([]byte, 0, len(esc)+2)
	frame = append(frame, FrameFlag)
	frame = append(frame, esc...)
	frame = append(frame, FrameFlag)
	return frame
}

func DecodeFrame(raw []byte) (Frame, error) {
	f := Frame{Raw: raw}
	if len(raw) < 2 || raw[0] != FrameFlag || raw[len(raw)-1] != FrameFlag {
		return f, errors.New("缺少 0x7E 首尾标识")
	}
	inner, err := Unescape(raw[1 : len(raw)-1])
	if err != nil {
		return f, err
	}
	if len(inner) < 13 {
		return f, fmt.Errorf("JT/T 808 帧过短: %dB", len(inner))
	}
	data, gotBCC := inner[:len(inner)-1], inner[len(inner)-1]
	wantBCC := core.XOR8(data)
	f.BCCValid = (gotBCC == wantBCC)
	f.MsgID = binary.BigEndian.Uint16(data[0:2])
	props := binary.BigEndian.Uint16(data[2:4])
	bodyLen := int(props & 0x03FF)
	isSub := (props & 0x2000) != 0
	f.Is2019 = (props & 0x4000) != 0
	hdrLen := 12
	if f.Is2019 {
		hdrLen = 17
		if len(data) < hdrLen {
			return f, errors.New("2019 版消息头不足 17 字节")
		}
		f.Version = data[4]
		f.Phone = core.DecodeBCDDigits(data[5:15], false)
		f.Serial = binary.BigEndian.Uint16(data[15:17])
	} else {
		f.Phone = core.DecodeBCDDigits(data[4:10], false)
		f.Serial = binary.BigEndian.Uint16(data[10:12])
	}
	if isSub {
		hdrLen += 4
	}
	if len(data) < hdrLen {
		return f, errors.New("消息头分包项越界")
	}
	if hdrLen+bodyLen <= len(data) {
		f.Body = append([]byte(nil), data[hdrLen:hdrLen+bodyLen]...)
	} else {
		f.Body = append([]byte(nil), data[hdrLen:]...)
	}
	if !f.BCCValid {
		return f, fmt.Errorf("BCC 校验失败: 收到 0x%02X 期望 0x%02X", gotBCC, wantBCC)
	}
	return f, nil
}

// ReadFrame reads a single 0x7E...0x7E frame from r (handles sticky/fragmented TCP streams).
func ReadFrame(r io.Reader) ([]byte, error) {
	buf := make([]byte, 1)
	// Skip until opening 0x7E
	for {
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		if buf[0] == FrameFlag {
			break
		}
	}
	var out bytes.Buffer
	out.WriteByte(FrameFlag)
	for {
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		if buf[0] == FrameFlag {
			if out.Len() == 1 {
				// Consecutive 0x7E: previous ended prior frame, this starts a new frame.
				continue
			}
			out.WriteByte(FrameFlag)
			return out.Bytes(), nil
		}
		out.WriteByte(buf[0])
		if out.Len() > 4096 {
			return nil, errors.New("JT/T 808 帧超出 4096 字节上限")
		}
	}
}

func MsgName(id uint16) string {
	switch id {
	case MsgTermGeneralResp:
		return "终端通用应答"
	case MsgTermHeartbeat:
		return "终端心跳"
	case MsgTermUnregister:
		return "终端注销"
	case MsgTermRegister:
		return "终端注册"
	case MsgTermAuth:
		return "终端鉴权"
	case MsgQueryParamsResp:
		return "查询终端参数应答"
	case MsgLocationReport:
		return "位置信息汇报"
	case MsgQueryLocResp:
		return "位置信息查询应答"
	case MsgPlatGeneralResp:
		return "平台通用应答"
	case MsgPlatRegisterResp:
		return "终端注册应答"
	case MsgSetParams:
		return "设置终端参数"
	case MsgQueryParams:
		return "查询终端参数"
	case MsgQueryLocation:
		return "位置信息查询"
	case MsgTempTrackCtrl:
		return "临时位置跟踪控制"
	default:
		return fmt.Sprintf("消息 0x%04X", id)
	}
}

func DescribeFrame(raw []byte) (string, []core.FieldDetail, bool) {
	f, err := DecodeFrame(raw)
	if f.MsgID == 0 && len(raw) < 15 {
		msg := "JT/T 808 短/异常帧"
		if err != nil {
			msg = err.Error()
		}
		return msg, []core.FieldDetail{{Name: "Raw", Raw: core.FormatHexBytes(raw), Value: msg}}, true
	}
	ver := "2013"
	if f.Is2019 {
		ver = fmt.Sprintf("2019(v%d)", f.Version)
	}
	sum := fmt.Sprintf("0x%04X %s [%s] 手机号=%s 流水=%d", f.MsgID, MsgName(f.MsgID), ver, f.Phone, f.Serial)
	fields := []core.FieldDetail{
		{Name: "标识位", Raw: "7E", Value: "帧头/帧尾"},
		{Name: "消息ID", Raw: fmt.Sprintf("%04X", f.MsgID), Value: MsgName(f.MsgID)},
		{Name: "协议版本", Raw: ver, Value: fmt.Sprintf("体长=%dB", len(f.Body))},
		{Name: "终端手机号", Raw: f.Phone, Value: f.Phone},
		{Name: "消息流水号", Raw: fmt.Sprintf("%04X", f.Serial), Value: fmt.Sprintf("%d", f.Serial)},
	}
	if len(f.Body) > 0 {
		fields = append(fields, core.FieldDetail{Name: "消息体", Raw: core.FormatHexBytes(f.Body), Value: describeBody(f.MsgID, f.Body)})
	}
	fields = append(fields, core.FieldDetail{Name: "BCC校验", Raw: fmt.Sprintf("%v", f.BCCValid), Value: map[bool]string{true: "通过", false: "失败"}[f.BCCValid]})
	if err != nil {
		sum += " (" + err.Error() + ")"
	}
	return sum, fields, err != nil
}

func describeBody(msgID uint16, body []byte) string {
	switch msgID {
	case MsgPlatGeneralResp, MsgTermGeneralResp:
		if len(body) >= 5 {
			return fmt.Sprintf("应答流水=%d 应答ID=0x%04X 结果=%d", binary.BigEndian.Uint16(body[0:2]), binary.BigEndian.Uint16(body[2:4]), body[4])
		}
	case MsgPlatRegisterResp:
		if len(body) >= 3 {
			return fmt.Sprintf("应答流水=%d 结果=%d 鉴权码=%s", binary.BigEndian.Uint16(body[0:2]), body[2], string(body[3:]))
		}
	case MsgLocationReport:
		if len(body) >= 28 {
			lat := float64(binary.BigEndian.Uint32(body[8:12])) / 1e6
			lon := float64(binary.BigEndian.Uint32(body[12:16])) / 1e6
			spd := float64(binary.BigEndian.Uint16(body[18:20])) / 10.0
			return fmt.Sprintf("纬度=%.6f 经度=%.6f 速度=%.1fkm/h", lat, lon, spd)
		}
	case MsgQueryLocResp:
		if len(body) >= 30 {
			lat := float64(binary.BigEndian.Uint32(body[10:14])) / 1e6
			lon := float64(binary.BigEndian.Uint32(body[14:18])) / 1e6
			spd := float64(binary.BigEndian.Uint16(body[20:22])) / 10.0
			return fmt.Sprintf("流水=%d 纬度=%.6f 经度=%.6f 速度=%.1fkm/h", binary.BigEndian.Uint16(body[0:2]), lat, lon, spd)
		}
	}
	return fmt.Sprintf("%d 字节", len(body))
}

func BuildGeneralResp(serial uint16, msgID uint16, result byte) []byte {
	b := make([]byte, 5)
	binary.BigEndian.PutUint16(b[0:2], serial)
	binary.BigEndian.PutUint16(b[2:4], msgID)
	b[4] = result
	return b
}

func BuildRegisterBody(provinceID, cityID uint16, manufacturer, model, termID string, plateColor byte, plate string) []byte {
	buf := bytes.NewBuffer(nil)
	_ = binary.Write(buf, binary.BigEndian, provinceID)
	_ = binary.Write(buf, binary.BigEndian, cityID)
	writeFixed := func(s string, n int) {
		p := make([]byte, n)
		copy(p, []byte(s))
		buf.Write(p)
	}
	writeFixed(manufacturer, 5)
	writeFixed(model, 8)
	writeFixed(termID, 7)
	buf.WriteByte(plateColor)
	buf.WriteString(plate)
	return buf.Bytes()
}

func BuildLocationBody(lat, lon float64, alt uint16, speedKmh float64, dir uint16, alarm, status uint32, t time.Time) []byte {
	b := make([]byte, 28)
	binary.BigEndian.PutUint32(b[0:4], alarm)
	binary.BigEndian.PutUint32(b[4:8], status)
	binary.BigEndian.PutUint32(b[8:12], uint32(lat*1e6))
	binary.BigEndian.PutUint32(b[12:16], uint32(lon*1e6))
	binary.BigEndian.PutUint16(b[16:18], alt)
	binary.BigEndian.PutUint16(b[18:20], uint16(speedKmh*10))
	binary.BigEndian.PutUint16(b[20:22], dir)
	copy(b[22:28], core.TimeToBCD6(t))
	return b
}
