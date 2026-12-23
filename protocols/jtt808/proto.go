package jtt808

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"time"

	"protosim/core"
)

const (
	ProtocolID           = "jtt808"
	DefaultPort          = 7600
	ServerConfigFileName = "jtt808-server.json"
	FrameFlag            = 0x7E
	EscapeFlag           = 0x7D
	MaxBodyLen           = 1023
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
	MsgID       uint16
	BodyProps   uint16
	BodyLenProp int
	Encrypt     uint8
	Version     uint8 // 0 = 2013, 1 = 2019
	Is2019      bool
	IsSubPkg    bool
	PkgTotal    uint16
	PkgSeq      uint16
	Phone       string
	Serial      uint16
	Body        []byte
	Raw         []byte
	BCCByte     byte
	BCCExpected byte
	BCCValid    bool
	HasHeader   bool
}

type RegisterInfo struct {
	ProvinceID   uint16
	CityID       uint16
	Manufacturer string
	Model        string
	TermID       string
	PlateColor   byte
	Plate        string
}

type LocationInfo struct {
	Alarm     uint32
	Status    uint32
	Lat       float64
	Lon       float64
	Alt       uint16
	Speed     float64
	Direction uint16
	TimeStr   string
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

func EncodeFrameChecked(msgID uint16, phone string, serial uint16, body []byte, is2019 bool) ([]byte, error) {
	if len(body) > MaxBodyLen {
		return nil, fmt.Errorf("消息体长度 %d 超出 JT/T 808 单包上限 %d 字节", len(body), MaxBodyLen)
	}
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
	return frame, nil
}

func EncodeFrame(msgID uint16, phone string, serial uint16, body []byte, is2019 bool) []byte {
	f, err := EncodeFrameChecked(msgID, phone, serial, body, is2019)
	if err != nil {
		return nil
	}
	return f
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
	f.BCCByte = gotBCC
	f.BCCExpected = wantBCC
	f.BCCValid = (gotBCC == wantBCC)
	f.MsgID = binary.BigEndian.Uint16(data[0:2])
	props := binary.BigEndian.Uint16(data[2:4])
	f.BodyProps = props
	bodyLen := int(props & 0x03FF)
	f.BodyLenProp = bodyLen
	f.Encrypt = uint8((props >> 10) & 0x07)
	f.IsSubPkg = (props & 0x2000) != 0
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
	if f.IsSubPkg {
		if len(data) < hdrLen+4 {
			return f, errors.New("消息头分包项越界")
		}
		f.PkgTotal = binary.BigEndian.Uint16(data[hdrLen : hdrLen+2])
		f.PkgSeq = binary.BigEndian.Uint16(data[hdrLen+2 : hdrLen+4])
		hdrLen += 4
	}
	f.HasHeader = true
	if hdrLen+bodyLen != len(data) {
		if len(data) > hdrLen {
			f.Body = append([]byte(nil), data[hdrLen:]...)
		}
		return f, fmt.Errorf("消息体长度不匹配: 声明=%d 实际=%d", bodyLen, len(data)-hdrLen)
	}
	f.Body = append([]byte(nil), data[hdrLen:hdrLen+bodyLen]...)
	if !f.BCCValid {
		return f, fmt.Errorf("BCC 校验失败: 收到 0x%02X 期望 0x%02X", gotBCC, wantBCC)
	}
	return f, nil
}

// ReadFrame reads a single 0x7E...0x7E frame from r (handles sticky/fragmented TCP streams).
func ReadFrame(r io.Reader) ([]byte, error) {
	buf := make([]byte, 1)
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

func BuildGeneralResp(serial uint16, msgID uint16, result byte) []byte {
	b := make([]byte, 5)
	binary.BigEndian.PutUint16(b[0:2], serial)
	binary.BigEndian.PutUint16(b[2:4], msgID)
	b[4] = result
	return b
}

func BuildRegisterBodyForVersion(provinceID, cityID uint16, manufacturer, model, termID string, plateColor byte, plate string, is2019 bool) []byte {
	buf := bytes.NewBuffer(nil)
	_ = binary.Write(buf, binary.BigEndian, provinceID)
	_ = binary.Write(buf, binary.BigEndian, cityID)
	writeFixed := func(s string, n int) {
		p := make([]byte, n)
		copy(p, []byte(s))
		buf.Write(p)
	}
	if is2019 {
		writeFixed(manufacturer, 11)
		writeFixed(model, 30)
		writeFixed(termID, 30)
	} else {
		writeFixed(manufacturer, 5)
		writeFixed(model, 20)
		writeFixed(termID, 7)
	}
	buf.WriteByte(plateColor)
	buf.WriteString(plate)
	return buf.Bytes()
}

// BuildRegisterBody builds a JT/T 808-2013 registration body (plate offset 37).
func BuildRegisterBody(provinceID, cityID uint16, manufacturer, model, termID string, plateColor byte, plate string) []byte {
	return BuildRegisterBodyForVersion(provinceID, cityID, manufacturer, model, termID, plateColor, plate, false)
}

func ParseRegisterBody(body []byte, is2019 bool) (RegisterInfo, error) {
	var r RegisterInfo
	if is2019 {
		if len(body) < 76 {
			return r, fmt.Errorf("2019 版注册消息体不足 76 字节 (实际 %dB)", len(body))
		}
		r.ProvinceID = binary.BigEndian.Uint16(body[0:2])
		r.CityID = binary.BigEndian.Uint16(body[2:4])
		r.Manufacturer = strings.TrimRight(string(body[4:15]), "\x00 ")
		r.Model = strings.TrimRight(string(body[15:45]), "\x00 ")
		r.TermID = strings.TrimRight(string(body[45:75]), "\x00 ")
		r.PlateColor = body[75]
		r.Plate = strings.TrimRight(string(body[76:]), "\x00 ")
		return r, nil
	}
	if len(body) < 37 {
		return r, fmt.Errorf("2013 版注册消息体不足 37 字节 (实际 %dB)", len(body))
	}
	r.ProvinceID = binary.BigEndian.Uint16(body[0:2])
	r.CityID = binary.BigEndian.Uint16(body[2:4])
	r.Manufacturer = strings.TrimRight(string(body[4:9]), "\x00 ")
	r.Model = strings.TrimRight(string(body[9:29]), "\x00 ")
	r.TermID = strings.TrimRight(string(body[29:36]), "\x00 ")
	r.PlateColor = body[36]
	r.Plate = strings.TrimRight(string(body[37:]), "\x00 ")
	return r, nil
}

func ParseAuthBody(body []byte, is2019 bool) (token, imei, swVer string, err error) {
	if len(body) == 0 {
		return "", "", "", errors.New("鉴权消息体为空")
	}
	if !is2019 {
		return string(body), "", "", nil
	}
	n := int(body[0])
	if n == 0 {
		return "", "", "", errors.New("2019 版鉴权码长度为 0")
	}
	if len(body) < 1+n+35 {
		return "", "", "", fmt.Errorf("2019 版鉴权消息体长度不足: 期望至少 %dB 实际 %dB", 1+n+35, len(body))
	}
	token = string(body[1 : 1+n])
	imei = strings.TrimRight(string(body[1+n:1+n+15]), "\x00 ")
	swVer = strings.TrimRight(string(body[1+n+15:1+n+35]), "\x00 ")
	return token, imei, swVer, nil
}

func BuildLocationBody(lat, lon float64, alt uint16, speedKmh float64, dir uint16, alarm, status uint32, t time.Time) []byte {
	status &^= (1 << 2) | (1 << 3)
	if lat < 0 {
		status |= 1 << 2 // bit2: 南纬
		lat = -lat
	}
	if lon < 0 {
		status |= 1 << 3 // bit3: 西经
		lon = -lon
	}
	b := make([]byte, 28)
	binary.BigEndian.PutUint32(b[0:4], alarm)
	binary.BigEndian.PutUint32(b[4:8], status)
	binary.BigEndian.PutUint32(b[8:12], uint32(math.Round(lat*1e6)))
	binary.BigEndian.PutUint32(b[12:16], uint32(math.Round(lon*1e6)))
	binary.BigEndian.PutUint16(b[16:18], alt)
	binary.BigEndian.PutUint16(b[18:20], uint16(math.Round(speedKmh*10)))
	binary.BigEndian.PutUint16(b[20:22], dir)
	copy(b[22:28], core.TimeToBCD6(t))
	return b
}

func ParseLocationBody(body []byte) (LocationInfo, error) {
	var loc LocationInfo
	if len(body) < 28 {
		return loc, fmt.Errorf("位置基本信息不足 28 字节 (实际 %dB)", len(body))
	}
	loc.Alarm = binary.BigEndian.Uint32(body[0:4])
	loc.Status = binary.BigEndian.Uint32(body[4:8])
	lat := float64(binary.BigEndian.Uint32(body[8:12])) / 1e6
	lon := float64(binary.BigEndian.Uint32(body[12:16])) / 1e6
	if loc.Status&(1<<2) != 0 {
		lat = -lat
	}
	if loc.Status&(1<<3) != 0 {
		lon = -lon
	}
	loc.Lat = lat
	loc.Lon = lon
	loc.Alt = binary.BigEndian.Uint16(body[16:18])
	loc.Speed = float64(binary.BigEndian.Uint16(body[18:20])) / 10.0
	loc.Direction = binary.BigEndian.Uint16(body[20:22])
	tb := core.DecodeBCDDigits(body[22:28], false)
	if len(tb) == 12 {
		loc.TimeStr = fmt.Sprintf("20%s-%s-%s %s:%s:%s", tb[0:2], tb[2:4], tb[4:6], tb[6:8], tb[8:10], tb[10:12])
	} else {
		loc.TimeStr = tb
	}
	return loc, nil
}
