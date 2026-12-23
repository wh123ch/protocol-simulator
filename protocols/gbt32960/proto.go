package gbt32960

import (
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
	ProtocolID           = "gbt32960"
	DefaultPort          = 32960
	ServerConfigFileName = "gbt32960-server.json"
	MaxDataLen           = 65535
)

const (
	CmdVehicleLogin  byte = 0x01
	CmdRealtimeData  byte = 0x02
	CmdReissueData   byte = 0x03
	CmdVehicleLogout byte = 0x04
	CmdPlatLogin     byte = 0x05
	CmdPlatLogout    byte = 0x06
	CmdHeartbeat     byte = 0x07
	CmdTimeSync      byte = 0x08
)

const (
	AckOK   byte = 0x01
	AckErr  byte = 0x02
	AckDup  byte = 0x03
	AckCmd  byte = 0xFE
	EncNone byte = 0x01
)

type Packet struct {
	Cmd         byte
	Ack         byte
	VIN         string
	Encrypt     byte
	DeclaredLen int
	Data        []byte
	Raw         []byte
	BCCByte     byte
	BCCExpected byte
	BCCValid    bool
	HasHeader   bool
}

type RealtimeParsed struct {
	TimeStr    string
	HasVehicle bool
	Speed      float64
	Odo        float64
	Voltage    float64
	Current    float64
	SOC        uint8
	HasPos     bool
	PosValid   bool
	Lat        float64
	Lon        float64
	Blocks     []string
}

// IsValidVIN checks GB/T 32960 / GB 16735 VIN syntax: 17 uppercase alphanumeric chars excluding I, O, Q.
func IsValidVIN(vin string) bool {
	if len(vin) != 17 {
		return false
	}
	for i := 0; i < 17; i++ {
		c := vin[i]
		isDigit := c >= '0' && c <= '9'
		isUpper := c >= 'A' && c <= 'Z'
		if !isDigit && !isUpper {
			return false
		}
		if c == 'I' || c == 'O' || c == 'Q' {
			return false
		}
	}
	return true
}

func EncodePacketChecked(cmd, ack byte, vin string, data []byte) ([]byte, error) {
	if len(data) > MaxDataLen {
		return nil, fmt.Errorf("数据单元长度 %d 超出 GB/T 32960 上限 %d 字节", len(data), MaxDataLen)
	}
	v := make([]byte, 17)
	copy(v, []byte(vin))
	out := make([]byte, 24+len(data)+1)
	out[0], out[1] = 0x23, 0x23
	out[2] = cmd
	out[3] = ack
	copy(out[4:21], v)
	out[21] = EncNone
	binary.BigEndian.PutUint16(out[22:24], uint16(len(data)))
	copy(out[24:24+len(data)], data)
	out[len(out)-1] = core.XOR8(out[2 : len(out)-1])
	return out, nil
}

func EncodePacket(cmd, ack byte, vin string, data []byte) []byte {
	out, err := EncodePacketChecked(cmd, ack, vin, data)
	if err != nil {
		return nil
	}
	return out
}

func DecodePacket(raw []byte) (Packet, error) {
	p := Packet{Raw: raw}
	if len(raw) < 25 || raw[0] != 0x23 || raw[1] != 0x23 {
		return p, errors.New("缺少 0x2323 帧头或长度不足 25B")
	}
	p.Cmd = raw[2]
	p.Ack = raw[3]
	p.VIN = strings.TrimRight(string(raw[4:21]), "\x00 ")
	p.Encrypt = raw[21]
	dlen := int(binary.BigEndian.Uint16(raw[22:24]))
	p.DeclaredLen = dlen
	p.BCCByte = raw[len(raw)-1]
	p.BCCExpected = core.XOR8(raw[2 : len(raw)-1])
	p.BCCValid = (p.BCCByte == p.BCCExpected)
	p.HasHeader = true
	if len(raw) != 25+dlen {
		return p, fmt.Errorf("数据长度不匹配: 声明=%d 实际=%d", dlen, len(raw)-25)
	}
	p.Data = append([]byte(nil), raw[24:24+dlen]...)
	if !p.BCCValid {
		return p, fmt.Errorf("BCC 校验失败: 收到=0x%02X 期望=0x%02X", p.BCCByte, p.BCCExpected)
	}
	return p, nil
}

func ReadPacket(r io.Reader) ([]byte, error) {
	var h [2]byte
	for {
		if _, err := io.ReadFull(r, h[:1]); err != nil {
			return nil, err
		}
		if h[0] != 0x23 {
			continue
		}
		if _, err := io.ReadFull(r, h[1:2]); err != nil {
			return nil, err
		}
		if h[1] == 0x23 {
			break
		}
	}
	restHdr := make([]byte, 22)
	if _, err := io.ReadFull(r, restHdr); err != nil {
		return nil, err
	}
	dlen := int(binary.BigEndian.Uint16(restHdr[20:22]))
	bodyAndBCC := make([]byte, dlen+1)
	if _, err := io.ReadFull(r, bodyAndBCC); err != nil {
		return nil, err
	}
	out := make([]byte, 0, 25+dlen)
	out = append(out, 0x23, 0x23)
	out = append(out, restHdr...)
	out = append(out, bodyAndBCC...)
	return out, nil
}

func timeBytes(t time.Time) []byte {
	yr := t.Year() - 2000
	if yr < 0 {
		yr = 0
	} else if yr > 99 {
		yr = 99
	}
	return []byte{byte(yr), byte(t.Month()), byte(t.Day()), byte(t.Hour()), byte(t.Minute()), byte(t.Second())}
}

// BuildLoginBody builds a GB/T 32960.3-2016 Table 6 vehicle login payload (30 bytes when n=0, m=0).
func BuildLoginBody(seq uint16, iccid string) []byte {
	b := make([]byte, 30)
	copy(b[0:6], timeBytes(time.Now()))
	binary.BigEndian.PutUint16(b[6:8], seq)
	copy(b[8:28], []byte(iccid))
	b[28] = 0 // n: 可充电储能子系统数
	b[29] = 0 // m: 可充电储能系统编码长度
	return b
}

func BuildRealtimeBody(speedKmh float64, soc uint8, voltageV float64, currentA float64, odoKm float64, lat, lon float64) []byte {
	out := make([]byte, 0, 6+21+10)
	out = append(out, timeBytes(time.Now())...)
	// 0x01 整车数据 (20 bytes)
	v := make([]byte, 21)
	v[0] = 0x01
	v[1] = 1 // 车辆启动
	v[2] = 3 // 未充电
	v[3] = 1 // 纯电
	binary.BigEndian.PutUint16(v[4:6], uint16(math.Round(speedKmh*10)))
	binary.BigEndian.PutUint32(v[6:10], uint32(math.Round(odoKm*10)))
	binary.BigEndian.PutUint16(v[10:12], uint16(math.Round(voltageV*10)))
	curRaw := math.Round((currentA + 1000) * 10)
	if curRaw < 0 {
		curRaw = 0
	} else if curRaw > 20000 {
		curRaw = 20000
	}
	binary.BigEndian.PutUint16(v[12:14], uint16(curRaw))
	v[14] = soc
	v[15] = 1 // DC-DC 工作
	v[16] = 0x20
	binary.BigEndian.PutUint16(v[17:19], 5000) // insulation kOhm
	out = append(out, v...)
	// 0x05 车辆位置数据 (9 bytes): bit0=0(valid), bit1=S, bit2=W
	pos := make([]byte, 10)
	pos[0] = 0x05
	var status byte
	if lat < 0 {
		status |= 0x02 // 南纬
		lat = -lat
	}
	if lon < 0 {
		status |= 0x04 // 西经
		lon = -lon
	}
	pos[1] = status
	binary.BigEndian.PutUint32(pos[2:6], uint32(math.Round(lon*1e6)))
	binary.BigEndian.PutUint32(pos[6:10], uint32(math.Round(lat*1e6)))
	out = append(out, pos...)
	return out
}

func ParseRealtimeData(data []byte) (RealtimeParsed, error) {
	var rt RealtimeParsed
	if len(data) < 6 {
		return rt, fmt.Errorf("上报数据不足 6 字节时间字段 (实际 %dB)", len(data))
	}
	rt.TimeStr = formatTimeBytes(data[0:6])
	off := 6
	for off < len(data) {
		tag := data[off]
		off++
		switch tag {
		case 0x01: // 整车数据 20B
			if off+20 > len(data) {
				return rt, errors.New("整车数据(0x01)长度不足 20 字节")
			}
			rt.HasVehicle = true
			rt.Speed = float64(binary.BigEndian.Uint16(data[off+3:off+5])) / 10.0
			rt.Odo = float64(binary.BigEndian.Uint32(data[off+5:off+9])) / 10.0
			rt.Voltage = float64(binary.BigEndian.Uint16(data[off+9:off+11])) / 10.0
			rt.Current = float64(binary.BigEndian.Uint16(data[off+11:off+13]))/10.0 - 1000.0
			rt.SOC = data[off+13]
			rt.Blocks = append(rt.Blocks, "0x01整车")
			off += 20
		case 0x02: // 驱动电机数据: 1B cnt + cnt*12B
			if off+1 > len(data) {
				return rt, errors.New("驱动电机数据(0x02)缺少数量字节")
			}
			cnt := int(data[off])
			off++
			if cnt != 0xFE && cnt != 0xFF {
				if off+cnt*12 > len(data) {
					return rt, errors.New("驱动电机数据(0x02)长度越界")
				}
				off += cnt * 12
			}
			rt.Blocks = append(rt.Blocks, fmt.Sprintf("0x02电机(%d)", cnt))
		case 0x03: // 燃料电池数据: 8B + N + 10B
			if off+8 > len(data) {
				return rt, errors.New("燃料电池数据(0x03)头部越界")
			}
			probeCnt := int(binary.BigEndian.Uint16(data[off+6 : off+8]))
			if probeCnt == 0xFFFE || probeCnt == 0xFFFF {
				probeCnt = 0
			}
			need := 8 + probeCnt + 10
			if off+need > len(data) {
				return rt, errors.New("燃料电池数据(0x03)长度越界")
			}
			off += need
			rt.Blocks = append(rt.Blocks, "0x03燃料电池")
		case 0x04: // 发动机数据: 5B
			if off+5 > len(data) {
				return rt, errors.New("发动机数据(0x04)长度不足 5 字节")
			}
			off += 5
			rt.Blocks = append(rt.Blocks, "0x04发动机")
		case 0x05: // 车辆位置数据: 9B
			if off+9 > len(data) {
				return rt, errors.New("车辆位置数据(0x05)长度不足 9 字节")
			}
			st := data[off]
			rt.HasPos = true
			rt.PosValid = (st & 0x01) == 0
			lon := float64(binary.BigEndian.Uint32(data[off+1:off+5])) / 1e6
			lat := float64(binary.BigEndian.Uint32(data[off+5:off+9])) / 1e6
			if st&0x02 != 0 {
				lat = -lat
			}
			if st&0x04 != 0 {
				lon = -lon
			}
			rt.Lon = lon
			rt.Lat = lat
			rt.Blocks = append(rt.Blocks, "0x05位置")
			off += 9
		case 0x06: // 极值数据: 14B
			if off+14 > len(data) {
				return rt, errors.New("极值数据(0x06)长度不足 14 字节")
			}
			off += 14
			rt.Blocks = append(rt.Blocks, "0x06极值")
		case 0x07: // 报警数据: 1+4 + 4*(1+4*Ni)
			if off+5 > len(data) {
				return rt, errors.New("报警数据(0x07)头部越界")
			}
			off += 5
			for i := 0; i < 4; i++ {
				if off+1 > len(data) {
					return rt, errors.New("报警数据(0x07)故障计数越界")
				}
				cnt := int(data[off])
				off++
				if cnt <= 252 {
					if off+cnt*4 > len(data) {
						return rt, errors.New("报警数据(0x07)故障码列表越界")
					}
					off += cnt * 4
				}
			}
			rt.Blocks = append(rt.Blocks, "0x07报警")
		default:
			rt.Blocks = append(rt.Blocks, fmt.Sprintf("0x%02X(未解析停止)", tag))
			return rt, nil
		}
	}
	return rt, nil
}
