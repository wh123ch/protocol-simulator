package ykc

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"time"

	"protosim/core"
)

const (
	ProtocolID           = "ykc"
	DefaultPort          = 8768
	ServerConfigFileName = "ykc-server.json"
	MinPayloadLen        = 4
	MaxPayloadLen        = 255
	MaxBodyLen           = MaxPayloadLen - MinPayloadLen
)

const (
	TypeLoginReq      byte = 0x01
	TypeLoginAck      byte = 0x02
	TypeHeartbeatReq  byte = 0x03
	TypeHeartbeatAck  byte = 0x04
	TypeBillingChkReq byte = 0x05
	TypeBillingChkAck byte = 0x06
	TypeBillingReq    byte = 0x09
	TypeBillingAck    byte = 0x0A
	TypeReadRealtime  byte = 0x12
	TypeRealtimeData  byte = 0x13
	TypeStartReply    byte = 0x33
	TypeStartCmd      byte = 0x34
	TypeStopReply     byte = 0x35
	TypeStopCmd       byte = 0x36
	TypeTradeRecord   byte = 0x3B
	TypeTradeAck      byte = 0x40
	TypeTimeSyncAck   byte = 0x55
	TypeTimeSyncCmd   byte = 0x56
)

const (
	ProtoVerV15 byte = 0x0F
	ProtoVerV16 byte = 0x10
)

type Frame struct {
	Seq         uint16
	Encrypt     byte
	Type        byte
	Body        []byte
	Raw         []byte
	CRCGot      uint16
	CRCExpected uint16
	CRCValid    bool
	HasHeader   bool
}

func uint8ToBCD(v uint8) byte {
	return ((v / 10) << 4) | (v % 10)
}

func bcdToUint8(b byte) uint8 {
	return (b>>4)*10 + (b & 0x0F)
}

// EncodeCP56Time2a encodes t into 7-byte CP56Time2a (matching YKC V1.6 p.6 & p.28 sample).
func EncodeCP56Time2a(t time.Time) []byte {
	ms := uint16(t.Second()*1000 + t.Nanosecond()/1e6)
	yr := t.Year() - 2000
	if yr < 0 {
		yr = 0
	} else if yr > 99 {
		yr = 99
	}
	b := make([]byte, 7)
	binary.LittleEndian.PutUint16(b[0:2], ms)
	b[2] = byte(t.Minute() & 0x3F)
	b[3] = byte(t.Hour() & 0x1F)
	b[4] = byte(t.Day() & 0x1F)
	b[5] = byte(int(t.Month()) & 0x0F)
	b[6] = byte(yr & 0x7F)
	return b
}

func DecodeCP56Time2a(b []byte) string {
	if len(b) < 7 {
		return ""
	}
	ms := binary.LittleEndian.Uint16(b[0:2])
	sec := ms / 1000
	min := b[2] & 0x3F
	hour := b[3] & 0x1F
	day := b[4] & 0x1F
	mon := b[5] & 0x0F
	yr := int(b[6] & 0x7F)
	return fmt.Sprintf("20%02d-%02d-%02d %02d:%02d:%02d", yr, mon, day, hour, min, sec)
}

func putUint40LE(dst []byte, v uint64) {
	dst[0] = byte(v)
	dst[1] = byte(v >> 8)
	dst[2] = byte(v >> 16)
	dst[3] = byte(v >> 24)
	dst[4] = byte(v >> 32)
}

// EncodeFrameChecked builds a YKC frame using CRC-16/MODBUS (Little-Endian)
// per YKC V1.6 Appendix 13.2 ModbusCRC (verified against sample 0x02 DA 4C & 0x06 8E 2F).
func EncodeFrameChecked(seq uint16, frameType byte, body []byte) ([]byte, error) {
	if len(body) > MaxBodyLen {
		return nil, fmt.Errorf("YKC 消息体长度 %d 超出上限 %d 字节", len(body), MaxBodyLen)
	}
	payload := make([]byte, 4+len(body))
	binary.LittleEndian.PutUint16(payload[0:2], seq)
	payload[2] = 0x00 // unencrypted
	payload[3] = frameType
	copy(payload[4:], body)
	crc := core.CRC16Modbus(payload)
	out := make([]byte, 0, 2+len(payload)+2)
	out = append(out, 0x68, byte(len(payload)))
	out = append(out, payload...)
	out = append(out, byte(crc&0xFF), byte(crc>>8))
	return out, nil
}

func EncodeFrame(seq uint16, frameType byte, body []byte) []byte {
	out, err := EncodeFrameChecked(seq, frameType, body)
	if err != nil {
		return nil
	}
	return out
}

func DecodeFrame(raw []byte) (Frame, error) {
	f := Frame{Raw: raw}
	if len(raw) < 8 || raw[0] != 0x68 {
		return f, errors.New("YKC 帧头错误或长度不足 8B")
	}
	dlen := int(raw[1])
	if dlen < MinPayloadLen || dlen > MaxPayloadLen || len(raw) != dlen+4 {
		return f, fmt.Errorf("YKC 长度不匹配: Len=%d 实际=%d", dlen, len(raw)-4)
	}
	payload := raw[2 : 2+dlen]
	gotCRC := binary.LittleEndian.Uint16(raw[2+dlen:])
	wantCRC := core.CRC16Modbus(payload)
	f.Seq = binary.LittleEndian.Uint16(payload[0:2])
	f.Encrypt = payload[2]
	f.Type = payload[3]
	f.Body = append([]byte(nil), payload[4:]...)
	f.CRCGot = gotCRC
	f.CRCExpected = wantCRC
	f.CRCValid = (gotCRC == wantCRC)
	f.HasHeader = true
	if !f.CRCValid {
		return f, fmt.Errorf("CRC16-Modbus 校验失败: 收到=%02X %02X 期望=%02X %02X",
			byte(gotCRC&0xFF), byte(gotCRC>>8), byte(wantCRC&0xFF), byte(wantCRC>>8))
	}
	return f, nil
}

func ReadFrame(r io.Reader) ([]byte, error) {
	var h [2]byte
	for {
		if _, err := io.ReadFull(r, h[:1]); err != nil {
			return nil, err
		}
		if h[0] == 0x68 {
			break
		}
	}
	if _, err := io.ReadFull(r, h[1:2]); err != nil {
		return nil, err
	}
	dlen := int(h[1])
	if dlen < MinPayloadLen || dlen > MaxPayloadLen {
		return nil, fmt.Errorf("YKC 非法长度字节: %d (合法范围 %d..%d)", dlen, MinPayloadLen, MaxPayloadLen)
	}
	rest := make([]byte, dlen+2)
	if _, err := io.ReadFull(r, rest); err != nil {
		return nil, err
	}
	return append(h[:], rest...), nil
}

// BuildLoginBody builds the 30-byte YKC 0x01 login request payload (V1.6 p.12-13).
func BuildLoginBody(pileNo string, pileType, gunCnt, protoVer byte, fwVer string, netType byte, sim string, carrier byte) []byte {
	b := make([]byte, 30)
	copy(b[0:7], core.EncodeBCDDigits(pileNo, 7, false))
	b[7] = pileType
	b[8] = gunCnt
	b[9] = protoVer
	copy(b[10:18], []byte(fwVer))
	b[18] = netType
	copy(b[19:29], core.EncodeBCDDigits(sim, 10, false))
	b[29] = carrier
	return b
}

// BuildBillingModelAck builds the 90-byte YKC 0x0A billing model payload (V1.6 p.15).
func BuildBillingModelAck(pileNo string) []byte {
	b := make([]byte, 90)
	copy(b[0:7], core.EncodeBCDDigits(pileNo, 7, false))
	b[7], b[8] = 0x01, 0x00 // 固定计费模型编号 01 00
	rates := [8]uint32{
		120000, 40000, // 尖电费 / 尖服务费 (5 decimals)
		100000, 40000, // 峰电费 / 峰服务费
		80000, 40000, // 平电费 / 平服务费
		40000, 40000, // 谷电费 / 谷服务费
	}
	for i, r := range rates {
		binary.LittleEndian.PutUint32(b[9+i*4:13+i*4], r)
	}
	b[41] = 0x00 // 计损比例 0
	// 48 half-hour period tariff indices (0=尖 1=峰 2=平 3=谷)
	for i := 0; i < 48; i++ {
		switch {
		case i < 14:
			b[42+i] = 3 // 00:00-07:00 谷
		case i < 20:
			b[42+i] = 2 // 07:00-10:00 平
		case i < 24:
			b[42+i] = 1 // 10:00-12:00 峰
		case i < 28:
			b[42+i] = 2 // 12:00-14:00 平
		case i < 36:
			b[42+i] = 0 // 14:00-18:00 尖
		case i < 42:
			b[42+i] = 1 // 18:00-21:00 峰
		default:
			b[42+i] = 3 // 21:00-24:00 谷
		}
	}
	return b
}

// BuildRealtimeBody builds the 60-byte YKC 0x13 realtime monitoring payload (V1.6 p.16-17).
func BuildRealtimeBody(tradeNo, pileNo string, gunNo uint8, status, gunReturn, plugged byte, voltageV, currentA float64, gunTempC int, gunLineCode []byte, soc uint8, maxBatTempC int, chargeMin, remainMin uint16, energyKwh, lossEnergyKwh, amountYuan float64, hwFault uint16) []byte {
	clampTemp := func(t int) byte {
		v := t + 50
		if v < 0 {
			return 0
		}
		if v > 255 {
			return 255
		}
		return byte(v)
	}
	b := make([]byte, 60)
	copy(b[0:16], core.EncodeBCDDigits(tradeNo, 16, false))
	copy(b[16:23], core.EncodeBCDDigits(pileNo, 7, false))
	b[23] = uint8ToBCD(gunNo)
	b[24] = status
	b[25] = gunReturn
	b[26] = plugged
	binary.LittleEndian.PutUint16(b[27:29], uint16(math.Round(voltageV*10)))
	binary.LittleEndian.PutUint16(b[29:31], uint16(math.Round(currentA*10)))
	b[31] = clampTemp(gunTempC)
	if len(gunLineCode) > 0 {
		copy(b[32:40], gunLineCode)
	}
	b[40] = soc
	b[41] = clampTemp(maxBatTempC)
	binary.LittleEndian.PutUint16(b[42:44], chargeMin)
	binary.LittleEndian.PutUint16(b[44:46], remainMin)
	binary.LittleEndian.PutUint32(b[46:50], uint32(math.Round(energyKwh*10000)))
	binary.LittleEndian.PutUint32(b[50:54], uint32(math.Round(lossEnergyKwh*10000)))
	binary.LittleEndian.PutUint32(b[54:58], uint32(math.Round(amountYuan*10000)))
	binary.LittleEndian.PutUint16(b[58:60], hwFault)
	return b
}

// BuildTradeRecordBody builds the 158-byte YKC 0x3B trade record payload (V1.6 p.28-29, Len=0xA2).
func BuildTradeRecordBody(tradeNo, pileNo string, gunNo uint8, startTime, endTime time.Time, totalEnergyKwh, totalAmtYuan float64, vin string, tradeType, stopReason byte, cardNoHex string) []byte {
	b := make([]byte, 158)
	copy(b[0:16], core.EncodeBCDDigits(tradeNo, 16, false))
	copy(b[16:23], core.EncodeBCDDigits(pileNo, 7, false))
	b[23] = uint8ToBCD(gunNo)
	copy(b[24:31], EncodeCP56Time2a(startTime))
	copy(b[31:38], EncodeCP56Time2a(endTime))
	// 4 tier blocks (sharp, peak, flat, valley), 16B each: price(5 dec), energy(4 dec), lossEnergy(4 dec), amt(4 dec)
	tierPrices := [4]uint32{160000, 140000, 120000, 80000}
	for i, p := range tierPrices {
		off := 38 + i*16
		binary.LittleEndian.PutUint32(b[off:off+4], p)
	}
	eRaw := uint32(math.Round(totalEnergyKwh * 10000))
	aRaw := uint32(math.Round(totalAmtYuan * 10000))
	// Assign flat tier as sample breakdown matching totals
	binary.LittleEndian.PutUint32(b[70+4:70+8], eRaw)
	binary.LittleEndian.PutUint32(b[70+8:70+12], eRaw)
	binary.LittleEndian.PutUint32(b[70+12:70+16], aRaw)

	putUint40LE(b[102:107], 0)
	putUint40LE(b[107:112], uint64(eRaw))
	binary.LittleEndian.PutUint32(b[112:116], eRaw)
	binary.LittleEndian.PutUint32(b[116:120], eRaw)
	binary.LittleEndian.PutUint32(b[120:124], aRaw)
	copy(b[124:141], []byte(vin))
	b[141] = tradeType
	copy(b[142:149], EncodeCP56Time2a(endTime))
	b[149] = stopReason
	copy(b[150:158], core.EncodeBCDDigits(cardNoHex, 8, false))
	return b
}
