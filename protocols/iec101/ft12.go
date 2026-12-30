// Package iec101 implements the IEC 60870-5-101 serial telecontrol protocol
// (FT 1.2 link layer in both unbalanced and balanced modes, plus full ASDU
// application layer reusing protosim/protocols/iec104).
// Reference: mz-automation/lib60870 & FreyrSCADA IEC 60870-5-101 Interoperability.
package iec101

import (
	"errors"
	"fmt"

	"protosim/core"
)

const (
	ProtocolID           = "iec101"
	ServerConfigFileName = "iec101-server.json"
	DefaultFilesDirName  = "iec101-files"

	FT12SingleCharACK byte = 0xE5
	FT12FixedStart    byte = 0x10
	FT12VarStart      byte = 0x68
	FT12End           byte = 0x16

	CtrlDIR    byte = 0x80 // Balanced only: 1=controlling->controlled, 0=controlled->controlling
	CtrlPRM    byte = 0x40 // 1=Primary->Secondary, 0=Secondary->Primary
	CtrlFCB    byte = 0x20 // PRM=1: Frame Count Bit
	CtrlACD    byte = 0x20 // PRM=0: Access Demand (Class 1 data waiting)
	CtrlFCV    byte = 0x10 // PRM=1: Frame Count Valid
	CtrlDFC    byte = 0x10 // PRM=0: Data Flow Control (busy)
	CtrlFCMask byte = 0x0F

	// Primary -> Secondary function codes (lib60870 link_layer_private.h)
	FCResetRemoteLink   byte = 0
	FCResetUserProcess  byte = 1
	FCTestLink          byte = 2
	FCUserDataConfirmed byte = 3
	FCUserDataNoReply   byte = 4
	FCResetFCB          byte = 7
	FCRequestAccessDem  byte = 8
	FCRequestLinkStatus byte = 9
	FCRequestClass1     byte = 10
	FCRequestClass2     byte = 11

	// Secondary -> Primary function codes
	FCACK            byte = 0
	FCNACK           byte = 1
	FCRespUserData   byte = 8
	FCRespNoData     byte = 9
	FCStatusOfLink   byte = 11
	FCNotFunctioning byte = 14
	FCNotImplemented byte = 15

	LinkModeUnbalanced = "unbalanced"
	LinkModeBalanced   = "balanced"
)

type FT12Kind uint8

const (
	FT12KindSingleChar FT12Kind = iota + 1
	FT12KindFixed
	FT12KindVariable
)

// FT12Frame represents one decoded or outgoing IEC 60870-5-1 FT 1.2 frame.
type FT12Frame struct {
	Kind        FT12Kind
	Control     byte
	DIR         bool
	PRM         bool
	FCBOrACD    bool
	FCVOrDFC    bool
	FC          byte
	LinkAddr    uint16
	LinkAddrLen int
	ASDU        []byte
	Checksum    byte
	Raw         []byte
}

func normalizeLinkAddrLen(mode string, addrLen int) int {
	if addrLen < 0 {
		addrLen = 1
	}
	if addrLen > 2 {
		addrLen = 2
	}
	if mode != LinkModeBalanced && addrLen == 0 {
		return 1 // Unbalanced requires 1 or 2 byte link address per IEC 60870-5-101
	}
	return addrLen
}

func BroadcastLinkAddr(addrLen int) uint16 {
	switch addrLen {
	case 1:
		return 0xFF
	case 2:
		return 0xFFFF
	default:
		return 0
	}
}

func IsBroadcastLinkAddr(addr uint16, addrLen int) bool {
	if addrLen == 1 {
		return addr == 0xFF
	}
	if addrLen == 2 {
		return addr == 0xFFFF
	}
	return false
}

func MakeCtrlPrimary(dir, fcb, fcv bool, fc byte) byte {
	c := (fc & CtrlFCMask) | CtrlPRM
	if dir {
		c |= CtrlDIR
	}
	if fcb {
		c |= CtrlFCB
	}
	if fcv {
		c |= CtrlFCV
	}
	return c
}

func MakeCtrlSecondary(dir, acd, dfc bool, fc byte) byte {
	c := fc & CtrlFCMask
	if dir {
		c |= CtrlDIR
	}
	if acd {
		c |= CtrlACD
	}
	if dfc {
		c |= CtrlDFC
	}
	return c
}

func LinkFCName(prm bool, fc byte) string {
	if prm {
		switch fc {
		case FCResetRemoteLink:
			return core.Tr("复位远方链路 (FC=0)", "Reset remote link (FC=0)")
		case FCResetUserProcess:
			return core.Tr("复位用户进程 (FC=1)", "Reset user process (FC=1)")
		case FCTestLink:
			return core.Tr("测试链路 (FC=2)", "Test link (FC=2)")
		case FCUserDataConfirmed:
			return core.Tr("发送/确认用户数据 (FC=3)", "Send/confirm user data (FC=3)")
		case FCUserDataNoReply:
			return core.Tr("发送/无回答用户数据 (FC=4)", "Send/no-reply user data (FC=4)")
		case FCResetFCB:
			return core.Tr("复位FCB (FC=7)", "Reset FCB (FC=7)")
		case FCRequestAccessDem:
			return core.Tr("请求访问需求 (FC=8)", "Request access demand (FC=8)")
		case FCRequestLinkStatus:
			return core.Tr("请求链路状态 (FC=9)", "Request link status (FC=9)")
		case FCRequestClass1:
			return core.Tr("召唤1级用户数据 (FC=10)", "Request Class 1 data (FC=10)")
		case FCRequestClass2:
			return core.Tr("召唤2级用户数据 (FC=11)", "Request Class 2 data (FC=11)")
		default:
			return fmt.Sprintf(core.Tr("主站FC=%d", "Master FC=%d"), fc)
		}
	}
	switch fc {
	case FCACK:
		return core.Tr("肯定认可 ACK (FC=0)", "Positive ACK (FC=0)")
	case FCNACK:
		return core.Tr("否定认可/忙 NACK (FC=1)", "NACK/busy (FC=1)")
	case FCRespUserData:
		return core.Tr("响应用户数据 (FC=8)", "Respond user data (FC=8)")
	case FCRespNoData:
		return core.Tr("无所请求数据 (FC=9)", "No requested data (FC=9)")
	case FCStatusOfLink:
		return core.Tr("链路状态 (FC=11)", "Link status (FC=11)")
	case FCNotFunctioning:
		return core.Tr("链路服务未工作 (FC=14)", "Link service not functioning (FC=14)")
	case FCNotImplemented:
		return core.Tr("链路服务未实现 (FC=15)", "Link service not implemented (FC=15)")
	default:
		return fmt.Sprintf(core.Tr("从站FC=%d", "Slave FC=%d"), fc)
	}
}

func ft12Checksum(data []byte) byte {
	var sum byte
	for _, b := range data {
		sum += b
	}
	return sum
}

func EncodeSingleCharACK() []byte {
	return []byte{FT12SingleCharACK}
}

func EncodeFixedFrame(ctrl byte, addr uint16, addrLen int) ([]byte, error) {
	if addrLen < 0 || addrLen > 2 {
		return nil, fmt.Errorf(core.Tr("无效链路地址长度: %d", "Invalid link address length: %d"), addrLen)
	}
	out := make([]byte, 0, 4+addrLen)
	out = append(out, FT12FixedStart, ctrl)
	if addrLen >= 1 {
		out = append(out, byte(addr&0xFF))
	}
	if addrLen >= 2 {
		out = append(out, byte((addr>>8)&0xFF))
	}
	cs := ft12Checksum(out[1:])
	out = append(out, cs, FT12End)
	return out, nil
}

func EncodeVarFrame(ctrl byte, addr uint16, addrLen int, asdu []byte) ([]byte, error) {
	if addrLen < 0 || addrLen > 2 {
		return nil, fmt.Errorf(core.Tr("无效链路地址长度: %d", "Invalid link address length: %d"), addrLen)
	}
	l := 1 + addrLen + len(asdu)
	if l > 255 {
		return nil, fmt.Errorf(core.Tr("FT1.2 可变帧长度 L=%d 超过上限 255", "FT1.2 variable frame length L=%d exceeds 255"), l)
	}
	out := make([]byte, 0, l+6)
	out = append(out, FT12VarStart, byte(l), byte(l), FT12VarStart, ctrl)
	if addrLen >= 1 {
		out = append(out, byte(addr&0xFF))
	}
	if addrLen >= 2 {
		out = append(out, byte((addr>>8)&0xFF))
	}
	out = append(out, asdu...)
	cs := ft12Checksum(out[4:])
	out = append(out, cs, FT12End)
	return out, nil
}

func DecodeFT12Frame(raw []byte, addrLen int) (FT12Frame, error) {
	if len(raw) == 0 {
		return FT12Frame{}, errors.New(core.Tr("空 FT1.2 帧", "Empty FT1.2 frame"))
	}
	if addrLen < 0 || addrLen > 2 {
		return FT12Frame{}, fmt.Errorf(core.Tr("无效链路地址长度: %d", "Invalid link address length: %d"), addrLen)
	}
	switch raw[0] {
	case FT12SingleCharACK:
		if len(raw) != 1 {
			return FT12Frame{Raw: raw}, fmt.Errorf(core.Tr("单字符确认帧长度异常: %d", "Invalid single-char ACK length: %d"), len(raw))
		}
		return FT12Frame{
			Kind: FT12KindSingleChar,
			PRM:  false,
			FC:   FCACK,
			Raw:  append([]byte(nil), raw...),
		}, nil

	case FT12FixedStart:
		want := 4 + addrLen
		if len(raw) != want {
			return FT12Frame{Raw: raw}, fmt.Errorf(core.Tr("固定帧长度错误: got %d, want %d", "Invalid fixed frame length: got %d, want %d"), len(raw), want)
		}
		if raw[want-1] != FT12End {
			return FT12Frame{Raw: raw}, fmt.Errorf(core.Tr("固定帧结束符错误: 0x%02X", "Invalid fixed frame end byte: 0x%02X"), raw[want-1])
		}
		csWant := ft12Checksum(raw[1 : want-2])
		if raw[want-2] != csWant {
			return FT12Frame{Raw: raw}, fmt.Errorf(core.Tr("CS 校验错: got 0x%02X, want 0x%02X", "Checksum mismatch: got 0x%02X, want 0x%02X"), raw[want-2], csWant)
		}
		c := raw[1]
		var addr uint16
		if addrLen >= 1 {
			addr = uint16(raw[2])
		}
		if addrLen >= 2 {
			addr |= uint16(raw[3]) << 8
		}
		return FT12Frame{
			Kind:        FT12KindFixed,
			Control:     c,
			DIR:         (c & CtrlDIR) != 0,
			PRM:         (c & CtrlPRM) != 0,
			FCBOrACD:    (c & CtrlFCB) != 0,
			FCVOrDFC:    (c & CtrlFCV) != 0,
			FC:          c & CtrlFCMask,
			LinkAddr:    addr,
			LinkAddrLen: addrLen,
			Checksum:    raw[want-2],
			Raw:         append([]byte(nil), raw...),
		}, nil

	case FT12VarStart:
		if len(raw) < 6 {
			return FT12Frame{Raw: raw}, fmt.Errorf(core.Tr("可变帧过短: %d", "Variable frame too short: %d"), len(raw))
		}
		if raw[1] != raw[2] || raw[3] != FT12VarStart {
			return FT12Frame{Raw: raw}, fmt.Errorf(core.Tr("可变帧头校验失败: L1=%d L2=%d start2=0x%02X", "Variable frame header mismatch: L1=%d L2=%d start2=0x%02X"), raw[1], raw[2], raw[3])
		}
		l := int(raw[1])
		want := l + 6
		if len(raw) != want {
			return FT12Frame{Raw: raw}, fmt.Errorf(core.Tr("可变帧长度不匹配: got %d, want %d", "Variable frame length mismatch: got %d, want %d"), len(raw), want)
		}
		if l < 1+addrLen {
			return FT12Frame{Raw: raw}, fmt.Errorf(core.Tr("可变帧 L=%d 小于控制域+地址(%d)", "Variable frame L=%d smaller than ctrl+addr (%d)"), l, 1+addrLen)
		}
		if raw[want-1] != FT12End {
			return FT12Frame{Raw: raw}, fmt.Errorf(core.Tr("可变帧结束符错误: 0x%02X", "Invalid variable frame end byte: 0x%02X"), raw[want-1])
		}
		csWant := ft12Checksum(raw[4 : 4+l])
		if raw[want-2] != csWant {
			return FT12Frame{Raw: raw}, fmt.Errorf(core.Tr("CS 校验错: got 0x%02X, want 0x%02X", "Checksum mismatch: got 0x%02X, want 0x%02X"), raw[want-2], csWant)
		}
		c := raw[4]
		var addr uint16
		if addrLen >= 1 {
			addr = uint16(raw[5])
		}
		if addrLen >= 2 {
			addr |= uint16(raw[6]) << 8
		}
		asdu := append([]byte(nil), raw[5+addrLen:4+l]...)
		return FT12Frame{
			Kind:        FT12KindVariable,
			Control:     c,
			DIR:         (c & CtrlDIR) != 0,
			PRM:         (c & CtrlPRM) != 0,
			FCBOrACD:    (c & CtrlFCB) != 0,
			FCVOrDFC:    (c & CtrlFCV) != 0,
			FC:          c & CtrlFCMask,
			LinkAddr:    addr,
			LinkAddrLen: addrLen,
			ASDU:        asdu,
			Checksum:    raw[want-2],
			Raw:         append([]byte(nil), raw...),
		}, nil

	default:
		return FT12Frame{Raw: raw}, fmt.Errorf(core.Tr("未知 FT1.2 起始字节: 0x%02X", "Unknown FT1.2 start byte: 0x%02X"), raw[0])
	}
}

// BadFT12Frame carries raw bytes that failed FT 1.2 framing/checksum validation.
type BadFT12Frame struct {
	Raw []byte
	Err string
}

// FT12StreamParser extracts complete FT 1.2 frames from an arbitrary serial byte stream.
type FT12StreamParser struct {
	buf     []byte
	addrLen int
}

func NewFT12StreamParser(addrLen int) *FT12StreamParser {
	return &FT12StreamParser{addrLen: addrLen}
}

func (p *FT12StreamParser) SetAddrLen(addrLen int) {
	p.addrLen = addrLen
}

func (p *FT12StreamParser) Reset() {
	p.buf = p.buf[:0]
}

// Feed appends received bytes and emits all valid frames plus rejected segments.
func (p *FT12StreamParser) Feed(chunk []byte) (frames []FT12Frame, bad []BadFT12Frame) {
	p.buf = append(p.buf, chunk...)
	for len(p.buf) > 0 {
		switch p.buf[0] {
		case FT12SingleCharACK:
			f := FT12Frame{
				Kind: FT12KindSingleChar,
				PRM:  false,
				FC:   FCACK,
				Raw:  []byte{FT12SingleCharACK},
			}
			frames = append(frames, f)
			p.buf = p.buf[1:]

		case FT12FixedStart:
			need := 4 + p.addrLen
			if len(p.buf) < need {
				return frames, bad
			}
			raw := append([]byte(nil), p.buf[:need]...)
			f, err := DecodeFT12Frame(raw, p.addrLen)
			if err != nil {
				bad = append(bad, BadFT12Frame{Raw: raw, Err: err.Error()})
				// Shift by 1 to resynchronize if a real frame starts inside
				p.buf = p.buf[1:]
				continue
			}
			frames = append(frames, f)
			p.buf = p.buf[need:]

		case FT12VarStart:
			if len(p.buf) < 4 {
				return frames, bad
			}
			if p.buf[1] != p.buf[2] || p.buf[3] != FT12VarStart {
				bad = append(bad, BadFT12Frame{Raw: []byte{p.buf[0]}, Err: core.Tr("FT1.2 可变帧头同步失败", "FT1.2 variable frame header sync failed")})
				p.buf = p.buf[1:]
				continue
			}
			l := int(p.buf[1])
			need := l + 6
			if l < 1+p.addrLen {
				bad = append(bad, BadFT12Frame{Raw: append([]byte(nil), p.buf[:4]...), Err: fmt.Sprintf(core.Tr("可变帧 L=%d 非法", "Invalid variable frame L=%d"), l)})
				p.buf = p.buf[1:]
				continue
			}
			if len(p.buf) < need {
				return frames, bad
			}
			raw := append([]byte(nil), p.buf[:need]...)
			f, err := DecodeFT12Frame(raw, p.addrLen)
			if err != nil {
				bad = append(bad, BadFT12Frame{Raw: raw, Err: err.Error()})
				p.buf = p.buf[1:]
				continue
			}
			frames = append(frames, f)
			p.buf = p.buf[need:]

		default:
			// Discard leading noise byte(s) up to next possible start byte
			idx := 1
			for idx < len(p.buf) && p.buf[idx] != FT12SingleCharACK && p.buf[idx] != FT12FixedStart && p.buf[idx] != FT12VarStart {
				idx++
			}
			bad = append(bad, BadFT12Frame{Raw: append([]byte(nil), p.buf[:idx]...), Err: fmt.Sprintf(core.Tr("丢弃非 FT1.2 同步字节 (%dB)", "Discarded non-FT1.2 sync bytes (%dB)"), idx)})
			p.buf = p.buf[idx:]
		}
	}
	if len(p.buf) > 1024 {
		p.buf = p.buf[:0]
	}
	return frames, bad
}
