// Package tftp implements TFTP (RFC 1350) with Option Extension (RFC 2347),
// Blocksize (RFC 2348), Timeout & Transfer Size (RFC 2349), and Windowsize (RFC 7440).
package tftp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"protosim/core"
)

const (
	ProtocolID           = "tftp"
	DefaultPort          = 69
	DefaultBlkSize       = 512
	MinBlkSize           = 8
	MaxBlkSize           = 65464 // RFC 2348
	MinTimeoutSec        = 1
	MaxTimeoutSec        = 255 // RFC 2349
	MinWindowSize        = 1
	MaxWindowSize        = 65535 // RFC 7440
	MaxRequestPacketSize = 512   // RFC 2347
	ServerConfigFileName = "tftp-server.json"
	DefaultFilesDirName  = "tftp-files"

	// TFTP opcodes (RFC 1350 + RFC 2347)
	OpRRQ   uint16 = 1
	OpWRQ   uint16 = 2
	OpDATA  uint16 = 3
	OpACK   uint16 = 4
	OpERROR uint16 = 5
	OpOACK  uint16 = 6

	// TFTP error codes (RFC 1350 + RFC 2347)
	ErrNotDefined       uint16 = 0
	ErrFileNotFound     uint16 = 1
	ErrAccessViolation  uint16 = 2
	ErrDiskFull         uint16 = 3
	ErrIllegalOperation uint16 = 4
	ErrUnknownTID       uint16 = 5
	ErrFileExists       uint16 = 6
	ErrNoSuchUser       uint16 = 7
	ErrOptionNegFailed  uint16 = 8

	ModeOctet    = "octet"
	ModeNetASCII = "netascii"
	ModeMail     = "mail"
)

// Option represents one ordered RFC 2347 option key/value pair.
type Option struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// Packet represents any decoded TFTP packet.
type Packet struct {
	Opcode   uint16
	Filename string
	Mode     string
	Options  []Option
	Block    uint16
	Data     []byte
	ErrCode  uint16
	ErrMsg   string
}

func OpcodeName(op uint16) string {
	switch op {
	case OpRRQ:
		return core.Tr("RRQ (读请求)", "RRQ (Read Request)")
	case OpWRQ:
		return core.Tr("WRQ (写请求)", "WRQ (Write Request)")
	case OpDATA:
		return core.Tr("DATA (数据)", "DATA (Data)")
	case OpACK:
		return core.Tr("ACK (确认)", "ACK (Acknowledgment)")
	case OpERROR:
		return core.Tr("ERROR (错误)", "ERROR (Error)")
	case OpOACK:
		return core.Tr("OACK (选项确认)", "OACK (Option Ack)")
	default:
		return fmt.Sprintf("OP_%d", op)
	}
}

func ErrorCodeText(code uint16) string {
	switch code {
	case ErrNotDefined:
		return core.Tr("未定义错误 (0)", "Not defined (0)")
	case ErrFileNotFound:
		return core.Tr("文件不存在 (1)", "File not found (1)")
	case ErrAccessViolation:
		return core.Tr("访问越权 (2)", "Access violation (2)")
	case ErrDiskFull:
		return core.Tr("磁盘已满或超出配额 (3)", "Disk full or allocation exceeded (3)")
	case ErrIllegalOperation:
		return core.Tr("非法 TFTP 操作 (4)", "Illegal TFTP operation (4)")
	case ErrUnknownTID:
		return core.Tr("未知传输 ID (5)", "Unknown transfer ID (5)")
	case ErrFileExists:
		return core.Tr("文件已存在 (6)", "File already exists (6)")
	case ErrNoSuchUser:
		return core.Tr("无此用户 (7)", "No such user (7)")
	case ErrOptionNegFailed:
		return core.Tr("选项协商失败 (8)", "Option negotiation failed (8)")
	default:
		return fmt.Sprintf(core.Tr("未知错误码 (%d)", "Unknown error code (%d)"), code)
	}
}

func EncodeRequest(op uint16, filename, mode string, opts []Option) ([]byte, error) {
	if op != OpRRQ && op != OpWRQ {
		return nil, fmt.Errorf(core.Tr("无效请求操作码: %d", "Invalid request opcode: %d"), op)
	}
	var buf bytes.Buffer
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], op)
	buf.Write(hdr[:])
	buf.WriteString(filename)
	buf.WriteByte(0)
	buf.WriteString(strings.ToLower(strings.TrimSpace(mode)))
	buf.WriteByte(0)
	for _, o := range opts {
		k := strings.ToLower(strings.TrimSpace(o.Key))
		if k == "" {
			continue
		}
		buf.WriteString(k)
		buf.WriteByte(0)
		buf.WriteString(strings.TrimSpace(o.Value))
		buf.WriteByte(0)
	}
	if buf.Len() > MaxRequestPacketSize {
		return nil, fmt.Errorf(core.Tr("RRQ/WRQ 报文长度 %d 超过 RFC 2347 上限 512 字节", "RRQ/WRQ packet length %d exceeds RFC 2347 limit of 512 bytes"), buf.Len())
	}
	return buf.Bytes(), nil
}

func EncodeDATA(block uint16, data []byte) []byte {
	out := make([]byte, 4+len(data))
	binary.BigEndian.PutUint16(out[0:2], OpDATA)
	binary.BigEndian.PutUint16(out[2:4], block)
	copy(out[4:], data)
	return out
}

func EncodeACK(block uint16) []byte {
	out := make([]byte, 4)
	binary.BigEndian.PutUint16(out[0:2], OpACK)
	binary.BigEndian.PutUint16(out[2:4], block)
	return out
}

func EncodeERROR(code uint16, msg string) []byte {
	out := make([]byte, 0, 5+len(msg))
	var hdr [4]byte
	binary.BigEndian.PutUint16(hdr[0:2], OpERROR)
	binary.BigEndian.PutUint16(hdr[2:4], code)
	out = append(out, hdr[:]...)
	out = append(out, msg...)
	out = append(out, 0)
	return out
}

func EncodeOACK(opts []Option) []byte {
	var buf bytes.Buffer
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], OpOACK)
	buf.Write(hdr[:])
	for _, o := range opts {
		buf.WriteString(o.Key)
		buf.WriteByte(0)
		buf.WriteString(o.Value)
		buf.WriteByte(0)
	}
	return buf.Bytes()
}

func DecodePacket(raw []byte) (Packet, error) {
	if len(raw) < 2 {
		return Packet{}, errors.New(core.Tr("TFTP 报文过短 (<2B)", "TFTP packet too short (<2B)"))
	}
	op := binary.BigEndian.Uint16(raw[0:2])
	p := Packet{Opcode: op}
	switch op {
	case OpRRQ, OpWRQ:
		if len(raw) > MaxRequestPacketSize {
			return p, fmt.Errorf(core.Tr("请求报文长度 %d 超过 RFC 2347 上限 512 字节", "Request packet length %d exceeds RFC 2347 limit of 512 bytes"), len(raw))
		}
		parts := splitNullStrings(raw[2:])
		if len(parts) < 2 {
			return p, errors.New(core.Tr("RRQ/WRQ 缺少以 0 结尾的文件名或模式", "RRQ/WRQ missing NUL-terminated filename or mode"))
		}
		p.Filename = parts[0]
		p.Mode = strings.ToLower(parts[1])
		if len(parts) > 2 {
			if (len(parts)-2)%2 != 0 {
				return p, errors.New(core.Tr("RRQ/WRQ 选项键值不成对", "RRQ/WRQ option key/value pairs are unbalanced"))
			}
			for i := 2; i < len(parts); i += 2 {
				p.Options = append(p.Options, Option{
					Key:   strings.ToLower(parts[i]),
					Value: strings.ToLower(parts[i+1]),
				})
			}
		}
		return p, nil

	case OpDATA:
		if len(raw) < 4 {
			return p, errors.New(core.Tr("DATA 报文过短 (<4B)", "DATA packet too short (<4B)"))
		}
		p.Block = binary.BigEndian.Uint16(raw[2:4])
		p.Data = append([]byte(nil), raw[4:]...)
		return p, nil

	case OpACK:
		if len(raw) != 4 {
			return p, fmt.Errorf(core.Tr("ACK 报文长度错误: %d (应为 4B)", "Invalid ACK packet length: %d (expected 4B)"), len(raw))
		}
		p.Block = binary.BigEndian.Uint16(raw[2:4])
		return p, nil

	case OpERROR:
		if len(raw) < 5 {
			return p, errors.New(core.Tr("ERROR 报文过短 (<5B)", "ERROR packet too short (<5B)"))
		}
		p.ErrCode = binary.BigEndian.Uint16(raw[2:4])
		end := bytes.IndexByte(raw[4:], 0)
		if end >= 0 {
			p.ErrMsg = string(raw[4 : 4+end])
		} else {
			p.ErrMsg = string(raw[4:])
		}
		return p, nil

	case OpOACK:
		parts := splitNullStrings(raw[2:])
		if len(parts)%2 != 0 {
			return p, errors.New(core.Tr("OACK 选项键值不成对", "OACK option key/value pairs are unbalanced"))
		}
		for i := 0; i < len(parts); i += 2 {
			p.Options = append(p.Options, Option{
				Key:   strings.ToLower(parts[i]),
				Value: strings.ToLower(parts[i+1]),
			})
		}
		return p, nil

	default:
		return p, fmt.Errorf(core.Tr("未知 TFTP 操作码: %d", "Unknown TFTP opcode: %d"), op)
	}
}

func splitNullStrings(b []byte) []string {
	var out []string
	start := 0
	for i := 0; i < len(b); i++ {
		if b[i] == 0 {
			out = append(out, string(b[start:i]))
			start = i + 1
		}
	}
	return out
}

// ParseOptionUint validates an integer option within [min, max].
func ParseOptionUint(val string, min, max int64) (int64, error) {
	v, err := strconv.ParseInt(strings.TrimSpace(val), 10, 64)
	if err != nil {
		return 0, fmt.Errorf(core.Tr("非法数值 %q", "Invalid number %q"), val)
	}
	if v < min || v > max {
		return 0, fmt.Errorf(core.Tr("取值 %d 超出范围 [%d, %d]", "Value %d out of range [%d, %d]"), v, min, max)
	}
	return v, nil
}

// EncodeNetASCII converts local bytes to RFC 1350/764 netascii:
// LF -> CRLF, standalone CR -> CR NUL (existing CRLF kept as CRLF).
func EncodeNetASCII(in []byte) []byte {
	var out bytes.Buffer
	out.Grow(len(in) + 16)
	for i := 0; i < len(in); i++ {
		b := in[i]
		switch b {
		case '\n':
			out.Write([]byte{'\r', '\n'})
		case '\r':
			if i+1 < len(in) && in[i+1] == '\n' {
				out.Write([]byte{'\r', '\n'})
				i++
			} else {
				out.Write([]byte{'\r', 0x00})
			}
		default:
			out.WriteByte(b)
		}
	}
	return out.Bytes()
}

// NetASCIIDecoder incrementally decodes RFC 1350/764 netascii across DATA block boundaries.
type NetASCIIDecoder struct {
	pendingCR bool
	buf       bytes.Buffer
}

func (d *NetASCIIDecoder) Write(chunk []byte) {
	for _, b := range chunk {
		if d.pendingCR {
			d.pendingCR = false
			switch b {
			case '\n':
				d.buf.WriteByte('\n')
			case 0x00:
				d.buf.WriteByte('\r')
			case '\r':
				d.buf.WriteByte('\r')
				d.pendingCR = true
			default:
				d.buf.WriteByte('\r')
				d.buf.WriteByte(b)
			}
			continue
		}
		if b == '\r' {
			d.pendingCR = true
		} else {
			d.buf.WriteByte(b)
		}
	}
}

func (d *NetASCIIDecoder) Bytes() []byte {
	if d.pendingCR {
		d.buf.WriteByte('\r')
		d.pendingCR = false
	}
	return d.buf.Bytes()
}
