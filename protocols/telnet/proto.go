package telnet

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"protosim/core"
)

// RFC 854 Telnet command codes.
const (
	CmdSE   byte = 240
	CmdNOP  byte = 241
	CmdDM   byte = 242
	CmdBRK  byte = 243
	CmdIP   byte = 244
	CmdAO   byte = 245
	CmdAYT  byte = 246
	CmdEC   byte = 247
	CmdEL   byte = 248
	CmdGA   byte = 249
	CmdSB   byte = 250
	CmdWILL byte = 251
	CmdWONT byte = 252
	CmdDO   byte = 253
	CmdDONT byte = 254
	CmdIAC  byte = 255
)

// Telnet option codes (RFC 856/857/858/1073/1091).
const (
	OptBinary   byte = 0
	OptEcho     byte = 1
	OptSGA      byte = 3
	OptStatus   byte = 5
	OptTTYPE    byte = 24
	OptNAWS     byte = 31
	OptLinemode byte = 34
)

// RFC 1091 TERMINAL-TYPE subnegotiation qualifiers.
const (
	TTYPEIs   byte = 0
	TTYPESend byte = 1
)

// EventType identifies a parsed element from a Telnet byte stream.
type EventType int

const (
	EventData EventType = iota
	EventCmd            // 2-byte command: NOP, BRK, IP, AO, AYT, EC, EL, GA, DM
	EventNeg            // 3-byte negotiation: WILL, WONT, DO, DONT + Option
	EventSubneg         // IAC SB Option <unescaped payload> IAC SE
)

// StreamEvent represents one decoded item from Parser.Feed.
type StreamEvent struct {
	Type    EventType
	Cmd     byte
	Option  byte
	Data    []byte
	RawBytes []byte
}

type parseState int

const (
	stData parseState = iota
	stCR
	stIAC
	stNeg
	stSBOpt
	stSBData
	stSBIAC
)

// Parser is a streaming RFC 854/855 byte parser handling fragmented reads,
// IAC IAC escaping, CR NUL stripping, and subnegotiations.
type Parser struct {
	state  parseState
	negCmd byte
	sbOpt  byte
	sbBuf  []byte
	data   []byte
}

// Feed consumes incoming bytes and returns parsed events in stream order.
func (p *Parser) Feed(chunk []byte) []StreamEvent {
	var events []StreamEvent
	flushData := func() {
		if len(p.data) > 0 {
			cp := make([]byte, len(p.data))
			copy(cp, p.data)
			events = append(events, StreamEvent{Type: EventData, Data: cp, RawBytes: cp})
			p.data = p.data[:0]
		}
	}

	for _, b := range chunk {
		switch p.state {
		case stData:
			if b == CmdIAC {
				flushData()
				p.state = stIAC
			} else if b == '\r' {
				p.data = append(p.data, '\r')
				p.state = stCR
			} else {
				p.data = append(p.data, b)
			}

		case stCR:
			// Per RFC 854: CR NUL -> standalone CR; CR LF -> newline; otherwise keep byte.
			p.state = stData
			if b == 0x00 {
				continue
			}
			if b == CmdIAC {
				flushData()
				p.state = stIAC
			} else {
				p.data = append(p.data, b)
			}

		case stIAC:
			switch b {
			case CmdIAC:
				p.data = append(p.data, CmdIAC)
				p.state = stData
			case CmdWILL, CmdWONT, CmdDO, CmdDONT:
				p.negCmd = b
				p.state = stNeg
			case CmdSB:
				p.state = stSBOpt
			case CmdSE:
				// Stray SE ignored.
				p.state = stData
			default:
				events = append(events, StreamEvent{
					Type:     EventCmd,
					Cmd:      b,
					RawBytes: []byte{CmdIAC, b},
				})
				p.state = stData
			}

		case stNeg:
			events = append(events, StreamEvent{
				Type:     EventNeg,
				Cmd:      p.negCmd,
				Option:   b,
				RawBytes: []byte{CmdIAC, p.negCmd, b},
			})
			p.state = stData

		case stSBOpt:
			p.sbOpt = b
			p.sbBuf = p.sbBuf[:0]
			p.state = stSBData

		case stSBData:
			if b == CmdIAC {
				p.state = stSBIAC
			} else {
				if len(p.sbBuf) < 4096 {
					p.sbBuf = append(p.sbBuf, b)
				}
			}

		case stSBIAC:
			switch b {
			case CmdIAC:
				// Escaped 0xFF inside subnegotiation payload (e.g. NAWS 255).
				if len(p.sbBuf) < 4096 {
					p.sbBuf = append(p.sbBuf, CmdIAC)
				}
				p.state = stSBData
			case CmdSE:
				payload := make([]byte, len(p.sbBuf))
				copy(payload, p.sbBuf)
				raw := make([]byte, 0, len(payload)+5)
				raw = append(raw, CmdIAC, CmdSB, p.sbOpt)
				raw = append(raw, EscapeIAC(payload)...)
				raw = append(raw, CmdIAC, CmdSE)
				events = append(events, StreamEvent{
					Type:     EventSubneg,
					Option:   p.sbOpt,
					Data:     payload,
					RawBytes: raw,
				})
				p.sbBuf = p.sbBuf[:0]
				p.state = stData
			default:
				// Non-SE after IAC inside SB aborts subnegotiation gracefully.
				p.sbBuf = p.sbBuf[:0]
				p.state = stData
			}
		}
	}
	flushData()
	return events
}

// EscapeIAC doubles 0xFF bytes per RFC 854.
func EscapeIAC(src []byte) []byte {
	var out []byte
	for _, b := range src {
		out = append(out, b)
		if b == CmdIAC {
			out = append(out, CmdIAC)
		}
	}
	return out
}

func EncodeCmd(cmd byte) []byte {
	return []byte{CmdIAC, cmd}
}

func EncodeNeg(cmd, opt byte) []byte {
	return []byte{CmdIAC, cmd, opt}
}

func EncodeSubneg(opt byte, payload []byte) []byte {
	out := make([]byte, 0, len(payload)+5)
	out = append(out, CmdIAC, CmdSB, opt)
	out = append(out, EscapeIAC(payload)...)
	out = append(out, CmdIAC, CmdSE)
	return out
}

// EncodeNAWS builds RFC 1073 IAC SB NAWS <W_hi> <W_lo> <H_hi> <H_lo> IAC SE (with IAC doubling).
func EncodeNAWS(cols, rows uint16) []byte {
	var b [4]byte
	binary.BigEndian.PutUint16(b[0:2], cols)
	binary.BigEndian.PutUint16(b[2:4], rows)
	return EncodeSubneg(OptNAWS, b[:])
}

func DecodeNAWS(payload []byte) (cols, rows uint16, err error) {
	if len(payload) < 4 {
		return 0, 0, errors.New(core.Tr("NAWS 子协商载荷不足 4 字节", "NAWS subnegotiation payload shorter than 4 bytes"))
	}
	return binary.BigEndian.Uint16(payload[0:2]), binary.BigEndian.Uint16(payload[2:4]), nil
}

func EncodeTTYPESend() []byte {
	return EncodeSubneg(OptTTYPE, []byte{TTYPESend})
}

func EncodeTTYPEIs(termType string) []byte {
	s := strings.TrimSpace(termType)
	if len(s) > 40 {
		s = s[:40]
	}
	payload := make([]byte, 1+len(s))
	payload[0] = TTYPEIs
	copy(payload[1:], []byte(s))
	return EncodeSubneg(OptTTYPE, payload)
}

func DecodeTTYPE(payload []byte) (qualifier byte, name string, err error) {
	if len(payload) < 1 {
		return 0, "", errors.New(core.Tr("TTYPE 子协商载荷为空", "TTYPE subnegotiation payload is empty"))
	}
	return payload[0], string(payload[1:]), nil
}

// ToNVTBytes converts LF to CRLF, standalone CR to CR NUL, and escapes IAC (0xFF).
func ToNVTBytes(s string) []byte {
	var out []byte
	for i := 0; i < len(s); i++ {
		b := s[i]
		switch b {
		case '\n':
			if i == 0 || s[i-1] != '\r' {
				out = append(out, '\r', '\n')
			} else {
				out = append(out, '\n')
			}
		case '\r':
			out = append(out, '\r')
			if i+1 >= len(s) || s[i+1] != '\n' {
				out = append(out, 0x00)
			}
		case CmdIAC:
			out = append(out, CmdIAC, CmdIAC)
		default:
			out = append(out, b)
		}
	}
	return out
}

// FormatHex returns space-separated uppercase hex capped at 256 bytes.
func FormatHex(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	if len(b) > 256 {
		b = b[:256]
	}
	s := strings.ToUpper(hex.EncodeToString(b))
	var out strings.Builder
	for i := 0; i < len(s); i += 2 {
		if i > 0 {
			out.WriteByte(' ')
		}
		out.WriteString(s[i : i+2])
	}
	return out.String()
}

func ParseHex(s string) ([]byte, error) {
	cleaned := strings.NewReplacer(" ", "", "\t", "", "\r", "", "\n", "", "0x", "", "0X", "", ",", "", "-", "").Replace(s)
	if len(cleaned) == 0 {
		return nil, nil
	}
	if len(cleaned)%2 != 0 {
		return nil, errors.New(core.Tr("十六进制字符串长度必须为偶数", "Hex string length must be even"))
	}
	return hex.DecodeString(cleaned)
}

func CmdName(c byte) string {
	switch c {
	case CmdSE:
		return "SE"
	case CmdNOP:
		return "NOP"
	case CmdDM:
		return "DM"
	case CmdBRK:
		return "BRK"
	case CmdIP:
		return "IP"
	case CmdAO:
		return "AO"
	case CmdAYT:
		return "AYT"
	case CmdEC:
		return "EC"
	case CmdEL:
		return "EL"
	case CmdGA:
		return "GA"
	case CmdSB:
		return "SB"
	case CmdWILL:
		return "WILL"
	case CmdWONT:
		return "WONT"
	case CmdDO:
		return "DO"
	case CmdDONT:
		return "DONT"
	case CmdIAC:
		return "IAC"
	default:
		return fmt.Sprintf("CMD_%d", c)
	}
}

func OptName(opt byte) string {
	switch opt {
	case OptBinary:
		return "BINARY"
	case OptEcho:
		return "ECHO"
	case OptSGA:
		return "SGA"
	case OptStatus:
		return "STATUS"
	case OptTTYPE:
		return "TTYPE"
	case OptNAWS:
		return "NAWS"
	case OptLinemode:
		return "LINEMODE"
	default:
		return fmt.Sprintf("OPT_%d", opt)
	}
}

// SanitizePrintable renders control bytes safely for FrameLog summaries.
func SanitizePrintable(b []byte) string {
	var out strings.Builder
	for _, c := range b {
		switch {
		case c == '\r':
			out.WriteString(`\r`)
		case c == '\n':
			out.WriteString(`\n`)
		case c == '\t':
			out.WriteString(`\t`)
		case c >= 32 && c <= 126:
			out.WriteByte(c)
		case c >= 0x80:
			out.WriteByte(c)
		default:
			fmt.Fprintf(&out, `<0x%02X>`, c)
		}
	}
	return out.String()
}
