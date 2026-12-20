package coap

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	DefaultPort          = 5683
	ServerConfigFileName = "coap-server.json"

	// CoAP Message Types (RFC 7252 §3).
	TypeCON byte = 0
	TypeNON byte = 1
	TypeACK byte = 2
	TypeRST byte = 3

	// CoAP Codes (class<<5 | detail).
	CodeEmpty       byte = 0x00
	CodeGET         byte = 0x01
	CodePOST        byte = 0x02
	CodePUT         byte = 0x03
	CodeDELETE      byte = 0x04
	CodeCreated     byte = (2 << 5) | 1  // 2.01
	CodeDeleted     byte = (2 << 5) | 2  // 2.02
	CodeValid       byte = (2 << 5) | 3  // 2.03
	CodeChanged     byte = (2 << 5) | 4  // 2.04
	CodeContent     byte = (2 << 5) | 5  // 2.05
	CodeContinue    byte = (2 << 5) | 31 // 2.31 (RFC 7959)
	CodeBadRequest  byte = (4 << 5) | 0  // 4.00
	CodeBadOption   byte = (4 << 5) | 2  // 4.02
	CodeNotFound    byte = (4 << 5) | 4  // 4.04
	CodeMethodNA    byte = (4 << 5) | 5  // 4.05
	CodeIncomplete  byte = (4 << 5) | 8  // 4.08
	CodeInternalErr byte = (5 << 5) | 0  // 5.00

	// CoAP Option Numbers.
	OptObserve       uint16 = 6
	OptUriPath       uint16 = 11
	OptContentFormat uint16 = 12
	OptMaxAge        uint16 = 14
	OptUriQuery      uint16 = 15
	OptBlock2        uint16 = 23
	OptBlock1        uint16 = 27
	OptSize2         uint16 = 28
	OptSize1         uint16 = 60

	// Content-Format values.
	FormatTextPlain uint16 = 0
	FormatLinkFmt   uint16 = 40
	FormatOctet     uint16 = 42
	FormatJSON      uint16 = 50
)

type ResourceConfig struct {
	Path          string `json:"path"`
	ContentFormat uint16 `json:"contentFormat"`
	Payload       string `json:"payload"`
	Observable    bool   `json:"observable"`
	Writable      bool   `json:"writable"`
}

type ServerConfig struct {
	Host           string           `json:"host"`
	Port           int              `json:"port"`
	DefaultBlockSz int              `json:"defaultBlockSize"` // 16..1024
	Resources      []ResourceConfig `json:"resources"`
}

type ServerFileConfig struct {
	Version int          `json:"version"`
	Server  ServerConfig `json:"server"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:           "0.0.0.0",
		Port:           DefaultPort,
		DefaultBlockSz: 64,
		Resources: []ResourceConfig{
			{Path: "/hello", ContentFormat: FormatTextPlain, Payload: "Hello from ProtoSim CoAP (RFC 7252/7641/7959)", Observable: false, Writable: true},
			{Path: "/sensors/temp", ContentFormat: FormatJSON, Payload: `{"temp":24.6,"unit":"C"}`, Observable: true, Writable: true},
			{Path: "/sensors/status", ContentFormat: FormatTextPlain, Payload: "OK", Observable: true, Writable: true},
			{Path: "/large", ContentFormat: FormatTextPlain, Payload: strings.Repeat("CoAP-RFC7959-BlockWise-Transfer-Payload-Demo-0123456789\n", 8), Observable: false, Writable: true},
		},
	}
}

func (c *ServerConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "0.0.0.0"
	}
	if c.Port < 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	if c.DefaultBlockSz < 16 || c.DefaultBlockSz > 1024 {
		c.DefaultBlockSz = 64
	}
	if c.Resources == nil {
		c.Resources = []ResourceConfig{}
	}
}

func saveServerFileConfig(path string, fc ServerFileConfig) error {
	fc.Server.normalize()
	if fc.Version <= 0 {
		fc.Version = 1
	}
	b, err := json.MarshalIndent(fc, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func loadServerFileConfig(path string) (ServerFileConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ServerFileConfig{}, err
	}
	fc := ServerFileConfig{Version: 1, Server: DefaultServerConfig()}
	var probe struct {
		Server struct {
			Resources json.RawMessage `json:"resources"`
		} `json:"server"`
	}
	_ = json.Unmarshal(raw, &probe)
	if err := json.Unmarshal(raw, &fc); err != nil {
		return ServerFileConfig{}, err
	}
	if len(probe.Server.Resources) > 0 && string(probe.Server.Resources) == "[]" {
		fc.Server.Resources = []ResourceConfig{}
	}
	fc.Server.normalize()
	return fc, nil
}

func FormatHex(b []byte) string {
	if len(b) > 256 {
		b = b[:256]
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

func CodeString(code byte) string {
	switch code {
	case CodeEmpty:
		return "0.00 Empty"
	case CodeGET:
		return "GET"
	case CodePOST:
		return "POST"
	case CodePUT:
		return "PUT"
	case CodeDELETE:
		return "DELETE"
	default:
		return fmt.Sprintf("%d.%02d", code>>5, code&0x1F)
	}
}

func TypeString(t byte) string {
	switch t {
	case TypeCON:
		return "CON"
	case TypeNON:
		return "NON"
	case TypeACK:
		return "ACK"
	case TypeRST:
		return "RST"
	default:
		return "?"
	}
}

type Option struct {
	Number uint16
	Value  []byte
}

type Message struct {
	Type    byte
	Code    byte
	MsgID   uint16
	Token   []byte
	Options []Option
	Payload []byte
}

func (m *Message) AddUintOpt(num uint16, v uint32) {
	var b []byte
	switch {
	case v == 0:
		b = nil
	case v <= 0xFF:
		b = []byte{byte(v)}
	case v <= 0xFFFF:
		b = make([]byte, 2)
		binary.BigEndian.PutUint16(b, uint16(v))
	case v <= 0xFFFFFF:
		b = []byte{byte(v >> 16), byte(v >> 8), byte(v)}
	default:
		b = make([]byte, 4)
		binary.BigEndian.PutUint32(b, v)
	}
	m.Options = append(m.Options, Option{Number: num, Value: b})
}

func (m *Message) GetUintOpt(num uint16) (uint32, bool) {
	for _, o := range m.Options {
		if o.Number == num {
			var v uint32
			for _, b := range o.Value {
				v = (v << 8) | uint32(b)
			}
			return v, true
		}
	}
	return 0, false
}

func (m *Message) SetPath(p string) {
	trimmed := strings.Trim(strings.TrimSpace(p), "/")
	if trimmed == "" {
		return
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg != "" {
			m.Options = append(m.Options, Option{Number: OptUriPath, Value: []byte(seg)})
		}
	}
}

func (m *Message) GetPath() string {
	var parts []string
	for _, o := range m.Options {
		if o.Number == OptUriPath {
			parts = append(parts, string(o.Value))
		}
	}
	if len(parts) == 0 {
		return "/"
	}
	return "/" + strings.Join(parts, "/")
}

func EncodeBlock(num uint32, more bool, szx byte) uint32 {
	var v uint32 = num << 4
	if more {
		v |= 0x08
	}
	v |= uint32(szx & 0x07)
	return v
}

func DecodeBlock(v uint32) (num uint32, more bool, size int, szx byte) {
	szx = byte(v & 0x07)
	if szx > 6 {
		szx = 6
	}
	more = (v & 0x08) != 0
	num = v >> 4
	size = 1 << (szx + 4)
	return
}

func SizeToSZX(sz int) byte {
	for s := byte(0); s <= 6; s++ {
		if 1<<(s+4) >= sz {
			return s
		}
	}
	return 6
}

func EncodeMessage(m Message) ([]byte, error) {
	if len(m.Token) > 8 {
		return nil, errors.New("CoAP Token 长度不得超过 8 字节")
	}
	var buf bytes.Buffer
	buf.WriteByte((1 << 6) | ((m.Type & 0x03) << 4) | byte(len(m.Token)&0x0F))
	buf.WriteByte(m.Code)
	_ = binary.Write(&buf, binary.BigEndian, m.MsgID)
	buf.Write(m.Token)

	opts := append([]Option(nil), m.Options...)
	sort.SliceStable(opts, func(i, j int) bool { return opts[i].Number < opts[j].Number })
	var prev uint16
	for _, o := range opts {
		delta := o.Number - prev
		prev = o.Number
		length := len(o.Value)
		dn, dExt := encodeExt(int(delta))
		ln, lExt := encodeExt(length)
		buf.WriteByte((dn << 4) | ln)
		buf.Write(dExt)
		buf.Write(lExt)
		buf.Write(o.Value)
	}
	if len(m.Payload) > 0 {
		buf.WriteByte(0xFF)
		buf.Write(m.Payload)
	}
	return buf.Bytes(), nil
}

func encodeExt(n int) (byte, []byte) {
	switch {
	case n < 13:
		return byte(n), nil
	case n < 269:
		return 13, []byte{byte(n - 13)}
	default:
		b := make([]byte, 2)
		binary.BigEndian.PutUint16(b, uint16(n-269))
		return 14, b
	}
}

func DecodeMessage(raw []byte) (Message, error) {
	if len(raw) < 4 {
		return Message{}, errors.New("CoAP 报文长度不足 4 字节")
	}
	ver := raw[0] >> 6
	if ver != 1 {
		return Message{}, fmt.Errorf("不支持的 CoAP 版本: %d", ver)
	}
	tkl := int(raw[0] & 0x0F)
	if tkl > 8 || 4+tkl > len(raw) {
		return Message{}, errors.New("CoAP Token 长度非法")
	}
	m := Message{
		Type:  (raw[0] >> 4) & 0x03,
		Code:  raw[1],
		MsgID: binary.BigEndian.Uint16(raw[2:4]),
		Token: append([]byte(nil), raw[4:4+tkl]...),
	}
	off := 4 + tkl
	var curOpt uint16
	for off < len(raw) {
		if raw[off] == 0xFF {
			off++
			if off >= len(raw) {
				return m, errors.New("CoAP 0xFF 后缺少 Payload")
			}
			m.Payload = append([]byte(nil), raw[off:]...)
			break
		}
		hdr := raw[off]
		off++
		dn := int(hdr >> 4)
		ln := int(hdr & 0x0F)
		delta, nOff, err := decodeExt(dn, raw, off)
		if err != nil {
			return m, err
		}
		off = nOff
		ol, nOff, err := decodeExt(ln, raw, off)
		if err != nil {
			return m, err
		}
		off = nOff
		if off+ol > len(raw) {
			return m, errors.New("CoAP Option 越界")
		}
		curOpt += uint16(delta)
		m.Options = append(m.Options, Option{Number: curOpt, Value: append([]byte(nil), raw[off:off+ol]...)})
		off += ol
	}
	return m, nil
}

func decodeExt(nibble int, b []byte, off int) (int, int, error) {
	switch nibble {
	case 13:
		if off+1 > len(b) {
			return 0, off, errors.New("CoAP ext1 截断")
		}
		return int(b[off]) + 13, off + 1, nil
	case 14:
		if off+2 > len(b) {
			return 0, off, errors.New("CoAP ext2 截断")
		}
		return int(binary.BigEndian.Uint16(b[off:off+2])) + 269, off + 2, nil
	case 15:
		return 0, off, errors.New("CoAP Option 非法值 15")
	default:
		return nibble, off, nil
	}
}
