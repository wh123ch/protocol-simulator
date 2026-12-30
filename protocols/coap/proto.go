package coap

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"protosim/core"
)

const (
	DefaultPort          = 5683
	MulticastAddrV4      = "224.0.1.187:5683"
	ServerConfigFileName = "coap-server.json"

	// CoAP Message Types (RFC 7252 §3).
	TypeCON byte = 0
	TypeNON byte = 1
	TypeACK byte = 2
	TypeRST byte = 3

	// CoAP Method & Response Codes (RFC 7252 + RFC 7959 + RFC 8132).
	CodeEmpty           byte = 0x00
	CodeGET             byte = 0x01
	CodePOST            byte = 0x02
	CodePUT             byte = 0x03
	CodeDELETE          byte = 0x04
	CodeFETCH           byte = 0x05 // RFC 8132
	CodePATCH           byte = 0x06 // RFC 8132
	CodeiPATCH          byte = 0x07 // RFC 8132
	CodeCreated         byte = (2 << 5) | 1
	CodeDeleted         byte = (2 << 5) | 2
	CodeValid           byte = (2 << 5) | 3
	CodeChanged         byte = (2 << 5) | 4
	CodeContent         byte = (2 << 5) | 5
	CodeContinue        byte = (2 << 5) | 31 // 2.31 (RFC 7959)
	CodeBadRequest      byte = (4 << 5) | 0
	CodeUnauthorized    byte = (4 << 5) | 1
	CodeBadOption       byte = (4 << 5) | 2
	CodeForbidden       byte = (4 << 5) | 3
	CodeNotFound        byte = (4 << 5) | 4
	CodeMethodNA        byte = (4 << 5) | 5
	CodeNotAcceptable   byte = (4 << 5) | 6
	CodeIncomplete      byte = (4 << 5) | 8  // 4.08 (RFC 7959)
	CodePrecondFailed   byte = (4 << 5) | 12 // 4.12
	CodeEntityTooLarge  byte = (4 << 5) | 13 // 4.13
	CodeUnsupportedCF   byte = (4 << 5) | 15 // 4.15
	CodeInternalErr     byte = (5 << 5) | 0
	CodeNotImplemented  byte = (5 << 5) | 1
	CodeServiceUnavail  byte = (5 << 5) | 3

	// CoAP Option Numbers (RFC 7252 / 7641 / 7959).
	OptIfMatch       uint16 = 1
	OptUriHost       uint16 = 3
	OptETag          uint16 = 4
	OptIfNoneMatch   uint16 = 5
	OptObserve       uint16 = 6
	OptUriPort       uint16 = 7
	OptLocationPath  uint16 = 8
	OptUriPath       uint16 = 11
	OptContentFormat uint16 = 12
	OptMaxAge        uint16 = 14
	OptUriQuery      uint16 = 15
	OptAccept        uint16 = 17
	OptLocationQuery uint16 = 20
	OptBlock2        uint16 = 23
	OptBlock1        uint16 = 27
	OptSize2         uint16 = 28
	OptSize1         uint16 = 60

	// Content-Format values.
	FormatTextPlain  uint16 = 0
	FormatLinkFmt    uint16 = 40
	FormatXML        uint16 = 41
	FormatOctet      uint16 = 42
	FormatJSON       uint16 = 50
	FormatMergePatch uint16 = 52 // application/merge-patch+json (RFC 7396)
	FormatCBOR       uint16 = 60
)

func IsCriticalOption(num uint16) bool { return (num & 1) == 1 }

func IsSupportedOption(num uint16) bool {
	switch num {
	case OptIfMatch, OptUriHost, OptETag, OptIfNoneMatch, OptObserve, OptUriPort,
		OptLocationPath, OptUriPath, OptContentFormat, OptMaxAge, OptUriQuery,
		OptAccept, OptLocationQuery, OptBlock2, OptBlock1, OptSize2, OptSize1:
		return true
	default:
		return false
	}
}

func computeETag(payload []byte) []byte {
	sum := sha256.Sum256(payload)
	return append([]byte(nil), sum[:4]...)
}

type ResourceConfig struct {
	Path            string `json:"path"`
	ContentFormat   uint16 `json:"contentFormat"`
	Payload         string `json:"payload"`
	Observable      bool   `json:"observable"`
	Writable        bool   `json:"writable"`
	MaxAge          uint32 `json:"maxAge"`          // seconds (RFC 7252 §5.10.5, default 60)
	RT              string `json:"rt"`              // RFC 6690 resource type
	Title           string `json:"title"`           // RFC 6690 title
	SeparateDelayMs int    `json:"separateDelayMs"` // >0 triggers RFC 7252 §5.2.2 separate response
}

type ServerConfig struct {
	Host             string           `json:"host"`
	Port             int              `json:"port"`
	Transport        string           `json:"transport"`        // "both" | "udp" | "tcp"
	EnableTCP        bool             `json:"enableTcp"`        // RFC 8323 CoAP over TCP
	EnableMulticast  bool             `json:"enableMulticast"`  // RFC 7252 §8 IPv4 224.0.1.187
	DefaultBlockSz   int              `json:"defaultBlockSize"` // 16..1024
	MaxPayloadSize   int              `json:"maxPayloadSize"`   // 4.13 limit
	AckTimeoutMs     int              `json:"ackTimeoutMs"`     // RFC 7252 §4.8 ACK_TIMEOUT (default 2000)
	MaxRetransmit    int              `json:"maxRetransmit"`    // default 4
	DedupLifetimeSec int              `json:"dedupLifetimeSec"` // EXCHANGE_LIFETIME (default 247)
	NotifyCON        bool             `json:"notifyCon"`        // send Observe notifications as CON
	Resources        []ResourceConfig `json:"resources"`
}

type ServerFileConfig struct {
	Version int          `json:"version"`
	Server  ServerConfig `json:"server"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:             "0.0.0.0",
		Port:             DefaultPort,
		Transport:        "both",
		EnableTCP:        true,
		EnableMulticast:  false,
		DefaultBlockSz:   64,
		MaxPayloadSize:   65536,
		AckTimeoutMs:     2000,
		MaxRetransmit:    4,
		DedupLifetimeSec: 247,
		NotifyCON:        false,
		Resources: []ResourceConfig{
			{Path: "/hello", ContentFormat: FormatTextPlain, Payload: "Hello from ProtoSim CoAP (RFC 7252/7641/7959/8132/8323)", Observable: false, Writable: true, MaxAge: 60, RT: "greeting", Title: "Greeting"},
			{Path: "/sensors/temp", ContentFormat: FormatJSON, Payload: `{"temp":24.6,"unit":"C","ok":true}`, Observable: true, Writable: true, MaxAge: 10, RT: "sensor.temp", Title: "Temperature"},
			{Path: "/sensors/status", ContentFormat: FormatTextPlain, Payload: "OK", Observable: true, Writable: true, MaxAge: 30, RT: "sensor.status", Title: "Status"},
			{Path: "/separate", ContentFormat: FormatTextPlain, Payload: "Async Separate Response (RFC 7252 §5.2.2)", Observable: false, Writable: false, MaxAge: 60, RT: "async.demo", Title: "Separate Demo", SeparateDelayMs: 120},
			{Path: "/readonly", ContentFormat: FormatTextPlain, Payload: "Immutable Resource", Observable: false, Writable: false, MaxAge: 300, RT: "meta.ro", Title: "ReadOnly"},
			{Path: "/large", ContentFormat: FormatTextPlain, Payload: strings.Repeat("CoAP-RFC7959-BlockWise-Transfer-Payload-Demo-0123456789\n", 8), Observable: false, Writable: true, MaxAge: 60, RT: "blob.large", Title: "Large Block2"},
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
	switch strings.ToLower(strings.TrimSpace(c.Transport)) {
	case "tcp":
		c.Transport = "tcp"
		c.EnableTCP = true
	case "udp":
		c.Transport = "udp"
		c.EnableTCP = false
	case "both":
		c.Transport = "both"
		c.EnableTCP = true
	default:
		if c.EnableTCP {
			c.Transport = "both"
		} else {
			c.Transport = "udp"
		}
	}
	if c.DefaultBlockSz < 16 || c.DefaultBlockSz > 1024 {
		c.DefaultBlockSz = 64
	}
	if c.MaxPayloadSize < 64 {
		c.MaxPayloadSize = 65536
	}
	if c.AckTimeoutMs <= 0 {
		c.AckTimeoutMs = 2000
	}
	if c.MaxRetransmit <= 0 {
		c.MaxRetransmit = 4
	}
	if c.DedupLifetimeSec <= 0 {
		c.DedupLifetimeSec = 247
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
	if strings.TrimSpace(string(probe.Server.Resources)) == "[]" {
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
	case CodeFETCH:
		return "FETCH"
	case CodePATCH:
		return "PATCH"
	case CodeiPATCH:
		return "iPATCH"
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

func (m *Message) AddBytesOpt(num uint16, v []byte) {
	m.Options = append(m.Options, Option{Number: num, Value: append([]byte(nil), v...)})
}

func (m *Message) GetAllOpt(num uint16) [][]byte {
	var out [][]byte
	for _, o := range m.Options {
		if o.Number == num {
			out = append(out, o.Value)
		}
	}
	return out
}

func (m *Message) GetBytesOpt(num uint16) ([]byte, bool) {
	for _, o := range m.Options {
		if o.Number == num {
			return o.Value, true
		}
	}
	return nil, false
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
	p = strings.TrimSpace(p)
	if qi := strings.IndexByte(p, '?'); qi >= 0 {
		m.SetQuery(p[qi+1:])
		p = p[:qi]
	}
	trimmed := strings.Trim(p, "/")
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

func (m *Message) SetQuery(q string) {
	q = strings.TrimPrefix(strings.TrimSpace(q), "?")
	if q == "" {
		return
	}
	for _, seg := range strings.Split(q, "&") {
		if seg != "" {
			m.Options = append(m.Options, Option{Number: OptUriQuery, Value: []byte(seg)})
		}
	}
}

func (m *Message) GetQueryValues() url.Values {
	vals := url.Values{}
	for _, o := range m.Options {
		if o.Number != OptUriQuery {
			continue
		}
		kv := strings.SplitN(string(o.Value), "=", 2)
		if len(kv) == 2 {
			vals.Add(kv[0], kv[1])
		} else if len(kv) == 1 && kv[0] != "" {
			vals.Add(kv[0], "")
		}
	}
	return vals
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

func encodeOptionsAndPayload(options []Option, payload []byte) []byte {
	var buf bytes.Buffer
	opts := append([]Option(nil), options...)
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
	if len(payload) > 0 {
		buf.WriteByte(0xFF)
		buf.Write(payload)
	}
	return buf.Bytes()
}

func decodeOptionsAndPayload(raw []byte) ([]Option, []byte, error) {
	var opts []Option
	var payload []byte
	off := 0
	var curOpt uint16
	for off < len(raw) {
		if raw[off] == 0xFF {
			off++
			if off >= len(raw) {
				return opts, nil, errors.New(core.Tr("CoAP 0xFF 后缺少 Payload", "CoAP missing payload after 0xFF marker"))
			}
			payload = append([]byte(nil), raw[off:]...)
			break
		}
		hdr := raw[off]
		off++
		dn := int(hdr >> 4)
		ln := int(hdr & 0x0F)
		delta, nOff, err := decodeExt(dn, raw, off)
		if err != nil {
			return opts, nil, err
		}
		off = nOff
		ol, nOff, err := decodeExt(ln, raw, off)
		if err != nil {
			return opts, nil, err
		}
		off = nOff
		if off+ol > len(raw) {
			return opts, nil, errors.New(core.Tr("CoAP Option 越界", "CoAP option out of bounds"))
		}
		curOpt += uint16(delta)
		opts = append(opts, Option{Number: curOpt, Value: append([]byte(nil), raw[off:off+ol]...)})
		off += ol
	}
	return opts, payload, nil
}

func EncodeMessage(m Message) ([]byte, error) {
	if len(m.Token) > 8 {
		return nil, errors.New(core.Tr("CoAP Token 长度不得超过 8 字节", "CoAP Token length must not exceed 8 bytes"))
	}
	var buf bytes.Buffer
	buf.WriteByte((1 << 6) | ((m.Type & 0x03) << 4) | byte(len(m.Token)&0x0F))
	buf.WriteByte(m.Code)
	_ = binary.Write(&buf, binary.BigEndian, m.MsgID)
	buf.Write(m.Token)
	buf.Write(encodeOptionsAndPayload(m.Options, m.Payload))
	return buf.Bytes(), nil
}

func DecodeMessage(raw []byte) (Message, error) {
	if len(raw) < 4 {
		return Message{}, errors.New(core.Tr("CoAP 报文长度不足 4 字节", "CoAP packet shorter than 4 bytes"))
	}
	ver := raw[0] >> 6
	if ver != 1 {
		return Message{}, fmt.Errorf(core.Tr("不支持的 CoAP 版本: %d", "Unsupported CoAP version: %d"), ver)
	}
	tkl := int(raw[0] & 0x0F)
	if tkl > 8 || 4+tkl > len(raw) {
		return Message{}, errors.New(core.Tr("CoAP Token 长度非法", "Invalid CoAP Token length"))
	}
	opts, payload, err := decodeOptionsAndPayload(raw[4+tkl:])
	m := Message{
		Type:    (raw[0] >> 4) & 0x03,
		Code:    raw[1],
		MsgID:   binary.BigEndian.Uint16(raw[2:4]),
		Token:   append([]byte(nil), raw[4:4+tkl]...),
		Options: opts,
		Payload: payload,
	}
	return m, err
}

// RFC 8323 CoAP over TCP framing (§3.2).
func EncodeTCPMessage(m Message) ([]byte, error) {
	if len(m.Token) > 8 {
		return nil, errors.New(core.Tr("CoAP Token 长度不得超过 8 字节", "CoAP Token length must not exceed 8 bytes"))
	}
	body := encodeOptionsAndPayload(m.Options, m.Payload)
	bl := len(body)
	var hdr bytes.Buffer
	tkl := byte(len(m.Token) & 0x0F)
	switch {
	case bl < 13:
		hdr.WriteByte((byte(bl) << 4) | tkl)
	case bl < 269:
		hdr.WriteByte((13 << 4) | tkl)
		hdr.WriteByte(byte(bl - 13))
	case bl < 65805:
		hdr.WriteByte((14 << 4) | tkl)
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], uint16(bl-269))
		hdr.Write(b[:])
	default:
		hdr.WriteByte((15 << 4) | tkl)
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(bl-65805))
		hdr.Write(b[:])
	}
	hdr.WriteByte(m.Code)
	hdr.Write(m.Token)
	hdr.Write(body)
	return hdr.Bytes(), nil
}

func ReadTCPMessage(r io.Reader) (Message, []byte, error) {
	var first [1]byte
	if _, err := io.ReadFull(r, first[:]); err != nil {
		return Message{}, nil, err
	}
	raw := []byte{first[0]}
	lenNib := first[0] >> 4
	tkl := int(first[0] & 0x0F)
	if tkl > 8 {
		return Message{}, raw, errors.New(core.Tr("CoAP TCP Token 长度非法", "Invalid CoAP TCP Token length"))
	}
	var bodyLen int
	switch lenNib {
	case 13:
		var b [1]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return Message{}, raw, err
		}
		raw = append(raw, b[0])
		bodyLen = int(b[0]) + 13
	case 14:
		var b [2]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return Message{}, raw, err
		}
		raw = append(raw, b[:]...)
		bodyLen = int(binary.BigEndian.Uint16(b[:])) + 269
	case 15:
		var b [4]byte
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return Message{}, raw, err
		}
		raw = append(raw, b[:]...)
		bodyLen = int(binary.BigEndian.Uint32(b[:])) + 65805
	default:
		bodyLen = int(lenNib)
	}
	if bodyLen > 4<<20 {
		return Message{}, raw, fmt.Errorf(core.Tr("CoAP TCP 报文过大: %d", "CoAP TCP packet too large: %d"), bodyLen)
	}
	rest := make([]byte, 1+tkl+bodyLen)
	if _, err := io.ReadFull(r, rest); err != nil {
		return Message{}, raw, err
	}
	raw = append(raw, rest...)
	opts, payload, err := decodeOptionsAndPayload(rest[1+tkl:])
	return Message{
		Type:    TypeCON,
		Code:    rest[0],
		Token:   append([]byte(nil), rest[1:1+tkl]...),
		Options: opts,
		Payload: payload,
	}, raw, err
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

func decodeExt(nibble int, b []byte, off int) (int, int, error) {
	switch nibble {
	case 13:
		if off+1 > len(b) {
			return 0, off, errors.New(core.Tr("CoAP ext1 截断", "CoAP ext1 truncated"))
		}
		return int(b[off]) + 13, off + 1, nil
	case 14:
		if off+2 > len(b) {
			return 0, off, errors.New(core.Tr("CoAP ext2 截断", "CoAP ext2 truncated"))
		}
		return int(binary.BigEndian.Uint16(b[off:off+2])) + 269, off + 2, nil
	case 15:
		return 0, off, errors.New(core.Tr("CoAP Option 非法值 15", "CoAP option illegal value 15"))
	default:
		return nibble, off, nil
	}
}

func parseHexBytes(s string) ([]byte, error) {
	cleaned := strings.NewReplacer(" ", "", ":", "", "-", "", "\t", "").Replace(strings.TrimSpace(s))
	if cleaned == "" {
		return nil, nil
	}
	return hex.DecodeString(cleaned)
}
