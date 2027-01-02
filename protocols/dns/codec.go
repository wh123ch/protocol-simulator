package dns

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"

	"protosim/core"
)

var (
	// ErrMultipleOPT indicates more than one OPT pseudo-RR appeared in a message (RFC 6891 §6.1.1).
	ErrMultipleOPT = errors.New("multiple OPT records in DNS message")
	// ErrCompressionLoop indicates a cyclic or excessive DNS name compression pointer chain.
	ErrCompressionLoop = errors.New("DNS name compression pointer loop")
)

// Header models the 12-byte RFC 1035 §4.1.1 DNS message header.
type Header struct {
	ID      uint16
	QR      bool
	Opcode  uint8
	AA      bool
	TC      bool
	RD      bool
	RA      bool
	Z       bool
	AD      bool
	CD      bool
	RCode   uint8
	QDCount uint16
	ANCount uint16
	NSCount uint16
	ARCount uint16
}

// Question models a single RFC 1035 §4.1.2 question entry.
type Question struct {
	Name  string
	Type  uint16
	Class uint16
}

// EDNSOption represents a single TLV option inside an OPT pseudo-RR (RFC 6891 §6.1.2).
type EDNSOption struct {
	Code uint16
	Data []byte `json:"-"`
}

// SOAData holds parsed SOA RDATA fields (RFC 1035 §3.3.13).
type SOAData struct {
	MName   string
	RName   string
	Serial  uint32
	Refresh uint32
	Retry   uint32
	Expire  uint32
	Minimum uint32
}

// ResourceRecord models a DNS resource record (RFC 1035 §4.1.3 & RFC 6891 OPT).
type ResourceRecord struct {
	Name  string
	Type  uint16
	Class uint16
	TTL   uint32
	RData []byte `json:"-"`

	// Decoded/structured typed fields depending on Type.
	IP       string       // A / AAAA
	Target   string       // NS / CNAME / PTR / MX exchange / SRV target
	SOA      *SOAData     // SOA
	Priority uint16       // MX preference / SRV priority
	Weight   uint16       // SRV weight
	Port     uint16       // SRV port
	TXT      []string     // TXT character-strings
	EDNSVer  uint8        // OPT version
	ExtRCode uint8        // OPT upper 8 bits of extended RCODE
	DO       bool         // OPT DNSSEC OK flag
	OPTFlags uint16       // OPT remaining Z bits
	Options  []EDNSOption // OPT TLV options
}

// Message models a complete DNS wire message.
type Message struct {
	Header     Header
	Questions  []Question
	Answers    []ResourceRecord
	Authority  []ResourceRecord
	Additional []ResourceRecord
}

// FindOPT returns the first OPT pseudo-RR in Additional, if present.
func (m *Message) FindOPT() (*ResourceRecord, int) {
	for i := range m.Additional {
		if m.Additional[i].Type == TypeOPT {
			return &m.Additional[i], i
		}
	}
	return nil, -1
}

// NormalizeDomainName canonicalizes a domain name to lowercase with a trailing dot.
// The root domain is returned as ".".
func NormalizeDomainName(name string) string {
	s := strings.TrimSpace(strings.ToLower(name))
	if s == "" || s == "." {
		return "."
	}
	s = strings.TrimSuffix(s, ".")
	if s == "" {
		return "."
	}
	return s + "."
}

// DisplayDomainName returns a human-friendly domain name without trailing dot (except root ".").
func DisplayDomainName(name string) string {
	s := strings.TrimSpace(name)
	if s == "" || s == "." {
		return "."
	}
	return strings.TrimSuffix(s, ".")
}

// FormatReverseIPv4 converts an IPv4 string into its RFC 1035 §3.5 in-addr.arpa. domain name.
func FormatReverseIPv4(ipStr string) (string, error) {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return "", fmt.Errorf(core.Tr("无效的 IPv4 地址: %s", "Invalid IPv4 address: %s"), ipStr)
	}
	v4 := ip.To4()
	if v4 == nil {
		return "", fmt.Errorf(core.Tr("非 IPv4 地址: %s", "Not an IPv4 address: %s"), ipStr)
	}
	return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa.", v4[3], v4[2], v4[1], v4[0]), nil
}

// FormatReverseIPv6 converts an IPv6 string into its RFC 3596 §2.5 ip6.arpa. nibble-reversed domain name.
func FormatReverseIPv6(ipStr string) (string, error) {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return "", fmt.Errorf(core.Tr("无效的 IPv6 地址: %s", "Invalid IPv6 address: %s"), ipStr)
	}
	v6 := ip.To16()
	if v6 == nil {
		return "", fmt.Errorf(core.Tr("非 IPv6 地址: %s", "Not an IPv6 address: %s"), ipStr)
	}
	// Preserve IPv6 semantics even for IPv4-mapped addresses (::ffff:a.b.c.d has 16B To16()).
	const hexd = "0123456789abcdef"
	var sb strings.Builder
	sb.Grow(32*2 + len("ip6.arpa."))
	for i := len(v6) - 1; i >= 0; i-- {
		b := v6[i]
		sb.WriteByte(hexd[b&0x0F])
		sb.WriteByte('.')
		sb.WriteByte(hexd[(b>>4)&0x0F])
		sb.WriteByte('.')
	}
	sb.WriteString("ip6.arpa.")
	return sb.String(), nil
}

// EncodeHeader packs a 12-byte RFC 1035 DNS header.
func EncodeHeader(h Header) [HeaderSize]byte {
	var out [HeaderSize]byte
	binary.BigEndian.PutUint16(out[0:2], h.ID)
	var flags uint16
	if h.QR {
		flags |= 1 << 15
	}
	flags |= uint16(h.Opcode&0x0F) << 11
	if h.AA {
		flags |= 1 << 10
	}
	if h.TC {
		flags |= 1 << 9
	}
	if h.RD {
		flags |= 1 << 8
	}
	if h.RA {
		flags |= 1 << 7
	}
	if h.Z {
		flags |= 1 << 6
	}
	if h.AD {
		flags |= 1 << 5
	}
	if h.CD {
		flags |= 1 << 4
	}
	flags |= uint16(h.RCode & 0x0F)
	binary.BigEndian.PutUint16(out[2:4], flags)
	binary.BigEndian.PutUint16(out[4:6], h.QDCount)
	binary.BigEndian.PutUint16(out[6:8], h.ANCount)
	binary.BigEndian.PutUint16(out[8:10], h.NSCount)
	binary.BigEndian.PutUint16(out[10:12], h.ARCount)
	return out
}

// DecodeHeader unpacks a 12-byte RFC 1035 DNS header.
func DecodeHeader(raw []byte) (Header, error) {
	if len(raw) < HeaderSize {
		return Header{}, fmt.Errorf(core.Tr("DNS 报文头过短 (%dB < %dB)", "DNS header too short (%dB < %dB)"), len(raw), HeaderSize)
	}
	flags := binary.BigEndian.Uint16(raw[2:4])
	return Header{
		ID:      binary.BigEndian.Uint16(raw[0:2]),
		QR:      (flags & (1 << 15)) != 0,
		Opcode:  uint8((flags >> 11) & 0x0F),
		AA:      (flags & (1 << 10)) != 0,
		TC:      (flags & (1 << 9)) != 0,
		RD:      (flags & (1 << 8)) != 0,
		RA:      (flags & (1 << 7)) != 0,
		Z:       (flags & (1 << 6)) != 0,
		AD:      (flags & (1 << 5)) != 0,
		CD:      (flags & (1 << 4)) != 0,
		RCode:   uint8(flags & 0x0F),
		QDCount: binary.BigEndian.Uint16(raw[4:6]),
		ANCount: binary.BigEndian.Uint16(raw[6:8]),
		NSCount: binary.BigEndian.Uint16(raw[8:10]),
		ARCount: binary.BigEndian.Uint16(raw[10:12]),
	}, nil
}

func splitLabels(name string) ([]string, error) {
	s := strings.TrimSpace(name)
	if s == "" || s == "." {
		return nil, nil
	}
	s = strings.TrimSuffix(s, ".")
	if s == "" {
		return nil, nil
	}
	parts := strings.Split(s, ".")
	total := 1 // root null byte
	for _, p := range parts {
		if len(p) == 0 {
			return nil, fmt.Errorf(core.Tr("域名包含空标签: %s", "Domain name contains empty label: %s"), name)
		}
		if len(p) > MaxLabelLen {
			return nil, fmt.Errorf(core.Tr("域名标签超过 %d 字节: %s", "Domain label exceeds %d bytes: %s"), MaxLabelLen, p)
		}
		total += 1 + len(p)
		if total > MaxNameWireLen {
			return nil, fmt.Errorf(core.Tr("域名线格式总长超过 %d 字节: %s", "Domain wire length exceeds %d bytes: %s"), MaxNameWireLen, name)
		}
	}
	return parts, nil
}

// writeName appends name to buf, optionally using RFC 1035 §4.1.4 compression pointers.
func writeName(buf *bytes.Buffer, name string, offsets map[string]int, compress bool) error {
	labels, err := splitLabels(name)
	if err != nil {
		return err
	}
	if len(labels) == 0 {
		buf.WriteByte(0)
		return nil
	}
	for i := 0; i < len(labels); i++ {
		suffix := strings.ToLower(strings.Join(labels[i:], ".")) + "."
		if compress && offsets != nil {
			if ptr, ok := offsets[suffix]; ok && ptr >= 0 && ptr <= 0x3FFF {
				buf.WriteByte(0xC0 | byte((ptr>>8)&0x3F))
				buf.WriteByte(byte(ptr & 0xFF))
				return nil
			}
			cur := buf.Len()
			if cur <= 0x3FFF {
				offsets[suffix] = cur
			}
		}
		lbl := labels[i]
		buf.WriteByte(byte(len(lbl)))
		buf.WriteString(lbl)
	}
	buf.WriteByte(0)
	return nil
}

// DecodeName parses a DNS domain name starting at offset in msg, enforcing RFC 1035 §4.1.4
// bounds checking and pointer-loop protection. Returns canonical trailing-dot name and next offset.
func DecodeName(msg []byte, offset int) (string, int, error) {
	if offset < 0 || offset >= len(msg) {
		return "", offset, errors.New(core.Tr("域名偏移越界", "DNS name offset out of bounds"))
	}
	var labels []string
	cur := offset
	nextOff := -1
	jumped := false
	jumps := 0
	wireLen := 1 // root null byte
	visited := make(map[int]bool)

	for {
		if cur < 0 || cur >= len(msg) {
			return "", offset, errors.New(core.Tr("域名解析越界截断", "DNS name truncated out of bounds"))
		}
		if jumped {
			if visited[cur] {
				return "", offset, fmt.Errorf("%w (offset=%d)", ErrCompressionLoop, cur)
			}
			visited[cur] = true
		}
		b := msg[cur]
		switch b & 0xC0 {
		case 0x00:
			if b == 0 {
				if !jumped {
					nextOff = cur + 1
				}
				if len(labels) == 0 {
					return ".", nextOff, nil
				}
				return strings.Join(labels, ".") + ".", nextOff, nil
			}
			llen := int(b)
			if llen > MaxLabelLen {
				return "", offset, fmt.Errorf(core.Tr("域名标签长度非法: %d", "Invalid DNS label length: %d"), llen)
			}
			if cur+1+llen > len(msg) {
				return "", offset, errors.New(core.Tr("域名标签字节不足", "DNS label truncated"))
			}
			wireLen += 1 + llen
			if wireLen > MaxNameWireLen {
				return "", offset, errors.New(core.Tr("展开域名超过 255 字节上限", "Expanded DNS name exceeds 255 bytes"))
			}
			labels = append(labels, string(msg[cur+1:cur+1+llen]))
			cur += 1 + llen
		case 0xC0:
			if cur+1 >= len(msg) {
				return "", offset, errors.New(core.Tr("压缩指针缺少第二字节", "Truncated DNS compression pointer"))
			}
			ptr := int(binary.BigEndian.Uint16(msg[cur:cur+2]) & 0x3FFF)
			if ptr >= len(msg) {
				return "", offset, fmt.Errorf(core.Tr("压缩指针偏移越界: %d >= %d", "DNS compression pointer out of bounds: %d >= %d"), ptr, len(msg))
			}
			if !jumped {
				nextOff = cur + 2
				jumped = true
			}
			visited[cur] = true
			jumps++
			if jumps > MaxPointerJumps {
				return "", offset, fmt.Errorf("%w (jumps>%d)", ErrCompressionLoop, MaxPointerJumps)
			}
			if visited[ptr] {
				return "", offset, fmt.Errorf("%w (target=%d)", ErrCompressionLoop, ptr)
			}
			cur = ptr
		default:
			return "", offset, fmt.Errorf(core.Tr("不支持的保留域名标签类型: 0x%02X", "Unsupported reserved DNS label type: 0x%02X"), b)
		}
	}
}

func encodeCharacterStrings(parts []string) ([]byte, error) {
	var out bytes.Buffer
	if len(parts) == 0 {
		out.WriteByte(0)
		return out.Bytes(), nil
	}
	for _, s := range parts {
		b := []byte(s)
		if len(b) == 0 {
			out.WriteByte(0)
			continue
		}
		for len(b) > 0 {
			chunk := len(b)
			if chunk > 255 {
				chunk = 255
			}
			out.WriteByte(byte(chunk))
			out.Write(b[:chunk])
			b = b[chunk:]
		}
	}
	return out.Bytes(), nil
}

func decodeCharacterStrings(rdata []byte) ([]string, error) {
	var out []string
	pos := 0
	for pos < len(rdata) {
		n := int(rdata[pos])
		pos++
		if pos+n > len(rdata) {
			return nil, errors.New(core.Tr("TXT 字符串长度越界", "TXT character-string truncated"))
		}
		out = append(out, string(rdata[pos:pos+n]))
		pos += n
	}
	return out, nil
}

func encodeRR(buf *bytes.Buffer, rr ResourceRecord, offsets map[string]int, compress bool) error {
	if rr.Type == TypeOPT {
		// RFC 6891 §6.1.2: NAME MUST be root (0x00).
		buf.WriteByte(0)
	} else {
		if err := writeName(buf, rr.Name, offsets, compress); err != nil {
			return err
		}
	}
	var fixed [10]byte
	class := rr.Class
	if class == 0 {
		if rr.Type == TypeOPT {
			class = DefaultEDNSPayld
		} else {
			class = ClassIN
		}
	}
	ttl := rr.TTL
	if rr.Type == TypeOPT {
		ttl = (uint32(rr.ExtRCode) << 24) | (uint32(rr.EDNSVer) << 16)
		if rr.DO {
			ttl |= 1 << 15
		}
		ttl |= uint32(rr.OPTFlags & 0x7FFF)
	}
	binary.BigEndian.PutUint16(fixed[0:2], rr.Type)
	binary.BigEndian.PutUint16(fixed[2:4], class)
	binary.BigEndian.PutUint32(fixed[4:8], ttl)
	rdLenPos := buf.Len() + 8
	buf.Write(fixed[:])
	rdataStart := buf.Len()

	if len(rr.RData) > 0 && rr.Type != TypeOPT && rr.Type != TypeNS && rr.Type != TypeCNAME && rr.Type != TypePTR && rr.Type != TypeMX && rr.Type != TypeSOA && rr.Type != TypeSRV && rr.Type != TypeA && rr.Type != TypeAAAA && rr.Type != TypeTXT {
		buf.Write(rr.RData)
	} else {
		switch rr.Type {
		case TypeA:
			if len(rr.RData) == 4 && rr.IP == "" {
				buf.Write(rr.RData)
			} else {
				ip := net.ParseIP(strings.TrimSpace(rr.IP)).To4()
				if ip == nil {
					return fmt.Errorf(core.Tr("无效 A 记录 IPv4: %s", "Invalid A record IPv4: %s"), rr.IP)
				}
				buf.Write(ip)
			}
		case TypeAAAA:
			if len(rr.RData) == 16 && rr.IP == "" {
				buf.Write(rr.RData)
			} else {
				ip := net.ParseIP(strings.TrimSpace(rr.IP)).To16()
				if ip == nil || strings.TrimSpace(rr.IP) == "" {
					return fmt.Errorf(core.Tr("无效 AAAA 记录 IPv6: %s", "Invalid AAAA record IPv6: %s"), rr.IP)
				}
				buf.Write(ip)
			}
		case TypeNS, TypeCNAME, TypePTR:
			if rr.Target == "" && len(rr.RData) > 0 {
				buf.Write(rr.RData)
			} else if err := writeName(buf, rr.Target, offsets, compress); err != nil {
				return err
			}
		case TypeMX:
			if rr.Target == "" && len(rr.RData) > 0 {
				buf.Write(rr.RData)
			} else {
				var p [2]byte
				binary.BigEndian.PutUint16(p[:], rr.Priority)
				buf.Write(p[:])
				if err := writeName(buf, rr.Target, offsets, compress); err != nil {
					return err
				}
			}
		case TypeSRV:
			if rr.Target == "" && len(rr.RData) > 0 {
				buf.Write(rr.RData)
			} else {
				var hdr [6]byte
				binary.BigEndian.PutUint16(hdr[0:2], rr.Priority)
				binary.BigEndian.PutUint16(hdr[2:4], rr.Weight)
				binary.BigEndian.PutUint16(hdr[4:6], rr.Port)
				buf.Write(hdr[:])
				// RFC 2782: SRV target domain name MUST NOT be compressed.
				if err := writeName(buf, rr.Target, nil, false); err != nil {
					return err
				}
			}
		case TypeSOA:
			if rr.SOA == nil && len(rr.RData) > 0 {
				buf.Write(rr.RData)
			} else {
				if rr.SOA == nil {
					return errors.New(core.Tr("SOA 记录缺少 SOA 数据", "SOA record missing SOA data"))
				}
				if err := writeName(buf, rr.SOA.MName, offsets, compress); err != nil {
					return err
				}
				if err := writeName(buf, rr.SOA.RName, offsets, compress); err != nil {
					return err
				}
				var timers [20]byte
				binary.BigEndian.PutUint32(timers[0:4], rr.SOA.Serial)
				binary.BigEndian.PutUint32(timers[4:8], rr.SOA.Refresh)
				binary.BigEndian.PutUint32(timers[8:12], rr.SOA.Retry)
				binary.BigEndian.PutUint32(timers[12:16], rr.SOA.Expire)
				binary.BigEndian.PutUint32(timers[16:20], rr.SOA.Minimum)
				buf.Write(timers[:])
			}
		case TypeTXT:
			if len(rr.TXT) == 0 && len(rr.RData) > 0 {
				buf.Write(rr.RData)
			} else {
				tb, err := encodeCharacterStrings(rr.TXT)
				if err != nil {
					return err
				}
				buf.Write(tb)
			}
		case TypeOPT:
			if len(rr.Options) == 0 && len(rr.RData) > 0 {
				buf.Write(rr.RData)
			} else {
				for _, opt := range rr.Options {
					var oh [4]byte
					binary.BigEndian.PutUint16(oh[0:2], opt.Code)
					binary.BigEndian.PutUint16(oh[2:4], uint16(len(opt.Data)))
					buf.Write(oh[:])
					buf.Write(opt.Data)
				}
			}
		default:
			buf.Write(rr.RData)
		}
	}

	rdLen := buf.Len() - rdataStart
	if rdLen > 0xFFFF {
		return fmt.Errorf(core.Tr("RDATA 长度超过 65535 字节 (%d)", "RDATA exceeds 65535 bytes (%d)"), rdLen)
	}
	raw := buf.Bytes()
	binary.BigEndian.PutUint16(raw[rdLenPos:rdLenPos+2], uint16(rdLen))
	return nil
}

// EncodeMessage serializes a DNS Message into wire format.
// When compress is true, RFC 1035 §4.1.4 name compression pointers are emitted.
func EncodeMessage(msg *Message, compress bool) ([]byte, error) {
	if msg == nil {
		return nil, errors.New(core.Tr("DNS 消息为空", "DNS message is nil"))
	}
	var buf bytes.Buffer
	h := msg.Header
	h.QDCount = uint16(len(msg.Questions))
	h.ANCount = uint16(len(msg.Answers))
	h.NSCount = uint16(len(msg.Authority))
	h.ARCount = uint16(len(msg.Additional))
	hdrBytes := EncodeHeader(h)
	buf.Write(hdrBytes[:])

	var offsets map[string]int
	if compress {
		offsets = make(map[string]int, 16)
	}

	for _, q := range msg.Questions {
		if err := writeName(&buf, q.Name, offsets, compress); err != nil {
			return nil, err
		}
		var qc [4]byte
		class := q.Class
		if class == 0 {
			class = ClassIN
		}
		binary.BigEndian.PutUint16(qc[0:2], q.Type)
		binary.BigEndian.PutUint16(qc[2:4], class)
		buf.Write(qc[:])
	}
	for _, rr := range msg.Answers {
		if err := encodeRR(&buf, rr, offsets, compress); err != nil {
			return nil, err
		}
	}
	for _, rr := range msg.Authority {
		if err := encodeRR(&buf, rr, offsets, compress); err != nil {
			return nil, err
		}
	}
	for _, rr := range msg.Additional {
		if err := encodeRR(&buf, rr, offsets, compress); err != nil {
			return nil, err
		}
	}
	if buf.Len() > MaxTCPPayload {
		return nil, fmt.Errorf(core.Tr("DNS 消息长度超过 TCP 上限 %dB (%dB)", "DNS message exceeds TCP max %dB (%dB)"), MaxTCPPayload, buf.Len())
	}
	return buf.Bytes(), nil
}

func decodeRR(raw []byte, pos int) (ResourceRecord, int, error) {
	var rr ResourceRecord
	name, next, err := DecodeName(raw, pos)
	if err != nil {
		return rr, pos, err
	}
	if next+10 > len(raw) {
		return rr, pos, errors.New(core.Tr("资源记录定长头截断", "RR fixed header truncated"))
	}
	rr.Name = name
	rr.Type = binary.BigEndian.Uint16(raw[next : next+2])
	rr.Class = binary.BigEndian.Uint16(raw[next+2 : next+4])
	rr.TTL = binary.BigEndian.Uint32(raw[next+4 : next+8])
	rdLen := int(binary.BigEndian.Uint16(raw[next+8 : next+10]))
	rdStart := next + 10
	rdEnd := rdStart + rdLen
	if rdEnd > len(raw) {
		return rr, pos, fmt.Errorf(core.Tr("资源记录 RDATA 截断 (%d > %d)", "RR RDATA truncated (%d > %d)"), rdEnd, len(raw))
	}
	rr.RData = append([]byte(nil), raw[rdStart:rdEnd]...)

	switch rr.Type {
	case TypeA:
		if rdLen != 4 {
			return rr, pos, fmt.Errorf(core.Tr("A 记录长度必须为 4B，实际 %dB", "A record length must be 4B, got %dB"), rdLen)
		}
		rr.IP = net.IP(raw[rdStart:rdEnd]).String()
	case TypeAAAA:
		if rdLen != 16 {
			return rr, pos, fmt.Errorf(core.Tr("AAAA 记录长度必须为 16B，实际 %dB", "AAAA record length must be 16B, got %dB"), rdLen)
		}
		rr.IP = net.IP(raw[rdStart:rdEnd]).String()
	case TypeNS, TypeCNAME, TypePTR:
		t, _, err := DecodeName(raw, rdStart)
		if err != nil {
			return rr, pos, err
		}
		rr.Target = t
	case TypeMX:
		if rdLen < 3 {
			return rr, pos, errors.New(core.Tr("MX 记录长度不足", "MX record RDATA too short"))
		}
		rr.Priority = binary.BigEndian.Uint16(raw[rdStart : rdStart+2])
		t, _, err := DecodeName(raw, rdStart+2)
		if err != nil {
			return rr, pos, err
		}
		rr.Target = t
	case TypeSRV:
		if rdLen < 7 {
			return rr, pos, errors.New(core.Tr("SRV 记录长度不足", "SRV record RDATA too short"))
		}
		rr.Priority = binary.BigEndian.Uint16(raw[rdStart : rdStart+2])
		rr.Weight = binary.BigEndian.Uint16(raw[rdStart+2 : rdStart+4])
		rr.Port = binary.BigEndian.Uint16(raw[rdStart+4 : rdStart+6])
		t, _, err := DecodeName(raw, rdStart+6)
		if err != nil {
			return rr, pos, err
		}
		rr.Target = t
	case TypeSOA:
		mname, n1, err := DecodeName(raw, rdStart)
		if err != nil {
			return rr, pos, err
		}
		rname, n2, err := DecodeName(raw, n1)
		if err != nil {
			return rr, pos, err
		}
		if n2+20 > rdEnd {
			return rr, pos, errors.New(core.Tr("SOA 记录定时器字段截断", "SOA timers truncated"))
		}
		rr.SOA = &SOAData{
			MName:   mname,
			RName:   rname,
			Serial:  binary.BigEndian.Uint32(raw[n2 : n2+4]),
			Refresh: binary.BigEndian.Uint32(raw[n2+4 : n2+8]),
			Retry:   binary.BigEndian.Uint32(raw[n2+8 : n2+12]),
			Expire:  binary.BigEndian.Uint32(raw[n2+12 : n2+16]),
			Minimum: binary.BigEndian.Uint32(raw[n2+16 : n2+20]),
		}
	case TypeTXT:
		parts, err := decodeCharacterStrings(raw[rdStart:rdEnd])
		if err != nil {
			return rr, pos, err
		}
		rr.TXT = parts
	case TypeOPT:
		rr.ExtRCode = uint8((rr.TTL >> 24) & 0xFF)
		rr.EDNSVer = uint8((rr.TTL >> 16) & 0xFF)
		rr.DO = (rr.TTL & (1 << 15)) != 0
		rr.OPTFlags = uint16(rr.TTL & 0x7FFF)
		opos := rdStart
		for opos < rdEnd {
			if opos+4 > rdEnd {
				return rr, pos, errors.New(core.Tr("EDNS OPT 选项头截断", "EDNS OPT option header truncated"))
			}
			code := binary.BigEndian.Uint16(raw[opos : opos+2])
			olen := int(binary.BigEndian.Uint16(raw[opos+2 : opos+4]))
			opos += 4
			if opos+olen > rdEnd {
				return rr, pos, errors.New(core.Tr("EDNS OPT 选项数据截断", "EDNS OPT option data truncated"))
			}
			rr.Options = append(rr.Options, EDNSOption{
				Code: code,
				Data: append([]byte(nil), raw[opos:opos+olen]...),
			})
			opos += olen
		}
	}
	return rr, rdEnd, nil
}

// DecodeMessage parses a complete DNS wire message, enforcing RFC 1035 bounds,
// compression loop protection, and RFC 6891 §6.1.1 single-OPT validation.
func DecodeMessage(raw []byte) (*Message, error) {
	hdr, err := DecodeHeader(raw)
	if err != nil {
		return nil, err
	}
	msg := &Message{
		Header:     hdr,
		Questions:  make([]Question, 0, hdr.QDCount),
		Answers:    make([]ResourceRecord, 0, hdr.ANCount),
		Authority:  make([]ResourceRecord, 0, hdr.NSCount),
		Additional: make([]ResourceRecord, 0, hdr.ARCount),
	}
	pos := HeaderSize
	for i := 0; i < int(hdr.QDCount); i++ {
		name, next, err := DecodeName(raw, pos)
		if err != nil {
			return nil, fmt.Errorf(core.Tr("解析 Question[%d] 失败: %w", "Decode Question[%d] failed: %w"), i, err)
		}
		if next+4 > len(raw) {
			return nil, fmt.Errorf(core.Tr("Question[%d] 缺少 QTYPE/QCLASS", "Question[%d] missing QTYPE/QCLASS"), i)
		}
		msg.Questions = append(msg.Questions, Question{
			Name:  name,
			Type:  binary.BigEndian.Uint16(raw[next : next+2]),
			Class: binary.BigEndian.Uint16(raw[next+2 : next+4]),
		})
		pos = next + 4
	}
	optCount := 0
	sections := []struct {
		name  string
		count uint16
		dest  *[]ResourceRecord
	}{
		{"Answer", hdr.ANCount, &msg.Answers},
		{"Authority", hdr.NSCount, &msg.Authority},
		{"Additional", hdr.ARCount, &msg.Additional},
	}
	for _, sec := range sections {
		for i := 0; i < int(sec.count); i++ {
			rr, next, err := decodeRR(raw, pos)
			if err != nil {
				return nil, fmt.Errorf(core.Tr("解析 %s[%d] 失败: %w", "Decode %s[%d] failed: %w"), sec.name, i, err)
			}
			if rr.Type == TypeOPT {
				optCount++
				if optCount > 1 {
					return msg, ErrMultipleOPT
				}
			}
			*sec.dest = append(*sec.dest, rr)
			pos = next
		}
	}
	return msg, nil
}

// WriteTCPMessage writes a DNS message prefixed with a 2-byte big-endian length
// in a single write call (RFC 1035 §4.2.2 & RFC 7858 §3.3).
func WriteTCPMessage(w io.Writer, payload []byte) error {
	if len(payload) == 0 || len(payload) > MaxTCPPayload {
		return fmt.Errorf(core.Tr("DNS TCP 消息长度非法: %d", "Invalid DNS TCP message length: %d"), len(payload))
	}
	frame := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(frame[0:2], uint16(len(payload)))
	copy(frame[2:], payload)
	_, err := w.Write(frame)
	return err
}

// ReadTCPMessage reads one length-prefixed DNS message using io.ReadFull,
// handling both TCP fragmentation and sticky-packet coalescing cleanly.
func ReadTCPMessage(r io.Reader) ([]byte, error) {
	var lenBuf [2]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, err
	}
	msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if msgLen == 0 {
		return nil, errors.New(core.Tr("DNS TCP 帧长度为 0", "DNS TCP frame length is 0"))
	}
	payload := make([]byte, msgLen)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

// ReadTCPFrame reads one framed TCP DNS message and returns the 2-byte prefix + payload together.
func ReadTCPFrame(r io.Reader) ([]byte, error) {
	var lenBuf [2]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return nil, err
	}
	msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if msgLen == 0 {
		return nil, errors.New(core.Tr("DNS TCP 帧长度为 0", "DNS TCP frame length is 0"))
	}
	framed := make([]byte, 2+msgLen)
	framed[0] = lenBuf[0]
	framed[1] = lenBuf[1]
	if _, err := io.ReadFull(r, framed[2:]); err != nil {
		return nil, err
	}
	return framed, nil
}

// FormatRRValue formats a ResourceRecord's RDATA as a concise human-readable string.
func FormatRRValue(rr ResourceRecord) string {
	switch rr.Type {
	case TypeA, TypeAAAA:
		return rr.IP
	case TypeNS, TypeCNAME, TypePTR:
		return rr.Target
	case TypeMX:
		return fmt.Sprintf("%d %s", rr.Priority, rr.Target)
	case TypeSRV:
		return fmt.Sprintf("%d %d %d %s", rr.Priority, rr.Weight, rr.Port, rr.Target)
	case TypeSOA:
		if rr.SOA != nil {
			return fmt.Sprintf("%s %s %d %d %d %d %d", rr.SOA.MName, rr.SOA.RName, rr.SOA.Serial, rr.SOA.Refresh, rr.SOA.Retry, rr.SOA.Expire, rr.SOA.Minimum)
		}
	case TypeTXT:
		var quoted []string
		for _, s := range rr.TXT {
			quoted = append(quoted, strconv.Quote(s))
		}
		return strings.Join(quoted, " ")
	case TypeOPT:
		return fmt.Sprintf("UDP=%d ver=%d extRCode=%d DO=%v opts=%d", rr.Class, rr.EDNSVer, rr.ExtRCode, rr.DO, len(rr.Options))
	}
	return strings.ToUpper(hex.EncodeToString(rr.RData))
}

// TruncateUDPResponse encodes msg for UDP and truncates sections with TC=1 if it exceeds maxBytes.
func TruncateUDPResponse(msg *Message, maxBytes int) ([]byte, *Message) {
	if maxBytes < HeaderSize {
		maxBytes = MaxUDPPayloadStd
	}
	cp := *msg
	cp.Answers = append([]ResourceRecord(nil), msg.Answers...)
	cp.Authority = append([]ResourceRecord(nil), msg.Authority...)
	cp.Additional = append([]ResourceRecord(nil), msg.Additional...)

	raw, err := EncodeMessage(&cp, true)
	if err == nil && len(raw) <= maxBytes {
		return raw, &cp
	}

	cp.Header.TC = true
	// Keep OPT pseudo-RR if present while stripping regular additional RRs first.
	var optRR *ResourceRecord
	for _, rr := range cp.Additional {
		if rr.Type == TypeOPT {
			r := rr
			optRR = &r
			break
		}
	}
	if optRR != nil {
		cp.Additional = []ResourceRecord{*optRR}
	} else {
		cp.Additional = nil
	}
	if raw, err = EncodeMessage(&cp, true); err == nil && len(raw) <= maxBytes {
		return raw, &cp
	}
	for len(cp.Authority) > 0 {
		cp.Authority = cp.Authority[:len(cp.Authority)-1]
		if raw, err = EncodeMessage(&cp, true); err == nil && len(raw) <= maxBytes {
			return raw, &cp
		}
	}
	for len(cp.Answers) > 0 {
		cp.Answers = cp.Answers[:len(cp.Answers)-1]
		if raw, err = EncodeMessage(&cp, true); err == nil && len(raw) <= maxBytes {
			return raw, &cp
		}
	}
	if raw, err = EncodeMessage(&cp, true); err == nil && len(raw) <= maxBytes {
		return raw, &cp
	}
	// Last resort: drop OPT too.
	cp.Additional = nil
	raw, _ = EncodeMessage(&cp, true)
	if len(raw) > maxBytes {
		raw = raw[:maxBytes]
	}
	return raw, &cp
}

// MakeOPT builds a standard RFC 6891 OPT pseudo-RR.
func MakeOPT(udpPayload uint16, do bool) ResourceRecord {
	if udpPayload < MaxUDPPayloadStd {
		udpPayload = MaxUDPPayloadStd
	} else if udpPayload > MaxEDNSPayload {
		udpPayload = MaxEDNSPayload
	}
	return ResourceRecord{
		Name:  ".",
		Type:  TypeOPT,
		Class: udpPayload,
		DO:    do,
	}
}
