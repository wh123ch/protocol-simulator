package rdns

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"protosim/core"
	"protosim/protocols/dns"
)

// FormatReverseIP converts an IPv4 or IPv6 literal into its canonical reverse DNS name.
// Inputs containing ":" are treated as IPv6 so IPv4-mapped addresses (e.g. ::ffff:192.0.2.1)
// remain in ip6.arpa. rather than in-addr.arpa.
func FormatReverseIP(ipStr string) (revName, family string, err error) {
	raw := strings.TrimSpace(ipStr)
	ip := net.ParseIP(raw)
	if ip == nil {
		return "", "", fmt.Errorf(core.Tr("无效的 IP 地址: %s", "Invalid IP address: %s"), raw)
	}
	if !strings.Contains(raw, ":") && ip.To4() != nil {
		rev, err := dns.FormatReverseIPv4(raw)
		return rev, "IPv4", err
	}
	rev, err := dns.FormatReverseIPv6(raw)
	return rev, "IPv6", err
}

// isClasslessLabel checks whether label follows RFC 2317 classless delegation naming
// such as "128/26" or "128-26" (mask 25..31, first octet 0..255).
func isClasslessLabel(label string) (first, mask int, ok bool) {
	sepIdx := strings.IndexByte(label, '/')
	if sepIdx < 0 {
		sepIdx = strings.IndexByte(label, '-')
	}
	if sepIdx <= 0 || sepIdx >= len(label)-1 {
		return 0, 0, false
	}
	left := label[:sepIdx]
	right := label[sepIdx+1:]
	// Reject non-numeric or leading-zero multi-digit labels.
	f, err1 := strconv.Atoi(left)
	m, err2 := strconv.Atoi(right)
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	if f < 0 || f > 255 || m < 25 || m > 31 {
		return 0, 0, false
	}
	if strconv.Itoa(f) != left || strconv.Itoa(m) != right {
		return 0, 0, false
	}
	return f, m, true
}

func parseOctet(s string) (int, bool) {
	if s == "" {
		return 0, false
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < 0 || v > 255 {
		return 0, false
	}
	if strconv.Itoa(v) != s {
		return 0, false
	}
	return v, true
}

// ParseReverseName parses an in-addr.arpa. or ip6.arpa. domain name back into an IP string
// (or network prefix for partial reverse zones) and detects RFC 2317 classless child labels.
func ParseReverseName(name string) (parsed, family string, isClassless, ok bool) {
	norm := dns.NormalizeDomainName(name)
	if strings.HasSuffix(norm, ".in-addr.arpa.") {
		body := strings.TrimSuffix(norm, ".in-addr.arpa.")
		if body == "" {
			return "0.0.0.0/0", "IPv4-net", false, true
		}
		labels := strings.Split(body, ".")
		switch len(labels) {
		case 4:
			// Check RFC 2317 child zone origin first: <first/mask>.<c>.<b>.<a>.in-addr.arpa.
			if first, mask, good := isClasslessLabel(labels[0]); good {
				c, okC := parseOctet(labels[1])
				b, okB := parseOctet(labels[2])
				a, okA := parseOctet(labels[3])
				if okA && okB && okC {
					return fmt.Sprintf("%d.%d.%d.%d/%d", a, b, c, first, mask), "IPv4-net", true, true
				}
			}
			o := [4]int{}
			for i := 0; i < 4; i++ {
				v, good := parseOctet(labels[3-i])
				if !good {
					return "", "", false, false
				}
				o[i] = v
			}
			return fmt.Sprintf("%d.%d.%d.%d", o[0], o[1], o[2], o[3]), "IPv4", false, true
		case 5:
			// RFC 2317 child entry: <lastOctet>.<first/mask>.<c>.<b>.<a>.in-addr.arpa.
			if _, _, good := isClasslessLabel(labels[1]); !good {
				return "", "", false, false
			}
			d, okD := parseOctet(labels[0])
			c, okC := parseOctet(labels[2])
			b, okB := parseOctet(labels[3])
			a, okA := parseOctet(labels[4])
			if !okA || !okB || !okC || !okD {
				return "", "", false, false
			}
			return fmt.Sprintf("%d.%d.%d.%d", a, b, c, d), "IPv4", true, true
		case 1, 2, 3:
			// Non-terminal network node (e.g. 1.168.192.in-addr.arpa. -> 192.168.1.0/24).
			octets := [4]int{}
			for i := 0; i < len(labels); i++ {
				v, good := parseOctet(labels[len(labels)-1-i])
				if !good {
					return "", "", false, false
				}
				octets[i] = v
			}
			return fmt.Sprintf("%d.%d.%d.%d/%d", octets[0], octets[1], octets[2], octets[3], len(labels)*8), "IPv4-net", false, true
		}
		return "", "", false, false
	}

	if strings.HasSuffix(norm, ".ip6.arpa.") {
		body := strings.TrimSuffix(norm, ".ip6.arpa.")
		if body == "" {
			return "::/0", "IPv6-net", false, true
		}
		labels := strings.Split(body, ".")
		if len(labels) > 32 {
			return "", "", false, false
		}
		nibbles := make([]byte, len(labels))
		for i, lbl := range labels {
			if len(lbl) != 1 {
				return "", "", false, false
			}
			ch := lbl[0]
			var v byte
			switch {
			case ch >= '0' && ch <= '9':
				v = ch - '0'
			case ch >= 'a' && ch <= 'f':
				v = ch - 'a' + 10
			default:
				return "", "", false, false
			}
			nibbles[len(labels)-1-i] = v
		}
		var full [32]byte
		copy(full[:], nibbles)
		var raw [16]byte
		for i := 0; i < 16; i++ {
			raw[i] = (full[i*2] << 4) | full[i*2+1]
		}
		ipStr := net.IP(raw[:]).String()
		if len(labels) == 32 {
			return ipStr, "IPv6", false, true
		}
		return fmt.Sprintf("%s/%d", ipStr, len(labels)*4), "IPv6-net", false, true
	}

	return "", "", false, false
}

// ParseReverseIP parses only complete host-level reverse names (IPv4 4-octet / RFC 2317 5-label,
// or IPv6 32-nibble).
func ParseReverseIP(name string) (ipStr, family string, isClassless, ok bool) {
	// Also handle 4-label RFC 2317 zone origin cleanly (ParseReverseName marks it IPv4-net).
	norm := dns.NormalizeDomainName(name)
	if strings.HasSuffix(norm, ".in-addr.arpa.") {
		body := strings.TrimSuffix(norm, ".in-addr.arpa.")
		labels := strings.Split(body, ".")
		if len(labels) == 4 {
			if first, mask, good := isClasslessLabel(labels[0]); good {
				c, okC := parseOctet(labels[1])
				b, okB := parseOctet(labels[2])
				a, okA := parseOctet(labels[3])
				if okA && okB && okC {
					return fmt.Sprintf("%d.%d.%d.%d/%d", a, b, c, first, mask), "IPv4-net", true, false
				}
			}
		}
	}
	parsed, fam, cls, good := ParseReverseName(name)
	if !good || (fam != "IPv4" && fam != "IPv6") {
		return "", "", false, false
	}
	return parsed, fam, cls, true
}

// IPsEqual compares two IP literals by canonical network bytes.
func IPsEqual(a, b string) bool {
	ipa := net.ParseIP(strings.TrimSpace(a))
	ipb := net.ParseIP(strings.TrimSpace(b))
	if ipa == nil || ipb == nil {
		return false
	}
	aHasColon := strings.Contains(a, ":")
	bHasColon := strings.Contains(b, ":")
	if aHasColon != bHasColon {
		return false
	}
	return ipa.Equal(ipb)
}

// DefaultZoneOriginForIP computes the default parent reverse zone origin for an IP address
// (/24 for IPv4, /32 for IPv6).
func DefaultZoneOriginForIP(ipStr string) string {
	raw := strings.TrimSpace(ipStr)
	ip := net.ParseIP(raw)
	if ip == nil {
		return ""
	}
	if !strings.Contains(raw, ":") {
		if v4 := ip.To4(); v4 != nil {
			return fmt.Sprintf("%d.%d.%d.in-addr.arpa.", v4[2], v4[1], v4[0])
		}
	}
	v6 := ip.To16()
	if v6 == nil {
		return ""
	}
	// 32-bit prefix = 8 hex nibbles reversed (matches 8.b.d.0.1.0.0.2.ip6.arpa.).
	const hexd = "0123456789abcdef"
	var parts []string
	for i := 3; i >= 0; i-- {
		b := v6[i]
		parts = append(parts, string(hexd[b&0x0F]), string(hexd[(b>>4)&0x0F]))
	}
	return strings.Join(parts, ".") + ".ip6.arpa."
}

// ParseReverseZoneForCIDR computes the DNS reverse zone origin for an IPv4/IPv6 CIDR.
func ParseReverseZoneForCIDR(cidr, separator string) (origin string, isClassless bool, err error) {
	ip, ipnet, err := net.ParseCIDR(strings.TrimSpace(cidr))
	if err != nil {
		return "", false, fmt.Errorf(core.Tr("无效的 CIDR: %s", "Invalid CIDR: %s"), cidr)
	}
	ones, bits := ipnet.Mask.Size()
	if bits == 32 && !strings.Contains(cidr, ":") {
		v4 := ip.Mask(ipnet.Mask).To4()
		switch {
		case ones == 8:
			return fmt.Sprintf("%d.in-addr.arpa.", v4[0]), false, nil
		case ones == 16:
			return fmt.Sprintf("%d.%d.in-addr.arpa.", v4[1], v4[0]), false, nil
		case ones == 24:
			return fmt.Sprintf("%d.%d.%d.in-addr.arpa.", v4[2], v4[1], v4[0]), false, nil
		case ones >= 25 && ones <= 31:
			sep := normalizeSeparator(separator)
			return fmt.Sprintf("%d%s%d.%d.%d.%d.in-addr.arpa.", v4[3], sep, ones, v4[2], v4[1], v4[0]), true, nil
		default:
			return "", false, fmt.Errorf(core.Tr("IPv4 反向区域 CIDR 仅支持 /8, /16, /24 或 RFC 2317 /25~/31: %s", "IPv4 reverse zone CIDR only supports /8, /16, /24 or RFC 2317 /25../31: %s"), cidr)
		}
	}
	if ones%4 != 0 || ones < 4 || ones > 124 {
		return "", false, fmt.Errorf(core.Tr("IPv6 反向区域 CIDR 前缀长度须为 4 的倍数 (4~124): %s", "IPv6 reverse zone CIDR prefix must be a multiple of 4 (4..124): %s"), cidr)
	}
	v6 := ip.Mask(ipnet.Mask).To16()
	nibCount := ones / 4
	hx := hex.EncodeToString(v6)[:nibCount]
	parts := make([]string, nibCount)
	for i := 0; i < nibCount; i++ {
		parts[nibCount-1-i] = string(hx[i])
	}
	return strings.Join(parts, ".") + ".ip6.arpa.", false, nil
}

func normalizeSeparator(sep string) string {
	if strings.TrimSpace(sep) == "-" {
		return "-"
	}
	return "/"
}

// ComputeDelegationNames computes RFC 2317 parent origin, child origin, and covered range for an IPv4 /25../31 CIDR.
func ComputeDelegationNames(cidr, separator string) (parentOrigin, childOrigin string, ipNet *net.IPNet, err error) {
	ip, ipnet, err := net.ParseCIDR(strings.TrimSpace(cidr))
	if err != nil {
		return "", "", nil, fmt.Errorf(core.Tr("无效的 RFC 2317 CIDR: %s", "Invalid RFC 2317 CIDR: %s"), cidr)
	}
	if strings.Contains(cidr, ":") || ip.To4() == nil {
		return "", "", nil, errors.New(core.Tr("RFC 2317 仅适用于 IPv4 /25~/31 无类子网", "RFC 2317 applies only to IPv4 /25../31 subnets"))
	}
	ones, bits := ipnet.Mask.Size()
	if bits != 32 || ones < 25 || ones > 31 {
		return "", "", nil, fmt.Errorf(core.Tr("RFC 2317 委派掩码须在 /25~/31 之间，当前为 /%d", "RFC 2317 delegation prefix must be /25../31, got /%d"), ones)
	}
	netIP := ip.Mask(ipnet.Mask).To4()
	sep := normalizeSeparator(separator)
	parentOrigin = fmt.Sprintf("%d.%d.%d.in-addr.arpa.", netIP[2], netIP[1], netIP[0])
	childOrigin = fmt.Sprintf("%d%s%d.%s", netIP[3], sep, ones, parentOrigin)
	return parentOrigin, childOrigin, ipnet, nil
}

// ExpandIPRange expands a single IP, CIDR, dash range, or comma/whitespace-separated list
// into up to maxCount canonical IP strings.
func ExpandIPRange(spec string, maxCount int) ([]string, error) {
	if maxCount <= 0 {
		maxCount = MaxBatchScanCount
	}
	s := strings.TrimSpace(spec)
	if s == "" {
		return nil, errors.New(core.Tr("IP 范围不能为空", "IP range cannot be empty"))
	}

	var out []string
	addIP := func(ipStr string) error {
		if len(out) >= maxCount {
			return fmt.Errorf(core.Tr("扫描数量超出上限 %d", "Scan count exceeds limit %d"), maxCount)
		}
		out = append(out, ipStr)
		return nil
	}

	tokens := strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == '\r' || r == '\t' || r == ' '
	})
	for _, tok := range tokens {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		switch {
		case strings.Contains(tok, "/"):
			ip, ipnet, err := net.ParseCIDR(tok)
			if err != nil {
				return nil, fmt.Errorf(core.Tr("无效 CIDR: %s", "Invalid CIDR: %s"), tok)
			}
			cur := append(net.IP(nil), ip.Mask(ipnet.Mask)...)
			if !strings.Contains(tok, ":") {
				cur = cur.To4()
			} else {
				cur = cur.To16()
			}
			for ipnet.Contains(cur) {
				if err := addIP(cur.String()); err != nil {
					return out, nil
				}
				if !incIP(cur) {
					break
				}
			}
		case strings.Contains(tok, "-"):
			parts := strings.SplitN(tok, "-", 2)
			startStr := strings.TrimSpace(parts[0])
			endStr := strings.TrimSpace(parts[1])
			startIP := net.ParseIP(startStr)
			if startIP == nil {
				return nil, fmt.Errorf(core.Tr("无效起始 IP: %s", "Invalid start IP: %s"), startStr)
			}
			if !strings.Contains(startStr, ":") && startIP.To4() != nil {
				s4 := startIP.To4()
				var e4 net.IP
				if endIP := net.ParseIP(endStr); endIP != nil && endIP.To4() != nil && !strings.Contains(endStr, ":") {
					e4 = endIP.To4()
				} else if last, err := strconv.Atoi(endStr); err == nil && last >= 0 && last <= 255 {
					e4 = net.IPv4(s4[0], s4[1], s4[2], byte(last)).To4()
				} else {
					return nil, fmt.Errorf(core.Tr("无效结束 IP: %s", "Invalid end IP: %s"), endStr)
				}
				sv := binary.BigEndian.Uint32(s4)
				ev := binary.BigEndian.Uint32(e4)
				if ev < sv {
					return nil, fmt.Errorf(core.Tr("结束 IP 小于起始 IP: %s", "End IP is less than start IP: %s"), tok)
				}
				for v := sv; ; v++ {
					var b [4]byte
					binary.BigEndian.PutUint32(b[:], v)
					if err := addIP(net.IP(b[:]).String()); err != nil {
						return out, nil
					}
					if v == ev {
						break
					}
				}
			} else {
				s16 := startIP.To16()
				eIP := net.ParseIP(endStr)
				if eIP == nil {
					return nil, fmt.Errorf(core.Tr("无效结束 IPv6: %s", "Invalid end IPv6: %s"), endStr)
				}
				e16 := eIP.To16()
				if compareIPBytes(e16, s16) < 0 {
					return nil, fmt.Errorf(core.Tr("结束 IP 小于起始 IP: %s", "End IP is less than start IP: %s"), tok)
				}
				cur := append(net.IP(nil), s16...)
				for compareIPBytes(cur, e16) <= 0 {
					if err := addIP(cur.String()); err != nil {
						return out, nil
					}
					if !incIP(cur) {
						break
					}
				}
			}
		default:
			ip := net.ParseIP(tok)
			if ip == nil {
				return nil, fmt.Errorf(core.Tr("无效 IP 地址: %s", "Invalid IP address: %s"), tok)
			}
			if !strings.Contains(tok, ":") && ip.To4() != nil {
				if err := addIP(ip.To4().String()); err != nil {
					return out, nil
				}
			} else {
				if err := addIP(ip.To16().String()); err != nil {
					return out, nil
				}
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New(core.Tr("未解析出任何有效 IP", "No valid IPs parsed"))
	}
	return out, nil
}

func incIP(ip net.IP) bool {
	for i := len(ip) - 1; i >= 0; i-- {
		ip[i]++
		if ip[i] != 0 {
			return true
		}
	}
	return false
}

func compareIPBytes(a, b []byte) int {
	for i := 0; i < len(a) && i < len(b); i++ {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	return 0
}
