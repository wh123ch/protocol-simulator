package socks5

import (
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

// RFC 1928 & RFC 1929 constants.
const (
	Version5    byte = 0x05
	AuthVersion byte = 0x01

	MethodNoAuth      byte = 0x00
	MethodGSSAPI      byte = 0x01
	MethodUserPass    byte = 0x02
	MethodNoAccept    byte = 0xFF
	AuthStatusSuccess byte = 0x00
	AuthStatusFailure byte = 0x01

	CmdConnect      byte = 0x01
	CmdBind         byte = 0x02
	CmdUDPAssociate byte = 0x03

	ATYPIPv4   byte = 0x01
	ATYPDomain byte = 0x03
	ATYPIPv6   byte = 0x04

	RepSucceeded           byte = 0x00
	RepGeneralFailure      byte = 0x01
	RepNotAllowedByRuleset byte = 0x02
	RepNetworkUnreachable  byte = 0x03
	RepHostUnreachable     byte = 0x04
	RepConnectionRefused   byte = 0x05
	RepTTLExpired          byte = 0x06
	RepCmdNotSupported     byte = 0x07
	RepATYPNotSupported    byte = 0x08

	MaxFieldLen = 255
)

// Address represents a SOCKS5 DST.ADDR / BND.ADDR field (RFC 1928 §5).
type Address struct {
	ATYP   byte
	IP     net.IP
	Domain string
}

func (a Address) String() string {
	switch a.ATYP {
	case ATYPIPv4, ATYPIPv6:
		if a.IP != nil {
			return a.IP.String()
		}
		if a.ATYP == ATYPIPv6 {
			return "::"
		}
		return "0.0.0.0"
	case ATYPDomain:
		return a.Domain
	default:
		return ""
	}
}

// HostPort formats the address with port using net.JoinHostPort.
func (a Address) HostPort(port uint16) string {
	return net.JoinHostPort(a.String(), strconv.Itoa(int(port)))
}

// IsUnspecified reports whether the address is all zeros (e.g. 0.0.0.0 or ::).
func (a Address) IsUnspecified() bool {
	switch a.ATYP {
	case ATYPIPv4, ATYPIPv6:
		return len(a.IP) == 0 || a.IP.IsUnspecified()
	case ATYPDomain:
		return a.Domain == ""
	default:
		return true
	}
}

// AddrFromHost converts a host string and optional ATYP preference ("auto"|"ipv4"|"domain"|"ipv6")
// into a SOCKS5 Address.
func AddrFromHost(host string, pref string) (Address, error) {
	h := strings.TrimSpace(host)
	p := strings.ToLower(strings.TrimSpace(pref))
	if h == "" {
		if p == "ipv6" {
			return Address{ATYP: ATYPIPv6, IP: net.IPv6zero}, nil
		}
		return Address{ATYP: ATYPIPv4, IP: net.IPv4zero.To4()}, nil
	}
	if p == "domain" {
		if len(h) > MaxFieldLen {
			return Address{}, fmt.Errorf(core.Tr("域名长度 %d 超过 255 字节", "Domain length %d exceeds 255 bytes"), len(h))
		}
		return Address{ATYP: ATYPDomain, Domain: h}, nil
	}
	if ip := net.ParseIP(h); ip != nil {
		if p == "ipv6" {
			return Address{ATYP: ATYPIPv6, IP: ip.To16()}, nil
		}
		if p == "ipv4" {
			v4 := ip.To4()
			if v4 == nil {
				return Address{}, fmt.Errorf(core.Tr("%s 不是合法 IPv4 地址", "%s is not a valid IPv4 address"), h)
			}
			return Address{ATYP: ATYPIPv4, IP: v4}, nil
		}
		if v4 := ip.To4(); v4 != nil {
			return Address{ATYP: ATYPIPv4, IP: v4}, nil
		}
		return Address{ATYP: ATYPIPv6, IP: ip.To16()}, nil
	}
	if p == "ipv4" || p == "ipv6" {
		return Address{}, fmt.Errorf(core.Tr("%s 不是合法 %s 地址", "%s is not a valid %s address"), h, strings.ToUpper(p))
	}
	if len(h) > MaxFieldLen {
		return Address{}, fmt.Errorf(core.Tr("域名长度 %d 超过 255 字节", "Domain length %d exceeds 255 bytes"), len(h))
	}
	return Address{ATYP: ATYPDomain, Domain: h}, nil
}

// AddrFromNetAddr extracts a SOCKS5 Address and port from a net.Addr.
func AddrFromNetAddr(na net.Addr) (Address, uint16) {
	switch v := na.(type) {
	case *net.TCPAddr:
		return addrFromIP(v.IP), uint16(v.Port)
	case *net.UDPAddr:
		return addrFromIP(v.IP), uint16(v.Port)
	default:
		if na == nil {
			return Address{ATYP: ATYPIPv4, IP: net.IPv4zero.To4()}, 0
		}
		h, pStr, err := net.SplitHostPort(na.String())
		if err != nil {
			return Address{ATYP: ATYPIPv4, IP: net.IPv4zero.To4()}, 0
		}
		port, _ := strconv.Atoi(pStr)
		if ip := net.ParseIP(h); ip != nil {
			return addrFromIP(ip), uint16(port)
		}
		return Address{ATYP: ATYPIPv4, IP: net.IPv4zero.To4()}, uint16(port)
	}
}

func addrFromIP(ip net.IP) Address {
	if ip == nil {
		return Address{ATYP: ATYPIPv4, IP: net.IPv4zero.To4()}
	}
	if v4 := ip.To4(); v4 != nil {
		return Address{ATYP: ATYPIPv4, IP: v4}
	}
	return Address{ATYP: ATYPIPv6, IP: ip.To16()}
}

// EncodeAddr serializes ATYP + DST.ADDR/BND.ADDR.
func EncodeAddr(a Address) ([]byte, error) {
	switch a.ATYP {
	case ATYPIPv4:
		v4 := a.IP.To4()
		if v4 == nil {
			v4 = net.IPv4zero.To4()
		}
		out := make([]byte, 1+4)
		out[0] = ATYPIPv4
		copy(out[1:], v4)
		return out, nil
	case ATYPDomain:
		if len(a.Domain) == 0 || len(a.Domain) > MaxFieldLen {
			return nil, fmt.Errorf(core.Tr("域名长度非法: %d (RFC 1928 要求 1..255)", "Invalid domain length: %d (RFC 1928 requires 1..255)"), len(a.Domain))
		}
		out := make([]byte, 2+len(a.Domain))
		out[0] = ATYPDomain
		out[1] = byte(len(a.Domain))
		copy(out[2:], a.Domain)
		return out, nil
	case ATYPIPv6:
		v6 := a.IP.To16()
		if v6 == nil {
			v6 = net.IPv6zero
		}
		out := make([]byte, 1+16)
		out[0] = ATYPIPv6
		copy(out[1:], v6)
		return out, nil
	default:
		return nil, fmt.Errorf(core.Tr("不支持的地址类型 ATYP=0x%02X", "Unsupported address type ATYP=0x%02X"), a.ATYP)
	}
}

// DecodeAddr parses ATYP + ADDR starting at b[0] and returns remaining offset.
func DecodeAddr(b []byte) (Address, int, error) {
	if len(b) < 1 {
		return Address{}, 0, errors.New(core.Tr("缺少 ATYP 字段", "Missing ATYP field"))
	}
	atyp := b[0]
	switch atyp {
	case ATYPIPv4:
		if len(b) < 1+4 {
			return Address{}, 0, fmt.Errorf(core.Tr("IPv4 地址截断: 实际 %dB, 需要 5B", "Truncated IPv4 address: got %dB, need 5B"), len(b))
		}
		ip := make(net.IP, 4)
		copy(ip, b[1:5])
		return Address{ATYP: ATYPIPv4, IP: ip}, 5, nil
	case ATYPDomain:
		if len(b) < 2 {
			return Address{}, 0, errors.New(core.Tr("DOMAINNAME 缺少长度字节", "DOMAINNAME missing length byte"))
		}
		n := int(b[1])
		if n == 0 {
			return Address{}, 0, errors.New(core.Tr("DOMAINNAME 长度为 0", "DOMAINNAME length is 0"))
		}
		if len(b) < 2+n {
			return Address{}, 0, fmt.Errorf(core.Tr("DOMAINNAME 截断: 实际 %dB, 需要 %dB", "DOMAINNAME truncated: got %dB, need %dB"), len(b), 2+n)
		}
		return Address{ATYP: ATYPDomain, Domain: string(b[2 : 2+n])}, 2 + n, nil
	case ATYPIPv6:
		if len(b) < 1+16 {
			return Address{}, 0, fmt.Errorf(core.Tr("IPv6 地址截断: 实际 %dB, 需要 17B", "Truncated IPv6 address: got %dB, need 17B"), len(b))
		}
		ip := make(net.IP, 16)
		copy(ip, b[1:17])
		return Address{ATYP: ATYPIPv6, IP: ip}, 17, nil
	default:
		return Address{ATYP: atyp}, 0, fmt.Errorf(core.Tr("不支持的地址类型 ATYP=0x%02X", "Unsupported address type ATYP=0x%02X"), atyp)
	}
}

func readAddrFromReader(r io.Reader) (Address, []byte, error) {
	var atypBuf [1]byte
	if _, err := io.ReadFull(r, atypBuf[:]); err != nil {
		return Address{}, nil, err
	}
	atyp := atypBuf[0]
	switch atyp {
	case ATYPIPv4:
		raw := make([]byte, 5)
		raw[0] = atyp
		if _, err := io.ReadFull(r, raw[1:]); err != nil {
			return Address{}, raw[:1], err
		}
		ip := make(net.IP, 4)
		copy(ip, raw[1:5])
		return Address{ATYP: ATYPIPv4, IP: ip}, raw, nil
	case ATYPDomain:
		var lenBuf [1]byte
		if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
			return Address{}, []byte{atyp}, err
		}
		n := int(lenBuf[0])
		if n == 0 {
			return Address{ATYP: ATYPDomain}, []byte{atyp, 0}, errors.New(core.Tr("DOMAINNAME 长度为 0", "DOMAINNAME length is 0"))
		}
		raw := make([]byte, 2+n)
		raw[0] = atyp
		raw[1] = lenBuf[0]
		if _, err := io.ReadFull(r, raw[2:]); err != nil {
			return Address{ATYP: ATYPDomain}, raw[:2], err
		}
		return Address{ATYP: ATYPDomain, Domain: string(raw[2:])}, raw, nil
	case ATYPIPv6:
		raw := make([]byte, 17)
		raw[0] = atyp
		if _, err := io.ReadFull(r, raw[1:]); err != nil {
			return Address{}, raw[:1], err
		}
		ip := make(net.IP, 16)
		copy(ip, raw[1:17])
		return Address{ATYP: ATYPIPv6, IP: ip}, raw, nil
	default:
		return Address{ATYP: atyp}, []byte{atyp}, &ATYPError{ATYP: atyp}
	}
}

// ATYPError indicates an unsupported SOCKS5 address type (maps to REP=0x08).
type ATYPError struct{ ATYP byte }

func (e *ATYPError) Error() string {
	return fmt.Sprintf(core.Tr("不支持的地址类型 ATYP=0x%02X (%s)", "Unsupported address type ATYP=0x%02X (%s)"), e.ATYP, ATYPName(e.ATYP))
}

// Greeting is a client method negotiation message (RFC 1928 §3).
type Greeting struct {
	Version byte
	Methods []byte
}

func EncodeGreeting(methods []byte) ([]byte, error) {
	if len(methods) == 0 || len(methods) > MaxFieldLen {
		return nil, fmt.Errorf(core.Tr("NMETHODS 非法: %d (要求 1..255)", "Invalid NMETHODS: %d (requires 1..255)"), len(methods))
	}
	out := make([]byte, 2+len(methods))
	out[0] = Version5
	out[1] = byte(len(methods))
	copy(out[2:], methods)
	return out, nil
}

func ReadGreeting(r io.Reader) (Greeting, []byte, error) {
	var hdr [2]byte
	n, err := io.ReadFull(r, hdr[:])
	if err != nil {
		return Greeting{}, hdr[:n], err
	}
	g := Greeting{Version: hdr[0]}
	if hdr[0] != Version5 {
		return g, hdr[:], fmt.Errorf(core.Tr("不支持的 SOCKS 版本 VER=0x%02X (期望 0x05)", "Unsupported SOCKS version VER=0x%02X (expected 0x05)"), hdr[0])
	}
	nm := int(hdr[1])
	if nm == 0 {
		return g, hdr[:], errors.New(core.Tr("NMETHODS 不能为 0 (RFC 1928 §3)", "NMETHODS must not be 0 (RFC 1928 §3)"))
	}
	raw := make([]byte, 2+nm)
	copy(raw, hdr[:])
	m, err := io.ReadFull(r, raw[2:])
	if err != nil {
		return g, raw[:2+m], err
	}
	g.Methods = append([]byte(nil), raw[2:]...)
	return g, raw, nil
}

// EncodeMethodChoice encodes the server's 2-byte method selection reply.
func EncodeMethodChoice(method byte) []byte {
	return []byte{Version5, method}
}

func ReadMethodChoice(r io.Reader) (byte, []byte, error) {
	var raw [2]byte
	n, err := io.ReadFull(r, raw[:])
	if err != nil {
		return 0, raw[:n], err
	}
	if raw[0] != Version5 {
		return raw[1], raw[:], fmt.Errorf(core.Tr("服务端返回非 SOCKS5 版本 VER=0x%02X", "Server returned non-SOCKS5 version VER=0x%02X"), raw[0])
	}
	return raw[1], raw[:], nil
}

// AuthRequest represents an RFC 1929 Username/Password request.
type AuthRequest struct {
	Version  byte
	Username string
	Password string
}

func EncodeAuthRequest(username, password string) ([]byte, error) {
	ub := []byte(username)
	pb := []byte(password)
	if len(ub) == 0 || len(ub) > MaxFieldLen {
		return nil, fmt.Errorf(core.Tr("用户名长度非法: %d (RFC 1929 要求 1..255)", "Invalid username length: %d (RFC 1929 requires 1..255)"), len(ub))
	}
	if len(pb) == 0 || len(pb) > MaxFieldLen {
		return nil, fmt.Errorf(core.Tr("密码长度非法: %d (RFC 1929 要求 1..255)", "Invalid password length: %d (RFC 1929 requires 1..255)"), len(pb))
	}
	out := make([]byte, 3+len(ub)+len(pb))
	out[0] = AuthVersion
	out[1] = byte(len(ub))
	copy(out[2:], ub)
	out[2+len(ub)] = byte(len(pb))
	copy(out[3+len(ub):], pb)
	return out, nil
}

func ReadAuthRequest(r io.Reader) (AuthRequest, []byte, error) {
	var hdr [2]byte
	n, err := io.ReadFull(r, hdr[:])
	if err != nil {
		return AuthRequest{}, hdr[:n], err
	}
	req := AuthRequest{Version: hdr[0]}
	raw := append([]byte(nil), hdr[:]...)
	if hdr[0] != AuthVersion {
		return req, raw, fmt.Errorf(core.Tr("RFC 1929 子协商版本非法 VER=0x%02X (期望 0x01)", "Invalid RFC 1929 subnegotiation version VER=0x%02X (expected 0x01)"), hdr[0])
	}
	ulen := int(hdr[1])
	if ulen == 0 {
		return req, raw, errors.New(core.Tr("RFC 1929 用户名长度 ULEN=0 非法", "Invalid RFC 1929 username length ULEN=0"))
	}
	ub := make([]byte, ulen)
	un, err := io.ReadFull(r, ub)
	raw = append(raw, ub[:un]...)
	if err != nil {
		return req, raw, err
	}
	req.Username = string(ub)

	var plenBuf [1]byte
	pn, err := io.ReadFull(r, plenBuf[:])
	raw = append(raw, plenBuf[:pn]...)
	if err != nil {
		return req, raw, err
	}
	plen := int(plenBuf[0])
	if plen == 0 {
		return req, raw, errors.New(core.Tr("RFC 1929 密码长度 PLEN=0 非法", "Invalid RFC 1929 password length PLEN=0"))
	}
	pb := make([]byte, plen)
	pm, err := io.ReadFull(r, pb)
	raw = append(raw, pb[:pm]...)
	if err != nil {
		return req, raw, err
	}
	req.Password = string(pb)
	return req, raw, nil
}

func EncodeAuthReply(status byte) []byte {
	return []byte{AuthVersion, status}
}

func ReadAuthReply(r io.Reader) (byte, []byte, error) {
	var raw [2]byte
	n, err := io.ReadFull(r, raw[:])
	if err != nil {
		return 0, raw[:n], err
	}
	if raw[0] != AuthVersion {
		return raw[1], raw[:], fmt.Errorf(core.Tr("RFC 1929 认证应答版本非法 VER=0x%02X (期望 0x01)", "Invalid RFC 1929 auth reply version VER=0x%02X (expected 0x01)"), raw[0])
	}
	return raw[1], raw[:], nil
}

// Request represents a SOCKS5 relay request (RFC 1928 §4).
type Request struct {
	Version byte
	Cmd     byte
	RSV     byte
	Addr    Address
	Port    uint16
}

func EncodeRequest(cmd byte, addr Address, port uint16) ([]byte, error) {
	ab, err := EncodeAddr(addr)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 3+len(ab)+2)
	out[0] = Version5
	out[1] = cmd
	out[2] = 0x00
	copy(out[3:], ab)
	binary.BigEndian.PutUint16(out[3+len(ab):], port)
	return out, nil
}

func ReadRequest(r io.Reader) (Request, []byte, error) {
	var hdr [3]byte
	n, err := io.ReadFull(r, hdr[:])
	if err != nil {
		return Request{}, hdr[:n], err
	}
	req := Request{Version: hdr[0], Cmd: hdr[1], RSV: hdr[2]}
	raw := append([]byte(nil), hdr[:]...)
	if hdr[0] != Version5 {
		return req, raw, fmt.Errorf(core.Tr("请求版本非法 VER=0x%02X (期望 0x05)", "Invalid request version VER=0x%02X (expected 0x05)"), hdr[0])
	}
	addr, addrRaw, err := readAddrFromReader(r)
	raw = append(raw, addrRaw...)
	req.Addr = addr
	if err != nil {
		return req, raw, err
	}
	var portBuf [2]byte
	pn, err := io.ReadFull(r, portBuf[:])
	raw = append(raw, portBuf[:pn]...)
	if err != nil {
		return req, raw, err
	}
	req.Port = binary.BigEndian.Uint16(portBuf[:])
	if hdr[2] != 0x00 {
		return req, raw, fmt.Errorf(core.Tr("保留字段 RSV=0x%02X 非零 (RFC 1928 要求 0x00)", "Reserved field RSV=0x%02X is non-zero (RFC 1928 requires 0x00)"), hdr[2])
	}
	return req, raw, nil
}

// Reply represents a SOCKS5 server reply (RFC 1928 §6).
type Reply struct {
	Version byte
	Rep     byte
	RSV     byte
	Addr    Address
	Port    uint16
}

func EncodeReply(rep byte, addr Address, port uint16) ([]byte, error) {
	ab, err := EncodeAddr(addr)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 3+len(ab)+2)
	out[0] = Version5
	out[1] = rep
	out[2] = 0x00
	copy(out[3:], ab)
	binary.BigEndian.PutUint16(out[3+len(ab):], port)
	return out, nil
}

func ReadReply(r io.Reader) (Reply, []byte, error) {
	var hdr [3]byte
	n, err := io.ReadFull(r, hdr[:])
	if err != nil {
		return Reply{}, hdr[:n], err
	}
	rep := Reply{Version: hdr[0], Rep: hdr[1], RSV: hdr[2]}
	raw := append([]byte(nil), hdr[:]...)
	if hdr[0] != Version5 {
		return rep, raw, fmt.Errorf(core.Tr("应答版本非法 VER=0x%02X (期望 0x05)", "Invalid reply version VER=0x%02X (expected 0x05)"), hdr[0])
	}
	addr, addrRaw, err := readAddrFromReader(r)
	raw = append(raw, addrRaw...)
	rep.Addr = addr
	if err != nil {
		return rep, raw, err
	}
	var portBuf [2]byte
	pn, err := io.ReadFull(r, portBuf[:])
	raw = append(raw, portBuf[:pn]...)
	if err != nil {
		return rep, raw, err
	}
	rep.Port = binary.BigEndian.Uint16(portBuf[:])
	return rep, raw, nil
}

// UDPDatagram represents an encapsulated SOCKS5 UDP request/reply (RFC 1928 §7).
type UDPDatagram struct {
	RSV  uint16
	Frag byte
	Addr Address
	Port uint16
	Data []byte
}

func EncodeUDPDatagram(frag byte, addr Address, port uint16, data []byte) ([]byte, error) {
	ab, err := EncodeAddr(addr)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 3+len(ab)+2+len(data))
	out[0], out[1] = 0x00, 0x00
	out[2] = frag
	copy(out[3:], ab)
	binary.BigEndian.PutUint16(out[3+len(ab):], port)
	copy(out[3+len(ab)+2:], data)
	return out, nil
}

func DecodeUDPDatagram(raw []byte) (UDPDatagram, error) {
	if len(raw) < 4 {
		return UDPDatagram{}, fmt.Errorf(core.Tr("UDP 封装报文过短: %dB (至少 4B)", "UDP encapsulated datagram too short: %dB (minimum 4B)"), len(raw))
	}
	d := UDPDatagram{
		RSV:  binary.BigEndian.Uint16(raw[0:2]),
		Frag: raw[2],
	}
	addr, off, err := DecodeAddr(raw[3:])
	if err != nil {
		return d, err
	}
	d.Addr = addr
	pos := 3 + off
	if len(raw) < pos+2 {
		return d, fmt.Errorf(core.Tr("UDP 封装缺少端口字段: 实际 %dB, 需要 %dB", "UDP datagram missing port field: got %dB, need %dB"), len(raw), pos+2)
	}
	d.Port = binary.BigEndian.Uint16(raw[pos : pos+2])
	d.Data = append([]byte(nil), raw[pos+2:]...)
	return d, nil
}

// MethodName returns a human-readable RFC 1928 method label.
func MethodName(m byte) string {
	switch m {
	case MethodNoAuth:
		return core.Tr("NO AUTHENTICATION REQUIRED (无需认证)", "NO AUTHENTICATION REQUIRED")
	case MethodGSSAPI:
		return core.Tr("GSSAPI (RFC 1961，已知边界不支持协商)", "GSSAPI (RFC 1961, negotiation not supported)")
	case MethodUserPass:
		return core.Tr("USERNAME/PASSWORD (RFC 1929 用户名/密码)", "USERNAME/PASSWORD (RFC 1929)")
	case MethodNoAccept:
		return core.Tr("NO ACCEPTABLE METHODS (无可接受认证方法)", "NO ACCEPTABLE METHODS")
	default:
		if m >= 0x03 && m <= 0x7F {
			return fmt.Sprintf("IANA ASSIGNED (0x%02X)", m)
		}
		return fmt.Sprintf("PRIVATE METHOD (0x%02X)", m)
	}
}

// CmdName returns a human-readable RFC 1928 command label.
func CmdName(cmd byte) string {
	switch cmd {
	case CmdConnect:
		return core.Tr("CONNECT (TCP 代理连接)", "CONNECT (TCP proxy)")
	case CmdBind:
		return core.Tr("BIND (入站二次 TCP 监听)", "BIND (inbound TCP listener)")
	case CmdUDPAssociate:
		return core.Tr("UDP ASSOCIATE (UDP 中继关联)", "UDP ASSOCIATE (UDP relay)")
	default:
		return fmt.Sprintf(core.Tr("未知命令 (0x%02X)", "Unknown command (0x%02X)"), cmd)
	}
}

// ATYPName returns a human-readable RFC 1928 address type label.
func ATYPName(atyp byte) string {
	switch atyp {
	case ATYPIPv4:
		return "IPv4 (4B)"
	case ATYPDomain:
		return core.Tr("DOMAINNAME (变长域名)", "DOMAINNAME (variable-length domain)")
	case ATYPIPv6:
		return "IPv6 (16B)"
	default:
		return fmt.Sprintf(core.Tr("不支持的 ATYP (0x%02X)", "Unsupported ATYP (0x%02X)"), atyp)
	}
}

// RepCodeText returns RFC 1928 §6 reply code with hex + Chinese explanation.
func RepCodeText(rep byte) string {
	switch rep {
	case RepSucceeded:
		return core.Tr("0x00 成功 (succeeded)", "0x00 Succeeded")
	case RepGeneralFailure:
		return core.Tr("0x01 通用 SOCKS 服务器故障 (general failure)", "0x01 General SOCKS server failure")
	case RepNotAllowedByRuleset:
		return core.Tr("0x02 规则集不允许连接 (not allowed by ruleset)", "0x02 Connection not allowed by ruleset")
	case RepNetworkUnreachable:
		return core.Tr("0x03 网络不可达 (network unreachable)", "0x03 Network unreachable")
	case RepHostUnreachable:
		return core.Tr("0x04 主机不可达 (host unreachable)", "0x04 Host unreachable")
	case RepConnectionRefused:
		return core.Tr("0x05 连接被拒绝 (connection refused)", "0x05 Connection refused")
	case RepTTLExpired:
		return core.Tr("0x06 TTL 超时 (TTL expired)", "0x06 TTL expired")
	case RepCmdNotSupported:
		return core.Tr("0x07 不支持的命令 (command not supported)", "0x07 Command not supported")
	case RepATYPNotSupported:
		return core.Tr("0x08 不支持的地址类型 (address type not supported)", "0x08 Address type not supported")
	default:
		return fmt.Sprintf(core.Tr("0x%02X 未分配应答码 (unassigned)", "0x%02X Unassigned reply code"), rep)
	}
}

// ParseHexString parses hex strings with optional spaces, colons, hyphens, or 0x prefixes.
func ParseHexString(s string) ([]byte, error) {
	cleaned := strings.NewReplacer(" ", "", "\t", "", "\r", "", "\n", "", ":", "", "-", "", "0x", "", "0X", "").Replace(strings.TrimSpace(s))
	if cleaned == "" {
		return nil, errors.New(core.Tr("Hex 字符串为空", "Hex string is empty"))
	}
	if len(cleaned)%2 != 0 {
		return nil, errors.New(core.Tr("Hex 字符串长度必须为偶数", "Hex string length must be even"))
	}
	return hex.DecodeString(cleaned)
}
