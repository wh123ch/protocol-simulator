// Package dhcp implements DHCPv4 (RFC 2131 / RFC 2132) over UDP (67/68),
// including full DORA, RENEW/REBIND/INIT-REBOOT, DECLINE, RELEASE, INFORM,
// static reservations, pool management, and multi-client simulation.
package dhcp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"protosim/core"
)

const (
	ProtocolID           = "dhcp"
	DefaultPort          = 67 // bootps
	DefaultClientPort    = 68 // bootpc
	ServerConfigFileName = "dhcp-server.json"

	HeaderLen     = 236
	CookieLen     = 4
	MinPacketLen  = HeaderLen + CookieLen // 240B
	OpBootRequest = byte(1)
	OpBootReply   = byte(2)
	HTypeEthernet = byte(1)
	HLenEthernet  = byte(6)
	FlagBroadcast = uint16(0x8000)

	// RFC 2132 §9.6 Option 53 DHCP Message Types
	MsgDiscover byte = 1
	MsgOffer    byte = 2
	MsgRequest  byte = 3
	MsgDecline  byte = 4
	MsgAck      byte = 5
	MsgNak      byte = 6
	MsgRelease  byte = 7
	MsgInform   byte = 8

	// RFC 2132 Option Codes
	OptPad              byte = 0
	OptSubnetMask       byte = 1
	OptRouter           byte = 3
	OptDNS              byte = 6
	OptHostName         byte = 12
	OptDomainName       byte = 15
	OptBroadcastAddr    byte = 28
	OptNTPServers       byte = 42
	OptVendorSpecific   byte = 43
	OptRequestedIP      byte = 50
	OptLeaseTime        byte = 51
	OptOptionOverload   byte = 52
	OptMsgType          byte = 53
	OptServerID         byte = 54
	OptParamRequestList byte = 55
	OptMessage          byte = 56
	OptMaxMsgSize       byte = 57
	OptRenewalTimeT1    byte = 58
	OptRebindingTimeT2  byte = 59
	OptVendorClassID    byte = 60
	OptClientID         byte = 61
	OptTFTPServer       byte = 66
	OptBootfileName     byte = 67
	OptRelayAgentInfo   byte = 82  // RFC 3046
	OptClasslessRoute   byte = 121 // RFC 3442
	OptEnd              byte = 255
)

var MagicCookie = [4]byte{0x63, 0x82, 0x53, 0x63}

type Option struct {
	Code byte
	Data []byte
}

// Packet models a RFC 2131 DHCPv4 message.
type Packet struct {
	Op      byte
	HType   byte
	HLen    byte
	Hops    byte
	XID     uint32
	Secs    uint16
	Flags   uint16
	CIAddr  net.IP
	YIAddr  net.IP
	SIAddr  net.IP
	GIAddr  net.IP
	CHAddr  [16]byte
	SName   string
	File    string
	Options []Option
}

func (p *Packet) MAC() net.HardwareAddr {
	n := int(p.HLen)
	if n <= 0 || n > 16 {
		n = 6
	}
	hw := make(net.HardwareAddr, n)
	copy(hw, p.CHAddr[:n])
	return hw
}

func (p *Packet) SetMAC(hw net.HardwareAddr) {
	for i := range p.CHAddr {
		p.CHAddr[i] = 0
	}
	if len(hw) > 16 {
		hw = hw[:16]
	}
	copy(p.CHAddr[:], hw)
	p.HType = HTypeEthernet
	p.HLen = byte(len(hw))
}

func (p *Packet) GetOption(code byte) ([]byte, bool) {
	for _, o := range p.Options {
		if o.Code == code {
			return o.Data, true
		}
	}
	return nil, false
}

func (p *Packet) AddOption(code byte, data []byte) {
	p.Options = append(p.Options, Option{Code: code, Data: append([]byte(nil), data...)})
}

func (p *Packet) AddIP(code byte, ip net.IP) {
	if v4 := ip.To4(); v4 != nil {
		p.AddOption(code, v4)
	}
}

func (p *Packet) AddIPs(code byte, ips []net.IP) {
	var buf []byte
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			buf = append(buf, v4...)
		}
	}
	if len(buf) > 0 {
		p.AddOption(code, buf)
	}
}

func (p *Packet) AddU32(code byte, v uint32) {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	p.AddOption(code, b[:])
}

func (p *Packet) AddU16(code byte, v uint16) {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], v)
	p.AddOption(code, b[:])
}

func (p *Packet) GetMsgType() byte {
	if b, ok := p.GetOption(OptMsgType); ok && len(b) >= 1 {
		return b[0]
	}
	return 0
}

func (p *Packet) GetIP(code byte) net.IP {
	if b, ok := p.GetOption(code); ok && len(b) >= 4 {
		return net.IPv4(b[0], b[1], b[2], b[3]).To4()
	}
	return nil
}

func (p *Packet) GetIPs(code byte) []net.IP {
	b, ok := p.GetOption(code)
	if !ok {
		return nil
	}
	var out []net.IP
	for i := 0; i+4 <= len(b); i += 4 {
		out = append(out, net.IPv4(b[i], b[i+1], b[i+2], b[i+3]).To4())
	}
	return out
}

func (p *Packet) GetU32(code byte) (uint32, bool) {
	if b, ok := p.GetOption(code); ok && len(b) >= 4 {
		return binary.BigEndian.Uint32(b[:4]), true
	}
	return 0, false
}

func (p *Packet) GetString(code byte) string {
	if b, ok := p.GetOption(code); ok {
		return strings.TrimRight(string(b), "\x00")
	}
	return ""
}

func (p *Packet) GetPRL() []byte {
	if b, ok := p.GetOption(OptParamRequestList); ok {
		return b
	}
	return nil
}

func (p *Packet) ClientKey() string {
	if cid, ok := p.GetOption(OptClientID); ok && len(cid) > 0 {
		return fmt.Sprintf("cid:%X", cid)
	}
	return "mac:" + strings.ToUpper(p.MAC().String())
}

// Encode serializes Packet into wire bytes with magic cookie & Option 255 End.
func (p *Packet) Encode() []byte {
	buf := make([]byte, MinPacketLen, 576)
	buf[0] = p.Op
	buf[1] = p.HType
	if buf[1] == 0 {
		buf[1] = HTypeEthernet
	}
	buf[2] = p.HLen
	if buf[2] == 0 {
		buf[2] = HLenEthernet
	}
	buf[3] = p.Hops
	binary.BigEndian.PutUint32(buf[4:8], p.XID)
	binary.BigEndian.PutUint16(buf[8:10], p.Secs)
	binary.BigEndian.PutUint16(buf[10:12], p.Flags)
	putIP4(buf[12:16], p.CIAddr)
	putIP4(buf[16:20], p.YIAddr)
	putIP4(buf[20:24], p.SIAddr)
	putIP4(buf[24:28], p.GIAddr)
	copy(buf[28:44], p.CHAddr[:])
	copy(buf[44:108], []byte(p.SName))
	copy(buf[108:236], []byte(p.File))
	copy(buf[236:240], MagicCookie[:])

	for _, o := range p.Options {
		if o.Code == OptPad || o.Code == OptEnd {
			continue
		}
		if len(o.Data) > 255 {
			buf = append(buf, o.Code, 255)
			buf = append(buf, o.Data[:255]...)
			continue
		}
		buf = append(buf, o.Code, byte(len(o.Data)))
		buf = append(buf, o.Data...)
	}
	buf = append(buf, OptEnd)
	// RFC 2131/1542 interop: pad to 300 bytes minimum (optional, widely expected)
	if len(buf) < 300 {
		buf = append(buf, make([]byte, 300-len(buf))...)
	}
	return buf
}

func putIP4(dst []byte, ip net.IP) {
	if v4 := ip.To4(); v4 != nil {
		copy(dst, v4)
	}
}

// Decode parses raw DHCPv4 bytes, validating header length, magic cookie, and Option 52 Overload.
func Decode(raw []byte) (*Packet, error) {
	if len(raw) < MinPacketLen {
		return nil, fmt.Errorf(core.Tr("DHCP 报文过短: %d 字节 (最小 %d)", "DHCP packet too short: %d bytes (min %d)"), len(raw), MinPacketLen)
	}
	if !bytes.Equal(raw[236:240], MagicCookie[:]) {
		return nil, fmt.Errorf(core.Tr("DHCP Magic Cookie 非法: %02X %02X %02X %02X (期望 63 82 53 63)", "Invalid DHCP Magic Cookie: %02X %02X %02X %02X (expected 63 82 53 63)"), raw[236], raw[237], raw[238], raw[239])
	}
	p := &Packet{
		Op:     raw[0],
		HType:  raw[1],
		HLen:   raw[2],
		Hops:   raw[3],
		XID:    binary.BigEndian.Uint32(raw[4:8]),
		Secs:   binary.BigEndian.Uint16(raw[8:10]),
		Flags:  binary.BigEndian.Uint16(raw[10:12]),
		CIAddr: net.IPv4(raw[12], raw[13], raw[14], raw[15]).To4(),
		YIAddr: net.IPv4(raw[16], raw[17], raw[18], raw[19]).To4(),
		SIAddr: net.IPv4(raw[20], raw[21], raw[22], raw[23]).To4(),
		GIAddr: net.IPv4(raw[24], raw[25], raw[26], raw[27]).To4(),
		SName:  cstr(raw[44:108]),
		File:   cstr(raw[108:236]),
	}
	copy(p.CHAddr[:], raw[28:44])

	opts, overload, err := parseOptions(raw[240:])
	if err != nil {
		return p, err
	}
	p.Options = opts
	// RFC 2131 §4.1: parse 'file' before 'sname' when Option 52 (Overload) is present.
	if overload&0x01 != 0 {
		if fOpts, _, e := parseOptions(raw[108:236]); e == nil {
			p.Options = append(p.Options, fOpts...)
			p.File = ""
		}
	}
	if overload&0x02 != 0 {
		if sOpts, _, e := parseOptions(raw[44:108]); e == nil {
			p.Options = append(p.Options, sOpts...)
			p.SName = ""
		}
	}
	return p, nil
}

func parseOptions(src []byte) ([]Option, byte, error) {
	var out []Option
	var overload byte
	for i := 0; i < len(src); {
		code := src[i]
		i++
		if code == OptPad {
			continue
		}
		if code == OptEnd {
			return out, overload, nil
		}
		if i >= len(src) {
			return out, overload, fmt.Errorf(core.Tr("Option %d 缺少长度字节", "Option %d missing length byte"), code)
		}
		l := int(src[i])
		i++
		if i+l > len(src) {
			return out, overload, fmt.Errorf(core.Tr("Option %d 长度越界 (声明 %d, 剩余 %d)", "Option %d length out of bounds (declared %d, remaining %d)"), code, l, len(src)-i)
		}
		val := append([]byte(nil), src[i:i+l]...)
		if code == OptOptionOverload && l >= 1 {
			overload = val[0]
		}
		out = append(out, Option{Code: code, Data: val})
		i += l
	}
	return out, overload, nil
}

func cstr(b []byte) string {
	idx := bytes.IndexByte(b, 0)
	if idx >= 0 {
		b = b[:idx]
	}
	return string(b)
}

func ipToU32(ip net.IP) uint32 {
	v4 := ip.To4()
	if v4 == nil {
		return 0
	}
	return binary.BigEndian.Uint32(v4)
}

func u32ToIP(v uint32) net.IP {
	return net.IPv4(byte(v>>24), byte(v>>16), byte(v>>8), byte(v)).To4()
}

func isZeroIP(ip net.IP) bool {
	v4 := ip.To4()
	return v4 == nil || (v4[0] == 0 && v4[1] == 0 && v4[2] == 0 && v4[3] == 0)
}

func parseIPList(s string) []net.IP {
	var out []net.IP
	for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\n' }) {
		if ip := net.ParseIP(strings.TrimSpace(part)).To4(); ip != nil {
			out = append(out, ip)
		}
	}
	return out
}

func formatIPList(ips []net.IP) string {
	var parts []string
	for _, ip := range ips {
		if ip != nil {
			parts = append(parts, ip.String())
		}
	}
	return strings.Join(parts, ", ")
}

func calcBroadcast(ip, mask net.IP) net.IP {
	i4, m4 := ip.To4(), mask.To4()
	if i4 == nil || m4 == nil {
		return nil
	}
	return net.IPv4(i4[0]|^m4[0], i4[1]|^m4[1], i4[2]|^m4[2], i4[3]|^m4[3]).To4()
}

func sameSubnet(a, b, mask net.IP) bool {
	if a.To4() == nil || b.To4() == nil || mask.To4() == nil {
		return false
	}
	m := ipToU32(mask)
	return (ipToU32(a) & m) == (ipToU32(b) & m)
}

func makeMAC(prefix string, index int) (net.HardwareAddr, error) {
	clean := strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(prefix), "-", ":"), ".", ":")
	segs := strings.Split(clean, ":")
	var bytesOut []byte
	for _, sg := range segs {
		if sg == "" {
			continue
		}
		v, err := strconv.ParseUint(sg, 16, 8)
		if err != nil {
			return nil, fmt.Errorf(core.Tr("无效 MAC 前缀 %q", "invalid MAC prefix %q"), prefix)
		}
		bytesOut = append(bytesOut, byte(v))
	}
	if len(bytesOut) == 0 || len(bytesOut) > 5 {
		bytesOut = []byte{0x02, 0x00, 0x5E, 0x10, 0x00}
	}
	remain := 6 - len(bytesOut)
	hw := make(net.HardwareAddr, 6)
	copy(hw, bytesOut)
	val := uint32(index)
	for i := 0; i < remain; i++ {
		shift := uint((remain - 1 - i) * 8)
		hw[len(bytesOut)+i] = byte((val >> shift) & 0xFF)
	}
	// Ensure locally-administered unicast bit safe if first byte is default 02
	return hw, nil
}

func MsgTypeLabel(t byte) string {
	switch t {
	case MsgDiscover:
		return "DHCPDISCOVER (1)"
	case MsgOffer:
		return "DHCPOFFER (2)"
	case MsgRequest:
		return "DHCPREQUEST (3)"
	case MsgDecline:
		return "DHCPDECLINE (4)"
	case MsgAck:
		return "DHCPACK (5)"
	case MsgNak:
		return "DHCPNAK (6)"
	case MsgRelease:
		return "DHCPRELEASE (7)"
	case MsgInform:
		return "DHCPINFORM (8)"
	default:
		return fmt.Sprintf("UNKNOWN (%d)", t)
	}
}

func MsgTypeShort(t byte) string {
	switch t {
	case MsgDiscover:
		return "DISCOVER"
	case MsgOffer:
		return "OFFER"
	case MsgRequest:
		return "REQUEST"
	case MsgDecline:
		return "DECLINE"
	case MsgAck:
		return "ACK"
	case MsgNak:
		return "NAK"
	case MsgRelease:
		return "RELEASE"
	case MsgInform:
		return "INFORM"
	default:
		return fmt.Sprintf("OPT53=%d", t)
	}
}

func OptionName(code byte) string {
	switch code {
	case OptSubnetMask:
		return core.Tr("Subnet Mask (子网掩码)", "Subnet Mask")
	case OptRouter:
		return core.Tr("Router (默认网关)", "Router (Default Gateway)")
	case OptDNS:
		return "DNS Servers"
	case OptHostName:
		return core.Tr("Host Name (主机名)", "Host Name")
	case OptDomainName:
		return core.Tr("Domain Name (域名)", "Domain Name")
	case OptBroadcastAddr:
		return "Broadcast Address"
	case OptNTPServers:
		return "NTP Servers"
	case OptVendorSpecific:
		return "Vendor Specific Info"
	case OptRequestedIP:
		return "Requested IP Address"
	case OptLeaseTime:
		return "IP Address Lease Time"
	case OptOptionOverload:
		return "Option Overload"
	case OptMsgType:
		return "DHCP Message Type"
	case OptServerID:
		return "Server Identifier"
	case OptParamRequestList:
		return "Parameter Request List"
	case OptMessage:
		return core.Tr("Message (提示/原因)", "Message (Hint/Reason)")
	case OptMaxMsgSize:
		return "Max DHCP Message Size"
	case OptRenewalTimeT1:
		return "Renewal Time T1"
	case OptRebindingTimeT2:
		return "Rebinding Time T2"
	case OptVendorClassID:
		return "Vendor Class Identifier"
	case OptClientID:
		return "Client Identifier"
	case OptTFTPServer:
		return "TFTP Server Name"
	case OptBootfileName:
		return "Bootfile Name"
	case OptRelayAgentInfo:
		return "Relay Agent Info (Opt 82)"
	case OptClasslessRoute:
		return "Classless Static Route"
	default:
		return fmt.Sprintf("Option %d", code)
	}
}

func validatePool(startStr, endStr string) (uint32, uint32, error) {
	s := net.ParseIP(strings.TrimSpace(startStr)).To4()
	e := net.ParseIP(strings.TrimSpace(endStr)).To4()
	if s == nil || e == nil {
		return 0, 0, errors.New(core.Tr("地址池起止 IP 格式非法", "Invalid IP pool start/end address format"))
	}
	su, eu := ipToU32(s), ipToU32(e)
	if eu < su {
		return 0, 0, errors.New(core.Tr("地址池结束 IP 不能小于起始 IP", "IP pool end address cannot be less than start address"))
	}
	return su, eu, nil
}
