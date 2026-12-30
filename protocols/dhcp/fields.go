package dhcp

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"strings"

	"protosim/core"
)

// DescribeDHCPFields decodes any DHCPv4 UDP payload (including short/corrupt frames)
// into non-empty FieldDetail slices with non-empty Name fields.
func DescribeDHCPFields(raw []byte) []core.FieldDetail {
	if len(raw) == 0 {
		return []core.FieldDetail{{Name: core.Tr("状态", "Status"), Raw: "", Value: core.Tr("空报文", "Empty packet")}}
	}
	if len(raw) < MinPacketLen {
		return []core.FieldDetail{{
			Name:  core.Tr("异常短帧", "Short Frame"),
			Raw:   strings.ToUpper(hex.EncodeToString(raw)),
			Value: fmt.Sprintf(core.Tr("仅 %d 字节，不足 DHCP 最小长度 (240 字节)", "Only %d bytes, shorter than DHCP minimum (240 bytes)"), len(raw)),
		}}
	}
	p, err := Decode(raw)
	fields := []core.FieldDetail{
		{Name: core.Tr("op (操作码)", "op (Opcode)"), Raw: fmt.Sprintf("0x%02X", raw[0]), Value: opLabel(raw[0])},
		{Name: "htype / hlen / hops", Raw: fmt.Sprintf("%02X %02X %02X", raw[1], raw[2], raw[3]), Value: fmt.Sprintf("htype=%d, hlen=%d, hops=%d", raw[1], raw[2], raw[3])},
		{Name: core.Tr("xid (事务 ID)", "xid (Transaction ID)"), Raw: fmt.Sprintf("%02X %02X %02X %02X", raw[4], raw[5], raw[6], raw[7]), Value: fmt.Sprintf("0x%08X", binary.BigEndian.Uint32(raw[4:8]))},
		{Name: core.Tr("secs (已耗时)", "secs (Elapsed)"), Raw: fmt.Sprintf("%02X %02X", raw[8], raw[9]), Value: fmt.Sprintf("%d s", binary.BigEndian.Uint16(raw[8:10]))},
		{Name: core.Tr("flags (标志位)", "flags (Flags)"), Raw: fmt.Sprintf("%02X %02X", raw[10], raw[11]), Value: flagLabel(binary.BigEndian.Uint16(raw[10:12]))},
		{Name: core.Tr("ciaddr (客户端 IP)", "ciaddr (Client IP)"), Raw: hexIP(raw[12:16]), Value: net.IPv4(raw[12], raw[13], raw[14], raw[15]).String()},
		{Name: core.Tr("yiaddr (分配 IP)", "yiaddr (Your IP)"), Raw: hexIP(raw[16:20]), Value: net.IPv4(raw[16], raw[17], raw[18], raw[19]).String()},
		{Name: core.Tr("siaddr (下一跳服务器)", "siaddr (Next Server)"), Raw: hexIP(raw[20:24]), Value: net.IPv4(raw[20], raw[21], raw[22], raw[23]).String()},
		{Name: core.Tr("giaddr (中继代理 IP)", "giaddr (Relay Agent IP)"), Raw: hexIP(raw[24:28]), Value: net.IPv4(raw[24], raw[25], raw[26], raw[27]).String()},
		{Name: core.Tr("chaddr (客户端 MAC)", "chaddr (Client MAC)"), Raw: strings.ToUpper(hex.EncodeToString(raw[28:34])), Value: strings.ToUpper(net.HardwareAddr(raw[28:34]).String())},
		{Name: "Magic Cookie", Raw: strings.ToUpper(hex.EncodeToString(raw[236:240])), Value: condStr(raw[236] == 0x63 && raw[237] == 0x82 && raw[238] == 0x53 && raw[239] == 0x63, core.Tr("63.82.53.63 (合法 DHCP)", "63.82.53.63 (valid DHCP)"), core.Tr("非法 Magic Cookie", "Invalid Magic Cookie"))},
	}
	if s := cstr(raw[44:108]); s != "" {
		fields = append(fields, core.FieldDetail{Name: core.Tr("sname (服务器名)", "sname (Server Name)"), Raw: "64B", Value: s})
	}
	if f := cstr(raw[108:236]); f != "" {
		fields = append(fields, core.FieldDetail{Name: core.Tr("file (引导文件名)", "file (Boot Filename)"), Raw: "128B", Value: f})
	}
	if err != nil {
		fields = append(fields, core.FieldDetail{Name: core.Tr("解析异常", "Parse Error"), Raw: "", Value: err.Error()})
		return fields
	}
	for _, o := range p.Options {
		fields = append(fields, core.FieldDetail{
			Name:  fmt.Sprintf("Option %d: %s", o.Code, OptionName(o.Code)),
			Raw:   fmt.Sprintf("len=%d %s", len(o.Data), strings.ToUpper(hex.EncodeToString(o.Data))),
			Value: describeOptionVal(o),
		})
	}
	return fields
}

func describeOptionVal(o Option) string {
	switch o.Code {
	case OptMsgType:
		if len(o.Data) >= 1 {
			return MsgTypeLabel(o.Data[0])
		}
	case OptSubnetMask, OptBroadcastAddr, OptRequestedIP, OptServerID:
		if len(o.Data) >= 4 {
			return net.IPv4(o.Data[0], o.Data[1], o.Data[2], o.Data[3]).String()
		}
	case OptRouter, OptDNS, OptNTPServers:
		var ips []string
		for i := 0; i+4 <= len(o.Data); i += 4 {
			ips = append(ips, net.IPv4(o.Data[i], o.Data[i+1], o.Data[i+2], o.Data[i+3]).String())
		}
		return strings.Join(ips, ", ")
	case OptLeaseTime, OptRenewalTimeT1, OptRebindingTimeT2:
		if len(o.Data) >= 4 {
			return fmt.Sprintf("%d s", binary.BigEndian.Uint32(o.Data[:4]))
		}
	case OptMaxMsgSize:
		if len(o.Data) >= 2 {
			return fmt.Sprintf("%d B", binary.BigEndian.Uint16(o.Data[:2]))
		}
	case OptOptionOverload:
		if len(o.Data) >= 1 {
			return map[byte]string{1: "1 (file)", 2: "2 (sname)", 3: "3 (file+sname)"}[o.Data[0]]
		}
	case OptHostName, OptDomainName, OptMessage, OptVendorClassID, OptTFTPServer, OptBootfileName:
		return strings.TrimRight(string(o.Data), "\x00")
	case OptParamRequestList:
		var names []string
		for _, c := range o.Data {
			names = append(names, fmt.Sprintf("%d", c))
		}
		return "[" + strings.Join(names, ", ") + "]"
	case OptClientID:
		if len(o.Data) >= 2 {
			return fmt.Sprintf("type=%d data=%s", o.Data[0], strings.ToUpper(hex.EncodeToString(o.Data[1:])))
		}
	case OptRelayAgentInfo:
		var subs []string
		for i := 0; i+2 <= len(o.Data); {
			sc, sl := o.Data[i], int(o.Data[i+1])
			i += 2
			if i+sl > len(o.Data) {
				break
			}
			label := map[byte]string{1: "CircuitID", 2: "RemoteID"}[sc]
			if label == "" {
				label = fmt.Sprintf("Sub%d", sc)
			}
			subs = append(subs, fmt.Sprintf("%s=%X", label, o.Data[i:i+sl]))
			i += sl
		}
		return strings.Join(subs, "; ")
	}
	return strings.ToUpper(hex.EncodeToString(o.Data))
}

func opLabel(op byte) string {
	switch op {
	case OpBootRequest:
		return core.Tr("1 (BOOTREQUEST 客户端→服务端)", "1 (BOOTREQUEST Client→Server)")
	case OpBootReply:
		return core.Tr("2 (BOOTREPLY 服务端→客户端)", "2 (BOOTREPLY Server→Client)")
	default:
		return fmt.Sprintf(core.Tr("%d (未知)", "%d (unknown)"), op)
	}
}

func flagLabel(f uint16) string {
	if f&FlagBroadcast != 0 {
		return fmt.Sprintf(core.Tr("0x%04X (B=1 广播应答)", "0x%04X (B=1 Broadcast reply)"), f)
	}
	return fmt.Sprintf(core.Tr("0x%04X (B=0 单播应答)", "0x%04X (B=0 Unicast reply)"), f)
}

func hexIP(b []byte) string {
	return fmt.Sprintf("%02X %02X %02X %02X", b[0], b[1], b[2], b[3])
}

func condStr(cond bool, t, f string) string {
	if cond {
		return t
	}
	return f
}
