package socks5

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"strings"

	"protosim/core"
)

func fmtHexPreview(b []byte, limit int) string {
	if len(b) == 0 {
		return ""
	}
	if limit <= 0 {
		limit = 64
	}
	if len(b) > limit {
		return strings.ToUpper(hex.EncodeToString(b[:limit])) + fmt.Sprintf("...(%dB)", len(b))
	}
	return strings.ToUpper(hex.EncodeToString(b))
}

func fmtASCIIPreview(b []byte, limit int) string {
	if len(b) == 0 {
		return "(空)"
	}
	if limit <= 0 {
		limit = 48
	}
	end := len(b)
	if end > limit {
		end = limit
	}
	var sb strings.Builder
	for _, c := range b[:end] {
		if c >= 0x20 && c <= 0x7E {
			sb.WriteByte(c)
		} else {
			sb.WriteByte('.')
		}
	}
	if len(b) > limit {
		sb.WriteString("...")
	}
	return sb.String()
}

// RedactPacketHex formats packet bytes as uppercase hex, masking plaintext
// passwords inside RFC 1929 auth_req messages.
func RedactPacketHex(raw []byte, stage string) string {
	if len(raw) == 0 {
		return ""
	}
	if stage == "auth_req" && len(raw) >= 2 && raw[0] == AuthVersion {
		ulen := int(raw[1])
		plenIdx := 2 + ulen
		if plenIdx < len(raw) {
			plen := int(raw[plenIdx])
			pwdStart := plenIdx + 1
			pwdEnd := pwdStart + plen
			if pwdEnd > len(raw) {
				pwdEnd = len(raw)
			}
			prefix := strings.ToUpper(hex.EncodeToString(raw[:pwdStart]))
			mask := fmt.Sprintf("[REDACTED:%dB]", pwdEnd-pwdStart)
			suffix := ""
			if pwdEnd < len(raw) {
				suffix = strings.ToUpper(hex.EncodeToString(raw[pwdEnd:]))
			}
			return prefix + mask + suffix
		}
	}
	return fmtHexPreview(raw, 128)
}

// DescribeSOCKS5Packet decodes a raw SOCKS5 message for the specified stage
// ("greeting", "method", "auth_req", "auth_rep", "request", "reply", "udp",
// "data", or "raw") into human-readable summary, FC tag, and non-empty Fields.
// Plaintext passwords in RFC 1929 auth_req frames are ALWAYS redacted.
func DescribeSOCKS5Packet(raw []byte, stage string) (summary, fc string, fields []core.FieldDetail, isErr bool) {
	st := strings.ToLower(strings.TrimSpace(stage))
	if st == "data" {
		return fmt.Sprintf("隧道数据透传 (%dB): %s", len(raw), fmtASCIIPreview(raw, 40)), "DATA", []core.FieldDetail{
			{Name: "Tunnel.Length", Raw: fmt.Sprintf("%d", len(raw)), Value: fmt.Sprintf("%d 字节", len(raw))},
			{Name: "Tunnel.Preview", Raw: fmtHexPreview(raw, 32), Value: fmtASCIIPreview(raw, 48)},
		}, false
	}

	if len(raw) == 0 {
		return "SOCKS5 空报文 (0B)", "ERR", []core.FieldDetail{
			{Name: "SOCKS5.Stage", Raw: st, Value: stageLabel(st)},
			{Name: "SOCKS5.Error", Raw: "EMPTY", Value: "报文长度为 0"},
		}, true
	}

	if st == "" || st == "raw" {
		st = inferStage(raw)
	}

	switch st {
	case "greeting":
		return describeGreeting(raw)
	case "method":
		return describeMethod(raw)
	case "auth_req":
		return describeAuthReq(raw)
	case "auth_rep":
		return describeAuthRep(raw)
	case "request":
		return describeReqOrRep(raw, false)
	case "reply":
		return describeReqOrRep(raw, true)
	case "udp":
		return describeUDP(raw)
	default:
		return fmt.Sprintf("SOCKS5 原始报文 (%dB)", len(raw)), "RAW", []core.FieldDetail{
			{Name: "SOCKS5.Stage", Raw: st, Value: stageLabel(st)},
			{Name: "SOCKS5.Length", Raw: fmt.Sprintf("%d", len(raw)), Value: fmt.Sprintf("%d 字节", len(raw))},
			{Name: "SOCKS5.Raw", Raw: fmtHexPreview(raw, 64), Value: fmtASCIIPreview(raw, 48)},
		}, false
	}
}

func inferStage(raw []byte) string {
	if len(raw) >= 2 && raw[0] == AuthVersion {
		if len(raw) == 2 {
			return "auth_rep"
		}
		return "auth_req"
	}
	if len(raw) >= 4 && raw[0] == 0x00 && raw[1] == 0x00 && (raw[3] == ATYPIPv4 || raw[3] == ATYPDomain || raw[3] == ATYPIPv6) {
		return "udp"
	}
	if raw[0] == Version5 {
		if len(raw) == 2 {
			return "method"
		}
		if len(raw) >= 7 && raw[2] == 0x00 && (raw[3] == ATYPIPv4 || raw[3] == ATYPDomain || raw[3] == ATYPIPv6) {
			return "request"
		}
		return "greeting"
	}
	return "raw"
}

func stageLabel(st string) string {
	switch st {
	case "greeting":
		return "方法协商请求 (Greeting)"
	case "method":
		return "方法协商应答 (Method Selection)"
	case "auth_req":
		return "RFC 1929 认证请求 (已脱敏)"
	case "auth_rep":
		return "RFC 1929 认证应答"
	case "request":
		return "SOCKS5 命令请求"
	case "reply":
		return "SOCKS5 命令应答"
	case "udp":
		return "UDP 封装报文 (RFC 1928 §7)"
	case "data":
		return "隧道数据透传"
	default:
		return "原始报文"
	}
}

func describeGreeting(raw []byte) (string, string, []core.FieldDetail, bool) {
	fields := []core.FieldDetail{
		{Name: "SOCKS5.VER", Raw: fmt.Sprintf("0x%02X", raw[0]), Value: verLabel(raw[0])},
	}
	if raw[0] != Version5 {
		fields = append(fields, core.FieldDetail{Name: "SOCKS5.Error", Raw: "BAD_VER", Value: fmt.Sprintf("不支持的版本 0x%02X，期望 0x05", raw[0])})
		return fmt.Sprintf("方法协商版本错误: VER=0x%02X", raw[0]), "GREETING", fields, true
	}
	if len(raw) < 2 {
		fields = append(fields, core.FieldDetail{Name: "SOCKS5.Error", Raw: "SHORT", Value: "缺少 NMETHODS 字段"})
		return "方法协商短帧 (缺少 NMETHODS)", "GREETING", fields, true
	}
	nm := int(raw[1])
	fields = append(fields, core.FieldDetail{Name: "SOCKS5.NMETHODS", Raw: fmt.Sprintf("0x%02X", raw[1]), Value: fmt.Sprintf("%d 个认证方法", nm)})
	if nm == 0 || len(raw) < 2+nm {
		fields = append(fields, core.FieldDetail{Name: "SOCKS5.Error", Raw: "TRUNCATED", Value: fmt.Sprintf("METHODS 长度不足: 实际 %dB, 期望 %dB", len(raw)-2, nm)})
		return fmt.Sprintf("方法协商截断 (NMETHODS=%d, 实际=%dB)", nm, len(raw)-2), "GREETING", fields, true
	}
	var names []string
	for i := 0; i < nm; i++ {
		m := raw[2+i]
		names = append(names, fmt.Sprintf("0x%02X", m))
		fields = append(fields, core.FieldDetail{
			Name:  fmt.Sprintf("SOCKS5.METHOD[%d]", i),
			Raw:   fmt.Sprintf("0x%02X", m),
			Value: MethodName(m),
		})
	}
	return fmt.Sprintf("方法协商 Greeting: [%s]", strings.Join(names, ", ")), "GREETING", fields, false
}

func describeMethod(raw []byte) (string, string, []core.FieldDetail, bool) {
	fields := []core.FieldDetail{
		{Name: "SOCKS5.VER", Raw: fmt.Sprintf("0x%02X", raw[0]), Value: verLabel(raw[0])},
	}
	if len(raw) < 2 {
		fields = append(fields, core.FieldDetail{Name: "SOCKS5.Error", Raw: "SHORT", Value: "方法选择应答不足 2B"})
		return "方法选择短帧", "METHOD", fields, true
	}
	m := raw[1]
	fields = append(fields, core.FieldDetail{Name: "SOCKS5.METHOD", Raw: fmt.Sprintf("0x%02X", m), Value: MethodName(m)})
	isErr := raw[0] != Version5 || m == MethodNoAccept
	if raw[0] != Version5 {
		fields = append(fields, core.FieldDetail{Name: "SOCKS5.Error", Raw: "BAD_VER", Value: "版本非 0x05"})
	}
	return fmt.Sprintf("选定认证方法: 0x%02X (%s)", m, MethodName(m)), "METHOD", fields, isErr
}

func describeAuthReq(raw []byte) (string, string, []core.FieldDetail, bool) {
	fields := []core.FieldDetail{
		{Name: "Auth.VER", Raw: fmt.Sprintf("0x%02X", raw[0]), Value: authVerLabel(raw[0])},
	}
	if raw[0] != AuthVersion {
		fields = append(fields, core.FieldDetail{Name: "Auth.Error", Raw: "BAD_VER", Value: fmt.Sprintf("RFC 1929 版本非法 0x%02X (期望 0x01)", raw[0])})
		return fmt.Sprintf("RFC 1929 认证版本错误: 0x%02X", raw[0]), "AUTH_REQ", fields, true
	}
	if len(raw) < 2 {
		fields = append(fields, core.FieldDetail{Name: "Auth.Error", Raw: "SHORT", Value: "缺少 ULEN 字段"})
		return "RFC 1929 认证请求截断 (缺 ULEN)", "AUTH_REQ", fields, true
	}
	ulen := int(raw[1])
	fields = append(fields, core.FieldDetail{Name: "Auth.ULEN", Raw: fmt.Sprintf("%d", ulen), Value: fmt.Sprintf("用户名长度 %dB", ulen)})
	if ulen == 0 || len(raw) < 2+ulen {
		fields = append(fields, core.FieldDetail{Name: "Auth.Error", Raw: "TRUNCATED", Value: "UNAME 字段截断或长度为 0"})
		return "RFC 1929 用户名截断", "AUTH_REQ", fields, true
	}
	uname := string(raw[2 : 2+ulen])
	fields = append(fields, core.FieldDetail{Name: "Auth.UNAME", Raw: uname, Value: uname})
	pos := 2 + ulen
	if len(raw) < pos+1 {
		fields = append(fields, core.FieldDetail{Name: "Auth.Error", Raw: "SHORT", Value: "缺少 PLEN 字段"})
		return fmt.Sprintf("RFC 1929 认证请求截断 (user=%s, 缺 PLEN)", uname), "AUTH_REQ", fields, true
	}
	plen := int(raw[pos])
	fields = append(fields, core.FieldDetail{Name: "Auth.PLEN", Raw: fmt.Sprintf("%d", plen), Value: fmt.Sprintf("密码长度 %dB", plen)})
	if plen == 0 || len(raw) < pos+1+plen {
		fields = append(fields, core.FieldDetail{Name: "Auth.Error", Raw: "TRUNCATED", Value: "PASSWD 字段截断或长度为 0"})
		return fmt.Sprintf("RFC 1929 密码截断 (user=%s)", uname), "AUTH_REQ", fields, true
	}
	// Mandatory password redaction per RFC 1929 §3 & ProtoSim rules.
	fields = append(fields, core.FieldDetail{
		Name:  "Auth.PASSWD",
		Raw:   "****",
		Value: fmt.Sprintf("已脱敏 (%d 字节，RFC 1929 明文不记录)", plen),
	})
	return fmt.Sprintf("RFC 1929 认证请求: user=%s passwd=**** (%dB)", uname, plen), "AUTH_REQ", fields, false
}

func describeAuthRep(raw []byte) (string, string, []core.FieldDetail, bool) {
	fields := []core.FieldDetail{
		{Name: "Auth.VER", Raw: fmt.Sprintf("0x%02X", raw[0]), Value: authVerLabel(raw[0])},
	}
	if len(raw) < 2 {
		fields = append(fields, core.FieldDetail{Name: "Auth.Error", Raw: "SHORT", Value: "RFC 1929 应答不足 2B"})
		return "RFC 1929 认证应答短帧", "AUTH_REP", fields, true
	}
	st := raw[1]
	label := "认证成功 (0x00)"
	isErr := raw[0] != AuthVersion || st != AuthStatusSuccess
	if st != AuthStatusSuccess {
		label = fmt.Sprintf("认证失败 (0x%02X，服务端必须断开连接)", st)
	}
	fields = append(fields, core.FieldDetail{Name: "Auth.STATUS", Raw: fmt.Sprintf("0x%02X", st), Value: label})
	return fmt.Sprintf("RFC 1929 认证应答: %s", label), "AUTH_REP", fields, isErr
}

func describeReqOrRep(raw []byte, isReply bool) (string, string, []core.FieldDetail, bool) {
	fc := "REQ"
	title := "请求"
	secondName := "SOCKS5.CMD"
	addrPrefix := "DST"
	if isReply {
		fc = "REP"
		title = "应答"
		secondName = "SOCKS5.REP"
		addrPrefix = "BND"
	}

	fields := []core.FieldDetail{
		{Name: "SOCKS5.VER", Raw: fmt.Sprintf("0x%02X", raw[0]), Value: verLabel(raw[0])},
	}
	if len(raw) < 2 {
		fields = append(fields, core.FieldDetail{Name: "SOCKS5.Error", Raw: "SHORT", Value: "报文不足 2B"})
		return fmt.Sprintf("SOCKS5 %s短帧 (%dB)", title, len(raw)), fc, fields, true
	}
	op := raw[1]
	isErr := raw[0] != Version5
	if isReply {
		if op != RepSucceeded {
			isErr = true
		}
		fields = append(fields, core.FieldDetail{Name: secondName, Raw: fmt.Sprintf("0x%02X", op), Value: RepCodeText(op)})
	} else {
		fields = append(fields, core.FieldDetail{Name: secondName, Raw: fmt.Sprintf("0x%02X", op), Value: CmdName(op)})
		switch op {
		case CmdConnect:
			fc = "CONNECT"
		case CmdBind:
			fc = "BIND"
		case CmdUDPAssociate:
			fc = "UDP_ASSOC"
		}
	}
	if len(raw) < 3 {
		fields = append(fields, core.FieldDetail{Name: "SOCKS5.Error", Raw: "SHORT", Value: "缺少 RSV 字段"})
		return fmt.Sprintf("SOCKS5 %s截断 (缺 RSV)", title), fc, fields, true
	}
	rsv := raw[2]
	rsvText := "保留字段 (0x00)"
	if rsv != 0x00 {
		rsvText = fmt.Sprintf("异常非零保留字段 (0x%02X)", rsv)
		isErr = true
	}
	fields = append(fields, core.FieldDetail{Name: "SOCKS5.RSV", Raw: fmt.Sprintf("0x%02X", rsv), Value: rsvText})
	if len(raw) < 4 {
		fields = append(fields, core.FieldDetail{Name: "SOCKS5.Error", Raw: "SHORT", Value: "缺少 ATYP 字段"})
		return fmt.Sprintf("SOCKS5 %s截断 (缺 ATYP)", title), fc, fields, true
	}
	atyp := raw[3]
	fields = append(fields, core.FieldDetail{Name: "SOCKS5.ATYP", Raw: fmt.Sprintf("0x%02X", atyp), Value: ATYPName(atyp)})
	addr, off, err := DecodeAddr(raw[3:])
	if err != nil {
		fields = append(fields, core.FieldDetail{Name: "SOCKS5.Error", Raw: "BAD_ADDR", Value: err.Error()})
		return fmt.Sprintf("SOCKS5 %s地址解析失败: %s", title, err.Error()), fc, fields, true
	}
	fields = append(fields, core.FieldDetail{
		Name:  fmt.Sprintf("SOCKS5.%s.ADDR", addrPrefix),
		Raw:   fmtHexPreview(raw[4:3+off], 32),
		Value: addr.String(),
	})
	pos := 3 + off
	if len(raw) < pos+2 {
		fields = append(fields, core.FieldDetail{Name: "SOCKS5.Error", Raw: "SHORT", Value: fmt.Sprintf("缺少 %s.PORT 字段", addrPrefix)})
		return fmt.Sprintf("SOCKS5 %s截断 (缺端口)", title), fc, fields, true
	}
	port := binary.BigEndian.Uint16(raw[pos : pos+2])
	fields = append(fields, core.FieldDetail{
		Name:  fmt.Sprintf("SOCKS5.%s.PORT", addrPrefix),
		Raw:   fmt.Sprintf("0x%04X", port),
		Value: fmt.Sprintf("%d", port),
	})
	if isReply {
		return fmt.Sprintf("REP %s %s=%s", RepCodeText(op), addrPrefix, addr.HostPort(port)), fc, fields, isErr
	}
	return fmt.Sprintf("%s %s", CmdName(op), addr.HostPort(port)), fc, fields, isErr
}

func describeUDP(raw []byte) (string, string, []core.FieldDetail, bool) {
	if len(raw) < 2 {
		return fmt.Sprintf("UDP 封装短包 (%dB)", len(raw)), "UDP", []core.FieldDetail{
			{Name: "UDP.Raw", Raw: fmtHexPreview(raw, 32), Value: "不足 2B RSV 字段"},
		}, true
	}
	rsv := binary.BigEndian.Uint16(raw[0:2])
	rsvText := "0x0000 (保留字段)"
	isErr := false
	if rsv != 0 {
		rsvText = fmt.Sprintf("0x%04X (异常非零保留字段)", rsv)
		isErr = true
	}
	fields := []core.FieldDetail{
		{Name: "UDP.RSV", Raw: fmt.Sprintf("0x%04X", rsv), Value: rsvText},
	}
	if len(raw) < 3 {
		fields = append(fields, core.FieldDetail{Name: "UDP.Error", Raw: "SHORT", Value: "缺少 FRAG 字段"})
		return "UDP 封装截断 (缺 FRAG)", "UDP", fields, true
	}
	frag := raw[2]
	fragText := "独立报文 (未分片)"
	if frag != 0 {
		if frag&0x80 != 0 {
			fragText = fmt.Sprintf("分片 #%d (末片，不支持分片将丢弃)", frag&0x7F)
		} else {
			fragText = fmt.Sprintf("分片 #%d (不支持分片将丢弃)", frag)
		}
		isErr = true
	}
	fields = append(fields, core.FieldDetail{Name: "UDP.FRAG", Raw: fmt.Sprintf("0x%02X", frag), Value: fragText})
	if len(raw) < 4 {
		fields = append(fields, core.FieldDetail{Name: "UDP.Error", Raw: "SHORT", Value: "缺少 ATYP 字段"})
		return "UDP 封装截断 (缺 ATYP)", "UDP", fields, true
	}
	atyp := raw[3]
	fields = append(fields, core.FieldDetail{Name: "UDP.ATYP", Raw: fmt.Sprintf("0x%02X", atyp), Value: ATYPName(atyp)})
	addr, off, err := DecodeAddr(raw[3:])
	if err != nil {
		fields = append(fields, core.FieldDetail{Name: "UDP.Error", Raw: "BAD_ADDR", Value: err.Error()})
		return "UDP 封装地址非法: " + err.Error(), "UDP", fields, true
	}
	fields = append(fields, core.FieldDetail{Name: "UDP.DST.ADDR", Raw: fmtHexPreview(raw[4:3+off], 32), Value: addr.String()})
	pos := 3 + off
	if len(raw) < pos+2 {
		fields = append(fields, core.FieldDetail{Name: "UDP.Error", Raw: "SHORT", Value: "缺少 DST.PORT 字段"})
		return "UDP 封装截断 (缺端口)", "UDP", fields, true
	}
	port := binary.BigEndian.Uint16(raw[pos : pos+2])
	data := raw[pos+2:]
	fields = append(fields,
		core.FieldDetail{Name: "UDP.DST.PORT", Raw: fmt.Sprintf("0x%04X", port), Value: fmt.Sprintf("%d", port)},
		core.FieldDetail{Name: "UDP.DATA", Raw: fmtHexPreview(data, 32), Value: fmt.Sprintf("%dB: %s", len(data), fmtASCIIPreview(data, 32))},
	)
	_ = net.IPv4zero
	return fmt.Sprintf("UDP %s FRAG=0x%02X (%dB)", addr.HostPort(port), frag, len(data)), "UDP", fields, isErr
}

func verLabel(v byte) string {
	switch v {
	case Version5:
		return "SOCKS5 (0x05)"
	case 0x04:
		return "SOCKS4/4a (0x04，不支持)"
	default:
		return fmt.Sprintf("未知版本 (0x%02X)", v)
	}
}

func authVerLabel(v byte) string {
	if v == AuthVersion {
		return "RFC 1929 Username/Password v1 (0x01)"
	}
	return fmt.Sprintf("非法子协商版本 (0x%02X，期望 0x01)", v)
}
