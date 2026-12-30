package ftp

import (
	"bufio"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"protosim/core"
)

// ParseCommand parses an FTP command line per RFC 959 & RFC 2640 §3.1:
// exactly one <SP> separates command verb from argument so leading spaces in pathnames stay intact.
func ParseCommand(line string) (cmd string, arg string) {
	line = strings.TrimRight(line, "\r\n")
	if idx := strings.IndexByte(line, ' '); idx >= 0 {
		cmd = strings.ToUpper(line[:idx])
		arg = line[idx+1:]
		// Restore <CR><NUL> -> <CR> per RFC 2640 §3.1.
		arg = strings.ReplaceAll(arg, "\r\x00", "\r")
		return cmd, arg
	}
	return strings.ToUpper(line), ""
}

// ParsePORT parses "h1,h2,h3,h4,p1,p2" (RFC 959 §4.1.2).
func ParsePORT(arg string) (host string, port int, err error) {
	parts := strings.Split(strings.TrimSpace(arg), ",")
	if len(parts) != 6 {
		return "", 0, errors.New(core.Tr("PORT 参数格式非法，应为 h1,h2,h3,h4,p1,p2", "Invalid PORT argument format, expected h1,h2,h3,h4,p1,p2"))
	}
	nums := make([]int, 6)
	for i, s := range parts {
		v, perr := strconv.Atoi(strings.TrimSpace(s))
		if perr != nil || v < 0 || v > 255 {
			return "", 0, fmt.Errorf(core.Tr("PORT 参数字节越界: %s", "PORT argument byte out of range: %s"), s)
		}
		nums[i] = v
	}
	host = fmt.Sprintf("%d.%d.%d.%d", nums[0], nums[1], nums[2], nums[3])
	port = nums[4]*256 + nums[5]
	if port <= 0 || port > 65535 {
		return "", 0, fmt.Errorf(core.Tr("PORT 端口非法: %d", "Invalid PORT port: %d"), port)
	}
	return host, port, nil
}

// FormatPORT formats an IPv4 address and TCP port as "h1,h2,h3,h4,p1,p2".
func FormatPORT(ip net.IP, port int) (string, error) {
	v4 := ip.To4()
	if v4 == nil {
		return "", errors.New(core.Tr("PASV/PORT 仅支持 IPv4 地址", "PASV/PORT only supports IPv4 addresses"))
	}
	if port <= 0 || port > 65535 {
		return "", fmt.Errorf(core.Tr("端口非法: %d", "Invalid port: %d"), port)
	}
	return fmt.Sprintf("%d,%d,%d,%d,%d,%d", v4[0], v4[1], v4[2], v4[3], port/256, port%256), nil
}

// ParseEPRT parses "<d><net-prt><d><net-addr><d><tcp-port><d>" (RFC 2428 §2).
func ParseEPRT(arg string) (proto int, host string, port int, err error) {
	if len(arg) < 5 {
		return 0, "", 0, errors.New(core.Tr("EPRT 参数过短", "EPRT argument too short"))
	}
	delim := arg[0]
	if delim < 33 || delim > 126 {
		return 0, "", 0, errors.New(core.Tr("EPRT 分隔符不在 ASCII 33..126 范围", "EPRT delimiter out of ASCII 33..126 range"))
	}
	if arg[len(arg)-1] != delim {
		return 0, "", 0, errors.New(core.Tr("EPRT 缺少结尾分隔符", "EPRT missing trailing delimiter"))
	}
	parts := strings.Split(arg[1:len(arg)-1], string(delim))
	if len(parts) != 3 {
		return 0, "", 0, errors.New(core.Tr("EPRT 参数字段数应为 3", "EPRT argument must have 3 fields"))
	}
	proto, err = strconv.Atoi(parts[0])
	if err != nil {
		return 0, "", 0, errors.New(core.Tr("EPRT 协议号非法", "Invalid EPRT protocol number"))
	}
	host = parts[1]
	port, err = strconv.Atoi(parts[2])
	if err != nil || port <= 0 || port > 65535 {
		return 0, "", 0, errors.New(core.Tr("EPRT 端口非法", "Invalid EPRT port"))
	}
	if proto == 1 {
		if ip := net.ParseIP(host); ip == nil || ip.To4() == nil {
			return 0, "", 0, errors.New(core.Tr("EPRT IPv4 地址非法", "Invalid EPRT IPv4 address"))
		}
	} else if proto == 2 {
		if ip := net.ParseIP(host); ip == nil || ip.To4() != nil {
			return 0, "", 0, errors.New(core.Tr("EPRT IPv6 地址非法", "Invalid EPRT IPv6 address"))
		}
	}
	return proto, host, port, nil
}

// FormatEPRT builds an EPRT argument string using '|' delimiter (RFC 2428 §2).
func FormatEPRT(ip net.IP, port int) (string, error) {
	if ip == nil {
		return "", errors.New(core.Tr("IP 地址为空", "IP address is empty"))
	}
	if v4 := ip.To4(); v4 != nil {
		return fmt.Sprintf("|1|%s|%d|", v4.String(), port), nil
	}
	return fmt.Sprintf("|2|%s|%d|", ip.String(), port), nil
}

// ParsePASVReply extracts IPv4 host and port from a 227 reply line.
func ParsePASVReply(text string) (host string, port int, err error) {
	l := strings.IndexByte(text, '(')
	r := strings.IndexByte(text, ')')
	if l < 0 || r <= l {
		return "", 0, fmt.Errorf(core.Tr("无法解析 PASV 应答: %s", "Failed to parse PASV reply: %s"), text)
	}
	return ParsePORT(text[l+1 : r])
}

// ParseEPSVReply extracts TCP port from a 229 reply line (RFC 2428 §3).
func ParseEPSVReply(text string) (int, error) {
	l := strings.IndexByte(text, '(')
	r := strings.IndexByte(text, ')')
	if l < 0 || r <= l {
		return 0, fmt.Errorf(core.Tr("无法解析 EPSV 应答: %s", "Failed to parse EPSV reply: %s"), text)
	}
	inner := text[l+1 : r]
	if len(inner) < 5 {
		return 0, fmt.Errorf(core.Tr("EPSV 括号内容过短: %s", "EPSV parenthesized content too short: %s"), inner)
	}
	d := inner[0]
	if inner[len(inner)-1] != d {
		return 0, fmt.Errorf(core.Tr("EPSV 分隔符不匹配: %s", "EPSV delimiter mismatch: %s"), inner)
	}
	parts := strings.Split(inner[1:len(inner)-1], string(d))
	if len(parts) != 3 {
		return 0, fmt.Errorf(core.Tr("EPSV 字段数量错误: %s", "EPSV field count invalid: %s"), inner)
	}
	port, err := strconv.Atoi(parts[2])
	if err != nil || port <= 0 || port > 65535 {
		return 0, fmt.Errorf(core.Tr("EPSV 端口非法: %s", "Invalid EPSV port: %s"), parts[2])
	}
	return port, nil
}

// ReadReply reads a single-line or multi-line FTP reply per RFC 959 §4.2.
func ReadReply(br *bufio.Reader) (code int, lines []string, raw string, err error) {
	var rawBuf strings.Builder
	first, err := br.ReadString('\n')
	if err != nil {
		return 0, nil, "", err
	}
	rawBuf.WriteString(first)
	trimmed := strings.TrimRight(first, "\r\n")
	if len(trimmed) < 3 {
		return 0, nil, rawBuf.String(), fmt.Errorf(core.Tr("FTP 应答过短: %q", "FTP reply too short: %q"), trimmed)
	}
	code, err = strconv.Atoi(trimmed[:3])
	if err != nil {
		return 0, nil, rawBuf.String(), fmt.Errorf(core.Tr("FTP 应答码非法: %q", "Invalid FTP reply code: %q"), trimmed)
	}
	lines = append(lines, trimmed)
	// Multi-line response starts with "XYZ-" and ends with "XYZ ".
	if len(trimmed) >= 4 && trimmed[3] == '-' {
		prefix := trimmed[:3] + " "
		for {
			next, rerr := br.ReadString('\n')
			if rerr != nil {
				return code, lines, rawBuf.String(), rerr
			}
			rawBuf.WriteString(next)
			nt := strings.TrimRight(next, "\r\n")
			lines = append(lines, nt)
			if strings.HasPrefix(nt, prefix) || nt == trimmed[:3] {
				break
			}
		}
	}
	return code, lines, rawBuf.String(), nil
}

// MaskCommandArg redacts credentials for PASS commands in logs.
func MaskCommandArg(cmd, arg string) string {
	if cmd == "PASS" {
		return "******"
	}
	return arg
}

// TextToHex returns space-separated uppercase hex for the raw command/reply bytes.
func TextToHex(s string) string {
	if s == "" {
		return ""
	}
	b := []byte(s)
	if len(b) > 256 {
		b = b[:256]
	}
	enc := strings.ToUpper(hex.EncodeToString(b))
	var out strings.Builder
	for i := 0; i < len(enc); i += 2 {
		if i > 0 {
			out.WriteByte(' ')
		}
		out.WriteString(enc[i : i+2])
	}
	return out.String()
}
