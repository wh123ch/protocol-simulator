package syslog

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"protosim/core"
)

const (
	ProtocolID           = "syslog"
	DefaultPort          = 1514
	DefaultTLSPort       = 6514
	ServerConfigFileName = "syslog-server.json"
	DefaultCertsDirName  = "syslog-certs"
	DefaultMaxFrameBytes = 8192

	TransportBoth = "both"
	TransportUDP  = "udp"
	TransportTCP  = "tcp"
	TransportTLS  = "tls"

	FramingUDP          = "udp"
	FramingOctetCount   = "octet-counting"
	FramingTLSOctet     = "tls-octet-counting"
	FramingNonTransLF   = "non-transparent-lf"
	FramingNonTransNUL  = "non-transparent-nul"
	FramingNonTransCRLF = "non-transparent-crlf"
	FramingInvalid      = "invalid-prefix"

	FormatRFC5424       = "rfc5424"
	FormatRFC3164       = "rfc3164"
	FormatRFC3164NonStd = "rfc3164-nonstandard"
	FormatRaw           = "raw"
	FormatEmpty         = "empty"

	OversizeTruncate = "truncate"
	OversizeDrop     = "drop"

	TrailerAuto = "auto"
	TrailerLF   = "lf"
	TrailerNUL  = "nul"
	TrailerCRLF = "crlf"

	ClientAuthNone        = "none"
	ClientAuthRequest     = "request"
	ClientAuthFingerprint = "fingerprint"

	maxOctetLenDigits = 8
	maxSequenceID     = 2147483647
)

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

var facilityCodes = [24]string{
	"kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news",
	"uucp", "cron", "authpriv", "ftp", "ntp", "audit", "alert", "clock",
	"local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7",
}

var facilityZh = [24]string{
	"内核消息", "用户级消息", "邮件系统", "系统守护进程", "安全/认证", "syslogd 内部", "打印子系统", "网络新闻",
	"UUCP 子系统", "时钟守护进程", "安全/授权私有", "FTP 守护进程", "NTP 子系统", "日志审计", "日志告警", "时钟守护进程2",
	"本地保留0", "本地保留1", "本地保留2", "本地保留3", "本地保留4", "本地保留5", "本地保留6", "本地保留7",
}

var facilityEn = [24]string{
	"kernel messages", "user-level messages", "mail system", "system daemons", "security/auth", "syslogd internal", "line printer", "network news",
	"UUCP subsystem", "clock daemon", "security/authpriv", "FTP daemon", "NTP subsystem", "log audit", "log alert", "clock daemon 2",
	"local use 0", "local use 1", "local use 2", "local use 3", "local use 4", "local use 5", "local use 6", "local use 7",
}

var severityCodes = [8]string{
	"Emergency", "Alert", "Critical", "Error", "Warning", "Notice", "Informational", "Debug",
}

var severityZh = [8]string{
	"紧急/不可用", "警报", "严重", "错误", "警告", "通知", "信息", "调试",
}

var bsdMonths = map[string]time.Month{
	"Jan": time.January, "Feb": time.February, "Mar": time.March, "Apr": time.April,
	"May": time.May, "Jun": time.June, "Jul": time.July, "Aug": time.August,
	"Sep": time.September, "Oct": time.October, "Nov": time.November, "Dec": time.December,
}

var bsdMonthNames = [12]string{
	"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
}

// FacilityName returns the short symbolic facility code (e.g. "local0").
func FacilityName(fac int) string {
	if fac >= 0 && fac < len(facilityCodes) {
		return facilityCodes[fac]
	}
	return fmt.Sprintf("unknown(%d)", fac)
}

// FacilityLabel returns a localized descriptive label for a facility code.
func FacilityLabel(fac int) string {
	if fac >= 0 && fac < len(facilityCodes) {
		return fmt.Sprintf("%s (%s)", facilityCodes[fac], core.Tr(facilityZh[fac], facilityEn[fac]))
	}
	return fmt.Sprintf("unknown(%d)", fac)
}

// SeverityName returns the standard English severity name (e.g. "Notice").
func SeverityName(sev int) string {
	if sev >= 0 && sev < len(severityCodes) {
		return severityCodes[sev]
	}
	return fmt.Sprintf("unknown(%d)", sev)
}

// SeverityLabel returns a localized descriptive label for a severity level.
func SeverityLabel(sev int) string {
	if sev >= 0 && sev < len(severityCodes) {
		return fmt.Sprintf("%s (%s)", severityCodes[sev], core.Tr(severityZh[sev], severityCodes[sev]))
	}
	return fmt.Sprintf("unknown(%d)", sev)
}

// SDParam represents one RFC 5424 SD-PARAM name="value" pair.
type SDParam struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// SDElement represents one RFC 5424 SD-ELEMENT ([sdId k="v"...]).
type SDElement struct {
	ID     string    `json:"id"`
	Params []SDParam `json:"params"`
}

// SyslogMessage defines parameters for constructing an RFC 5424, RFC 3164, or raw Syslog message.
type SyslogMessage struct {
	Format         string      `json:"format"` // "rfc5424" | "rfc3164" | "raw"
	Facility       int         `json:"facility"`
	Severity       int         `json:"severity"`
	Timestamp      string      `json:"timestamp"`      // "" = auto, "-" = nilvalue (5424)
	Hostname       string      `json:"hostname"`       // "" = "-" (5424) / "localhost" (3164)
	AppName        string      `json:"appName"`        // 5424 APP-NAME
	ProcID         string      `json:"procId"`         // 5424 PROCID
	MsgID          string      `json:"msgId"`          // 5424 MSGID
	SDElements     []SDElement `json:"sdElements"`     // 5424 structured elements
	RawSD          string      `json:"rawSd"`          // optional raw SD override (for testing malformed SD)
	Msg            string      `json:"msg"`            // payload text
	IncludeUTF8BOM bool        `json:"includeUtf8Bom"` // prepend EF BB BF in RFC 5424 MSG
	Tag            string      `json:"tag"`            // 3164 TAG
	PID3164        string      `json:"pid3164"`        // optional 3164 PID in TAG[pid]:
	RawText        string      `json:"rawText"`        // used when Format == "raw"
	SequenceID     int         `json:"sequenceId"`     // used to expand {{seq}}
}

// FrameMeta describes transport framing context passed to ParseSyslogFrame/DescribeSyslogFrame.
type FrameMeta struct {
	Transport        string `json:"transport"` // "udp" | "tcp" | "tls"
	Framing          string `json:"framing"`   // Framing* constant
	FrameLenPrefix   int    `json:"frameLenPrefix,omitempty"`
	FrameLenRaw      string `json:"frameLenRaw,omitempty"`
	Trailer          string `json:"trailer,omitempty"` // "LF(0x0A)" | "NUL(0x00)" | "CRLF(0x0D0A)" | "none(EOF)"
	OriginalLen      int    `json:"originalLen,omitempty"`
	Truncated        bool   `json:"truncated,omitempty"`
	Oversize         bool   `json:"oversize,omitempty"`
	FramingViolation bool   `json:"framingViolation,omitempty"`
	Malformed        bool   `json:"malformed,omitempty"`
	FramingError     string `json:"framingError,omitempty"`
	FaultNote        string `json:"faultNote,omitempty"`
	TLSCipher        string `json:"tlsCipher,omitempty"`
	TLSVersion       string `json:"tlsVersion,omitempty"`
	ClientCertFP     string `json:"clientCertFp,omitempty"`
}

// NextSequence wraps sequence numbers within 1..2147483647 per RFC 5424 §7.3.
func NextSequence(cur uint64) int {
	v := (cur % uint64(maxSequenceID)) + 1
	return int(v)
}

// ExpandTemplate replaces {{seq}}, {{now}}, and {{host}} placeholders.
func ExpandTemplate(text string, seq int, host string, now time.Time) string {
	if text == "" || !strings.Contains(text, "{{") {
		return text
	}
	if seq <= 0 {
		seq = 1
	}
	if host == "" {
		host = "protosim"
	}
	r := strings.NewReplacer(
		"{{seq}}", strconv.Itoa(seq),
		"{{now}}", FormatRFC3339Timestamp(now),
		"{{host}}", host,
	)
	return r.Replace(text)
}

// EscapeSDParamValue escapes '"', '\', and ']' per RFC 5424 §6.3.3.
func EscapeSDParamValue(v string) string {
	var b strings.Builder
	b.Grow(len(v))
	for i := 0; i < len(v); i++ {
		switch v[i] {
		case '\\', '"', ']':
			b.WriteByte('\\')
			b.WriteByte(v[i])
		default:
			b.WriteByte(v[i])
		}
	}
	return b.String()
}

// UnescapeSDParamValue unescapes \", \\, and \] per RFC 5424 §6.3.3.
// Invalid escape sequences (\x where x is not ", \, or ]) are preserved verbatim.
func UnescapeSDParamValue(raw string) (string, []string) {
	var b strings.Builder
	var invalid []string
	b.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		if raw[i] == '\\' && i+1 < len(raw) {
			next := raw[i+1]
			if next == '"' || next == '\\' || next == ']' {
				b.WriteByte(next)
				i++
				continue
			}
			// Preserve invalid escape verbatim per RFC 5424 §6.3.3.
			invalid = append(invalid, string([]byte{'\\', next}))
			b.WriteByte('\\')
			b.WriteByte(next)
			i++
			continue
		}
		b.WriteByte(raw[i])
	}
	return b.String(), invalid
}

// FormatRFC3339Timestamp outputs RFC 5424 §6.2.3 compliant UTC timestamp with 6-digit microseconds.
func FormatRFC3339Timestamp(t time.Time) string {
	u := t.UTC()
	return fmt.Sprintf("%04d-%02d-%02dT%02d:%02d:%02d.%06dZ",
		u.Year(), int(u.Month()), u.Day(), u.Hour(), u.Minute(), u.Second(), u.Nanosecond()/1000)
}

// FormatRFC3164Timestamp outputs BSD syslog timestamp "Mmm dd hh:mm:ss" with space-padded single-digit day.
func FormatRFC3164Timestamp(t time.Time) string {
	m := bsdMonthNames[int(t.Month())-1]
	return fmt.Sprintf("%s %2d %02d:%02d:%02d", m, t.Day(), t.Hour(), t.Minute(), t.Second())
}

// ValidateRFC3339Timestamp strictly validates RFC 5424 §6.2.3 TIMESTAMP rules.
// Rejects lowercase t/z, leap seconds (60), fractional seconds > 6 digits, and invalid dates.
func ValidateRFC3339Timestamp(ts string) (bool, string) {
	if ts == "-" {
		return true, ""
	}
	if len(ts) < 20 {
		return false, core.Tr("时间戳长度不足（RFC 5424 §6.2.3）", "Timestamp too short (RFC 5424 §6.2.3)")
	}
	// Full date: YYYY-MM-DD
	if ts[4] != '-' || ts[7] != '-' || !isAllDigits(ts[0:4]) || !isAllDigits(ts[5:7]) || !isAllDigits(ts[8:10]) {
		return false, core.Tr("日期格式须为 YYYY-MM-DD（RFC 5424 §6.2.3）", "Date must be YYYY-MM-DD (RFC 5424 §6.2.3)")
	}
	year, _ := strconv.Atoi(ts[0:4])
	month, _ := strconv.Atoi(ts[5:7])
	day, _ := strconv.Atoi(ts[8:10])
	if month < 1 || month > 12 || day < 1 || day > daysInMonth(year, month) {
		return false, core.Tr("日期越界（RFC 5424 §6.2.3）", "Calendar date out of range (RFC 5424 §6.2.3)")
	}
	// Uppercase 'T' required
	if ts[10] != 'T' {
		return false, core.Tr("日期与时间之间必须为大写 'T'（RFC 5424 §6.2.3）", "Separator between date and time must be uppercase 'T' (RFC 5424 §6.2.3)")
	}
	// HH:MM:SS
	if len(ts) < 19 || ts[13] != ':' || ts[16] != ':' || !isAllDigits(ts[11:13]) || !isAllDigits(ts[14:16]) || !isAllDigits(ts[17:19]) {
		return false, core.Tr("时间格式须为 HH:MM:SS（RFC 5424 §6.2.3）", "Time must be HH:MM:SS (RFC 5424 §6.2.3)")
	}
	hour, _ := strconv.Atoi(ts[11:13])
	minute, _ := strconv.Atoi(ts[14:16])
	sec, _ := strconv.Atoi(ts[17:19])
	if sec == 60 {
		return false, core.Tr("RFC 5424 §6.2.3 禁止闰秒 (SS=60)", "Leap seconds (SS=60) are forbidden by RFC 5424 §6.2.3")
	}
	if hour > 23 || minute > 59 || sec > 59 {
		return false, core.Tr("时/分/秒越界（RFC 5424 §6.2.3）", "Hour/minute/second out of range (RFC 5424 §6.2.3)")
	}
	pos := 19
	if pos < len(ts) && ts[pos] == '.' {
		pos++
		fracStart := pos
		for pos < len(ts) && ts[pos] >= '0' && ts[pos] <= '9' {
			pos++
		}
		fracLen := pos - fracStart
		if fracLen == 0 {
			return false, core.Tr("小数点后缺少数字（RFC 5424 §6.2.3）", "Missing fractional digits after '.' (RFC 5424 §6.2.3)")
		}
		if fracLen > 6 {
			return false, fmt.Sprintf(core.Tr("小数秒最多 6 位微秒，当前 %d 位（RFC 5424 §6.2.3）", "Fractional seconds limited to 6 digits (microseconds), got %d (RFC 5424 §6.2.3)"), fracLen)
		}
	}
	tz := ts[pos:]
	if tz == "Z" {
		return true, ""
	}
	if tz == "z" {
		return false, core.Tr("UTC 偏移标志必须为大写 'Z'（RFC 5424 §6.2.3）", "UTC offset indicator must be uppercase 'Z' (RFC 5424 §6.2.3)")
	}
	if len(tz) == 6 && (tz[0] == '+' || tz[0] == '-') && tz[3] == ':' && isAllDigits(tz[1:3]) && isAllDigits(tz[4:6]) {
		oh, _ := strconv.Atoi(tz[1:3])
		om, _ := strconv.Atoi(tz[4:6])
		if oh <= 23 && om <= 59 {
			return true, ""
		}
		return false, core.Tr("时区偏移数值越界（RFC 5424 §6.2.3）", "Timezone offset out of range (RFC 5424 §6.2.3)")
	}
	return false, core.Tr("非法时区偏移，须为 Z 或 ±HH:MM（RFC 5424 §6.2.3）", "Invalid timezone offset; expected Z or ±HH:MM (RFC 5424 §6.2.3)")
}

// ValidateRFC3164Timestamp checks BSD "Mmm dd hh:mm:ss" format.
func ValidateRFC3164Timestamp(ts string) (bool, string) {
	if len(ts) != 15 {
		return false, core.Tr("RFC 3164 时间戳长度应为 15 字符 (Mmm dd hh:mm:ss)", "RFC 3164 timestamp must be 15 chars (Mmm dd hh:mm:ss)")
	}
	if _, ok := bsdMonths[ts[0:3]]; !ok {
		return false, core.Tr("月份缩写须为首字母大写英文 Jan..Dec（RFC 3164 §4.1.2）", "Month must be capitalized Jan..Dec (RFC 3164 §4.1.2)")
	}
	if ts[3] != ' ' || ts[6] != ' ' || ts[9] != ':' || ts[12] != ':' {
		return false, core.Tr("时间戳分隔符不符合 Mmm dd hh:mm:ss", "Timestamp delimiters do not match Mmm dd hh:mm:ss")
	}
	var day int
	if ts[4] == ' ' {
		if ts[5] < '1' || ts[5] > '9' {
			return false, core.Tr("单数日期须前补空格 (1..9)", "Single-digit day must be space-padded (1..9)")
		}
		day = int(ts[5] - '0')
	} else if isAllDigits(ts[4:6]) {
		day, _ = strconv.Atoi(ts[4:6])
	} else {
		return false, core.Tr("日期部分非数字", "Day field is not numeric")
	}
	if day < 1 || day > 31 {
		return false, core.Tr("日期超出 1..31", "Day out of range 1..31")
	}
	if !isAllDigits(ts[7:9]) || !isAllDigits(ts[10:12]) || !isAllDigits(ts[13:15]) {
		return false, core.Tr("时/分/秒非数字", "Hour/minute/second is not numeric")
	}
	hh, _ := strconv.Atoi(ts[7:9])
	mm, _ := strconv.Atoi(ts[10:12])
	ss, _ := strconv.Atoi(ts[13:15])
	if hh > 23 || mm > 59 || ss > 59 {
		return false, core.Tr("时/分/秒越界", "Hour/minute/second out of range")
	}
	return true, ""
}

func daysInMonth(year, month int) int {
	switch month {
	case 1, 3, 5, 7, 8, 10, 12:
		return 31
	case 4, 6, 9, 11:
		return 30
	case 2:
		if (year%4 == 0 && year%100 != 0) || year%400 == 0 {
			return 29
		}
		return 28
	default:
		return 0
	}
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isPrintUSASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 33 || s[i] > 126 {
			return false
		}
	}
	return true
}

func headerVal(v, fallback string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return fallback
	}
	return v
}

// EncodeStructuredData encodes structured elements tightly (`][` with no spaces) per RFC 5424 §6.3.
func EncodeStructuredData(elems []SDElement) string {
	if len(elems) == 0 {
		return "-"
	}
	var b strings.Builder
	wroteAny := false
	for _, el := range elems {
		id := strings.TrimSpace(el.ID)
		if id == "" {
			continue
		}
		wroteAny = true
		b.WriteByte('[')
		b.WriteString(id)
		for _, p := range el.Params {
			name := strings.TrimSpace(p.Name)
			if name == "" {
				continue
			}
			b.WriteByte(' ')
			b.WriteString(name)
			b.WriteString(`="`)
			b.WriteString(EscapeSDParamValue(p.Value))
			b.WriteByte('"')
		}
		b.WriteByte(']')
	}
	if !wroteAny {
		return "-"
	}
	return b.String()
}

// EncodeMessage serializes a SyslogMessage into wire payload bytes (without TCP framing prefix/trailer).
func EncodeMessage(msg SyslogMessage, now time.Time) ([]byte, error) {
	if now.IsZero() {
		now = time.Now()
	}
	format := strings.ToLower(strings.TrimSpace(msg.Format))
	if format == "" {
		format = FormatRFC5424
	}
	if format == FormatRaw {
		raw := ExpandTemplate(msg.RawText, msg.SequenceID, msg.Hostname, now)
		if raw == "" && msg.Msg != "" {
			raw = ExpandTemplate(msg.Msg, msg.SequenceID, msg.Hostname, now)
		}
		return []byte(raw), nil
	}

	fac := msg.Facility
	if fac < 0 {
		fac = 0
	} else if fac > 23 {
		fac = 23
	}
	sev := msg.Severity
	if sev < 0 {
		sev = 0
	} else if sev > 7 {
		sev = 7
	}
	pri := fac*8 + sev

	switch format {
	case FormatRFC3164:
		host := headerVal(msg.Hostname, "localhost")
		host = strings.ReplaceAll(host, " ", "_")
		ts := strings.TrimSpace(msg.Timestamp)
		if ts == "" {
			ts = FormatRFC3164Timestamp(now)
		}
		tag := headerVal(msg.Tag, headerVal(msg.AppName, "protosim"))
		pid := strings.TrimSpace(msg.PID3164)
		if pid == "" {
			pid = strings.TrimSpace(msg.ProcID)
			if pid == "-" {
				pid = ""
			}
		}
		content := ExpandTemplate(msg.Msg, msg.SequenceID, host, now)
		var b strings.Builder
		fmt.Fprintf(&b, "<%d>%s %s %s", pri, ts, host, tag)
		if pid != "" {
			fmt.Fprintf(&b, "[%s]", pid)
		}
		if content != "" {
			b.WriteString(": ")
			b.WriteString(content)
		}
		return []byte(b.String()), nil

	case FormatRFC5424:
		host := headerVal(msg.Hostname, "-")
		app := headerVal(msg.AppName, "-")
		proc := headerVal(msg.ProcID, "-")
		mid := headerVal(msg.MsgID, "-")
		ts := strings.TrimSpace(msg.Timestamp)
		if ts == "" {
			ts = FormatRFC3339Timestamp(now)
		}
		sd := strings.TrimSpace(msg.RawSD)
		if sd == "" {
			elems := make([]SDElement, len(msg.SDElements))
			for i, el := range msg.SDElements {
				cp := SDElement{ID: el.ID, Params: make([]SDParam, len(el.Params))}
				for j, p := range el.Params {
					cp.Params[j] = SDParam{
						Name:  p.Name,
						Value: ExpandTemplate(p.Value, msg.SequenceID, host, now),
					}
				}
				elems[i] = cp
			}
			sd = EncodeStructuredData(elems)
		} else {
			sd = ExpandTemplate(sd, msg.SequenceID, host, now)
		}
		body := ExpandTemplate(msg.Msg, msg.SequenceID, host, now)

		var buf bytes.Buffer
		fmt.Fprintf(&buf, "<%d>1 %s %s %s %s %s %s", pri, ts, host, app, proc, mid, sd)
		if body != "" || msg.IncludeUTF8BOM {
			buf.WriteByte(' ')
			if msg.IncludeUTF8BOM && !strings.HasPrefix(body, string(utf8BOM)) {
				buf.Write(utf8BOM)
			}
			buf.WriteString(body)
		}
		return buf.Bytes(), nil

	default:
		return nil, fmt.Errorf(core.Tr("不支持的 Syslog 报文格式: %s", "Unsupported Syslog message format: %s"), format)
	}
}

// NormalizeFraming returns the effective framing name for transport.
// TLS strictly enforces Octet-Counting per RFC 5425 §4.3.
func NormalizeFraming(transport, framing string) string {
	t := strings.ToLower(strings.TrimSpace(transport))
	if t == TransportUDP {
		return FramingUDP
	}
	if t == TransportTLS {
		return FramingOctetCount
	}
	switch strings.ToLower(strings.TrimSpace(framing)) {
	case FramingNonTransLF:
		return FramingNonTransLF
	case FramingNonTransNUL:
		return FramingNonTransNUL
	case FramingNonTransCRLF:
		return FramingNonTransCRLF
	default:
		return FramingOctetCount
	}
}

// EncodeFrame wraps a payload according to UDP, RFC 6587 TCP, or RFC 5425 TLS framing.
func EncodeFrame(payload []byte, transport, framing string) ([]byte, string, error) {
	t := strings.ToLower(strings.TrimSpace(transport))
	if t == TransportUDP {
		out := make([]byte, len(payload))
		copy(out, payload)
		return out, FramingUDP, nil
	}
	f := NormalizeFraming(t, framing)
	usedLabel := f
	if t == TransportTLS {
		usedLabel = FramingTLSOctet
	}
	switch f {
	case FramingOctetCount:
		if len(payload) == 0 {
			return nil, usedLabel, errors.New(core.Tr("Octet-Counting 模式不允许发送 0 字节空帧（RFC 6587 §3.4.1）", "Octet-Counting forbids zero-length frames (RFC 6587 §3.4.1)"))
		}
		prefix := strconv.Itoa(len(payload)) + " "
		out := make([]byte, 0, len(prefix)+len(payload))
		out = append(out, prefix...)
		out = append(out, payload...)
		return out, usedLabel, nil
	case FramingNonTransLF:
		out := make([]byte, 0, len(payload)+1)
		out = append(out, payload...)
		out = append(out, '\n')
		return out, usedLabel, nil
	case FramingNonTransNUL:
		out := make([]byte, 0, len(payload)+1)
		out = append(out, payload...)
		out = append(out, 0x00)
		return out, usedLabel, nil
	case FramingNonTransCRLF:
		out := make([]byte, 0, len(payload)+2)
		out = append(out, payload...)
		out = append(out, '\r', '\n')
		return out, usedLabel, nil
	default:
		return nil, usedLabel, fmt.Errorf(core.Tr("未知分帧模式: %s", "Unknown framing mode: %s"), framing)
	}
}

// ReadStreamFrame reads a single Syslog frame from a TCP or TLS stream.
// Implements RFC 6587 §3.4.1 (Octet-Counting), §3.4.2 (Non-Transparent), and §3.4.3 (Method Change).
// On TLS streams, Octet-Counting is strictly enforced per RFC 5425 §4.3.
func ReadStreamFrame(br *bufio.Reader, isTLS bool, maxFrameBytes int, acceptedTrailers string, strictFraming bool) ([]byte, FrameMeta, error) {
	if maxFrameBytes < 480 {
		maxFrameBytes = DefaultMaxFrameBytes
	}
	hardDrainCap := maxFrameBytes * 4
	if hardDrainCap < 65536 {
		hardDrainCap = 65536
	}
	if hardDrainCap > 1024*1024 {
		hardDrainCap = 1024 * 1024
	}
	transport := TransportTCP
	if isTLS {
		transport = TransportTLS
	}
	meta := FrameMeta{Transport: transport}

	peek, err := br.Peek(1)
	if err != nil {
		return nil, meta, err
	}
	first := peek[0]

	// RFC 6587 §3.4.1 Octet-Counting starts with '1'..'9'.
	if first >= '1' && first <= '9' {
		if isTLS {
			meta.Framing = FramingTLSOctet
		} else {
			meta.Framing = FramingOctetCount
		}
		var lenBytes []byte
		for {
			b, rerr := br.ReadByte()
			if rerr != nil {
				meta.Truncated = true
				meta.Malformed = true
				meta.FramingError = core.Tr("读取 Octet-Counting 长度前缀时连接断开", "Connection closed while reading Octet-Counting length prefix")
				return lenBytes, meta, rerr
			}
			if b == ' ' {
				break
			}
			if b < '0' || b > '9' {
				meta.Malformed = true
				meta.FramingError = fmt.Sprintf(core.Tr("Octet-Counting 长度前缀含非法字符 0x%02X（RFC 6587 §3.4.1）", "Illegal byte 0x%02X in Octet-Counting length prefix (RFC 6587 §3.4.1)"), b)
				lenBytes = append(lenBytes, b)
				return lenBytes, meta, errors.New(meta.FramingError)
			}
			lenBytes = append(lenBytes, b)
			if len(lenBytes) > maxOctetLenDigits {
				meta.Malformed = true
				meta.FramingError = core.Tr("Octet-Counting 长度前缀超过 8 位数字上限", "Octet-Counting length prefix exceeds 8 digits")
				return lenBytes, meta, errors.New(meta.FramingError)
			}
		}
		msgLen, convErr := strconv.Atoi(string(lenBytes))
		meta.FrameLenRaw = string(lenBytes)
		meta.FrameLenPrefix = msgLen
		if convErr != nil || msgLen <= 0 {
			meta.Malformed = true
			meta.FramingError = core.Tr("非法 Octet-Counting 长度值", "Invalid Octet-Counting length value")
			return lenBytes, meta, errors.New(meta.FramingError)
		}
		if msgLen > hardDrainCap {
			meta.Oversize = true
			meta.Malformed = true
			meta.FramingError = fmt.Sprintf(core.Tr("Octet-Counting 声明长度 %d 远超安全缓冲上限 %d，断开流", "Octet-Counting length %d exceeds hard buffer cap %d; closing stream"), msgLen, hardDrainCap)
			return nil, meta, errors.New(meta.FramingError)
		}
		buf := make([]byte, msgLen)
		n, rerr := io.ReadFull(br, buf)
		buf = buf[:n]
		meta.OriginalLen = n
		if n > maxFrameBytes {
			meta.Oversize = true
		}
		if rerr != nil {
			meta.Truncated = true
			meta.Malformed = true
			meta.FramingError = fmt.Sprintf(core.Tr("Octet-Counting 半包/截断：声明 %d 字节，实收 %d 字节", "Octet-Counting truncated: declared %d bytes, received %d bytes"), msgLen, n)
			return buf, meta, rerr
		}
		return buf, meta, nil
	}

	// RFC 5425 §4.3 forbids Non-Transparent framing over TLS.
	if isTLS {
		meta.Framing = FramingInvalid
		meta.FramingViolation = true
		meta.Malformed = true
		if first == '0' {
			meta.FramingError = core.Tr("TLS 连接违反 RFC 5425 §4.3：Octet-Counting 长度禁止前导 '0'", "TLS violates RFC 5425 §4.3: Octet-Counting length forbids leading '0'")
		} else {
			meta.FramingError = fmt.Sprintf(core.Tr("TLS 连接违反 RFC 5425 §4.3：强制 Octet-Counting，首字节却为 0x%02X", "TLS violates RFC 5425 §4.3: Octet-Counting mandatory, got first byte 0x%02X"), first)
		}
		// Read a bounded diagnostic snippet before terminating the desynced TLS stream.
		var snippet []byte
		for len(snippet) < maxFrameBytes {
			b, rerr := br.ReadByte()
			if rerr != nil {
				break
			}
			if b == '\n' || b == 0x00 {
				break
			}
			snippet = append(snippet, b)
		}
		meta.OriginalLen = len(snippet)
		return snippet, meta, errors.New(meta.FramingError)
	}

	// RFC 6587 §3.4.2 Non-Transparent framing (starts with '<'), or tolerant malformed fallback.
	if first != '<' {
		meta.Malformed = true
		if first == '0' {
			meta.Framing = FramingInvalid
			meta.FramingError = core.Tr("非法分帧前缀 '0'（Octet-Counting 禁止 0 或前导零，RFC 6587 §3.4.1）", "Invalid framing prefix '0' (Octet-Counting forbids zero/leading zero, RFC 6587 §3.4.1)")
		} else {
			meta.Framing = FramingInvalid
			meta.FramingError = fmt.Sprintf(core.Tr("未知 TCP 帧首字节 0x%02X（既非 '1'..'9' 也非 '<'，RFC 6587 §3.4）", "Unknown TCP frame start byte 0x%02X (neither '1'..'9' nor '<', RFC 6587 §3.4)"), first)
		}
	}

	acceptLF, acceptNUL, acceptCRLF := resolveTrailers(acceptedTrailers)
	buf := make([]byte, 0, 256)
	totalLen := 0
	for {
		b, rerr := br.ReadByte()
		if rerr != nil {
			meta.OriginalLen = totalLen
			if totalLen > maxFrameBytes {
				meta.Oversize = true
			}
			if len(buf) == 0 && totalLen == 0 {
				return nil, meta, rerr
			}
			meta.Trailer = "none(EOF)"
			meta.Truncated = true
			meta.Malformed = true
			if meta.Framing == "" {
				meta.Framing = FramingNonTransLF
			}
			if meta.FramingError == "" {
				meta.FramingError = core.Tr("Non-Transparent 帧未见终结符即遇 EOF（截断帧）", "Non-Transparent frame hit EOF without trailer (truncated)")
			}
			return buf, meta, rerr
		}

		// Handle trailer detection.
		if b == '\n' && (acceptLF || acceptCRLF) {
			if len(buf) > 0 && buf[len(buf)-1] == '\r' && acceptCRLF {
				buf = buf[:len(buf)-1]
				totalLen--
				meta.Trailer = "CRLF(0x0D0A)"
				if meta.Framing == "" {
					meta.Framing = FramingNonTransCRLF
				}
			} else if acceptLF {
				meta.Trailer = "LF(0x0A)"
				if meta.Framing == "" {
					meta.Framing = FramingNonTransLF
				}
			} else {
				// acceptCRLF only, bare LF is kept as payload byte
				totalLen++
				if len(buf) < hardDrainCap {
					buf = append(buf, b)
				}
				continue
			}
			break
		}
		if b == 0x00 && acceptNUL {
			meta.Trailer = "NUL(0x00)"
			if meta.Framing == "" {
				meta.Framing = FramingNonTransNUL
			}
			break
		}

		totalLen++
		if len(buf) < hardDrainCap {
			buf = append(buf, b)
		}
		if strictFraming && totalLen > maxFrameBytes {
			meta.OriginalLen = totalLen
			meta.Oversize = true
			meta.Truncated = true
			meta.Malformed = true
			meta.FramingError = fmt.Sprintf(core.Tr("严格模式：Non-Transparent 帧超过 maxFrameBytes (%d) 未见终结符", "Strict mode: Non-Transparent frame exceeded maxFrameBytes (%d) without trailer"), maxFrameBytes)
			return buf, meta, errors.New(meta.FramingError)
		}
	}

	meta.OriginalLen = totalLen
	if totalLen > maxFrameBytes {
		meta.Oversize = true
	}
	if strictFraming && first != '<' {
		return buf, meta, errors.New(meta.FramingError)
	}
	return buf, meta, nil
}

func resolveTrailers(mode string) (lf, nul, crlf bool) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case TrailerLF:
		return true, false, false
	case TrailerNUL:
		return false, true, false
	case TrailerCRLF:
		return false, false, true
	default:
		return true, true, true
	}
}

// EscapeControlCharsForDisplay escapes ASCII control bytes (<0x20) for safe display while preserving raw bytes elsewhere.
func EscapeControlCharsForDisplay(raw []byte) (escaped string, ctrlCount int, hasNul bool) {
	var b strings.Builder
	b.Grow(len(raw))
	for len(raw) > 0 {
		ch := raw[0]
		if ch < 0x20 {
			ctrlCount++
			if ch == 0x00 {
				hasNul = true
				b.WriteString("#000")
			} else {
				fmt.Fprintf(&b, "\\x%02X", ch)
			}
			raw = raw[1:]
			continue
		}
		r, size := utf8.DecodeRune(raw)
		if r == utf8.RuneError && size == 1 {
			fmt.Fprintf(&b, "\\x%02X", ch)
			raw = raw[1:]
			continue
		}
		b.Write(raw[:size])
		raw = raw[size:]
	}
	return b.String(), ctrlCount, hasNul
}

func isConnResetErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "wsarecv") ||
		strings.Contains(msg, "wsasend") ||
		strings.Contains(msg, "connection reset") ||
		strings.Contains(msg, "connection aborted") ||
		strings.Contains(msg, "broken pipe") ||
		strings.Contains(msg, "use of closed network connection")
}
