package syslog

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"net"
	"strconv"
	"strings"
	"unicode/utf8"

	"protosim/core"
)

// SDParamInfo captures parsed RFC 5424 SD-PARAM details for inspection.
type SDParamInfo struct {
	Name           string   `json:"name"`
	RawValue       string   `json:"rawValue"`
	UnescapedValue string   `json:"unescapedValue"`
	InvalidEscapes []string `json:"invalidEscapes,omitempty"`
	UTF8Valid      bool     `json:"utf8Valid"`
}

// SDElementInfo captures parsed RFC 5424 SD-ELEMENT details for inspection.
type SDElementInfo struct {
	ID     string        `json:"id"`
	IsIANA bool          `json:"isIana"`
	Params []SDParamInfo `json:"params"`
}

// SyslogFrameInfo holds structured parse results for a single Syslog frame.
type SyslogFrameInfo struct {
	Format           string          `json:"format"`
	HasPRI           bool            `json:"hasPri"`
	PRI              int             `json:"pri"`
	Facility         int             `json:"facility"`
	FacilityName     string          `json:"facilityName"`
	Severity         int             `json:"severity"`
	SeverityName     string          `json:"severityName"`
	Version          int             `json:"version"`
	Timestamp        string          `json:"timestamp"`
	Hostname         string          `json:"hostname"`
	AppName          string          `json:"appName"`
	ProcID           string          `json:"procId"`
	MsgID            string          `json:"msgId"`
	SDRaw            string          `json:"structuredDataRaw"`
	SDElements       []SDElementInfo `json:"sdElements"`
	SDWarnings       []string        `json:"sdWarnings"`
	HasUTF8BOM       bool            `json:"hasUtf8Bom"`
	MsgEncoding      string          `json:"msgEncoding"`
	ControlCharCount int             `json:"controlCharCount"`
	HasNUL           bool            `json:"hasNul"`
	Msg              string          `json:"msg"`
	Timestamp3164    string          `json:"timestamp3164"`
	Hostname3164     string          `json:"hostname3164"`
	Tag              string          `json:"tag"`
	PID3164          string          `json:"pid3164"`
	Content          string          `json:"content"`
	RawLen           int             `json:"rawLen"`
	Truncated        bool            `json:"truncated"`
	Malformed        bool            `json:"malformed"`
	Errors           []string        `json:"errors"`
	Warnings         []string        `json:"warnings"`
}

func fmtRawHex(b []byte) string {
	if len(b) > 256 {
		return strings.ToUpper(hex.EncodeToString(b[:256])) + fmt.Sprintf("...(%dB)", len(b))
	}
	return strings.ToUpper(hex.EncodeToString(b))
}

func previewStr(s string, maxRunes int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) > maxRunes {
		return string(r[:maxRunes]) + "..."
	}
	return s
}

func parsePRI(raw []byte) (pri int, endIdx int, ok bool, errMsg string) {
	if len(raw) < 3 || raw[0] != '<' {
		return 0, 0, false, core.Tr("缺失前导 '<PRI>'（参考 RFC 3164 §4.3.3，中继需补 <13>）", "Missing leading '<PRI>' (RFC 3164 §4.3.3 defaults to <13>)")
	}
	gt := bytes.IndexByte(raw[1:min(len(raw), 6)], '>')
	if gt <= 0 {
		return 0, 0, false, core.Tr("PRI 未在 3..5 字节内以 '>' 闭合（RFC 5424 §6.2.1）", "PRI not closed by '>' within 3..5 bytes (RFC 5424 §6.2.1)")
	}
	digits := raw[1 : 1+gt]
	if len(digits) > 3 || !isAllDigits(string(digits)) {
		return 0, 0, false, fmt.Sprintf(core.Tr("非法 PRI 字符 <%s>（RFC 5424 §6.2.1）", "Invalid PRI characters <%s> (RFC 5424 §6.2.1)"), string(digits))
	}
	if len(digits) > 1 && digits[0] == '0' {
		return 0, 0, false, fmt.Sprintf(core.Tr("非法前导零 PRI <%s>（除 <0> 外禁前导零，RFC 3164 §4.3.3）", "Illegal leading-zero PRI <%s> (forbidden except <0>, RFC 3164 §4.3.3)"), string(digits))
	}
	val, err := strconv.Atoi(string(digits))
	if err != nil || val < 0 || val > 191 {
		return 0, 0, false, fmt.Sprintf(core.Tr("PRI 数值越界 <%s>（允许 0..191）", "PRI out of range <%s> (must be 0..191)"), string(digits))
	}
	return val, 1 + gt + 1, true, ""
}

func isValidSDName(name string) bool {
	if len(name) == 0 || len(name) > 32 {
		return false
	}
	for i := 0; i < len(name); i++ {
		ch := name[i]
		if ch < 33 || ch > 126 || ch == '=' || ch == ' ' || ch == ']' || ch == '"' {
			return false
		}
	}
	return true
}

func isIANARegisteredSDID(id string) bool {
	return id == "timeQuality" || id == "origin" || id == "meta"
}

func validateIANASD(el SDElementInfo) []string {
	var warns []string
	switch el.ID {
	case "timeQuality":
		isSynced := ""
		hasSyncAcc := false
		for _, p := range el.Params {
			switch p.Name {
			case "tzKnown", "isSynced":
				if p.UnescapedValue != "0" && p.UnescapedValue != "1" {
					warns = append(warns, fmt.Sprintf(core.Tr("timeQuality.%s 应为 \"0\" 或 \"1\"", "timeQuality.%s should be \"0\" or \"1\""), p.Name))
				}
				if p.Name == "isSynced" {
					isSynced = p.UnescapedValue
				}
			case "syncAccuracy":
				hasSyncAcc = true
				if !isAllDigits(p.UnescapedValue) {
					warns = append(warns, core.Tr("timeQuality.syncAccuracy 须为非负整数（微秒）", "timeQuality.syncAccuracy must be a non-negative integer (us)"))
				}
			}
		}
		if isSynced == "0" && hasSyncAcc {
			warns = append(warns, core.Tr("timeQuality 中 isSynced=\"0\" 时不得出现 syncAccuracy（RFC 5424 §7.1.3）", "timeQuality syncAccuracy must not appear when isSynced=\"0\" (RFC 5424 §7.1.3)"))
		}
	case "origin":
		for _, p := range el.Params {
			if p.Name == "software" && len([]rune(p.UnescapedValue)) > 48 {
				warns = append(warns, core.Tr("origin.software 超过 48 字符上限（RFC 5424 §7.2.3）", "origin.software exceeds 48 chars (RFC 5424 §7.2.3)"))
			}
			if p.Name == "swVersion" && len([]rune(p.UnescapedValue)) > 32 {
				warns = append(warns, core.Tr("origin.swVersion 超过 32 字符上限（RFC 5424 §7.2.4）", "origin.swVersion exceeds 32 chars (RFC 5424 §7.2.4)"))
			}
		}
	case "meta":
		for _, p := range el.Params {
			if p.Name == "sequenceId" {
				v, err := strconv.Atoi(p.UnescapedValue)
				if err != nil || v < 1 || v > maxSequenceID {
					warns = append(warns, core.Tr("meta.sequenceId 须为 1..2147483647 整数（RFC 5424 §7.3.1）", "meta.sequenceId must be integer 1..2147483647 (RFC 5424 §7.3.1)"))
				}
			}
			if p.Name == "sysUpTime" && !isAllDigits(p.UnescapedValue) {
				warns = append(warns, core.Tr("meta.sysUpTime 须为纯十进制数字（RFC 5424 §7.3.2）", "meta.sysUpTime must be decimal digits only (RFC 5424 §7.3.2)"))
			}
		}
	}
	return warns
}

// parseStructuredData parses RFC 5424 STRUCTURED-DATA starting at s.
// Returns (sdRaw, elems, warnings, restMsg, hasMsg, malformed).
func parseStructuredData(s []byte) (string, []SDElementInfo, []string, []byte, bool, bool) {
	if len(s) == 0 {
		return "", nil, []string{core.Tr("缺少 STRUCTURED-DATA 字段（RFC 5424 §6.3）", "Missing STRUCTURED-DATA field (RFC 5424 §6.3)")}, nil, false, true
	}
	if s[0] == '-' {
		if len(s) == 1 {
			return "-", nil, nil, nil, false, false
		}
		if s[1] == ' ' {
			return "-", nil, nil, s[2:], true, false
		}
		// Invalid nilvalue followed immediately by non-space
		sp := bytes.IndexByte(s, ' ')
		if sp < 0 {
			return string(s), nil, []string{core.Tr("NILVALUE '-' 后缺少空格（RFC 5424 §6.3）", "NILVALUE '-' must be followed by SP (RFC 5424 §6.3)")}, nil, false, true
		}
		return string(s[:sp]), nil, []string{core.Tr("NILVALUE '-' 后紧跟非空格字符（RFC 5424 §6.3）", "NILVALUE '-' followed by non-SP (RFC 5424 §6.3)")}, s[sp+1:], true, true
	}
	if s[0] != '[' {
		sp := bytes.IndexByte(s, ' ')
		var sdRaw []byte
		var rest []byte
		hasMsg := false
		if sp >= 0 {
			sdRaw, rest, hasMsg = s[:sp], s[sp+1:], true
		} else {
			sdRaw = s
		}
		return string(sdRaw), nil, []string{core.Tr("STRUCTURED-DATA 须为 '-' 或 '[' 开头（RFC 5424 §6.3）", "STRUCTURED-DATA must be '-' or start with '[' (RFC 5424 §6.3)")}, rest, hasMsg, true
	}

	var elems []SDElementInfo
	var warns []string
	seenIDs := make(map[string]struct{})
	malformed := false
	i := 0
	for i < len(s) && s[i] == '[' {
		i++ // consume '['
		if i < len(s) && s[i] == ' ' {
			warns = append(warns, core.Tr("'[' 后不得紧跟空格（RFC 5424 §6.3.5）", "Space immediately after '[' is invalid (RFC 5424 §6.3.5)"))
			malformed = true
			for i < len(s) && s[i] == ' ' {
				i++
			}
		}
		idStart := i
		for i < len(s) && s[i] != ' ' && s[i] != ']' && s[i] != '=' {
			i++
		}
		sdID := string(s[idStart:i])
		if !isValidSDName(sdID) {
			warns = append(warns, fmt.Sprintf(core.Tr("非法 SD-ID %q（RFC 5424 §6.3.2）", "Invalid SD-ID %q (RFC 5424 §6.3.2)"), sdID))
			malformed = true
		}
		isIANA := isIANARegisteredSDID(sdID)
		if sdID != "" && !isIANA && !strings.ContainsRune(sdID, '@') {
			warns = append(warns, fmt.Sprintf(core.Tr("自定义 SD-ID %q 建议包含 @PEN（RFC 5424 §6.3.2）", "Custom SD-ID %q should include @PEN (RFC 5424 §6.3.2)"), sdID))
		}
		if _, dup := seenIDs[sdID]; dup && sdID != "" {
			warns = append(warns, fmt.Sprintf(core.Tr("重复 SD-ID %q（同一消息内禁止重复，RFC 5424 §6.3.2）", "Duplicate SD-ID %q (forbidden per message, RFC 5424 §6.3.2)"), sdID))
			malformed = true
		}
		seenIDs[sdID] = struct{}{}

		el := SDElementInfo{ID: sdID, IsIANA: isIANA}
		closed := false
		for i < len(s) {
			if s[i] == ']' {
				i++
				closed = true
				break
			}
			if s[i] == ' ' {
				i++
				if i >= len(s) || s[i] == ']' {
					warns = append(warns, core.Tr("SD 元素末尾多余空格（RFC 5424 §6.3）", "Trailing space before ']' in SD-ELEMENT (RFC 5424 §6.3)"))
					malformed = true
					continue
				}
			}
			// PARAM-NAME
			nStart := i
			for i < len(s) && s[i] != '=' && s[i] != ' ' && s[i] != ']' {
				i++
			}
			pName := string(s[nStart:i])
			if !isValidSDName(pName) {
				warns = append(warns, fmt.Sprintf(core.Tr("非法 PARAM-NAME %q（RFC 5424 §6.3.3）", "Invalid PARAM-NAME %q (RFC 5424 §6.3.3)"), pName))
				malformed = true
			}
			if i >= len(s) || s[i] != '=' {
				warns = append(warns, fmt.Sprintf(core.Tr("参数 %q 缺少 '='（RFC 5424 §6.3.3）", "Parameter %q missing '=' (RFC 5424 §6.3.3)"), pName))
				malformed = true
				break
			}
			i++ // consume '='
			if i >= len(s) || s[i] != '"' {
				warns = append(warns, fmt.Sprintf(core.Tr("参数 %q 的值须以双引号开头（RFC 5424 §6.3.3）", "Parameter %q value must start with '\"' (RFC 5424 §6.3.3)"), pName))
				malformed = true
				break
			}
			i++ // consume opening '"'
			vStart := i
			valClosed := false
			for i < len(s) {
				if s[i] == '\\' && i+1 < len(s) {
					i += 2
					continue
				}
				if s[i] == ']' {
					warns = append(warns, fmt.Sprintf(core.Tr("参数 %q 值内存在未转义 ']'（RFC 5424 §6.3.3）", "Unescaped ']' in parameter %q value (RFC 5424 §6.3.3)"), pName))
					malformed = true
					i++
					continue
				}
				if s[i] == '"' {
					valClosed = true
					break
				}
				i++
			}
			rawValBytes := s[vStart:i]
			if !valClosed {
				warns = append(warns, fmt.Sprintf(core.Tr("参数 %q 缺少闭合双引号（RFC 5424 §6.3.3）", "Parameter %q missing closing quote (RFC 5424 §6.3.3)"), pName))
				malformed = true
			} else {
				i++ // consume closing '"'
			}
			rawValStr := string(rawValBytes)
			unesc, invEsc := UnescapeSDParamValue(rawValStr)
			utfOK := utf8.Valid(rawValBytes)
			if !utfOK {
				warns = append(warns, fmt.Sprintf(core.Tr("参数 %q 值非合法 UTF-8（RFC 5424 §6.3.3）", "Parameter %q value is invalid UTF-8 (RFC 5424 §6.3.3)"), pName))
				malformed = true
			}
			if len(invEsc) > 0 {
				warns = append(warns, fmt.Sprintf(core.Tr("参数 %q 含非法转义 %s（已按 RFC 5424 §6.3.3 原样保留）", "Parameter %q has invalid escape(s) %s (preserved verbatim per RFC 5424 §6.3.3)"), pName, strings.Join(invEsc, ", ")))
			}
			el.Params = append(el.Params, SDParamInfo{
				Name:           pName,
				RawValue:       rawValStr,
				UnescapedValue: unesc,
				InvalidEscapes: invEsc,
				UTF8Valid:      utfOK,
			})
		}
		if !closed {
			warns = append(warns, fmt.Sprintf(core.Tr("SD 元素 [%s 未以 ']' 闭合（RFC 5424 §6.3）", "SD-ELEMENT [%s not closed by ']' (RFC 5424 §6.3)"), sdID))
			malformed = true
		}
		if isIANA {
			warns = append(warns, validateIANASD(el)...)
		}
		elems = append(elems, el)
		if i < len(s) && s[i] == '[' {
			continue
		}
		break
	}

	sdRaw := string(s[:i])
	if i == len(s) {
		return sdRaw, elems, warns, nil, false, malformed
	}
	if s[i] == ' ' {
		rest := s[i+1:]
		if bytes.HasPrefix(rest, []byte{'['}) {
			// Detect RFC 5424 §6.3.5 "] [" spacing pitfall!
			warns = append(warns, core.Tr("检测到 '] [' 间多余空格（RFC 5424 §6.3.5 规定元素间紧接 ']['，后续内容会被误判为 MSG）", "Illegal space between '] [' (RFC 5424 §6.3.5 forbids space; trailing element becomes MSG)"))
			malformed = true
		}
		return sdRaw, elems, warns, rest, true, malformed
	}
	warns = append(warns, core.Tr("STRUCTURED-DATA 后缺少空格分隔符（RFC 5424 §6）", "Missing SP after STRUCTURED-DATA (RFC 5424 §6)"))
	return sdRaw, elems, warns, s[i:], true, true
}

func readTokenSP(s []byte) (token string, rest []byte, hasMore bool) {
	sp := bytes.IndexByte(s, ' ')
	if sp < 0 {
		return string(s), nil, false
	}
	return string(s[:sp]), s[sp+1:], true
}

func validateHeaderToken(name, val string, maxLen int, rfcSec string) string {
	if val == "-" {
		return ""
	}
	if val == "" {
		return fmt.Sprintf(core.Tr("%s 字段为空（应为 '-' 或有效值，%s）", "%s is empty (expected '-' or value, %s)"), name, rfcSec)
	}
	if len(val) > maxLen {
		return fmt.Sprintf(core.Tr("%s 超长：%d > %d（%s）", "%s exceeds max length: %d > %d (%s)"), name, len(val), maxLen, rfcSec)
	}
	if !isPrintUSASCII(val) {
		return fmt.Sprintf(core.Tr("%s 含非 PRINTUSASCII 字符（%s）", "%s contains non-PRINTUSASCII bytes (%s)"), name, rfcSec)
	}
	return ""
}

// ParseSyslogFrame parses any Syslog frame safely (zero panic) into SyslogFrameInfo.
func ParseSyslogFrame(raw []byte, meta FrameMeta) SyslogFrameInfo {
	info := SyslogFrameInfo{
		RawLen:    len(raw),
		Truncated: meta.Truncated,
		Malformed: meta.Malformed || meta.FramingViolation,
	}
	if meta.OriginalLen > info.RawLen {
		info.RawLen = meta.OriginalLen
	}
	if meta.FramingError != "" {
		info.Errors = append(info.Errors, meta.FramingError)
	}
	if meta.Oversize {
		info.Warnings = append(info.Warnings, fmt.Sprintf(core.Tr("报文超长（原始 %d 字节）", "Oversize frame (original %d bytes)"), info.RawLen))
	}
	if meta.FaultNote != "" {
		info.Warnings = append(info.Warnings, meta.FaultNote)
	}

	if len(raw) == 0 {
		info.Format = FormatEmpty
		info.Malformed = true
		info.MsgEncoding = "absent"
		info.Errors = append(info.Errors, core.Tr("空帧（0 字节）", "Empty frame (0 bytes)"))
		return info
	}

	pri, afterPRI, priOK, priErr := parsePRI(raw)
	if !priOK {
		info.Format = FormatRaw
		info.Malformed = true
		info.Errors = append(info.Errors, priErr)
		info.MsgEncoding = "unspecified-no-bom"
		disp, ctrlCnt, hasNul := EscapeControlCharsForDisplay(raw)
		info.ControlCharCount = ctrlCnt
		info.HasNUL = hasNul
		info.Msg = disp
		return info
	}

	info.HasPRI = true
	info.PRI = pri
	info.Facility = pri / 8
	info.Severity = pri % 8
	info.FacilityName = FacilityName(info.Facility)
	info.SeverityName = SeverityName(info.Severity)

	rest := raw[afterPRI:]

	// Detect RFC 5424: VERSION SP (NONZERO-DIGIT 0*2DIGIT SP)
	if isRFC5424Version(rest) {
		info.Format = FormatRFC5424
		parseRFC5424Body(rest, &info)
		return info
	}

	// Detect RFC 3164: Mmm dd hh:mm:ss SP ...
	if len(rest) >= 15 {
		tsCandidate := string(rest[:15])
		if _, ok := bsdMonths[tsCandidate[0:3]]; ok && tsCandidate[3] == ' ' && tsCandidate[6] == ' ' && tsCandidate[9] == ':' && tsCandidate[12] == ':' {
			info.Format = FormatRFC3164
			parseRFC3164Body(rest, &info)
			return info
		}
	}

	// Valid PRI, but neither RFC 5424 VERSION nor standard BSD timestamp.
	info.Format = FormatRFC3164NonStd
	info.Warnings = append(info.Warnings, core.Tr("有效 PRI 但不符合 RFC 5424 VERSION 或标准 RFC 3164 时间戳格式", "Valid PRI but neither RFC 5424 VERSION nor standard RFC 3164 timestamp"))
	disp, ctrlCnt, hasNul := EscapeControlCharsForDisplay(rest)
	info.ControlCharCount = ctrlCnt
	info.HasNUL = hasNul
	info.MsgEncoding = "unspecified-no-bom"
	info.Content = disp
	info.Msg = disp
	return info
}

func isRFC5424Version(s []byte) bool {
	if len(s) < 2 || s[0] < '1' || s[0] > '9' {
		return false
	}
	i := 1
	for i < len(s) && i < 3 && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return i < len(s) && s[i] == ' '
}

func parseRFC5424Body(s []byte, info *SyslogFrameInfo) {
	verStr, rest, more := readTokenSP(s)
	v, _ := strconv.Atoi(verStr)
	info.Version = v
	if v != 1 {
		info.Warnings = append(info.Warnings, fmt.Sprintf(core.Tr("未知 RFC 5424 VERSION=%d（IANA 当前仅注册 1，§6.2.2）", "Unknown RFC 5424 VERSION=%d (IANA registers 1 only, §6.2.2)"), v))
	}
	if !more {
		info.Malformed = true
		info.Errors = append(info.Errors, core.Tr("RFC 5424 报文在 VERSION 后提前结束", "RFC 5424 message ended after VERSION"))
		info.MsgEncoding = "absent"
		return
	}

	// TIMESTAMP
	info.Timestamp, rest, more = readTokenSP(rest)
	if ok, reason := ValidateRFC3339Timestamp(info.Timestamp); !ok {
		info.Malformed = true
		info.Errors = append(info.Errors, reason)
	}
	if !more {
		info.Malformed = true
		info.Errors = append(info.Errors, core.Tr("RFC 5424 报文缺少 HOSTNAME 及后续字段", "RFC 5424 message missing HOSTNAME and subsequent fields"))
		info.MsgEncoding = "absent"
		return
	}

	// HOSTNAME
	info.Hostname, rest, more = readTokenSP(rest)
	if msg := validateHeaderToken("HOSTNAME", info.Hostname, 255, "RFC 5424 §6.2.4"); msg != "" {
		info.Malformed = true
		info.Errors = append(info.Errors, msg)
	}
	if !more {
		info.Malformed = true
		info.Errors = append(info.Errors, core.Tr("RFC 5424 报文缺少 APP-NAME 及后续字段", "RFC 5424 message missing APP-NAME and subsequent fields"))
		info.MsgEncoding = "absent"
		return
	}

	// APP-NAME
	info.AppName, rest, more = readTokenSP(rest)
	if msg := validateHeaderToken("APP-NAME", info.AppName, 48, "RFC 5424 §6.2.5"); msg != "" {
		info.Malformed = true
		info.Errors = append(info.Errors, msg)
	}
	if !more {
		info.Malformed = true
		info.Errors = append(info.Errors, core.Tr("RFC 5424 报文缺少 PROCID 及后续字段", "RFC 5424 message missing PROCID and subsequent fields"))
		info.MsgEncoding = "absent"
		return
	}

	// PROCID
	info.ProcID, rest, more = readTokenSP(rest)
	if msg := validateHeaderToken("PROCID", info.ProcID, 128, "RFC 5424 §6.2.6"); msg != "" {
		info.Malformed = true
		info.Errors = append(info.Errors, msg)
	}
	if !more {
		info.Malformed = true
		info.Errors = append(info.Errors, core.Tr("RFC 5424 报文缺少 MSGID 及后续字段", "RFC 5424 message missing MSGID and subsequent fields"))
		info.MsgEncoding = "absent"
		return
	}

	// MSGID
	info.MsgID, rest, more = readTokenSP(rest)
	if msg := validateHeaderToken("MSGID", info.MsgID, 32, "RFC 5424 §6.2.7"); msg != "" {
		info.Malformed = true
		info.Errors = append(info.Errors, msg)
	}
	if !more {
		info.Malformed = true
		info.Errors = append(info.Errors, core.Tr("RFC 5424 报文缺少 STRUCTURED-DATA 字段", "RFC 5424 message missing STRUCTURED-DATA field"))
		info.MsgEncoding = "absent"
		return
	}

	// STRUCTURED-DATA + optional MSG
	sdRaw, elems, sdWarns, msgBytes, hasMsg, sdBad := parseStructuredData(rest)
	info.SDRaw = sdRaw
	info.SDElements = elems
	info.SDWarnings = sdWarns
	if sdBad {
		info.Malformed = true
	}

	if !hasMsg || len(msgBytes) == 0 {
		info.MsgEncoding = "absent"
		return
	}
	if bytes.HasPrefix(msgBytes, utf8BOM) {
		info.HasUTF8BOM = true
		body := msgBytes[3:]
		if utf8.Valid(body) {
			info.MsgEncoding = "utf8-bom"
		} else {
			info.MsgEncoding = "utf8-bom-invalid"
			info.Malformed = true
			info.Errors = append(info.Errors, core.Tr("MSG 含 UTF-8 BOM 但后续字节非合法最短形式 UTF-8（RFC 5424 §6.4）", "MSG has UTF-8 BOM but payload is invalid UTF-8 (RFC 5424 §6.4)"))
		}
		disp, ctrlCnt, hasNul := EscapeControlCharsForDisplay(body)
		info.ControlCharCount = ctrlCnt
		info.HasNUL = hasNul
		info.Msg = disp
	} else {
		info.MsgEncoding = "unspecified-no-bom"
		disp, ctrlCnt, hasNul := EscapeControlCharsForDisplay(msgBytes)
		info.ControlCharCount = ctrlCnt
		info.HasNUL = hasNul
		info.Msg = disp
	}
}

func parseRFC3164Body(s []byte, info *SyslogFrameInfo) {
	info.Timestamp3164 = string(s[:15])
	if ok, reason := ValidateRFC3164Timestamp(info.Timestamp3164); !ok {
		info.Malformed = true
		info.Errors = append(info.Errors, reason)
	}
	info.Timestamp = info.Timestamp3164
	if len(s) <= 15 || s[15] != ' ' {
		info.Malformed = true
		info.Errors = append(info.Errors, core.Tr("RFC 3164 时间戳后缺少空格分隔符", "Missing SP after RFC 3164 timestamp"))
		info.MsgEncoding = "unspecified-no-bom"
		return
	}
	rest := s[16:]
	host, afterHost, hasMsg := readTokenSP(rest)
	info.Hostname3164 = host
	info.Hostname = host
	if strings.ContainsRune(host, '.') && net.ParseIP(host) == nil {
		info.Warnings = append(info.Warnings, core.Tr("RFC 3164 §4.1.2 规定 HOSTNAME 不应包含域名", "RFC 3164 §4.1.2 states HOSTNAME should not contain domain names"))
	}
	if !hasMsg {
		info.MsgEncoding = "absent"
		return
	}

	info.MsgEncoding = "unspecified-no-bom"
	// Extract TAG (alphanumeric, stopped by first non-alphanumeric e.g. '[', ':', ' ').
	tagEnd := 0
	for tagEnd < len(afterHost) {
		ch := afterHost[tagEnd]
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') {
			tagEnd++
			continue
		}
		break
	}
	if tagEnd > 0 {
		info.Tag = string(afterHost[:tagEnd])
		if len(info.Tag) > 32 {
			info.Warnings = append(info.Warnings, fmt.Sprintf(core.Tr("RFC 3164 TAG 超过 32 字符 (%d)", "RFC 3164 TAG exceeds 32 chars (%d)"), len(info.Tag)))
		}
		contentBytes := afterHost[tagEnd:]
		// Optional TAG[pid]: convention (RFC 3164 §5.3)
		if len(contentBytes) > 2 && contentBytes[0] == '[' {
			if closeIdx := bytes.IndexByte(contentBytes[1:], ']'); closeIdx >= 0 {
				info.PID3164 = string(contentBytes[1 : 1+closeIdx])
				contentBytes = contentBytes[1+closeIdx+1:]
			}
		}
		if len(contentBytes) > 0 && contentBytes[0] == ':' {
			contentBytes = contentBytes[1:]
		}
		if len(contentBytes) > 0 && contentBytes[0] == ' ' {
			contentBytes = contentBytes[1:]
		}
		disp, ctrlCnt, hasNul := EscapeControlCharsForDisplay(contentBytes)
		info.ControlCharCount = ctrlCnt
		info.HasNUL = hasNul
		info.Content = disp
		info.Msg = disp
	} else {
		disp, ctrlCnt, hasNul := EscapeControlCharsForDisplay(afterHost)
		info.ControlCharCount = ctrlCnt
		info.HasNUL = hasNul
		info.Content = disp
		info.Msg = disp
	}
}

// DescribeSyslogFrame produces summary, FC, non-empty FieldDetail list, structured info, and error flag.
func DescribeSyslogFrame(raw []byte, meta FrameMeta) (summary, fc string, fields []core.FieldDetail, info SyslogFrameInfo, isErr bool) {
	info = ParseSyslogFrame(raw, meta)
	fields = make([]core.FieldDetail, 0, 18)

	// Transport metadata
	if meta.Transport != "" {
		fields = append(fields, core.FieldDetail{
			Name:  "Transport",
			Raw:   strings.ToUpper(meta.Transport),
			Value: fmt.Sprintf(core.Tr("传输层 %s", "Transport %s"), strings.ToUpper(meta.Transport)),
		})
	}
	if meta.Framing != "" {
		val := meta.Framing
		if meta.FramingViolation {
			val += core.Tr(" (违反 RFC 5425 §4.3 强制 Octet-Counting)", " (violates RFC 5425 §4.3 mandatory Octet-Counting)")
		}
		fields = append(fields, core.FieldDetail{Name: "Framing", Raw: meta.Framing, Value: val})
	}
	if meta.FrameLenRaw != "" {
		fields = append(fields, core.FieldDetail{
			Name:  "Frame.LengthPrefix",
			Raw:   meta.FrameLenRaw + " SP",
			Value: fmt.Sprintf(core.Tr("Octet-Counting 声明长度 %d 字节 (RFC 6587 §3.4.1)", "Octet-Counting declared length %d bytes (RFC 6587 §3.4.1)"), meta.FrameLenPrefix),
		})
	}
	if meta.Trailer != "" {
		fields = append(fields, core.FieldDetail{
			Name:  "Frame.Trailer",
			Raw:   meta.Trailer,
			Value: core.Tr("Non-Transparent 分隔符 (RFC 6587 §3.4.2)", "Non-Transparent trailer (RFC 6587 §3.4.2)"),
		})
	}
	lenNote := fmt.Sprintf(core.Tr("%d 字节", "%d bytes"), info.RawLen)
	switch {
	case info.RawLen > 8192:
		lenNote += core.Tr(" (>8192，超 RFC 5425 建议上限)", " (>8192, exceeds RFC 5425 recommended)")
	case info.RawLen > 2048:
		lenNote += core.Tr(" (>2048，超 RFC 5424 建议/5425 最小要求)", " (>2048, exceeds RFC 5424 rec / 5425 min)")
	case info.RawLen > 1024:
		lenNote += core.Tr(" (>1024，超 RFC 3164 上限)", " (>1024, exceeds RFC 3164 max)")
	case info.RawLen > 480:
		lenNote += core.Tr(" (>480，超 RFC 5424 最小保证)", " (>480, exceeds RFC 5424 minimum)")
	}
	fields = append(fields, core.FieldDetail{Name: "Frame.Length", Raw: strconv.Itoa(info.RawLen), Value: lenNote})

	if meta.TLSVersion != "" || meta.TLSCipher != "" {
		fields = append(fields, core.FieldDetail{
			Name:  "TLS.Session",
			Raw:   meta.TLSVersion,
			Value: meta.TLSVersion + " / " + meta.TLSCipher,
		})
	}
	if meta.ClientCertFP != "" {
		fields = append(fields, core.FieldDetail{
			Name:  "TLS.ClientCert",
			Raw:   meta.ClientCertFP,
			Value: core.Tr("客户端证书指纹", "Client certificate fingerprint"),
		})
	}

	fields = append(fields, core.FieldDetail{Name: "Syslog.Format", Raw: info.Format, Value: formatDisplayLabel(info.Format)})

	if info.HasPRI {
		fields = append(fields,
			core.FieldDetail{
				Name:  "PRI",
				Raw:   fmt.Sprintf("<%d>", info.PRI),
				Value: fmt.Sprintf(core.Tr("Facility=%d × 8 + Severity=%d", "Facility=%d × 8 + Severity=%d"), info.Facility, info.Severity),
			},
			core.FieldDetail{
				Name:  "Facility",
				Raw:   strconv.Itoa(info.Facility),
				Value: FacilityLabel(info.Facility),
			},
			core.FieldDetail{
				Name:  "Severity",
				Raw:   strconv.Itoa(info.Severity),
				Value: SeverityLabel(info.Severity),
			},
		)
	}

	switch info.Format {
	case FormatRFC5424:
		fc = "5424"
		fields = append(fields,
			core.FieldDetail{Name: "VERSION", Raw: strconv.Itoa(info.Version), Value: fmt.Sprintf(core.Tr("RFC 5424 版本 %d", "RFC 5424 version %d"), info.Version)},
			core.FieldDetail{Name: "TIMESTAMP", Raw: info.Timestamp, Value: tsLabel5424(info.Timestamp)},
			core.FieldDetail{Name: "HOSTNAME", Raw: info.Hostname, Value: nilOrVal(info.Hostname)},
			core.FieldDetail{Name: "APP-NAME", Raw: info.AppName, Value: nilOrVal(info.AppName)},
			core.FieldDetail{Name: "PROCID", Raw: info.ProcID, Value: nilOrVal(info.ProcID)},
			core.FieldDetail{Name: "MSGID", Raw: info.MsgID, Value: nilOrVal(info.MsgID)},
			core.FieldDetail{Name: "STRUCTURED-DATA", Raw: previewStr(info.SDRaw, 120), Value: fmt.Sprintf(core.Tr("%d 个元素", "%d element(s)"), len(info.SDElements))},
		)
		for _, el := range info.SDElements {
			var pList []string
			for _, p := range el.Params {
				pList = append(pList, fmt.Sprintf("%s=%q", p.Name, p.UnescapedValue))
			}
			label := core.Tr("自定义扩展", "Custom extension")
			if el.IsIANA {
				label = core.Tr("IANA 注册 SD-ID", "IANA registered SD-ID")
			}
			fields = append(fields, core.FieldDetail{
				Name:  "SD[" + el.ID + "]",
				Raw:   previewStr(strings.Join(pList, " "), 120),
				Value: label,
			})
		}
		fields = append(fields, core.FieldDetail{
			Name:  "MSG.Encoding",
			Raw:   info.MsgEncoding,
			Value: msgEncodingLabel(info.MsgEncoding, info.HasUTF8BOM),
		})
		if info.Msg != "" {
			fields = append(fields, core.FieldDetail{
				Name:  "MSG",
				Raw:   previewStr(info.Msg, 120),
				Value: fmt.Sprintf(core.Tr("%d 字符", "%d chars"), len([]rune(info.Msg))),
			})
		}

	case FormatRFC3164:
		fc = "3164"
		fields = append(fields,
			core.FieldDetail{Name: "TIMESTAMP(3164)", Raw: info.Timestamp3164, Value: core.Tr("BSD 本地时间（无年份/无时区）", "BSD local time (no year/timezone)")},
			core.FieldDetail{Name: "HOSTNAME(3164)", Raw: info.Hostname3164, Value: info.Hostname3164},
		)
		if info.Tag != "" {
			fields = append(fields, core.FieldDetail{Name: "TAG", Raw: info.Tag, Value: core.Tr("BSD 消息标签 (≤32 字符)", "BSD message tag (≤32 chars)")})
		}
		if info.PID3164 != "" {
			fields = append(fields, core.FieldDetail{Name: "PID(3164)", Raw: info.PID3164, Value: core.Tr("进程标识 (RFC 3164 §5.3)", "Process ID (RFC 3164 §5.3)")})
		}
		if info.Content != "" {
			fields = append(fields, core.FieldDetail{Name: "CONTENT", Raw: previewStr(info.Content, 120), Value: fmt.Sprintf(core.Tr("%d 字符", "%d chars"), len([]rune(info.Content)))})
		}

	case FormatRFC3164NonStd:
		fc = "3164_NS"
		fields = append(fields, core.FieldDetail{Name: "CONTENT", Raw: previewStr(info.Content, 120), Value: core.Tr("非标准 BSD 载荷", "Non-standard BSD payload")})

	case FormatEmpty:
		fc = "ERR"
		fields = append(fields, core.FieldDetail{Name: "Raw", Raw: "(empty)", Value: core.Tr("空帧", "Empty frame")})

	default:
		fc = "RAW"
		fields = append(fields, core.FieldDetail{Name: "Raw", Raw: previewStr(info.Msg, 120), Value: fmtRawHex(raw)})
	}

	if info.ControlCharCount > 0 {
		note := fmt.Sprintf(core.Tr("含 %d 个控制字符 (<0x20)，展示层已转义", "Contains %d control chars (<0x20), escaped for display"), info.ControlCharCount)
		if info.HasNUL {
			note += core.Tr("（含 NUL 0x00）", " (includes NUL 0x00)")
		}
		fields = append(fields, core.FieldDetail{Name: "ControlChars", Raw: strconv.Itoa(info.ControlCharCount), Value: note})
	}
	if info.Truncated {
		fc = "TRUNC"
		fields = append(fields, core.FieldDetail{Name: "Truncated", Raw: "true", Value: core.Tr("帧已截断（半包或超长策略）", "Frame truncated (half-packet or oversize policy)")})
	}
	for _, w := range info.SDWarnings {
		fields = append(fields, core.FieldDetail{Name: "SD.Warning", Raw: "WARN", Value: w})
	}
	for _, w := range info.Warnings {
		fields = append(fields, core.FieldDetail{Name: "Warning", Raw: "WARN", Value: w})
	}
	for _, e := range info.Errors {
		fields = append(fields, core.FieldDetail{Name: "Error", Raw: "ERR", Value: e})
	}

	isErr = info.Malformed || info.Truncated || len(info.Errors) > 0
	if isErr && fc == "RAW" {
		fc = "ERR"
	}

	switch info.Format {
	case FormatRFC5424:
		summary = fmt.Sprintf("RFC5424 <%d> %s.%s %s %s: %s",
			info.PRI, info.FacilityName, info.SeverityName, info.Hostname, info.AppName, previewStr(info.Msg, 48))
		if info.Msg == "" && len(info.SDElements) > 0 {
			summary = fmt.Sprintf("RFC5424 <%d> %s.%s %s %s [SD:%d]",
				info.PRI, info.FacilityName, info.SeverityName, info.Hostname, info.AppName, len(info.SDElements))
		}
	case FormatRFC3164:
		summary = fmt.Sprintf("RFC3164 <%d> %s.%s %s %s: %s",
			info.PRI, info.FacilityName, info.SeverityName, info.Hostname3164, info.Tag, previewStr(info.Content, 48))
	case FormatRFC3164NonStd:
		summary = fmt.Sprintf("RFC3164-NS <%d> %s.%s %s",
			info.PRI, info.FacilityName, info.SeverityName, previewStr(info.Content, 48))
	case FormatEmpty:
		summary = core.Tr("空 Syslog 帧 (0B)", "Empty Syslog frame (0B)")
	default:
		summary = core.Tr("畸形/原始 Syslog 帧: ", "Malformed/raw Syslog frame: ") + previewStr(info.Msg, 48)
	}
	if info.Truncated {
		summary += core.Tr(" [截断]", " [TRUNC]")
	} else if info.Malformed && info.Format != FormatRaw && info.Format != FormatEmpty {
		summary += core.Tr(" [畸形]", " [MALFORMED]")
	}
	return summary, fc, fields, info, isErr
}

func formatDisplayLabel(format string) string {
	switch format {
	case FormatRFC5424:
		return core.Tr("RFC 5424 标准格式", "RFC 5424 standard format")
	case FormatRFC3164:
		return core.Tr("RFC 3164 BSD 遗留格式", "RFC 3164 BSD legacy format")
	case FormatRFC3164NonStd:
		return core.Tr("RFC 3164 非标时间戳格式", "RFC 3164 non-standard timestamp")
	case FormatEmpty:
		return core.Tr("空帧", "Empty frame")
	default:
		return core.Tr("原始/畸形文本", "Raw/malformed text")
	}
}

func tsLabel5424(ts string) string {
	if ts == "-" {
		return core.Tr("NILVALUE（发送端未提供时间）", "NILVALUE (omitted by originator)")
	}
	return core.Tr("RFC 3339 时间戳", "RFC 3339 timestamp")
}

func nilOrVal(v string) string {
	if v == "-" {
		return core.Tr("NILVALUE (空)", "NILVALUE (empty)")
	}
	return v
}

func msgEncodingLabel(enc string, hasBOM bool) string {
	switch enc {
	case "utf8-bom":
		return core.Tr("UTF-8（带 BOM EF BB BF）", "UTF-8 (with BOM EF BB BF)")
	case "utf8-bom-invalid":
		return core.Tr("含 BOM 但非法 UTF-8", "BOM present but invalid UTF-8")
	case "absent":
		return core.Tr("无 MSG 正文", "No MSG payload")
	default:
		if hasBOM {
			return core.Tr("含 BOM", "BOM present")
		}
		return core.Tr("未指定编码（无 BOM，RFC 5424 §6.4）", "Unspecified (no BOM, RFC 5424 §6.4)")
	}
}
