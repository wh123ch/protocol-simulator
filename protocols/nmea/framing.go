package nmea

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"protosim/core"
)

// Sentence represents a framed and lexed NMEA 0183 ($...) or AIS encapsulation (!...) sentence.
type Sentence struct {
	Raw          string   // Original sentence without trailing CR/LF
	Prefix       byte     // '$' or '!'
	Body         string   // Content strictly between prefix and '*' (or end if no '*')
	Header       string   // Full field 0 without prefix (e.g. "GPGGA", "AIVDM")
	Talker       string   // First 2 chars of Header (e.g. "GP", "GN", "HE", "AI")
	Type         string   // Remaining chars of Header (e.g. "GGA", "RMC", "VDM", "VDO")
	Fields       []string // Comma-separated fields INCLUDING Header at index 0
	HasChecksum  bool
	GotChecksum  string // 2-char hex string from sentence
	CalcChecksum string // Computed 2-char uppercase XOR hex
	ChecksumOK   bool
	RawLen       int  // Total wire length including CRLF when present
	LenExceeded  bool // True if wire length exceeds NMEA 0183 82-byte rule
}

// ComputeChecksum XORs every byte in body (strictly between '$'/'!' and '*').
func ComputeChecksum(body string) byte {
	var sum byte
	for i := 0; i < len(body); i++ {
		sum ^= body[i]
	}
	return sum
}

// FormatChecksum renders sum as two uppercase hexadecimal characters.
func FormatChecksum(sum byte) string {
	return fmt.Sprintf("%02X", sum)
}

// WrapSentence builds a CRLF-terminated NMEA 0183 sentence with XOR checksum.
func WrapSentence(prefix byte, body string) string {
	if prefix != '!' {
		prefix = '$'
	}
	cs := ComputeChecksum(body)
	return fmt.Sprintf("%c%s*%02X\r\n", prefix, body, cs)
}

// EnsureChecksum ensures a user-supplied raw sentence has prefix, optional *XX checksum, and CRLF.
// If autoChecksum is true and the sentence has no '*XX', it appends the computed XOR checksum.
func EnsureChecksum(raw string, autoChecksum bool) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if s[0] != '$' && s[0] != '!' {
		s = "$" + s
	}
	if autoChecksum && !strings.Contains(s, "*") {
		return WrapSentence(s[0], s[1:])
	}
	return s + "\r\n"
}

// ExtractSentence scans buf for a single NMEA 0183 / AIS sentence delimited by '$'/'!' and '\r\n'
// (tolerating bare '\n' from non-strict senders). Noise bytes preceding '$'/'!' are discarded via drop.
// Handles coalesced sentences, byte-by-byte fragmentation, and runaway lines without terminators.
func ExtractSentence(buf []byte) (sentence []byte, drop int) {
	if len(buf) == 0 {
		return nil, 0
	}
	start := -1
	for i, b := range buf {
		if b == '$' || b == '!' {
			start = i
			break
		}
	}
	if start < 0 {
		// All bytes are noise before any sentence start delimiter.
		return nil, len(buf)
	}
	if start > 0 {
		// Drop leading noise so caller resyncs immediately.
		return nil, start
	}

	// Scan from start (index 0) for terminator '\n' or embedded start delimiter indicating truncation.
	for i := 1; i < len(buf); i++ {
		b := buf[i]
		if b == '\n' {
			out := make([]byte, i+1)
			copy(out, buf[:i+1])
			return out, i + 1
		}
		if b == '$' || b == '!' {
			// Interrupted sentence followed immediately by a new sentence: return the truncated fragment
			// so caller can log/count it as an error and resync on the new delimiter.
			out := make([]byte, i)
			copy(out, buf[:i])
			return out, i
		}
		if i >= MaxRxLineLen {
			// Unterminated runaway line; emit as invalid chunk to avoid stalling.
			out := make([]byte, i+1)
			copy(out, buf[:i+1])
			return out, i + 1
		}
	}
	return nil, 0
}

// ParseSentence parses and validates checksum/framing of a single NMEA 0183 / AIS sentence.
// Even when checksum fails or length exceeds 82 bytes, it still returns the parsed Sentence
// so callers can inspect and log field details alongside the error.
func ParseSentence(rawBytes []byte) (*Sentence, error) {
	rawLen := len(rawBytes)
	trimmed := strings.TrimRight(string(rawBytes), "\r\n")
	if len(trimmed) < 2 {
		return nil, errors.New(core.Tr("语句过短", "Sentence too short"))
	}
	prefix := trimmed[0]
	if prefix != '$' && prefix != '!' {
		return nil, fmt.Errorf(core.Tr("非法起始符 0x%02X (应为 '$' 或 '!')", "Invalid start delimiter 0x%02X (expected '$' or '!')"), prefix)
	}

	s := &Sentence{
		Raw:         trimmed,
		Prefix:      prefix,
		RawLen:      rawLen,
		LenExceeded: rawLen > MaxSentenceLen,
	}

	content := trimmed[1:]
	if star := strings.IndexByte(content, '*'); star >= 0 {
		s.Body = content[:star]
		s.HasChecksum = true
		s.GotChecksum = strings.ToUpper(strings.TrimSpace(content[star+1:]))
		s.CalcChecksum = FormatChecksum(ComputeChecksum(s.Body))
		if len(s.GotChecksum) == 2 {
			if _, err := strconv.ParseUint(s.GotChecksum, 16, 8); err == nil && s.GotChecksum == s.CalcChecksum {
				s.ChecksumOK = true
			}
		}
	} else {
		s.Body = content
		s.CalcChecksum = FormatChecksum(ComputeChecksum(s.Body))
	}

	s.Fields = strings.Split(s.Body, ",")
	if len(s.Fields) == 0 || s.Fields[0] == "" {
		return s, errors.New(core.Tr("缺少语句头字段", "Missing sentence header"))
	}
	s.Header = strings.ToUpper(s.Fields[0])
	s.Fields[0] = s.Header
	if len(s.Header) >= 5 {
		s.Talker = s.Header[:2]
		s.Type = s.Header[2:]
	} else if len(s.Header) >= 2 {
		s.Talker = s.Header[:2]
		s.Type = s.Header[2:]
	} else {
		s.Type = s.Header
	}

	if !s.HasChecksum {
		return s, errors.New(core.Tr("缺少 XOR 校验和 (*XX)", "Missing XOR checksum (*XX)"))
	}
	if !s.ChecksumOK {
		return s, fmt.Errorf(core.Tr("XOR 校验和错误: 收到 *%s，期望 *%s", "XOR checksum mismatch: got *%s, expected *%s"), s.GotChecksum, s.CalcChecksum)
	}
	if !strings.HasSuffix(string(rawBytes), "\n") {
		return s, errors.New(core.Tr("缺少行尾结束符 CRLF", "Missing CRLF terminator"))
	}
	return s, nil
}
