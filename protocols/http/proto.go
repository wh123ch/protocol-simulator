package http

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"time"

	"protosim/core"
)

// HTTPError carries an RFC 9110 status code and diagnostic message.
type HTTPError struct {
	Code    int
	Message string
	Close   bool
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("HTTP %d %s: %s", e.Code, ReasonPhrase(e.Code), e.Message)
}

func FormatHex(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	if len(b) > 512 {
		b = b[:512]
	}
	var sb strings.Builder
	sb.Grow(len(b)*3 - 1)
	const hexd = "0123456789ABCDEF"
	for i, v := range b {
		if i > 0 {
			sb.WriteByte(' ')
		}
		sb.WriteByte(hexd[v>>4])
		sb.WriteByte(hexd[v&0x0F])
	}
	return sb.String()
}

func ReasonPhrase(code int) string {
	switch code {
	case 100:
		return "Continue"
	case 101:
		return "Switching Protocols"
	case 200:
		return "OK"
	case 201:
		return "Created"
	case 202:
		return "Accepted"
	case 204:
		return "No Content"
	case 206:
		return "Partial Content"
	case 301:
		return "Moved Permanently"
	case 302:
		return "Found"
	case 303:
		return "See Other"
	case 304:
		return "Not Modified"
	case 307:
		return "Temporary Redirect"
	case 308:
		return "Permanent Redirect"
	case 400:
		return "Bad Request"
	case 401:
		return "Unauthorized"
	case 403:
		return "Forbidden"
	case 404:
		return "Not Found"
	case 405:
		return "Method Not Allowed"
	case 408:
		return "Request Timeout"
	case 409:
		return "Conflict"
	case 411:
		return "Length Required"
	case 413:
		return "Content Too Large"
	case 414:
		return "URI Too Long"
	case 415:
		return "Unsupported Media Type"
	case 417:
		return "Expectation Failed"
	case 429:
		return "Too Many Requests"
	case 500:
		return "Internal Server Error"
	case 501:
		return "Not Implemented"
	case 502:
		return "Bad Gateway"
	case 503:
		return "Service Unavailable"
	case 505:
		return "HTTP Version Not Supported"
	default:
		return "Status"
	}
}

// isValidToken checks RFC 9110 §5.6.2 tchar.
func isValidToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			continue
		}
		switch c {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
			continue
		default:
			return false
		}
	}
	return true
}

// readCRLFLine strictly enforces CRLF line endings per RFC 9112 §2.2.
func readCRLFLine(br *bufio.Reader, maxLen int) (string, []byte, error) {
	var buf []byte
	for {
		b, err := br.ReadByte()
		if err != nil {
			return "", buf, err
		}
		buf = append(buf, b)
		if len(buf) > maxLen {
			return "", buf, &HTTPError{Code: 400, Message: core.Tr("行长度超限", "Line length exceeds limit"), Close: true}
		}
		if b == '\n' {
			if len(buf) < 2 || buf[len(buf)-2] != '\r' {
				return "", buf, &HTTPError{Code: 400, Message: core.Tr("违反 RFC 9112: 检测到裸 LF 行结束符", "RFC 9112 violation: bare LF line ending detected"), Close: true}
			}
			return string(buf[:len(buf)-2]), buf, nil
		}
	}
}

func getHeaderAll(headers []HeaderKV, name string) []string {
	var out []string
	for _, h := range headers {
		if strings.EqualFold(h.Key, name) {
			out = append(out, h.Value)
		}
	}
	return out
}

func getHeader(headers []HeaderKV, name string) string {
	for _, h := range headers {
		if strings.EqualFold(h.Key, name) {
			return h.Value
		}
	}
	return ""
}

func parseHeaders(br *bufio.Reader) ([]HeaderKV, []byte, error) {
	var headers []HeaderKV
	var raw []byte
	for i := 0; i < 200; i++ {
		line, lraw, err := readCRLFLine(br, 16384)
		raw = append(raw, lraw...)
		if err != nil {
			return nil, raw, err
		}
		if line == "" {
			return headers, raw, nil
		}
		// Reject obs-fold (leading SP/HTAB) per RFC 9112 §5.2.
		if line[0] == ' ' || line[0] == '\t' {
			return nil, raw, &HTTPError{Code: 400, Message: core.Tr("不支持 obs-fold 折行头部", "obs-fold line folding in headers is not supported"), Close: true}
		}
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			return nil, raw, &HTTPError{Code: 400, Message: fmt.Sprintf(core.Tr("非法头部字段: %q", "Invalid header field: %q"), line), Close: true}
		}
		name := line[:colon]
		// RFC 9112 §5.1: NO whitespace allowed between field-name and colon.
		if !isValidToken(name) {
			return nil, raw, &HTTPError{Code: 400, Message: fmt.Sprintf(core.Tr("非法头部名 (含空白或非法字符): %q", "Invalid header name (contains whitespace or illegal chars): %q"), name), Close: true}
		}
		val := strings.Trim(line[colon+1:], " \t")
		headers = append(headers, HeaderKV{Key: name, Value: val})
	}
	return nil, raw, &HTTPError{Code: 400, Message: core.Tr("头部数量超过上限", "Header count exceeds limit"), Close: true}
}

func validateFramingHeaders(headers []HeaderKV) (isChunked bool, contentLen int64, hasCL bool, err error) {
	tes := getHeaderAll(headers, "Transfer-Encoding")
	cls := getHeaderAll(headers, "Content-Length")

	// RFC 9112 §6.3 #3: reject messages containing BOTH Transfer-Encoding and Content-Length.
	if len(tes) > 0 && len(cls) > 0 {
		return false, 0, false, &HTTPError{Code: 400, Message: core.Tr("禁止同时携带 Transfer-Encoding 与 Content-Length (防走私)", "Both Transfer-Encoding and Content-Length are forbidden (anti-smuggling)"), Close: true}
	}

	if len(tes) > 0 {
		var codings []string
		for _, v := range tes {
			for _, part := range strings.Split(v, ",") {
				c := strings.ToLower(strings.TrimSpace(part))
				if c != "" {
					codings = append(codings, c)
				}
			}
		}
		if len(codings) == 0 || codings[len(codings)-1] != "chunked" {
			return false, 0, false, &HTTPError{Code: 400, Message: core.Tr("不支持或非法的 Transfer-Encoding (末位必须为 chunked)", "Unsupported or invalid Transfer-Encoding (must end with chunked)"), Close: true}
		}
		chunkedCount := 0
		for _, c := range codings {
			if c == "chunked" {
				chunkedCount++
			}
		}
		if chunkedCount > 1 {
			return false, 0, false, &HTTPError{Code: 400, Message: core.Tr("chunked 编码不得重复应用", "chunked encoding must not be applied more than once"), Close: true}
		}
		isChunked = true
	}

	if len(cls) > 0 {
		hasCL = true
		firstSet := false
		for _, raw := range cls {
			for _, part := range strings.Split(raw, ",") {
				s := strings.TrimSpace(part)
				if s == "" {
					return false, 0, false, &HTTPError{Code: 400, Message: core.Tr("空 Content-Length 值", "Empty Content-Length value"), Close: true}
				}
				for i := 0; i < len(s); i++ {
					if s[i] < '0' || s[i] > '9' {
						return false, 0, false, &HTTPError{Code: 400, Message: fmt.Sprintf(core.Tr("非法 Content-Length: %q", "Invalid Content-Length: %q"), s), Close: true}
					}
				}
				n, perr := strconv.ParseInt(s, 10, 64)
				if perr != nil || n < 0 {
					return false, 0, false, &HTTPError{Code: 400, Message: fmt.Sprintf(core.Tr("Content-Length 溢出: %q", "Content-Length overflow: %q"), s), Close: true}
				}
				if !firstSet {
					contentLen = n
					firstSet = true
				} else if n != contentLen {
					return false, 0, false, &HTTPError{Code: 400, Message: core.Tr("存在多个冲突的 Content-Length 值", "Conflicting Content-Length values"), Close: true}
				}
			}
		}
	}
	return isChunked, contentLen, hasCL, nil
}

// readChunkedBody decodes RFC 9112 §7.1 chunked transfer coding (extensions + trailers).
func readChunkedBody(br *bufio.Reader, maxBytes int64) (body []byte, trailers []HeaderKV, chunkSizes []int, raw []byte, err error) {
	for {
		line, lraw, rerr := readCRLFLine(br, 4096)
		raw = append(raw, lraw...)
		if rerr != nil {
			return nil, nil, chunkSizes, raw, rerr
		}
		// Strip optional chunk extension (;...).
		sizeStr := line
		if semi := strings.IndexByte(sizeStr, ';'); semi >= 0 {
			sizeStr = sizeStr[:semi]
		}
		sizeStr = strings.TrimSpace(sizeStr)
		if sizeStr == "" {
			return nil, nil, chunkSizes, raw, &HTTPError{Code: 400, Message: core.Tr("空 chunk-size", "Empty chunk-size"), Close: true}
		}
		sz, perr := strconv.ParseInt(sizeStr, 16, 64)
		if perr != nil || sz < 0 {
			return nil, nil, chunkSizes, raw, &HTTPError{Code: 400, Message: fmt.Sprintf(core.Tr("非法 chunk-size: %q", "Invalid chunk-size: %q"), sizeStr), Close: true}
		}
		if sz == 0 {
			// Parse optional trailer section until empty CRLF line.
			tr, traw, terr := parseHeaders(br)
			raw = append(raw, traw...)
			if terr != nil {
				return nil, nil, chunkSizes, raw, terr
			}
			return body, tr, chunkSizes, raw, nil
		}
		if maxBytes > 0 && int64(len(body))+sz > maxBytes {
			return nil, nil, chunkSizes, raw, &HTTPError{Code: 413, Message: fmt.Sprintf(core.Tr("分块请求体超出上限 %d 字节", "Chunked request body exceeds %d-byte limit"), maxBytes), Close: true}
		}
		chunk := make([]byte, sz)
		if _, rerr := io.ReadFull(br, chunk); rerr != nil {
			return nil, nil, chunkSizes, raw, rerr
		}
		raw = append(raw, chunk...)
		crlf, craw, rerr := readCRLFLine(br, 4)
		raw = append(raw, craw...)
		if rerr != nil || crlf != "" {
			return nil, nil, chunkSizes, raw, &HTTPError{Code: 400, Message: core.Tr("chunk-data 缺少 CRLF 结束符", "chunk-data missing terminating CRLF"), Close: true}
		}
		body = append(body, chunk...)
		chunkSizes = append(chunkSizes, int(sz))
	}
}

// HTTPRequest represents a parsed RFC 9112 HTTP/1.x request.
type HTTPRequest struct {
	Method      string
	Target      string
	Path        string
	Query       url.Values
	Version     string // "HTTP/1.1" or "HTTP/1.0"
	Headers     []HeaderKV
	Trailers    []HeaderKV
	Body        []byte
	Chunked     bool
	ChunkSizes  []int
	RawWire     []byte
}

func ReadRequest(br *bufio.Reader, maxBodyBytes int64, strictHost bool, onExpect100 func() error) (HTTPRequest, error) {
	line, lraw, err := readCRLFLine(br, 8192)
	if err != nil {
		return HTTPRequest{RawWire: lraw}, err
	}
	// RFC 9112 §2.2: robust servers may ignore a single empty line before request-line? Keep strict unless pure EOF.
	parts := strings.SplitN(line, " ", 3)
	if len(parts) != 3 {
		return HTTPRequest{RawWire: lraw}, &HTTPError{Code: 400, Message: fmt.Sprintf(core.Tr("非法请求行: %q", "Invalid request line: %q"), line), Close: true}
	}
	method, target, ver := parts[0], parts[1], parts[2]
	if !isValidToken(method) {
		return HTTPRequest{RawWire: lraw}, &HTTPError{Code: 400, Message: fmt.Sprintf(core.Tr("非法 HTTP 方法: %q", "Invalid HTTP method: %q"), method), Close: true}
	}
	if ver != "HTTP/1.1" && ver != "HTTP/1.0" {
		if strings.HasPrefix(ver, "HTTP/") {
			return HTTPRequest{RawWire: lraw}, &HTTPError{Code: 505, Message: fmt.Sprintf(core.Tr("不支持的协议版本: %s", "Unsupported protocol version: %s"), ver), Close: true}
		}
		return HTTPRequest{RawWire: lraw}, &HTTPError{Code: 400, Message: fmt.Sprintf(core.Tr("非法协议版本: %q", "Invalid protocol version: %q"), ver), Close: true}
	}

	headers, hraw, err := parseHeaders(br)
	raw := append(append([]byte(nil), lraw...), hraw...)
	if err != nil {
		return HTTPRequest{Method: method, Target: target, Version: ver, RawWire: raw}, err
	}

	// RFC 9112 §3.2: HTTP/1.1 MUST send exactly one Host header.
	if ver == "HTTP/1.1" && strictHost {
		hosts := getHeaderAll(headers, "Host")
		if len(hosts) != 1 {
			return HTTPRequest{Method: method, Target: target, Version: ver, Headers: headers, RawWire: raw},
				&HTTPError{Code: 400, Message: fmt.Sprintf(core.Tr("HTTP/1.1 请求必须包含且仅包含一个 Host 头 (实际 %d)", "HTTP/1.1 request must contain exactly one Host header (got %d)"), len(hosts)), Close: true}
		}
	}

	isChunked, cl, hasCL, err := validateFramingHeaders(headers)
	if err != nil {
		return HTTPRequest{Method: method, Target: target, Version: ver, Headers: headers, RawWire: raw}, err
	}

	if hasCL && maxBodyBytes > 0 && cl > maxBodyBytes {
		return HTTPRequest{Method: method, Target: target, Version: ver, Headers: headers, RawWire: raw},
			&HTTPError{Code: 413, Message: fmt.Sprintf(core.Tr("请求体超出上限 (%d > %d)", "Request body exceeds limit (%d > %d)"), cl, maxBodyBytes), Close: true}
	}

	// RFC 9110 §10.1.1: Expect handling.
	if exp := getHeader(headers, "Expect"); exp != "" {
		if !strings.EqualFold(strings.TrimSpace(exp), "100-continue") {
			return HTTPRequest{Method: method, Target: target, Version: ver, Headers: headers, RawWire: raw},
				&HTTPError{Code: 417, Message: fmt.Sprintf(core.Tr("不支持的 Expect 值: %s", "Unsupported Expect value: %s"), exp), Close: false}
		}
		if onExpect100 != nil && ver == "HTTP/1.1" {
			if cerr := onExpect100(); cerr != nil {
				return HTTPRequest{RawWire: raw}, cerr
			}
		}
	}

	var body []byte
	var trailers []HeaderKV
	var chunkSizes []int
	if isChunked {
		var braw []byte
		body, trailers, chunkSizes, braw, err = readChunkedBody(br, maxBodyBytes)
		raw = append(raw, braw...)
		if err != nil {
			return HTTPRequest{Method: method, Target: target, Version: ver, Headers: headers, RawWire: raw}, err
		}
	} else if hasCL && cl > 0 {
		body = make([]byte, cl)
		if _, rerr := io.ReadFull(br, body); rerr != nil {
			return HTTPRequest{Method: method, Target: target, Version: ver, Headers: headers, RawWire: raw}, rerr
		}
		raw = append(raw, body...)
	}

	// Parse path & query from request-target (origin-form, absolute-form, or asterisk-form "*").
	path := target
	var q url.Values
	if target == "*" {
		path = "*"
		q = url.Values{}
	} else if u, perr := url.ParseRequestURI(target); perr == nil {
		path = u.Path
		if path == "" {
			path = "/"
		}
		q = u.Query()
	} else {
		q = url.Values{}
	}

	return HTTPRequest{
		Method:     method,
		Target:     target,
		Path:       path,
		Query:      q,
		Version:    ver,
		Headers:    headers,
		Trailers:   trailers,
		Body:       body,
		Chunked:    isChunked,
		ChunkSizes: chunkSizes,
		RawWire:    raw,
	}, nil
}

// HTTPResponse represents a parsed RFC 9112 HTTP/1.x response.
type HTTPResponse struct {
	Version    string
	StatusCode int
	Reason     string
	Headers    []HeaderKV
	Trailers   []HeaderKV
	Body       []byte
	Chunked    bool
	ChunkSizes []int
	Got100     bool
	RawWire    []byte
}

func ReadResponse(br *bufio.Reader, reqMethod string) (HTTPResponse, error) {
	got100 := false
	var totalRaw []byte
	for {
		line, lraw, err := readCRLFLine(br, 8192)
		totalRaw = append(totalRaw, lraw...)
		if err != nil {
			return HTTPResponse{RawWire: totalRaw, Got100: got100}, err
		}
		parts := strings.SplitN(line, " ", 3)
		if len(parts) < 2 || !strings.HasPrefix(parts[0], "HTTP/1.") {
			return HTTPResponse{RawWire: totalRaw, Got100: got100}, fmt.Errorf(core.Tr("非法状态行: %q", "Invalid status line: %q"), line)
		}
		code, err := strconv.Atoi(parts[1])
		if err != nil || code < 100 || code > 599 {
			return HTTPResponse{RawWire: totalRaw, Got100: got100}, fmt.Errorf(core.Tr("非法状态码: %q", "Invalid status code: %q"), parts[1])
		}
		reason := ""
		if len(parts) == 3 {
			reason = parts[2]
		}
		headers, hraw, err := parseHeaders(br)
		totalRaw = append(totalRaw, hraw...)
		if err != nil {
			return HTTPResponse{Version: parts[0], StatusCode: code, Reason: reason, RawWire: totalRaw, Got100: got100}, err
		}
		if code >= 100 && code < 200 {
			if code == 100 {
				got100 = true
			}
			continue // wait for final response
		}

		resp := HTTPResponse{
			Version:    parts[0],
			StatusCode: code,
			Reason:     reason,
			Headers:    headers,
			Got100:     got100,
			RawWire:    totalRaw,
		}
		// RFC 9112 §6.3 #1: HEAD, 204, 304 MUST NOT carry a body.
		if strings.EqualFold(reqMethod, "HEAD") || code == 204 || code == 304 {
			return resp, nil
		}

		isChunked, cl, hasCL, ferr := validateFramingHeaders(headers)
		if ferr != nil {
			return resp, ferr
		}
		if isChunked {
			body, trailers, csz, braw, rerr := readChunkedBody(br, 64*1024*1024)
			resp.Body = body
			resp.Trailers = trailers
			resp.Chunked = true
			resp.ChunkSizes = csz
			resp.RawWire = append(resp.RawWire, braw...)
			return resp, rerr
		}
		if hasCL {
			if cl > 0 {
				body := make([]byte, cl)
				if _, rerr := io.ReadFull(br, body); rerr != nil {
					resp.RawWire = append(resp.RawWire, body...)
					return resp, rerr
				}
				resp.Body = body
				resp.RawWire = append(resp.RawWire, body...)
			}
			return resp, nil
		}
		// Fallback: read until EOF (connection close delimited).
		rest, rerr := io.ReadAll(io.LimitReader(br, 64*1024*1024))
		resp.Body = rest
		resp.RawWire = append(resp.RawWire, rest...)
		return resp, rerr
	}
}

// ShouldKeepAlive evaluates RFC 9112 §9.3 persistence rules.
func ShouldKeepAlive(version string, headers []HeaderKV, allowKA bool) bool {
	if !allowKA {
		return false
	}
	connVals := getHeaderAll(headers, "Connection")
	hasClose := false
	hasKA := false
	for _, v := range connVals {
		for _, tok := range strings.Split(v, ",") {
			t := strings.ToLower(strings.TrimSpace(tok))
			if t == "close" {
				hasClose = true
			} else if t == "keep-alive" {
				hasKA = true
			}
		}
	}
	if hasClose {
		return false
	}
	if version == "HTTP/1.1" {
		return true
	}
	return hasKA
}

// BuildResponseBytes serializes an RFC 9112 HTTP/1.1 response.
func BuildResponseBytes(version string, statusCode int, headers []HeaderKV, body []byte, isHead bool, useChunked bool) []byte {
	if version == "" {
		version = "HTTP/1.1"
	}
	noBody := isHead || (statusCode >= 100 && statusCode < 200) || statusCode == 204 || statusCode == 304
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "%s %d %s\r\n", version, statusCode, ReasonPhrase(statusCode))

	hasDate := false
	hasCL := false
	hasTE := false
	for _, h := range headers {
		if noBody && strings.EqualFold(h.Key, "Transfer-Encoding") {
			continue
		}
		if strings.EqualFold(h.Key, "Date") {
			hasDate = true
		}
		if strings.EqualFold(h.Key, "Content-Length") {
			hasCL = true
		}
		if strings.EqualFold(h.Key, "Transfer-Encoding") {
			hasTE = true
		}
		fmt.Fprintf(&buf, "%s: %s\r\n", h.Key, h.Value)
	}
	if !hasDate {
		fmt.Fprintf(&buf, "Date: %s\r\n", time.Now().UTC().Format(time.RFC1123))
	}
	if useChunked && !noBody && version == "HTTP/1.1" {
		if !hasTE {
			buf.WriteString("Transfer-Encoding: chunked\r\n")
		}
		buf.WriteString("\r\n")
		// Emit larger chunks for big file transfers so chunk overhead stays reasonable.
		chunkSize := 32
		if len(body) > 1024 {
			chunkSize = 16384
		} else if len(body) <= 32 && len(body) > 8 {
			chunkSize = len(body) / 2
		}
		for i := 0; i < len(body); i += chunkSize {
			end := i + chunkSize
			if end > len(body) {
				end = len(body)
			}
			part := body[i:end]
			fmt.Fprintf(&buf, "%x\r\n", len(part))
			buf.Write(part)
			buf.WriteString("\r\n")
		}
		buf.WriteString("0\r\n\r\n")
		return buf.Bytes()
	}
	if !hasCL && !hasTE && statusCode != 204 && statusCode != 304 && !(statusCode >= 100 && statusCode < 200) {
		fmt.Fprintf(&buf, "Content-Length: %d\r\n", len(body))
	}
	buf.WriteString("\r\n")
	if !noBody {
		buf.Write(body)
	}
	return buf.Bytes()
}

// BuildRequestHeadAndBody splits serialized request bytes so Expect: 100-continue can wait before sending body.
func BuildRequestHeadAndBody(method, target, version, hostHeader string, headers []HeaderKV, body []byte, useChunked bool) (head []byte, wireBody []byte) {
	if version == "" {
		version = "HTTP/1.1"
	}
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "%s %s %s\r\n", method, target, version)
	hasHost := false
	hasCL := false
	hasTE := false
	for _, h := range headers {
		if strings.EqualFold(h.Key, "Host") {
			hasHost = true
		}
		if strings.EqualFold(h.Key, "Content-Length") {
			hasCL = true
		}
		if strings.EqualFold(h.Key, "Transfer-Encoding") {
			hasTE = true
		}
	}
	// RFC 9110 §7.2: SHOULD send Host as the first header field.
	if !hasHost && hostHeader != "" {
		fmt.Fprintf(&buf, "Host: %s\r\n", hostHeader)
	}
	for _, h := range headers {
		fmt.Fprintf(&buf, "%s: %s\r\n", h.Key, h.Value)
	}
	if useChunked && version == "HTTP/1.1" {
		if !hasTE {
			buf.WriteString("Transfer-Encoding: chunked\r\n")
		}
		buf.WriteString("\r\n")
		var bbuf bytes.Buffer
		if len(body) > 0 {
			fmt.Fprintf(&bbuf, "%x\r\n", len(body))
			bbuf.Write(body)
			bbuf.WriteString("\r\n")
		}
		bbuf.WriteString("0\r\n\r\n")
		return buf.Bytes(), bbuf.Bytes()
	}
	if len(body) > 0 && !hasCL && !hasTE {
		fmt.Fprintf(&buf, "Content-Length: %d\r\n", len(body))
	}
	buf.WriteString("\r\n")
	return buf.Bytes(), body
}

// ETagMatch evaluates If-None-Match weak comparison per RFC 9110 §8.8.3.2 / §13.1.2.
func ETagMatch(ifNoneMatch, etag string) bool {
	if ifNoneMatch == "" || etag == "" {
		return false
	}
	stripWeak := func(s string) string {
		s = strings.TrimSpace(s)
		if strings.HasPrefix(s, "W/") {
			s = strings.TrimSpace(s[2:])
		}
		return s
	}
	target := stripWeak(etag)
	for _, part := range strings.Split(ifNoneMatch, ",") {
		p := strings.TrimSpace(part)
		if p == "*" || stripWeak(p) == target {
			return true
		}
	}
	return false
}
