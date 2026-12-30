package http

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

type ServerStats struct {
	ActiveConns int    `json:"activeConns"`
	TotalConns  uint64 `json:"totalConns"`
	Requests    uint64 `json:"requests"`
	Responses2x uint64 `json:"responses2x"`
	Responses3x uint64 `json:"responses3x"`
	Responses4x uint64 `json:"responses4x"`
	Responses5x uint64 `json:"responses5x"`
	KeepAlive   uint64 `json:"keepAliveHits"`
}

type ConnSnapshot struct {
	ID           string `json:"id"`
	RemoteAddr   string `json:"remoteAddr"`
	Requests     uint64 `json:"requests"`
	KeepAlive    bool   `json:"keepAlive"`
	ConnectedAt  string `json:"connectedAt"`
	LastActiveAt string `json:"lastActiveAt"`
}

type StoreItem struct {
	ID        string `json:"id"`
	Value     string `json:"value"`
	ETag      string `json:"etag"`
	UpdatedAt string `json:"updatedAt"`
}

type httpConn struct {
	id           string
	conn         net.Conn
	remoteAddr   string
	requests     uint64
	keepAlive    bool
	connectedAt  time.Time
	lastActiveAt time.Time
}

type Server struct {
	host core.Host

	mu         sync.RWMutex
	cfg        ServerConfig
	running    bool
	ln         net.Listener
	listenAddr string

	conns  map[string]*httpConn
	items  map[string]StoreItem
	nextID atomic.Uint64
	stopCh chan struct{}
	wg     sync.WaitGroup

	totalConns  atomic.Uint64
	requests    atomic.Uint64
	responses2x atomic.Uint64
	responses3x atomic.Uint64
	responses4x atomic.Uint64
	responses5x atomic.Uint64
	keepAlive   atomic.Uint64
}

func computeETag(id, value string) string {
	sum := sha256.Sum256([]byte(id + ":" + value))
	return fmt.Sprintf(`"%s"`, hex.EncodeToString(sum[:8]))
}

func NewServer(host core.Host) *Server {
	s := &Server{
		host:  host,
		cfg:   DefaultServerConfig(),
		conns: make(map[string]*httpConn),
		items: make(map[string]StoreItem),
	}
	s.seedItems()
	return s
}

func (s *Server) seedItems() {
	now := time.Now().UTC().Format(time.RFC1123)
	v1 := `{"id":"1","name":"Sensor-A","temp":24.5,"unit":"C"}`
	v2 := `{"id":"2","name":"Valve-B","open":true}`
	s.items["1"] = StoreItem{ID: "1", Value: v1, ETag: computeETag("1", v1), UpdatedAt: now}
	s.items["2"] = StoreItem{ID: "2", Value: v2, ETag: computeETag("2", v2), UpdatedAt: now}
}

func (s *Server) GetConfig() ServerConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.cfg
	cp.Routes = make([]MockRoute, len(s.cfg.Routes))
	for i, r := range s.cfg.Routes {
		rc := r
		rc.Headers = append([]HeaderKV(nil), r.Headers...)
		cp.Routes[i] = rc
	}
	return cp
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	cfg.normalize()
	s.mu.Lock()
	s.cfg = cfg
	s.mu.Unlock()
}

func (s *Server) ListenAddr() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.listenAddr
}

func (s *Server) Stats() ServerStats {
	s.mu.RLock()
	active := len(s.conns)
	s.mu.RUnlock()
	return ServerStats{
		ActiveConns: active,
		TotalConns:  s.totalConns.Load(),
		Requests:    s.requests.Load(),
		Responses2x: s.responses2x.Load(),
		Responses3x: s.responses3x.Load(),
		Responses4x: s.responses4x.Load(),
		Responses5x: s.responses5x.Load(),
		KeepAlive:   s.keepAlive.Load(),
	}
}

func (s *Server) ListConns() []ConnSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]ConnSnapshot, 0, len(s.conns))
	for _, c := range s.conns {
		out = append(out, ConnSnapshot{
			ID:           c.id,
			RemoteAddr:   c.remoteAddr,
			Requests:     c.requests,
			KeepAlive:    c.keepAlive,
			ConnectedAt:  c.connectedAt.Format("15:04:05"),
			LastActiveAt: c.lastActiveAt.Format("15:04:05"),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (s *Server) ListItems() []StoreItem {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]StoreItem, 0, len(s.items))
	for _, it := range s.items {
		out = append(out, it)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func (s *Server) DisconnectConn(id string) {
	s.mu.RLock()
	hc := s.conns[id]
	s.mu.RUnlock()
	if hc != nil {
		_ = hc.conn.Close()
	}
}

func (s *Server) Start(cfg ServerConfig) error {
	cfg.normalize()
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return errors.New(core.Tr("HTTP 服务端已在运行中", "HTTP server is already running"))
	}
	s.cfg = cfg
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		s.mu.Unlock()
		return fmt.Errorf(core.Tr("监听 %s 失败: %w", "Failed to listen on %s: %w"), addr, err)
	}
	s.ln = ln
	s.listenAddr = ln.Addr().String()
	s.running = true
	s.stopCh = make(chan struct{})
	s.mu.Unlock()

	s.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		FC:        "START",
		Summary:   fmt.Sprintf(core.Tr("HTTP/1.1 服务端已启动，监听 %s (KeepAlive=%v, StrictHost=%v, Trace=%v)", "HTTP/1.1 server started, listening on %s (KeepAlive=%v, StrictHost=%v, Trace=%v)"), s.listenAddr, cfg.KeepAliveEnabled, cfg.StrictHostHeader, cfg.EnableTrace),
	})

	s.wg.Add(1)
	go s.acceptLoop(ln)
	return nil
}

func (s *Server) Stop() error {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	ln := s.ln
	s.ln = nil
	close(s.stopCh)
	conns := make([]net.Conn, 0, len(s.conns))
	for _, hc := range s.conns {
		conns = append(conns, hc.conn)
	}
	s.mu.Unlock()

	if ln != nil {
		_ = ln.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	s.wg.Wait()
	s.host.Emit("http:conns", s.ListConns())
	s.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "STOP", Summary: core.Tr("HTTP/1.1 服务端已停止", "HTTP/1.1 server stopped")})
	return nil
}

func (s *Server) acceptLoop(ln net.Listener) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-s.stopCh:
				return
			default:
			}
			return
		}
		s.mu.Lock()
		if len(s.conns) >= s.cfg.MaxConnections {
			s.mu.Unlock()
			_ = conn.Close()
			continue
		}
		now := time.Now()
		id := fmt.Sprintf("H-%04d", s.nextID.Add(1))
		hc := &httpConn{id: id, conn: conn, remoteAddr: conn.RemoteAddr().String(), connectedAt: now, lastActiveAt: now, keepAlive: true}
		s.conns[id] = hc
		s.totalConns.Add(1)
		s.mu.Unlock()
		s.host.Emit("http:conns", s.ListConns())

		s.wg.Add(1)
		go s.handleConn(hc)
	}
}

func (s *Server) handleConn(hc *httpConn) {
	defer s.wg.Done()
	defer func() {
		_ = hc.conn.Close()
		s.mu.Lock()
		delete(s.conns, hc.id)
		s.mu.Unlock()
		s.host.Emit("http:conns", s.ListConns())
	}()

	br := bufio.NewReaderSize(hc.conn, 16384)
	for {
		s.mu.RLock()
		cfg := s.cfg
		s.mu.RUnlock()

		if cfg.IdleTimeoutSec > 0 {
			_ = hc.conn.SetReadDeadline(time.Now().Add(time.Duration(cfg.IdleTimeoutSec) * time.Second))
		} else {
			_ = hc.conn.SetReadDeadline(time.Time{})
		}

		req, err := ReadRequest(br, int64(cfg.MaxBodyBytes), cfg.StrictHostHeader, func() error {
			interim := []byte("HTTP/1.1 100 Continue\r\n\r\n")
			_ = hc.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			_, werr := hc.conn.Write(interim)
			s.host.Log(core.FrameLog{
				Direction: core.DirTX,
				Peer:      hc.remoteAddr,
				FC:        "100",
				Summary:   core.Tr("发送 HTTP/1.1 100 Continue (Expect)", "Sent HTTP/1.1 100 Continue (Expect)"),
				RawHex:    FormatHex(interim),
				Fields:    DescribeHTTPWireFields(interim),
			})
			return werr
		})
		if err != nil {
			if errors.Is(err, io.EOF) {
				return
			}
			var he *HTTPError
			if errors.As(err, &he) {
				s.recordStatus(he.Code)
				s.host.Log(core.FrameLog{
					Direction: core.DirRX,
					Peer:      hc.remoteAddr,
					FC:        "ERR",
					Summary:   he.Error(),
					RawHex:    FormatHex(req.RawWire),
					Fields:    DescribeHTTPWireFields(req.RawWire),
					IsError:   true,
				})
				body := []byte(he.Error() + "\r\n")
				hdrs := []HeaderKV{
					{Key: "Server", Value: cfg.ServerName},
					{Key: "Content-Type", Value: "text/plain; charset=utf-8"},
				}
				if he.Close {
					hdrs = append(hdrs, HeaderKV{Key: "Connection", Value: "close"})
				}
				wire := BuildResponseBytes("HTTP/1.1", he.Code, hdrs, body, false, false)
				_ = hc.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
				_, _ = hc.conn.Write(wire)
				s.host.Log(core.FrameLog{
					Direction: core.DirTX,
					Peer:      hc.remoteAddr,
					FC:        strconv.Itoa(he.Code),
					Summary:   fmt.Sprintf("HTTP/1.1 %d %s (%d B)", he.Code, ReasonPhrase(he.Code), len(body)),
					RawHex:    FormatHex(wire),
					Fields:    DescribeHTTPWireFields(wire),
					IsError:   true,
				})
				if he.Close {
					return
				}
				continue
			}
			return
		}

		s.requests.Add(1)
		s.mu.Lock()
		hc.requests++
		if hc.requests > 1 {
			s.keepAlive.Add(1)
		}
		hc.lastActiveAt = time.Now()
		s.mu.Unlock()

		s.host.Log(core.FrameLog{
			Direction: core.DirRX,
			Peer:      hc.remoteAddr,
			FC:        req.Method,
			Summary:   fmt.Sprintf("%s %s %s (body=%d B%s)", req.Method, req.Target, req.Version, len(req.Body), map[bool]string{true: ", chunked", false: ""}[req.Chunked]),
			RawHex:    FormatHex(req.RawWire),
			Fields:    DescribeHTTPWireFields(req.RawWire),
		})

		keepAlive := ShouldKeepAlive(req.Version, req.Headers, cfg.KeepAliveEnabled)
		s.mu.Lock()
		hc.keepAlive = keepAlive
		s.mu.Unlock()

		status, hdrs, body, chunked := s.dispatch(cfg, req)
		hdrs = append(hdrs, HeaderKV{Key: "Server", Value: cfg.ServerName})
		if cfg.EnableCORS && getHeader(hdrs, "Access-Control-Allow-Origin") == "" {
			hdrs = append(hdrs, HeaderKV{Key: "Access-Control-Allow-Origin", Value: "*"})
		}
		if keepAlive {
			hdrs = append(hdrs, HeaderKV{Key: "Connection", Value: "keep-alive"})
		} else {
			hdrs = append(hdrs, HeaderKV{Key: "Connection", Value: "close"})
		}

		s.recordStatus(status)
		wire := BuildResponseBytes(req.Version, status, hdrs, body, strings.EqualFold(req.Method, "HEAD"), chunked)
		_ = hc.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, werr := hc.conn.Write(wire); werr != nil {
			return
		}
		s.host.Log(core.FrameLog{
			Direction: core.DirTX,
			Peer:      hc.remoteAddr,
			FC:        strconv.Itoa(status),
			Summary:   fmt.Sprintf("%s %d %s (body=%d B%s, %s)", req.Version, status, ReasonPhrase(status), len(body), map[bool]string{true: ", chunked", false: ""}[chunked], map[bool]string{true: "keep-alive", false: "close"}[keepAlive]),
			RawHex:    FormatHex(wire),
			Fields:    DescribeHTTPWireFields(wire),
			IsError:   status >= 400,
		})

		if !keepAlive {
			return
		}
	}
}

func (s *Server) recordStatus(code int) {
	switch {
	case code >= 200 && code < 300:
		s.responses2x.Add(1)
	case code >= 300 && code < 400:
		s.responses3x.Add(1)
	case code >= 400 && code < 500:
		s.responses4x.Add(1)
	case code >= 500:
		s.responses5x.Add(1)
	}
}

func (s *Server) dispatch(cfg ServerConfig, req HTTPRequest) (int, []HeaderKV, []byte, bool) {
	// OPTIONS * (RFC 9110 §9.3.7).
	if req.Method == "OPTIONS" && req.Path == "*" {
		allow := "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS"
		if cfg.EnableTrace {
			allow += ", TRACE"
		}
		return 204, []HeaderKV{{Key: "Allow", Value: allow}}, nil, false
	}

	// TRACE (RFC 9110 §9.3.8).
	if req.Method == "TRACE" {
		if !cfg.EnableTrace {
			return 405, []HeaderKV{{Key: "Allow", Value: "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS"}, {Key: "Content-Type", Value: "text/plain"}}, []byte("TRACE disabled\r\n"), false
		}
		var sb strings.Builder
		fmt.Fprintf(&sb, "%s %s %s\r\n", req.Method, req.Target, req.Version)
		for _, h := range req.Headers {
			fmt.Fprintf(&sb, "%s: %s\r\n", h.Key, h.Value)
		}
		sb.WriteString("\r\n")
		return 200, []HeaderKV{{Key: "Content-Type", Value: "message/http"}}, []byte(sb.String()), false
	}

	// Custom configured MockRoutes checked first.
	for _, r := range cfg.Routes {
		if !r.Enabled {
			continue
		}
		matched := r.Path == req.Path
		if !matched && strings.HasSuffix(r.Path, "*") {
			matched = strings.HasPrefix(req.Path, strings.TrimSuffix(r.Path, "*"))
		}
		if !matched {
			continue
		}
		if r.Method != "*" && !strings.EqualFold(r.Method, req.Method) && !(req.Method == "HEAD" && r.Method == "GET") {
			continue
		}
		if r.DelayMs > 0 {
			select {
			case <-time.After(time.Duration(r.DelayMs) * time.Millisecond):
			case <-s.stopCh:
			}
		}
		hdrs := append([]HeaderKV(nil), r.Headers...)
		if r.ContentType != "" {
			hdrs = append(hdrs, HeaderKV{Key: "Content-Type", Value: r.ContentType})
		}
		if r.RedirectTo != "" {
			hdrs = append(hdrs, HeaderKV{Key: "Location", Value: r.RedirectTo})
		}
		return r.StatusCode, hdrs, []byte(r.Body), r.UseChunked
	}

	// Built-in diagnostic & REST endpoints.
	switch {
	case req.Path == "/" || req.Path == "/health":
		if req.Method == "OPTIONS" {
			return 204, []HeaderKV{{Key: "Allow", Value: "GET, HEAD, OPTIONS"}}, nil, false
		}
		if req.Method != "GET" && req.Method != "HEAD" {
			return 405, []HeaderKV{{Key: "Allow", Value: "GET, HEAD, OPTIONS"}, {Key: "Content-Type", Value: "application/json"}}, []byte(`{"error":"Method Not Allowed"}`), false
		}
		b, _ := json.Marshal(map[string]any{
			"status":  "ok",
			"server":  cfg.ServerName,
			"rfc":     "RFC 9110 / 9112",
			"version": req.Version,
			"time":    time.Now().Format(time.RFC3339),
			"routes":  []string{"/", "/health", "/echo", "/chunked", "/redirect?to=/health&code=302", "/status/<code>", "/delay/<ms>", "/api/items", "/files"},
		})
		return 200, []HeaderKV{{Key: "Content-Type", Value: "application/json; charset=utf-8"}}, b, false

	case req.Path == "/echo":
		hdrMap := make(map[string]string, len(req.Headers))
		for _, h := range req.Headers {
			hdrMap[h.Key] = h.Value
		}
		b, _ := json.MarshalIndent(map[string]any{
			"method":   req.Method,
			"target":   req.Target,
			"path":     req.Path,
			"version":  req.Version,
			"chunked":  req.Chunked,
			"headers":  hdrMap,
			"trailers": req.Trailers,
			"body":     string(req.Body),
		}, "", "  ")
		return 200, []HeaderKV{{Key: "Content-Type", Value: "application/json; charset=utf-8"}}, b, false

	case req.Path == "/chunked":
		msg := "Chunked-Line-1: RFC 9112 Transfer-Encoding demo.\nChunked-Line-2: Multiple framed chunks sent without Content-Length.\nChunked-Line-3: Terminated by zero-length chunk 0\\r\\n\\r\\n.\n"
		return 200, []HeaderKV{{Key: "Content-Type", Value: "text/plain; charset=utf-8"}}, []byte(msg), true

	case req.Path == "/redirect":
		to := req.Query.Get("to")
		if to == "" {
			to = "/health"
		}
		code := 302
		if cs := req.Query.Get("code"); cs != "" {
			if n, err := strconv.Atoi(cs); err == nil && (n == 301 || n == 302 || n == 303 || n == 307 || n == 308) {
				code = n
			}
		}
		return code, []HeaderKV{{Key: "Location", Value: to}, {Key: "Content-Type", Value: "text/plain"}}, []byte("Redirecting to " + to + "\r\n"), false

	case strings.HasPrefix(req.Path, "/status/"):
		code, err := strconv.Atoi(strings.TrimPrefix(req.Path, "/status/"))
		if err != nil || code < 200 || code > 599 {
			code = 400
		}
		if code == 204 || code == 304 {
			return code, nil, nil, false
		}
		return code, []HeaderKV{{Key: "Content-Type", Value: "text/plain; charset=utf-8"}}, []byte(fmt.Sprintf("HTTP %d %s\r\n", code, ReasonPhrase(code))), false

	case strings.HasPrefix(req.Path, "/delay/"):
		ms, _ := strconv.Atoi(strings.TrimPrefix(req.Path, "/delay/"))
		if ms < 0 {
			ms = 0
		}
		if ms > 10000 {
			ms = 10000
		}
		select {
		case <-time.After(time.Duration(ms) * time.Millisecond):
		case <-s.stopCh:
		}
		return 200, []HeaderKV{{Key: "Content-Type", Value: "application/json"}}, []byte(fmt.Sprintf(`{"delayedMs":%d}`, ms)), false

	case req.Path == "/files" || req.Path == "/files/":
		return s.handleFilesCollection(cfg, req)

	case strings.HasPrefix(req.Path, "/files/"):
		// Use raw Target path slice so percent-encoded filenames (e.g. Chinese/spaces) stay intact before PathUnescape.
		rawTargetPath := req.Target
		if q := strings.IndexByte(rawTargetPath, '?'); q >= 0 {
			rawTargetPath = rawTargetPath[:q]
		}
		relRaw := strings.TrimPrefix(rawTargetPath, "/files/")
		return s.handleSingleFile(cfg, req, relRaw)

	case req.Path == "/api/items":
		return s.handleItemsCollection(cfg, req)

	case strings.HasPrefix(req.Path, "/api/items/"):
		id := strings.TrimPrefix(req.Path, "/api/items/")
		return s.handleSingleItem(cfg, req, id)

	default:
		return 404, []HeaderKV{{Key: "Content-Type", Value: "application/json; charset=utf-8"}}, []byte(fmt.Sprintf(`{"error":"Not Found","path":%q}`, req.Path)), false
	}
}

func (s *Server) handleItemsCollection(cfg ServerConfig, req HTTPRequest) (int, []HeaderKV, []byte, bool) {
	if req.Method == "OPTIONS" {
		hdrs := []HeaderKV{{Key: "Allow", Value: "GET, HEAD, POST, OPTIONS"}}
		if cfg.EnableCORS {
			hdrs = append(hdrs, HeaderKV{Key: "Access-Control-Allow-Methods", Value: "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS"})
			hdrs = append(hdrs, HeaderKV{Key: "Access-Control-Allow-Headers", Value: "Content-Type, Authorization, If-None-Match"})
		}
		return 204, hdrs, nil, false
	}
	switch req.Method {
	case "GET", "HEAD":
		list := s.ListItems()
		b, _ := json.Marshal(list)
		etag := computeETag("collection", string(b))
		hdrs := []HeaderKV{{Key: "Content-Type", Value: "application/json; charset=utf-8"}, {Key: "ETag", Value: etag}}
		if ETagMatch(getHeader(req.Headers, "If-None-Match"), etag) {
			return 304, []HeaderKV{{Key: "ETag", Value: etag}}, nil, false
		}
		return 200, hdrs, b, false
	case "POST":
		id := strconv.FormatUint(s.nextID.Add(1), 10)
		val := string(req.Body)
		it := StoreItem{ID: id, Value: val, ETag: computeETag(id, val), UpdatedAt: time.Now().UTC().Format(time.RFC1123)}
		s.mu.Lock()
		s.items[id] = it
		s.mu.Unlock()
		s.host.Emit("http:items", s.ListItems())
		b, _ := json.Marshal(it)
		return 201, []HeaderKV{
			{Key: "Content-Type", Value: "application/json; charset=utf-8"},
			{Key: "Location", Value: "/api/items/" + id},
			{Key: "ETag", Value: it.ETag},
		}, b, false
	default:
		return 405, []HeaderKV{{Key: "Allow", Value: "GET, HEAD, POST, OPTIONS"}, {Key: "Content-Type", Value: "application/json"}}, []byte(`{"error":"Method Not Allowed"}`), false
	}
}

func (s *Server) handleSingleItem(cfg ServerConfig, req HTTPRequest, id string) (int, []HeaderKV, []byte, bool) {
	if req.Method == "OPTIONS" {
		return 204, []HeaderKV{{Key: "Allow", Value: "GET, HEAD, PUT, PATCH, DELETE, OPTIONS"}}, nil, false
	}
	switch req.Method {
	case "GET", "HEAD":
		s.mu.RLock()
		it, ok := s.items[id]
		s.mu.RUnlock()
		if !ok {
			return 404, []HeaderKV{{Key: "Content-Type", Value: "application/json"}}, []byte(`{"error":"item not found"}`), false
		}
		if ETagMatch(getHeader(req.Headers, "If-None-Match"), it.ETag) {
			return 304, []HeaderKV{{Key: "ETag", Value: it.ETag}}, nil, false
		}
		b, _ := json.Marshal(it)
		return 200, []HeaderKV{{Key: "Content-Type", Value: "application/json; charset=utf-8"}, {Key: "ETag", Value: it.ETag}, {Key: "Last-Modified", Value: it.UpdatedAt}}, b, false

	case "PUT":
		val := string(req.Body)
		it := StoreItem{ID: id, Value: val, ETag: computeETag(id, val), UpdatedAt: time.Now().UTC().Format(time.RFC1123)}
		s.mu.Lock()
		_, existed := s.items[id]
		s.items[id] = it
		s.mu.Unlock()
		s.host.Emit("http:items", s.ListItems())
		status := 201
		if existed {
			status = 200
		}
		b, _ := json.Marshal(it)
		return status, []HeaderKV{{Key: "Content-Type", Value: "application/json; charset=utf-8"}, {Key: "ETag", Value: it.ETag}}, b, false

	case "PATCH":
		s.mu.Lock()
		it, ok := s.items[id]
		if !ok {
			s.mu.Unlock()
			return 404, []HeaderKV{{Key: "Content-Type", Value: "application/json"}}, []byte(`{"error":"item not found"}`), false
		}
		var base, patch map[string]any
		if json.Unmarshal([]byte(it.Value), &base) == nil && json.Unmarshal(req.Body, &patch) == nil {
			for k, v := range patch {
				base[k] = v
			}
			merged, _ := json.Marshal(base)
			it.Value = string(merged)
		} else {
			it.Value = string(req.Body)
		}
		it.ETag = computeETag(id, it.Value)
		it.UpdatedAt = time.Now().UTC().Format(time.RFC1123)
		s.items[id] = it
		s.mu.Unlock()
		s.host.Emit("http:items", s.ListItems())
		b, _ := json.Marshal(it)
		return 200, []HeaderKV{{Key: "Content-Type", Value: "application/json; charset=utf-8"}, {Key: "ETag", Value: it.ETag}}, b, false

	case "DELETE":
		s.mu.Lock()
		_, ok := s.items[id]
		delete(s.items, id)
		s.mu.Unlock()
		if !ok {
			return 404, []HeaderKV{{Key: "Content-Type", Value: "application/json"}}, []byte(`{"error":"item not found"}`), false
		}
		s.host.Emit("http:items", s.ListItems())
		return 204, nil, nil, false

	default:
		return 405, []HeaderKV{{Key: "Allow", Value: "GET, HEAD, PUT, PATCH, DELETE, OPTIONS"}, {Key: "Content-Type", Value: "application/json"}}, []byte(`{"error":"Method Not Allowed"}`), false
	}
}
