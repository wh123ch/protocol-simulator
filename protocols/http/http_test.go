package http

import (
	"bufio"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"protosim/core"
)

type testHost struct {
	mu     sync.Mutex
	logs   []core.FrameLog
	cfgDir string
}

func (h *testHost) Emit(string, any) {}
func (h *testHost) Log(entry core.FrameLog) {
	h.mu.Lock()
	h.logs = append(h.logs, entry)
	h.mu.Unlock()
}
func (h *testHost) NotifyStopped(string) {}
func (h *testHost) ConfigDir() string    { return h.cfgDir }

func splitHostPort(t *testing.T, addr string) (string, int) {
	t.Helper()
	h, ps, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("split: %v", err)
	}
	p, _ := strconv.Atoi(ps)
	return h, p
}

func TestHTTPConfigAutoGenerateAndEmptyRoutes(t *testing.T) {
	dir := t.TempDir()
	h := &testHost{cfgDir: dir}
	f := &factory{}
	inst, err := f.New(core.RoleServer, h)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer func() { _ = inst.Stop() }()
	p := filepath.Join(dir, ServerConfigFileName)
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("expected %s: %v", p, err)
	}
	if err := os.WriteFile(p, []byte(`{"version":1,"server":{"host":"127.0.0.1","port":8080,"routes":[]}}`), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	fc, err := loadServerFileConfig(p)
	if err != nil || len(fc.Server.Routes) != 0 {
		t.Fatalf("expected empty routes preserved, got %+v err=%v", fc.Server.Routes, err)
	}
}

func TestHTTPRFC9110And9112Compliance(t *testing.T) {
	srv := NewServer(&testHost{})
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = 0
	if err := srv.Start(scfg); err != nil {
		t.Fatalf("server start: %v", err)
	}
	defer func() { _ = srv.Stop() }()
	host, port := splitHostPort(t, srv.ListenAddr())

	cli := NewClient(&testHost{})
	ccfg := DefaultClientConfig()
	ccfg.Host = host
	ccfg.Port = port
	ccfg.AutoReconnect = true
	ccfg.ReconnectIntervalMs = 500
	if err := cli.Start(ccfg); err != nil {
		t.Fatalf("client start: %v", err)
	}
	defer func() { _ = cli.Stop() }()

	// 1. Chunked response decoding.
	chRes, err := cli.SendRequest(RequestInput{Method: "GET", Target: "/chunked"})
	if err != nil || chRes.StatusCode != 200 || !chRes.Chunked || !strings.Contains(chRes.Body, "Chunked-Line-3") {
		t.Fatalf("chunked GET failed: %+v err=%v", chRes, err)
	}

	// 2. Chunked POST upload echoed back.
	echoRes, err := cli.SendRequest(RequestInput{Method: "POST", Target: "/echo", Body: "hello-chunked-world", SendChunked: true})
	if err != nil || echoRes.StatusCode != 200 || !strings.Contains(echoRes.Body, "hello-chunked-world") || !strings.Contains(echoRes.Body, `"chunked": true`) {
		t.Fatalf("chunked POST failed: %+v err=%v", echoRes, err)
	}

	// 3. HEAD returns Content-Length with empty body.
	headRes, err := cli.SendRequest(RequestInput{Method: "HEAD", Target: "/api/items/1"})
	if err != nil || headRes.StatusCode != 200 || len(headRes.Body) != 0 || getHeader(headRes.Headers, "Content-Length") == "" {
		t.Fatalf("HEAD failed: %+v err=%v", headRes, err)
	}

	// 4. Conditional GET with ETag / If-None-Match -> 304 Not Modified.
	etag := getHeader(headRes.Headers, "ETag")
	notMod, err := cli.SendRequest(RequestInput{
		Method:  "GET",
		Target:  "/api/items/1",
		Headers: []HeaderKV{{Key: "If-None-Match", Value: etag}},
	})
	if err != nil || notMod.StatusCode != 304 || len(notMod.Body) != 0 {
		t.Fatalf("conditional GET expected 304, got %+v err=%v", notMod, err)
	}

	// 5. OPTIONS * and TRACE.
	optRes, err := cli.SendRequest(RequestInput{Method: "OPTIONS", Target: "*"})
	if err != nil || optRes.StatusCode != 204 || !strings.Contains(getHeader(optRes.Headers, "Allow"), "TRACE") {
		t.Fatalf("OPTIONS * failed: %+v err=%v", optRes, err)
	}
	trRes, err := cli.SendRequest(RequestInput{Method: "TRACE", Target: "/health"})
	if err != nil || trRes.StatusCode != 200 || !strings.Contains(getHeader(trRes.Headers, "Content-Type"), "message/http") {
		t.Fatalf("TRACE failed: %+v err=%v", trRes, err)
	}

	// 6. Expect: 100-continue.
	expRes, err := cli.SendRequest(RequestInput{Method: "POST", Target: "/echo", Body: "continue-body", ExpectContinue: true})
	if err != nil || expRes.StatusCode != 200 || !expRes.Got100 || !strings.Contains(expRes.Body, "continue-body") {
		t.Fatalf("Expect 100-continue failed: %+v err=%v", expRes, err)
	}

	// 7. Redirect following (302 POST -> GET).
	redRes, err := cli.SendRequest(RequestInput{Method: "POST", Target: "/redirect?to=/echo&code=302", Body: "dropped"})
	if err != nil || redRes.StatusCode != 200 || !strings.Contains(redRes.Body, `"method": "GET"`) || len(redRes.Redirects) != 1 {
		t.Fatalf("302 redirect failed: %+v err=%v", redRes, err)
	}

	// 8. RFC 9112 smuggling protection: reject BOTH Transfer-Encoding & Content-Length with 400!
	rawConn, err := net.Dial("tcp", srv.ListenAddr())
	if err != nil {
		t.Fatalf("dial raw: %v", err)
	}
	_, _ = rawConn.Write([]byte("POST /echo HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n"))
	resp, err := ReadResponse(bufio.NewReader(rawConn), "POST")
	_ = rawConn.Close()
	if err != nil || resp.StatusCode != 400 {
		t.Fatalf("expected 400 for TE+CL smuggling, got %+v err=%v", resp, err)
	}

	// 9. RFC 9112 §3.2: HTTP/1.1 missing Host header -> 400.
	rawConn2, err := net.Dial("tcp", srv.ListenAddr())
	if err != nil {
		t.Fatalf("dial raw2: %v", err)
	}
	_, _ = rawConn2.Write([]byte("GET /health HTTP/1.1\r\n\r\n"))
	resp2, err := ReadResponse(bufio.NewReader(rawConn2), "GET")
	_ = rawConn2.Close()
	if err != nil || resp2.StatusCode != 400 {
		t.Fatalf("expected 400 for missing Host header, got %+v err=%v", resp2, err)
	}

	// 10. Disconnect detection & auto-reconnect.
	_ = srv.Stop()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cli.Status().State != "connected" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if cli.Status().State == "connected" {
		t.Fatalf("expected disconnected/reconnecting after server stop")
	}
	scfg.Port = port
	if err := srv.Start(scfg); err != nil {
		t.Fatalf("restart: %v", err)
	}
	defer func() { _ = srv.Stop() }()
	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if cli.Status().State == "connected" {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("expected HTTP auto-reconnect, got state=%s err=%s", cli.Status().State, cli.Status().LastError)
}
