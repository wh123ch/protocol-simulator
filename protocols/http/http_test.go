package http

import (
	"bufio"
	"fmt"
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
	if err := os.WriteFile(p, []byte(`{"version":1,"server":{"host":"127.0.0.1","port":80,"routes":[]}}`), 0o644); err != nil {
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

func TestHTTPFileUploadAndDownloadRFC(t *testing.T) {
	storeDir := t.TempDir()
	localDir := t.TempDir()

	// Path traversal must be rejected.
	if _, _, err := resolveSafeFilePath(storeDir, "../secret.txt"); err == nil {
		t.Fatalf("expected traversal rejected")
	}
	if _, _, err := resolveSafeFilePath(storeDir, "%2e%2e%2fsecret.txt"); err == nil {
		t.Fatalf("expected percent-encoded traversal rejected")
	}

	srv := NewServer(&testHost{})
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = 0
	scfg.FileStoreDir = storeDir
	if err := srv.Start(scfg); err != nil {
		t.Fatalf("server start: %v", err)
	}
	defer func() { _ = srv.Stop() }()
	host, port := splitHostPort(t, srv.ListenAddr())

	cli := NewClient(&testHost{})
	ccfg := DefaultClientConfig()
	ccfg.Host = host
	ccfg.Port = port
	if err := cli.Start(ccfg); err != nil {
		t.Fatalf("client start: %v", err)
	}
	defer func() { _ = cli.Stop() }()

	// 1. Auto-seeded listing.
	files, err := cli.ListRemoteFiles()
	if err != nil || len(files) < 2 {
		t.Fatalf("expected >=2 seeded files, got %+v err=%v", files, err)
	}

	// 2. PUT binary upload with Chinese filename + chunked + Expect: 100-continue.
	binContent := []byte("0123456789ABCDEF-BINARY-\x00\x01\x02\xFF-END")
	srcPath := filepath.Join(localDir, "src.bin")
	if err := os.WriteFile(srcPath, binContent, 0o644); err != nil {
		t.Fatalf("write src: %v", err)
	}
	upRes, err := cli.UploadFile(UploadFileInput{
		LocalPath:      srcPath,
		RemoteName:     "测试文件.bin",
		Mode:           "put",
		SendChunked:    true,
		ExpectContinue: true,
	})
	if err != nil || upRes.StatusCode != 201 || !upRes.Got100 {
		t.Fatalf("PUT upload failed: %+v err=%v", upRes, err)
	}

	// 3. Full download verifying exact bytes & RFC 6266 filename*.
	dlPath := filepath.Join(localDir, "full.bin")
	files, _ = cli.ListRemoteFiles()
	var remoteURL string
	for _, f := range files {
		if f.Name == "测试文件.bin" {
			remoteURL = f.DownloadURL
		}
	}
	if remoteURL == "" {
		t.Fatalf("uploaded Chinese file not found in list: %+v", files)
	}
	dlRes, err := cli.DownloadFile(DownloadFileInput{Target: remoteURL, SavePath: dlPath})
	if err != nil || dlRes.StatusCode != 200 || dlRes.Filename != "测试文件.bin" {
		t.Fatalf("full download failed: %+v err=%v", dlRes, err)
	}
	got, _ := os.ReadFile(dlPath)
	if string(got) != string(binContent) {
		t.Fatalf("downloaded bytes mismatch: %q vs %q", got, binContent)
	}

	// 4. Range 206 Partial Content + suffix range + 416 + If-Range mismatch -> 200.
	p1 := filepath.Join(localDir, "part.bin")
	r206, err := cli.DownloadFile(DownloadFileInput{Target: remoteURL, SavePath: p1, RangeHeader: "bytes=0-9"})
	if err != nil || r206.StatusCode != 206 || r206.ContentRange != fmt.Sprintf("bytes 0-9/%d", len(binContent)) {
		t.Fatalf("expected 206 bytes 0-9/%d, got %+v err=%v", len(binContent), r206, err)
	}
	// Resume from the 10-byte partial file!
	rRes, err := cli.DownloadFile(DownloadFileInput{Target: remoteURL, SavePath: p1, Resume: true})
	if err != nil || rRes.StatusCode != 206 || !rRes.Resumed {
		t.Fatalf("resume failed: %+v err=%v", rRes, err)
	}
	resumedBytes, _ := os.ReadFile(p1)
	if string(resumedBytes) != string(binContent) {
		t.Fatalf("resumed bytes mismatch: len=%d want=%d", len(resumedBytes), len(binContent))
	}
	// Out of range -> 416.
	if r416, err := cli.DownloadFile(DownloadFileInput{Target: remoteURL, RangeHeader: "bytes=9999-"}); err == nil || r416.StatusCode != 416 || r416.ContentRange != fmt.Sprintf("bytes */%d", len(binContent)) {
		t.Fatalf("expected 416 bytes */%d, got %+v err=%v", len(binContent), r416, err)
	}
	// If-Range mismatch -> full 200.
	rFull, err := cli.DownloadFile(DownloadFileInput{Target: remoteURL, RangeHeader: "bytes=0-4", IfRange: `"stale-etag"`})
	if err != nil || rFull.StatusCode != 200 || rFull.BytesWritten != int64(len(binContent)) {
		t.Fatalf("expected 200 on If-Range mismatch, got %+v err=%v", rFull, err)
	}

	// 5. Chunked download.
	rCh, err := cli.DownloadFile(DownloadFileInput{Target: remoteURL, UseChunked: true})
	if err != nil || rCh.StatusCode != 200 || !rCh.Chunked || rCh.BytesWritten != int64(len(binContent)) {
		t.Fatalf("chunked download failed: %+v err=%v", rCh, err)
	}

	// 6. multipart/form-data upload (RFC 7578).
	mpRes, err := cli.UploadFile(UploadFileInput{
		LocalPath:  srcPath,
		RemoteName: "multi.bin",
		Mode:       "multipart",
	})
	if err != nil || mpRes.StatusCode != 201 {
		t.Fatalf("multipart upload failed: %+v err=%v", mpRes, err)
	}

	// 7. Delete remote file -> 204, subsequent GET -> 404.
	if _, err := cli.DeleteRemoteFile("multi.bin"); err != nil {
		t.Fatalf("delete remote failed: %v", err)
	}
	if _, err := cli.DownloadFile(DownloadFileInput{Target: "/files/multi.bin"}); err == nil {
		t.Fatalf("expected 404 after delete")
	}
}
