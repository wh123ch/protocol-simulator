package mtconnect

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestMTConnectExtensions(t *testing.T) {
	srv := NewServer(nil)
	cfg := DefaultServerConfig()
	cfg.Host, cfg.Port = "127.0.0.1", freePort(t)
	cfg.Items = append(cfg.Items, DataItem{ID: "cond1", Name: "system_cond", Category: "CONDITION", Type: "SYSTEM", Value: "FAULT OverTemperature"})
	if err := srv.Start(cfg); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	base := "http://" + srv.ListenAddr()

	// 1. path= filter on /probe and /current
	resp, err := http.Get(base + "/probe?path=//DataItem[@type='POSITION']")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(b), `id="xpos"`) || strings.Contains(string(b), `id="exec"`) {
		t.Fatalf("path filter mismatch: %s", b)
	}

	// 2. <Condition> XML block with <Fault> element on /current
	resp, err = http.Get(base + "/current")
	if err != nil {
		t.Fatal(err)
	}
	b, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(b), "<Condition>") || !strings.Contains(string(b), "<Fault ") {
		t.Fatalf("expected <Condition><Fault> in /current: %s", b)
	}

	// 3. JSON output mode (?format=json and Accept: application/json)
	resp, err = http.Get(base + "/current?format=json&path=//DataItem[@category='EVENT']")
	if err != nil {
		t.Fatal(err)
	}
	b, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(resp.Header.Get("Content-Type"), "application/json") || !strings.Contains(string(b), `"AVAILABILITY"`) || strings.Contains(string(b), `"POSITION"`) {
		t.Fatalf("JSON mode mismatch: ct=%s body=%s", resp.Header.Get("Content-Type"), b)
	}

	// 4. Streaming multipart /sample?interval=30&chunks=2
	resp, err = http.Get(base + "/sample?from=1&count=3&interval=30&chunks=2")
	if err != nil {
		t.Fatal(err)
	}
	b, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(resp.Header.Get("Content-Type"), "multipart/x-mixed-replace") {
		t.Fatalf("expected multipart content-type, got %s", resp.Header.Get("Content-Type"))
	}
	if cnt := strings.Count(string(b), "--"+multipartBoundary); cnt < 2 {
		t.Fatalf("expected >=2 multipart chunks, got %d body=%s", cnt, b)
	}
}
