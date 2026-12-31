package proconos

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"protosim/core"
)

type captureHost struct {
	mu   sync.Mutex
	logs []core.FrameLog
	dir  string
}

func (h *captureHost) Log(l core.FrameLog) {
	h.mu.Lock()
	h.logs = append(h.logs, l)
	h.mu.Unlock()
}
func (h *captureHost) Emit(string, any)     {}
func (h *captureHost) NotifyStopped(string) {}
func (h *captureHost) ConfigDir() string    { return h.dir }
func (h *captureHost) snapshot() []core.FrameLog {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]core.FrameLog, len(h.logs))
	copy(out, h.logs)
	return out
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func hasSys(logs []core.FrameLog, fc string) bool {
	for _, l := range logs {
		if l.Direction == core.DirSYS && strings.Contains(strings.ToUpper(l.FC), fc) {
			return true
		}
	}
	return false
}

func assertAllTXRXFields(t *testing.T, label string, logs []core.FrameLog) {
	t.Helper()
	var tx, rx int
	for i, l := range logs {
		if l.Direction != core.DirTX && l.Direction != core.DirRX {
			continue
		}
		if l.Direction == core.DirTX {
			tx++
		} else {
			rx++
		}
		if len(l.Fields) == 0 {
			t.Errorf("%s log[%d] %s fc=%q has empty Fields", label, i, l.Direction, l.FC)
		}
		for j, f := range l.Fields {
			if f.Name == "" {
				t.Errorf("%s log[%d] field[%d] has empty Name", label, i, j)
			}
		}
	}
	if tx == 0 || rx == 0 {
		t.Errorf("%s expected both TX and RX, got TX=%d RX=%d", label, tx, rx)
	}
}

// buildExpectedNSEResponse mirrors proconos-info.nse Lua offsets (1-based -> 0-based):
// byte 1 (0): 0xCC, bytes 2..12 (1..11): header, 13 (12): runtime, 45 (44): plcType,
// 78 (77): projectName\0 bootProject\0 sourceCode\0.
func buildExpectedNSEResponse() []byte {
	raw := make([]byte, 77)
	raw[0] = 0xCC
	copy(raw[1:12], []byte{0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	copy(raw[12:], "ProConOS V3.0.1040 Oct 29 2002\x00")
	copy(raw[44:], "ADAM5510KW 1.24 Build 005\x00")
	raw = append(raw, []byte("510-projec\x00510-project\x00Exist\x00")...)
	return raw
}

func TestNSEExactWireBytes(t *testing.T) {
	// Exact hex from proconos-info.nse line 73: bin.pack("H","cc01000b4002000047ee")
	nseReq, err := hex.DecodeString("cc01000b4002000047ee")
	if err != nil {
		t.Fatal(err)
	}
	gotReq := InfoRequestBytes()
	if !bytes.Equal(gotReq, nseReq) {
		t.Fatalf("request mismatch:\n got=%X\nwant=%X", gotReq, nseReq)
	}
	if !IsInfoRequest(nseReq) {
		t.Fatal("IsInfoRequest returned false for exact NSE request bytes")
	}
	if IsInfoRequest(nseReq[:9]) || !IsInfoRequestPrefix(nseReq[:4]) {
		t.Fatal("prefix matching failed")
	}

	wantResp := buildExpectedNSEResponse()
	gotResp := EncodeInfoResponse(DefaultDeviceInfo(), DefaultHeaderBytes())
	if !bytes.Equal(gotResp, wantResp) {
		t.Fatalf("response byte-for-byte mismatch:\n got(%d)=%X\nwant(%d)=%X", len(gotResp), gotResp, len(wantResp), wantResp)
	}
	if len(gotResp) != 106 {
		t.Fatalf("expected 106-byte response, got %d", len(gotResp))
	}
	if gotResp[0] != 0xCC || gotResp[43] != 0x00 || gotResp[76] != 0x00 {
		t.Fatalf("fixed slot terminator violated: [0]=%02X [43]=%02X [76]=%02X", gotResp[0], gotResp[43], gotResp[76])
	}

	decoded, err := DecodeInfoResponse(wantResp)
	if err != nil {
		t.Fatalf("DecodeInfoResponse failed: %v", err)
	}
	if decoded.Info != DefaultDeviceInfo() {
		t.Fatalf("decoded info mismatch:\n got=%+v\nwant=%+v", decoded.Info, DefaultDeviceInfo())
	}
	if decoded.HeaderHex != DefaultHeaderHex {
		t.Fatalf("headerHex mismatch: got=%q want=%q", decoded.HeaderHex, DefaultHeaderHex)
	}
}

func TestEdgeCasesAndValidation(t *testing.T) {
	// Over-length runtime/plcType must not overwrite fixed offsets 44 or 77; embedded NUL stripped.
	longInfo := DeviceInfo{
		LadderLogicRuntime: strings.Repeat("R", 50) + "\x00X",
		PLCType:            strings.Repeat("P", 50) + "\x00Y",
		ProjectName:        "PRJ\x00A",
		BootProject:        "BOOT",
		SourceCode:         "",
	}
	enc := EncodeInfoResponse(longInfo, DefaultHeaderBytes())
	if enc[44] != 'P' || enc[77] != 'P' {
		t.Fatalf("slot overflow detected: enc[44]=%q enc[77]=%q", enc[44], enc[77])
	}
	dec, err := DecodeInfoResponse(enc)
	if err != nil {
		t.Fatalf("decode long info failed: %v", err)
	}
	if len(dec.Info.LadderLogicRuntime) != 31 || len(dec.Info.PLCType) != 32 {
		t.Fatalf("unexpected capped lengths: runtime=%d plc=%d", len(dec.Info.LadderLogicRuntime), len(dec.Info.PLCType))
	}
	if dec.Info.ProjectName != "PRJA" || dec.Info.BootProject != "BOOT" || dec.Info.SourceCode != "" {
		t.Fatalf("unexpected sequential strings: %+v", dec.Info)
	}

	// Wrong magic and truncated frames must return explicit errors plus non-empty fields.
	badMagic := []byte{0xAA, 0x01, 0x02}
	if p, err := DecodeInfoResponse(badMagic); err == nil {
		t.Fatal("expected error for wrong magic")
	} else if len(DescribeInfoResponseFields(badMagic, p, err)) == 0 {
		t.Fatal("expected non-empty fields for bad magic")
	}

	full := EncodeInfoResponse(DefaultDeviceInfo(), DefaultHeaderBytes())
	truncMidPLC := full[:60] // cuts inside PLC Type (44..69 incl. NUL)
	if p, err := DecodeInfoResponse(truncMidPLC); err == nil {
		t.Fatal("expected error for frame truncated inside PLC Type")
	} else {
		fields := DescribeInfoResponseFields(truncMidPLC, p, err)
		if len(fields) == 0 || !p.HasRuntime || p.HasPLCType || p.HasProjectName {
			t.Fatalf("unexpected partial decode @60: hasRuntime=%v hasPLC=%v hasProj=%v fields=%d",
				p.HasRuntime, p.HasPLCType, p.HasProjectName, len(fields))
		}
	}

	truncBeforeProj := full[:72] // preserves Runtime & PLC Type NUL at 69, cuts before offset 77
	if p, err := DecodeInfoResponse(truncBeforeProj); err == nil {
		t.Fatal("expected error for frame truncated before Project Name")
	} else {
		fields := DescribeInfoResponseFields(truncBeforeProj, p, err)
		if len(fields) == 0 || !p.HasRuntime || !p.HasPLCType || p.HasProjectName {
			t.Fatalf("unexpected partial decode @72: hasRuntime=%v hasPLC=%v hasProj=%v fields=%d",
				p.HasRuntime, p.HasPLCType, p.HasProjectName, len(fields))
		}
	}

	if _, err := ParseHeaderHex("01 02 03"); err == nil {
		t.Fatal("expected error for non-11-byte headerHex")
	}
}

func TestPluginMetadataAndNoRawBytes(t *testing.T) {
	f, ok := core.Lookup(ProtocolID)
	if !ok {
		t.Fatalf("protocol %q not registered", ProtocolID)
	}
	info := f.Info()
	if info.ID != "proconos" || info.Name != "ProConOS" || info.Version != "ProConOS Info Sub-Set (TCP 20547)" || info.DefaultPort != 20547 {
		t.Fatalf("unexpected plugin metadata: %+v", info)
	}
	if cp, ok := f.(core.ConfigProvider); !ok || cp.DefaultConfigFileName(core.RoleServer) != "proconos-server.json" {
		t.Fatalf("unexpected DefaultConfigFileName")
	}

	// Verify snapshots contain no raw []byte slices anywhere.
	assertNoByteSlice := func(name string, v any) {
		var walk func(path string, rv reflect.Value)
		walk = func(path string, rv reflect.Value) {
			if !rv.IsValid() {
				return
			}
			for rv.Kind() == reflect.Interface || rv.Kind() == reflect.Ptr {
				if rv.IsNil() {
					return
				}
				rv = rv.Elem()
			}
			switch rv.Kind() {
			case reflect.Slice:
				if rv.Type().Elem().Kind() == reflect.Uint8 {
					t.Errorf("%s contains raw []byte at %s", name, path)
					return
				}
				for i := 0; i < rv.Len(); i++ {
					walk(path+"["+strconv.Itoa(i)+"]", rv.Index(i))
				}
			case reflect.Map:
				for _, k := range rv.MapKeys() {
					walk(path+"."+k.String(), rv.MapIndex(k))
				}
			case reflect.Struct:
				rt := rv.Type()
				for i := 0; i < rv.NumField(); i++ {
					if rt.Field(i).IsExported() {
						walk(path+"."+rt.Field(i).Name, rv.Field(i))
					}
				}
			}
		}
		walk(name, reflect.ValueOf(v))
	}

	sh := &captureHost{dir: t.TempDir()}
	ch := &captureHost{dir: t.TempDir()}
	srv, _ := f.New(core.RoleServer, sh)
	cli, _ := f.New(core.RoleClient, ch)
	sSnap, _ := srv.Invoke("get_snapshot", nil)
	cSnap, _ := cli.Invoke("get_snapshot", nil)
	assertNoByteSlice("server.snapshot", sSnap)
	assertNoByteSlice("client.snapshot", cSnap)
}

func TestEndToEndFragmentedUnknownAndConfig(t *testing.T) {
	f, _ := core.Lookup(ProtocolID)
	port := freeTCPPort(t)
	srvDir := t.TempDir()
	sh := &captureHost{dir: srvDir}
	ch := &captureHost{dir: t.TempDir()}

	srv, err := f.New(core.RoleServer, sh)
	if err != nil {
		t.Fatal(err)
	}
	cli, err := f.New(core.RoleClient, ch)
	if err != nil {
		t.Fatal(err)
	}

	sraw, _ := json.Marshal(map[string]any{
		"host": "127.0.0.1",
		"port": port,
		"deviceInfo": map[string]any{
			"ladderLogicRuntime": "ProConOS V3.0.1040 Oct 29 2002",
			"plcType":            "ADAM5510KW 1.24 Build 005",
			"projectName":        "510-projec",
			"bootProject":        "510-project",
			"sourceCode":         "Exist",
		},
	})
	if err := srv.Start(sraw); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	// Fragmented raw TCP query + pipelined double query + unknown proprietary frame.
	rawConn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	req := InfoRequestBytes()
	if _, err := rawConn.Write(req[:3]); err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond)
	if _, err := rawConn.Write(req[3:]); err != nil {
		t.Fatal(err)
	}
	_ = rawConn.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 256)
	n, err := rawConn.Read(buf)
	if err != nil {
		t.Fatalf("read fragmented reply: %v", err)
	}
	if !bytes.Equal(buf[:n], buildExpectedNSEResponse()) {
		t.Fatalf("fragmented query reply mismatch:\n got=%X\nwant=%X", buf[:n], buildExpectedNSEResponse())
	}

	// Send unverified bytes and verify server does NOT send any fabricated reply.
	if _, err := rawConn.Write([]byte{0xDE, 0xAD, 0xBE, 0xEF}); err != nil {
		t.Fatal(err)
	}
	_ = rawConn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	if m, rerr := rawConn.Read(buf); m > 0 {
		t.Fatalf("server fabricated unexpected %d-byte reply to unknown frame: %X", m, buf[:m])
	} else if ne, ok := rerr.(net.Error); !ok || !ne.Timeout() {
		t.Fatalf("expected read timeout on unknown frame, got %v", rerr)
	}
	_ = rawConn.Close()

	// Client start with QueryOnConnect + manual QueryInfo + SendRawProbe + Stop().
	craw, _ := json.Marshal(map[string]any{
		"host":           "127.0.0.1",
		"port":           port,
		"queryOnConnect": true,
	})
	if err := cli.Start(craw); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.Invoke("query_info", nil); err != nil {
		t.Fatalf("query_info failed: %v", err)
	}
	probeParams, _ := json.Marshal(map[string]any{"hex": InfoRequestHex})
	if res, err := cli.Invoke("send_raw", probeParams); err != nil {
		t.Fatalf("send_raw failed: %v", err)
	} else if m, ok := res.(map[string]any); !ok || m["replyHex"] == "" {
		t.Fatalf("unexpected send_raw result: %+v", res)
	}

	// Update server fields live and verify next query sees updated values.
	updCfg := map[string]any{
		"host": "127.0.0.1",
		"port": port,
		"deviceInfo": map[string]any{
			"ladderLogicRuntime": "ProConOS V4.1.0001",
			"plcType":            "ILC 151 ETH",
			"projectName":        "line-a",
			"bootProject":        "line-a-boot",
			"sourceCode":         "Not Exist",
		},
	}
	updRaw, _ := json.Marshal(updCfg)
	if _, err := srv.Invoke("update_config", updRaw); err != nil {
		t.Fatalf("update_config failed: %v", err)
	}
	if res, err := cli.Invoke("query_info", nil); err != nil {
		t.Fatalf("second query_info failed: %v", err)
	} else {
		m := res.(map[string]any)
		info := m["result"].(DeviceInfo)
		if info.PLCType != "ILC 151 ETH" || info.SourceCode != "Not Exist" {
			t.Fatalf("updated info not reflected: %+v", info)
		}
	}

	// Stop server while client is still connected (<2s).
	done := make(chan error, 1)
	go func() { done <- srv.Stop() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("srv.Stop error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("srv.Stop hung (>2s) with active client!")
	}
	_ = cli.Stop()

	assertAllTXRXFields(t, "server", sh.snapshot())
	assertAllTXRXFields(t, "client", ch.snapshot())
	for _, kind := range []string{"START", "CONNECT", "DISCONNECT", "STOP"} {
		if !hasSys(sh.snapshot(), kind) {
			t.Errorf("server missing SYS %s log", kind)
		}
	}
	for _, kind := range []string{"CONNECT", "STOP"} {
		if !hasSys(ch.snapshot(), kind) {
			t.Errorf("client missing SYS %s log", kind)
		}
	}
}

func TestClientIdleDisconnectAndAutoReconnect(t *testing.T) {
	f, _ := core.Lookup(ProtocolID)
	port := freeTCPPort(t)
	sraw, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "port": port})
	craw, _ := json.Marshal(map[string]any{
		"host":                "127.0.0.1",
		"port":                port,
		"autoReconnect":       true,
		"reconnectIntervalMs": 500,
		"queryOnConnect":      true,
	})

	sh1 := &captureHost{dir: t.TempDir()}
	srv1, _ := f.New(core.RoleServer, sh1)
	if err := srv1.Start(sraw); err != nil {
		t.Fatal(err)
	}

	ch := &captureHost{dir: t.TempDir()}
	cli, _ := f.New(core.RoleClient, ch)
	if err := cli.Start(craw); err != nil {
		_ = srv1.Stop()
		t.Fatal(err)
	}
	defer cli.Stop()

	time.Sleep(100 * time.Millisecond)
	if err := srv1.Stop(); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(2500 * time.Millisecond)
	for time.Now().Before(deadline) && !hasSys(ch.snapshot(), "DISCONNECT") {
		time.Sleep(25 * time.Millisecond)
	}
	if !hasSys(ch.snapshot(), "DISCONNECT") {
		t.Fatalf("client did not detect idle disconnect: %+v", ch.snapshot())
	}

	sh2 := &captureHost{dir: t.TempDir()}
	srv2, _ := f.New(core.RoleServer, sh2)
	if err := srv2.Start(sraw); err != nil {
		t.Fatal(err)
	}
	defer srv2.Stop()

	deadline = time.Now().Add(5 * time.Second)
	reconnected := false
	for time.Now().Before(deadline) {
		for _, l := range ch.snapshot() {
			if l.Direction == core.DirSYS && strings.Contains(l.FC, "RECONNECT") && !l.IsError {
				reconnected = true
				break
			}
		}
		if reconnected {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if !reconnected {
		t.Fatalf("client did not auto-reconnect: %+v", ch.snapshot())
	}
}

func TestFaultInjectionDropTruncateDisconnectDelay(t *testing.T) {
	f, _ := core.Lookup(ProtocolID)
	port := freeTCPPort(t)
	sh := &captureHost{dir: t.TempDir()}
	srv, _ := f.New(core.RoleServer, sh)
	sraw, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "port": port})
	if err := srv.Start(sraw); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	applyRule := func(action string, delayMs int) {
		g := core.GovernanceConfig{
			MaxConnections: 16,
			FaultRules: []core.FaultRule{{
				ID:        "r-" + action,
				Enabled:   true,
				Op:        "INFO_QUERY",
				Action:    action,
				DelayMs:   delayMs,
				Remaining: 1,
			}},
		}
		raw, _ := json.Marshal(g)
		if _, err := srv.Invoke("save_governance", raw); err != nil {
			t.Fatal(err)
		}
	}

	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	buf := make([]byte, 256)

	// 1. drop
	applyRule(core.FaultDrop, 0)
	_, _ = conn.Write(InfoRequestBytes())
	_ = conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	if n, rerr := conn.Read(buf); n > 0 || rerr == nil {
		t.Fatalf("expected drop timeout, got n=%d err=%v", n, rerr)
	}

	// 2. truncate
	applyRule(core.FaultTruncate, 0)
	_, _ = conn.Write(InfoRequestBytes())
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	if n, rerr := conn.Read(buf); rerr != nil || n != 53 {
		t.Fatalf("expected truncated 53-byte reply, got n=%d err=%v", n, rerr)
	}

	// 3. delay
	applyRule(core.FaultDelay, 120)
	start := time.Now()
	_, _ = conn.Write(InfoRequestBytes())
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	if n, rerr := conn.Read(buf); rerr != nil || n != 106 {
		t.Fatalf("expected delayed 106-byte reply, got n=%d err=%v", n, rerr)
	}
	if time.Since(start) < 100*time.Millisecond {
		t.Fatalf("delay fault returned too fast: %v", time.Since(start))
	}

	// 4. disconnect
	applyRule(core.FaultDisconnect, 0)
	_, _ = conn.Write(InfoRequestBytes())
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	if n, rerr := conn.Read(buf); n > 0 || rerr == nil {
		t.Fatalf("expected disconnect EOF, got n=%d err=%v", n, rerr)
	}
}

func TestBilingualErrorAndFields(t *testing.T) {
	defer core.SetLanguage(core.LangZhCN)
	core.SetLanguage(core.LangEnUS)
	fields := DescribeInfoRequestFields(InfoRequestBytes())
	if !strings.Contains(fields[0].Value, "verified") {
		t.Fatalf("expected English field description, got %q", fields[0].Value)
	}
	if _, err := ParseHeaderHex("01"); err == nil || !strings.Contains(err.Error(), "must be 11 bytes") {
		t.Fatalf("expected English error message, got %v", err)
	}
	core.SetLanguage(core.LangZhCN)
	fieldsZh := DescribeInfoRequestFields(InfoRequestBytes())
	if !strings.Contains(fieldsZh[0].Value, "已核实") {
		t.Fatalf("expected Chinese field description, got %q", fieldsZh[0].Value)
	}
}
