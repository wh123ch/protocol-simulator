package all_test

import (
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"protosim/core"
	_ "protosim/protocols/all"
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

func mustStopWithin(t *testing.T, label string, stopFn func() error) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- stopFn() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("%s Stop() error: %v", label, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("%s Stop() HUNG (>2s) while client connection remained open!", label)
	}
}

func hasSysEvent(logs []core.FrameLog, kind string) bool {
	for _, l := range logs {
		if l.Direction != core.DirSYS {
			continue
		}
		fcUp := strings.ToUpper(l.FC)
		if strings.Contains(fcUp, kind) {
			return true
		}
		switch kind {
		case "START":
			if strings.Contains(l.Summary, "启动") || strings.Contains(l.Summary, "监听") {
				return true
			}
		case "STOP":
			if strings.Contains(l.Summary, "停止") {
				return true
			}
		case "CONNECT":
			if strings.Contains(l.Summary, "已连接") || strings.Contains(l.Summary, "接入") || strings.Contains(l.Summary, "建立") {
				return true
			}
		case "DISCONNECT":
			if strings.Contains(l.Summary, "断开") || strings.Contains(l.Summary, "关闭") {
				return true
			}
		}
	}
	return false
}

func hasDir(logs []core.FrameLog, dir core.Direction) bool {
	for _, l := range logs {
		if l.Direction == dir {
			return true
		}
	}
	return false
}

func TestTCPServersStopPromptlyAndLogLifecycle(t *testing.T) {
	ids := []string{
		"modbus-tcp", "amqp", "dlms-cosem", "fins", "mc",
		"hj212", "ocpp", "sparkplug-b", "hart-ip", "secs-gem",
		"enip", "ethercat", "opcua", "oracle", "ftp", "dnp3", "telnet", "s7", "mqtt", "iec104", "mms",
		"coap", "sip", "snmp",
		"jtt808", "gbt32960", "ykc", "dlt698", "qgdw1376", "qgdw273", "sl651", "szy206", "gbt26875", "ipsec",
		"socks5", "ldap", "xmpp", "http2", "nfs", "syslog", "vnc", "iccp", "rtmp", "rtsp", "rdp", "beckhoff-ads", "onvif", "moxa-nport", "s7-plus", "pcworx", "proconos", "crimson-v3", "smtp", "pop3", "imap", "sqlserver", "h323", "iec103",
		"dns", "redis", "memcached", "stomp", "mbus",
		"rdns", "c37118", "doip", "someip",
		"jtt1078", "jtt809", "postgresql", "mysql", "kafka", "smb",
		"nats", "nmea", "dali2", "zeromq",
		"iec102", "vda5050", "netflow", "diameter", "mongodb", "gbt28181",
	}
	for _, id := range ids {
		f, ok := core.Lookup(id)
		if !ok {
			t.Fatalf("protocol %q not registered", id)
		}
		t.Run(id, func(t *testing.T) {
			port := freeTCPPort(t)
			sh := &captureHost{dir: t.TempDir()}
			srv, err := f.New(core.RoleServer, sh)
			if err != nil {
				t.Fatalf("new server: %v", err)
			}
			cfg := map[string]any{"host": "127.0.0.1", "port": port, "transport": "tcp", "mode": "tcp", "enableTcp": true}
			if id == "oracle" {
				cfg["tlsPort"] = 0
			}
			if id == "enip" {
				cfg["ioPort"] = 0
			}
			raw, _ := json.Marshal(cfg)
			if err := srv.Start(raw); err != nil {
				t.Fatalf("start server on %d: %v", port, err)
			}
			var closeClient func()
			if id == "ocpp" {
				url := fmt.Sprintf("ws://127.0.0.1:%d/ocpp/CP-AUDIT", port)
				d := websocket.Dialer{Subprotocols: []string{"ocpp1.6"}, HandshakeTimeout: time.Second}
				ws, _, err := d.Dial(url, nil)
				if err != nil {
					_ = srv.Stop()
					t.Fatalf("dial ws: %v", err)
				}
				closeClient = func() { _ = ws.Close() }
			} else {
				conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
				if err != nil {
					_ = srv.Stop()
					t.Fatalf("dial raw TCP: %v", err)
				}
				closeClient = func() { _ = conn.Close() }
			}
			defer closeClient()
			time.Sleep(100 * time.Millisecond)

			mustStopWithin(t, id, srv.Stop)
			time.Sleep(30 * time.Millisecond)

			logs := sh.snapshot()
			for _, kind := range []string{"START", "CONNECT", "DISCONNECT", "STOP"} {
				if !hasSysEvent(logs, kind) {
					t.Errorf("%s server missing SYS %s log; got=%+v", id, kind, logs)
				}
			}
		})
	}
}

func TestTRDPMDTCPStopPromptlyAndLogLifecycle(t *testing.T) {
	f, ok := core.Lookup("trdp")
	if !ok {
		t.Fatal("trdp not registered")
	}
	pdPort := freeTCPPort(t)
	mdPort := freeTCPPort(t)
	sh := &captureHost{dir: t.TempDir()}
	srv, err := f.New(core.RoleServer, sh)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "pdPort": pdPort, "mdPort": mdPort})
	if err := srv.Start(raw); err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", mdPort), time.Second)
	if err != nil {
		_ = srv.Stop()
		t.Fatal(err)
	}
	defer conn.Close()
	time.Sleep(100 * time.Millisecond)
	mustStopWithin(t, "trdp", srv.Stop)
	logs := sh.snapshot()
	for _, kind := range []string{"START", "CONNECT", "DISCONNECT", "STOP"} {
		if !hasSysEvent(logs, kind) {
			t.Errorf("trdp server missing SYS %s log; got=%+v", kind, logs)
		}
	}
}

func TestKeyClientsLogTXRXAndSYS(t *testing.T) {
	cases := []struct {
		id     string
		invoke []struct {
			method string
			params map[string]any
		}
	}{
		{"amqp", []struct {
			method string
			params map[string]any
		}{
			{"setup_consume", map[string]any{"exchange": "ex1", "queue": "q1", "routingKey": "rk1"}},
			{"publish", map[string]any{"exchange": "ex1", "routingKey": "rk1", "body": "hi"}},
		}},
		{"fins", []struct {
			method string
			params map[string]any
		}{
			{"model", nil},
			{"read", map[string]any{"area": "DM", "start": 0, "count": 2}},
		}},
		{"mc", []struct {
			method string
			params map[string]any
		}{
			{"model", nil},
			{"read_words", map[string]any{"device": "D", "start": 0, "count": 2}},
		}},
		{"mtconnect", []struct {
			method string
			params map[string]any
		}{
			{"fetch", map[string]any{"path": "/current"}},
		}},
		{"hj212", []struct {
			method string
			params map[string]any
		}{
			{"send", map[string]any{"cn": "2011", "cp": "DataTime=20261221220000;a21026-Rtd=1.2", "needAck": true}},
		}},
		{"sparkplug-b", []struct {
			method string
			params map[string]any
		}{
			{"rebirth", nil},
		}},
		{"dlms-cosem", []struct {
			method string
			params map[string]any
		}{
			{"get", map[string]any{"classId": 8, "obis": "0.0.1.0.0.255", "attr": 2}},
		}},
		{"hart-ip", []struct {
			method string
			params map[string]any
		}{
			{"command", map[string]any{"cmd": 0}},
		}},
		{"secs-gem", []struct {
			method string
			params map[string]any
		}{
			{"linktest", nil},
		}},
		{"ocpp", []struct {
			method string
			params map[string]any
		}{
			{"call", map[string]any{"action": "Heartbeat", "payload": map[string]any{}}},
		}},
		{"oracle", []struct {
			method string
			params map[string]any
		}{
			{"query", map[string]any{"sql": "SELECT 1 FROM DUAL"}},
		}},
		{"jtt808", []struct {
			method string
			params map[string]any
		}{
			{"register", map[string]any{}},
		}},
		{"gbt32960", []struct {
			method string
			params map[string]any
		}{
			{"login", map[string]any{}},
		}},
		{"ykc", []struct {
			method string
			params map[string]any
		}{
			{"login", map[string]any{}},
		}},
		{"dlt698", []struct {
			method string
			params map[string]any
		}{
			{"get_oad", map[string]any{"oad": "00100200"}},
		}},
		{"qgdw1376", []struct {
			method string
			params map[string]any
		}{
			{"send_afn", map[string]any{"afn": 12}},
		}},
		{"qgdw273", []struct {
			method string
			params map[string]any
		}{
			{"test_fr", nil},
			{"general_interrogation", map[string]any{"devAddr": 1, "scn": 1}},
		}},
		{"sl651", []struct {
			method string
			params map[string]any
		}{
			{"send_fc", map[string]any{"fc": 55}},
		}},
		{"szy206", []struct {
			method string
			params map[string]any
		}{
			{"send_afn", map[string]any{"afn": 176}},
		}},
		{"gbt26875", []struct {
			method string
			params map[string]any
		}{
			{"send_alarm", map[string]any{}},
		}},
		{"ipsec", nil},
	}
	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			f, ok := core.Lookup(tc.id)
			if !ok {
				t.Fatalf("%s not registered", tc.id)
			}
			port := freeTCPPort(t)
			sh := &captureHost{dir: t.TempDir()}
			ch := &captureHost{dir: t.TempDir()}
			srv, _ := f.New(core.RoleServer, sh)
			cli, _ := f.New(core.RoleClient, ch)
			scfg := map[string]any{"host": "127.0.0.1", "port": port, "transport": "tcp", "mode": "tcp"}
			if tc.id == "oracle" {
				scfg["tlsPort"] = 0
			}
			sraw, _ := json.Marshal(scfg)
			if err := srv.Start(sraw); err != nil {
				t.Fatalf("start srv: %v", err)
			}
			craw, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "port": port, "transport": "tcp", "mode": "tcp"})
			if err := cli.Start(craw); err != nil {
				_ = srv.Stop()
				t.Fatalf("start cli: %v", err)
			}
			for _, inv := range tc.invoke {
				var p json.RawMessage
				if inv.params != nil {
					p, _ = json.Marshal(inv.params)
				}
				_, _ = cli.Invoke(inv.method, p)
			}
			time.Sleep(150 * time.Millisecond)
			_ = cli.Stop()
			mustStopWithin(t, tc.id, srv.Stop)

			slogs, clogs := sh.snapshot(), ch.snapshot()
			if !hasDir(slogs, core.DirTX) || !hasDir(slogs, core.DirRX) {
				t.Errorf("%s server missing TX or RX (TX=%v RX=%v)", tc.id, hasDir(slogs, core.DirTX), hasDir(slogs, core.DirRX))
			}
			if !hasDir(clogs, core.DirTX) || !hasDir(clogs, core.DirRX) {
				t.Errorf("%s client missing TX or RX (TX=%v RX=%v)", tc.id, hasDir(clogs, core.DirTX), hasDir(clogs, core.DirRX))
			}
			if !hasSysEvent(clogs, "STOP") {
				t.Errorf("%s client missing SYS STOP log", tc.id)
			}
			if tc.id != "mtconnect" && !hasSysEvent(clogs, "CONNECT") {
				t.Errorf("%s client missing SYS CONNECT log", tc.id)
			}
		})
	}
}
