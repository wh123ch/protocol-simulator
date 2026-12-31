package all_test

import (
	"encoding/json"
	"fmt"
	"net"
	"testing"
	"time"

	"protosim/core"
	_ "protosim/protocols/all"
)

func freeUDPPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func assertAllTXRXHaveFields(t *testing.T, label string, logs []core.FrameLog, requireBoth bool) {
	t.Helper()
	var txCount, rxCount, emptyCount int
	for i, l := range logs {
		if l.Direction != core.DirTX && l.Direction != core.DirRX {
			continue
		}
		if l.Direction == core.DirTX {
			txCount++
		} else {
			rxCount++
		}
		if len(l.Fields) == 0 {
			emptyCount++
			t.Errorf("%s log[%d] %s fc=%q summary=%q has EMPTY Fields (rawHex=%q)", label, i, l.Direction, l.FC, l.Summary, l.RawHex)
			continue
		}
		for j, f := range l.Fields {
			if f.Name == "" {
				t.Errorf("%s log[%d] %s fc=%q field[%d] has empty Name (%+v)", label, i, l.Direction, l.FC, j, f)
			}
		}
	}
	if txCount == 0 && rxCount == 0 {
		t.Errorf("%s emitted 0 TX/RX logs", label)
		return
	}
	if requireBoth && (txCount == 0 || rxCount == 0) {
		t.Errorf("%s expected both TX and RX logs, got TX=%d RX=%d", label, txCount, rxCount)
	}
	if emptyCount == 0 {
		t.Logf("%s OK: TX=%d RX=%d (all have Fields)", label, txCount, rxCount)
	}
}

func TestAll40NetworkProtocolsTXRXHaveFields(t *testing.T) {
	// 注：dhcp 严格遵循 RFC 2131 固定广播 255.255.255.255:67 与回复端口 68，
	// 无法在 127.0.0.1 随机临时端口上做回环测试；其 TX/RX Fields 审计见 protocols/dhcp/dhcp_test.go。
	type invokeStep struct {
		method string
		params map[string]any
	}
	type protoCase struct {
		id       string
		udp      bool
		simplex  bool
		extraSrv func(port int, dir string) map[string]any
		extraCli func(port int) map[string]any
		steps    []invokeStep
	}

	cases := []protoCase{
		{
			id: "modbus-tcp",
			steps: []invokeStep{
				{"send_request", map[string]any{"unitId": 1, "fc": 3, "address": 0, "quantity": 2}},
				{"send_request", map[string]any{"unitId": 1, "fc": 43, "meiType": 14, "readDeviceIdCode": 1, "objectId": 0}},
			},
		},
		{
			id: "mms",
			steps: []invokeStep{
				{"identify", nil},
			},
		},
		{
			id: "iec104",
			steps: []invokeStep{
				{"test_fr", nil},
				{"general_interrogation", map[string]any{"ca": 1, "qoi": 20}},
			},
		},
		{
			id:    "ftp",
			steps: []invokeStep{{"list", map[string]any{"path": "/"}}},
			extraSrv: func(port int, dir string) map[string]any {
				return map[string]any{"rootDir": dir, "allowAnonymous": true}
			},
			extraCli: func(port int) map[string]any {
				return map[string]any{"username": "anonymous", "password": "a@b", "passiveMode": "pasv"}
			},
		},
		{
			id: "dnp3",
			steps: []invokeStep{
				{"link_status", nil},
				{"read_integrity", nil},
			},
		},
		{
			id: "telnet",
			steps: []invokeStep{
				{"send_line", map[string]any{"line": "help"}},
				{"send_naws", map[string]any{"cols": 100, "rows": 30}},
			},
		},
		{
			id: "s7",
			steps: []invokeStep{
				{"read_var", map[string]any{"address": "DB1.DBW0", "count": 1, "dataType": "UINT"}},
			},
		},
		{
			id: "mqtt",
			steps: []invokeStep{
				{"subscribe", map[string]any{"filter": "test/#", "qos": 0}},
				{"publish", map[string]any{"topic": "test/a", "payload": "hello", "qos": 1}},
			},
		},
		{
			id: "http",
			steps: []invokeStep{
				{"send_request", map[string]any{"method": "GET", "path": "/"}},
			},
		},
		{
			id: "opcua",
			steps: []invokeStep{
				{"browse", map[string]any{"nodeId": "i=85", "maxRefs": 20}},
				{"read", map[string]any{"nodeId": "i=2258", "attrId": 13}},
			},
		},
		{
			id: "enip",
			extraSrv: func(port int, dir string) map[string]any {
				return map[string]any{"transport": "both", "ioPort": 0}
			},
			extraCli: func(port int) map[string]any {
				return map[string]any{"transport": "tcp"}
			},
			steps: []invokeStep{
				{"udp_discover", map[string]any{"command": "list_identity", "host": "127.0.0.1", "port": 0, "timeoutMs": 500}},
			},
		},
		{
			id:  "coap",
			udp: true,
			extraSrv: func(port int, dir string) map[string]any {
				return map[string]any{"transport": "udp"}
			},
			extraCli: func(port int) map[string]any {
				return map[string]any{"transport": "udp"}
			},
			steps: []invokeStep{
				{"request", map[string]any{"method": "GET", "path": "/.well-known/core", "confirmable": true}},
			},
		},
		{
			id:  "dds",
			udp: true,
			extraSrv: func(port int, dir string) map[string]any {
				return map[string]any{"host": "127.0.0.1", "port": port, "transport": "udp", "enableMulticast": false}
			},
			extraCli: func(port int) map[string]any {
				return map[string]any{"host": "127.0.0.1", "port": port, "transport": "udp", "defaultTopic": "sensors/temperature"}
			},
			steps: []invokeStep{
				{"announce_spdp", nil},
				{"publish_sample", map[string]any{"topic": "sensors/temperature", "payload": `{"val":25.0}`}},
			},
		},
		{
			id:  "profinet-io",
			udp: true,
			extraSrv: func(port int, dir string) map[string]any {
				return map[string]any{"host": "127.0.0.1", "rpcPort": port, "rtPort": 0}
			},
			extraCli: func(port int) map[string]any {
				return map[string]any{"host": "127.0.0.1", "rpcPort": port, "rtPort": 0}
			},
			steps: []invokeStep{
				{"read_record", map[string]any{"api": 0, "slot": 0, "subslot": 1, "index": 0xAFF0, "implicit": true}},
			},
		},
		{
			id:  "ethercat",
			udp: true,
			extraSrv: func(port int, dir string) map[string]any {
				return map[string]any{"host": "127.0.0.1", "port": port, "transport": "udp"}
			},
			extraCli: func(port int) map[string]any {
				return map[string]any{"host": "127.0.0.1", "port": port, "transport": "udp"}
			},
			steps: []invokeStep{
				{"config_init", map[string]any{"targetState": 0x08}},
				{"sdo_read", map[string]any{"slaveIdx": 0, "index": 0x1008, "subIndex": 0}},
			},
		},
		{
			id:  "snmp",
			udp: true,
			extraSrv: func(port int, dir string) map[string]any {
				return map[string]any{"transport": "udp"}
			},
			extraCli: func(port int) map[string]any {
				return map[string]any{"transport": "udp", "version": "v2c", "community": "public"}
			},
			steps: []invokeStep{
				{"op", map[string]any{"op": "get", "oid": "1.3.6.1.2.1.1.1.0"}},
			},
		},
		{
			id:  "sip",
			udp: true,
			extraSrv: func(port int, dir string) map[string]any {
				return map[string]any{"transport": "udp"}
			},
			extraCli: func(port int) map[string]any {
				return map[string]any{"transport": "udp"}
			},
			steps: []invokeStep{
				{"options", map[string]any{"target": "sip:127.0.0.1"}},
			},
		},
		{
			id:  "trdp",
			udp: true,
			extraSrv: func(port int, dir string) map[string]any {
				mdPort := freeTCPPort(t)
				return map[string]any{"host": "127.0.0.1", "pdPort": port, "mdPort": mdPort, "transport": "udp"}
			},
			extraCli: func(port int) map[string]any {
				return map[string]any{"host": "127.0.0.1", "pdPort": port, "mdPort": port, "transport": "udp"}
			},
			steps: []invokeStep{
				{"pd_request", map[string]any{"comId": 1001, "replyComId": 1001}},
			},
		},
		{
			id: "oracle",
			extraSrv: func(port int, dir string) map[string]any {
				return map[string]any{"tlsPort": 0}
			},
			steps: []invokeStep{
				{"query", map[string]any{"sql": "SELECT 1 FROM DUAL"}},
			},
		},
		{
			id:  "bacnet-ip",
			udp: true,
			extraSrv: func(port int, dir string) map[string]any {
				return map[string]any{"host": "127.0.0.1", "port": port}
			},
			extraCli: func(port int) map[string]any {
				return map[string]any{"host": "127.0.0.1", "port": port, "localPort": 0}
			},
			steps: []invokeStep{
				{"who_is", map[string]any{"lowLimit": 0, "highLimit": 4194303}},
			},
		},
		{
			id:  "knxnet-ip",
			udp: true,
			extraSrv: func(port int, dir string) map[string]any {
				return map[string]any{"host": "127.0.0.1", "port": port, "transport": "udp"}
			},
			extraCli: func(port int) map[string]any {
				return map[string]any{"host": "127.0.0.1", "port": port, "localPort": 0, "transport": "udp"}
			},
			steps: []invokeStep{
				{"search", nil},
			},
		},
		{
			id:    "dlms-cosem",
			steps: []invokeStep{{"get", map[string]any{"classId": 8, "obis": "0.0.1.0.0.255", "attr": 2}}},
		},
		{
			id:    "hart-ip",
			steps: []invokeStep{{"command", map[string]any{"cmd": 0}}},
		},
		{
			id:    "secs-gem",
			steps: []invokeStep{{"linktest", nil}},
		},
		{
			id:    "sparkplug-b",
			steps: []invokeStep{{"rebirth", nil}},
		},
		{
			id:    "mtconnect",
			steps: []invokeStep{{"fetch", map[string]any{"path": "/current"}}},
		},
		{
			id:    "hj212",
			steps: []invokeStep{{"send", map[string]any{"cn": "2011", "cp": "DataTime=20261221220000;a21026-Rtd=1.2", "needAck": true}}},
		},
		{
			id:    "ocpp",
			steps: []invokeStep{{"call", map[string]any{"action": "Heartbeat", "payload": map[string]any{}}}},
		},
		{
			id: "amqp",
			steps: []invokeStep{
				{"setup_consume", map[string]any{"exchange": "ex1", "queue": "q1", "routingKey": "rk1"}},
				{"publish", map[string]any{"exchange": "ex1", "routingKey": "rk1", "body": "hi"}},
			},
		},
		{
			id: "fins",
			steps: []invokeStep{
				{"model", nil},
				{"read", map[string]any{"area": "DM", "start": 0, "count": 2}},
			},
		},
		{
			id: "mc",
			steps: []invokeStep{
				{"model", nil},
				{"read_words", map[string]any{"device": "D", "start": 0, "count": 2}},
			},
		},
		{
			id:    "jtt808",
			steps: []invokeStep{{"register", map[string]any{}}},
		},
		{
			id:    "gbt32960",
			steps: []invokeStep{{"login", map[string]any{}}},
		},
		{
			id:    "ykc",
			steps: []invokeStep{{"login", map[string]any{}}},
		},
		{
			id:    "dlt698",
			steps: []invokeStep{{"get_oad", map[string]any{"oad": "00100200"}}},
		},
		{
			id:    "qgdw1376",
			steps: []invokeStep{{"send_afn", map[string]any{"afn": 12}}},
		},
		{
			id: "qgdw273",
			steps: []invokeStep{
				{"test_fr", nil},
				{"general_interrogation", map[string]any{"devAddr": 1, "scn": 1}},
			},
		},
		{
			id:    "sl651",
			steps: []invokeStep{{"send_fc", map[string]any{"fc": 55}}},
		},
		{
			id:    "szy206",
			steps: []invokeStep{{"send_afn", map[string]any{"afn": 176}}},
		},
		{
			id:    "gbt26875",
			steps: []invokeStep{{"send_alarm", map[string]any{}}},
		},
		{
			id: "ipsec",
		},
		{
			id:  "tftp",
			udp: true,
			extraSrv: func(port int, dir string) map[string]any {
				return map[string]any{"host": "127.0.0.1", "port": port, "transport": "udp", "rootDir": dir}
			},
			extraCli: func(port int) map[string]any {
				return map[string]any{"host": "127.0.0.1", "port": port, "transport": "udp", "timeoutSec": 1}
			},
			steps: []invokeStep{
				{"get", map[string]any{"remoteName": "README.txt", "mode": "octet"}},
			},
		},
		{
			id:  "radius",
			udp: true,
			extraSrv: func(port int, dir string) map[string]any {
				return map[string]any{"host": "127.0.0.1", "port": port, "transport": "udp", "acctPort": 0, "coaPort": 0}
			},
			extraCli: func(port int) map[string]any {
				return map[string]any{"host": "127.0.0.1", "port": port, "transport": "udp"}
			},
			steps: []invokeStep{
				{"auth_pap", map[string]any{"username": "alice", "password": "alicepass"}},
			},
		},
		{
			id: "socks5",
		},
		{
			id:  "ntp",
			udp: true,
			extraSrv: func(port int, dir string) map[string]any {
				return map[string]any{"host": "127.0.0.1", "port": port, "transport": "udp"}
			},
			extraCli: func(port int) map[string]any {
				return map[string]any{"host": "127.0.0.1", "port": port, "transport": "udp", "mode": 3}
			},
			steps: []invokeStep{
				{"query", nil},
			},
		},
		{
			id: "ldap",
			steps: []invokeStep{
				{"root_dse", nil},
			},
		},
		{
			id: "xmpp",
			steps: []invokeStep{
				{"ping", nil},
			},
		},
		{
			id: "http2",
			steps: []invokeStep{
				{"ping", nil},
				{"request", map[string]any{"method": "GET", "path": "/api/status"}},
			},
		},
		{
			id: "nfs",
			steps: []invokeStep{
				{"null_ping", nil},
			},
		},
		{
			id:  "quic",
			udp: true,
			extraSrv: func(port int, dir string) map[string]any {
				return map[string]any{"host": "127.0.0.1", "port": port, "transport": "udp"}
			},
			extraCli: func(port int) map[string]any {
				return map[string]any{"host": "127.0.0.1", "port": port, "transport": "udp"}
			},
			steps: []invokeStep{
				{"ping", nil},
			},
		},
		{
			id:      "syslog",
			simplex: true,
			extraSrv: func(port int, dir string) map[string]any {
				return map[string]any{"host": "127.0.0.1", "port": port, "transport": "tcp"}
			},
			extraCli: func(port int) map[string]any {
				return map[string]any{"host": "127.0.0.1", "port": port, "transport": "tcp"}
			},
			steps: []invokeStep{
				{"send_message", map[string]any{"format": "rfc5424", "facility": 16, "severity": 6, "appName": "protosim", "message": "audit test"}},
			},
		},
		{
			id: "vnc",
			steps: []invokeStep{
				{"send_key_tap", map[string]any{"keysym": 0x41}},
			},
		},
		{
			id: "iccp",
			steps: []invokeStep{
				{"identify", nil},
			},
		},
		{
			id: "rtmp",
			steps: []invokeStep{
				{"send_ping", nil},
			},
		},
		{
			id: "rtsp",
			steps: []invokeStep{
				{"get_parameter", map[string]any{"body": "packets_received\r\nfps\r\n"}},
				{"pause", nil},
				{"play", map[string]any{"range": "npt=0-"}},
			},
		},
		{
			id: "rdp",
			steps: []invokeStep{
				{"send_key_tap", map[string]any{"keyCode": 0x1E, "useFastPath": true}},
			},
		},
		{
			id: "beckhoff-ads",
			steps: []invokeStep{
				{"read_device_info", nil},
				{"read_state", nil},
				{"read_symbol", map[string]any{"name": "MAIN.fTemp", "dataType": "REAL", "size": 4}},
				{"write_symbol", map[string]any{"name": "MAIN.fTemp", "dataType": "REAL", "value": "26.5", "size": 4}},
				{"read_address", map[string]any{"indexGroup": 0x4020, "indexOffset": 8, "length": 4, "dataType": "REAL"}},
				{"add_notification", map[string]any{"mode": "symbol", "symbol": "MAIN.nCounter", "dataType": "DINT", "length": 4, "transMode": 4, "cycleMs": 100}},
			},
		},
		{
			id: "onvif",
			steps: []invokeStep{
				{"get_system_date_time", nil},
				{"get_device_info", nil},
				{"get_profiles", nil},
				{"get_stream_uri", map[string]any{"profileToken": "Profile_1"}},
				{"fetch_snapshot", map[string]any{"profileToken": "Profile_1"}},
				{"ptz_get_status", map[string]any{"profileToken": "Profile_1"}},
				{"create_pull_point", nil},
				{"pull_messages", map[string]any{"timeout": "PT1S", "limit": 5}},
			},
		},
		{
			id: "moxa-nport",
			steps: []invokeStep{
				{"query_lstatus", nil},
				{"set_linectrl", map[string]any{"dtr": true, "rts": false}},
				{"send_polling", nil},
				{"send_data", map[string]any{"data": "PING", "format": "text"}},
			},
		},
		{
			id: "s7-plus",
			steps: []invokeStep{
				{"explore", map[string]any{"area": "0x00000003"}},
				{"get_multi_variables", map[string]any{"items": []map[string]any{{"name": "DB1.Temp", "area": "DB", "dbNumber": 1, "lid": 12}}}},
				{"set_multi_variables", map[string]any{"items": []map[string]any{{"name": "DB1.Temp", "area": "DB", "dbNumber": 1, "lid": 12, "dataType": "Real", "value": "50.5"}}}},
			},
		},
		{
			id: "pcworx",
			steps: []invokeStep{
				{"handshake_and_query", nil},
			},
		},
		{
			id: "proconos",
			steps: []invokeStep{
				{"query_info", nil},
			},
		},
		{
			id: "crimson-v3",
			steps: []invokeStep{
				{"probe_fingerprint", map[string]any{"shortConn": false}},
			},
		},
		{
			id: "smtp",
			steps: []invokeStep{
				{"noop", nil},
				{"send_raw", map[string]any{"cmd": "STARTTLS"}},
			},
		},
		{
			id: "pop3",
			steps: []invokeStep{
				{"capa", nil},
				{"noop", nil},
				{"send_raw", map[string]any{"cmd": "STLS"}},
			},
		},
		{
			id: "imap",
			steps: []invokeStep{
				{"capability", nil},
				{"noop", nil},
				{"send_raw", map[string]any{"cmd": "STARTTLS"}},
			},
		},
		{
			id: "sqlserver",
			steps: []invokeStep{
				{"query", map[string]any{"sql": "SELECT 1"}},
			},
		},
		{
			id: "h323",
			extraSrv: func(port int, dir string) map[string]any {
				return map[string]any{"host": "127.0.0.1", "port": port, "rasPort": 0, "enableRtp": false}
			},
			extraCli: func(port int) map[string]any {
				return map[string]any{"host": "127.0.0.1", "port": port, "rasPort": 0, "enableRtp": false}
			},
			steps: []invokeStep{
				{"make_call", map[string]any{"callingNumber": "1001", "calledNumber": "1002"}},
				{"hangup", nil},
			},
		},
		{
			id: "iec103",
			steps: []invokeStep{
				{"init_link", nil},
				{"general_interrogation", map[string]any{"scn": 1}},
				{"poll_class2", nil},
			},
		},
	}

	if len(cases) != 69 {
		t.Fatalf("expected 69 network protocol cases, got %d", len(cases))
	}

	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			f, ok := core.Lookup(tc.id)
			if !ok {
				t.Fatalf("protocol %q not registered", tc.id)
			}
			var port int
			if tc.udp {
				port = freeUDPPort(t)
			} else {
				port = freeTCPPort(t)
			}
			srvDir := t.TempDir()
			sh := &captureHost{dir: srvDir}
			ch := &captureHost{dir: t.TempDir()}
			srv, err := f.New(core.RoleServer, sh)
			if err != nil {
				t.Fatalf("new server: %v", err)
			}
			cli, err := f.New(core.RoleClient, ch)
			if err != nil {
				t.Fatalf("new client: %v", err)
			}

			scfg := map[string]any{"host": "127.0.0.1", "port": port, "transport": "tcp", "mode": "tcp"}
			if tc.extraSrv != nil {
				for k, v := range tc.extraSrv(port, srvDir) {
					scfg[k] = v
				}
			}
			sraw, _ := json.Marshal(scfg)
			if err := srv.Start(sraw); err != nil {
				t.Fatalf("start server: %v", err)
			}
			srvStopped := false
			defer func() {
				if !srvStopped {
					_ = srv.Stop()
				}
			}()

			ccfg := map[string]any{"host": "127.0.0.1", "port": port, "transport": "tcp", "mode": "tcp"}
			if tc.extraCli != nil {
				for k, v := range tc.extraCli(port) {
					ccfg[k] = v
				}
			}
			craw, _ := json.Marshal(ccfg)
			if err := cli.Start(craw); err != nil {
				t.Fatalf("start client: %v", err)
			}
			cliStopped := false
			defer func() {
				if !cliStopped {
					_ = cli.Stop()
				}
			}()

			for _, st := range tc.steps {
				params := st.params
				if tc.id == "enip" && st.method == "udp_discover" {
					params = map[string]any{"command": "list_identity", "host": "127.0.0.1", "port": port, "timeoutMs": 500}
				}
				var p json.RawMessage
				if params != nil {
					p, _ = json.Marshal(params)
				}
				if _, err := cli.Invoke(st.method, p); err != nil {
					t.Logf("%s invoke %s returned error (checking logs anyway): %v", tc.id, st.method, err)
				}
			}

			time.Sleep(150 * time.Millisecond)
			cliStopped = true
			_ = cli.Stop()
			srvStopped = true
			mustStopWithin(t, fmt.Sprintf("%s-fields-audit", tc.id), srv.Stop)

			assertAllTXRXHaveFields(t, tc.id+"/server", sh.snapshot(), !tc.simplex)
			assertAllTXRXHaveFields(t, tc.id+"/client", ch.snapshot(), !tc.simplex)
		})
	}
}
