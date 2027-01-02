package all_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"protosim/core"
	_ "protosim/protocols/all"
)

func hasDisconnectLog(logs []core.FrameLog) bool {
	for _, l := range logs {
		if l.Direction != core.DirSYS {
			continue
		}
		fcUp := strings.ToUpper(l.FC)
		if strings.Contains(fcUp, "DISC") || strings.Contains(l.Summary, "断开") {
			return true
		}
	}
	return false
}

func hasReconnectOKLog(logs []core.FrameLog) bool {
	for _, l := range logs {
		if l.Direction != core.DirSYS {
			continue
		}
		fcUp := strings.ToUpper(l.FC)
		if (strings.Contains(fcUp, "RECONN") || strings.Contains(l.Summary, "重连") || strings.Contains(l.Summary, "重新连接") || strings.Contains(l.Summary, "重新关联")) && !l.IsError {
			return true
		}
	}
	return false
}

// TestAllTCPClientsIdleDisconnectAndReconnect verifies that every primary TCP
// protocol client detects server shutdown while completely idle (no requests
// sent after connect), logs a SYS disconnect event, and automatically
// reconnects when the server comes back on the same port.
func TestAllTCPClientsIdleDisconnectAndReconnect(t *testing.T) {
	ids := []string{
		"modbus-tcp", "mms", "iec104", "ftp", "dnp3", "telnet", "s7", "mqtt", "http", "opcua",
		"enip", "ethercat", "oracle", "dlms-cosem", "hart-ip", "secs-gem", "sparkplug-b", "hj212", "ocpp",
		"amqp", "fins", "mc", "coap", "sip", "snmp", "trdp",
		"jtt808", "gbt32960", "ykc", "dlt698", "qgdw1376", "qgdw273", "sl651", "szy206", "gbt26875", "ipsec",
		"socks5", "ldap", "xmpp", "http2", "nfs", "syslog", "vnc", "iccp", "rtmp", "rtsp", "rdp", "beckhoff-ads", "onvif", "moxa-nport", "s7-plus", "pcworx", "proconos", "crimson-v3", "smtp", "pop3", "imap", "sqlserver", "h323", "iec103",
		"dns", "redis", "memcached", "stomp", "mbus",
		"rdns", "c37118", "doip", "someip",
		"jtt1078", "jtt809", "postgresql", "mysql", "kafka", "smb",
		"nats", "nmea", "dali2", "zeromq",
		"iec102", "vda5050", "netflow", "diameter", "mongodb", "gbt28181",
	}

	for _, id := range ids {
		t.Run(id, func(t *testing.T) {
			f, ok := core.Lookup(id)
			if !ok {
				t.Fatalf("protocol %q not registered", id)
			}
			port := freeTCPPort(t)
			srvDir := t.TempDir()
			scfg := map[string]any{"host": "127.0.0.1", "port": port, "transport": "tcp"}
			ccfg := map[string]any{"host": "127.0.0.1", "port": port, "transport": "tcp", "autoReconnect": true, "reconnectIntervalMs": 500}
			switch id {
			case "oracle":
				scfg["enableTls"] = false
				scfg["tlsPort"] = 0
			case "enip":
				scfg["ioPort"] = 0
			case "ftp":
				scfg["rootDir"] = srvDir
				scfg["allowAnonymous"] = true
				ccfg["username"] = "anonymous"
				ccfg["password"] = "a@b"
			case "snmp":
				ccfg["trapPort"] = -1
			case "h323":
				scfg["rasPort"] = 0
				ccfg["rasPort"] = 0
				scfg["enableRtp"] = false
				ccfg["enableRtp"] = false
			case "moxa-nport":
				cp := freeTCPPort(t)
				scfg["cmdPort"] = cp
				ccfg["cmdPort"] = cp
			case "trdp":
				pdPort := freeUDPPort(t)
				scfg["pdPort"] = pdPort
				scfg["mdPort"] = port
				ccfg["pdPort"] = pdPort
				ccfg["mdPort"] = port
				ccfg["mdTransport"] = "tcp"
			case "netflow":
				ccfg["format"] = "ipfix"
			}
			sraw, _ := json.Marshal(scfg)
			craw, _ := json.Marshal(ccfg)

			sh1 := &captureHost{dir: srvDir}
			srv1, err := f.New(core.RoleServer, sh1)
			if err != nil {
				t.Fatalf("new srv1: %v", err)
			}
			if err := srv1.Start(sraw); err != nil {
				t.Fatalf("start srv1: %v", err)
			}

			ch := &captureHost{dir: t.TempDir()}
			cli, err := f.New(core.RoleClient, ch)
			if err != nil {
				_ = srv1.Stop()
				t.Fatalf("new cli: %v", err)
			}
			if err := cli.Start(craw); err != nil {
				_ = srv1.Stop()
				t.Fatalf("start cli: %v", err)
			}
			defer func() { _ = cli.Stop() }()

			// Wait briefly for initial session settle, then stop server while client is idle.
			time.Sleep(120 * time.Millisecond)
			mustStopWithin(t, id+"-srv1", srv1.Stop)

			deadline := time.Now().Add(2500 * time.Millisecond)
			for time.Now().Before(deadline) {
				if hasDisconnectLog(ch.snapshot()) {
					break
				}
				time.Sleep(30 * time.Millisecond)
			}
			if !hasDisconnectLog(ch.snapshot()) {
				t.Fatalf("%s client did NOT emit DISCONNECT SYS log when server stopped while idle! logs=%+v", id, ch.snapshot())
			}

			// Restart server on the same port and confirm auto-reconnect.
			sh2 := &captureHost{dir: srvDir}
			srv2, err := f.New(core.RoleServer, sh2)
			if err != nil {
				t.Fatalf("new srv2: %v", err)
			}
			if err := srv2.Start(sraw); err != nil {
				t.Fatalf("start srv2: %v", err)
			}
			defer func() { _ = srv2.Stop() }()

			deadline = time.Now().Add(5 * time.Second)
			for time.Now().Before(deadline) {
				if hasReconnectOKLog(ch.snapshot()) {
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
			if !hasReconnectOKLog(ch.snapshot()) {
				t.Fatalf("%s client did NOT emit RECONNECT success log after server restarted! logs=%+v", id, ch.snapshot())
			}
		})
	}
}
