package sparkplugb

import (
	"crypto/tls"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSparkplugBExtensions(t *testing.T) {
	// 1. Verify DataSet / PropertySet / Template encoding produce non-empty protobuf payloads
	ds := EncodeDataSet(DataSet{
		Columns: []string{"temp", "ok", "label"},
		Types:   []uint32{TypeFloat, TypeBoolean, TypeString},
		Rows:    [][]string{{"25.5", "true", "run"}, {"30.1", "false", "stop"}},
	})
	if len(ds) < 20 {
		t.Fatalf("EncodeDataSet too short: %d", len(ds))
	}
	ps := EncodePropertySet(map[string]string{"unit": "degC", "engHigh": "100"})
	if len(ps) < 10 {
		t.Fatalf("EncodePropertySet too short: %d", len(ps))
	}
	tpl := EncodeTemplate("1.0", "MotorRef", false, []Metric{{Name: "RPM", DataType: TypeInt32, Value: "1500"}})
	if len(tpl) < 10 {
		t.Fatalf("EncodeTemplate too short: %d", len(tpl))
	}

	// 2. Verify MQTTS TLS listener accepts TLS 1.2+ MQTT CONNECT
	srv := NewServer(nil)
	cfg := DefaultServerConfig()
	cfg.Host = "127.0.0.1"
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Port = ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	if err := srv.Start(cfg); err != nil {
		t.Fatal(err)
	}
	tlsLn, err := srv.ListenTLS("127.0.0.1:0")
	if err != nil {
		_ = srv.Stop()
		t.Fatal(err)
	}

	tconn, err := tls.Dial("tcp", tlsLn.Addr().String(), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		_ = srv.Stop()
		t.Fatalf("tls dial: %v", err)
	}
	var body []byte
	body = putMQTTString(body, "MQTT")
	body = append(body, 0x04, 0x02, 0x00, 60)
	body = putMQTTString(body, "tls-test")
	if _, err := tconn.Write(encodeMQTTPacket(mqttCONNECT, body)); err != nil {
		_ = tconn.Close()
		_ = srv.Stop()
		t.Fatal(err)
	}
	if hdr, _, err := readMQTTPacket(tconn); err != nil || hdr != mqttCONNACK {
		_ = tconn.Close()
		_ = srv.Stop()
		t.Fatalf("MQTTS CONNACK failed: hdr=%x err=%v", hdr, err)
	}
	_ = tconn.Close()

	// 3. Verify NDEATH is published on Server.Stop() with matching bdSeq
	cli := NewClient(nil)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = cfg.Port
	if err := cli.Start(ccfg); err != nil {
		_ = srv.Stop()
		t.Fatal(err)
	}
	// Wait for auto NBIRTH
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		found := false
		for _, m := range cli.ListMessages() {
			if m.MsgType == "NBIRTH" {
				found = true
				break
			}
		}
		if found {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	wantBD := strconv.FormatUint(srv.bdSeq.Load(), 10)
	if err := srv.Stop(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	_ = cli.Stop()

	gotNDeath := false
	for _, m := range cli.ListMessages() {
		if m.MsgType == "NDEATH" && strings.Contains(m.Topic, cfg.EdgeNodeID) {
			for _, mt := range m.Metrics {
				if mt.Name == "bdSeq" && mt.Value == wantBD {
					gotNDeath = true
				}
			}
		}
	}
	if !gotNDeath {
		t.Fatalf("expected NDEATH with bdSeq=%s, got messages=%+v", wantBD, cli.ListMessages())
	}
}
