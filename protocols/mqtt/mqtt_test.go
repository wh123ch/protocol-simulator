package mqtt

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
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

func TestMQTTCodecAndSpecValidation(t *testing.T) {
	// Reserved fixed-header flag enforcement [MQTT-2.2.2-2].
	if err := ValidateFixedFlags(PktSUBSCRIBE, 0x00); err == nil {
		t.Fatalf("expected SUBSCRIBE flags=0x00 rejected")
	}
	if err := ValidateFixedFlags(PktPUBREL, 0x00); err == nil {
		t.Fatalf("expected PUBREL flags=0x00 rejected")
	}
	if err := ValidateFixedFlags(PktPUBLISH, 0x06); err == nil {
		t.Fatalf("expected PUBLISH QoS=3 rejected")
	}

	// Wildcard and leading-$ exclusion [MQTT-4.7.2-1].
	if TopicMatches("#", "$SYS/broker/clients") {
		t.Fatalf("# must not match $SYS topic")
	}
	if TopicMatches("+/stats", "$SYS/stats") {
		t.Fatalf("+/stats must not match $SYS topic")
	}
	if !TopicMatches("$SYS/#", "$SYS/broker/clients") {
		t.Fatalf("$SYS/# must match $SYS/broker/clients")
	}
	if !TopicMatches("sport/tennis/player1/#", "sport/tennis/player1") {
		t.Fatalf("parent topic must match # wildcard")
	}
	if !TopicMatches("$share/g1/sensor/+/temp", "sensor/room1/temp") {
		t.Fatalf("shared subscription filter should match topic")
	}
	if err := ValidateTopicFilter("a/#/b", true, true); err == nil {
		t.Fatalf("mid-level # must be rejected")
	}
	if err := ValidateTopicName("a/+/b"); err == nil {
		t.Fatalf("wildcard in publish topic must be rejected")
	}
	// VarInt roundtrip.
	for _, n := range []uint32{0, 127, 128, 16383, 16384, 2097151, 268435455} {
		b := EncodeVarInt(n)
		got, used, err := DecodeVarInt(b)
		if err != nil || got != n || used != len(b) {
			t.Fatalf("VarInt(%d) got=%d used=%d err=%v", n, got, used, err)
		}
	}
}

func TestMQTTConfigAutoGenerateAndEmptyUsers(t *testing.T) {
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
	if err := os.WriteFile(p, []byte(`{"version":1,"server":{"host":"127.0.0.1","port":1883,"users":[]}}`), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	fc, err := loadServerFileConfig(p)
	if err != nil || len(fc.Server.Users) != 0 {
		t.Fatalf("expected empty users preserved, got %+v err=%v", fc.Server.Users, err)
	}
}

func TestMQTTBrokerV311V5QoSRetainWillShared(t *testing.T) {
	srv := NewServer(&testHost{})
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = 0
	if err := srv.Start(scfg); err != nil {
		t.Fatalf("start broker: %v", err)
	}
	defer func() { _ = srv.Stop() }()
	host, port := splitHostPort(t, srv.ListenAddr())

	// Client 1: v5.0 with Will message.
	c1 := NewClient(&testHost{})
	cfg1 := DefaultClientConfig()
	cfg1.Host = host
	cfg1.Port = port
	cfg1.ProtocolVersion = "5.0"
	cfg1.ClientID = "cli-v5-1"
	cfg1.WillEnabled = true
	cfg1.WillTopic = "status/cli1"
	cfg1.WillPayload = "offline"
	cfg1.WillQoS = 1
	cfg1.AutoReconnect = false
	if err := c1.Start(cfg1); err != nil {
		t.Fatalf("c1 start: %v", err)
	}

	// Client 2: v3.1.1 subscriber.
	c2 := NewClient(&testHost{})
	cfg2 := DefaultClientConfig()
	cfg2.Host = host
	cfg2.Port = port
	cfg2.ProtocolVersion = "3.1.1"
	cfg2.ClientID = "cli-v311-2"
	if err := c2.Start(cfg2); err != nil {
		t.Fatalf("c2 start: %v", err)
	}
	defer func() { _ = c2.Stop() }()

	if _, err := c2.Subscribe("sensor/+/temp", 2, false, false, 0); err != nil {
		t.Fatalf("c2 sub: %v", err)
	}
	if _, err := c2.Subscribe("status/#", 1, false, false, 0); err != nil {
		t.Fatalf("c2 sub status: %v", err)
	}

	// QoS 2 publish from v5.0 -> received by v3.1.1!
	if _, err := c1.Publish("sensor/lab/temp", []byte("23.5"), 2, true, "text/plain", ""); err != nil {
		t.Fatalf("c1 pub qos2: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(c2.ListMessages()) > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	msgs := c2.ListMessages()
	if len(msgs) == 0 || msgs[0].Payload != "23.5" || msgs[0].QoS != 2 {
		t.Fatalf("expected QoS2 message 23.5, got %+v", msgs)
	}

	// Retained message delivered to late subscriber.
	c3 := NewClient(&testHost{})
	cfg3 := DefaultClientConfig()
	cfg3.Host = host
	cfg3.Port = port
	cfg3.ProtocolVersion = "5.0"
	cfg3.ClientID = "cli-v5-3"
	if err := c3.Start(cfg3); err != nil {
		t.Fatalf("c3 start: %v", err)
	}
	defer func() { _ = c3.Stop() }()
	if _, err := c3.Subscribe("sensor/lab/temp", 1, false, false, 0); err != nil {
		t.Fatalf("c3 sub: %v", err)
	}
	time.Sleep(100 * time.Millisecond)
	if m := c3.ListMessages(); len(m) == 0 || !m[0].Retain || m[0].Payload != "23.5" {
		t.Fatalf("expected retained message on late sub, got %+v", m)
	}

	// Trigger DISCONNECT with Will (0x04) from c1 -> c2 receives "offline".
	_ = c1.DisconnectWithWill()
	time.Sleep(150 * time.Millisecond)
	foundWill := false
	for _, m := range c2.ListMessages() {
		if m.Topic == "status/cli1" && m.Payload == "offline" {
			foundWill = true
		}
	}
	if !foundWill {
		t.Fatalf("expected will message on c2, got %+v", c2.ListMessages())
	}
	_ = c1.Stop()

	// Auth failure MUST return non-zero and close connection.
	scfg2 := DefaultServerConfig()
	scfg2.Host = "127.0.0.1"
	scfg2.Port = 0
	scfg2.AllowAnonymous = false
	srv2 := NewServer(&testHost{})
	if err := srv2.Start(scfg2); err != nil {
		t.Fatalf("srv2 start: %v", err)
	}
	defer func() { _ = srv2.Stop() }()
	h2, p2 := splitHostPort(t, srv2.ListenAddr())
	bad := NewClient(&testHost{})
	bcfg := DefaultClientConfig()
	bcfg.Host = h2
	bcfg.Port = p2
	bcfg.Username = "nobody"
	bcfg.Password = "wrong"
	if err := bad.Start(bcfg); err == nil {
		_ = bad.Stop()
		t.Fatalf("expected auth rejection")
	}

	// Verify Shared Subscription ($share/workers/jobs/#) round-robins across 2 workers.
	w1 := NewClient(&testHost{})
	wcfg1 := DefaultClientConfig()
	wcfg1.Host = host
	wcfg1.Port = port
	wcfg1.ClientID = "worker-1"
	if err := w1.Start(wcfg1); err != nil {
		t.Fatalf("w1 start: %v", err)
	}
	defer func() { _ = w1.Stop() }()
	w2 := NewClient(&testHost{})
	wcfg2 := DefaultClientConfig()
	wcfg2.Host = host
	wcfg2.Port = port
	wcfg2.ClientID = "worker-2"
	if err := w2.Start(wcfg2); err != nil {
		t.Fatalf("w2 start: %v", err)
	}
	defer func() { _ = w2.Stop() }()
	if _, err := w1.Subscribe("$share/workers/jobs/#", 1, false, false, 0); err != nil {
		t.Fatalf("w1 sub: %v", err)
	}
	if _, err := w2.Subscribe("$share/workers/jobs/#", 1, false, false, 0); err != nil {
		t.Fatalf("w2 sub: %v", err)
	}
	for i := 0; i < 4; i++ {
		if _, err := c2.Publish("jobs/run", []byte(strconv.Itoa(i)), 1, false, "", ""); err != nil {
			t.Fatalf("pub job %d: %v", i, err)
		}
	}
	time.Sleep(150 * time.Millisecond)
	n1, n2 := len(w1.ListMessages()), len(w2.ListMessages())
	if n1+n2 != 4 || n1 != 2 || n2 != 2 {
		t.Fatalf("expected shared sub 2+2 delivery, got w1=%d w2=%d", n1, n2)
	}

	// Verify second CONNECT on same TCP connection is rejected per [MQTT-3.1.0-2].
	rawConn, err := net.Dial("tcp", srv.ListenAddr())
	if err != nil {
		t.Fatalf("raw dial: %v", err)
	}
	_, _ = rawConn.Write(EncodeConnect(ConnectPacket{ProtocolName: "MQTT", ProtocolLevel: ProtoLevel50, CleanSession: true, ClientID: "dup-check"}))
	if _, err := ReadPacket(rawConn, 65536); err != nil {
		t.Fatalf("read connack: %v", err)
	}
	_, _ = rawConn.Write(EncodeConnect(ConnectPacket{ProtocolName: "MQTT", ProtocolLevel: ProtoLevel50, CleanSession: true, ClientID: "dup-check"}))
	disc, err := ReadPacket(rawConn, 65536)
	if err != nil || disc.Type != PktDISCONNECT {
		t.Fatalf("expected DISCONNECT on second CONNECT, got type=%d err=%v", disc.Type, err)
	}
	_ = rawConn.Close()
}
