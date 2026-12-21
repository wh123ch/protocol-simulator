package amqp

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestAMQPServerClientE2E(t *testing.T) {
	srv := NewServer(nil)
	cfg := DefaultServerConfig()
	cfg.Host, cfg.Port = "127.0.0.1", 0
	if err := srv.Start(cfg); err != nil {
		t.Fatalf("start server: %v", err)
	}
	defer srv.Stop()
	idx := strings.LastIndex(srv.ListenAddr(), ":")
	port, _ := strconv.Atoi(srv.ListenAddr()[idx+1:])

	cli := NewClient(nil)
	ccfg := DefaultClientConfig()
	ccfg.Host, ccfg.Port = "127.0.0.1", port
	if err := cli.Start(ccfg); err != nil {
		t.Fatalf("start client: %v", err)
	}
	defer cli.Stop()

	if err := cli.DeclareAndConsume("industrial", "telemetry", "plc.data"); err != nil {
		t.Fatalf("DeclareAndConsume: %v", err)
	}
	time.Sleep(80 * time.Millisecond)
	if err := cli.Publish("industrial", "plc.data", `{"temp":42.5}`); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	var inbox []MsgLog
	for time.Now().Before(deadline) {
		inbox = cli.ListInbox()
		if len(inbox) > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if len(inbox) == 0 || inbox[0].Body != `{"temp":42.5}` {
		t.Fatalf("expected delivered msg, got %+v", inbox)
	}
	if !matchTopic("plc.*.temp", "plc.line1.temp") || !matchTopic("plc.#", "plc.a.b.c") || matchTopic("plc.*", "plc.a.b") {
		t.Fatal("topic wildcard matching failed")
	}
}
