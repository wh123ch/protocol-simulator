package sparkplugb

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSparkplugBServerClientE2E(t *testing.T) {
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

	time.Sleep(150 * time.Millisecond)
	msgs := cli.ListMessages()
	if len(msgs) < 2 {
		t.Fatalf("expected NBIRTH + DBIRTH, got %+v", msgs)
	}
	if err := cli.SendDeviceCmd("Counter", TypeUInt32, "999"); err != nil {
		t.Fatalf("DCMD: %v", err)
	}
	time.Sleep(120 * time.Millisecond)
	found := false
	for _, m := range cli.ListMessages() {
		if m.MsgType == "DDATA" {
			for _, met := range m.Metrics {
				if met.Name == "Counter" && met.Value == "999" {
					found = true
				}
			}
		}
	}
	if !found {
		t.Fatalf("expected DDATA Counter=999, got %+v", cli.ListMessages())
	}
	if err := cli.RequestRebirth(); err != nil {
		t.Fatalf("Rebirth: %v", err)
	}
	time.Sleep(120 * time.Millisecond)
	if srv.Stats()["rebirths"].(uint64) != 1 {
		t.Fatalf("expected rebirth count=1, got %+v", srv.Stats())
	}
	pl := EncodePayload(Payload{Timestamp: 1700000000000, Seq: 7, Metrics: []Metric{{Name: "Temp", DataType: TypeFloat, Value: "25.5"}}})
	if fds := DescribeFields("spBv1.0/FactoryA/DDATA/EdgeNode1/PLC_Line1", pl); len(fds) < 8 {
		t.Fatalf("expected rich DescribeFields, got %+v", fds)
	}
}
