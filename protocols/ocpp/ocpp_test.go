package ocpp

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestOCPPServerClientE2E(t *testing.T) {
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

	res, err := cli.Call("BootNotification", map[string]any{"chargePointVendor": "ProtoSim", "chargePointModel": "EVSE"})
	if err != nil || !strings.Contains(res, "Accepted") {
		t.Fatalf("BootNotification failed: %s err=%v", res, err)
	}
	res, err = cli.Call("StartTransaction", map[string]any{"connectorId": 1, "idTag": "TAG-1", "meterStart": 100, "timestamp": time.Now().UTC().Format(time.RFC3339)})
	if err != nil || !strings.Contains(res, "transactionId") {
		t.Fatalf("StartTransaction failed: %s err=%v", res, err)
	}
	if err := srv.SendCSMSAction("CP-001", "Reset", map[string]any{"type": "Soft"}); err != nil {
		t.Fatalf("Reset CSMS->CP failed: %v", err)
	}
	res, err = cli.Call("StopTransaction", map[string]any{"transactionId": 1, "meterStop": 550, "timestamp": time.Now().UTC().Format(time.RFC3339)})
	if err != nil || !strings.Contains(res, "Accepted") {
		t.Fatalf("StopTransaction failed: %s err=%v", res, err)
	}
	if fds := DescribeFields(`[2,"u1","BootNotification",{"chargePointVendor":"A"}]`); len(fds) < 4 {
		t.Fatalf("expected 4 DescribeFields, got %+v", fds)
	}
}
