package ocpp

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestOCPPExtensions(t *testing.T) {
	// 1. Verify CPExtState ChangeConfiguration / GetConfiguration / UnlockConnector / ChangeAvailability
	ext := NewCPExtState()
	if res := ext.HandleCSMSCall("ChangeConfiguration", map[string]any{"key": "HeartbeatInterval", "value": "15"}); res["status"] != "Accepted" {
		t.Fatalf("ChangeConfiguration expected Accepted: %+v", res)
	}
	if v, _ := ext.GetConfigValue("HeartbeatInterval"); v != "15" {
		t.Fatalf("expected persisted HeartbeatInterval=15, got %s", v)
	}
	if res := ext.HandleCSMSCall("ChangeConfiguration", map[string]any{"key": "SupportedFeatureProfiles", "value": "None"}); res["status"] != "Rejected" {
		t.Fatalf("readonly key expected Rejected: %+v", res)
	}
	if res := ext.HandleCSMSCall("ChangeConfiguration", map[string]any{"key": "NoSuchKey", "value": "1"}); res["status"] != "NotSupported" {
		t.Fatalf("unknown key expected NotSupported: %+v", res)
	}
	gc := ext.HandleCSMSCall("GetConfiguration", map[string]any{"key": []any{"HeartbeatInterval", "Missing"}})
	if len(gc["unknownKey"].([]string)) != 1 || gc["unknownKey"].([]string)[0] != "Missing" {
		t.Fatalf("GetConfiguration unknownKey mismatch: %+v", gc)
	}
	if res := ext.HandleCSMSCall("UnlockConnector", map[string]any{"connectorId": float64(1)}); res["status"] != "Unlocked" {
		t.Fatalf("UnlockConnector expected Unlocked: %+v", res)
	}
	if res := ext.HandleCSMSCall("ChangeAvailability", map[string]any{"connectorId": float64(1), "type": "Inoperative"}); res["status"] != "Accepted" || ext.GetAvailability(1) != "Inoperative" {
		t.Fatalf("ChangeAvailability failed: %+v avail=%s", res, ext.GetAvailability(1))
	}

	// 2. Verify WSS + HTTP Basic Auth + OCPP 2.0.1 subprotocol E2E
	srv := NewServer(nil)
	ln, err := srv.StartTLS("127.0.0.1:0", "cp-user", "cp-secret")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	wssURL := fmt.Sprintf("wss://%s/ocpp/CP-201", ln.Addr().String())
	badCli := NewClient(nil)
	if err := badCli.DialWSS(wssURL, "ocpp2.0.1", "cp-user", "wrong"); err == nil {
		_ = badCli.Stop()
		t.Fatal("expected WSS Basic Auth rejection")
	}

	cli := NewClient(nil)
	if err := cli.DialWSS(wssURL, "ocpp2.0.1", "cp-user", "cp-secret"); err != nil {
		t.Fatalf("DialWSS failed: %v", err)
	}
	defer cli.Stop()

	res, err := cli.Call("BootNotification", map[string]any{"reason": "PowerUp", "chargingStation": map[string]any{"model": "V2", "vendorName": "ProtoSim"}})
	if err != nil || !strings.Contains(res, "Accepted") {
		t.Fatalf("2.0.1 BootNotification failed: %s err=%v", res, err)
	}
	res, err = cli.Call("TransactionEvent", map[string]any{"eventType": "Started", "timestamp": time.Now().UTC().Format(time.RFC3339)})
	if err != nil || !strings.Contains(res, "idTokenInfo") {
		t.Fatalf("2.0.1 TransactionEvent Started failed: %s err=%v", res, err)
	}
	foundCharging := false
	for _, ch := range srv.ListChargers() {
		if ch.ID == "CP-201" && ch.Status == "Charging" && ch.TransactionID > 0 {
			foundCharging = true
		}
	}
	if !foundCharging {
		t.Fatalf("expected CP-201 Charging with txID, got %+v", srv.ListChargers())
	}
}
