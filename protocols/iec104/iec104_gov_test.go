package iec104

import (
	"net"
	"strconv"
	"testing"
	"time"

	"protosim/core"
)

func TestIEC104ServerGovernanceFaultsAndResetStats(t *testing.T) {
	sh := &testHost{}
	ch := &testHost{}
	store := NewPointStore()
	srv := NewServer(sh, store)
	cfg := DefaultServerConfig()
	cfg.Host = "127.0.0.1"
	cfg.Port = 0
	cfg.CommonAddress = 1
	cfg.Governance = core.GovernanceConfig{
		MaxConnections: 4,
		FaultRules: []core.FaultRule{
			{ID: "f-err", Enabled: true, Op: "T100", Target: "*", Action: core.FaultErrorCode, ErrorCode: "0x2E", Remaining: 1},
			{ID: "f-drop", Enabled: true, Op: "T100", Target: "*", Action: core.FaultDrop, Remaining: 1},
		},
	}
	if err := srv.Start(cfg); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	_, portStr, _ := net.SplitHostPort(srv.ListenAddr())
	p, _ := strconv.Atoi(portStr)
	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = p
	ccfg.AutoStartDT = true
	ccfg.AutoReconnect = false
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	defer cli.Stop()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if cli.Status().DataActive {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !cli.Status().DataActive {
		t.Fatal("expected STARTDT active")
	}

	// 1st GI hits f-err -> COT=46 negative confirm.
	if _, err := cli.GeneralInterrogation(1, 20); err != nil {
		t.Fatalf("first GI send failed: %v", err)
	}
	time.Sleep(150 * time.Millisecond)

	// 2nd GI hits f-drop -> silently dropped.
	if _, err := cli.GeneralInterrogation(1, 20); err != nil {
		t.Fatalf("second GI send failed: %v", err)
	}
	time.Sleep(200 * time.Millisecond)

	has46 := false
	for _, ev := range cli.ListEvents() {
		if ev.COT == COTUnknownCA && ev.Negative {
			has46 = true
		}
	}
	if !has46 {
		t.Fatalf("expected negative COT=46 from f-err fault rule, events=%+v", cli.ListEvents())
	}

	st := srv.Stats()
	if st.FaultHits != 2 || st.DroppedFrames < 1 || st.RxBytes == 0 || st.TxBytes == 0 {
		t.Fatalf("unexpected IEC104 gov stats: %+v", st)
	}
	srv.ResetStats()
	st2 := srv.Stats()
	if st2.TotalRx != 0 || st2.FaultHits != 0 || st2.DroppedFrames != 0 || st2.RxBytes != 0 {
		t.Fatalf("expected IEC104 stats cleared, got %+v", st2)
	}
}
