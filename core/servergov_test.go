package core

import (
	"bytes"
	"testing"
)

func TestServerGovLifecycleIPAndFaults(t *testing.T) {
	cfg := DefaultGovernanceConfig()
	cfg.MaxConnections = 1
	cfg.IPWhitelistEnabled = true
	cfg.IPWhitelist = []string{"127.0.0.1"}
	cfg.DisabledOps = []string{"0x30"}
	cfg.FaultRules = []FaultRule{
		{ID: "r1", Enabled: true, Op: "0x37", Target: "001234", Action: FaultErrorCode, ErrorCode: "0x06", Remaining: 1},
		{ID: "r2", Enabled: true, Op: "*", Target: "*", Action: FaultDrop, ProbPct: 100},
	}
	g := NewServerGov(cfg)
	g.MarkStarted()

	if ok, _ := g.CheckTCPAccept("10.0.0.5:12345"); ok {
		t.Fatal("expected non-whitelisted IP rejected")
	}
	if ok, _ := g.CheckTCPAccept("127.0.0.1:12345"); !ok {
		t.Fatal("expected whitelisted IP accepted")
	}
	closed := false
	g.RegisterConn("c1", "127.0.0.1:12345", "station-1", func() { closed = true })
	if ok, _ := g.CheckTCPAccept("127.0.0.1:12346"); ok {
		t.Fatal("expected maxConnections=1 to reject second conn")
	}
	g.TouchConn("c1", 10, 20, false)
	if err := g.DisconnectConn("c1"); err != nil || !closed {
		t.Fatalf("DisconnectConn failed: err=%v closed=%v", err, closed)
	}
	g.UnregisterConn("c1")

	if !g.IsOpDisabled("0x30") || g.IsOpDisabled("0x37") {
		t.Fatal("IsOpDisabled mismatch")
	}

	// First match hits r1 and exhausts it (Remaining=1 -> Enabled=false).
	f1, ok := g.MatchFault("0x37", "0012345678")
	if !ok || f1.RuleID != "r1" || f1.Action != FaultErrorCode || f1.ErrorCode != "0x06" {
		t.Fatalf("expected r1, got %+v ok=%v", f1, ok)
	}
	// Second match falls through to r2.
	f2, ok := g.MatchFault("0x37", "0012345678")
	if !ok || f2.RuleID != "r2" || f2.Action != FaultDrop {
		t.Fatalf("expected r2, got %+v ok=%v", f2, ok)
	}

	// UDP peer tracking & snapshot.
	g.TouchPeer("127.0.0.1:9999", 12, 0, true)
	g.SetPeerIdentity("127.0.0.1:9999", "0012345678")
	g.IncRx(12)
	g.IncTx(20)
	st, list := g.Snapshot(true)
	if st.TotalRx != 1 || st.TotalTx != 1 || st.FaultHits != 2 || st.RejectedConns != 2 || len(list) != 1 {
		t.Fatalf("unexpected snapshot: st=%+v list=%+v", st, list)
	}
	g.ResetStats()
	st2, list2 := g.Snapshot(true)
	if st2.TotalRx != 0 || st2.FaultHits != 0 || len(list2) != 0 {
		t.Fatalf("expected stats cleared, got st=%+v list=%+v", st2, list2)
	}

	// Frame fault mutation.
	orig := []byte{0x68, 0x01, 0x02, 0x03, 0xAA, 0x16}
	cor := ApplyFrameFault(FaultCorruptChecksum, orig, 4)
	if cor[4] != 0x55 || cor[5] != 0x16 || orig[4] != 0xAA {
		t.Fatalf("corrupt_checksum failed: orig=%X cor=%X", orig, cor)
	}
	tr := ApplyFrameFault(FaultTruncate, orig)
	if !bytes.Equal(tr, orig[:3]) {
		t.Fatalf("truncate failed: %X", tr)
	}

	// Sim evaluation.
	if v := EvalSimValue(SimRule{Mode: "toggle", Min: 0, Max: 1}, 0, 1); v != 1 {
		t.Fatalf("toggle expected 1, got %v", v)
	}
	if v := EvalSimValue(SimRule{Mode: "ramp", Min: 10, Max: 12, Step: 1.5}, 11, 1); v != 10 {
		t.Fatalf("ramp wrap expected 10, got %v", v)
	}
}
