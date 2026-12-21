package hartip

import (
	"strconv"
	"strings"
	"testing"
)

func TestHARTPackedASCII(t *testing.T) {
	packed := PackASCII("TT-101", 6)
	if got := UnpackASCII(packed); got != "TT-101" {
		t.Fatalf("Pack/Unpack mismatch: got %q", got)
	}
}

func TestHARTIPServerClientE2E(t *testing.T) {
	for _, tr := range []string{"tcp", "udp"} {
		t.Run(tr, func(t *testing.T) {
			srv := NewServer(nil)
			cfg := DefaultServerConfig()
			cfg.Host, cfg.Port, cfg.Transport = "127.0.0.1", 0, tr
			if err := srv.Start(cfg); err != nil {
				t.Fatalf("start server: %v", err)
			}
			defer srv.Stop()
			addr := srv.ListenAddr()
			idx := strings.LastIndex(addr, ":")
			port, _ := strconv.Atoi(addr[idx+1:])

			cli := NewClient(nil)
			ccfg := DefaultClientConfig()
			ccfg.Host, ccfg.Port, ccfg.Transport = "127.0.0.1", port, tr
			if err := cli.Start(ccfg); err != nil {
				t.Fatalf("start client: %v", err)
			}
			defer cli.Stop()

			if err := cli.KeepAlive(); err != nil {
				t.Fatalf("KeepAlive: %v", err)
			}
			r0, err := cli.SendCommand(0, nil)
			if err != nil || !strings.Contains(r0["decoded"].(string), "0x123456") {
				t.Fatalf("CMD0 failed: %+v err=%v", r0, err)
			}
			r3, err := cli.SendCommand(3, nil)
			if err != nil || !strings.Contains(r3["decoded"].(string), "50.25") {
				t.Fatalf("CMD3 failed: %+v err=%v", r3, err)
			}
			if _, err := cli.SendCommand(17, PackASCII("NEW MESSAGE OK", 24)); err != nil {
				t.Fatalf("CMD17 failed: %v", err)
			}
			r12, err := cli.SendCommand(12, nil)
			if err != nil || !strings.Contains(r12["decoded"].(string), "NEW MESSAGE OK") {
				t.Fatalf("CMD12 failed: %+v err=%v", r12, err)
			}
			// DescribeFields & LRC failure check
			raw := EncodeFrame(Frame{Version: Version1, MsgType: MsgTypeRequest, MsgID: MsgIDSessionInitiate, SeqNum: 1})
			if fds := DescribeFields(raw); len(fds) < 6 {
				t.Fatalf("expected 6+ DescribeFields, got %+v", fds)
			}
			badPDU := EncodeHARTPDU(HARTPDU{Delimiter: 0x02, Addr: []byte{0}, Command: 0})
			badPDU[len(badPDU)-1] ^= 0xFF
			if _, err := DecodeHARTPDU(badPDU); err == nil {
				t.Fatal("expected LRC error")
			}
		})
	}
}
