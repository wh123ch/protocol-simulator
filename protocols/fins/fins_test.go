package fins

import (
	"strconv"
	"strings"
	"testing"
)

func TestFINSServerClientE2E(t *testing.T) {
	for _, tr := range []string{"tcp", "udp"} {
		t.Run(tr, func(t *testing.T) {
			srv := NewServer(nil)
			cfg := DefaultServerConfig()
			cfg.Host, cfg.Port, cfg.Transport = "127.0.0.1", 0, tr
			if err := srv.Start(cfg); err != nil {
				t.Fatalf("start server: %v", err)
			}
			defer srv.Stop()
			idx := strings.LastIndex(srv.ListenAddr(), ":")
			port, _ := strconv.Atoi(srv.ListenAddr()[idx+1:])

			cli := NewClient(nil)
			if err := cli.Start(ClientConfig{Host: "127.0.0.1", Port: port, Transport: tr, ServerNode: 10}); err != nil {
				t.Fatalf("start client: %v", err)
			}
			defer cli.Stop()

			vals, err := cli.ReadWords("DM", 100, 2)
			if err != nil || len(vals) != 2 || vals[0] != 0x1234 || vals[1] != 0x5678 {
				t.Fatalf("ReadWords failed: %x err=%v", vals, err)
			}
			if err := cli.WriteWords("DM", 10, []uint16{42, 99}); err != nil {
				t.Fatalf("WriteWords: %v", err)
			}
			vals, err = cli.ReadWords("DM", 10, 2)
			if err != nil || vals[0] != 42 || vals[1] != 99 {
				t.Fatalf("Verify write failed: %+v err=%v", vals, err)
			}
			m, err := cli.ReadControllerModel()
			if err != nil || !strings.HasPrefix(m, "CJ2M-CPU33") {
				t.Fatalf("Model failed: %q err=%v", m, err)
			}
			if fds := DescribeFields("800002000A00000100010101820064000002"); len(fds) < 9 {
				t.Fatalf("expected 9 DescribeFields, got %+v", fds)
			}
		})
	}
}
