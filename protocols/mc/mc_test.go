package mc

import (
	"net"
	"strconv"
	"strings"
	"testing"
)

func freePort(t *testing.T) int {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestMCServerClientE2E(t *testing.T) {
	for _, ft := range []string{"3E", "4E"} {
		t.Run(ft, func(t *testing.T) {
			srv := NewServer(nil)
			cfg := DefaultServerConfig()
			cfg.Host, cfg.Port, cfg.FrameType = "127.0.0.1", freePort(t), ft
			if err := srv.Start(cfg); err != nil {
				t.Fatalf("start server: %v", err)
			}
			defer srv.Stop()
			idx := strings.LastIndex(srv.ListenAddr(), ":")
			port, _ := strconv.Atoi(srv.ListenAddr()[idx+1:])

			cli := NewClient(nil)
			if err := cli.Start(ClientConfig{Host: "127.0.0.1", Port: port, FrameType: ft}); err != nil {
				t.Fatalf("start client: %v", err)
			}
			defer cli.Stop()

			ws, err := cli.ReadWords("D", 0, 2)
			if err != nil || len(ws) != 2 || ws[0] != 1234 || ws[1] != 5678 {
				t.Fatalf("ReadWords failed: %+v err=%v", ws, err)
			}
			if err := cli.WriteWords("D", 20, []uint16{77, 88}); err != nil {
				t.Fatalf("WriteWords: %v", err)
			}
			ws, _ = cli.ReadWords("D", 20, 2)
			if len(ws) != 2 || ws[0] != 77 || ws[1] != 88 {
				t.Fatalf("Verify D20 failed: %+v", ws)
			}
			bs, err := cli.ReadBits("M", 0, 4)
			if err != nil || !bs[0] || bs[1] || !bs[2] || bs[3] {
				t.Fatalf("ReadBits failed: %+v err=%v", bs, err)
			}
			m, err := cli.ReadModel()
			if err != nil || m != "Q06UDVCPU" {
				t.Fatalf("ReadModel failed: %q err=%v", m, err)
			}
			if fds := DescribeCommandFields([]byte{0x01, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, DevD, 0x02, 0x00}); len(fds) < 5 {
				t.Fatalf("expected 5 DescribeCommandFields, got %+v", fds)
			}
		})
	}
}
