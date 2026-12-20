package trdp

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"protosim/core"
)

type testHost struct{}

func (testHost) Emit(string, any)     {}
func (testHost) Log(core.FrameLog)    {}
func (testHost) NotifyStopped(string) {}
func (testHost) ConfigDir() string    { return "" }

func TestTRDPConfigAndFCSValidation(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, ServerConfigFileName)
	cfg := DefaultServerConfig()
	cfg.ComIDs = []ComIDEntry{}
	if err := saveServerFileConfig(p, ServerFileConfig{Version: 1, Server: cfg}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadServerFileConfig(p)
	if err != nil || len(loaded.Server.ComIDs) != 0 {
		t.Fatalf("empty comIds not preserved: %+v err=%v", loaded.Server.ComIDs, err)
	}

	raw := encodePD(PDPacket{SeqCounter: 1, MsgType: MsgPd, ComID: 1000, Dataset: []byte{1, 2, 3}})
	if len(raw) != PDHeaderLen+4 {
		t.Fatalf("expected 4-byte padded dataset, got total len %d", len(raw))
	}
	if _, err := decodePD(raw); err != nil {
		t.Fatalf("valid PD failed decode: %v", err)
	}
	// Flip one bit in header -> FCS must fail
	raw[10] ^= 0xFF
	if _, err := decodePD(raw); err == nil {
		t.Fatalf("expected CRC32 headerFcs mismatch error")
	}
}

func TestTRDPPDAndMDUDPAndTCP(t *testing.T) {
	srv := NewServer(testHost{})
	sc := DefaultServerConfig()
	sc.Host, sc.PDPort, sc.MDPort = "127.0.0.1", 0, 0
	sc.MDRequireConfirm = true
	if err := srv.Start(sc); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop() }()
	h, ps, _ := net.SplitHostPort(srv.PDListenAddr())
	pdPort, _ := strconv.Atoi(ps)
	_, ms, _ := net.SplitHostPort(srv.MDListenAddr())
	mdPort, _ := strconv.Atoi(ms)

	for _, tr := range []string{"udp", "tcp"} {
		t.Run(tr, func(t *testing.T) {
			cli := NewClient(testHost{})
			if err := cli.Start(ClientConfig{
				Host: h, PDPort: pdPort, MDPort: mdPort, MDTransport: tr,
				SourceURI: "test.cli", RequestTimeoutMs: 3000,
			}); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = cli.Stop() }()

			// PD Publish & Request (Pr -> Pp)
			if _, err := cli.PublishPD(1000, "11 22 33 44"); err != nil {
				t.Fatal(err)
			}
			time.Sleep(30 * time.Millisecond)
			pp, err := cli.RequestPD(1000, 1000)
			if err != nil || pp["msgType"] != MsgPp || pp["dataHex"] != "11 22 33 44" {
				t.Fatalf("PD Pr->Pp failed: %+v err=%v", pp, err)
			}
			// Unknown ComID -> Pe
			pe, err := cli.RequestPD(9999, 9999)
			if err != nil || pe["msgType"] != MsgPe {
				t.Fatalf("expected Pe for unknown ComID, got %+v err=%v", pe, err)
			}
			// MD Notify (Mn)
			if _, err := cli.SendMDNotify(2000, "svc.protosim.train", "notify-"+tr); err != nil {
				t.Fatal(err)
			}
			// MD Request (Mr -> Mq -> auto Mc)
			mq, err := cli.RequestMD(2000, "svc.protosim.train", "query")
			if err != nil || mq["msgType"] != MsgMq || mq["confirmed"] != true || !strings.Contains(mq["text"].(string), "doors") {
				t.Fatalf("MD Mr->Mq->Mc failed: %+v err=%v", mq, err)
			}
		})
	}
	time.Sleep(60 * time.Millisecond)
	if st := srv.Stats(); st.Confirms < 2 {
		t.Fatalf("expected >=2 Mc confirms recorded on server, got %+v", st)
	}
}
