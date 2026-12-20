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

func TestTRDPConfigFCSDatasetAndSDTv2(t *testing.T) {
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

	// Structured Dataset marshalling / unmarshalling
	schema := []DatasetField{
		{Name: "speed", Type: "REAL32", Value: "123.5"},
		{Name: "notch", Type: "INT16", Value: "-7"},
		{Name: "door", Type: "BOOL8", Value: "true"},
		{Name: "odo", Type: "UINT64", Value: "9988776655"},
	}
	bin, err := MarshalDataset(schema)
	if err != nil || len(bin) != 4+2+1+8 {
		t.Fatalf("MarshalDataset failed: len=%d err=%v", len(bin), err)
	}
	dec, err := UnmarshalDataset(schema, bin)
	if err != nil || dec[1].Value != "-7" || dec[2].Value != "true" || dec[3].Value != "9988776655" {
		t.Fatalf("UnmarshalDataset mismatch: %+v err=%v", dec, err)
	}

	// SDTv2 / SC-32 round-trip + bit-flip detection
	sid := MakeSDTv2SID(0x00002001, parseUUID16("00112233445566778899AABBCCDDEEFF"), 1)
	safe := AppendSDTv2([]byte{0xAA, 0x55, 0x01, 0x02}, 42, sid)
	inner, ssc, ok := VerifySDTv2(safe, sid)
	if !ok || ssc != 42 || len(inner) != 4 {
		t.Fatalf("SDTv2 verify failed: ok=%v ssc=%d", ok, ssc)
	}
	safe[1] ^= 0x01
	if _, _, ok := VerifySDTv2(safe, sid); ok {
		t.Fatalf("expected SDTv2 bit-flip rejection")
	}

	// PD FCS & 4B padding
	raw := encodePD(PDPacket{SeqCounter: 1, MsgType: MsgPd, ComID: 1000, Dataset: []byte{1, 2, 3}})
	if len(raw) != PDHeaderLen+4 {
		t.Fatalf("expected 4-byte padded dataset, got total len %d", len(raw))
	}
	if _, err := decodePD(raw); err != nil {
		t.Fatalf("valid PD failed decode: %v", err)
	}
	raw[10] ^= 0xFF
	if _, err := decodePD(raw); err == nil {
		t.Fatalf("expected CRC32 headerFcs mismatch error")
	}
}

func TestTRDPFullPDAutoPublishTopoSDTv2AndMD(t *testing.T) {
	// Start UDP listener to capture server auto-published PD frames.
	subAddr, _ := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	subConn, err := net.ListenUDP("udp", subAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = subConn.Close() }()

	srv := NewServer(testHost{})
	sc := DefaultServerConfig()
	sc.Host, sc.PDPort, sc.MDPort = "127.0.0.1", 0, 0
	sc.StrictTopoCheck = true
	sc.EtbTopoCnt, sc.OpTrnTopoCnt = 7, 9
	sc.MDRequireConfirm = true
	sc.ConfirmTimeoutMs = 300
	sc.ComIDs[0].AutoPublish = true
	sc.ComIDs[0].CycleMs = 100
	sc.ComIDs[0].TargetAddr = subConn.LocalAddr().String()
	if err := srv.Start(sc); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop() }()

	// Verify auto-published PD arrives with matching topology counters!
	buf := make([]byte, 2048)
	_ = subConn.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err := subConn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("auto-publish PD not received: %v", err)
	}
	pubPkt, err := decodePD(buf[:n])
	if err != nil || pubPkt.ComID != 1000 || pubPkt.EtbTopoCnt != 7 {
		t.Fatalf("invalid auto-publish PD: %+v err=%v", pubPkt, err)
	}

	h, ps, _ := net.SplitHostPort(srv.PDListenAddr())
	pdPort, _ := strconv.Atoi(ps)
	_, ms, _ := net.SplitHostPort(srv.MDListenAddr())
	mdPort, _ := strconv.Atoi(ms)

	// Verify strict topology mismatch returns Pe / Me!
	pc, _ := net.DialUDP("udp", nil, &net.UDPAddr{IP: net.ParseIP(h), Port: pdPort})
	defer func() { _ = pc.Close() }()
	badPr := encodePD(PDPacket{SeqCounter: 1, MsgType: MsgPr, ComID: 1000, EtbTopoCnt: 99, OpTrnTopoCnt: 9})
	_, _ = pc.Write(badPr)
	_ = pc.SetReadDeadline(time.Now().Add(time.Second))
	rn, _ := pc.Read(buf)
	if pe, err := decodePD(buf[:rn]); err != nil || pe.MsgType != MsgPe {
		t.Fatalf("expected Pe on topo mismatch, got %+v err=%v", pe, err)
	}

	// Verify SDTv2 PD Request (ComID 1002) returns valid SC-32 trailer
	goodPr := encodePD(PDPacket{SeqCounter: 2, MsgType: MsgPr, ComID: 1002, ReplyComID: 1002, EtbTopoCnt: 7, OpTrnTopoCnt: 9})
	_, _ = pc.Write(goodPr)
	rn, _ = pc.Read(buf)
	ppSDT, err := decodePD(buf[:rn])
	if err != nil || ppSDT.MsgType != MsgPp {
		t.Fatalf("expected Pp for ComID 1002, got %+v err=%v", ppSDT, err)
	}
	sid := MakeSDTv2SID(0x00002001, parseUUID16(sc.CSTUUIDHex), 1)
	if _, _, ok := VerifySDTv2(ppSDT.Dataset, sid); !ok {
		t.Fatalf("ComID 1002 SDTv2 SC-32 verification failed")
	}

	for _, tr := range []string{"udp", "tcp"} {
		t.Run(tr, func(t *testing.T) {
			cli := NewClient(testHost{})
			if err := cli.Start(ClientConfig{Host: h, PDPort: pdPort, MDPort: mdPort, MDTransport: tr, SourceURI: "cli.train", EtbTopoCnt: 7, OpTrnTopoCnt: 9, RequestTimeoutMs: 3000}); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = cli.Stop() }()
			mq, err := cli.RequestMD(2000, "svc.protosim.train", "query")
			if err != nil || mq["msgType"] != MsgMq || mq["confirmed"] != true || !strings.Contains(mq["text"].(string), "doors") {
				t.Fatalf("MD Mr->Mq->Mc failed: %+v err=%v", mq, err)
			}
		})
	}
	time.Sleep(60 * time.Millisecond)
	if st := srv.Stats(); st.Confirms < 2 || st.PDPublish < 1 {
		t.Fatalf("unexpected stats: %+v", st)
	}
}
