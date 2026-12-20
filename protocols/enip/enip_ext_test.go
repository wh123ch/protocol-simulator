package enip

import (
	"encoding/binary"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"protosim/core"
)

type extTestHost struct{}

func (extTestHost) Emit(string, any)     {}
func (extTestHost) Log(core.FrameLog)    {}
func (extTestHost) NotifyStopped(string) {}
func (extTestHost) ConfigDir() string    { return "" }

func TestENIPExtendedCIPAndClass1IO(t *testing.T) {
	srv := NewServer(extTestHost{})
	cfg := DefaultServerConfig()
	cfg.Host, cfg.Port, cfg.IOPort = "127.0.0.1", 0, 0
	if err := srv.Start(cfg); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop() }()

	// 1. Multiple_Service_Packet (0x0A) combining Identity + Symbol browse (0x55)
	sub1 := []byte{SvcGetAttrAll, 0x02, 0x20, byte(ClassIdentity), 0x24, 0x01}
	sub2 := []byte{SvcGetInstAttrList, 0x02, 0x20, byte(ClassSymbol), 0x24, 0x00}
	multi := make([]byte, 2+4+len(sub1)+len(sub2))
	binary.LittleEndian.PutUint16(multi[0:2], 2)
	binary.LittleEndian.PutUint16(multi[2:4], 6)
	binary.LittleEndian.PutUint16(multi[4:6], uint16(6+len(sub1)))
	copy(multi[6:], sub1)
	copy(multi[6+len(sub1):], sub2)
	req := append([]byte{SvcMultiService, 0x02, 0x20, byte(ClassRouter), 0x24, 0x01}, multi...)
	resp := srv.handleCIP(req)
	if len(resp) < 8 || resp[0] != (SvcMultiService|0x80) || resp[2] != CIPOK {
		t.Fatalf("Multiple_Service_Packet failed: % X", resp)
	}

	// 2. TCP/IP Interface (0xF5), Ethernet Link (0xF6), Large_Forward_Open (0x5B), Identity Reset (0x05)
	for _, c := range []struct {
		name string
		req  []byte
	}{
		{"TCPIP", []byte{SvcGetAttrAll, 0x02, 0x20, byte(ClassTCPIP), 0x24, 0x01}},
		{"EthLink", []byte{SvcGetAttrAll, 0x02, 0x20, byte(ClassEthLink), 0x24, 0x01}},
		{"LargeFwdOpen", []byte{SvcLargeFwdOpen, 0x02, 0x20, byte(ClassConnMgr), 0x24, 0x01}},
		{"Reset", []byte{SvcReset, 0x02, 0x20, byte(ClassIdentity), 0x24, 0x01}},
	} {
		r := srv.handleCIP(c.req)
		if len(r) < 4 || r[2] != CIPOK {
			t.Fatalf("%s failed: % X", c.name, r)
		}
	}

	// 3. Real UDP Class 1 Implicit I/O frame exchange (0x8002 + 0x00B1)
	ioAddr := srv.IOListenAddr()
	if ioAddr == "" {
		t.Fatal("IO UDP listener did not start")
	}
	ra, _ := net.ResolveUDPAddr("udp", ioAddr)
	uc, err := net.DialUDP("udp", nil, ra)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = uc.Close() }()
	seq := make([]byte, 8)
	binary.LittleEndian.PutUint32(seq[0:4], 0x10000001)
	binary.LittleEndian.PutUint32(seq[4:8], 1)
	ot := []byte{0x01, 0x00, 0xDE, 0xAD, 0xBE, 0xEF}
	frame := EncodeCPF([]CPFItem{{TypeID: CPFSeqAddress, Data: seq}, {TypeID: CPFConnData, Data: ot}})
	_, _ = uc.Write(frame)
	buf := make([]byte, 2048)
	_ = uc.SetReadDeadline(time.Now().Add(time.Second))
	n, err := uc.Read(buf)
	if err != nil {
		t.Fatalf("UDP Class1 I/O response timeout: %v", err)
	}
	items, err := DecodeCPF(buf[:n])
	if err != nil || len(items) < 2 || items[0].TypeID != CPFSeqAddress || items[1].TypeID != CPFConnData {
		t.Fatalf("invalid Class1 I/O reply: %+v err=%v", items, err)
	}

	// 4. UDP 44818 discovery (ListIdentity / ListServices / ListInterfaces) via Client.UDPDiscover
	_, discPortStr, _ := net.SplitHostPort(srv.DiscListenAddr())
	discPort, _ := strconv.Atoi(discPortStr)
	_, ioPortStr, _ := net.SplitHostPort(ioAddr)
	ioPort, _ := strconv.Atoi(ioPortStr)
	cli := NewClient(extTestHost{})
	ids, err := cli.UDPDiscover("list_identity", "127.0.0.1", discPort, 500)
	if err != nil || len(ids) != 1 || ids[0]["productName"] != cfg.ProductName {
		t.Fatalf("UDP ListIdentity failed: %+v err=%v", ids, err)
	}
	svcs, err := cli.UDPDiscover("list_services", "127.0.0.1", discPort, 500)
	if err != nil || len(svcs) != 1 || !strings.Contains(svcs[0]["serviceName"].(string), "Communications") {
		t.Fatalf("UDP ListServices failed: %+v err=%v", svcs, err)
	}
	ifaces, err := cli.UDPDiscover("list_interfaces", "127.0.0.1", discPort, 500)
	if err != nil || len(ifaces) != 1 {
		t.Fatalf("UDP ListInterfaces failed: %+v err=%v", ifaces, err)
	}

	// 5. Client UDP 2222 Class 1 Implicit I/O single exchange & cyclic StartIO/StopIO
	if err := srv.SetAssemblyInHex("11 22 33 44"); err != nil {
		t.Fatal(err)
	}
	ex, err := cli.IOExchange("127.0.0.1", ioPort, "AA BB CC DD", 1000)
	if err != nil || !strings.HasPrefix(ex["toHex"].(string), "11 22 33 44") {
		t.Fatalf("IOExchange failed: %+v err=%v", ex, err)
	}
	_, outHex := srv.AssemblySnapshot()
	if !strings.HasPrefix(outHex, "AA BB CC DD") {
		t.Fatalf("server assemblyOut did not receive O->T data: %s", outHex)
	}
	if _, err := cli.StartIO("127.0.0.1", ioPort, 60, "05 06 07 08"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(220 * time.Millisecond)
	ioSt := cli.StopIO()
	if ioSt.RxCount < 2 || !strings.HasPrefix(ioSt.LastTOHex, "11 22 33 44") {
		t.Fatalf("cyclic StartIO/StopIO failed: %+v", ioSt)
	}
	if st := srv.Stats(); st.UDPDiscCount < 3 || st.UDPIOCount < 3 {
		t.Fatalf("unexpected UDP server stats: %+v", st)
	}
}
