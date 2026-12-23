package gbt32960

import (
	"encoding/binary"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"protosim/core"
)

type testHost struct {
	mu   sync.Mutex
	logs []core.FrameLog
	dir  string
}

func (h *testHost) Log(l core.FrameLog) {
	h.mu.Lock()
	h.logs = append(h.logs, l)
	h.mu.Unlock()
}
func (h *testHost) Emit(string, any)     {}
func (h *testHost) NotifyStopped(string) {}
func (h *testHost) ConfigDir() string    { return h.dir }
func (h *testHost) snapshot() []core.FrameLog {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]core.FrameLog, len(h.logs))
	copy(out, h.logs)
	return out
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func assertAllTXRXFields(t *testing.T, label string, logs []core.FrameLog) {
	t.Helper()
	cnt := 0
	for i, l := range logs {
		if l.Direction != core.DirTX && l.Direction != core.DirRX {
			continue
		}
		cnt++
		if len(l.Fields) == 0 {
			t.Errorf("%s log[%d] %s fc=%s empty Fields", label, i, l.Direction, l.FC)
		}
		for j, f := range l.Fields {
			if f.Name == "" {
				t.Errorf("%s log[%d] field[%d] empty Name", label, i, j)
			}
		}
	}
	if cnt == 0 {
		t.Errorf("%s expected TX/RX logs, got 0", label)
	}
}

func TestCodecValidationAndTLV(t *testing.T) {
	login := BuildLoginBody(1, "89860012345678901234")
	if len(login) != 30 {
		t.Fatalf("login body len=%d, want 30", len(login))
	}
	if !IsValidVIN("LNBSCU3H9JU000001") {
		t.Fatal("valid VIN rejected")
	}
	for _, bad := range []string{"", "SHORT", "LNBSCU3H9JU00000I", "LNBSCU3H9JU00000O", "LNBSCU3H9JU00000Q", "lnbscu3h9ju000001"} {
		if IsValidVIN(bad) {
			t.Errorf("expected invalid VIN %q rejected", bad)
		}
	}
	if _, err := EncodePacketChecked(CmdHeartbeat, AckCmd, "LNBSCU3H9JU000001", make([]byte, MaxDataLen+1)); err == nil {
		t.Fatal("expected error for data > 65535B")
	}
	if tb := timeBytes(time.Date(1999, 1, 1, 0, 0, 0, 0, time.UTC)); tb[0] != 0 {
		t.Fatalf("expected year < 2000 clamped to 0, got %d", tb[0])
	}

	// TLV: position BEFORE vehicle + motor(1) + fuelcell(2 probes) + engine + extremes + alarm(0 faults)
	var d []byte
	d = append(d, timeBytes(time.Now())...)
	// 0x05 position (S & W flags)
	pos := make([]byte, 10)
	pos[0] = 0x05
	pos[1] = 0x02 | 0x04 // valid, South, West
	binary.BigEndian.PutUint32(pos[2:6], 151209300)
	binary.BigEndian.PutUint32(pos[6:10], 33868800)
	d = append(d, pos...)
	// 0x02 motor: 1 motor = 1 + 12
	motor := make([]byte, 14)
	motor[0] = 0x02
	motor[1] = 1
	d = append(d, motor...)
	// 0x03 fuel cell: 8 + 2 + 10 = 20
	fc := make([]byte, 21)
	fc[0] = 0x03
	binary.BigEndian.PutUint16(fc[7:9], 2)
	d = append(d, fc...)
	// 0x04 engine: 5
	d = append(d, 0x04, 1, 0, 0, 0, 0)
	// 0x06 extremes: 14
	ext := make([]byte, 15)
	ext[0] = 0x06
	d = append(d, ext...)
	// 0x07 alarm: 1+4+4*1 = 9
	alm := make([]byte, 10)
	alm[0] = 0x07
	d = append(d, alm...)
	// 0x01 vehicle: 20
	veh := make([]byte, 21)
	veh[0] = 0x01
	binary.BigEndian.PutUint16(veh[4:6], 885)
	binary.BigEndian.PutUint32(veh[6:10], 12345)
	binary.BigEndian.PutUint16(veh[10:12], 3802)
	binary.BigEndian.PutUint16(veh[12:14], 10155) // +15.5 A
	veh[14] = 66
	d = append(d, veh...)

	rt, err := ParseRealtimeData(d)
	if err != nil {
		t.Fatalf("ParseRealtimeData TLV failed: %v", err)
	}
	if !rt.HasPos || !rt.PosValid || rt.Lat != -33.8688 || rt.Lon != -151.2093 {
		t.Fatalf("unexpected pos: %+v", rt)
	}
	if !rt.HasVehicle || rt.Speed != 88.5 || rt.Voltage != 380.2 || rt.Current != 15.5 || rt.SOC != 66 {
		t.Fatalf("unexpected vehicle: %+v", rt)
	}

	// Bad BCC & bad >= 25B frame
	pkt := EncodePacket(CmdHeartbeat, AckCmd, "LNBSCU3H9JU000001", nil)
	badBCC := append([]byte(nil), pkt...)
	badBCC[len(badBCC)-1] ^= 0xFF
	if _, err := DecodePacket(badBCC); err == nil {
		t.Fatal("expected BCC error")
	}
	_, fields, isErr := DescribePacket(make([]byte, 30))
	if !isErr || len(fields) == 0 || fields[0].Name != "原始帧" {
		t.Fatalf("expected raw error fields for bad >=25B frame: isErr=%v fields=%+v", isErr, fields)
	}
}

func TestServerStrictValidationAndE2E(t *testing.T) {
	port := freePort(t)
	srvDir := t.TempDir()
	sh := &testHost{dir: srvDir}
	ch := &testHost{dir: t.TempDir()}

	f, _ := core.Lookup(ProtocolID)
	srvInst, err := f.New(core.RoleServer, sh)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(srvDir, ServerConfigFileName)); err != nil {
		t.Fatalf("expected config file created in ConfigDir(): %v", err)
	}
	sraw, _ := json.Marshal(ServerConfig{Host: "127.0.0.1", Port: port})
	if err := srvInst.Start(sraw); err != nil {
		t.Fatal(err)
	}
	defer srvInst.Stop()

	cliInst, _ := f.New(core.RoleClient, ch)
	// Invalid VIN rejected by client
	badCfg, _ := json.Marshal(ClientConfig{Host: "127.0.0.1", Port: port, VIN: "INVALIDVIN123456I"})
	if err := cliInst.Start(badCfg); err == nil {
		t.Fatal("expected client reject invalid VIN")
	}
	if _, err := cliInst.Invoke("reconnect", nil); err == nil {
		t.Fatal("expected reconnect error before start")
	}
	craw, _ := json.Marshal(ClientConfig{Host: "127.0.0.1", Port: port, VIN: "LNBSCU3H9JU000001", ICCID: "89860012345678901234", AutoReconnect: false, TimeoutMs: 2000})
	if err := cliInst.Start(craw); err != nil {
		t.Fatal(err)
	}
	if err := cliInst.Start(craw); err == nil {
		t.Fatal("expected double-start error")
	}
	defer cliInst.Stop()

	// Unlogged 0x02 returns AckErr (0x02)
	if _, err := cliInst.Invoke("report_realtime", nil); err == nil || !strings.Contains(err.Error(), "0x02") {
		t.Fatalf("expected unlogged 0x02 rejected with 0x02, got: %v", err)
	}
	// Login ok
	if _, err := cliInst.Invoke("login", nil); err != nil {
		t.Fatalf("login failed: %v", err)
	}
	// Dup VIN from second raw TCP connection returns AckDup (0x03)
	conn2, err := net.DialTimeout("tcp", "127.0.0.1:"+strconvItoa(port), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn2.Close()
	_ = conn2.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = conn2.Write(EncodePacket(CmdVehicleLogin, AckCmd, "LNBSCU3H9JU000001", BuildLoginBody(2, "89860012345678901234")))
	rx, err := ReadPacket(conn2)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := DecodePacket(rx)
	if p.Ack != AckDup {
		t.Fatalf("expected AckDup (0x03), got 0x%02X", p.Ack)
	}
	// Encrypt != 0x01 returns AckErr (0x02)
	encPkt := EncodePacket(CmdHeartbeat, AckCmd, "LNBSCU3H9JU000002", nil)
	encPkt[21] = 0x02 // RSA
	encPkt[len(encPkt)-1] = core.XOR8(encPkt[2 : len(encPkt)-1])
	_, _ = conn2.Write(encPkt)
	rx, _ = ReadPacket(conn2)
	if p, _ = DecodePacket(rx); p.Ack != AckErr {
		t.Fatalf("expected AckErr (0x02) for encrypted packet, got 0x%02X", p.Ack)
	}
	// Invalid VIN returns AckErr (0x02)
	_, _ = conn2.Write(EncodePacket(CmdHeartbeat, AckCmd, "LNBSCU3H9JU00000I", nil))
	rx, _ = ReadPacket(conn2)
	if p, _ = DecodePacket(rx); p.Ack != AckErr {
		t.Fatalf("expected AckErr (0x02) for invalid VIN, got 0x%02X", p.Ack)
	}
	// Unknown cmd returns AckErr (0x02)
	_, _ = conn2.Write(EncodePacket(0x99, AckCmd, "LNBSCU3H9JU000002", nil))
	rx, _ = ReadPacket(conn2)
	if p, _ = DecodePacket(rx); p.Ack != AckErr {
		t.Fatalf("expected AckErr (0x02) for unknown cmd, got 0x%02X", p.Ack)
	}
	// Platform login (0x05) does not pollute vehicles list
	platBody := make([]byte, 41)
	copy(platBody[0:6], timeBytes(time.Now()))
	platBody[40] = EncNone
	_, _ = conn2.Write(EncodePacket(CmdPlatLogin, AckCmd, "LNBSCU3H9JU000099", platBody))
	rx, _ = ReadPacket(conn2)
	if p, _ = DecodePacket(rx); p.Ack != AckOK {
		t.Fatalf("expected AckOK for platform login, got 0x%02X", p.Ack)
	}
	// Ack != 0xFE ignored (no reply)
	_, _ = conn2.Write(EncodePacket(CmdHeartbeat, AckOK, "LNBSCU3H9JU000001", nil))
	_ = conn2.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
	if buf := make([]byte, 1); func() int { n, _ := conn2.Read(buf); return n }() > 0 {
		t.Fatal("expected server to ignore non-command Ack!=0xFE packet")
	}

	// Realtime negative coords + current
	rtParams, _ := json.Marshal(map[string]any{"speed": 72.5, "soc": 55, "voltage": 395.0, "current": -24.5, "odo": 200.5, "lat": -33.8688, "lon": -151.2093})
	if _, err := cliInst.Invoke("report_realtime", rtParams); err != nil {
		t.Fatalf("report_realtime failed: %v", err)
	}
	si := srvInst.(*serverInstance)
	vs := si.server.ListVehicles()
	if len(vs) != 1 || vs[0].VIN != "LNBSCU3H9JU000001" || vs[0].Current != -24.5 || vs[0].Lat != -33.8688 || vs[0].Lon != -151.2093 {
		t.Fatalf("unexpected vehicles list: %+v", vs)
	}
	if _, err := cliInst.Invoke("time_sync", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := cliInst.Invoke("heartbeat", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := cliInst.Invoke("logout", nil); err != nil {
		t.Fatal(err)
	}

	// Stop within 2s
	done := make(chan error, 1)
	go func() { done <- srvInst.Stop() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Stop hung >2s")
	}
	_ = cliInst.Stop()

	assertAllTXRXFields(t, "server", sh.snapshot())
	assertAllTXRXFields(t, "client", ch.snapshot())

	// Nil host check
	if _, err := f.New(core.RoleServer, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := f.New(core.RoleClient, nil); err != nil {
		t.Fatal(err)
	}
}

func strconvItoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
