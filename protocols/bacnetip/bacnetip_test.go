package bacnetip

import (
	"net"
	"strings"
	"testing"
	"time"
)

func TestBACnetCodecRoundTrip(t *testing.T) {
	oid := ObjectID{Type: ObjAnalogOutput, Instance: 42}
	if got := DecodeObjectID(oid.Uint32()); got != oid {
		t.Fatalf("ObjectID mismatch: %+v != %+v", got, oid)
	}
	var buf []byte
	buf = EncodeValue(buf, Value{Kind: "real", Float: 23.75})
	v, _, err := DecodeValue(buf)
	if err != nil || v.Kind != "real" || v.Float != 23.75 {
		t.Fatalf("Real round-trip failed: %+v err=%v", v, err)
	}
	sbuf := EncodeValue(nil, Value{Kind: "string", Str: "BACnet中文测试"})
	sv, _, err := DecodeValue(sbuf)
	if err != nil || sv.Str != "BACnet中文测试" {
		t.Fatalf("String round-trip failed: %+v err=%v", sv, err)
	}
	npdu := EncodeNPDUFull(NPDU{HasDest: true, DNET: 100, DADR: []byte{1}, HopCount: 254, HasSrc: true, SNET: 200, SADR: []byte{2}, ExpectingReply: true, APDU: []byte{0x10, 0x08}})
	dn, err := DecodeNPDU(npdu)
	if err != nil || dn.DNET != 100 || dn.SNET != 200 || !dn.ExpectingReply || len(dn.APDU) != 2 {
		t.Fatalf("NPDU round-trip failed: %+v err=%v", dn, err)
	}
}

func TestBACnetServerClientE2E(t *testing.T) {
	srv := NewServer(nil)
	cfg := DefaultServerConfig()
	cfg.Host = "127.0.0.1"
	cfg.Port = 0
	if err := srv.Start(cfg); err != nil {
		t.Fatalf("start server: %v", err)
	}
	defer srv.Stop()
	_, portStr, _ := net.SplitHostPort(srv.ListenAddr())
	var port int
	_, _ = net.ResolveUDPAddr("udp", srv.ListenAddr())
	addr, _ := net.ResolveUDPAddr("udp", "127.0.0.1:"+portStr)
	port = addr.Port

	cli := NewClient(nil)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.TimeoutMs = 1500
	if err := cli.Start(ccfg); err != nil {
		t.Fatalf("start client: %v", err)
	}
	defer cli.Stop()

	// Who-Is / I-Am
	devs, err := cli.WhoIs(nil, nil, false)
	if err != nil || len(devs) == 0 || devs[0].DeviceID != 1001 {
		t.Fatalf("Who-Is failed: devs=%+v err=%v", devs, err)
	}

	// ReadProperty Device Object_List[0]
	zero := int32(0)
	res, err := cli.ReadProperty(ObjDevice, 1001, PropObjectList, &zero)
	if err != nil || res["value"] != "9" {
		t.Fatalf("ReadProperty Object_List[0] got %+v err=%v", res, err)
	}

	// ReadProperty AI:0 Present_Value
	res, err = cli.ReadProperty(ObjAnalogInput, 0, PropPresentValue, nil)
	if err != nil || res["value"] != "22.5" {
		t.Fatalf("ReadProperty AI:0 got %+v err=%v", res, err)
	}

	// WriteProperty Priority Array + Relinquish
	if err := cli.WriteProperty(ObjAnalogOutput, 0, PropPresentValue, Value{Kind: "real", Float: 75}, 8); err != nil {
		t.Fatalf("WP prio 8: %v", err)
	}
	res, err = cli.ReadProperty(ObjAnalogOutput, 0, PropPresentValue, nil)
	if err != nil || res["value"] != "75" {
		t.Fatalf("Expected 75, got %+v err=%v", res, err)
	}
	if err := cli.WriteProperty(ObjAnalogOutput, 0, PropPresentValue, Value{Kind: "real", Float: 50}, 10); err != nil {
		t.Fatalf("WP prio 10: %v", err)
	}
	res, _ = cli.ReadProperty(ObjAnalogOutput, 0, PropPresentValue, nil)
	if res["value"] != "75" {
		t.Fatalf("Priority 8 must beat 10, got %+v", res)
	}
	// Relinquish priority 8 -> should fall back to priority 10 (50)
	if err := cli.WriteProperty(ObjAnalogOutput, 0, PropPresentValue, Value{Kind: "null"}, 8); err != nil {
		t.Fatalf("Relinquish prio 8: %v", err)
	}
	res, _ = cli.ReadProperty(ObjAnalogOutput, 0, PropPresentValue, nil)
	if res["value"] != "50" {
		t.Fatalf("Expected fallback 50, got %+v", res)
	}

	// SubscribeCOV & notification on value change
	if err := cli.SubscribeCOV(77, ObjAnalogValue, 0, true, 120, false); err != nil {
		t.Fatalf("SubscribeCOV: %v", err)
	}
	if err := cli.WriteProperty(ObjAnalogValue, 0, PropPresentValue, Value{Kind: "real", Float: 26.5}, 0); err != nil {
		t.Fatalf("WP AV:0: %v", err)
	}
	time.Sleep(150 * time.Millisecond)
	if len(cli.ListCOV()) < 2 {
		t.Fatalf("Expected initial + change COV notifications, got %+v", cli.ListCOV())
	}

	// AtomicWriteFile / AtomicReadFile
	if _, err := cli.AtomicWriteFile(0, 0, "hello bacnet file"); err != nil {
		t.Fatalf("AtomicWriteFile: %v", err)
	}
	rf, err := cli.AtomicReadFile(0, 0, 17)
	if err != nil || !strings.HasPrefix(rf["data"].(string), "hello bacnet file") {
		t.Fatalf("AtomicReadFile got %+v err=%v", rf, err)
	}

	// CreateObject / DeleteObject
	oid, err := cli.CreateObject(ObjAnalogValue, 99, "AV_Dynamic")
	if err != nil || oid.Instance != 99 {
		t.Fatalf("CreateObject got %+v err=%v", oid, err)
	}
	if err := cli.DeleteObject(ObjAnalogValue, 99); err != nil {
		t.Fatalf("DeleteObject: %v", err)
	}

	// RegisterForeignDevice
	if err := cli.RegisterForeignDevice(120); err != nil {
		t.Fatalf("RegisterForeignDevice: %v", err)
	}
	time.Sleep(100 * time.Millisecond)
	if len(srv.ListForeignDevices()) != 1 {
		t.Fatalf("Expected 1 foreign device, got %+v", srv.ListForeignDevices())
	}

	// DCC disable then ReinitializeDevice restore
	if err := cli.DeviceCommControl(1, ""); err != nil {
		t.Fatalf("DCC disable: %v", err)
	}
	if _, err := cli.ReadProperty(ObjAnalogInput, 0, PropPresentValue, nil); err == nil {
		t.Fatal("Expected read denied while comm disabled")
	}
	if err := cli.ReinitializeDevice(1, ""); err != nil {
		t.Fatalf("Reinit: %v", err)
	}
	if _, err := cli.ReadProperty(ObjAnalogInput, 0, PropPresentValue, nil); err != nil {
		t.Fatalf("Expected read ok after reinit: %v", err)
	}

	// Negative / edge: unknown object & describe fields
	if _, err := cli.ReadProperty(ObjAnalogInput, 9999, PropPresentValue, nil); err == nil {
		t.Fatal("Expected unknown object error")
	}
	whoIsPkt := EncodeBVLC(BVLCOriginalUnicastNPDU, EncodeNPDU(false, EncodeUnconfirmedRequest(USvcWhoIs, nil)))
	if fds := DescribeFields(whoIsPkt); len(fds) < 5 {
		t.Fatalf("Expected rich DescribeFields for Who-Is, got %+v", fds)
	}
	if _, err := DecodeBVLC([]byte{0x82, 0x0A, 0x00, 0x04}); err == nil {
		t.Fatal("Expected invalid BVLC type error")
	}
}
