package hartip

import (
	"crypto/tls"
	"encoding/binary"
	"math"
	"net"
	"testing"
)

func TestHARTIPExtensions(t *testing.T) {
	srv := NewServer(nil)
	cfg := DefaultServerConfig()
	cfg.Tag = "TT-101"
	srv.ApplyConfig(cfg)

	ln, err := srv.ListenTLS("127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenTLS: %v", err)
	}
	defer srv.Stop()

	conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("tls dial: %v", err)
	}
	defer conn.Close()

	// Session Initiate
	initFrame := EncodeFrame(Frame{Version: Version1, MsgType: MsgTypeRequest, MsgID: MsgIDSessionInitiate, SeqNum: 1, Payload: []byte{1, 0, 0, 0x75, 0x30}})
	if _, err := conn.Write(initFrame); err != nil {
		t.Fatal(err)
	}
	if resp, err := ReadFrame(conn); err != nil || resp.Status != StatusOK {
		t.Fatalf("session init failed: resp=%+v err=%v", resp, err)
	}

	sendCmd := func(seq uint16, cmd byte, data []byte) []byte {
		hp := EncodeHARTPDU(HARTPDU{Delimiter: 0x02, Addr: []byte{0}, Command: cmd, Data: data})
		raw := EncodeFrame(Frame{Version: Version1, MsgType: MsgTypeRequest, MsgID: MsgIDPassThrough, SeqNum: seq, Payload: hp})
		if _, err := conn.Write(raw); err != nil {
			t.Fatal(err)
		}
		resp, err := ReadFrame(conn)
		if err != nil || resp.Status != StatusOK {
			t.Fatalf("cmd %d frame failed: %+v err=%v", cmd, resp, err)
		}
		pdu, err := DecodeHARTPDU(resp.Payload)
		if err != nil {
			t.Fatalf("cmd %d decode pdu: %v", cmd, err)
		}
		return pdu.Data
	}

	// CMD 11 matching tag -> RC=0
	if d := sendCmd(2, 11, PackASCII("TT-101", 6)); d[0] != 0 || len(d) < 14 {
		t.Fatalf("CMD 11 match failed: %x", d)
	}
	// CMD 11 mismatching tag -> RC=16
	if d := sendCmd(3, 11, PackASCII("WRONG1", 6)); d[0] != 16 {
		t.Fatalf("CMD 11 mismatch expected RC=16, got %d", d[0])
	}
	// CMD 15 Read Device Info
	if d := sendCmd(4, 15, nil); d[0] != 0 || len(d) < 20 {
		t.Fatalf("CMD 15 failed: %x", d)
	}
	// CMD 19 Write Final Assembly
	if d := sendCmd(5, 19, []byte{0x12, 0x34, 0x56}); d[0] != 0 || srv.GetConfig().FinalAssembly != 0x123456 {
		t.Fatalf("CMD 19 failed: %x fa=%x", d, srv.GetConfig().FinalAssembly)
	}
	// CMD 35 Write PV Range
	rng := make([]byte, 9)
	rng[0] = 32 // degC
	binary.BigEndian.PutUint32(rng[1:5], math.Float32bits(200.0))
	binary.BigEndian.PutUint32(rng[5:9], math.Float32bits(-20.0))
	if d := sendCmd(6, 35, rng); d[0] != 0 || srv.GetConfig().UpperRange != 200.0 || srv.GetConfig().LowerRange != -20.0 {
		t.Fatalf("CMD 35 failed: %x ur=%v lr=%v", d, srv.GetConfig().UpperRange, srv.GetConfig().LowerRange)
	}
	// Write protect rejects CMD 19 with RC=7
	wp := srv.GetConfig()
	wp.WriteProtect = true
	srv.ApplyConfig(wp)
	if d := sendCmd(7, 19, []byte{0, 0, 1}); d[0] != 7 {
		t.Fatalf("CMD 19 write protect expected RC=7, got %d", d[0])
	}

	// Read Audit Log (MsgID=0x05)
	if _, err := conn.Write(EncodeFrame(Frame{Version: Version1, MsgType: MsgTypeRequest, MsgID: MsgIDReadAuditLog, SeqNum: 8})); err != nil {
		t.Fatal(err)
	}
	auditResp, err := ReadFrame(conn)
	if err != nil || auditResp.MsgID != MsgIDReadAuditLog || len(auditResp.Payload) != 16 {
		t.Fatalf("audit log failed: %+v err=%v", auditResp, err)
	}
	if sessions := binary.BigEndian.Uint64(auditResp.Payload[8:16]); sessions != 1 {
		t.Fatalf("expected sessions=1, got %d", sessions)
	}

	// BuildBurstPublish (MsgType=0x02)
	burstRaw := srv.BuildBurstPublish(9)
	bf, err := DecodeFrameBytes(burstRaw)
	if err != nil || bf.MsgType != MsgTypePublish || bf.SeqNum != 9 {
		t.Fatalf("burst publish failed: %+v err=%v", bf, err)
	}

	// Verify Stop closes TLS listener cleanly
	_ = srv.Stop()
	if c, err := net.Dial("tcp", ln.Addr().String()); err == nil {
		_ = c.Close()
		t.Fatalf("expected TLS listener closed after Stop")
	}
}
