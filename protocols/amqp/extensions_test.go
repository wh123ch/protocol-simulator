package amqp

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

func TestAMQPExtensions(t *testing.T) {
	srv := NewServer(nil)
	tlsLn, err := srv.ListenTLS("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()

	// 1. AMQP 1.0 over TLS (5671-style) performative handshake & transfer -> disposition(accepted)
	tc, err := tls.Dial("tcp", tlsLn.Addr().String(), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tc.Write(AMQP10Header); err != nil {
		t.Fatal(err)
	}
	var hdr [8]byte
	if _, err := io.ReadFull(tc, hdr[:]); err != nil || string(hdr[:]) != string(AMQP10Header) {
		t.Fatalf("AMQP 1.0 header mismatch: %x err=%v", hdr, err)
	}
	send10 := func(ch uint16, code byte, fields [][]byte, want byte) {
		if _, err := tc.Write(EncodeAMQP10Frame(ch, code, fields, nil)); err != nil {
			t.Fatal(err)
		}
		_, got, _, err := ReadAMQP10Frame(tc)
		if err != nil || got != want {
			t.Fatalf("AMQP 1.0 perf 0x%02X expected reply 0x%02X, got 0x%02X err=%v", code, want, got, err)
		}
	}
	send10(0, PerfOpen, [][]byte{AMQP10Str("cli-10")}, PerfOpen)
	send10(1, PerfBegin, [][]byte{AMQP10Null(), AMQP10UInt(0), AMQP10UInt(100), AMQP10UInt(100)}, PerfBegin)
	send10(1, PerfAttach, [][]byte{AMQP10Str("lnk"), AMQP10UInt(0), AMQP10Bool(false)}, PerfAttach)
	send10(1, PerfTransfer, [][]byte{AMQP10UInt(0), AMQP10UInt(0)}, PerfDisposition)
	send10(1, PerfDetach, [][]byte{AMQP10UInt(0), AMQP10Bool(true)}, PerfDetach)
	if _, err := tc.Write(EncodeAMQP10Frame(0, PerfClose, nil, nil)); err != nil {
		t.Fatal(err)
	}
	_ = tc.Close()

	// 2. AMQP 0-9-1 Confirm.Select + Basic.Get + Basic.Nack(requeue) + Basic.Ack
	cfg := DefaultServerConfig()
	cfg.Host, cfg.Port = "127.0.0.1", 0
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Port = ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	if err := srv.Start(cfg); err != nil {
		t.Fatal(err)
	}
	cli := NewClient(nil)
	ccfg := DefaultClientConfig()
	ccfg.Host, ccfg.Port = "127.0.0.1", cfg.Port
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	defer cli.Stop()

	// Use raw connection inside test to verify Confirm.SelectOk, Ack, GetOk, GetEmpty deterministically
	conn, err := net.DialTimeout("tcp", srv.ListenAddr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = conn.Write(ProtoHeader)
	_, _, _, _ = readFrame(conn) // Start
	var okArgs []byte
	okArgs = append(okArgs, 0, 0, 0, 0)
	okArgs = putShortStr(okArgs, "PLAIN")
	okArgs = putLongStr(okArgs, "\x00guest\x00guest")
	okArgs = putShortStr(okArgs, "en_US")
	_ = writeFrame(conn, FrameMethod, 0, putMethod(10, 11, okArgs))
	_, _, _, _ = readFrame(conn) // Tune
	_ = writeFrame(conn, FrameMethod, 0, putMethod(10, 31, []byte{0x07, 0xFF, 0, 2, 0, 0, 0, 60}))
	_ = writeFrame(conn, FrameMethod, 0, putMethod(10, 40, append(putShortStr(nil, "/"), 0, 0)))
	_, _, _, _ = readFrame(conn) // OpenOk
	_ = writeFrame(conn, FrameMethod, 1, putMethod(20, 10, []byte{0}))
	_, _, _, _ = readFrame(conn) // Channel.OpenOk

	// Confirm.Select -> Confirm.SelectOk (85, 11)
	_ = writeFrame(conn, FrameMethod, 1, putMethod(85, 10, []byte{0}))
	_, _, pl, err := readFrame(conn)
	if err != nil || binary.BigEndian.Uint16(pl[0:2]) != 85 || binary.BigEndian.Uint16(pl[2:4]) != 11 {
		t.Fatalf("expected Confirm.SelectOk, got %x err=%v", pl, err)
	}
	// Declare queue q1 & publish message via default exchange -> expect Basic.Ack (60, 80)
	_ = writeFrame(conn, FrameMethod, 1, putMethod(50, 10, append(append([]byte{0, 0}, putShortStr(nil, "q1")...), 0, 0, 0, 0, 0)))
	_, _, _, _ = readFrame(conn) // Queue.DeclareOk
	pargs := append(append([]byte{0, 0}, putShortStr(nil, "")...), putShortStr(nil, "q1")...)
	pargs = append(pargs, 0)
	_ = writeFrame(conn, FrameMethod, 1, putMethod(60, 40, pargs))
	_ = buildContentFrames(conn, 1, []byte("hello-confirm"))
	_, _, pl, err = readFrame(conn)
	if err != nil || binary.BigEndian.Uint16(pl[0:2]) != 60 || binary.BigEndian.Uint16(pl[2:4]) != 80 {
		t.Fatalf("expected publisher confirm Basic.Ack, got %x err=%v", pl, err)
	}
	// Basic.Get -> GetOk (60, 71) + header + body
	_ = writeFrame(conn, FrameMethod, 1, putMethod(60, 70, append(append([]byte{0, 0}, putShortStr(nil, "q1")...), 0)))
	_, _, pl, err = readFrame(conn)
	if err != nil || binary.BigEndian.Uint16(pl[0:2]) != 60 || binary.BigEndian.Uint16(pl[2:4]) != 71 {
		t.Fatalf("expected Basic.GetOk, got %x err=%v", pl, err)
	}
	tag := binary.BigEndian.Uint64(pl[4:12])
	_, _, _, _ = readFrame(conn) // header
	_, _, body, _ := readFrame(conn)
	if string(body) != "hello-confirm" {
		t.Fatalf("unexpected GetOk body: %q", body)
	}
	// Basic.Nack(requeue=true) puts message back
	var nack [9]byte
	binary.BigEndian.PutUint64(nack[0:8], tag)
	nack[8] = 0x02 // requeue
	_ = writeFrame(conn, FrameMethod, 1, putMethod(60, 120, nack[:]))
	time.Sleep(30 * time.Millisecond)

	// Second Basic.Get retrieves requeued message, then Basic.Ack clears it
	_ = writeFrame(conn, FrameMethod, 1, putMethod(60, 70, append(append([]byte{0, 0}, putShortStr(nil, "q1")...), 0)))
	_, _, pl, err = readFrame(conn)
	if err != nil || binary.BigEndian.Uint16(pl[2:4]) != 71 {
		t.Fatalf("expected requeued GetOk, got %x err=%v", pl, err)
	}
	tag2 := binary.BigEndian.Uint64(pl[4:12])
	_, _, _, _ = readFrame(conn)
	_, _, body, _ = readFrame(conn)
	if string(body) != "hello-confirm" {
		t.Fatalf("unexpected requeued body: %q", body)
	}
	var ack [9]byte
	binary.BigEndian.PutUint64(ack[0:8], tag2)
	_ = writeFrame(conn, FrameMethod, 1, putMethod(60, 80, ack[:]))

	// Third Basic.Get returns GetEmpty (60, 72)
	_ = writeFrame(conn, FrameMethod, 1, putMethod(60, 70, append(append([]byte{0, 0}, putShortStr(nil, "q1")...), 1)))
	_, _, pl, err = readFrame(conn)
	if err != nil || binary.BigEndian.Uint16(pl[2:4]) != 72 {
		t.Fatalf("expected Basic.GetEmpty, got %x err=%v", pl, err)
	}
}
