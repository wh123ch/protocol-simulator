package core

import (
	"encoding/binary"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestTCPReqRespClientIdleDisconnectAndAutoReconnect(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()

	var srvConn atomic.Value
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		srvConn.Store(c)
	}()

	var discCount atomic.Int32
	var reconnOK atomic.Int32
	cli := NewTCPReqRespClient(TCPReqRespOptions{
		AutoReconnect:     true,
		ReconnectInterval: 500 * time.Millisecond,
		RequestTimeout:    time.Second,
		DialAndHandshake: func() (net.Conn, error) {
			return net.DialTimeout("tcp", addr, time.Second)
		},
		ReadFrame: func(conn net.Conn) ([]byte, error) {
			var hdr [2]byte
			if _, err := io.ReadFull(conn, hdr[:]); err != nil {
				return nil, err
			}
			n := binary.BigEndian.Uint16(hdr[:])
			buf := make([]byte, n)
			if _, err := io.ReadFull(conn, buf); err != nil {
				return nil, err
			}
			return buf, nil
		},
		OnDisconnected: func(peer string, err error, willReconnect bool) {
			discCount.Add(1)
		},
		OnReconnectResult: func(peer string, err error) {
			if err == nil {
				reconnOK.Add(1)
			}
		},
	})

	if _, err := cli.Start(); err != nil {
		_ = ln.Close()
		t.Fatal(err)
	}
	defer cli.Stop(nil)

	<-acceptDone
	// Close server while client is completely idle.
	_ = ln.Close()
	if c, ok := srvConn.Load().(net.Conn); ok && c != nil {
		_ = c.Close()
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		st, _, connOK, _ := cli.State()
		if discCount.Load() == 1 && st == ConnStateReconnecting && !connOK {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if st, _, _, _ := cli.State(); discCount.Load() != 1 || st != ConnStateReconnecting {
		t.Fatalf("expected 1 disconnect and reconnecting state, disc=%d state=%s", discCount.Load(), st)
	}

	// Start echo server on same address and verify automatic reconnect + roundtrip.
	ln2, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	go func() {
		c, err := ln2.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var hdr [2]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return
		}
		n := binary.BigEndian.Uint16(hdr[:])
		buf := make([]byte, n)
		if _, err := io.ReadFull(c, buf); err != nil {
			return
		}
		_, _ = c.Write(append(hdr[:], buf...))
	}()

	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		st, _, _, _ := cli.State()
		if reconnOK.Load() >= 1 && st == ConnStateConnected {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if st, _, _, _ := cli.State(); reconnOK.Load() < 1 || st != ConnStateConnected {
		t.Fatalf("expected reconnect to connected, ok=%d state=%s", reconnOK.Load(), st)
	}

	tx := []byte{0x00, 0x02, 'O', 'K'}
	rx, err := cli.RoundTrip(tx, time.Second, nil)
	if err != nil || string(rx) != "OK" {
		t.Fatalf("RoundTrip after reconnect failed: rx=%q err=%v", rx, err)
	}
}
