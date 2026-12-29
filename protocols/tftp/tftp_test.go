package tftp

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"protosim/core"
)

type captureHost struct {
	mu   sync.Mutex
	logs []core.FrameLog
	dir  string
}

func (h *captureHost) Log(l core.FrameLog) {
	h.mu.Lock()
	h.logs = append(h.logs, l)
	h.mu.Unlock()
}
func (h *captureHost) Emit(string, any)     {}
func (h *captureHost) NotifyStopped(string) {}
func (h *captureHost) ConfigDir() string    { return h.dir }
func (h *captureHost) snapshot() []core.FrameLog {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]core.FrameLog, len(h.logs))
	copy(out, h.logs)
	return out
}

func freeUDPPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func assertAllTXRXFields(t *testing.T, label string, logs []core.FrameLog) {
	t.Helper()
	var tx, rx int
	for i, l := range logs {
		if l.Direction != core.DirTX && l.Direction != core.DirRX {
			continue
		}
		if l.Direction == core.DirTX {
			tx++
		} else {
			rx++
		}
		if len(l.Fields) == 0 {
			t.Fatalf("%s log[%d] %s fc=%q has EMPTY Fields", label, i, l.Direction, l.FC)
		}
		for j, f := range l.Fields {
			if f.Name == "" {
				t.Fatalf("%s log[%d] %s field[%d] empty Name", label, i, l.Direction, j)
			}
		}
	}
	if tx == 0 || rx == 0 {
		t.Fatalf("%s expected TX and RX, got TX=%d RX=%d", label, tx, rx)
	}
}

func TestPacketCodecNetASCIIAndFields(t *testing.T) {
	rrq, err := EncodeRequest(OpRRQ, "boot/pxelinux.0", "OCTET", []Option{
		{Key: "BlkSize", Value: "1468"},
		{Key: "TSIZE", Value: "0"},
		{Key: "WindowSize", Value: "8"},
	})
	if err != nil {
		t.Fatal(err)
	}
	p, err := DecodePacket(rrq)
	if err != nil || p.Opcode != OpRRQ || p.Filename != "boot/pxelinux.0" || p.Mode != "octet" || len(p.Options) != 3 {
		t.Fatalf("RRQ decode failed: %+v err=%v", p, err)
	}
	if p.Options[0].Key != "blksize" || p.Options[2].Key != "windowsize" {
		t.Fatalf("expected lower-cased options: %+v", p.Options)
	}

	// NetASCII encode + split-block decode across \r boundary (canonical LF output: both LF and CRLF -> CRLF on wire -> LF)
	src := []byte("hello\nworld\rsolo\r\nend")
	enc := EncodeNetASCII(src)
	wantWire := []byte("hello\r\nworld\r\x00solo\r\nend")
	if !bytes.Equal(enc, wantWire) {
		t.Fatalf("netascii encode mismatch: got %q want %q", enc, wantWire)
	}
	var dec NetASCIIDecoder
	for i := 0; i < len(enc); i++ {
		dec.Write(enc[i : i+1]) // worst-case 1-byte chunks!
	}
	wantDecoded := []byte("hello\nworld\rsolo\nend")
	if !bytes.Equal(dec.Bytes(), wantDecoded) {
		t.Fatalf("netascii roundtrip mismatch: got %q want %q", dec.Bytes(), wantDecoded)
	}

	// DescribeTFTPPacket must never return empty Fields even on malformed packets
	for _, sample := range [][]byte{
		{}, {0x00}, {0x00, 0x99}, {0x00, 0x04, 0x00},
		rrq, EncodeDATA(7, []byte("abc")), EncodeACK(7),
		EncodeERROR(ErrFileNotFound, "not found"),
		EncodeOACK([]Option{{Key: "blksize", Value: "1468"}}),
	} {
		_, _, fields, _ := DescribeTFTPPacket(sample)
		if len(fields) == 0 {
			t.Fatalf("DescribeTFTPPacket(%x) returned empty fields", sample)
		}
	}
}

func TestTFTPE2EModesOptionsWindowAndErrors(t *testing.T) {
	dir := t.TempDir()
	port := freeUDPPort(t)
	sh := &captureHost{dir: dir}
	ch := &captureHost{dir: t.TempDir()}

	srv := NewServer(sh)
	scfg := DefaultServerConfig()
	scfg.Host = "127.0.0.1"
	scfg.Port = port
	scfg.RootDir = dir
	scfg.AllowOptions = true
	scfg.AllowWrite = true
	scfg.AllowOverwrite = false
	scfg.MaxBlkSize = 1428
	scfg.MaxWindowSize = 4
	if err := srv.Start(scfg); err != nil {
		t.Fatal(err)
	}
	defer func() {
		done := make(chan struct{})
		go func() { _ = srv.Stop(); close(done) }()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("TFTP server Stop() hung")
		}
	}()

	// Verify exact 2x 512B multiple file was seeded
	cli := NewClient(ch)
	ccfg := DefaultClientConfig()
	ccfg.Host = "127.0.0.1"
	ccfg.Port = port
	ccfg.TimeoutSec = 1

	// 1. Classic RFC 1350 octet GET (no options, exact 1024B -> trailing 0B DATA block!)
	ccfg.UseOptions = false
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	got1k, tr, err := cli.GetFile("sample_1k.bin", ModeOctet, "")
	if err != nil || len(got1k) != 1024 || tr.BlkSize != 512 || tr.WindowSize != 1 {
		t.Fatalf("classic GET sample_1k.bin failed: err=%v len=%d tr=%+v", err, len(got1k), tr)
	}

	// 2. Classic netascii GET + PUT roundtrip
	asciiWant := []byte("Line 1: Hello TFTP\nLine 2: netascii mode test\nLine 3: end\n")
	gotAscii, _, err := cli.GetFile("sample_netascii.txt", ModeNetASCII, "")
	if err != nil || !bytes.Equal(gotAscii, asciiWant) {
		t.Fatalf("netascii GET failed: err=%v got=%q", err, string(gotAscii))
	}
	if _, err := cli.PutFile("", "uploaded_ascii.txt", ModeNetASCII, []byte("a\nb\rc\n")); err != nil {
		t.Fatalf("netascii PUT failed: %v", err)
	}
	savedAscii, err := os.ReadFile(filepath.Join(dir, "uploaded_ascii.txt"))
	if err != nil || string(savedAscii) != "a\nb\rc\n" {
		t.Fatalf("uploaded netascii mismatch: err=%v got=%q", err, string(savedAscii))
	}

	// 3. RFC 2347/2348/2349/7440 option negotiation (clamped blksize 4096->1428, windowsize 8->4, tsize)
	_ = cli.Stop()
	ccfg.UseOptions = true
	ccfg.BlkSize = 4096
	ccfg.WindowSize = 8
	ccfg.SendTSize = true
	if err := cli.Start(ccfg); err != nil {
		t.Fatal(err)
	}
	big := make([]byte, 20000)
	for i := range big {
		big[i] = byte((i * 31) & 0xFF)
	}
	if tr, err := cli.PutFile("", "big.bin", ModeOctet, big); err != nil || tr.BlkSize != 1428 || tr.WindowSize != 4 {
		t.Fatalf("option PUT big.bin failed: err=%v tr=%+v", err, tr)
	}
	gotBig, tr, err := cli.GetFile("big.bin", ModeOctet, "")
	if err != nil || !bytes.Equal(gotBig, big) || tr.BlkSize != 1428 || tr.WindowSize != 4 || tr.TotalSize != 20000 {
		t.Fatalf("option GET big.bin failed: err=%v len=%d tr=%+v", err, len(gotBig), tr)
	}

	// 4. Error codes: File not found (1), Path traversal (2), File already exists (6), Illegal mail mode (4), Duplicate opt (8)
	if _, _, err := cli.GetFile("no_such_file.bin", ModeOctet, ""); err == nil || !strings.Contains(err.Error(), "1") {
		t.Fatalf("expected ERROR 1, got %v", err)
	}
	if _, _, err := cli.GetFile("../outside.txt", ModeOctet, ""); err == nil || !strings.Contains(err.Error(), "2") {
		t.Fatalf("expected ERROR 2, got %v", err)
	}
	if _, err := cli.PutFile("", "big.bin", ModeOctet, []byte("overwrite")); err == nil || !strings.Contains(err.Error(), "6") {
		t.Fatalf("expected ERROR 6 (no overwrite), got %v", err)
	}
	if _, _, err := cli.GetFile("README.txt", ModeMail, ""); err == nil || !strings.Contains(err.Error(), "4") {
		t.Fatalf("expected ERROR 4 (mail obsolete), got %v", err)
	}

	// Raw duplicate option -> ERROR 8
	dupRRQ, _ := EncodeRequest(OpRRQ, "README.txt", ModeOctet, []Option{{Key: "blksize", Value: "512"}, {Key: "blksize", Value: "1024"}})
	srvAddr, _ := net.ResolveUDPAddr("udp", "127.0.0.1:"+strconvItoa(port))
	rawConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer rawConn.Close()
	_, _ = rawConn.WriteToUDP(dupRRQ, srvAddr)
	_ = rawConn.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 1024)
	n, _, err := rawConn.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("expected ERROR 8 reply: %v", err)
	}
	ep, err := DecodePacket(buf[:n])
	if err != nil || ep.Opcode != OpERROR || ep.ErrCode != ErrOptionNegFailed {
		t.Fatalf("expected ERROR 8, got %+v err=%v", ep, err)
	}

	_ = cli.Stop()
	assertAllTXRXFields(t, "tftp/server", sh.snapshot())
	assertAllTXRXFields(t, "tftp/client", ch.snapshot())
}

func strconvItoa(n int) string {
	return net.JoinHostPort("", string(intToDigits(n)))[1:]
}

func intToDigits(n int) []byte {
	if n == 0 {
		return []byte{'0'}
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return b[i:]
}
