package dlt698

import (
	"io"
	"sync"
	"testing"

	"protosim/core"
)

type pe struct{ r io.ReadCloser; w io.WriteCloser }
func (p *pe) Read(b []byte) (int, error)  { return p.r.Read(b) }
func (p *pe) Write(b []byte) (int, error) { return p.w.Write(b) }
func (p *pe) Close() error                { _ = p.r.Close(); return p.w.Close() }

type ch struct{ mu sync.Mutex; logs []core.FrameLog }
func (h *ch) Log(l core.FrameLog)    { h.mu.Lock(); h.logs = append(h.logs, l); h.mu.Unlock() }
func (h *ch) Emit(string, any)       {}
func (h *ch) NotifyStopped(string)   {}
func (h *ch) ConfigDir() string      { return "" }

func TestDLT698VirtualSerialE2E(t *testing.T) {
	r1, w1 := io.Pipe()
	r2, w2 := io.Pipe()
	srvEnd, cliEnd := &pe{r1, w2}, &pe{r2, w1}
	sh, clh := &ch{}, &ch{}
	srv := NewServer(sh)
	srv.openStream = func(core.SerialConfig) (io.ReadWriteCloser, error) { return srvEnd, nil }
	cli := NewClient(clh)
	cli.openStream = func(core.SerialConfig) (io.ReadWriteCloser, error) { return cliEnd, nil }
	sc, cc := DefaultServerConfig(), DefaultClientConfig()
	sc.Mode, sc.PortName = "serial", "VCOM1"
	cc.Mode, cc.PortName = "serial", "VCOM2"
	if err := srv.Start(sc); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop() }()
	if err := cli.Start(cc); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Stop() }()

	res, err := cli.SendAPDU([]byte{TagGetReq, 0x01, 0x01, 0x00, 0x10, 0x02, 0x00})
	if err != nil {
		t.Fatalf("serial GET failed: %v", err)
	}
	if res["value"] != uint32(123456) {
		t.Fatalf("got %v, want 123456", res["value"])
	}
}
