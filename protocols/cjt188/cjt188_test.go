package cjt188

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

func TestCJT188VirtualSerialE2E(t *testing.T) {
	r1, w1 := io.Pipe()
	r2, w2 := io.Pipe()
	srvEnd, cliEnd := &pe{r1, w2}, &pe{r2, w1}
	sh, clh := &ch{}, &ch{}
	srv := NewServer(sh)
	srv.openStream = func(core.SerialConfig) (io.ReadWriteCloser, error) { return srvEnd, nil }
	cli := NewClient(clh)
	cli.openStream = func(core.SerialConfig) (io.ReadWriteCloser, error) { return cliEnd, nil }
	sc, cc := DefaultServerConfig(), DefaultClientConfig()
	sc.PortName, cc.PortName = "VCOM1", "VCOM2"
	if err := srv.Start(sc); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Stop() }()
	if err := cli.Start(cc); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cli.Stop() }()

	res, err := cli.Exchange(0x10, "00000000000001", CtrlReadData, []byte{0x90, 0x1F, 0x01})
	if err != nil {
		t.Fatalf("read flow failed: %v", err)
	}
	if res["value"] != "00012345" {
		t.Fatalf("got flow %v, want 00012345", res["value"])
	}
	if _, err := cli.Exchange(0x10, "00000000000001", CtrlWriteData, []byte{0x17, 0xA0, 0x02, 0x99}); err != nil {
		t.Fatalf("valve close failed: %v", err)
	}
	if srv.GetConfig().ValveOpen {
		t.Fatalf("expected valve closed after write")
	}
	for name, h := range map[string]*ch{"server": sh, "client": clh} {
		h.mu.Lock()
		for _, l := range h.logs {
			if (l.Direction == core.DirTX || l.Direction == core.DirRX) && len(l.Fields) == 0 {
				t.Errorf("%s %s log missing Fields: %+v", name, l.Direction, l)
			}
		}
		h.mu.Unlock()
	}
}
