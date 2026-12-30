package can

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"sync"
	"time"

	"protosim/core"
)

// BusTransport abstracts a Lawicel SLCAN ASCII serial channel (\r-terminated).
// It is reused by protocols/can, protocols/canopen, and protocols/devicenet.
type BusTransport struct {
	mu      sync.Mutex
	wmu     sync.Mutex
	rwc     io.ReadWriteCloser
	closed  bool
	onFrame func(rawLine string, frame Frame)
	onCtrl  func(rawLine string, cmd string)
	onErr   func(rawLine string, err error)
	stopCh  chan struct{}
	wg      sync.WaitGroup
}

// NewBusTransport wraps an opened serial port or in-memory io.Pipe.
func NewBusTransport(rwc io.ReadWriteCloser, onFrame func(string, Frame), onCtrl func(string, string), onErr func(string, error)) *BusTransport {
	t := &BusTransport{
		rwc:     rwc,
		onFrame: onFrame,
		onCtrl:  onCtrl,
		onErr:   onErr,
		stopCh:  make(chan struct{}),
	}
	t.wg.Add(1)
	go t.readLoop()
	return t
}

// SendRaw writes a raw ASCII line (appending '\r' if absent).
func (t *BusTransport) SendRaw(line string) error {
	if !strings.HasSuffix(line, "\r") {
		line += "\r"
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	t.mu.Lock()
	rwc := t.rwc
	closed := t.closed
	t.mu.Unlock()
	if closed || rwc == nil {
		return errors.New(core.Tr("SLCAN 串口未打开", "SLCAN serial port is not open"))
	}
	_, err := rwc.Write([]byte(line))
	return err
}

// SendFrame encodes a CAN Frame as SLCAN ASCII and sends it on the serial line.
func (t *BusTransport) SendFrame(f Frame) (string, error) {
	line, err := EncodeSLCAN(f)
	if err != nil {
		return "", err
	}
	if err := t.SendRaw(line); err != nil {
		return "", err
	}
	return line, nil
}

// InitSLCAN sends standard Lawicel startup commands (C -> S<n> -> O/L).
func (t *BusTransport) InitSLCAN(bitrate int, listenOnly bool) ([]string, error) {
	scmd, err := BitrateCmd(bitrate)
	if err != nil {
		return nil, err
	}
	openCmd := "O\r"
	if listenOnly {
		openCmd = "L\r"
	}
	cmds := []string{"C\r", scmd, openCmd}
	for _, c := range cmds {
		if err := t.SendRaw(c); err != nil {
			return cmds, err
		}
		time.Sleep(15 * time.Millisecond)
	}
	return cmds, nil
}

// Close closes the underlying serial stream and waits for readLoop to finish.
func (t *BusTransport) Close() error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil
	}
	t.closed = true
	rwc := t.rwc
	t.rwc = nil
	close(t.stopCh)
	t.mu.Unlock()
	var err error
	if rwc != nil {
		err = rwc.Close()
	}
	t.wg.Wait()
	return err
}

func (t *BusTransport) readLoop() {
	defer t.wg.Done()
	var acc bytes.Buffer
	buf := make([]byte, 256)
	for {
		t.mu.Lock()
		rwc := t.rwc
		closed := t.closed
		t.mu.Unlock()
		if closed || rwc == nil {
			return
		}
		n, err := rwc.Read(buf)
		if n > 0 {
			for _, b := range buf[:n] {
				if b == '\r' || b == '\n' {
					if acc.Len() == 0 {
						continue
					}
					line := acc.String() + "\r"
					acc.Reset()
					t.dispatch(line)
				} else if b == '\a' {
					// BEL indicates SLCAN error/NACK per slcan-core.c:455
					if t.onErr != nil {
						t.onErr(acc.String()+"\a", errors.New(core.Tr("SLCAN 适配器返回 BEL (0x07) 拒绝/错误", "SLCAN adapter returned BEL (0x07) NACK/error")))
					}
					acc.Reset()
				} else {
					if acc.Len() < 128 {
						acc.WriteByte(b)
					} else {
						acc.Reset()
					}
				}
			}
		}
		if err != nil {
			select {
			case <-t.stopCh:
				return
			default:
			}
			if errors.Is(err, io.EOF) {
				// On real OS serial ports with read timeout, Read may return (0, nil) or timeout;
				// on io.Pipe EOF means peer closed.
				return
			}
			if strings.Contains(strings.ToLower(err.Error()), "timeout") {
				continue
			}
			return
		}
	}
}

func (t *BusTransport) dispatch(line string) {
	f, isCtrl, ctrl, err := DecodeSLCAN(line)
	if err != nil {
		if t.onErr != nil {
			t.onErr(line, err)
		}
		return
	}
	if isCtrl {
		if t.onCtrl != nil {
			t.onCtrl(line, ctrl)
		}
		return
	}
	if t.onFrame != nil {
		t.onFrame(line, f)
	}
}
