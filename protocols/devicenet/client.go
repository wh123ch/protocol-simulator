package devicenet

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"protosim/core"
	"protosim/protocols/can"
)

type ClientConfig struct {
	core.SerialConfig
	CanBitrate int  `json:"canBitrate"`
	MasterMAC  byte `json:"masterMac"`
	SlaveMAC   byte `json:"slaveMac"`
	BodyFormat byte `json:"bodyFormat"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		SerialConfig: core.DefaultSerialConfig(115200, 8, "N", "1", 1500),
		CanBitrate:   500000,
		MasterMAC:    0,
		SlaveMAC:     10,
		BodyFormat:   BodyFmt8_8,
	}
}

type ClientStatus struct {
	State     string `json:"state"`
	Connected bool   `json:"connected"`
	PortName  string `json:"portName"`
	LastError string `json:"lastError"`
}

type PollTask struct {
	ID         string `json:"id"`
	Enabled    bool   `json:"enabled"`
	OutputHex  string `json:"outputHex"`
	IntervalMs int    `json:"intervalMs"`
	LastValue  string `json:"lastValue"`
	LastError  string `json:"lastError"`
	UpdatedAt  string `json:"updatedAt"`
}

type Client struct {
	host core.Host

	mu        sync.RWMutex
	reqMu     sync.Mutex
	cfg       ClientConfig
	bus       *can.BusTransport
	running   bool
	rxCh      chan can.Frame
	lastError string
	stopCh    chan struct{}

	pollsMu sync.RWMutex
	polls   []PollTask
	wg      sync.WaitGroup
}

func NewClient(host core.Host) *Client {
	return &Client{host: host, cfg: DefaultClientConfig(), rxCh: make(chan can.Frame, 64)}
}

func (c *Client) GetConfig() ClientConfig { c.mu.RLock(); defer c.mu.RUnlock(); return c.cfg }

func (c *Client) Status() ClientStatus {
	c.mu.RLock()
	defer c.mu.RUnlock()
	st := core.ConnStateStopped
	if c.running {
		st = core.ConnStateConnected
	}
	return ClientStatus{State: st, Connected: c.running, PortName: c.cfg.PortName, LastError: c.lastError}
}

func (c *Client) ListPolls() []PollTask {
	c.pollsMu.RLock()
	defer c.pollsMu.RUnlock()
	return append([]PollTask(nil), c.polls...)
}

func (c *Client) SetPolls(tasks []PollTask) []PollTask {
	c.pollsMu.Lock()
	c.polls = append([]PollTask(nil), tasks...)
	c.pollsMu.Unlock()
	return c.ListPolls()
}

func (c *Client) Start(cfg ClientConfig) error {
	cfg.SerialConfig = core.NormalizeSerialConfig(cfg.SerialConfig, 115200, 8, "N", "1", 1500)
	port, err := core.OpenSerial(cfg.SerialConfig)
	if err != nil {
		return err
	}
	return c.StartWithIO(cfg, port, true)
}

func (c *Client) StartWithIO(cfg ClientConfig, rwc io.ReadWriteCloser, initSLCAN bool) error {
	cfg.SerialConfig = core.NormalizeSerialConfig(cfg.SerialConfig, 115200, 8, "N", "1", 1500)
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		_ = rwc.Close()
		return errors.New(core.Tr("DeviceNet 客户端已打开", "DeviceNet client is already open"))
	}
	c.cfg = cfg
	c.running = true
	c.lastError = ""
	c.stopCh = make(chan struct{})
	stopCh := c.stopCh
	c.bus = can.NewBusTransport(rwc, c.onFrame, nil, c.onErr)
	bus := c.bus
	c.mu.Unlock()
	if initSLCAN {
		_, _ = bus.InitSLCAN(cfg.CanBitrate, false)
	}
	c.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "CONNECT", Summary: fmt.Sprintf(core.Tr("已打开 DeviceNet 主站串口 %s", "Opened DeviceNet master serial port %s"), cfg.PortName)})
	c.host.Emit("dn:client_status", c.Status())
	c.wg.Add(1)
	go c.pollLoop(stopCh)
	return nil
}

func (c *Client) Stop() error {
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return nil
	}
	c.running = false
	stopCh := c.stopCh
	bus := c.bus
	c.bus = nil
	c.mu.Unlock()
	if stopCh != nil {
		close(stopCh)
	}
	if bus != nil {
		_ = bus.Close()
	}
	c.wg.Wait()
	c.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "STOP", Summary: core.Tr("DeviceNet 主站串口已关闭", "DeviceNet master serial port closed")})
	c.host.Emit("dn:client_status", c.Status())
	return nil
}

func (c *Client) onErr(rawLine string, err error) {
	c.host.Log(core.FrameLog{
		Direction: core.DirRX, FC: "BAD", Summary: err.Error(),
		RawHex: rawLine, Fields: []core.FieldDetail{{Name: "SLCAN Error", Raw: rawLine, Value: err.Error()}}, IsError: true,
	})
}

func (c *Client) onFrame(rawLine string, f can.Frame) {
	bfmt := c.GetConfig().BodyFormat
	c.host.Log(core.FrameLog{
		Direction: core.DirRX, FC: fmt.Sprintf("0x%03X", f.ID),
		Summary: can.FrameSummary(f),
		RawHex:  strings.TrimRight(rawLine, "\r"),
		Fields:  DescribeFrameFields(f, strings.TrimRight(rawLine, "\r"), bfmt),
		IsError: f.IsErr,
	})
	select {
	case c.rxCh <- f:
	default:
	}
}

func (c *Client) send(f can.Frame, fc string) error {
	c.mu.RLock()
	bus := c.bus
	bfmt := c.cfg.BodyFormat
	c.mu.RUnlock()
	if bus == nil {
		return errors.New(core.Tr("DeviceNet 串口未打开", "DeviceNet serial port is not open"))
	}
	line, err := bus.SendFrame(f)
	if err != nil {
		return err
	}
	c.host.Log(core.FrameLog{
		Direction: core.DirTX, FC: fc,
		Summary: can.FrameSummary(f),
		RawHex:  strings.TrimRight(line, "\r"),
		Fields:  DescribeFrameFields(f, strings.TrimRight(line, "\r"), bfmt),
	})
	return nil
}

func (c *Client) waitForID(want uint32, timeout time.Duration) (can.Frame, error) {
	deadline := time.Now().Add(timeout)
	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			return can.Frame{}, fmt.Errorf(core.Tr("等待 CAN ID 0x%03X 超时", "Timed out waiting for CAN ID 0x%03X"), want)
		}
		select {
		case f := <-c.rxCh:
			if f.ID == want {
				return f, nil
			}
		case <-time.After(rem):
			return can.Frame{}, fmt.Errorf(core.Tr("等待 CAN ID 0x%03X 超时", "Timed out waiting for CAN ID 0x%03X"), want)
		}
	}
}

func (c *Client) drainRX() {
	for {
		select {
		case <-c.rxCh:
		default:
			return
		}
	}
}

func (c *Client) Poll(outputHex string) (map[string]any, error) {
	out, err := parseHex(outputHex)
	if err != nil {
		return nil, err
	}
	c.reqMu.Lock()
	defer c.reqMu.Unlock()
	c.drainRX()
	cfg := c.GetConfig()
	if err := c.send(can.Frame{ID: MakeGroup2ID(cfg.SlaveMAC, 5), DLC: byte(len(out)), Data: out}, "POLL_CMD"); err != nil {
		return nil, err
	}
	rf, err := c.waitForID(MakeGroup1ID(0x3C0, cfg.SlaveMAC), time.Duration(cfg.TimeoutMs)*time.Millisecond)
	if err != nil {
		return nil, err
	}
	return map[string]any{"inputHex": formatHex(rf.Data)}, nil
}

func (c *Client) BitStrobe() (map[string]any, error) {
	c.reqMu.Lock()
	defer c.reqMu.Unlock()
	c.drainRX()
	cfg := c.GetConfig()
	if err := c.send(can.Frame{ID: MakeGroup2ID(cfg.MasterMAC, 0), DLC: 8, Data: make([]byte, 8)}, "STROBE_CMD"); err != nil {
		return nil, err
	}
	rf, err := c.waitForID(MakeGroup1ID(0x380, cfg.SlaveMAC), time.Duration(cfg.TimeoutMs)*time.Millisecond)
	if err != nil {
		return nil, err
	}
	return map[string]any{"inputHex": formatHex(rf.Data)}, nil
}

func (c *Client) Explicit(svc byte, class, instance uint16, hasAttr bool, attr uint16, dataHex string, bodyFmt byte) (map[string]any, error) {
	data, err := parseHex(dataHex)
	if err != nil {
		return nil, err
	}
	c.reqMu.Lock()
	defer c.reqMu.Unlock()
	c.drainRX()
	cfg := c.GetConfig()
	reqBytes := EncodeExplicitReq(cfg.MasterMAC, bodyFmt, svc, class, instance, hasAttr, attr, data)
	if len(reqBytes) > 8 {
		return nil, fmt.Errorf(core.Tr("非分片显式报文超过 8B (%dB)", "Unfragmented explicit message exceeds 8B (%dB)"), len(reqBytes))
	}
	if err := c.send(can.Frame{ID: MakeGroup2ID(cfg.SlaveMAC, 4), DLC: byte(len(reqBytes)), Data: reqBytes}, "EXP_REQ"); err != nil {
		return nil, err
	}
	rf, err := c.waitForID(MakeGroup2ID(cfg.SlaveMAC, 3), time.Duration(cfg.TimeoutMs)*time.Millisecond)
	if err != nil {
		return nil, err
	}
	status := byte(0xFF)
	var payload []byte
	if len(rf.Data) >= 3 {
		status = rf.Data[2]
		payload = rf.Data[3:]
	}
	return map[string]any{"status": fmt.Sprintf("0x%02X", status), "dataHex": formatHex(payload), "rawHex": formatHex(rf.Data)}, nil
}

func (c *Client) UCMMOpen(bodyFmt byte) (map[string]any, error) {
	c.reqMu.Lock()
	defer c.reqMu.Unlock()
	c.drainRX()
	cfg := c.GetConfig()
	req := []byte{cfg.MasterMAC & 0x3F, SvcOpenExplicit, bodyFmt & 0x0F, 0x34}
	if err := c.send(can.Frame{ID: MakeGroup3ID(0x180, cfg.SlaveMAC), DLC: 4, Data: req}, "UCMM_OPEN"); err != nil {
		return nil, err
	}
	rf, err := c.waitForID(MakeGroup3ID(0x140, cfg.MasterMAC), time.Duration(cfg.TimeoutMs)*time.Millisecond)
	if err != nil {
		return nil, err
	}
	cid := uint16(0)
	if len(rf.Data) >= 6 {
		cid = binary.LittleEndian.Uint16(rf.Data[4:6])
	}
	return map[string]any{"connId": cid, "rawHex": formatHex(rf.Data)}, nil
}

func (c *Client) pollLoop(stopCh <-chan struct{}) {
	defer c.wg.Done()
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	last := make(map[string]time.Time)
	for {
		select {
		case <-stopCh:
			return
		case now := <-t.C:
			c.pollsMu.RLock()
			snap := append([]PollTask(nil), c.polls...)
			c.pollsMu.RUnlock()
			changed := false
			for _, task := range snap {
				if !task.Enabled {
					continue
				}
				iv := task.IntervalMs
				if iv < 200 {
					iv = 1000
				}
				if l, ok := last[task.ID]; ok && now.Sub(l) < time.Duration(iv)*time.Millisecond {
					continue
				}
				last[task.ID] = now
				r, err := c.Poll(task.OutputHex)
				c.pollsMu.Lock()
				for j := range c.polls {
					if c.polls[j].ID == task.ID {
						c.polls[j].UpdatedAt = now.Format("15:04:05.000")
						if err != nil {
							c.polls[j].LastError = err.Error()
							c.polls[j].LastValue = ""
						} else {
							c.polls[j].LastError = ""
							c.polls[j].LastValue = fmt.Sprintf("%v", r["inputHex"])
						}
						changed = true
						break
					}
				}
				c.pollsMu.Unlock()
			}
			if changed {
				c.host.Emit("dn:polls", c.ListPolls())
			}
		}
	}
}
