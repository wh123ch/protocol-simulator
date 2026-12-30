package can

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"protosim/core"
)

type ClientConfig struct {
	core.SerialConfig
	CanBitrate int  `json:"canBitrate"`
	ListenOnly bool `json:"listenOnly"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		SerialConfig: core.DefaultSerialConfig(115200, 8, "N", "1", 1000),
		CanBitrate:   500000,
	}
}

type ClientStatus struct {
	State      string `json:"state"`
	Connected  bool   `json:"connected"`
	PortName   string `json:"portName"`
	CanBitrate int    `json:"canBitrate"`
	RxFrames   uint64 `json:"rxFrames"`
	TxFrames   uint64 `json:"txFrames"`
	ErrFrames  uint64 `json:"errFrames"`
	LastError  string `json:"lastError"`
}

type PollTask struct {
	ID         string `json:"id"`
	Enabled    bool   `json:"enabled"`
	CanID      uint32 `json:"canId"`
	IsExt      bool   `json:"isExt"`
	IsRTR      bool   `json:"isRTR"`
	DLC        byte   `json:"dlc"`
	DataHex    string `json:"dataHex"`
	IntervalMs int    `json:"intervalMs"`
	LastValue  string `json:"lastValue"`
	LastError  string `json:"lastError"`
	UpdatedAt  string `json:"updatedAt"`
}

type Client struct {
	host core.Host

	mu        sync.RWMutex
	cfg       ClientConfig
	bus       *BusTransport
	running   bool
	rxFrames  uint64
	txFrames  uint64
	errFrames uint64
	lastError string
	stopCh    chan struct{}

	pollsMu sync.RWMutex
	polls   []PollTask
	wg      sync.WaitGroup
}

func NewClient(host core.Host) *Client {
	return &Client{host: host, cfg: DefaultClientConfig()}
}

func (c *Client) GetConfig() ClientConfig { c.mu.RLock(); defer c.mu.RUnlock(); return c.cfg }

func (c *Client) Status() ClientStatus {
	c.mu.RLock()
	defer c.mu.RUnlock()
	st := core.ConnStateStopped
	if c.running {
		st = core.ConnStateConnected
	}
	return ClientStatus{
		State:      st,
		Connected:  c.running,
		PortName:   c.cfg.PortName,
		CanBitrate: c.cfg.CanBitrate,
		RxFrames:   c.rxFrames,
		TxFrames:   c.txFrames,
		ErrFrames:  c.errFrames,
		LastError:  c.lastError,
	}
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
	cfg.SerialConfig = core.NormalizeSerialConfig(cfg.SerialConfig, 115200, 8, "N", "1", 1000)
	if _, ok := SLCANBitrateTable[cfg.CanBitrate]; !ok {
		cfg.CanBitrate = 500000
	}
	port, err := core.OpenSerial(cfg.SerialConfig)
	if err != nil {
		return err
	}
	return c.StartWithIO(cfg, port, true)
}

func (c *Client) StartWithIO(cfg ClientConfig, rwc io.ReadWriteCloser, initSLCAN bool) error {
	cfg.SerialConfig = core.NormalizeSerialConfig(cfg.SerialConfig, 115200, 8, "N", "1", 1000)
	if _, ok := SLCANBitrateTable[cfg.CanBitrate]; !ok {
		cfg.CanBitrate = 500000
	}
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		_ = rwc.Close()
		return errors.New(core.Tr("CAN 客户端已打开", "CAN client is already open"))
	}
	c.cfg = cfg
	c.running = true
	c.lastError = ""
	c.stopCh = make(chan struct{})
	stopCh := c.stopCh
	c.bus = NewBusTransport(rwc, c.onFrame, c.onCtrl, c.onErr)
	bus := c.bus
	c.mu.Unlock()

	if initSLCAN {
		cmds, err := bus.InitSLCAN(cfg.CanBitrate, cfg.ListenOnly)
		if err != nil {
			c.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "ERROR", Summary: core.Tr("SLCAN 初始化失败: ", "SLCAN init failed: ") + err.Error(), IsError: true})
		} else {
			for _, cmd := range cmds {
				c.host.Log(core.FrameLog{
					Direction: core.DirTX,
					FC:        "CTRL:" + cmd[:1],
					Summary:   fmt.Sprintf(core.Tr("SLCAN 初始化命令 %s", "SLCAN init command %s"), strings.TrimRight(cmd, "\r")),
					RawHex:    strings.TrimRight(cmd, "\r"),
					Fields:    DescribeSLCANFields(cmd),
				})
			}
		}
	}
	c.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		FC:        "CONNECT",
		Summary:   fmt.Sprintf(core.Tr("已打开 CAN SLCAN 串口 %s (%s, CAN %dk)", "Opened CAN SLCAN serial port %s (%s, CAN %dk)"), cfg.PortName, core.FormatSerialSummary(cfg.SerialConfig), cfg.CanBitrate/1000),
	})
	c.host.Emit("can:client_status", c.Status())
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
		_ = bus.SendRaw("C\r")
		_ = bus.Close()
	}
	c.wg.Wait()
	c.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "STOP", Summary: core.Tr("CAN SLCAN 串口已关闭", "CAN SLCAN serial port closed")})
	c.host.Emit("can:client_status", c.Status())
	return nil
}

func (c *Client) SendFrame(f Frame) (string, error) {
	c.mu.RLock()
	bus := c.bus
	c.mu.RUnlock()
	if bus == nil {
		return "", errors.New(core.Tr("CAN 串口未打开", "CAN serial port is not open"))
	}
	line, err := bus.SendFrame(f)
	if err != nil {
		return "", err
	}
	c.mu.Lock()
	c.txFrames++
	c.mu.Unlock()
	fc := "DATA"
	if f.IsRTR {
		fc = "RTR"
	} else if f.IsErr {
		fc = "ERR"
	}
	c.host.Log(core.FrameLog{
		Direction: core.DirTX,
		FC:        fc,
		Summary:   FrameSummary(f),
		RawHex:    strings.TrimRight(line, "\r"),
		Fields:    DescribeFrameFields(f, line),
	})
	c.host.Emit("can:client_status", c.Status())
	return strings.TrimRight(line, "\r"), nil
}

func (c *Client) SendRawSLCAN(cmd string) error {
	c.mu.RLock()
	bus := c.bus
	c.mu.RUnlock()
	if bus == nil {
		return errors.New(core.Tr("CAN 串口未打开", "CAN serial port is not open"))
	}
	if !strings.HasSuffix(cmd, "\r") {
		cmd += "\r"
	}
	if err := bus.SendRaw(cmd); err != nil {
		return err
	}
	c.host.Log(core.FrameLog{
		Direction: core.DirTX,
		FC:        "CTRL",
		Summary:   fmt.Sprintf(core.Tr("SLCAN 指令 %s", "SLCAN command %s"), strings.TrimRight(cmd, "\r")),
		RawHex:    strings.TrimRight(cmd, "\r"),
		Fields:    DescribeSLCANFields(cmd),
	})
	return nil
}

func (c *Client) onFrame(rawLine string, f Frame) {
	c.mu.Lock()
	c.rxFrames++
	if f.IsErr {
		c.errFrames++
	}
	c.mu.Unlock()
	fc := "DATA"
	if f.IsRTR {
		fc = "RTR"
	} else if f.IsErr {
		fc = "ERR"
	}
	c.host.Log(core.FrameLog{
		Direction: core.DirRX,
		FC:        fc,
		Summary:   FrameSummary(f),
		RawHex:    strings.TrimRight(rawLine, "\r"),
		Fields:    DescribeFrameFields(f, rawLine),
		IsError:   f.IsErr,
	})
	c.host.Emit("can:client_status", c.Status())
}

func (c *Client) onCtrl(rawLine string, ctrl string) {
	c.host.Log(core.FrameLog{
		Direction: core.DirRX,
		FC:        "CTRL",
		Summary:   fmt.Sprintf(core.Tr("SLCAN 控制回显 %s", "SLCAN control echo %s"), ctrl),
		RawHex:    strings.TrimRight(rawLine, "\r"),
		Fields:    DescribeSLCANFields(rawLine),
	})
}

func (c *Client) onErr(rawLine string, err error) {
	c.mu.Lock()
	c.errFrames++
	c.lastError = err.Error()
	c.mu.Unlock()
	c.host.Log(core.FrameLog{
		Direction: core.DirRX,
		FC:        "BAD",
		Summary:   err.Error(),
		RawHex:    strings.TrimRight(rawLine, "\r\a"),
		Fields:    []core.FieldDetail{{Name: "SLCAN Error", Raw: strings.TrimRight(rawLine, "\r\a"), Value: err.Error()}},
		IsError:   true,
	})
	c.host.Emit("can:client_status", c.Status())
}

func (c *Client) pollLoop(stopCh <-chan struct{}) {
	defer c.wg.Done()
	t := time.NewTicker(100 * time.Millisecond)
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
				if iv < 100 {
					iv = 1000
				}
				if l, ok := last[task.ID]; ok && now.Sub(l) < time.Duration(iv)*time.Millisecond {
					continue
				}
				last[task.ID] = now
				data, _ := ParseHexBytes(task.DataHex)
				dlc := task.DLC
				if !task.IsRTR {
					dlc = byte(len(data))
				}
				line, err := c.SendFrame(Frame{ID: task.CanID, IsExt: task.IsExt, IsRTR: task.IsRTR, DLC: dlc, Data: data})
				c.pollsMu.Lock()
				for j := range c.polls {
					if c.polls[j].ID == task.ID {
						c.polls[j].UpdatedAt = now.Format("15:04:05.000")
						if err != nil {
							c.polls[j].LastError = err.Error()
							c.polls[j].LastValue = ""
						} else {
							c.polls[j].LastError = ""
							c.polls[j].LastValue = "TX " + line
						}
						changed = true
						break
					}
				}
				c.pollsMu.Unlock()
			}
			if changed {
				c.host.Emit("can:polls", c.ListPolls())
			}
		}
	}
}
