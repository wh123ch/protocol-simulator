package modbusrtu

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
	"protosim/protocols/modbustcp"
)

// RequestParams describes one structured Modbus-RTU master request.
type RequestParams struct {
	SlaveAddr    uint8    `json:"slaveAddr"`
	FC           uint8    `json:"fc"`
	Address      uint16   `json:"address"`
	Quantity     uint16   `json:"quantity"`
	SingleBit    bool     `json:"singleBit"`
	SingleReg    uint16   `json:"singleReg"`
	MultiBits    []bool   `json:"multiBits"`
	MultiRegs    []uint16 `json:"multiRegs"`
	AndMask      uint16   `json:"andMask"`
	OrMask       uint16   `json:"orMask"`
	WriteAddress uint16   `json:"writeAddress"`
	SubFunc      uint16   `json:"subFunc"`
	DiagData     uint16   `json:"diagData"`
	ReadDevID    uint8    `json:"readDevIdCode"`
	ObjectID     uint8    `json:"objectId"`
}

// PollTask defines a periodic master query over serial line.
type PollTask struct {
	ID         string        `json:"id"`
	Enabled    bool          `json:"enabled"`
	Name       string        `json:"name"`
	IntervalMs int           `json:"intervalMs"`
	Request    RequestParams `json:"request"`
	LastValue  string        `json:"lastValue"`
	LastError  string        `json:"lastError"`
	UpdatedAt  string        `json:"updatedAt"`
}

// ClientStatus exposes real-time master stats.
type ClientStatus struct {
	State     string `json:"state"`
	PortName  string `json:"portName"`
	LineSpec  string `json:"lineSpec"`
	LastError string `json:"lastError"`
	TotalSent uint64 `json:"totalSent"`
	TotalOk   uint64 `json:"totalOk"`
	TotalExc  uint64 `json:"totalExc"`
	TotalErr  uint64 `json:"totalErr"`
}

// Client implements a real serial Modbus-RTU master (no TCP passthrough).
type Client struct {
	host       core.Host
	openStream func(core.SerialConfig) (io.ReadWriteCloser, error)

	mu        sync.RWMutex
	cfg       ClientConfig
	running   bool
	port      io.ReadWriteCloser
	reader    *rtuStreamReader
	lastError string
	stopCh    chan struct{}
	wg        sync.WaitGroup

	ioMu    sync.Mutex
	pollsMu sync.RWMutex
	polls   []PollTask

	sentCnt atomic.Uint64
	okCnt   atomic.Uint64
	excCnt  atomic.Uint64
	errCnt  atomic.Uint64
}

func NewClient(host core.Host) *Client {
	return &Client{
		host:       host,
		cfg:        DefaultClientConfig(),
		openStream: core.OpenSerial,
	}
}

func (c *Client) GetConfig() ClientConfig { c.mu.RLock(); defer c.mu.RUnlock(); return c.cfg }

func (c *Client) Status() ClientStatus {
	c.mu.RLock()
	defer c.mu.RUnlock()
	st := core.ConnStateStopped
	if c.running && c.port != nil {
		st = core.ConnStateConnected
	}
	return ClientStatus{
		State:     st,
		PortName:  c.cfg.PortName,
		LineSpec:  core.FormatSerialSummary(c.cfg.SerialConfig),
		LastError: c.lastError,
		TotalSent: c.sentCnt.Load(),
		TotalOk:   c.okCnt.Load(),
		TotalExc:  c.excCnt.Load(),
		TotalErr:  c.errCnt.Load(),
	}
}

func (c *Client) ClearStats() {
	c.sentCnt.Store(0)
	c.okCnt.Store(0)
	c.excCnt.Store(0)
	c.errCnt.Store(0)
	c.emitStatus()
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
	cfg.normalize()
	if err := core.ValidateSerialConfig(cfg.SerialConfig); err != nil {
		return err
	}
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return errors.New("Modbus-RTU 客户端已打开串口")
	}
	opener := c.openStream
	c.mu.Unlock()

	port, err := opener(cfg.SerialConfig)
	if err != nil {
		c.mu.Lock()
		c.lastError = err.Error()
		c.mu.Unlock()
		c.logSys("ERROR", err.Error(), true)
		c.emitStatus()
		return err
	}
	stopCh := make(chan struct{})
	reader := newRTUStreamReader(port, EffectiveFrameGap(cfg.SerialConfig))
	c.mu.Lock()
	c.cfg = cfg
	c.port = port
	c.reader = reader
	c.running = true
	c.lastError = ""
	c.stopCh = stopCh
	c.wg.Add(1)
	go c.pollLoop(stopCh)
	c.mu.Unlock()

	c.logSys("START", fmt.Sprintf("Modbus-RTU 客户端已打开串口 %s (%s)", cfg.PortName, core.FormatSerialSummary(cfg.SerialConfig)), false)
	c.emitStatus()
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
	port := c.port
	c.stopCh = nil
	c.port = nil
	c.reader = nil
	c.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if port != nil {
		_ = port.Close()
	}
	c.wg.Wait()
	c.logSys("STOP", "Modbus-RTU 客户端已关闭串口", false)
	c.emitStatus()
	return nil
}

func buildPDU(p RequestParams) ([]byte, error) {
	switch p.FC {
	case modbustcp.FCReadCoils, modbustcp.FCReadDiscreteInputs:
		return modbustcp.BuildReadBitsReq(p.FC, p.Address, p.Quantity)
	case modbustcp.FCReadHoldingRegisters, modbustcp.FCReadInputRegisters:
		return modbustcp.BuildReadRegsReq(p.FC, p.Address, p.Quantity)
	case modbustcp.FCWriteSingleCoil:
		return modbustcp.BuildWriteSingleCoilReq(p.Address, p.SingleBit), nil
	case modbustcp.FCWriteSingleRegister:
		return modbustcp.BuildWriteSingleRegReq(p.Address, p.SingleReg), nil
	case modbustcp.FCWriteMultipleCoils:
		return modbustcp.BuildWriteMultiCoilsReq(p.Address, p.MultiBits)
	case modbustcp.FCWriteMultipleRegisters:
		return modbustcp.BuildWriteMultiRegsReq(p.Address, p.MultiRegs)
	case modbustcp.FCMaskWriteRegister:
		return modbustcp.BuildMaskWriteRegReq(p.Address, p.AndMask, p.OrMask), nil
	case modbustcp.FCReadWriteMultipleRegisters:
		return modbustcp.BuildReadWriteMultiRegsReq(p.Address, p.Quantity, p.WriteAddress, p.MultiRegs)
	case modbustcp.FCReadFIFOQueue:
		return modbustcp.BuildReadFIFOQueueReq(p.Address), nil
	case modbustcp.FCEncapsulatedInterface:
		code := p.ReadDevID
		if code == 0 {
			code = 1
		}
		return modbustcp.BuildReadDeviceIDReq(code, p.ObjectID)
	case FCReadExceptionStatus, FCGetCommEventCounter, FCReportServerID:
		return []byte{p.FC}, nil
	case FCDiagnostics:
		out := make([]byte, 5)
		out[0] = FCDiagnostics
		binary.BigEndian.PutUint16(out[1:3], p.SubFunc)
		binary.BigEndian.PutUint16(out[3:5], p.DiagData)
		return out, nil
	default:
		return nil, fmt.Errorf("不支持的 Modbus-RTU 功能码: 0x%02X", p.FC)
	}
}

func (c *Client) SendRequest(p RequestParams) (map[string]any, error) {
	pdu, err := buildPDU(p)
	if err != nil {
		return nil, err
	}
	rspFrame, err := c.exchange(p.SlaveAddr, pdu)
	if err != nil {
		return nil, err
	}
	if p.SlaveAddr == 0 {
		return map[string]any{
			"broadcast": true,
			"summary":   "广播写请求已发送（按规范从站不应答）",
		}, nil
	}
	if len(rspFrame.PDU) == 0 {
		return nil, errors.New("空应答 PDU")
	}
	if rspFrame.PDU[0]&0x80 != 0 {
		var code byte
		if len(rspFrame.PDU) >= 2 {
			code = rspFrame.PDU[1]
		}
		return nil, &modbustcp.ModbusError{FC: rspFrame.PDU[0] & 0x7F, Code: code}
	}
	res := map[string]any{
		"slaveAddr": rspFrame.SlaveAddr,
		"fc":        rspFrame.PDU[0],
		"rawHex":    modbustcp.FormatHex(rspFrame.Raw),
		"crcHex":    fmt.Sprintf("%04X", rspFrame.CRC),
	}
	switch rspFrame.PDU[0] {
	case FCReadExceptionStatus:
		if len(rspFrame.PDU) >= 2 {
			res["exceptionStatus"] = rspFrame.PDU[1]
			res["summary"] = fmt.Sprintf("异常状态=0x%02X (0b%08b)", rspFrame.PDU[1], rspFrame.PDU[1])
		}
	case FCDiagnostics:
		if len(rspFrame.PDU) >= 5 {
			sub := binary.BigEndian.Uint16(rspFrame.PDU[1:3])
			val := binary.BigEndian.Uint16(rspFrame.PDU[3:5])
			res["subFunc"] = sub
			res["data"] = val
			res["summary"] = fmt.Sprintf("%s = %d (0x%04X)", diagSubName(sub), val, val)
		}
	case FCGetCommEventCounter:
		if len(rspFrame.PDU) >= 5 {
			st := binary.BigEndian.Uint16(rspFrame.PDU[1:3])
			cnt := binary.BigEndian.Uint16(rspFrame.PDU[3:5])
			res["status"] = st
			res["eventCount"] = cnt
			res["summary"] = fmt.Sprintf("事件计数=%d (status=0x%04X)", cnt, st)
		}
	case FCReportServerID:
		if len(rspFrame.PDU) >= 4 {
			res["serverId"] = rspFrame.PDU[2]
			res["run"] = rspFrame.PDU[3] == 0xFF
			if len(rspFrame.PDU) > 4 {
				res["info"] = string(rspFrame.PDU[4:])
			}
			res["summary"] = fmt.Sprintf("ServerID=%d Run=%v %s", rspFrame.PDU[2], rspFrame.PDU[3] == 0xFF, string(rspFrame.PDU[4:]))
		}
	default:
		if parsed, perr := modbustcp.ParseResponse(pdu, rspFrame.PDU); perr == nil && parsed != nil {
			res["parsed"] = parsed
			res["bits"] = parsed.Bits
			res["registers"] = parsed.Registers
			res["deviceObjects"] = parsed.DeviceObjects
		}
	}
	return res, nil
}

func (c *Client) SendRaw(slaveAddr uint8, hexStr string, appendCRC bool) (map[string]any, error) {
	raw, err := modbustcp.ParseHexString(hexStr)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, errors.New("HEX 内容不能为空")
	}
	if appendCRC {
		rsp, err := c.exchange(slaveAddr, raw)
		if err != nil {
			return nil, err
		}
		if slaveAddr == 0 {
			return map[string]any{"broadcast": true}, nil
		}
		return map[string]any{"rawHex": modbustcp.FormatHex(rsp.Raw), "crcHex": fmt.Sprintf("%04X", rsp.CRC)}, nil
	}
	// Send exact user-supplied raw frame (e.g. bad-CRC negative testing).
	c.ioMu.Lock()
	defer c.ioMu.Unlock()
	c.mu.RLock()
	port, reader, stopCh, cfg := c.port, c.reader, c.stopCh, c.cfg
	c.mu.RUnlock()
	if port == nil || reader == nil {
		return nil, errors.New("请先打开串口连接")
	}
	sum, fields, isErr := DescribeRTUFrame(raw, true)
	if _, err := port.Write(raw); err != nil {
		c.errCnt.Add(1)
		return nil, err
	}
	c.sentCnt.Add(1)
	c.host.Log(core.FrameLog{Direction: core.DirTX, Peer: cfg.PortName, FC: "RAW", Summary: sum, RawHex: modbustcp.FormatHex(raw), Fields: fields, IsError: isErr})
	rx, rerr := reader.readFrame(stopCh, time.Duration(cfg.TimeoutMs)*time.Millisecond)
	if rerr != nil {
		return map[string]any{"sentHex": modbustcp.FormatHex(raw), "note": fmt.Sprintf("无应答: %v", rerr)}, nil
	}
	rsum, rfields, risErr := DescribeRTUFrame(rx, false)
	c.host.Log(core.FrameLog{Direction: core.DirRX, Peer: cfg.PortName, FC: "RAW", Summary: rsum, RawHex: modbustcp.FormatHex(rx), Fields: rfields, IsError: risErr})
	return map[string]any{"sentHex": modbustcp.FormatHex(raw), "rawHex": modbustcp.FormatHex(rx)}, nil
}

func (c *Client) exchange(slaveAddr uint8, pdu []byte) (RTUFrame, error) {
	txFrame, err := EncodeRTUFrame(slaveAddr, pdu)
	if err != nil {
		return RTUFrame{}, err
	}

	c.ioMu.Lock()
	defer c.ioMu.Unlock()

	c.mu.RLock()
	port, reader, stopCh, cfg := c.port, c.reader, c.stopCh, c.cfg
	c.mu.RUnlock()
	if port == nil || reader == nil {
		return RTUFrame{}, errors.New("请先打开串口连接")
	}

	sum, fields, _ := DescribeRTUFrame(txFrame, true)
	timeout := time.Duration(cfg.TimeoutMs) * time.Millisecond
	attempts := 1 + cfg.Retries
	if slaveAddr == 0 {
		attempts = 1
	}

	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		if _, err := port.Write(txFrame); err != nil {
			c.errCnt.Add(1)
			c.mu.Lock()
			c.lastError = err.Error()
			c.mu.Unlock()
			c.logSys("ERROR", fmt.Sprintf("串口 %s 写入失败: %v", cfg.PortName, err), true)
			c.emitStatus()
			return RTUFrame{}, err
		}
		c.sentCnt.Add(1)
		unit := slaveAddr
		c.host.Log(core.FrameLog{
			Direction: core.DirTX,
			Peer:      cfg.PortName,
			UnitID:    &unit,
			FC:        fmt.Sprintf("0x%02X", pdu[0]),
			Summary:   sum,
			RawHex:    modbustcp.FormatHex(txFrame),
			Fields:    fields,
		})
		if slaveAddr == 0 {
			c.okCnt.Add(1)
			c.emitStatus()
			return RTUFrame{SlaveAddr: 0}, nil
		}

		rxRaw, rerr := reader.readFrame(stopCh, timeout)
		if rerr != nil {
			lastErr = rerr
			continue
		}
		rsum, rfields, _ := DescribeRTUFrame(rxRaw, false)
		rsp, derr := DecodeRTUFrame(rxRaw)
		if derr != nil {
			c.errCnt.Add(1)
			c.host.Log(core.FrameLog{
				Direction: core.DirRX,
				Peer:      cfg.PortName,
				FC:        "CRCERR",
				Summary:   rsum,
				RawHex:    modbustcp.FormatHex(rxRaw),
				Fields:    rfields,
				IsError:   true,
			})
			lastErr = derr
			continue
		}
		if rsp.SlaveAddr != slaveAddr {
			c.errCnt.Add(1)
			lastErr = fmt.Errorf("应答从站地址不匹配: 期望=%d 实际=%d", slaveAddr, rsp.SlaveAddr)
			c.host.Log(core.FrameLog{
				Direction: core.DirRX,
				Peer:      cfg.PortName,
				FC:        "ADDRERR",
				Summary:   lastErr.Error(),
				RawHex:    modbustcp.FormatHex(rxRaw),
				Fields:    rfields,
				IsError:   true,
			})
			continue
		}
		ru := rsp.SlaveAddr
		isExc := len(rsp.PDU) > 0 && rsp.PDU[0]&0x80 != 0
		if isExc {
			c.excCnt.Add(1)
		} else {
			c.okCnt.Add(1)
		}
		c.host.Log(core.FrameLog{
			Direction: core.DirRX,
			Peer:      cfg.PortName,
			UnitID:    &ru,
			FC:        fmt.Sprintf("0x%02X", rsp.PDU[0]),
			Summary:   rsum,
			RawHex:    modbustcp.FormatHex(rxRaw),
			Fields:    rfields,
			IsError:   isExc,
		})
		c.emitStatus()
		return rsp, nil
	}

	c.errCnt.Add(1)
	if lastErr == nil {
		lastErr = errTimeout
	}
	c.mu.Lock()
	c.lastError = lastErr.Error()
	c.mu.Unlock()
	c.emitStatus()
	return RTUFrame{}, lastErr
}

func (c *Client) pollLoop(stopCh <-chan struct{}) {
	defer c.wg.Done()
	t := time.NewTicker(200 * time.Millisecond)
	defer t.Stop()
	lastRun := make(map[string]time.Time)
	for {
		select {
		case <-stopCh:
			return
		case now := <-t.C:
			c.pollsMu.RLock()
			snap := append([]PollTask(nil), c.polls...)
			c.pollsMu.RUnlock()
			changed := false
			for i, tk := range snap {
				if !tk.Enabled {
					continue
				}
				iv := tk.IntervalMs
				if iv < 200 {
					iv = 1000
				}
				if prev, ok := lastRun[tk.ID]; ok && now.Sub(prev) < time.Duration(iv)*time.Millisecond {
					continue
				}
				lastRun[tk.ID] = now
				res, err := c.SendRequest(tk.Request)
				c.pollsMu.Lock()
				if i < len(c.polls) && c.polls[i].ID == tk.ID {
					c.polls[i].UpdatedAt = now.Format("15:04:05.000")
					if err != nil {
						c.polls[i].LastError = err.Error()
						c.polls[i].LastValue = ""
					} else if s, ok := res["summary"].(string); ok && s != "" {
						c.polls[i].LastValue = s
						c.polls[i].LastError = ""
					} else if regs, ok := res["registers"].([]uint16); ok && len(regs) > 0 {
						c.polls[i].LastValue = fmt.Sprintf("%v", regs)
						c.polls[i].LastError = ""
					} else if bits, ok := res["bits"].([]bool); ok && len(bits) > 0 {
						c.polls[i].LastValue = fmt.Sprintf("%v", bits)
						c.polls[i].LastError = ""
					} else {
						c.polls[i].LastValue = "OK"
						c.polls[i].LastError = ""
					}
					changed = true
				}
				c.pollsMu.Unlock()
			}
			if changed {
				c.host.Emit("modbusrtu:polls", c.ListPolls())
			}
		}
	}
}

func (c *Client) logSys(fc, msg string, isErr bool) {
	if c.host != nil {
		c.host.Log(core.FrameLog{
			Time:      time.Now().Format("15:04:05.000"),
			Direction: core.DirSYS,
			FC:        fc,
			Summary:   msg,
			IsError:   isErr,
		})
	}
}

func (c *Client) emitStatus() {
	if c.host != nil {
		c.host.Emit("modbusrtu:client_status", c.Status())
	}
}
