package modbusascii

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
	"protosim/protocols/modbustcp"
)

// RequestParams describes one structured Modbus-ASCII master request.
type RequestParams struct {
	SlaveAddr    uint8    `json:"slaveAddr"`
	FC           uint8    `json:"fc"`
	Address      uint16   `json:"address"`
	Quantity     uint16   `json:"quantity"`
	BoolValues   []bool   `json:"boolValues,omitempty"`
	RegValues    []uint16 `json:"regValues,omitempty"`
	SingleBit    bool     `json:"singleBit,omitempty"`
	SingleReg    uint16   `json:"singleReg,omitempty"`
	MultiBits    []bool   `json:"multiBits,omitempty"`
	MultiRegs    []uint16 `json:"multiRegs,omitempty"`
	AndMask      uint16   `json:"andMask,omitempty"`
	OrMask       uint16   `json:"orMask,omitempty"`
	WriteAddress uint16   `json:"writeAddress,omitempty"`
	SubFunc      uint16   `json:"subFunc,omitempty"`
	DiagData     uint16   `json:"diagData,omitempty"`
	ReadDevID    uint8    `json:"readDevIdCode,omitempty"`
	ObjectID     uint8    `json:"objectId,omitempty"`
}

// PollTask defines a periodic master query over serial line.
type PollTask struct {
	ID         string         `json:"id"`
	Enabled    bool           `json:"enabled"`
	Name       string         `json:"name"`
	SlaveAddr  uint8          `json:"slaveAddr"`
	FC         uint8          `json:"fc"`
	Address    uint16         `json:"address"`
	Quantity   uint16         `json:"quantity"`
	SubFunc    uint16         `json:"subFunc,omitempty"`
	DiagData   uint16         `json:"diagData,omitempty"`
	ReadDevID  uint8          `json:"readDevIdCode,omitempty"`
	ObjectID   uint8          `json:"objectId,omitempty"`
	IntervalMs int            `json:"intervalMs"`
	Request    *RequestParams `json:"request,omitempty"`
}

// PollTaskState pairs configuration with live statistics.
type PollTaskState struct {
	PollTask
	OKCount       uint64   `json:"okCount"`
	ExcCount      uint64   `json:"excCount"`
	ErrCount      uint64   `json:"errCount"`
	LastLatencyMs float64  `json:"lastLatencyMs"`
	LastTime      string   `json:"lastTime,omitempty"`
	UpdatedAt     string   `json:"updatedAt,omitempty"`
	LastError     string   `json:"lastError,omitempty"`
	LastValue     string   `json:"lastValue,omitempty"`
	LastBits      []bool   `json:"lastBits,omitempty"`
	LastRegs      []uint16 `json:"lastRegs,omitempty"`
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

// Client implements a pure serial Modbus-ASCII master (no TCP passthrough).
type Client struct {
	host       core.Host
	openStream func(core.SerialConfig) (io.ReadWriteCloser, error)

	mu        sync.RWMutex
	cfg       ClientConfig
	running   bool
	starting  bool
	port      io.ReadWriteCloser
	reader    *asciiStreamReader
	lastError string
	stopCh    chan struct{}
	wg        sync.WaitGroup

	ioMu    sync.Mutex
	pollsMu sync.RWMutex
	polls   []*PollTaskState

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

func (c *Client) ListPolls() []PollTaskState {
	c.pollsMu.RLock()
	defer c.pollsMu.RUnlock()
	out := make([]PollTaskState, len(c.polls))
	for i, ps := range c.polls {
		cp := *ps
		if len(ps.LastBits) > 0 {
			cp.LastBits = append([]bool(nil), ps.LastBits...)
		}
		if len(ps.LastRegs) > 0 {
			cp.LastRegs = append([]uint16(nil), ps.LastRegs...)
		}
		out[i] = cp
	}
	return out
}

func normalizePollTask(t PollTask) PollTask {
	if t.Request != nil && t.FC == 0 {
		t.SlaveAddr = t.Request.SlaveAddr
		t.FC = t.Request.FC
		t.Address = t.Request.Address
		t.Quantity = t.Request.Quantity
		t.SubFunc = t.Request.SubFunc
		t.DiagData = t.Request.DiagData
		t.ReadDevID = t.Request.ReadDevID
		t.ObjectID = t.Request.ObjectID
	}
	if t.SlaveAddr == 0 || t.SlaveAddr > 247 {
		t.SlaveAddr = 1
	}
	if t.FC == 0 {
		t.FC = modbustcp.FCReadHoldingRegisters
	}
	if t.Quantity == 0 && (t.FC >= 1 && t.FC <= 4) {
		t.Quantity = 1
	}
	if t.IntervalMs < 100 {
		t.IntervalMs = 1000
	}
	return t
}

func (c *Client) SetPolls(tasks []PollTask) []PollTaskState {
	c.pollsMu.Lock()
	existing := make(map[string]*PollTaskState, len(c.polls))
	for _, ps := range c.polls {
		existing[ps.ID] = ps
	}
	next := make([]*PollTaskState, 0, len(tasks))
	for i, raw := range tasks {
		t := normalizePollTask(raw)
		if t.ID == "" {
			t.ID = fmt.Sprintf("ascii-poll-%d-%d", time.Now().UnixNano(), i)
		}
		if prev, ok := existing[t.ID]; ok {
			prev.PollTask = t
			next = append(next, prev)
		} else {
			next = append(next, &PollTaskState{PollTask: t})
		}
	}
	c.polls = next
	c.pollsMu.Unlock()
	list := c.ListPolls()
	if c.host != nil {
		c.host.Emit("modbus-ascii:polls", list)
	}
	return list
}

func (c *Client) TogglePollTask(id string, enabled bool) bool {
	c.pollsMu.Lock()
	found := false
	for _, ps := range c.polls {
		if ps.ID == id {
			ps.Enabled = enabled
			found = true
			break
		}
	}
	c.pollsMu.Unlock()
	if found && c.host != nil {
		c.host.Emit("modbus-ascii:polls", c.ListPolls())
	}
	return found
}

func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	if err := core.ValidateSerialConfig(cfg.SerialConfig); err != nil {
		return err
	}
	c.mu.Lock()
	if c.running || c.starting {
		c.mu.Unlock()
		return errors.New(core.Tr("Modbus-ASCII 客户端已打开串口", "Modbus-ASCII client already has serial port open"))
	}
	c.starting = true
	opener := c.openStream
	c.mu.Unlock()

	port, err := opener(cfg.SerialConfig)
	if err != nil {
		c.mu.Lock()
		c.starting = false
		c.lastError = err.Error()
		c.mu.Unlock()
		c.logSys("ERROR", err.Error(), true)
		c.emitStatus()
		return err
	}
	stopCh := make(chan struct{})
	reader := newASCIIStreamReader(port, time.Duration(cfg.InterCharTimeoutMs)*time.Millisecond)
	c.mu.Lock()
	if c.running {
		c.starting = false
		c.mu.Unlock()
		reader.close()
		_ = port.Close()
		return errors.New(core.Tr("Modbus-ASCII 客户端已打开串口", "Modbus-ASCII client already has serial port open"))
	}
	c.cfg = cfg
	c.port = port
	c.reader = reader
	c.running = true
	c.starting = false
	c.lastError = ""
	c.stopCh = stopCh
	c.wg.Add(1)
	go c.pollLoop(stopCh)
	c.mu.Unlock()

	c.logSys("START", fmt.Sprintf(core.Tr("Modbus-ASCII 客户端已打开串口 %s (%s, 字符超时=%dms)", "Modbus-ASCII client opened serial port %s (%s, inter-char=%dms)"), cfg.PortName, core.FormatSerialSummary(cfg.SerialConfig), cfg.InterCharTimeoutMs), false)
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
	reader := c.reader
	c.stopCh = nil
	c.port = nil
	c.reader = nil
	c.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if reader != nil {
		reader.close()
	}
	if port != nil {
		_ = port.Close()
	}
	if reader != nil {
		select {
		case <-reader.doneCh:
		case <-time.After(500 * time.Millisecond):
		}
	}
	c.wg.Wait()
	c.logSys("STOP", core.Tr("Modbus-ASCII 客户端已关闭串口", "Modbus-ASCII client closed serial port"), false)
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
		bit := p.SingleBit
		if len(p.BoolValues) > 0 {
			bit = p.BoolValues[0]
		}
		return modbustcp.BuildWriteSingleCoilReq(p.Address, bit), nil
	case modbustcp.FCWriteSingleRegister:
		reg := p.SingleReg
		if len(p.RegValues) > 0 {
			reg = p.RegValues[0]
		}
		return modbustcp.BuildWriteSingleRegReq(p.Address, reg), nil
	case modbustcp.FCWriteMultipleCoils:
		bits := p.BoolValues
		if len(bits) == 0 {
			bits = p.MultiBits
		}
		return modbustcp.BuildWriteMultiCoilsReq(p.Address, bits)
	case modbustcp.FCWriteMultipleRegisters:
		regs := p.RegValues
		if len(regs) == 0 {
			regs = p.MultiRegs
		}
		return modbustcp.BuildWriteMultiRegsReq(p.Address, regs)
	case modbustcp.FCMaskWriteRegister:
		return modbustcp.BuildMaskWriteRegReq(p.Address, p.AndMask, p.OrMask), nil
	case modbustcp.FCReadWriteMultipleRegisters:
		regs := p.RegValues
		if len(regs) == 0 {
			regs = p.MultiRegs
		}
		return modbustcp.BuildReadWriteMultiRegsReq(p.Address, p.Quantity, p.WriteAddress, regs)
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
		return nil, fmt.Errorf(core.Tr("不支持的 Modbus-ASCII 功能码: 0x%02X", "Unsupported Modbus-ASCII function code: 0x%02X"), p.FC)
	}
}

type exchangeMeta struct {
	reqHex    string
	rspHex    string
	reqASCII  string
	rspASCII  string
	latencyMs float64
	attempts  int
}

func decodeResponsePayload(reqPDU []byte, rspFrame ASCIIFrame) (map[string]any, map[string]any) {
	top := map[string]any{}
	rsp := map[string]any{
		"rawPduHex": modbustcp.FormatHex(rspFrame.PDU),
	}
	if len(rspFrame.PDU) == 0 {
		rsp["isException"] = false
		return top, rsp
	}
	fc := rspFrame.PDU[0]
	rsp["fc"] = fc
	if fc&0x80 != 0 {
		var code byte
		if len(rspFrame.PDU) >= 2 {
			code = rspFrame.PDU[1]
		}
		rsp["isException"] = true
		rsp["exceptionCode"] = code
		rsp["exceptionName"] = modbustcp.ExceptionCodeName(code)
		top["summary"] = fmt.Sprintf(core.Tr("异常应答 0x%02X: %s", "Exception response 0x%02X: %s"), code, modbustcp.ExceptionCodeName(code))
		return top, rsp
	}
	rsp["isException"] = false
	switch fc {
	case FCReadExceptionStatus:
		if len(rspFrame.PDU) >= 2 {
			v := rspFrame.PDU[1]
			s := fmt.Sprintf(core.Tr("异常状态 = 0x%02X (0b%08b)", "Exception status = 0x%02X (0b%08b)"), v, v)
			rsp["exceptionStatus"] = v
			rsp["summary"] = s
			top["exceptionStatus"] = v
			top["summary"] = s
		}
	case FCDiagnostics:
		if len(rspFrame.PDU) >= 5 {
			sub := binary.BigEndian.Uint16(rspFrame.PDU[1:3])
			val := binary.BigEndian.Uint16(rspFrame.PDU[3:5])
			s := fmt.Sprintf("%s = %d (0x%04X)", diagSubName(sub), val, val)
			rsp["subFunc"] = sub
			rsp["subFuncName"] = diagSubName(sub)
			rsp["data"] = val
			rsp["summary"] = s
			top["subFunc"] = sub
			top["data"] = val
			top["summary"] = s
		}
	case FCGetCommEventCounter:
		if len(rspFrame.PDU) >= 5 {
			st := binary.BigEndian.Uint16(rspFrame.PDU[1:3])
			cnt := binary.BigEndian.Uint16(rspFrame.PDU[3:5])
			s := fmt.Sprintf(core.Tr("事件计数 = %d (status=0x%04X)", "Event count = %d (status=0x%04X)"), cnt, st)
			rsp["status"] = st
			rsp["eventCount"] = cnt
			rsp["summary"] = s
			top["status"] = st
			top["eventCount"] = cnt
			top["summary"] = s
		}
	case FCReportServerID:
		if len(rspFrame.PDU) >= 2 {
			bc := int(rspFrame.PDU[1])
			body := rspFrame.PDU[2:]
			if bc < len(body) {
				body = body[:bc]
			}
			if len(body) >= 2 {
				info := string(body[2:])
				run := body[1] == 0xFF
				s := fmt.Sprintf("ServerID=%d Run=%v %s", body[0], run, info)
				rsp["serverId"] = body[0]
				rsp["run"] = run
				rsp["info"] = info
				rsp["summary"] = s
				top["serverId"] = body[0]
				top["run"] = run
				top["info"] = info
				top["summary"] = s
			}
		}
	default:
		if parsed, perr := modbustcp.ParseResponse(reqPDU, rspFrame.PDU); perr == nil && parsed != nil {
			rsp["startAddress"] = parsed.StartAddress
			rsp["quantity"] = parsed.Quantity
			rsp["bits"] = parsed.Bits
			rsp["registers"] = parsed.Registers
			rsp["writeValue"] = parsed.WriteValue
			rsp["andMask"] = parsed.AndMask
			rsp["orMask"] = parsed.OrMask
			rsp["conformityLevel"] = parsed.ConformityLevel
			rsp["moreFollows"] = parsed.MoreFollows
			rsp["nextObjectId"] = parsed.NextObjectID
			rsp["deviceObjects"] = parsed.DeviceObjects
			top["parsed"] = parsed
			top["bits"] = parsed.Bits
			top["registers"] = parsed.Registers
			top["deviceObjects"] = parsed.DeviceObjects
		}
	}
	return top, rsp
}

func (c *Client) SendRequest(p RequestParams) (map[string]any, error) {
	pdu, err := buildPDU(p)
	if err != nil {
		return nil, err
	}
	if p.SlaveAddr == 0 {
		if ok, reason := isBroadcastAllowed(pdu); !ok {
			return nil, errors.New(reason)
		}
	}
	rspFrame, meta, err := c.exchange(p.SlaveAddr, pdu)
	if err != nil {
		return nil, err
	}
	if p.SlaveAddr == 0 {
		s := core.Tr("广播写请求已发送（按规范从站不应答）", "Broadcast write sent (no slave reply per spec)")
		return map[string]any{
			"slaveAddr": 0,
			"fc":        p.FC,
			"broadcast": true,
			"latencyMs": meta.latencyMs,
			"attempts":  meta.attempts,
			"reqHex":    meta.reqHex,
			"reqAscii":  meta.reqASCII,
			"rspHex":    "",
			"rspAscii":  "",
			"summary":   s,
			"response": map[string]any{
				"fc":          p.FC,
				"isException": false,
				"broadcast":   true,
				"summary":     s,
			},
		}, nil
	}
	if len(rspFrame.PDU) == 0 {
		return nil, errors.New(core.Tr("空应答 PDU", "Empty response PDU"))
	}
	top, rsp := decodeResponsePayload(pdu, rspFrame)
	res := map[string]any{
		"slaveAddr": rspFrame.SlaveAddr,
		"fc":        rspFrame.PDU[0],
		"latencyMs": meta.latencyMs,
		"attempts":  meta.attempts,
		"reqHex":    meta.reqHex,
		"rspHex":    meta.rspHex,
		"reqAscii":  meta.reqASCII,
		"rspAscii":  meta.rspASCII,
		"rawHex":    meta.rspHex,
		"lrcHex":    fmt.Sprintf("%02X", rspFrame.LRC),
		"response":  rsp,
	}
	for k, v := range top {
		res[k] = v
	}
	return res, nil
}

// UnescapeASCII converts literal \r and \n escape sequences entered in UI text boxes into CR/LF bytes.
func unescapeASCII(s string) string {
	r := strings.NewReplacer(`\r`, "\r", `\n`, "\n", `\t`, "\t")
	return r.Replace(s)
}

// SendRaw transmits either:
//   - rawMode="hex_pdu" (or appendFraming=true): parses hex PDU and wraps in ':'+slave+pdu+LRC+CRLF
//   - rawMode="ascii_text": sends literal ASCII bytes (unescaping \r/\n) for negative tests
//   - rawMode="raw_hex" (or appendFraming=false when rawMode==""): sends exact hex bytes as-is
func (c *Client) SendRaw(slaveAddr uint8, input string, appendFraming bool, rawMode string) (map[string]any, error) {
	mode := strings.ToLower(strings.TrimSpace(rawMode))
	if mode == "" {
		if appendFraming {
			mode = "hex_pdu"
		} else {
			mode = "raw_hex"
		}
	}

	if mode == "hex_pdu" {
		pdu, err := modbustcp.ParseHexString(input)
		if err != nil {
			return nil, err
		}
		if len(pdu) == 0 {
			return nil, errors.New(core.Tr("PDU HEX 内容不能为空", "PDU HEX payload cannot be empty"))
		}
		if slaveAddr == 0 {
			if ok, reason := isBroadcastAllowed(pdu); !ok {
				return nil, errors.New(reason)
			}
		}
		rsp, meta, err := c.exchange(slaveAddr, pdu)
		if err != nil {
			return nil, err
		}
		if slaveAddr == 0 {
			s := core.Tr("广播原始帧已发送（按规范从站不应答）", "Broadcast raw frame sent (no slave reply per spec)")
			return map[string]any{
				"slaveAddr": 0,
				"broadcast": true,
				"latencyMs": meta.latencyMs,
				"attempts":  meta.attempts,
				"reqHex":    meta.reqHex,
				"reqAscii":  meta.reqASCII,
				"rspHex":    "",
				"rspAscii":  "",
				"summary":   s,
				"response":  map[string]any{"isException": false, "broadcast": true, "summary": s},
			}, nil
		}
		top, rspObj := decodeResponsePayload(pdu, rsp)
		res := map[string]any{
			"slaveAddr": rsp.SlaveAddr,
			"fc":        rsp.PDU[0],
			"latencyMs": meta.latencyMs,
			"attempts":  meta.attempts,
			"reqHex":    meta.reqHex,
			"rspHex":    meta.rspHex,
			"reqAscii":  meta.reqASCII,
			"rspAscii":  meta.rspASCII,
			"rawHex":    meta.rspHex,
			"lrcHex":    fmt.Sprintf("%02X", rsp.LRC),
			"response":  rspObj,
		}
		for k, v := range top {
			res[k] = v
		}
		return res, nil
	}

	var raw []byte
	var err error
	if mode == "ascii_text" {
		raw = []byte(unescapeASCII(input))
		if len(raw) == 0 {
			return nil, errors.New(core.Tr("ASCII 报文内容不能为空", "ASCII message payload cannot be empty"))
		}
	} else {
		raw, err = modbustcp.ParseHexString(input)
		if err != nil {
			return nil, err
		}
		if len(raw) == 0 {
			return nil, errors.New(core.Tr("HEX 内容不能为空", "HEX payload cannot be empty"))
		}
	}

	// Send exact user-supplied raw wire bytes (e.g. bad-LRC / bad-start / odd-len negative testing).
	c.ioMu.Lock()
	defer c.ioMu.Unlock()
	c.mu.RLock()
	port, reader, stopCh, cfg := c.port, c.reader, c.stopCh, c.cfg
	c.mu.RUnlock()
	if port == nil || reader == nil {
		return nil, errors.New(core.Tr("请先打开串口连接", "Please open the serial port first"))
	}
	start := time.Now()
	sum, fields, isErr := DescribeASCIIFrame(raw, true)
	if _, err := port.Write(raw); err != nil {
		c.errCnt.Add(1)
		c.mu.Lock()
		c.lastError = err.Error()
		c.mu.Unlock()
		c.emitStatus()
		return nil, err
	}
	c.sentCnt.Add(1)
	c.logFrame(core.FrameLog{
		Direction: core.DirTX,
		Peer:      cfg.PortName,
		FC:        "RAW",
		Summary:   sum,
		RawHex:    modbustcp.FormatHex(raw),
		Fields:    fields,
		IsError:   isErr,
	})
	c.emitStatus()
	rx, rerr := reader.readFrame(stopCh, time.Duration(cfg.TimeoutMs)*time.Millisecond)
	lat := float64(time.Since(start).Microseconds()) / 1000.0
	if rerr != nil && len(rx) == 0 {
		c.errCnt.Add(1)
		c.mu.Lock()
		c.lastError = rerr.Error()
		c.mu.Unlock()
		c.emitStatus()
		note := fmt.Sprintf(core.Tr("无应答: %v", "No response: %v"), rerr)
		return map[string]any{
			"slaveAddr": slaveAddr,
			"latencyMs": lat,
			"attempts":  1,
			"reqHex":    modbustcp.FormatHex(raw),
			"reqAscii":  FormatASCIIPreview(raw),
			"sentHex":   modbustcp.FormatHex(raw),
			"rspHex":    "",
			"rspAscii":  "",
			"note":      note,
			"summary":   note,
			"response":  map[string]any{"isException": false, "summary": note},
		}, nil
	}
	rsum, rfields, risErr := DescribeASCIIFrame(rx, false)
	if rerr != nil {
		risErr = true
		rsum = core.Tr("[超时/不完整] ", "[Timeout/Incomplete] ") + rsum
	}
	c.logFrame(core.FrameLog{
		Direction: core.DirRX,
		Peer:      cfg.PortName,
		FC:        "RAW",
		Summary:   rsum,
		RawHex:    modbustcp.FormatHex(rx),
		Fields:    rfields,
		IsError:   risErr,
	})
	res := map[string]any{
		"slaveAddr": slaveAddr,
		"latencyMs": lat,
		"attempts":  1,
		"reqHex":    modbustcp.FormatHex(raw),
		"reqAscii":  FormatASCIIPreview(raw),
		"sentHex":   modbustcp.FormatHex(raw),
		"rspHex":    modbustcp.FormatHex(rx),
		"rspAscii":  FormatASCIIPreview(rx),
		"rawHex":    modbustcp.FormatHex(rx),
		"summary":   rsum,
		"response":  map[string]any{"isException": false, "summary": rsum},
	}
	if decoded, derr := DecodeASCIIFrame(rx, cfg.StrictUppercaseRx); derr == nil && rerr == nil {
		if len(decoded.PDU) > 0 && decoded.PDU[0]&0x80 != 0 {
			c.excCnt.Add(1)
		} else {
			c.okCnt.Add(1)
		}
		c.mu.Lock()
		c.lastError = ""
		c.mu.Unlock()
		res["lrcHex"] = fmt.Sprintf("%02X", decoded.LRC)
		if reqFrame, reqErr := DecodeASCIIFrame(raw, false); reqErr == nil {
			top, rspObj := decodeResponsePayload(reqFrame.PDU, decoded)
			res["response"] = rspObj
			for k, v := range top {
				res[k] = v
			}
		}
	} else {
		c.errCnt.Add(1)
		errText := ""
		if rerr != nil {
			errText = rerr.Error()
		} else if derr != nil {
			errText = derr.Error()
		}
		c.mu.Lock()
		c.lastError = errText
		c.mu.Unlock()
	}
	c.emitStatus()
	return res, nil
}

func (c *Client) exchange(slaveAddr uint8, pdu []byte) (ASCIIFrame, exchangeMeta, error) {
	txFrame, err := EncodeASCIIFrame(slaveAddr, pdu)
	if err != nil {
		return ASCIIFrame{}, exchangeMeta{}, err
	}

	c.ioMu.Lock()
	defer c.ioMu.Unlock()

	c.mu.RLock()
	port, reader, stopCh, cfg := c.port, c.reader, c.stopCh, c.cfg
	c.mu.RUnlock()
	if port == nil || reader == nil {
		return ASCIIFrame{}, exchangeMeta{}, errors.New(core.Tr("请先打开串口连接", "Please open the serial port first"))
	}

	reqHex := modbustcp.FormatHex(txFrame)
	reqASCII := FormatASCIIPreview(txFrame)
	sum, fields, _ := DescribeASCIIFrame(txFrame, true)
	timeout := time.Duration(cfg.TimeoutMs) * time.Millisecond
	attempts := 1 + cfg.Retries
	if slaveAddr == 0 {
		attempts = 1
	}

	start := time.Now()
	var lastErr error
	usedAttempts := 0
loop:
	for attempt := 0; attempt < attempts; attempt++ {
		select {
		case <-stopCh:
			lastErr = errors.New(core.Tr("连接已停止", "Connection stopped"))
			break loop
		default:
		}
		usedAttempts = attempt + 1
		if _, err := port.Write(txFrame); err != nil {
			c.errCnt.Add(1)
			c.mu.Lock()
			c.lastError = err.Error()
			c.mu.Unlock()
			c.logSys("ERROR", fmt.Sprintf(core.Tr("串口 %s 写入失败: %v", "Serial port %s write failed: %v"), cfg.PortName, err), true)
			c.emitStatus()
			return ASCIIFrame{}, exchangeMeta{reqHex: reqHex, reqASCII: reqASCII, attempts: usedAttempts}, err
		}
		c.sentCnt.Add(1)
		unit := slaveAddr
		c.logFrame(core.FrameLog{
			Direction: core.DirTX,
			Peer:      cfg.PortName,
			UnitID:    &unit,
			FC:        fmt.Sprintf("0x%02X", pdu[0]),
			Summary:   sum,
			RawHex:    reqHex,
			Fields:    fields,
		})
		if slaveAddr == 0 {
			c.okCnt.Add(1)
			c.mu.Lock()
			c.lastError = ""
			c.mu.Unlock()
			c.emitStatus()
			return ASCIIFrame{SlaveAddr: 0}, exchangeMeta{
				reqHex:    reqHex,
				reqASCII:  reqASCII,
				latencyMs: float64(time.Since(start).Microseconds()) / 1000.0,
				attempts:  1,
			}, nil
		}

		rxRaw, rerr := reader.readFrame(stopCh, timeout)
		if rerr != nil {
			if len(rxRaw) > 0 {
				rsum, rfields, _ := DescribeASCIIFrame(rxRaw, false)
				errFC := "TIMEOUT"
				if errors.Is(rerr, errInterCharTimeout) {
					rsum = core.Tr("[字符超时] ", "[Inter-Char Timeout] ") + rsum
				} else {
					rsum = core.Tr("[应答超时/截断] ", "[Response Timeout/Truncated] ") + rsum
				}
				c.logFrame(core.FrameLog{
					Direction: core.DirRX,
					Peer:      cfg.PortName,
					FC:        errFC,
					Summary:   rsum,
					RawHex:    modbustcp.FormatHex(rxRaw),
					Fields:    rfields,
					IsError:   true,
				})
			}
			lastErr = rerr
			select {
			case <-stopCh:
				break loop
			default:
			}
			if errors.Is(rerr, io.EOF) {
				break loop
			}
			continue
		}

		rspHex := modbustcp.FormatHex(rxRaw)
		rspASCII := FormatASCIIPreview(rxRaw)
		rsum, rfields, _ := DescribeASCIIFrame(rxRaw, false)
		rsp, derr := DecodeASCIIFrame(rxRaw, cfg.StrictUppercaseRx)
		if derr != nil {
			c.errCnt.Add(1)
			c.logFrame(core.FrameLog{
				Direction: core.DirRX,
				Peer:      cfg.PortName,
				FC:        DecodeErrFC(rxRaw, cfg.StrictUppercaseRx),
				Summary:   rsum,
				RawHex:    rspHex,
				Fields:    rfields,
				IsError:   true,
			})
			lastErr = derr
			continue
		}
		if rsp.SlaveAddr != slaveAddr {
			c.errCnt.Add(1)
			lastErr = fmt.Errorf(core.Tr("应答从站地址不匹配: 期望=%d 实际=%d", "Response slave address mismatch: expected=%d actual=%d"), slaveAddr, rsp.SlaveAddr)
			c.logFrame(core.FrameLog{
				Direction: core.DirRX,
				Peer:      cfg.PortName,
				FC:        "ADDRERR",
				Summary:   lastErr.Error(),
				RawHex:    rspHex,
				Fields:    rfields,
				IsError:   true,
			})
			continue
		}
		if len(rsp.PDU) == 0 || (rsp.PDU[0]&0x7F) != pdu[0] {
			c.errCnt.Add(1)
			gotFC := byte(0)
			if len(rsp.PDU) > 0 {
				gotFC = rsp.PDU[0]
			}
			lastErr = fmt.Errorf(core.Tr("应答功能码不匹配: 期望=0x%02X 实际=0x%02X", "Response function code mismatch: expected=0x%02X actual=0x%02X"), pdu[0], gotFC)
			c.logFrame(core.FrameLog{
				Direction: core.DirRX,
				Peer:      cfg.PortName,
				FC:        "FCERR",
				Summary:   lastErr.Error(),
				RawHex:    rspHex,
				Fields:    rfields,
				IsError:   true,
			})
			continue
		}
		ru := rsp.SlaveAddr
		isExc := rsp.PDU[0]&0x80 != 0
		if isExc {
			c.excCnt.Add(1)
		} else {
			c.okCnt.Add(1)
		}
		c.mu.Lock()
		c.lastError = ""
		c.mu.Unlock()
		c.logFrame(core.FrameLog{
			Direction: core.DirRX,
			Peer:      cfg.PortName,
			UnitID:    &ru,
			FC:        fmt.Sprintf("0x%02X", rsp.PDU[0]),
			Summary:   rsum,
			RawHex:    rspHex,
			Fields:    rfields,
			IsError:   isExc,
		})
		c.emitStatus()
		return rsp, exchangeMeta{
			reqHex:    reqHex,
			rspHex:    rspHex,
			reqASCII:  reqASCII,
			rspASCII:  rspASCII,
			latencyMs: float64(time.Since(start).Microseconds()) / 1000.0,
			attempts:  attempt + 1,
		}, nil
	}

	c.errCnt.Add(1)
	if lastErr == nil {
		lastErr = errTimeout
	}
	c.mu.Lock()
	c.lastError = lastErr.Error()
	c.mu.Unlock()
	c.emitStatus()
	return ASCIIFrame{}, exchangeMeta{reqHex: reqHex, reqASCII: reqASCII, attempts: usedAttempts}, lastErr
}

func (c *Client) pollLoop(stopCh <-chan struct{}) {
	defer c.wg.Done()
	t := time.NewTicker(100 * time.Millisecond)
	defer t.Stop()
	lastRun := make(map[string]time.Time)
	for {
		select {
		case <-stopCh:
			return
		case now := <-t.C:
			c.pollsMu.RLock()
			snap := make([]PollTask, len(c.polls))
			for i, ps := range c.polls {
				snap[i] = ps.PollTask
			}
			c.pollsMu.RUnlock()

			changed := false
			for i, tk := range snap {
				if !tk.Enabled {
					continue
				}
				iv := tk.IntervalMs
				if iv < 100 {
					iv = 1000
				}
				if prev, ok := lastRun[tk.ID]; ok && now.Sub(prev) < time.Duration(iv)*time.Millisecond {
					continue
				}
				lastRun[tk.ID] = now

				req := RequestParams{
					SlaveAddr: tk.SlaveAddr,
					FC:        tk.FC,
					Address:   tk.Address,
					Quantity:  tk.Quantity,
					SubFunc:   tk.SubFunc,
					DiagData:  tk.DiagData,
					ReadDevID: tk.ReadDevID,
					ObjectID:  tk.ObjectID,
				}
				res, err := c.SendRequest(req)
				c.pollsMu.Lock()
				if i < len(c.polls) && c.polls[i].ID == tk.ID {
					ps := c.polls[i]
					ts := now.Format("15:04:05.000")
					ps.LastTime = ts
					ps.UpdatedAt = ts
					if err != nil {
						ps.ErrCount++
						ps.LastError = err.Error()
						ps.LastValue = ""
					} else {
						if lat, ok := res["latencyMs"].(float64); ok {
							ps.LastLatencyMs = lat
						}
						rspObj, _ := res["response"].(map[string]any)
						isExc, _ := rspObj["isException"].(bool)
						if isExc {
							ps.ExcCount++
							code, _ := rspObj["exceptionCode"].(byte)
							name, _ := rspObj["exceptionName"].(string)
							ps.LastError = fmt.Sprintf(core.Tr("异常码 0x%02X: %s", "Exception code 0x%02X: %s"), code, name)
							ps.LastValue = ""
						} else {
							ps.OKCount++
							ps.LastError = ""
							if regs, ok := res["registers"].([]uint16); ok && len(regs) > 0 {
								ps.LastRegs = append([]uint16(nil), regs...)
								ps.LastBits = nil
								ps.LastValue = ""
							} else if bits, ok := res["bits"].([]bool); ok && len(bits) > 0 {
								ps.LastBits = append([]bool(nil), bits...)
								ps.LastRegs = nil
								ps.LastValue = ""
							} else if s, ok := res["summary"].(string); ok && s != "" {
								ps.LastValue = s
								ps.LastBits = nil
								ps.LastRegs = nil
							} else {
								ps.LastValue = "OK"
							}
						}
					}
					changed = true
				}
				c.pollsMu.Unlock()
			}
			if changed && c.host != nil {
				c.host.Emit("modbus-ascii:polls", c.ListPolls())
			}
		}
	}
}

func (c *Client) logFrame(entry core.FrameLog) {
	if c.host != nil {
		c.host.Log(entry)
	}
}

func (c *Client) logSys(fc, msg string, isErr bool) {
	c.logFrame(core.FrameLog{
		Time:      time.Now().Format("15:04:05.000"),
		Direction: core.DirSYS,
		FC:        fc,
		Summary:   msg,
		IsError:   isErr,
	})
}

func (c *Client) emitStatus() {
	if c.host != nil {
		c.host.Emit("modbus-ascii:client_status", c.Status())
	}
}
