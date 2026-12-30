package canopen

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
	NodeID     byte `json:"nodeId"`
	SyncCntOvf byte `json:"syncCntOvf"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		SerialConfig: core.DefaultSerialConfig(115200, 8, "N", "1", 1500),
		CanBitrate:   500000,
		NodeID:       1,
	}
}

type ClientStatus struct {
	State      string `json:"state"`
	Connected  bool   `json:"connected"`
	PortName   string `json:"portName"`
	LastError  string `json:"lastError"`
	LastHB     string `json:"lastHB"`
	LastEMCY   string `json:"lastEMCY"`
	SyncCount  byte   `json:"syncCount"`
}

type PollTask struct {
	ID         string `json:"id"`
	Enabled    bool   `json:"enabled"`
	NodeID     byte   `json:"nodeId"`
	Index      uint16 `json:"index"`
	SubIndex   uint8  `json:"subIndex"`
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
	syncCnt   byte
	lastHB    string
	lastEMCY  string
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
	return ClientStatus{
		State: st, Connected: c.running, PortName: c.cfg.PortName,
		LastError: c.lastError, LastHB: c.lastHB, LastEMCY: c.lastEMCY, SyncCount: c.syncCnt,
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
		return errors.New(core.Tr("CANopen 客户端已打开", "CANopen client is already open"))
	}
	c.cfg = cfg
	c.running = true
	c.lastError = ""
	c.syncCnt = 0
	c.stopCh = make(chan struct{})
	stopCh := c.stopCh
	c.bus = can.NewBusTransport(rwc, c.onFrame, nil, c.onErr)
	bus := c.bus
	c.mu.Unlock()

	if initSLCAN {
		_, _ = bus.InitSLCAN(cfg.CanBitrate, false)
	}
	c.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "CONNECT", Summary: fmt.Sprintf(core.Tr("已打开 CANopen 主站串口 %s", "Opened CANopen master serial port %s"), cfg.PortName)})
	c.host.Emit("co:client_status", c.Status())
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
	c.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "STOP", Summary: core.Tr("CANopen 主站串口已关闭", "CANopen master serial port closed")})
	c.host.Emit("co:client_status", c.Status())
	return nil
}

func (c *Client) onErr(rawLine string, err error) {
	c.host.Log(core.FrameLog{
		Direction: core.DirRX, FC: "BAD", Summary: err.Error(),
		RawHex: rawLine, Fields: []core.FieldDetail{{Name: "SLCAN Error", Raw: rawLine, Value: err.Error()}}, IsError: true,
	})
}

func (c *Client) onFrame(rawLine string, f can.Frame) {
	c.host.Log(core.FrameLog{
		Direction: core.DirRX, FC: fmt.Sprintf("0x%03X", f.ID),
		Summary: can.FrameSummary(f),
		RawHex:  strings.TrimRight(rawLine, "\r"),
		Fields:  DescribeFrameFields(f, strings.TrimRight(rawLine, "\r")),
		IsError: f.IsErr,
	})
	fc := (f.ID >> 7) & 0x0F
	if fc == 0xE && len(f.Data) >= 1 {
		c.mu.Lock()
		c.lastHB = fmt.Sprintf("Node %d: %s", f.ID&0x7F, NMTStateText(f.Data[0]))
		c.mu.Unlock()
		c.host.Emit("co:client_status", c.Status())
	} else if fc == 0x1 && (f.ID&0x7F) > 0 && len(f.Data) >= 3 {
		ec := binary.LittleEndian.Uint16(f.Data[0:2])
		c.mu.Lock()
		c.lastEMCY = fmt.Sprintf("Node %d: 0x%04X reg=0x%02X", f.ID&0x7F, ec, f.Data[2])
		c.mu.Unlock()
		c.host.Emit("co:client_status", c.Status())
	}
	select {
	case c.rxCh <- f:
	default:
	}
}

func (c *Client) send(f can.Frame, fc string) error {
	c.mu.RLock()
	bus := c.bus
	c.mu.RUnlock()
	if bus == nil {
		return errors.New(core.Tr("CANopen 串口未打开", "CANopen serial port is not open"))
	}
	line, err := bus.SendFrame(f)
	if err != nil {
		return err
	}
	c.host.Log(core.FrameLog{
		Direction: core.DirTX, FC: fc,
		Summary: can.FrameSummary(f),
		RawHex:  strings.TrimRight(line, "\r"),
		Fields:  DescribeFrameFields(f, strings.TrimRight(line, "\r")),
	})
	return nil
}

func (c *Client) waitForID(wantID uint32, timeout time.Duration) (can.Frame, error) {
	deadline := time.Now().Add(timeout)
	for {
		rem := time.Until(deadline)
		if rem <= 0 {
			return can.Frame{}, fmt.Errorf(core.Tr("等待 COB-ID 0x%03X 超时", "Timed out waiting for COB-ID 0x%03X"), wantID)
		}
		select {
		case f := <-c.rxCh:
			if f.ID == wantID {
				return f, nil
			}
		case <-time.After(rem):
			return can.Frame{}, fmt.Errorf(core.Tr("等待 COB-ID 0x%03X 超时", "Timed out waiting for COB-ID 0x%03X"), wantID)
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

func (c *Client) SendNMT(cmd, nodeID byte) error {
	return c.send(can.Frame{ID: COBID_NMT, DLC: 2, Data: []byte{cmd, nodeID}}, "NMT")
}

// SendSYNC increments counter BEFORE send and wraps to 1 per CO_SYNC.h:168-174.
func (c *Client) SendSYNC() (byte, error) {
	c.mu.Lock()
	ovf := c.cfg.SyncCntOvf
	var data []byte
	var cnt byte
	if ovf >= 2 && ovf <= 240 {
		c.syncCnt++
		if c.syncCnt > ovf {
			c.syncCnt = 1
		}
		cnt = c.syncCnt
		data = []byte{cnt}
	}
	c.mu.Unlock()
	if err := c.send(can.Frame{ID: COBID_SYNC, DLC: byte(len(data)), Data: data}, "SYNC"); err != nil {
		return 0, err
	}
	c.host.Emit("co:client_status", c.Status())
	return cnt, nil
}

func (c *Client) SendTIME() error {
	return c.send(can.Frame{ID: COBID_TIME, DLC: 6, Data: EncodeTIME(time.Now())}, "TIME")
}

func (c *Client) SendRPDO1(nodeID byte, dataHex string) error {
	b, err := parseHex(dataHex)
	if err != nil {
		return err
	}
	return c.send(can.Frame{ID: COBID_RPDO1 + uint32(nodeID), DLC: byte(len(b)), Data: b}, "RPDO1")
}

func (c *Client) SDORead(nodeID byte, idx uint16, sub uint8, useBlock bool) (map[string]any, error) {
	c.reqMu.Lock()
	defer c.reqMu.Unlock()
	c.drainRX()
	rsdo, tsdo := COBID_RSDO+uint32(nodeID), COBID_TSDO+uint32(nodeID)
	to := time.Duration(c.GetConfig().TimeoutMs) * time.Millisecond

	if useBlock {
		req := make([]byte, 8)
		req[0] = 0xA4 // ccs=5, cs=0, CRC=1
		binary.LittleEndian.PutUint16(req[1:3], idx)
		req[3] = sub
		req[4] = 16 // blksize
		if err := c.send(can.Frame{ID: rsdo, DLC: 8, Data: req}, "SDO_BLK_UL"); err != nil {
			return nil, err
		}
		initR, err := c.waitForID(tsdo, to)
		if err != nil {
			return nil, err
		}
		if initR.Data[0] == 0x80 {
			return map[string]any{"error": true, "abort": SDOAbortText(binary.LittleEndian.Uint32(initR.Data[4:8]))}, nil
		}
		total := int(binary.LittleEndian.Uint32(initR.Data[4:8]))
		if err := c.send(can.Frame{ID: rsdo, DLC: 8, Data: []byte{0xA3, 0, 0, 0, 0, 0, 0, 0}}, "SDO_BLK_START"); err != nil {
			return nil, err
		}
		var acc []byte
		var lastSeq byte
		for {
			f, err := c.waitForID(tsdo, to)
			if err != nil {
				return nil, err
			}
			if f.Data[0] == 0x80 {
				return map[string]any{"error": true, "abort": SDOAbortText(binary.LittleEndian.Uint32(f.Data[4:8]))}, nil
			}
			lastSeq = f.Data[0] & 0x7F
			acc = append(acc, f.Data[1:8]...)
			if f.Data[0]&0x80 != 0 {
				break
			}
		}
		_ = c.send(can.Frame{ID: rsdo, DLC: 8, Data: []byte{0xA2, lastSeq, 16, 0, 0, 0, 0, 0}}, "SDO_BLK_ACK")
		endF, err := c.waitForID(tsdo, to)
		if err != nil {
			return nil, err
		}
		if total > 0 && len(acc) > total {
			acc = acc[:total]
		}
		wantCRC := binary.LittleEndian.Uint16(endF.Data[1:3])
		gotCRC := CRC16CCITT(acc)
		_ = c.send(can.Frame{ID: rsdo, DLC: 8, Data: []byte{0xA1, 0, 0, 0, 0, 0, 0, 0}}, "SDO_BLK_END")
		return map[string]any{"mode": "block", "hex": formatHex(acc), "text": cleanText(acc), "crcOk": wantCRC == gotCRC, "crc": fmt.Sprintf("0x%04X", gotCRC)}, nil
	}

	req := make([]byte, 8)
	req[0] = 0x40
	binary.LittleEndian.PutUint16(req[1:3], idx)
	req[3] = sub
	if err := c.send(can.Frame{ID: rsdo, DLC: 8, Data: req}, "SDO_UL"); err != nil {
		return nil, err
	}
	res, err := c.waitForID(tsdo, to)
	if err != nil {
		return nil, err
	}
	if res.Data[0] == 0x80 {
		return map[string]any{"error": true, "abort": SDOAbortText(binary.LittleEndian.Uint32(res.Data[4:8]))}, nil
	}
	if res.Data[0]&0x02 != 0 {
		cnt := 4 - int((res.Data[0]>>2)&0x03)
		if res.Data[0]&0x01 == 0 {
			cnt = 4
		}
		d := res.Data[4 : 4+cnt]
		return map[string]any{"mode": "expedited", "hex": formatHex(d), "text": cleanText(d)}, nil
	}
	var acc []byte
	var tog byte
	for {
		sreq := []byte{0x60 | tog, 0, 0, 0, 0, 0, 0, 0}
		if err := c.send(can.Frame{ID: rsdo, DLC: 8, Data: sreq}, "SDO_UL_SEG"); err != nil {
			return nil, err
		}
		sf, err := c.waitForID(tsdo, to)
		if err != nil {
			return nil, err
		}
		if sf.Data[0] == 0x80 {
			return map[string]any{"error": true, "abort": SDOAbortText(binary.LittleEndian.Uint32(sf.Data[4:8]))}, nil
		}
		cnt := 7 - int((sf.Data[0]>>1)&0x07)
		acc = append(acc, sf.Data[1:1+cnt]...)
		if sf.Data[0]&0x01 != 0 {
			break
		}
		tog ^= 0x10
	}
	return map[string]any{"mode": "segmented", "hex": formatHex(acc), "text": cleanText(acc)}, nil
}

func (c *Client) SDOWrite(nodeID byte, idx uint16, sub uint8, dataHex string, useBlock bool) (map[string]any, error) {
	data, err := parseHex(dataHex)
	if err != nil {
		return nil, err
	}
	c.reqMu.Lock()
	defer c.reqMu.Unlock()
	c.drainRX()
	rsdo, tsdo := COBID_RSDO+uint32(nodeID), COBID_TSDO+uint32(nodeID)
	to := time.Duration(c.GetConfig().TimeoutMs) * time.Millisecond

	if useBlock && len(data) > 0 {
		req := make([]byte, 8)
		req[0] = 0xC6 // ccs=6, CRC+size
		binary.LittleEndian.PutUint16(req[1:3], idx)
		req[3] = sub
		binary.LittleEndian.PutUint32(req[4:8], uint32(len(data)))
		if err := c.send(can.Frame{ID: rsdo, DLC: 8, Data: req}, "SDO_BLK_DL"); err != nil {
			return nil, err
		}
		ir, err := c.waitForID(tsdo, to)
		if err != nil {
			return nil, err
		}
		if ir.Data[0] == 0x80 {
			return map[string]any{"error": true, "abort": SDOAbortText(binary.LittleEndian.Uint32(ir.Data[4:8]))}, nil
		}
		seq := byte(1)
		for off := 0; off < len(data); off += 7 {
			cnt := len(data) - off
			last := byte(0)
			if cnt > 7 {
				cnt = 7
			} else {
				last = 0x80
			}
			pkt := make([]byte, 8)
			pkt[0] = last | seq
			copy(pkt[1:1+cnt], data[off:off+cnt])
			if err := c.send(can.Frame{ID: rsdo, DLC: 8, Data: pkt}, "SDO_BLK_SEG"); err != nil {
				return nil, err
			}
			seq++
		}
		if _, err := c.waitForID(tsdo, to); err != nil {
			return nil, err
		}
		nnn := (7 - (len(data) % 7)) % 7
		end := make([]byte, 8)
		end[0] = 0xC1 | byte(nnn<<2)
		binary.LittleEndian.PutUint16(end[1:3], CRC16CCITT(data))
		if err := c.send(can.Frame{ID: rsdo, DLC: 8, Data: end}, "SDO_BLK_END"); err != nil {
			return nil, err
		}
		ef, err := c.waitForID(tsdo, to)
		if err != nil {
			return nil, err
		}
		if ef.Data[0] == 0x80 {
			return map[string]any{"error": true, "abort": SDOAbortText(binary.LittleEndian.Uint32(ef.Data[4:8]))}, nil
		}
		return map[string]any{"ok": true, "mode": "block", "crc": fmt.Sprintf("0x%04X", CRC16CCITT(data))}, nil
	}

	if len(data) <= 4 {
		req := make([]byte, 8)
		req[0] = 0x23 | byte((4-len(data))<<2)
		binary.LittleEndian.PutUint16(req[1:3], idx)
		req[3] = sub
		copy(req[4:8], data)
		if err := c.send(can.Frame{ID: rsdo, DLC: 8, Data: req}, "SDO_DL"); err != nil {
			return nil, err
		}
		res, err := c.waitForID(tsdo, to)
		if err != nil {
			return nil, err
		}
		if res.Data[0] == 0x80 {
			return map[string]any{"error": true, "abort": SDOAbortText(binary.LittleEndian.Uint32(res.Data[4:8]))}, nil
		}
		return map[string]any{"ok": true, "mode": "expedited"}, nil
	}
	// Normal initiate + segmented download
	req := make([]byte, 8)
	req[0] = 0x21
	binary.LittleEndian.PutUint16(req[1:3], idx)
	req[3] = sub
	binary.LittleEndian.PutUint32(req[4:8], uint32(len(data)))
	if err := c.send(can.Frame{ID: rsdo, DLC: 8, Data: req}, "SDO_DL_INIT"); err != nil {
		return nil, err
	}
	ir, err := c.waitForID(tsdo, to)
	if err != nil {
		return nil, err
	}
	if ir.Data[0] == 0x80 {
		return map[string]any{"error": true, "abort": SDOAbortText(binary.LittleEndian.Uint32(ir.Data[4:8]))}, nil
	}
	var tog byte
	for off := 0; off < len(data); off += 7 {
		cnt := len(data) - off
		last := byte(0)
		if cnt > 7 {
			cnt = 7
		} else {
			last = 1
		}
		pkt := make([]byte, 8)
		pkt[0] = tog | byte((7-cnt)<<1) | last
		copy(pkt[1:1+cnt], data[off:off+cnt])
		if err := c.send(can.Frame{ID: rsdo, DLC: 8, Data: pkt}, "SDO_DL_SEG"); err != nil {
			return nil, err
		}
		sf, err := c.waitForID(tsdo, to)
		if err != nil {
			return nil, err
		}
		if sf.Data[0] == 0x80 {
			return map[string]any{"error": true, "abort": SDOAbortText(binary.LittleEndian.Uint32(sf.Data[4:8]))}, nil
		}
		tog ^= 0x10
	}
	return map[string]any{"ok": true, "mode": "segmented"}, nil
}

func (c *Client) LSSCommand(cs byte, argU32 uint32, b1 byte) (map[string]any, error) {
	c.reqMu.Lock()
	defer c.reqMu.Unlock()
	c.drainRX()
	d := make([]byte, 8)
	d[0] = cs
	if cs == LSSSwitchGlobal || cs == LSSCfgNodeID {
		d[1] = b1
	} else {
		binary.LittleEndian.PutUint32(d[1:5], argU32)
	}
	if err := c.send(can.Frame{ID: COBID_LSS_M, DLC: 8, Data: d}, "LSS"); err != nil {
		return nil, err
	}
	if cs == LSSSwitchGlobal {
		return map[string]any{"ok": true}, nil
	}
	rf, err := c.waitForID(COBID_LSS_S, time.Duration(c.GetConfig().TimeoutMs)*time.Millisecond)
	if err != nil {
		return nil, err
	}
	return map[string]any{"cs": fmt.Sprintf("0x%02X", rf.Data[0]), "errOrVal": rf.Data[1], "u32": fmt.Sprintf("0x%08X", binary.LittleEndian.Uint32(rf.Data[1:5]))}, nil
}

func (c *Client) LSSFastscan(vendorID uint32) (map[string]any, error) {
	c.reqMu.Lock()
	defer c.reqMu.Unlock()
	c.drainRX()
	d := make([]byte, 8)
	d[0] = LSSFastscan
	binary.LittleEndian.PutUint32(d[1:5], vendorID)
	d[5] = 0 // check all 32 bits of sub=0 VendorID
	d[6] = 0
	d[7] = 0
	if err := c.send(can.Frame{ID: COBID_LSS_M, DLC: 8, Data: d}, "LSS_FASTSCAN"); err != nil {
		return nil, err
	}
	rf, err := c.waitForID(COBID_LSS_S, time.Duration(c.GetConfig().TimeoutMs)*time.Millisecond)
	if err != nil {
		return nil, err
	}
	return map[string]any{"found": rf.Data[0] == LSSIdentSlave, "cs": fmt.Sprintf("0x%02X", rf.Data[0])}, nil
}

func cleanText(b []byte) string {
	var sb strings.Builder
	for _, v := range b {
		if v >= 32 && v <= 126 {
			sb.WriteByte(v)
		} else {
			sb.WriteByte('.')
		}
	}
	return sb.String()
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
				r, err := c.SDORead(task.NodeID, task.Index, task.SubIndex, false)
				c.pollsMu.Lock()
				for j := range c.polls {
					if c.polls[j].ID == task.ID {
						c.polls[j].UpdatedAt = now.Format("15:04:05.000")
						if err != nil {
							c.polls[j].LastError = err.Error()
							c.polls[j].LastValue = ""
						} else if ab, ok := r["abort"]; ok {
							c.polls[j].LastError = fmt.Sprintf("%v", ab)
							c.polls[j].LastValue = ""
						} else {
							c.polls[j].LastError = ""
							c.polls[j].LastValue = fmt.Sprintf("%v", r["hex"])
						}
						changed = true
						break
					}
				}
				c.pollsMu.Unlock()
			}
			if changed {
				c.host.Emit("co:polls", c.ListPolls())
			}
		}
	}
}
