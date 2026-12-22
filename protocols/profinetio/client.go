package profinetio

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

type ClientConfig struct {
	Host             string `json:"host"`
	Port             int    `json:"port"`
	RTPort           int    `json:"rtPort"`
	StationName      string `json:"stationName"`
	RequestTimeoutMs int    `json:"requestTimeoutMs"`
	AutoReconnect    bool   `json:"autoReconnect"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:             "127.0.0.1",
		Port:             DefaultPort,
		RTPort:           DefaultRTPort,
		StationName:      "protosim-ioc-1",
		RequestTimeoutMs: 4000,
		AutoReconnect:    true,
	}
}

type ClientStatus struct {
	State      string `json:"state"`
	RemoteAddr string `json:"remoteAddr"`
	ARUUID     string `json:"arUuid"`
	ARState    string `json:"arState"`
	RTPort     int    `json:"rtPort"`
	LastError  string `json:"lastError"`
	Requests   uint64 `json:"requests"`
}

type PollTask struct {
	ID         string `json:"id"`
	Enabled    bool   `json:"enabled"`
	Mode       string `json:"mode"` // "implicit" | "read" | "rt"
	Slot       uint16 `json:"slot"`
	Subslot    uint16 `json:"subslot"`
	Index      uint16 `json:"index"`
	IntervalMs int    `json:"intervalMs"`
	LastValue  string `json:"lastValue"`
	LastError  string `json:"lastError"`
	UpdatedAt  string `json:"updatedAt"`
}

type Client struct {
	host core.Host

	mu        sync.RWMutex
	cfg       ClientConfig
	running   bool
	conn      *net.UDPConn
	rtConn    *net.UDPConn
	remote    *net.UDPAddr
	rtRemote  *net.UDPAddr
	state     string
	arUUID    [16]byte
	hasAR     bool
	arState   string
	sessKey   uint16
	lastError string

	seq      atomic.Uint32
	rwSeq    atomic.Uint32
	reqCount atomic.Uint64

	pollsMu sync.RWMutex
	polls   []PollTask
	stopCh  chan struct{}
	wg      sync.WaitGroup
}

func NewClient(host core.Host) *Client {
	return &Client{host: host, cfg: DefaultClientConfig(), state: "stopped"}
}

func (c *Client) GetConfig() ClientConfig { c.mu.RLock(); defer c.mu.RUnlock(); return c.cfg }

func (c *Client) Status() ClientStatus {
	c.mu.RLock()
	defer c.mu.RUnlock()
	rem := ""
	if c.remote != nil {
		rem = c.remote.String()
	}
	ar := ""
	if c.hasAR {
		ar = formatUUID(c.arUUID)
	}
	return ClientStatus{
		State:      c.state,
		RemoteAddr: rem,
		ARUUID:     ar,
		ARState:    c.arState,
		RTPort:     c.cfg.RTPort,
		LastError:  c.lastError,
		Requests:   c.reqCount.Load(),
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
	if cfg.Port <= 0 || cfg.Port > 65535 {
		cfg.Port = DefaultPort
	}
	if cfg.RTPort <= 0 || cfg.RTPort > 65535 {
		cfg.RTPort = DefaultRTPort
	}
	if cfg.RequestTimeoutMs <= 0 {
		cfg.RequestTimeoutMs = 4000
	}
	if strings.TrimSpace(cfg.StationName) == "" {
		cfg.StationName = "protosim-ioc-1"
	}
	raddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)))
	if err != nil {
		c.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "ERROR", Summary: fmt.Sprintf("解析 PROFINET-IO 地址失败: %v", err), IsError: true})
		return err
	}
	conn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		c.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "ERROR", Summary: fmt.Sprintf("连接 PROFINET-IO RPC UDP 失败: %v", err), IsError: true})
		return err
	}
	rtAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.RTPort)))
	if err != nil {
		_ = conn.Close()
		c.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "ERROR", Summary: fmt.Sprintf("解析 PROFINET-IO RT 地址失败: %v", err), IsError: true})
		return err
	}
	rtConn, err := net.DialUDP("udp", nil, rtAddr)
	if err != nil {
		_ = conn.Close()
		c.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "ERROR", Summary: fmt.Sprintf("连接 PROFINET-IO RT UDP 失败: %v", err), IsError: true})
		return err
	}

	c.mu.Lock()
	c.cfg = cfg
	c.conn = conn
	c.rtConn = rtConn
	c.remote = raddr
	c.rtRemote = rtAddr
	c.running = true
	c.state = "connected"
	c.arState = "idle"
	c.hasAR = false
	c.lastError = ""
	c.stopCh = make(chan struct{})
	c.mu.Unlock()

	c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: raddr.String(), FC: "START", Summary: fmt.Sprintf("PROFINET-IO 客户端已启动 (RPC %s | RT %s)", raddr, rtAddr)})
	c.host.Emit("pnio:client_status", c.Status())
	c.wg.Add(1)
	go c.pollLoop()
	return nil
}

func (c *Client) Stop() error {
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return nil
	}
	c.running = false
	close(c.stopCh)
	conn, rtConn := c.conn, c.rtConn
	c.conn, c.rtConn = nil, nil
	c.state = "stopped"
	c.arState = "idle"
	c.hasAR = false
	c.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
	if rtConn != nil {
		_ = rtConn.Close()
	}
	c.wg.Wait()
	c.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "STOP", Summary: "PROFINET-IO 客户端已停止"})
	c.host.Emit("pnio:client_status", c.Status())
	return nil
}

func (c *Client) callRPC(op uint16, pnioReq []byte) (uint32, []byte, error) {
	c.mu.RLock()
	conn := c.conn
	timeout := time.Duration(c.cfg.RequestTimeoutMs) * time.Millisecond
	c.mu.RUnlock()
	if conn == nil {
		return 0, nil, errors.New("PROFINET-IO 客户端未启动")
	}
	seq := c.seq.Add(1)
	pkt := DCERPCPacket{
		PType:      PTypeRequest,
		IfaceUUID:  UUIDPNIODevice,
		ActivityID: newUUID(),
		SeqNum:     seq,
		OpNum:      op,
		Stub:       encodeReqStub(4096, pnioReq),
	}
	raw, err := encodeDCERPC(pkt)
	if err != nil {
		return 0, nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(raw); err != nil {
		return 0, nil, err
	}
	c.reqCount.Add(1)
	c.host.Log(core.FrameLog{
		Direction: core.DirTX,
		Peer:      conn.RemoteAddr().String(),
		FC:        opName(op),
		Summary:   fmt.Sprintf("DCE/RPC %s seq=%d (%d B)", opName(op), seq, len(pnioReq)),
		RawHex:    formatHex(raw),
		Fields:    DescribeDCERPCFields(raw, 0, false),
	})
	buf := make([]byte, 8192)
	n, err := conn.Read(buf)
	if err != nil {
		c.mu.Lock()
		c.lastError = err.Error()
		c.mu.Unlock()
		c.host.Emit("pnio:client_status", c.Status())
		return 0, nil, err
	}
	resp, err := decodeDCERPC(buf[:n])
	if err != nil {
		return 0, nil, err
	}
	st, pnioRes, err := decodeResStub(resp.Stub)
	c.host.Log(core.FrameLog{
		Direction: core.DirRX,
		Peer:      conn.RemoteAddr().String(),
		FC:        opName(op),
		Summary:   fmt.Sprintf("DCE/RPC %s 应答 %s", opName(op), statusText(st)),
		RawHex:    formatHex(buf[:n]),
		Fields:    DescribeDCERPCFields(buf[:n], st, true),
		IsError:   st != StatusOK,
	})
	if err != nil {
		return st, nil, err
	}
	return st, pnioRes, nil
}

func (c *Client) ConnectAR() (map[string]any, error) {
	arUUID := newUUID()
	sessKey := uint16(c.rwSeq.Add(1))
	c.mu.RLock()
	stName := c.cfg.StationName
	host := c.cfg.Host
	c.mu.RUnlock()
	blk := encodeARBlockReq(arUUID, sessKey, stName)
	st, res, err := c.callRPC(OpConnect, blk)
	if err != nil {
		return nil, err
	}
	if st != StatusOK {
		return nil, fmt.Errorf("Connect 失败: %s", statusText(st))
	}
	var devRTPort uint16
	if bt, body, _, perr := parseBlock(res); perr == nil && bt == BlkARBlockRes && len(body) >= 28 {
		devRTPort = binary.BigEndian.Uint16(body[26:28])
	}
	c.mu.Lock()
	c.arUUID = arUUID
	c.hasAR = true
	c.sessKey = sessKey
	c.arState = "Connected"
	c.lastError = ""
	if devRTPort > 0 && devRTPort != uint16(c.cfg.RTPort) {
		if rtAddr, rerr := net.ResolveUDPAddr("udp", net.JoinHostPort(host, strconv.Itoa(int(devRTPort)))); rerr == nil {
			if rc, derr := net.DialUDP("udp", nil, rtAddr); derr == nil {
				if c.rtConn != nil {
					_ = c.rtConn.Close()
				}
				c.rtConn = rc
				c.rtRemote = rtAddr
				c.cfg.RTPort = int(devRTPort)
			}
		}
	}
	c.mu.Unlock()
	c.host.Emit("pnio:client_status", c.Status())
	return map[string]any{"status": statusText(st), "arUuid": formatUUID(arUUID), "rtPort": devRTPort}, nil
}

func (c *Client) ControlPrmEnd() (map[string]any, error) {
	c.mu.RLock()
	if !c.hasAR {
		c.mu.RUnlock()
		return nil, errors.New("请先执行 AR Connect")
	}
	arUUID, sessKey := c.arUUID, c.sessKey
	c.mu.RUnlock()
	st, _, err := c.callRPC(OpControl, encodeControlBlock(BlkControlPrmEndReq, arUUID, sessKey, 0x0001))
	if err != nil {
		return nil, err
	}
	if st != StatusOK {
		return nil, fmt.Errorf("Control PrmEnd 失败: %s", statusText(st))
	}
	c.mu.Lock()
	c.arState = "ParamEnded"
	c.mu.Unlock()
	c.host.Emit("pnio:client_status", c.Status())
	return map[string]any{"status": statusText(st), "arState": "ParamEnded"}, nil
}

func (c *Client) ReleaseAR() (map[string]any, error) {
	c.mu.RLock()
	if !c.hasAR {
		c.mu.RUnlock()
		return map[string]any{"status": "无活动 AR"}, nil
	}
	arUUID, sessKey := c.arUUID, c.sessKey
	c.mu.RUnlock()
	st, _, err := c.callRPC(OpRelease, encodeControlBlock(BlkReleaseReq, arUUID, sessKey, 0x0004))
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.hasAR = false
	c.arState = "idle"
	c.mu.Unlock()
	c.host.Emit("pnio:client_status", c.Status())
	return map[string]any{"status": statusText(st)}, nil
}

func (c *Client) ReadRecord(api uint32, slot, sub, idx uint16, implicit bool) (map[string]any, error) {
	c.mu.RLock()
	var arUUID [16]byte
	if !implicit {
		if !c.hasAR {
			c.mu.RUnlock()
			return nil, errors.New("显式 Read 需要先执行 AR Connect（或勾选 ReadImplicit）")
		}
		arUUID = c.arUUID
	}
	c.mu.RUnlock()
	op := OpRead
	if implicit {
		op = OpReadImplicit
	}
	reqBlk := encodeRWHeader(BlkIODReadReqHeader, rwHeader{
		SeqNum:  uint16(c.rwSeq.Add(1)),
		ARUUID:  arUUID,
		API:     api,
		Slot:    slot,
		Subslot: sub,
		Index:   idx,
		DataLen: 1024,
	})
	st, res, err := c.callRPC(op, reqBlk)
	if err != nil {
		return nil, err
	}
	if st != StatusOK {
		return map[string]any{"status": statusText(st), "error": true, "hex": "", "text": ""}, nil
	}
	_, _, next, perr := parseBlock(res)
	if perr != nil || next > len(res) {
		return nil, errors.New("解析 IODReadResHeader 失败")
	}
	payload := res[next:]
	out := map[string]any{
		"status": statusText(st),
		"index":  fmt.Sprintf("0x%04X", idx),
		"hex":    formatHex(payload),
		"text":   cleanPrintable(payload),
	}
	if idx == IdxIM0 {
		if im0, err := decodeIM0(payload); err == nil {
			out["im0"] = im0
		}
	}
	return out, nil
}

func (c *Client) WriteRecord(api uint32, slot, sub, idx uint16, textVal, dataHex string) (map[string]any, error) {
	c.mu.RLock()
	if !c.hasAR {
		c.mu.RUnlock()
		return nil, errors.New("Write 需要先执行 AR Connect")
	}
	arUUID := c.arUUID
	c.mu.RUnlock()
	var data []byte
	var err error
	if strings.TrimSpace(dataHex) != "" {
		data, err = parseHexBytes(dataHex)
		if err != nil {
			return nil, err
		}
	} else {
		data = []byte(textVal)
	}
	hdr := encodeRWHeader(BlkIODWriteReqHeader, rwHeader{
		SeqNum:  uint16(c.rwSeq.Add(1)),
		ARUUID:  arUUID,
		API:     api,
		Slot:    slot,
		Subslot: sub,
		Index:   idx,
		DataLen: uint32(len(data)),
	})
	st, _, err := c.callRPC(OpWrite, append(hdr, data...))
	if err != nil {
		return nil, err
	}
	return map[string]any{"status": statusText(st), "error": st != StatusOK, "bytes": len(data)}, nil
}

func (c *Client) RTExchange(api uint32, slot, sub uint16, outputHex string) (map[string]any, error) {
	c.mu.RLock()
	conn := c.rtConn
	timeout := time.Duration(c.cfg.RequestTimeoutMs) * time.Millisecond
	c.mu.RUnlock()
	if conn == nil {
		return nil, errors.New("PROFINET-IO 客户端未启动")
	}
	outData, err := parseHexBytes(outputHex)
	if err != nil {
		return nil, err
	}
	req := RTFrame{
		FrameID:    RTFrameID,
		API:        api,
		Slot:       slot,
		Subslot:    sub,
		Op:         0,
		DataStatus: 0x35,
		IOPS:       0x80,
		IOCS:       0x80,
		Data:       outData,
	}
	raw := encodeRTFrame(req)
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(raw); err != nil {
		return nil, err
	}
	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	resp, err := decodeRTFrame(buf[:n])
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"cycle":      resp.CycleCounter,
		"dataStatus": fmt.Sprintf("0x%02X", resp.DataStatus),
		"iops":       fmt.Sprintf("0x%02X", resp.IOPS),
		"iocs":       fmt.Sprintf("0x%02X", resp.IOCS),
		"inputHex":   formatHex(resp.Data),
	}, nil
}

func cleanPrintable(b []byte) string {
	var sb strings.Builder
	for _, v := range b {
		if v >= 32 && v <= 126 {
			sb.WriteByte(v)
		} else {
			sb.WriteByte('.')
		}
	}
	return strings.TrimSpace(sb.String())
}

func (c *Client) pollLoop() {
	defer c.wg.Done()
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	last := make(map[string]time.Time)
	for {
		select {
		case <-c.stopCh:
			return
		case now := <-t.C:
			c.pollsMu.RLock()
			snap := append([]PollTask(nil), c.polls...)
			c.pollsMu.RUnlock()
			changed := false
			for i, task := range snap {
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
				var val string
				var err error
				if task.Mode == "rt" {
					res, rerr := c.RTExchange(0, task.Slot, task.Subslot, "")
					err = rerr
					if err == nil {
						val = fmt.Sprintf("cyc=%v IOPS=%v In=[%v]", res["cycle"], res["iops"], res["inputHex"])
					}
				} else {
					res, rerr := c.ReadRecord(0, task.Slot, task.Subslot, task.Index, task.Mode != "read")
					err = rerr
					if err == nil {
						val = fmt.Sprintf("%v | %v", res["status"], res["hex"])
					}
				}
				c.pollsMu.Lock()
				if i < len(c.polls) && c.polls[i].ID == task.ID {
					c.polls[i].UpdatedAt = now.Format("15:04:05.000")
					if err != nil {
						c.polls[i].LastError = err.Error()
						c.polls[i].LastValue = ""
					} else {
						c.polls[i].LastError = ""
						c.polls[i].LastValue = val
					}
					changed = true
				}
				c.pollsMu.Unlock()
			}
			if changed {
				c.host.Emit("pnio:polls", c.ListPolls())
			}
		}
	}
}
