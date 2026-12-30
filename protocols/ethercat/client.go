package ethercat

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

type ClientConfig struct {
	Host                string `json:"host"`
	Transport           string `json:"transport"` // "udp" (default) | "tcp" | "l2"
	Port                int    `json:"port"`
	L2Adapter           string `json:"l2Adapter"`
	L2MAC               string `json:"l2Mac"`
	L2DstMAC            string `json:"l2DstMac"`
	RequestTimeoutMs    int    `json:"requestTimeoutMs"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Transport:           "udp",
		Port:                DefaultPort,
		RequestTimeoutMs:    3000,
		AutoReconnect:       true,
		ReconnectIntervalMs: 3000,
	}
}

type ClientStatus struct {
	State      string `json:"state"`
	Transport  string `json:"transport"`
	RemoteAddr string `json:"remoteAddr"`
	SlaveCount int    `json:"slaveCount"`
	LastError  string `json:"lastError"`
}

type PollTask struct {
	ID         string `json:"id"`
	Enabled    bool   `json:"enabled"`
	Mode       string `json:"mode"` // "lrw" | "sdo" | "alstat"
	SlaveIdx   int    `json:"slaveIdx"`
	LAD        uint32 `json:"lad"`
	ODIndex    uint16 `json:"odIndex"`
	ODSub      uint8  `json:"odSub"`
	OutHex     string `json:"outHex"`
	IntervalMs int    `json:"intervalMs"`
	LastValue  string `json:"lastValue"`
	LastError  string `json:"lastError"`
	UpdatedAt  string `json:"updatedAt"`
}

type Client struct {
	host core.Host

	mu         sync.RWMutex
	reqMu      sync.Mutex
	cfg        ClientConfig
	running    bool
	conn       net.Conn
	l2         core.L2Handle
	l2SrcMAC   [6]byte
	l2DstMAC   [6]byte
	state      string
	remoteAddr string
	slaveCount int
	lastError  string
	stopCh     chan struct{}

	idx    atomic.Uint32
	mbxCnt atomic.Uint32

	pollsMu sync.RWMutex
	polls   []PollTask
	wg      sync.WaitGroup
}

func NewClient(host core.Host) *Client {
	return &Client{host: host, cfg: DefaultClientConfig(), state: core.ConnStateStopped}
}

func (c *Client) GetConfig() ClientConfig { c.mu.RLock(); defer c.mu.RUnlock(); return c.cfg }

func (c *Client) Status() ClientStatus {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return ClientStatus{
		State:      c.state,
		Transport:  c.cfg.Transport,
		RemoteAddr: c.remoteAddr,
		SlaveCount: c.slaveCount,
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
	if strings.TrimSpace(cfg.Host) == "" {
		cfg.Host = "127.0.0.1"
	}
	switch strings.ToLower(strings.TrimSpace(cfg.Transport)) {
	case "tcp", "l2":
		cfg.Transport = strings.ToLower(strings.TrimSpace(cfg.Transport))
	default:
		cfg.Transport = "udp"
	}
	if cfg.Port <= 0 || cfg.Port > 65535 {
		cfg.Port = DefaultPort
	}
	if cfg.RequestTimeoutMs <= 0 {
		cfg.RequestTimeoutMs = 3000
	}
	cfg.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(cfg.ReconnectIntervalMs)

	c.mu.Lock()
	c.cfg = cfg
	c.running = true
	c.stopCh = make(chan struct{})
	stopCh := c.stopCh
	c.mu.Unlock()

	if err := c.dial(); err != nil {
		if cfg.Transport == "tcp" && cfg.AutoReconnect {
			c.wg.Add(1)
			go c.reconnectLoop(stopCh)
			return nil
		}
		return err
	}
	c.wg.Add(1)
	go c.pollLoop(stopCh)
	if cfg.Transport == "tcp" {
		c.wg.Add(1)
		go c.reconnectLoop(stopCh)
	}
	return nil
}

func (c *Client) dial() error {
	c.mu.RLock()
	cfg := c.cfg
	c.mu.RUnlock()
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	var conn net.Conn
	var err error
	if cfg.Transport == "l2" {
		lh, lerr := core.OpenL2(cfg.L2Adapter, 1600, true, 50, "ether proto 0x88a4")
		if lerr != nil {
			c.mu.Lock()
			c.state = core.ConnStateDisconnected
			c.lastError = lerr.Error()
			c.mu.Unlock()
			c.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "ERROR", Summary: core.Tr("打开 EtherCAT L2 (0x88A4) 失败: ", "Failed to open EtherCAT L2 (0x88A4): ") + lerr.Error(), IsError: true})
			c.host.Emit("ecat:client_status", c.Status())
			return lerr
		}
		srcMAC, _ := core.ParseMAC(cfg.L2MAC)
		dstMAC := core.BroadcastMAC
		if m, merr := core.ParseMAC(cfg.L2DstMAC); merr == nil {
			dstMAC = m
		}
		c.mu.Lock()
		if c.l2 != nil {
			_ = c.l2.Close()
		}
		c.l2 = lh
		c.l2SrcMAC = srcMAC
		c.l2DstMAC = dstMAC
		c.remoteAddr = fmt.Sprintf("l2://%s (0x88A4)", core.FormatMAC(dstMAC))
		c.state = core.ConnStateConnected
		c.lastError = ""
		c.mu.Unlock()
		c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: c.remoteAddr, FC: "CONNECT", Summary: fmt.Sprintf(core.Tr("已打开 EtherCAT L2 0x88A4 (%s)", "Opened EtherCAT L2 0x88A4 (%s)"), cfg.L2Adapter)})
		c.host.Emit("ecat:client_status", c.Status())
		return nil
	}
	if cfg.Transport == "tcp" {
		conn, err = net.DialTimeout("tcp", addr, time.Duration(cfg.RequestTimeoutMs)*time.Millisecond)
	} else {
		conn, err = net.DialTimeout("udp", addr, time.Duration(cfg.RequestTimeoutMs)*time.Millisecond)
	}
	if err != nil {
		c.mu.Lock()
		c.state = core.ConnStateDisconnected
		c.lastError = err.Error()
		c.mu.Unlock()
		c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: addr, FC: "ERROR", Summary: fmt.Sprintf(core.Tr("连接 EtherCAT %s %s 失败: %v", "Failed to connect EtherCAT %s %s: %v"), strings.ToUpper(cfg.Transport), addr, err), IsError: true})
		c.host.Emit("ecat:client_status", c.Status())
		return err
	}
	c.mu.Lock()
	if c.conn != nil {
		_ = c.conn.Close()
	}
	c.conn = conn
	c.remoteAddr = addr
	c.state = core.ConnStateConnected
	c.lastError = ""
	c.mu.Unlock()
	c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: addr, FC: "CONNECT", Summary: fmt.Sprintf(core.Tr("已连接 EtherCAT (%s) %s", "Connected EtherCAT (%s) %s"), strings.ToUpper(cfg.Transport), addr)})
	c.host.Emit("ecat:client_status", c.Status())
	return nil
}

func (c *Client) Reconnect() error {
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return errors.New(core.Tr("客户端未启动", "Client is not started"))
	}
	c.state = core.ConnStateReconnecting
	c.mu.Unlock()
	c.host.Emit("ecat:client_status", c.Status())
	err := c.dial()
	if err == nil {
		c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: c.Status().RemoteAddr, FC: "RECONNECT", Summary: core.Tr("EtherCAT 重连成功", "EtherCAT reconnected successfully")})
	}
	return err
}

func (c *Client) reconnectLoop(stopCh <-chan struct{}) {
	defer c.wg.Done()
	for {
		c.mu.RLock()
		iv := time.Duration(c.cfg.ReconnectIntervalMs) * time.Millisecond
		st := c.state
		auto := c.cfg.AutoReconnect
		conn := c.conn
		c.mu.RUnlock()

		// Idle TCP disconnect probe via zero-length Peek? Use short Read deadline when idle & no req active
		if st == core.ConnStateConnected && conn != nil {
			if c.reqMu.TryLock() {
				_ = conn.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
				var tmp [1]byte
				_, err := conn.Read(tmp[:])
				_ = conn.SetReadDeadline(time.Time{})
				c.reqMu.Unlock()
				if err != nil {
					if ne, ok := err.(net.Error); ok && ne.Timeout() {
						// still alive
					} else {
						c.mu.Lock()
						if c.conn == conn {
							_ = c.conn.Close()
							c.conn = nil
							c.state = core.ConnStateDisconnected
							c.lastError = err.Error()
						}
						c.mu.Unlock()
						c.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "DISCONNECT", Summary: fmt.Sprintf(core.Tr("EtherCAT TCP 连接已断开: %v", "EtherCAT TCP connection disconnected: %v"), err), IsError: true})
						c.host.Emit("ecat:client_status", c.Status())
						continue
					}
				}
			}
		}

		if auto && st != core.ConnStateConnected {
			select {
			case <-stopCh:
				return
			case <-time.After(iv):
				c.mu.RLock()
				stillRunning := c.running
				c.mu.RUnlock()
				if !stillRunning {
					return
				}
				c.mu.Lock()
				c.state = core.ConnStateReconnecting
				c.mu.Unlock()
				c.host.Emit("ecat:client_status", c.Status())
				if err := c.dial(); err == nil {
					c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: c.Status().RemoteAddr, FC: "RECONNECT", Summary: core.Tr("EtherCAT 自动重连成功", "EtherCAT auto-reconnected successfully")})
				}
			}
			continue
		}

		select {
		case <-stopCh:
			return
		case <-time.After(250 * time.Millisecond):
		}
	}
}

func (c *Client) Stop() error {
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return nil
	}
	c.running = false
	stopCh := c.stopCh
	conn := c.conn
	l2 := c.l2
	c.conn = nil
	c.l2 = nil
	c.state = core.ConnStateStopped
	c.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if conn != nil {
		_ = conn.Close()
	}
	if l2 != nil {
		_ = l2.Close()
	}
	c.wg.Wait()
	c.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "STOP", Summary: core.Tr("EtherCAT 客户端已停止", "EtherCAT client stopped")})
	c.host.Emit("ecat:client_status", c.Status())
	return nil
}

func (c *Client) Exchange(dgs ...Datagram) (Frame, error) {
	c.reqMu.Lock()
	defer c.reqMu.Unlock()
	c.mu.RLock()
	conn := c.conn
	l2 := c.l2
	srcMAC, dstMAC := c.l2SrcMAC, c.l2DstMAC
	timeout := time.Duration(c.cfg.RequestTimeoutMs) * time.Millisecond
	isTCP := c.cfg.Transport == "tcp"
	isL2 := c.cfg.Transport == "l2"
	peer := c.remoteAddr
	c.mu.RUnlock()
	if !isL2 && conn == nil {
		return Frame{}, errors.New(core.Tr("EtherCAT 客户端未连接", "EtherCAT client is not connected"))
	}
	if isL2 && l2 == nil {
		return Frame{}, errors.New(core.Tr("EtherCAT L2 通道未打开", "EtherCAT L2 channel is not open"))
	}
	for i := range dgs {
		if dgs[i].Idx == 0 {
			dgs[i].Idx = byte(c.idx.Add(1)&0xFF | 1)
		}
		if isL2 {
			dgs[i].Circulating = false
		}
	}
	req := Frame{Type: ECATFrameTypeCmd, Datagrams: dgs}
	raw, err := EncodeFrame(req)
	if err != nil {
		return Frame{}, err
	}
	op := cmdName(dgs[0].Cmd)
	var respRaw []byte
	if isL2 {
		ethReq := core.EncodeEthFrame(dstMAC, srcMAC, core.EtherTypeEtherCAT, raw)
		if err := l2.SendPacket(ethReq); err != nil {
			return Frame{}, err
		}
		c.host.Log(core.FrameLog{
			Direction: core.DirTX, Peer: peer, FC: op,
			Summary: fmt.Sprintf("EtherCAT L2 0x88A4 %s ADP=0x%04X ADO=0x%04X len=%dB", op, dgs[0].ADP, dgs[0].ADO, len(dgs[0].Data)),
			RawHex:  formatHex(ethReq), Fields: append([]core.FieldDetail{{Name: "Ethernet L2", Raw: fmt.Sprintf("%s → %s", core.FormatMAC(srcMAC), core.FormatMAC(dstMAC)), Value: "EtherType=0x88A4"}}, DescribeFrameFields(raw)...),
		})
		deadline := time.Now().Add(timeout)
		for time.Now().Before(deadline) {
			pkt, rerr := l2.ReadPacket()
			if rerr != nil {
				return Frame{}, rerr
			}
			if len(pkt) == 0 {
				continue
			}
			ef, derr := core.DecodeEthFrame(pkt)
			if derr != nil || ef.EtherType != core.EtherTypeEtherCAT {
				continue
			}
			f, ferr := DecodeFrame(ef.Payload)
			if ferr != nil || len(f.Datagrams) == 0 || !f.Datagrams[0].Circulating || f.Datagrams[0].Idx != dgs[0].Idx {
				continue
			}
			respRaw = ef.Payload
			c.host.Log(core.FrameLog{
				Direction: core.DirRX, Peer: core.FormatMAC(ef.Src), FC: cmdName(f.Datagrams[0].Cmd),
				Summary: fmt.Sprintf(core.Tr("EtherCAT L2 %s 应答 WKC=%d", "EtherCAT L2 %s reply WKC=%d"), cmdName(f.Datagrams[0].Cmd), f.Datagrams[0].WKC),
				RawHex:  formatHex(pkt), Fields: append([]core.FieldDetail{{Name: "Ethernet L2", Raw: fmt.Sprintf("%s → %s", core.FormatMAC(ef.Src), core.FormatMAC(ef.Dst)), Value: "EtherType=0x88A4"}}, DescribeFrameFields(respRaw)...),
			})
			return f, nil
		}
		return Frame{}, fmt.Errorf(core.Tr("EtherCAT L2 %s 等待应答超时", "EtherCAT L2 %s timed out waiting for reply"), op)
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(raw); err != nil {
		return Frame{}, err
	}
	c.host.Log(core.FrameLog{
		Direction: core.DirTX, Peer: peer, FC: op,
		Summary: fmt.Sprintf("EtherCAT %s ADP=0x%04X ADO=0x%04X len=%dB", op, dgs[0].ADP, dgs[0].ADO, len(dgs[0].Data)),
		RawHex:  formatHex(raw), Fields: DescribeFrameFields(raw),
	})

	if isTCP {
		var hdr [2]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			return Frame{}, err
		}
		length := int(binary.LittleEndian.Uint16(hdr[:]) & ECATLenMask)
		respRaw = make([]byte, 2+length)
		copy(respRaw[0:2], hdr[:])
		if length > 0 {
			if _, err := io.ReadFull(conn, respRaw[2:]); err != nil {
				return Frame{}, err
			}
		}
	} else {
		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		if err != nil {
			return Frame{}, err
		}
		respRaw = buf[:n]
	}
	_ = conn.SetDeadline(time.Time{})
	resp, err := DecodeFrame(respRaw)
	if err != nil {
		c.host.Log(core.FrameLog{
			Direction: core.DirRX, Peer: peer, FC: "BAD", Summary: err.Error(),
			RawHex: formatHex(respRaw), Fields: []core.FieldDetail{{Name: "Error", Raw: formatHex(respRaw), Value: err.Error()}}, IsError: true,
		})
		return Frame{}, err
	}
	c.host.Log(core.FrameLog{
		Direction: core.DirRX, Peer: peer, FC: cmdName(resp.Datagrams[0].Cmd),
		Summary: fmt.Sprintf(core.Tr("EtherCAT %s 应答 WKC=%d", "EtherCAT %s reply WKC=%d"), cmdName(resp.Datagrams[0].Cmd), resp.Datagrams[0].WKC),
		RawHex:  formatHex(respRaw), Fields: DescribeFrameFields(respRaw),
	})
	return resp, nil
}

// ConfigInit executes the SOEM standard INIT -> PRE_OP -> SAFE_OP -> OP bring-up sequence.
func (c *Client) ConfigInit(targetState uint8) (map[string]any, error) {
	if targetState == 0 {
		targetState = StateOp
	}
	// 1. Reset DLALIAS + ALCTL=INIT|ACK + BRD detect slaves
	_, _ = c.Exchange(Datagram{Cmd: CmdBWR, ADO: RegDLAlias, Data: []byte{0}})
	alInit := make([]byte, 2)
	binary.LittleEndian.PutUint16(alInit, uint16(StateInit|StateAck))
	_, _ = c.Exchange(Datagram{Cmd: CmdBWR, ADO: RegALCtl, Data: alInit})
	det, err := c.Exchange(Datagram{Cmd: CmdBRD, ADO: RegType, Data: make([]byte, 2)})
	if err != nil {
		return nil, err
	}
	nSlaves := int(det.Datagrams[0].WKC)
	c.mu.Lock()
	c.slaveCount = nSlaves
	c.mu.Unlock()
	c.host.Emit("ecat:client_status", c.Status())

	var results []map[string]any
	for i := 0; i < nSlaves; i++ {
		stAddr := ECATNodeOffset + uint16(i) + 1
		adp := uint16(0 - i)
		ab := make([]byte, 2)
		binary.LittleEndian.PutUint16(ab, stAddr)
		_, _ = c.Exchange(Datagram{Cmd: CmdAPWR, ADP: adp, ADO: RegStAdr, Data: ab})

		// Write SM0/SM1 mailbox & FMMU0 (Input Read LAD=0x0000+i*16) / FMMU1 (Output Write LAD=0x0100+i*16)
		sm := make([]byte, 16)
		binary.LittleEndian.PutUint16(sm[0:2], MbxSM0Addr)
		binary.LittleEndian.PutUint16(sm[2:4], MbxSM0Len)
		sm[4], sm[6] = 0x26, 0x01
		binary.LittleEndian.PutUint16(sm[8:10], MbxSM1Addr)
		binary.LittleEndian.PutUint16(sm[10:12], MbxSM1Len)
		sm[12], sm[14] = 0x22, 0x01
		_, _ = c.Exchange(Datagram{Cmd: CmdFPWR, ADP: stAddr, ADO: RegSM0, Data: sm})

		// Transition INIT -> PRE_OP
		if targetState >= StatePreOp {
			_ = c.setState(stAddr, StatePreOp|StateAck)
		}
		if targetState >= StateSafeOp {
			fmmu := make([]byte, 32)
			// FMMU0: Input (Type=1) logical i*16 <- physical 0x1180 len 4
			binary.LittleEndian.PutUint32(fmmu[0:4], uint32(i*16))
			binary.LittleEndian.PutUint16(fmmu[4:6], 4)
			fmmu[7] = 7
			binary.LittleEndian.PutUint16(fmmu[8:10], PDOSM3Addr)
			fmmu[11], fmmu[12] = 0x01, 0x01
			// FMMU1: Output (Type=2) logical 0x0100+i*16 -> physical 0x1100 len 4
			binary.LittleEndian.PutUint32(fmmu[16:20], uint32(0x0100+i*16))
			binary.LittleEndian.PutUint16(fmmu[20:22], 4)
			fmmu[23] = 7
			binary.LittleEndian.PutUint16(fmmu[24:26], PDOSM2Addr)
			fmmu[27], fmmu[28] = 0x02, 0x01
			_, _ = c.Exchange(Datagram{Cmd: CmdFPWR, ADP: stAddr, ADO: RegFMMU0, Data: fmmu})
			_ = c.setState(stAddr, StateSafeOp)
		}
		if targetState == StateOp {
			_ = c.setState(stAddr, StateOp)
		}
		sr, _ := c.Exchange(Datagram{Cmd: CmdFPRD, ADP: stAddr, ADO: RegALStat, Data: make([]byte, 6)})
		stText := ""
		codeText := ""
		if len(sr.Datagrams) > 0 && len(sr.Datagrams[0].Data) >= 6 {
			stText = stateName(sr.Datagrams[0].Data[0])
			codeText = alStatusCodeText(binary.LittleEndian.Uint16(sr.Datagrams[0].Data[4:6]))
		}
		results = append(results, map[string]any{"pos": i, "stationAddr": fmt.Sprintf("0x%04X", stAddr), "state": stText, "alStatusCode": codeText})
	}
	return map[string]any{"slaveCount": nSlaves, "slaves": results}, nil
}

func (c *Client) setState(stAddr uint16, st uint8) error {
	b := make([]byte, 2)
	binary.LittleEndian.PutUint16(b, uint16(st))
	_, err := c.Exchange(Datagram{Cmd: CmdFPWR, ADP: stAddr, ADO: RegALCtl, Data: b})
	return err
}

func (c *Client) mbxRoundTrip(stAddr uint16, mtype byte, payload []byte) (MailboxHeader, []byte, error) {
	cnt := byte(c.mbxCnt.Add(1)%7 + 1)
	hdr := EncodeMailboxHeader(MailboxHeader{Length: uint16(len(payload)), Address: 0, Type: mtype, Counter: cnt})
	req := append(hdr, payload...)
	if _, err := c.Exchange(Datagram{Cmd: CmdFPWR, ADP: stAddr, ADO: MbxSM0Addr, Data: req}); err != nil {
		return MailboxHeader{}, nil, err
	}
	resp, err := c.Exchange(Datagram{Cmd: CmdFPRD, ADP: stAddr, ADO: MbxSM1Addr, Data: make([]byte, MbxSM1Len)})
	if err != nil {
		return MailboxHeader{}, nil, err
	}
	raw := resp.Datagrams[0].Data
	mh, err := DecodeMailboxHeader(raw)
	if err != nil {
		return mh, nil, err
	}
	if int(mh.Length)+6 > len(raw) {
		return mh, nil, errors.New(core.Tr("Mailbox 应答长度越界", "Mailbox reply length out of bounds"))
	}
	return mh, raw[6 : 6+mh.Length], nil
}

func (c *Client) SDORead(slaveIdx int, odIdx uint16, sub uint8) (map[string]any, error) {
	stAddr := ECATNodeOffset + uint16(slaveIdx) + 1
	req := make([]byte, 10)
	binary.LittleEndian.PutUint16(req[0:2], CoEServiceSDOReq<<12)
	req[2] = 0x40
	binary.LittleEndian.PutUint16(req[3:5], odIdx)
	req[5] = sub
	mh, body, err := c.mbxRoundTrip(stAddr, MbxTypeCoE, req)
	if err != nil {
		return nil, err
	}
	if mh.Type != MbxTypeCoE || len(body) < 10 {
		return nil, fmt.Errorf(core.Tr("非有效 CoE SDO 应答 (type=%s)", "Invalid CoE SDO reply (type=%s)"), mbxTypeName(mh.Type))
	}
	p := body[2:]
	cs := p[0]
	if cs == SDOCmdAbort {
		code := binary.LittleEndian.Uint32(p[4:8])
		return map[string]any{"error": true, "abort": sdoAbortText(code)}, nil
	}
	if cs&0x02 != 0 { // Expedited
		n := 4 - int((cs>>2)&0x03)
		if cs&0x01 == 0 {
			n = 4
		}
		data := p[4 : 4+n]
		return map[string]any{"hex": formatHex(data), "text": cleanASCII(data), "mode": "expedited"}, nil
	}
	total := int(binary.LittleEndian.Uint32(p[4:8]))
	var acc []byte
	var tog byte
	for len(acc) < total {
		sreq := make([]byte, 10)
		binary.LittleEndian.PutUint16(sreq[0:2], CoEServiceSDOReq<<12)
		sreq[2] = 0x60 | tog
		_, sb, serr := c.mbxRoundTrip(stAddr, MbxTypeCoE, sreq)
		if serr != nil {
			return nil, serr
		}
		sp := sb[2:]
		n := 7 - int((sp[0]>>1)&0x07)
		acc = append(acc, sp[1:1+n]...)
		if sp[0]&0x01 != 0 {
			break
		}
		tog ^= 0x10
	}
	return map[string]any{"hex": formatHex(acc), "text": cleanASCII(acc), "mode": "segmented", "length": len(acc)}, nil
}

func (c *Client) SDOWrite(slaveIdx int, odIdx uint16, sub uint8, dataHex string) (map[string]any, error) {
	data, err := parseHexBytes(dataHex)
	if err != nil {
		return nil, err
	}
	stAddr := ECATNodeOffset + uint16(slaveIdx) + 1
	if len(data) <= 4 {
		req := make([]byte, 10)
		binary.LittleEndian.PutUint16(req[0:2], CoEServiceSDOReq<<12)
		req[2] = 0x23 | byte((4-len(data))<<2)
		binary.LittleEndian.PutUint16(req[3:5], odIdx)
		req[5] = sub
		copy(req[6:10], data)
		_, body, err := c.mbxRoundTrip(stAddr, MbxTypeCoE, req)
		if err != nil {
			return nil, err
		}
		p := body[2:]
		if p[0] == SDOCmdAbort {
			return map[string]any{"error": true, "abort": sdoAbortText(binary.LittleEndian.Uint32(p[4:8]))}, nil
		}
		return map[string]any{"ok": true, "mode": "expedited"}, nil
	}
	// Normal initiate + segmented download
	req := make([]byte, 10)
	binary.LittleEndian.PutUint16(req[0:2], CoEServiceSDOReq<<12)
	req[2] = 0x21
	binary.LittleEndian.PutUint16(req[3:5], odIdx)
	req[5] = sub
	binary.LittleEndian.PutUint32(req[6:10], uint32(len(data)))
	_, body, err := c.mbxRoundTrip(stAddr, MbxTypeCoE, req)
	if err != nil {
		return nil, err
	}
	if body[2] == SDOCmdAbort {
		return map[string]any{"error": true, "abort": sdoAbortText(binary.LittleEndian.Uint32(body[6:10]))}, nil
	}
	var tog byte
	for off := 0; off < len(data); off += 7 {
		n := len(data) - off
		last := byte(0)
		if n > 7 {
			n = 7
		} else {
			last = 1
		}
		sreq := make([]byte, 10)
		binary.LittleEndian.PutUint16(sreq[0:2], CoEServiceSDOReq<<12)
		sreq[2] = tog | byte((7-n)<<1) | last
		copy(sreq[3:3+n], data[off:off+n])
		if _, sb, serr := c.mbxRoundTrip(stAddr, MbxTypeCoE, sreq); serr != nil {
			return nil, serr
		} else if sb[2] == SDOCmdAbort {
			return map[string]any{"error": true, "abort": sdoAbortText(binary.LittleEndian.Uint32(sb[6:10]))}, nil
		}
		tog ^= 0x10
	}
	return map[string]any{"ok": true, "mode": "segmented", "length": len(data)}, nil
}

func (c *Client) SDOInfoList(slaveIdx int) ([]string, error) {
	stAddr := ECATNodeOffset + uint16(slaveIdx) + 1
	req := make([]byte, 8)
	binary.LittleEndian.PutUint16(req[0:2], CoEServiceSDOInfo<<12)
	req[2] = SDOInfoListReq
	binary.LittleEndian.PutUint16(req[6:8], 1) // All
	_, body, err := c.mbxRoundTrip(stAddr, MbxTypeCoE, req)
	if err != nil {
		return nil, err
	}
	if len(body) < 8 {
		return nil, errors.New(core.Tr("SDO Info List 应答过短", "SDO Info List reply too short"))
	}
	var out []string
	for off := 8; off+2 <= len(body); off += 2 {
		out = append(out, fmt.Sprintf("0x%04X", binary.LittleEndian.Uint16(body[off:off+2])))
	}
	return out, nil
}

func (c *Client) FoERead(slaveIdx int, filename string) (map[string]any, error) {
	stAddr := ECATNodeOffset + uint16(slaveIdx) + 1
	req := make([]byte, 6+len(filename))
	req[0] = FoEOpRRQ
	copy(req[6:], filename)
	_, body, err := c.mbxRoundTrip(stAddr, MbxTypeFoE, req)
	if err != nil {
		return nil, err
	}
	var acc []byte
	for {
		if len(body) < 6 {
			return nil, errors.New(core.Tr("FoE 应答过短", "FoE reply too short"))
		}
		op := body[0]
		if op == FoEOpErr {
			code := binary.LittleEndian.Uint32(body[2:6])
			return map[string]any{"error": true, "code": foeErrorText(code), "text": string(body[6:])}, nil
		}
		pktNo := binary.LittleEndian.Uint32(body[2:6])
		chunk := body[6:]
		acc = append(acc, chunk...)
		if len(chunk) < FoEMaxChunk {
			return map[string]any{"ok": true, "filename": filename, "size": len(acc), "text": cleanASCII(acc), "hex": formatHex(acc)}, nil
		}
		ack := make([]byte, 6)
		ack[0] = FoEOpAck
		binary.LittleEndian.PutUint32(ack[2:6], pktNo)
		_, body, err = c.mbxRoundTrip(stAddr, MbxTypeFoE, ack)
		if err != nil {
			return nil, err
		}
	}
}

func (c *Client) SoERead(slaveIdx int, idn uint16) (map[string]any, error) {
	stAddr := ECATNodeOffset + uint16(slaveIdx) + 1
	req := make([]byte, 4)
	req[0] = SoEOpReadReq
	req[1] = SoEElemValue
	binary.LittleEndian.PutUint16(req[2:4], idn)
	_, body, err := c.mbxRoundTrip(stAddr, MbxTypeSoE, req)
	if err != nil {
		return nil, err
	}
	if len(body) < 4 {
		return nil, errors.New(core.Tr("SoE 应答过短", "SoE reply too short"))
	}
	if body[0]&0x10 != 0 && len(body) >= 6 {
		return map[string]any{"error": true, "code": fmt.Sprintf("0x%04X", binary.LittleEndian.Uint16(body[4:6]))}, nil
	}
	return map[string]any{"idn": formatIDN(idn), "hex": formatHex(body[4:])}, nil
}

func (c *Client) EoEGetIP(slaveIdx int) (map[string]any, error) {
	stAddr := ECATNodeOffset + uint16(slaveIdx) + 1
	req := make([]byte, 4)
	binary.LittleEndian.PutUint16(req[0:2], EoEGetIPReq)
	_, body, err := c.mbxRoundTrip(stAddr, MbxTypeEoE, req)
	if err != nil {
		return nil, err
	}
	if len(body) < 62 {
		return nil, errors.New(core.Tr("EoE GetIP 应答过短", "EoE GetIP reply too short"))
	}
	p := body[8:]
	return map[string]any{
		"ip":      fmt.Sprintf("%d.%d.%d.%d", p[9], p[8], p[7], p[6]),
		"subnet":  fmt.Sprintf("%d.%d.%d.%d", p[13], p[12], p[11], p[10]),
		"gateway": fmt.Sprintf("%d.%d.%d.%d", p[17], p[16], p[15], p[14]),
		"dnsName": strings.TrimRight(string(p[22:54]), "\x00"),
	}, nil
}

func (c *Client) LRWExchange(lad uint32, dataHex string) (map[string]any, error) {
	b, err := parseHexBytes(dataHex)
	if err != nil {
		return nil, err
	}
	if len(b) == 0 {
		b = make([]byte, 4)
	}
	resp, err := c.Exchange(Datagram{Cmd: CmdLRW, ADP: uint16(lad & 0xFFFF), ADO: uint16(lad >> 16), Data: b})
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"wkc":     resp.Datagrams[0].WKC,
		"dataHex": formatHex(resp.Datagrams[0].Data),
	}, nil
}

func cleanASCII(b []byte) string {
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
				var val string
				var err error
				switch task.Mode {
				case "sdo":
					r, e := c.SDORead(task.SlaveIdx, task.ODIndex, task.ODSub)
					err = e
					if err == nil {
						if ab, ok := r["abort"]; ok && ab != nil {
							val = fmt.Sprintf("ABORT %v", ab)
						} else {
							val = fmt.Sprintf("%v", r["hex"])
						}
					}
				case "alstat":
					stAddr := ECATNodeOffset + uint16(task.SlaveIdx) + 1
					f, e := c.Exchange(Datagram{Cmd: CmdFPRD, ADP: stAddr, ADO: RegALStat, Data: make([]byte, 2)})
					err = e
					if err == nil && len(f.Datagrams) > 0 {
						val = stateName(f.Datagrams[0].Data[0])
					}
				default:
					r, e := c.LRWExchange(task.LAD, task.OutHex)
					err = e
					if err == nil {
						val = fmt.Sprintf("WKC=%v Data=[%v]", r["wkc"], r["dataHex"])
					}
				}
				c.pollsMu.Lock()
				for j := range c.polls {
					if c.polls[j].ID == task.ID {
						c.polls[j].UpdatedAt = now.Format("15:04:05.000")
						if err != nil {
							c.polls[j].LastError = err.Error()
							c.polls[j].LastValue = ""
						} else {
							c.polls[j].LastError = ""
							c.polls[j].LastValue = val
						}
						changed = true
						break
					}
				}
				c.pollsMu.Unlock()
			}
			if changed {
				c.host.Emit("ecat:polls", c.ListPolls())
			}
		}
	}
}
