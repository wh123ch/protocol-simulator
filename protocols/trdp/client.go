package trdp

import (
	"encoding/hex"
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
	PDPort           int    `json:"pdPort"`
	MDPort           int    `json:"mdPort"`
	MDTransport      string `json:"mdTransport"` // "udp" | "tcp"
	SourceURI        string `json:"sourceUri"`
	EtbTopoCnt       uint32 `json:"etbTopoCnt"`
	OpTrnTopoCnt     uint32 `json:"opTrnTopoCnt"`
	RequestTimeoutMs    int    `json:"requestTimeoutMs"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		PDPort:              DefaultPDPort,
		MDPort:              DefaultMDPort,
		MDTransport:         "udp",
		SourceURI:           "cli.protosim.train",
		RequestTimeoutMs:    4000,
		AutoReconnect:       true,
		ReconnectIntervalMs: core.DefaultReconnectIntervalMs,
	}
}

type ClientStatus struct {
	State       string `json:"state"`
	PDAddr      string `json:"pdAddr"`
	MDAddr      string `json:"mdAddr"`
	MDTransport string `json:"mdTransport"`
	LastError   string `json:"lastError"`
}

type PollTask struct {
	ID         string `json:"id"`
	Enabled    bool   `json:"enabled"`
	ComID      uint32 `json:"comId"`
	ReplyComID uint32 `json:"replyComId"`
	IntervalMs int    `json:"intervalMs"`
	LastValue  string `json:"lastValue"`
	LastError  string `json:"lastError"`
	UpdatedAt  string `json:"updatedAt"`
}

type trdpMDResp struct {
	pkt MDPacket
	err error
}

type Client struct {
	host core.Host

	mu        sync.RWMutex
	cfg       ClientConfig
	running   bool
	pdConn    *net.UDPConn
	mdUDP     *net.UDPConn
	mdTCP     net.Conn
	state     string
	lastError string

	seqPD       atomic.Uint32
	seqMD       atomic.Uint32
	pdMu        sync.Mutex
	mdMu        sync.Mutex
	mdWriteMu   sync.Mutex
	mdRespCh    chan trdpMDResp
	reconnectCh chan bool
	pollsMu     sync.RWMutex
	polls       []PollTask
	stopCh      chan struct{}
	wg          sync.WaitGroup
}

func NewClient(host core.Host) *Client {
	return &Client{host: host, cfg: DefaultClientConfig(), state: "stopped"}
}

func (c *Client) GetConfig() ClientConfig { c.mu.RLock(); defer c.mu.RUnlock(); return c.cfg }

func (c *Client) Status() ClientStatus {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return ClientStatus{
		State:       c.state,
		PDAddr:      net.JoinHostPort(c.cfg.Host, strconv.Itoa(c.cfg.PDPort)),
		MDAddr:      net.JoinHostPort(c.cfg.Host, strconv.Itoa(c.cfg.MDPort)),
		MDTransport: strings.ToUpper(c.cfg.MDTransport),
		LastError:   c.lastError,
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
	if cfg.PDPort <= 0 || cfg.PDPort > 65535 {
		cfg.PDPort = DefaultPDPort
	}
	if cfg.MDPort <= 0 || cfg.MDPort > 65535 {
		cfg.MDPort = DefaultMDPort
	}
	if cfg.MDTransport != "tcp" {
		cfg.MDTransport = "udp"
	}
	if cfg.RequestTimeoutMs <= 0 {
		cfg.RequestTimeoutMs = 4000
	}
	cfg.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(cfg.ReconnectIntervalMs)
	pda, err := net.ResolveUDPAddr("udp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.PDPort)))
	if err != nil {
		return err
	}
	pdConn, err := net.DialUDP("udp", nil, pda)
	if err != nil {
		return err
	}
	mdAddr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.MDPort))
	var mdUDP *net.UDPConn
	var mdTCP net.Conn
	if cfg.MDTransport == "tcp" {
		tc, err := net.DialTimeout("tcp", mdAddr, time.Duration(cfg.RequestTimeoutMs)*time.Millisecond)
		if err != nil {
			_ = pdConn.Close()
			c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: mdAddr, FC: "ERROR", Summary: fmt.Sprintf(core.Tr("连接 TRDP MD/TCP 服务端 %s 失败: %v", "Failed to connect to TRDP MD/TCP server %s: %v"), mdAddr, err), IsError: true})
			return err
		}
		mdTCP = tc
	} else {
		mda, err := net.ResolveUDPAddr("udp", mdAddr)
		if err != nil {
			_ = pdConn.Close()
			c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: mdAddr, FC: "ERROR", Summary: fmt.Sprintf(core.Tr("解析 TRDP MD/UDP 地址 %s 失败: %v", "Failed to resolve TRDP MD/UDP address %s: %v"), mdAddr, err), IsError: true})
			return err
		}
		uc, err := net.DialUDP("udp", nil, mda)
		if err != nil {
			_ = pdConn.Close()
			c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: mdAddr, FC: "ERROR", Summary: fmt.Sprintf(core.Tr("连接 TRDP MD/UDP 服务端 %s 失败: %v", "Failed to connect to TRDP MD/UDP server %s: %v"), mdAddr, err), IsError: true})
			return err
		}
		mdUDP = uc
	}
	stopCh := make(chan struct{})
	var mdRespCh chan trdpMDResp
	var rch chan bool
	if mdTCP != nil {
		mdRespCh = make(chan trdpMDResp, 8)
		rch = make(chan bool, 1)
	}
	c.mu.Lock()
	c.cfg = cfg
	c.pdConn = pdConn
	c.mdUDP = mdUDP
	c.mdTCP = mdTCP
	c.running = true
	c.state = core.ConnStateConnected
	c.lastError = ""
	c.stopCh = stopCh
	c.mdRespCh = mdRespCh
	c.reconnectCh = rch
	c.mu.Unlock()
	c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: mdAddr, FC: "START", Summary: fmt.Sprintf(core.Tr("TRDP 客户端已启动 (PD %s:%d | MD %s %s)", "TRDP client started (PD %s:%d | MD %s %s)"), cfg.Host, cfg.PDPort, strings.ToUpper(cfg.MDTransport), mdAddr)})
	c.host.Emit("trdp:client_status", c.Status())
	if mdTCP != nil {
		c.wg.Add(3)
		go c.readMDTCPLoop(mdTCP, stopCh, mdRespCh)
		go c.reconnectMDLoop(stopCh, rch)
	} else {
		c.wg.Add(1)
	}
	go c.pollLoop()
	return nil
}

func (c *Client) Reconnect() error {
	c.mu.Lock()
	if !c.running || c.cfg.MDTransport != "tcp" || c.stopCh == nil {
		c.mu.Unlock()
		return errors.New(core.Tr("当前非运行中的 TRDP MD/TCP 会话", "No active TRDP MD/TCP session running"))
	}
	tc := c.mdTCP
	c.mdTCP = nil
	c.state = core.ConnStateReconnecting
	rch := c.reconnectCh
	c.mu.Unlock()
	if tc != nil {
		_ = tc.Close()
	}
	c.host.Emit("trdp:client_status", c.Status())
	select {
	case rch <- true:
	default:
	}
	return nil
}

func (c *Client) markMDDisconnected(conn net.Conn, err error) {
	c.mu.Lock()
	if !c.running || c.mdTCP != conn || c.mdTCP == nil {
		c.mu.Unlock()
		return
	}
	old := c.mdTCP
	peer := net.JoinHostPort(c.cfg.Host, strconv.Itoa(c.cfg.MDPort))
	c.mdTCP = nil
	c.lastError = err.Error()
	autoRec := c.cfg.AutoReconnect
	if autoRec {
		c.state = core.ConnStateReconnecting
	} else {
		c.state = core.ConnStateDisconnected
	}
	respCh := c.mdRespCh
	rch := c.reconnectCh
	c.mu.Unlock()
	_ = old.Close()
	if respCh != nil {
		select {
		case respCh <- trdpMDResp{err: err}:
		default:
		}
	}
	c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: peer, FC: "DISCONNECT", Summary: fmt.Sprintf(core.Tr("与 TRDP MD/TCP 服务端 %s 的连接已断开: %v", "Disconnected from TRDP MD/TCP server %s: %v"), peer, err), IsError: true})
	c.host.Emit("trdp:client_status", c.Status())
	if autoRec && rch != nil {
		select {
		case rch <- false:
		default:
		}
	}
}

func (c *Client) readMDTCPLoop(conn net.Conn, stopCh chan struct{}, respCh chan trdpMDResp) {
	defer c.wg.Done()
	for {
		pkt, _, err := readTCPMD(conn)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			c.markMDDisconnected(conn, err)
			return
		}
		select {
		case respCh <- trdpMDResp{pkt: pkt}:
		default:
		}
	}
}

func (c *Client) reconnectMDLoop(stopCh chan struct{}, rch chan bool) {
	defer c.wg.Done()
	for {
		var manual bool
		select {
		case <-stopCh:
			return
		case manual = <-rch:
		}
		first := true
		for {
			c.mu.RLock()
			running, connected, cfg := c.running, c.mdTCP != nil, c.cfg
			c.mu.RUnlock()
			if !running || connected {
				break
			}
			if !(manual && first) {
				interval := time.Duration(core.NormalizeReconnectIntervalMs(cfg.ReconnectIntervalMs)) * time.Millisecond
				timer := time.NewTimer(interval)
				select {
				case <-stopCh:
					timer.Stop()
					return
				case manual = <-rch:
					timer.Stop()
				case <-timer.C:
				}
			}
			first = false
			c.mu.RLock()
			running, connected, cfg = c.running, c.mdTCP != nil, c.cfg
			c.mu.RUnlock()
			if !running || connected {
				break
			}
			if !cfg.AutoReconnect && !manual {
				c.mu.Lock()
				c.state = core.ConnStateDisconnected
				c.mu.Unlock()
				c.host.Emit("trdp:client_status", c.Status())
				break
			}
			manual = false
			mdAddr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.MDPort))
			tc, err := net.DialTimeout("tcp", mdAddr, time.Duration(cfg.RequestTimeoutMs)*time.Millisecond)
			if err != nil {
				c.mu.Lock()
				if !c.running {
					c.mu.Unlock()
					return
				}
				c.lastError = err.Error()
				if cfg.AutoReconnect {
					c.state = core.ConnStateReconnecting
				} else {
					c.state = core.ConnStateDisconnected
				}
				c.mu.Unlock()
				c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: mdAddr, FC: "RECONNECT", Summary: fmt.Sprintf(core.Tr("重连 TRDP MD/TCP %s 失败: %v", "Failed to reconnect TRDP MD/TCP %s: %v"), mdAddr, err), IsError: true})
				c.host.Emit("trdp:client_status", c.Status())
				if !cfg.AutoReconnect {
					break
				}
				continue
			}
			respCh := make(chan trdpMDResp, 8)
			c.mu.Lock()
			if !c.running {
				c.mu.Unlock()
				_ = tc.Close()
				return
			}
			c.mdTCP = tc
			c.mdRespCh = respCh
			c.state = core.ConnStateConnected
			c.lastError = ""
			c.wg.Add(1)
			go c.readMDTCPLoop(tc, stopCh, respCh)
			c.mu.Unlock()
			c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: mdAddr, FC: "RECONNECT", Summary: fmt.Sprintf(core.Tr("重新连接 TRDP MD/TCP 成功: %s", "Reconnected TRDP MD/TCP: %s"), mdAddr)})
			c.host.Emit("trdp:client_status", c.Status())
			break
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
	close(c.stopCh)
	pc, mu, mt := c.pdConn, c.mdUDP, c.mdTCP
	c.pdConn, c.mdUDP, c.mdTCP = nil, nil, nil
	c.state = "stopped"
	c.mu.Unlock()
	if pc != nil {
		_ = pc.Close()
	}
	if mu != nil {
		_ = mu.Close()
	}
	if mt != nil {
		_ = mt.Close()
	}
	c.wg.Wait()
	c.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "STOP", Summary: core.Tr("TRDP 客户端已断开并停止", "TRDP client disconnected and stopped")})
	c.host.Emit("trdp:client_status", c.Status())
	return nil
}

func (c *Client) PublishPD(comID uint32, dataHex string) (map[string]any, error) {
	c.mu.RLock()
	conn := c.pdConn
	c.mu.RUnlock()
	if conn == nil {
		return nil, errors.New(core.Tr("TRDP 客户端未启动", "TRDP client is not started"))
	}
	ds, err := parseHexBytes(dataHex)
	if err != nil {
		return nil, err
	}
	raw := encodePD(PDPacket{SeqCounter: c.seqPD.Add(1), MsgType: MsgPd, ComID: comID, EtbTopoCnt: c.cfg.EtbTopoCnt, OpTrnTopoCnt: c.cfg.OpTrnTopoCnt, Dataset: ds})
	if _, err := conn.Write(raw); err != nil {
		return nil, err
	}
	c.host.Log(core.FrameLog{Direction: core.DirTX, FC: MsgPd, Summary: fmt.Sprintf("PD Pd ComID=%d len=%d", comID, len(ds)), RawHex: formatHex(raw), Fields: DescribePDFields(raw)})
	return map[string]any{"ok": true, "bytes": len(ds)}, nil
}

func (c *Client) RequestPD(comID, replyComID uint32) (map[string]any, error) {
	c.pdMu.Lock()
	defer c.pdMu.Unlock()
	c.mu.RLock()
	conn := c.pdConn
	timeout := time.Duration(c.cfg.RequestTimeoutMs) * time.Millisecond
	c.mu.RUnlock()
	if conn == nil {
		return nil, errors.New(core.Tr("TRDP 客户端未启动", "TRDP client is not started"))
	}
	raw := encodePD(PDPacket{SeqCounter: c.seqPD.Add(1), MsgType: MsgPr, ComID: comID, ReplyComID: replyComID, EtbTopoCnt: c.cfg.EtbTopoCnt, OpTrnTopoCnt: c.cfg.OpTrnTopoCnt})
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(raw); err != nil {
		return nil, err
	}
	c.host.Log(core.FrameLog{Direction: core.DirTX, FC: MsgPr, Summary: fmt.Sprintf("PD Pr ComID=%d replyComId=%d", comID, replyComID), RawHex: formatHex(raw), Fields: DescribePDFields(raw)})
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	resp, err := decodePD(buf[:n])
	if err != nil {
		return nil, err
	}
	c.host.Log(core.FrameLog{Direction: core.DirRX, FC: resp.MsgType, Summary: fmt.Sprintf("PD %s ComID=%d len=%d", resp.MsgType, resp.ComID, len(resp.Dataset)), RawHex: formatHex(buf[:n]), Fields: DescribePDFields(buf[:n]), IsError: resp.MsgType == MsgPe})
	return map[string]any{"msgType": resp.MsgType, "comId": resp.ComID, "seq": resp.SeqCounter, "dataHex": formatHex(resp.Dataset), "text": string(resp.Dataset)}, nil
}

func (c *Client) SendMDNotify(comID uint32, destURI, text string) (map[string]any, error) {
	c.mu.RLock()
	cfg, uc, tc := c.cfg, c.mdUDP, c.mdTCP
	c.mu.RUnlock()
	if uc == nil && tc == nil {
		return nil, errors.New(core.Tr("TRDP 客户端未启动", "TRDP client is not started"))
	}
	mdMsg := MDPacket{
		SeqCounter: c.seqMD.Add(1), MsgType: MsgMn, ComID: comID, EtbTopoCnt: cfg.EtbTopoCnt, OpTrnTopoCnt: cfg.OpTrnTopoCnt,
		SessionID: newSessionID(), SourceURI: cfg.SourceURI, DestURI: destURI, Dataset: []byte(text),
	}
	raw := encodeMD(mdMsg)
	var err error
	if tc != nil {
		c.mdWriteMu.Lock()
		_ = tc.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_, err = tc.Write(raw)
		_ = tc.SetWriteDeadline(time.Time{})
		c.mdWriteMu.Unlock()
		if err != nil {
			c.markMDDisconnected(tc, err)
			return nil, err
		}
	} else {
		_, err = uc.Write(raw)
	}
	if err != nil {
		return nil, err
	}
	c.host.Log(core.FrameLog{Direction: core.DirTX, FC: MsgMn, Summary: fmt.Sprintf("MD Mn ComID=%d dst=%s", comID, destURI), RawHex: formatHex(raw), Fields: DescribeMDFields(mdMsg)})
	return map[string]any{"ok": true}, nil
}

func (c *Client) RequestMD(comID uint32, destURI, text string) (map[string]any, error) {
	c.mdMu.Lock()
	defer c.mdMu.Unlock()
	c.mu.RLock()
	cfg, uc, tc := c.cfg, c.mdUDP, c.mdTCP
	timeout := time.Duration(cfg.RequestTimeoutMs) * time.Millisecond
	c.mu.RUnlock()
	if uc == nil && tc == nil {
		return nil, errors.New(core.Tr("TRDP 客户端未启动", "TRDP client is not started"))
	}
	sid := newSessionID()
	req := MDPacket{
		SeqCounter: c.seqMD.Add(1), MsgType: MsgMr, ComID: comID, EtbTopoCnt: cfg.EtbTopoCnt, OpTrnTopoCnt: cfg.OpTrnTopoCnt,
		SessionID: sid, ReplyTimeout: uint32(cfg.RequestTimeoutMs * 1000), SourceURI: cfg.SourceURI, DestURI: destURI, Dataset: []byte(text),
	}
	raw := encodeMD(req)
	var err error
	var resp MDPacket
	if tc != nil {
		c.mu.RLock()
		respCh, stopCh := c.mdRespCh, c.stopCh
		c.mu.RUnlock()
		c.mdWriteMu.Lock()
		_ = tc.SetWriteDeadline(time.Now().Add(timeout))
		_, err = tc.Write(raw)
		_ = tc.SetWriteDeadline(time.Time{})
		c.mdWriteMu.Unlock()
		if err != nil {
			c.markMDDisconnected(tc, err)
			return nil, err
		}
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		select {
		case ev := <-respCh:
			resp, err = ev.pkt, ev.err
		case <-timer.C:
			return nil, errors.New(core.Tr("TRDP MD/TCP 等待应答超时", "Timed out waiting for TRDP MD/TCP response"))
		case <-stopCh:
			return nil, errors.New(core.Tr("客户端已停止", "Client stopped"))
		}
	} else {
		_ = uc.SetDeadline(time.Now().Add(timeout))
		if _, err = uc.Write(raw); err != nil {
			return nil, err
		}
		buf := make([]byte, 65535)
		n, rerr := uc.Read(buf)
		if rerr != nil {
			return nil, rerr
		}
		resp, err = decodeMD(buf[:n])
	}
	if err != nil {
		return nil, err
	}
	confirmed := false
	// IEC 61375-2-3: receiving Mq MUST be answered with Mc confirm.
	if resp.MsgType == MsgMq {
		mcMsg := MDPacket{
			SeqCounter: c.seqMD.Add(1), MsgType: MsgMc, ComID: resp.ComID, EtbTopoCnt: cfg.EtbTopoCnt, OpTrnTopoCnt: cfg.OpTrnTopoCnt,
			SessionID: resp.SessionID, SourceURI: cfg.SourceURI, DestURI: resp.SourceURI,
		}
		mc := encodeMD(mcMsg)
		if tc != nil {
			c.mdWriteMu.Lock()
			_, _ = tc.Write(mc)
			c.mdWriteMu.Unlock()
		} else {
			_, _ = uc.Write(mc)
		}
		confirmed = true
		c.host.Log(core.FrameLog{Direction: core.DirTX, FC: MsgMc, Summary: fmt.Sprintf(core.Tr("MD Mc 确认 ComID=%d sid=%s", "MD Mc confirm ComID=%d sid=%s"), resp.ComID, strings.ToUpper(hex.EncodeToString(resp.SessionID[:4]))), RawHex: formatHex(mc), Fields: DescribeMDFields(mcMsg)})
	}
	c.host.Log(core.FrameLog{Direction: core.DirRX, FC: resp.MsgType, Summary: fmt.Sprintf("MD %s ComID=%d len=%d", resp.MsgType, resp.ComID, len(resp.Dataset)), RawHex: formatHex(encodeMD(resp)), Fields: DescribeMDFields(resp)})
	return map[string]any{
		"msgType":   resp.MsgType,
		"comId":     resp.ComID,
		"confirmed": confirmed,
		"sessionId": strings.ToUpper(hex.EncodeToString(resp.SessionID[:4])),
		"text":      string(resp.Dataset),
		"dataHex":   formatHex(resp.Dataset),
	}, nil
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
				res, err := c.RequestPD(task.ComID, task.ReplyComID)
				c.pollsMu.Lock()
				if i < len(c.polls) && c.polls[i].ID == task.ID {
					c.polls[i].UpdatedAt = now.Format("15:04:05.000")
					if err != nil {
						c.polls[i].LastError = err.Error()
						c.polls[i].LastValue = ""
					} else {
						c.polls[i].LastError = ""
						c.polls[i].LastValue = fmt.Sprintf("%v ComID=%v [%v]", res["msgType"], res["comId"], res["dataHex"])
					}
					changed = true
				}
				c.pollsMu.Unlock()
			}
			if changed {
				c.host.Emit("trdp:polls", c.ListPolls())
			}
		}
	}
}
