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
	RequestTimeoutMs int    `json:"requestTimeoutMs"`
	AutoReconnect    bool   `json:"autoReconnect"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:             "127.0.0.1",
		PDPort:           DefaultPDPort,
		MDPort:           DefaultMDPort,
		MDTransport:      "udp",
		SourceURI:        "cli.protosim.train",
		RequestTimeoutMs: 4000,
		AutoReconnect:    true,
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

	seqPD   atomic.Uint32
	seqMD   atomic.Uint32
	pdMu    sync.Mutex
	mdMu    sync.Mutex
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
			c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: mdAddr, FC: "ERROR", Summary: fmt.Sprintf("连接 TRDP MD/TCP 服务端 %s 失败: %v", mdAddr, err), IsError: true})
			return err
		}
		mdTCP = tc
	} else {
		mda, err := net.ResolveUDPAddr("udp", mdAddr)
		if err != nil {
			_ = pdConn.Close()
			c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: mdAddr, FC: "ERROR", Summary: fmt.Sprintf("解析 TRDP MD/UDP 地址 %s 失败: %v", mdAddr, err), IsError: true})
			return err
		}
		uc, err := net.DialUDP("udp", nil, mda)
		if err != nil {
			_ = pdConn.Close()
			c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: mdAddr, FC: "ERROR", Summary: fmt.Sprintf("连接 TRDP MD/UDP 服务端 %s 失败: %v", mdAddr, err), IsError: true})
			return err
		}
		mdUDP = uc
	}
	c.mu.Lock()
	c.cfg = cfg
	c.pdConn = pdConn
	c.mdUDP = mdUDP
	c.mdTCP = mdTCP
	c.running = true
	c.state = "connected"
	c.lastError = ""
	c.stopCh = make(chan struct{})
	c.mu.Unlock()
	c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: mdAddr, FC: "START", Summary: fmt.Sprintf("TRDP 客户端已启动 (PD %s:%d | MD %s %s)", cfg.Host, cfg.PDPort, strings.ToUpper(cfg.MDTransport), mdAddr)})
	c.host.Emit("trdp:client_status", c.Status())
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
	c.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "STOP", Summary: "TRDP 客户端已断开并停止"})
	c.host.Emit("trdp:client_status", c.Status())
	return nil
}

func (c *Client) PublishPD(comID uint32, dataHex string) (map[string]any, error) {
	c.mu.RLock()
	conn := c.pdConn
	c.mu.RUnlock()
	if conn == nil {
		return nil, errors.New("TRDP 客户端未启动")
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
		return nil, errors.New("TRDP 客户端未启动")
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
		return nil, errors.New("TRDP 客户端未启动")
	}
	mdMsg := MDPacket{
		SeqCounter: c.seqMD.Add(1), MsgType: MsgMn, ComID: comID, EtbTopoCnt: cfg.EtbTopoCnt, OpTrnTopoCnt: cfg.OpTrnTopoCnt,
		SessionID: newSessionID(), SourceURI: cfg.SourceURI, DestURI: destURI, Dataset: []byte(text),
	}
	raw := encodeMD(mdMsg)
	var err error
	if tc != nil {
		_, err = tc.Write(raw)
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
		return nil, errors.New("TRDP 客户端未启动")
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
		_ = tc.SetDeadline(time.Now().Add(timeout))
		if _, err = tc.Write(raw); err != nil {
			return nil, err
		}
		resp, _, err = readTCPMD(tc)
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
			_, _ = tc.Write(mc)
		} else {
			_, _ = uc.Write(mc)
		}
		confirmed = true
		c.host.Log(core.FrameLog{Direction: core.DirTX, FC: MsgMc, Summary: fmt.Sprintf("MD Mc 确认 ComID=%d sid=%s", resp.ComID, strings.ToUpper(hex.EncodeToString(resp.SessionID[:4]))), RawHex: formatHex(mc), Fields: DescribeMDFields(mcMsg)})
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
