package snmp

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
	Port             int    `json:"port"`
	TrapPort         int    `json:"trapPort"`  // -1 skips listener, 0 ephemeral, default 162
	Transport        string `json:"transport"` // "udp" | "tcp" (RFC 3430)
	Version          string `json:"version"`   // "v1" | "v2c" | "v3"
	Community        string `json:"community"`
	UserName         string `json:"userName"`
	AuthProto        string `json:"authProto"` // "none"|"MD5"|"SHA1"|"SHA224"|"SHA256"|"SHA384"|"SHA512"
	AuthPass         string `json:"authPass"`
	PrivProto        string `json:"privProto"` // "none"|"DES"|"AES128"|"AES192"|"AES256"
	PrivPass         string `json:"privPass"`
	RequestTimeoutMs    int    `json:"requestTimeoutMs"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host: "127.0.0.1", Port: DefaultPort, TrapPort: DefaultTrapPort, Transport: "udp",
		Version: "v2c", Community: "public", UserName: "simuser",
		AuthProto: "SHA256", AuthPass: "AuthPass1234", PrivProto: "AES128", PrivPass: "PrivPass1234",
		RequestTimeoutMs: 4000, AutoReconnect: true, ReconnectIntervalMs: core.DefaultReconnectIntervalMs,
	}
}

type ClientStatus struct {
	State      string `json:"state"`
	RemoteAddr string `json:"remoteAddr"`
	TrapAddr   string `json:"trapAddr"`
	Transport  string `json:"transport"`
	EngineID   string `json:"engineId"`
	LastError  string `json:"lastError"`
	Requests   uint64 `json:"requests"`
	Traps      uint64 `json:"traps"`
}

type TrapRecord struct {
	Time     string `json:"time"`
	From     string `json:"from"`
	Kind     string `json:"kind"`
	VarBinds string `json:"varBinds"`
}

type PollTask struct {
	ID         string `json:"id"`
	Enabled    bool   `json:"enabled"`
	OID        string `json:"oid"`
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
	tcpCli    *core.TCPReqRespClient
	trapConn  *net.UDPConn
	trapAddr  string
	remote    string
	state     string
	lastError string
	engineID  []byte
	engBoots  uint32
	engTime   uint32
	traps     []TrapRecord

	pollsMu   sync.RWMutex
	polls     []PollTask
	reqID     atomic.Int32
	msgID     atomic.Int32
	reqCount  atomic.Uint64
	trapCount atomic.Uint64
	stopCh    chan struct{}
	wg        sync.WaitGroup
}

func NewClient(host core.Host) *Client {
	return &Client{host: host, cfg: DefaultClientConfig(), state: "stopped"}
}

func (c *Client) GetConfig() ClientConfig { c.mu.RLock(); defer c.mu.RUnlock(); return c.cfg }
func (c *Client) TrapListenAddr() string  { c.mu.RLock(); defer c.mu.RUnlock(); return c.trapAddr }

func (c *Client) Status() ClientStatus {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return ClientStatus{
		State: c.state, RemoteAddr: c.remote, TrapAddr: c.trapAddr, Transport: strings.ToUpper(c.cfg.Transport),
		EngineID: strings.ToUpper(hex.EncodeToString(c.engineID)), LastError: c.lastError,
		Requests: c.reqCount.Load(), Traps: c.trapCount.Load(),
	}
}

func (c *Client) ListTraps() []TrapRecord { c.mu.RLock(); defer c.mu.RUnlock(); return append([]TrapRecord(nil), c.traps...) }
func (c *Client) ListPolls() []PollTask   { c.pollsMu.RLock(); defer c.pollsMu.RUnlock(); return append([]PollTask(nil), c.polls...) }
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
	if cfg.Transport != "tcp" {
		cfg.Transport = "udp"
	}
	if cfg.RequestTimeoutMs <= 0 {
		cfg.RequestTimeoutMs = 4000
	}
	cfg.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(cfg.ReconnectIntervalMs)
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	var uconn *net.UDPConn
	var tcpCli *core.TCPReqRespClient
	if cfg.Transport == "tcp" {
		tcpCli = core.NewTCPReqRespClient(core.TCPReqRespOptions{
			AutoReconnect:     cfg.AutoReconnect,
			ReconnectInterval: time.Duration(cfg.ReconnectIntervalMs) * time.Millisecond,
			RequestTimeout:    time.Duration(cfg.RequestTimeoutMs) * time.Millisecond,
			DialAndHandshake: func() (net.Conn, error) {
				return net.DialTimeout("tcp", addr, time.Duration(cfg.RequestTimeoutMs)*time.Millisecond)
			},
			ReadFrame: func(conn net.Conn) ([]byte, error) { return readBERPacket(conn) },
			OnDisconnected: func(peer string, err error, _ bool) {
				c.mu.Lock()
				c.engineID = nil
				c.mu.Unlock()
				c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: peer, FC: "DISCONNECT", Summary: fmt.Sprintf(core.Tr("与 SNMP/TCP 服务端 %s 的连接已断开: %v", "Disconnected from SNMP/TCP server %s: %v"), peer, err), IsError: true})
				c.host.Emit("snmp:client_status", c.Status())
			},
			OnReconnectResult: func(peer string, err error) {
				if err != nil {
					c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: addr, FC: "RECONNECT", Summary: fmt.Sprintf(core.Tr("重连 SNMP/TCP %s 失败: %v", "Failed to reconnect SNMP/TCP %s: %v"), addr, err), IsError: true})
				} else {
					c.mu.Lock()
					c.engineID = nil
					c.mu.Unlock()
					c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: addr, FC: "RECONNECT", Summary: fmt.Sprintf(core.Tr("重新连接 SNMP/TCP 成功: %s", "Reconnected SNMP/TCP: %s"), addr)})
				}
				c.host.Emit("snmp:client_status", c.Status())
			},
			OnStateChange: func(state, lastErr string) {
				c.mu.Lock()
				c.state = state
				c.lastError = lastErr
				c.mu.Unlock()
				c.host.Emit("snmp:client_status", c.Status())
			},
		})
		if _, err := tcpCli.Start(); err != nil {
			c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: addr, FC: "ERROR", Summary: fmt.Sprintf(core.Tr("连接 SNMP/TCP 服务端 %s 失败: %v", "Failed to connect to SNMP/TCP server %s: %v"), addr, err), IsError: true})
			return err
		}
	} else {
		ra, err := net.ResolveUDPAddr("udp", addr)
		if err != nil {
			c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: addr, FC: "ERROR", Summary: fmt.Sprintf(core.Tr("解析 SNMP/UDP 地址 %s 失败: %v", "Failed to resolve SNMP/UDP address %s: %v"), addr, err), IsError: true})
			return err
		}
		uc, err := net.DialUDP("udp", nil, ra)
		if err != nil {
			c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: addr, FC: "ERROR", Summary: fmt.Sprintf(core.Tr("连接 SNMP/UDP 服务端 %s 失败: %v", "Failed to connect to SNMP/UDP server %s: %v"), addr, err), IsError: true})
			return err
		}
		uconn = uc
	}
	var trapConn *net.UDPConn
	trapAddrStr := ""
	if cfg.TrapPort >= 0 && cfg.TrapPort <= 65535 {
		if ta, terr := net.ResolveUDPAddr("udp", net.JoinHostPort("0.0.0.0", strconv.Itoa(cfg.TrapPort))); terr == nil {
			if tc, lerr := net.ListenUDP("udp", ta); lerr == nil {
				trapConn = tc
				trapAddrStr = tc.LocalAddr().String()
			}
		}
	}

	c.mu.Lock()
	c.cfg = cfg
	c.conn = uconn
	c.tcpCli = tcpCli
	c.trapConn = trapConn
	c.trapAddr = trapAddrStr
	c.remote = addr
	c.engineID = nil
	c.running = true
	c.state = core.ConnStateConnected
	c.lastError = ""
	c.stopCh = make(chan struct{})
	c.mu.Unlock()

	c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: addr, FC: "CONNECT", Summary: fmt.Sprintf(core.Tr("SNMP 客户端已连接到 %s (%s)", "SNMP client connected to %s (%s)"), addr, strings.ToUpper(cfg.Transport))})
	c.host.Emit("snmp:client_status", c.Status())
	c.wg.Add(1)
	go c.pollLoop()
	if trapConn != nil {
		c.wg.Add(1)
		go c.trapLoop(trapConn)
	}
	return nil
}

func (c *Client) Reconnect() error {
	c.mu.RLock()
	cli := c.tcpCli
	c.mu.RUnlock()
	if cli == nil {
		return errors.New(core.Tr("当前非运行中的 SNMP/TCP 会话", "No active SNMP/TCP session running"))
	}
	return cli.Reconnect()
}

func (c *Client) Stop() error {
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return nil
	}
	c.running = false
	close(c.stopCh)
	conn, tc, tr := c.conn, c.tcpCli, c.trapConn
	c.conn, c.tcpCli, c.trapConn = nil, nil, nil
	c.state = core.ConnStateStopped
	c.lastError = ""
	c.mu.Unlock()
	if tc != nil {
		tc.Stop(nil)
	}
	if conn != nil {
		_ = conn.Close()
	}
	if tr != nil {
		_ = tr.Close()
	}
	c.wg.Wait()
	c.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "STOP", Summary: core.Tr("SNMP 客户端已断开并停止", "SNMP client disconnected and stopped")})
	c.host.Emit("snmp:client_status", c.Status())
	return nil
}

func (c *Client) trapLoop(conn *net.UDPConn) {
	defer c.wg.Done()
	buf := make([]byte, 8192)
	for {
		n, remote, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		c.mu.RLock()
		cfg := c.cfg
		c.mu.RUnlock()
		lookup := func(name string) *USMUser {
			return &USMUser{UserName: cfg.UserName, AuthProto: cfg.AuthProto, AuthPass: cfg.AuthPass, PrivProto: cfg.PrivProto, PrivPass: cfg.PrivPass}
		}
		m, _, derr := decodeMessage(buf[:n], lookup)
		if derr != nil {
			continue
		}
		var parts []string
		if m.PDU.TrapV1 != nil {
			parts = append(parts, fmt.Sprintf("enterprise=%s generic=%d specific=%d agent=%s", m.PDU.TrapV1.Enterprise, m.PDU.TrapV1.GenericTrap, m.PDU.TrapV1.SpecificTrap, m.PDU.TrapV1.AgentAddr))
		}
		for _, vb := range m.PDU.VarBinds {
			parts = append(parts, fmt.Sprintf("%s=%s", vb.OID, formatVarBindValue(vb.Tag, vb.Value)))
		}
		rec := TrapRecord{Time: time.Now().Format("15:04:05.000"), From: remote.String(), Kind: fmt.Sprintf("v%s %s", versionLabel(m.Version), pduName(m.PDU.Type)), VarBinds: strings.Join(parts, "; ")}
		c.trapCount.Add(1)
		c.mu.Lock()
		c.traps = append([]TrapRecord{rec}, c.traps...)
		if len(c.traps) > 100 {
			c.traps = c.traps[:100]
		}
		c.mu.Unlock()
		c.host.Log(core.FrameLog{Direction: core.DirRX, Peer: remote.String(), FC: pduName(m.PDU.Type), Summary: rec.VarBinds, RawHex: formatHex(buf[:n]), Fields: DescribeMessageFields(m, buf[:n])})
		c.host.Emit("snmp:traps", c.ListTraps())
		c.host.Emit("snmp:client_status", c.Status())

		if m.PDU.Type == PduInformRequest {
			ack := Message{Version: m.Version, Community: m.Community, PDU: PDU{Type: PduResponse, RequestID: m.PDU.RequestID, VarBinds: m.PDU.VarBinds}}
			if out, eerr := encodeMessage(ack, nil); eerr == nil {
				_, _ = conn.WriteToUDP(out, remote)
			}
		}
	}
}

func (c *Client) exchangeRaw(raw []byte, timeout time.Duration) ([]byte, error) {
	c.mu.RLock()
	uc, tc := c.conn, c.tcpCli
	c.mu.RUnlock()
	if tc != nil {
		return tc.RoundTrip(raw, timeout, nil)
	}
	if uc == nil {
		return nil, errors.New(core.Tr("SNMP 客户端未启动", "SNMP client is not started"))
	}
	_ = uc.SetDeadline(time.Now().Add(timeout))
	if _, err := uc.Write(raw); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	n, err := uc.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func (c *Client) discoverEngine(timeout time.Duration) error {
	disc := Message{Version: Version3, MsgID: c.msgID.Add(1), MsgMaxSize: 65507, MsgFlags: 0x04, PDU: PDU{Type: PduGetRequest, RequestID: c.reqID.Add(1)}}
	raw, err := encodeMessage(disc, nil)
	if err != nil {
		return err
	}
	respRaw, err := c.exchangeRaw(raw, timeout)
	if err != nil {
		return fmt.Errorf(core.Tr("SNMPv3 Engine Discovery 超时: %w", "SNMPv3 Engine Discovery timed out: %w"), err)
	}
	rep, _, err := decodeMessage(respRaw, nil)
	if err != nil || len(rep.USM.EngineID) == 0 {
		return errors.New(core.Tr("SNMPv3 Engine Discovery 未返回有效 EngineID", "SNMPv3 Engine Discovery did not return a valid EngineID"))
	}
	c.mu.Lock()
	c.engineID = rep.USM.EngineID
	c.engBoots = rep.USM.EngineBoots
	c.engTime = rep.USM.EngineTime
	c.mu.Unlock()
	c.host.Emit("snmp:client_status", c.Status())
	return nil
}

func (c *Client) sendPDU(pdu PDU) (Message, error) {
	return c.sendPDUAttempt(pdu, 0)
}

func (c *Client) sendPDUAttempt(pdu PDU, retry int) (Message, error) {
	c.mu.RLock()
	cfg := c.cfg
	engID, boots, etime := append([]byte(nil), c.engineID...), c.engBoots, c.engTime
	timeout := time.Duration(cfg.RequestTimeoutMs) * time.Millisecond
	c.mu.RUnlock()
	pdu.RequestID = c.reqID.Add(1)
	var msg Message
	var user *USMUser

	switch strings.ToLower(cfg.Version) {
	case "v1":
		msg = Message{Version: Version1, Community: cfg.Community, PDU: pdu}
	case "v3":
		if len(engID) == 0 {
			if err := c.discoverEngine(timeout); err != nil {
				return Message{}, err
			}
			c.mu.RLock()
			engID, boots, etime = append([]byte(nil), c.engineID...), c.engBoots, c.engTime
			c.mu.RUnlock()
		}
		var flags byte = 0x04
		u := &USMUser{UserName: cfg.UserName, AuthProto: cfg.AuthProto, AuthPass: cfg.AuthPass, PrivProto: cfg.PrivProto, PrivPass: cfg.PrivPass}
		if strings.ToUpper(cfg.AuthProto) != "NONE" && cfg.AuthProto != "" {
			flags |= 0x01
		}
		if strings.ToUpper(cfg.PrivProto) != "NONE" && cfg.PrivProto != "" {
			flags |= 0x03
		}
		user = u
		msg = Message{
			Version: Version3, MsgID: c.msgID.Add(1), MsgMaxSize: 65507, MsgFlags: flags,
			USM:       USMParams{EngineID: engID, EngineBoots: boots, EngineTime: etime, UserName: cfg.UserName},
			CtxEngine: engID, PDU: pdu,
		}
	default:
		msg = Message{Version: Version2c, Community: cfg.Community, PDU: pdu}
	}

	raw, err := encodeMessage(msg, user)
	if err != nil {
		return Message{}, err
	}
	c.reqCount.Add(1)
	c.host.Log(core.FrameLog{Direction: core.DirTX, Peer: cfg.Host, FC: pduName(pdu.Type), Summary: fmt.Sprintf("%s %s reqId=%d", cfg.Version, pduName(pdu.Type), pdu.RequestID), RawHex: formatHex(raw), Fields: DescribeMessageFields(msg, raw)})
	respRaw, err := c.exchangeRaw(raw, timeout)
	if err != nil {
		return Message{}, err
	}
	lookup := func(name string) *USMUser { return user }
	resp, usmErr, err := decodeMessage(respRaw, lookup)
	var rfields []core.FieldDetail
	if err != nil {
		rfields = DescribeRawFields(respRaw, err)
	} else {
		rfields = DescribeMessageFields(resp, respRaw)
	}
	c.host.Log(core.FrameLog{Direction: core.DirRX, Peer: cfg.Host, FC: pduName(resp.PDU.Type), Summary: fmt.Sprintf("%s %s err=%s vbs=%d", cfg.Version, pduName(resp.PDU.Type), errorStatusName(resp.PDU.ErrorStatus), len(resp.PDU.VarBinds)), RawHex: formatHex(respRaw), Fields: rfields, IsError: err != nil || resp.PDU.ErrorStatus != ErrNoError || resp.PDU.Type == PduReport})
	if err != nil {
		if usmErr != "" {
			return resp, fmt.Errorf("%v (%s)", err, usmErr)
		}
		return resp, err
	}
	// RFC 3414 §4: auto-sync engineBoots/engineTime on usmStatsNotInTimeWindows Report and retry once!
	if resp.PDU.Type == PduReport && len(resp.PDU.VarBinds) > 0 {
		if resp.PDU.VarBinds[0].OID == OIDStatsNotInTimeWindows && retry == 0 {
			c.mu.Lock()
			c.engBoots = resp.USM.EngineBoots
			c.engTime = resp.USM.EngineTime
			c.mu.Unlock()
			return c.sendPDUAttempt(pdu, retry+1)
		}
		return resp, fmt.Errorf("SNMPv3 Report: %s", resp.PDU.VarBinds[0].OID)
	}
	return resp, nil
}

func formatRespMap(resp Message) map[string]any {
	rows := make([]map[string]any, 0, len(resp.PDU.VarBinds))
	for _, vb := range resp.PDU.VarBinds {
		rows = append(rows, map[string]any{"oid": vb.OID, "type": tagToTypeName(vb.Tag), "value": formatVarBindValue(vb.Tag, vb.Value)})
	}
	return map[string]any{"errorStatus": errorStatusName(resp.PDU.ErrorStatus), "errorIndex": resp.PDU.ErrorIndex, "varBinds": rows}
}

func (c *Client) DoOp(op, oid, valType, val string, maxRep int) (map[string]any, error) {
	oid = strings.TrimPrefix(strings.TrimSpace(oid), ".")
	if oid == "" {
		oid = "1.3.6.1.2.1.1.1.0"
	}
	switch strings.ToLower(op) {
	case "get":
		resp, err := c.sendPDU(PDU{Type: PduGetRequest, VarBinds: []VarBind{{OID: oid, Tag: TagNull}}})
		if err != nil {
			return nil, err
		}
		return formatRespMap(resp), nil
	case "getnext":
		resp, err := c.sendPDU(PDU{Type: PduGetNextRequest, VarBinds: []VarBind{{OID: oid, Tag: TagNull}}})
		if err != nil {
			return nil, err
		}
		return formatRespMap(resp), nil
	case "getbulk":
		if maxRep <= 0 {
			maxRep = 5
		}
		resp, err := c.sendPDU(PDU{Type: PduGetBulkRequest, ErrorStatus: 0, ErrorIndex: int64(maxRep), VarBinds: []VarBind{{OID: oid, Tag: TagNull}}})
		if err != nil {
			return nil, err
		}
		return formatRespMap(resp), nil
	case "walk":
		cur := oid
		var all []map[string]any
		for i := 0; i < 64; i++ {
			resp, err := c.sendPDU(PDU{Type: PduGetNextRequest, VarBinds: []VarBind{{OID: cur, Tag: TagNull}}})
			if err != nil {
				return nil, err
			}
			if resp.PDU.ErrorStatus != ErrNoError || len(resp.PDU.VarBinds) == 0 {
				break
			}
			vb := resp.PDU.VarBinds[0]
			if vb.Tag == TagEndOfMibView || (!strings.HasPrefix(vb.OID, oid+".") && vb.OID != oid) {
				break
			}
			all = append(all, map[string]any{"oid": vb.OID, "type": tagToTypeName(vb.Tag), "value": formatVarBindValue(vb.Tag, vb.Value)})
			cur = vb.OID
		}
		return map[string]any{"errorStatus": "noError", "varBinds": all}, nil
	case "set":
		tag, tlv, err := encodeTypedValue(valType, val)
		if err != nil {
			return nil, err
		}
		in, _, err := decodeTLV(tlv, 0)
		if err != nil {
			return nil, err
		}
		resp, err := c.sendPDU(PDU{Type: PduSetRequest, VarBinds: []VarBind{{OID: oid, Tag: tag, Value: in.Value}}})
		if err != nil {
			return nil, err
		}
		return formatRespMap(resp), nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 SNMP 操作: %s", "Unknown SNMP operation: %s"), op)
	}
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
				res, err := c.DoOp("get", task.OID, "", "", 0)
				c.pollsMu.Lock()
				if i < len(c.polls) && c.polls[i].ID == task.ID {
					c.polls[i].UpdatedAt = now.Format("15:04:05.000")
					if err != nil {
						c.polls[i].LastError = err.Error()
						c.polls[i].LastValue = ""
					} else {
						c.polls[i].LastError = ""
						vbs := res["varBinds"].([]map[string]any)
						if len(vbs) > 0 {
							c.polls[i].LastValue = fmt.Sprintf("[%v] %v", vbs[0]["type"], vbs[0]["value"])
						}
					}
					changed = true
				}
				c.pollsMu.Unlock()
			}
			if changed {
				c.host.Emit("snmp:polls", c.ListPolls())
			}
		}
	}
}
