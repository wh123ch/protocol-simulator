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
	TrapPort         int    `json:"trapPort"` // 0 skips local trap listener if unwanted; default 162
	Version          string `json:"version"`  // "v1" | "v2c" | "v3"
	Community        string `json:"community"`
	UserName         string `json:"userName"`
	AuthProto        string `json:"authProto"` // "none" | "SHA1" | "SHA256"
	AuthPass         string `json:"authPass"`
	PrivProto        string `json:"privProto"` // "none" | "AES128"
	PrivPass         string `json:"privPass"`
	RequestTimeoutMs int    `json:"requestTimeoutMs"`
	AutoReconnect    bool   `json:"autoReconnect"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:             "127.0.0.1",
		Port:             DefaultPort,
		TrapPort:         DefaultTrapPort,
		Version:          "v2c",
		Community:        "public",
		UserName:         "simuser",
		AuthProto:        "SHA256",
		AuthPass:         "AuthPass1234",
		PrivProto:        "AES128",
		PrivPass:         "PrivPass1234",
		RequestTimeoutMs: 4000,
		AutoReconnect:    true,
	}
}

type ClientStatus struct {
	State      string `json:"state"`
	RemoteAddr string `json:"remoteAddr"`
	TrapAddr   string `json:"trapAddr"`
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
	trapConn  *net.UDPConn
	trapAddr  string
	remote    *net.UDPAddr
	state     string
	lastError string
	engineID  []byte
	engBoots  uint32
	engTime   uint32
	traps     []TrapRecord

	pollsMu    sync.RWMutex
	polls      []PollTask
	reqID      atomic.Int32
	msgID      atomic.Int32
	reqCount   atomic.Uint64
	trapCount  atomic.Uint64
	stopCh     chan struct{}
	wg         sync.WaitGroup
}

func NewClient(host core.Host) *Client {
	return &Client{host: host, cfg: DefaultClientConfig(), state: "stopped"}
}

func (c *Client) GetConfig() ClientConfig { c.mu.RLock(); defer c.mu.RUnlock(); return c.cfg }
func (c *Client) TrapListenAddr() string  { c.mu.RLock(); defer c.mu.RUnlock(); return c.trapAddr }

func (c *Client) Status() ClientStatus {
	c.mu.RLock()
	defer c.mu.RUnlock()
	rem := ""
	if c.remote != nil {
		rem = c.remote.String()
	}
	return ClientStatus{
		State:      c.state,
		RemoteAddr: rem,
		TrapAddr:   c.trapAddr,
		EngineID:   strings.ToUpper(hex.EncodeToString(c.engineID)),
		LastError:  c.lastError,
		Requests:   c.reqCount.Load(),
		Traps:      c.trapCount.Load(),
	}
}

func (c *Client) ListTraps() []TrapRecord {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return append([]TrapRecord(nil), c.traps...)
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
	if cfg.RequestTimeoutMs <= 0 {
		cfg.RequestTimeoutMs = 4000
	}
	raddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)))
	if err != nil {
		return err
	}
	conn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		return err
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
	c.conn = conn
	c.trapConn = trapConn
	c.trapAddr = trapAddrStr
	c.remote = raddr
	c.engineID = nil
	c.running = true
	c.state = "connected"
	c.lastError = ""
	c.stopCh = make(chan struct{})
	c.mu.Unlock()

	c.host.Emit("snmp:client_status", c.Status())
	c.wg.Add(1)
	go c.pollLoop()
	if trapConn != nil {
		c.wg.Add(1)
		go c.trapLoop(trapConn)
	}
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
	conn, tc := c.conn, c.trapConn
	c.conn, c.trapConn = nil, nil
	c.state = "stopped"
	c.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
	if tc != nil {
		_ = tc.Close()
	}
	c.wg.Wait()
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
		m, _, derr := decodeMessage(buf[:n], nil)
		if derr != nil {
			continue
		}
		var parts []string
		for _, vb := range m.PDU.VarBinds {
			parts = append(parts, fmt.Sprintf("%s=%s", vb.OID, formatVarBindValue(vb.Tag, vb.Value)))
		}
		rec := TrapRecord{Time: time.Now().Format("15:04:05.000"), From: remote.String(), Kind: pduName(m.PDU.Type), VarBinds: strings.Join(parts, "; ")}
		c.trapCount.Add(1)
		c.mu.Lock()
		c.traps = append([]TrapRecord{rec}, c.traps...)
		if len(c.traps) > 100 {
			c.traps = c.traps[:100]
		}
		c.mu.Unlock()
		c.host.Log(core.FrameLog{Direction: core.DirRX, Peer: remote.String(), FC: pduName(m.PDU.Type), Summary: rec.VarBinds, RawHex: formatHex(buf[:n])})
		c.host.Emit("snmp:traps", c.ListTraps())
		c.host.Emit("snmp:client_status", c.Status())

		// Acknowledge InformRequest with Response (RFC 3416 §4.2.7).
		if m.PDU.Type == PduInformRequest {
			ack := Message{Version: m.Version, Community: m.Community, PDU: PDU{Type: PduResponse, RequestID: m.PDU.RequestID, VarBinds: m.PDU.VarBinds}}
			if out, eerr := encodeMessage(ack, nil); eerr == nil {
				_, _ = conn.WriteToUDP(out, remote)
			}
		}
	}
}

func (c *Client) discoverEngineLocked(cfg ClientConfig, conn *net.UDPConn, timeout time.Duration) error {
	disc := Message{
		Version:    Version3,
		MsgID:      c.msgID.Add(1),
		MsgMaxSize: 65507,
		MsgFlags:   0x04, // reportable, noAuthNoPriv
		PDU:        PDU{Type: PduGetRequest, RequestID: c.reqID.Add(1)},
	}
	raw, err := encodeMessage(disc, nil)
	if err != nil {
		return err
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(raw); err != nil {
		return err
	}
	buf := make([]byte, 8192)
	n, err := conn.Read(buf)
	if err != nil {
		return fmt.Errorf("SNMPv3 Engine Discovery 超时: %w", err)
	}
	rep, _, err := decodeMessage(buf[:n], nil)
	if err != nil || len(rep.USM.EngineID) == 0 {
		return errors.New("SNMPv3 Engine Discovery 未返回有效 EngineID")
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
	c.mu.RLock()
	conn := c.conn
	cfg := c.cfg
	engID, boots, etime := append([]byte(nil), c.engineID...), c.engBoots, c.engTime
	timeout := time.Duration(cfg.RequestTimeoutMs) * time.Millisecond
	c.mu.RUnlock()
	if conn == nil {
		return Message{}, errors.New("SNMP 客户端未启动")
	}
	pdu.RequestID = c.reqID.Add(1)
	var msg Message
	var user *USMUser

	switch strings.ToLower(cfg.Version) {
	case "v1":
		msg = Message{Version: Version1, Community: cfg.Community, PDU: pdu}
	case "v3":
		if len(engID) == 0 {
			if err := c.discoverEngineLocked(cfg, conn, timeout); err != nil {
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
		if strings.ToUpper(cfg.PrivProto) == "AES128" {
			flags |= 0x03
		}
		user = u
		msg = Message{
			Version:    Version3,
			MsgID:      c.msgID.Add(1),
			MsgMaxSize: 65507,
			MsgFlags:   flags,
			USM:        USMParams{EngineID: engID, EngineBoots: boots, EngineTime: etime, UserName: cfg.UserName},
			CtxEngine:  engID,
			PDU:        pdu,
		}
	default:
		msg = Message{Version: Version2c, Community: cfg.Community, PDU: pdu}
	}

	raw, err := encodeMessage(msg, user)
	if err != nil {
		return Message{}, err
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(raw); err != nil {
		return Message{}, err
	}
	c.reqCount.Add(1)
	c.host.Log(core.FrameLog{Direction: core.DirTX, Peer: conn.RemoteAddr().String(), FC: pduName(pdu.Type), Summary: fmt.Sprintf("%s %s reqId=%d", cfg.Version, pduName(pdu.Type), pdu.RequestID), RawHex: formatHex(raw)})

	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	if err != nil {
		return Message{}, err
	}
	lookup := func(name string) *USMUser { return user }
	resp, usmErr, err := decodeMessage(buf[:n], lookup)
	c.host.Log(core.FrameLog{Direction: core.DirRX, Peer: conn.RemoteAddr().String(), FC: pduName(resp.PDU.Type), Summary: fmt.Sprintf("%s %s err=%s vbs=%d", cfg.Version, pduName(resp.PDU.Type), errorStatusName(resp.PDU.ErrorStatus), len(resp.PDU.VarBinds)), RawHex: formatHex(buf[:n]), IsError: err != nil || resp.PDU.ErrorStatus != ErrNoError || resp.PDU.Type == PduReport})
	if err != nil {
		if usmErr != "" {
			return resp, fmt.Errorf("%v (%s)", err, usmErr)
		}
		return resp, err
	}
	if resp.PDU.Type == PduReport && len(resp.PDU.VarBinds) > 0 {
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
		return nil, fmt.Errorf("未知 SNMP 操作: %s", op)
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
