package memcached

import (
	"bufio"
	"bytes"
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

// ClientStatus exposes live connection state and counters to the GUI.
type ClientStatus struct {
	State             string `json:"state"`
	Connected         bool   `json:"connected"`
	Peer              string `json:"peer"`
	LocalAddr         string `json:"localAddr"`
	Transport         string `json:"transport"`
	Protocol          string `json:"protocol"`
	ServerVersion     string `json:"serverVersion"`
	LastError         string `json:"lastError"`
	TXCount           uint64 `json:"txCount"`
	RXCount           uint64 `json:"rxCount"`
	ErrCount          uint64 `json:"errCount"`
	ReconnectAttempts uint64 `json:"reconnectAttempts"`
}

// Client is a dual-transport (TCP / UDP), dual-protocol (ASCII / Binary)
// Memcached client simulator. TCP mode uses core.TCPReqRespClient for idle
// disconnect detection and auto/manual reconnection; UDP skips reconnect loop.
type Client struct {
	host core.Host

	mu                sync.RWMutex
	cfg               ClientConfig
	running           bool
	state             string
	lastError         string
	peer              string
	localAddr         string
	serverVersion     string
	tcpClient         *core.TCPReqRespClient
	brMu              sync.Mutex
	brMap             map[net.Conn]*bufio.Reader
	udpMu             sync.Mutex
	udpConn           net.Conn
	udpReqSeq         atomic.Uint32
	opaqueSeq         atomic.Uint32
	txCount           atomic.Uint64
	rxCount           atomic.Uint64
	errCount          atomic.Uint64
	reconnectAttempts atomic.Uint64
}

// NewClient creates a stopped Memcached client.
func NewClient(host core.Host) *Client {
	return &Client{
		host:  host,
		cfg:   DefaultClientConfig(),
		state: core.ConnStateStopped,
		brMap: make(map[net.Conn]*bufio.Reader),
	}
}

// GetConfig returns a copy of ClientConfig.
func (c *Client) GetConfig() ClientConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg
}

// Status returns current ClientStatus.
func (c *Client) Status() ClientStatus {
	c.mu.RLock()
	cfg := c.cfg
	tcp := c.tcpClient
	state := c.state
	lastErr := c.lastError
	peer := c.peer
	local := c.localAddr
	ver := c.serverVersion
	connected := c.udpConn != nil
	c.mu.RUnlock()

	if tcp != nil {
		st, le, connOK, p := tcp.State()
		state = st
		lastErr = le
		connected = connOK
		if p != "" {
			peer = p
		}
	}
	return ClientStatus{
		State:             state,
		Connected:         connected,
		Peer:              peer,
		LocalAddr:         local,
		Transport:         cfg.Transport,
		Protocol:          cfg.Protocol,
		ServerVersion:     ver,
		LastError:         lastErr,
		TXCount:           c.txCount.Load(),
		RXCount:           c.rxCount.Load(),
		ErrCount:          c.errCount.Load(),
		ReconnectAttempts: c.reconnectAttempts.Load(),
	}
}

// SnapshotMap returns a JSON-safe snapshot for get_snapshot and memcached:client events.
func (c *Client) SnapshotMap() map[string]any {
	return map[string]any{
		"config": c.GetConfig(),
		"status": c.Status(),
	}
}

func (c *Client) emitSnapshot() {
	if c.host != nil {
		c.host.Emit("memcached:client", c.SnapshotMap())
	}
}

func (c *Client) logSys(fc, summary, peer string, isErr bool) {
	if c.host == nil {
		return
	}
	c.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		IsError:   isErr,
	})
}

func (c *Client) logFrame(dir core.Direction, peer, fc, summary, rawHex string, fields []core.FieldDetail, isErr bool) {
	if c.host == nil {
		return
	}
	if len(fields) == 0 {
		fields = []core.FieldDetail{{Name: "Memcached.Frame", Raw: fc, Value: summary}}
	}
	c.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		RawHex:    rawHex,
		Fields:    fields,
		IsError:   isErr,
	})
}

func (c *Client) getConnBR(conn net.Conn) *bufio.Reader {
	c.brMu.Lock()
	defer c.brMu.Unlock()
	br, ok := c.brMap[conn]
	if !ok {
		br = bufio.NewReaderSize(conn, 16384)
		c.brMap[conn] = br
	}
	return br
}

func (c *Client) dropConnBR(conn net.Conn) {
	c.brMu.Lock()
	delete(c.brMap, conn)
	c.brMu.Unlock()
}

// Start connects to the configured Memcached server over TCP or UDP.
func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return nil
	}
	c.cfg = cfg
	c.mu.Unlock()

	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	if cfg.Transport == TransportUDP {
		conn, err := net.DialTimeout("udp", addr, time.Duration(cfg.ConnectTimeoutMs)*time.Millisecond)
		if err != nil {
			c.mu.Lock()
			c.state = core.ConnStateDisconnected
			c.lastError = err.Error()
			c.mu.Unlock()
			c.logSys("ERROR", fmt.Sprintf(core.Tr("UDP 连接 Memcached 失败 (%s): %v", "Failed to open Memcached UDP (%s): %v"), addr, err), addr, true)
			c.emitSnapshot()
			return err
		}
		peer := conn.RemoteAddr().String()
		c.mu.Lock()
		c.udpConn = conn
		c.peer = peer
		c.localAddr = conn.LocalAddr().String()
		c.running = true
		c.state = core.ConnStateConnected
		c.lastError = ""
		c.mu.Unlock()
		c.logSys("CONNECT", fmt.Sprintf(core.Tr("已就绪 UDP 目标 %s（协议=%s，无重连循环）", "UDP target ready %s (protocol=%s, no reconnect loop)"), peer, cfg.Protocol), peer, false)
		c.emitSnapshot()
		return nil
	}

	// TCP mode: delegate lifecycle, idle disconnect detection, and reconnect to core.TCPReqRespClient.
	opts := core.TCPReqRespOptions{
		AutoReconnect:     cfg.AutoReconnect,
		ReconnectInterval: time.Duration(cfg.ReconnectIntervalMs) * time.Millisecond,
		RequestTimeout:    time.Duration(cfg.RequestTimeoutMs) * time.Millisecond,
		DialAndHandshake: func() (net.Conn, error) {
			conn, err := net.DialTimeout("tcp", addr, time.Duration(cfg.ConnectTimeoutMs)*time.Millisecond)
			if err != nil {
				return nil, err
			}
			c.brMu.Lock()
			c.brMap[conn] = bufio.NewReaderSize(conn, 16384)
			c.brMu.Unlock()
			c.mu.Lock()
			c.localAddr = conn.LocalAddr().String()
			c.peer = conn.RemoteAddr().String()
			c.mu.Unlock()
			return conn, nil
		},
		ReadFrame: func(conn net.Conn) ([]byte, error) {
			br := c.getConnBR(conn)
			first, err := br.Peek(1)
			if err != nil {
				c.dropConnBR(conn)
				return nil, err
			}
			if first[0] == MagicRes || c.GetConfig().Protocol == ProtoBinary {
				raw, _, rerr := ReadBinaryResponse(br, DefaultMaxValueBytes*2)
				if rerr != nil {
					c.dropConnBR(conn)
					return raw, rerr
				}
				return raw, nil
			}
			raw, _, _, _, rerr := ReadASCIIResponse(br)
			if rerr != nil {
				c.dropConnBR(conn)
				return raw, rerr
			}
			return raw, nil
		},
		OnDisconnected: func(peer string, err error, willReconnect bool) {
			c.errCount.Add(1)
			if willReconnect {
				c.logSys("DISCONNECT", fmt.Sprintf(core.Tr("与 %s 连接断开 (%v)，准备自动重连", "Disconnected from %s (%v); will auto-reconnect"), peer, err), peer, true)
			} else {
				c.logSys("DISCONNECT", fmt.Sprintf(core.Tr("与 %s 连接断开 (%v)", "Disconnected from %s (%v)"), peer, err), peer, true)
			}
			c.emitSnapshot()
		},
		OnReconnectResult: func(peer string, err error) {
			c.reconnectAttempts.Add(1)
			if err != nil {
				c.logSys("RECONNECT", fmt.Sprintf(core.Tr("重连失败 (%s): %v", "Reconnect failed (%s): %v"), addr, err), addr, true)
			} else {
				c.logSys("RECONNECT", fmt.Sprintf(core.Tr("已重新连接 Memcached %s", "Reconnected to Memcached %s"), peer), peer, false)
			}
			c.emitSnapshot()
		},
		OnStateChange: func(state, lastError string) {
			c.mu.Lock()
			c.state = state
			c.lastError = lastError
			c.mu.Unlock()
			c.emitSnapshot()
		},
	}

	tcp := core.NewTCPReqRespClient(opts)
	peer, err := tcp.Start()
	if err != nil {
		c.errCount.Add(1)
		c.mu.Lock()
		c.state = core.ConnStateDisconnected
		c.lastError = err.Error()
		c.mu.Unlock()
		c.logSys("ERROR", fmt.Sprintf(core.Tr("连接 Memcached 服务端失败 (%s): %v", "Failed to connect Memcached server (%s): %v"), addr, err), addr, true)
		c.emitSnapshot()
		return err
	}
	c.mu.Lock()
	c.tcpClient = tcp
	c.peer = peer
	c.running = true
	c.state = core.ConnStateConnected
	c.lastError = ""
	c.mu.Unlock()

	c.logSys("CONNECT", fmt.Sprintf(core.Tr("已连接 Memcached %s（协议=%s，TCP）", "Connected to Memcached %s (protocol=%s, TCP)"), peer, cfg.Protocol), peer, false)
	c.emitSnapshot()
	return nil
}

// Stop closes TCP/UDP client cleanly.
func (c *Client) Stop() error {
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return nil
	}
	c.running = false
	tcp := c.tcpClient
	c.tcpClient = nil
	udp := c.udpConn
	c.udpConn = nil
	peer := c.peer
	c.state = core.ConnStateStopped
	c.lastError = ""
	c.mu.Unlock()

	if tcp != nil {
		tcp.Stop(nil)
	}
	if udp != nil {
		_ = udp.Close()
	}
	c.brMu.Lock()
	c.brMap = make(map[net.Conn]*bufio.Reader)
	c.brMu.Unlock()

	c.logSys("STOP", core.Tr("Memcached 客户端已停止", "Memcached client stopped"), peer, false)
	c.emitSnapshot()
	return nil
}

// Reconnect forces immediate reconnection on TCP (re-dials UDP if in UDP mode).
func (c *Client) Reconnect() error {
	c.mu.RLock()
	cfg := c.cfg
	tcp := c.tcpClient
	c.mu.RUnlock()
	if cfg.Transport == TransportUDP {
		_ = c.Stop()
		return c.Start(cfg)
	}
	if tcp == nil {
		return errors.New(core.Tr("客户端未启动", "Client not started"))
	}
	return tcp.Reconnect()
}

func (c *Client) sendTCPOrUDP(tx []byte, expectReply bool, logTX func(peer string, udpHdr *UDPHeader)) (resp []byte, peer string, rxHdr *UDPHeader, err error) {
	c.mu.RLock()
	cfg := c.cfg
	tcp := c.tcpClient
	udp := c.udpConn
	peer = c.peer
	c.mu.RUnlock()

	timeout := time.Duration(cfg.RequestTimeoutMs) * time.Millisecond
	if cfg.Transport == TransportUDP {
		if udp == nil {
			return nil, "", nil, ErrNotConnected
		}
		c.udpMu.Lock()
		defer c.udpMu.Unlock()
		reqID := uint16(c.udpReqSeq.Add(1))
		pkts := SplitUDPDatagrams(reqID, tx, DefaultUDPDatagramSize)
		txHdr := &UDPHeader{ReqID: reqID, Seq: 0, Total: uint16(len(pkts)), Reserved: 0}
		for _, p := range pkts {
			_ = udp.SetWriteDeadline(time.Now().Add(timeout))
			if _, werr := udp.Write(p); werr != nil {
				c.errCount.Add(1)
				return nil, peer, nil, werr
			}
		}
		c.txCount.Add(1)
		if logTX != nil {
			logTX(peer, txHdr)
		}
		if !expectReply {
			return nil, peer, nil, nil
		}

		// Reassemble UDP datagrams matching reqID.
		fragments := make(map[uint16][]byte)
		var total uint16
		deadline := time.Now().Add(timeout)
		buf := make([]byte, 65536)
		for {
			_ = udp.SetReadDeadline(deadline)
			n, rerr := udp.Read(buf)
			if rerr != nil {
				c.errCount.Add(1)
				return nil, peer, nil, rerr
			}
			dgram := append([]byte(nil), buf[:n]...)
			hdr, body, derr := DecodeUDPHeader(dgram)
			if derr != nil || hdr.Total == 0 || hdr.Seq >= hdr.Total {
				c.errCount.Add(1)
				sum, fc, rhex, fields := DescribeMalformedUDP(dgram, core.Tr("应答 UDP 头非法", "Invalid response UDP header"))
				c.logFrame(core.DirRX, peer, fc, sum, rhex, fields, true)
				continue
			}
			if hdr.ReqID != reqID {
				continue
			}
			if total == 0 {
				total = hdr.Total
			}
			fragments[hdr.Seq] = body
			if uint16(len(fragments)) >= total {
				var out bytes.Buffer
				for i := uint16(0); i < total; i++ {
					out.Write(fragments[i])
				}
				c.rxCount.Add(1)
				rh := UDPHeader{ReqID: reqID, Seq: 0, Total: total, Reserved: 0}
				return out.Bytes(), peer, &rh, nil
			}
		}
	}

	if tcp == nil {
		return nil, "", nil, ErrNotConnected
	}
	if !expectReply {
		err = tcp.SendOnly(tx, timeout, func(p string) {
			c.txCount.Add(1)
			peer = p
			if logTX != nil {
				logTX(p, nil)
			}
		})
		return nil, peer, nil, err
	}
	resp, err = tcp.RoundTrip(tx, timeout, func(p string) {
		c.txCount.Add(1)
		peer = p
		if logTX != nil {
			logTX(p, nil)
		}
	})
	if err != nil {
		c.errCount.Add(1)
		return nil, peer, nil, err
	}
	c.rxCount.Add(1)
	return resp, peer, nil, nil
}

// --- High-level protocol operations (auto-dispatch ASCII vs Binary based on config.Protocol) ---

func (c *Client) nextOpaque() uint32 {
	return c.opaqueSeq.Add(1)
}

func (c *Client) execASCII(line string, payload []byte, cmdHint string, expectReply bool) (OpResult, error) {
	t0 := time.Now()
	var buf bytes.Buffer
	buf.WriteString(line)
	buf.WriteString("\r\n")
	if payload != nil {
		buf.Write(payload)
		buf.WriteString("\r\n")
	}
	wire := buf.Bytes()
	cfg := c.GetConfig()
	res := OpResult{
		Protocol:  ProtoASCII,
		Transport: cfg.Transport,
		Command:   cmdHint,
		Quiet:     !expectReply,
	}

	resp, peer, rxHdr, err := c.sendTCPOrUDP(wire, expectReply, func(p string, uh *UDPHeader) {
		sum, fc, rhex, fields, isErr := DescribeASCIIRequest(line, payload, uh, wire)
		c.logFrame(core.DirTX, p, fc, sum, rhex, fields, isErr)
	})
	res.DurationMs = time.Since(t0).Milliseconds()
	if err != nil {
		res.OK = false
		res.Status = "ERROR"
		res.Message = err.Error()
		return res, err
	}
	if !expectReply {
		res.OK = true
		res.Status = "NOREPLY"
		res.Message = core.Tr("已发送（noreply，无应答）", "Sent (noreply, no response expected)")
		return res, nil
	}

	sum, fc, rhex, fields, isErr := DescribeASCIIResponse(resp, cmdHint, rxHdr)
	c.logFrame(core.DirRX, peer, fc, sum, rhex, fields, isErr)

	_, lines, items, stats, _ := ReadASCIIResponse(bufio.NewReader(bytes.NewReader(resp)))
	res.RawResponse = string(resp)
	res.RawHex = FormatRawHex(resp, 256)
	res.Items = items
	res.Stats = stats

	first := ""
	if len(lines) > 0 {
		first = lines[0]
	}
	switch {
	case strings.HasPrefix(first, "ERROR"), strings.HasPrefix(first, "CLIENT_ERROR"), strings.HasPrefix(first, "SERVER_ERROR"):
		res.OK = false
		res.Status = first
		res.Message = first
		c.errCount.Add(1)
	case first == "NOT_STORED", first == "EXISTS", first == "NOT_FOUND":
		res.OK = false
		res.Status = first
		res.Message = first
	case strings.HasPrefix(first, "VERSION "):
		res.OK = true
		res.Status = "VERSION"
		res.Value = strings.TrimPrefix(first, "VERSION ")
		c.mu.Lock()
		c.serverVersion = res.Value
		c.mu.Unlock()
	case len(items) > 0:
		res.OK = true
		res.Status = "VALUE"
		res.Value = items[0].Value
		res.CAS = items[0].CAS
	case len(stats) > 0:
		res.OK = true
		res.Status = "STAT"
	case first == "END":
		res.OK = true
		res.Status = "END"
	default:
		res.OK = true
		res.Status = first
		res.Value = first
		if nv, perr := ParseUint64Strict(strings.TrimSpace(first)); perr == nil {
			res.NumValue = &nv
		}
	}
	return res, nil
}

func (c *Client) execBinary(pkt BinPacket, expectReply bool) (OpResult, error) {
	t0 := time.Now()
	if pkt.Magic == 0 {
		pkt.Magic = MagicReq
	}
	if pkt.Opaque == 0 {
		pkt.Opaque = c.nextOpaque()
	}
	wire := pkt.Encode()
	cfg := c.GetConfig()
	res := OpResult{
		Protocol:  ProtoBinary,
		Transport: cfg.Transport,
		Command:   OpcodeName(pkt.Opcode),
		Quiet:     !expectReply,
	}

	resp, peer, rxHdr, err := c.sendTCPOrUDP(wire, expectReply, func(p string, uh *UDPHeader) {
		sum, fc, rhex, fields, isErr := DescribeBinPacket(&pkt, wire, uh, "")
		c.logFrame(core.DirTX, p, fc, sum, rhex, fields, isErr)
	})
	res.DurationMs = time.Since(t0).Milliseconds()
	if err != nil {
		res.OK = false
		res.Status = "ERROR"
		res.Message = err.Error()
		return res, err
	}
	if !expectReply {
		res.OK = true
		res.Status = "QUIET"
		res.Message = core.Tr("已发送静默命令（成功无应答）", "Sent quiet command (no response on success)")
		return res, nil
	}

	pkts, derr := SplitConcatenatedBinPackets(resp)
	if derr != nil || len(pkts) == 0 {
		errTxt := core.Tr("空应答", "Empty response")
		if derr != nil {
			errTxt = derr.Error()
		}
		sum, fc, rhex, fields, _ := DescribeBinPacket(nil, resp, rxHdr, errTxt)
		c.logFrame(core.DirRX, peer, fc, sum, rhex, fields, true)
		res.OK = false
		res.Status = "DECODE_ERROR"
		res.Message = errTxt
		res.RawHex = FormatRawHex(resp, 256)
		return res, derr
	}

	if pkt.Opcode == OpStat && pkts[0].Status == StatusSuccess {
		sum, fc, rhex, fields, isErr := DescribeBinStatMulti(pkts, resp, rxHdr)
		c.logFrame(core.DirRX, peer, fc, sum, rhex, fields, isErr)
		for _, sp := range pkts {
			if len(sp.Key) == 0 && len(sp.Value) == 0 {
				continue
			}
			res.Stats = append(res.Stats, StatPair{Name: string(sp.Key), Value: string(sp.Value)})
		}
		res.OK = true
		res.Status = StatusName(StatusSuccess)
		res.StatusCode = StatusSuccess
		res.RawHex = FormatRawHex(resp, 256)
		return res, nil
	}

	rp := pkts[0]
	sum, fc, rhex, fields, isErr := DescribeBinPacket(&rp, resp, rxHdr, "")
	c.logFrame(core.DirRX, peer, fc, sum, rhex, fields, isErr)

	res.OK = rp.Status == StatusSuccess
	res.StatusCode = rp.Status
	res.Status = StatusName(rp.Status)
	res.CAS = rp.CAS
	res.RawHex = FormatRawHex(resp, 256)
	if !res.OK {
		res.Message = string(rp.Value)
		if res.Message == "" {
			res.Message = res.Status
		}
		return res, nil
	}
	switch rp.Opcode {
	case OpGet, OpGetQ, OpGetK, OpGetKQ, OpGAT, OpGATQ, OpGATK, OpGATKQ:
		var flags uint32
		if len(rp.Extras) >= 4 {
			flags = binary.BigEndian.Uint32(rp.Extras[0:4])
		}
		key := string(pkt.Key)
		if len(rp.Key) > 0 {
			key = string(rp.Key)
		}
		valStr, isBin := FormatValuePreview(rp.Value)
		res.Value = valStr
		res.Items = []ItemResult{{
			Key:      key,
			Flags:    flags,
			Bytes:    len(rp.Value),
			CAS:      rp.CAS,
			Value:    valStr,
			ValueHex: FormatRawHex(rp.Value, 128),
			IsBinary: isBin,
			Found:    true,
		}}
	case OpIncrement, OpDecrement, OpIncrementQ, OpDecrementQ:
		if len(rp.Value) == 8 {
			nv := binary.BigEndian.Uint64(rp.Value)
			res.NumValue = &nv
			res.Value = strconv.FormatUint(nv, 10)
		}
	case OpVersion:
		res.Value = string(rp.Value)
		c.mu.Lock()
		c.serverVersion = res.Value
		c.mu.Unlock()
	default:
		if len(rp.Value) > 0 {
			res.Value = string(rp.Value)
		}
	}
	return res, nil
}

// Get fetches one or more keys (ASCII supports multi-key; Binary fetches keys sequentially or single key).
func (c *Client) Get(keys []string, withCAS bool, useGetK bool) (OpResult, error) {
	cleaned := make([]string, 0, len(keys))
	for _, k := range keys {
		if t := strings.TrimSpace(k); t != "" {
			cleaned = append(cleaned, t)
		}
	}
	if len(cleaned) == 0 {
		return OpResult{}, errors.New(core.Tr("请输入至少一个键名", "Please specify at least one key"))
	}
	if c.GetConfig().Protocol == ProtoBinary {
		op := OpGet
		if useGetK {
			op = OpGetK
		}
		if len(cleaned) == 1 {
			return c.execBinary(BinPacket{Opcode: op, Key: []byte(cleaned[0])}, true)
		}
		agg := OpResult{OK: true, Protocol: ProtoBinary, Transport: c.GetConfig().Transport, Command: OpcodeName(op)}
		t0 := time.Now()
		for _, k := range cleaned {
			r, err := c.execBinary(BinPacket{Opcode: op, Key: []byte(k)}, true)
			if err != nil {
				return r, err
			}
			agg.Items = append(agg.Items, r.Items...)
			agg.Status = r.Status
			agg.StatusCode = r.StatusCode
		}
		agg.DurationMs = time.Since(t0).Milliseconds()
		return agg, nil
	}
	cmd := "get"
	if withCAS {
		cmd = "gets"
	}
	return c.execASCII(cmd+" "+strings.Join(cleaned, " "), nil, cmd, true)
}

// StoreOp executes set/add/replace/append/prepend/cas.
func (c *Client) StoreOp(op, key, value string, flags uint32, exptime int64, cas uint64, noreply bool) (OpResult, error) {
	op = strings.ToLower(strings.TrimSpace(op))
	val := []byte(value)
	if c.GetConfig().Protocol == ProtoBinary {
		var opcode byte
		var extras []byte
		switch op {
		case "set":
			opcode = OpSet
			if noreply {
				opcode = OpSetQ
			}
			extras = make([]byte, 8)
			binary.BigEndian.PutUint32(extras[0:4], flags)
			binary.BigEndian.PutUint32(extras[4:8], uint32(exptime))
		case "add":
			opcode = OpAdd
			if noreply {
				opcode = OpAddQ
			}
			extras = make([]byte, 8)
			binary.BigEndian.PutUint32(extras[0:4], flags)
			binary.BigEndian.PutUint32(extras[4:8], uint32(exptime))
		case "replace":
			opcode = OpReplace
			if noreply {
				opcode = OpReplaceQ
			}
			extras = make([]byte, 8)
			binary.BigEndian.PutUint32(extras[0:4], flags)
			binary.BigEndian.PutUint32(extras[4:8], uint32(exptime))
		case "cas":
			opcode = OpSet
			if noreply {
				opcode = OpSetQ
			}
			extras = make([]byte, 8)
			binary.BigEndian.PutUint32(extras[0:4], flags)
			binary.BigEndian.PutUint32(extras[4:8], uint32(exptime))
		case "append":
			opcode = OpAppend
			if noreply {
				opcode = OpAppendQ
			}
		case "prepend":
			opcode = OpPrepend
			if noreply {
				opcode = OpPrependQ
			}
		default:
			return OpResult{}, fmt.Errorf(core.Tr("未知存储命令: %s", "Unknown storage command: %s"), op)
		}
		return c.execBinary(BinPacket{Opcode: opcode, Extras: extras, Key: []byte(key), Value: val, CAS: cas}, !noreply)
	}
	suffix := ""
	if noreply {
		suffix = " noreply"
	}
	var line string
	if op == "cas" {
		line = fmt.Sprintf("cas %s %d %d %d %d%s", key, flags, exptime, len(val), cas, suffix)
	} else {
		line = fmt.Sprintf("%s %s %d %d %d%s", op, key, flags, exptime, len(val), suffix)
	}
	return c.execASCII(line, val, op, !noreply)
}

// Delete removes a key.
func (c *Client) Delete(key string, cas uint64, noreply bool) (OpResult, error) {
	if c.GetConfig().Protocol == ProtoBinary {
		op := OpDelete
		if noreply {
			op = OpDeleteQ
		}
		return c.execBinary(BinPacket{Opcode: op, Key: []byte(key), CAS: cas}, !noreply)
	}
	line := "delete " + key
	if noreply {
		line += " noreply"
	}
	return c.execASCII(line, nil, "delete", !noreply)
}

// IncrDecr executes increment or decrement.
func (c *Client) IncrDecr(isIncr bool, key string, delta, initial uint64, exp uint32, noreply bool) (OpResult, error) {
	if c.GetConfig().Protocol == ProtoBinary {
		op := OpDecrement
		if isIncr {
			op = OpIncrement
		}
		if noreply {
			if isIncr {
				op = OpIncrementQ
			} else {
				op = OpDecrementQ
			}
		}
		ext := make([]byte, 20)
		binary.BigEndian.PutUint64(ext[0:8], delta)
		binary.BigEndian.PutUint64(ext[8:16], initial)
		binary.BigEndian.PutUint32(ext[16:20], exp)
		return c.execBinary(BinPacket{Opcode: op, Extras: ext, Key: []byte(key)}, !noreply)
	}
	cmd := "decr"
	if isIncr {
		cmd = "incr"
	}
	line := fmt.Sprintf("%s %s %d", cmd, key, delta)
	if noreply {
		line += " noreply"
	}
	return c.execASCII(line, nil, cmd, !noreply)
}

// Touch updates TTL on a key.
func (c *Client) Touch(key string, exptime int64, noreply bool) (OpResult, error) {
	if c.GetConfig().Protocol == ProtoBinary {
		ext := make([]byte, 4)
		binary.BigEndian.PutUint32(ext, uint32(exptime))
		return c.execBinary(BinPacket{Opcode: OpTouch, Extras: ext, Key: []byte(key)}, true)
	}
	line := fmt.Sprintf("touch %s %d", key, exptime)
	if noreply {
		line += " noreply"
	}
	return c.execASCII(line, nil, "touch", !noreply)
}

// GAT executes get-and-touch (`gat` / `gats` or Binary `OpGAT` / `OpGATK`).
func (c *Client) GAT(keys []string, exptime int64, withCAS bool, useKey bool) (OpResult, error) {
	cleaned := make([]string, 0, len(keys))
	for _, k := range keys {
		if t := strings.TrimSpace(k); t != "" {
			cleaned = append(cleaned, t)
		}
	}
	if len(cleaned) == 0 {
		return OpResult{}, errors.New(core.Tr("请输入至少一个键名", "Please specify at least one key"))
	}
	if c.GetConfig().Protocol == ProtoBinary {
		ext := make([]byte, 4)
		binary.BigEndian.PutUint32(ext, uint32(exptime))
		op := OpGAT
		if useKey {
			op = OpGATK
		}
		return c.execBinary(BinPacket{Opcode: op, Extras: ext, Key: []byte(cleaned[0])}, true)
	}
	cmd := "gat"
	if withCAS {
		cmd = "gats"
	}
	return c.execASCII(fmt.Sprintf("%s %d %s", cmd, exptime, strings.Join(cleaned, " ")), nil, cmd, true)
}

// Stats queries general or section statistics.
func (c *Client) Stats(section string) (OpResult, error) {
	section = strings.TrimSpace(section)
	if c.GetConfig().Protocol == ProtoBinary {
		return c.execBinary(BinPacket{Opcode: OpStat, Key: []byte(section)}, true)
	}
	line := "stats"
	if section != "" {
		line += " " + section
	}
	return c.execASCII(line, nil, "stats", true)
}

// FlushAll invalidates all items immediately or after delay seconds.
func (c *Client) FlushAll(delay int64, noreply bool) (OpResult, error) {
	if c.GetConfig().Protocol == ProtoBinary {
		op := OpFlush
		if noreply {
			op = OpFlushQ
		}
		var ext []byte
		if delay > 0 {
			ext = make([]byte, 4)
			binary.BigEndian.PutUint32(ext, uint32(delay))
		}
		return c.execBinary(BinPacket{Opcode: op, Extras: ext}, !noreply)
	}
	line := "flush_all"
	if delay > 0 {
		line += " " + strconv.FormatInt(delay, 10)
	}
	if noreply {
		line += " noreply"
	}
	return c.execASCII(line, nil, "flush_all", !noreply)
}

// Version queries server version string.
func (c *Client) Version() (OpResult, error) {
	if c.GetConfig().Protocol == ProtoBinary {
		return c.execBinary(BinPacket{Opcode: OpVersion}, true)
	}
	return c.execASCII("version", nil, "version", true)
}

// Noop sends Binary Noop (0x0A) — useful as sentinel after quiet commands.
func (c *Client) Noop() (OpResult, error) {
	return c.execBinary(BinPacket{Opcode: OpNoop}, true)
}

// Quit sends quit command (ASCII `quit` or Binary `OpQuit`).
func (c *Client) Quit() (OpResult, error) {
	if c.GetConfig().Protocol == ProtoBinary {
		return c.execBinary(BinPacket{Opcode: OpQuit}, true)
	}
	return c.execASCII("quit", nil, "quit", false)
}

// SendRawASCII sends an arbitrary ASCII command line (and optional payload block).
func (c *Client) SendRawASCII(cmdLine, payload string, expectReply bool) (OpResult, error) {
	cmdLine = strings.TrimRight(cmdLine, "\r\n")
	if cmdLine == "" {
		return OpResult{}, errors.New(core.Tr("命令不能为空", "Command cannot be empty"))
	}
	var body []byte
	parts := strings.Fields(cmdLine)
	if len(parts) == 0 {
		return OpResult{}, errors.New(core.Tr("命令不能为空", "Command cannot be empty"))
	}
	if IsASCIIStorageCmd(parts[0]) {
		body = []byte(payload)
	}
	return c.execASCII(cmdLine, body, parts[0], expectReply)
}

// SendRawHex sends arbitrary raw wire bytes encoded as hex (supports malformed/custom Binary or ASCII probes).
func (c *Client) SendRawHex(hexStr string, expectReply bool) (OpResult, error) {
	raw, err := core.ParseHexString(hexStr)
	if err != nil {
		return OpResult{}, err
	}
	if len(raw) == 0 {
		return OpResult{}, errors.New(core.Tr("HEX 内容不能为空", "HEX payload cannot be empty"))
	}
	t0 := time.Now()
	cfg := c.GetConfig()
	res := OpResult{Protocol: "raw", Transport: cfg.Transport, Command: "RAW_HEX", Quiet: !expectReply}
	resp, peer, rxHdr, err := c.sendTCPOrUDP(raw, expectReply, func(p string, uh *UDPHeader) {
		if raw[0] == MagicReq {
			pkt, perr := DecodeBinPacket(raw)
			if perr == nil {
				sum, fc, rhex, fields, isErr := DescribeBinPacket(&pkt, raw, uh, "")
				c.logFrame(core.DirTX, p, fc, sum, rhex, fields, isErr)
				return
			}
			sum, fc, rhex, fields, _ := DescribeBinPacket(nil, raw, uh, perr.Error())
			c.logFrame(core.DirTX, p, fc, sum, rhex, fields, true)
			return
		}
		sum, fc, rhex, fields, isErr := DescribeASCIIRequest(strings.TrimRight(string(raw), "\r\n"), nil, uh, raw)
		c.logFrame(core.DirTX, p, fc, sum, rhex, fields, isErr)
	})
	res.DurationMs = time.Since(t0).Milliseconds()
	if err != nil {
		res.OK = false
		res.Status = "ERROR"
		res.Message = err.Error()
		return res, err
	}
	if !expectReply {
		res.OK = true
		res.Status = "SENT"
		return res, nil
	}
	res.RawHex = FormatRawHex(resp, 256)
	if len(resp) > 0 && resp[0] == MagicRes {
		pkts, derr := SplitConcatenatedBinPackets(resp)
		if derr == nil && len(pkts) > 0 {
			sum, fc, rhex, fields, isErr := DescribeBinPacket(&pkts[0], resp, rxHdr, "")
			c.logFrame(core.DirRX, peer, fc, sum, rhex, fields, isErr)
			res.OK = pkts[0].Status == StatusSuccess
			res.StatusCode = pkts[0].Status
			res.Status = StatusName(pkts[0].Status)
			res.RawResponse = string(pkts[0].Value)
			return res, nil
		}
		sum, fc, rhex, fields, _ := DescribeBinPacket(nil, resp, rxHdr, fmt.Sprint(derr))
		c.logFrame(core.DirRX, peer, fc, sum, rhex, fields, true)
		res.OK = false
		res.Status = "DECODE_ERROR"
		res.Message = fmt.Sprint(derr)
		return res, nil
	}
	sum, fc, rhex, fields, isErr := DescribeASCIIResponse(resp, "RAW", rxHdr)
	c.logFrame(core.DirRX, peer, fc, sum, rhex, fields, isErr)
	res.OK = !isErr
	res.RawResponse = string(resp)
	res.Status = strings.TrimSpace(string(resp))
	return res, nil
}
