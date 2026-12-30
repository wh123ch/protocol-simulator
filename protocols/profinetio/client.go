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
	L2Adapter        string `json:"l2Adapter"`
	L2MAC            string `json:"l2Mac"`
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
	alarms    []AlarmEntry

	seq      atomic.Uint32
	rwSeq    atomic.Uint32
	rtCycle  atomic.Uint32
	reqCount atomic.Uint64

	rtRespCh chan RTUDPFrame
	pollsMu  sync.RWMutex
	polls    []PollTask
	stopCh   chan struct{}
	wg       sync.WaitGroup
}

func NewClient(host core.Host) *Client {
	return &Client{
		host:     host,
		cfg:      DefaultClientConfig(),
		state:    "stopped",
		rtRespCh: make(chan RTUDPFrame, 8),
	}
}

func (c *Client) GetConfig() ClientConfig { c.mu.RLock(); defer c.mu.RUnlock(); return c.cfg }

func (c *Client) ListAlarms() []AlarmEntry {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return append([]AlarmEntry(nil), c.alarms...)
}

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
	if cfg.RTPort < 0 || cfg.RTPort > 65535 {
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
		c.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "ERROR", Summary: fmt.Sprintf(core.Tr("解析 PROFINET-IO 地址失败: %v", "Failed to resolve PROFINET-IO address: %v"), err), IsError: true})
		return err
	}
	conn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		c.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "ERROR", Summary: fmt.Sprintf(core.Tr("连接 PROFINET-IO RPC UDP 失败: %v", "Failed to connect PROFINET-IO RPC UDP: %v"), err), IsError: true})
		return err
	}
	var rtConn *net.UDPConn
	var rtAddr *net.UDPAddr
	if cfg.RTPort > 0 {
		rtAddr, err = net.ResolveUDPAddr("udp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.RTPort)))
		if err != nil {
			_ = conn.Close()
			c.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "ERROR", Summary: fmt.Sprintf(core.Tr("解析 PROFINET-IO RT 地址失败: %v", "Failed to resolve PROFINET-IO RT address: %v"), err), IsError: true})
			return err
		}
		rtConn, err = net.DialUDP("udp", nil, rtAddr)
		if err != nil {
			_ = conn.Close()
			c.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "ERROR", Summary: fmt.Sprintf(core.Tr("连接 PROFINET-IO RT UDP 失败: %v", "Failed to connect PROFINET-IO RT UDP: %v"), err), IsError: true})
			return err
		}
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
	c.alarms = nil
	c.stopCh = make(chan struct{})
	stopCh := c.stopCh
	c.mu.Unlock()

	rtDesc := core.Tr("未启用", "disabled")
	if rtAddr != nil {
		rtDesc = rtAddr.String()
	}
	c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: raddr.String(), FC: "START", Summary: fmt.Sprintf(core.Tr("PROFINET-IO 客户端已启动 (RPC %s | RT_CLASS_UDP %s)", "PROFINET-IO client started (RPC %s | RT_CLASS_UDP %s)"), raddr, rtDesc)})
	c.host.Emit("pnio:client_status", c.Status())
	c.wg.Add(1)
	go c.pollLoop(stopCh)
	if rtConn != nil {
		c.wg.Add(1)
		go c.rtReadLoop(rtConn, stopCh)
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
	c.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "STOP", Summary: core.Tr("PROFINET-IO 客户端已停止", "PROFINET-IO client stopped")})
	c.host.Emit("pnio:client_status", c.Status())
	return nil
}

func (c *Client) rtReadLoop(conn *net.UDPConn, stopCh <-chan struct{}) {
	defer c.wg.Done()
	buf := make([]byte, 2048)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				return
			}
		}
		raw := append([]byte(nil), buf[:n]...)
		if len(raw) < 2 {
			continue
		}
		peer := ""
		if conn.RemoteAddr() != nil {
			peer = conn.RemoteAddr().String()
		}
		fid := binary.BigEndian.Uint16(raw[0:2])
		if isRTAFrameID(fid) {
			pdu, perr := decodeRTAPDU(raw)
			if perr != nil {
				c.host.Log(core.FrameLog{
					Direction: core.DirRX, Peer: peer, FC: "BAD-RTA", Summary: perr.Error(),
					RawHex: formatHex(raw), Fields: []core.FieldDetail{{Name: "Error", Raw: formatHex(raw), Value: perr.Error()}}, IsError: true,
				})
				continue
			}
			c.host.Log(core.FrameLog{
				Direction: core.DirRX, Peer: peer, FC: "RTA-ALM",
				Summary: fmt.Sprintf(core.Tr("收到 RTA FrameID=0x%04X PDUType=0x%02X Seq=%d", "Received RTA FrameID=0x%04X PDUType=0x%02X Seq=%d"), pdu.FrameID, pdu.PDUType, pdu.SendSeqNum),
				RawHex:  formatHex(raw), Fields: DescribeRTAPDUFields(pdu), IsError: pdu.PDUType == RTAPDUData,
			})
			if pdu.PDUType == RTAPDUData && len(pdu.Block) >= 6 {
				bt, body, _, berr := parseBlock(pdu.Block)
				if berr == nil && (bt == BlkAlarmNotifHigh || bt == BlkAlarmNotifLow) && len(body) >= 20 {
					at := binary.BigEndian.Uint16(body[0:2])
					slot := binary.BigEndian.Uint16(body[6:8])
					sub := binary.BigEndian.Uint16(body[8:10])
					spec := binary.BigEndian.Uint16(body[18:20])
					msg := ""
					if len(body) > 22 {
						msg = string(body[22:])
					}
					entry := AlarmEntry{
						Seq:       spec & 0x07FF,
						Slot:      slot,
						Subslot:   sub,
						AlarmType: at,
						Message:   msg,
						Time:      time.Now().Format("15:04:05.000"),
					}
					c.mu.Lock()
					c.alarms = append([]AlarmEntry{entry}, c.alarms...)
					if len(c.alarms) > 100 {
						c.alarms = c.alarms[:100]
					}
					c.mu.Unlock()
					c.host.Emit("pnio:client_alarms", c.ListAlarms())
				}
			}
			continue
		}

		f, derr := decodeRTUDPFrame(raw)
		if derr != nil {
			c.host.Log(core.FrameLog{
				Direction: core.DirRX, Peer: peer, FC: "BAD-RT", Summary: derr.Error(),
				RawHex: formatHex(raw), Fields: []core.FieldDetail{{Name: "Error", Raw: formatHex(raw), Value: derr.Error()}}, IsError: true,
			})
			continue
		}
		c.host.Log(core.FrameLog{
			Direction: core.DirRX, Peer: peer, FC: "RT-IO",
			Summary: fmt.Sprintf("RT_CLASS_UDP 0x%04X Cycle=%d CSDU=%dB DS=0x%02X", f.FrameID, f.CycleCounter, len(f.CSDU), f.DataStatus),
			RawHex:  formatHex(raw), Fields: DescribeRTUDPFields(f),
		})
		select {
		case c.rtRespCh <- f:
		default:
			<-c.rtRespCh
			c.rtRespCh <- f
		}
	}
}

func (c *Client) AckAlarm(seq, slot, sub, alarmType uint16) error {
	c.mu.RLock()
	conn := c.rtConn
	c.mu.RUnlock()
	if conn == nil {
		return errors.New(core.Tr("RT/RTA 通道未建立", "RT/RTA channel is not established"))
	}
	fid := RTAFrameIDLow
	blkType := BlkAlarmAckLow
	if alarmType == AlarmTypeProcess {
		fid = RTAFrameIDHigh
		blkType = BlkAlarmAckHigh
	}
	pdu := RTAPDU{
		FrameID:          fid,
		AlarmDstEndpoint: 1,
		AlarmSrcEndpoint: 1,
		PDUType:          RTAPDUData,
		AddFlags:         0x01,
		SendSeqNum:       seq,
		AckSeqNum:        seq,
		Block:            encodeAlarmAckBlock(blkType, alarmType, slot, sub, seq, StatusOK),
	}
	raw := encodeRTAPDU(pdu)
	if _, err := conn.Write(raw); err != nil {
		return err
	}
	c.mu.Lock()
	for i := range c.alarms {
		if c.alarms[i].Seq == seq {
			c.alarms[i].Acked = true
		}
	}
	c.mu.Unlock()
	c.host.Emit("pnio:client_alarms", c.ListAlarms())
	c.host.Log(core.FrameLog{
		Direction: core.DirTX, Peer: conn.RemoteAddr().String(), FC: "RTA-ACK",
		Summary: fmt.Sprintf(core.Tr("确认 Alarm seq=%d Slot=%d/%d", "Ack Alarm seq=%d Slot=%d/%d"), seq, slot, sub),
		RawHex:  formatHex(raw), Fields: DescribeRTAPDUFields(pdu),
	})
	return nil
}

func (c *Client) callRPC(op uint16, pnioReq []byte) (uint32, []byte, error) {
	c.mu.RLock()
	conn := c.conn
	timeout := time.Duration(c.cfg.RequestTimeoutMs) * time.Millisecond
	c.mu.RUnlock()
	if conn == nil {
		return 0, nil, errors.New(core.Tr("PROFINET-IO 客户端未启动", "PROFINET-IO client is not started"))
	}
	seq := c.seq.Add(1)
	pkt := DCERPCPacket{
		PType:      PTypeRequest,
		LittleEnd:  true, // standard x86/Siemens DCE/RPC CL NDR byte order; PNIO blocks inside remain BE
		IfaceUUID:  UUIDPNIODevice,
		ActivityID: newUUID(),
		SeqNum:     seq,
		OpNum:      op,
		Stub:       encodeReqStubOrder(4096, pnioReq, true),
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
	st, pnioRes, err := decodeResStubOrder(resp.Stub, resp.LittleEnd)
	c.host.Log(core.FrameLog{
		Direction: core.DirRX,
		Peer:      conn.RemoteAddr().String(),
		FC:        opName(op),
		Summary:   fmt.Sprintf(core.Tr("DCE/RPC %s 应答 %s", "DCE/RPC %s reply %s"), opName(op), statusText(st)),
		RawHex:    formatHex(buf[:n]),
		Fields:    DescribeDCERPCFields(buf[:n], st, true),
		IsError:   st != StatusOK,
	})
	if err != nil {
		return st, nil, err
	}
	return st, pnioRes, nil
}

// ConnectAR sends complete ARBlockReq + IOCRBlockReq(Out/In) + AlarmCRBlockReq + ExpectedSubmoduleBlockReq.
func (c *Client) ConnectAR() (map[string]any, error) {
	arUUID := newUUID()
	sessKey := uint16(c.rwSeq.Add(1))
	c.mu.RLock()
	stName := c.cfg.StationName
	host := c.cfg.Host
	c.mu.RUnlock()

	defaultSlots := []SlotConfig{
		{API: 0, Slot: 0, Subslot: 1, Name: "DAP Head"},
		{API: 0, Slot: 1, Subslot: 1, Name: "DI 8x24VDC"},
		{API: 0, Slot: 2, Subslot: 1, Name: "DQ 8x24VDC"},
	}
	expected := []expSubslot{
		{API: 0, Slot: 0, Subslot: 1, ModID: 1, SubID: 1},
		{API: 0, Slot: 1, Subslot: 1, ModID: 2, SubID: 1},
		{API: 0, Slot: 2, Subslot: 1, ModID: 3, SubID: 1},
	}

	var req []byte
	req = append(req, encodeARBlockReq(arUUID, sessKey, stName)...)
	req = append(req, encodeIOCRBlockReq(1, 1, RTFrameIDInput, 40, defaultSlots)...)
	req = append(req, encodeIOCRBlockReq(2, 2, RTFrameIDOutput, 40, defaultSlots)...)
	req = append(req, encodeAlarmCRBlockReq(1)...)
	req = append(req, encodeExpectedSubmoduleBlockReq(expected)...)

	st, res, err := c.callRPC(OpConnect, req)
	if err != nil {
		return nil, err
	}
	if st != StatusOK {
		return nil, fmt.Errorf(core.Tr("Connect 失败: %s", "Connect failed: %s"), statusText(st))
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
	needSwitchRT := devRTPort > 0 && int(devRTPort) != c.cfg.RTPort
	stopCh := c.stopCh
	c.mu.Unlock()

	if needSwitchRT {
		if rtAddr, rerr := net.ResolveUDPAddr("udp", net.JoinHostPort(host, strconv.Itoa(int(devRTPort)))); rerr == nil {
			if rc, derr := net.DialUDP("udp", nil, rtAddr); derr == nil {
				c.mu.Lock()
				oldRT := c.rtConn
				c.rtConn = rc
				c.rtRemote = rtAddr
				c.cfg.RTPort = int(devRTPort)
				running := c.running
				c.mu.Unlock()
				if oldRT != nil {
					_ = oldRT.Close()
				}
				if running {
					c.wg.Add(1)
					go c.rtReadLoop(rc, stopCh)
				}
			}
		}
	}
	c.host.Emit("pnio:client_status", c.Status())
	return map[string]any{"status": statusText(st), "arUuid": formatUUID(arUUID), "rtPort": devRTPort}, nil
}

func (c *Client) ControlPrmEnd() (map[string]any, error) {
	c.mu.RLock()
	if !c.hasAR {
		c.mu.RUnlock()
		return nil, errors.New(core.Tr("请先执行 AR Connect", "Run AR Connect first"))
	}
	arUUID, sessKey := c.arUUID, c.sessKey
	c.mu.RUnlock()
	st, _, err := c.callRPC(OpControl, encodeControlBlock(BlkControlPrmEndReq, arUUID, sessKey, 0x0001))
	if err != nil {
		return nil, err
	}
	if st != StatusOK {
		return nil, fmt.Errorf(core.Tr("Control PrmEnd 失败: %s", "Control PrmEnd failed: %s"), statusText(st))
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
		return map[string]any{"status": core.Tr("无活动 AR", "No active AR")}, nil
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
			return nil, errors.New(core.Tr("显式 Read 需要先执行 AR Connect（或勾选 ReadImplicit）", "Explicit Read requires AR Connect first (or check ReadImplicit)"))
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
		return nil, errors.New(core.Tr("解析 IODReadResHeader 失败", "Failed to parse IODReadResHeader"))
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
		return nil, errors.New(core.Tr("Write 需要先执行 AR Connect", "Write requires AR Connect first"))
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

// RTExchange exchanges a standard RT_CLASS_UDP frame ([FrameID(2B)][C_SDU][Cycle(2B)][DataStatus(1B)][TransferStatus(1B)]).
func (c *Client) RTExchange(api uint32, slot, sub uint16, outputHex string) (map[string]any, error) {
	c.mu.RLock()
	conn := c.rtConn
	timeout := time.Duration(c.cfg.RequestTimeoutMs) * time.Millisecond
	c.mu.RUnlock()
	if conn == nil {
		return nil, errors.New(core.Tr("PROFINET-IO RT_CLASS_UDP 通道未启动", "PROFINET-IO RT_CLASS_UDP channel is not started"))
	}
	outData, err := parseHexBytes(outputHex)
	if err != nil {
		return nil, err
	}
	// Drain stale buffered response
	select {
	case <-c.rtRespCh:
	default:
	}

	var csdu []byte
	if len(outData) > 0 {
		csdu = packSlotCSDU(outData, 0x80)
	}
	req := RTUDPFrame{
		FrameID:        RTFrameIDOutput,
		CSDU:           csdu,
		CycleCounter:   uint16(c.rtCycle.Add(1)),
		DataStatus:     DataStatusGood,
		TransferStatus: 0x00,
	}
	raw := encodeRTUDPFrame(req)
	if _, err := conn.Write(raw); err != nil {
		return nil, err
	}
	c.host.Log(core.FrameLog{
		Direction: core.DirTX,
		Peer:      conn.RemoteAddr().String(),
		FC:        "RT-IO",
		Summary:   fmt.Sprintf("RT_CLASS_UDP 0x%04X Cycle=%d CSDU=%dB DS=0x%02X", req.FrameID, req.CycleCounter, len(req.CSDU), req.DataStatus),
		RawHex:    formatHex(raw),
		Fields:    DescribeRTUDPFields(req),
	})

	select {
	case resp := <-c.rtRespCh:
		return map[string]any{
			"frameId":        fmt.Sprintf("0x%04X", resp.FrameID),
			"cycle":          resp.CycleCounter,
			"dataStatus":     fmt.Sprintf("0x%02X (%s)", resp.DataStatus, dataStatusText(resp.DataStatus)),
			"transferStatus": fmt.Sprintf("0x%02X", resp.TransferStatus),
			"csduHex":        formatHex(resp.CSDU),
		}, nil
	case <-time.After(timeout):
		return nil, errors.New(core.Tr("RT_CLASS_UDP 交换超时", "RT_CLASS_UDP exchange timed out"))
	}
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
				if task.Mode == "rt" {
					res, rerr := c.RTExchange(0, task.Slot, task.Subslot, "")
					err = rerr
					if err == nil {
						val = fmt.Sprintf("cyc=%v DS=%v CSDU=[%v]", res["cycle"], res["dataStatus"], res["csduHex"])
					}
				} else {
					res, rerr := c.ReadRecord(0, task.Slot, task.Subslot, task.Index, task.Mode != "read")
					err = rerr
					if err == nil {
						val = fmt.Sprintf("%v | %v", res["status"], res["hex"])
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
				c.host.Emit("pnio:polls", c.ListPolls())
			}
		}
	}
}
