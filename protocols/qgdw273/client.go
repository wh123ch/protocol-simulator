package qgdw273

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

// ClientConfig configures a Q/GDW 273-2009 master TCP client.
type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Transport           string `json:"transport"` // Always "tcp"
	DefaultDevAddr      byte   `json:"defaultDevAddr"`
	DefaultCPU          byte   `json:"defaultCpu"`
	DefaultSettingGroup byte   `json:"defaultSettingGroup"`
	T0                  int    `json:"t0"`
	T1                  int    `json:"t1"`
	T2                  int    `json:"t2"`
	T3                  int    `json:"t3"`
	K                   int    `json:"k"`
	W                   int    `json:"w"`
	AutoStartDT         bool   `json:"autoStartDt"`
	AutoGI              bool   `json:"autoGi"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		Transport:           "tcp",
		DefaultDevAddr:      1,
		DefaultCPU:          0,
		DefaultSettingGroup: 31, // Table A.3: 31 = current active group
		T0:                  10,
		T1:                  15,
		T2:                  10,
		T3:                  20,
		K:                   12,
		W:                   8,
		AutoStartDT:         true,
		AutoGI:              false,
		AutoReconnect:       true,
		ReconnectIntervalMs: 3000,
	}
}

func (c *ClientConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "127.0.0.1"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	c.Transport = "tcp"
	if c.T0 < 1 {
		c.T0 = 10
	}
	if c.T1 < 1 {
		c.T1 = 15
	}
	if c.T2 < 1 {
		c.T2 = 10
	}
	if c.T2 >= c.T1 && c.T1 > 1 {
		c.T2 = c.T1 - 1
	}
	if c.T3 < 1 {
		c.T3 = 20
	}
	if c.K < 1 || c.K > 32767 {
		c.K = 12
	}
	if c.W < 1 || c.W > c.K {
		c.W = 8
		if c.W > c.K {
			c.W = c.K
		}
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
}

type ClientStatus struct {
	State      string `json:"state"` // stopped | connected | active | reconnecting | disconnected
	Connected  bool   `json:"connected"`
	DataActive bool   `json:"dataActive"`
	RemoteAddr string `json:"remoteAddr"`
	SendSeq    int    `json:"sendSeq"`
	RecvSeq    int    `json:"recvSeq"`
	LastError  string `json:"lastError"`
	TotalTx    uint64 `json:"totalTx"`
	TotalRx    uint64 `json:"totalRx"`
	TotalEv    uint64 `json:"totalEv"`
	TotalErr   uint64 `json:"totalErr"`
}

type ClientPoint struct {
	Key       string `json:"key"`
	DevAddr   byte   `json:"devAddr"`
	FUN       byte   `json:"fun"`
	INF       byte   `json:"inf"`
	DPI       byte   `json:"dpi"`
	DPIText   string `json:"dpiText"`
	UpdatedAt string `json:"updatedAt"`
}

type ClientEvent struct {
	Time    string `json:"time"`
	Type    string `json:"type"`
	DevAddr byte   `json:"devAddr"`
	COT     string `json:"cot"`
	Summary string `json:"summary"`
}

type ClientGroupTitle struct {
	DevAddr byte   `json:"devAddr"`
	Group   byte   `json:"group"`
	Title   string `json:"title"`
}

type ClientGenericRow struct {
	DevAddr  byte   `json:"devAddr"`
	Group    byte   `json:"group"`
	Entry    byte   `json:"entry"`
	KOD      string `json:"kod"`
	DataType string `json:"dataType"`
	Value    string `json:"value"`
}

type ClientFileRow struct {
	Category     string `json:"category"` // disturbance | general
	FileName     string `json:"fileName"`
	Time         string `json:"time"`
	FileSize     uint32 `json:"fileSize"`
	DeviceFileNo uint32 `json:"deviceFileNo,omitempty"`
	FaultSummary string `json:"faultSummary,omitempty"`
}

type ClientDownloadInfo struct {
	Category   string   `json:"category"`
	FileName   string   `json:"fileName"`
	StartPos   uint32   `json:"startPos"`
	TotalBytes int      `json:"totalBytes"`
	Parts      []string `json:"parts,omitempty"`
	Preview    string   `json:"preview"`
	SavedPath  string   `json:"savedPath,omitempty"`
	Done       bool     `json:"done"`
}

type ClientHistoryRow struct {
	DevAddr    byte   `json:"devAddr"`
	FaultType  byte   `json:"faultType"`
	FUN        byte   `json:"fun"`
	INF        byte   `json:"inf"`
	DPI        byte   `json:"dpi"`
	RETMs      uint16 `json:"retMs"`
	FAN        uint16 `json:"fan"`
	FaultTime  string `json:"faultTime"`
	RecvTime   string `json:"recvTime"`
	FaultQties string `json:"faultQties"`
}

type fileAsm struct {
	category string
	name     string
	startPos uint32
	buf      []byte
	done     bool
}

// Client implements a Q/GDW 273-2009 Appendix A master TCP client.
type Client struct {
	host core.Host

	mu          sync.RWMutex
	cfg         ClientConfig
	running     bool
	conn        net.Conn
	peer        string
	state       string
	dataActive  bool
	lastError   string
	vs          uint16
	vr          uint16
	unackedRx   int
	lastRx      time.Time
	lastAck     time.Time
	riiSeq      atomic.Uint32
	stopCh      chan struct{}
	reconnectCh chan bool
	sendMu      sync.Mutex
	wg          sync.WaitGroup

	totalTx  atomic.Uint64
	totalRx  atomic.Uint64
	totalEv  atomic.Uint64
	totalErr atomic.Uint64

	points       map[string]ClientPoint
	events       []ClientEvent
	groups       []ClientGroupTitle
	genericRows  []ClientGenericRow
	distFiles    []ClientFileRow
	genFiles     []ClientFileRow
	historyRows  []ClientHistoryRow
	activeAsm    *fileAsm
	lastDownload *ClientDownloadInfo
	saveDir      string

	waitMu  sync.Mutex
	waiters []chan APDU
}

func NewClient(host core.Host) *Client {
	return &Client{
		host:   host,
		cfg:    DefaultClientConfig(),
		state:  core.ConnStateStopped,
		points: make(map[string]ClientPoint),
	}
}

func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return errors.New("QGDW273 客户端已在运行")
	}
	c.cfg = cfg
	c.running = true
	c.stopCh = make(chan struct{})
	c.reconnectCh = make(chan bool, 1)
	c.lastError = ""
	c.state = core.ConnStateDisconnected
	c.dataActive = false
	c.mu.Unlock()

	if err := c.connectOnce(false); err != nil {
		c.mu.Lock()
		c.lastError = err.Error()
		c.state = core.ConnStateDisconnected
		c.mu.Unlock()
		c.logSys("ERROR", fmt.Sprintf("连接 %s:%d 失败: %v", cfg.Host, cfg.Port, err), true)
		c.mu.Lock()
		c.running = false
		stopCh := c.stopCh
		c.stopCh = nil
		c.mu.Unlock()
		if stopCh != nil {
			close(stopCh)
		}
		c.emitSnapshot()
		return err
	}

	c.mu.RLock()
	stopCh := c.stopCh
	c.mu.RUnlock()
	c.wg.Add(1)
	go c.supervisorLoop(stopCh)
	c.emitSnapshot()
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
	c.stopCh = nil
	conn := c.conn
	c.conn = nil
	c.dataActive = false
	c.state = core.ConnStateStopped
	c.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if conn != nil {
		_ = conn.Close()
	}
	c.wg.Wait()
	c.logSys("STOP", "QGDW273 主站客户端已停止", false)
	c.emitSnapshot()
	return nil
}

func (c *Client) Reconnect() error {
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return errors.New("客户端未启动")
	}
	conn := c.conn
	c.conn = nil
	c.dataActive = false
	c.state = core.ConnStateReconnecting
	c.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
	err := c.connectOnce(true)
	if err != nil {
		c.mu.Lock()
		c.lastError = err.Error()
		c.state = core.ConnStateReconnecting
		c.mu.Unlock()
		c.logSys("RECONNECT", fmt.Sprintf("手动重连失败: %v", err), true)
		c.emitSnapshot()
		return err
	}
	c.emitSnapshot()
	return nil
}

func (c *Client) connectOnce(isReconnect bool) error {
	c.mu.RLock()
	cfg := c.cfg
	c.mu.RUnlock()
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	conn, err := net.DialTimeout("tcp", addr, time.Duration(cfg.T0)*time.Second)
	if err != nil {
		return err
	}
	peer := conn.RemoteAddr().String()
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		_ = conn.Close()
		return errors.New("客户端已停止")
	}
	c.conn = conn
	c.peer = peer
	c.vs, c.vr, c.unackedRx = 0, 0, 0
	c.dataActive = false
	c.lastRx = time.Now()
	c.lastAck = time.Now()
	c.lastError = ""
	c.state = core.ConnStateConnected
	stopCh := c.stopCh
	c.wg.Add(1)
	c.mu.Unlock()

	if isReconnect {
		c.logSys("RECONNECT", fmt.Sprintf("已重新连接到 QGDW273 子站 %s", peer), false)
	} else {
		c.logSys("CONNECT", fmt.Sprintf("已连接到 QGDW273 子站 %s", peer), false)
	}
	go c.readLoop(conn, peer, stopCh)

	if cfg.AutoStartDT {
		if err := c.StartDT(); err != nil {
			c.logSys("ERROR", "自动 STARTDT 失败: "+err.Error(), true)
		} else if cfg.AutoGI {
			_ = c.GeneralInterrogation(cfg.DefaultDevAddr, 1)
		}
	}
	return nil
}

func (c *Client) supervisorLoop(stopCh <-chan struct{}) {
	defer c.wg.Done()
	tk := time.NewTicker(250 * time.Millisecond)
	defer tk.Stop()
	var lastTry time.Time
	for {
		select {
		case <-stopCh:
			return
		case <-tk.C:
			c.mu.RLock()
			conn := c.conn
			auto := c.cfg.AutoReconnect
			interval := time.Duration(c.cfg.ReconnectIntervalMs) * time.Millisecond
			t2 := time.Duration(c.cfg.T2) * time.Second
			t3 := time.Duration(c.cfg.T3) * time.Second
			lastRx := c.lastRx
			lastAck := c.lastAck
			unacked := c.unackedRx
			vr := c.vr
			c.mu.RUnlock()

			if conn == nil {
				if auto && time.Since(lastTry) >= interval {
					lastTry = time.Now()
					c.mu.Lock()
					if c.running && c.conn == nil {
						c.state = core.ConnStateReconnecting
					}
					c.mu.Unlock()
					if err := c.connectOnce(true); err != nil {
						c.mu.Lock()
						c.lastError = err.Error()
						c.mu.Unlock()
						c.emitSnapshot()
					}
				}
				continue
			}
			now := time.Now()
			if unacked > 0 && now.Sub(lastAck) >= t2 {
				c.mu.Lock()
				c.unackedRx = 0
				c.lastAck = now
				vr = c.vr
				c.mu.Unlock()
				_ = c.sendRaw(EncodeSFrame(vr), "S-ACK", fmt.Sprintf("S 帧延时确认 N(R)=%d", vr), false)
			}
			if now.Sub(lastRx) >= t3 {
				c.mu.Lock()
				c.lastRx = now
				c.mu.Unlock()
				_ = c.sendRaw(EncodeUFrame(UTestFRAct), "U-TESTFR", "TESTFR act (空闲心跳)", false)
			}
		}
	}
}

func (c *Client) readLoop(conn net.Conn, peer string, stopCh <-chan struct{}) {
	defer c.wg.Done()
	for {
		raw, err := ReadAPDU(conn)
		if err != nil {
			c.mu.Lock()
			wasCurrent := c.conn == conn
			if wasCurrent {
				c.conn = nil
				c.dataActive = false
				if c.running {
					c.lastError = err.Error()
					if c.cfg.AutoReconnect {
						c.state = core.ConnStateReconnecting
					} else {
						c.state = core.ConnStateDisconnected
					}
				}
			}
			running := c.running
			c.mu.Unlock()
			_ = conn.Close()
			if wasCurrent && running {
				if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
					c.logSys("DISCONNECT", fmt.Sprintf("与子站 %s 的连接已断开", peer), true)
				} else {
					c.logSys("DISCONNECT", fmt.Sprintf("与子站 %s 的连接断开: %v", peer, err), true)
				}
				c.emitSnapshot()
			}
			return
		}
		c.totalRx.Add(1)
		c.mu.Lock()
		c.lastRx = time.Now()
		c.mu.Unlock()

		apdu, err := DecodeAPDU(raw)
		if err != nil {
			c.totalErr.Add(1)
			c.logFrame(core.DirRX, peer, "BAD", err.Error(), raw, true)
			continue
		}
		c.handleAPDU(peer, apdu)
		c.notifyWaiters(apdu)
	}
}

func (c *Client) handleAPDU(peer string, apdu APDU) {
	switch apdu.Kind {
	case FrameU:
		c.logFrame(core.DirRX, peer, "U", UCtrlLabel(apdu.UCtl), apdu.Raw, false)
		switch apdu.UCtl {
		case UStartDTCon:
			c.mu.Lock()
			c.dataActive = true
			c.state = "active"
			c.mu.Unlock()
			c.emitSnapshot()
		case UStopDTCon:
			c.mu.Lock()
			c.dataActive = false
			if c.conn != nil {
				c.state = core.ConnStateConnected
			}
			c.mu.Unlock()
			c.emitSnapshot()
		case UTestFRAct:
			_ = c.sendRaw(EncodeUFrame(UTestFRCon), "U", UCtrlLabel(UTestFRCon), false)
		}
	case FrameS:
		c.logFrame(core.DirRX, peer, "S", fmt.Sprintf("S 帧确认 N(R)=%d", apdu.NR), apdu.Raw, false)
	case FrameI:
		typ := asduTypeOf(apdu.ASDU)
		isErr := len(apdu.ASDU) >= 3 && (apdu.ASDU[2] == COTGenWriteNeg || apdu.ASDU[2] == COTGenNoData)
		c.logFrame(core.DirRX, peer, fmt.Sprintf("ASDU%d", typ), asduSummary(apdu.ASDU), apdu.Raw, isErr)
		c.mu.Lock()
		c.vr = (apdu.NS + 1) & 0x7FFF
		c.unackedRx++
		needS := c.unackedRx >= c.cfg.W
		vr := c.vr
		if needS {
			c.unackedRx = 0
			c.lastAck = time.Now()
		}
		c.mu.Unlock()
		if needS {
			_ = c.sendRaw(EncodeSFrame(vr), "S-ACK", fmt.Sprintf("S 帧确认 N(R)=%d", vr), false)
		}
		c.handleASDU(apdu.ASDU)
	}
}

func (c *Client) handleASDU(asdu []byte) {
	if len(asdu) < 5 {
		return
	}
	typ, cot := asdu[0], asdu[2]
	addr := DecodeASDUAddr(asdu[3], asdu[4])
	nowStr := time.Now().Format("15:04:05.000")

	switch typ {
	case TypASDU1:
		if len(asdu) >= 23 {
			fun, inf, dpi := asdu[5], asdu[6], asdu[7]
			c.upsertPoint(addr.DevAddr, fun, inf, dpi, nowStr)
			c.appendEvent(ClientEvent{Time: nowStr, Type: "ASDU1", DevAddr: addr.DevAddr, COT: COTLabel(cot), Summary: fmt.Sprintf("FUN=%d INF=%d DPI=%s 发生=%s", fun, inf, DPILabel(dpi), formatCP56(asdu[8:15]))})
		}
	case TypASDU2:
		if len(asdu) >= 27 {
			fun, inf, dpi := asdu[5], asdu[6], asdu[7]
			ret := binary.LittleEndian.Uint16(asdu[8:10])
			fan := binary.LittleEndian.Uint16(asdu[10:12])
			c.appendEvent(ClientEvent{Time: nowStr, Type: "ASDU2", DevAddr: addr.DevAddr, COT: COTLabel(cot), Summary: fmt.Sprintf("保护动作 FUN=%d INF=%d %s RET=%dms FAN=%d", fun, inf, DPILabel(dpi), ret, fan)})
		}
	case TypASDU4:
		if len(asdu) >= 23 {
			c.appendEvent(ClientEvent{Time: nowStr, Type: "ASDU4", DevAddr: addr.DevAddr, COT: COTLabel(cot), Summary: asduSummary(asdu)})
		}
	case TypASDU42:
		cnt := int(asdu[1] & 0x7F)
		pos := 5
		for i := 0; i < cnt && pos+3 <= len(asdu)-1; i++ {
			c.upsertPoint(addr.DevAddr, asdu[pos], asdu[pos+1], asdu[pos+2], nowStr)
			pos += 3
		}
	case TypASDU10:
		_, _, _, items, err := parseASDU10Items(asdu)
		if err != nil {
			return
		}
		inf := safeByte(asdu, 6)
		c.mu.Lock()
		if inf == INFReadGroupDirs && cot == COTGenRead {
			c.groups = nil
			for _, it := range items {
				c.groups = append(c.groups, ClientGroupTitle{
					DevAddr: addr.DevAddr,
					Group:   it.Group,
					Title:   fmt.Sprintf("%v", it.Value),
				})
			}
		} else if cot == COTGenRead || cot == COTSpontaneous || cot == COTGenNoData {
			for _, it := range items {
				c.genericRows = append(c.genericRows, ClientGenericRow{
					DevAddr:  addr.DevAddr,
					Group:    it.Group,
					Entry:    it.Entry,
					KOD:      KODLabel(it.KOD),
					DataType: DataTypeLabel(it.DataType),
					Value:    fmt.Sprintf("%v", it.Value),
				})
			}
			if len(c.genericRows) > 200 {
				c.genericRows = c.genericRows[len(c.genericRows)-200:]
			}
		}
		c.mu.Unlock()
		if cot == COTSpontaneous || cot == COTTestMode || cot == COTGenWriteNeg || cot == COTGenNoData {
			c.appendEvent(ClientEvent{Time: nowStr, Type: "ASDU10", DevAddr: addr.DevAddr, COT: COTLabel(cot), Summary: fmt.Sprintf("INF=0x%02X 项数=%d", inf, len(items))})
		}
	case TypASDU11:
		if len(asdu) >= 11 {
			c.appendEvent(ClientEvent{Time: nowStr, Type: "ASDU11", DevAddr: addr.DevAddr, COT: COTLabel(cot), Summary: fmt.Sprintf("单条目目录 GIN(%d,%d) 描述元素=%d", asdu[8], asdu[9], asdu[10]&0x3F)})
		}
	case TypASDU12:
		if len(asdu) >= 230 {
			c.appendEvent(ClientEvent{Time: nowStr, Type: "ASDU12", DevAddr: addr.DevAddr, COT: COTLabel(cot), Summary: fmt.Sprintf("简要录波 %s %s %s 间隔=%s", getFixedStr(asdu[119:183]), FPTLabel(asdu[7]), JPTLabel(asdu[8]), getFixedStr(asdu[183:223]))})
		}
	case TypASDU16:
		if len(asdu) >= 25 {
			cnt := int(binary.LittleEndian.Uint16(asdu[9:11]))
			pos := 25
			c.mu.Lock()
			for i := 0; i < cnt && pos+distFileEntrySize <= len(asdu); i++ {
				rec := asdu[pos : pos+distFileEntrySize]
				pos += distFileEntrySize
				c.distFiles = append(c.distFiles, ClientFileRow{
					Category:     "disturbance",
					FileName:     getFixedStr(rec[0:64]),
					Time:         formatCP56(rec[64:71]),
					FileSize:     binary.LittleEndian.Uint32(rec[71:75]),
					DeviceFileNo: binary.LittleEndian.Uint32(rec[75:79]),
					FaultSummary: getFixedStr(rec[79:129]),
				})
			}
			c.mu.Unlock()
		}
	case TypASDU102:
		if len(asdu) >= 25 {
			cnt := int(binary.LittleEndian.Uint16(asdu[9:11]))
			pos := 25
			c.mu.Lock()
			for i := 0; i < cnt && pos+genFileEntrySize <= len(asdu); i++ {
				rec := asdu[pos : pos+genFileEntrySize]
				pos += genFileEntrySize
				c.genFiles = append(c.genFiles, ClientFileRow{
					Category: "general",
					FileName: getFixedStr(rec[0:100]),
					Time:     formatCP56(rec[100:107]),
					FileSize: binary.LittleEndian.Uint32(rec[107:111]),
				})
			}
			c.mu.Unlock()
		}
	case TypASDU14:
		c.handleFileChunk("disturbance", asdu)
	case TypASDU104:
		c.handleFileChunk("general", asdu)
	case TypASDU18:
		if len(asdu) >= 23 {
			cnt := int(asdu[22])
			pos := 23
			c.mu.Lock()
			for i := 0; i < cnt && pos+23 <= len(asdu); i++ {
				ft := asdu[pos]
				fun, inf, dpi := asdu[pos+1], asdu[pos+2], asdu[pos+3]
				ret := binary.LittleEndian.Uint16(asdu[pos+4 : pos+6])
				fan := binary.LittleEndian.Uint16(asdu[pos+6 : pos+8])
				tFault := formatCP56(asdu[pos+8 : pos+15])
				tRecv := formatCP56(asdu[pos+15 : pos+22])
				qCnt := int(asdu[pos+22])
				pos += 23
				var qs []string
				for qi := 0; qi < qCnt && pos+6 <= len(asdu); qi++ {
					g, itm, dt, sz, num := asdu[pos], asdu[pos+1], asdu[pos+3], int(asdu[pos+4]), int(asdu[pos+5]&0x7F)
					pos += 6
					if num == 0 {
						num = 1
					}
					n := sz * num
					if pos+n > len(asdu) {
						break
					}
					qs = append(qs, fmt.Sprintf("(%d,%d)=%v", g, itm, decodeGIDValue(dt, byte(sz), asdu[pos:pos+n])))
					pos += n
				}
				c.historyRows = append(c.historyRows, ClientHistoryRow{
					DevAddr: addr.DevAddr, FaultType: ft, FUN: fun, INF: inf, DPI: dpi,
					RETMs: ret, FAN: fan, FaultTime: tFault, RecvTime: tRecv, FaultQties: strings.Join(qs, "; "),
				})
			}
			c.mu.Unlock()
		}
	case TypASDU105:
		if len(asdu) >= 8 {
			n := int(asdu[7])
			var names []string
			pos := 8
			for i := 0; i < n && pos+100 <= len(asdu); i++ {
				names = append(names, getFixedStr(asdu[pos:pos+100]))
				pos += 100
			}
			c.appendEvent(ClientEvent{Time: nowStr, Type: "ASDU105", DevAddr: addr.DevAddr, COT: COTLabel(cot), Summary: fmt.Sprintf("故障归档通知: %s", strings.Join(names, ", "))})
		}
	}
	c.emitSnapshot()
}

func (c *Client) handleFileChunk(cat string, asdu []byte) {
	if len(asdu) < 13 {
		return
	}
	endFlag := asdu[8]
	startPos := binary.LittleEndian.Uint32(asdu[9:13])
	chunk := asdu[13:]

	c.mu.Lock()
	if c.activeAsm == nil || c.activeAsm.category != cat {
		c.activeAsm = &fileAsm{category: cat, startPos: startPos}
	}
	c.activeAsm.buf = append(c.activeAsm.buf, chunk...)
	if endFlag != 0 {
		c.mu.Unlock()
		return
	}
	asm := c.activeAsm
	asm.done = true
	c.activeAsm = nil
	saveDir := c.saveDir
	c.mu.Unlock()

	info := &ClientDownloadInfo{
		Category:   cat,
		StartPos:   asm.startPos,
		TotalBytes: len(asm.buf),
		Done:       true,
	}
	if asm.startPos == 0 {
		if cat == "disturbance" {
			if name, _, parts, err := UnpackDisturbanceBundle(asm.buf); err == nil {
				info.FileName = name
				var preview []string
				for _, p := range parts {
					info.Parts = append(info.Parts, fmt.Sprintf("%s (%dB)", p.Ext, len(p.Data)))
					if saveDir != "" {
						_ = os.MkdirAll(saveDir, 0o755)
						if dst, e := resolveSafePath(saveDir, name+p.Ext); e == nil {
							_ = os.WriteFile(dst, p.Data, 0o644)
							info.SavedPath = saveDir
						}
					}
					if len(preview) == 0 && (p.Ext == ".cfg" || p.Ext == ".hdr" || p.Ext == ".rpt") {
						s := string(p.Data)
						if len(s) > 400 {
							s = s[:400]
						}
						preview = append(preview, s)
					}
				}
				info.Preview = strings.Join(preview, "\n")
			} else {
				info.Preview = "解包失败: " + err.Error()
			}
		} else {
			if name, _, content, err := UnpackGeneralFileBundle(asm.buf); err == nil {
				info.FileName = name
				if saveDir != "" {
					_ = os.MkdirAll(saveDir, 0o755)
					if dst, e := resolveSafePath(saveDir, filepath.Base(name)); e == nil {
						if os.WriteFile(dst, content, 0o644) == nil {
							info.SavedPath = dst
						}
					}
				}
				s := string(content)
				if len(s) > 600 {
					s = s[:600]
				}
				info.Preview = s
			} else {
				info.Preview = "解包失败: " + err.Error()
			}
		}
	} else {
		info.Preview = fmt.Sprintf("断点续传分片 (StartPos=%d, 收到 %d 字节)", asm.startPos, len(asm.buf))
	}
	c.mu.Lock()
	c.lastDownload = info
	c.mu.Unlock()
}

func (c *Client) upsertPoint(dev, fun, inf, dpi byte, ts string) {
	k := fmt.Sprintf("%d:%d:%d", dev, fun, inf)
	c.mu.Lock()
	c.points[k] = ClientPoint{Key: k, DevAddr: dev, FUN: fun, INF: inf, DPI: dpi, DPIText: DPILabel(dpi), UpdatedAt: ts}
	c.mu.Unlock()
}

func (c *Client) appendEvent(ev ClientEvent) {
	c.totalEv.Add(1)
	c.mu.Lock()
	c.events = append([]ClientEvent{ev}, c.events...)
	if len(c.events) > 150 {
		c.events = c.events[:150]
	}
	c.mu.Unlock()
}

func (c *Client) addWaiter() (chan APDU, func()) {
	ch := make(chan APDU, 32)
	c.waitMu.Lock()
	c.waiters = append(c.waiters, ch)
	c.waitMu.Unlock()
	return ch, func() {
		c.waitMu.Lock()
		for i, w := range c.waiters {
			if w == ch {
				c.waiters = append(c.waiters[:i], c.waiters[i+1:]...)
				break
			}
		}
		c.waitMu.Unlock()
	}
}

func (c *Client) notifyWaiters(apdu APDU) {
	c.waitMu.Lock()
	for _, w := range c.waiters {
		select {
		case w <- apdu:
		default:
		}
	}
	c.waitMu.Unlock()
}

func (c *Client) sendRaw(raw []byte, fc, summary string, isErr bool) error {
	c.sendMu.Lock()
	defer c.sendMu.Unlock()
	c.mu.RLock()
	conn := c.conn
	peer := c.peer
	c.mu.RUnlock()
	if conn == nil {
		return errors.New("未连接到 QGDW273 子站")
	}
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(raw); err != nil {
		c.totalErr.Add(1)
		return err
	}
	c.totalTx.Add(1)
	c.logFrame(core.DirTX, peer, fc, summary, raw, isErr)
	return nil
}

func (c *Client) sendIFrame(asdu []byte) error {
	c.mu.Lock()
	if c.conn == nil {
		c.mu.Unlock()
		return errors.New("未连接到 QGDW273 子站")
	}
	ns, nr := c.vs, c.vr
	c.vs = (c.vs + 1) & 0x7FFF
	c.unackedRx = 0
	c.lastAck = time.Now()
	c.mu.Unlock()
	raw, err := EncodeIFrame(ns, nr, asdu)
	if err != nil {
		return err
	}
	return c.sendRaw(raw, fmt.Sprintf("ASDU%d", asduTypeOf(asdu)), asduSummary(asdu), false)
}

func (c *Client) waitFor(ch <-chan APDU, timeout time.Duration, pred func(APDU) bool) (APDU, error) {
	tm := time.NewTimer(timeout)
	defer tm.Stop()
	for {
		select {
		case a := <-ch:
			if pred(a) {
				return a, nil
			}
		case <-tm.C:
			return APDU{}, errors.New("等待子站应答超时")
		}
	}
}

func (c *Client) StartDT() error {
	ch, done := c.addWaiter()
	defer done()
	if err := c.sendRaw(EncodeUFrame(UStartDTAct), "U", UCtrlLabel(UStartDTAct), false); err != nil {
		return err
	}
	_, err := c.waitFor(ch, 5*time.Second, func(a APDU) bool { return a.Kind == FrameU && a.UCtl == UStartDTCon })
	return err
}

func (c *Client) StopDT() error {
	ch, done := c.addWaiter()
	defer done()
	if err := c.sendRaw(EncodeUFrame(UStopDTAct), "U", UCtrlLabel(UStopDTAct), false); err != nil {
		return err
	}
	_, err := c.waitFor(ch, 5*time.Second, func(a APDU) bool { return a.Kind == FrameU && a.UCtl == UStopDTCon })
	return err
}

func (c *Client) TestFR() error {
	ch, done := c.addWaiter()
	defer done()
	if err := c.sendRaw(EncodeUFrame(UTestFRAct), "U", UCtrlLabel(UTestFRAct), false); err != nil {
		return err
	}
	_, err := c.waitFor(ch, 5*time.Second, func(a APDU) bool { return a.Kind == FrameU && a.UCtl == UTestFRCon })
	return err
}

func (c *Client) TimeSync(t time.Time) error {
	if t.IsZero() {
		t = time.Now()
	}
	ch, done := c.addWaiter()
	defer done()
	if err := c.sendIFrame(BuildASDU6(t)); err != nil {
		return err
	}
	_, err := c.waitFor(ch, 3*time.Second, func(a APDU) bool { return a.Kind == FrameS })
	return err
}

func (c *Client) GeneralInterrogation(devAddr, scn byte) error {
	ch, done := c.addWaiter()
	defer done()
	if err := c.sendIFrame(BuildASDU7(devAddr, scn)); err != nil {
		return err
	}
	resp, err := c.waitFor(ch, 5*time.Second, func(a APDU) bool {
		if a.Kind != FrameI {
			return false
		}
		t, cot := asduTypeOf(a.ASDU), safeByte(a.ASDU, 2)
		return t == TypASDU8 || (t == TypASDU10 && (cot == COTGenNoData || cot == COTGenWriteNeg))
	})
	if err != nil {
		return err
	}
	if asduTypeOf(resp.ASDU) == TypASDU10 {
		return fmt.Errorf("总召唤被拒绝或无数据: COT=%s", COTLabel(safeByte(resp.ASDU, 2)))
	}
	return nil
}

func (c *Client) ReadGeneric(devAddr, inf, group, entry, kod byte) error {
	rii := byte(c.riiSeq.Add(1))
	c.mu.Lock()
	if inf == INFReadGroupAll || inf == INFReadEntryOne {
		c.genericRows = nil
	}
	c.mu.Unlock()
	ch, done := c.addWaiter()
	defer done()
	addr := ASDUAddr{DevAddr: devAddr, CPUNo: c.cfg.DefaultCPU, SettingGroup: c.cfg.DefaultSettingGroup}
	if err := c.sendIFrame(BuildASDU21(addr, COTGenRead, inf, rii, group, entry, kod)); err != nil {
		return err
	}
	_, err := c.waitFor(ch, 5*time.Second, func(a APDU) bool {
		if a.Kind != FrameI || len(a.ASDU) < 9 {
			return false
		}
		t := a.ASDU[0]
		if t == TypASDU11 && inf == INFReadEntryDir {
			return true
		}
		if t == TypASDU10 && a.ASDU[7] == rii {
			return (a.ASDU[8] & 0x80) == 0
		}
		return false
	})
	return err
}

func (c *Client) WriteSetting(devAddr, group, entry byte, valueKind string, fval float64, uval uint32, sval string, twoStep bool) (byte, error) {
	rii := byte(c.riiSeq.Add(1))
	var it GenericItem
	it.Group, it.Entry, it.KOD = group, entry, KODActual
	switch strings.ToLower(valueKind) {
	case "float":
		it.DataType, it.DataSize, it.DataNum, it.GID = DTR3223, 4, 1, encodeF32(float32(fval))
	case "uint", "bitstr":
		it.DataType, it.DataSize, it.DataNum, it.GID = DTUI, 2, 1, encodeUI(uval, 2)
	case "dpi":
		it.DataType, it.DataSize, it.DataNum, it.GID = DTUI, 1, 1, []byte{byte(uval)}
	default:
		b := []byte(sval)
		it.DataType, it.DataSize, it.DataNum, it.GID = DTOs8ASCII, byte(len(b)), 1, b
	}
	addr := ASDUAddr{DevAddr: devAddr, CPUNo: c.cfg.DefaultCPU, SettingGroup: c.cfg.DefaultSettingGroup}
	ch, done := c.addWaiter()
	defer done()
	prep := buildASDU10Frames(addr, COTGenWriteCmd, INFWritePrepare, rii, []GenericItem{it})[0]
	if err := c.sendIFrame(prep); err != nil {
		return 0, err
	}
	resp, err := c.waitFor(ch, 5*time.Second, func(a APDU) bool {
		return a.Kind == FrameI && asduTypeOf(a.ASDU) == TypASDU10 && safeByte(a.ASDU, 6) == INFWritePrepare
	})
	if err != nil {
		return 0, err
	}
	cot := safeByte(resp.ASDU, 2)
	if cot != COTGenWriteCon {
		return cot, fmt.Errorf("预置写被拒绝: COT=%s", COTLabel(cot))
	}
	if !twoStep {
		return cot, nil
	}
	return c.ExecuteWrite(devAddr)
}

func (c *Client) ExecuteWrite(devAddr byte) (byte, error) {
	rii := byte(c.riiSeq.Add(1))
	addr := ASDUAddr{DevAddr: devAddr, CPUNo: c.cfg.DefaultCPU, SettingGroup: c.cfg.DefaultSettingGroup}
	ch, done := c.addWaiter()
	defer done()
	exec := buildASDU10Frames(addr, COTGenWriteCmd, INFWriteExecute, rii, nil)[0]
	if err := c.sendIFrame(exec); err != nil {
		return 0, err
	}
	resp, err := c.waitFor(ch, 5*time.Second, func(a APDU) bool {
		return a.Kind == FrameI && asduTypeOf(a.ASDU) == TypASDU10 && safeByte(a.ASDU, 6) == INFWriteExecute
	})
	if err != nil {
		return 0, err
	}
	cot := safeByte(resp.ASDU, 2)
	if cot != COTGenWriteCmd {
		return cot, fmt.Errorf("执行写被拒绝: COT=%s", COTLabel(cot))
	}
	return cot, nil
}

func (c *Client) ListDistFiles(inf byte, start, end time.Time) error {
	rii := byte(c.riiSeq.Add(1))
	c.mu.Lock()
	c.distFiles = nil
	c.mu.Unlock()
	ch, done := c.addWaiter()
	defer done()
	if err := c.sendIFrame(BuildASDU15(COTFileList, inf, rii, start, end)); err != nil {
		return err
	}
	resp, err := c.waitFor(ch, 5*time.Second, func(a APDU) bool {
		if a.Kind != FrameI {
			return false
		}
		t, cot := asduTypeOf(a.ASDU), safeByte(a.ASDU, 2)
		return (t == TypASDU16 && safeByte(a.ASDU, 8) == 0) || (t == TypASDU10 && (cot == COTGenNoData || cot == COTGenWriteNeg))
	})
	if err != nil {
		return err
	}
	if asduTypeOf(resp.ASDU) == TypASDU10 {
		return fmt.Errorf("查询录波列表被拒绝或无数据: COT=%s", COTLabel(safeByte(resp.ASDU, 2)))
	}
	return nil
}

func (c *Client) DownloadDistFile(inf byte, fileName string, startPos, devFileNo uint32, saveDir string) error {
	rii := byte(c.riiSeq.Add(1))
	c.mu.Lock()
	c.activeAsm = &fileAsm{category: "disturbance", name: fileName, startPos: startPos}
	c.saveDir = saveDir
	c.mu.Unlock()
	ch, done := c.addWaiter()
	defer done()
	if err := c.sendIFrame(BuildASDU13(COTFileData, inf, rii, fileName, startPos, devFileNo)); err != nil {
		return err
	}
	resp, err := c.waitFor(ch, 10*time.Second, func(a APDU) bool {
		if a.Kind != FrameI {
			return false
		}
		t, cot := asduTypeOf(a.ASDU), safeByte(a.ASDU, 2)
		return (t == TypASDU14 && safeByte(a.ASDU, 8) == 0) || (t == TypASDU10 && (cot == COTGenNoData || cot == COTGenWriteNeg))
	})
	if err != nil {
		return err
	}
	if asduTypeOf(resp.ASDU) == TypASDU10 {
		return fmt.Errorf("下载录波文件被拒绝或不存在: COT=%s", COTLabel(safeByte(resp.ASDU, 2)))
	}
	return nil
}

func (c *Client) ListGenFiles(pattern string, start, end time.Time) error {
	rii := byte(c.riiSeq.Add(1))
	c.mu.Lock()
	c.genFiles = nil
	c.mu.Unlock()
	ch, done := c.addWaiter()
	defer done()
	if err := c.sendIFrame(BuildASDU101(COTFileList, rii, start, end, pattern)); err != nil {
		return err
	}
	resp, err := c.waitFor(ch, 5*time.Second, func(a APDU) bool {
		if a.Kind != FrameI {
			return false
		}
		t, cot := asduTypeOf(a.ASDU), safeByte(a.ASDU, 2)
		return (t == TypASDU102 && safeByte(a.ASDU, 8) == 0) || (t == TypASDU10 && (cot == COTGenNoData || cot == COTGenWriteNeg))
	})
	if err != nil {
		return err
	}
	if asduTypeOf(resp.ASDU) == TypASDU10 {
		return fmt.Errorf("查询一般文件列表被拒绝或无数据: COT=%s", COTLabel(safeByte(resp.ASDU, 2)))
	}
	return nil
}

func (c *Client) DownloadGenFile(fileName string, startPos uint32, saveDir string) error {
	rii := byte(c.riiSeq.Add(1))
	c.mu.Lock()
	c.activeAsm = &fileAsm{category: "general", name: fileName, startPos: startPos}
	c.saveDir = saveDir
	c.mu.Unlock()
	ch, done := c.addWaiter()
	defer done()
	if err := c.sendIFrame(BuildASDU103(COTFileData, rii, fileName, startPos)); err != nil {
		return err
	}
	resp, err := c.waitFor(ch, 10*time.Second, func(a APDU) bool {
		if a.Kind != FrameI {
			return false
		}
		t, cot := asduTypeOf(a.ASDU), safeByte(a.ASDU, 2)
		return (t == TypASDU104 && safeByte(a.ASDU, 8) == 0) || (t == TypASDU10 && (cot == COTGenNoData || cot == COTGenWriteNeg))
	})
	if err != nil {
		return err
	}
	if asduTypeOf(resp.ASDU) == TypASDU10 {
		return fmt.Errorf("下载一般文件被拒绝或不存在: COT=%s", COTLabel(safeByte(resp.ASDU, 2)))
	}
	return nil
}

func (c *Client) QueryHistory(devAddr, inf, evType byte, start, end time.Time) error {
	c.mu.Lock()
	c.historyRows = nil
	c.mu.Unlock()
	ch, done := c.addWaiter()
	defer done()
	if err := c.sendIFrame(BuildASDU17(ASDUAddr{DevAddr: devAddr}, COTHistory, inf, evType, start, end)); err != nil {
		return err
	}
	resp, err := c.waitFor(ch, 5*time.Second, func(a APDU) bool {
		if a.Kind != FrameI {
			return false
		}
		t, cot := asduTypeOf(a.ASDU), safeByte(a.ASDU, 2)
		return (t == TypASDU18 && safeByte(a.ASDU, 7) == 0) || (t == TypASDU10 && (cot == COTGenNoData || cot == COTGenWriteNeg))
	})
	if err != nil {
		return err
	}
	if asduTypeOf(resp.ASDU) == TypASDU10 {
		return fmt.Errorf("查询故障历史被拒绝或无数据: COT=%s", COTLabel(safeByte(resp.ASDU, 2)))
	}
	return nil
}

func (c *Client) CancelOp(asduType byte) error {
	if asduType == 0 {
		asduType = TypASDU13
	}
	return c.sendIFrame([]byte{asduType, 0x81, COTCancel, 0x00, 0x00, FUNGlobal, 0x00, 0x00})
}

func (c *Client) SendRawHex(hexStr string) error {
	clean := strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(hexStr), " ", ""), "\n", "")
	clean = strings.TrimPrefix(strings.TrimPrefix(clean, "0x"), "0X")
	raw, err := hex.DecodeString(clean)
	if err != nil {
		return fmt.Errorf("十六进制解析失败: %w", err)
	}
	return c.sendRaw(raw, "RAW", fmt.Sprintf("自定义原始帧 (%d B)", len(raw)), false)
}

func (c *Client) Status() ClientStatus {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return ClientStatus{
		State:      c.state,
		Connected:  c.conn != nil,
		DataActive: c.dataActive,
		RemoteAddr: c.peer,
		SendSeq:    int(c.vs),
		RecvSeq:    int(c.vr),
		LastError:  c.lastError,
		TotalTx:    c.totalTx.Load(),
		TotalRx:    c.totalRx.Load(),
		TotalEv:    c.totalEv.Load(),
		TotalErr:   c.totalErr.Load(),
	}
}

func (c *Client) SnapshotMap() map[string]any {
	c.mu.RLock()
	pts := make([]ClientPoint, 0, len(c.points))
	for _, p := range c.points {
		pts = append(pts, p)
	}
	sort.Slice(pts, func(i, j int) bool { return pts[i].Key < pts[j].Key })
	evs := append([]ClientEvent(nil), c.events...)
	grps := append([]ClientGroupTitle(nil), c.groups...)
	grows := append([]ClientGenericRow(nil), c.genericRows...)
	df := append([]ClientFileRow(nil), c.distFiles...)
	gf := append([]ClientFileRow(nil), c.genFiles...)
	hr := append([]ClientHistoryRow(nil), c.historyRows...)
	ld := c.lastDownload
	cfg := c.cfg
	c.mu.RUnlock()
	return map[string]any{
		"status":       c.Status(),
		"config":       cfg,
		"points":       pts,
		"events":       evs,
		"groups":       grps,
		"genericRows":  grows,
		"distFiles":    df,
		"genFiles":     gf,
		"history":      hr,
		"lastDownload": ld,
	}
}

func (c *Client) emitSnapshot() {
	if c.host != nil {
		c.host.Emit("qgdw273:client", c.SnapshotMap())
	}
}

func (c *Client) logSys(fc, summary string, isErr bool) {
	if c.host == nil {
		return
	}
	c.mu.RLock()
	peer := c.peer
	if peer == "" {
		peer = fmt.Sprintf("%s:%d", c.cfg.Host, c.cfg.Port)
	}
	c.mu.RUnlock()
	c.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		IsError:   isErr,
	})
}

func (c *Client) logFrame(dir core.Direction, peer, fc, summary string, raw []byte, isErr bool) {
	if c.host == nil {
		return
	}
	c.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		RawHex:    strings.ToUpper(hex.EncodeToString(raw)),
		Fields:    DescribeAPDUFields(raw),
		IsError:   isErr,
	})
}
