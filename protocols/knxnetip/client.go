package knxnetip

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"protosim/core"
)

type TelegramRecord struct {
	Time   string `json:"time"`
	Code   string `json:"code"`
	Action string `json:"action"`
	Src    string `json:"src"`
	Dst    string `json:"dst"`
	Hex    string `json:"hex"`
}

type Client struct {
	host core.Host

	mu         sync.RWMutex
	cfg        ClientConfig
	conn       *net.UDPConn
	target     *net.UDPAddr
	channelID  uint8
	tunnelAddr uint16
	txSeq      uint8
	connected  bool
	pending    map[uint16]chan []byte
	pendingAck map[uint8]chan uint8
	pendingGA  map[uint16]chan CEMILData
	telegrams  []TelegramRecord
	stopCh     chan struct{}
	wg         sync.WaitGroup
}

func NewClient(host core.Host) *Client {
	return &Client{
		host:       host,
		cfg:        DefaultClientConfig(),
		pending:    make(map[uint16]chan []byte),
		pendingAck: make(map[uint8]chan uint8),
		pendingGA:  make(map[uint16]chan CEMILData),
	}
}

func (c *Client) GetConfig() ClientConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg
}

func (c *Client) Status() map[string]any {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return map[string]any{
		"connected":  c.connected,
		"channelId":  c.channelID,
		"tunnelAddr": FormatIndividualAddr(c.tunnelAddr),
		"target":     fmt.Sprintf("%s:%d", c.cfg.Host, c.cfg.Port),
	}
}

func (c *Client) ListTelegrams() []TelegramRecord {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]TelegramRecord, len(c.telegrams))
	copy(out, c.telegrams)
	return out
}

func (c *Client) Start(cfg ClientConfig) error {
	if cfg.Host == "" {
		cfg.Host = "127.0.0.1"
	}
	if cfg.Port <= 0 || cfg.Port > 65535 {
		cfg.Port = DefaultPort
	}
	if cfg.TimeoutMs < 200 {
		cfg.TimeoutMs = 2000
	}
	if cfg.HeartbeatSec <= 0 {
		cfg.HeartbeatSec = 30
	}
	target, err := net.ResolveUDPAddr("udp", fmt.Sprintf("%s:%d", cfg.Host, cfg.Port))
	if err != nil {
		return err
	}
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.cfg = cfg
	c.target = target
	c.conn = conn
	c.stopCh = make(chan struct{})
	c.channelID = 0
	c.connected = false
	c.mu.Unlock()

	c.wg.Add(1)
	go c.readLoop(conn, c.stopCh)

	if cfg.Mode != "routing" {
		if err := c.connectTunnel(); err != nil {
			c.logFrame(core.DirSYS, target.String(), "ERROR", fmt.Sprintf(core.Tr("建立 KNXnet/IP Tunnel 失败: %v", "Failed to establish KNXnet/IP Tunnel: %v"), err), nil, true)
			_ = c.Stop()
			return err
		}
		c.wg.Add(1)
		go c.heartbeatLoop(c.stopCh)
	} else {
		c.mu.Lock()
		c.connected = true
		c.mu.Unlock()
		c.logSys("START", core.Tr("KNXnet/IP Routing 客户端已就绪", "KNXnet/IP Routing client is ready"))
	}
	return nil
}

func (c *Client) Stop() error {
	c.mu.RLock()
	connected := c.connected
	chID := c.channelID
	mode := c.cfg.Mode
	c.mu.RUnlock()
	if connected && mode != "routing" && chID > 0 {
		_ = c.disconnectTunnel(chID)
	}
	c.mu.Lock()
	conn := c.conn
	stop := c.stopCh
	c.conn = nil
	c.connected = false
	c.channelID = 0
	c.mu.Unlock()
	if stop != nil {
		select {
		case <-stop:
		default:
			close(stop)
		}
	}
	if conn != nil {
		_ = conn.Close()
	}
	c.wg.Wait()
	c.logSys("STOP", core.Tr("KNXnet/IP 客户端已停止", "KNXnet/IP client stopped"))
	return nil
}

func (c *Client) localHPAI() HPAI {
	c.mu.RLock()
	defer c.mu.RUnlock()
	port := uint16(0)
	if c.conn != nil {
		if ua, ok := c.conn.LocalAddr().(*net.UDPAddr); ok {
			port = uint16(ua.Port)
		}
	}
	return HPAI{Proto: 0x01, IP: net.IPv4(127, 0, 0, 1), Port: port}
}

func (c *Client) connectTunnel() error {
	hp := EncodeHPAI(c.localHPAI())
	var body []byte
	body = append(body, hp...)
	body = append(body, hp...)
	body = append(body, 0x04, ConnTypeTunnel, LayerLink, 0x00) // CRI
	res, err := c.request(SvcConnectReq, SvcConnectRes, body)
	if err != nil {
		return err
	}
	if len(res) < 2 || res[1] != ErrNoError {
		return fmt.Errorf(core.Tr("CONNECT_RES 拒绝: status=0x%02X", "CONNECT_RES rejected: status=0x%02X"), res[1])
	}
	var ia uint16
	if len(res) >= 14 {
		ia = uint16(res[12])<<8 | uint16(res[13])
	}
	c.mu.Lock()
	c.channelID = res[0]
	c.tunnelAddr = ia
	c.connected = true
	c.txSeq = 0
	c.mu.Unlock()
	c.logSys("CONNECT", fmt.Sprintf(core.Tr("Tunnel 建立成功 ChannelID=%d 个体地址=%s", "Tunnel established ChannelID=%d IndividualAddr=%s"), res[0], FormatIndividualAddr(ia)))
	return nil
}

func (c *Client) disconnectTunnel(ch uint8) error {
	body := append([]byte{ch, 0x00}, EncodeHPAI(c.localHPAI())...)
	_, err := c.request(SvcDisconnectReq, SvcDisconnectRes, body)
	return err
}

func (c *Client) heartbeatLoop(stopCh chan struct{}) {
	defer c.wg.Done()
	for {
		c.mu.RLock()
		iv := time.Duration(c.cfg.HeartbeatSec) * time.Second
		chID := c.channelID
		connected := c.connected
		c.mu.RUnlock()
		select {
		case <-stopCh:
			return
		case <-time.After(iv):
			if !connected || chID == 0 {
				continue
			}
			body := append([]byte{chID, 0x00}, EncodeHPAI(c.localHPAI())...)
			res, err := c.request(SvcConnectionStateReq, SvcConnectionStateRes, body)
			if err != nil || (len(res) >= 2 && res[1] != ErrNoError) {
				c.mu.Lock()
				c.connected = false
				c.mu.Unlock()
				c.logSys("DISCONNECT", core.Tr("与 KNXnet/IP 服务端的连接心跳失效", "Heartbeat lost with KNXnet/IP server"))
			}
		}
	}
}

func (c *Client) readLoop(conn *net.UDPConn, stopCh chan struct{}) {
	defer c.wg.Done()
	buf := make([]byte, 2048)
	for {
		n, remote, err := conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				continue
			}
		}
		pkt := append([]byte(nil), buf[:n]...)
		c.handlePacket(remote, pkt)
	}
}

func (c *Client) handlePacket(remote *net.UDPAddr, raw []byte) {
	fc, sum := DescribeFrame(raw)
	c.logFrame(core.DirRX, remote.String(), fc, sum, raw, false)

	svc, body, err := DecodeFrame(raw)
	if err != nil {
		return
	}
	switch svc {
	case SvcSearchRes, SvcDescriptionRes, SvcConnectRes, SvcConnectionStateRes, SvcDisconnectRes:
		c.mu.Lock()
		ch, ok := c.pending[svc]
		if ok {
			delete(c.pending, svc)
		}
		c.mu.Unlock()
		if ok {
			ch <- body
		}
	case SvcTunnellingAck:
		if len(body) >= 4 {
			seq, status := body[2], body[3]
			c.mu.Lock()
			ch, ok := c.pendingAck[seq]
			if ok {
				delete(c.pendingAck, seq)
			}
			c.mu.Unlock()
			if ok {
				ch <- status
			}
		}
	case SvcTunnellingReq:
		if len(body) >= 4 {
			chID, seq := body[1], body[2]
			c.sendRaw(EncodeFrame(SvcTunnellingAck, []byte{0x04, chID, seq, ErrNoError}))
			if cm, err := DecodeCEMI(body[4:]); err == nil {
				c.recordTelegram(cm)
			}
		}
	case SvcRoutingInd:
		if cm, err := DecodeCEMI(body); err == nil {
			c.recordTelegram(cm)
		}
	}
}

func (c *Client) recordTelegram(cm CEMILData) {
	act := "WRITE"
	switch cm.APCI {
	case APCIGroupValueRead:
		act = "READ"
	case APCIGroupValueResponse:
		act = "RESP"
	}
	code := fmt.Sprintf("0x%02X", cm.MsgCode)
	rec := TelegramRecord{
		Time:   time.Now().Format("15:04:05.000"),
		Code:   code,
		Action: act,
		Src:    FormatIndividualAddr(cm.SrcAddr),
		Dst:    FormatGroupAddr(cm.DstAddr),
		Hex:    strings.ToUpper(fmt.Sprintf("% X", cm.Data)),
	}
	c.mu.Lock()
	c.telegrams = append([]TelegramRecord{rec}, c.telegrams...)
	if len(c.telegrams) > 100 {
		c.telegrams = c.telegrams[:100]
	}
	waitCh, ok := c.pendingGA[cm.DstAddr]
	if ok && cm.APCI == APCIGroupValueResponse {
		delete(c.pendingGA, cm.DstAddr)
	}
	c.mu.Unlock()
	if ok && cm.APCI == APCIGroupValueResponse {
		select {
		case waitCh <- cm:
		default:
		}
	}
	if c.host != nil {
		c.host.Emit("knx:telegrams", c.ListTelegrams())
	}
}

func (c *Client) request(reqSvc, resSvc uint16, body []byte) ([]byte, error) {
	ch := make(chan []byte, 1)
	c.mu.Lock()
	c.pending[resSvc] = ch
	timeout := time.Duration(c.cfg.TimeoutMs) * time.Millisecond
	c.mu.Unlock()
	c.sendRaw(EncodeFrame(reqSvc, body))
	select {
	case resp := <-ch:
		return resp, nil
	case <-time.After(timeout):
		c.mu.Lock()
		delete(c.pending, resSvc)
		c.mu.Unlock()
		return nil, fmt.Errorf(core.Tr("等待 %s 超时", "Timed out waiting for %s"), ServiceName(resSvc))
	}
}

func (c *Client) Search() (string, error) {
	res, err := c.request(SvcSearchReq, SvcSearchRes, EncodeHPAI(c.localHPAI()))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf(core.Tr("SEARCH_RES %d 字节 (%s)", "SEARCH_RES %d bytes (%s)"), len(res), strings.TrimRight(string(res[32:62]), "\x00")), nil
}

func (c *Client) sendCEMI(cm CEMILData) error {
	c.mu.Lock()
	if !c.connected {
		c.mu.Unlock()
		return errors.New(core.Tr("KNXnet/IP 客户端未连接", "KNXnet/IP client is not connected"))
	}
	mode := c.cfg.Mode
	chID := c.channelID
	seq := c.txSeq
	c.txSeq++
	cm.SrcAddr = c.tunnelAddr
	timeout := time.Duration(c.cfg.TimeoutMs) * time.Millisecond
	c.mu.Unlock()

	rawCEMI := EncodeCEMI(cm)
	if mode == "routing" {
		c.sendRaw(EncodeFrame(SvcRoutingInd, rawCEMI))
		return nil
	}
	ackCh := make(chan uint8, 1)
	c.mu.Lock()
	c.pendingAck[seq] = ackCh
	c.mu.Unlock()
	body := append([]byte{0x04, chID, seq, 0x00}, rawCEMI...)
	c.sendRaw(EncodeFrame(SvcTunnellingReq, body))
	select {
	case st := <-ackCh:
		if st != ErrNoError {
			return fmt.Errorf(core.Tr("TUNNELLING_ACK 错误: 0x%02X", "TUNNELLING_ACK error: 0x%02X"), st)
		}
		return nil
	case <-time.After(timeout):
		c.mu.Lock()
		delete(c.pendingAck, seq)
		c.mu.Unlock()
		return errors.New(core.Tr("等待 TUNNELLING_ACK 超时", "Timed out waiting for TUNNELLING_ACK"))
	}
}

func (c *Client) GroupWrite(groupAddr, dpt, value string) error {
	ga, err := ParseGroupAddr(groupAddr)
	if err != nil {
		return err
	}
	compact, data, err := EncodeDPT(dpt, value)
	if err != nil {
		return err
	}
	return c.sendCEMI(CEMILData{MsgCode: CEMILDataReq, DstAddr: ga, APCI: APCIGroupValueWrite, Compact: compact, Data: data})
}

func (c *Client) GroupRead(groupAddr, dpt string) (map[string]any, error) {
	ga, err := ParseGroupAddr(groupAddr)
	if err != nil {
		return nil, err
	}
	waitCh := make(chan CEMILData, 1)
	c.mu.Lock()
	c.pendingGA[ga] = waitCh
	timeout := time.Duration(c.cfg.TimeoutMs) * time.Millisecond
	c.mu.Unlock()
	if err := c.sendCEMI(CEMILData{MsgCode: CEMILDataReq, DstAddr: ga, APCI: APCIGroupValueRead, Compact: true}); err != nil {
		c.mu.Lock()
		delete(c.pendingGA, ga)
		c.mu.Unlock()
		return nil, err
	}
	select {
	case cm := <-waitCh:
		return map[string]any{
			"address": groupAddr,
			"dpt":     dpt,
			"value":   DecodeDPT(dpt, cm.Compact, cm.Data),
			"rawHex":  strings.ToUpper(fmt.Sprintf("% X", cm.Data)),
		}, nil
	case <-time.After(timeout):
		c.mu.Lock()
		delete(c.pendingGA, ga)
		c.mu.Unlock()
		return nil, errors.New(core.Tr("等待 GroupValue_Response 超时", "Timed out waiting for GroupValue_Response"))
	}
}

func (c *Client) sendRaw(pkt []byte) {
	c.mu.RLock()
	conn := c.conn
	target := c.target
	c.mu.RUnlock()
	if conn == nil || target == nil {
		return
	}
	_, _ = conn.WriteToUDP(pkt, target)
	fc, sum := DescribeFrame(pkt)
	c.logFrame(core.DirTX, target.String(), fc, sum, pkt, false)
}

func (c *Client) logSys(fc, msg string) {
	c.logFrame(core.DirSYS, "", fc, msg, nil, false)
}

func (c *Client) logFrame(dir core.Direction, peer, fc, summary string, raw []byte, isErr bool) {
	if c.host == nil {
		return
	}
	var hx string
	if len(raw) > 0 {
		hx = strings.ToUpper(hex.EncodeToString(raw))
	}
	c.host.Log(core.FrameLog{
		Time:      time.Now().Format("15:04:05.000"),
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		RawHex:    hx,
		Fields:    DescribeFields(raw),
		IsError:   isErr,
	})
}
