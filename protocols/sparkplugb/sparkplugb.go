package sparkplugb

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

const (
	ProtocolID           = "sparkplug-b"
	ServerConfigFileName = "sparkplug-b-server.json"
)

func init() { core.Register(&factory{}) }

type ServerConfig struct {
	Host       string   `json:"host"`
	Port       int      `json:"port"`
	GroupID    string   `json:"groupId"`
	EdgeNodeID string   `json:"edgeNodeId"`
	DeviceID   string   `json:"deviceId"`
	Metrics    []Metric `json:"metrics"`
}

type ServerFileConfig struct {
	Version int          `json:"version"`
	Server  ServerConfig `json:"server"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:       "0.0.0.0",
		Port:       DefaultPort,
		GroupID:    "FactoryA",
		EdgeNodeID: "EdgeNode1",
		DeviceID:   "PLC_Line1",
		Metrics: []Metric{
			{Name: "Temperature", Alias: 1, DataType: TypeFloat, Value: "42.5"},
			{Name: "Pressure", Alias: 2, DataType: TypeDouble, Value: "101.325"},
			{Name: "Running", Alias: 3, DataType: TypeBoolean, Value: "true"},
			{Name: "Counter", Alias: 4, DataType: TypeUInt32, Value: "100"},
			{Name: "Status", Alias: 5, DataType: TypeString, Value: "OK"},
		},
	}
}

type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	GroupID             string `json:"groupId"`
	EdgeNodeID          string `json:"edgeNodeId"`
	DeviceID            string `json:"deviceId"`
	HostAppID           string `json:"hostAppId"`
	ClientID            string `json:"clientId"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		GroupID:             "FactoryA",
		EdgeNodeID:          "EdgeNode1",
		DeviceID:            "PLC_Line1",
		HostAppID:           "ProtoSim-HostApp",
		ClientID:            "protosim-spb-host",
		AutoReconnect:       true,
		ReconnectIntervalMs: 3000,
	}
}

// --- Embedded MQTT Broker + Sparkplug B Edge Node Server ---

type brokerClient struct {
	conn net.Conn
	mu   sync.Mutex
	subs []string
}

type Server struct {
	host       core.Host
	mu         sync.RWMutex
	cfg        ServerConfig
	bdSeq      atomic.Uint64
	seq        atomic.Uint64
	ln         net.Listener
	tlsLn      net.Listener
	listenAddr string
	clients    map[*brokerClient]bool
	birthsSent uint64
	dataSent   uint64
	rebirths   uint64
	stopCh     chan struct{}
	wg         sync.WaitGroup
}

func NewServer(host core.Host) *Server {
	return &Server{host: host, cfg: DefaultServerConfig(), clients: make(map[*brokerClient]bool)}
}

func (s *Server) ApplyConfig(cfg ServerConfig) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cfg.Host == "" {
		cfg.Host = "0.0.0.0"
	}
	if cfg.Port <= 0 || cfg.Port > 65535 {
		cfg.Port = DefaultPort
	}
	if cfg.GroupID == "" {
		cfg.GroupID = "FactoryA"
	}
	if cfg.EdgeNodeID == "" {
		cfg.EdgeNodeID = "EdgeNode1"
	}
	s.cfg = cfg
}

func (s *Server) GetConfig() ServerConfig { s.mu.RLock(); defer s.mu.RUnlock(); return s.cfg }
func (s *Server) ListenAddr() string      { s.mu.RLock(); defer s.mu.RUnlock(); return s.listenAddr }
func (s *Server) Stats() map[string]any {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return map[string]any{"clients": len(s.clients), "birthsSent": s.birthsSent, "dataSent": s.dataSent, "rebirths": s.rebirths, "bdSeq": s.bdSeq.Load()}
}

func (s *Server) Start(cfg ServerConfig) error {
	s.ApplyConfig(cfg)
	s.mu.Lock()
	if s.ln != nil {
		s.mu.Unlock()
		return nil
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(s.cfg.Host, strconv.Itoa(s.cfg.Port)))
	if err != nil {
		s.mu.Unlock()
		return err
	}
	s.ln = ln
	s.listenAddr = ln.Addr().String()
	if s.stopCh == nil {
		s.stopCh = make(chan struct{})
	}
	ch := s.stopCh
	s.mu.Unlock()
	s.log(core.DirSYS, "", "START", fmt.Sprintf(core.Tr("Sparkplug B 内置 Broker+EdgeNode 已监听 TCP %s (%s/%s)", "Sparkplug B embedded Broker+EdgeNode listening on TCP %s (%s/%s)"), s.listenAddr, s.cfg.GroupID, s.cfg.EdgeNodeID))
	s.wg.Add(1)
	go s.acceptLoop(ln, ch)
	return nil
}

func (s *Server) Stop() error {
	s.mu.RLock()
	hasClients := len(s.clients) > 0
	s.mu.RUnlock()
	if hasClients && s.bdSeq.Load() > 0 {
		s.PublishNDeath()
	}
	s.mu.Lock()
	ln := s.ln
	tln := s.tlsLn
	ch := s.stopCh
	s.ln = nil
	s.tlsLn = nil
	s.stopCh = nil
	s.listenAddr = ""
	var cs []*brokerClient
	for c := range s.clients {
		cs = append(cs, c)
	}
	s.clients = make(map[*brokerClient]bool)
	s.mu.Unlock()
	if ch != nil {
		close(ch)
	}
	if ln != nil {
		_ = ln.Close()
	}
	if tln != nil {
		_ = tln.Close()
	}
	for _, c := range cs {
		_ = c.conn.Close()
	}
	s.wg.Wait()
	s.log(core.DirSYS, "", "STOP", core.Tr("Sparkplug B 服务端已停止", "Sparkplug B server stopped"))
	return nil
}

func (s *Server) PublishBirth() {
	s.mu.Lock()
	cfg := s.cfg
	s.birthsSent++
	s.mu.Unlock()
	bd := s.bdSeq.Add(1)
	now := uint64(time.Now().UnixMilli())
	nb := Payload{
		Timestamp: now, Seq: 0,
		Metrics: []Metric{
			{Name: "bdSeq", Timestamp: now, DataType: TypeUInt64, Value: fmt.Sprintf("%d", bd)},
			{Name: "Node Control/Rebirth", Timestamp: now, DataType: TypeBoolean, Value: "false"},
		},
	}
	s.broadcast(fmt.Sprintf("spBv1.0/%s/NBIRTH/%s", cfg.GroupID, cfg.EdgeNodeID), EncodePayload(nb), false)
	if cfg.DeviceID != "" {
		db := Payload{Timestamp: now, Seq: s.nextSeq(), Metrics: cfg.Metrics}
		s.broadcast(fmt.Sprintf("spBv1.0/%s/DBIRTH/%s/%s", cfg.GroupID, cfg.EdgeNodeID, cfg.DeviceID), EncodePayload(db), false)
	}
}

func (s *Server) PublishData(metrics []Metric) {
	s.mu.Lock()
	cfg := s.cfg
	if len(metrics) == 0 {
		metrics = cfg.Metrics
	} else {
		cfg.Metrics = metrics
		s.cfg.Metrics = metrics
	}
	s.dataSent++
	s.mu.Unlock()
	now := uint64(time.Now().UnixMilli())
	p := Payload{Timestamp: now, Seq: s.nextSeq(), Metrics: metrics}
	topic := fmt.Sprintf("spBv1.0/%s/NDATA/%s", cfg.GroupID, cfg.EdgeNodeID)
	if cfg.DeviceID != "" {
		topic = fmt.Sprintf("spBv1.0/%s/DDATA/%s/%s", cfg.GroupID, cfg.EdgeNodeID, cfg.DeviceID)
	}
	s.broadcast(topic, EncodePayload(p), false)
}

func (s *Server) nextSeq() uint64 { return s.seq.Add(1) % 256 }

func (s *Server) broadcast(topic string, payload []byte, retain bool) {
	pkt := buildPublish(topic, payload, retain)
	s.mu.RLock()
	var targets []*brokerClient
	for c := range s.clients {
		c.mu.Lock()
		for _, f := range c.subs {
			if mqttTopicMatch(f, topic) {
				targets = append(targets, c)
				break
			}
		}
		c.mu.Unlock()
	}
	s.mu.RUnlock()
	for _, c := range targets {
		c.mu.Lock()
		_, _ = c.conn.Write(pkt)
		c.mu.Unlock()
	}
	s.logRaw(core.DirTX, topic, "PUBLISH", fmt.Sprintf("%s (%d B)", topic, len(payload)), payload)
}

func (s *Server) acceptLoop(ln net.Listener, stopCh chan struct{}) {
	defer s.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				continue
			}
		}
		bc := &brokerClient{conn: conn}
		s.mu.Lock()
		s.clients[bc] = true
		s.mu.Unlock()
		s.wg.Add(1)
		go s.serveClient(bc)
	}
}

func (s *Server) serveClient(bc *brokerClient) {
	defer s.wg.Done()
	peer := bc.conn.RemoteAddr().String()
	s.log(core.DirSYS, peer, "CONNECT", fmt.Sprintf(core.Tr("Sparkplug B 客户端已连接: %s", "Sparkplug B client connected: %s"), peer))
	defer func() {
		s.mu.Lock()
		delete(s.clients, bc)
		s.mu.Unlock()
		_ = bc.conn.Close()
		s.log(core.DirSYS, peer, "DISCONNECT", fmt.Sprintf(core.Tr("Sparkplug B 客户端已断开: %s", "Sparkplug B client disconnected: %s"), peer))
	}()
	for {
		hdr, body, err := readMQTTPacket(bc.conn)
		if err != nil {
			return
		}
		ptype := hdr & 0xF0
		switch ptype {
		case mqttCONNECT:
			s.logRaw(core.DirRX, peer, "CONNECT", "MQTT CONNECT", body)
			ack := []byte{mqttCONNACK, 0x02, 0x00, 0x00}
			bc.mu.Lock()
			_, _ = bc.conn.Write(ack)
			bc.mu.Unlock()
			s.logRaw(core.DirTX, peer, "CONNACK", "MQTT CONNACK rc=0", ack)
		case 0x80: // SUBSCRIBE
			s.logRaw(core.DirRX, peer, "SUBSCRIBE", fmt.Sprintf("MQTT SUBSCRIBE (%d B)", len(body)), body)
			if len(body) >= 4 {
				pid := body[:2]
				pos := 2
				var codes []byte
				for pos+2 <= len(body) {
					tl := int(body[pos])<<8 | int(body[pos+1])
					pos += 2
					if pos+tl+1 > len(body) {
						break
					}
					filter := string(body[pos : pos+tl])
					pos += tl + 1
					bc.mu.Lock()
					bc.subs = append(bc.subs, filter)
					bc.mu.Unlock()
					codes = append(codes, 0x00)
				}
				suback := encodeMQTTPacket(mqttSUBACK, append(pid, codes...))
				bc.mu.Lock()
				_, _ = bc.conn.Write(suback)
				bc.mu.Unlock()
				s.logRaw(core.DirTX, peer, "SUBACK", fmt.Sprintf("MQTT SUBACK (%d topics)", len(codes)), suback)
				// Auto-publish NBIRTH/DBIRTH when a host subscribes to spBv1.0
				go s.PublishBirth()
			}
		case mqttPUBLISH:
			qos := (hdr >> 1) & 0x03
			if topic, payload, perr := parsePublish(body, qos); perr == nil {
				s.logRaw(core.DirRX, topic, "PUBLISH", fmt.Sprintf(core.Tr("收到 %s (%d B)", "Received %s (%d B)"), topic, len(payload)), payload)
				if strings.Contains(topic, "/NCMD/") {
					if pl, derr := DecodePayload(payload); derr == nil {
						for _, m := range pl.Metrics {
							if m.Name == "Node Control/Rebirth" && m.Value == "true" {
								s.mu.Lock()
								s.rebirths++
								s.mu.Unlock()
								go s.PublishBirth()
							}
						}
					}
				}
				if strings.Contains(topic, "/DCMD/") {
					if pl, derr := DecodePayload(payload); derr == nil {
						s.mu.Lock()
						for _, cmd := range pl.Metrics {
							for i := range s.cfg.Metrics {
								if s.cfg.Metrics[i].Name == cmd.Name {
									s.cfg.Metrics[i].Value = cmd.Value
								}
							}
						}
						s.mu.Unlock()
						go s.PublishData(nil)
					}
				}
			}
		case mqttPINGREQ:
			s.logRaw(core.DirRX, peer, "PINGREQ", "MQTT PINGREQ", nil)
			pr := []byte{mqttPINGRESP, 0x00}
			bc.mu.Lock()
			_, _ = bc.conn.Write(pr)
			bc.mu.Unlock()
			s.logRaw(core.DirTX, peer, "PINGRESP", "MQTT PINGRESP", pr)
		case mqttDISCONNECT:
			s.logRaw(core.DirRX, peer, "DISCONNECT", "MQTT DISCONNECT", nil)
			return
		}
	}
}

func (s *Server) logRaw(dir core.Direction, peer, fc, sum string, raw []byte) {
	if s.host != nil {
		hx := ""
		if len(raw) > 0 {
			hx = strings.ToUpper(hex.EncodeToString(raw))
		}
		s.host.Log(core.FrameLog{Time: time.Now().Format("15:04:05.000"), Direction: dir, Peer: peer, FC: fc, Summary: sum, RawHex: hx, Fields: DescribeFields(peer, raw)})
	}
}

func (s *Server) log(dir core.Direction, peer, fc, sum string) {
	if s.host != nil {
		s.host.Log(core.FrameLog{Time: time.Now().Format("15:04:05.000"), Direction: dir, Peer: peer, FC: fc, Summary: sum, Fields: DescribeFields(peer, nil)})
	}
}

// --- Sparkplug B Host Application Client ---

type ReceivedMsg struct {
	Time    string   `json:"time"`
	Topic   string   `json:"topic"`
	MsgType string   `json:"msgType"`
	Seq     uint64   `json:"seq"`
	Metrics []Metric `json:"metrics"`
}

type Client struct {
	host        core.Host
	mu          sync.RWMutex
	cfg         ClientConfig
	conn        net.Conn
	connected   bool
	running     bool
	state       string
	lastError   string
	messages    []ReceivedMsg
	reconnectCh chan struct{}
	stopCh      chan struct{}
	wg          sync.WaitGroup
}

func NewClient(host core.Host) *Client {
	return &Client{host: host, cfg: DefaultClientConfig(), state: "stopped"}
}
func (c *Client) GetConfig() ClientConfig { c.mu.RLock(); defer c.mu.RUnlock(); return c.cfg }
func (c *Client) Status() map[string]any {
	c.mu.RLock()
	defer c.mu.RUnlock()
	st := c.state
	if st == "" {
		if c.connected {
			st = "connected"
		} else {
			st = "stopped"
		}
	}
	return map[string]any{"connected": c.connected, "state": st, "lastError": c.lastError, "target": net.JoinHostPort(c.cfg.Host, strconv.Itoa(c.cfg.Port))}
}
func (c *Client) ListMessages() []ReceivedMsg {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]ReceivedMsg, len(c.messages))
	copy(out, c.messages)
	return out
}

func (c *Client) dialSPB(cfg ClientConfig) (net.Conn, error) {
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		return nil, err
	}
	var body []byte
	body = putMQTTString(body, "MQTT")
	body = append(body, 0x04, 0x06, 0x00, 60)
	body = putMQTTString(body, cfg.ClientID)
	body = putMQTTString(body, "spBv1.0/STATE/"+cfg.HostAppID)
	body = putMQTTBytes(body, []byte(`{"online":false}`))
	connPkt := encodeMQTTPacket(mqttCONNECT, body)
	if _, err = conn.Write(connPkt); err != nil {
		_ = conn.Close()
		return nil, err
	}
	c.logRaw(core.DirTX, addr, "CONNECT", "MQTT CONNECT (with STATE Will)", connPkt)
	hdr, ackBody, err := readMQTTPacket(conn)
	if err != nil || hdr != mqttCONNACK {
		_ = conn.Close()
		return nil, errors.New(core.Tr("MQTT CONNACK 失败", "MQTT CONNACK failed"))
	}
	c.logRaw(core.DirRX, addr, "CONNACK", "MQTT CONNACK rc=0", append([]byte{hdr}, ackBody...))
	stateTopic := "spBv1.0/STATE/" + cfg.HostAppID
	_, _ = conn.Write(buildPublish(stateTopic, []byte(`{"online":true}`), true))
	c.logRaw(core.DirTX, stateTopic, "PUBLISH", "STATE online", []byte(`{"online":true}`))
	subBody := []byte{0x00, 0x01}
	subFilter := fmt.Sprintf("spBv1.0/%s/#", cfg.GroupID)
	subBody = putMQTTString(subBody, subFilter)
	subBody = append(subBody, 0x00)
	subPkt := encodeMQTTPacket(mqttSUBSCRIBE, subBody)
	_, _ = conn.Write(subPkt)
	c.logRaw(core.DirTX, subFilter, "SUBSCRIBE", core.Tr("订阅 ", "Subscribe ")+subFilter, subPkt)
	return conn, nil
}

func (c *Client) Start(cfg ClientConfig) error {
	if cfg.Host == "" {
		cfg.Host = "127.0.0.1"
	}
	if cfg.Port <= 0 || cfg.Port > 65535 {
		cfg.Port = DefaultPort
	}
	if cfg.ClientID == "" {
		cfg.ClientID = "protosim-spb-host"
	}
	if cfg.HostAppID == "" {
		cfg.HostAppID = "ProtoSim-HostApp"
	}
	if cfg.ReconnectIntervalMs < 500 {
		cfg.ReconnectIntervalMs = 3000
	} else if cfg.ReconnectIntervalMs > 60000 {
		cfg.ReconnectIntervalMs = 60000
	}
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	conn, err := c.dialSPB(cfg)
	if err != nil {
		c.mu.Lock()
		c.state = "disconnected"
		c.lastError = err.Error()
		c.mu.Unlock()
		if c.host != nil {
			c.host.Log(core.FrameLog{Time: time.Now().Format("15:04:05.000"), Direction: core.DirSYS, Peer: addr, FC: "ERROR", Summary: fmt.Sprintf(core.Tr("连接 Sparkplug B 服务端 %s 失败: %v", "Failed to connect to Sparkplug B server %s: %v"), addr, err), IsError: true})
		}
		return err
	}
	c.mu.Lock()
	c.cfg = cfg
	c.conn = conn
	c.connected = true
	c.running = true
	c.state = "connected"
	c.lastError = ""
	c.reconnectCh = make(chan struct{}, 1)
	c.stopCh = make(chan struct{})
	stopCh := c.stopCh
	c.mu.Unlock()
	c.wg.Add(1)
	go c.connLoop(conn, stopCh)
	c.log(core.DirSYS, addr, "CONNECT", fmt.Sprintf(core.Tr("已连接并订阅 spBv1.0/%s/#", "Connected and subscribed to spBv1.0/%s/#"), cfg.GroupID))
	return nil
}

func (c *Client) Reconnect() error {
	c.mu.Lock()
	if !c.running || c.stopCh == nil {
		c.mu.Unlock()
		return errors.New(core.Tr("Sparkplug B 客户端未启动", "Sparkplug B client is not started"))
	}
	conn := c.conn
	rch := c.reconnectCh
	c.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
	if rch != nil {
		select {
		case rch <- struct{}{}:
		default:
		}
	}
	return nil
}

func (c *Client) connLoop(initial net.Conn, stopCh chan struct{}) {
	defer c.wg.Done()
	conn := initial
	for {
		c.readLoop(conn, stopCh)
		_ = conn.Close()
		select {
		case <-stopCh:
			return
		default:
		}
		c.mu.Lock()
		c.conn = nil
		c.connected = false
		cfg := c.cfg
		rch := c.reconnectCh
		if cfg.AutoReconnect {
			c.state = "reconnecting"
		} else {
			c.state = "disconnected"
		}
		c.lastError = core.Tr("连接已断开", "Connection disconnected")
		c.mu.Unlock()
		addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
		if cfg.AutoReconnect {
			c.log(core.DirSYS, addr, "DISCONNECT", fmt.Sprintf(core.Tr("与 Sparkplug B 服务端 %s 连接已断开，准备重连", "Disconnected from Sparkplug B server %s, preparing to reconnect"), addr))
		} else {
			c.log(core.DirSYS, addr, "DISCONNECT", fmt.Sprintf(core.Tr("与 Sparkplug B 服务端 %s 连接已断开", "Disconnected from Sparkplug B server %s"), addr))
		}
		interval := time.Duration(cfg.ReconnectIntervalMs) * time.Millisecond
		if interval < 500*time.Millisecond {
			interval = 3 * time.Second
		}
		for {
			if cfg.AutoReconnect {
				t := time.NewTimer(interval)
				select {
				case <-stopCh:
					t.Stop()
					return
				case <-rch:
					t.Stop()
				case <-t.C:
				}
			} else {
				select {
				case <-stopCh:
					return
				case <-rch:
				}
			}
			c.mu.Lock()
			c.state = "reconnecting"
			c.mu.Unlock()
			next, err := c.dialSPB(cfg)
			if err != nil {
				c.mu.Lock()
				c.lastError = err.Error()
				if !cfg.AutoReconnect {
					c.state = "disconnected"
				}
				c.mu.Unlock()
				c.log(core.DirSYS, addr, "RECONNECT", fmt.Sprintf(core.Tr("重连 Sparkplug B %s 失败: %v", "Failed to reconnect Sparkplug B %s: %v"), addr, err))
				continue
			}
			conn = next
			c.mu.Lock()
			c.conn = conn
			c.connected = true
			c.state = "connected"
			c.lastError = ""
			c.mu.Unlock()
			c.log(core.DirSYS, addr, "RECONNECT", fmt.Sprintf(core.Tr("重新连接 Sparkplug B 服务端成功: %s", "Reconnected to Sparkplug B server: %s"), addr))
			break
		}
	}
}

func (c *Client) Stop() error {
	c.mu.Lock()
	conn := c.conn
	stop := c.stopCh
	c.running = false
	c.conn = nil
	c.connected = false
	c.state = "stopped"
	c.lastError = ""
	c.stopCh = nil
	c.mu.Unlock()
	if stop != nil {
		close(stop)
	}
	if conn != nil {
		_, _ = conn.Write([]byte{mqttDISCONNECT, 0x00})
		_ = conn.Close()
	}
	c.wg.Wait()
	c.log(core.DirSYS, "", "STOP", core.Tr("Sparkplug B 客户端已断开", "Sparkplug B client disconnected"))
	return nil
}

func (c *Client) readLoop(conn net.Conn, stopCh chan struct{}) {
	for {
		hdr, body, err := readMQTTPacket(conn)
		if err != nil {
			return
		}
		if hdr&0xF0 == mqttPUBLISH {
			qos := (hdr >> 1) & 0x03
			if topic, payload, perr := parsePublish(body, qos); perr == nil {
				parts := strings.Split(topic, "/")
				mt := topic
				if len(parts) >= 3 {
					mt = parts[2]
				}
				rec := ReceivedMsg{Time: time.Now().Format("15:04:05.000"), Topic: topic, MsgType: mt}
				if pl, derr := DecodePayload(payload); derr == nil {
					rec.Seq = pl.Seq
					rec.Metrics = pl.Metrics
				}
				c.mu.Lock()
				c.messages = append([]ReceivedMsg{rec}, c.messages...)
				if len(c.messages) > 100 {
					c.messages = c.messages[:100]
				}
				c.mu.Unlock()
				c.logRaw(core.DirRX, topic, mt, fmt.Sprintf("%s seq=%d metrics=%d", topic, rec.Seq, len(rec.Metrics)), payload)
				if c.host != nil {
					c.host.Emit("spb:messages", c.ListMessages())
				}
			}
		} else if hdr&0xF0 == mqttSUBACK {
			c.logRaw(core.DirRX, conn.RemoteAddr().String(), "SUBACK", "MQTT SUBACK", body)
		} else if hdr&0xF0 == mqttPINGRESP {
			c.logRaw(core.DirRX, conn.RemoteAddr().String(), "PINGRESP", "MQTT PINGRESP", nil)
		}
	}
}

func (c *Client) RequestRebirth() error {
	p := Payload{Timestamp: uint64(time.Now().UnixMilli()), Metrics: []Metric{{Name: "Node Control/Rebirth", DataType: TypeBoolean, Value: "true"}}}
	return c.publish(fmt.Sprintf("spBv1.0/%s/NCMD/%s", c.cfg.GroupID, c.cfg.EdgeNodeID), EncodePayload(p))
}

func (c *Client) SendDeviceCmd(name string, dataType uint32, value string) error {
	p := Payload{Timestamp: uint64(time.Now().UnixMilli()), Metrics: []Metric{{Name: name, DataType: dataType, Value: value}}}
	return c.publish(fmt.Sprintf("spBv1.0/%s/DCMD/%s/%s", c.cfg.GroupID, c.cfg.EdgeNodeID, c.cfg.DeviceID), EncodePayload(p))
}

func (c *Client) publish(topic string, payload []byte) error {
	c.mu.RLock()
	conn := c.conn
	c.mu.RUnlock()
	if conn == nil {
		return errors.New(core.Tr("Sparkplug B 客户端未连接", "Sparkplug B client is not connected"))
	}
	_, err := conn.Write(buildPublish(topic, payload, false))
	c.logRaw(core.DirTX, topic, "CMD", fmt.Sprintf(core.Tr("发送 %s (%d B)", "Sent %s (%d B)"), topic, len(payload)), payload)
	return err
}

func (c *Client) logRaw(dir core.Direction, peer, fc, sum string, raw []byte) {
	if c.host != nil {
		hx := ""
		if len(raw) > 0 {
			hx = strings.ToUpper(hex.EncodeToString(raw))
		}
		c.host.Log(core.FrameLog{Time: time.Now().Format("15:04:05.000"), Direction: dir, Peer: peer, FC: fc, Summary: sum, RawHex: hx, Fields: DescribeFields(peer, raw)})
	}
}

func (c *Client) log(dir core.Direction, peer, fc, sum string) {
	if c.host != nil {
		c.host.Log(core.FrameLog{Time: time.Now().Format("15:04:05.000"), Direction: dir, Peer: peer, FC: fc, Summary: sum})
	}
}

// --- Plugin Wiring ---

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        "Sparkplug B",
		Description: "Eclipse Sparkplug 3.0.0 工业 MQTT 规范 (1883、NBIRTH/NDEATH/DBIRTH/DDATA/NCMD/DCMD、Protobuf 载荷、Rebirth)",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "Sparkplug 3.0.0",
		DefaultPort: DefaultPort,
	}
}

func (f *factory) DefaultConfigFileName(role core.Role) string {
	if role == core.RoleServer {
		return ServerConfigFileName
	}
	return ""
}

func (f *factory) DefaultConfigJSON(role core.Role) ([]byte, error) {
	return json.MarshalIndent(ServerFileConfig{Version: 1, Server: DefaultServerConfig()}, "", "  ")
}

func (f *factory) New(role core.Role, host core.Host) (core.Instance, error) {
	if role == core.RoleServer {
		si := &serverInst{srv: NewServer(host)}
		if dir := host.ConfigDir(); dir != "" {
			p := filepath.Join(dir, ServerConfigFileName)
			si.cfgPath = p
			if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
				_ = saveCfg(p, ServerFileConfig{Version: 1, Server: si.srv.GetConfig()})
			} else if err == nil {
				if fc, lerr := loadCfg(p); lerr == nil {
					si.srv.ApplyConfig(fc.Server)
				}
			}
		}
		return si, nil
	}
	return &clientInst{cli: NewClient(host)}, nil
}

type serverInst struct {
	srv     *Server
	cfgPath string
}

func (si *serverInst) Start(raw json.RawMessage) error {
	cfg := si.srv.GetConfig()
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &cfg)
	}
	if err := si.srv.Start(cfg); err != nil {
		return err
	}
	if si.cfgPath != "" {
		_ = saveCfg(si.cfgPath, ServerFileConfig{Version: 1, Server: si.srv.GetConfig()})
	}
	return nil
}
func (si *serverInst) Stop() error { return si.srv.Stop() }
func (si *serverInst) Invoke(method string, params json.RawMessage) (any, error) {
	switch method {
	case "get_snapshot":
		return map[string]any{"config": si.srv.GetConfig(), "configPath": si.cfgPath, "listenAddr": si.srv.ListenAddr(), "stats": si.srv.Stats()}, nil
	case "update_config":
		var cfg ServerConfig
		if err := json.Unmarshal(params, &cfg); err != nil {
			return nil, err
		}
		si.srv.ApplyConfig(cfg)
		if si.cfgPath != "" {
			_ = saveCfg(si.cfgPath, ServerFileConfig{Version: 1, Server: si.srv.GetConfig()})
		}
		return si.srv.GetConfig(), nil
	case "publish_birth":
		si.srv.PublishBirth()
		return map[string]any{"ok": true}, nil
	case "publish_data":
		var metrics []Metric
		_ = json.Unmarshal(params, &metrics)
		si.srv.PublishData(metrics)
		return map[string]any{"ok": true}, nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 Sparkplug B 服务端指令: %s", "Unknown Sparkplug B server command: %s"), method)
	}
}

type clientInst struct{ cli *Client }

func (ci *clientInst) Start(raw json.RawMessage) error {
	cfg := DefaultClientConfig()
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &cfg)
	}
	return ci.cli.Start(cfg)
}
func (ci *clientInst) Stop() error { return ci.cli.Stop() }
func (ci *clientInst) Invoke(method string, params json.RawMessage) (any, error) {
	switch method {
	case "get_snapshot":
		return map[string]any{"config": ci.cli.GetConfig(), "status": ci.cli.Status(), "messages": ci.cli.ListMessages()}, nil
	case "reconnect":
		return map[string]any{"ok": true}, ci.cli.Reconnect()
	case "rebirth":
		return map[string]any{"ok": true}, ci.cli.RequestRebirth()
	case "send_dcmd":
		var p struct {
			Name     string `json:"name"`
			DataType uint32 `json:"dataType"`
			Value    string `json:"value"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, ci.cli.SendDeviceCmd(p.Name, p.DataType, p.Value)
	default:
		return nil, fmt.Errorf(core.Tr("未知 Sparkplug B 客户端指令: %s", "Unknown Sparkplug B client command: %s"), method)
	}
}

func loadCfg(path string) (ServerFileConfig, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return ServerFileConfig{}, err
	}
	var fc ServerFileConfig
	err = json.Unmarshal(b, &fc)
	return fc, err
}

func saveCfg(path string, fc ServerFileConfig) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(fc, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}
