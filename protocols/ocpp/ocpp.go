package ocpp

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"protosim/core"
)

const (
	ProtocolID           = "ocpp"
	DefaultPort          = 8887
	ServerConfigFileName = "ocpp-server.json"
)

func init() { core.Register(&factory{}) }

var upgrader = websocket.Upgrader{
	Subprotocols: []string{"ocpp1.6", "ocpp2.0.1"},
	CheckOrigin:  func(r *http.Request) bool { return true },
}

type ServerConfig struct {
	Host              string `json:"host"`
	Port              int    `json:"port"`
	HeartbeatInterval int    `json:"heartbeatInterval"`
}

type ServerFileConfig struct {
	Version int          `json:"version"`
	Server  ServerConfig `json:"server"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{Host: "0.0.0.0", Port: DefaultPort, HeartbeatInterval: 60}
}

type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	ChargeBoxID         string `json:"chargeBoxId"`
	Vendor              string `json:"vendor"`
	Model               string `json:"model"`
	IdTag               string `json:"idTag"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{Host: "127.0.0.1", Port: DefaultPort, ChargeBoxID: "CP-001", Vendor: "ProtoSim", Model: "EVSE-AC-7kW", IdTag: "TAG-1001", AutoReconnect: true, ReconnectIntervalMs: 3000}
}

type ChargerState struct {
	ID            string `json:"id"`
	Status        string `json:"status"`
	TransactionID int    `json:"transactionId"`
	MeterWh       int    `json:"meterWh"`
	LastAction    string `json:"lastAction"`
	LastSeen      string `json:"lastSeen"`
}

type Server struct {
	host       core.Host
	mu         sync.RWMutex
	cfg        ServerConfig
	httpSrv    *http.Server
	ln         net.Listener
	listenAddr string
	conns      map[string]*websocket.Conn
	allConns   map[*websocket.Conn]bool
	writeMu    sync.Mutex
	chargers   map[string]*ChargerState
	txSeq      atomic.Int64
	callSeq    atomic.Int64
}

func NewServer(host core.Host) *Server {
	return &Server{host: host, cfg: DefaultServerConfig(), conns: make(map[string]*websocket.Conn), allConns: make(map[*websocket.Conn]bool), chargers: make(map[string]*ChargerState)}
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
	if cfg.HeartbeatInterval <= 0 {
		cfg.HeartbeatInterval = 60
	}
	s.cfg = cfg
}
func (s *Server) GetConfig() ServerConfig { s.mu.RLock(); defer s.mu.RUnlock(); return s.cfg }
func (s *Server) ListenAddr() string      { s.mu.RLock(); defer s.mu.RUnlock(); return s.listenAddr }
func (s *Server) ListChargers() []ChargerState {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]ChargerState, 0, len(s.chargers))
	for _, c := range s.chargers {
		out = append(out, *c)
	}
	return out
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
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleWS)
	srv := &http.Server{Handler: mux}
	s.httpSrv = srv
	s.ln = ln
	s.listenAddr = ln.Addr().String()
	s.mu.Unlock()
	s.log(core.DirSYS, "", "START", fmt.Sprintf(core.Tr("OCPP 1.6J CSMS 已监听 ws://%s/ocpp/<ChargeBoxID>", "OCPP 1.6J CSMS listening on ws://%s/ocpp/<ChargeBoxID>"), s.listenAddr))
	go func() { _ = srv.Serve(ln) }()
	return nil
}

func (s *Server) Stop() error {
	s.mu.Lock()
	srv := s.httpSrv
	ln := s.ln
	s.httpSrv = nil
	s.ln = nil
	s.listenAddr = ""
	for k, c := range s.conns {
		_ = c.Close()
		delete(s.conns, k)
	}
	for c := range s.allConns {
		_ = c.Close()
		delete(s.allConns, c)
	}
	s.mu.Unlock()
	if srv != nil {
		_ = srv.Close()
	}
	if ln != nil {
		_ = ln.Close()
	}
	s.log(core.DirSYS, "", "STOP", core.Tr("OCPP CSMS 已停止", "OCPP CSMS stopped"))
	return nil
}

func (s *Server) SendCSMSAction(cpID, action string, payload map[string]any) error {
	s.mu.RLock()
	conn := s.conns[cpID]
	s.mu.RUnlock()
	if conn == nil {
		return fmt.Errorf(core.Tr("充电桩 %s 未连接", "Charge point %s is not connected"), cpID)
	}
	uid := fmt.Sprintf("csms-%d", s.callSeq.Add(1))
	frame := []any{2, uid, action, payload}
	b, _ := json.Marshal(frame)
	s.writeMu.Lock()
	err := conn.WriteMessage(websocket.TextMessage, b)
	s.writeMu.Unlock()
	s.log(core.DirTX, cpID, action, string(b))
	return err
}

func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	cpID := strings.Trim(strings.TrimPrefix(r.URL.Path, "/ocpp/"), "/")
	if cpID == "" {
		cpID = "CP-DEFAULT"
	}
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()
	s.mu.Lock()
	if s.allConns == nil {
		s.allConns = make(map[*websocket.Conn]bool)
	}
	s.allConns[conn] = true
	s.conns[cpID] = conn
	s.chargers[cpID] = &ChargerState{ID: cpID, Status: "Connected", LastSeen: time.Now().Format("15:04:05")}
	s.mu.Unlock()
	s.log(core.DirSYS, cpID, "CONNECT", fmt.Sprintf(core.Tr("OCPP 充电桩已连接: %s (%s)", "OCPP charge point connected: %s (%s)"), cpID, conn.RemoteAddr().String()))
	s.emitChargers()
	defer func() {
		s.mu.Lock()
		delete(s.allConns, conn)
		if s.conns[cpID] == conn {
			delete(s.conns, cpID)
		}
		if st, ok := s.chargers[cpID]; ok {
			st.Status = "Disconnected"
		}
		s.mu.Unlock()
		s.log(core.DirSYS, cpID, "DISCONNECT", fmt.Sprintf(core.Tr("OCPP 充电桩已断开: %s", "OCPP charge point disconnected: %s"), cpID))
		s.emitChargers()
	}()

	for {
		_, msg, err := conn.ReadMessage()
		if err != nil {
			return
		}
		s.log(core.DirRX, cpID, "WS", string(msg))
		var arr []json.RawMessage
		if err := json.Unmarshal(msg, &arr); err != nil || len(arr) < 3 {
			continue
		}
		var mtype int
		_ = json.Unmarshal(arr[0], &mtype)
		if mtype != 2 || len(arr) < 4 {
			continue
		}
		var uid, action string
		_ = json.Unmarshal(arr[1], &uid)
		_ = json.Unmarshal(arr[2], &action)
		var payload map[string]any
		_ = json.Unmarshal(arr[3], &payload)
		var res map[string]any
		if conn.Subprotocol() == "ocpp2.0.1" {
			var ok bool
			if res, ok = s.handleCall201(cpID, action, payload); ok {
				s.emitChargers()
			} else {
				res = s.handleCall(cpID, action, payload)
			}
		} else {
			res = s.handleCall(cpID, action, payload)
		}
		out, _ := json.Marshal([]any{3, uid, res})
		s.writeMu.Lock()
		_ = conn.WriteMessage(websocket.TextMessage, out)
		s.writeMu.Unlock()
		s.log(core.DirTX, cpID, action+"Res", string(out))
	}
}

func (s *Server) handleCall(cpID, action string, p map[string]any) map[string]any {
	s.mu.Lock()
	st := s.chargers[cpID]
	if st == nil {
		st = &ChargerState{ID: cpID}
		s.chargers[cpID] = st
	}
	st.LastAction = action
	st.LastSeen = time.Now().Format("15:04:05")
	hb := s.cfg.HeartbeatInterval
	s.mu.Unlock()
	defer s.emitChargers()

	now := time.Now().UTC().Format(time.RFC3339)
	switch action {
	case "BootNotification":
		st.Status = "Available"
		return map[string]any{"status": "Accepted", "currentTime": now, "interval": hb}
	case "Heartbeat":
		return map[string]any{"currentTime": now}
	case "Authorize":
		return map[string]any{"idTagInfo": map[string]any{"status": "Accepted"}}
	case "StatusNotification":
		if v, ok := p["status"].(string); ok {
			st.Status = v
		}
		return map[string]any{}
	case "StartTransaction":
		txID := int(s.txSeq.Add(1))
		st.TransactionID = txID
		st.Status = "Charging"
		return map[string]any{"transactionId": txID, "idTagInfo": map[string]any{"status": "Accepted"}}
	case "StopTransaction":
		st.Status = "Available"
		if v, ok := p["meterStop"].(float64); ok {
			st.MeterWh = int(v)
		}
		st.TransactionID = 0
		return map[string]any{"idTagInfo": map[string]any{"status": "Accepted"}}
	case "MeterValues":
		return map[string]any{}
	case "DataTransfer":
		return map[string]any{"status": "Accepted"}
	default:
		return map[string]any{}
	}
}

func (s *Server) emitChargers() {
	if s.host != nil {
		s.host.Emit("ocpp:chargers", s.ListChargers())
	}
}
func (s *Server) log(dir core.Direction, peer, fc, sum string) {
	if s.host != nil {
		s.host.Log(core.FrameLog{Time: time.Now().Format("15:04:05.000"), Direction: dir, Peer: peer, FC: fc, Summary: sum, Fields: DescribeFields(sum)})
	}
}

// --- Client (Charge Point / EVSE) ---

type Client struct {
	host      core.Host
	mu        sync.Mutex
	writeMu   sync.Mutex
	cfg       ClientConfig
	ext       *CPExtState
	conn        *websocket.Conn
	connected   bool
	running     bool
	state       string
	lastError   string
	txID        int
	uidSeq      atomic.Int64
	pending     map[string]chan string
	reconnectCh chan struct{}
	stopCh      chan struct{}
	wg          sync.WaitGroup
}

func NewClient(host core.Host) *Client {
	return &Client{host: host, cfg: DefaultClientConfig(), state: "stopped", ext: NewCPExtState(), pending: make(map[string]chan string)}
}
func (c *Client) GetConfig() ClientConfig { c.mu.Lock(); defer c.mu.Unlock(); return c.cfg }
func (c *Client) Status() map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	st := c.state
	if st == "" {
		if c.connected {
			st = "connected"
		} else {
			st = "stopped"
		}
	}
	return map[string]any{"connected": c.connected, "state": st, "lastError": c.lastError, "transactionId": c.txID, "chargeBoxId": c.cfg.ChargeBoxID}
}

func (c *Client) Start(cfg ClientConfig) error {
	if cfg.Host == "" {
		cfg.Host = "127.0.0.1"
	}
	if cfg.Port <= 0 || cfg.Port > 65535 {
		cfg.Port = DefaultPort
	}
	if cfg.ChargeBoxID == "" {
		cfg.ChargeBoxID = "CP-001"
	}
	if cfg.ReconnectIntervalMs < 500 {
		cfg.ReconnectIntervalMs = 3000
	} else if cfg.ReconnectIntervalMs > 60000 {
		cfg.ReconnectIntervalMs = 60000
	}
	url := fmt.Sprintf("ws://%s/ocpp/%s", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)), cfg.ChargeBoxID)
	d := websocket.Dialer{Subprotocols: []string{"ocpp1.6"}, HandshakeTimeout: 3 * time.Second}
	conn, _, err := d.Dial(url, nil)
	if err != nil {
		c.mu.Lock()
		c.state = "disconnected"
		c.lastError = err.Error()
		c.mu.Unlock()
		if c.host != nil {
			c.host.Log(core.FrameLog{Time: time.Now().Format("15:04:05.000"), Direction: core.DirSYS, Peer: url, FC: "ERROR", Summary: fmt.Sprintf(core.Tr("连接 OCPP CSMS %s 失败: %v", "Failed to connect to OCPP CSMS %s: %v"), url, err), IsError: true})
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
	c.pending = make(map[string]chan string)
	c.reconnectCh = make(chan struct{}, 1)
	c.stopCh = make(chan struct{})
	stopCh := c.stopCh
	c.mu.Unlock()
	c.wg.Add(1)
	go c.connLoop(conn, url, stopCh)
	c.log(core.DirSYS, url, "CONNECT", core.Tr("OCPP 1.6J WebSocket 已连接", "OCPP 1.6J WebSocket connected"))
	return nil
}

func (c *Client) Reconnect() error {
	c.mu.Lock()
	if !c.running || c.stopCh == nil {
		c.mu.Unlock()
		return errors.New(core.Tr("OCPP 客户端未启动", "OCPP client is not started"))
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

func (c *Client) connLoop(initial *websocket.Conn, url string, stopCh chan struct{}) {
	defer c.wg.Done()
	conn := initial
	for {
		c.readLoopOnce(conn, stopCh)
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
		if cfg.AutoReconnect {
			c.log(core.DirSYS, url, "DISCONNECT", core.Tr("OCPP CSMS 连接已断开，准备重连", "Disconnected from OCPP CSMS, preparing to reconnect"))
		} else {
			c.log(core.DirSYS, url, "DISCONNECT", core.Tr("OCPP CSMS 连接已断开", "Disconnected from OCPP CSMS"))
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
			d := websocket.Dialer{Subprotocols: []string{"ocpp1.6"}, HandshakeTimeout: 3 * time.Second}
			next, _, err := d.Dial(url, nil)
			if err != nil {
				c.mu.Lock()
				c.lastError = err.Error()
				if !cfg.AutoReconnect {
					c.state = "disconnected"
				}
				c.mu.Unlock()
				c.log(core.DirSYS, url, "RECONNECT", fmt.Sprintf(core.Tr("重连 OCPP CSMS %s 失败: %v", "Failed to reconnect OCPP CSMS %s: %v"), url, err))
				continue
			}
			conn = next
			c.mu.Lock()
			c.conn = conn
			c.connected = true
			c.state = "connected"
			c.lastError = ""
			c.mu.Unlock()
			c.log(core.DirSYS, url, "RECONNECT", core.Tr("重新连接 OCPP CSMS 成功: ", "Reconnected to OCPP CSMS: ")+url)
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
	for k, ch := range c.pending {
		close(ch)
		delete(c.pending, k)
	}
	c.mu.Unlock()
	if stop != nil {
		close(stop)
	}
	if conn != nil {
		_ = conn.Close()
	}
	c.wg.Wait()
	c.log(core.DirSYS, "", "STOP", core.Tr("OCPP 客户端已断开", "OCPP client disconnected"))
	return nil
}

func (c *Client) readLoop(conn *websocket.Conn, stopCh chan struct{}) {
	defer c.wg.Done()
	c.readLoopOnce(conn, stopCh)
}

func (c *Client) readLoopOnce(conn *websocket.Conn, stopCh chan struct{}) {
	for {
		_, msg, err := conn.ReadMessage()
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				c.mu.Lock()
				c.connected = false
				c.mu.Unlock()
				return
			}
		}
		c.log(core.DirRX, "", "WS", string(msg))
		var arr []json.RawMessage
		if err := json.Unmarshal(msg, &arr); err != nil || len(arr) < 3 {
			continue
		}
		var mtype int
		var uid string
		_ = json.Unmarshal(arr[0], &mtype)
		_ = json.Unmarshal(arr[1], &uid)
		if mtype == 3 || mtype == 4 {
			c.mu.Lock()
			ch, ok := c.pending[uid]
			if ok {
				delete(c.pending, uid)
			}
			c.mu.Unlock()
			if ok {
				ch <- string(arr[2])
			}
		} else if mtype == 2 {
			// CSMS->CP command (ChangeConfiguration, GetConfiguration, UnlockConnector, ChangeAvailability, Reset, etc.)
			var action string
			_ = json.Unmarshal(arr[2], &action)
			var payload map[string]any
			if len(arr) >= 4 {
				_ = json.Unmarshal(arr[3], &payload)
			}
			res := map[string]any{"status": "Accepted"}
			if c.ext != nil {
				res = c.ext.HandleCSMSCall(action, payload)
			}
			out, _ := json.Marshal([]any{3, uid, res})
			c.writeMu.Lock()
			_ = conn.WriteMessage(websocket.TextMessage, out)
			c.writeMu.Unlock()
			c.log(core.DirTX, "", action+"Res", string(out))
		}
	}
}

func (c *Client) Call(action string, payload map[string]any) (string, error) {
	c.mu.Lock()
	conn := c.conn
	if conn == nil {
		c.mu.Unlock()
		return "", errors.New(core.Tr("OCPP 客户端未连接", "OCPP client is not connected"))
	}
	uid := fmt.Sprintf("cp-%d", c.uidSeq.Add(1))
	ch := make(chan string, 1)
	c.pending[uid] = ch
	c.mu.Unlock()
	b, _ := json.Marshal([]any{2, uid, action, payload})
	c.writeMu.Lock()
	err := conn.WriteMessage(websocket.TextMessage, b)
	c.writeMu.Unlock()
	if err != nil {
		c.mu.Lock()
		delete(c.pending, uid)
		c.mu.Unlock()
		return "", err
	}
	c.log(core.DirTX, "", action, string(b))
	select {
	case resp, ok := <-ch:
		if !ok {
			return "", errors.New(core.Tr("连接已断开", "Connection disconnected"))
		}
		if action == "StartTransaction" {
			var parsed map[string]any
			if json.Unmarshal([]byte(resp), &parsed) == nil {
				if v, ok := parsed["transactionId"].(float64); ok {
					c.mu.Lock()
					c.txID = int(v)
					c.mu.Unlock()
				}
			}
		}
		return resp, nil
	case <-time.After(3 * time.Second):
		c.mu.Lock()
		delete(c.pending, uid)
		c.mu.Unlock()
		return "", errors.New(core.Tr("OCPP CALL 超时", "OCPP CALL timeout"))
	}
}

func (c *Client) log(dir core.Direction, peer, fc, sum string) {
	if c.host != nil {
		c.host.Log(core.FrameLog{Time: time.Now().Format("15:04:05.000"), Direction: dir, Peer: peer, FC: fc, Summary: sum, Fields: DescribeFields(sum)})
	}
}

// --- Plugin ---

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        "OCPP",
		Description: "EV 充电桩开放协议 OCPP 1.6J (WebSocket JSON-RPC、Boot/Heartbeat/Auth/Start+StopTx/MeterValues/RemoteStart)",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "OCPP 1.6J",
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
		return map[string]any{"config": si.srv.GetConfig(), "configPath": si.cfgPath, "listenAddr": si.srv.ListenAddr(), "chargers": si.srv.ListChargers()}, nil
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
	case "send_action":
		var p struct {
			CPID    string         `json:"cpId"`
			Action  string         `json:"action"`
			Payload map[string]any `json:"payload"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, si.srv.SendCSMSAction(p.CPID, p.Action, p.Payload)
	default:
		return nil, fmt.Errorf(core.Tr("未知 OCPP 服务端指令: %s", "Unknown OCPP server command: %s"), method)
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
		return map[string]any{"config": ci.cli.GetConfig(), "status": ci.cli.Status()}, nil
	case "reconnect":
		return map[string]any{"ok": true}, ci.cli.Reconnect()
	case "call":
		var p struct {
			Action  string         `json:"action"`
			Payload map[string]any `json:"payload"`
		}
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, err
		}
		resp, err := ci.cli.Call(p.Action, p.Payload)
		if err != nil {
			return nil, err
		}
		return map[string]any{"response": resp}, nil
	default:
		return nil, fmt.Errorf(core.Tr("未知 OCPP 客户端指令: %s", "Unknown OCPP client command: %s"), method)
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
