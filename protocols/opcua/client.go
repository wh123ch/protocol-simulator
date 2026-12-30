package opcua

import (
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	EndpointPath        string `json:"endpointPath"`
	SecurityPolicy      string `json:"securityPolicy"` // "None" or "Basic256Sha256"
	SecurityMode        string `json:"securityMode"`   // "None", "Sign", "SignAndEncrypt"
	AuthMode            string `json:"authMode"`       // "anonymous" or "username"
	Username            string `json:"username"`
	Password            string `json:"password"`
	ConnectTimeoutMs    int    `json:"connectTimeoutMs"`
	RequestTimeoutMs    int    `json:"requestTimeoutMs"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		EndpointPath:        "/protosim",
		SecurityPolicy:      "None",
		SecurityMode:        "None",
		AuthMode:            "anonymous",
		ConnectTimeoutMs:    5000,
		RequestTimeoutMs:    8000,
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
	if c.EndpointPath != "" && !strings.HasPrefix(c.EndpointPath, "/") {
		c.EndpointPath = "/" + c.EndpointPath
	}
	if c.SecurityPolicy != "Basic256Sha256" {
		c.SecurityPolicy = "None"
	}
	if c.SecurityPolicy == "None" {
		c.SecurityMode = "None"
	} else if c.SecurityMode != "Sign" && c.SecurityMode != "SignAndEncrypt" {
		c.SecurityMode = "SignAndEncrypt"
	}
	if c.AuthMode != "username" {
		c.AuthMode = "anonymous"
	}
	if c.ConnectTimeoutMs <= 0 {
		c.ConnectTimeoutMs = 5000
	}
	if c.RequestTimeoutMs <= 0 {
		c.RequestTimeoutMs = 8000
	}
	if c.ReconnectIntervalMs < 500 {
		c.ReconnectIntervalMs = 3000
	}
}

func (c ClientConfig) policyURI() string {
	if c.SecurityPolicy == "Basic256Sha256" {
		return SecurityPolicyBasic256Sha256
	}
	return SecurityPolicyNone
}

func (c ClientConfig) modeUint() uint32 {
	switch c.SecurityMode {
	case "Sign":
		return SecurityModeSign
	case "SignAndEncrypt":
		return SecurityModeSignAndEncrypt
	default:
		return SecurityModeNone
	}
}

func (c ClientConfig) endpointURL() string {
	return fmt.Sprintf("opc.tcp://%s%s", net.JoinHostPort(c.Host, strconv.Itoa(c.Port)), c.EndpointPath)
}

type ClientStatus struct {
	State          string `json:"state"`
	EndpointURL    string `json:"endpointUrl"`
	ChannelID      uint32 `json:"channelId"`
	TokenID        uint32 `json:"tokenId"`
	SessionID      string `json:"sessionId"`
	SecurityPolicy string `json:"securityPolicy"`
	SecurityMode   string `json:"securityMode"`
	LastError      string `json:"lastError"`
	Requests       uint64 `json:"requests"`
	Notifications  uint64 `json:"notifications"`
}

type DataChangeEvent struct {
	Time         string `json:"time"`
	SubID        uint32 `json:"subId"`
	SeqNum       uint32 `json:"seqNum"`
	ClientHandle uint32 `json:"clientHandle"`
	NodeID       string `json:"nodeId"`
	Value        string `json:"value"`
	Status       string `json:"status"`
}

type PollTask struct {
	ID         string `json:"id"`
	Enabled    bool   `json:"enabled"`
	NodeID     string `json:"nodeId"`
	IntervalMs int    `json:"intervalMs"`
	LastValue  string `json:"lastValue"`
	LastError  string `json:"lastError"`
	UpdatedAt  string `json:"updatedAt"`
}

type Client struct {
	host core.Host
	cert *AppCert

	mu          sync.RWMutex
	cfg         ClientConfig
	running     bool
	conn        net.Conn
	state       string
	lastError   string
	channelID   uint32
	tokenID     uint32
	policyURI   string
	secMode     uint32
	clientKeys  *ChannelKeys
	serverKeys  *ChannelKeys
	serverCert  []byte
	serverPub   *rsa.PublicKey
	serverNonce []byte
	sessionID   NodeID
	authToken   NodeID

	writeMu     sync.Mutex
	pendMu      sync.Mutex
	pending     map[uint32]chan []byte
	nextReqID   atomic.Uint32
	nextSeq     atomic.Uint32
	nextHandle  atomic.Uint32

	subsMu       sync.RWMutex
	activeSubs   map[uint32]bool
	handleToNode map[uint32]string
	lastAck      map[uint32]uint32
	changes      []DataChangeEvent
	pubActive    atomic.Bool

	pollsMu sync.RWMutex
	polls   []PollTask

	stopCh      chan struct{}
	reconnectCh chan struct{}
	wg          sync.WaitGroup

	requests      atomic.Uint64
	notifications atomic.Uint64
}

func NewClient(host core.Host) *Client {
	c := &Client{
		host:         host,
		cfg:          DefaultClientConfig(),
		state:        "stopped",
		pending:      make(map[uint32]chan []byte),
		activeSubs:   make(map[uint32]bool),
		handleToNode: make(map[uint32]string),
		lastAck:      make(map[uint32]uint32),
	}
	if host != nil && host.ConfigDir() != "" {
		certPath := filepath.Join(host.ConfigDir(), "opcua-certs", "client-cert.pem")
		keyPath := filepath.Join(host.ConfigDir(), "opcua-certs", "client-key.pem")
		cert, created, err := LoadOrCreateCert(certPath, keyPath, "ProtoSim OPC UA Client", "urn:protosim:opcua:client")
		if err != nil {
			c.cert, _ = GenerateSelfSignedCert("ProtoSim OPC UA Client", "urn:protosim:opcua:client")
			host.Log(core.FrameLog{Direction: core.DirSYS, FC: "CERT", Summary: fmt.Sprintf(core.Tr("持久化默认客户端证书失败，已回退内存证书: %v", "Failed to persist default client cert, using in-memory cert: %v"), err), IsError: true})
		} else {
			c.cert = cert
			if created {
				host.Log(core.FrameLog{Direction: core.DirSYS, FC: "CERT", Summary: fmt.Sprintf(core.Tr("已生成默认 OPC UA 客户端证书: %s", "Generated default OPC UA client cert: %s"), certPath)})
			} else {
				host.Log(core.FrameLog{Direction: core.DirSYS, FC: "CERT", Summary: fmt.Sprintf(core.Tr("已加载默认 OPC UA 客户端证书: %s", "Loaded default OPC UA client cert: %s"), certPath)})
			}
		}
	} else {
		c.cert, _ = GenerateSelfSignedCert("ProtoSim OPC UA Client", "urn:protosim:opcua:client")
	}
	return c
}

func (c *Client) GetConfig() ClientConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg
}

func (c *Client) Status() ClientStatus {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return ClientStatus{
		State:          c.state,
		EndpointURL:    c.cfg.endpointURL(),
		ChannelID:      c.channelID,
		TokenID:        c.tokenID,
		SessionID:      c.sessionID.String(),
		SecurityPolicy: c.cfg.SecurityPolicy,
		SecurityMode:   c.cfg.SecurityMode,
		LastError:      c.lastError,
		Requests:       c.requests.Load(),
		Notifications:  c.notifications.Load(),
	}
}

func (c *Client) emitStatus() {
	c.host.Emit("opcua:client_status", c.Status())
}

func (c *Client) ListChanges() []DataChangeEvent {
	c.subsMu.RLock()
	defer c.subsMu.RUnlock()
	out := make([]DataChangeEvent, len(c.changes))
	copy(out, c.changes)
	return out
}

func (c *Client) ListPolls() []PollTask {
	c.pollsMu.RLock()
	defer c.pollsMu.RUnlock()
	out := make([]PollTask, len(c.polls))
	copy(out, c.polls)
	return out
}

func (c *Client) SetPolls(tasks []PollTask) []PollTask {
	cleaned := make([]PollTask, 0, len(tasks))
	for i, t := range tasks {
		if strings.TrimSpace(t.NodeID) == "" {
			continue
		}
		if t.ID == "" {
			t.ID = fmt.Sprintf("uapoll-%d", i+1)
		}
		if t.IntervalMs < 200 {
			t.IntervalMs = 1000
		}
		cleaned = append(cleaned, t)
	}
	c.pollsMu.Lock()
	c.polls = cleaned
	c.pollsMu.Unlock()
	return c.ListPolls()
}

func (c *Client) TogglePoll(id string, enabled bool) bool {
	if id == "" {
		return false
	}
	c.pollsMu.Lock()
	found := false
	for i := range c.polls {
		if c.polls[i].ID == id {
			c.polls[i].Enabled = enabled
			found = true
			break
		}
	}
	c.pollsMu.Unlock()
	return found
}

func (c *Client) DeletePoll(id string) bool {
	if id == "" {
		return false
	}
	c.pollsMu.Lock()
	found := false
	for i := range c.polls {
		if c.polls[i].ID == id {
			c.polls = append(c.polls[:i], c.polls[i+1:]...)
			found = true
			break
		}
	}
	c.pollsMu.Unlock()
	return found
}

func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return errors.New(core.Tr("OPC UA 客户端已在运行中", "OPC UA client is already running"))
	}
	c.cfg = cfg
	c.running = true
	c.state = "reconnecting"
	c.lastError = ""
	c.stopCh = make(chan struct{})
	c.reconnectCh = make(chan struct{}, 1)
	c.mu.Unlock()

	if err := c.connectAll(); err != nil {
		c.mu.Lock()
		c.running = false
		c.state = "stopped"
		c.lastError = err.Error()
		close(c.stopCh)
		c.mu.Unlock()
		c.emitStatus()
		return err
	}

	c.wg.Add(3)
	go c.connManagerLoop()
	go c.publishLoop()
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
	conn := c.conn
	c.state = "stopped"
	c.mu.Unlock()

	if conn != nil {
		e := NewEncoder()
		e.NodeID(NumericNodeID(0, IDCloseSessionReq))
		e.RequestHeader(c.authToken, c.nextHandle.Add(1), 1000)
		e.Bool(true)
		if chunk, err := BuildSymChunk("MSG", 'F', c.channelID, c.tokenID, c.nextSeq.Add(1), c.nextReqID.Add(1), c.secMode, c.clientKeys, e.Bytes()); err == nil {
			_ = conn.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
			_, _ = conn.Write(chunk)
		}
		c.mu.Lock()
		c.conn = nil
		c.mu.Unlock()
		cloBody := NewEncoder()
		cloBody.NodeID(NumericNodeID(0, IDCloseSecureChannelReq))
		cloBody.RequestHeader(c.authToken, c.nextHandle.Add(1), 5000)
		if chunk, err := BuildSymChunk("CLO", 'F', c.channelID, c.tokenID, c.nextSeq.Add(1), c.nextReqID.Add(1), c.secMode, c.clientKeys, cloBody.Bytes()); err == nil {
			_ = conn.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
			_, _ = conn.Write(chunk)
		}
		_ = conn.Close()
	}
	c.failPending()
	c.wg.Wait()
	c.emitStatus()
	c.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "STOP", Summary: core.Tr("OPC UA 客户端已断开", "OPC UA client disconnected")})
	return nil
}

func (c *Client) Reconnect() error {
	c.mu.RLock()
	running := c.running
	ch := c.reconnectCh
	c.mu.RUnlock()
	if !running {
		return errors.New(core.Tr("客户端未启动", "Client is not started"))
	}
	c.mu.Lock()
	conn := c.conn
	c.conn = nil
	c.state = "reconnecting"
	c.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
	c.failPending()
	select {
	case ch <- struct{}{}:
	default:
	}
	c.emitStatus()
	return nil
}

func (c *Client) failPending() {
	c.pendMu.Lock()
	defer c.pendMu.Unlock()
	for k, ch := range c.pending {
		close(ch)
		delete(c.pending, k)
	}
}

func formatUACPError(stage string, f UACPFrame) error {
	if f.MsgType == "ERR" {
		code, reason, perr := ParseERR(f.Body)
		if perr == nil {
			return fmt.Errorf(core.Tr("%s 失败: UACP ERR %s (%s)", "%s failed: UACP ERR %s (%s)"), stage, StatusCodeName(code), reason)
		}
	}
	return fmt.Errorf(core.Tr("%s 失败: 收到非预期帧 %s (chunk=%c, %d B)", "%s failed: unexpected frame %s (chunk=%c, %d B)"), stage, f.MsgType, f.ChunkType, len(f.Raw))
}

// discoverServerCert fetches the server certificate via a temporary None GetEndpoints channel when Basic256Sha256 is requested.
func (c *Client) discoverServerCert(cfg ClientConfig) ([]byte, *rsa.PublicKey, error) {
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	conn, err := net.DialTimeout("tcp", addr, time.Duration(cfg.ConnectTimeoutMs)*time.Millisecond)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(time.Duration(cfg.ConnectTimeoutMs) * time.Millisecond))

	_, _ = conn.Write(BuildHEL(HelloMessage{ProtocolVersion: 0, ReceiveBufferSize: 65536, SendBufferSize: 65536, MaxMessageSize: 16 * 1024 * 1024, EndpointURL: cfg.endpointURL()}))
	f, err := ReadUACPFrame(conn, 16*1024*1024)
	if err != nil {
		return nil, nil, fmt.Errorf(core.Tr("发现证书时 ACK 失败: %w", "ACK failed during cert discovery: %w"), err)
	}
	if f.MsgType != "ACK" {
		return nil, nil, formatUACPError(core.Tr("发现证书时等待 ACK", "Waiting for ACK during cert discovery"), f)
	}
	opn := NewEncoder()
	opn.NodeID(NumericNodeID(0, IDOpenSecureChannelReq))
	opn.RequestHeader(NumericNodeID(0, 0), 1, 5000)
	opn.Uint32(0)
	opn.Uint32(TokenReqIssue)
	opn.Uint32(SecurityModeNone)
	opn.ByteString(nil)
	opn.Uint32(60000)
	chunk, _ := BuildOPNChunk(0, 1, 1, SecurityPolicyNone, nil, nil, nil, opn.Bytes())
	_, _ = conn.Write(chunk)
	rf, err := ReadUACPFrame(conn, 16*1024*1024)
	if err != nil {
		return nil, nil, fmt.Errorf(core.Tr("发现证书时 OPN 失败: %w", "OPN failed during cert discovery: %w"), err)
	}
	if rf.MsgType != "OPN" {
		return nil, nil, formatUACPError(core.Tr("发现证书时 OPN", "OPN during cert discovery"), rf)
	}
	po, err := ParseOPNChunk(rf.Raw, nil)
	if err != nil {
		return nil, nil, err
	}
	d := NewDecoder(po.Body)
	_ = d.NodeID()
	_, _ = d.ResponseHeader()
	_ = d.Uint32()
	chID := d.Uint32()
	tokID := d.Uint32()

	ge := NewEncoder()
	ge.NodeID(NumericNodeID(0, IDGetEndpointsReq))
	ge.RequestHeader(NumericNodeID(0, 0), 2, 5000)
	ge.String(cfg.endpointURL())
	ge.Int32(-1)
	ge.Int32(-1)
	sym, _ := BuildSymChunk("MSG", 'F', chID, tokID, 2, 2, SecurityModeNone, nil, ge.Bytes())
	_, _ = conn.Write(sym)
	mf, err := ReadUACPFrame(conn, 16*1024*1024)
	if err != nil {
		return nil, nil, fmt.Errorf(core.Tr("GetEndpoints 失败: %w", "GetEndpoints failed: %w"), err)
	}
	if mf.MsgType != "MSG" {
		return nil, nil, formatUACPError("GetEndpoints", mf)
	}
	ps, err := ParseSymChunk(mf.Raw, SecurityModeNone, nil)
	if err != nil {
		return nil, nil, err
	}
	eps := parseEndpointsResponse(ps.Body)
	for _, ep := range eps {
		if len(ep.certDER) > 0 {
			cert, perr := x509.ParseCertificate(ep.certDER)
			if perr == nil {
				if pub, ok := cert.PublicKey.(*rsa.PublicKey); ok {
					return ep.certDER, pub, nil
				}
			}
		}
	}
	return nil, nil, errors.New(core.Tr("服务端未返回 Basic256Sha256 证书", "Server did not return a Basic256Sha256 certificate"))
}

func (c *Client) connectAll() error {
	c.mu.RLock()
	cfg := c.cfg
	c.mu.RUnlock()

	policyURI := cfg.policyURI()
	mode := cfg.modeUint()

	var srvCert []byte
	var srvPub *rsa.PublicKey
	var srvThumb []byte
	if policyURI == SecurityPolicyBasic256Sha256 {
		var derr error
		srvCert, srvPub, derr = c.discoverServerCert(cfg)
		if derr != nil && strings.Contains(derr.Error(), "BadSecurityPolicyRejected") && c.host != nil && c.host.ConfigDir() != "" {
			defCertPath := filepath.Join(c.host.ConfigDir(), "opcua-certs", "server-cert.pem")
			if der, pub, _, lerr := loadCertFile(defCertPath); lerr == nil {
				srvCert, srvPub, derr = der, pub, nil
				c.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "CERT", Summary: fmt.Sprintf(core.Tr("发现通道被策略拒绝，已回退使用默认服务端证书: %s", "Discovery channel rejected by policy, falling back to default server cert: %s"), defCertPath)})
			}
		}
		if derr != nil {
			return fmt.Errorf(core.Tr("获取服务端安全证书失败: %w", "Failed to fetch server security certificate: %w"), derr)
		}
		srvThumb = CertThumbprintSHA1(srvCert)
	}

	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	conn, err := net.DialTimeout("tcp", addr, time.Duration(cfg.ConnectTimeoutMs)*time.Millisecond)
	if err != nil {
		return fmt.Errorf(core.Tr("连接 %s 失败: %w", "Failed to connect to %s: %w"), addr, err)
	}
	_ = conn.SetDeadline(time.Now().Add(time.Duration(cfg.RequestTimeoutMs) * time.Millisecond))

	// Step 1: HEL -> ACK
	hel := BuildHEL(HelloMessage{ProtocolVersion: 0, ReceiveBufferSize: 65536, SendBufferSize: 65536, MaxMessageSize: 16 * 1024 * 1024, EndpointURL: cfg.endpointURL()})
	if _, err := conn.Write(hel); err != nil {
		_ = conn.Close()
		return err
	}
	c.host.Log(core.FrameLog{Direction: core.DirTX, Peer: addr, FC: "HEL", Summary: "UACP HEL " + cfg.endpointURL(), RawHex: FormatHex(hel), Fields: DescribeUACPFields(hel, "Hello")})
	af, err := ReadUACPFrame(conn, 16*1024*1024)
	if err != nil {
		_ = conn.Close()
		return err
	}
	if af.MsgType == "ERR" {
		code, reason, _ := ParseERR(af.Body)
		_ = conn.Close()
		return fmt.Errorf("UACP ERR: %s (%s)", StatusCodeName(code), reason)
	}
	c.host.Log(core.FrameLog{Direction: core.DirRX, Peer: addr, FC: "ACK", Summary: "UACP ACK", RawHex: FormatHex(af.Raw), Fields: DescribeUACPFields(af.Raw, "Acknowledge")})

	// Step 2: OpenSecureChannel (OPN)
	var clientNonce []byte
	if policyURI != SecurityPolicyNone {
		clientNonce = RandomNonce(32)
	}
	opnEnc := NewEncoder()
	opnEnc.NodeID(NumericNodeID(0, IDOpenSecureChannelReq))
	opnEnc.RequestHeader(NumericNodeID(0, 0), c.nextHandle.Add(1), 5000)
	opnEnc.Uint32(0)
	opnEnc.Uint32(TokenReqIssue)
	opnEnc.Uint32(mode)
	opnEnc.ByteString(clientNonce)
	opnEnc.Uint32(600000)

	opnChunk, err := BuildOPNChunk(0, c.nextSeq.Add(1), c.nextReqID.Add(1), policyURI, c.cert, srvPub, srvThumb, opnEnc.Bytes())
	if err != nil {
		_ = conn.Close()
		return err
	}
	if _, err := conn.Write(opnChunk); err != nil {
		_ = conn.Close()
		return err
	}
	c.host.Log(core.FrameLog{Direction: core.DirTX, Peer: addr, FC: "OPN", Summary: fmt.Sprintf("OpenSecureChannel %s/%s", cfg.SecurityPolicy, cfg.SecurityMode), RawHex: FormatHex(opnChunk), Fields: DescribeUACPFields(opnChunk, "OpenSecureChannel")})

	rf, err := ReadUACPFrame(conn, 16*1024*1024)
	if err != nil {
		_ = conn.Close()
		return err
	}
	if rf.MsgType == "ERR" {
		code, reason, _ := ParseERR(rf.Body)
		_ = conn.Close()
		return fmt.Errorf("OPN ERR: %s (%s)", StatusCodeName(code), reason)
	}
	po, err := ParseOPNChunk(rf.Raw, c.cert)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf(core.Tr("解析 OPN 响应失败: %w", "Failed to parse OPN response: %w"), err)
	}
	od := NewDecoder(po.Body)
	_ = od.NodeID()
	_, status := od.ResponseHeader()
	if status != StatusGood {
		_ = conn.Close()
		return fmt.Errorf(core.Tr("OpenSecureChannel 失败: %s", "OpenSecureChannel failed: %s"), StatusCodeName(status))
	}
	_ = od.Uint32()
	chID := od.Uint32()
	tokID := od.Uint32()
	_ = od.DateTime()
	_ = od.Uint32()
	srvNonce := od.ByteString()

	var ck, sk *ChannelKeys
	if policyURI != SecurityPolicyNone {
		k1, k2 := DeriveChannelKeys(clientNonce, srvNonce)
		ck = &k1
		sk = &k2
	}
	_ = conn.SetDeadline(time.Time{})

	c.mu.Lock()
	c.conn = conn
	c.channelID = chID
	c.tokenID = tokID
	c.policyURI = policyURI
	c.secMode = mode
	c.clientKeys = ck
	c.serverKeys = sk
	c.serverCert = srvCert
	c.serverPub = srvPub
	c.state = "connected"
	c.lastError = ""
	c.mu.Unlock()

	c.wg.Add(1)
	go c.readLoop(conn, addr, mode, sk)

	// Step 3: CreateSession
	sessNonce := RandomNonce(32)
	cs := NewEncoder()
	cs.NodeID(NumericNodeID(0, IDCreateSessionReq))
	cs.RequestHeader(NumericNodeID(0, 0), c.nextHandle.Add(1), 5000)
	cs.String("urn:protosim:opcua:client")
	cs.String("urn:protosim:opcua")
	cs.LocalizedText(LocalizedText{Locale: "en", Text: "ProtoSim OPC UA Client"})
	cs.Uint32(1) // Client
	cs.String("")
	cs.String("")
	cs.Int32(-1)
	cs.String("")
	cs.String(cfg.endpointURL())
	cs.String("ProtoSimSession")
	cs.ByteString(sessNonce)
	if policyURI != SecurityPolicyNone {
		cs.ByteString(c.cert.CertDER)
	} else {
		cs.ByteString(nil)
	}
	cs.Float64(60000)
	cs.Uint32(16 * 1024 * 1024)

	csResp, err := c.callService(IDCreateSessionReq, cs.Bytes())
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf(core.Tr("CreateSession 失败: %w", "CreateSession failed: %w"), err)
	}
	csd := NewDecoder(csResp)
	tid := csd.NodeID()
	_, st := csd.ResponseHeader()
	if tid.Num == IDServiceFault || st != StatusGood {
		_ = conn.Close()
		return fmt.Errorf(core.Tr("CreateSession 拒绝: %s", "CreateSession rejected: %s"), StatusCodeName(st))
	}
	sessID := csd.NodeID()
	authTok := csd.NodeID()
	_ = csd.Float64()
	createSrvNonce := csd.ByteString()
	createSrvCert := csd.ByteString()
	if len(createSrvCert) > 0 {
		srvCert = createSrvCert
		if cc, perr := x509.ParseCertificate(srvCert); perr == nil {
			if pub, ok := cc.PublicKey.(*rsa.PublicKey); ok {
				srvPub = pub
			}
		}
	}

	c.mu.Lock()
	c.sessionID = sessID
	c.authToken = authTok
	c.serverNonce = createSrvNonce
	c.serverCert = srvCert
	c.serverPub = srvPub
	c.mu.Unlock()

	// Step 4: ActivateSession
	as := NewEncoder()
	as.NodeID(NumericNodeID(0, IDActivateSessionReq))
	as.RequestHeader(authTok, c.nextHandle.Add(1), 5000)
	if policyURI != SecurityPolicyNone && len(srvCert) > 0 {
		sigData := append(append([]byte(nil), srvCert...), createSrvNonce...)
		sig, serr := AsymSignRSASHA256(c.cert.PrivateKey, sigData)
		if serr != nil {
			_ = conn.Close()
			return serr
		}
		as.String(AlgRSASHA256)
		as.ByteString(sig)
	} else {
		as.String("")
		as.ByteString(nil)
	}
	as.Int32(-1) // clientSoftwareCertificates
	as.Int32(1)
	as.String("en")
	if cfg.AuthMode == "username" {
		ut := NewEncoder()
		ut.String("username")
		ut.String(cfg.Username)
		if srvPub != nil && len(createSrvNonce) > 0 {
			encPW, perr := EncryptUserPassword(srvPub, cfg.Password, createSrvNonce)
			if perr != nil {
				_ = conn.Close()
				return perr
			}
			ut.ByteString(encPW)
			ut.String(AlgRSAOAEP)
		} else {
			ut.ByteString([]byte(cfg.Password))
			ut.String("")
		}
		as.ExtensionObject(ExtensionObject{TypeID: NumericNodeID(0, IDUserNameIdentityToken), Encoding: 0x01, Body: ut.Bytes()})
	} else {
		ut := NewEncoder()
		ut.String("anonymous")
		as.ExtensionObject(ExtensionObject{TypeID: NumericNodeID(0, IDAnonymousIdentityToken), Encoding: 0x01, Body: ut.Bytes()})
	}
	as.String("")
	as.ByteString(nil)

	asResp, err := c.callService(IDActivateSessionReq, as.Bytes())
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf(core.Tr("ActivateSession 失败: %w", "ActivateSession failed: %w"), err)
	}
	asd := NewDecoder(asResp)
	atid := asd.NodeID()
	_, ast := asd.ResponseHeader()
	if atid.Num == IDServiceFault || ast != StatusGood {
		_ = conn.Close()
		return fmt.Errorf(core.Tr("ActivateSession 拒绝: %s", "ActivateSession rejected: %s"), StatusCodeName(ast))
	}

	c.emitStatus()
	c.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		Peer:      addr,
		FC:        "CONN",
		Summary:   fmt.Sprintf(core.Tr("OPC UA 会话已激活 (ch=%d, session=%s, policy=%s/%s)", "OPC UA session activated (ch=%d, session=%s, policy=%s/%s)"), chID, sessID.String(), cfg.SecurityPolicy, cfg.SecurityMode),
	})
	return nil
}

func (c *Client) readLoop(conn net.Conn, peer string, mode uint32, serverKeys *ChannelKeys) {
	defer c.wg.Done()
	var reasm []byte
	var discErr error
	for {
		f, err := ReadUACPFrame(conn, 16*1024*1024)
		if err != nil {
			discErr = err
			break
		}
		if f.MsgType == "ERR" {
			code, reason, _ := ParseERR(f.Body)
			discErr = fmt.Errorf("UACP ERR %s: %s", StatusCodeName(code), reason)
			break
		}
		if f.MsgType != "MSG" {
			continue
		}
		sym, err := ParseSymChunk(f.Raw, mode, serverKeys)
		if err != nil {
			discErr = err
			break
		}
		reasm = append(reasm, sym.Body...)
		if f.ChunkType == 'C' {
			continue
		}
		body := reasm
		reasm = nil

		d := NewDecoder(body)
		tid := d.NodeID()
		if tid.Num != IDPublishRes {
			c.host.Log(core.FrameLog{Direction: core.DirRX, Peer: peer, FC: ServiceName(tid.Num), Summary: fmt.Sprintf(core.Tr("%s 响应 (reqId=%d, %d B)", "%s response (reqId=%d, %d B)"), ServiceName(tid.Num), sym.ReqID, len(body)), RawHex: FormatHex(body), Fields: DescribeServiceBodyFields(body, tid.Num, sym.ReqID), IsError: tid.Num == IDServiceFault})
		}
		c.pendMu.Lock()
		ch := c.pending[sym.ReqID]
		delete(c.pending, sym.ReqID)
		c.pendMu.Unlock()
		if ch != nil {
			ch <- body
			close(ch)
		}
	}

	_ = conn.Close()
	c.failPending()
	c.mu.Lock()
	if c.conn != conn {
		c.mu.Unlock()
		return
	}
	c.conn = nil
	running := c.running
	autoRec := c.cfg.AutoReconnect
	if running {
		msg := fmt.Sprintf(core.Tr("与 OPC UA 服务端 %s 的连接已断开", "Disconnected from OPC UA server %s"), peer)
		if discErr != nil {
			msg = fmt.Sprintf(core.Tr("与 OPC UA 服务端 %s 的连接已断开: %v", "Disconnected from OPC UA server %s: %v"), peer, discErr)
		}
		c.lastError = msg
		if autoRec {
			c.state = "reconnecting"
		} else {
			c.state = "disconnected"
		}
		c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: peer, FC: "DISC", Summary: msg, IsError: true})
	}
	ch := c.reconnectCh
	c.mu.Unlock()
	c.emitStatus()
	if running && autoRec {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

func (c *Client) connManagerLoop() {
	defer c.wg.Done()
	for {
		select {
		case <-c.stopCh:
			return
		case <-c.reconnectCh:
		}
		for {
			c.mu.RLock()
			interval := time.Duration(c.cfg.ReconnectIntervalMs) * time.Millisecond
			c.mu.RUnlock()
			t := time.NewTimer(interval)
			select {
			case <-c.stopCh:
				t.Stop()
				return
			case <-t.C:
			}
			c.mu.RLock()
			running := c.running
			connected := c.conn != nil
			autoRec := c.cfg.AutoReconnect
			c.mu.RUnlock()
			if !running || connected {
				break
			}
			if !autoRec {
				c.mu.Lock()
				c.state = "disconnected"
				c.mu.Unlock()
				c.emitStatus()
				break
			}
			if err := c.connectAll(); err != nil {
				c.mu.Lock()
				c.state = "reconnecting"
				c.lastError = err.Error()
				c.mu.Unlock()
				c.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "RECONN", Summary: fmt.Sprintf(core.Tr("OPC UA 重连失败: %v", "OPC UA reconnect failed: %v"), err), IsError: true})
				c.emitStatus()
				continue
			}
			c.host.Log(core.FrameLog{Direction: core.DirSYS, FC: "RECONN", Summary: core.Tr("OPC UA 重新连接成功", "OPC UA reconnected successfully")})
			break
		}
	}
}

func (c *Client) callService(reqTypeID uint32, body []byte) ([]byte, error) {
	c.mu.RLock()
	conn := c.conn
	chID := c.channelID
	tokID := c.tokenID
	mode := c.secMode
	keys := c.clientKeys
	timeout := time.Duration(c.cfg.RequestTimeoutMs) * time.Millisecond
	c.mu.RUnlock()
	if conn == nil {
		return nil, errors.New(core.Tr("未连接至 OPC UA 服务端", "Not connected to OPC UA server"))
	}
	reqID := c.nextReqID.Add(1)
	chunk, err := BuildSymChunk("MSG", 'F', chID, tokID, c.nextSeq.Add(1), reqID, mode, keys, body)
	if err != nil {
		return nil, err
	}
	ch := make(chan []byte, 1)
	c.pendMu.Lock()
	c.pending[reqID] = ch
	c.pendMu.Unlock()

	c.writeMu.Lock()
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err = conn.Write(chunk)
	c.writeMu.Unlock()
	if err != nil {
		c.pendMu.Lock()
		delete(c.pending, reqID)
		c.pendMu.Unlock()
		return nil, err
	}
	c.requests.Add(1)
	if reqTypeID != IDPublishReq {
		c.host.Log(core.FrameLog{Direction: core.DirTX, Peer: conn.RemoteAddr().String(), FC: ServiceName(reqTypeID), Summary: fmt.Sprintf(core.Tr("%s 请求 (reqId=%d, %d B)", "%s request (reqId=%d, %d B)"), ServiceName(reqTypeID), reqID, len(body)), RawHex: FormatHex(chunk), Fields: DescribeUACPFields(chunk, ServiceName(reqTypeID))})
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case resp, ok := <-ch:
		if !ok {
			return nil, errors.New(core.Tr("连接已断开", "Connection closed"))
		}
		return resp, nil
	case <-timer.C:
		c.pendMu.Lock()
		delete(c.pending, reqID)
		c.pendMu.Unlock()
		return nil, fmt.Errorf(core.Tr("%s 超时", "%s timed out"), ServiceName(reqTypeID))
	case <-c.stopCh:
		return nil, errors.New(core.Tr("客户端已停止", "Client is stopped"))
	}
}

// --- Service Methods ---

type EndpointInfo struct {
	URL            string `json:"url"`
	SecurityPolicy string `json:"securityPolicy"`
	SecurityMode   string `json:"securityMode"`
	certDER        []byte
}

func parseEndpointsResponse(body []byte) []EndpointInfo {
	d := NewDecoder(body)
	tid := d.NodeID()
	if tid.Num == IDServiceFault {
		return nil
	}
	_, _ = d.ResponseHeader()
	n := d.Int32()
	var out []EndpointInfo
	for i := int32(0); i < n && d.Err() == nil; i++ {
		epURL := d.String()
		// ApplicationDescription
		_ = d.String()
		_ = d.String()
		_ = d.LocalizedText()
		_ = d.Uint32()
		_ = d.String()
		_ = d.String()
		if dn := d.Int32(); dn > 0 {
			for j := int32(0); j < dn; j++ {
				_ = d.String()
			}
		}
		cert := d.ByteString()
		mode := d.Uint32()
		pol := d.String()
		if un := d.Int32(); un > 0 {
			for j := int32(0); j < un; j++ {
				_ = d.String()
				_ = d.Uint32()
				_ = d.String()
				_ = d.String()
				_ = d.String()
			}
		}
		_ = d.String() // transportProfileUri
		_ = d.Byte()   // securityLevel
		ms := "None"
		if mode == SecurityModeSign {
			ms = "Sign"
		} else if mode == SecurityModeSignAndEncrypt {
			ms = "SignAndEncrypt"
		}
		out = append(out, EndpointInfo{URL: epURL, SecurityPolicy: shortPolicy(pol), SecurityMode: ms, certDER: cert})
	}
	return out
}

func (c *Client) GetEndpoints() ([]EndpointInfo, error) {
	e := NewEncoder()
	e.NodeID(NumericNodeID(0, IDGetEndpointsReq))
	e.RequestHeader(c.authToken, c.nextHandle.Add(1), 5000)
	e.String(c.GetConfig().endpointURL())
	e.Int32(-1)
	e.Int32(-1)
	resp, err := c.callService(IDGetEndpointsReq, e.Bytes())
	if err != nil {
		return nil, err
	}
	return parseEndpointsResponse(resp), nil
}

func (c *Client) Browse(nodeIDStr string, maxRefs uint32) (map[string]any, error) {
	nid, err := ParseNodeID(nodeIDStr)
	if err != nil {
		return nil, err
	}
	e := NewEncoder()
	e.NodeID(NumericNodeID(0, IDBrowseReq))
	e.RequestHeader(c.authToken, c.nextHandle.Add(1), 5000)
	e.NodeID(NumericNodeID(0, 0))
	e.DateTime(time.Time{})
	e.Uint32(0)
	e.Uint32(maxRefs)
	e.Int32(1)
	e.NodeID(nid)
	e.Uint32(BrowseDirForward)
	e.NodeID(NumericNodeID(0, NodeHierarchicalRefs))
	e.Bool(true)
	e.Uint32(0) // all node classes
	e.Uint32(0x3F)
	resp, err := c.callService(IDBrowseReq, e.Bytes())
	if err != nil {
		return nil, err
	}
	return decodeBrowseResp(resp)
}

func decodeBrowseResp(resp []byte) (map[string]any, error) {
	d := NewDecoder(resp)
	tid := d.NodeID()
	_, st := d.ResponseHeader()
	if tid.Num == IDServiceFault || st != StatusGood {
		return nil, fmt.Errorf(core.Tr("Browse 失败: %s", "Browse failed: %s"), StatusCodeName(st))
	}
	_ = d.Int32()
	rst := d.Uint32()
	cp := d.ByteString()
	rn := d.Int32()
	refs := make([]map[string]any, 0, rn)
	for i := int32(0); i < rn && d.Err() == nil; i++ {
		_ = d.NodeID()
		isFwd := d.Bool()
		target := d.ExpandedNodeID()
		bn := d.QualifiedName()
		dn := d.LocalizedText()
		nc := d.Uint32()
		_ = d.ExpandedNodeID()
		ncName := "Object"
		switch nc {
		case NodeClassVariable:
			ncName = "Variable"
		case NodeClassMethod:
			ncName = "Method"
		}
		refs = append(refs, map[string]any{
			"nodeId":      target.String(),
			"browseName":  bn.String(),
			"displayName": dn.Text,
			"nodeClass":   ncName,
			"isForward":   isFwd,
		})
	}
	return map[string]any{
		"status":            StatusCodeName(rst),
		"continuationPoint": string(cp),
		"refs":              refs,
	}, nil
}

func (c *Client) Read(nodeIDStr string, attrID uint32) (map[string]any, error) {
	nid, err := ParseNodeID(nodeIDStr)
	if err != nil {
		return nil, err
	}
	if attrID == 0 {
		attrID = AttrValue
	}
	e := NewEncoder()
	e.NodeID(NumericNodeID(0, IDReadReq))
	e.RequestHeader(c.authToken, c.nextHandle.Add(1), 5000)
	e.Float64(0)
	e.Uint32(2) // Both timestamps
	e.Int32(1)
	e.NodeID(nid)
	e.Uint32(attrID)
	e.String("")
	e.QualifiedName(QualifiedName{})
	resp, err := c.callService(IDReadReq, e.Bytes())
	if err != nil {
		return nil, err
	}
	d := NewDecoder(resp)
	tid := d.NodeID()
	_, st := d.ResponseHeader()
	if tid.Num == IDServiceFault || st != StatusGood {
		return nil, fmt.Errorf(core.Tr("Read 失败: %s", "Read failed: %s"), StatusCodeName(st))
	}
	_ = d.Int32()
	dv := d.DataValue()
	if dv.Status != StatusGood {
		return map[string]any{"nodeId": nodeIDStr, "status": StatusCodeName(dv.Status), "value": "", "dataType": ""}, nil
	}
	return map[string]any{
		"nodeId":   nodeIDStr,
		"dataType": DataTypeIDToName(dv.Value.Type),
		"value":    dv.Value.Display(),
		"status":   StatusCodeName(dv.Status),
		"sourceTs": dv.SourceTS.Local().Format("2006-01-02 15:04:05.000"),
	}, nil
}

func (c *Client) Write(nodeIDStr, dataType, valStr string) (map[string]any, error) {
	nid, err := ParseNodeID(nodeIDStr)
	if err != nil {
		return nil, err
	}
	v, err := ParseVariantString(dataType, valStr)
	if err != nil {
		return nil, err
	}
	e := NewEncoder()
	e.NodeID(NumericNodeID(0, IDWriteReq))
	e.RequestHeader(c.authToken, c.nextHandle.Add(1), 5000)
	e.Int32(1)
	e.NodeID(nid)
	e.Uint32(AttrValue)
	e.String("")
	e.DataValue(DataValue{HasValue: true, Value: v})
	resp, err := c.callService(IDWriteReq, e.Bytes())
	if err != nil {
		return nil, err
	}
	d := NewDecoder(resp)
	tid := d.NodeID()
	_, st := d.ResponseHeader()
	if tid.Num == IDServiceFault || st != StatusGood {
		return nil, fmt.Errorf(core.Tr("Write 失败: %s", "Write failed: %s"), StatusCodeName(st))
	}
	_ = d.Int32()
	rst := d.Uint32()
	if rst != StatusGood {
		return nil, fmt.Errorf(core.Tr("写入 %s 被拒绝: %s", "Write to %s rejected: %s"), nodeIDStr, StatusCodeName(rst))
	}
	return map[string]any{"ok": true, "status": StatusCodeName(rst)}, nil
}

func (c *Client) HistoryRead(nodeIDStr string, maxVals uint32) (map[string]any, error) {
	nid, err := ParseNodeID(nodeIDStr)
	if err != nil {
		return nil, err
	}
	det := NewEncoder()
	det.Bool(false)
	det.DateTime(time.Time{})
	det.DateTime(time.Time{})
	det.Uint32(maxVals)
	det.Bool(false)

	e := NewEncoder()
	e.NodeID(NumericNodeID(0, IDHistoryReadReq))
	e.RequestHeader(c.authToken, c.nextHandle.Add(1), 5000)
	e.ExtensionObject(ExtensionObject{TypeID: NumericNodeID(0, IDReadRawModifiedDetails), Encoding: 0x01, Body: det.Bytes()})
	e.Uint32(2)
	e.Bool(false)
	e.Int32(1)
	e.NodeID(nid)
	e.String("")
	e.QualifiedName(QualifiedName{})
	e.ByteString(nil)
	resp, err := c.callService(IDHistoryReadReq, e.Bytes())
	if err != nil {
		return nil, err
	}
	d := NewDecoder(resp)
	tid := d.NodeID()
	_, st := d.ResponseHeader()
	if tid.Num == IDServiceFault || st != StatusGood {
		return nil, fmt.Errorf(core.Tr("HistoryRead 失败: %s", "HistoryRead failed: %s"), StatusCodeName(st))
	}
	_ = d.Int32()
	rst := d.Uint32()
	_ = d.ByteString()
	eo := d.ExtensionObject()
	if rst != StatusGood {
		return nil, fmt.Errorf(core.Tr("历史读取失败: %s", "History read failed: %s"), StatusCodeName(rst))
	}
	rows := []map[string]any{}
	if eo.TypeID.Num == IDHistoryData {
		hd := NewDecoder(eo.Body)
		n := hd.Int32()
		for i := int32(0); i < n && hd.Err() == nil; i++ {
			dv := hd.DataValue()
			rows = append(rows, map[string]any{
				"time":   dv.SourceTS.Local().Format("2006-01-02 15:04:05.000"),
				"value":  dv.Value.Display(),
				"status": StatusCodeName(dv.Status),
			})
		}
	}
	return map[string]any{"nodeId": nodeIDStr, "count": len(rows), "values": rows}, nil
}

func (c *Client) CallMethod(objIDStr, methodIDStr string, args []struct {
	DataType string `json:"dataType"`
	Value    string `json:"value"`
}) (map[string]any, error) {
	oid, err := ParseNodeID(objIDStr)
	if err != nil {
		return nil, err
	}
	mid, err := ParseNodeID(methodIDStr)
	if err != nil {
		return nil, err
	}
	e := NewEncoder()
	e.NodeID(NumericNodeID(0, IDCallReq))
	e.RequestHeader(c.authToken, c.nextHandle.Add(1), 5000)
	e.Int32(1)
	e.NodeID(oid)
	e.NodeID(mid)
	e.Int32(int32(len(args)))
	for _, a := range args {
		v, verr := ParseVariantString(a.DataType, a.Value)
		if verr != nil {
			return nil, verr
		}
		e.Variant(v)
	}
	resp, err := c.callService(IDCallReq, e.Bytes())
	if err != nil {
		return nil, err
	}
	d := NewDecoder(resp)
	tid := d.NodeID()
	_, st := d.ResponseHeader()
	if tid.Num == IDServiceFault || st != StatusGood {
		return nil, fmt.Errorf(core.Tr("Call 失败: %s", "Call failed: %s"), StatusCodeName(st))
	}
	_ = d.Int32()
	rst := d.Uint32()
	if inN := d.Int32(); inN > 0 {
		for i := int32(0); i < inN; i++ {
			_ = d.Uint32()
		}
	}
	if di := d.Int32(); di > 0 {
		for i := int32(0); i < di; i++ {
			d.DiagnosticInfo()
		}
	}
	on := d.Int32()
	outs := make([]string, 0, on)
	for i := int32(0); i < on; i++ {
		outs = append(outs, d.Variant().Display())
	}
	if rst != StatusGood {
		return nil, fmt.Errorf(core.Tr("方法执行失败: %s", "Method execution failed: %s"), StatusCodeName(rst))
	}
	return map[string]any{"status": StatusCodeName(rst), "outputs": outs}, nil
}

func (c *Client) CreateSubscription(pubIntervalMs float64) (uint32, error) {
	if pubIntervalMs < 100 {
		pubIntervalMs = 500
	}
	e := NewEncoder()
	e.NodeID(NumericNodeID(0, IDCreateSubscriptionReq))
	e.RequestHeader(c.authToken, c.nextHandle.Add(1), 5000)
	e.Float64(pubIntervalMs)
	e.Uint32(60)
	e.Uint32(10)
	e.Uint32(100)
	e.Bool(true)
	e.Byte(0)
	resp, err := c.callService(IDCreateSubscriptionReq, e.Bytes())
	if err != nil {
		return 0, err
	}
	d := NewDecoder(resp)
	tid := d.NodeID()
	_, st := d.ResponseHeader()
	if tid.Num == IDServiceFault || st != StatusGood {
		return 0, fmt.Errorf(core.Tr("CreateSubscription 失败: %s", "CreateSubscription failed: %s"), StatusCodeName(st))
	}
	subID := d.Uint32()
	c.subsMu.Lock()
	c.activeSubs[subID] = true
	c.subsMu.Unlock()
	c.pubActive.Store(true)
	return subID, nil
}

func (c *Client) AddMonitoredItem(subID uint32, nodeIDStr string, deadband float64) (uint32, error) {
	nid, err := ParseNodeID(nodeIDStr)
	if err != nil {
		return 0, err
	}
	ch := c.nextHandle.Add(1)
	e := NewEncoder()
	e.NodeID(NumericNodeID(0, IDCreateMonitoredItemsReq))
	e.RequestHeader(c.authToken, c.nextHandle.Add(1), 5000)
	e.Uint32(subID)
	e.Uint32(2)
	e.Int32(1)
	e.NodeID(nid)
	e.Uint32(AttrValue)
	e.String("")
	e.QualifiedName(QualifiedName{})
	e.Uint32(2) // Reporting
	e.Uint32(ch)
	e.Float64(500)
	if deadband > 0 {
		fe := NewEncoder()
		fe.Uint32(1) // StatusValue
		fe.Uint32(1) // Absolute
		fe.Float64(deadband)
		e.ExtensionObject(ExtensionObject{TypeID: NumericNodeID(0, IDDataChangeFilter), Encoding: 0x01, Body: fe.Bytes()})
	} else {
		e.ExtensionObject(ExtensionObject{TypeID: NumericNodeID(0, 0), Encoding: 0})
	}
	e.Uint32(10)
	e.Bool(true)
	resp, err := c.callService(IDCreateMonitoredItemsReq, e.Bytes())
	if err != nil {
		return 0, err
	}
	d := NewDecoder(resp)
	tid := d.NodeID()
	_, st := d.ResponseHeader()
	if tid.Num == IDServiceFault || st != StatusGood {
		return 0, fmt.Errorf(core.Tr("CreateMonitoredItems 失败: %s", "CreateMonitoredItems failed: %s"), StatusCodeName(st))
	}
	_ = d.Int32()
	rst := d.Uint32()
	miID := d.Uint32()
	if rst != StatusGood {
		return 0, fmt.Errorf(core.Tr("添加监控项失败: %s", "Failed to add monitored item: %s"), StatusCodeName(rst))
	}
	c.subsMu.Lock()
	c.handleToNode[ch] = nodeIDStr
	c.subsMu.Unlock()
	return miID, nil
}

func (c *Client) publishLoop() {
	defer c.wg.Done()
	for {
		select {
		case <-c.stopCh:
			return
		default:
		}
		if !c.pubActive.Load() {
			time.Sleep(200 * time.Millisecond)
			continue
		}
		c.mu.RLock()
		connected := c.conn != nil
		tok := c.authToken
		c.mu.RUnlock()
		if !connected {
			time.Sleep(300 * time.Millisecond)
			continue
		}
		e := NewEncoder()
		e.NodeID(NumericNodeID(0, IDPublishReq))
		e.RequestHeader(tok, c.nextHandle.Add(1), 2500)
		c.subsMu.RLock()
		acks := make([][2]uint32, 0, len(c.lastAck))
		for sid, seq := range c.lastAck {
			acks = append(acks, [2]uint32{sid, seq})
		}
		c.subsMu.RUnlock()
		e.Int32(int32(len(acks)))
		for _, a := range acks {
			e.Uint32(a[0])
			e.Uint32(a[1])
		}
		resp, err := c.callService(IDPublishReq, e.Bytes())
		if err != nil {
			time.Sleep(300 * time.Millisecond)
			continue
		}
		d := NewDecoder(resp)
		tid := d.NodeID()
		_, st := d.ResponseHeader()
		if tid.Num == IDServiceFault || st != StatusGood {
			if st == StatusBadNoSubscription {
				c.pubActive.Store(false)
			}
			time.Sleep(300 * time.Millisecond)
			continue
		}
		subID := d.Uint32()
		if an := d.Int32(); an > 0 {
			for i := int32(0); i < an; i++ {
				_ = d.Uint32()
			}
		}
		_ = d.Bool() // moreNotifications
		seq := d.Uint32()
		_ = d.DateTime()
		nn := d.Int32()
		if nn > 0 {
			c.subsMu.Lock()
			c.lastAck[subID] = seq
			for i := int32(0); i < nn && d.Err() == nil; i++ {
				eo := d.ExtensionObject()
				if eo.TypeID.Num != IDDataChangeNotification {
					continue
				}
				nd := NewDecoder(eo.Body)
				mn := nd.Int32()
				for j := int32(0); j < mn && nd.Err() == nil; j++ {
					ch := nd.Uint32()
					dv := nd.DataValue()
					c.notifications.Add(1)
					ev := DataChangeEvent{
						Time:         time.Now().Format("15:04:05.000"),
						SubID:        subID,
						SeqNum:       seq,
						ClientHandle: ch,
						NodeID:       c.handleToNode[ch],
						Value:        dv.Value.Display(),
						Status:       StatusCodeName(dv.Status),
					}
					c.changes = append([]DataChangeEvent{ev}, c.changes...)
					if len(c.changes) > 200 {
						c.changes = c.changes[:200]
					}
				}
			}
			c.subsMu.Unlock()
			c.host.Emit("opcua:data_changes", c.ListChanges())
		}
	}
}

func (c *Client) pollLoop() {
	defer c.wg.Done()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	lastRun := make(map[string]time.Time)
	for {
		select {
		case <-c.stopCh:
			return
		case now := <-ticker.C:
			c.mu.RLock()
			connected := c.conn != nil
			c.mu.RUnlock()
			if !connected {
				continue
			}
			c.pollsMu.RLock()
			snap := make([]PollTask, len(c.polls))
			copy(snap, c.polls)
			c.pollsMu.RUnlock()
			changed := false
			activeIDs := make(map[string]struct{}, len(snap))
			for _, task := range snap {
				activeIDs[task.ID] = struct{}{}
				if !task.Enabled {
					continue
				}
				if last, ok := lastRun[task.ID]; ok && now.Sub(last) < time.Duration(task.IntervalMs)*time.Millisecond {
					continue
				}
				lastRun[task.ID] = now
				res, err := c.Read(task.NodeID, AttrValue)
				c.pollsMu.Lock()
				for i := range c.polls {
					if c.polls[i].ID == task.ID {
						if c.polls[i].Enabled {
							c.polls[i].UpdatedAt = now.Format("15:04:05.000")
							if err != nil {
								c.polls[i].LastError = err.Error()
								c.polls[i].LastValue = ""
							} else {
								c.polls[i].LastError = ""
								c.polls[i].LastValue = fmt.Sprintf("%v (%v)", res["value"], res["status"])
							}
							changed = true
						}
						break
					}
				}
				c.pollsMu.Unlock()
			}
			for id := range lastRun {
				if _, ok := activeIDs[id]; !ok {
					delete(lastRun, id)
				}
			}
			if changed {
				c.host.Emit("opcua:polls", c.ListPolls())
			}
		}
	}
}
