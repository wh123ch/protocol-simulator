package radius

import (
	"crypto/rand"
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

type PAPAuthRequest struct {
	Username    string `json:"username"`
	Password    string `json:"password"`
	StateHex    string `json:"stateHex"`
	CalledID    string `json:"calledId"`
	CallingID   string `json:"callingId"`
	VendorID    uint32 `json:"vendorId"`
	VendorType  uint8  `json:"vendorType"`
	VendorValue string `json:"vendorValue"`
}

type CHAPAuthRequest struct {
	Username     string `json:"username"`
	Password     string `json:"password"`
	CHAPID       uint8  `json:"chapId"`
	ChallengeHex string `json:"challengeHex"` // optional; if empty uses Request Authenticator
}

type AcctRequest struct {
	Username       string `json:"username"`
	SessionID      string `json:"sessionId"`
	StatusType     uint32 `json:"statusType"` // 1=Start, 2=Stop, 3=Interim-Update, 7=On, 8=Off
	FramedIP       string `json:"framedIp"`
	CallingID      string `json:"callingId"`
	InputOctets    uint32 `json:"inputOctets"`
	OutputOctets   uint32 `json:"outputOctets"`
	InputPackets   uint32 `json:"inputPackets"`
	OutputPackets  uint32 `json:"outputPackets"`
	SessionTime    uint32 `json:"sessionTime"`
	TerminateCause uint32 `json:"terminateCause"`
}

type DynamicAuthRequest struct {
	IsDisconnect   bool   `json:"isDisconnect"` // true=Disconnect (40), false=CoA (43)
	Username       string `json:"username"`
	SessionID      string `json:"sessionId"`
	FramedIP       string `json:"framedIp"`
	FilterID       string `json:"filterId"`
	SessionTimeout uint32 `json:"sessionTimeout"`
}

type Client struct {
	host core.Host

	mu         sync.RWMutex
	cfg        ClientConfig
	running    bool
	activeConn *net.UDPConn
	history    []ClientHistory
	lastError  string
	nextID     atomic.Uint32
	nextSeq    atomic.Uint64
	totalTx    atomic.Uint64
	totalRx    atomic.Uint64
	totalErr   atomic.Uint64
	lastEmitAt atomic.Int64
}

func NewClient(host core.Host) *Client {
	return &Client{
		host: host,
		cfg:  DefaultClientConfig(),
	}
}

func (c *Client) GetConfig() ClientConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg
}

func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return errors.New(core.Tr("RADIUS 客户端已在运行", "RADIUS client is already running"))
	}
	c.cfg = cfg
	c.running = true
	c.lastError = ""
	c.mu.Unlock()
	c.logSys("CONNECT", fmt.Sprintf(core.Tr("RADIUS 客户端就绪，目标 udp://%s (Auth=%d, Acct=%d, CoA=%d, MsgAuth=%v)", "RADIUS client ready, target udp://%s (Auth=%d, Acct=%d, CoA=%d, MsgAuth=%v)"),
		cfg.Host, cfg.Port, cfg.AcctPort, cfg.CoAPort, cfg.SendMessageAuth), false)
	c.emitStatus()
	return nil
}

func (c *Client) Stop() error {
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return nil
	}
	c.running = false
	ac := c.activeConn
	c.activeConn = nil
	c.mu.Unlock()
	if ac != nil {
		_ = ac.Close()
	}
	c.logSys("STOP", core.Tr("RADIUS 客户端已停止", "RADIUS client stopped"), false)
	c.emitStatus()
	return nil
}

func (c *Client) ClearHistory() {
	c.mu.Lock()
	c.history = nil
	c.mu.Unlock()
	c.emitStatus()
}

func (c *Client) allocID() uint8 {
	return uint8(c.nextID.Add(1) & 0xFF)
}

func (c *Client) applyNASAttrs(p *Packet, cfg ClientConfig) {
	if cfg.NasIP != "" {
		_ = p.AddIPv4(AttrNASIPAddress, cfg.NasIP)
	}
	if cfg.NasIdentifier != "" {
		p.AddText(AttrNASIdentifier, cfg.NasIdentifier)
	}
	if cfg.NasPort > 0 {
		p.AddUint32(AttrNASPort, cfg.NasPort)
	}
	p.AddUint32(AttrNASPortType, 5) // Virtual
}

func (c *Client) AuthPAP(req PAPAuthRequest) (ClientHistory, error) {
	cfg := c.GetConfig()
	if !c.isRunning() {
		return ClientHistory{}, errors.New(core.Tr("RADIUS 客户端未启动", "RADIUS client is not started"))
	}
	if cfg.Secret == "" {
		return ClientHistory{}, errors.New(core.Tr("共享密钥不能为空", "shared secret cannot be empty"))
	}
	reqAuth, err := RandomAuthenticator()
	if err != nil {
		return ClientHistory{}, err
	}
	encPW, err := EncryptUserPassword(req.Password, cfg.Secret, reqAuth)
	if err != nil {
		return ClientHistory{}, err
	}
	p := Packet{Code: CodeAccessRequest, Identifier: c.allocID(), Authenticator: reqAuth}
	if req.Username != "" {
		p.AddText(AttrUserName, req.Username)
	}
	p.AddAttr(AttrUserPassword, encPW)
	c.applyNASAttrs(&p, cfg)
	if req.CalledID != "" {
		p.AddText(AttrCalledStationID, req.CalledID)
	}
	if req.CallingID != "" {
		p.AddText(AttrCallingStationID, req.CallingID)
	}
	if strings.TrimSpace(req.StateHex) != "" {
		sb, derr := hex.DecodeString(strings.ReplaceAll(strings.TrimSpace(req.StateHex), " ", ""))
		if derr != nil {
			return ClientHistory{}, fmt.Errorf(core.Tr("无效 State HEX: %w", "invalid State HEX: %w"), derr)
		}
		p.AddAttr(AttrState, sb)
	}
	if req.VendorID > 0 && req.VendorType > 0 && req.VendorValue != "" {
		vsa, verr := EncodeVSA(req.VendorID, []VSAAttr{{Type: req.VendorType, Value: []byte(req.VendorValue)}})
		if verr != nil {
			return ClientHistory{}, verr
		}
		p.AddAttr(AttrVendorSpecific, vsa)
	}
	return c.exchange(cfg, cfg.Port, "AUTH", "PAP", req.Username, "", &p, reqAuth, false)
}

func (c *Client) AuthCHAP(req CHAPAuthRequest) (ClientHistory, error) {
	cfg := c.GetConfig()
	if !c.isRunning() {
		return ClientHistory{}, errors.New(core.Tr("RADIUS 客户端未启动", "RADIUS client is not started"))
	}
	if cfg.Secret == "" {
		return ClientHistory{}, errors.New(core.Tr("共享密钥不能为空", "shared secret cannot be empty"))
	}
	reqAuth, err := RandomAuthenticator()
	if err != nil {
		return ClientHistory{}, err
	}
	var challenge []byte
	var explicitChallenge bool
	if strings.TrimSpace(req.ChallengeHex) != "" {
		ch, derr := hex.DecodeString(strings.ReplaceAll(strings.TrimSpace(req.ChallengeHex), " ", ""))
		if derr != nil || len(ch) < 5 {
			return ClientHistory{}, errors.New(core.Tr("CHAP-Challenge HEX 无效 (需至少 5 字节)", "invalid CHAP-Challenge HEX (minimum 5 bytes)"))
		}
		challenge = ch
		explicitChallenge = true
	} else {
		challenge = reqAuth[:]
	}
	chapID := req.CHAPID
	if chapID == 0 {
		var b [1]byte
		_, _ = rand.Read(b[:])
		chapID = b[0]
	}
	chapVal := ComputeCHAPPassword(chapID, req.Password, challenge)

	p := Packet{Code: CodeAccessRequest, Identifier: c.allocID(), Authenticator: reqAuth}
	if req.Username != "" {
		p.AddText(AttrUserName, req.Username)
	}
	p.AddAttr(AttrCHAPPassword, chapVal)
	if explicitChallenge {
		p.AddAttr(AttrCHAPChallenge, challenge)
	}
	c.applyNASAttrs(&p, cfg)
	return c.exchange(cfg, cfg.Port, "AUTH", "CHAP", req.Username, "", &p, reqAuth, false)
}

func (c *Client) SendAcct(req AcctRequest) (ClientHistory, error) {
	cfg := c.GetConfig()
	if !c.isRunning() {
		return ClientHistory{}, errors.New(core.Tr("RADIUS 客户端未启动", "RADIUS client is not started"))
	}
	if cfg.AcctPort <= 0 {
		return ClientHistory{}, errors.New(core.Tr("未配置计费端口 (acctPort=0)", "accounting port is not configured (acctPort=0)"))
	}
	if cfg.Secret == "" {
		return ClientHistory{}, errors.New(core.Tr("共享密钥不能为空", "shared secret cannot be empty"))
	}
	status := req.StatusType
	if status == 0 {
		status = AcctStatusStart
	}
	sid := strings.TrimSpace(req.SessionID)
	if sid == "" {
		sid = fmt.Sprintf("sess-%d", time.Now().Unix())
	}
	p := Packet{Code: CodeAccountingRequest, Identifier: c.allocID()}
	p.AddUint32(AttrAcctStatusType, status)
	p.AddText(AttrAcctSessionID, sid)
	p.AddUint32(AttrAcctAuthentic, AcctAuthRADIUS)
	if req.Username != "" {
		p.AddText(AttrUserName, req.Username)
	}
	c.applyNASAttrs(&p, cfg)
	if req.FramedIP != "" {
		if err := p.AddIPv4(AttrFramedIPAddress, req.FramedIP); err != nil {
			return ClientHistory{}, err
		}
	}
	if req.CallingID != "" {
		p.AddText(AttrCallingStationID, req.CallingID)
	}
	p.AddUint32(AttrEventTimestamp, uint32(time.Now().Unix()))
	if status == AcctStatusStop || status == AcctStatusInterimUpdate {
		p.AddUint32(AttrAcctInputOctets, req.InputOctets)
		p.AddUint32(AttrAcctOutputOctets, req.OutputOctets)
		p.AddUint32(AttrAcctInputPackets, req.InputPackets)
		p.AddUint32(AttrAcctOutputPackets, req.OutputPackets)
		p.AddUint32(AttrAcctSessionTime, req.SessionTime)
	}
	if status == AcctStatusStop && req.TerminateCause > 0 {
		p.AddUint32(AttrAcctTerminateCause, req.TerminateCause)
	}
	// RFC 2866 Accounting-Request normally uses RequestAuth MD5 (Message-Authenticator optional)
	return c.exchange(cfg, cfg.AcctPort, "ACCT", "ACCT", req.Username, sid, &p, [16]byte{}, true)
}

func (c *Client) SendDynamicAuth(req DynamicAuthRequest) (ClientHistory, error) {
	cfg := c.GetConfig()
	if !c.isRunning() {
		return ClientHistory{}, errors.New(core.Tr("RADIUS 客户端未启动", "RADIUS client is not started"))
	}
	if cfg.CoAPort <= 0 {
		return ClientHistory{}, errors.New(core.Tr("未配置 CoA/DM 端口 (coaPort=0)", "CoA/DM port is not configured (coaPort=0)"))
	}
	if cfg.Secret == "" {
		return ClientHistory{}, errors.New(core.Tr("共享密钥不能为空", "shared secret cannot be empty"))
	}
	code := CodeCoARequest
	label := "CoA"
	if req.IsDisconnect {
		code = CodeDisconnectRequest
		label = "DM"
	}
	p := Packet{Code: code, Identifier: c.allocID()}
	if req.Username != "" {
		p.AddText(AttrUserName, req.Username)
	}
	if req.SessionID != "" {
		p.AddText(AttrAcctSessionID, req.SessionID)
	}
	if req.FramedIP != "" {
		if err := p.AddIPv4(AttrFramedIPAddress, req.FramedIP); err != nil {
			return ClientHistory{}, err
		}
	}
	if !req.IsDisconnect {
		if req.FilterID != "" {
			p.AddText(AttrFilterID, req.FilterID)
		}
		if req.SessionTimeout > 0 {
			p.AddUint32(AttrSessionTimeout, req.SessionTimeout)
		}
	}
	return c.exchange(cfg, cfg.CoAPort, "COA", label, req.Username, req.SessionID, &p, [16]byte{}, false)
}

func (c *Client) SendRawHex(target, hexStr string) error {
	cfg := c.GetConfig()
	clean := strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(hexStr), " ", ""), "0x", "")
	raw, err := hex.DecodeString(clean)
	if err != nil {
		return err
	}
	port := cfg.Port
	kind := "AUTH"
	switch strings.ToLower(strings.TrimSpace(target)) {
	case "acct":
		port = cfg.AcctPort
		kind = "ACCT"
	case "coa", "dm":
		port = cfg.CoAPort
		kind = "COA"
	}
	if port <= 0 {
		return fmt.Errorf(core.Tr("目标 %s 端口未配置", "target %s port is not configured"), target)
	}
	raddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(cfg.Host, strconv.Itoa(port)))
	if err != nil {
		return err
	}
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return err
	}
	c.setActiveConn(conn)
	defer func() {
		c.clearActiveConn(conn)
		_ = conn.Close()
	}()
	if _, err := conn.WriteToUDP(raw, raddr); err != nil {
		c.totalErr.Add(1)
		return err
	}
	c.totalTx.Add(1)
	c.logFrame(core.DirTX, raddr.String(), raw, kind)

	_ = conn.SetReadDeadline(time.Now().Add(time.Duration(cfg.TimeoutSec) * time.Second))
	buf := make([]byte, 65535)
	if n, src, rerr := conn.ReadFromUDP(buf); rerr == nil {
		respRaw := append([]byte(nil), buf[:n]...)
		c.totalRx.Add(1)
		c.logFrame(core.DirRX, src.String(), respRaw, kind)
	}
	return nil
}

func (c *Client) exchange(cfg ClientConfig, port int, logKind, label, user, sid string, p *Packet, presetReqAuth [16]byte, isAcct bool) (ClientHistory, error) {
	addMsgAuth := cfg.SendMessageAuth && !isAcct
	wire, err := FinalizeRequestPacket(p, cfg.Secret, addMsgAuth)
	if err != nil {
		return ClientHistory{}, err
	}
	reqAuth := p.Authenticator
	if p.Code == CodeAccessRequest {
		reqAuth = presetReqAuth
	}

	target := net.JoinHostPort(cfg.Host, strconv.Itoa(port))
	raddr, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		return ClientHistory{}, err
	}
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return ClientHistory{}, err
	}
	c.setActiveConn(conn)
	defer func() {
		c.clearActiveConn(conn)
		_ = conn.Close()
	}()

	rec := ClientHistory{
		ID:         fmt.Sprintf("cli-%d", c.nextSeq.Add(1)),
		Kind:       label,
		Target:     target,
		Username:   user,
		SessionID:  sid,
		Identifier: p.Identifier,
		MsgAuthOK:  "未携带",
		Status:     "失败",
		UpdatedAt:  time.Now().Format("15:04:05"),
	}

	start := time.Now()
	buf := make([]byte, 65535)
	attempts := cfg.MaxRetries + 1
	timeout := time.Duration(cfg.TimeoutSec) * time.Second
	if timeout < 200*time.Millisecond {
		timeout = 200 * time.Millisecond
	}

	var respRaw []byte
	var respSrc *net.UDPAddr
	for try := 0; try < attempts; try++ {
		if _, werr := conn.WriteToUDP(wire, raddr); werr != nil {
			c.totalErr.Add(1)
			rec.Error = werr.Error()
			c.setLastErr(werr.Error())
			c.recordHistory(rec)
			return rec, werr
		}
		c.totalTx.Add(1)
		c.logFrame(core.DirTX, target, wire, logKind)

		deadline := time.Now().Add(timeout)
		gotReply := false
		for time.Now().Before(deadline) {
			_ = conn.SetReadDeadline(deadline)
			n, src, rerr := conn.ReadFromUDP(buf)
			if rerr != nil {
				if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
					break
				}
				rec.Error = rerr.Error()
				c.setLastErr(rerr.Error())
				c.recordHistory(rec)
				return rec, rerr
			}
			cand := append([]byte(nil), buf[:n]...)
			c.totalRx.Add(1)
			c.logFrame(core.DirRX, src.String(), cand, logKind)

			dp, derr := DecodePacket(cand)
			if derr != nil || dp.Identifier != p.Identifier {
				continue
			}
			// RFC 2869 §5.14 / RFC 5176 §3.4: ALWAYS verify Message-Authenticator if present
			hasMA, validMA, maErr := VerifyMessageAuthenticator(cand, reqAuth, cfg.Secret)
			if hasMA {
				if maErr != nil || !validMA {
					rec.MsgAuthOK = "FAIL"
					rec.Error = core.Tr("应答 Message-Authenticator (80) 校验失败，已丢弃", "Reply Message-Authenticator (80) verification failed, dropped")
					c.totalErr.Add(1)
					c.setLastErr(rec.Error)
					c.recordHistory(rec)
					return rec, errors.New(rec.Error)
				}
				rec.MsgAuthOK = "OK"
			}
			authOK := VerifyResponseAuth(dp, reqAuth, cfg.Secret)
			rec.AuthOK = authOK
			if cfg.VerifyResponseAuth && !authOK {
				rec.Error = core.Tr("应答 Response Authenticator 校验失败（共享密钥不匹配或报文被篡改）", "Reply Response Authenticator verification failed (secret mismatch or packet tampered)")
				c.totalErr.Add(1)
				c.setLastErr(rec.Error)
				c.recordHistory(rec)
				return rec, errors.New(rec.Error)
			}
			respRaw = cand
			respSrc = src
			gotReply = true
			break
		}
		if gotReply {
			break
		}
	}
	rec.LatencyMs = time.Since(start).Milliseconds()

	if respRaw == nil {
		rec.Error = core.Tr("等待 RADIUS 应答超时（可能密钥错误、被静音丢弃或端口未监听）", "Timed out waiting for RADIUS reply (wrong secret, silent drop, or port unreachable)")
		c.totalErr.Add(1)
		c.setLastErr(rec.Error)
		c.recordHistory(rec)
		return rec, errors.New(rec.Error)
	}
	_ = respSrc

	dp, _ := DecodePacket(respRaw)
	rec.ResponseCode = dp.Code
	rec.ResponseName = CodeName(dp.Code)
	rec.ReplyMessage, _ = dp.GetString(AttrReplyMessage)
	if st, ok := dp.GetAttr(AttrState); ok {
		rec.StateHex = strings.ToUpper(hex.EncodeToString(st))
	}
	rec.AttrsSummary = summarizeAttrs(dp)
	switch dp.Code {
	case CodeAccessAccept, CodeAccountingResponse, CodeDisconnectACK, CodeCoAACK:
		rec.Status = "成功"
		c.setLastErr("")
	case CodeAccessChallenge:
		rec.Status = "质询"
		c.setLastErr("")
	case CodeAccessReject, CodeDisconnectNAK, CodeCoANAK:
		rec.Status = "拒绝"
		c.totalErr.Add(1)
		if cause, ok := dp.GetUint32(AttrErrorCause); ok {
			rec.Error = ErrorCauseName(cause)
		} else if rec.ReplyMessage != "" {
			rec.Error = rec.ReplyMessage
		}
		c.setLastErr(rec.Error)
	default:
		rec.Status = "异常"
		rec.Error = fmt.Sprintf(core.Tr("非预期应答码 %d", "Unexpected response code %d"), dp.Code)
		c.totalErr.Add(1)
	}
	c.recordHistory(rec)
	c.emitStatus()
	return rec, nil
}

func summarizeAttrs(p Packet) string {
	var parts []string
	for _, a := range p.Attrs {
		if a.Type == AttrMessageAuth || a.Type == AttrState {
			continue
		}
		_, v := describeAttrValue(a.Type, a.Value)
		parts = append(parts, fmt.Sprintf("%s=%s", AttrName(a.Type), v))
	}
	return strings.Join(parts, "; ")
}

func (c *Client) logFrame(dir core.Direction, peer string, raw []byte, kind string) {
	if c.host == nil {
		return
	}
	sum, fc, fields, isErr := DescribeRADIUSPacket(raw, kind)
	redacted := RedactPacketForHex(raw)
	if len(redacted) > 256 {
		redacted = redacted[:256]
	}
	c.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   sum,
		RawHex:    strings.ToUpper(hex.EncodeToString(redacted)),
		Fields:    fields,
		IsError:   isErr,
	})
}

func (c *Client) isRunning() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.running
}

func (c *Client) setActiveConn(conn *net.UDPConn) {
	c.mu.Lock()
	c.activeConn = conn
	c.mu.Unlock()
}

func (c *Client) clearActiveConn(conn *net.UDPConn) {
	c.mu.Lock()
	if c.activeConn == conn {
		c.activeConn = nil
	}
	c.mu.Unlock()
}

func (c *Client) setLastErr(msg string) {
	c.mu.Lock()
	c.lastError = msg
	c.mu.Unlock()
}

func (c *Client) recordHistory(h ClientHistory) {
	c.mu.Lock()
	c.history = append([]ClientHistory{h}, c.history...)
	if len(c.history) > 100 {
		c.history = c.history[:100]
	}
	c.mu.Unlock()
}

func (c *Client) SnapshotMap() map[string]any {
	c.mu.RLock()
	running := c.running
	cfg := c.cfg
	hist := append([]ClientHistory(nil), c.history...)
	lastErr := c.lastError
	c.mu.RUnlock()
	if hist == nil {
		hist = []ClientHistory{}
	}
	state := "stopped"
	if running {
		state = "ready"
	}
	return map[string]any{
		"running": running,
		"config":  cfg,
		"history": hist,
		"status": map[string]any{
			"state":     state,
			"lastError": lastErr,
			"totalTx":   c.totalTx.Load(),
			"totalRx":   c.totalRx.Load(),
			"totalErr":  c.totalErr.Load(),
		},
	}
}

func (c *Client) emitStatus() {
	if c.host == nil {
		return
	}
	now := time.Now().UnixMilli()
	if now-c.lastEmitAt.Load() < 50 {
		return
	}
	c.lastEmitAt.Store(now)
	c.host.Emit("radius:client", c.SnapshotMap())
}

func (c *Client) logSys(fc, summary string, isErr bool) {
	if c.host == nil {
		return
	}
	c.host.Log(core.FrameLog{Direction: core.DirSYS, Peer: "radius-client", FC: fc, Summary: summary, IsError: isErr})
}
