package rdp

import (
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

type authFailureError struct {
	msg string
}

func (e *authFailureError) Error() string { return e.msg }

// Client implements an MS-RDPBCGR TLS client simulator (Stages 1–8) with
// background idle disconnect detection, auto-reconnect (paused on auth failure),
// capability probing, synthetic input, and decoded framebuffer snapshot.
type Client struct {
	host core.Host
	fb   *ClientFramebuffer

	mu          sync.RWMutex
	cfg         ClientConfig
	running     bool
	conn        net.Conn
	peer        string
	state       string
	lastError   string
	authPaused  bool
	stopCh      chan struct{}
	reconnectCh chan bool
	wg          sync.WaitGroup
	writeMu     sync.Mutex

	// Negotiated session metadata
	selectedProto   string
	tlsVersion      string
	serverCertFP    string
	serverCoreVer   string
	assignedChans   []ChannelDef
	serverCaps      []CapSummary
	userID          uint16
	shareID         uint32
	serverFPOut     bool
	serverFPIn      bool
	lastErrInfoCode uint32
	lastErrInfoText string

	totalTx        atomic.Uint64
	totalRx        atomic.Uint64
	totalErr       atomic.Uint64
	framesRx       atomic.Uint64
	rectsRx        atomic.Uint64
	reconnectCount atomic.Uint64
	seq            atomic.Uint64
	lastEmit       atomic.Int64

	histMu  sync.Mutex
	history []ActionRecord
}

// NewClient constructs a stopped RDP client simulator.
func NewClient(host core.Host) *Client {
	cfg := DefaultClientConfig()
	return &Client{
		host:  host,
		fb:    NewClientFramebuffer(cfg.Width, cfg.Height),
		cfg:   cfg,
		state: core.ConnStateStopped,
	}
}

func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return nil
	}
	c.cfg = cfg
	c.authPaused = false
	c.lastError = ""
	c.fb.Resize(cfg.Width, cfg.Height)
	c.mu.Unlock()

	conn, peer, err := c.dialAndHandshake(cfg)
	if err != nil {
		var af *authFailureError
		c.mu.Lock()
		c.state = core.ConnStateDisconnected
		c.lastError = err.Error()
		c.authPaused = errors.As(err, &af)
		c.mu.Unlock()
		c.logSysPeer(peer, "ERROR", err.Error(), true)
		c.emitState()
		return err
	}

	stopCh := make(chan struct{})
	rch := make(chan bool, 1)
	c.mu.Lock()
	c.conn = conn
	c.peer = peer
	c.running = true
	c.state = core.ConnStateConnected
	c.lastError = ""
	c.stopCh = stopCh
	c.reconnectCh = rch
	c.wg.Add(2)
	go c.readLoop(conn, peer, stopCh)
	go c.reconnectLoop(stopCh, rch)
	c.mu.Unlock()

	c.logSysPeer(peer, "CONNECT", fmt.Sprintf(core.Tr("已连接 RDP 服务端并进入 ACTIVE (%s, TLS=%s)", "Connected to RDP server & ACTIVE (%s, TLS=%s)"), c.selectedProto, c.tlsVersion), false)
	c.emitState()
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
	conn := c.conn
	peer := c.peer
	c.conn = nil
	c.stopCh = nil
	c.state = core.ConnStateStopped
	c.lastError = ""
	c.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if conn != nil {
		c.writeMu.Lock()
		_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
		_, _ = conn.Write(EncodeDisconnectProviderUltimatum(MCSReasonUserRequested))
		_ = conn.Close()
		c.writeMu.Unlock()
	}
	c.wg.Wait()
	c.logSysPeer(peer, "STOP", core.Tr("RDP 客户端已停止", "RDP client stopped"), false)
	c.emitState()
	return nil
}

func (c *Client) Reconnect() error {
	c.mu.Lock()
	if !c.running || c.stopCh == nil {
		c.mu.Unlock()
		return errors.New(core.Tr("客户端未启动", "Client not started"))
	}
	conn := c.conn
	c.conn = nil
	c.authPaused = false
	c.state = core.ConnStateReconnecting
	c.lastError = ""
	rch := c.reconnectCh
	c.mu.Unlock()

	if conn != nil {
		_ = conn.Close()
	}
	c.emitState()
	select {
	case rch <- true:
	default:
	}
	return nil
}

func (c *Client) dialAndHandshake(cfg ClientConfig) (net.Conn, string, error) {
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	timeout := time.Duration(cfg.ConnectTimeoutMs) * time.Millisecond
	rawConn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, addr, fmt.Errorf(core.Tr("TCP 连接 %s 失败: %w", "TCP dial %s failed: %w"), addr, err)
	}
	peer := rawConn.RemoteAddr().String()
	cleanup := func() { _ = rawConn.Close() }

	writeRaw := func(data []byte) error {
		_ = rawConn.SetWriteDeadline(time.Now().Add(timeout))
		_, werr := rawConn.Write(data)
		_ = rawConn.SetWriteDeadline(time.Time{})
		return werr
	}

	// === Stage 1: X.224 CR + RDP_NEG_REQ ===
	reqProtos := ProtocolSSL | ProtocolHybrid
	if cfg.RequestNLAOnly {
		reqProtos = ProtocolHybrid
	}
	crFrame := BuildX224CR(cfg.Username, 0x00, reqProtos, nil)
	crParsed, _ := ParseX224CR(crFrame)
	if err := writeRaw(crFrame); err != nil {
		cleanup()
		return nil, peer, err
	}
	c.recordTX(peer, "X224_CR", core.Tr("Stage 1 发送连接请求 (X.224 CR)", "Stage 1 X.224 CR"), crFrame, FieldsTPKTX224CR(crFrame, crParsed), false)

	_ = rawConn.SetReadDeadline(time.Now().Add(timeout))
	kind, frame, err := ReadFrame(rawConn)
	if err != nil || kind != FrameTPKT {
		cleanup()
		if err == nil {
			err = errors.New(core.Tr("Stage 1 收到非 TPKT 响应", "Stage 1 received non-TPKT response"))
		}
		return nil, peer, err
	}
	cc, err := ParseX224CC(frame)
	c.recordRX(peer, "X224_CC", core.Tr("Stage 1 收到连接确认", "Stage 1 X.224 CC"), frame, FieldsTPKTX224CC(frame, cc), err != nil || (cc != nil && cc.NegType == NegTypeFailure))
	if err != nil {
		cleanup()
		return nil, peer, err
	}
	if !cc.HasNeg || cc.NegType == NegTypeFailure {
		cleanup()
		msg := core.Tr("Stage 1 协商失败: ", "Stage 1 negotiation failed: ") + NegFailureCodeString(cc.FailureCode)
		return nil, peer, &authFailureError{msg: msg}
	}
	if cc.SelectedProtocol != ProtocolSSL {
		cleanup()
		return nil, peer, &authFailureError{msg: fmt.Sprintf(core.Tr("服务端选定不支持的安全层: %s", "Server selected unsupported security protocol: %s"), ProtocolFlagsString(cc.SelectedProtocol))}
	}

	// === Stage 2: TLS Upgrade ===
	tlsCfg := &tls.Config{
		InsecureSkipVerify: cfg.SkipTLSVerify,
		MinVersion:         tls.VersionTLS12,
		ServerName:         cfg.Host,
	}
	tlsConn := tls.Client(rawConn, tlsCfg)
	_ = rawConn.SetDeadline(time.Now().Add(timeout))
	if err := tlsConn.Handshake(); err != nil {
		cleanup()
		return nil, peer, fmt.Errorf(core.Tr("Stage 2 TLS 握手失败: %w", "Stage 2 TLS handshake failed: %w"), err)
	}
	_ = rawConn.SetDeadline(time.Time{})
	cs := tlsConn.ConnectionState()
	fp := ""
	if len(cs.PeerCertificates) > 0 {
		fp = CertFingerprintSHA256(cs.PeerCertificates[0])
	}
	tlsVer := fmt.Sprintf("0x%04X", cs.Version)
	if cs.Version == tls.VersionTLS13 {
		tlsVer = "TLS 1.3"
	} else if cs.Version == tls.VersionTLS12 {
		tlsVer = "TLS 1.2"
	}

	writeTLS := func(data []byte) error {
		_ = tlsConn.SetWriteDeadline(time.Now().Add(timeout))
		_, werr := tlsConn.Write(data)
		_ = tlsConn.SetWriteDeadline(time.Time{})
		return werr
	}
	readTLS := func() (FrameKind, []byte, error) {
		_ = tlsConn.SetReadDeadline(time.Now().Add(timeout))
		return ReadFrame(tlsConn)
	}

	// === Stage 3: MCS Connect-Initial / Response + GCC ===
	var chDefs []ChannelDef
	for _, name := range cfg.RequestedChannels {
		chDefs = append(chDefs, ChannelDef{Name: name, Options: ChanOptInitialized | ChanOptEncryptRDP})
	}
	gccReq := EncodeGCCConferenceCreateRequest(GCCClientData{
		Version:                RDPVersion5Plus,
		DesktopWidth:           uint16(cfg.Width),
		DesktopHeight:          uint16(cfg.Height),
		ColorDepth:             RNSUDColor16BPP565,
		ClientName:             cfg.ClientName,
		HighColorDepth:         24,
		SupportedColorDepths:   RNSUD24BPPSupport | RNSUD16BPPSupport | RNSUD15BPPSupport | RNSUD32BPPSupport,
		EarlyCapabilityFlags:   EarlyCapCS_ErrInfo | EarlyCapCS_Want32BPP,
		ServerSelectedProtocol: cc.SelectedProtocol, // CRITICAL offset 212
		Channels:               chDefs,
	})
	ciFrame := EncodeMCSConnectInitial(gccReq)
	ciParsed, _ := ParseMCSConnectInitial(ciFrame)
	if err := writeTLS(ciFrame); err != nil {
		_ = tlsConn.Close()
		return nil, peer, err
	}
	c.recordTX(peer, "MCS_CI", core.Tr("Stage 3 MCS Connect-Initial + GCC Req", "Stage 3 MCS Connect-Initial + GCC Req"), ciFrame, FieldsMCSConnectInitial(ciFrame, ciParsed), false)

	kind, frame, err = readTLS()
	if err != nil || kind != FrameTPKT {
		_ = tlsConn.Close()
		return nil, peer, errors.New(core.Tr("Stage 3 读取 MCS Connect-Response 失败", "Stage 3 failed reading MCS Connect-Response"))
	}
	crResp, err := ParseMCSConnectResponse(frame)
	if crResp != nil && crResp.GCC != nil {
		for i := range crResp.GCC.ChannelIDs {
			if i < len(chDefs) {
				chDefs[i].ChannelID = crResp.GCC.ChannelIDs[i]
			}
		}
		crResp.GCC.Channels = chDefs
	}
	c.recordRX(peer, "MCS_CR", core.Tr("Stage 3 MCS Connect-Response + GCC Rsp", "Stage 3 MCS Connect-Response + GCC Rsp"), frame, FieldsMCSConnectResponse(frame, crResp), err != nil)
	if err != nil {
		_ = tlsConn.Close()
		return nil, peer, err
	}

	// === Stage 4: ErectDomain, AttachUser, ChannelJoin ===
	edFrame := EncodeErectDomainRequest(0, 0)
	edParsed, _ := ParseMCSDomainPDU(edFrame)
	if err := writeTLS(edFrame); err != nil {
		_ = tlsConn.Close()
		return nil, peer, err
	}
	c.recordTX(peer, "ErectDomain", "Stage 4 ErectDomainRequest", edFrame, FieldsMCSDomainPDU(edFrame, edParsed), false)

	auFrame := EncodeAttachUserRequest()
	auParsed, _ := ParseMCSDomainPDU(auFrame)
	if err := writeTLS(auFrame); err != nil {
		_ = tlsConn.Close()
		return nil, peer, err
	}
	c.recordTX(peer, "AttachUserReq", "Stage 4 AttachUserRequest", auFrame, FieldsMCSDomainPDU(auFrame, auParsed), false)

	kind, frame, err = readTLS()
	if err != nil || kind != FrameTPKT {
		_ = tlsConn.Close()
		return nil, peer, errors.New(core.Tr("Stage 4 读取 AttachUserConfirm 失败", "Stage 4 failed reading AttachUserConfirm"))
	}
	auConf, err := ParseMCSDomainPDU(frame)
	c.recordRX(peer, "AttachUserConfirm", "Stage 4 AttachUserConfirm", frame, FieldsMCSDomainPDU(frame, auConf), err != nil || auConf.Type != MCSPDU_AttachUserConfirm)
	if err != nil || auConf.Type != MCSPDU_AttachUserConfirm || auConf.Result != 0 {
		_ = tlsConn.Close()
		return nil, peer, errors.New(core.Tr("Stage 4 AttachUserConfirm 失败", "Stage 4 AttachUserConfirm failed"))
	}
	userID := auConf.Initiator

	joinList := []uint16{userID, MCSGlobalChannelID}
	for _, id := range crResp.GCC.ChannelIDs {
		joinList = append(joinList, id)
	}
	for _, chID := range joinList {
		jrFrame := EncodeChannelJoinRequest(userID, chID)
		jrParsed, _ := ParseMCSDomainPDU(jrFrame)
		if err := writeTLS(jrFrame); err != nil {
			_ = tlsConn.Close()
			return nil, peer, err
		}
		c.recordTX(peer, "ChannelJoinReq", fmt.Sprintf("Stage 4 ChannelJoinRequest ch=%d", chID), jrFrame, FieldsMCSDomainPDU(jrFrame, jrParsed), false)

		kind, frame, err = readTLS()
		if err != nil || kind != FrameTPKT {
			_ = tlsConn.Close()
			return nil, peer, fmt.Errorf(core.Tr("Stage 4 加入通道 %d 失败", "Stage 4 failed joining channel %d"), chID)
		}
		jc, jerr := ParseMCSDomainPDU(frame)
		c.recordRX(peer, "ChannelJoinConfirm", fmt.Sprintf("Stage 4 ChannelJoinConfirm ch=%d", chID), frame, FieldsMCSDomainPDU(frame, jc), jerr != nil || jc.Result != 0)
		if jerr != nil || jc.Result != 0 {
			_ = tlsConn.Close()
			return nil, peer, fmt.Errorf(core.Tr("Stage 4 通道 %d 加入被拒绝", "Stage 4 channel %d join denied"), chID)
		}
	}

	// === Stage 5: Client Info PDU + License Error Message ===
	infoData := BuildClientInfoPDU(ClientInfo{
		Domain:   cfg.Domain,
		UserName: cfg.Username,
		Password: cfg.Password,
	})
	infoFrame := EncodeSendDataRequest(userID, MCSGlobalChannelID, infoData)
	infoParsed, _ := ParseClientInfoPDU(infoData, true)
	infoMCS, _ := ParseMCSDomainPDU(infoFrame)
	if err := writeTLS(infoFrame); err != nil {
		_ = tlsConn.Close()
		return nil, peer, err
	}
	c.recordTXRaw(peer, "CLIENT_INFO", core.Tr("Stage 5 Client Info PDU (密码已脱敏)", "Stage 5 Client Info PDU (password redacted)"),
		hexPreview(infoFrame, 16)+" [CLIENT_INFO_REDACTED]", FieldsClientInfoPDU(infoFrame, infoMCS, infoParsed), false)

	kind, frame, err = readTLS()
	if err != nil || kind != FrameTPKT {
		_ = tlsConn.Close()
		return nil, peer, errors.New(core.Tr("Stage 5 读取 License Error 失败", "Stage 5 failed reading License Error"))
	}
	mpLic, err := ParseMCSDomainPDU(frame)
	if err != nil || mpLic.Type != MCSPDU_SendDataIndication {
		_ = tlsConn.Close()
		return nil, peer, errors.New(core.Tr("Stage 5 License Error 封装无效", "Stage 5 invalid License Error framing"))
	}
	// Check if server denied auth immediately with SET_ERROR_INFO_PDU
	if sc, serr := ParseShareControl(mpLic.UserData); serr == nil && sc.PDUType == PDUTypeData {
		if sd, derr := ParseShareDataHeader(sc.Payload); derr == nil && sd.PDUType2 == PDUType2SetErrorInfo && len(sd.Payload) >= 4 {
			code := binary.LittleEndian.Uint32(sd.Payload[0:4])
			c.recordRX(peer, "SET_ERR_INFO", ErrInfoString(code), frame, FieldsShareDataPDU(frame, sc, sd), true)
			_ = tlsConn.Close()
			return nil, peer, &authFailureError{msg: ErrInfoString(code)}
		}
	}
	licParsed, lerr := ParseLicenseErrorPDU(mpLic.UserData)
	c.recordRX(peer, "LICENSE_OK", core.Tr("Stage 5 License Error 响应", "Stage 5 License Error"), frame, FieldsLicenseErrorPDU(frame, mpLic, licParsed), lerr != nil || (licParsed != nil && licParsed.ErrorCode != LicenseErrValidClient))
	if lerr != nil || licParsed.ErrorCode != LicenseErrValidClient {
		_ = tlsConn.Close()
		if lerr != nil {
			return nil, peer, lerr
		}
		return nil, peer, &authFailureError{msg: fmt.Sprintf(core.Tr("License Error 返回异常码: 0x%08X", "Unexpected License Error code: 0x%08X"), licParsed.ErrorCode)}
	}

	// === Stage 6: Demand Active / Confirm Active ===
	kind, frame, err = readTLS()
	if err != nil || kind != FrameTPKT {
		_ = tlsConn.Close()
		return nil, peer, errors.New(core.Tr("Stage 6 读取 Demand Active 失败", "Stage 6 failed reading Demand Active"))
	}
	mpDA, err := ParseMCSDomainPDU(frame)
	if err != nil || mpDA.Type != MCSPDU_SendDataIndication {
		_ = tlsConn.Close()
		return nil, peer, errors.New(core.Tr("Stage 6 Demand Active MCS 封装无效", "Stage 6 invalid Demand Active framing"))
	}
	scDA, err := ParseShareControl(mpDA.UserData)
	if err != nil || scDA.PDUType != PDUTypeDemandActive {
		_ = tlsConn.Close()
		return nil, peer, errors.New(core.Tr("Stage 6 期望 DEMANDACTIVEPDU", "Stage 6 expected DEMANDACTIVEPDU"))
	}
	da, err := ParseDemandActivePDU(scDA.Payload)
	c.recordRX(peer, "DEMAND_ACTIVE", fmt.Sprintf(core.Tr("Stage 6 Demand Active (%d 项能力集)", "Stage 6 Demand Active (%d caps)"), safeDALen(da)), frame, FieldsDemandActivePDU(frame, scDA, da), err != nil)
	if err != nil {
		_ = tlsConn.Close()
		return nil, peer, err
	}

	cliCaps := BuildClientCapabilities(CapsConfig{
		Width:          uint16(cfg.Width),
		Height:         uint16(cfg.Height),
		BPP:            32,
		FastPathOutput: true,
		FastPathInput:  cfg.FastPathInput,
	})
	caData := EncodeConfirmActivePDU(da.ShareID, userID, "PROTOSIM", cliCaps)
	caFrame := EncodeSendDataRequest(userID, MCSGlobalChannelID, caData)
	scCA, _ := ParseShareControl(caData)
	caParsed, _ := ParseConfirmActivePDU(scCA.Payload)
	if err := writeTLS(caFrame); err != nil {
		_ = tlsConn.Close()
		return nil, peer, err
	}
	c.recordTX(peer, "CONFIRM_ACTIVE", fmt.Sprintf(core.Tr("Stage 6 Confirm Active (%d 项能力集)", "Stage 6 Confirm Active (%d caps)"), len(cliCaps)), caFrame, FieldsConfirmActivePDU(caFrame, scCA, caParsed), false)

	// === Stage 7: Connection Finalization ===
	finSteps := []struct {
		pduType2 byte
		payload  []byte
		label    string
	}{
		{PDUType2Synchronize, EncodeSynchronizePayload(userID), "Stage 7 Synchronize"},
		{PDUType2Control, EncodeControlPayload(CtrlCooperate, 0, 0), "Stage 7 Control Cooperate"},
		{PDUType2Control, EncodeControlPayload(CtrlRequestControl, 0, 0), "Stage 7 Control Request"},
		{PDUType2FontList, EncodeFontListPayload(), "Stage 7 Font List"},
	}
	for _, st := range finSteps {
		ud := EncodeShareDataPDU(da.ShareID, userID, st.pduType2, st.payload)
		fr := EncodeSendDataRequest(userID, MCSGlobalChannelID, ud)
		sc, _ := ParseShareControl(ud)
		sd, _ := ParseShareDataHeader(sc.Payload)
		if err := writeTLS(fr); err != nil {
			_ = tlsConn.Close()
			return nil, peer, err
		}
		c.recordTX(peer, shareDataTypeName(st.pduType2), st.label, fr, FieldsShareDataPDU(fr, sc, sd), false)
	}

	// Wait for Font Map PDU from server (tolerate Synchronize / Control along the way)
	gotFontMap := false
	for !gotFontMap {
		kind, frame, err = readTLS()
		if err != nil {
			_ = tlsConn.Close()
			return nil, peer, fmt.Errorf(core.Tr("Stage 7 等待 Font Map 失败: %w", "Stage 7 waiting for Font Map failed: %w"), err)
		}
		if kind == FrameFastPath {
			c.handleFastPathFrame(peer, frame)
			continue
		}
		mp, err := ParseMCSDomainPDU(frame)
		if err != nil || mp.Type != MCSPDU_SendDataIndication {
			continue
		}
		sc, err := ParseShareControl(mp.UserData)
		if err != nil || sc.IsFlowControl || sc.PDUType != PDUTypeData {
			continue
		}
		sd, err := ParseShareDataHeader(sc.Payload)
		if err != nil {
			continue
		}
		c.recordRX(peer, shareDataTypeName(sd.PDUType2), "Stage 7 "+shareDataTypeName(sd.PDUType2), frame, FieldsShareDataPDU(frame, sc, sd), false)
		if sd.PDUType2 == PDUType2FontMap {
			gotFontMap = true
		}
	}

	_ = tlsConn.SetReadDeadline(time.Time{})
	c.mu.Lock()
	c.selectedProto = ProtocolFlagsString(cc.SelectedProtocol)
	c.tlsVersion = tlsVer
	c.serverCertFP = fp
	c.serverCoreVer = fmt.Sprintf("0x%08X", crResp.GCC.Version)
	c.assignedChans = chDefs
	c.serverCaps = SummarizeCapabilities(da.Caps)
	c.userID = userID
	c.shareID = da.ShareID
	c.serverFPOut = HasFastPathOutput(da.Caps)
	c.serverFPIn = HasFastPathInput(da.Caps)
	c.lastErrInfoCode = 0
	c.lastErrInfoText = ""
	// Sync client FB size with server's advertised Bitmap cap if present
	for _, capItem := range da.Caps {
		if capItem.Type == CapsTypeBitmap && len(capItem.Raw) >= 16 {
			w := int(binary.LittleEndian.Uint16(capItem.Raw[12:14]))
			h := int(binary.LittleEndian.Uint16(capItem.Raw[14:16]))
			if w >= 200 && h >= 200 {
				c.fb.Resize(w, h)
			}
		}
	}
	c.mu.Unlock()
	return tlsConn, peer, nil
}

func (c *Client) readLoop(conn net.Conn, peer string, stopCh chan struct{}) {
	defer c.wg.Done()
	for {
		kind, frame, err := ReadFrame(conn)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			c.markDisconnected(conn, err)
			return
		}
		if kind == FrameFastPath {
			c.handleFastPathFrame(peer, frame)
			continue
		}
		mp, err := ParseMCSDomainPDU(frame)
		if err != nil {
			continue
		}
		if mp.Type == MCSPDU_DisconnectProviderUltimatum {
			c.recordRX(peer, "MCS_DISC", "DisconnectProviderUltimatum", frame, FieldsMCSDomainPDU(frame, mp), false)
			c.markDisconnected(conn, errors.New(core.Tr("服务端发送 DisconnectProviderUltimatum", "Server sent DisconnectProviderUltimatum")))
			return
		}
		if mp.Type != MCSPDU_SendDataIndication {
			continue
		}
		sc, err := ParseShareControl(mp.UserData)
		if err != nil || sc.IsFlowControl || sc.PDUType != PDUTypeData {
			continue
		}
		sd, err := ParseShareDataHeader(sc.Payload)
		if err != nil {
			continue
		}
		switch sd.PDUType2 {
		case PDUType2Update:
			var rerr error
			rects, rerr := ParseBitmapUpdateData(sd.Payload)
			if rerr == nil {
				var derr error
				n, derr := c.fb.ApplyRects(rects)
				if derr == nil && n > 0 {
					c.framesRx.Add(1)
					c.rectsRx.Add(uint64(n))
				}
				if derr != nil {
					rerr = derr
				}
			}
			if rerr != nil || c.framesRx.Load() <= 5 || c.framesRx.Load()%30 == 0 {
				c.recordRX(peer, "SP_BITMAP", core.Tr("Slow-Path Bitmap 更新", "Slow-Path Bitmap update"), frame, FieldsShareDataPDU(frame, sc, sd), rerr != nil)
			}
		case PDUType2SetErrorInfo:
			if len(sd.Payload) >= 4 {
				code := binary.LittleEndian.Uint32(sd.Payload[0:4])
				txt := ErrInfoString(code)
				c.mu.Lock()
				c.lastErrInfoCode = code
				c.lastErrInfoText = txt
				if code == ErrInfoServerDeniedConnection {
					c.authPaused = true
				}
				c.mu.Unlock()
				c.recordRX(peer, "SET_ERR_INFO", txt, frame, FieldsShareDataPDU(frame, sc, sd), code != ErrInfoLogoffByUser)
			}
		default:
			c.recordRX(peer, shareDataTypeName(sd.PDUType2), "Slow-Path "+shareDataTypeName(sd.PDUType2), frame, FieldsShareDataPDU(frame, sc, sd), false)
		}
	}
}

func (c *Client) handleFastPathFrame(peer string, frame []byte) {
	upd, err := ParseFastPathOutputPDU(frame)
	if err != nil {
		c.recordRX(peer, "FP_ERR", err.Error(), frame, FieldsGenericRaw("Fast-Path Output", frame), true)
		return
	}
	if upd.UpdateCode == FPUpdateTypeBitmap {
		rects, rerr := ParseBitmapUpdateData(upd.Data)
		if rerr == nil {
			n, derr := c.fb.ApplyRects(rects)
			if derr == nil && n > 0 {
				c.framesRx.Add(1)
				c.rectsRx.Add(uint64(n))
			} else if derr != nil {
				c.totalErr.Add(1)
				rerr = derr
			}
		}
		cnt := c.framesRx.Load()
		if rerr != nil || cnt <= 3 || cnt%40 == 0 {
			c.recordRX(peer, "FP_BITMAP", fmt.Sprintf(core.Tr("Fast-Path Bitmap (%d 矩形, %dB)", "Fast-Path Bitmap (%d rect, %dB)"), len(rects), len(frame)), frame, FieldsFastPathOutputPDU(frame, upd), rerr != nil)
			c.emitState()
		}
	} else {
		c.recordRX(peer, "FP_UPDATE", fpUpdateCodeName(upd.UpdateCode), frame, FieldsFastPathOutputPDU(frame, upd), false)
	}
}

func (c *Client) markDisconnected(conn net.Conn, err error) {
	c.mu.Lock()
	if !c.running || c.conn != conn || c.conn == nil {
		c.mu.Unlock()
		return
	}
	old := c.conn
	peer := c.peer
	c.conn = nil
	c.lastError = err.Error()
	autoRec := c.cfg.AutoReconnect && !c.authPaused
	if autoRec {
		c.state = core.ConnStateReconnecting
	} else {
		c.state = core.ConnStateDisconnected
	}
	rch := c.reconnectCh
	c.mu.Unlock()

	_ = old.Close()
	c.logSysPeer(peer, "DISCONNECT", fmt.Sprintf(core.Tr("连接已断开: %s (自动重连=%v)", "Disconnected: %s (autoReconnect=%v)"), err.Error(), autoRec), true)
	c.emitState()
	if autoRec {
		select {
		case rch <- false:
		default:
		}
	}
}

func (c *Client) reconnectLoop(stopCh chan struct{}, rch chan bool) {
	defer c.wg.Done()
	for {
		var manual bool
		select {
		case <-stopCh:
			return
		case manual = <-rch:
		}
		first := true
		for {
			c.mu.RLock()
			running := c.running
			connected := c.conn != nil
			cfg := c.cfg
			paused := c.authPaused
			c.mu.RUnlock()
			if !running || connected {
				break
			}
			if !manual && (!cfg.AutoReconnect || paused) {
				break
			}
			if !(manual && first) {
				timer := time.NewTimer(time.Duration(cfg.ReconnectIntervalMs) * time.Millisecond)
				select {
				case <-stopCh:
					timer.Stop()
					return
				case manual = <-rch:
					timer.Stop()
				case <-timer.C:
				}
			}
			first = false
			manual = false

			conn, peer, err := c.dialAndHandshake(cfg)
			if err != nil {
				var af *authFailureError
				c.mu.Lock()
				c.lastError = err.Error()
				if errors.As(err, &af) {
					c.authPaused = true
					c.state = core.ConnStateDisconnected
				}
				c.mu.Unlock()
				c.logSysPeer(peer, "RECONNECT", core.Tr("重连失败: ", "Reconnect failed: ")+err.Error(), true)
				c.emitState()
				if errors.As(err, &af) {
					break
				}
				continue
			}

			c.mu.Lock()
			if !c.running {
				c.mu.Unlock()
				_ = conn.Close()
				return
			}
			c.conn = conn
			c.peer = peer
			c.state = core.ConnStateConnected
			c.lastError = ""
			c.authPaused = false
			c.wg.Add(1)
			go c.readLoop(conn, peer, stopCh)
			c.mu.Unlock()
			c.reconnectCount.Add(1)
			c.logSysPeer(peer, "RECONNECT", core.Tr("重连 RDP 服务端成功并进入 ACTIVE", "Reconnected to RDP server & ACTIVE"), false)
			c.emitState()
			break
		}
	}
}

// --- Active Session Operations ---

func (c *Client) sendInput(events []InputEvent, useFastPath bool, op, detail string) error {
	c.mu.RLock()
	conn := c.conn
	peer := c.peer
	userID := c.userID
	shareID := c.shareID
	fpAllowed := c.serverFPIn
	c.mu.RUnlock()
	if conn == nil {
		return errors.New(core.Tr("RDP 未连接", "RDP client not connected"))
	}
	var frame []byte
	var fields []core.FieldDetail
	fc := "FP_INPUT"
	if useFastPath && fpAllowed {
		frame = EncodeFastPathInputPDU(events)
		evs, plen, lb, _ := ParseFastPathInputPDU(frame)
		fields = FieldsFastPathInputPDU(frame, plen, lb, evs)
	} else {
		fc = "SP_INPUT"
		ud := EncodeShareDataPDU(shareID, userID, PDUType2Input, EncodeSlowPathInputPayload(events))
		frame = EncodeSendDataRequest(userID, MCSGlobalChannelID, ud)
		sc, _ := ParseShareControl(ud)
		sd, _ := ParseShareDataHeader(sc.Payload)
		fields = FieldsShareDataPDU(frame, sc, sd)
	}
	c.writeMu.Lock()
	_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	_, err := conn.Write(frame)
	_ = conn.SetWriteDeadline(time.Time{})
	c.writeMu.Unlock()
	c.recordTX(peer, fc, detail, frame, fields, err != nil)
	c.pushAction(op, detail, err)
	if err != nil {
		c.markDisconnected(conn, err)
	}
	return err
}

func (c *Client) SendKeyScancode(keyCode uint16, flags uint16, useFastPath bool) error {
	ev := InputEvent{Kind: "scancode", KeyCode: keyCode, Flags: flags}
	return c.sendInput([]InputEvent{ev}, useFastPath, "SCANCODE", fmt.Sprintf("code=0x%02X flags=0x%04X", keyCode, flags))
}

func (c *Client) SendKeyUnicode(ch rune, release bool, useFastPath bool) error {
	fl := KbdFlagDown
	if release {
		fl = KbdFlagRelease
	}
	ev := InputEvent{Kind: "unicode", Unicode: uint16(ch), Flags: fl}
	return c.sendInput([]InputEvent{ev}, useFastPath, "UNICODE", fmt.Sprintf("U+%04X release=%v", ch, release))
}

func (c *Client) SendMouse(x, y uint16, flags uint16, useFastPath bool) error {
	ev := InputEvent{Kind: "mouse", X: x, Y: y, Flags: flags}
	return c.sendInput([]InputEvent{ev}, useFastPath, "MOUSE", fmt.Sprintf("(%d,%d) flags=0x%04X", x, y, flags))
}

func (c *Client) SendKeyboardSync(toggleFlags uint32, useFastPath bool) error {
	ev := InputEvent{Kind: "sync", ToggleFlags: toggleFlags}
	return c.sendInput([]InputEvent{ev}, useFastPath, "SYNC", fmt.Sprintf("toggle=0x%X", toggleFlags))
}

func (c *Client) SendRefreshRect() error {
	c.mu.RLock()
	conn := c.conn
	peer := c.peer
	userID := c.userID
	shareID := c.shareID
	c.mu.RUnlock()
	if conn == nil {
		return errors.New(core.Tr("RDP 未连接", "RDP client not connected"))
	}
	snap := c.fb.SnapshotPNG(0)
	ud := EncodeShareDataPDU(shareID, userID, PDUType2RefreshRect, EncodeRefreshRectPayload(0, 0, uint16(max(1, snap.Width-1)), uint16(max(1, snap.Height-1))))
	frame := EncodeSendDataRequest(userID, MCSGlobalChannelID, ud)
	sc, _ := ParseShareControl(ud)
	sd, _ := ParseShareDataHeader(sc.Payload)
	c.writeMu.Lock()
	_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	_, err := conn.Write(frame)
	_ = conn.SetWriteDeadline(time.Time{})
	c.writeMu.Unlock()
	c.recordTX(peer, "REFRESH_RECT", "RefreshRect", frame, FieldsShareDataPDU(frame, sc, sd), err != nil)
	c.pushAction("REFRESH_RECT", fmt.Sprintf("%dx%d", snap.Width, snap.Height), err)
	return err
}

func (c *Client) SendShutdownRequest() error {
	c.mu.RLock()
	conn := c.conn
	peer := c.peer
	userID := c.userID
	shareID := c.shareID
	c.mu.RUnlock()
	if conn == nil {
		return errors.New(core.Tr("RDP 未连接", "RDP client not connected"))
	}
	ud := EncodeShareDataPDU(shareID, userID, PDUType2ShutdownRequest, nil)
	frame := EncodeSendDataRequest(userID, MCSGlobalChannelID, ud)
	sc, _ := ParseShareControl(ud)
	sd, _ := ParseShareDataHeader(sc.Payload)
	c.writeMu.Lock()
	_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	_, err := conn.Write(frame)
	_ = conn.SetWriteDeadline(time.Time{})
	c.writeMu.Unlock()
	c.recordTX(peer, "SHUTDOWN_REQ", "ShutdownRequest", frame, FieldsShareDataPDU(frame, sc, sd), err != nil)
	c.pushAction("SHUTDOWN_REQ", "PDUTYPE2_SHUTDOWN_REQUEST", err)
	return err
}

func (c *Client) ClearHistory() {
	c.histMu.Lock()
	c.history = nil
	c.histMu.Unlock()
	c.emitState()
}

func (c *Client) GetFrameSnapshot(lastSeq uint64) FrameSnapshot {
	return c.fb.SnapshotPNG(lastSeq)
}

func (c *Client) GetPixelRGBA(x, y int) (r, g, b, a byte, ok bool) {
	return c.fb.GetPixelRGBA(x, y)
}

func (c *Client) pushAction(op, detail string, err error) {
	rec := ActionRecord{
		ID:      fmt.Sprintf("act-%d", c.seq.Add(1)),
		Time:    time.Now().Format("15:04:05"),
		Op:      op,
		Detail:  detail,
		Success: err == nil,
	}
	if err != nil {
		rec.Error = err.Error()
	}
	c.histMu.Lock()
	c.history = append([]ActionRecord{rec}, c.history...)
	if len(c.history) > 60 {
		c.history = c.history[:60]
	}
	c.histMu.Unlock()
}

func (c *Client) recordTX(peer, fc, summary string, raw []byte, fields []core.FieldDetail, isErr bool) {
	c.recordTXRaw(peer, fc, summary, core.FormatHexBytes(raw), fields, isErr)
}

func (c *Client) recordTXRaw(peer, fc, summary, rawHex string, fields []core.FieldDetail, isErr bool) {
	c.totalTx.Add(1)
	if isErr {
		c.totalErr.Add(1)
	}
	if len(fields) == 0 {
		fields = []core.FieldDetail{f(fc, "-", summary)}
	}
	if c.host != nil {
		c.host.Log(core.FrameLog{
			Direction: core.DirTX,
			Peer:      peer,
			FC:        fc,
			Summary:   summary,
			RawHex:    truncateHex(rawHex, 256),
			Fields:    fields,
			IsError:   isErr,
		})
	}
}

func (c *Client) recordRX(peer, fc, summary string, raw []byte, fields []core.FieldDetail, isErr bool) {
	c.totalRx.Add(1)
	if isErr {
		c.totalErr.Add(1)
	}
	if len(fields) == 0 {
		fields = FieldsGenericRaw(fc, raw)
	}
	if c.host != nil {
		c.host.Log(core.FrameLog{
			Direction: core.DirRX,
			Peer:      peer,
			FC:        fc,
			Summary:   summary,
			RawHex:    truncateHex(core.FormatHexBytes(raw), 256),
			Fields:    fields,
			IsError:   isErr,
		})
	}
}

func (c *Client) logSysPeer(peer, fc, summary string, isErr bool) {
	if c.host != nil {
		c.host.Log(core.FrameLog{
			Direction: core.DirSYS,
			Peer:      peer,
			FC:        fc,
			Summary:   summary,
			IsError:   isErr,
		})
	}
}

func (c *Client) SnapshotMap() map[string]any {
	c.mu.RLock()
	cfg := c.cfg
	cfg.RequestedChannels = append([]string(nil), c.cfg.RequestedChannels...)
	chans := append([]ChannelDef(nil), c.assignedChans...)
	caps := append([]CapSummary(nil), c.serverCaps...)
	snap := c.fb.SnapshotPNG(0)
	st := map[string]any{
		"state":            c.state,
		"connected":        c.conn != nil,
		"lastError":        c.lastError,
		"authPaused":       c.authPaused,
		"peer":             c.peer,
		"selectedProtocol": c.selectedProto,
		"tlsVersion":       c.tlsVersion,
		"serverCertFp":     c.serverCertFP,
		"serverCoreVer":    c.serverCoreVer,
		"assignedChannels": chans,
		"serverCaps":       caps,
		"serverFpOut":      c.serverFPOut,
		"serverFpIn":       c.serverFPIn,
		"lastErrInfoCode":  c.lastErrInfoCode,
		"lastErrInfoText":  c.lastErrInfoText,
		"fbWidth":          snap.Width,
		"fbHeight":         snap.Height,
		"fbSeq":            snap.Seq,
		"totalTx":          c.totalTx.Load(),
		"totalRx":          c.totalRx.Load(),
		"totalErr":         c.totalErr.Load(),
		"framesRx":         c.framesRx.Load(),
		"rectsRx":          c.rectsRx.Load(),
		"reconnectCount":   c.reconnectCount.Load(),
	}
	c.mu.RUnlock()

	c.histMu.Lock()
	hist := append([]ActionRecord(nil), c.history...)
	c.histMu.Unlock()

	return map[string]any{
		"config":  cfg,
		"status":  st,
		"history": hist,
	}
}

func (c *Client) emitState() {
	if c.host == nil {
		return
	}
	now := time.Now().UnixMilli()
	if now-c.lastEmit.Load() < 120 {
		return
	}
	c.lastEmit.Store(now)
	c.host.Emit("rdp:client", c.SnapshotMap())
}

func safeDALen(da *DemandActivePDU) int {
	if da == nil {
		return 0
	}
	return len(da.Caps)
}
