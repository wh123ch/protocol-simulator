package smb

import (
	"crypto/rand"
	"encoding/binary"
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

// Client implements a managed SMB 2.0.2–3.1.1 client backed by core.TCPReqRespClient.
type Client struct {
	host       core.Host
	clientGUID [16]byte

	mu  sync.RWMutex
	cfg ClientConfig
	mgr *core.TCPReqRespClient

	sessMu     sync.RWMutex
	dialect    uint16
	sessionID  uint64
	treeID     uint32
	connectedS string
	authUser   string
	currentDir string
	entries    []DirEntryItem
	lastRead   *ReadResult
	lastInfo   *FileInfoView
	fsInfo     *FSInfoView
	lastRttMs  int64

	msgSeq   atomic.Uint64
	totalTx  atomic.Uint64
	totalRx  atomic.Uint64
	totalErr atomic.Uint64
}

func NewClient(host core.Host) *Client {
	c := &Client{
		host:    host,
		cfg:     DefaultClientConfig(),
		entries: []DirEntryItem{},
	}
	_, _ = rand.Read(c.clientGUID[:])
	return c
}

func (c *Client) GetConfig() ClientConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg
}

func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.mgr != nil {
		c.mu.Unlock()
		return nil
	}
	c.cfg = cfg
	mgr := core.NewTCPReqRespClient(core.TCPReqRespOptions{
		AutoReconnect:     cfg.AutoReconnect,
		ReconnectInterval: time.Duration(cfg.ReconnectIntervalMs) * time.Millisecond,
		RequestTimeout:    time.Duration(cfg.TimeoutMs) * time.Millisecond,
		DialAndHandshake:  c.dialAndHandshake,
		ReadFrame: func(conn net.Conn) ([]byte, error) {
			_, raw, err := ReadNetBIOS(conn)
			return raw, err
		},
		OnDisconnected: func(peer string, err error, willReconnect bool) {
			c.sessMu.Lock()
			c.sessionID = 0
			c.treeID = 0
			c.connectedS = ""
			c.sessMu.Unlock()
			msg := fmt.Sprintf(core.Tr("SMB2/3 连接已断开 (%s): %v", "SMB2/3 disconnected (%s): %v"), peer, err)
			if willReconnect {
				msg += core.Tr("，将自动重连", "; auto-reconnecting")
			}
			c.logSys("DISCONNECT", peer, msg, true)
			c.emit()
		},
		OnReconnectResult: func(peer string, err error) {
			if err != nil {
				c.logSys("ERROR", peer, fmt.Sprintf(core.Tr("SMB2/3 重连失败: %v", "SMB2/3 reconnect failed: %v"), err), true)
			} else {
				c.logSys("RECONNECT", peer, fmt.Sprintf(core.Tr("SMB2/3 重连成功: %s", "SMB2/3 reconnected: %s"), peer), false)
			}
			c.emit()
		},
		OnStateChange: func(state, lastErr string) {
			c.emit()
		},
	})
	c.mgr = mgr
	c.mu.Unlock()

	peer, err := mgr.Start()
	if err != nil {
		c.mu.Lock()
		c.mgr = nil
		c.mu.Unlock()
		c.logSys("ERROR", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)), fmt.Sprintf(core.Tr("连接 SMB2/3 服务端失败: %v", "Failed to connect SMB2/3 server: %v"), err), true)
		c.emit()
		return err
	}
	c.logSys("CONNECT", peer, fmt.Sprintf(core.Tr("已连接 SMB2/3 服务端: %s", "Connected to SMB2/3 server: %s"), peer), false)
	c.emit()
	return nil
}

func (c *Client) Stop() error {
	c.mu.Lock()
	mgr := c.mgr
	c.mgr = nil
	c.mu.Unlock()
	if mgr == nil {
		return nil
	}
	_, _, _, peer := mgr.State()
	mgr.Stop(func(conn net.Conn) {
		c.sessMu.RLock()
		sid := c.sessionID
		tid := c.treeID
		c.sessMu.RUnlock()
		if sid != 0 {
			if tid != 0 {
				p := FrameNetBIOS(BuildPacket(Header{
					CreditCharge: 1,
					Command:      CmdTreeDisconnect,
					Credits:      1,
					MessageID:    c.nextMID(),
					TreeID:       tid,
					SessionID:    sid,
				}, EncodeLogoffOrEchoBody()))
				_, _ = conn.Write(p)
				c.logFrame(core.DirTX, conn.RemoteAddr().String(), p)
			}
			lp := FrameNetBIOS(BuildPacket(Header{
				CreditCharge: 1,
				Command:      CmdLogoff,
				Credits:      1,
				MessageID:    c.nextMID(),
				SessionID:    sid,
			}, EncodeLogoffOrEchoBody()))
			_, _ = conn.Write(lp)
			c.logFrame(core.DirTX, conn.RemoteAddr().String(), lp)
		}
	})
	c.sessMu.Lock()
	c.dialect = 0
	c.sessionID = 0
	c.treeID = 0
	c.connectedS = ""
	c.authUser = ""
	c.sessMu.Unlock()
	c.logSys("STOP", peer, core.Tr("SMB2/3 客户端已停止", "SMB2/3 client stopped"), false)
	c.emit()
	return nil
}

func (c *Client) Reconnect() error {
	c.mu.RLock()
	mgr := c.mgr
	c.mu.RUnlock()
	if mgr == nil {
		return errors.New(core.Tr("客户端未启动", "client is not started"))
	}
	return mgr.Reconnect()
}

func (c *Client) Status() map[string]any {
	c.mu.RLock()
	mgr := c.mgr
	c.mu.RUnlock()
	state := core.ConnStateStopped
	lastErr := ""
	connected := false
	peer := ""
	if mgr != nil {
		state, lastErr, connected, peer = mgr.State()
	}
	c.sessMu.RLock()
	dialect := c.dialect
	sid := c.sessionID
	tid := c.treeID
	share := c.connectedS
	user := c.authUser
	rtt := c.lastRttMs
	c.sessMu.RUnlock()
	dStr := ""
	if dialect != 0 {
		dStr = DialectName(dialect)
	}
	return map[string]any{
		"state":       state,
		"lastError":   lastErr,
		"connected":   connected,
		"remoteAddr":  peer,
		"dialect":     dStr,
		"sessionId":   fmt.Sprintf("0x%X", sid),
		"treeId":      tid,
		"share":       share,
		"authUser":    user,
		"totalTx":     c.totalTx.Load(),
		"totalRx":     c.totalRx.Load(),
		"totalErr":    c.totalErr.Load(),
		"lastRttMs":   rtt,
	}
}

func (c *Client) nextMID() uint64 {
	return c.msgSeq.Add(1) - 1
}

func (c *Client) syncCall(conn net.Conn, timeout time.Duration, hdr Header, body []byte) (Header, []byte, error) {
	tx := FrameNetBIOS(BuildPacket(hdr, body))
	peer := conn.RemoteAddr().String()
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	start := time.Now()
	if _, err := conn.Write(tx); err != nil {
		c.totalErr.Add(1)
		return Header{}, nil, err
	}
	c.totalTx.Add(1)
	c.logFrame(core.DirTX, peer, tx)

	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	payload, raw, err := ReadNetBIOS(conn)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		c.totalErr.Add(1)
		return Header{}, nil, err
	}
	c.totalRx.Add(1)
	c.sessMu.Lock()
	c.lastRttMs = time.Since(start).Milliseconds()
	c.sessMu.Unlock()
	c.logFrame(core.DirRX, peer, raw)

	rh, err := DecodeHeader(payload)
	if err != nil {
		c.totalErr.Add(1)
		return Header{}, nil, err
	}
	return rh, payload, nil
}

func (c *Client) dialAndHandshake() (net.Conn, error) {
	cfg := c.GetConfig()
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	timeout := time.Duration(cfg.TimeoutMs) * time.Millisecond
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, err
	}
	c.msgSeq.Store(0)

	// 1. NEGOTIATE
	dialects := AllDialects
	if d := ParseDialectString(cfg.Dialect); d != 0 {
		dialects = []uint16{d}
	}
	var ctxs []NegotiateContext
	for _, d := range dialects {
		if d == Dialect311 {
			var salt [32]byte
			_, _ = rand.Read(salt[:])
			ctxs = append(ctxs, EncodePreauthContext(salt[:]))
			ctxs = append(ctxs, EncodeEncryptionContext([]uint16{CipherAES128GCM, CipherAES128CCM}))
			break
		}
	}
	negHdr := Header{CreditCharge: 1, Command: CmdNegotiate, Credits: 32, MessageID: c.nextMID()}
	rh, negResp, err := c.syncCall(conn, timeout, negHdr, EncodeNegotiateReq(dialects, c.clientGUID, SecModeSigningEnabled, ctxs))
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if rh.Status != StatusSuccess || len(negResp) < SMB2HeaderSize+64 {
		_ = conn.Close()
		return nil, NTStatusError(rh.Status)
	}
	chosenDialect := binary.LittleEndian.Uint16(negResp[SMB2HeaderSize+4 : SMB2HeaderSize+6])

	// 2. SESSION_SETUP (Guest or NTLMv2)
	var sid uint64
	authUser := "Guest"
	if cfg.AuthMode == "guest" {
		ssHdr := Header{CreditCharge: 1, Command: CmdSessionSetup, Credits: 32, MessageID: c.nextMID()}
		rh, _, err = c.syncCall(conn, timeout, ssHdr, EncodeSessionSetupReq(nil, 0))
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		if rh.Status != StatusSuccess {
			_ = conn.Close()
			return nil, NTStatusError(rh.Status)
		}
		sid = rh.SessionID
	} else {
		nc := &ntlmClient{User: cfg.Username, Password: cfg.Password, Domain: cfg.Domain, Workstation: cfg.Workstation}
		type1 := spnegoWrapInit(nc.buildNegotiate())
		ss1Hdr := Header{CreditCharge: 1, Command: CmdSessionSetup, Credits: 32, MessageID: c.nextMID()}
		rh1, resp1, err := c.syncCall(conn, timeout, ss1Hdr, EncodeSessionSetupReq(type1, 0))
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		if rh1.Status != StatusMoreProcessingRequired && rh1.Status != StatusSuccess {
			_ = conn.Close()
			return nil, NTStatusError(rh1.Status)
		}
		sid = rh1.SessionID
		if rh1.Status == StatusMoreProcessingRequired {
			if len(resp1) < SMB2HeaderSize+8 {
				_ = conn.Close()
				return nil, errors.New(core.Tr("SESSION_SETUP Challenge 过短", "SESSION_SETUP Challenge too short"))
			}
			secOff := int(binary.LittleEndian.Uint16(resp1[SMB2HeaderSize+4 : SMB2HeaderSize+6]))
			secLen := int(binary.LittleEndian.Uint16(resp1[SMB2HeaderSize+6 : SMB2HeaderSize+8]))
			if secOff < SMB2HeaderSize || secOff+secLen > len(resp1) {
				_ = conn.Close()
				return nil, errors.New(core.Tr("无效的 Challenge 安全缓冲区", "invalid Challenge security buffer"))
			}
			tok, _, _ := extractNTLMToken(resp1[secOff : secOff+secLen])
			type3, err := nc.buildAuthenticate(tok)
			if err != nil {
				_ = conn.Close()
				return nil, err
			}
			ss2Hdr := Header{CreditCharge: 1, Command: CmdSessionSetup, Credits: 32, MessageID: c.nextMID(), SessionID: sid}
			rh2, _, err := c.syncCall(conn, timeout, ss2Hdr, EncodeSessionSetupReq(spnegoWrapResp(spnegoAcceptIncomplete, false, type3), 0))
			if err != nil {
				_ = conn.Close()
				return nil, err
			}
			if rh2.Status != StatusSuccess {
				_ = conn.Close()
				return nil, NTStatusError(rh2.Status)
			}
			sid = rh2.SessionID
		}
		authUser = cfg.Username
	}

	// 3. TREE_CONNECT (if share configured)
	var tid uint32
	connectedShare := ""
	if cfg.Share != "" {
		unc := fmt.Sprintf(`\\%s\%s`, cfg.Host, cfg.Share)
		tcHdr := Header{CreditCharge: 1, Command: CmdTreeConnect, Credits: 32, MessageID: c.nextMID(), SessionID: sid}
		rhTC, _, err := c.syncCall(conn, timeout, tcHdr, EncodeTreeConnectReq(unc))
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
		if rhTC.Status != StatusSuccess {
			_ = conn.Close()
			return nil, NTStatusError(rhTC.Status)
		}
		tid = rhTC.TreeID
		connectedShare = cfg.Share
	}

	c.sessMu.Lock()
	c.dialect = chosenDialect
	c.sessionID = sid
	c.treeID = tid
	c.connectedS = connectedShare
	c.authUser = authUser
	c.sessMu.Unlock()
	return conn, nil
}

func (c *Client) call(hdr Header, body []byte) (Header, []byte, error) {
	c.mu.RLock()
	mgr := c.mgr
	timeout := time.Duration(c.cfg.TimeoutMs) * time.Millisecond
	c.mu.RUnlock()
	if mgr == nil {
		return Header{}, nil, errors.New(core.Tr("SMB2/3 客户端未连接", "SMB2/3 client is not connected"))
	}
	c.sessMu.RLock()
	if hdr.SessionID == 0 {
		hdr.SessionID = c.sessionID
	}
	if hdr.TreeID == 0 {
		hdr.TreeID = c.treeID
	}
	c.sessMu.RUnlock()
	if hdr.MessageID == 0 && hdr.Command != CmdNegotiate {
		hdr.MessageID = c.nextMID()
	}
	if hdr.CreditCharge == 0 {
		hdr.CreditCharge = 1
	}
	if hdr.Credits == 0 {
		hdr.Credits = 32
	}

	tx := FrameNetBIOS(BuildPacket(hdr, body))
	start := time.Now()
	rxRaw, err := mgr.RoundTrip(tx, timeout, func(peer string) {
		c.totalTx.Add(1)
		c.logFrame(core.DirTX, peer, tx)
	})
	if err != nil {
		c.totalErr.Add(1)
		return Header{}, nil, err
	}
	c.totalRx.Add(1)
	c.sessMu.Lock()
	c.lastRttMs = time.Since(start).Milliseconds()
	c.sessMu.Unlock()
	_, _, _, peer := mgr.State()
	c.logFrame(core.DirRX, peer, rxRaw)
	if len(rxRaw) < NetBIOSHeaderSize+SMB2HeaderSize {
		c.totalErr.Add(1)
		return Header{}, nil, errors.New(core.Tr("应答帧过短", "response frame too short"))
	}
	payload := rxRaw[NetBIOSHeaderSize:]
	rh, err := DecodeHeader(payload)
	if err != nil {
		c.totalErr.Add(1)
		return Header{}, nil, err
	}
	return rh, payload, nil
}

// ==================== Public Client Actions ====================

func (c *Client) Echo() error {
	rh, _, err := c.call(Header{Command: CmdEcho}, EncodeLogoffOrEchoBody())
	if err != nil {
		return err
	}
	if rh.Status != StatusSuccess {
		return NTStatusError(rh.Status)
	}
	c.emit()
	return nil
}

func (c *Client) TreeConnect(share string) error {
	cfg := c.GetConfig()
	unc := fmt.Sprintf(`\\%s\%s`, cfg.Host, share)
	rh, _, err := c.call(Header{Command: CmdTreeConnect}, EncodeTreeConnectReq(unc))
	if err != nil {
		return err
	}
	if rh.Status != StatusSuccess {
		return NTStatusError(rh.Status)
	}
	c.sessMu.Lock()
	c.treeID = rh.TreeID
	c.connectedS = share
	c.currentDir = ""
	c.sessMu.Unlock()
	c.emit()
	return nil
}

func (c *Client) createHandle(path string, access, disposition, options uint32) (FileID, uint64, uint32, error) {
	p := strings.ReplaceAll(strings.TrimSpace(path), "/", "\\")
	p = strings.TrimLeft(p, "\\")
	rh, resp, err := c.call(Header{Command: CmdCreate}, EncodeCreateReq(p, access, FileAttrNormal, FileShareRead|FileShareWrite|FileShareDelete, disposition, options))
	if err != nil {
		return FileID{}, 0, 0, err
	}
	if rh.Status != StatusSuccess {
		return FileID{}, 0, 0, NTStatusError(rh.Status)
	}
	if len(resp) < SMB2HeaderSize+80 {
		return FileID{}, 0, 0, errors.New(core.Tr("CREATE 响应过短", "CREATE response too short"))
	}
	eof := binary.LittleEndian.Uint64(resp[SMB2HeaderSize+48 : SMB2HeaderSize+56])
	attrs := binary.LittleEndian.Uint32(resp[SMB2HeaderSize+56 : SMB2HeaderSize+60])
	fid := DecodeFileID(resp[SMB2HeaderSize+64 : SMB2HeaderSize+80])
	return fid, eof, attrs, nil
}

func (c *Client) closeHandle(fid FileID) error {
	rh, _, err := c.call(Header{Command: CmdClose}, EncodeCloseReq(fid, 0))
	if err != nil {
		return err
	}
	if rh.Status != StatusSuccess {
		return NTStatusError(rh.Status)
	}
	return nil
}

func (c *Client) ListDir(dirPath, pattern string, infoClass uint8) ([]DirEntryItem, error) {
	if infoClass == 0 {
		infoClass = FileIdBothDirectoryInformation
	}
	if strings.TrimSpace(pattern) == "" {
		pattern = "*"
	}
	fid, _, _, err := c.createHandle(dirPath, AccessReadData, FileOpen, CreateOptDirectoryFile)
	if err != nil {
		return nil, err
	}
	defer func() { _ = c.closeHandle(fid) }()

	var all []DirEntryItem
	flags := QDFlagRestartScans
	for round := 0; round < 64; round++ {
		rh, resp, qerr := c.call(Header{Command: CmdQueryDirectory}, EncodeQueryDirReq(fid, infoClass, flags, pattern, 65536))
		if qerr != nil {
			return nil, qerr
		}
		flags = 0
		if rh.Status == StatusNoMoreFiles {
			break
		}
		if rh.Status != StatusSuccess {
			return nil, NTStatusError(rh.Status)
		}
		if len(resp) < SMB2HeaderSize+8 {
			break
		}
		boff := int(binary.LittleEndian.Uint16(resp[SMB2HeaderSize+2 : SMB2HeaderSize+4]))
		blen := int(binary.LittleEndian.Uint32(resp[SMB2HeaderSize+4 : SMB2HeaderSize+8]))
		if boff < SMB2HeaderSize || boff+blen > len(resp) {
			break
		}
		batch := DecodeDirEntries(resp[boff:boff+blen], infoClass)
		if len(batch) == 0 {
			break
		}
		all = append(all, batch...)
	}
	if all == nil {
		all = []DirEntryItem{}
	}
	c.sessMu.Lock()
	c.currentDir = strings.ReplaceAll(strings.TrimSpace(dirPath), "/", "\\")
	c.entries = all
	c.sessMu.Unlock()
	c.emit()
	return all, nil
}

func (c *Client) ReadFile(filePath string, offset uint64, length uint32) (ReadResult, error) {
	if length == 0 {
		length = 65536
	}
	fid, eof, _, err := c.createHandle(filePath, AccessReadData, FileOpen, CreateOptNonDirectoryFile)
	if err != nil {
		return ReadResult{}, err
	}
	defer func() { _ = c.closeHandle(fid) }()

	var collected []byte
	cur := offset
	remain := int(length)
	if eof > 0 && offset == 0 && eof < uint64(remain) {
		remain = int(eof)
	}
	for remain > 0 {
		chunk := uint32(remain)
		if chunk > 65536 {
			chunk = 65536
		}
		rh, resp, rerr := c.call(Header{Command: CmdRead}, EncodeReadReq(fid, cur, chunk))
		if rerr != nil {
			return ReadResult{}, rerr
		}
		if rh.Status == StatusEndOfFile {
			break
		}
		if rh.Status != StatusSuccess {
			return ReadResult{}, NTStatusError(rh.Status)
		}
		if len(resp) < SMB2HeaderSize+16 {
			break
		}
		doff := int(resp[SMB2HeaderSize+2])
		dlen := int(binary.LittleEndian.Uint32(resp[SMB2HeaderSize+4 : SMB2HeaderSize+8]))
		if dlen == 0 || doff < SMB2HeaderSize || doff+dlen > len(resp) {
			break
		}
		collected = append(collected, resp[doff:doff+dlen]...)
		cur += uint64(dlen)
		remain -= dlen
		if uint32(dlen) < chunk {
			break
		}
	}
	res := ReadResult{
		Path:    filePath,
		Offset:  offset,
		Length:  len(collected),
		Text:    string(collected),
		DataHex: strings.ToUpper(hex.EncodeToString(collected)),
	}
	c.sessMu.Lock()
	c.lastRead = &res
	c.sessMu.Unlock()
	c.emit()
	return res, nil
}

func (c *Client) WriteFile(filePath string, offset uint64, data []byte, overwrite bool) (uint32, error) {
	disp := FileOpenIf
	if overwrite {
		disp = FileOverwriteIf
	}
	fid, _, _, err := c.createHandle(filePath, AccessReadData|AccessWriteData, disp, CreateOptNonDirectoryFile)
	if err != nil {
		return 0, err
	}
	defer func() { _ = c.closeHandle(fid) }()

	var total uint32
	cur := offset
	pos := 0
	for pos < len(data) {
		end := pos + 65536
		if end > len(data) {
			end = len(data)
		}
		rh, resp, werr := c.call(Header{Command: CmdWrite}, EncodeWriteReq(fid, cur, data[pos:end]))
		if werr != nil {
			return total, werr
		}
		if rh.Status != StatusSuccess {
			return total, NTStatusError(rh.Status)
		}
		if len(resp) >= SMB2HeaderSize+8 {
			n := binary.LittleEndian.Uint32(resp[SMB2HeaderSize+4 : SMB2HeaderSize+8])
			total += n
		} else {
			total += uint32(end - pos)
		}
		cur += uint64(end - pos)
		pos = end
	}
	// Flush to persist.
	_, _, _ = c.call(Header{Command: CmdFlush}, EncodeFlushReq(fid))
	return total, nil
}

func (c *Client) Mkdir(dirPath string) error {
	fid, _, _, err := c.createHandle(dirPath, AccessReadData, FileCreate, CreateOptDirectoryFile)
	if err != nil {
		return err
	}
	return c.closeHandle(fid)
}

func (c *Client) Rename(oldPath, newPath string, replace bool) error {
	fid, _, _, err := c.createHandle(oldPath, AccessDelete|AccessReadData, FileOpen, 0)
	if err != nil {
		return err
	}
	defer func() { _ = c.closeHandle(fid) }()

	cleanNew := strings.ReplaceAll(strings.TrimSpace(newPath), "/", "\\")
	cleanNew = strings.TrimLeft(cleanNew, "\\")
	rh, _, err := c.call(Header{Command: CmdSetInfo}, EncodeSetInfoReq(fid, InfoTypeFile, FileRenameInformation, EncodeRenameInfoType2(cleanNew, replace)))
	if err != nil {
		return err
	}
	if rh.Status != StatusSuccess {
		return NTStatusError(rh.Status)
	}
	return nil
}

func (c *Client) Delete(targetPath string) error {
	fid, _, _, err := c.createHandle(targetPath, AccessDelete|AccessReadData, FileOpen, 0)
	if err != nil {
		return err
	}
	rh, _, serr := c.call(Header{Command: CmdSetInfo}, EncodeSetInfoReq(fid, InfoTypeFile, FileDispositionInformation, EncodeDispositionInfo(true)))
	if serr != nil {
		_ = c.closeHandle(fid)
		return serr
	}
	if rh.Status != StatusSuccess {
		_ = c.closeHandle(fid)
		return NTStatusError(rh.Status)
	}
	return c.closeHandle(fid)
}

func (c *Client) QueryInfo(targetPath string) (FileInfoView, FSInfoView, error) {
	fid, _, _, err := c.createHandle(targetPath, AccessReadData, FileOpen, 0)
	if err != nil {
		return FileInfoView{}, FSInfoView{}, err
	}
	defer func() { _ = c.closeHandle(fid) }()

	fv := FileInfoView{Path: targetPath}
	if rh, resp, qerr := c.call(Header{Command: CmdQueryInfo}, EncodeQueryInfoReq(fid, InfoTypeFile, FileBasicInformation, 256)); qerr == nil && rh.Status == StatusSuccess && len(resp) >= SMB2HeaderSize+8 {
		boff := int(binary.LittleEndian.Uint16(resp[SMB2HeaderSize+2 : SMB2HeaderSize+4]))
		blen := int(binary.LittleEndian.Uint32(resp[SMB2HeaderSize+4 : SMB2HeaderSize+8]))
		if boff >= SMB2HeaderSize && blen >= 36 && boff+blen <= len(resp) {
			b := resp[boff : boff+blen]
			fv.CreationTime = formatTimeOrEmpty(filetimeToTime(int64(binary.LittleEndian.Uint64(b[0:8]))))
			fv.LastWriteTime = formatTimeOrEmpty(filetimeToTime(int64(binary.LittleEndian.Uint64(b[16:24]))))
			fv.Attrs = binary.LittleEndian.Uint32(b[32:36])
		}
	}
	if rh, resp, qerr := c.call(Header{Command: CmdQueryInfo}, EncodeQueryInfoReq(fid, InfoTypeFile, FileStandardInformation, 256)); qerr == nil && rh.Status == StatusSuccess && len(resp) >= SMB2HeaderSize+8 {
		boff := int(binary.LittleEndian.Uint16(resp[SMB2HeaderSize+2 : SMB2HeaderSize+4]))
		blen := int(binary.LittleEndian.Uint32(resp[SMB2HeaderSize+4 : SMB2HeaderSize+8]))
		if boff >= SMB2HeaderSize && blen >= 22 && boff+blen <= len(resp) {
			b := resp[boff : boff+blen]
			fv.AllocSize = binary.LittleEndian.Uint64(b[0:8])
			fv.Size = binary.LittleEndian.Uint64(b[8:16])
			fv.DeletePending = b[20] != 0
			fv.IsDir = b[21] != 0
		}
	}

	fs := FSInfoView{}
	if rh, resp, qerr := c.call(Header{Command: CmdQueryInfo}, EncodeQueryInfoReq(fid, InfoTypeFileSystem, FileFsVolumeInformation, 256)); qerr == nil && rh.Status == StatusSuccess && len(resp) >= SMB2HeaderSize+8 {
		boff := int(binary.LittleEndian.Uint16(resp[SMB2HeaderSize+2 : SMB2HeaderSize+4]))
		blen := int(binary.LittleEndian.Uint32(resp[SMB2HeaderSize+4 : SMB2HeaderSize+8]))
		if boff >= SMB2HeaderSize && blen >= 18 && boff+blen <= len(resp) {
			b := resp[boff : boff+blen]
			fs.VolumeSerial = binary.LittleEndian.Uint32(b[8:12])
			lblLen := int(binary.LittleEndian.Uint32(b[12:16]))
			if 18+lblLen <= len(b) {
				fs.VolumeLabel = decodeUTF16LE(b[18 : 18+lblLen])
			}
		}
	}
	if rh, resp, qerr := c.call(Header{Command: CmdQueryInfo}, EncodeQueryInfoReq(fid, InfoTypeFileSystem, FileFsSizeInformation, 256)); qerr == nil && rh.Status == StatusSuccess && len(resp) >= SMB2HeaderSize+8 {
		boff := int(binary.LittleEndian.Uint16(resp[SMB2HeaderSize+2 : SMB2HeaderSize+4]))
		blen := int(binary.LittleEndian.Uint32(resp[SMB2HeaderSize+4 : SMB2HeaderSize+8]))
		if boff >= SMB2HeaderSize && blen >= 24 && boff+blen <= len(resp) {
			b := resp[boff : boff+blen]
			totU := binary.LittleEndian.Uint64(b[0:8])
			avU := binary.LittleEndian.Uint64(b[8:16])
			spu := uint64(binary.LittleEndian.Uint32(b[16:20]))
			bps := uint64(binary.LittleEndian.Uint32(b[20:24]))
			fs.TotalBytes = totU * spu * bps
			fs.AvailableBytes = avU * spu * bps
		}
	}
	if rh, resp, qerr := c.call(Header{Command: CmdQueryInfo}, EncodeQueryInfoReq(fid, InfoTypeFileSystem, FileFsAttributeInformation, 256)); qerr == nil && rh.Status == StatusSuccess && len(resp) >= SMB2HeaderSize+8 {
		boff := int(binary.LittleEndian.Uint16(resp[SMB2HeaderSize+2 : SMB2HeaderSize+4]))
		blen := int(binary.LittleEndian.Uint32(resp[SMB2HeaderSize+4 : SMB2HeaderSize+8]))
		if boff >= SMB2HeaderSize && blen >= 12 && boff+blen <= len(resp) {
			b := resp[boff : boff+blen]
			nl := int(binary.LittleEndian.Uint32(b[8:12]))
			if 12+nl <= len(b) {
				fs.FSName = decodeUTF16LE(b[12 : 12+nl])
			}
		}
	}

	c.sessMu.Lock()
	c.lastInfo = &fv
	c.fsInfo = &fs
	c.sessMu.Unlock()
	c.emit()
	return fv, fs, nil
}

// SendRawHex transmits an arbitrary NetBIOS-framed SMB2 packet hex string and returns the reply hex.
func (c *Client) SendRawHex(hexStr string) (string, error) {
	raw, err := core.ParseHexString(hexStr)
	if err != nil {
		return "", err
	}
	if len(raw) == 0 {
		return "", errors.New(core.Tr("HEX 报文不能为空", "HEX packet cannot be empty"))
	}
	c.mu.RLock()
	mgr := c.mgr
	timeout := time.Duration(c.cfg.TimeoutMs) * time.Millisecond
	c.mu.RUnlock()
	if mgr == nil {
		return "", errors.New(core.Tr("SMB2/3 客户端未连接", "SMB2/3 client is not connected"))
	}
	rxRaw, err := mgr.RoundTrip(raw, timeout, func(peer string) {
		c.totalTx.Add(1)
		c.logFrame(core.DirTX, peer, raw)
	})
	if err != nil {
		c.totalErr.Add(1)
		return "", err
	}
	c.totalRx.Add(1)
	_, _, _, peer := mgr.State()
	c.logFrame(core.DirRX, peer, rxRaw)
	return strings.ToUpper(hex.EncodeToString(rxRaw)), nil
}

func (c *Client) logFrame(dir core.Direction, peer string, raw []byte) {
	if c.host == nil {
		return
	}
	sum, fc, fields, isErr, redacted := DescribeSMB2Packet(raw)
	lim := redacted
	if len(lim) > 128 {
		lim = redacted[:128]
	}
	c.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   sum,
		RawHex:    strings.ToUpper(hex.EncodeToString(lim)),
		Fields:    fields,
		IsError:   isErr,
	})
}

func (c *Client) logSys(fc, peer, summary string, isErr bool) {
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

func (c *Client) SnapshotMap() map[string]any {
	c.sessMu.RLock()
	curDir := c.currentDir
	entries := append([]DirEntryItem(nil), c.entries...)
	lastRead := c.lastRead
	lastInfo := c.lastInfo
	fsInfo := c.fsInfo
	c.sessMu.RUnlock()
	if entries == nil {
		entries = []DirEntryItem{}
	}
	return map[string]any{
		"config":     c.GetConfig(),
		"status":     c.Status(),
		"currentDir": curDir,
		"entries":    entries,
		"lastRead":   lastRead,
		"lastInfo":   lastInfo,
		"fsInfo":     fsInfo,
	}
}

func (c *Client) emit() {
	if c.host == nil {
		return
	}
	c.host.Emit("smb:client", c.SnapshotMap())
}
