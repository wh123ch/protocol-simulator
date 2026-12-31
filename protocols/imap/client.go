package imap

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
	"protosim/core/mail"
)

const maxIdleEvents = 100

// FolderEntry describes a mailbox entry returned by LIST / LSUB / STATUS.
type FolderEntry struct {
	Name        string   `json:"name"`
	RawName     string   `json:"rawName"`
	Delimiter   string   `json:"delimiter"`
	Attributes  []string `json:"attributes,omitempty"`
	Subscribed  bool     `json:"subscribed"`
	Exists      int      `json:"exists"`
	Recent      int      `json:"recent"`
	Unseen      int      `json:"unseen"`
	UIDNext     uint32   `json:"uidNext"`
	UIDValidity uint32   `json:"uidValidity"`
}

// MessageItem represents a fetched message header/envelope row in the client list.
type MessageItem struct {
	Seq          uint32   `json:"seq"`
	UID          uint32   `json:"uid"`
	Subject      string   `json:"subject"`
	From         string   `json:"from"`
	To           []string `json:"to,omitempty"`
	Date         string   `json:"date"`
	InternalDate string   `json:"internalDate"`
	Size         int      `json:"size"`
	Flags        []string `json:"flags"`
}

// MessageDetail holds rich fetched data (BODYSTRUCTURE, headers, raw, parsed MIME parts).
type MessageDetail struct {
	Seq           uint32                `json:"seq"`
	UID           uint32                `json:"uid"`
	Flags         []string              `json:"flags"`
	BodyStructure string                `json:"bodyStructure"`
	Header        string                `json:"header"`
	Text          string                `json:"text"`
	Raw           string                `json:"raw"`
	Parsed        *mail.ParsedMessage   `json:"parsed,omitempty"`
	Attachments   []mail.AttachmentMeta `json:"attachments,omitempty"`
}

// IdleEvent records an unsolicited push received from the server (especially during IDLE).
type IdleEvent struct {
	Time    string `json:"time"`
	Kind    string `json:"kind"` // EXISTS | RECENT | EXPUNGE | FETCH | BYE | STATUS
	Seq     uint32 `json:"seq,omitempty"`
	Value   string `json:"value"`
	RawLine string `json:"rawLine"`
}

// CommandResult is returned for raw/interactive IMAP commands.
type CommandResult struct {
	Tag      string   `json:"tag"`
	Status   string   `json:"status"`
	Code     string   `json:"code,omitempty"`
	Text     string   `json:"text"`
	Untagged []string `json:"untagged,omitempty"`
	Lines    []string `json:"lines"`
}

// SelectedFolderState tracks the currently selected mailbox metadata.
type SelectedFolderState struct {
	Name        string   `json:"name"`
	ReadOnly    bool     `json:"readOnly"`
	Exists      int      `json:"exists"`
	Recent      int      `json:"recent"`
	Unseen      uint32   `json:"unseen"`
	UIDValidity uint32   `json:"uidValidity"`
	UIDNext     uint32   `json:"uidNext"`
	Flags       []string `json:"flags,omitempty"`
}

// ClientStatus exposes live connection & IMAP session status to the UI.
type ClientStatus struct {
	State             string               `json:"state"`
	SessionState      string               `json:"sessionState"`
	Connected         bool                 `json:"connected"`
	Peer              string               `json:"peer"`
	LocalAddr         string               `json:"localAddr"`
	Greeting          string               `json:"greeting"`
	Capabilities      []string             `json:"capabilities"`
	Authenticated     bool                 `json:"authenticated"`
	AuthUser          string               `json:"authUser"`
	Idling            bool                 `json:"idling"`
	Selected          *SelectedFolderState `json:"selected,omitempty"`
	LastError         string               `json:"lastError"`
	TXCount           uint64               `json:"txCount"`
	RXCount           uint64               `json:"rxCount"`
	ErrCount          uint64               `json:"errCount"`
	ReconnectAttempts uint64               `json:"reconnectAttempts"`
}

type pendingCmd struct {
	tag      string
	untagged []ServerResponse
	contCh   chan ServerResponse
	doneCh   chan cmdDone
}

type cmdDone struct {
	tagged   ServerResponse
	untagged []ServerResponse
	err      error
}

// Client is a plain-TCP RFC 3501 / RFC 2177 (IDLE) IMAP4rev1 client simulator.
// It keeps a persistent background readLoop so both idle disconnects and
// unsolicited server push updates (* EXISTS / * EXPUNGE / * FETCH) arrive immediately.
type Client struct {
	host core.Host

	mu                sync.RWMutex
	cfg               ClientConfig
	running           bool
	conn              net.Conn
	br                *bufio.Reader
	peer              string
	localAddr         string
	state             string
	sessionState      string
	lastError         string
	greeting          string
	capabilities      []string
	authenticated     bool
	authUser          string
	idling            bool
	idleTag           string
	selected          *SelectedFolderState
	folders           []FolderEntry
	messages          []MessageItem
	searchHits        []uint32
	idleEvents        []IdleEvent
	stopCh            chan struct{}
	reconnectCh       chan bool
	wg                sync.WaitGroup
	ioMu              sync.Mutex
	respMu            sync.Mutex
	pending           *pendingCmd
	tagSeq            atomic.Uint64
	txCount           atomic.Uint64
	rxCount           atomic.Uint64
	errCount          atomic.Uint64
	reconnectAttempts atomic.Uint64
}

// NewClient constructs a stopped plain-TCP IMAP4rev1 client.
func NewClient(host core.Host) *Client {
	return &Client{
		host:         host,
		cfg:          DefaultClientConfig(),
		state:        core.ConnStateStopped,
		sessionState: StateNotAuthenticated,
	}
}

func (c *Client) nextTag() string {
	return fmt.Sprintf("A%04d", c.tagSeq.Add(1))
}

// GetConfig returns a copy of client config.
func (c *Client) GetConfig() ClientConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg
}

// Status returns a snapshot of live client status.
func (c *Client) Status() ClientStatus {
	c.mu.RLock()
	defer c.mu.RUnlock()
	var sel *SelectedFolderState
	if c.selected != nil {
		cp := *c.selected
		cp.Flags = append([]string(nil), c.selected.Flags...)
		sel = &cp
	}
	return ClientStatus{
		State:             c.state,
		SessionState:      c.sessionState,
		Connected:         c.conn != nil,
		Peer:              c.peer,
		LocalAddr:         c.localAddr,
		Greeting:          c.greeting,
		Capabilities:      append([]string(nil), c.capabilities...),
		Authenticated:     c.authenticated,
		AuthUser:          c.authUser,
		Idling:            c.idling,
		Selected:          sel,
		LastError:         c.lastError,
		TXCount:           c.txCount.Load(),
		RXCount:           c.rxCount.Load(),
		ErrCount:          c.errCount.Load(),
		ReconnectAttempts: c.reconnectAttempts.Load(),
	}
}

// SnapshotMap builds a UI snapshot payload (zero []byte).
func (c *Client) SnapshotMap() map[string]any {
	c.mu.RLock()
	folders := append([]FolderEntry(nil), c.folders...)
	msgs := append([]MessageItem(nil), c.messages...)
	hits := append([]uint32(nil), c.searchHits...)
	events := append([]IdleEvent(nil), c.idleEvents...)
	c.mu.RUnlock()

	return map[string]any{
		"config":     c.GetConfig(),
		"status":     c.Status(),
		"folders":    folders,
		"messages":   msgs,
		"searchHits": hits,
		"idleEvents": events,
	}
}

func (c *Client) emitSnapshot() {
	if c.host != nil {
		c.host.Emit("imap:client", c.SnapshotMap())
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
		fields = []core.FieldDetail{{Name: "IMAP.Frame", Raw: fc, Value: summary}}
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

// Start connects via plain TCP, reads * OK greeting, optionally logs in,
// and launches readLoop + reconnectLoop.
func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return nil
	}
	c.cfg = cfg
	c.mu.Unlock()

	conn, br, greeting, caps, authDone, authUser, err := c.dialAndHandshake(cfg)
	if err != nil {
		c.mu.Lock()
		c.state = core.ConnStateDisconnected
		c.lastError = err.Error()
		c.mu.Unlock()
		c.logSys("ERROR", fmt.Sprintf(core.Tr("连接 IMAP 服务端失败: %v", "IMAP connect failed: %v"), err), net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)), true)
		c.emitSnapshot()
		return err
	}

	stopCh := make(chan struct{})
	rch := make(chan bool, 1)
	peer := conn.RemoteAddr().String()
	sessSt := StateNotAuthenticated
	if authDone {
		sessSt = StateAuthenticated
	}

	c.mu.Lock()
	c.conn = conn
	c.br = br
	c.peer = peer
	c.localAddr = conn.LocalAddr().String()
	c.greeting = greeting
	c.capabilities = caps
	c.authenticated = authDone
	c.authUser = authUser
	c.sessionState = sessSt
	c.idling = false
	c.idleTag = ""
	c.selected = nil
	c.running = true
	c.state = core.ConnStateConnected
	c.lastError = ""
	c.stopCh = stopCh
	c.reconnectCh = rch
	c.wg.Add(2)
	go c.readLoop(conn, br, stopCh)
	go c.reconnectLoop(stopCh, rch)
	c.mu.Unlock()

	c.logSys("CONNECT", fmt.Sprintf(core.Tr("已连接 IMAP 服务端 %s（纯明文无 TLS）", "Connected to IMAP server %s (plain TCP no TLS)"), peer), peer, false)
	c.emitSnapshot()
	return nil
}

// Stop sends LOGOUT politely, closes the socket, waits for goroutines, and emits SYS STOP.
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
	idling := c.idling
	c.conn = nil
	c.br = nil
	c.stopCh = nil
	c.state = core.ConnStateStopped
	c.sessionState = StateLogout
	c.authenticated = false
	c.idling = false
	c.idleTag = ""
	c.selected = nil
	c.lastError = ""
	c.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	c.failPending(errors.New(core.Tr("客户端已停止", "Client stopped")))
	if conn != nil {
		_ = conn.SetWriteDeadline(time.Now().Add(400 * time.Millisecond))
		if idling {
			_, _ = conn.Write([]byte("DONE\r\n"))
		}
		_, _ = conn.Write([]byte(c.nextTag() + " LOGOUT\r\n"))
		_ = conn.Close()
	}
	c.wg.Wait()
	c.logSys("STOP", core.Tr("IMAP 客户端已停止", "IMAP client stopped"), peer, false)
	c.emitSnapshot()
	return nil
}

// Reconnect forces an immediate disconnect and reconnect attempt.
func (c *Client) Reconnect() error {
	c.mu.Lock()
	if !c.running || c.stopCh == nil {
		c.mu.Unlock()
		return errors.New(core.Tr("客户端未启动", "Client not started"))
	}
	conn := c.conn
	c.conn = nil
	c.br = nil
	c.authenticated = false
	c.idling = false
	c.idleTag = ""
	c.selected = nil
	c.sessionState = StateNotAuthenticated
	c.state = core.ConnStateReconnecting
	rch := c.reconnectCh
	c.mu.Unlock()

	if conn != nil {
		_ = conn.Close()
		c.failPending(errors.New(core.Tr("正在手动重连", "Manual reconnect in progress")))
	}
	c.emitSnapshot()
	select {
	case rch <- true:
	default:
	}
	return nil
}

func (c *Client) dialAndHandshake(cfg ClientConfig) (conn net.Conn, br *bufio.Reader, greeting string, caps []string, authDone bool, authUser string, err error) {
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	dialTimeout := time.Duration(cfg.ConnectTimeoutMs) * time.Millisecond
	reqTimeout := time.Duration(cfg.RequestTimeoutMs) * time.Millisecond

	conn, err = net.DialTimeout("tcp", addr, dialTimeout)
	if err != nil {
		return nil, nil, "", nil, false, "", err
	}
	peer := conn.RemoteAddr().String()
	br = bufio.NewReaderSize(conn, 16384)
	closeOnErr := func() { _ = conn.Close() }

	_ = conn.SetReadDeadline(time.Now().Add(reqTimeout))
	greet, gerr := ReadServerResponse(br, MaxLiteralBytesDefault)
	if gerr != nil {
		closeOnErr()
		return nil, nil, "", nil, false, "", fmt.Errorf(core.Tr("读取欢迎行失败: %w", "Failed reading greeting: %w"), gerr)
	}
	c.recordRX(peer, greet)
	if greet.Status != "OK" && greet.Status != "PREAUTH" {
		closeOnErr()
		return nil, nil, "", nil, false, "", fmt.Errorf(core.Tr("服务端拒绝连接: %s", "Server rejected connection: %s"), greet.RawLine)
	}
	greeting = greet.Text
	if strings.HasPrefix(strings.ToUpper(greet.Code), "CAPABILITY ") {
		caps = strings.Fields(greet.Code[len("CAPABILITY "):])
	}
	if greet.Status == "PREAUTH" {
		authDone = true
		authUser = cfg.Username
	}

	// Ensure CAPABILITY is fetched.
	if len(caps) == 0 {
		tag := c.nextTag()
		tagged, untagged, cerr := c.syncCommand(conn, br, peer, tag, "CAPABILITY", reqTimeout)
		if cerr != nil {
			closeOnErr()
			return nil, nil, "", nil, false, "", cerr
		}
		if tagged.Status == "OK" {
			for _, u := range untagged {
				if u.Status == "CAPABILITY" {
					caps = strings.Fields(u.Text)
				}
			}
		}
	}

	// Auto-login if configured and not already pre-authenticated.
	if !authDone && cfg.AutoLogin && cfg.AuthMethod != "none" && strings.TrimSpace(cfg.Username) != "" {
		if cfg.AuthMethod == "plain" {
			tag := c.nextTag()
			if err := c.writeWire(conn, peer, tag, "AUTHENTICATE", []Token{{Kind: TokenAtom, Str: "PLAIN"}}, fmt.Sprintf("%s AUTHENTICATE PLAIN", tag), reqTimeout); err != nil {
				closeOnErr()
				return nil, nil, "", nil, false, "", err
			}
			cont, rerr := ReadServerResponse(br, MaxLiteralBytesDefault)
			if rerr != nil {
				closeOnErr()
				return nil, nil, "", nil, false, "", rerr
			}
			c.recordRX(peer, cont)
			if cont.Tag != "+" {
				closeOnErr()
				return nil, nil, "", nil, false, "", fmt.Errorf(core.Tr("AUTHENTICATE PLAIN 被拒绝: %s", "AUTHENTICATE PLAIN rejected: %s"), cont.RawLine)
			}
			b64 := EncodeAuthPlain("", cfg.Username, cfg.Password)
			_ = conn.SetWriteDeadline(time.Now().Add(reqTimeout))
			if _, werr := conn.Write([]byte(b64 + "\r\n")); werr != nil {
				closeOnErr()
				return nil, nil, "", nil, false, "", werr
			}
			c.txCount.Add(1)
			sum, fc, rhex, fields, _ := DescribeAuthContinuation(false)
			c.logFrame(core.DirTX, peer, fc, sum, rhex, fields, false)

			tagged, _, aerr := c.readUntilTag(conn, br, peer, tag, reqTimeout)
			if aerr != nil {
				closeOnErr()
				return nil, nil, "", nil, false, "", aerr
			}
			if tagged.Status != "OK" {
				closeOnErr()
				return nil, nil, "", nil, false, "", fmt.Errorf(core.Tr("AUTHENTICATE PLAIN 失败: %s", "AUTHENTICATE PLAIN failed: %s"), tagged.Text)
			}
			if strings.HasPrefix(strings.ToUpper(tagged.Code), "CAPABILITY ") {
				caps = strings.Fields(tagged.Code[len("CAPABILITY "):])
			}
			authDone = true
			authUser = cfg.Username
		} else {
			tag := c.nextTag()
			line := fmt.Sprintf("%s LOGIN %s %s", tag, FormatAString(cfg.Username), FormatAString(cfg.Password))
			args := []Token{{Kind: TokenQuoted, Str: cfg.Username}, {Kind: TokenQuoted, Str: cfg.Password}}
			if err := c.writeWire(conn, peer, tag, "LOGIN", args, line, reqTimeout); err != nil {
				closeOnErr()
				return nil, nil, "", nil, false, "", err
			}
			tagged, _, aerr := c.readUntilTag(conn, br, peer, tag, reqTimeout)
			if aerr != nil {
				closeOnErr()
				return nil, nil, "", nil, false, "", aerr
			}
			if tagged.Status != "OK" {
				closeOnErr()
				return nil, nil, "", nil, false, "", fmt.Errorf(core.Tr("IMAP LOGIN 失败: %s", "IMAP LOGIN failed: %s"), tagged.Text)
			}
			if strings.HasPrefix(strings.ToUpper(tagged.Code), "CAPABILITY ") {
				caps = strings.Fields(tagged.Code[len("CAPABILITY "):])
			}
			authDone = true
			authUser = cfg.Username
		}
	}

	_ = conn.SetDeadline(time.Time{})
	return conn, br, greeting, caps, authDone, authUser, nil
}

func (c *Client) writeWire(conn net.Conn, peer, tag, cmd string, args []Token, rawLine string, timeout time.Duration) error {
	wire := strings.TrimRight(rawLine, "\r\n") + "\r\n"
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte(wire)); err != nil {
		return err
	}
	c.txCount.Add(1)
	sum, fc, rhex, fields, isErr := DescribeCommand(tag, cmd, rawLine, args)
	c.logFrame(core.DirTX, peer, fc, sum, rhex, fields, isErr)
	return nil
}

func (c *Client) recordRX(peer string, resp ServerResponse) {
	c.rxCount.Add(1)
	sum, fc, rhex, fields, isErr := DescribeResponse(resp.RawLine)
	if isErr {
		c.errCount.Add(1)
	}
	c.logFrame(core.DirRX, peer, fc, sum, rhex, fields, isErr)
}

func (c *Client) syncCommand(conn net.Conn, br *bufio.Reader, peer, tag, cmdWithArgs string, timeout time.Duration) (ServerResponse, []ServerResponse, error) {
	parts := strings.SplitN(cmdWithArgs, " ", 2)
	cmd := parts[0]
	var args []Token
	if len(parts) > 1 {
		args = []Token{{Kind: TokenAtom, Str: parts[1]}}
	}
	if err := c.writeWire(conn, peer, tag, cmd, args, tag+" "+cmdWithArgs, timeout); err != nil {
		return ServerResponse{}, nil, err
	}
	return c.readUntilTag(conn, br, peer, tag, timeout)
}

func (c *Client) readUntilTag(conn net.Conn, br *bufio.Reader, peer, tag string, timeout time.Duration) (ServerResponse, []ServerResponse, error) {
	var untagged []ServerResponse
	for {
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
		resp, err := ReadServerResponse(br, MaxLiteralBytesDefault)
		if err != nil {
			return ServerResponse{}, untagged, err
		}
		c.recordRX(peer, resp)
		if resp.Tag == tag {
			return resp, untagged, nil
		}
		untagged = append(untagged, resp)
	}
}

func (c *Client) readLoop(conn net.Conn, br *bufio.Reader, stopCh chan struct{}) {
	defer c.wg.Done()
	for {
		resp, err := ReadServerResponse(br, MaxLiteralBytesDefault)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			c.markDisconnected(conn, err)
			return
		}
		c.mu.RLock()
		peer := c.peer
		c.mu.RUnlock()
		c.recordRX(peer, resp)

		c.respMu.Lock()
		p := c.pending
		if p != nil {
			if resp.Tag == "+" {
				select {
				case p.contCh <- resp:
				default:
				}
				c.respMu.Unlock()
				continue
			}
			if resp.Tag == p.tag {
				untagged := p.untagged
				c.pending = nil
				c.respMu.Unlock()
				c.applyUnsolicited(resp, false)
				p.doneCh <- cmdDone{tagged: resp, untagged: untagged}
				continue
			}
			p.untagged = append(p.untagged, resp)
			c.respMu.Unlock()
			c.applyUnsolicited(resp, false)
			continue
		}
		c.respMu.Unlock()

		// Unsolicited push outside active command (e.g., during IDLE or async BYE).
		if c.applyUnsolicited(resp, true) {
			c.emitSnapshot()
		}
		if resp.Tag == "*" && resp.Status == "BYE" {
			c.markDisconnected(conn, fmt.Errorf("server sent BYE: %s", resp.Text))
			return
		}
	}
}

func (c *Client) applyUnsolicited(resp ServerResponse, outsideCmd bool) bool {
	if resp.Tag != "*" {
		return false
	}
	now := time.Now().Format("15:04:05.000")
	changed := false
	c.mu.Lock()
	switch resp.Status {
	case "EXISTS":
		if c.selected != nil {
			c.selected.Exists = int(resp.Num)
		}
		c.recordIdleEventLocked(IdleEvent{Time: now, Kind: "EXISTS", Value: strconv.FormatUint(uint64(resp.Num), 10), RawLine: resp.RawLine})
		changed = true

	case "RECENT":
		if c.selected != nil {
			c.selected.Recent = int(resp.Num)
		}
		c.recordIdleEventLocked(IdleEvent{Time: now, Kind: "RECENT", Value: strconv.FormatUint(uint64(resp.Num), 10), RawLine: resp.RawLine})
		changed = true

	case "EXPUNGE":
		if c.selected != nil && c.selected.Exists > 0 {
			c.selected.Exists--
		}
		if resp.Num > 0 && len(c.messages) > 0 {
			filtered := make([]MessageItem, 0, len(c.messages))
			for _, m := range c.messages {
				if m.Seq == resp.Num {
					continue
				}
				if m.Seq > resp.Num {
					m.Seq--
				}
				filtered = append(filtered, m)
			}
			c.messages = filtered
		}
		c.recordIdleEventLocked(IdleEvent{Time: now, Kind: "EXPUNGE", Seq: resp.Num, Value: strconv.FormatUint(uint64(resp.Num), 10), RawLine: resp.RawLine})
		changed = true

	case "FETCH":
		if c.idling || outsideCmd {
			c.recordIdleEventLocked(IdleEvent{Time: now, Kind: "FETCH", Seq: resp.Num, Value: resp.Text, RawLine: resp.RawLine})
			changed = true
		}
		// Update cached message flags if present.
		if idx := strings.Index(strings.ToUpper(resp.Text), "FLAGS "); idx >= 0 {
			toks := ParseResponseTokens([]respSeg{{isLit: false, text: resp.Text[idx:]}})
			if len(toks) >= 2 && toks[1].Kind == TokenList {
				fl := make([]string, 0, len(toks[1].List))
				for _, t := range toks[1].List {
					fl = append(fl, t.Str)
				}
				for i := range c.messages {
					if c.messages[i].Seq == resp.Num {
						c.messages[i].Flags = fl
						changed = true
						break
					}
				}
			}
		}

	case "BYE":
		c.recordIdleEventLocked(IdleEvent{Time: now, Kind: "BYE", Value: resp.Text, RawLine: resp.RawLine})
		changed = true
	}
	c.mu.Unlock()
	return changed
}

func (c *Client) recordIdleEventLocked(ev IdleEvent) {
	c.idleEvents = append([]IdleEvent{ev}, c.idleEvents...)
	if len(c.idleEvents) > maxIdleEvents {
		c.idleEvents = c.idleEvents[:maxIdleEvents]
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
	autoRec := c.cfg.AutoReconnect
	c.conn = nil
	c.br = nil
	c.authenticated = false
	c.idling = false
	c.idleTag = ""
	c.selected = nil
	c.sessionState = StateNotAuthenticated
	c.lastError = err.Error()
	if autoRec {
		c.state = core.ConnStateReconnecting
	} else {
		c.state = core.ConnStateDisconnected
	}
	rch := c.reconnectCh
	c.mu.Unlock()

	_ = old.Close()
	c.failPending(err)
	c.logSys("DISCONNECT", fmt.Sprintf(core.Tr("与 IMAP 服务端连接已断开: %v", "Disconnected from IMAP server: %v"), err), peer, true)
	c.emitSnapshot()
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
			c.mu.RUnlock()
			if !running || connected {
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

			c.mu.RLock()
			running = c.running
			connected = c.conn != nil
			cfg = c.cfg
			c.mu.RUnlock()
			if !running || connected {
				break
			}
			if !cfg.AutoReconnect && !manual {
				c.mu.Lock()
				c.state = core.ConnStateDisconnected
				c.mu.Unlock()
				c.emitSnapshot()
				break
			}
			manual = false

			c.reconnectAttempts.Add(1)
			conn, br, greeting, caps, authDone, authUser, err := c.dialAndHandshake(cfg)
			if err != nil {
				c.mu.Lock()
				if !c.running {
					c.mu.Unlock()
					return
				}
				c.lastError = err.Error()
				if cfg.AutoReconnect {
					c.state = core.ConnStateReconnecting
				} else {
					c.state = core.ConnStateDisconnected
				}
				c.mu.Unlock()
				c.logSys("RECONNECT", fmt.Sprintf(core.Tr("IMAP 重连失败: %v", "IMAP reconnect failed: %v"), err), net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)), true)
				c.emitSnapshot()
				if !cfg.AutoReconnect {
					break
				}
				continue
			}

			peer := conn.RemoteAddr().String()
			sessSt := StateNotAuthenticated
			if authDone {
				sessSt = StateAuthenticated
			}
			c.mu.Lock()
			if !c.running {
				c.mu.Unlock()
				_ = conn.Close()
				return
			}
			c.conn = conn
			c.br = br
			c.peer = peer
			c.localAddr = conn.LocalAddr().String()
			c.greeting = greeting
			c.capabilities = caps
			c.authenticated = authDone
			c.authUser = authUser
			c.sessionState = sessSt
			c.idling = false
			c.idleTag = ""
			c.state = core.ConnStateConnected
			c.lastError = ""
			c.wg.Add(1)
			go c.readLoop(conn, br, stopCh)
			c.mu.Unlock()

			c.logSys("RECONNECT", fmt.Sprintf(core.Tr("IMAP 已自动重连至 %s", "IMAP reconnected to %s"), peer), peer, false)
			c.emitSnapshot()
			break
		}
	}
}

func (c *Client) failPending(err error) {
	c.respMu.Lock()
	p := c.pending
	c.pending = nil
	c.respMu.Unlock()
	if p != nil {
		select {
		case p.doneCh <- cmdDone{err: err}:
		default:
		}
	}
}

func (c *Client) stopIdleLocked() error {
	c.mu.RLock()
	idling := c.idling
	tag := c.idleTag
	conn := c.conn
	peer := c.peer
	stopCh := c.stopCh
	timeout := time.Duration(c.cfg.RequestTimeoutMs) * time.Millisecond
	c.mu.RUnlock()
	if !idling {
		return nil
	}
	if conn == nil {
		c.mu.Lock()
		c.idling = false
		c.idleTag = ""
		c.mu.Unlock()
		return nil
	}
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte("DONE\r\n")); err != nil {
		c.markDisconnected(conn, err)
		return err
	}
	c.txCount.Add(1)
	sum, fc, rhex, fields, _ := DescribeDone()
	c.logFrame(core.DirTX, peer, fc, sum, rhex, fields, false)

	c.respMu.Lock()
	p := c.pending
	c.respMu.Unlock()
	if p == nil || p.tag != tag {
		c.mu.Lock()
		c.idling = false
		c.idleTag = ""
		c.mu.Unlock()
		return nil
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case done := <-p.doneCh:
		c.mu.Lock()
		c.idling = false
		c.idleTag = ""
		c.mu.Unlock()
		if done.err != nil {
			return done.err
		}
		return nil
	case <-timer.C:
		c.failPending(errors.New("IDLE DONE timeout"))
		c.markDisconnected(conn, errors.New("IDLE DONE timeout"))
		return errors.New(core.Tr("结束 IDLE 等待响应超时", "Timed out waiting for IDLE termination"))
	case <-stopCh:
		return errors.New(core.Tr("客户端已停止", "Client stopped"))
	}
}

// execTagged runs a standard tagged IMAP command (automatically stopping IDLE first if active).
func (c *Client) execTagged(cmd string, args []Token, rawArgs string) (ServerResponse, []ServerResponse, error) {
	c.ioMu.Lock()
	defer c.ioMu.Unlock()
	if err := c.stopIdleLocked(); err != nil {
		return ServerResponse{}, nil, err
	}
	return c.execTaggedLocked(c.nextTag(), cmd, args, rawArgs)
}

func (c *Client) execTaggedLocked(tag, cmd string, args []Token, rawArgs string) (ServerResponse, []ServerResponse, error) {
	c.mu.RLock()
	conn := c.conn
	peer := c.peer
	stopCh := c.stopCh
	timeout := time.Duration(c.cfg.RequestTimeoutMs) * time.Millisecond
	c.mu.RUnlock()
	if conn == nil {
		return ServerResponse{}, nil, errors.New(core.Tr("IMAP 连接未建立或已断开", "IMAP connection not established or disconnected"))
	}
	full := tag + " " + cmd
	if rawArgs != "" {
		full += " " + rawArgs
	}
	p := &pendingCmd{
		tag:    tag,
		contCh: make(chan ServerResponse, 2),
		doneCh: make(chan cmdDone, 1),
	}
	c.respMu.Lock()
	c.pending = p
	c.respMu.Unlock()

	if err := c.writeWire(conn, peer, tag, cmd, args, full, timeout); err != nil {
		c.failPending(err)
		c.markDisconnected(conn, err)
		return ServerResponse{}, nil, err
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case done := <-p.doneCh:
		return done.tagged, done.untagged, done.err
	case <-timer.C:
		err := fmt.Errorf(core.Tr("等待 %s 响应超时 (%s)", "Timed out waiting for %s (%s)"), cmd, timeout)
		c.failPending(err)
		c.markDisconnected(conn, err)
		return ServerResponse{}, nil, err
	case <-stopCh:
		return ServerResponse{}, nil, errors.New(core.Tr("客户端已停止", "Client stopped"))
	}
}

// StartIdle initiates RFC 2177 IDLE real-time push mode.
func (c *Client) StartIdle() error {
	c.ioMu.Lock()
	defer c.ioMu.Unlock()

	c.mu.RLock()
	conn := c.conn
	peer := c.peer
	already := c.idling
	stopCh := c.stopCh
	timeout := time.Duration(c.cfg.RequestTimeoutMs) * time.Millisecond
	c.mu.RUnlock()
	if conn == nil {
		return errors.New(core.Tr("IMAP 连接未建立或已断开", "IMAP connection not established or disconnected"))
	}
	if already {
		return nil
	}

	tag := c.nextTag()
	p := &pendingCmd{
		tag:    tag,
		contCh: make(chan ServerResponse, 2),
		doneCh: make(chan cmdDone, 1),
	}
	c.respMu.Lock()
	c.pending = p
	c.respMu.Unlock()

	if err := c.writeWire(conn, peer, tag, "IDLE", nil, tag+" IDLE", timeout); err != nil {
		c.failPending(err)
		c.markDisconnected(conn, err)
		return err
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-p.contCh:
		c.mu.Lock()
		c.idling = true
		c.idleTag = tag
		c.mu.Unlock()
		c.emitSnapshot()
		return nil
	case done := <-p.doneCh:
		if done.err != nil {
			return done.err
		}
		return fmt.Errorf(core.Tr("IDLE 被拒绝: %s", "IDLE rejected: %s"), done.tagged.RawLine)
	case <-timer.C:
		c.failPending(errors.New("IDLE continuation timeout"))
		return errors.New(core.Tr("等待 IDLE + idling 续传响应超时", "Timed out waiting for IDLE continuation"))
	case <-stopCh:
		return errors.New(core.Tr("客户端已停止", "Client stopped"))
	}
}

// StopIdle terminates active IDLE by sending DONE\r\n.
func (c *Client) StopIdle() error {
	c.ioMu.Lock()
	defer c.ioMu.Unlock()
	err := c.stopIdleLocked()
	c.emitSnapshot()
	return err
}

// ClearIdleEvents empties the recorded unsolicited push buffer.
func (c *Client) ClearIdleEvents() {
	c.mu.Lock()
	c.idleEvents = nil
	c.mu.Unlock()
	c.emitSnapshot()
}

// Capability fetches updated server capabilities.
func (c *Client) Capability() ([]string, error) {
	tagged, untagged, err := c.execTagged("CAPABILITY", nil, "")
	if err != nil {
		return nil, err
	}
	if tagged.Status != "OK" {
		return nil, fmt.Errorf("CAPABILITY failed: %s", tagged.Text)
	}
	var caps []string
	for _, u := range untagged {
		if u.Status == "CAPABILITY" {
			caps = strings.Fields(u.Text)
		}
	}
	c.mu.Lock()
	c.capabilities = caps
	c.mu.Unlock()
	c.emitSnapshot()
	return caps, nil
}

// Noop sends NOOP.
func (c *Client) Noop() (CommandResult, error) {
	t, u, err := c.execTagged("NOOP", nil, "")
	if err != nil {
		return CommandResult{}, err
	}
	return buildCommandResult(t, u), nil
}

// ListFolders runs LIST (or LSUB) and updates cached folder entries.
func (c *Client) ListFolders(ref, pattern string) ([]FolderEntry, error) {
	if pattern == "" {
		pattern = "*"
	}
	args := []Token{{Kind: TokenQuoted, Str: ref}, {Kind: TokenQuoted, Str: pattern}}
	tagged, untagged, err := c.execTagged("LIST", args, fmt.Sprintf("%s %s", FormatAString(ref), FormatAString(pattern)))
	if err != nil {
		return nil, err
	}
	if tagged.Status != "OK" {
		return nil, fmt.Errorf("LIST failed: %s", tagged.Text)
	}
	var out []FolderEntry
	for _, u := range untagged {
		if u.Status != "LIST" {
			continue
		}
		if fe, ok := parseListResponse(u); ok {
			out = append(out, fe)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if strings.EqualFold(out[i].Name, "INBOX") {
			return true
		}
		if strings.EqualFold(out[j].Name, "INBOX") {
			return false
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	c.mu.Lock()
	c.folders = out
	c.mu.Unlock()
	c.emitSnapshot()
	return out, nil
}

func parseListResponse(u ServerResponse) (FolderEntry, bool) {
	toks := ParseResponseTokens(u.Segments)
	// Expected: * LIST (attrs) "delim" name
	if len(toks) < 5 {
		return FolderEntry{}, false
	}
	var attrs []string
	if toks[2].Kind == TokenList {
		for _, a := range toks[2].List {
			attrs = append(attrs, a.Str)
		}
	}
	delim := ""
	if !toks[3].IsNIL() {
		delim = toks[3].Str
	}
	rawName := toks[4].Str
	decoded, _ := DecodeModifiedUTF7(rawName)
	return FolderEntry{
		Name:       decoded,
		RawName:    rawName,
		Delimiter:  delim,
		Attributes: attrs,
	}, true
}

// CreateFolder creates a mailbox folder.
func (c *Client) CreateFolder(name string) error {
	raw := FormatMailboxName(name)
	t, _, err := c.execTagged("CREATE", []Token{{Kind: TokenAtom, Str: name}}, raw)
	if err != nil {
		return err
	}
	if t.Status != "OK" {
		return fmt.Errorf("CREATE failed: %s", t.Text)
	}
	return nil
}

// DeleteFolder deletes a mailbox folder.
func (c *Client) DeleteFolder(name string) error {
	raw := FormatMailboxName(name)
	t, _, err := c.execTagged("DELETE", []Token{{Kind: TokenAtom, Str: name}}, raw)
	if err != nil {
		return err
	}
	if t.Status != "OK" {
		return fmt.Errorf("DELETE failed: %s", t.Text)
	}
	return nil
}

// RenameFolder renames a mailbox folder.
func (c *Client) RenameFolder(oldName, newName string) error {
	raw := FormatMailboxName(oldName) + " " + FormatMailboxName(newName)
	t, _, err := c.execTagged("RENAME", []Token{{Kind: TokenAtom, Str: oldName}, {Kind: TokenAtom, Str: newName}}, raw)
	if err != nil {
		return err
	}
	if t.Status != "OK" {
		return fmt.Errorf("RENAME failed: %s", t.Text)
	}
	return nil
}

// StatusFolder queries STATUS metrics for a folder and updates cached entry.
func (c *Client) StatusFolder(name string) (FolderEntry, error) {
	raw := FormatMailboxName(name) + " (MESSAGES RECENT UIDNEXT UIDVALIDITY UNSEEN)"
	t, untagged, err := c.execTagged("STATUS", []Token{{Kind: TokenAtom, Str: name}}, raw)
	if err != nil {
		return FolderEntry{}, err
	}
	if t.Status != "OK" {
		return FolderEntry{}, fmt.Errorf("STATUS failed: %s", t.Text)
	}
	fe := FolderEntry{Name: name, RawName: EncodeModifiedUTF7(name)}
	for _, u := range untagged {
		if u.Status != "STATUS" {
			continue
		}
		toks := ParseResponseTokens(u.Segments)
		for _, tok := range toks {
			if tok.Kind == TokenList {
				for i := 0; i+1 < len(tok.List); i += 2 {
					k := strings.ToUpper(tok.List[i].Str)
					v, _ := strconv.ParseUint(tok.List[i+1].Str, 10, 32)
					switch k {
					case "MESSAGES":
						fe.Exists = int(v)
					case "RECENT":
						fe.Recent = int(v)
					case "UNSEEN":
						fe.Unseen = int(v)
					case "UIDNEXT":
						fe.UIDNext = uint32(v)
					case "UIDVALIDITY":
						fe.UIDValidity = uint32(v)
					}
				}
			}
		}
	}
	c.mu.Lock()
	for i := range c.folders {
		if strings.EqualFold(c.folders[i].Name, name) {
			c.folders[i].Exists = fe.Exists
			c.folders[i].Recent = fe.Recent
			c.folders[i].Unseen = fe.Unseen
			c.folders[i].UIDNext = fe.UIDNext
			c.folders[i].UIDValidity = fe.UIDValidity
		}
	}
	c.mu.Unlock()
	c.emitSnapshot()
	return fe, nil
}

// SelectFolder executes SELECT (readOnly=false) or EXAMINE (readOnly=true).
func (c *Client) SelectFolder(name string, readOnly bool) (SelectedFolderState, error) {
	cmd := "SELECT"
	if readOnly {
		cmd = "EXAMINE"
	}
	t, untagged, err := c.execTagged(cmd, []Token{{Kind: TokenAtom, Str: name}}, FormatMailboxName(name))
	if err != nil {
		return SelectedFolderState{}, err
	}
	if t.Status != "OK" {
		c.mu.Lock()
		c.selected = nil
		if c.authenticated {
			c.sessionState = StateAuthenticated
		}
		c.mu.Unlock()
		c.emitSnapshot()
		return SelectedFolderState{}, fmt.Errorf("%s failed: %s", cmd, t.Text)
	}
	sel := SelectedFolderState{
		Name:     name,
		ReadOnly: readOnly || strings.EqualFold(t.Code, "READ-ONLY"),
	}
	for _, u := range untagged {
		switch u.Status {
		case "EXISTS":
			sel.Exists = int(u.Num)
		case "RECENT":
			sel.Recent = int(u.Num)
		case "FLAGS":
			toks := ParseResponseTokens(u.Segments)
			for _, tk := range toks {
				if tk.Kind == TokenList {
					for _, fl := range tk.List {
						sel.Flags = append(sel.Flags, fl.Str)
					}
				}
			}
		case "OK":
			upCode := strings.ToUpper(u.Code)
			parts := strings.Fields(upCode)
			if len(parts) >= 2 {
				v, _ := strconv.ParseUint(parts[1], 10, 32)
				switch parts[0] {
				case "UNSEEN":
					sel.Unseen = uint32(v)
				case "UIDVALIDITY":
					sel.UIDValidity = uint32(v)
				case "UIDNEXT":
					sel.UIDNext = uint32(v)
				}
			}
		}
	}
	c.mu.Lock()
	c.selected = &sel
	c.sessionState = StateSelected
	c.messages = nil
	c.mu.Unlock()
	c.emitSnapshot()
	return sel, nil
}

// CloseFolder runs CLOSE and returns to Authenticated state.
func (c *Client) CloseFolder() error {
	t, _, err := c.execTagged("CLOSE", nil, "")
	if err != nil {
		return err
	}
	if t.Status != "OK" {
		return fmt.Errorf("CLOSE failed: %s", t.Text)
	}
	c.mu.Lock()
	c.selected = nil
	c.messages = nil
	c.sessionState = StateAuthenticated
	c.mu.Unlock()
	c.emitSnapshot()
	return nil
}

// Expunge runs EXPUNGE and returns expunged sequence numbers.
func (c *Client) Expunge() ([]uint32, error) {
	t, untagged, err := c.execTagged("EXPUNGE", nil, "")
	if err != nil {
		return nil, err
	}
	if t.Status != "OK" {
		return nil, fmt.Errorf("EXPUNGE failed: %s", t.Text)
	}
	var seqs []uint32
	for _, u := range untagged {
		if u.Status == "EXPUNGE" {
			seqs = append(seqs, u.Num)
		}
	}
	c.emitSnapshot()
	return seqs, nil
}

// Search runs SEARCH or UID SEARCH with arbitrary criteria string.
func (c *Client) Search(criteria string, useUID bool) ([]uint32, error) {
	crit := strings.TrimSpace(criteria)
	if crit == "" {
		crit = "ALL"
	}
	cmd := "SEARCH"
	raw := crit
	if useUID {
		cmd = "UID"
		raw = "SEARCH " + crit
	}
	t, untagged, err := c.execTagged(cmd, []Token{{Kind: TokenAtom, Str: raw}}, raw)
	if err != nil {
		return nil, err
	}
	if t.Status != "OK" {
		return nil, fmt.Errorf("SEARCH failed: %s", t.Text)
	}
	var ids []uint32
	for _, u := range untagged {
		if u.Status == "SEARCH" && strings.TrimSpace(u.Text) != "" {
			for _, tok := range strings.Fields(u.Text) {
				if v, perr := strconv.ParseUint(tok, 10, 32); perr == nil {
					ids = append(ids, uint32(v))
				}
			}
		}
	}
	c.mu.Lock()
	c.searchHits = ids
	c.mu.Unlock()
	c.emitSnapshot()
	return ids, nil
}

// FetchList fetches message summaries (UID, FLAGS, RFC822.SIZE, INTERNALDATE, ENVELOPE).
func (c *Client) FetchList(seqSet string, useUID bool) ([]MessageItem, error) {
	if strings.TrimSpace(seqSet) == "" {
		seqSet = "1:*"
	}
	cmd := "FETCH"
	raw := fmt.Sprintf("%s (UID FLAGS RFC822.SIZE INTERNALDATE ENVELOPE)", seqSet)
	if useUID {
		cmd = "UID"
		raw = "FETCH " + raw
	}
	t, untagged, err := c.execTagged(cmd, []Token{{Kind: TokenAtom, Str: raw}}, raw)
	if err != nil {
		return nil, err
	}
	if t.Status != "OK" {
		return nil, fmt.Errorf("FETCH failed: %s", t.Text)
	}
	var items []MessageItem
	for _, u := range untagged {
		if u.Status != "FETCH" {
			continue
		}
		items = append(items, parseFetchSummary(u))
	}
	c.mu.Lock()
	c.messages = items
	c.mu.Unlock()
	c.emitSnapshot()
	return items, nil
}

func parseFetchSummary(u ServerResponse) MessageItem {
	item := MessageItem{Seq: u.Num, Flags: []string{}}
	toks := ParseResponseTokens(u.Segments)
	// Find outer parenthesized attribute list: * <seq> FETCH ( ... )
	var list []Token
	for _, tk := range toks {
		if tk.Kind == TokenList {
			list = tk.List
			break
		}
	}
	for i := 0; i+1 < len(list); i += 2 {
		key := strings.ToUpper(list[i].Str)
		val := list[i+1]
		switch key {
		case "UID":
			if v, err := strconv.ParseUint(val.Str, 10, 32); err == nil {
				item.UID = uint32(v)
			}
		case "RFC822.SIZE":
			if v, err := strconv.Atoi(val.Str); err == nil {
				item.Size = v
			}
		case "INTERNALDATE":
			item.InternalDate = val.Str
		case "FLAGS":
			if val.Kind == TokenList {
				for _, fl := range val.List {
					item.Flags = append(item.Flags, fl.Str)
				}
			}
		case "ENVELOPE":
			if val.Kind == TokenList && len(val.List) >= 10 {
				if !val.List[0].IsNIL() {
					item.Date = val.List[0].Str
				}
				if !val.List[1].IsNIL() {
					item.Subject = val.List[1].Str
				}
				item.From = formatParsedEnvAddrs(val.List[2])
				if to := formatParsedEnvAddrList(val.List[5]); len(to) > 0 {
					item.To = to
				}
			}
		}
	}
	return item
}

func formatParsedEnvAddrs(tok Token) string {
	return strings.Join(formatParsedEnvAddrList(tok), ", ")
}

func formatParsedEnvAddrList(tok Token) []string {
	if tok.Kind != TokenList {
		return nil
	}
	var out []string
	for _, addr := range tok.List {
		if addr.Kind != TokenList || len(addr.List) < 4 {
			continue
		}
		name := ""
		if !addr.List[0].IsNIL() {
			name = addr.List[0].Str
		}
		mb := ""
		if !addr.List[2].IsNIL() {
			mb = addr.List[2].Str
		}
		host := ""
		if !addr.List[3].IsNIL() {
			host = addr.List[3].Str
		}
		email := mb
		if host != "" {
			email = mb + "@" + host
		}
		if name != "" {
			out = append(out, fmt.Sprintf("%s <%s>", name, email))
		} else if email != "" {
			out = append(out, email)
		}
	}
	return out
}

// FetchMessage fetches full message details (BODYSTRUCTURE, headers, raw, parsed MIME).
func (c *Client) FetchMessage(id uint32, useUID, peek bool) (MessageDetail, error) {
	bodyItem := "BODY[]"
	hdrItem := "BODY[HEADER]"
	txtItem := "BODY[TEXT]"
	if peek {
		bodyItem = "BODY.PEEK[]"
		hdrItem = "BODY.PEEK[HEADER]"
		txtItem = "BODY.PEEK[TEXT]"
	}
	cmd := "FETCH"
	raw := fmt.Sprintf("%d (UID FLAGS BODYSTRUCTURE %s %s %s)", id, hdrItem, txtItem, bodyItem)
	if useUID {
		cmd = "UID"
		raw = "FETCH " + raw
	}
	t, untagged, err := c.execTagged(cmd, []Token{{Kind: TokenAtom, Str: raw}}, raw)
	if err != nil {
		return MessageDetail{}, err
	}
	if t.Status != "OK" {
		return MessageDetail{}, fmt.Errorf("FETCH message failed: %s", t.Text)
	}
	det := MessageDetail{UID: id, Flags: []string{}}
	for _, u := range untagged {
		if u.Status != "FETCH" {
			continue
		}
		det.Seq = u.Num
		toks := ParseResponseTokens(u.Segments)
		for _, tk := range toks {
			if tk.Kind != TokenList {
				continue
			}
			for i := 0; i+1 < len(tk.List); i += 2 {
				k := strings.ToUpper(tk.List[i].Str)
				v := tk.List[i+1]
				switch k {
				case "UID":
					if uv, err := strconv.ParseUint(v.Str, 10, 32); err == nil {
						det.UID = uint32(uv)
					}
				case "FLAGS":
					if v.Kind == TokenList {
						det.Flags = nil
						for _, fl := range v.List {
							det.Flags = append(det.Flags, fl.Str)
						}
					}
				case "BODYSTRUCTURE":
					det.BodyStructure = FormatDisplayToken(v)
				case "BODY[HEADER]":
					det.Header = v.Str
				case "BODY[TEXT]":
					det.Text = v.Str
				case "BODY[]":
					det.Raw = v.Str
				}
			}
		}
	}
	if det.Raw != "" {
		if pm, perr := mail.ParseMessage(det.Raw); perr == nil {
			det.Parsed = pm
			for _, a := range pm.Attachments {
				cp := a
				cp.ContentBase64 = ""
				det.Attachments = append(det.Attachments, cp)
			}
		}
	}
	// Update cached flags if present.
	if len(det.Flags) > 0 {
		c.mu.Lock()
		for i := range c.messages {
			if (useUID && c.messages[i].UID == det.UID) || (!useUID && c.messages[i].Seq == det.Seq) {
				c.messages[i].Flags = append([]string(nil), det.Flags...)
				break
			}
		}
		c.mu.Unlock()
		c.emitSnapshot()
	}
	return det, nil
}

// FetchSection fetches a specific BODY[section]<partial> item (e.g. "1", "1.1", "2", "HEADER.FIELDS (From Subject)").
func (c *Client) FetchSection(id uint32, section, partial string, useUID, peek bool) (string, error) {
	prefix := "BODY"
	if peek {
		prefix = "BODY.PEEK"
	}
	spec := fmt.Sprintf("%s[%s]", prefix, strings.TrimSpace(section))
	if p := strings.TrimSpace(partial); p != "" {
		if !strings.HasPrefix(p, "<") {
			p = "<" + p + ">"
		}
		spec += p
	}
	cmd := "FETCH"
	raw := fmt.Sprintf("%d %s", id, spec)
	if useUID {
		cmd = "UID"
		raw = "FETCH " + raw
	}
	t, untagged, err := c.execTagged(cmd, []Token{{Kind: TokenAtom, Str: raw}}, raw)
	if err != nil {
		return "", err
	}
	if t.Status != "OK" {
		return "", fmt.Errorf("FETCH section failed: %s", t.Text)
	}
	for _, u := range untagged {
		if u.Status != "FETCH" {
			continue
		}
		toks := ParseResponseTokens(u.Segments)
		for _, tk := range toks {
			if tk.Kind != TokenList {
				continue
			}
			for i := 0; i+1 < len(tk.List); i += 2 {
				k := strings.ToUpper(tk.List[i].Str)
				if strings.HasPrefix(k, "BODY[") || strings.HasPrefix(k, "RFC822") {
					return tk.List[i+1].Str, nil
				}
			}
		}
		if len(u.Literals) > 0 {
			return u.Literals[0], nil
		}
	}
	return "", nil
}

// StoreFlags updates flags using FLAGS / +FLAGS / -FLAGS (with optional .SILENT).
func (c *Client) StoreFlags(seqSet, mode string, flags []string, silent, useUID bool) error {
	op := "FLAGS"
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "add", "+":
		op = "+FLAGS"
	case "remove", "-":
		op = "-FLAGS"
	}
	if silent {
		op += ".SILENT"
	}
	cmd := "STORE"
	raw := fmt.Sprintf("%s %s %s", seqSet, op, formatFlagsList(flags))
	if useUID {
		cmd = "UID"
		raw = "STORE " + raw
	}
	t, _, err := c.execTagged(cmd, []Token{{Kind: TokenAtom, Str: raw}}, raw)
	if err != nil {
		return err
	}
	if t.Status != "OK" {
		return fmt.Errorf("STORE failed: %s", t.Text)
	}
	c.emitSnapshot()
	return nil
}

// CopyMessages executes COPY or UID COPY.
func (c *Client) CopyMessages(seqSet, dstFolder string, useUID bool) error {
	return c.copyOrMove(seqSet, dstFolder, useUID, false)
}

// MoveMessages executes MOVE or UID MOVE.
func (c *Client) MoveMessages(seqSet, dstFolder string, useUID bool) error {
	return c.copyOrMove(seqSet, dstFolder, useUID, true)
}

func (c *Client) copyOrMove(seqSet, dstFolder string, useUID, move bool) error {
	sub := "COPY"
	if move {
		sub = "MOVE"
	}
	cmd := sub
	raw := fmt.Sprintf("%s %s", seqSet, FormatMailboxName(dstFolder))
	if useUID {
		cmd = "UID"
		raw = sub + " " + raw
	}
	t, _, err := c.execTagged(cmd, []Token{{Kind: TokenAtom, Str: raw}}, raw)
	if err != nil {
		return err
	}
	if t.Status != "OK" {
		return fmt.Errorf("%s failed: %s", sub, t.Text)
	}
	c.emitSnapshot()
	return nil
}

// AppendMessage uploads a message using a synchronizing literal {N}\r\n.
func (c *Client) AppendMessage(folder, rawMsg string, flags []string) (CommandResult, error) {
	c.ioMu.Lock()
	defer c.ioMu.Unlock()
	if err := c.stopIdleLocked(); err != nil {
		return CommandResult{}, err
	}
	c.mu.RLock()
	conn := c.conn
	peer := c.peer
	stopCh := c.stopCh
	timeout := time.Duration(c.cfg.RequestTimeoutMs) * time.Millisecond
	c.mu.RUnlock()
	if conn == nil {
		return CommandResult{}, errors.New(core.Tr("IMAP 连接未建立或已断开", "IMAP connection not established or disconnected"))
	}
	norm := mail.EnsureCRLF(rawMsg)
	tag := c.nextTag()
	flagPart := ""
	if len(flags) > 0 {
		flagPart = " " + formatFlagsList(flags)
	}
	headerCmd := fmt.Sprintf("%s APPEND %s%s {%d}", tag, FormatMailboxName(folder), flagPart, len(norm))
	p := &pendingCmd{
		tag:    tag,
		contCh: make(chan ServerResponse, 2),
		doneCh: make(chan cmdDone, 1),
	}
	c.respMu.Lock()
	c.pending = p
	c.respMu.Unlock()

	if err := c.writeWire(conn, peer, tag, "APPEND", []Token{{Kind: TokenAtom, Str: folder}, {Kind: TokenLiteral, Str: norm}}, headerCmd, timeout); err != nil {
		c.failPending(err)
		c.markDisconnected(conn, err)
		return CommandResult{}, err
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-p.contCh:
	case done := <-p.doneCh:
		if done.err != nil {
			return CommandResult{}, done.err
		}
		return buildCommandResult(done.tagged, done.untagged), fmt.Errorf("APPEND rejected: %s", done.tagged.Text)
	case <-timer.C:
		c.failPending(errors.New("APPEND continuation timeout"))
		return CommandResult{}, errors.New(core.Tr("等待 APPEND 字面量续传响应超时", "Timed out waiting for APPEND literal continuation"))
	case <-stopCh:
		return CommandResult{}, errors.New(core.Tr("客户端已停止", "Client stopped"))
	}

	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte(norm + "\r\n")); err != nil {
		c.failPending(err)
		c.markDisconnected(conn, err)
		return CommandResult{}, err
	}
	c.txCount.Add(1)
	c.logFrame(core.DirTX, peer, "APPEND_DATA", fmt.Sprintf(core.Tr("APPEND 邮件载荷 (%d 字节)", "APPEND message payload (%d bytes)"), len(norm)), TextToHex(norm), []core.FieldDetail{
		{Name: "IMAP.LiteralBytes", Raw: strconv.Itoa(len(norm)), Value: fmt.Sprintf(core.Tr("追加到 %s", "Appended to %s"), folder)},
	}, false)

	timer2 := time.NewTimer(timeout)
	defer timer2.Stop()
	select {
	case done := <-p.doneCh:
		if done.err != nil {
			return CommandResult{}, done.err
		}
		res := buildCommandResult(done.tagged, done.untagged)
		if done.tagged.Status != "OK" {
			return res, fmt.Errorf("APPEND failed: %s", done.tagged.Text)
		}
		return res, nil
	case <-timer2.C:
		c.failPending(errors.New("APPEND result timeout"))
		return CommandResult{}, errors.New(core.Tr("等待 APPEND 结果超时", "Timed out waiting for APPEND result"))
	case <-stopCh:
		return CommandResult{}, errors.New(core.Tr("客户端已停止", "Client stopped"))
	}
}

// SendRaw sends a raw IMAP command line. If rawLine has no leading tag, one is generated.
func (c *Client) SendRaw(rawLine string) (CommandResult, error) {
	trimmed := strings.TrimSpace(rawLine)
	if trimmed == "" {
		return CommandResult{}, errors.New(core.Tr("命令不能为空", "Command cannot be empty"))
	}
	if strings.EqualFold(trimmed, "DONE") {
		if err := c.StopIdle(); err != nil {
			return CommandResult{}, err
		}
		return CommandResult{Tag: "*", Status: "OK", Text: "DONE sent", Lines: []string{"DONE sent"}}, nil
	}

	knownVerbs := map[string]bool{
		"CAPABILITY": true, "NOOP": true, "LOGOUT": true, "STARTTLS": true,
		"LOGIN": true, "AUTHENTICATE": true, "SELECT": true, "EXAMINE": true,
		"CREATE": true, "DELETE": true, "RENAME": true, "SUBSCRIBE": true,
		"UNSUBSCRIBE": true, "LIST": true, "LSUB": true, "STATUS": true,
		"APPEND": true, "CHECK": true, "CLOSE": true, "EXPUNGE": true,
		"SEARCH": true, "FETCH": true, "STORE": true, "COPY": true,
		"MOVE": true, "UID": true, "IDLE": true,
	}
	parts := strings.SplitN(trimmed, " ", 2)
	tag := ""
	rest := trimmed
	if knownVerbs[strings.ToUpper(parts[0])] {
		tag = c.nextTag()
	} else if len(parts) == 2 {
		tag = parts[0]
		rest = parts[1]
	} else {
		tag = c.nextTag()
	}
	rparts := strings.SplitN(rest, " ", 2)
	cmd := strings.ToUpper(rparts[0])
	argText := ""
	if len(rparts) > 1 {
		argText = rparts[1]
	}

	c.ioMu.Lock()
	defer c.ioMu.Unlock()
	if err := c.stopIdleLocked(); err != nil {
		return CommandResult{}, err
	}
	var args []Token
	if argText != "" {
		if cmd == "LOGIN" {
			u, _, _ := consumeOneIMAPArg(argText)
			args = []Token{{Kind: TokenAtom, Str: u}, {Kind: TokenQuoted, Str: RedactedPlaceholder}}
		} else {
			args = []Token{{Kind: TokenAtom, Str: argText}}
		}
	}
	t, u, err := c.execTaggedLocked(tag, cmd, args, argText)
	if err != nil {
		return CommandResult{}, err
	}
	return buildCommandResult(t, u), nil
}

func buildCommandResult(t ServerResponse, untagged []ServerResponse) CommandResult {
	var ulines []string
	var all []string
	for _, u := range untagged {
		ulines = append(ulines, u.RawLine)
		all = append(all, u.RawLine)
	}
	all = append(all, t.RawLine)
	return CommandResult{
		Tag:      t.Tag,
		Status:   t.Status,
		Code:     t.Code,
		Text:     t.Text,
		Untagged: ulines,
		Lines:    all,
	}
}
