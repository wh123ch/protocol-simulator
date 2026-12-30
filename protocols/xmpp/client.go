package xmpp

import (
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

const maxClientMessages = 200

type clientSession struct {
	conn       net.Conn
	sr         *StreamReader
	remoteAddr string
	localAddr  string
	writeMu    sync.Mutex
	closed     atomic.Bool
}

func (cs *clientSession) close() {
	if cs.closed.CompareAndSwap(false, true) {
		_ = cs.conn.Close()
	}
}

func (cs *clientSession) writeRaw(raw []byte, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	cs.writeMu.Lock()
	defer cs.writeMu.Unlock()
	_ = cs.conn.SetWriteDeadline(time.Now().Add(timeout))
	_, err := cs.conn.Write(raw)
	_ = cs.conn.SetWriteDeadline(time.Time{})
	return err
}

// ClientStatus exposes live XMPP client connection & authentication state.
type ClientStatus struct {
	State         string `json:"state"` // "stopped" | "connected" | "reconnecting" | "disconnected"
	Connected     bool   `json:"connected"`
	JID           string `json:"jid"`
	BareJID       string `json:"bareJid"`
	RemoteAddr    string `json:"remoteAddr"`
	LocalAddr     string `json:"localAddr,omitempty"`
	TLSActive     bool   `json:"tlsActive"`
	SASLMechanism string `json:"saslMechanism"`
	LastError     string `json:"lastError,omitempty"`
	TxCount       uint64 `json:"txCount"`
	RxCount       uint64 `json:"rxCount"`
	ErrCount      uint64 `json:"errCount"`
}

// Client implements an RFC 6120 / RFC 6121 / RFC 7590 XMPP C2S client with
// full-duplex background readLoop, instant idle disconnect detection, and auto-reconnect.
type Client struct {
	host core.Host

	mu            sync.RWMutex
	cfg           ClientConfig
	running       bool
	sess          *clientSession
	state         string
	jid           string
	bareJID       string
	tlsActive     bool
	saslMech      string
	remoteAddr    string
	localAddr     string
	lastError     string
	stopCh        chan struct{}
	reconnectCh   chan bool
	roster        []RosterItem
	presences     map[string]PresenceRecord
	messages      []ChatMessageRecord
	lastDiscoInfo map[string]any

	iqMu      sync.Mutex
	pendingIQ map[string]chan *XMLElement

	wg        sync.WaitGroup
	nextIQSeq atomic.Uint64
	txCount   atomic.Uint64
	rxCount   atomic.Uint64
	errCount  atomic.Uint64
}

func NewClient(host core.Host) *Client {
	return &Client{
		host:      host,
		cfg:       DefaultClientConfig(),
		state:     core.ConnStateStopped,
		presences: make(map[string]PresenceRecord),
		pendingIQ: make(map[string]chan *XMLElement),
	}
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
		State:         c.state,
		Connected:     c.sess != nil && c.state == core.ConnStateConnected,
		JID:           c.jid,
		BareJID:       c.bareJID,
		RemoteAddr:    c.remoteAddr,
		LocalAddr:     c.localAddr,
		TLSActive:     c.tlsActive,
		SASLMechanism: c.saslMech,
		LastError:     c.lastError,
		TxCount:       c.txCount.Load(),
		RxCount:       c.rxCount.Load(),
		ErrCount:      c.errCount.Load(),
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
	c.mu.Unlock()

	sess, jid, tlsOn, mech, err := c.dialAndNegotiate(cfg)
	if err != nil {
		c.mu.Lock()
		c.state = core.ConnStateDisconnected
		c.lastError = err.Error()
		c.mu.Unlock()
		c.logSys("ERROR", core.Tr("连接 XMPP 服务端失败: ", "Failed to connect to XMPP server: ")+err.Error(), true)
		c.emitSnapshot()
		return err
	}

	stopCh := make(chan struct{})
	rch := make(chan bool, 1)
	c.mu.Lock()
	c.sess = sess
	c.running = true
	c.state = core.ConnStateConnected
	c.jid = jid
	c.bareJID = bareJID(jid)
	c.tlsActive = tlsOn
	c.saslMech = mech
	c.remoteAddr = sess.remoteAddr
	c.localAddr = sess.localAddr
	c.lastError = ""
	c.stopCh = stopCh
	c.reconnectCh = rch
	c.wg.Add(2)
	go c.readLoop(sess, stopCh)
	go c.reconnectLoop(stopCh, rch)
	c.mu.Unlock()

	c.logSys("CONNECT", fmt.Sprintf(core.Tr("XMPP 已连接并绑定: %s (TLS=%v, SASL=%s, %s)", "XMPP connected and bound: %s (TLS=%v, SASL=%s, %s)"), jid, tlsOn, mech, sess.remoteAddr), false)
	if cfg.SendInitialPresence {
		_ = c.SendPresence("", "", 0, "", "")
	}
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
	sess := c.sess
	c.sess = nil
	c.stopCh = nil
	c.state = core.ConnStateStopped
	c.lastError = ""
	c.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	c.failAllPendingIQs(errors.New(core.Tr("客户端已停止", "Client stopped")))
	if sess != nil {
		c.sendRawOnSession(sess, "</stream:stream>", 250*time.Millisecond)
		sess.close()
	}
	c.wg.Wait()
	c.logSys("STOP", core.Tr("XMPP 客户端已停止", "XMPP client stopped"), false)
	c.emitSnapshot()
	return nil
}

func (c *Client) Reconnect() error {
	c.mu.Lock()
	if !c.running || c.stopCh == nil {
		c.mu.Unlock()
		return errors.New(core.Tr("客户端未启动", "Client not started"))
	}
	sess := c.sess
	c.sess = nil
	c.state = core.ConnStateReconnecting
	rch := c.reconnectCh
	c.mu.Unlock()

	if sess != nil {
		sess.close()
		c.failAllPendingIQs(errors.New(core.Tr("正在手动重连", "Manual reconnect in progress")))
	}
	c.emitSnapshot()
	select {
	case rch <- true:
	default:
	}
	return nil
}

func (c *Client) dialAndNegotiate(cfg ClientConfig) (sess *clientSession, boundJID string, tlsOn bool, usedMech string, err error) {
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	timeout := time.Duration(cfg.ConnectTimeoutMs) * time.Millisecond
	conn, derr := net.DialTimeout("tcp", addr, timeout)
	if derr != nil {
		return nil, "", false, "", derr
	}
	sess = &clientSession{
		conn:       conn,
		sr:         NewStreamReader(conn),
		remoteAddr: conn.RemoteAddr().String(),
		localAddr:  conn.LocalAddr().String(),
	}
	cleanup := func() { sess.close() }

	_ = conn.SetDeadline(time.Now().Add(timeout))
	defer func() {
		if err == nil {
			_ = sess.conn.SetDeadline(time.Time{})
		}
	}()

	fromHint := ""
	if cfg.Username != "" {
		fromHint = fullJID(cfg.Username, cfg.Domain, "")
	}

	// Step 1: Open stream and read features.
	features, err := c.openStreamAndReadFeatures(sess, fromHint, cfg.Domain)
	if err != nil {
		cleanup()
		return nil, "", false, "", err
	}

	// Step 2: Optional / mandatory STARTTLS upgrade.
	starttlsEl := features.ChildNS("starttls", NSTLS)
	if starttlsEl == nil {
		starttlsEl = features.Child("starttls")
	}
	wantTLS := (cfg.TLSMode == ClientTLSStartTLS) || (cfg.TLSMode == ClientTLSAuto && starttlsEl != nil)
	if cfg.TLSMode == ClientTLSStartTLS && starttlsEl == nil {
		cleanup()
		return nil, "", false, "", errors.New(core.Tr("服务端未通告 STARTTLS 特性", "Server did not advertise STARTTLS feature"))
	}
	if cfg.TLSMode == ClientTLSDisabled && starttlsEl != nil && starttlsEl.Child("required") != nil {
		cleanup()
		return nil, "", false, "", errors.New(core.Tr("服务端强制要求 STARTTLS", "Server requires STARTTLS"))
	}
	if wantTLS && starttlsEl != nil {
		if werr := c.sendXMLOnSession(sess, fmt.Sprintf("<starttls xmlns='%s'/>", NSTLS)); werr != nil {
			cleanup()
			return nil, "", false, "", werr
		}
		ev, _, rerr := c.readLoggedEvent(sess)
		if rerr != nil {
			cleanup()
			return nil, "", false, "", fmt.Errorf(core.Tr("等待 STARTTLS 响应失败: %w", "Failed waiting for STARTTLS response: %w"), rerr)
		}
		if ev.Elem == nil || ev.Elem.Local != "proceed" {
			cleanup()
			return nil, "", false, "", errors.New(core.Tr("服务端拒绝 STARTTLS 升级", "Server rejected STARTTLS upgrade"))
		}
		tCfg := &tls.Config{
			ServerName:         cfg.Domain,
			InsecureSkipVerify: cfg.SkipTLSVerify,
			MinVersion:         tls.VersionTLS12,
		}
		tConn := tls.Client(sess.conn, tCfg)
		_ = tConn.SetDeadline(time.Now().Add(timeout))
		if herr := tConn.Handshake(); herr != nil {
			cleanup()
			return nil, "", false, "", fmt.Errorf(core.Tr("TLS 握手失败: %w", "TLS handshake failed: %w"), herr)
		}
		sess.conn = tConn
		sess.sr = NewStreamReader(tConn)
		tlsOn = true

		// Restart stream after STARTTLS (RFC 6120 §5.4.3.3).
		features, err = c.openStreamAndReadFeatures(sess, fromHint, cfg.Domain)
		if err != nil {
			cleanup()
			return nil, "", false, "", err
		}
	}

	// Step 3: SASL authentication.
	mechsEl := features.ChildNS("mechanisms", NSSASL)
	if mechsEl == nil {
		mechsEl = features.Child("mechanisms")
	}
	var offered []string
	if mechsEl != nil {
		for _, m := range mechsEl.Children {
			if m.Local == "mechanism" {
				offered = append(offered, strings.ToUpper(strings.TrimSpace(m.Text)))
			}
		}
	}
	chosen, merr := chooseSASLMechanism(cfg.SASLMechanism, offered)
	if merr != nil {
		cleanup()
		return nil, "", false, "", merr
	}
	usedMech = chosen
	if aerr := c.performSASL(sess, cfg, chosen); aerr != nil {
		cleanup()
		return nil, "", false, "", aerr
	}

	// Restart stream after SASL success (RFC 6120 §6.3.2): reset decoder cleanly.
	sess.sr = NewStreamReader(sess.conn)
	features, err = c.openStreamAndReadFeatures(sess, fromHint, cfg.Domain)
	if err != nil {
		cleanup()
		return nil, "", false, "", err
	}

	// Step 4: Resource binding (RFC 6120 §7).
	bindID := c.nextIQID("bind")
	bindXML := fmt.Sprintf("<iq id='%s' type='set'><bind xmlns='%s'><resource>%s</resource></bind></iq>",
		bindID, NSBind, xmlEscape(cfg.Resource))
	if werr := c.sendXMLOnSession(sess, bindXML); werr != nil {
		cleanup()
		return nil, "", false, "", werr
	}
	bindResp, berr := c.waitHandshakeIQ(sess, bindID)
	if berr != nil {
		cleanup()
		return nil, "", false, "", berr
	}
	if bindResp.Attr("type") != "result" {
		cleanup()
		return nil, "", false, "", fmt.Errorf(core.Tr("资源绑定失败: %s", "Resource binding failed: %s"), formatIQError(bindResp))
	}
	if bEl := bindResp.Child("bind"); bEl != nil {
		boundJID = strings.TrimSpace(bEl.ChildText("jid"))
	}
	if boundJID == "" {
		boundJID = fullJID(cfg.Username, cfg.Domain, cfg.Resource)
	}

	// Step 5: Legacy session establishment if advertised.
	if features.Child("session") != nil {
		sessID := c.nextIQID("sess")
		if werr := c.sendXMLOnSession(sess, fmt.Sprintf("<iq id='%s' type='set'><session xmlns='%s'/></iq>", sessID, NSSession)); werr == nil {
			_, _ = c.waitHandshakeIQ(sess, sessID)
		}
	}

	return sess, boundJID, tlsOn, usedMech, nil
}

func (c *Client) openStreamAndReadFeatures(sess *clientSession, from, to string) (*XMLElement, error) {
	openXML := buildStreamOpen(from, to, "", DefaultLang)
	if err := c.sendXMLOnSession(sess, openXML); err != nil {
		return nil, err
	}
	var gotOpen bool
	for i := 0; i < 4; i++ {
		ev, _, err := c.readLoggedEvent(sess)
		if err != nil {
			return nil, err
		}
		switch ev.Kind {
		case EventStreamOpen:
			gotOpen = true
		case EventStanza:
			if ev.Elem == nil {
				continue
			}
			if ev.Elem.Local == "error" && (ev.Elem.Space == NSStreams || ev.Elem.Space == "stream") {
				cond := "stream-error"
				if fc := ev.Elem.FirstChild(); fc != nil {
					cond = fc.Local
				}
				return nil, fmt.Errorf(core.Tr("服务端返回流错误: %s", "Server returned stream error: %s"), cond)
			}
			if ev.Elem.Local == "features" && gotOpen {
				return ev.Elem, nil
			}
		case EventStreamClose:
			return nil, errors.New(core.Tr("服务端在流协商阶段关闭了连接", "Server closed connection during stream negotiation"))
		}
	}
	return nil, errors.New(core.Tr("未收到服务端 stream:features", "Did not receive server stream:features"))
}

func (c *Client) waitHandshakeIQ(sess *clientSession, id string) (*XMLElement, error) {
	for i := 0; i < 6; i++ {
		ev, _, err := c.readLoggedEvent(sess)
		if err != nil {
			return nil, err
		}
		if ev.Kind == EventStreamClose {
			return nil, errors.New(core.Tr("服务端关闭了 XML 流", "Server closed XML stream"))
		}
		if ev.Kind == EventStanza && ev.Elem != nil && ev.Elem.Local == "iq" && ev.Elem.Attr("id") == id {
			return ev.Elem, nil
		}
	}
	return nil, errors.New(core.Tr("等待 IQ 握手应答超时", "Timed out waiting for IQ handshake response"))
}

func chooseSASLMechanism(pref string, offered []string) (string, error) {
	has := func(m string) bool {
		for _, o := range offered {
			if o == m {
				return true
			}
		}
		return false
	}
	if len(offered) == 0 {
		return "", errors.New(core.Tr("服务端未提供 SASL 认证机制", "Server did not offer any SASL mechanism"))
	}
	switch pref {
	case SASLScramSHA1:
		if has(SASLScramSHA1) {
			return SASLScramSHA1, nil
		}
		return "", fmt.Errorf(core.Tr("服务端不支持 SCRAM-SHA-1 (提供: %s)", "Server does not support SCRAM-SHA-1 (offered: %s)"), strings.Join(offered, ","))
	case SASLPlain:
		if has(SASLPlain) {
			return SASLPlain, nil
		}
		return "", fmt.Errorf(core.Tr("服务端不支持 PLAIN (提供: %s)", "Server does not support PLAIN (offered: %s)"), strings.Join(offered, ","))
	default:
		if has(SASLScramSHA1) {
			return SASLScramSHA1, nil
		}
		if has(SASLPlain) {
			return SASLPlain, nil
		}
		return "", fmt.Errorf(core.Tr("无兼容 SASL 机制 (提供: %s)", "No compatible SASL mechanism (offered: %s)"), strings.Join(offered, ","))
	}
}

func (c *Client) performSASL(sess *clientSession, cfg ClientConfig, mech string) error {
	switch mech {
	case SASLPlain:
		b64 := encodeSASLPlain("", cfg.Username, cfg.Password)
		authXML := fmt.Sprintf("<auth xmlns='%s' mechanism='PLAIN'>%s</auth>", NSSASL, b64)
		if err := c.sendXMLOnSession(sess, authXML); err != nil {
			return err
		}
		ev, _, err := c.readLoggedEvent(sess)
		if err != nil {
			return err
		}
		if ev.Elem != nil && ev.Elem.Local == "success" {
			return nil
		}
		return formatSASLFailure(ev.Elem)

	case SASLScramSHA1:
		sc, err := newSCRAMClient(cfg.Username, cfg.Password)
		if err != nil {
			return err
		}
		authXML := fmt.Sprintf("<auth xmlns='%s' mechanism='SCRAM-SHA-1'>%s</auth>", NSSASL, encodeBase64(sc.clientFirstMessage()))
		if err := c.sendXMLOnSession(sess, authXML); err != nil {
			return err
		}
		ev, _, err := c.readLoggedEvent(sess)
		if err != nil {
			return err
		}
		if ev.Elem == nil || ev.Elem.Local != "challenge" {
			return formatSASLFailure(ev.Elem)
		}
		serverFirst, derr := decodeBase64Flexible(ev.Elem.Text)
		if derr != nil {
			return derr
		}
		clientFinal, perr := sc.processServerFirst(string(serverFirst))
		if perr != nil {
			return perr
		}
		respXML := fmt.Sprintf("<response xmlns='%s'>%s</response>", NSSASL, encodeBase64(clientFinal))
		if err := c.sendXMLOnSession(sess, respXML); err != nil {
			return err
		}
		ev2, _, err := c.readLoggedEvent(sess)
		if err != nil {
			return err
		}
		if ev2.Elem == nil || ev2.Elem.Local != "success" {
			return formatSASLFailure(ev2.Elem)
		}
		serverFinal, derr := decodeBase64Flexible(ev2.Elem.Text)
		if derr != nil {
			return derr
		}
		return sc.verifyServerFinal(string(serverFinal))

	default:
		return fmt.Errorf(core.Tr("不支持的 SASL 机制: %s", "Unsupported SASL mechanism: %s"), mech)
	}
}

func (c *Client) readLoop(sess *clientSession, stopCh <-chan struct{}) {
	defer c.wg.Done()
	for {
		ev, _, err := c.readLoggedEvent(sess)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			c.markDisconnected(sess, err)
			return
		}
		switch ev.Kind {
		case EventStreamClose:
			c.markDisconnected(sess, errors.New(core.Tr("服务端关闭 XML 流 (</stream:stream>)", "Server closed XML stream (</stream:stream>)")))
			return
		case EventStanza:
			if ev.Elem == nil {
				continue
			}
			if ev.Elem.Local == "error" && (ev.Elem.Space == NSStreams || ev.Elem.Space == "stream") {
				cond := "stream-error"
				if fc := ev.Elem.FirstChild(); fc != nil {
					cond = fc.Local
				}
				c.markDisconnected(sess, fmt.Errorf(core.Tr("服务端流错误 <%s/> (%s)", "Server stream error <%s/> (%s)"), cond, describeStreamError(cond)))
				return
			}
			c.handleInboundStanza(sess, ev.Elem)
		}
	}
}

func (c *Client) handleInboundStanza(sess *clientSession, el *XMLElement) {
	switch el.Local {
	case "iq":
		id := el.Attr("id")
		typ := el.Attr("type")
		if typ == "result" || typ == "error" {
			c.iqMu.Lock()
			ch := c.pendingIQ[id]
			if ch != nil {
				delete(c.pendingIQ, id)
			}
			c.iqMu.Unlock()
			if ch != nil {
				ch <- el
			}
			return
		}
		// Handle server-initiated IQ get/set.
		if child := el.FirstChild(); child != nil {
			switch {
			case child.Local == "query" && child.Space == NSRoster && typ == "set":
				c.applyRosterPush(child)
				reply := fmt.Sprintf("<iq id='%s' type='result'/>", xmlEscape(id))
				_ = c.sendXMLOnSession(sess, reply)
			case child.Local == "ping" && child.Space == NSPing && typ == "get":
				reply := fmt.Sprintf("<iq id='%s' type='result' to='%s'/>", xmlEscape(id), xmlEscape(el.Attr("from")))
				_ = c.sendXMLOnSession(sess, reply)
			default:
				reply := buildStanzaError("iq", "", el.Attr("from"), id, "cancel", "service-unavailable", core.Tr("客户端未实现该 IQ 服务", "Client does not implement this IQ service"))
				_ = c.sendXMLOnSession(sess, reply)
			}
		}

	case "message":
		rec := ChatMessageRecord{
			ID:        el.Attr("id"),
			Time:      time.Now().Format("15:04:05"),
			Direction: "in",
			Type:      el.Attr("type"),
			From:      el.Attr("from"),
			To:        el.Attr("to"),
			Subject:   el.ChildText("subject"),
			Body:      el.ChildText("body"),
			Thread:    el.ChildText("thread"),
			Status:    "已接收",
		}
		if rec.Type == "" {
			rec.Type = "normal"
		}
		c.mu.Lock()
		c.messages = append(c.messages, rec)
		if len(c.messages) > maxClientMessages {
			c.messages = c.messages[len(c.messages)-maxClientMessages:]
		}
		c.mu.Unlock()
		c.emitSnapshot()

	case "presence":
		from := el.Attr("from")
		if from == "" {
			return
		}
		typ := el.Attr("type")
		if typ == "" {
			typ = "available"
		}
		prio := 0
		if p := el.ChildText("priority"); p != "" {
			if v, err := strconv.Atoi(p); err == nil {
				prio = v
			}
		}
		c.mu.Lock()
		c.presences[from] = PresenceRecord{
			JID:       from,
			Type:      typ,
			Show:      el.ChildText("show"),
			Status:    el.ChildText("status"),
			Priority:  prio,
			UpdatedAt: time.Now().Format("15:04:05"),
		}
		c.mu.Unlock()
		c.emitSnapshot()
	}
}

func (c *Client) applyRosterPush(query *XMLElement) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, it := range query.Children {
		if it.Local != "item" {
			continue
		}
		jid := bareJID(it.Attr("jid"))
		sub := strings.ToLower(it.Attr("subscription"))
		if sub == "remove" {
			next := make([]RosterItem, 0, len(c.roster))
			for _, r := range c.roster {
				if !strings.EqualFold(r.JID, jid) {
					next = append(next, r)
				}
			}
			c.roster = next
			continue
		}
		var groups []string
		for _, g := range it.Children {
			if g.Local == "group" && strings.TrimSpace(g.Text) != "" {
				groups = append(groups, strings.TrimSpace(g.Text))
			}
		}
		entry := RosterItem{JID: jid, Name: it.Attr("name"), Subscription: sub, Groups: groups}
		updated := false
		for i := range c.roster {
			if strings.EqualFold(c.roster[i].JID, jid) {
				c.roster[i] = entry
				updated = true
				break
			}
		}
		if !updated {
			c.roster = append(c.roster, entry)
		}
	}
	c.emitSnapshotUnlocked()
}

func (c *Client) markDisconnected(sess *clientSession, err error) {
	c.mu.Lock()
	if !c.running || c.sess != sess || c.sess == nil {
		c.mu.Unlock()
		return
	}
	c.sess = nil
	c.lastError = err.Error()
	autoRec := c.cfg.AutoReconnect
	if autoRec {
		c.state = core.ConnStateReconnecting
	} else {
		c.state = core.ConnStateDisconnected
	}
	rch := c.reconnectCh
	c.mu.Unlock()

	sess.close()
	c.failAllPendingIQs(err)
	msg := fmt.Sprintf(core.Tr("XMPP 连接断开 (%s): %v", "XMPP disconnected (%s): %v"), sess.remoteAddr, err)
	if autoRec {
		msg += core.Tr("，准备自动重连", ", preparing auto-reconnect")
	}
	c.logSys("DISCONNECT", msg, true)
	c.emitSnapshot()
	if autoRec {
		select {
		case rch <- false:
		default:
		}
	}
}

func (c *Client) reconnectLoop(stopCh <-chan struct{}, rch <-chan bool) {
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
			connected := c.sess != nil
			cfg := c.cfg
			c.mu.RUnlock()
			if !running || connected {
				break
			}
			interval := time.Duration(core.NormalizeReconnectIntervalMs(cfg.ReconnectIntervalMs)) * time.Millisecond
			if !(manual && first) {
				timer := time.NewTimer(interval)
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
			connected = c.sess != nil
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

			sess, jid, tlsOn, mech, err := c.dialAndNegotiate(cfg)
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
				c.logSys("RECONNECT", core.Tr("XMPP 自动重连失败: ", "XMPP auto-reconnect failed: ")+err.Error(), true)
				c.emitSnapshot()
				if !cfg.AutoReconnect {
					break
				}
				continue
			}

			c.mu.Lock()
			if !c.running {
				c.mu.Unlock()
				sess.close()
				return
			}
			c.sess = sess
			c.state = core.ConnStateConnected
			c.jid = jid
			c.bareJID = bareJID(jid)
			c.tlsActive = tlsOn
			c.saslMech = mech
			c.remoteAddr = sess.remoteAddr
			c.localAddr = sess.localAddr
			c.lastError = ""
			c.wg.Add(1)
			go c.readLoop(sess, stopCh)
			c.mu.Unlock()

			c.logSys("RECONNECT", fmt.Sprintf(core.Tr("XMPP 重连成功: %s (TLS=%v, SASL=%s)", "XMPP reconnected: %s (TLS=%v, SASL=%s)"), jid, tlsOn, mech), false)
			if cfg.SendInitialPresence {
				_ = c.SendPresence("", "", 0, "", "")
			}
			c.emitSnapshot()
			break
		}
	}
}

// --- Client operations ---

func (c *Client) activeSession() (*clientSession, error) {
	c.mu.RLock()
	sess := c.sess
	st := c.state
	c.mu.RUnlock()
	if sess == nil || st != core.ConnStateConnected {
		return nil, errors.New(core.Tr("XMPP 客户端未连接", "XMPP client is not connected"))
	}
	return sess, nil
}

func (c *Client) SendMessage(to, msgType, subject, body, thread string) (ChatMessageRecord, error) {
	sess, err := c.activeSession()
	if err != nil {
		return ChatMessageRecord{}, err
	}
	to = strings.TrimSpace(to)
	if to == "" {
		return ChatMessageRecord{}, errors.New(core.Tr("目标 JID 不能为空", "Target JID cannot be empty"))
	}
	if msgType == "" {
		msgType = "chat"
	}
	id := c.nextIQID("msg")
	var b strings.Builder
	fmt.Fprintf(&b, "<message id='%s' to='%s' type='%s'>", xmlEscape(id), xmlEscape(to), xmlEscape(msgType))
	if subject != "" {
		fmt.Fprintf(&b, "<subject>%s</subject>", xmlEscape(subject))
	}
	if thread != "" {
		fmt.Fprintf(&b, "<thread>%s</thread>", xmlEscape(thread))
	}
	fmt.Fprintf(&b, "<body>%s</body></message>", xmlEscape(body))
	if err := c.sendXMLOnSession(sess, b.String()); err != nil {
		c.markDisconnected(sess, err)
		return ChatMessageRecord{}, err
	}
	rec := ChatMessageRecord{
		ID:        id,
		Time:      time.Now().Format("15:04:05"),
		Direction: "out",
		Type:      msgType,
		From:      c.Status().JID,
		To:        to,
		Subject:   subject,
		Body:      body,
		Thread:    thread,
		Status:    "已发送",
	}
	c.mu.Lock()
	c.messages = append(c.messages, rec)
	if len(c.messages) > maxClientMessages {
		c.messages = c.messages[len(c.messages)-maxClientMessages:]
	}
	c.mu.Unlock()
	c.emitSnapshot()
	return rec, nil
}

func (c *Client) SendPresence(show, statusText string, priority int, typ, to string) error {
	sess, err := c.activeSession()
	if err != nil {
		return err
	}
	var b strings.Builder
	b.WriteString("<presence")
	if to != "" {
		fmt.Fprintf(&b, " to='%s'", xmlEscape(to))
	}
	if typ != "" {
		fmt.Fprintf(&b, " type='%s'", xmlEscape(typ))
	}
	if typ == "unavailable" && statusText == "" {
		b.WriteString("/>")
	} else if typ == "subscribe" || typ == "subscribed" || typ == "unsubscribe" || typ == "unsubscribed" {
		b.WriteString("/>")
	} else if show == "" && statusText == "" && priority == 0 {
		b.WriteString("/>")
	} else {
		b.WriteByte('>')
		if show != "" && typ != "unavailable" {
			fmt.Fprintf(&b, "<show>%s</show>", xmlEscape(show))
		}
		if statusText != "" {
			fmt.Fprintf(&b, "<status>%s</status>", xmlEscape(statusText))
		}
		if priority != 0 && typ != "unavailable" {
			fmt.Fprintf(&b, "<priority>%d</priority>", priority)
		}
		b.WriteString("</presence>")
	}
	if err := c.sendXMLOnSession(sess, b.String()); err != nil {
		c.markDisconnected(sess, err)
		return err
	}
	return nil
}

func (c *Client) requestIQ(id, xmlStr string) (*XMLElement, error) {
	sess, err := c.activeSession()
	if err != nil {
		return nil, err
	}
	ch := make(chan *XMLElement, 1)
	c.iqMu.Lock()
	c.pendingIQ[id] = ch
	c.iqMu.Unlock()

	if err := c.sendXMLOnSession(sess, xmlStr); err != nil {
		c.iqMu.Lock()
		delete(c.pendingIQ, id)
		c.iqMu.Unlock()
		c.markDisconnected(sess, err)
		return nil, err
	}
	timeout := time.Duration(c.GetConfig().RequestTimeoutMs) * time.Millisecond
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case resp := <-ch:
		if resp == nil {
			return nil, errors.New(core.Tr("连接已断开", "Connection closed"))
		}
		if resp.Attr("type") == "error" {
			return resp, errors.New(formatIQError(resp))
		}
		return resp, nil
	case <-timer.C:
		c.iqMu.Lock()
		delete(c.pendingIQ, id)
		c.iqMu.Unlock()
		return nil, fmt.Errorf(core.Tr("等待 IQ 应答超时 (%s)", "Timed out waiting for IQ response (%s)"), timeout)
	}
}

func (c *Client) GetRoster() ([]RosterItem, error) {
	id := c.nextIQID("roster")
	resp, err := c.requestIQ(id, fmt.Sprintf("<iq id='%s' type='get'><query xmlns='%s'/></iq>", id, NSRoster))
	if err != nil {
		return nil, err
	}
	var items []RosterItem
	if q := resp.Child("query"); q != nil {
		for _, it := range q.Children {
			if it.Local != "item" {
				continue
			}
			var groups []string
			for _, g := range it.Children {
				if g.Local == "group" && strings.TrimSpace(g.Text) != "" {
					groups = append(groups, strings.TrimSpace(g.Text))
				}
			}
			items = append(items, RosterItem{
				JID:          it.Attr("jid"),
				Name:         it.Attr("name"),
				Subscription: it.Attr("subscription"),
				Groups:       groups,
			})
		}
	}
	sort.Slice(items, func(i, j int) bool { return items[i].JID < items[j].JID })
	c.mu.Lock()
	c.roster = items
	c.mu.Unlock()
	c.emitSnapshot()
	return items, nil
}

func (c *Client) SetRosterItem(jid, name, group string, remove bool) error {
	jid = strings.TrimSpace(jid)
	if !isValidRosterJID(jid) {
		return errors.New(core.Tr("联系人 JID 非法，应为 user@domain", "Invalid contact JID; expected user@domain"))
	}
	id := c.nextIQID("rset")
	var b strings.Builder
	fmt.Fprintf(&b, "<iq id='%s' type='set'><query xmlns='%s'><item jid='%s'", id, NSRoster, xmlEscape(jid))
	if remove {
		b.WriteString(" subscription='remove'/></query></iq>")
	} else {
		if name != "" {
			fmt.Fprintf(&b, " name='%s'", xmlEscape(name))
		}
		if group != "" {
			fmt.Fprintf(&b, "><group>%s</group></item></query></iq>", xmlEscape(group))
		} else {
			b.WriteString("/></query></iq>")
		}
	}
	_, err := c.requestIQ(id, b.String())
	return err
}

func (c *Client) Ping(to string) (float64, error) {
	if to == "" {
		to = c.GetConfig().Domain
	}
	id := c.nextIQID("ping")
	start := time.Now()
	_, err := c.requestIQ(id, fmt.Sprintf("<iq id='%s' to='%s' type='get'><ping xmlns='%s'/></iq>",
		id, xmlEscape(to), NSPing))
	if err != nil {
		return 0, err
	}
	return float64(time.Since(start).Microseconds()) / 1000.0, nil
}

func (c *Client) DiscoInfo(to string) (map[string]any, error) {
	if to == "" {
		to = c.GetConfig().Domain
	}
	id := c.nextIQID("disco")
	resp, err := c.requestIQ(id, fmt.Sprintf("<iq id='%s' to='%s' type='get'><query xmlns='%s'/></iq>",
		id, xmlEscape(to), NSDiscoInfo))
	if err != nil {
		return nil, err
	}
	var identities []map[string]string
	var features []string
	if q := resp.Child("query"); q != nil {
		for _, ch := range q.Children {
			switch ch.Local {
			case "identity":
				identities = append(identities, map[string]string{
					"category": ch.Attr("category"),
					"type":     ch.Attr("type"),
					"name":     ch.Attr("name"),
				})
			case "feature":
				features = append(features, ch.Attr("var"))
			}
		}
	}
	res := map[string]any{
		"from":       resp.Attr("from"),
		"identities": identities,
		"features":   features,
	}
	c.mu.Lock()
	c.lastDiscoInfo = res
	c.mu.Unlock()
	c.emitSnapshot()
	return res, nil
}

func (c *Client) SendRawXML(rawXML string) error {
	sess, err := c.activeSession()
	if err != nil {
		return err
	}
	return c.sendXMLOnSession(sess, rawXML)
}

func (c *Client) ClearMessages() {
	c.mu.Lock()
	c.messages = nil
	c.mu.Unlock()
	c.emitSnapshot()
}

func (c *Client) SnapshotMap() map[string]any {
	c.mu.RLock()
	cfg := c.cfg
	roster := append([]RosterItem(nil), c.roster...)
	msgs := append([]ChatMessageRecord(nil), c.messages...)
	pres := make([]PresenceRecord, 0, len(c.presences))
	for _, p := range c.presences {
		pres = append(pres, p)
	}
	disco := c.lastDiscoInfo
	c.mu.RUnlock()
	sort.Slice(pres, func(i, j int) bool { return pres[i].JID < pres[j].JID })

	return map[string]any{
		"config":    cfg,
		"status":    c.Status(),
		"roster":    roster,
		"presences": pres,
		"messages":  msgs,
		"discoInfo": disco,
	}
}

func (c *Client) emitSnapshot() {
	if c.host == nil {
		return
	}
	c.host.Emit("xmpp:client", c.SnapshotMap())
}

func (c *Client) emitSnapshotUnlocked() {
	if c.host == nil {
		return
	}
	go func() { c.emitSnapshot() }()
}

func (c *Client) failAllPendingIQs(err error) {
	c.iqMu.Lock()
	pending := c.pendingIQ
	c.pendingIQ = make(map[string]chan *XMLElement)
	c.iqMu.Unlock()
	_ = err
	for _, ch := range pending {
		select {
		case ch <- nil:
		default:
		}
	}
}

func (c *Client) nextIQID(prefix string) string {
	return fmt.Sprintf("%s-%d", prefix, c.nextIQSeq.Add(1))
}

func (c *Client) sendXMLOnSession(sess *clientSession, xmlStr string) error {
	raw := []byte(xmlStr)
	err := sess.writeRaw(raw, time.Duration(c.GetConfig().RequestTimeoutMs)*time.Millisecond)
	if err != nil {
		return err
	}
	c.txCount.Add(1)
	c.logFrame(core.DirTX, sess.remoteAddr, raw)
	return nil
}

func (c *Client) sendRawOnSession(sess *clientSession, xmlStr string, timeout time.Duration) {
	raw := []byte(xmlStr)
	if err := sess.writeRaw(raw, timeout); err == nil {
		c.txCount.Add(1)
		c.logFrame(core.DirTX, sess.remoteAddr, raw)
	}
}

func (c *Client) readLoggedEvent(sess *clientSession) (StreamEvent, []byte, error) {
	ev, raw, err := sess.sr.Next()
	if len(raw) > 0 {
		c.rxCount.Add(1)
		c.logFrame(core.DirRX, sess.remoteAddr, raw)
	}
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) && !isConnResetErr(err) {
		c.errCount.Add(1)
	}
	return ev, raw, err
}

func (c *Client) logSys(fc, summary string, isErr bool) {
	if c.host == nil {
		return
	}
	c.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		Peer:      c.Status().RemoteAddr,
		FC:        fc,
		Summary:   summary,
		IsError:   isErr,
	})
}

func (c *Client) logFrame(dir core.Direction, peer string, raw []byte) {
	summary, fc, fields, isErr := DescribeXMPPFrame(raw)
	_, maskedHex, _ := MaskXMPPForLog(raw)
	if isErr {
		c.errCount.Add(1)
	}
	if c.host == nil {
		return
	}
	c.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		RawHex:    maskedHex,
		Fields:    fields,
		IsError:   isErr,
	})
}

func formatSASLFailure(el *XMLElement) error {
	if el == nil {
		return errors.New(core.Tr("SASL 认证失败", "SASL authentication failed"))
	}
	cond := "not-authorized"
	txt := ""
	for _, ch := range el.Children {
		if ch.Local == "text" {
			txt = strings.TrimSpace(ch.Text)
		} else {
			cond = ch.Local
		}
	}
	if txt != "" {
		return fmt.Errorf(core.Tr("SASL 认证失败 <%s/> (%s): %s", "SASL authentication failed <%s/> (%s): %s"), cond, describeSASLError(cond), txt)
	}
	return fmt.Errorf(core.Tr("SASL 认证失败 <%s/> (%s)", "SASL authentication failed <%s/> (%s)"), cond, describeSASLError(cond))
}

func formatIQError(el *XMLElement) string {
	errEl := el.Child("error")
	if errEl == nil {
		return core.Tr("IQ 错误", "IQ error")
	}
	cond := "undefined-condition"
	txt := ""
	for _, ch := range errEl.Children {
		if ch.Local == "text" {
			txt = strings.TrimSpace(ch.Text)
		} else {
			cond = ch.Local
		}
	}
	if txt != "" {
		return fmt.Sprintf(core.Tr("IQ 错误 <%s/> (%s): %s", "IQ error <%s/> (%s): %s"), cond, describeStanzaError(cond), txt)
	}
	return fmt.Sprintf(core.Tr("IQ 错误 <%s/> (%s)", "IQ error <%s/> (%s)"), cond, describeStanzaError(cond))
}

func encodeBase64(s string) string {
	return base64.StdEncoding.EncodeToString([]byte(s))
}

func decodeBase64Flexible(s string) ([]byte, error) {
	cleaned := strings.Join(strings.Fields(s), "")
	if cleaned == "=" || cleaned == "" {
		return nil, nil
	}
	return base64.StdEncoding.DecodeString(cleaned)
}
