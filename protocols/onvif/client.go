package onvif

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

// Client connects to an ONVIF IPC/NVR via a persistent HTTP/1.1 or HTTPS connection
// (enabling immediate idle disconnect detection & auto-reconnect) plus WS-Discovery UDP probing.
type Client struct {
	host core.Host

	ioMu sync.Mutex
	mu   sync.RWMutex
	cfg  ClientConfig

	running    bool
	conn       net.Conn
	br         *bufio.Reader
	state      string // core.ConnState*
	peer       string
	lastError  string
	stopCh     chan struct{}
	reconnCh   chan bool
	wg         sync.WaitGroup

	// Discovered / cached device state.
	systemTime      string
	deviceInfo      DeviceInfoView
	capabilities    CapabilitiesView
	profiles        []ProfileView
	presets         []PresetView
	ptz             PTZStateView
	lastStreamURI   string
	lastSnapshotURI string
	lastSnapshotURL string
	subscriptionRef string
	events          []EventItem
	discovered      []DiscoveredDevice
	lastRawXML      string
	history         []ActionRecord
	histSeq         atomic.Uint64

	totalTx        atomic.Uint64
	totalRx        atomic.Uint64
	totalErr       atomic.Uint64
	reconnectCount atomic.Uint64
}

// NewClient constructs a stopped ONVIF client instance.
func NewClient(host core.Host) *Client {
	return &Client{
		host:  host,
		cfg:   DefaultClientConfig(),
		state: core.ConnStateStopped,
	}
}

func (c *Client) logFrame(entry core.FrameLog) {
	if c.host != nil {
		c.host.Log(entry)
	}
}

func (c *Client) logSys(fc, peer, summary string, isErr bool) {
	c.logFrame(core.FrameLog{
		Direction: core.DirSYS,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		IsError:   isErr,
	})
}

func (c *Client) pushHistory(event, detail string, isErr bool) {
	id := fmt.Sprintf("h-%d", c.histSeq.Add(1))
	rec := ActionRecord{
		ID:      id,
		Time:    time.Now().Format("15:04:05"),
		Event:   event,
		Detail:  detail,
		IsError: isErr,
	}
	c.mu.Lock()
	c.history = append([]ActionRecord{rec}, c.history...)
	if len(c.history) > 80 {
		c.history = c.history[:80]
	}
	c.mu.Unlock()
}

func (c *Client) emit() {
	if c.host != nil {
		c.host.Emit("onvif:client", c.SnapshotMap())
	}
}

// Start establishes a persistent HTTP/1.1 or HTTPS connection and starts idle disconnect monitoring + auto-reconnect.
func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return errors.New(core.Tr("ONVIF 客户端已在运行中", "ONVIF client is already running"))
	}
	c.cfg = cfg
	c.running = true
	c.state = core.ConnStateReconnecting
	c.lastError = ""
	c.stopCh = make(chan struct{})
	c.reconnCh = make(chan bool, 1)
	c.mu.Unlock()

	c.ioMu.Lock()
	err := c.dialLocked()
	c.ioMu.Unlock()
	if err != nil {
		c.mu.Lock()
		c.running = false
		c.state = core.ConnStateStopped
		c.lastError = err.Error()
		close(c.stopCh)
		c.mu.Unlock()
		c.pushHistory("ERROR", err.Error(), true)
		c.emit()
		return err
	}

	c.logSys("CONNECT", c.peer, fmt.Sprintf(core.Tr("已连接 ONVIF 设备 %s (%s)", "Connected to ONVIF device %s (%s)"), c.peer, strings.ToUpper(cfg.Transport)), false)
	c.pushHistory("CONNECT", c.peer, false)

	c.wg.Add(2)
	go c.connMonitorLoop()
	go c.reconnectLoop()
	c.emit()
	return nil
}

// Stop closes the active connection and stops background monitor/reconnect goroutines cleanly.
func (c *Client) Stop() error {
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return nil
	}
	c.running = false
	stopCh := c.stopCh
	c.state = core.ConnStateStopped
	c.mu.Unlock()
	if stopCh != nil {
		close(stopCh)
	}
	c.ioMu.Lock()
	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
		c.br = nil
	}
	c.ioMu.Unlock()
	c.wg.Wait()
	c.logSys("STOP", c.peer, core.Tr("ONVIF 客户端已停止", "ONVIF client stopped"), false)
	c.pushHistory("STOP", core.Tr("已停止", "Stopped"), false)
	c.emit()
	return nil
}

// Reconnect forces an immediate reconnect attempt.
func (c *Client) Reconnect() error {
	c.mu.RLock()
	running := c.running
	rch := c.reconnCh
	c.mu.RUnlock()
	if !running {
		return errors.New(core.Tr("客户端未启动", "Client is not started"))
	}
	c.ioMu.Lock()
	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
		c.br = nil
	}
	err := c.dialLocked()
	c.ioMu.Unlock()
	if err != nil {
		c.markDisconnected(err)
		select {
		case rch <- true:
		default:
		}
		return err
	}
	c.reconnectCount.Add(1)
	c.logSys("RECONN", c.peer, fmt.Sprintf(core.Tr("ONVIF 重新连接成功: %s", "ONVIF reconnected successfully: %s"), c.peer), false)
	c.pushHistory("RECONN", c.peer, false)
	c.emit()
	return nil
}

func (c *Client) dialLocked() error {
	c.mu.RLock()
	cfg := c.cfg
	c.mu.RUnlock()
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	timeout := time.Duration(cfg.RequestTimeoutMs) * time.Millisecond
	var conn net.Conn
	var err error
	if cfg.Transport == TransportHTTPS {
		d := &net.Dialer{Timeout: timeout}
		conn, err = tls.DialWithDialer(d, "tcp", addr, &tls.Config{
			InsecureSkipVerify: cfg.InsecureSkipVerify,
			MinVersion:         tls.VersionTLS12,
		})
	} else {
		conn, err = net.DialTimeout("tcp", addr, timeout)
	}
	if err != nil {
		return fmt.Errorf(core.Tr("连接 %s 失败: %w", "Failed to connect to %s: %w"), addr, err)
	}
	c.conn = conn
	c.br = bufio.NewReaderSize(conn, 32768)
	c.mu.Lock()
	c.peer = addr
	c.state = core.ConnStateConnected
	c.lastError = ""
	c.mu.Unlock()
	return nil
}

func (c *Client) markDisconnected(err error) {
	c.mu.Lock()
	if !c.running || (c.state != core.ConnStateConnected && c.state != core.ConnStateReconnecting) {
		c.mu.Unlock()
		return
	}
	if c.state == core.ConnStateReconnecting && err == nil {
		c.mu.Unlock()
		return
	}
	wasConnected := c.state == core.ConnStateConnected
	peer := c.peer
	autoRec := c.cfg.AutoReconnect
	msg := fmt.Sprintf(core.Tr("与 ONVIF 设备 %s 的连接已断开", "Disconnected from ONVIF device %s"), peer)
	if err != nil {
		msg = fmt.Sprintf(core.Tr("与 ONVIF 设备 %s 的连接已断开: %v", "Disconnected from ONVIF device %s: %v"), peer, err)
	}
	c.lastError = msg
	if autoRec {
		c.state = core.ConnStateReconnecting
	} else {
		c.state = core.ConnStateDisconnected
	}
	rch := c.reconnCh
	c.mu.Unlock()

	if wasConnected {
		c.logSys("DISC", peer, msg, true)
		c.pushHistory("DISC", msg, true)
		c.emit()
	}
	if autoRec {
		select {
		case rch <- false:
		default:
		}
	}
}

func (c *Client) connMonitorLoop() {
	defer c.wg.Done()
	ticker := time.NewTicker(300 * time.Millisecond)
	defer ticker.Stop()
	c.mu.RLock()
	stopCh := c.stopCh
	c.mu.RUnlock()
	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			if !c.ioMu.TryLock() {
				continue
			}
			conn, br := c.conn, c.br
			var discErr error
			if conn != nil && br != nil {
				_ = conn.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
				_, err := br.Peek(1)
				_ = conn.SetReadDeadline(time.Time{})
				if err != nil {
					if ne, ok := err.(net.Error); ok && ne.Timeout() {
						// Idle healthy connection.
					} else {
						discErr = err
						_ = conn.Close()
						c.conn = nil
						c.br = nil
					}
				}
			}
			c.ioMu.Unlock()
			if discErr != nil {
				c.markDisconnected(discErr)
			}
		}
	}
}

func (c *Client) reconnectLoop() {
	defer c.wg.Done()
	c.mu.RLock()
	stopCh := c.stopCh
	rch := c.reconnCh
	c.mu.RUnlock()
	for {
		select {
		case <-stopCh:
			return
		case immediate := <-rch:
			c.mu.RLock()
			interval := time.Duration(c.cfg.ReconnectIntervalMs) * time.Millisecond
			autoRec := c.cfg.AutoReconnect
			c.mu.RUnlock()
			if !autoRec && !immediate {
				continue
			}
			for {
				if !immediate {
					t := time.NewTimer(interval)
					select {
					case <-stopCh:
						t.Stop()
						return
					case <-t.C:
					}
				}
				immediate = false
				c.mu.RLock()
				running := c.running
				state := c.state
				c.mu.RUnlock()
				if !running || state == core.ConnStateConnected {
					break
				}
				c.ioMu.Lock()
				err := c.dialLocked()
				c.ioMu.Unlock()
				if err == nil {
					c.reconnectCount.Add(1)
					c.logSys("RECONN", c.peer, fmt.Sprintf(core.Tr("ONVIF 自动重连成功: %s", "ONVIF auto-reconnected: %s"), c.peer), false)
					c.pushHistory("RECONN", c.peer, false)
					c.emit()
					break
				}
				c.mu.Lock()
				c.lastError = err.Error()
				c.mu.Unlock()
				c.emit()
			}
		}
	}
}

func (c *Client) pathFromXAddr(xaddr, fallback string) string {
	if strings.TrimSpace(xaddr) == "" {
		return fallback
	}
	u, err := url.Parse(strings.TrimSpace(xaddr))
	if err != nil || u.Path == "" {
		return fallback
	}
	return u.Path
}

func (c *Client) baseURL() string {
	c.mu.RLock()
	cfg := c.cfg
	c.mu.RUnlock()
	return fmt.Sprintf("%s://%s:%d", cfg.Transport, cfg.Host, cfg.Port)
}

func (c *Client) soapCall(service, path, action, bodyXML string, useWSSE bool) (*ParsedSOAP, int, string, error) {
	c.mu.RLock()
	cfg := c.cfg
	running := c.running
	c.mu.RUnlock()
	if !running {
		return nil, 0, "", errors.New(core.Tr("客户端未启动", "Client is not started"))
	}
	if path == "" {
		path = DeviceServicePath
	}
	wsseHdr := ""
	if useWSSE && cfg.UserName != "" {
		var err error
		wsseHdr, err = BuildUsernameTokenHeader(cfg.UserName, cfg.Password, time.Now())
		if err != nil {
			return nil, 0, "", err
		}
	}
	endpoint := c.baseURL() + path
	reqBody := BuildSOAPRequest(endpoint, action, wsseHdr, bodyXML, true)
	ct := fmt.Sprintf(`application/soap+xml; charset=utf-8; action="%s"`, action)

	c.ioMu.Lock()
	defer c.ioMu.Unlock()
	if c.conn == nil || c.br == nil {
		if err := c.dialLocked(); err != nil {
			return nil, 0, "", err
		}
	}
	timeout := time.Duration(cfg.RequestTimeoutMs) * time.Millisecond
	_ = c.conn.SetDeadline(time.Now().Add(timeout))
	defer c.conn.SetDeadline(time.Time{})

	hostHdr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(reqBody))
	if err != nil {
		return nil, 0, "", err
	}
	req.Host = hostHdr
	req.ContentLength = int64(len(reqBody))
	req.Header.Set("Content-Type", ct)
	req.Header.Set("Connection", "keep-alive")

	parsedReq, _ := ParseSOAPEnvelope(reqBody)
	shortAction := NormalizeAction("", action)
	c.totalTx.Add(1)
	c.logFrame(core.FrameLog{
		Direction: core.DirTX,
		Peer:      hostHdr,
		FC:        service + ":" + shortAction,
		Summary:   fmt.Sprintf("%s %s → %s (%d B)", service, shortAction, path, len(reqBody)),
		RawHex:    formatRawHex(reqBody, 256),
		Fields:    DescribeSOAPFields(service, "POST "+path+" HTTP/1.1", ct, 0, parsedReq),
	})

	if err := req.Write(c.conn); err != nil {
		c.totalErr.Add(1)
		_ = c.conn.Close()
		c.conn, c.br = nil, nil
		go c.markDisconnected(err)
		return nil, 0, "", err
	}
	resp, err := http.ReadResponse(c.br, req)
	if err != nil {
		c.totalErr.Add(1)
		_ = c.conn.Close()
		c.conn, c.br = nil, nil
		go c.markDisconnected(err)
		return nil, 0, "", err
	}
	respBytes, rerr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	_ = resp.Body.Close()
	if rerr != nil {
		c.totalErr.Add(1)
		_ = c.conn.Close()
		c.conn, c.br = nil, nil
		go c.markDisconnected(rerr)
		return nil, resp.StatusCode, "", rerr
	}
	if resp.Close {
		_ = c.conn.Close()
		c.conn, c.br = nil, nil
	}

	c.totalRx.Add(1)
	redacted := RedactSOAPXML(respBytes)
	c.mu.Lock()
	c.lastRawXML = redacted
	c.mu.Unlock()

	parsedResp, perr := ParseSOAPEnvelope(respBytes)
	isErr := resp.StatusCode >= 400 || (parsedResp != nil && parsedResp.Fault != nil) || perr != nil
	if isErr {
		c.totalErr.Add(1)
	}
	c.logFrame(core.FrameLog{
		Direction: core.DirRX,
		Peer:      hostHdr,
		FC:        service + ":" + shortAction,
		Summary:   fmt.Sprintf("%s %s ← %d (%d B)", service, shortAction, resp.StatusCode, len(respBytes)),
		RawHex:    formatRawHex(respBytes, 256),
		Fields:    DescribeSOAPFields(service, fmt.Sprintf("HTTP/1.1 %s", resp.Status), resp.Header.Get("Content-Type"), resp.StatusCode, parsedResp),
		IsError:   isErr,
	})
	if perr != nil {
		return nil, resp.StatusCode, redacted, fmt.Errorf(core.Tr("解析 SOAP 响应失败: %w", "Failed to parse SOAP response: %w"), perr)
	}
	if parsedResp.Fault != nil {
		return parsedResp, resp.StatusCode, redacted, fmt.Errorf("SOAP Fault [%s/%s]: %s", parsedResp.Fault.Code, parsedResp.Fault.Subcode, parsedResp.Fault.Reason)
	}
	return parsedResp, resp.StatusCode, redacted, nil
}

// ProbeDiscovery sends a WS-Discovery UDP Probe and stores discovered devices.
func (c *Client) ProbeDiscovery(targetHost string, targetPort, timeoutMs int, types string) ([]DiscoveredDevice, error) {
	c.mu.RLock()
	cfg := c.cfg
	c.mu.RUnlock()
	if targetHost == "" {
		targetHost = cfg.DiscoveryHost
	}
	if targetPort <= 0 {
		targetPort = cfg.DiscoveryPort
	}
	if timeoutMs <= 0 {
		timeoutMs = cfg.DiscoveryTimeoutMs
	}
	devs, err := ProbeDiscovery(DiscoveryProbeOptions{
		TargetHost: targetHost,
		TargetPort: targetPort,
		Types:      types,
		Timeout:    time.Duration(timeoutMs) * time.Millisecond,
	}, c.logFrame)
	if err != nil {
		c.pushHistory("WSD:ERR", err.Error(), true)
		return nil, err
	}
	c.mu.Lock()
	c.discovered = devs
	c.mu.Unlock()
	c.pushHistory("WSD:Probe", fmt.Sprintf(core.Tr("发现 %d 台设备", "Discovered %d devices"), len(devs)), false)
	c.emit()
	return devs, nil
}

// DiscoverConnect runs the full Profile S/T initialization chain:
// GetSystemDateAndTime -> GetDeviceInformation -> GetCapabilities -> GetProfiles -> GetStreamUri & GetSnapshotUri.
func (c *Client) DiscoverConnect() (map[string]any, error) {
	if _, err := c.GetSystemDateAndTime(); err != nil {
		return nil, err
	}
	if _, err := c.GetDeviceInformation(); err != nil {
		return nil, err
	}
	if _, err := c.GetCapabilities(); err != nil {
		return nil, err
	}
	profs, err := c.GetProfiles()
	if err != nil {
		return nil, err
	}
	tok := c.cfg.ProfileToken
	if len(profs) > 0 {
		tok = profs[0].Token
		c.mu.Lock()
		c.cfg.ProfileToken = tok
		c.mu.Unlock()
	}
	_, _ = c.GetStreamUri(tok)
	_, _ = c.GetSnapshotUri(tok)
	c.pushHistory("DISCOVER", fmt.Sprintf("%s (%d profiles)", c.deviceInfo.Model, len(profs)), false)
	c.emit()
	return c.SnapshotMap(), nil
}

func (c *Client) useWSSE() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg.UseWSSE
}

func (c *Client) GetSystemDateAndTime() (string, error) {
	p, _, _, err := c.soapCall("Device", DeviceServicePath, ActionGetSystemDateAndTime, `<tds:GetSystemDateAndTime/>`, false)
	if err != nil {
		return "", err
	}
	ts := ""
	if p.BodyNode != nil {
		if sdt := p.BodyNode.Child("SystemDateAndTime"); sdt != nil {
			ts = fmtDateTimeNode(sdt.Child("UTCDateTime"))
		}
	}
	c.mu.Lock()
	c.systemTime = ts
	c.mu.Unlock()
	c.emit()
	return ts, nil
}

func (c *Client) GetDeviceInformation() (DeviceInfoView, error) {
	p, _, _, err := c.soapCall("Device", DeviceServicePath, ActionGetDeviceInformation, `<tds:GetDeviceInformation/>`, c.useWSSE())
	if err != nil {
		return DeviceInfoView{}, err
	}
	info := DeviceInfoView{}
	if bn := p.BodyNode; bn != nil {
		info.Manufacturer = bn.ChildText("Manufacturer")
		info.Model = bn.ChildText("Model")
		info.FirmwareVersion = bn.ChildText("FirmwareVersion")
		info.SerialNumber = bn.ChildText("SerialNumber")
		info.HardwareID = bn.ChildText("HardwareId")
	}
	c.mu.Lock()
	c.deviceInfo = info
	c.mu.Unlock()
	c.emit()
	return info, nil
}

func (c *Client) GetCapabilities() (CapabilitiesView, error) {
	p, _, _, err := c.soapCall("Device", DeviceServicePath, ActionGetCapabilities, `<tds:GetCapabilities><tds:Category>All</tds:Category></tds:GetCapabilities>`, c.useWSSE())
	if err != nil {
		return CapabilitiesView{}, err
	}
	caps := CapabilitiesView{}
	if p.BodyNode != nil {
		if cn := p.BodyNode.Child("Capabilities"); cn != nil {
			if d := cn.Child("Device"); d != nil {
				caps.DeviceXAddr = d.ChildText("XAddr")
			}
			if m := cn.Child("Media"); m != nil {
				caps.MediaXAddr = m.ChildText("XAddr")
			}
			if z := cn.Child("PTZ"); z != nil {
				caps.PTZXAddr = z.ChildText("XAddr")
			}
			if e := cn.Child("Events"); e != nil {
				caps.EventsXAddr = e.ChildText("XAddr")
			}
		}
	}
	c.mu.Lock()
	c.capabilities = caps
	c.mu.Unlock()
	c.emit()
	return caps, nil
}

func (c *Client) GetServices() (string, error) {
	_, _, raw, err := c.soapCall("Device", DeviceServicePath, ActionGetServices, `<tds:GetServices><tds:IncludeCapability>false</tds:IncludeCapability></tds:GetServices>`, c.useWSSE())
	return raw, err
}

func (c *Client) GetNetworkInterfaces() (string, error) {
	_, _, raw, err := c.soapCall("Device", DeviceServicePath, ActionGetNetworkInterfaces, `<tds:GetNetworkInterfaces/>`, c.useWSSE())
	return raw, err
}

func (c *Client) SystemReboot() (string, error) {
	p, _, _, err := c.soapCall("Device", DeviceServicePath, ActionSystemReboot, `<tds:SystemReboot/>`, c.useWSSE())
	if err != nil {
		return "", err
	}
	msg := ""
	if p.BodyNode != nil {
		msg = p.BodyNode.ChildText("Message")
	}
	c.pushHistory("REBOOT", msg, false)
	c.emit()
	return msg, nil
}

func (c *Client) mediaPath() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.pathFromXAddr(c.capabilities.MediaXAddr, MediaServicePath)
}

func (c *Client) ptzPath() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.pathFromXAddr(c.capabilities.PTZXAddr, PTZServicePath)
}

func (c *Client) eventsPath() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.pathFromXAddr(c.capabilities.EventsXAddr, EventServicePath)
}

func (c *Client) GetProfiles() ([]ProfileView, error) {
	p, _, _, err := c.soapCall("Media", c.mediaPath(), ActionGetProfiles, `<trt:GetProfiles/>`, c.useWSSE())
	if err != nil {
		return nil, err
	}
	var out []ProfileView
	if p.BodyNode != nil {
		for _, pn := range p.BodyNode.ChildList("Profiles") {
			pv := ProfileView{Token: pn.Attr("token"), Name: pn.ChildText("Name")}
			if vec := pn.Child("VideoEncoderConfiguration"); vec != nil {
				pv.Encoding = vec.ChildText("Encoding")
				if r := vec.Child("Resolution"); r != nil {
					pv.Width, _ = strconv.Atoi(r.ChildText("Width"))
					pv.Height, _ = strconv.Atoi(r.ChildText("Height"))
				}
				if rc := vec.Child("RateControl"); rc != nil {
					pv.FPS, _ = strconv.Atoi(rc.ChildText("FrameRateLimit"))
					pv.BitrateKbps, _ = strconv.Atoi(rc.ChildText("BitrateLimit"))
				}
			}
			out = append(out, pv)
		}
	}
	c.mu.Lock()
	c.profiles = out
	c.mu.Unlock()
	c.emit()
	return out, nil
}

func (c *Client) GetVideoSources() (string, error) {
	_, _, raw, err := c.soapCall("Media", c.mediaPath(), ActionGetVideoSources, `<trt:GetVideoSources/>`, c.useWSSE())
	return raw, err
}

func (c *Client) GetVideoEncoderConfigurations() (string, error) {
	_, _, raw, err := c.soapCall("Media", c.mediaPath(), ActionGetVideoEncoderConfigurations, `<trt:GetVideoEncoderConfigurations/>`, c.useWSSE())
	return raw, err
}

func (c *Client) GetStreamUri(profileToken string) (string, error) {
	if profileToken == "" {
		profileToken = c.cfg.ProfileToken
	}
	body := fmt.Sprintf(
		`<trt:GetStreamUri><trt:StreamSetup><tt:Stream>RTP-Unicast</tt:Stream><tt:Transport><tt:Protocol>RTSP</tt:Protocol></tt:Transport></trt:StreamSetup><trt:ProfileToken>%s</trt:ProfileToken></trt:GetStreamUri>`,
		xmlEscape(profileToken),
	)
	p, _, _, err := c.soapCall("Media", c.mediaPath(), ActionGetStreamUri, body, c.useWSSE())
	if err != nil {
		return "", err
	}
	uri := ""
	if p.BodyNode != nil {
		if mu := p.BodyNode.Child("MediaUri"); mu != nil {
			uri = mu.ChildText("Uri")
		}
	}
	c.mu.Lock()
	c.lastStreamURI = uri
	for i := range c.profiles {
		if c.profiles[i].Token == profileToken {
			c.profiles[i].StreamURI = uri
		}
	}
	c.mu.Unlock()
	c.emit()
	return uri, nil
}

func (c *Client) GetSnapshotUri(profileToken string) (string, error) {
	if profileToken == "" {
		profileToken = c.cfg.ProfileToken
	}
	body := fmt.Sprintf(`<trt:GetSnapshotUri><trt:ProfileToken>%s</trt:ProfileToken></trt:GetSnapshotUri>`, xmlEscape(profileToken))
	p, _, _, err := c.soapCall("Media", c.mediaPath(), ActionGetSnapshotUri, body, c.useWSSE())
	if err != nil {
		return "", err
	}
	uri := ""
	if p.BodyNode != nil {
		if mu := p.BodyNode.Child("MediaUri"); mu != nil {
			uri = mu.ChildText("Uri")
		}
	}
	c.mu.Lock()
	c.lastSnapshotURI = uri
	for i := range c.profiles {
		if c.profiles[i].Token == profileToken {
			c.profiles[i].SnapshotURI = uri
		}
	}
	c.mu.Unlock()
	c.emit()
	return uri, nil
}

// FetchSnapshot retrieves the device PNG snapshot and returns a DataURL string (no raw []byte exposed).
func (c *Client) FetchSnapshot(profileToken string) (map[string]any, error) {
	if profileToken == "" {
		profileToken = c.cfg.ProfileToken
	}
	path := fmt.Sprintf("%s?profile=%s", SnapshotPath, url.QueryEscape(profileToken))
	c.mu.RLock()
	cfg := c.cfg
	running := c.running
	c.mu.RUnlock()
	if !running {
		return nil, errors.New(core.Tr("客户端未启动", "Client is not started"))
	}
	endpoint := c.baseURL() + path
	c.ioMu.Lock()
	defer c.ioMu.Unlock()
	if c.conn == nil || c.br == nil {
		if err := c.dialLocked(); err != nil {
			return nil, err
		}
	}
	_ = c.conn.SetDeadline(time.Now().Add(time.Duration(cfg.RequestTimeoutMs) * time.Millisecond))
	defer c.conn.SetDeadline(time.Time{})

	hostHdr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	req, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Host = hostHdr
	req.Header.Set("Connection", "keep-alive")
	c.totalTx.Add(1)
	c.logFrame(core.FrameLog{
		Direction: core.DirTX,
		Peer:      hostHdr,
		FC:        "Snapshot:GET",
		Summary:   fmt.Sprintf("GET %s → %s", path, hostHdr),
		Fields:    DescribeSnapshotFields("GET", path, 0, "", 0),
	})
	if err := req.Write(c.conn); err != nil {
		c.totalErr.Add(1)
		_ = c.conn.Close()
		c.conn, c.br = nil, nil
		go c.markDisconnected(err)
		return nil, err
	}
	resp, err := http.ReadResponse(c.br, req)
	if err != nil {
		c.totalErr.Add(1)
		_ = c.conn.Close()
		c.conn, c.br = nil, nil
		go c.markDisconnected(err)
		return nil, err
	}
	imgBytes, rerr := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	_ = resp.Body.Close()
	if rerr != nil {
		return nil, rerr
	}
	c.totalRx.Add(1)
	ct := resp.Header.Get("Content-Type")
	if ct == "" {
		ct = "image/png"
	}
	c.logFrame(core.FrameLog{
		Direction: core.DirRX,
		Peer:      hostHdr,
		FC:        "Snapshot:PNG",
		Summary:   fmt.Sprintf("Snapshot ← %d %s (%d B)", resp.StatusCode, ct, len(imgBytes)),
		RawHex:    formatRawHex(imgBytes[:minInt(24, len(imgBytes))], 24),
		Fields:    DescribeSnapshotFields("GET", path, resp.StatusCode, ct, len(imgBytes)),
		IsError:   resp.StatusCode >= 400,
	})
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("snapshot HTTP %d", resp.StatusCode)
	}
	dataURL := "data:" + ct + ";base64," + base64.StdEncoding.EncodeToString(imgBytes)
	c.mu.Lock()
	c.lastSnapshotURL = dataURL
	c.mu.Unlock()
	c.pushHistory("SNAPSHOT", fmt.Sprintf("%s (%d B)", profileToken, len(imgBytes)), false)
	c.emit()
	return map[string]any{
		"dataUrl":     dataURL,
		"contentType": ct,
		"size":        len(imgBytes),
		"uri":         endpoint,
	}, nil
}

func (c *Client) PTZGetStatus(profileToken string) (PTZStateView, error) {
	if profileToken == "" {
		profileToken = c.cfg.ProfileToken
	}
	body := fmt.Sprintf(`<tptz:GetStatus><tptz:ProfileToken>%s</tptz:ProfileToken></tptz:GetStatus>`, xmlEscape(profileToken))
	p, _, _, err := c.soapCall("PTZ", c.ptzPath(), ActionPTZGetStatus, body, c.useWSSE())
	if err != nil {
		return PTZStateView{}, err
	}
	st := PTZStateView{}
	if p.BodyNode != nil {
		if ps := p.BodyNode.Child("PTZStatus"); ps != nil {
			if pos := ps.Child("Position"); pos != nil {
				if pt := pos.Child("PanTilt"); pt != nil {
					st.Pan, _ = strconv.ParseFloat(pt.Attr("x"), 64)
					st.Tilt, _ = strconv.ParseFloat(pt.Attr("y"), 64)
				}
				if z := pos.Child("Zoom"); z != nil {
					st.Zoom, _ = strconv.ParseFloat(z.Attr("x"), 64)
				}
			}
			if ms := ps.Child("MoveStatus"); ms != nil {
				st.MoveStatus = ms.ChildText("PanTilt")
			}
			st.UtcTime = ps.ChildText("UtcTime")
		}
	}
	c.mu.Lock()
	c.ptz = st
	c.mu.Unlock()
	c.emit()
	return st, nil
}

func (c *Client) PTZContinuousMove(profileToken string, panVel, tiltVel, zoomVel float64, timeout string) error {
	if profileToken == "" {
		profileToken = c.cfg.ProfileToken
	}
	toXML := ""
	if strings.TrimSpace(timeout) != "" {
		toXML = fmt.Sprintf(`<tptz:Timeout>%s</tptz:Timeout>`, xmlEscape(timeout))
	}
	body := fmt.Sprintf(
		`<tptz:ContinuousMove><tptz:ProfileToken>%s</tptz:ProfileToken><tptz:Velocity><tt:PanTilt x="%.3f" y="%.3f"/><tt:Zoom x="%.3f"/></tptz:Velocity>%s</tptz:ContinuousMove>`,
		xmlEscape(profileToken), panVel, tiltVel, zoomVel, toXML,
	)
	_, _, _, err := c.soapCall("PTZ", c.ptzPath(), ActionPTZContinuousMove, body, c.useWSSE())
	return err
}

func (c *Client) PTZRelativeMove(profileToken string, dx, dy, dz float64) error {
	if profileToken == "" {
		profileToken = c.cfg.ProfileToken
	}
	body := fmt.Sprintf(
		`<tptz:RelativeMove><tptz:ProfileToken>%s</tptz:ProfileToken><tptz:Translation><tt:PanTilt x="%.3f" y="%.3f"/><tt:Zoom x="%.3f"/></tptz:Translation></tptz:RelativeMove>`,
		xmlEscape(profileToken), dx, dy, dz,
	)
	_, _, _, err := c.soapCall("PTZ", c.ptzPath(), ActionPTZRelativeMove, body, c.useWSSE())
	if err == nil {
		_, _ = c.PTZGetStatus(profileToken)
	}
	return err
}

func (c *Client) PTZStop(profileToken string) error {
	if profileToken == "" {
		profileToken = c.cfg.ProfileToken
	}
	body := fmt.Sprintf(`<tptz:Stop><tptz:ProfileToken>%s</tptz:ProfileToken><tptz:PanTilt>true</tptz:PanTilt><tptz:Zoom>true</tptz:Zoom></tptz:Stop>`, xmlEscape(profileToken))
	_, _, _, err := c.soapCall("PTZ", c.ptzPath(), ActionPTZStop, body, c.useWSSE())
	if err == nil {
		_, _ = c.PTZGetStatus(profileToken)
	}
	return err
}

func (c *Client) PTZGetPresets(profileToken string) ([]PresetView, error) {
	if profileToken == "" {
		profileToken = c.cfg.ProfileToken
	}
	body := fmt.Sprintf(`<tptz:GetPresets><tptz:ProfileToken>%s</tptz:ProfileToken></tptz:GetPresets>`, xmlEscape(profileToken))
	p, _, _, err := c.soapCall("PTZ", c.ptzPath(), ActionPTZGetPresets, body, c.useWSSE())
	if err != nil {
		return nil, err
	}
	var out []PresetView
	if p.BodyNode != nil {
		for _, pn := range p.BodyNode.ChildList("Preset") {
			pv := PresetView{Token: pn.Attr("token"), Name: pn.ChildText("Name")}
			if pos := pn.Child("PTZPosition"); pos != nil {
				if pt := pos.Child("PanTilt"); pt != nil {
					pv.Pan, _ = strconv.ParseFloat(pt.Attr("x"), 64)
					pv.Tilt, _ = strconv.ParseFloat(pt.Attr("y"), 64)
				}
				if z := pos.Child("Zoom"); z != nil {
					pv.Zoom, _ = strconv.ParseFloat(z.Attr("x"), 64)
				}
			}
			out = append(out, pv)
		}
	}
	c.mu.Lock()
	c.presets = out
	c.mu.Unlock()
	c.emit()
	return out, nil
}

func (c *Client) PTZSetPreset(profileToken, name, presetToken string) (string, error) {
	if profileToken == "" {
		profileToken = c.cfg.ProfileToken
	}
	opt := ""
	if name != "" {
		opt += fmt.Sprintf(`<tptz:PresetName>%s</tptz:PresetName>`, xmlEscape(name))
	}
	if presetToken != "" {
		opt += fmt.Sprintf(`<tptz:PresetToken>%s</tptz:PresetToken>`, xmlEscape(presetToken))
	}
	body := fmt.Sprintf(`<tptz:SetPreset><tptz:ProfileToken>%s</tptz:ProfileToken>%s</tptz:SetPreset>`, xmlEscape(profileToken), opt)
	p, _, _, err := c.soapCall("PTZ", c.ptzPath(), ActionPTZSetPreset, body, c.useWSSE())
	if err != nil {
		return "", err
	}
	tok := ""
	if p.BodyNode != nil {
		tok = p.BodyNode.ChildText("PresetToken")
	}
	_, _ = c.PTZGetPresets(profileToken)
	return tok, nil
}

func (c *Client) PTZGotoPreset(profileToken, presetToken string) error {
	if profileToken == "" {
		profileToken = c.cfg.ProfileToken
	}
	body := fmt.Sprintf(`<tptz:GotoPreset><tptz:ProfileToken>%s</tptz:ProfileToken><tptz:PresetToken>%s</tptz:PresetToken></tptz:GotoPreset>`, xmlEscape(profileToken), xmlEscape(presetToken))
	_, _, _, err := c.soapCall("PTZ", c.ptzPath(), ActionPTZGotoPreset, body, c.useWSSE())
	if err == nil {
		_, _ = c.PTZGetStatus(profileToken)
	}
	return err
}

func (c *Client) GetEventProperties() (string, error) {
	_, _, raw, err := c.soapCall("Events", c.eventsPath(), ActionGetEventProperties, `<tev:GetEventProperties/>`, c.useWSSE())
	return raw, err
}

func (c *Client) CreatePullPointSubscription() (string, error) {
	p, _, _, err := c.soapCall("Events", c.eventsPath(), ActionCreatePullPointSubscription, `<tev:CreatePullPointSubscription><tev:InitialTerminationTime>PT60S</tev:InitialTerminationTime></tev:CreatePullPointSubscription>`, c.useWSSE())
	if err != nil {
		return "", err
	}
	ref := ""
	if p.BodyNode != nil {
		if sr := p.BodyNode.Child("SubscriptionReference"); sr != nil {
			ref = sr.ChildText("Address")
		}
	}
	c.mu.Lock()
	c.subscriptionRef = ref
	c.mu.Unlock()
	c.pushHistory("SUBSCRIBE", ref, false)
	c.emit()
	return ref, nil
}

func (c *Client) PullMessages(timeout string, limit int) ([]EventItem, error) {
	if strings.TrimSpace(timeout) == "" {
		timeout = "PT1S"
	}
	if limit <= 0 {
		limit = 10
	}
	c.mu.RLock()
	subRef := c.subscriptionRef
	c.mu.RUnlock()
	path := c.pathFromXAddr(subRef, c.eventsPath())
	body := fmt.Sprintf(`<tev:PullMessages><tev:Timeout>%s</tev:Timeout><tev:MessageLimit>%d</tev:MessageLimit></tev:PullMessages>`, xmlEscape(timeout), limit)
	p, _, _, err := c.soapCall("Events", path, ActionPullMessages, body, c.useWSSE())
	if err != nil {
		return nil, err
	}
	var out []EventItem
	if p.BodyNode != nil {
		for i, nm := range p.BodyNode.ChildList("NotificationMessage") {
			ev := EventItem{
				ID:    fmt.Sprintf("rx-%d-%d", time.Now().UnixMilli(), i),
				Topic: nm.ChildText("Topic"),
			}
			if m := nm.Child("Message"); m != nil {
				if inner := m.Child("Message"); inner != nil {
					ev.UtcTime = inner.Attr("UtcTime")
					if src := inner.Child("Source"); src != nil {
						if si := src.Child("SimpleItem"); si != nil {
							ev.Source = si.Attr("Value")
						}
					}
					if dat := inner.Child("Data"); dat != nil {
						if si := dat.Child("SimpleItem"); si != nil {
							ev.State = strings.EqualFold(si.Attr("Value"), "true")
							ev.Detail = fmt.Sprintf("%s=%s", si.Attr("Name"), si.Attr("Value"))
						}
					}
				}
			}
			out = append(out, ev)
		}
	}
	if len(out) > 0 {
		c.mu.Lock()
		c.events = append(out, c.events...)
		if len(c.events) > 100 {
			c.events = c.events[:100]
		}
		c.mu.Unlock()
		c.pushHistory("EVENTS", fmt.Sprintf(core.Tr("拉取到 %d 条事件", "Pulled %d events"), len(out)), false)
		c.emit()
	}
	return out, nil
}

// SendRawSOAP sends a custom SOAP 1.2 request body to any ONVIF service endpoint.
func (c *Client) SendRawSOAP(servicePath, action, bodyXML string, useWSSE bool) (map[string]any, error) {
	if strings.TrimSpace(servicePath) == "" {
		servicePath = DeviceServicePath
	}
	_, statusCode, redacted, err := c.soapCall("Raw", servicePath, action, bodyXML, useWSSE)
	res := map[string]any{
		"statusCode": statusCode,
		"response":   redacted,
	}
	if err != nil {
		return res, err
	}
	return res, nil
}

// SnapshotMap returns a JSON-safe client snapshot for UI rendering and polling.
func (c *Client) SnapshotMap() map[string]any {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return map[string]any{
		"config": c.cfg,
		"status": map[string]any{
			"state":          c.state,
			"connected":      c.conn != nil,
			"peer":           c.peer,
			"lastError":      c.lastError,
			"systemTime":     c.systemTime,
			"totalTx":        c.totalTx.Load(),
			"totalRx":        c.totalRx.Load(),
			"totalErr":       c.totalErr.Load(),
			"reconnectCount": c.reconnectCount.Load(),
		},
		"deviceInfo":      c.deviceInfo,
		"capabilities":    c.capabilities,
		"profiles":        append([]ProfileView(nil), c.profiles...),
		"presets":         append([]PresetView(nil), c.presets...),
		"ptz":             c.ptz,
		"lastStreamUri":   c.lastStreamURI,
		"lastSnapshotUri": c.lastSnapshotURI,
		"lastSnapshotUrl": c.lastSnapshotURL,
		"subscriptionRef": c.subscriptionRef,
		"events":          append([]EventItem(nil), c.events...),
		"discovered":      append([]DiscoveredDevice(nil), c.discovered...),
		"lastRawXml":      c.lastRawXML,
		"history":         append([]ActionRecord(nil), c.history...),
	}
}
