package onvif

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"protosim/core"
)

// DiscoveryMsg represents a parsed WS-Discovery SOAP message over UDP 3702.
type DiscoveryMsg struct {
	Kind            string // "Probe" | "ProbeMatches" | "Hello" | "Bye" | "Unknown"
	Action          string
	MessageID       string
	RelatesTo       string
	To              string
	EndpointUUID    string
	Types           string
	Scopes          string
	XAddrs          string
	MetadataVersion string
	Matches         []DiscoveredDevice
}

// ParseDiscoveryMessage parses a WS-Discovery UDP XML datagram.
func ParseDiscoveryMessage(raw []byte) (*DiscoveryMsg, error) {
	p, err := ParseSOAPEnvelope(raw)
	if err != nil {
		return nil, err
	}
	msg := &DiscoveryMsg{
		Action:    p.HeaderAction,
		MessageID: p.MessageID,
		RelatesTo: p.RelatesTo,
		To:        p.To,
		Kind:      "Unknown",
	}
	if p.BodyNode == nil {
		return msg, nil
	}
	switch p.BodyNode.Local {
	case "Probe":
		msg.Kind = "Probe"
		msg.Types = p.BodyNode.ChildText("Types")
		msg.Scopes = p.BodyNode.ChildText("Scopes")
	case "ProbeMatches":
		msg.Kind = "ProbeMatches"
		for _, pm := range p.BodyNode.ChildList("ProbeMatch") {
			dev := DiscoveredDevice{
				Types:           pm.ChildText("Types"),
				Scopes:          pm.ChildText("Scopes"),
				XAddrs:          pm.ChildText("XAddrs"),
				MetadataVersion: pm.ChildText("MetadataVersion"),
				DiscoveredAt:    time.Now().Format("15:04:05"),
			}
			if epr := pm.Child("EndpointReference"); epr != nil {
				dev.UUID = epr.ChildText("Address")
			}
			parseFirstXAddr(&dev)
			msg.Matches = append(msg.Matches, dev)
		}
		if len(msg.Matches) > 0 {
			msg.EndpointUUID = msg.Matches[0].UUID
			msg.Types = msg.Matches[0].Types
			msg.Scopes = msg.Matches[0].Scopes
			msg.XAddrs = msg.Matches[0].XAddrs
			msg.MetadataVersion = msg.Matches[0].MetadataVersion
		}
	case "Hello":
		msg.Kind = "Hello"
		if epr := p.BodyNode.Child("EndpointReference"); epr != nil {
			msg.EndpointUUID = epr.ChildText("Address")
		}
		msg.Types = p.BodyNode.ChildText("Types")
		msg.Scopes = p.BodyNode.ChildText("Scopes")
		msg.XAddrs = p.BodyNode.ChildText("XAddrs")
		msg.MetadataVersion = p.BodyNode.ChildText("MetadataVersion")
	case "Bye":
		msg.Kind = "Bye"
		if epr := p.BodyNode.Child("EndpointReference"); epr != nil {
			msg.EndpointUUID = epr.ChildText("Address")
		}
	}
	return msg, nil
}

func parseFirstXAddr(dev *DiscoveredDevice) {
	fields := strings.Fields(dev.XAddrs)
	if len(fields) == 0 {
		return
	}
	u, err := url.Parse(fields[0])
	if err != nil {
		return
	}
	dev.Scheme = u.Scheme
	dev.Host = u.Hostname()
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err == nil {
			dev.Port = n
		}
	} else if strings.EqualFold(u.Scheme, "https") {
		dev.Port = 443
	} else {
		dev.Port = 80
	}
}

func buildDiscoveryEnvelope(headerXML, bodyXML string) []byte {
	return []byte(fmt.Sprintf(
		`<?xml version="1.0" encoding="UTF-8"?>`+
			`<s:Envelope xmlns:s="%s" xmlns:wsa="%s" xmlns:wsd="%s" xmlns:dn="%s" xmlns:tds="%s">`+
			`<s:Header>%s</s:Header><s:Body>%s</s:Body></s:Envelope>`,
		NSSOAP12, NSWSA, NSWSD, NSDN, NSTDS, headerXML, bodyXML,
	))
}

// BuildProbeMessage builds a WS-Discovery Probe XML message for NetworkVideoTransmitter.
func BuildProbeMessage(msgID, types string) []byte {
	if msgID == "" {
		msgID = randomDeviceUUID()
	}
	if strings.TrimSpace(types) == "" {
		types = "dn:NetworkVideoTransmitter"
	}
	hdr := fmt.Sprintf(
		`<wsa:MessageID>%s</wsa:MessageID><wsa:To>%s</wsa:To><wsa:Action>%s</wsa:Action>`,
		xmlEscape(msgID), WSDToAddr, ActionWSDProbe,
	)
	body := fmt.Sprintf(`<wsd:Probe><wsd:Types>%s</wsd:Types></wsd:Probe>`, xmlEscape(types))
	return buildDiscoveryEnvelope(hdr, body)
}

// BuildProbeMatchesMessage builds a WS-Discovery ProbeMatches reply.
func BuildProbeMatchesMessage(relatesTo, uuid, types, scopes, xaddrs string, instanceID uint32, msgNum uint32) []byte {
	hdr := fmt.Sprintf(
		`<wsa:MessageID>%s</wsa:MessageID><wsa:RelatesTo>%s</wsa:RelatesTo><wsa:To>%s</wsa:To><wsa:Action>%s</wsa:Action>`+
			`<wsd:AppSequence InstanceId="%d" MessageNumber="%d"/>`,
		xmlEscape(randomDeviceUUID()), xmlEscape(relatesTo), WSAReplyAnon, ActionWSDProbeMatches, instanceID, msgNum,
	)
	body := fmt.Sprintf(
		`<wsd:ProbeMatches><wsd:ProbeMatch>`+
			`<wsa:EndpointReference><wsa:Address>%s</wsa:Address></wsa:EndpointReference>`+
			`<wsd:Types>%s</wsd:Types><wsd:Scopes>%s</wsd:Scopes><wsd:XAddrs>%s</wsd:XAddrs>`+
			`<wsd:MetadataVersion>1</wsd:MetadataVersion>`+
			`</wsd:ProbeMatch></wsd:ProbeMatches>`,
		xmlEscape(uuid), xmlEscape(types), xmlEscape(scopes), xmlEscape(xaddrs),
	)
	return buildDiscoveryEnvelope(hdr, body)
}

// BuildHelloMessage builds a WS-Discovery Hello multicast announcement.
func BuildHelloMessage(uuid, types, scopes, xaddrs string, instanceID, msgNum uint32) []byte {
	hdr := fmt.Sprintf(
		`<wsa:MessageID>%s</wsa:MessageID><wsa:To>%s</wsa:To><wsa:Action>%s</wsa:Action>`+
			`<wsd:AppSequence InstanceId="%d" MessageNumber="%d"/>`,
		xmlEscape(randomDeviceUUID()), WSDToAddr, ActionWSDHello, instanceID, msgNum,
	)
	body := fmt.Sprintf(
		`<wsd:Hello>`+
			`<wsa:EndpointReference><wsa:Address>%s</wsa:Address></wsa:EndpointReference>`+
			`<wsd:Types>%s</wsd:Types><wsd:Scopes>%s</wsd:Scopes><wsd:XAddrs>%s</wsd:XAddrs>`+
			`<wsd:MetadataVersion>1</wsd:MetadataVersion>`+
			`</wsd:Hello>`,
		xmlEscape(uuid), xmlEscape(types), xmlEscape(scopes), xmlEscape(xaddrs),
	)
	return buildDiscoveryEnvelope(hdr, body)
}

// BuildByeMessage builds a WS-Discovery Bye multicast departure announcement.
func BuildByeMessage(uuid string, instanceID, msgNum uint32) []byte {
	hdr := fmt.Sprintf(
		`<wsa:MessageID>%s</wsa:MessageID><wsa:To>%s</wsa:To><wsa:Action>%s</wsa:Action>`+
			`<wsd:AppSequence InstanceId="%d" MessageNumber="%d"/>`,
		xmlEscape(randomDeviceUUID()), WSDToAddr, ActionWSDBye, instanceID, msgNum,
	)
	body := fmt.Sprintf(
		`<wsd:Bye><wsa:EndpointReference><wsa:Address>%s</wsa:Address></wsa:EndpointReference></wsd:Bye>`,
		xmlEscape(uuid),
	)
	return buildDiscoveryEnvelope(hdr, body)
}

// DiscoveryProbeOptions configures one client-side WS-Discovery Probe sweep.
type DiscoveryProbeOptions struct {
	TargetHost string
	TargetPort int
	Types      string
	Timeout    time.Duration
}

// ProbeDiscovery sends a WS-Discovery Probe over UDP and gathers unique ProbeMatches replies.
func ProbeDiscovery(opts DiscoveryProbeOptions, logFn func(core.FrameLog)) ([]DiscoveredDevice, error) {
	host := strings.TrimSpace(opts.TargetHost)
	if host == "" {
		host = "239.255.255.250"
	}
	port := opts.TargetPort
	if port <= 0 {
		port = DefaultDiscoveryPort
	}
	timeout := opts.Timeout
	if timeout < 200*time.Millisecond {
		timeout = 1200 * time.Millisecond
	}
	targetAddr, err := net.ResolveUDPAddr("udp4", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return nil, fmt.Errorf(core.Tr("解析 WS-Discovery 目标地址失败: %w", "Failed to resolve WS-Discovery target: %w"), err)
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return nil, fmt.Errorf(core.Tr("创建 WS-Discovery UDP 套接字失败: %w", "Failed to open WS-Discovery UDP socket: %w"), err)
	}
	defer conn.Close()

	msgID := randomDeviceUUID()
	raw := BuildProbeMessage(msgID, opts.Types)
	if _, err := conn.WriteToUDP(raw, targetAddr); err != nil {
		return nil, fmt.Errorf(core.Tr("发送 WS-Discovery Probe 失败: %w", "Failed to send WS-Discovery Probe: %w"), err)
	}
	if logFn != nil {
		parsed, _ := ParseDiscoveryMessage(raw)
		logFn(core.FrameLog{
			Direction: core.DirTX,
			Peer:      targetAddr.String(),
			FC:        "WSD:Probe",
			Summary:   fmt.Sprintf("WS-Discovery Probe → %s (%s)", targetAddr.String(), opts.Types),
			RawHex:    formatRawHex(raw, 256),
			Fields:    DescribeDiscoveryFields(parsed),
		})
	}

	deadline := time.Now().Add(timeout)
	_ = conn.SetReadDeadline(deadline)
	buf := make([]byte, 8192)
	seen := map[string]bool{}
	var results []DiscoveredDevice
	for {
		n, raddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				break
			}
			break
		}
		pkt := append([]byte(nil), buf[:n]...)
		dm, perr := ParseDiscoveryMessage(pkt)
		if perr != nil {
			continue
		}
		if logFn != nil {
			logFn(core.FrameLog{
				Direction: core.DirRX,
				Peer:      raddr.String(),
				FC:        "WSD:" + dm.Kind,
				Summary:   fmt.Sprintf("WS-Discovery %s ← %s (%s)", dm.Kind, raddr.String(), dm.XAddrs),
				RawHex:    formatRawHex(pkt, 256),
				Fields:    DescribeDiscoveryFields(dm),
			})
		}
		if dm.Kind == "ProbeMatches" {
			for _, dev := range dm.Matches {
				key := dev.UUID + "|" + dev.XAddrs
				if !seen[key] {
					seen[key] = true
					dev.RemoteAddr = raddr.String()
					results = append(results, dev)
				}
			}
		}
	}
	return results, nil
}

func discoveryTypesMatch(reqTypes, devTypes string) bool {
	req := strings.TrimSpace(reqTypes)
	if req == "" {
		return true
	}
	for _, tok := range strings.Fields(req) {
		low := strings.ToLower(tok)
		if low == "dn:networkvideotransmitter" || low == "tds:device" || strings.Contains(strings.ToLower(devTypes), low) {
			return true
		}
	}
	return false
}

type discoveryResponder struct {
	mu          sync.Mutex
	conn        *net.UDPConn
	mcastAddr   *net.UDPAddr
	useMulticst bool
	addr        string
	stopCh      chan struct{}
	instanceID  uint32
	msgNum      uint32
}

func (d *discoveryResponder) start(cfg ServerConfig, xaddrFn func(localIP string) string, logFn func(core.FrameLog), wg *sync.WaitGroup) error {
	bindIP := net.IPv4zero
	if !cfg.DiscoveryMulticast {
		if ip := net.ParseIP(cfg.Host); ip != nil && ip.To4() != nil {
			bindIP = ip.To4()
		} else if cfg.Host == "127.0.0.1" {
			bindIP = net.ParseIP("127.0.0.1")
		}
	}
	laddr := &net.UDPAddr{IP: bindIP, Port: cfg.DiscoveryPort}
	maddr, _ := net.ResolveUDPAddr("udp4", MulticastAddr)
	var conn *net.UDPConn
	var err error
	joined := false
	if cfg.DiscoveryMulticast {
		conn, err = net.ListenMulticastUDP("udp4", nil, maddr)
		if err == nil {
			joined = true
		}
	}
	if conn == nil {
		conn, err = net.ListenUDP("udp4", laddr)
		if err != nil {
			return fmt.Errorf(core.Tr("启动 WS-Discovery UDP 监听失败 (%s): %w", "Failed to start WS-Discovery UDP listener (%s): %w"), laddr.String(), err)
		}
	}
	d.mu.Lock()
	d.conn = conn
	d.mcastAddr = maddr
	d.useMulticst = joined
	d.addr = conn.LocalAddr().String()
	d.stopCh = make(chan struct{})
	d.instanceID = uint32(time.Now().Unix())
	d.msgNum = 1
	d.mu.Unlock()

	if logFn != nil {
		mode := "unicast"
		if joined {
			mode = "multicast " + MulticastAddr
		}
		logFn(core.FrameLog{
			Direction: core.DirSYS,
			Peer:      d.addr,
			FC:        "WSD:START",
			Summary:   fmt.Sprintf(core.Tr("WS-Discovery 已监听 %s (%s)", "WS-Discovery listening on %s (%s)"), d.addr, mode),
		})
	}

	// Best-effort Hello multicast announcement when joined.
	if joined {
		d.sendMulticast(BuildHelloMessage(cfg.DeviceUUID, "dn:NetworkVideoTransmitter tds:Device", defaultScopes(cfg), xaddrFn(""), d.instanceID, d.nextMsgNum()), "WSD:Hello", logFn)
	}

	wg.Add(1)
	go d.loop(cfg, xaddrFn, logFn, wg)
	return nil
}

func (d *discoveryResponder) nextMsgNum() uint32 {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.msgNum++
	return d.msgNum
}

func (d *discoveryResponder) sendMulticast(raw []byte, fc string, logFn func(core.FrameLog)) {
	d.mu.Lock()
	conn := d.conn
	maddr := d.mcastAddr
	d.mu.Unlock()
	if conn == nil || maddr == nil {
		return
	}
	if _, err := conn.WriteToUDP(raw, maddr); err == nil && logFn != nil {
		dm, _ := ParseDiscoveryMessage(raw)
		logFn(core.FrameLog{
			Direction: core.DirTX,
			Peer:      maddr.String(),
			FC:        fc,
			Summary:   fmt.Sprintf("%s → %s", fc, maddr.String()),
			RawHex:    formatRawHex(raw, 256),
			Fields:    DescribeDiscoveryFields(dm),
		})
	}
}

func (d *discoveryResponder) listenAddr() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.addr
}

func (d *discoveryResponder) stop(cfg ServerConfig, logFn func(core.FrameLog)) {
	d.mu.Lock()
	conn := d.conn
	stopCh := d.stopCh
	joined := d.useMulticst
	instID := d.instanceID
	d.msgNum++
	num := d.msgNum
	d.conn = nil
	d.stopCh = nil
	d.addr = ""
	d.mu.Unlock()
	if stopCh != nil {
		close(stopCh)
	}
	if conn != nil {
		if joined {
			raw := BuildByeMessage(cfg.DeviceUUID, instID, num)
			if maddr, err := net.ResolveUDPAddr("udp4", MulticastAddr); err == nil {
				if _, werr := conn.WriteToUDP(raw, maddr); werr == nil && logFn != nil {
					dm, _ := ParseDiscoveryMessage(raw)
					logFn(core.FrameLog{
						Direction: core.DirTX,
						Peer:      maddr.String(),
						FC:        "WSD:Bye",
						Summary:   fmt.Sprintf("WSD:Bye → %s", maddr.String()),
						RawHex:    formatRawHex(raw, 256),
						Fields:    DescribeDiscoveryFields(dm),
					})
				}
			}
		}
		_ = conn.Close()
	}
}

func defaultScopes(cfg ServerConfig) string {
	return strings.Join([]string{
		"onvif://www.onvif.org/type/Network_Video_Transmitter",
		"onvif://www.onvif.org/Profile/Streaming",
		"onvif://www.onvif.org/Profile/T",
		"onvif://www.onvif.org/name/" + url.PathEscape(cfg.DeviceName),
		"onvif://www.onvif.org/location/" + url.PathEscape(cfg.DeviceLocation),
		"onvif://www.onvif.org/hardware/" + url.PathEscape(cfg.HardwareID),
	}, " ")
}

func (d *discoveryResponder) loop(cfg ServerConfig, xaddrFn func(localIP string) string, logFn func(core.FrameLog), wg *sync.WaitGroup) {
	defer wg.Done()
	buf := make([]byte, 8192)
	for {
		d.mu.Lock()
		conn := d.conn
		stopCh := d.stopCh
		d.mu.Unlock()
		if conn == nil || stopCh == nil {
			return
		}
		n, raddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				return
			}
		}
		pkt := append([]byte(nil), buf[:n]...)
		dm, perr := ParseDiscoveryMessage(pkt)
		if perr != nil {
			continue
		}
		if logFn != nil {
			logFn(core.FrameLog{
				Direction: core.DirRX,
				Peer:      raddr.String(),
				FC:        "WSD:" + dm.Kind,
				Summary:   fmt.Sprintf("WS-Discovery %s ← %s", dm.Kind, raddr.String()),
				RawHex:    formatRawHex(pkt, 256),
				Fields:    DescribeDiscoveryFields(dm),
			})
		}
		if dm.Kind == "Probe" && discoveryTypesMatch(dm.Types, "dn:NetworkVideoTransmitter tds:Device") {
			xaddr := xaddrFn(raddr.IP.String())
			reply := BuildProbeMatchesMessage(dm.MessageID, cfg.DeviceUUID, "dn:NetworkVideoTransmitter tds:Device", defaultScopes(cfg), xaddr, d.instanceID, d.nextMsgNum())
			if _, werr := conn.WriteToUDP(reply, raddr); werr == nil && logFn != nil {
				rm, _ := ParseDiscoveryMessage(reply)
				logFn(core.FrameLog{
					Direction: core.DirTX,
					Peer:      raddr.String(),
					FC:        "WSD:ProbeMatches",
					Summary:   fmt.Sprintf("WS-Discovery ProbeMatches → %s (%s)", raddr.String(), xaddr),
					RawHex:    formatRawHex(reply, 256),
					Fields:    DescribeDiscoveryFields(rm),
				})
			}
		}
	}
}
