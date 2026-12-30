package amqp

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	ProtocolID           = "amqp"
	DefaultPort          = 5672
	ServerConfigFileName = "amqp-server.json"

	FrameMethod    byte = 1
	FrameHeader    byte = 2
	FrameBody      byte = 3
	FrameHeartbeat byte = 8
	FrameEnd       byte = 0xCE
)

func init() { core.Register(&factory{}) }

var ProtoHeader = []byte{'A', 'M', 'Q', 'P', 0x00, 0x00, 0x09, 0x01}

func writeFrame(w io.Writer, ftype byte, ch uint16, payload []byte) error {
	buf := make([]byte, 7+len(payload)+1)
	buf[0] = ftype
	binary.BigEndian.PutUint16(buf[1:3], ch)
	binary.BigEndian.PutUint32(buf[3:7], uint32(len(payload)))
	copy(buf[7:], payload)
	buf[len(buf)-1] = FrameEnd
	_, err := w.Write(buf)
	return err
}

func readFrame(r io.Reader) (ftype byte, ch uint16, payload []byte, err error) {
	var hdr [7]byte
	if _, err = io.ReadFull(r, hdr[:]); err != nil {
		return 0, 0, nil, err
	}
	ftype = hdr[0]
	ch = binary.BigEndian.Uint16(hdr[1:3])
	sz := binary.BigEndian.Uint32(hdr[3:7])
	if sz > 16*1024*1024 {
		return 0, 0, nil, fmt.Errorf(core.Tr("AMQP 帧过大: %d", "AMQP frame too large: %d"), sz)
	}
	payload = make([]byte, sz)
	if sz > 0 {
		if _, err = io.ReadFull(r, payload); err != nil {
			return 0, 0, nil, err
		}
	}
	var end [1]byte
	if _, err = io.ReadFull(r, end[:]); err != nil {
		return 0, 0, nil, err
	}
	if end[0] != FrameEnd {
		return 0, 0, nil, fmt.Errorf(core.Tr("无效 AMQP frame-end: 0x%02X", "Invalid AMQP frame-end: 0x%02X"), end[0])
	}
	return ftype, ch, payload, nil
}

func putShortStr(dst []byte, s string) []byte { return append(append(dst, byte(len(s))), s...) }
func putLongStr(dst []byte, s string) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(len(s)))
	return append(append(dst, b[:]...), s...)
}
func putMethod(classID, methodID uint16, args []byte) []byte {
	out := make([]byte, 4+len(args))
	binary.BigEndian.PutUint16(out[0:2], classID)
	binary.BigEndian.PutUint16(out[2:4], methodID)
	copy(out[4:], args)
	return out
}
func getShortStr(b []byte, pos int) (string, int) {
	if pos >= len(b) {
		return "", pos
	}
	ln := int(b[pos])
	if pos+1+ln > len(b) {
		return "", len(b)
	}
	return string(b[pos+1 : pos+1+ln]), pos + 1 + ln
}

func buildContentFrames(w io.Writer, ch uint16, body []byte) error {
	hdr := make([]byte, 14)
	binary.BigEndian.PutUint16(hdr[0:2], 60) // class Basic
	binary.BigEndian.PutUint64(hdr[4:12], uint64(len(body)))
	if err := writeFrame(w, FrameHeader, ch, hdr); err != nil {
		return err
	}
	return writeFrame(w, FrameBody, ch, body)
}

type ServerConfig struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"username"`
	Password string `json:"password"`
}
type ServerFileConfig struct {
	Version int          `json:"version"`
	Server  ServerConfig `json:"server"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{Host: "0.0.0.0", Port: DefaultPort, Username: "guest", Password: "guest"}
}

type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Username            string `json:"username"`
	Password            string `json:"password"`
	VHost               string `json:"vhost"`
	Exchange            string `json:"exchange"`
	Queue               string `json:"queue"`
	Routing             string `json:"routingKey"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{Host: "127.0.0.1", Port: DefaultPort, Username: "guest", Password: "guest", VHost: "/", Exchange: "industrial", Queue: "telemetry", Routing: "plc.data", AutoReconnect: true, ReconnectIntervalMs: 3000}
}

type MsgLog struct {
	Time     string `json:"time"`
	Exchange string `json:"exchange"`
	Routing  string `json:"routingKey"`
	Queue    string `json:"queue"`
	Body     string `json:"body"`
}

type binding struct{ exchange, routing, queue string }
type consumer struct {
	conn net.Conn
	mu   sync.Mutex
	ch   uint16
	tag  string
}

type Server struct {
	host       core.Host
	mu         sync.RWMutex
	cfg        ServerConfig
	exchanges  map[string]string
	queues     map[string][]string
	bindings   []binding
	consumers  map[string][]*consumer
	messages   []MsgLog
	unacked    map[uint64]unackedMsg
	delivSeq   atomic.Uint64
	ln         net.Listener
	tlsLn      net.Listener
	conns      map[net.Conn]bool
	listenAddr string
	stopCh     chan struct{}
	wg         sync.WaitGroup
}

func NewServer(host core.Host) *Server {
	return &Server{
		host: host, cfg: DefaultServerConfig(),
		exchanges: map[string]string{"": "direct"},
		queues:    make(map[string][]string),
		consumers: make(map[string][]*consumer),
		unacked:   make(map[uint64]unackedMsg),
		conns:     make(map[net.Conn]bool),
	}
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
	s.cfg = cfg
}
func (s *Server) GetConfig() ServerConfig { s.mu.RLock(); defer s.mu.RUnlock(); return s.cfg }
func (s *Server) ListenAddr() string      { s.mu.RLock(); defer s.mu.RUnlock(); return s.listenAddr }
func (s *Server) Snapshot() map[string]any {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return map[string]any{
		"config":     s.cfg,
		"listenAddr": s.listenAddr,
		"exchanges":  len(s.exchanges),
		"queues":     len(s.queues),
		"messages":   s.messages,
	}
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
	s.log(core.DirSYS, "", "START", fmt.Sprintf(core.Tr("AMQP 0-9-1 Broker 已监听 TCP %s", "AMQP 0-9-1 broker listening on TCP %s"), s.listenAddr))
	s.wg.Add(1)
	go s.acceptLoop(ln, ch)
	return nil
}

func (s *Server) Stop() error {
	s.mu.Lock()
	ln := s.ln
	tln := s.tlsLn
	ch := s.stopCh
	s.ln = nil
	s.tlsLn = nil
	s.stopCh = nil
	s.listenAddr = ""
	active := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		active = append(active, c)
	}
	s.conns = make(map[net.Conn]bool)
	s.consumers = make(map[string][]*consumer)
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
	for _, c := range active {
		_ = c.Close()
	}
	s.wg.Wait()
	s.log(core.DirSYS, "", "STOP", core.Tr("AMQP Broker 已停止", "AMQP broker stopped"))
	return nil
}

func (s *Server) acceptLoop(ln net.Listener, stopCh chan struct{}) {
	defer s.wg.Done()
	for {
		c, err := ln.Accept()
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				continue
			}
		}
		s.wg.Add(1)
		go s.serveConn(c)
	}
}

func (s *Server) serveConn(c net.Conn) {
	defer s.wg.Done()
	peer := c.RemoteAddr().String()
	s.mu.Lock()
	if s.conns == nil {
		s.conns = make(map[net.Conn]bool)
	}
	s.conns[c] = true
	s.mu.Unlock()
	s.log(core.DirSYS, peer, "CONNECT", fmt.Sprintf(core.Tr("AMQP 客户端已连接: %s", "AMQP client connected: %s"), peer))
	defer func() {
		_ = c.Close()
		s.mu.Lock()
		delete(s.conns, c)
		for q, list := range s.consumers {
			var kept []*consumer
			for _, cs := range list {
				if cs.conn != c {
					kept = append(kept, cs)
				}
			}
			s.consumers[q] = kept
		}
		s.mu.Unlock()
		s.log(core.DirSYS, peer, "DISCONNECT", fmt.Sprintf(core.Tr("AMQP 客户端已断开: %s", "AMQP client disconnected: %s"), peer))
	}()
	var ph [8]byte
	if _, err := io.ReadFull(c, ph[:]); err != nil || string(ph[:4]) != "AMQP" {
		return
	}
	s.logRaw(core.DirRX, peer, "PROTO_HDR", fmt.Sprintf(core.Tr("AMQP 协议头 %d.%d.%d", "AMQP protocol header %d.%d.%d"), ph[5], ph[6], ph[7]), ph[:], []core.FieldDetail{
		{Name: "Protocol", Raw: string(ph[:4]), Value: fmt.Sprintf("AMQP (ID=%d)", ph[4])},
		{Name: "Version", Raw: fmt.Sprintf("%d.%d.%d", ph[5], ph[6], ph[7]), Value: fmt.Sprintf("major=%d minor=%d rev=%d", ph[5], ph[6], ph[7])},
	})
	if ph[5] == 1 && ph[6] == 0 && ph[7] == 0 {
		s.serveAMQP10(c)
		return
	}
	var startArgs []byte
	startArgs = append(startArgs, 0, 9) // 0-9
	startArgs = append(startArgs, 0, 0, 0, 0)
	startArgs = putLongStr(startArgs, "PLAIN")
	startArgs = putLongStr(startArgs, "en_US")
	s.writeMethod(c, peer, 0, 10, 10, startArgs, "Connection.Start")

	var pubEx, pubRk string
	var pubCh uint16
	var pubNeedBody uint64
	var pubBody []byte
	var confirmMode bool
	var confirmSeq uint64

	for {
		ft, ch, pl, err := readFrame(c)
		if err != nil {
			return
		}
		switch ft {
		case FrameHeartbeat:
			s.logRaw(core.DirRX, peer, "HEARTBEAT", "Heartbeat", pl, []core.FieldDetail{
				{Name: "FrameType", Raw: fmt.Sprintf("0x%02X", FrameHeartbeat), Value: core.Tr("Heartbeat (心跳帧)", "Heartbeat frame")},
				{Name: "Channel", Raw: "0", Value: core.Tr("连接级控制通道", "Connection control channel")},
			})
			_ = writeFrame(c, FrameHeartbeat, 0, nil)
			s.logRaw(core.DirTX, peer, "HEARTBEAT", "Heartbeat", nil, []core.FieldDetail{
				{Name: "FrameType", Raw: fmt.Sprintf("0x%02X", FrameHeartbeat), Value: core.Tr("Heartbeat (心跳应答)", "Heartbeat response")},
				{Name: "Channel", Raw: "0", Value: core.Tr("连接级控制通道", "Connection control channel")},
			})
		case FrameMethod:
			if len(pl) < 4 {
				continue
			}
			cls := binary.BigEndian.Uint16(pl[0:2])
			mth := binary.BigEndian.Uint16(pl[2:4])
			args := pl[4:]
			s.logRaw(core.DirRX, peer, fmt.Sprintf("%d.%d", cls, mth), amqpMethodName(cls, mth), pl, DescribeFields(amqpMethodName(cls, mth), "", "", fmt.Sprintf("ch=%d len=%d", ch, len(args))))
			switch {
			case cls == 10 && mth == 11: // StartOk
				var tune [12]byte
				binary.BigEndian.PutUint16(tune[0:2], 2047)
				binary.BigEndian.PutUint32(tune[2:6], 131072)
				binary.BigEndian.PutUint16(tune[6:8], 60)
				s.writeMethod(c, peer, 0, 10, 30, tune[:8], "Connection.Tune")
			case cls == 10 && mth == 40: // Open
				s.writeMethod(c, peer, 0, 10, 41, []byte{0}, "Connection.OpenOk")
			case cls == 10 && mth == 50: // Close
				s.writeMethod(c, peer, 0, 10, 51, nil, "Connection.CloseOk")
				return
			case cls == 20 && mth == 10: // Channel.Open
				s.writeMethod(c, peer, ch, 20, 11, []byte{0, 0, 0, 0}, "Channel.OpenOk")
			case cls == 20 && mth == 40: // Channel.Close
				s.writeMethod(c, peer, ch, 20, 41, nil, "Channel.CloseOk")
			case cls == 40 && mth == 10: // Exchange.Declare
				ex, p := getShortStr(args, 2)
				et, _ := getShortStr(args, p)
				s.mu.Lock()
				s.exchanges[ex] = et
				s.mu.Unlock()
				s.writeMethod(c, peer, ch, 40, 11, nil, "Exchange.DeclareOk")
			case cls == 50 && mth == 10: // Queue.Declare
				q, _ := getShortStr(args, 2)
				if q == "" {
					q = fmt.Sprintf("amq.gen-%d", time.Now().UnixNano())
				}
				s.mu.Lock()
				cnt := uint32(len(s.queues[q]))
				if _, ok := s.queues[q]; !ok {
					s.queues[q] = nil
				}
				cc := uint32(len(s.consumers[q]))
				s.mu.Unlock()
				res := putShortStr(nil, q)
				var tail [8]byte
				binary.BigEndian.PutUint32(tail[0:4], cnt)
				binary.BigEndian.PutUint32(tail[4:8], cc)
				s.writeMethod(c, peer, ch, 50, 11, append(res, tail[:]...), "Queue.DeclareOk")
			case cls == 50 && mth == 20: // Queue.Bind
				q, p := getShortStr(args, 2)
				ex, p := getShortStr(args, p)
				rk, _ := getShortStr(args, p)
				s.mu.Lock()
				s.bindings = append(s.bindings, binding{exchange: ex, routing: rk, queue: q})
				s.mu.Unlock()
				s.writeMethod(c, peer, ch, 50, 21, nil, "Queue.BindOk")
			case cls == 60 && mth == 20: // Basic.Consume
				q, p := getShortStr(args, 2)
				tag, _ := getShortStr(args, p)
				if tag == "" {
					tag = fmt.Sprintf("ctag-%d", time.Now().UnixNano())
				}
				cs := &consumer{conn: c, ch: ch, tag: tag}
				s.mu.Lock()
				s.consumers[q] = append(s.consumers[q], cs)
				s.mu.Unlock()
				s.writeMethod(c, peer, ch, 60, 21, putShortStr(nil, tag), "Basic.ConsumeOk")
			case cls == 60 && mth == 40: // Basic.Publish
				ex, p := getShortStr(args, 2)
				rk, _ := getShortStr(args, p)
				pubEx, pubRk, pubCh, pubBody = ex, rk, ch, nil
			case cls == 60 && mth == 70: // Basic.Get
				q, p := getShortStr(args, 2)
				noAck := p < len(args) && args[p] != 0
				s.mu.Lock()
				msgs := s.queues[q]
				if len(msgs) == 0 {
					s.mu.Unlock()
					s.writeMethod(c, peer, ch, 60, 72, []byte{0}, "Basic.GetEmpty")
				} else {
					head := msgs[0]
					s.queues[q] = msgs[1:]
					rem := uint32(len(s.queues[q]))
					tag := s.delivSeq.Add(1)
					if !noAck {
						if s.unacked == nil {
							s.unacked = make(map[uint64]unackedMsg)
						}
						s.unacked[tag] = unackedMsg{queue: q, body: head}
					}
					s.mu.Unlock()
					var ga []byte
					var dt [8]byte
					binary.BigEndian.PutUint64(dt[:], tag)
					ga = append(ga, dt[:]...)
					ga = append(ga, 0) // redelivered
					ga = putShortStr(ga, "")
					ga = putShortStr(ga, q)
					var mc [4]byte
					binary.BigEndian.PutUint32(mc[:], rem)
					ga = append(ga, mc[:]...)
					s.writeMethod(c, peer, ch, 60, 71, ga, "Basic.GetOk")
					_ = buildContentFrames(c, ch, []byte(head))
					s.logRaw(core.DirTX, peer, "BODY", fmt.Sprintf("GetOk body=%s", head), []byte(head), DescribeFields("Basic.GetOk", "", q, head))
				}
			case cls == 60 && mth == 80 && len(args) >= 8: // Basic.Ack
				tag := binary.BigEndian.Uint64(args[0:8])
				multiple := len(args) >= 9 && args[8] != 0
				s.mu.Lock()
				if multiple {
					for k := range s.unacked {
						if k <= tag {
							delete(s.unacked, k)
						}
					}
				} else {
					delete(s.unacked, tag)
				}
				s.mu.Unlock()
			case cls == 60 && mth == 90 && len(args) >= 8: // Basic.Reject
				tag := binary.BigEndian.Uint64(args[0:8])
				requeue := len(args) >= 9 && args[8] != 0
				s.mu.Lock()
				if m, ok := s.unacked[tag]; ok {
					delete(s.unacked, tag)
					if requeue && m.queue != "" {
						s.queues[m.queue] = append([]string{m.body}, s.queues[m.queue]...)
					}
				}
				s.mu.Unlock()
			case cls == 60 && mth == 120 && len(args) >= 8: // Basic.Nack
				tag := binary.BigEndian.Uint64(args[0:8])
				flags := byte(0)
				if len(args) >= 9 {
					flags = args[8]
				}
				multiple := flags&0x01 != 0
				requeue := flags&0x02 != 0
				s.mu.Lock()
				for k, m := range s.unacked {
					if k == tag || (multiple && k <= tag) {
						delete(s.unacked, k)
						if requeue && m.queue != "" {
							s.queues[m.queue] = append([]string{m.body}, s.queues[m.queue]...)
						}
					}
				}
				s.mu.Unlock()
			case cls == 85 && mth == 10: // Confirm.Select
				confirmMode = true
				s.writeMethod(c, peer, ch, 85, 11, nil, "Confirm.SelectOk")
			}
		case FrameHeader:
			if len(pl) >= 12 {
				pubNeedBody = binary.BigEndian.Uint64(pl[4:12])
				if pubNeedBody == 0 {
					s.routeMessage(pubEx, pubRk, pubBody)
					if confirmMode {
						confirmSeq++
						var aa [9]byte
						binary.BigEndian.PutUint64(aa[0:8], confirmSeq)
						s.writeMethod(c, peer, pubCh, 60, 80, aa[:], "Basic.Ack")
					}
				}
			}
		case FrameBody:
			pubBody = append(pubBody, pl...)
			if uint64(len(pubBody)) >= pubNeedBody {
				s.routeMessage(pubEx, pubRk, pubBody)
				if confirmMode {
					confirmSeq++
					var aa [9]byte
					binary.BigEndian.PutUint64(aa[0:8], confirmSeq)
					s.writeMethod(c, peer, pubCh, 60, 80, aa[:], "Basic.Ack")
				}
				pubBody = nil
				pubNeedBody = 0
			}
		}
	}
}

func (s *Server) writeMethod(c net.Conn, peer string, ch, cls, mth uint16, args []byte, name string) {
	pl := putMethod(cls, mth, args)
	_ = writeFrame(c, FrameMethod, ch, pl)
	s.logRaw(core.DirTX, peer, fmt.Sprintf("%d.%d", cls, mth), name, pl, DescribeFields(name, "", "", fmt.Sprintf("ch=%d len=%d", ch, len(args))))
}

func (s *Server) logRaw(dir core.Direction, peer, fc, sum string, raw []byte, fds []core.FieldDetail) {
	if s.host == nil {
		return
	}
	hx := ""
	if len(raw) > 0 {
		hx = strings.ToUpper(hex.EncodeToString(raw))
	}
	s.host.Log(core.FrameLog{Time: time.Now().Format("15:04:05.000"), Direction: dir, Peer: peer, FC: fc, Summary: sum, RawHex: hx, Fields: fds})
}

func amqpMethodName(cls, mth uint16) string {
	switch uint32(cls)*1000 + uint32(mth) {
	case 10010:
		return "Connection.Start"
	case 10011:
		return "Connection.StartOk"
	case 10030:
		return "Connection.Tune"
	case 10031:
		return "Connection.TuneOk"
	case 10040:
		return "Connection.Open"
	case 10041:
		return "Connection.OpenOk"
	case 10050:
		return "Connection.Close"
	case 10051:
		return "Connection.CloseOk"
	case 20010:
		return "Channel.Open"
	case 20011:
		return "Channel.OpenOk"
	case 20040:
		return "Channel.Close"
	case 20041:
		return "Channel.CloseOk"
	case 40010:
		return "Exchange.Declare"
	case 40011:
		return "Exchange.DeclareOk"
	case 50010:
		return "Queue.Declare"
	case 50011:
		return "Queue.DeclareOk"
	case 50020:
		return "Queue.Bind"
	case 50021:
		return "Queue.BindOk"
	case 60020:
		return "Basic.Consume"
	case 60021:
		return "Basic.ConsumeOk"
	case 60040:
		return "Basic.Publish"
	case 60060:
		return "Basic.Deliver"
	case 60070:
		return "Basic.Get"
	case 60071:
		return "Basic.GetOk"
	case 60072:
		return "Basic.GetEmpty"
	case 60080:
		return "Basic.Ack"
	case 60090:
		return "Basic.Reject"
	case 60120:
		return "Basic.Nack"
	case 85010:
		return "Confirm.Select"
	case 85011:
		return "Confirm.SelectOk"
	default:
		return fmt.Sprintf("Method(%d.%d)", cls, mth)
	}
}

func (s *Server) routeMessage(ex, rk string, body []byte) {
	text := string(body)
	s.mu.Lock()
	var targets []string
	if ex == "" {
		targets = []string{rk}
	} else {
		et := s.exchanges[ex]
		for _, b := range s.bindings {
			if b.exchange == ex && (et == "fanout" || (et == "topic" && matchTopic(b.routing, rk)) || b.routing == rk || b.routing == "#" || b.routing == "") {
				targets = append(targets, b.queue)
			}
		}
	}
	var deliver []*consumer
	var deliverQ string
	for _, q := range targets {
		s.queues[q] = append(s.queues[q], text)
		deliverQ = q
		deliver = append(deliver, s.consumers[q]...)
	}
	s.messages = append([]MsgLog{{Time: time.Now().Format("15:04:05.000"), Exchange: ex, Routing: rk, Queue: deliverQ, Body: text}}, s.messages...)
	if len(s.messages) > 100 {
		s.messages = s.messages[:100]
	}
	s.mu.Unlock()
	if s.host != nil {
		s.host.Log(core.FrameLog{Time: time.Now().Format("15:04:05.000"), Direction: core.DirRX, Peer: ex, FC: "PUBLISH", Summary: fmt.Sprintf("ex=%s rk=%s body=%s", ex, rk, text), RawHex: strings.ToUpper(hex.EncodeToString(body)), Fields: DescribeFields("Basic.Publish", ex, rk, text)})
	}
	if s.host != nil {
		s.host.Emit("amqp:messages", s.Snapshot()["messages"])
	}
	for _, cs := range deliver {
		tag := s.delivSeq.Add(1)
		s.mu.Lock()
		if s.unacked == nil {
			s.unacked = make(map[uint64]unackedMsg)
		}
		s.unacked[tag] = unackedMsg{queue: deliverQ, exchange: ex, routing: rk, body: text}
		s.mu.Unlock()
		var args []byte
		args = putShortStr(args, cs.tag)
		var dt [8]byte
		binary.BigEndian.PutUint64(dt[:], tag)
		args = append(args, dt[:]...)
		args = append(args, 0) // redelivered=false
		args = putShortStr(args, ex)
		args = putShortStr(args, rk)
		cs.mu.Lock()
		_ = writeFrame(cs.conn, FrameMethod, cs.ch, putMethod(60, 60, args))
		_ = buildContentFrames(cs.conn, cs.ch, body)
		cs.mu.Unlock()
		s.logRaw(core.DirTX, cs.conn.RemoteAddr().String(), "DELIVER", fmt.Sprintf("ex=%s rk=%s body=%s", ex, rk, text), body, DescribeFields("Basic.Deliver", ex, rk, text))
	}
}

func (s *Server) log(dir core.Direction, peer, fc, sum string) {
	if s.host != nil {
		s.host.Log(core.FrameLog{Time: time.Now().Format("15:04:05.000"), Direction: dir, Peer: peer, FC: fc, Summary: sum})
	}
}

// --- Client ---

type Client struct {
	host        core.Host
	mu          sync.Mutex
	cfg         ClientConfig
	conn        net.Conn
	connected   bool
	running     bool
	state       string
	lastError   string
	inbox       []MsgLog
	reconnectCh chan struct{}
	stopCh      chan struct{}
	wg          sync.WaitGroup
}

func NewClient(host core.Host) *Client {
	return &Client{host: host, cfg: DefaultClientConfig(), state: "stopped"}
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
	return map[string]any{"connected": c.connected, "state": st, "lastError": c.lastError, "target": net.JoinHostPort(c.cfg.Host, strconv.Itoa(c.cfg.Port))}
}
func (c *Client) ListInbox() []MsgLog {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]MsgLog, len(c.inbox))
	copy(out, c.inbox)
	return out
}

func (c *Client) dialAMQP(cfg ClientConfig) (net.Conn, error) {
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		return nil, err
	}
	if _, err = conn.Write(ProtoHeader); err != nil {
		_ = conn.Close()
		return nil, err
	}
	c.logRaw(core.DirTX, addr, "PROTO_HDR", core.Tr("AMQP 0-9-1 协议头", "AMQP 0-9-1 protocol header"), ProtoHeader, []core.FieldDetail{
		{Name: "Protocol", Raw: string(ProtoHeader[:4]), Value: fmt.Sprintf("AMQP (ID=%d)", ProtoHeader[4])},
		{Name: "Version", Raw: fmt.Sprintf("%d.%d.%d", ProtoHeader[5], ProtoHeader[6], ProtoHeader[7]), Value: "AMQP 0-9-1"},
	})
	if _, _, pl, err := readFrame(conn); err != nil {
		_ = conn.Close()
		return nil, err
	} else {
		c.logRaw(core.DirRX, addr, "10.10", "Connection.Start", pl, DescribeFields("Connection.Start", "", "", fmt.Sprintf("len=%d", len(pl))))
	}
	var okArgs []byte
	okArgs = append(okArgs, 0, 0, 0, 0)
	okArgs = putShortStr(okArgs, "PLAIN")
	okArgs = putLongStr(okArgs, "\x00"+cfg.Username+"\x00"+cfg.Password)
	okArgs = putShortStr(okArgs, "en_US")
	c.writeMethod(conn, addr, 0, 10, 11, okArgs, "Connection.StartOk")
	if _, _, pl, err := readFrame(conn); err != nil {
		_ = conn.Close()
		return nil, err
	} else {
		c.logRaw(core.DirRX, addr, "10.30", "Connection.Tune", pl, DescribeFields("Connection.Tune", "", "", fmt.Sprintf("len=%d", len(pl))))
	}
	var tuneOk [8]byte
	binary.BigEndian.PutUint16(tuneOk[0:2], 2047)
	binary.BigEndian.PutUint32(tuneOk[2:6], 131072)
	binary.BigEndian.PutUint16(tuneOk[6:8], 60)
	c.writeMethod(conn, addr, 0, 10, 31, tuneOk[:], "Connection.TuneOk")
	openArgs := append(putShortStr(nil, cfg.VHost), 0, 0)
	c.writeMethod(conn, addr, 0, 10, 40, openArgs, "Connection.Open")
	if _, _, pl, err := readFrame(conn); err != nil {
		_ = conn.Close()
		return nil, err
	} else {
		c.logRaw(core.DirRX, addr, "10.41", "Connection.OpenOk", pl, DescribeFields("Connection.OpenOk", "", "", cfg.VHost))
	}
	c.writeMethod(conn, addr, 1, 20, 10, []byte{0}, "Channel.Open")
	if _, _, pl, err := readFrame(conn); err != nil {
		_ = conn.Close()
		return nil, err
	} else {
		c.logRaw(core.DirRX, addr, "20.11", "Channel.OpenOk", pl, DescribeFields("Channel.OpenOk", "", "", "ch=1"))
	}
	return conn, nil
}

func (c *Client) Start(cfg ClientConfig) error {
	if cfg.Host == "" {
		cfg.Host = "127.0.0.1"
	}
	if cfg.Port <= 0 || cfg.Port > 65535 {
		cfg.Port = DefaultPort
	}
	if cfg.VHost == "" {
		cfg.VHost = "/"
	}
	if cfg.ReconnectIntervalMs < 500 {
		cfg.ReconnectIntervalMs = 3000
	} else if cfg.ReconnectIntervalMs > 60000 {
		cfg.ReconnectIntervalMs = 60000
	}
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	conn, err := c.dialAMQP(cfg)
	if err != nil {
		c.mu.Lock()
		c.state = "disconnected"
		c.lastError = err.Error()
		c.mu.Unlock()
		c.logErr("ERROR", fmt.Sprintf(core.Tr("连接 AMQP 服务端 %s 失败: %v", "Failed to connect to AMQP server %s: %v"), addr, err))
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
	c.log(core.DirSYS, addr, "CONNECT", fmt.Sprintf(core.Tr("已连接到 AMQP 服务端 %s (vhost=%s)", "Connected to AMQP server %s (vhost=%s)"), addr, cfg.VHost))
	return nil
}

func (c *Client) Reconnect() error {
	c.mu.Lock()
	if !c.running || c.stopCh == nil {
		c.mu.Unlock()
		return errors.New(core.Tr("AMQP 客户端未启动", "AMQP client is not started"))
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
		c.lastError = core.Tr("连接已断开", "Connection closed")
		c.mu.Unlock()
		addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
		if cfg.AutoReconnect {
			c.logErr("DISCONNECT", fmt.Sprintf(core.Tr("与 AMQP 服务端 %s 的连接已断开，准备重连", "Disconnected from AMQP server %s, preparing to reconnect"), addr))
		} else {
			c.logErr("DISCONNECT", fmt.Sprintf(core.Tr("与 AMQP 服务端 %s 的连接已断开", "Disconnected from AMQP server %s"), addr))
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
			next, err := c.dialAMQP(cfg)
			if err != nil {
				c.mu.Lock()
				c.lastError = err.Error()
				if !cfg.AutoReconnect {
					c.state = "disconnected"
				}
				c.mu.Unlock()
				c.logErr("RECONNECT", fmt.Sprintf(core.Tr("重连 AMQP %s 失败: %v", "Reconnect to AMQP %s failed: %v"), addr, err))
				continue
			}
			conn = next
			c.mu.Lock()
			c.conn = conn
			c.connected = true
			c.state = "connected"
			c.lastError = ""
			c.mu.Unlock()
			c.log(core.DirSYS, addr, "RECONNECT", fmt.Sprintf(core.Tr("重新连接 AMQP 服务端成功: %s", "Reconnected to AMQP server successfully: %s"), addr))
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
		_ = writeFrame(conn, FrameMethod, 0, putMethod(10, 50, []byte{0, 200, 2, 'O', 'K', 0, 0, 0, 0}))
		_ = conn.Close()
	}
	c.wg.Wait()
	c.log(core.DirSYS, "", "STOP", core.Tr("AMQP 客户端已断开", "AMQP client disconnected"))
	return nil
}

func (c *Client) DeclareAndConsume(ex, q, rk string) error {
	c.mu.Lock()
	conn := c.conn
	addr := net.JoinHostPort(c.cfg.Host, strconv.Itoa(c.cfg.Port))
	c.mu.Unlock()
	if conn == nil {
		return errors.New(core.Tr("AMQP 客户端未连接", "AMQP client is not connected"))
	}
	exArgs := append(append([]byte{0, 0}, putShortStr(nil, ex)...), putShortStr(nil, "direct")...)
	exArgs = append(exArgs, 0, 0, 0, 0, 0)
	c.writeMethod(conn, addr, 1, 40, 10, exArgs, "Exchange.Declare")
	qArgs := append(append([]byte{0, 0}, putShortStr(nil, q)...), 0, 0, 0, 0, 0)
	c.writeMethod(conn, addr, 1, 50, 10, qArgs, "Queue.Declare")
	bArgs := append([]byte{0, 0}, putShortStr(nil, q)...)
	bArgs = append(bArgs, putShortStr(nil, ex)...)
	bArgs = append(bArgs, putShortStr(nil, rk)...)
	bArgs = append(bArgs, 0, 0, 0, 0, 0)
	c.writeMethod(conn, addr, 1, 50, 20, bArgs, "Queue.Bind")
	cArgs := append([]byte{0, 0}, putShortStr(nil, q)...)
	cArgs = append(cArgs, putShortStr(nil, "protosim-c1")...)
	cArgs = append(cArgs, 0, 0, 0, 0, 0)
	return c.writeMethodErr(conn, addr, 1, 60, 20, cArgs, "Basic.Consume")
}

func (c *Client) Publish(ex, rk, body string) error {
	c.mu.Lock()
	conn := c.conn
	addr := net.JoinHostPort(c.cfg.Host, strconv.Itoa(c.cfg.Port))
	c.mu.Unlock()
	if conn == nil {
		return errors.New(core.Tr("AMQP 客户端未连接", "AMQP client is not connected"))
	}
	args := append([]byte{0, 0}, putShortStr(nil, ex)...)
	args = append(args, putShortStr(nil, rk)...)
	args = append(args, 0)
	if err := c.writeMethodErr(conn, addr, 1, 60, 40, args, "Basic.Publish"); err != nil {
		return err
	}
	c.logRaw(core.DirTX, ex, "PUBLISH", fmt.Sprintf("ex=%s rk=%s body=%s", ex, rk, body), []byte(body), DescribeFields("Basic.Publish", ex, rk, body))
	return buildContentFrames(conn, 1, []byte(body))
}

func (c *Client) readLoopOnce(conn net.Conn, stopCh chan struct{}) {
	var delivEx, delivRk string
	var need uint64
	var body []byte
	peer := conn.RemoteAddr().String()
	for {
		ft, _, pl, err := readFrame(conn)
		if err != nil {
			return
		}
		if ft == FrameHeartbeat {
			c.logRaw(core.DirRX, peer, "HEARTBEAT", "Heartbeat", pl, []core.FieldDetail{
				{Name: "FrameType", Raw: fmt.Sprintf("0x%02X", FrameHeartbeat), Value: core.Tr("Heartbeat (心跳帧)", "Heartbeat frame")},
				{Name: "Channel", Raw: "0", Value: core.Tr("连接级控制通道", "Connection control channel")},
			})
		} else if ft == FrameMethod && len(pl) >= 4 {
			cls := binary.BigEndian.Uint16(pl[0:2])
			mth := binary.BigEndian.Uint16(pl[2:4])
			name := amqpMethodName(cls, mth)
			c.logRaw(core.DirRX, peer, fmt.Sprintf("%d.%d", cls, mth), name, pl, DescribeFields(name, "", "", fmt.Sprintf("len=%d", len(pl)-4)))
			if cls == 60 && mth == 60 {
				_, p := getShortStr(pl[4:], 0)
				p += 9
				delivEx, p = getShortStr(pl[4:], p)
				delivRk, _ = getShortStr(pl[4:], p)
				body = nil
			}
		} else if ft == FrameHeader && len(pl) >= 12 {
			need = binary.BigEndian.Uint64(pl[4:12])
		} else if ft == FrameBody {
			body = append(body, pl...)
			if uint64(len(body)) >= need {
				rec := MsgLog{Time: time.Now().Format("15:04:05.000"), Exchange: delivEx, Routing: delivRk, Body: string(body)}
				c.mu.Lock()
				c.inbox = append([]MsgLog{rec}, c.inbox...)
				c.mu.Unlock()
				c.logRaw(core.DirRX, delivEx, "DELIVER", rec.Body, body, DescribeFields("Basic.Deliver", delivEx, delivRk, rec.Body))
				if c.host != nil {
					c.host.Emit("amqp:inbox", c.ListInbox())
				}
				body = nil
			}
		}
	}
}

func (c *Client) writeMethod(conn net.Conn, peer string, ch, cls, mth uint16, args []byte, name string) {
	_ = c.writeMethodErr(conn, peer, ch, cls, mth, args, name)
}

func (c *Client) writeMethodErr(conn net.Conn, peer string, ch, cls, mth uint16, args []byte, name string) error {
	pl := putMethod(cls, mth, args)
	err := writeFrame(conn, FrameMethod, ch, pl)
	c.logRaw(core.DirTX, peer, fmt.Sprintf("%d.%d", cls, mth), name, pl, DescribeFields(name, "", "", fmt.Sprintf("ch=%d len=%d", ch, len(args))))
	return err
}

func (c *Client) logRaw(dir core.Direction, peer, fc, sum string, raw []byte, fds []core.FieldDetail) {
	if c.host == nil {
		return
	}
	hx := ""
	if len(raw) > 0 {
		hx = strings.ToUpper(hex.EncodeToString(raw))
	}
	s := core.FrameLog{Time: time.Now().Format("15:04:05.000"), Direction: dir, Peer: peer, FC: fc, Summary: sum, RawHex: hx, Fields: fds}
	c.host.Log(s)
}

func (c *Client) logErr(fc, sum string) {
	if c.host != nil {
		c.host.Log(core.FrameLog{Time: time.Now().Format("15:04:05.000"), Direction: core.DirSYS, FC: fc, Summary: sum, IsError: true})
	}
}

func (c *Client) log(dir core.Direction, peer, fc, sum string) {
	if c.host != nil {
		c.host.Log(core.FrameLog{Time: time.Now().Format("15:04:05.000"), Direction: dir, Peer: peer, FC: fc, Summary: sum})
	}
}

// --- Plugin ---

type factory struct{}

func (f *factory) Info() core.Info {
	return core.Info{
		ID:          ProtocolID,
		Name:        "AMQP",
		Description: "OASIS AMQP 0-9-1 消息队列协议 (TCP 5672、Exchange/Queue/Bind、Publish/Consume/Deliver)",
		Roles:       []core.Role{core.RoleServer, core.RoleClient},
		Available:   true,
		Version:     "AMQP 0-9-1",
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
		snap := si.srv.Snapshot()
		snap["configPath"] = si.cfgPath
		return snap, nil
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
	default:
		return nil, fmt.Errorf(core.Tr("未知 AMQP 服务端指令: %s", "Unknown AMQP server command: %s"), method)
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
		return map[string]any{"config": ci.cli.GetConfig(), "status": ci.cli.Status(), "inbox": ci.cli.ListInbox()}, nil
	case "reconnect":
		return map[string]any{"ok": true}, ci.cli.Reconnect()
	case "setup_consume":
		var p struct {
			Exchange string `json:"exchange"`
			Queue    string `json:"queue"`
			Routing  string `json:"routingKey"`
		}
		_ = json.Unmarshal(params, &p)
		return map[string]any{"ok": true}, ci.cli.DeclareAndConsume(p.Exchange, p.Queue, p.Routing)
	case "publish":
		var p struct {
			Exchange string `json:"exchange"`
			Routing  string `json:"routingKey"`
			Body     string `json:"body"`
		}
		_ = json.Unmarshal(params, &p)
		return map[string]any{"ok": true}, ci.cli.Publish(p.Exchange, p.Routing, p.Body)
	default:
		return nil, fmt.Errorf(core.Tr("未知 AMQP 客户端指令: %s", "Unknown AMQP client command: %s"), method)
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

var _ = strings.TrimSpace
