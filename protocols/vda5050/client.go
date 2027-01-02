package vda5050

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

// Client is a VDA 5050 v2.0.0 / v2.1.0 AGV / AMR vehicle simulator over MQTT 3.1.1.
type Client struct {
	host core.Host

	mu            sync.RWMutex
	cfg           ClientConfig
	running       bool
	conn          net.Conn
	peer          string
	state         string
	lastError     string
	stopCh        chan struct{}
	reconnectCh   chan bool
	writeMu       sync.Mutex
	wg            sync.WaitGroup
	nextPktID     atomic.Uint32
	topicSeq      map[string]uint32
	reconnectHits atomic.Uint64

	// Vehicle runtime state (guarded by vmu).
	vmu              sync.Mutex
	orderID          string
	orderUpdateID    uint32
	lastNodeID       string
	lastNodeSeqID    uint32
	nodeStates       []NodeState
	edgeStates       []EdgeState
	orderNodes       map[uint32]Node
	orderEdges       map[uint32]Edge
	nodeActions      map[uint32][]Action
	edgeActions      map[uint32][]Action
	activeEdgeSeq    *uint32
	actionStates     []ActionState
	actionIndex      map[string]int
	pos              AGVPosition
	vel              Velocity
	driving          bool
	paused           bool
	newBaseRequest   bool
	charging         bool
	batteryCharge    float64
	batteryVoltage   float64
	operatingMode    string
	eStop            string
	fieldViolation   bool
	errors           []ErrorObj
	loads            []Load
	maps             []MapInfo
	trail            []TrailPoint
	lastOrder        *OrderMsg
	lastInstantLog   []string
}

func NewClient(host core.Host) *Client {
	cfg := DefaultClientConfig()
	c := &Client{
		host:          host,
		cfg:           cfg,
		state:         core.ConnStateStopped,
		topicSeq:      make(map[string]uint32),
		orderNodes:    make(map[uint32]Node),
		orderEdges:    make(map[uint32]Edge),
		nodeActions:   make(map[uint32][]Action),
		edgeActions:   make(map[uint32][]Action),
		actionIndex:   make(map[string]int),
		operatingMode: ModeAutomatic,
		eStop:         EStopNone,
		batteryCharge: cfg.InitBattery,
		batteryVoltage: 48.2,
		pos: AGVPosition{
			X:                   cfg.InitX,
			Y:                   cfg.InitY,
			Theta:               cfg.InitTheta,
			MapID:               cfg.MapID,
			PositionInitialized: true,
		},
		maps: []MapInfo{{MapID: cfg.MapID, MapVersion: "1.0.0", MapStatus: "ENABLED"}},
		trail: []TrailPoint{{X: cfg.InitX, Y: cfg.InitY}},
	}
	return c
}

func (c *Client) GetConfig() ClientConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg
}

func (c *Client) allocPktID() uint16 {
	v := c.nextPktID.Add(1)
	id := uint16(v % 65535)
	if id == 0 {
		id = 1
	}
	return id
}

func (c *Client) nextHeaderID(topic string) uint32 {
	c.mu.Lock()
	defer c.mu.Unlock()
	id := c.topicSeq[topic] + 1
	c.topicSeq[topic] = id
	return id
}

func (c *Client) topicFor(sub string) string {
	cfg := c.GetConfig()
	return BuildTopic(cfg.InterfaceName, cfg.MajorVersion, cfg.Manufacturer, cfg.SerialNumber, sub)
}

func (c *Client) makeHeader(cfg ClientConfig, topic string) Header {
	return Header{
		HeaderID:     c.nextHeaderID(topic),
		Timestamp:    FormatTimestamp(time.Now()),
		Version:      cfg.Version,
		Manufacturer: cfg.Manufacturer,
		SerialNumber: cfg.SerialNumber,
	}
}

func (c *Client) Status() map[string]any {
	c.mu.RLock()
	st := c.state
	lastErr := c.lastError
	connected := c.conn != nil
	cfg := c.cfg
	peer := c.peer
	c.mu.RUnlock()
	if st == "" {
		if connected {
			st = core.ConnStateConnected
		} else {
			st = core.ConnStateStopped
		}
	}
	return map[string]any{
		"connected":         connected,
		"state":             st,
		"lastError":         lastErr,
		"target":            net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)),
		"peer":              peer,
		"reconnectAttempts": c.reconnectHits.Load(),
	}
}

func (c *Client) initVehicleFromConfig(cfg ClientConfig) {
	c.vmu.Lock()
	defer c.vmu.Unlock()
	c.pos = AGVPosition{
		X:                   cfg.InitX,
		Y:                   cfg.InitY,
		Theta:               cfg.InitTheta,
		MapID:               cfg.MapID,
		PositionInitialized: true,
	}
	c.batteryCharge = cfg.InitBattery
	c.batteryVoltage = 48.0 + (cfg.InitBattery/100.0)*4.0
	c.maps = []MapInfo{{MapID: cfg.MapID, MapVersion: "1.0.0", MapStatus: "ENABLED"}}
	c.trail = []TrailPoint{{X: cfg.InitX, Y: cfg.InitY}}
	if c.operatingMode == "" {
		c.operatingMode = ModeAutomatic
	}
	if c.eStop == "" {
		c.eStop = EStopNone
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

	c.initVehicleFromConfig(cfg)
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	conn, err := c.dialAndHandshake(cfg)
	if err != nil {
		c.mu.Lock()
		c.state = core.ConnStateDisconnected
		c.lastError = err.Error()
		c.mu.Unlock()
		c.logSys("ERROR", addr, fmt.Sprintf(core.Tr("连接 VDA 5050 Broker %s 失败: %v", "Failed to connect to VDA 5050 broker %s: %v"), addr, err), true)
		return err
	}

	stopCh := make(chan struct{})
	rch := make(chan bool, 1)

	c.mu.Lock()
	c.conn = conn
	c.peer = conn.RemoteAddr().String()
	c.running = true
	c.state = core.ConnStateConnected
	c.lastError = ""
	c.stopCh = stopCh
	c.reconnectCh = rch
	c.wg.Add(3)
	go c.readLoop(conn, stopCh)
	go c.simLoop(stopCh)
	go c.reconnectLoop(stopCh, rch)
	c.mu.Unlock()

	c.logSys("CONNECT", addr, fmt.Sprintf(core.Tr("AGV %s/%s 已连接 Broker %s (LWT=CONNECTIONBROKEN)", "AGV %s/%s connected to broker %s (LWT=CONNECTIONBROKEN)"), cfg.Manufacturer, cfg.SerialNumber, addr), false)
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
	conn := c.conn
	stopCh := c.stopCh
	cfg := c.cfg
	c.conn = nil
	c.stopCh = nil
	c.state = core.ConnStateStopped
	c.lastError = ""
	c.mu.Unlock()

	if stopCh != nil {
		close(stopCh)
	}
	if conn != nil {
		// Graceful VDA 5050 shutdown: publish OFFLINE (retained, QoS 1) before MQTT DISCONNECT.
		offlineTopic := BuildTopic(cfg.InterfaceName, cfg.MajorVersion, cfg.Manufacturer, cfg.SerialNumber, TopicConnection)
		msg := ConnectionMsg{Header: c.makeHeader(cfg, offlineTopic), ConnectionState: ConnOffline}
		if payload, err := json.Marshal(msg); err == nil {
			pid := c.allocPktID()
			pkt := EncodePublish(offlineTopic, payload, 1, true, false, pid)
			_ = c.writeRawTo(conn, pkt)
			c.logRaw(core.DirTX, offlineTopic, "PUB/connection", "connection=OFFLINE (retained)", pkt, DescribeVDA5050PublishFields(pkt[0], bodySlice(pkt), offlineTopic, 1, true, &pid, payload), false)
		}
		disc := []byte{pktDISCONNECT, 0x00}
		_ = c.writeRawTo(conn, disc)
		c.logRaw(core.DirTX, conn.RemoteAddr().String(), "DISCONNECT", "MQTT DISCONNECT", disc, DescribeMQTTFields(pktDISCONNECT, nil), false)
		_ = conn.Close()
	}
	c.wg.Wait()
	c.logSys("STOP", "", core.Tr("VDA 5050 AGV 客户端已停止", "VDA 5050 AGV client stopped"), false)
	c.emitSnapshot()
	return nil
}

func (c *Client) Reconnect() error {
	c.mu.Lock()
	if !c.running || c.stopCh == nil {
		c.mu.Unlock()
		return errors.New(core.Tr("VDA 5050 客户端未启动", "VDA 5050 client is not started"))
	}
	conn := c.conn
	c.conn = nil
	c.state = core.ConnStateReconnecting
	rch := c.reconnectCh
	c.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
	if rch != nil {
		select {
		case rch <- true:
		default:
		}
	}
	c.emitSnapshot()
	return nil
}

// SimulateUnexpectedDrop closes the TCP socket abruptly without sending OFFLINE or DISCONNECT,
// causing the broker to publish the registered CONNECTIONBROKEN Last Will message.
func (c *Client) SimulateUnexpectedDrop() error {
	c.mu.Lock()
	conn := c.conn
	c.mu.Unlock()
	if conn == nil {
		return errors.New(core.Tr("当前未连接到 Broker", "Not currently connected to broker"))
	}
	c.logSys("DROP", conn.RemoteAddr().String(), core.Tr("模拟异常断线（跳过 OFFLINE/DISCONNECT 以触发 LWT）", "Simulated unexpected drop (skipped OFFLINE/DISCONNECT to trigger LWT)"), true)
	return conn.Close()
}

func (c *Client) writeRawTo(conn net.Conn, raw []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	_, err := conn.Write(raw)
	_ = conn.SetWriteDeadline(time.Time{})
	return err
}

func (c *Client) sendRaw(raw []byte) error {
	c.mu.RLock()
	conn := c.conn
	c.mu.RUnlock()
	if conn == nil {
		return errors.New(core.Tr("VDA 5050 客户端未连接", "VDA 5050 client is not connected"))
	}
	return c.writeRawTo(conn, raw)
}

func (c *Client) dialAndHandshake(cfg ClientConfig) (net.Conn, error) {
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		return nil, err
	}
	fail := func(e error) (net.Conn, error) {
		_ = conn.Close()
		return nil, e
	}

	connTopic := BuildTopic(cfg.InterfaceName, cfg.MajorVersion, cfg.Manufacturer, cfg.SerialNumber, TopicConnection)
	lwtMsg := ConnectionMsg{Header: c.makeHeader(cfg, connTopic), ConnectionState: ConnBroken}
	lwtPayload, _ := json.Marshal(lwtMsg)

	cp := ConnectPacket{
		CleanSession: true,
		WillFlag:     true,
		WillQoS:      1,
		WillRetain:   true,
		WillTopic:    connTopic,
		WillMessage:  lwtPayload,
		KeepAlive:    uint16(cfg.KeepAliveSec),
		ClientID:     cfg.ClientID,
		UsernameFlag: cfg.Username != "",
		Username:     cfg.Username,
		PasswordFlag: cfg.Password != "",
		Password:     cfg.Password,
	}
	connPkt := EncodeConnect(cp)
	if err := c.writeRawTo(conn, connPkt); err != nil {
		return fail(err)
	}
	hdr0, body0, _, _ := parseOneRaw(connPkt)
	c.logRaw(core.DirTX, addr, "CONNECT", fmt.Sprintf("MQTT CONNECT clientId=%s (LWT=%s CONNECTIONBROKEN)", cfg.ClientID, connTopic), RedactConnectRaw(hdr0, body0), DescribeMQTTFields(hdr0, body0), false)

	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	hdr, body, raw, err := ReadPacket(conn, maxMQTTPacketBytes)
	if err != nil {
		return fail(fmt.Errorf(core.Tr("读取 CONNACK 失败: %w", "Failed to read CONNACK: %w"), err))
	}
	if hdr&0xF0 != 0x20 || len(body) < 2 {
		c.logRaw(core.DirRX, addr, PacketTypeName(hdr), core.Tr("预期 CONNACK 报文", "Expected CONNACK packet"), raw, DescribeMQTTFields(hdr, body), true)
		return fail(errors.New(core.Tr("未收到有效 CONNACK", "Did not receive valid CONNACK")))
	}
	c.logRaw(core.DirRX, addr, "CONNACK", ConnackCodeText(body[1]), raw, DescribeMQTTFields(hdr, body), body[1] != 0)
	if body[1] != 0 {
		return fail(fmt.Errorf(core.Tr("Broker 拒绝连接: %s", "Broker rejected connection: %s"), ConnackCodeText(body[1])))
	}

	// Subscribe to order + instantActions (QoS 0 per VDA 5050 §6.2).
	orderTopic := BuildTopic(cfg.InterfaceName, cfg.MajorVersion, cfg.Manufacturer, cfg.SerialNumber, TopicOrder)
	instTopic := BuildTopic(cfg.InterfaceName, cfg.MajorVersion, cfg.Manufacturer, cfg.SerialNumber, TopicInstantActions)
	subID := c.allocPktID()
	subPkt := EncodeSubscribe(subID, []SubFilter{{Filter: orderTopic, QoS: 0}, {Filter: instTopic, QoS: 0}})
	if err := c.writeRawTo(conn, subPkt); err != nil {
		return fail(err)
	}
	sh, sb, _, _ := parseOneRaw(subPkt)
	c.logRaw(core.DirTX, addr, "SUBSCRIBE", fmt.Sprintf("SUBSCRIBE %s, %s", orderTopic, instTopic), subPkt, DescribeMQTTFields(sh, sb), false)

	// Wait briefly for SUBACK so subscriptions are guaranteed active before returning.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		_ = conn.SetReadDeadline(deadline)
		rh, rb, rraw, rerr := ReadPacket(conn, maxMQTTPacketBytes)
		if rerr != nil {
			return fail(fmt.Errorf(core.Tr("等待 SUBACK 失败: %w", "Failed waiting for SUBACK: %w"), rerr))
		}
		if rh&0xF0 == 0x90 {
			c.logRaw(core.DirRX, addr, "SUBACK", fmt.Sprintf("SUBACK id=%d", subID), rraw, DescribeMQTTFields(rh, rb), false)
			break
		}
		c.handleIncomingPacket(conn, rh, rb, rraw)
	}
	_ = conn.SetReadDeadline(time.Time{})

	// Publish connection=ONLINE (QoS 1, retained), initial factsheet (retained), and initial state.
	c.publishConnectionOnline(conn, cfg)
	c.publishFactsheetTo(conn, cfg)
	c.publishStateTo(conn, cfg)
	return conn, nil
}

func parseOneRaw(raw []byte) (hdr byte, body []byte, next int, err error) {
	if len(raw) < 2 {
		return 0, nil, 0, errors.New("short packet")
	}
	hdr = raw[0]
	pos := 1
	mult := 1
	rem := 0
	for {
		if pos >= len(raw) || pos > 4 {
			return hdr, nil, 0, errors.New("bad remaining length")
		}
		b := raw[pos]
		pos++
		rem += int(b&0x7F) * mult
		if b&0x80 == 0 {
			break
		}
		mult *= 128
	}
	if pos+rem > len(raw) {
		return hdr, nil, 0, errors.New("truncated body")
	}
	return hdr, raw[pos : pos+rem], pos + rem, nil
}

func (c *Client) publishConnectionOnline(conn net.Conn, cfg ClientConfig) {
	topic := BuildTopic(cfg.InterfaceName, cfg.MajorVersion, cfg.Manufacturer, cfg.SerialNumber, TopicConnection)
	msg := ConnectionMsg{Header: c.makeHeader(cfg, topic), ConnectionState: ConnOnline}
	payload, err := json.Marshal(msg)
	if err != nil {
		return
	}
	pid := c.allocPktID()
	pkt := EncodePublish(topic, payload, 1, true, false, pid)
	if c.writeRawTo(conn, pkt) == nil {
		c.logRaw(core.DirTX, topic, "PUB/connection", "connection=ONLINE (retained)", pkt, DescribeVDA5050PublishFields(pkt[0], bodySlice(pkt), topic, 1, true, &pid, payload), false)
	}
}

func (c *Client) buildFactsheet(cfg ClientConfig) FactsheetMsg {
	topic := BuildTopic(cfg.InterfaceName, cfg.MajorVersion, cfg.Manufacturer, cfg.SerialNumber, TopicFactsheet)
	angMin := 0.05
	angMax := 1.5
	return FactsheetMsg{
		Header: c.makeHeader(cfg, topic),
		TypeSpecification: TypeSpecification{
			SeriesName:        "ProtoSim-AMR-200",
			SeriesDescription: "VDA 5050 v2.1.0 Simulated Autonomous Mobile Robot",
			AGVKinematic:      "DIFF",
			AGVClass:          "CARRIER",
			MaxLoadMass:       200,
			LocalizationTypes: []string{"NATURAL", "DMC"},
			NavigationTypes:   []string{"AUTONOMOUS", "VIRTUAL_LINE_GUIDED"},
		},
		PhysicalParameters: PhysicalParameters{
			SpeedMin:        0.05,
			SpeedMax:        cfg.MaxSpeed,
			AngularSpeedMin: &angMin,
			AngularSpeedMax: &angMax,
			AccelerationMax: 1.2,
			DecelerationMax: 1.5,
			HeightMin:       0.25,
			HeightMax:       0.32,
			Width:           0.65,
			Length:          0.95,
		},
		ProtocolLimits: ProtocolLimits{
			MaxStringLens: MaxStringLens{MsgLen: 65536, TopicSerialLen: 64, TopicElemLen: 64, IDLen: 64, EnumLen: 32, LoadIDLen: 64},
			MaxArrayLens:  MaxArrayLens{OrderNodes: 200, OrderEdges: 200, NodeActions: 16, EdgeActions: 16, InstantActions: 16, StateNodeStates: 200, StateEdgeStates: 200, StateActionState: 200, StateErrors: 64},
			Timing:        TimingLimits{MinOrderInterval: 0.2, MinStateInterval: 0.2, DefaultStateInterval: float64(cfg.StateIntervalMs) / 1000.0, VisualizationInterv: float64(cfg.VisIntervalMs) / 1000.0},
		},
		ProtocolFeatures: ProtocolFeatures{
			OptionalParameters: []OptionalParameter{
				{Parameter: "order.nodes.nodePosition.allowedDeviationXY", Support: "SUPPORTED"},
				{Parameter: "order.edges.maxSpeed", Support: "SUPPORTED"},
			},
			AGVActions: []AGVActionSpec{
				{ActionType: "startPause", ActionScopes: []string{"INSTANT"}, BlockingTypes: []string{"NONE"}},
				{ActionType: "stopPause", ActionScopes: []string{"INSTANT"}, BlockingTypes: []string{"NONE"}},
				{ActionType: "cancelOrder", ActionScopes: []string{"INSTANT"}, BlockingTypes: []string{"NONE"}},
				{ActionType: "factsheetRequest", ActionScopes: []string{"INSTANT"}, BlockingTypes: []string{"NONE"}},
				{ActionType: "stateRequest", ActionScopes: []string{"INSTANT"}, BlockingTypes: []string{"NONE"}},
				{ActionType: "initPosition", ActionScopes: []string{"INSTANT"}, BlockingTypes: []string{"NONE"}, ActionParameters: []ActionParamSpec{
					{Key: "x", ValueDataType: "FLOAT"},
					{Key: "y", ValueDataType: "FLOAT"},
					{Key: "theta", ValueDataType: "FLOAT"},
					{Key: "mapId", ValueDataType: "STRING"},
					{Key: "lastNodeId", ValueDataType: "STRING", IsOptional: true},
				}},
				{ActionType: "startCharging", ActionScopes: []string{"INSTANT", "NODE"}, BlockingTypes: []string{"NONE", "SOFT"}},
				{ActionType: "stopCharging", ActionScopes: []string{"INSTANT", "NODE"}, BlockingTypes: []string{"NONE", "SOFT"}},
				{ActionType: "pick", ActionScopes: []string{"NODE"}, BlockingTypes: []string{"SOFT", "HARD"}},
				{ActionType: "drop", ActionScopes: []string{"NODE"}, BlockingTypes: []string{"SOFT", "HARD"}},
				{ActionType: "detectObject", ActionScopes: []string{"NODE", "EDGE"}, BlockingTypes: []string{"NONE"}},
			},
		},
		AGVGeometry: AGVGeometry{
			WheelDefinitions: []WheelDef{
				{Type: "DRIVE", IsActiveDriven: true, IsActiveSteered: false, Position: WheelPos{X: 0, Y: 0.28}, Diameter: 0.16, Width: 0.05},
				{Type: "DRIVE", IsActiveDriven: true, IsActiveSteered: false, Position: WheelPos{X: 0, Y: -0.28}, Diameter: 0.16, Width: 0.05},
			},
			Envelopes2D: []Envelope2D{{
				Set: "DEFAULT",
				PolygonPoints: []Point2D{{X: -0.475, Y: -0.325}, {X: 0.475, Y: -0.325}, {X: 0.475, Y: 0.325}, {X: -0.475, Y: 0.325}},
			}},
		},
		LoadSpecification: LoadSpecification{
			LoadPositions: []string{"CENTER"},
			LoadSets: []LoadSet{{
				SetName:        "EPAL_SET",
				LoadType:       "EPAL",
				LoadDimensions: &LoadDimensions{Length: 0.8, Width: 0.6},
				MaxWeight:      200,
			}},
		},
		VehicleConfig: &VehicleConfig{
			Versions: []VersionKV{{Key: "simulator", Value: "ProtoSim-VDA5050"}, {Key: "spec", Value: cfg.Version}},
		},
	}
}

func (c *Client) buildState(cfg ClientConfig) StateMsg {
	topic := BuildTopic(cfg.InterfaceName, cfg.MajorVersion, cfg.Manufacturer, cfg.SerialNumber, TopicState)
	c.vmu.Lock()
	pos := c.pos
	vel := c.vel
	nodes := append([]NodeState(nil), c.nodeStates...)
	edges := append([]EdgeState(nil), c.edgeStates...)
	acts := append([]ActionState(nil), c.actionStates...)
	errs := append([]ErrorObj(nil), c.errors...)
	maps := append([]MapInfo(nil), c.maps...)
	loads := append([]Load(nil), c.loads...)
	volt := c.batteryVoltage
	health := 98.0
	reach := math.Max(0, c.batteryCharge*12.0)
	msg := StateMsg{
		Header:             c.makeHeader(cfg, topic),
		Maps:               maps,
		OrderID:            c.orderID,
		OrderUpdateID:      c.orderUpdateID,
		LastNodeID:         c.lastNodeID,
		LastNodeSequenceID: c.lastNodeSeqID,
		Driving:            c.driving,
		Paused:             c.paused,
		NewBaseRequest:     c.newBaseRequest,
		OperatingMode:      c.operatingMode,
		NodeStates:         nodes,
		EdgeStates:         edges,
		AGVPosition:        &pos,
		Velocity:           &vel,
		Loads:              loads,
		ActionStates:       acts,
		BatteryState: BatteryState{
			BatteryCharge:  math.Round(c.batteryCharge*10) / 10,
			BatteryVoltage: &volt,
			BatteryHealth:  &health,
			Charging:       c.charging,
			Reach:          &reach,
		},
		Errors:      errs,
		SafetyState: SafetyState{EStop: c.eStop, FieldViolation: c.fieldViolation},
	}
	c.vmu.Unlock()
	if msg.NodeStates == nil {
		msg.NodeStates = []NodeState{}
	}
	if msg.EdgeStates == nil {
		msg.EdgeStates = []EdgeState{}
	}
	if msg.ActionStates == nil {
		msg.ActionStates = []ActionState{}
	}
	if msg.Errors == nil {
		msg.Errors = []ErrorObj{}
	}
	return msg
}

func (c *Client) buildVis(cfg ClientConfig) VisualizationMsg {
	topic := BuildTopic(cfg.InterfaceName, cfg.MajorVersion, cfg.Manufacturer, cfg.SerialNumber, TopicVisualization)
	c.vmu.Lock()
	pos := c.pos
	vel := c.vel
	c.vmu.Unlock()
	return VisualizationMsg{
		Header:      c.makeHeader(cfg, topic),
		AGVPosition: &pos,
		Velocity:    &vel,
	}
}

func (c *Client) publishFactsheetTo(conn net.Conn, cfg ClientConfig) error {
	topic := BuildTopic(cfg.InterfaceName, cfg.MajorVersion, cfg.Manufacturer, cfg.SerialNumber, TopicFactsheet)
	msg := c.buildFactsheet(cfg)
	payload, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	pkt := EncodePublish(topic, payload, 0, true, false, 0)
	if err := c.writeRawTo(conn, pkt); err != nil {
		return err
	}
	c.logRaw(core.DirTX, topic, "PUB/factsheet", fmt.Sprintf("factsheet (%s, retained, %d B)", msg.TypeSpecification.SeriesName, len(payload)), pkt, DescribeVDA5050PublishFields(pkt[0], bodySlice(pkt), topic, 0, true, nil, payload), false)
	return nil
}

func (c *Client) publishStateTo(conn net.Conn, cfg ClientConfig) error {
	topic := BuildTopic(cfg.InterfaceName, cfg.MajorVersion, cfg.Manufacturer, cfg.SerialNumber, TopicState)
	msg := c.buildState(cfg)
	payload, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	pkt := EncodePublish(topic, payload, 0, false, false, 0)
	if err := c.writeRawTo(conn, pkt); err != nil {
		return err
	}
	sum := fmt.Sprintf("state order=%s last=%s driving=%t paused=%t bat=%.1f%% remN=%d", msg.OrderID, msg.LastNodeID, msg.Driving, msg.Paused, msg.BatteryState.BatteryCharge, len(msg.NodeStates))
	c.logRaw(core.DirTX, topic, "PUB/state", sum, pkt, DescribeVDA5050PublishFields(pkt[0], bodySlice(pkt), topic, 0, false, nil, payload), false)
	return nil
}

func (c *Client) publishVisTo(conn net.Conn, cfg ClientConfig) error {
	topic := BuildTopic(cfg.InterfaceName, cfg.MajorVersion, cfg.Manufacturer, cfg.SerialNumber, TopicVisualization)
	msg := c.buildVis(cfg)
	payload, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	pkt := EncodePublish(topic, payload, 0, false, false, 0)
	if err := c.writeRawTo(conn, pkt); err != nil {
		return err
	}
	sum := fmt.Sprintf("vis (%.2f, %.2f, %.2f rad) vx=%.2f", msg.AGVPosition.X, msg.AGVPosition.Y, msg.AGVPosition.Theta, msg.Velocity.Vx)
	c.logRaw(core.DirTX, topic, "PUB/vis", sum, pkt, DescribeVDA5050PublishFields(pkt[0], bodySlice(pkt), topic, 0, false, nil, payload), false)
	return nil
}

// Public manual publish triggers for UI/tests.
func (c *Client) PublishStateNow() error {
	c.mu.RLock()
	conn := c.conn
	cfg := c.cfg
	c.mu.RUnlock()
	if conn == nil {
		return errors.New(core.Tr("VDA 5050 客户端未连接", "VDA 5050 client is not connected"))
	}
	return c.publishStateTo(conn, cfg)
}

func (c *Client) PublishFactsheetNow() error {
	c.mu.RLock()
	conn := c.conn
	cfg := c.cfg
	c.mu.RUnlock()
	if conn == nil {
		return errors.New(core.Tr("VDA 5050 客户端未连接", "VDA 5050 client is not connected"))
	}
	return c.publishFactsheetTo(conn, cfg)
}

func (c *Client) PublishVisNow() error {
	c.mu.RLock()
	conn := c.conn
	cfg := c.cfg
	c.mu.RUnlock()
	if conn == nil {
		return errors.New(core.Tr("VDA 5050 客户端未连接", "VDA 5050 client is not connected"))
	}
	return c.publishVisTo(conn, cfg)
}

func (c *Client) TriggerError(errType, errLevel, errDesc, errHint string) error {
	if strings.TrimSpace(errType) == "" {
		errType = "manualFault"
	}
	if errLevel != ErrorFatal {
		errLevel = ErrorWarning
	}
	c.vmu.Lock()
	c.errors = append(c.errors, ErrorObj{
		ErrorType:        errType,
		ErrorLevel:       errLevel,
		ErrorDescription: errDesc,
		ErrorHint:        errHint,
	})
	if errLevel == ErrorFatal {
		c.driving = false
		c.vel = Velocity{}
	}
	c.vmu.Unlock()
	c.emitSnapshot()
	return c.PublishStateNow()
}

func (c *Client) ClearErrors() error {
	c.vmu.Lock()
	c.errors = nil
	c.vmu.Unlock()
	c.emitSnapshot()
	return c.PublishStateNow()
}

func (c *Client) UpdateVehicleState(battery *float64, charging *bool, opMode, eStop string, fieldViol *bool, x, y, theta *float64, mapID string, paused *bool) error {
	c.vmu.Lock()
	if battery != nil {
		b := *battery
		if b < 0 {
			b = 0
		} else if b > 100 {
			b = 100
		}
		c.batteryCharge = b
		c.batteryVoltage = 48.0 + (b/100.0)*4.0
	}
	if charging != nil {
		c.charging = *charging
	}
	if opMode != "" {
		c.operatingMode = opMode
	}
	if eStop != "" {
		c.eStop = eStop
		if eStop != EStopNone {
			c.driving = false
			c.vel = Velocity{}
		}
	}
	if fieldViol != nil {
		c.fieldViolation = *fieldViol
		if *fieldViol {
			c.driving = false
			c.vel = Velocity{}
		}
	}
	if x != nil {
		c.pos.X = *x
	}
	if y != nil {
		c.pos.Y = *y
	}
	if theta != nil {
		c.pos.Theta = *theta
	}
	if mapID != "" {
		c.pos.MapID = mapID
	}
	if paused != nil {
		c.paused = *paused
		if *paused {
			c.driving = false
			c.vel = Velocity{}
		}
	}
	c.appendClientTrailLocked()
	c.vmu.Unlock()
	c.emitSnapshot()
	c.mu.RLock()
	connected := c.conn != nil
	c.mu.RUnlock()
	if connected {
		return c.PublishStateNow()
	}
	return nil
}

func (c *Client) appendClientTrailLocked() {
	if n := len(c.trail); n > 0 {
		last := c.trail[n-1]
		if math.Abs(last.X-c.pos.X) < 1e-4 && math.Abs(last.Y-c.pos.Y) < 1e-4 {
			return
		}
	}
	c.trail = append(c.trail, TrailPoint{X: c.pos.X, Y: c.pos.Y})
	if len(c.trail) > 120 {
		c.trail = c.trail[len(c.trail)-120:]
	}
}

func (c *Client) readLoop(conn net.Conn, stopCh chan struct{}) {
	defer c.wg.Done()
	for {
		hdr, body, raw, err := ReadPacket(conn, maxMQTTPacketBytes)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
			}
			c.markDisconnected(conn, err)
			return
		}
		c.handleIncomingPacket(conn, hdr, body, raw)
	}
}

func (c *Client) handleIncomingPacket(conn net.Conn, hdr byte, body, raw []byte) {
	peer := conn.RemoteAddr().String()
	switch hdr & 0xF0 {
	case 0x30: // PUBLISH
		topic, payload, qos, retain, _, pktID, err := DecodePublish(hdr, body)
		if err != nil {
			c.logRaw(core.DirRX, peer, "PUBLISH", err.Error(), raw, DescribeMQTTFields(hdr, body), true)
			return
		}
		ti, terr := ParseTopic(topic)
		label := "PUBLISH"
		if terr == nil {
			label = "SUB/" + ti.Subtopic
		}
		isErr := len(payload) > 0 && !json.Valid(payload)
		c.logRaw(core.DirRX, topic, label, fmt.Sprintf("%s (%d B)", topic, len(payload)), raw, DescribeVDA5050PublishFields(hdr, body, topic, qos, retain, pktID, payload), isErr)
		if qos == 1 && pktID != nil {
			ack := EncodePacketID(pktPUBACK, *pktID)
			if c.writeRawTo(conn, ack) == nil {
				c.logRaw(core.DirTX, peer, "PUBACK", fmt.Sprintf("PUBACK id=%d", *pktID), ack, DescribeMQTTFields(ack[0], ack[2:]), false)
			}
		} else if qos == 2 && pktID != nil {
			rec := EncodePacketID(pktPUBREC, *pktID)
			if c.writeRawTo(conn, rec) == nil {
				c.logRaw(core.DirTX, peer, "PUBREC", fmt.Sprintf("PUBREC id=%d", *pktID), rec, DescribeMQTTFields(rec[0], rec[2:]), false)
			}
		}
		if terr == nil {
			switch ti.Subtopic {
			case TopicOrder:
				c.handleOrder(conn, payload)
			case TopicInstantActions:
				c.handleInstantActions(conn, payload)
			}
		}
	case 0x40: // PUBACK
		c.logRaw(core.DirRX, peer, "PUBACK", fmt.Sprintf("MQTT PUBACK (%d B)", len(raw)), raw, DescribeMQTTFields(hdr, body), false)
	case 0x50: // PUBREC
		if id, err := DecodePacketID(body); err == nil {
			c.logRaw(core.DirRX, peer, "PUBREC", fmt.Sprintf("PUBREC id=%d", id), raw, DescribeMQTTFields(hdr, body), false)
			rel := EncodePacketID(pktPUBREL, id)
			if c.writeRawTo(conn, rel) == nil {
				c.logRaw(core.DirTX, peer, "PUBREL", fmt.Sprintf("PUBREL id=%d", id), rel, DescribeMQTTFields(rel[0], rel[2:]), false)
			}
		}
	case 0x60: // PUBREL
		if id, err := DecodePacketID(body); err == nil {
			c.logRaw(core.DirRX, peer, "PUBREL", fmt.Sprintf("PUBREL id=%d", id), raw, DescribeMQTTFields(hdr, body), false)
			comp := EncodePacketID(pktPUBCOMP, id)
			if c.writeRawTo(conn, comp) == nil {
				c.logRaw(core.DirTX, peer, "PUBCOMP", fmt.Sprintf("PUBCOMP id=%d", id), comp, DescribeMQTTFields(comp[0], comp[2:]), false)
			}
		}
	case 0x70: // PUBCOMP
		c.logRaw(core.DirRX, peer, "PUBCOMP", fmt.Sprintf("MQTT PUBCOMP (%d B)", len(raw)), raw, DescribeMQTTFields(hdr, body), false)
	case 0x90: // SUBACK
		c.logRaw(core.DirRX, peer, "SUBACK", fmt.Sprintf("MQTT SUBACK (%d B)", len(raw)), raw, DescribeMQTTFields(hdr, body), false)
	case 0xD0: // PINGRESP
		c.logRaw(core.DirRX, peer, "PINGRESP", "MQTT PINGRESP", raw, DescribeMQTTFields(hdr, body), false)
	default:
		c.logRaw(core.DirRX, peer, PacketTypeName(hdr), fmt.Sprintf("MQTT %s", PacketTypeName(hdr)), raw, DescribeMQTTFields(hdr, body), false)
	}
}

func (c *Client) addOrUpdateActionLocked(action Action, status, result string) {
	if idx, ok := c.actionIndex[action.ActionID]; ok && idx < len(c.actionStates) {
		c.actionStates[idx].ActionStatus = status
		if result != "" {
			c.actionStates[idx].ResultDescription = result
		}
		return
	}
	c.actionIndex[action.ActionID] = len(c.actionStates)
	c.actionStates = append(c.actionStates, ActionState{
		ActionID:          action.ActionID,
		ActionType:        action.ActionType,
		ActionDescription: action.ActionDescription,
		ActionStatus:      status,
		ResultDescription: result,
	})
}

func (c *Client) clearErrorsByTypeLocked(types ...string) {
	keep := c.errors[:0]
	for _, e := range c.errors {
		drop := false
		for _, tp := range types {
			if e.ErrorType == tp {
				drop = true
				break
			}
		}
		if !drop {
			keep = append(keep, e)
		}
	}
	c.errors = keep
}

func (c *Client) handleOrder(conn net.Conn, payload []byte) {
	cfg := c.GetConfig()
	var msg OrderMsg
	if err := json.Unmarshal(payload, &msg); err != nil {
		c.vmu.Lock()
		c.errors = append(c.errors, ErrorObj{
			ErrorType:        "validationError",
			ErrorLevel:       ErrorWarning,
			ErrorDescription: fmt.Sprintf(core.Tr("订单 JSON 解析失败: %v", "Order JSON parse failed: %v"), err),
		})
		c.vmu.Unlock()
		_ = c.publishStateTo(conn, cfg)
		c.emitSnapshot()
		return
	}
	if err := ValidateOrder(msg); err != nil {
		c.vmu.Lock()
		c.errors = append(c.errors, ErrorObj{
			ErrorType:        "validationError",
			ErrorLevel:       ErrorWarning,
			ErrorDescription: err.Error(),
		})
		c.vmu.Unlock()
		_ = c.publishStateTo(conn, cfg)
		c.emitSnapshot()
		return
	}

	c.vmu.Lock()
	if msg.OrderID == c.orderID && c.orderID != "" {
		if msg.OrderUpdateID < c.orderUpdateID {
			c.errors = append(c.errors, ErrorObj{
				ErrorType:        "orderUpdateError",
				ErrorLevel:       ErrorWarning,
				ErrorDescription: fmt.Sprintf(core.Tr("订单更新号 %d 小于当前 %d", "orderUpdateId %d < current %d"), msg.OrderUpdateID, c.orderUpdateID),
				ErrorReferences:  []ErrorRef{{ReferenceKey: "orderId", ReferenceValue: msg.OrderID}, {ReferenceKey: "orderUpdateId", ReferenceValue: strconv.FormatUint(uint64(msg.OrderUpdateID), 10)}},
			})
			c.vmu.Unlock()
			_ = c.publishStateTo(conn, cfg)
			c.emitSnapshot()
			return
		}
		if msg.OrderUpdateID == c.orderUpdateID {
			// Duplicate resend: ignore per §6.6.4.3.
			c.vmu.Unlock()
			return
		}
		// Order update stitching (§6.6.2).
		first := msg.Nodes[0]
		stitchOK := false
		// Find decision point (last released node in nodeStates) or lastNode.
		lastBaseIdx := -1
		for i, ns := range c.nodeStates {
			if ns.Released {
				lastBaseIdx = i
			}
		}
		if lastBaseIdx >= 0 && c.nodeStates[lastBaseIdx].NodeID == first.NodeID && c.nodeStates[lastBaseIdx].SequenceID == first.SequenceID {
			// Keep base nodes up through stitching node, drop old horizon, append new nodes after stitch node.
			c.nodeStates = c.nodeStates[:lastBaseIdx+1]
			for _, n := range msg.Nodes[1:] {
				c.nodeStates = append(c.nodeStates, NodeState{NodeID: n.NodeID, SequenceID: n.SequenceID, NodeDescription: n.NodeDescription, Released: n.Released, NodePosition: n.NodePosition})
				c.orderNodes[n.SequenceID] = n
				c.nodeActions[n.SequenceID] = n.Actions
				for _, a := range n.Actions {
					c.addOrUpdateActionLocked(a, ActionWaiting, "")
				}
			}
			// Keep base edges before stitch node, append new edges.
			keepEdges := c.edgeStates[:0]
			for _, es := range c.edgeStates {
				if es.Released && es.SequenceID < first.SequenceID {
					keepEdges = append(keepEdges, es)
				}
			}
			c.edgeStates = keepEdges
			for _, e := range msg.Edges {
				c.edgeStates = append(c.edgeStates, EdgeState{EdgeID: e.EdgeID, SequenceID: e.SequenceID, EdgeDescription: e.EdgeDescription, Released: e.Released, Trajectory: e.Trajectory})
				c.orderEdges[e.SequenceID] = e
				c.edgeActions[e.SequenceID] = e.Actions
				for _, a := range e.Actions {
					c.addOrUpdateActionLocked(a, ActionWaiting, "")
				}
			}
			stitchOK = true
		} else if len(c.nodeStates) == 0 && c.lastNodeID == first.NodeID && c.lastNodeSeqID == first.SequenceID {
			for _, n := range msg.Nodes[1:] {
				c.nodeStates = append(c.nodeStates, NodeState{NodeID: n.NodeID, SequenceID: n.SequenceID, NodeDescription: n.NodeDescription, Released: n.Released, NodePosition: n.NodePosition})
				c.orderNodes[n.SequenceID] = n
				c.nodeActions[n.SequenceID] = n.Actions
				for _, a := range n.Actions {
					c.addOrUpdateActionLocked(a, ActionWaiting, "")
				}
			}
			for _, e := range msg.Edges {
				c.edgeStates = append(c.edgeStates, EdgeState{EdgeID: e.EdgeID, SequenceID: e.SequenceID, EdgeDescription: e.EdgeDescription, Released: e.Released, Trajectory: e.Trajectory})
				c.orderEdges[e.SequenceID] = e
				c.edgeActions[e.SequenceID] = e.Actions
				for _, a := range e.Actions {
					c.addOrUpdateActionLocked(a, ActionWaiting, "")
				}
			}
			stitchOK = true
		}
		if !stitchOK {
			c.errors = append(c.errors, ErrorObj{
				ErrorType:        "orderUpdateError",
				ErrorLevel:       ErrorWarning,
				ErrorDescription: core.Tr("订单更新拼接节点与当前决策点不匹配", "Order update stitch node does not match current decision point"),
				ErrorReferences:  []ErrorRef{{ReferenceKey: "orderId", ReferenceValue: msg.OrderID}, {ReferenceKey: "nodeId", ReferenceValue: first.NodeID}},
			})
			c.vmu.Unlock()
			_ = c.publishStateTo(conn, cfg)
			c.emitSnapshot()
			return
		}
		c.orderUpdateID = msg.OrderUpdateID
		c.newBaseRequest = false
		c.clearErrorsByTypeLocked("validationError", "orderUpdateError")
		cp := msg
		c.lastOrder = &cp
		c.vmu.Unlock()
		_ = c.publishStateTo(conn, cfg)
		c.emitSnapshot()
		return
	}

	// Brand-new orderId.
	c.orderID = msg.OrderID
	c.orderUpdateID = msg.OrderUpdateID
	c.newBaseRequest = false
	c.activeEdgeSeq = nil
	c.nodeStates = make([]NodeState, 0, len(msg.Nodes))
	c.edgeStates = make([]EdgeState, 0, len(msg.Edges))
	c.orderNodes = make(map[uint32]Node, len(msg.Nodes))
	c.orderEdges = make(map[uint32]Edge, len(msg.Edges))
	c.nodeActions = make(map[uint32][]Action, len(msg.Nodes))
	c.edgeActions = make(map[uint32][]Action, len(msg.Edges))
	c.actionStates = []ActionState{}
	c.actionIndex = make(map[string]int)
	c.clearErrorsByTypeLocked("validationError", "orderUpdateError", "noOrderToCancel")
	cp := msg
	c.lastOrder = &cp

	for _, n := range msg.Nodes {
		c.nodeStates = append(c.nodeStates, NodeState{
			NodeID:          n.NodeID,
			SequenceID:      n.SequenceID,
			NodeDescription: n.NodeDescription,
			Released:        n.Released,
			NodePosition:    n.NodePosition,
		})
		c.orderNodes[n.SequenceID] = n
		c.nodeActions[n.SequenceID] = n.Actions
		for _, a := range n.Actions {
			c.addOrUpdateActionLocked(a, ActionWaiting, "")
		}
	}
	for _, e := range msg.Edges {
		c.edgeStates = append(c.edgeStates, EdgeState{
			EdgeID:          e.EdgeID,
			SequenceID:      e.SequenceID,
			EdgeDescription: e.EdgeDescription,
			Released:        e.Released,
			Trajectory:      e.Trajectory,
		})
		c.orderEdges[e.SequenceID] = e
		c.edgeActions[e.SequenceID] = e.Actions
		for _, a := range e.Actions {
			c.addOrUpdateActionLocked(a, ActionWaiting, "")
		}
	}

	// If already standing on node 0 (within deviation or 0.5m), traverse it immediately.
	if len(c.nodeStates) > 0 && c.nodeStates[0].Released {
		n0 := c.orderNodes[c.nodeStates[0].SequenceID]
		reached := n0.NodePosition == nil
		if n0.NodePosition != nil {
			dev := 0.5
			if n0.NodePosition.AllowedDeviationXY != nil && *n0.NodePosition.AllowedDeviationXY > dev {
				dev = *n0.NodePosition.AllowedDeviationXY
			}
			if math.Hypot(n0.NodePosition.X-c.pos.X, n0.NodePosition.Y-c.pos.Y) <= dev {
				reached = true
			}
		}
		if reached {
			c.completeNodeLocked(n0)
		}
	}
	c.vmu.Unlock()
	_ = c.publishStateTo(conn, cfg)
	c.emitSnapshot()
}

func (c *Client) completeNodeLocked(n Node) {
	c.lastNodeID = n.NodeID
	c.lastNodeSeqID = n.SequenceID
	if n.NodePosition != nil {
		c.pos.X = n.NodePosition.X
		c.pos.Y = n.NodePosition.Y
		if n.NodePosition.Theta != nil {
			c.pos.Theta = *n.NodePosition.Theta
		}
		if n.NodePosition.MapID != "" {
			c.pos.MapID = n.NodePosition.MapID
		}
		c.appendClientTrailLocked()
	}
	// Pop node 0 if matching.
	if len(c.nodeStates) > 0 && c.nodeStates[0].SequenceID == n.SequenceID {
		c.nodeStates = c.nodeStates[1:]
	}
	// Finish active incoming edge & its actions.
	if c.activeEdgeSeq != nil {
		seq := *c.activeEdgeSeq
		for _, a := range c.edgeActions[seq] {
			c.addOrUpdateActionLocked(a, ActionFinished, core.Tr("边动作完成", "Edge action completed"))
		}
		if len(c.edgeStates) > 0 && c.edgeStates[0].SequenceID == seq {
			c.edgeStates = c.edgeStates[1:]
		}
		c.activeEdgeSeq = nil
	} else if len(c.edgeStates) > 0 && c.edgeStates[0].SequenceID < n.SequenceID {
		seq := c.edgeStates[0].SequenceID
		for _, a := range c.edgeActions[seq] {
			c.addOrUpdateActionLocked(a, ActionFinished, core.Tr("边动作完成", "Edge action completed"))
		}
		c.edgeStates = c.edgeStates[1:]
	}
	// Execute node actions (completing them cleanly in simulation).
	for _, a := range c.nodeActions[n.SequenceID] {
		switch a.ActionType {
		case "startCharging":
			c.charging = true
			c.addOrUpdateActionLocked(a, ActionFinished, core.Tr("开始充电", "Charging started"))
		case "stopCharging":
			c.charging = false
			c.addOrUpdateActionLocked(a, ActionFinished, core.Tr("停止充电", "Charging stopped"))
		default:
			c.addOrUpdateActionLocked(a, ActionFinished, fmt.Sprintf(core.Tr("节点 %s 动作完成", "Action completed at node %s"), n.NodeID))
		}
	}
}

func paramFloat(params []ActionParameter, key string) (float64, bool) {
	for _, p := range params {
		if p.Key == key {
			switch v := p.Value.(type) {
			case float64:
				return v, true
			case int:
				return float64(v), true
			case string:
				if f, err := strconv.ParseFloat(v, 64); err == nil {
					return f, true
				}
			}
		}
	}
	return 0, false
}

func paramString(params []ActionParameter, key string) (string, bool) {
	for _, p := range params {
		if p.Key == key {
			if s, ok := p.Value.(string); ok {
				return s, true
			}
			return fmt.Sprintf("%v", p.Value), true
		}
	}
	return "", false
}

func (c *Client) handleInstantActions(conn net.Conn, payload []byte) {
	cfg := c.GetConfig()
	var msg InstantActionsMsg
	if err := json.Unmarshal(payload, &msg); err != nil {
		return
	}
	if err := ValidateInstantActions(msg); err != nil {
		return
	}

	needFactsheet := false
	needState := true

	c.vmu.Lock()
	for _, a := range msg.Actions {
		c.lastInstantLog = append([]string{fmt.Sprintf("%s %s (%s)", time.Now().Format("15:04:05"), a.ActionType, a.ActionID)}, c.lastInstantLog...)
		if len(c.lastInstantLog) > 30 {
			c.lastInstantLog = c.lastInstantLog[:30]
		}
		switch a.ActionType {
		case "startPause":
			c.paused = true
			c.driving = false
			c.vel = Velocity{}
			for i := range c.actionStates {
				if c.actionStates[i].ActionStatus == ActionRunning {
					c.actionStates[i].ActionStatus = ActionPaused
				}
			}
			c.addOrUpdateActionLocked(a, ActionFinished, core.Tr("已进入暂停状态", "Paused"))
		case "stopPause":
			c.paused = false
			for i := range c.actionStates {
				if c.actionStates[i].ActionStatus == ActionPaused {
					c.actionStates[i].ActionStatus = ActionRunning
				}
			}
			c.addOrUpdateActionLocked(a, ActionFinished, core.Tr("已恢复行驶", "Resumed"))
		case "cancelOrder":
			if c.orderID == "" || (len(c.nodeStates) == 0 && !c.driving) {
				c.errors = append(c.errors, ErrorObj{
					ErrorType:        "noOrderToCancel",
					ErrorLevel:       ErrorWarning,
					ErrorDescription: core.Tr("当前没有可取消的活动订单", "No active order to cancel"),
					ErrorReferences:  []ErrorRef{{ReferenceKey: "actionId", ReferenceValue: a.ActionID}},
				})
				c.addOrUpdateActionLocked(a, ActionFailed, core.Tr("无活动订单", "No active order"))
			} else {
				c.driving = false
				c.vel = Velocity{}
				c.newBaseRequest = false
				c.activeEdgeSeq = nil
				c.nodeStates = []NodeState{}
				c.edgeStates = []EdgeState{}
				for i := range c.actionStates {
					st := c.actionStates[i].ActionStatus
					if st == ActionWaiting || st == ActionInitializing || st == ActionRunning || st == ActionPaused {
						c.actionStates[i].ActionStatus = ActionFailed
						c.actionStates[i].ResultDescription = core.Tr("订单已取消", "Order canceled")
					}
				}
				c.addOrUpdateActionLocked(a, ActionFinished, core.Tr("订单已取消并清空路线", "Order canceled and route cleared"))
			}
		case "factsheetRequest":
			needFactsheet = true
			c.addOrUpdateActionLocked(a, ActionFinished, core.Tr("已上报 factsheet", "Factsheet published"))
		case "stateRequest":
			needState = true
			c.addOrUpdateActionLocked(a, ActionFinished, core.Tr("已上报 state", "State published"))
		case "initPosition":
			if x, ok := paramFloat(a.ActionParameters, "x"); ok {
				c.pos.X = x
			}
			if y, ok := paramFloat(a.ActionParameters, "y"); ok {
				c.pos.Y = y
			}
			if th, ok := paramFloat(a.ActionParameters, "theta"); ok {
				c.pos.Theta = th
			}
			if mid, ok := paramString(a.ActionParameters, "mapId"); ok && mid != "" {
				c.pos.MapID = mid
			}
			if nid, ok := paramString(a.ActionParameters, "lastNodeId"); ok {
				c.lastNodeID = nid
			}
			c.pos.PositionInitialized = true
			c.appendClientTrailLocked()
			c.addOrUpdateActionLocked(a, ActionFinished, fmt.Sprintf("pose=(%.2f,%.2f,%.2f)", c.pos.X, c.pos.Y, c.pos.Theta))
		case "startCharging":
			c.charging = true
			c.addOrUpdateActionLocked(a, ActionFinished, core.Tr("充电已开启", "Charging enabled"))
		case "stopCharging":
			c.charging = false
			c.addOrUpdateActionLocked(a, ActionFinished, core.Tr("充电已停止", "Charging stopped"))
		default:
			c.addOrUpdateActionLocked(a, ActionFailed, fmt.Sprintf(core.Tr("不支持的即时动作: %s", "Unsupported instantAction: %s"), a.ActionType))
		}
	}
	c.vmu.Unlock()

	if needFactsheet {
		_ = c.publishFactsheetTo(conn, cfg)
	}
	if needState {
		_ = c.publishStateTo(conn, cfg)
	}
	c.emitSnapshot()
}

func (c *Client) stepSim(dt float64, maxSpeed float64) bool {
	c.vmu.Lock()
	defer c.vmu.Unlock()
	if c.charging {
		c.batteryCharge += dt * 1.5
		if c.batteryCharge > 100 {
			c.batteryCharge = 100
		}
		c.batteryVoltage = 48.0 + (c.batteryCharge/100.0)*4.0
	}
	if c.paused || c.eStop != EStopNone || c.fieldViolation || c.operatingMode != ModeAutomatic {
		changed := c.driving
		c.driving = false
		c.vel = Velocity{}
		return changed
	}
	if len(c.nodeStates) == 0 {
		changed := c.driving
		c.driving = false
		c.vel = Velocity{}
		return changed
	}
	next := c.nodeStates[0]
	if !next.Released {
		changed := !c.newBaseRequest || c.driving
		c.driving = false
		c.vel = Velocity{}
		c.newBaseRequest = true
		return changed
	}

	targetNode, ok := c.orderNodes[next.SequenceID]
	if !ok || targetNode.NodePosition == nil {
		c.completeNodeLocked(targetNode)
		return true
	}

	// Activate incoming edge if present.
	speed := maxSpeed
	if len(c.edgeStates) > 0 && c.edgeStates[0].Released && c.edgeStates[0].SequenceID < next.SequenceID {
		eSeq := c.edgeStates[0].SequenceID
		if c.activeEdgeSeq == nil || *c.activeEdgeSeq != eSeq {
			s := eSeq
			c.activeEdgeSeq = &s
			for _, a := range c.edgeActions[eSeq] {
				c.addOrUpdateActionLocked(a, ActionRunning, core.Tr("边动作执行中", "Edge action running"))
			}
		}
		if e, eok := c.orderEdges[eSeq]; eok && e.MaxSpeed != nil && *e.MaxSpeed > 0 && *e.MaxSpeed < speed {
			speed = *e.MaxSpeed
		}
	}

	dx := targetNode.NodePosition.X - c.pos.X
	dy := targetNode.NodePosition.Y - c.pos.Y
	dist := math.Hypot(dx, dy)
	step := speed * dt
	if dist <= step || dist < 1e-4 {
		c.completeNodeLocked(targetNode)
		if len(c.nodeStates) == 0 {
			c.driving = false
			c.vel = Velocity{}
		} else if !c.nodeStates[0].Released {
			c.driving = false
			c.vel = Velocity{}
			c.newBaseRequest = true
		}
		return true
	}

	c.pos.X += (dx / dist) * step
	c.pos.Y += (dy / dist) * step
	c.pos.Theta = math.Atan2(dy, dx)
	c.vel = Velocity{Vx: speed, Vy: 0, Omega: 0}
	c.driving = true
	if !c.charging {
		c.batteryCharge -= dt * 0.08
		if c.batteryCharge < 5 {
			c.batteryCharge = 5
		}
		c.batteryVoltage = 48.0 + (c.batteryCharge/100.0)*4.0
	}
	c.appendClientTrailLocked()
	return false
}

func (c *Client) simLoop(stopCh chan struct{}) {
	defer c.wg.Done()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()

	lastState := time.Now()
	lastVis := time.Now()
	lastPing := time.Now()

	for {
		select {
		case <-stopCh:
			return
		case now := <-tick.C:
			c.mu.RLock()
			conn := c.conn
			cfg := c.cfg
			c.mu.RUnlock()

			eventChanged := c.stepSim(0.1, cfg.MaxSpeed)
			if conn == nil {
				continue
			}

			// Keepalive PINGREQ.
			if cfg.KeepAliveSec > 0 {
				pingEvery := time.Duration(cfg.KeepAliveSec) * 500 * time.Millisecond
				if pingEvery < time.Second {
					pingEvery = time.Second
				}
				if now.Sub(lastPing) >= pingEvery {
					lastPing = now
					pkt := []byte{pktPINGREQ, 0x00}
					if c.writeRawTo(conn, pkt) == nil {
						c.logRaw(core.DirTX, conn.RemoteAddr().String(), "PINGREQ", "MQTT PINGREQ", pkt, DescribeMQTTFields(pktPINGREQ, nil), false)
					}
				}
			}

			if eventChanged || now.Sub(lastState) >= time.Duration(cfg.StateIntervalMs)*time.Millisecond {
				lastState = now
				_ = c.publishStateTo(conn, cfg)
				c.emitSnapshot()
			}
			if cfg.VisIntervalMs > 0 && now.Sub(lastVis) >= time.Duration(cfg.VisIntervalMs)*time.Millisecond {
				lastVis = now
				_ = c.publishVisTo(conn, cfg)
			}
		}
	}
}

func (c *Client) markDisconnected(conn net.Conn, err error) {
	c.mu.Lock()
	if !c.running || c.conn != conn || c.conn == nil {
		c.mu.Unlock()
		return
	}
	c.conn = nil
	cfg := c.cfg
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	c.lastError = err.Error()
	if cfg.AutoReconnect {
		c.state = core.ConnStateReconnecting
	} else {
		c.state = core.ConnStateDisconnected
	}
	rch := c.reconnectCh
	c.mu.Unlock()

	_ = conn.Close()
	if cfg.AutoReconnect {
		c.logSys("DISCONNECT", addr, fmt.Sprintf(core.Tr("与 VDA 5050 Broker %s 连接已断开，准备自动重连: %v", "Disconnected from VDA 5050 broker %s, preparing auto-reconnect: %v"), addr, err), true)
		select {
		case rch <- false:
		default:
		}
	} else {
		c.logSys("DISCONNECT", addr, fmt.Sprintf(core.Tr("与 VDA 5050 Broker %s 连接已断开: %v", "Disconnected from VDA 5050 broker %s: %v"), addr, err), true)
	}
	c.emitSnapshot()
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
				break
			}
			manual = false

			c.reconnectHits.Add(1)
			addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
			c.mu.Lock()
			c.state = core.ConnStateReconnecting
			c.mu.Unlock()
			c.emitSnapshot()

			nextConn, err := c.dialAndHandshake(cfg)
			if err != nil {
				c.mu.Lock()
				c.lastError = err.Error()
				if !cfg.AutoReconnect {
					c.state = core.ConnStateDisconnected
				}
				c.mu.Unlock()
				c.logSys("RECONNECT", addr, fmt.Sprintf(core.Tr("重连 VDA 5050 Broker %s 失败: %v", "Failed to reconnect VDA 5050 broker %s: %v"), addr, err), true)
				c.emitSnapshot()
				if !cfg.AutoReconnect {
					break
				}
				continue
			}

			c.mu.Lock()
			if !c.running {
				c.mu.Unlock()
				_ = nextConn.Close()
				return
			}
			c.conn = nextConn
			c.peer = nextConn.RemoteAddr().String()
			c.state = core.ConnStateConnected
			c.lastError = ""
			c.wg.Add(1)
			go c.readLoop(nextConn, stopCh)
			c.mu.Unlock()
			c.logSys("RECONNECT", addr, fmt.Sprintf(core.Tr("重新连接 VDA 5050 Broker 成功: %s", "Reconnected to VDA 5050 broker: %s"), addr), false)
			c.emitSnapshot()
			break
		}
	}
}

func (c *Client) SnapshotMap() map[string]any {
	cfg := c.GetConfig()
	st := c.buildState(cfg)
	c.vmu.Lock()
	trail := append([]TrailPoint(nil), c.trail...)
	if trail == nil {
		trail = []TrailPoint{}
	}
	lastOrder := c.lastOrder
	instLog := append([]string(nil), c.lastInstantLog...)
	if instLog == nil {
		instLog = []string{}
	}
	c.vmu.Unlock()

	return map[string]any{
		"config":        cfg,
		"status":        c.Status(),
		"vehicleState":  st,
		"lastOrder":     lastOrder,
		"trail":         trail,
		"instantLog":    instLog,
		"orderTopic":    BuildTopic(cfg.InterfaceName, cfg.MajorVersion, cfg.Manufacturer, cfg.SerialNumber, TopicOrder),
		"instantTopic":  BuildTopic(cfg.InterfaceName, cfg.MajorVersion, cfg.Manufacturer, cfg.SerialNumber, TopicInstantActions),
		"stateTopic":    BuildTopic(cfg.InterfaceName, cfg.MajorVersion, cfg.Manufacturer, cfg.SerialNumber, TopicState),
		"connTopic":     BuildTopic(cfg.InterfaceName, cfg.MajorVersion, cfg.Manufacturer, cfg.SerialNumber, TopicConnection),
		"visTopic":      BuildTopic(cfg.InterfaceName, cfg.MajorVersion, cfg.Manufacturer, cfg.SerialNumber, TopicVisualization),
		"factsheetTopic": BuildTopic(cfg.InterfaceName, cfg.MajorVersion, cfg.Manufacturer, cfg.SerialNumber, TopicFactsheet),
	}
}

func (c *Client) emitSnapshot() {
	if c.host != nil {
		c.host.Emit("vda5050:client", c.SnapshotMap())
	}
}

func (c *Client) logRaw(dir core.Direction, peer, fc, summary string, raw []byte, fields []core.FieldDetail, isErr bool) {
	if c.host == nil {
		return
	}
	hx := ""
	if len(raw) > 0 {
		hx = strings.ToUpper(hex.EncodeToString(raw))
	}
	c.host.Log(core.FrameLog{
		Time:      time.Now().Format("15:04:05.000"),
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		RawHex:    hx,
		Fields:    fields,
		IsError:   isErr,
	})
}

func (c *Client) logSys(fc, peer, summary string, isErr bool) {
	if c.host == nil {
		return
	}
	c.host.Log(core.FrameLog{
		Time:      time.Now().Format("15:04:05.000"),
		Direction: core.DirSYS,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		IsError:   isErr,
	})
}
