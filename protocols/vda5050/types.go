package vda5050

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"

	"protosim/core"
)

const (
	ProtocolID           = "vda5050"
	ServerConfigFileName = "vda5050-server.json"
	DefaultPort          = 1883
	DefaultInterfaceName = "uagv"
	DefaultMajorVersion  = "v2"
	DefaultVersion       = "2.1.0"
	DefaultMapID         = "factory-floor-1"

	// Subtopics (VDA 5050 v2.0.0 / v2.1.0 §6.5).
	TopicOrder          = "order"
	TopicInstantActions = "instantActions"
	TopicState          = "state"
	TopicConnection     = "connection"
	TopicVisualization  = "visualization"
	TopicFactsheet      = "factsheet"

	// Connection states (VDA 5050 v2.1.0 §6.14).
	ConnOnline = "ONLINE"
	ConnOffline = "OFFLINE"
	ConnBroken = "CONNECTIONBROKEN"

	// Operating modes (§6.10.6 Table 1).
	ModeAutomatic     = "AUTOMATIC"
	ModeSemiAutomatic = "SEMIAUTOMATIC"
	ModeManual        = "MANUAL"
	ModeService       = "SERVICE"
	ModeTeachIn       = "TEACHIN"

	// Action statuses (§6.11 Table 2).
	ActionWaiting      = "WAITING"
	ActionInitializing = "INITIALIZING"
	ActionRunning      = "RUNNING"
	ActionPaused       = "PAUSED"
	ActionFinished     = "FINISHED"
	ActionFailed       = "FAILED"

	// Action blocking types (§6.12 Table 3).
	BlockNone = "NONE"
	BlockSoft = "SOFT"
	BlockHard = "HARD"

	// Error levels (§6.10.5).
	ErrorWarning = "WARNING"
	ErrorFatal   = "FATAL"

	// Safety eStop enum (§6.10.6).
	EStopNone    = "NONE"
	EStopAutoAck = "AUTOACK"
	EStopManual  = "MANUAL"
	EStopRemote  = "REMOTE"
)

var semverRe = regexp.MustCompile(`^\d+\.\d+\.\d+$`)

// FormatTimestamp formats t as VDA 5050 ISO-8601 UTC timestamp (YYYY-MM-DDTHH:mm:ss.fffZ).
func FormatTimestamp(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000Z")
}

// Header is embedded in every VDA 5050 JSON payload (flat top-level fields, §6.4).
type Header struct {
	HeaderID     uint32 `json:"headerId"`
	Timestamp    string `json:"timestamp"`
	Version      string `json:"version"`
	Manufacturer string `json:"manufacturer"`
	SerialNumber string `json:"serialNumber"`
}

// ConnectionMsg represents the /connection payload (§6.14).
type ConnectionMsg struct {
	Header
	ConnectionState string `json:"connectionState"`
}

// OrderMsg represents the /order payload (§6.6.6).
type OrderMsg struct {
	Header
	OrderID       string `json:"orderId"`
	OrderUpdateID uint32 `json:"orderUpdateId"`
	ZoneSetID     string `json:"zoneSetId,omitempty"`
	Nodes         []Node `json:"nodes"`
	Edges         []Edge `json:"edges"`
}

// Node represents a node inside an order message.
type Node struct {
	NodeID          string        `json:"nodeId"`
	SequenceID      uint32        `json:"sequenceId"`
	NodeDescription string        `json:"nodeDescription,omitempty"`
	Released        bool          `json:"released"`
	NodePosition    *NodePosition `json:"nodePosition,omitempty"`
	Actions         []Action      `json:"actions"`
}

// NodePosition describes a world map coordinate on a node.
type NodePosition struct {
	X                     float64  `json:"x"`
	Y                     float64  `json:"y"`
	Theta                 *float64 `json:"theta,omitempty"`
	AllowedDeviationXY    *float64 `json:"allowedDeviationXY,omitempty"`
	AllowedDeviationTheta *float64 `json:"allowedDeviationTheta,omitempty"`
	MapID                 string   `json:"mapId"`
	MapDescription        string   `json:"mapDescription,omitempty"`
}

// Edge represents a directional edge between two nodes inside an order.
type Edge struct {
	EdgeID           string      `json:"edgeId"`
	SequenceID       uint32      `json:"sequenceId"`
	EdgeDescription  string      `json:"edgeDescription,omitempty"`
	Released         bool        `json:"released"`
	StartNodeID      string      `json:"startNodeId"`
	EndNodeID        string      `json:"endNodeId"`
	MaxSpeed         *float64    `json:"maxSpeed,omitempty"`
	MaxHeight        *float64    `json:"maxHeight,omitempty"`
	MinHeight        *float64    `json:"minHeight,omitempty"`
	Orientation      *float64    `json:"orientation,omitempty"`
	OrientationType  string      `json:"orientationType,omitempty"`
	Direction        string      `json:"direction,omitempty"`
	RotationAllowed  *bool       `json:"rotationAllowed,omitempty"`
	MaxRotationSpeed *float64    `json:"maxRotationSpeed,omitempty"`
	Length           *float64    `json:"length,omitempty"`
	Trajectory       *Trajectory `json:"trajectory,omitempty"`
	Corridor         *Corridor   `json:"corridor,omitempty"`
	Actions          []Action    `json:"actions"`
}

// Trajectory defines a NURBS curve on an edge or edgeState.
type Trajectory struct {
	Degree        int            `json:"degree"`
	KnotVector    []float64      `json:"knotVector"`
	ControlPoints []ControlPoint `json:"controlPoints"`
}

// ControlPoint defines one NURBS control point.
type ControlPoint struct {
	X      float64  `json:"x"`
	Y      float64  `json:"y"`
	Weight *float64 `json:"weight,omitempty"`
}

// Corridor defines allowed lateral deviation bounds along an edge.
type Corridor struct {
	LeftWidth        float64 `json:"leftWidth"`
	RightWidth       float64 `json:"rightWidth"`
	CorridorRefPoint string  `json:"corridorRefPoint,omitempty"`
}

// Action describes a node, edge, or instant action.
type Action struct {
	ActionType        string            `json:"actionType"`
	ActionID          string            `json:"actionId"`
	ActionDescription string            `json:"actionDescription,omitempty"`
	BlockingType      string            `json:"blockingType"`
	ActionParameters  []ActionParameter `json:"actionParameters,omitempty"`
}

// ActionParameter holds one key/value parameter pair for an Action.
type ActionParameter struct {
	Key   string `json:"key"`
	Value any    `json:"value"`
}

// InstantActionsMsg represents the /instantActions payload (§6.9).
type InstantActionsMsg struct {
	Header
	Actions []Action `json:"actions"`
}

// StateMsg represents the /state payload (§6.10.6).
type StateMsg struct {
	Header
	Maps                  []MapInfo     `json:"maps,omitempty"`
	OrderID               string        `json:"orderId"`
	OrderUpdateID         uint32        `json:"orderUpdateId"`
	ZoneSetID             string        `json:"zoneSetId,omitempty"`
	LastNodeID            string        `json:"lastNodeId"`
	LastNodeSequenceID    uint32        `json:"lastNodeSequenceId"`
	Driving               bool          `json:"driving"`
	Paused                bool          `json:"paused"`
	NewBaseRequest        bool          `json:"newBaseRequest"`
	DistanceSinceLastNode *float64      `json:"distanceSinceLastNode,omitempty"`
	OperatingMode         string        `json:"operatingMode"`
	NodeStates            []NodeState   `json:"nodeStates"`
	EdgeStates            []EdgeState   `json:"edgeStates"`
	AGVPosition           *AGVPosition  `json:"agvPosition,omitempty"`
	Velocity              *Velocity     `json:"velocity,omitempty"`
	Loads                 []Load        `json:"loads,omitempty"`
	ActionStates          []ActionState `json:"actionStates"`
	BatteryState          BatteryState  `json:"batteryState"`
	Errors                []ErrorObj    `json:"errors"`
	Information           []InfoObj     `json:"information,omitempty"`
	SafetyState           SafetyState   `json:"safetyState"`
}

// MapInfo describes one stored map on the AGV.
type MapInfo struct {
	MapID          string `json:"mapId"`
	MapVersion     string `json:"mapVersion"`
	MapDescription string `json:"mapDescription,omitempty"`
	MapStatus      string `json:"mapStatus"`
}

// NodeState tracks a remaining node in the active order.
type NodeState struct {
	NodeID          string        `json:"nodeId"`
	SequenceID      uint32        `json:"sequenceId"`
	NodeDescription string        `json:"nodeDescription,omitempty"`
	Released        bool          `json:"released"`
	NodePosition    *NodePosition `json:"nodePosition,omitempty"`
}

// EdgeState tracks a remaining edge in the active order.
type EdgeState struct {
	EdgeID          string      `json:"edgeId"`
	SequenceID      uint32      `json:"sequenceId"`
	EdgeDescription string      `json:"edgeDescription,omitempty"`
	Released        bool        `json:"released"`
	Trajectory      *Trajectory `json:"trajectory,omitempty"`
}

// AGVPosition describes current vehicle pose in global map coordinates.
type AGVPosition struct {
	X                   float64  `json:"x"`
	Y                   float64  `json:"y"`
	Theta               float64  `json:"theta"`
	MapID               string   `json:"mapId"`
	MapDescription      string   `json:"mapDescription,omitempty"`
	PositionInitialized bool     `json:"positionInitialized"`
	LocalizationScore   *float64 `json:"localizationScore,omitempty"`
	DeviationRange      *float64 `json:"deviationRange,omitempty"`
}

// Velocity describes vehicle linear and angular velocity.
type Velocity struct {
	Vx    float64 `json:"vx"`
	Vy    float64 `json:"vy"`
	Omega float64 `json:"omega"`
}

// Load describes a load carried by the AGV.
type Load struct {
	LoadID               string            `json:"loadId,omitempty"`
	LoadType             string            `json:"loadType,omitempty"`
	LoadPosition         string            `json:"loadPosition,omitempty"`
	BoundingBoxReference *BoundingBoxRef   `json:"boundingBoxReference,omitempty"`
	LoadDimensions       *LoadDimensions   `json:"loadDimensions,omitempty"`
	Weight               *float64          `json:"weight,omitempty"`
}

type BoundingBoxRef struct {
	X     float64  `json:"x"`
	Y     float64  `json:"y"`
	Z     float64  `json:"z"`
	Theta *float64 `json:"theta,omitempty"`
}

type LoadDimensions struct {
	Length float64  `json:"length"`
	Width  float64  `json:"width"`
	Height *float64 `json:"height,omitempty"`
}

// ActionState tracks one node, edge, or instant action lifecycle state.
type ActionState struct {
	ActionID          string `json:"actionId"`
	ActionType        string `json:"actionType,omitempty"`
	ActionDescription string `json:"actionDescription,omitempty"`
	ActionStatus      string `json:"actionStatus"`
	ResultDescription string `json:"resultDescription,omitempty"`
}

// BatteryState describes the AGV battery status.
type BatteryState struct {
	BatteryCharge  float64  `json:"batteryCharge"`
	BatteryVoltage *float64 `json:"batteryVoltage,omitempty"`
	BatteryHealth  *float64 `json:"batteryHealth,omitempty"`
	Charging       bool     `json:"charging"`
	Reach          *float64 `json:"reach,omitempty"`
}

// ErrorObj describes an active WARNING or FATAL error.
type ErrorObj struct {
	ErrorType        string     `json:"errorType"`
	ErrorReferences  []ErrorRef `json:"errorReferences,omitempty"`
	ErrorDescription string     `json:"errorDescription,omitempty"`
	ErrorHint        string     `json:"errorHint,omitempty"`
	ErrorLevel       string     `json:"errorLevel"`
}

type ErrorRef struct {
	ReferenceKey   string `json:"referenceKey"`
	ReferenceValue string `json:"referenceValue"`
}

type InfoObj struct {
	InfoType        string    `json:"infoType"`
	InfoReferences  []InfoRef `json:"infoReferences,omitempty"`
	InfoDescription string    `json:"infoDescription,omitempty"`
	InfoLevel       string    `json:"infoLevel"`
}

type InfoRef struct {
	ReferenceKey   string `json:"referenceKey"`
	ReferenceValue string `json:"referenceValue"`
}

// SafetyState describes emergency-stop and protective field violation state.
type SafetyState struct {
	EStop          string `json:"eStop"`
	FieldViolation bool   `json:"fieldViolation"`
}

// VisualizationMsg represents the /visualization payload (§6.13).
type VisualizationMsg struct {
	Header
	AGVPosition *AGVPosition `json:"agvPosition,omitempty"`
	Velocity    *Velocity    `json:"velocity,omitempty"`
}

// FactsheetMsg represents the /factsheet payload (§6.15).
type FactsheetMsg struct {
	Header
	TypeSpecification  TypeSpecification  `json:"typeSpecification"`
	PhysicalParameters PhysicalParameters `json:"physicalParameters"`
	ProtocolLimits     ProtocolLimits     `json:"protocolLimits"`
	ProtocolFeatures   ProtocolFeatures   `json:"protocolFeatures"`
	AGVGeometry        AGVGeometry        `json:"agvGeometry"`
	LoadSpecification  LoadSpecification  `json:"loadSpecification"`
	VehicleConfig      *VehicleConfig     `json:"vehicleConfig,omitempty"`
}

type TypeSpecification struct {
	SeriesName        string   `json:"seriesName"`
	SeriesDescription string   `json:"seriesDescription,omitempty"`
	AGVKinematic      string   `json:"agvKinematic"`
	AGVClass          string   `json:"agvClass"`
	MaxLoadMass       float64  `json:"maxLoadMass"`
	LocalizationTypes []string `json:"localizationTypes"`
	NavigationTypes   []string `json:"navigationTypes"`
}

type PhysicalParameters struct {
	SpeedMin        float64  `json:"speedMin"`
	SpeedMax        float64  `json:"speedMax"`
	AngularSpeedMin *float64 `json:"angularSpeedMin,omitempty"`
	AngularSpeedMax *float64 `json:"angularSpeedMax,omitempty"`
	AccelerationMax float64  `json:"accelerationMax"`
	DecelerationMax float64  `json:"decelerationMax"`
	HeightMin       float64  `json:"heightMin"`
	HeightMax       float64  `json:"heightMax"`
	Width           float64  `json:"width"`
	Length          float64  `json:"length"`
}

type ProtocolLimits struct {
	MaxStringLens MaxStringLens `json:"maxStringLens"`
	MaxArrayLens  MaxArrayLens  `json:"maxArrayLens"`
	Timing        TimingLimits  `json:"timing"`
}

type MaxStringLens struct {
	MsgLen          uint32 `json:"msgLen,omitempty"`
	TopicSerialLen  uint32 `json:"topicSerialLen,omitempty"`
	TopicElemLen    uint32 `json:"topicElemLen,omitempty"`
	IDLen           uint32 `json:"idLen,omitempty"`
	IDNumericalOnly bool   `json:"idNumericalOnly,omitempty"`
	EnumLen         uint32 `json:"enumLen,omitempty"`
	LoadIDLen       uint32 `json:"loadIdLen,omitempty"`
}

type MaxArrayLens struct {
	OrderNodes       uint32 `json:"order.nodes,omitempty"`
	OrderEdges       uint32 `json:"order.edges,omitempty"`
	NodeActions      uint32 `json:"node.actions,omitempty"`
	EdgeActions      uint32 `json:"edge.actions,omitempty"`
	InstantActions   uint32 `json:"instantActions,omitempty"`
	StateNodeStates  uint32 `json:"state.nodeStates,omitempty"`
	StateEdgeStates  uint32 `json:"state.edgeStates,omitempty"`
	StateActionState uint32 `json:"state.actionStates,omitempty"`
	StateErrors      uint32 `json:"state.errors,omitempty"`
}

type TimingLimits struct {
	MinOrderInterval     float64 `json:"minOrderInterval"`
	MinStateInterval     float64 `json:"minStateInterval"`
	DefaultStateInterval float64 `json:"defaultStateInterval,omitempty"`
	VisualizationInterv  float64 `json:"visualizationInterval,omitempty"`
}

type ProtocolFeatures struct {
	OptionalParameters []OptionalParameter `json:"optionalParameters"`
	AGVActions         []AGVActionSpec     `json:"agvActions"`
}

type OptionalParameter struct {
	Parameter   string `json:"parameter"`
	Support     string `json:"support"`
	Description string `json:"description,omitempty"`
}

type AGVActionSpec struct {
	ActionType        string               `json:"actionType"`
	ActionDescription string               `json:"actionDescription,omitempty"`
	ActionScopes      []string             `json:"actionScopes"`
	ActionParameters  []ActionParamSpec    `json:"actionParameters,omitempty"`
	ResultDescription string               `json:"resultDescription,omitempty"`
	BlockingTypes     []string             `json:"blockingTypes,omitempty"`
}

type ActionParamSpec struct {
	Key           string `json:"key"`
	ValueDataType string `json:"valueDataType"`
	Description   string `json:"description,omitempty"`
	IsOptional    bool   `json:"isOptional,omitempty"`
}

type AGVGeometry struct {
	WheelDefinitions []WheelDef   `json:"wheelDefinitions,omitempty"`
	Envelopes2D      []Envelope2D `json:"envelopes2d,omitempty"`
}

type WheelDef struct {
	Type            string   `json:"type"`
	IsActiveDriven  bool     `json:"isActiveDriven"`
	IsActiveSteered bool     `json:"isActiveSteered"`
	Position        WheelPos `json:"position"`
	Diameter        float64  `json:"diameter"`
	Width           float64  `json:"width"`
}

type WheelPos struct {
	X     float64 `json:"x"`
	Y     float64 `json:"y"`
	Theta float64 `json:"theta,omitempty"`
}

type Envelope2D struct {
	Set           string      `json:"set"`
	PolygonPoints []Point2D   `json:"polygonPoints"`
	Description   string      `json:"description,omitempty"`
}

type Point2D struct {
	X float64 `json:"x"`
	Y float64 `json:"y"`
}

type LoadSpecification struct {
	LoadPositions []string  `json:"loadPositions,omitempty"`
	LoadSets      []LoadSet `json:"loadSets,omitempty"`
}

type LoadSet struct {
	SetName        string          `json:"setName"`
	LoadType       string          `json:"loadType"`
	LoadDimensions *LoadDimensions `json:"loadDimensions,omitempty"`
	MaxWeight      float64         `json:"maxWeight,omitempty"`
	Description    string          `json:"description,omitempty"`
}

type VehicleConfig struct {
	Versions []VersionKV `json:"versions,omitempty"`
}

type VersionKV struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// --- Topic Parsing & Construction ---

// TopicInfo holds the 5 segments of a VDA 5050 MQTT topic.
type TopicInfo struct {
	InterfaceName string `json:"interfaceName"`
	MajorVersion  string `json:"majorVersion"`
	Manufacturer  string `json:"manufacturer"`
	SerialNumber  string `json:"serialNumber"`
	Subtopic      string `json:"subtopic"`
}

func validTopicSegment(s string) bool {
	if s == "" {
		return false
	}
	return !strings.ContainsAny(s, "/+#$")
}

// IsKnownSubtopic reports whether sub is one of the 6 standard VDA 5050 v2.x subtopics.
func IsKnownSubtopic(sub string) bool {
	switch sub {
	case TopicOrder, TopicInstantActions, TopicState, TopicConnection, TopicVisualization, TopicFactsheet:
		return true
	default:
		return false
	}
}

// BuildTopic formats <interfaceName>/<majorVersion>/<manufacturer>/<serialNumber>/<subtopic>.
func BuildTopic(iface, majorVer, manufacturer, serial, subtopic string) string {
	if iface == "" {
		iface = DefaultInterfaceName
	}
	if majorVer == "" {
		majorVer = DefaultMajorVersion
	}
	return strings.Join([]string{iface, majorVer, manufacturer, serial, subtopic}, "/")
}

// ParseTopic parses and validates a 5-level VDA 5050 MQTT topic.
func ParseTopic(topic string) (TopicInfo, error) {
	parts := strings.Split(topic, "/")
	if len(parts) != 5 {
		return TopicInfo{}, fmt.Errorf(core.Tr("VDA 5050 主题层级必须为 5 段，收到 %d 段: %q", "VDA 5050 topic must have 5 segments, got %d: %q"), len(parts), topic)
	}
	for i, seg := range parts {
		if !validTopicSegment(seg) {
			return TopicInfo{}, fmt.Errorf(core.Tr("VDA 5050 主题第 %d 段非法: %q", "Invalid VDA 5050 topic segment %d: %q"), i+1, seg)
		}
	}
	if !strings.HasPrefix(parts[1], "v") || len(parts[1]) < 2 {
		return TopicInfo{}, fmt.Errorf(core.Tr("VDA 5050 主版本段应以 v 开头，收到 %q", "VDA 5050 majorVersion must start with 'v', got %q"), parts[1])
	}
	if !IsKnownSubtopic(parts[4]) {
		return TopicInfo{}, fmt.Errorf(core.Tr("未知 VDA 5050 子主题: %q", "Unknown VDA 5050 subtopic: %q"), parts[4])
	}
	return TopicInfo{
		InterfaceName: parts[0],
		MajorVersion:  parts[1],
		Manufacturer:  parts[2],
		SerialNumber:  parts[3],
		Subtopic:      parts[4],
	}, nil
}

// --- Schema Validation Helpers ---

func ValidateHeader(h Header) error {
	if h.Timestamp == "" {
		return errors.New(core.Tr("缺少必填字段 timestamp", "Missing required field timestamp"))
	}
	if _, err := time.Parse(time.RFC3339Nano, h.Timestamp); err != nil {
		return fmt.Errorf(core.Tr("timestamp 不是合法 ISO-8601 UTC 时间: %q", "Invalid ISO-8601 timestamp: %q"), h.Timestamp)
	}
	if !semverRe.MatchString(h.Version) {
		return fmt.Errorf(core.Tr("version 必须符合 Major.Minor.Patch 格式: %q", "version must match Major.Minor.Patch: %q"), h.Version)
	}
	if strings.TrimSpace(h.Manufacturer) == "" {
		return errors.New(core.Tr("缺少必填字段 manufacturer", "Missing required field manufacturer"))
	}
	if strings.TrimSpace(h.SerialNumber) == "" {
		return errors.New(core.Tr("缺少必填字段 serialNumber", "Missing required field serialNumber"))
	}
	return nil
}

func ValidateConnection(m ConnectionMsg) error {
	if err := ValidateHeader(m.Header); err != nil {
		return err
	}
	switch m.ConnectionState {
	case ConnOnline, ConnOffline, ConnBroken:
		return nil
	default:
		return fmt.Errorf(core.Tr("非法 connectionState: %q", "Invalid connectionState: %q"), m.ConnectionState)
	}
}

func isValidBlockingType(bt string) bool {
	return bt == BlockNone || bt == BlockSoft || bt == BlockHard
}

func validateAction(a Action) error {
	if strings.TrimSpace(a.ActionID) == "" {
		return errors.New(core.Tr("动作缺少 actionId", "Action missing actionId"))
	}
	if strings.TrimSpace(a.ActionType) == "" {
		return errors.New(core.Tr("动作缺少 actionType", "Action missing actionType"))
	}
	if !isValidBlockingType(a.BlockingType) {
		return fmt.Errorf(core.Tr("动作 %s 的 blockingType 非法: %q", "Action %s invalid blockingType: %q"), a.ActionID, a.BlockingType)
	}
	for _, p := range a.ActionParameters {
		if strings.TrimSpace(p.Key) == "" {
			return fmt.Errorf(core.Tr("动作 %s 参数缺少 key", "Action %s parameter missing key"), a.ActionID)
		}
	}
	return nil
}

func ValidateOrder(m OrderMsg) error {
	if err := ValidateHeader(m.Header); err != nil {
		return err
	}
	if strings.TrimSpace(m.OrderID) == "" {
		return errors.New(core.Tr("订单缺少 orderId", "Order missing orderId"))
	}
	if len(m.Nodes) == 0 {
		return errors.New(core.Tr("订单至少需要 1 个节点", "Order must contain at least 1 node"))
	}
	if len(m.Edges) != len(m.Nodes)-1 {
		return fmt.Errorf(core.Tr("订单边数 (%d) 必须等于节点数减一 (%d)", "Order edge count (%d) must equal node count minus 1 (%d)"), len(m.Edges), len(m.Nodes)-1)
	}
	if m.Nodes[0].NodePosition != nil && strings.TrimSpace(m.Nodes[0].NodePosition.MapID) == "" {
		return errors.New(core.Tr("节点 nodePosition 缺少 mapId", "Node nodePosition missing mapId"))
	}
	seenHorizon := false
	for i, n := range m.Nodes {
		if strings.TrimSpace(n.NodeID) == "" {
			return fmt.Errorf(core.Tr("节点[%d]缺少 nodeId", "nodes[%d] missing nodeId"), i)
		}
		if n.NodePosition != nil {
			if math.IsNaN(n.NodePosition.X) || math.IsInf(n.NodePosition.X, 0) ||
				math.IsNaN(n.NodePosition.Y) || math.IsInf(n.NodePosition.Y, 0) {
				return fmt.Errorf(core.Tr("节点 %s 坐标含 NaN/Inf", "Node %s position contains NaN/Inf"), n.NodeID)
			}
			if strings.TrimSpace(n.NodePosition.MapID) == "" {
				return fmt.Errorf(core.Tr("节点 %s 缺少 mapId", "Node %s missing mapId"), n.NodeID)
			}
		}
		if n.Released && seenHorizon {
			return fmt.Errorf(core.Tr("未放行段之后不得出现已放行节点 %s", "Released node %s cannot follow an unreleased node/edge"), n.NodeID)
		}
		if !n.Released {
			seenHorizon = true
		}
		for _, a := range n.Actions {
			if err := validateAction(a); err != nil {
				return err
			}
		}
		if i < len(m.Edges) {
			e := m.Edges[i]
			if strings.TrimSpace(e.EdgeID) == "" {
				return fmt.Errorf(core.Tr("边[%d]缺少 edgeId", "edges[%d] missing edgeId"), i)
			}
			if strings.TrimSpace(e.StartNodeID) == "" || strings.TrimSpace(e.EndNodeID) == "" {
				return fmt.Errorf(core.Tr("边 %s 缺少 startNodeId 或 endNodeId", "Edge %s missing startNodeId or endNodeId"), e.EdgeID)
			}
			if e.Released && (!n.Released || !m.Nodes[i+1].Released) {
				return fmt.Errorf(core.Tr("边 %s 放行但起止节点未全部放行", "Released edge %s requires both start and end nodes to be released"), e.EdgeID)
			}
			if e.Released && seenHorizon {
				return fmt.Errorf(core.Tr("未放行段之后不得出现已放行边 %s", "Released edge %s cannot follow an unreleased node/edge"), e.EdgeID)
			}
			if !e.Released {
				seenHorizon = true
			}
			if e.OrientationType != "" && e.OrientationType != "GLOBAL" && e.OrientationType != "TANGENTIAL" {
				return fmt.Errorf(core.Tr("边 %s orientationType 非法: %q", "Edge %s invalid orientationType: %q"), e.EdgeID, e.OrientationType)
			}
			for _, a := range e.Actions {
				if err := validateAction(a); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func ValidateInstantActions(m InstantActionsMsg) error {
	if err := ValidateHeader(m.Header); err != nil {
		return err
	}
	if m.Actions == nil {
		return errors.New(core.Tr("instantActions 缺少 actions 数组", "instantActions missing actions array"))
	}
	for _, a := range m.Actions {
		if err := validateAction(a); err != nil {
			return err
		}
	}
	return nil
}

func ValidateState(m StateMsg) error {
	if err := ValidateHeader(m.Header); err != nil {
		return err
	}
	if m.NodeStates == nil || m.EdgeStates == nil || m.ActionStates == nil || m.Errors == nil {
		return errors.New(core.Tr("state 缺少必填数组字段", "state missing required array fields"))
	}
	switch m.OperatingMode {
	case ModeAutomatic, ModeSemiAutomatic, ModeManual, ModeService, ModeTeachIn:
	default:
		return fmt.Errorf(core.Tr("非法 operatingMode: %q", "Invalid operatingMode: %q"), m.OperatingMode)
	}
	switch m.SafetyState.EStop {
	case EStopNone, EStopAutoAck, EStopManual, EStopRemote:
	default:
		return fmt.Errorf(core.Tr("非法 safetyState.eStop: %q", "Invalid safetyState.eStop: %q"), m.SafetyState.EStop)
	}
	for _, a := range m.ActionStates {
		if strings.TrimSpace(a.ActionID) == "" {
			return errors.New(core.Tr("actionState 缺少 actionId", "actionState missing actionId"))
		}
		switch a.ActionStatus {
		case ActionWaiting, ActionInitializing, ActionRunning, ActionPaused, ActionFinished, ActionFailed:
		default:
			return fmt.Errorf(core.Tr("非法 actionStatus: %q", "Invalid actionStatus: %q"), a.ActionStatus)
		}
	}
	for _, e := range m.Errors {
		if strings.TrimSpace(e.ErrorType) == "" {
			return errors.New(core.Tr("error 缺少 errorType", "error missing errorType"))
		}
		if e.ErrorLevel != ErrorWarning && e.ErrorLevel != ErrorFatal {
			return fmt.Errorf(core.Tr("非法 errorLevel: %q", "Invalid errorLevel: %q"), e.ErrorLevel)
		}
	}
	if m.BatteryState.BatteryCharge < 0 || m.BatteryState.BatteryCharge > 100 {
		return fmt.Errorf(core.Tr("batteryCharge 越界: %.1f", "batteryCharge out of range: %.1f"), m.BatteryState.BatteryCharge)
	}
	return nil
}

func ValidateVisualization(m VisualizationMsg) error {
	if m.Timestamp != "" || m.Version != "" || m.Manufacturer != "" || m.SerialNumber != "" {
		if err := ValidateHeader(m.Header); err != nil {
			return err
		}
	}
	if m.AGVPosition != nil && strings.TrimSpace(m.AGVPosition.MapID) == "" {
		return errors.New(core.Tr("visualization.agvPosition 缺少 mapId", "visualization.agvPosition missing mapId"))
	}
	return nil
}

func ValidateFactsheet(m FactsheetMsg) error {
	if err := ValidateHeader(m.Header); err != nil {
		return err
	}
	if strings.TrimSpace(m.TypeSpecification.SeriesName) == "" {
		return errors.New(core.Tr("factsheet.typeSpecification 缺少 seriesName", "factsheet.typeSpecification missing seriesName"))
	}
	switch m.TypeSpecification.AGVKinematic {
	case "DIFF", "OMNI", "THREEWHEEL":
	default:
		return fmt.Errorf(core.Tr("factsheet 非法 agvKinematic: %q", "factsheet invalid agvKinematic: %q"), m.TypeSpecification.AGVKinematic)
	}
	switch m.TypeSpecification.AGVClass {
	case "FORKLIFT", "CONVEYOR", "TUGGER", "CARRIER":
	default:
		return fmt.Errorf(core.Tr("factsheet 非法 agvClass: %q", "factsheet invalid agvClass: %q"), m.TypeSpecification.AGVClass)
	}
	if m.PhysicalParameters.Width <= 0 || m.PhysicalParameters.Length <= 0 {
		return errors.New(core.Tr("factsheet.physicalParameters 宽高必须大于 0", "factsheet.physicalParameters width/length must be > 0"))
	}
	return nil
}

// --- Server / Client Configuration & Snapshot Types ---

type UserAccount struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Role     string `json:"role"`
}

type ServerConfig struct {
	Host                string                `json:"host"`
	Port                int                   `json:"port"`
	Transport           string                `json:"transport"`
	InterfaceName       string                `json:"interfaceName"`
	MajorVersion        string                `json:"majorVersion"`
	Version             string                `json:"version"`
	AllowAnonymous      bool                  `json:"allowAnonymous"`
	Users               []UserAccount         `json:"users"`
	KeepAliveTimeoutSec int                   `json:"keepAliveTimeoutSec"`
	DefaultMapID        string                `json:"defaultMapId"`
	Governance          core.GovernanceConfig `json:"governance"`
}

type ServerFileConfig struct {
	Version int          `json:"version"`
	Server  ServerConfig `json:"server"`
}

func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:                "0.0.0.0",
		Port:                DefaultPort,
		Transport:           "tcp",
		InterfaceName:       DefaultInterfaceName,
		MajorVersion:        DefaultMajorVersion,
		Version:             DefaultVersion,
		AllowAnonymous:      true,
		Users:               []UserAccount{},
		KeepAliveTimeoutSec: 30,
		DefaultMapID:        DefaultMapID,
		Governance:          core.DefaultGovernanceConfig(),
	}
}

func (c *ServerConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "0.0.0.0"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	c.Transport = "tcp"
	if !validTopicSegment(c.InterfaceName) {
		c.InterfaceName = DefaultInterfaceName
	}
	if !strings.HasPrefix(c.MajorVersion, "v") || !validTopicSegment(c.MajorVersion) {
		c.MajorVersion = DefaultMajorVersion
	}
	if !semverRe.MatchString(c.Version) {
		c.Version = DefaultVersion
	}
	if c.KeepAliveTimeoutSec < 0 {
		c.KeepAliveTimeoutSec = 0
	} else if c.KeepAliveTimeoutSec > 600 {
		c.KeepAliveTimeoutSec = 600
	}
	if strings.TrimSpace(c.DefaultMapID) == "" {
		c.DefaultMapID = DefaultMapID
	}
	if c.Users == nil {
		c.Users = []UserAccount{}
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

type ClientConfig struct {
	Host                string  `json:"host"`
	Port                int     `json:"port"`
	Transport           string  `json:"transport"`
	ClientID            string  `json:"clientId"`
	Username            string  `json:"username"`
	Password            string  `json:"password"`
	KeepAliveSec        int     `json:"keepAliveSec"`
	InterfaceName       string  `json:"interfaceName"`
	MajorVersion        string  `json:"majorVersion"`
	Version             string  `json:"version"`
	Manufacturer        string  `json:"manufacturer"`
	SerialNumber        string  `json:"serialNumber"`
	MapID               string  `json:"mapId"`
	InitX               float64 `json:"initX"`
	InitY               float64 `json:"initY"`
	InitTheta           float64 `json:"initTheta"`
	InitBattery         float64 `json:"initBattery"`
	MaxSpeed            float64 `json:"maxSpeed"`
	StateIntervalMs     int     `json:"stateIntervalMs"`
	VisIntervalMs       int     `json:"visIntervalMs"`
	AutoReconnect       bool    `json:"autoReconnect"`
	ReconnectIntervalMs int     `json:"reconnectIntervalMs"`
}

func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		Transport:           "tcp",
		ClientID:            "protosim-agv-001",
		KeepAliveSec:        30,
		InterfaceName:       DefaultInterfaceName,
		MajorVersion:        DefaultMajorVersion,
		Version:             DefaultVersion,
		Manufacturer:        "ProtoSim",
		SerialNumber:        "AGV-001",
		MapID:               DefaultMapID,
		InitX:               0,
		InitY:               0,
		InitTheta:           0,
		InitBattery:         85,
		MaxSpeed:            2.0,
		StateIntervalMs:     1000,
		VisIntervalMs:       500,
		AutoReconnect:       true,
		ReconnectIntervalMs: core.DefaultReconnectIntervalMs,
	}
}

func (c *ClientConfig) normalize() {
	if strings.TrimSpace(c.Host) == "" {
		c.Host = "127.0.0.1"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	c.Transport = "tcp"
	if !validTopicSegment(c.InterfaceName) {
		c.InterfaceName = DefaultInterfaceName
	}
	if !strings.HasPrefix(c.MajorVersion, "v") || !validTopicSegment(c.MajorVersion) {
		c.MajorVersion = DefaultMajorVersion
	}
	if !semverRe.MatchString(c.Version) {
		c.Version = DefaultVersion
	}
	if !validTopicSegment(c.Manufacturer) {
		c.Manufacturer = "ProtoSim"
	}
	if !validTopicSegment(c.SerialNumber) {
		c.SerialNumber = "AGV-001"
	}
	if strings.TrimSpace(c.ClientID) == "" {
		c.ClientID = "protosim-" + strings.ToLower(c.SerialNumber)
	}
	if c.KeepAliveSec < 0 {
		c.KeepAliveSec = 0
	} else if c.KeepAliveSec > 600 {
		c.KeepAliveSec = 600
	}
	if strings.TrimSpace(c.MapID) == "" {
		c.MapID = DefaultMapID
	}
	if c.InitBattery <= 0 || c.InitBattery > 100 {
		c.InitBattery = 85
	}
	if c.MaxSpeed <= 0 {
		c.MaxSpeed = 2.0
	} else if c.MaxSpeed > 20 {
		c.MaxSpeed = 20
	}
	if c.StateIntervalMs < 200 {
		c.StateIntervalMs = 200
	} else if c.StateIntervalMs > 30000 {
		c.StateIntervalMs = 30000
	}
	if c.VisIntervalMs < 0 {
		c.VisIntervalMs = 0
	} else if c.VisIntervalMs > 0 && c.VisIntervalMs < 200 {
		c.VisIntervalMs = 200
	} else if c.VisIntervalMs > 30000 {
		c.VisIntervalMs = 30000
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
}

// TrailPoint records a single XY position sample for SVG trajectory rendering.
type TrailPoint struct {
	X float64 `json:"x"`
	Y float64 `json:"y"`
}

// FleetAGVView is the JSON-safe snapshot of one AGV tracked by Master Control.
type FleetAGVView struct {
	Key             string            `json:"key"`
	InterfaceName   string            `json:"interfaceName"`
	MajorVersion    string            `json:"majorVersion"`
	Manufacturer    string            `json:"manufacturer"`
	SerialNumber    string            `json:"serialNumber"`
	Version         string            `json:"version"`
	ClientID        string            `json:"clientId"`
	RemoteAddr      string            `json:"remoteAddr"`
	ConnectionState string            `json:"connectionState"`
	LastSeen        string            `json:"lastSeen"`
	State           *StateMsg         `json:"state,omitempty"`
	Visualization   *VisualizationMsg `json:"visualization,omitempty"`
	Factsheet       *FactsheetMsg     `json:"factsheet,omitempty"`
	LastOrder       *OrderMsg         `json:"lastOrder,omitempty"`
	Trail           []TrailPoint      `json:"trail"`
}

// RetainedView exposes broker retained messages without raw []byte slices.
type RetainedView struct {
	Topic     string `json:"topic"`
	Payload   string `json:"payload"`
	QoS       byte   `json:"qos"`
	UpdatedAt string `json:"updatedAt"`
}

// OrderRecord summarizes an order or instantAction dispatched by Master Control.
type OrderRecord struct {
	Time          string `json:"time"`
	AGVKey        string `json:"agvKey"`
	Topic         string `json:"topic"`
	Kind          string `json:"kind"`
	OrderID       string `json:"orderId,omitempty"`
	OrderUpdateID uint32 `json:"orderUpdateId,omitempty"`
	Summary       string `json:"summary"`
	PayloadJSON   string `json:"payloadJson"`
}

// SendOrderReq is the payload accepted by server Invoke("send_order").
type SendOrderReq struct {
	InterfaceName string `json:"interfaceName"`
	MajorVersion  string `json:"majorVersion"`
	Manufacturer  string `json:"manufacturer"`
	SerialNumber  string `json:"serialNumber"`
	OrderID       string `json:"orderId"`
	OrderUpdateID uint32 `json:"orderUpdateId"`
	ZoneSetID     string `json:"zoneSetId"`
	Nodes         []Node `json:"nodes"`
	Edges         []Edge `json:"edges"`
}

// SendInstantActionReq is the payload accepted by server Invoke("send_instant_action").
type SendInstantActionReq struct {
	InterfaceName    string            `json:"interfaceName"`
	MajorVersion     string            `json:"majorVersion"`
	Manufacturer     string            `json:"manufacturer"`
	SerialNumber     string            `json:"serialNumber"`
	ActionID         string            `json:"actionId"`
	ActionType       string            `json:"actionType"`
	ActionDesc       string            `json:"actionDescription"`
	BlockingType     string            `json:"blockingType"`
	ActionParameters []ActionParameter `json:"actionParameters"`
}
