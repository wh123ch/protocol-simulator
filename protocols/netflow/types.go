package netflow

const (
	// ProtocolID is the unique plugin identifier registered in core.
	ProtocolID = "netflow"
	// ServerConfigFileName is persisted under host.ConfigDir().
	ServerConfigFileName = "netflow-server.json"

	// Default standard ports.
	DefaultPort      = 2055 // NetFlow v9 (UDP)
	DefaultIPFIXPort = 4739 // IPFIX (UDP/TCP, RFC 7011 §10.2)
	DefaultSFlowPort = 6343 // sFlow v5 (UDP, sFlow v5 §4.3)

	// Format identifiers.
	FormatAll      = "all"
	FormatNetFlow9 = "netflow9"
	FormatIPFIX    = "ipfix"
	FormatSFlow5   = "sflow5"

	// Transport identifiers.
	TransportUDP  = "udp"
	TransportTCP  = "tcp"
	TransportBoth = "both"

	// Protocol versions.
	VersionNetFlow9 uint16 = 9
	VersionIPFIX    uint16 = 10
	VersionSFlow5   uint32 = 5

	// Header sizes.
	NF9HeaderSize   = 20
	IPFIXHeaderSize = 16

	// NetFlow v9 FlowSet IDs (RFC 3954 §5.2, §6.1).
	NF9FlowSetTemplate        uint16 = 0
	NF9FlowSetOptionsTemplate uint16 = 1

	// IPFIX Set IDs (RFC 7011 §3.3.2).
	IPFIXSetTemplate        uint16 = 2
	IPFIXSetOptionsTemplate uint16 = 3

	// IPFIX Enterprise bit and variable-length marker (RFC 7011 §3.2).
	IPFIXEnterpriseBit uint16 = 0x8000
	IPFIXVarLength     uint16 = 65535

	// RFC 5373 Documentation Enterprise Number used for IPFIX Enterprise IE demos.
	DemoEnterprisePEN uint32 = 32473

	// sFlow v5 address types.
	SFlowAddrUnknown uint32 = 0
	SFlowAddrIPv4    uint32 = 1
	SFlowAddrIPv6    uint32 = 2

	// sFlow v5 standard sample formats (enterprise=0).
	SFlowSampleFlow            uint32 = 1
	SFlowSampleCounter         uint32 = 2
	SFlowSampleFlowExpanded    uint32 = 3
	SFlowSampleCounterExpanded uint32 = 4

	// sFlow v5 standard flow record formats (enterprise=0).
	SFlowFlowRawHeader      uint32 = 1
	SFlowFlowSampledEth     uint32 = 2
	SFlowFlowSampledIPv4    uint32 = 3
	SFlowFlowSampledIPv6    uint32 = 4
	SFlowFlowExtendedSwitch uint32 = 1001
	SFlowFlowExtendedRouter uint32 = 1002

	// sFlow v5 standard counter record formats (enterprise=0).
	SFlowCounterGenericIf uint32 = 1
	SFlowCounterEthernet  uint32 = 2
	SFlowCounterVLAN      uint32 = 5
	SFlowCounterProcessor uint32 = 1001

	// sFlow v5 header_protocol values.
	SFlowHdrEthernet uint32 = 1
	SFlowHdrIPv4     uint32 = 11
	SFlowHdrIPv6     uint32 = 12

	// Default IPFIX TCP framing limit to prevent runaway allocation.
	MaxIPFIXMessageBytes = 65535
)

// TemplateFieldSpec defines one field in a NetFlow v9 or IPFIX Template/Options Template.
type TemplateFieldSpec struct {
	TypeID           uint16 `json:"typeId"`
	Length           uint16 `json:"length"`
	Enterprise       bool   `json:"enterprise,omitempty"`
	EnterpriseNumber uint32 `json:"enterpriseNumber,omitempty"`
	IsScope          bool   `json:"isScope,omitempty"`
	Name             string `json:"name"`
}

// TemplateDef represents a parsed NetFlow v9 or IPFIX Template or Options Template record.
type TemplateDef struct {
	Format     string              `json:"format"`
	TemplateID uint16              `json:"templateId"`
	IsOptions  bool                `json:"isOptions"`
	ScopeCount int                 `json:"scopeCount"`
	Fields     []TemplateFieldSpec `json:"fields"`
}

// RecordFixedLength returns the fixed byte length of a data record, or -1 if variable-length.
func (td TemplateDef) RecordFixedLength() int {
	total := 0
	for _, f := range td.Fields {
		if f.Length == IPFIXVarLength {
			return -1
		}
		total += int(f.Length)
	}
	return total
}

// TemplateCacheEntry is the JSON-safe snapshot representation of a cached template.
type TemplateCacheEntry struct {
	Key        string              `json:"key"`
	Peer       string              `json:"peer"`
	Transport  string              `json:"transport"`
	Format     string              `json:"format"`
	DomainID   uint32              `json:"domainId"`
	TemplateID uint16              `json:"templateId"`
	IsOptions  bool                `json:"isOptions"`
	ScopeCount int                 `json:"scopeCount"`
	Fields     []TemplateFieldSpec `json:"fields"`
	LearnedAt  string              `json:"learnedAt"`
	LastSeenAt string              `json:"lastSeenAt"`
	UseCount   uint64              `json:"useCount"`
	RefreshCnt uint64              `json:"refreshCnt"`
	Status     string              `json:"status"`
}

// DecodedKV stores a single decoded field name/value pair without raw byte slices.
type DecodedKV struct {
	TypeID           uint16 `json:"typeId,omitempty"`
	EnterpriseNumber uint32 `json:"enterpriseNumber,omitempty"`
	Name             string `json:"name"`
	Value            string `json:"value"`
	RawHex           string `json:"rawHex,omitempty"`
	IsScope          bool   `json:"isScope,omitempty"`
}

// RawPacketSummary holds L2/L3/L4 header fields dissected from sFlow sampled_header.
type RawPacketSummary struct {
	HeaderProtocol uint32 `json:"headerProtocol"`
	FrameLength    uint32 `json:"frameLength"`
	Stripped       uint32 `json:"stripped"`
	SrcMAC         string `json:"srcMac,omitempty"`
	DstMAC         string `json:"dstMac,omitempty"`
	EtherType      string `json:"etherType,omitempty"`
	VLAN           uint16 `json:"vlan,omitempty"`
	IPVersion      uint8  `json:"ipVersion,omitempty"`
	SrcIP          string `json:"srcIp,omitempty"`
	DstIP          string `json:"dstIp,omitempty"`
	Protocol       uint8  `json:"protocol,omitempty"`
	ProtocolName   string `json:"protocolName,omitempty"`
	TTL            uint8  `json:"ttl,omitempty"`
	IPLength       uint16 `json:"ipLength,omitempty"`
	SrcPort        uint16 `json:"srcPort,omitempty"`
	DstPort        uint16 `json:"dstPort,omitempty"`
	TCPFlags       uint8  `json:"tcpFlags,omitempty"`
	TCPFlagsStr    string `json:"tcpFlagsStr,omitempty"`
	Summary        string `json:"summary"`
}

// FlowRecord is the unified collector view record for NetFlow v9, IPFIX, and sFlow v5 Flow Samples.
type FlowRecord struct {
	ID           uint64      `json:"id"`
	Time         string      `json:"time"`
	Format       string      `json:"format"`
	Transport    string      `json:"transport"`
	Peer         string      `json:"peer"`
	DomainID     uint32      `json:"domainId"`
	TemplateID   uint16      `json:"templateId,omitempty"`
	SeqNum       uint32      `json:"seqNum"`
	SrcIP        string      `json:"srcIp"`
	DstIP        string      `json:"dstIp"`
	SrcPort      uint16      `json:"srcPort"`
	DstPort      uint16      `json:"dstPort"`
	Protocol     uint8       `json:"protocol"`
	ProtocolName string      `json:"protocolName"`
	Bytes        uint64      `json:"bytes"`
	Packets      uint64      `json:"packets"`
	InputIf      uint32      `json:"inputIf"`
	OutputIf     uint32      `json:"outputIf"`
	TCPFlags     uint8       `json:"tcpFlags,omitempty"`
	TCPFlagsStr  string      `json:"tcpFlagsStr,omitempty"`
	Direction    string      `json:"direction,omitempty"`
	SrcVLAN      uint16      `json:"srcVlan,omitempty"`
	DstVLAN      uint16      `json:"dstVlan,omitempty"`
	SamplingRate uint32      `json:"samplingRate,omitempty"`
	AppName      string      `json:"appName,omitempty"`
	AppLatencyMs uint32      `json:"appLatencyMs,omitempty"`
	Enterprise   bool        `json:"enterprise,omitempty"`
	RawSummary   string      `json:"rawSummary,omitempty"`
	Fields       []DecodedKV `json:"fields,omitempty"`
}

// OptionsRecord stores a decoded NetFlow v9 or IPFIX Options Data Record.
type OptionsRecord struct {
	ID         uint64      `json:"id"`
	Time       string      `json:"time"`
	Format     string      `json:"format"`
	Peer       string      `json:"peer"`
	DomainID   uint32      `json:"domainId"`
	TemplateID uint16      `json:"templateId"`
	Fields     []DecodedKV `json:"fields"`
}

// InterfaceCounter represents the latest sFlow v5 counter snapshot for an agent/interface.
type InterfaceCounter struct {
	Key              string `json:"key"`
	Time             string `json:"time"`
	Peer             string `json:"peer"`
	AgentAddr        string `json:"agentAddr"`
	SubAgentID       uint32 `json:"subAgentId"`
	SourceID         uint32 `json:"sourceId"`
	SeqNum           uint32 `json:"seqNum"`
	IfIndex          uint32 `json:"ifIndex"`
	IfType           uint32 `json:"ifType"`
	IfSpeed          uint64 `json:"ifSpeed"`
	IfDirection      uint32 `json:"ifDirection"`
	IfStatus         uint32 `json:"ifStatus"`
	AdminUp          bool   `json:"adminUp"`
	OperUp           bool   `json:"operUp"`
	InOctets         uint64 `json:"inOctets"`
	InUcastPkts      uint32 `json:"inUcastPkts"`
	InMulticastPkts  uint32 `json:"inMulticastPkts"`
	InBroadcastPkts  uint32 `json:"inBroadcastPkts"`
	InDiscards       uint32 `json:"inDiscards"`
	InErrors         uint32 `json:"inErrors"`
	InUnknownProtos  uint32 `json:"inUnknownProtos"`
	OutOctets        uint64 `json:"outOctets"`
	OutUcastPkts     uint32 `json:"outUcastPkts"`
	OutMulticastPkts uint32 `json:"outMulticastPkts"`
	OutBroadcastPkts uint32 `json:"outBroadcastPkts"`
	OutDiscards      uint32 `json:"outDiscards"`
	OutErrors        uint32 `json:"outErrors"`
	PromiscuousMode  uint32 `json:"promiscuousMode"`
	CPU5sPct         float64 `json:"cpu5sPct,omitempty"`
	CPU1mPct         float64 `json:"cpu1mPct,omitempty"`
	CPU5mPct         float64 `json:"cpu5mPct,omitempty"`
	TotalMemory      uint64 `json:"totalMemory,omitempty"`
	FreeMemory       uint64 `json:"freeMemory,omitempty"`
	HasProcessor     bool   `json:"hasProcessor,omitempty"`
	VLANID           uint32 `json:"vlanId,omitempty"`
	FCSErrors        uint32 `json:"fcsErrors,omitempty"`
	UpdateCount      uint64 `json:"updateCount"`
}

// TopTalker aggregates flow traffic by source/destination pair.
type TopTalker struct {
	SrcIP        string `json:"srcIp"`
	DstIP        string `json:"dstIp"`
	ProtocolName string `json:"protocolName"`
	DstPort      uint16 `json:"dstPort"`
	Bytes        uint64 `json:"bytes"`
	Packets      uint64 `json:"packets"`
	Flows        uint64 `json:"flows"`
}

// MissingTemplateAlert records a Data FlowSet/Set received without a cached template.
type MissingTemplateAlert struct {
	ID         uint64 `json:"id"`
	Time       string `json:"time"`
	Format     string `json:"format"`
	Peer       string `json:"peer"`
	DomainID   uint32 `json:"domainId"`
	TemplateID uint16 `json:"templateId"`
	Length     uint16 `json:"length"`
	Message    string `json:"message"`
}

// SeqAlert records a detected sequence gap, out-of-order, or duplicate packet/record sequence.
type SeqAlert struct {
	ID       uint64 `json:"id"`
	Time     string `json:"time"`
	Format   string `json:"format"`
	Peer     string `json:"peer"`
	DomainID uint32 `json:"domainId"`
	Expected uint32 `json:"expected"`
	Received uint32 `json:"received"`
	Kind     string `json:"kind"` // "gap" | "out_of_order" | "duplicate"
	Message  string `json:"message"`
}

// FlowSpec describes a flow entry built by the Exporter UI/API.
type FlowSpec struct {
	SrcIP        string `json:"srcIp"`
	DstIP        string `json:"dstIp"`
	SrcPort      uint16 `json:"srcPort"`
	DstPort      uint16 `json:"dstPort"`
	Protocol     uint8  `json:"protocol"`
	Bytes        uint64 `json:"bytes"`
	Packets      uint64 `json:"packets"`
	InputIf      uint32 `json:"inputIf"`
	OutputIf     uint32 `json:"outputIf"`
	TCPFlags     uint8  `json:"tcpFlags"`
	TOS          uint8  `json:"tos"`
	Direction    uint8  `json:"direction"`
	SrcVLAN      uint16 `json:"srcVlan"`
	DstVLAN      uint16 `json:"dstVlan"`
	NextHop      string `json:"nextHop"`
	SrcAS        uint32 `json:"srcAs"`
	DstAS        uint32 `json:"dstAs"`
	AppName      string `json:"appName"`
	AppLatencyMs uint32 `json:"appLatencyMs"`
	IPv6         bool   `json:"ipv6"`
}

// NF9SendRequest configures an outgoing NetFlow v9 export packet.
type NF9SendRequest struct {
	SourceID        uint32     `json:"sourceId"`
	TemplateID      uint16     `json:"templateId"`
	IncludeTemplate bool       `json:"includeTemplate"`
	IncludeData     bool       `json:"includeData"`
	IncludeOptions  bool       `json:"includeOptions"`
	SeqJump         uint32     `json:"seqJump"`
	IPv6            bool       `json:"ipv6"`
	Flows           []FlowSpec `json:"flows"`
}

// IPFIXSendRequest configures an outgoing IPFIX message.
type IPFIXSendRequest struct {
	ObsDomainID     uint32     `json:"obsDomainId"`
	TemplateID      uint16     `json:"templateId"`
	IncludeTemplate bool       `json:"includeTemplate"`
	IncludeData     bool       `json:"includeData"`
	IncludeOptions  bool       `json:"includeOptions"`
	EnterpriseIE    bool       `json:"enterpriseIe"`
	EnterprisePEN   uint32     `json:"enterprisePen"`
	WithdrawOnly    bool       `json:"withdrawOnly"`
	WithdrawAll     bool       `json:"withdrawAll"`
	SeqJump         uint32     `json:"seqJump"`
	IPv6            bool       `json:"ipv6"`
	Flows           []FlowSpec `json:"flows"`
}

// SFlowSendRequest configures an outgoing sFlow v5 datagram.
type SFlowSendRequest struct {
	AgentAddr      string `json:"agentAddr"`
	SubAgentID     uint32 `json:"subAgentId"`
	SourceID       uint32 `json:"sourceId"`
	Expanded       bool   `json:"expanded"`
	IncludeFlow    bool   `json:"includeFlow"`
	IncludeCounter bool   `json:"includeCounter"`
	IncludeProc    bool   `json:"includeProc"`
	SamplingRate   uint32 `json:"samplingRate"`
	SrcMAC         string `json:"srcMac"`
	DstMAC         string `json:"dstMac"`
	VLAN           uint16 `json:"vlan"`
	SrcIP          string `json:"srcIp"`
	DstIP          string `json:"dstIp"`
	Protocol       uint8  `json:"protocol"`
	SrcPort        uint16 `json:"srcPort"`
	DstPort        uint16 `json:"dstPort"`
	TCPFlags       uint8  `json:"tcpFlags"`
	FrameLength    uint32 `json:"frameLength"`
	InputIf        uint32 `json:"inputIf"`
	OutputIf       uint32 `json:"outputIf"`
	IfIndex        uint32 `json:"ifIndex"`
	IfSpeedMbps    uint64 `json:"ifSpeedMbps"`
	InOctets       uint64 `json:"inOctets"`
	OutOctets      uint64 `json:"outOctets"`
	InUcastPkts    uint32 `json:"inUcastPkts"`
	OutUcastPkts   uint32 `json:"outUcastPkts"`
	InErrors       uint32 `json:"inErrors"`
	OutErrors      uint32 `json:"outErrors"`
	SeqJump        uint32 `json:"seqJump"`
}

// DecodedFlowEnvelope holds the full decoded result of a single NetFlow v9 / IPFIX / sFlow v5 packet.
type DecodedFlowEnvelope struct {
	Format          string
	Version         uint32
	Length          int
	SeqNum          uint32
	DomainID        uint32 // SourceID (NF9), ObsDomainID (IPFIX), SubAgentID (sFlow)
	AgentAddr       string
	SysUptimeMs     uint32
	ExportTimeSec   uint32
	RecordCount     int
	DataRecordCount int // Specifically counts IPFIX Data Records for seq check
	Templates       []TemplateDef
	WithdrawnIDs    []uint16
	WithdrawAll     bool
	WithdrawOptsAll bool
	Flows           []FlowRecord
	Options         []OptionsRecord
	Counters        []InterfaceCounter
	MissingTmpls    []MissingTemplateAlert
	Warnings        []string
	IsError         bool
}
