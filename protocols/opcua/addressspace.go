package opcua

import (
	"math"
	"sort"
	"sync"
	"time"
)

type Reference struct {
	RefTypeID NodeID
	IsForward bool
	TargetID  NodeID
}

type Node struct {
	ID          NodeID
	NodeClass   uint32
	BrowseName  QualifiedName
	DisplayName LocalizedText
	Description LocalizedText
	DataTypeID  NodeID // for Variable
	ValueRank   int32  // -1 scalar, 1 1D array
	AccessLevel byte
	Historizing bool
	Executable  bool
	Value       DataValue
	History     []DataValue
	Refs        []Reference
	MethodFn    func(args []Variant) ([]Variant, uint32)
}

type NodeSnapshot struct {
	NodeID      string `json:"nodeId"`
	BrowseName  string `json:"browseName"`
	DisplayName string `json:"displayName"`
	DataType    string `json:"dataType"`
	Value       string `json:"value"`
	Status      string `json:"status"`
	Writable    bool   `json:"writable"`
	Historizing bool   `json:"historizing"`
	HistoryLen  int    `json:"historyLen"`
	UpdatedAt   string `json:"updatedAt"`
}

type AddressSpace struct {
	mu           sync.RWMutex
	nodes        map[string]*Node
	histMax      int
	startTime    time.Time
	appURI       string
	namespaceArr []string
	onChange     func(nodeID string, dv DataValue)
}

func NewAddressSpace(cfg ServerConfig, onChange func(string, DataValue)) *AddressSpace {
	as := &AddressSpace{
		nodes:        make(map[string]*Node),
		histMax:      cfg.HistoryMaxPerNode,
		startTime:    time.Now().UTC(),
		appURI:       cfg.ApplicationURI,
		namespaceArr: []string{"http://opcfoundation.org/UA/", cfg.ApplicationURI, "urn:protosim:opcua:simulation"},
		onChange:     onChange,
	}
	as.buildStandardAndSim(cfg)
	return as
}

func (as *AddressSpace) addNode(n *Node) {
	if n.ValueRank == 0 {
		n.ValueRank = -1
	}
	as.nodes[n.ID.String()] = n
}

func (as *AddressSpace) addRef(src, refType, dst NodeID) {
	s := as.nodes[src.String()]
	if s != nil {
		s.Refs = append(s.Refs, Reference{RefTypeID: refType, IsForward: true, TargetID: dst})
	}
	d := as.nodes[dst.String()]
	if d != nil {
		d.Refs = append(d.Refs, Reference{RefTypeID: refType, IsForward: false, TargetID: src})
	}
}

func (as *AddressSpace) buildStandardAndSim(cfg ServerConfig) {
	root := NumericNodeID(0, NodeRootFolder)
	objs := NumericNodeID(0, NodeObjectsFolder)
	types := NumericNodeID(0, NodeTypesFolder)
	views := NumericNodeID(0, NodeViewsFolder)
	srv := NumericNodeID(0, NodeServer)
	nsArr := NumericNodeID(0, NodeServerNamespaceArray)
	srvSt := NumericNodeID(0, NodeServerStatus)
	srvStart := NumericNodeID(0, NodeServerStatusStartTime)
	srvCurr := NumericNodeID(0, NodeServerStatusCurrTime)
	srvState := NumericNodeID(0, NodeServerStatusState)
	simFolder := StringNodeID(2, "Simulation")

	as.addNode(&Node{ID: root, NodeClass: NodeClassObject, BrowseName: QualifiedName{Name: "Root"}, DisplayName: LocalizedText{Text: "Root"}})
	as.addNode(&Node{ID: objs, NodeClass: NodeClassObject, BrowseName: QualifiedName{Name: "Objects"}, DisplayName: LocalizedText{Text: "Objects"}})
	as.addNode(&Node{ID: types, NodeClass: NodeClassObject, BrowseName: QualifiedName{Name: "Types"}, DisplayName: LocalizedText{Text: "Types"}})
	as.addNode(&Node{ID: views, NodeClass: NodeClassObject, BrowseName: QualifiedName{Name: "Views"}, DisplayName: LocalizedText{Text: "Views"}})
	as.addNode(&Node{ID: srv, NodeClass: NodeClassObject, BrowseName: QualifiedName{Name: "Server"}, DisplayName: LocalizedText{Text: "Server"}})
	as.addNode(&Node{
		ID:          nsArr,
		NodeClass:   NodeClassVariable,
		BrowseName:  QualifiedName{Name: "NamespaceArray"},
		DisplayName: LocalizedText{Text: "NamespaceArray"},
		DataTypeID:  NumericNodeID(0, uint32(TypeString)),
		ValueRank:   1,
		AccessLevel: AccessLevelCurrentRead,
		Value:       NewDataValue(Variant{Type: TypeString, Array: true, Value: as.namespaceArr}, StatusGood),
	})
	as.addNode(&Node{ID: srvSt, NodeClass: NodeClassVariable, BrowseName: QualifiedName{Name: "ServerStatus"}, DisplayName: LocalizedText{Text: "ServerStatus"}, DataTypeID: NumericNodeID(0, 862), AccessLevel: AccessLevelCurrentRead, Value: NewDataValue(Variant{Type: TypeString, Value: "Running"}, StatusGood)})
	as.addNode(&Node{ID: srvStart, NodeClass: NodeClassVariable, BrowseName: QualifiedName{Name: "StartTime"}, DisplayName: LocalizedText{Text: "StartTime"}, DataTypeID: NumericNodeID(0, uint32(TypeDateTime)), AccessLevel: AccessLevelCurrentRead, Value: NewDataValue(Variant{Type: TypeDateTime, Value: as.startTime}, StatusGood)})
	as.addNode(&Node{ID: srvCurr, NodeClass: NodeClassVariable, BrowseName: QualifiedName{Name: "CurrentTime"}, DisplayName: LocalizedText{Text: "CurrentTime"}, DataTypeID: NumericNodeID(0, uint32(TypeDateTime)), AccessLevel: AccessLevelCurrentRead, Value: NewDataValue(Variant{Type: TypeDateTime, Value: time.Now().UTC()}, StatusGood)})
	as.addNode(&Node{ID: srvState, NodeClass: NodeClassVariable, BrowseName: QualifiedName{Name: "State"}, DisplayName: LocalizedText{Text: "State"}, DataTypeID: NumericNodeID(0, uint32(TypeInt32)), AccessLevel: AccessLevelCurrentRead, Value: NewDataValue(Variant{Type: TypeInt32, Value: int32(0)}, StatusGood)}) // 0=Running

	as.addRef(root, NumericNodeID(0, NodeOrganizes), objs)
	as.addRef(root, NumericNodeID(0, NodeOrganizes), types)
	as.addRef(root, NumericNodeID(0, NodeOrganizes), views)
	as.addRef(objs, NumericNodeID(0, NodeOrganizes), srv)
	as.addRef(srv, NumericNodeID(0, NodeHasProperty), nsArr)
	as.addRef(srv, NumericNodeID(0, NodeHasComponent), srvSt)
	as.addRef(srvSt, NumericNodeID(0, NodeHasComponent), srvStart)
	as.addRef(srvSt, NumericNodeID(0, NodeHasComponent), srvCurr)
	as.addRef(srvSt, NumericNodeID(0, NodeHasComponent), srvState)

	// Simulation folder under Objects.
	as.addNode(&Node{ID: simFolder, NodeClass: NodeClassObject, BrowseName: QualifiedName{Namespace: 2, Name: "Simulation"}, DisplayName: LocalizedText{Text: "Simulation"}, Description: LocalizedText{Text: "ProtoSim 模拟变量与方法目录"}})
	as.addRef(objs, NumericNodeID(0, NodeOrganizes), simFolder)

	for _, nc := range cfg.Nodes {
		nid, err := ParseNodeID(nc.NodeID)
		if err != nil {
			continue
		}
		v, err := ParseVariantString(nc.DataType, nc.Initial)
		if err != nil {
			v = Variant{Type: TypeString, Value: nc.Initial}
		}
		access := AccessLevelCurrentRead
		if nc.Writable {
			access |= AccessLevelCurrentWrite
		}
		if nc.Historizing {
			access |= AccessLevelHistoryRead
		}
		dv := NewDataValue(v, StatusGood)
		node := &Node{
			ID:          nid,
			NodeClass:   NodeClassVariable,
			BrowseName:  QualifiedName{Namespace: nid.Namespace, Name: nc.BrowseName},
			DisplayName: LocalizedText{Text: nc.DisplayName},
			Description: LocalizedText{Text: nc.Description},
			DataTypeID:  NumericNodeID(0, uint32(v.Type)),
			ValueRank:   -1,
			AccessLevel: access,
			Historizing: nc.Historizing,
			Value:       dv,
		}
		if nc.Historizing {
			node.History = append(node.History, dv)
		}
		as.addNode(node)
		as.addRef(simFolder, NumericNodeID(0, NodeHasComponent), nid)
	}

	// Callable Method 1: Add(a Double, b Double) -> Double
	addID := StringNodeID(2, "Simulation/Add")
	as.addNode(&Node{
		ID:          addID,
		NodeClass:   NodeClassMethod,
		BrowseName:  QualifiedName{Namespace: 2, Name: "Add"},
		DisplayName: LocalizedText{Text: "Add"},
		Description: LocalizedText{Text: "计算两个 Double 数值之和"},
		Executable:  true,
		MethodFn: func(args []Variant) ([]Variant, uint32) {
			if len(args) != 2 {
				return nil, StatusBadInvalidArgument
			}
			a, ok1 := asFloat64(args[0])
			b, ok2 := asFloat64(args[1])
			if !ok1 || !ok2 {
				return nil, StatusBadTypeMismatch
			}
			return []Variant{{Type: TypeDouble, Value: a + b}}, StatusGood
		},
	})
	as.addRef(simFolder, NumericNodeID(0, NodeHasComponent), addID)

	// Callable Method 2: ResetCounters() -> Boolean
	rstID := StringNodeID(2, "Simulation/ResetCounters")
	as.addNode(&Node{
		ID:          rstID,
		NodeClass:   NodeClassMethod,
		BrowseName:  QualifiedName{Namespace: 2, Name: "ResetCounters"},
		DisplayName: LocalizedText{Text: "ResetCounters"},
		Description: LocalizedText{Text: "重置 Simulation/Counter 为 0"},
		Executable:  true,
		MethodFn: func(args []Variant) ([]Variant, uint32) {
			_ = as.WriteValueInternal("ns=2;s=Simulation/Counter", Variant{Type: TypeInt32, Value: int32(0)})
			return []Variant{{Type: TypeBoolean, Value: true}}, StatusGood
		},
	})
	as.addRef(simFolder, NumericNodeID(0, NodeHasComponent), rstID)
}

func asFloat64(v Variant) (float64, bool) {
	switch x := v.Value.(type) {
	case float64:
		return x, true
	case float32:
		return float64(x), true
	case int32:
		return float64(x), true
	case uint32:
		return float64(x), true
	case int16:
		return float64(x), true
	case uint16:
		return float64(x), true
	case int64:
		return float64(x), true
	default:
		return 0, false
	}
}

func (as *AddressSpace) TickSimulation(nodes []SimNodeConfig, tick int) {
	autoMap := make(map[string]bool, len(nodes))
	for _, nc := range nodes {
		if nc.AutoSim {
			autoMap[nc.NodeID] = true
		}
	}
	now := time.Now().UTC()
	type chg struct {
		id string
		dv DataValue
	}
	var changes []chg

	as.mu.Lock()
	if curr := as.nodes[NumericNodeID(0, NodeServerStatusCurrTime).String()]; curr != nil {
		dv := DataValue{HasValue: true, Value: Variant{Type: TypeDateTime, Value: now}, HasStatus: true, Status: StatusGood, HasSourceTS: true, SourceTS: now, HasServerTS: true, ServerTS: now}
		curr.Value = dv
		changes = append(changes, chg{id: curr.ID.String(), dv: dv})
	}
	for id, n := range as.nodes {
		if !autoMap[id] || n.NodeClass != NodeClassVariable {
			continue
		}
		var next Variant
		switch n.Value.Value.Type {
		case TypeDouble:
			v := 25.0 + 3.0*math.Sin(float64(tick)*0.25)
			next = Variant{Type: TypeDouble, Value: math.Round(v*100) / 100}
		case TypeFloat:
			v := float32(101.3 + 1.5*math.Cos(float64(tick)*0.2))
			next = Variant{Type: TypeFloat, Value: float32(math.Round(float64(v)*100) / 100)}
		case TypeInt32:
			cur, _ := n.Value.Value.Value.(int32)
			next = Variant{Type: TypeInt32, Value: cur + 1}
		case TypeUInt32:
			cur, _ := n.Value.Value.Value.(uint32)
			next = Variant{Type: TypeUInt32, Value: cur + 1}
		case TypeBoolean:
			cur, _ := n.Value.Value.Value.(bool)
			next = Variant{Type: TypeBoolean, Value: !cur}
		default:
			continue
		}
		dv := DataValue{HasValue: true, Value: next, HasStatus: true, Status: StatusGood, HasSourceTS: true, SourceTS: now, HasServerTS: true, ServerTS: now}
		n.Value = dv
		if n.Historizing {
			n.History = append(n.History, dv)
			if len(n.History) > as.histMax {
				n.History = n.History[len(n.History)-as.histMax:]
			}
		}
		changes = append(changes, chg{id: id, dv: dv})
	}
	as.mu.Unlock()

	if as.onChange != nil {
		for _, c := range changes {
			as.onChange(c.id, c.dv)
		}
	}
}

func (as *AddressSpace) ListSnapshots() []NodeSnapshot {
	as.mu.RLock()
	defer as.mu.RUnlock()
	out := make([]NodeSnapshot, 0, len(as.nodes))
	for _, n := range as.nodes {
		if n.NodeClass != NodeClassVariable {
			continue
		}
		dt := DataTypeIDToName(byte(n.DataTypeID.Num))
		if n.Value.Value.Type != 0 {
			dt = DataTypeIDToName(n.Value.Value.Type)
		}
		out = append(out, NodeSnapshot{
			NodeID:      n.ID.String(),
			BrowseName:  n.BrowseName.String(),
			DisplayName: n.DisplayName.Text,
			DataType:    dt,
			Value:       n.Value.Value.Display(),
			Status:      StatusCodeName(n.Value.Status),
			Writable:    (n.AccessLevel & AccessLevelCurrentWrite) != 0,
			Historizing: n.Historizing,
			HistoryLen:  len(n.History),
			UpdatedAt:   n.Value.SourceTS.Local().Format("15:04:05"),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NodeID < out[j].NodeID })
	return out
}

func (as *AddressSpace) ReadAttr(nodeID NodeID, attrID uint32) DataValue {
	as.mu.RLock()
	n, ok := as.nodes[nodeID.String()]
	as.mu.RUnlock()
	if !ok {
		return DataValue{HasStatus: true, Status: StatusBadNodeIdUnknown}
	}
	switch attrID {
	case AttrNodeId:
		return NewDataValue(Variant{Type: TypeNodeId, Value: n.ID}, StatusGood)
	case AttrNodeClass:
		return NewDataValue(Variant{Type: TypeInt32, Value: int32(n.NodeClass)}, StatusGood)
	case AttrBrowseName:
		return NewDataValue(Variant{Type: TypeQualifiedName, Value: n.BrowseName}, StatusGood)
	case AttrDisplayName:
		return NewDataValue(Variant{Type: TypeLocalizedText, Value: n.DisplayName}, StatusGood)
	case AttrDescription:
		return NewDataValue(Variant{Type: TypeLocalizedText, Value: n.Description}, StatusGood)
	case AttrValue:
		if n.NodeClass != NodeClassVariable {
			return DataValue{HasStatus: true, Status: StatusBadAttributeIdInvalid}
		}
		as.mu.RLock()
		dv := n.Value
		as.mu.RUnlock()
		return dv
	case AttrDataType:
		if n.NodeClass != NodeClassVariable {
			return DataValue{HasStatus: true, Status: StatusBadAttributeIdInvalid}
		}
		return NewDataValue(Variant{Type: TypeNodeId, Value: n.DataTypeID}, StatusGood)
	case AttrValueRank:
		if n.NodeClass != NodeClassVariable {
			return DataValue{HasStatus: true, Status: StatusBadAttributeIdInvalid}
		}
		return NewDataValue(Variant{Type: TypeInt32, Value: n.ValueRank}, StatusGood)
	case AttrAccessLevel, AttrUserAccessLevel:
		if n.NodeClass != NodeClassVariable {
			return DataValue{HasStatus: true, Status: StatusBadAttributeIdInvalid}
		}
		return NewDataValue(Variant{Type: TypeByte, Value: n.AccessLevel}, StatusGood)
	case AttrHistorizing:
		return NewDataValue(Variant{Type: TypeBoolean, Value: n.Historizing}, StatusGood)
	case AttrExecutable, AttrUserExecutable:
		if n.NodeClass != NodeClassMethod {
			return DataValue{HasStatus: true, Status: StatusBadAttributeIdInvalid}
		}
		return NewDataValue(Variant{Type: TypeBoolean, Value: n.Executable}, StatusGood)
	default:
		return DataValue{HasStatus: true, Status: StatusBadAttributeIdInvalid}
	}
}

func (as *AddressSpace) WriteAttr(nodeID NodeID, attrID uint32, dv DataValue) uint32 {
	if attrID != AttrValue {
		return StatusBadWriteNotSupported
	}
	as.mu.Lock()
	n, ok := as.nodes[nodeID.String()]
	if !ok {
		as.mu.Unlock()
		return StatusBadNodeIdUnknown
	}
	if n.NodeClass != NodeClassVariable {
		as.mu.Unlock()
		return StatusBadAttributeIdInvalid
	}
	if (n.AccessLevel & AccessLevelCurrentWrite) == 0 {
		as.mu.Unlock()
		return StatusBadNotWritable
	}
	if n.DataTypeID.Namespace == 0 && n.DataTypeID.Num != 0 && dv.Value.Type != byte(n.DataTypeID.Num) {
		as.mu.Unlock()
		return StatusBadTypeMismatch
	}
	now := time.Now().UTC()
	ndv := DataValue{
		HasValue:    true,
		Value:       dv.Value,
		HasStatus:   true,
		Status:      StatusGood,
		HasSourceTS: true,
		SourceTS:    now,
		HasServerTS: true,
		ServerTS:    now,
	}
	n.Value = ndv
	if n.Historizing {
		n.History = append(n.History, ndv)
		if len(n.History) > as.histMax {
			n.History = n.History[len(n.History)-as.histMax:]
		}
	}
	as.mu.Unlock()
	if as.onChange != nil {
		as.onChange(nodeID.String(), ndv)
	}
	return StatusGood
}

func (as *AddressSpace) WriteValueInternal(nodeIDStr string, v Variant) uint32 {
	nid, err := ParseNodeID(nodeIDStr)
	if err != nil {
		return StatusBadNodeIdUnknown
	}
	return as.WriteAttr(nid, AttrValue, NewDataValue(v, StatusGood))
}

func (as *AddressSpace) HistoryReadRaw(nodeID NodeID, startTS, endTS time.Time, maxValues uint32) ([]DataValue, uint32) {
	as.mu.RLock()
	defer as.mu.RUnlock()
	n, ok := as.nodes[nodeID.String()]
	if !ok {
		return nil, StatusBadNodeIdUnknown
	}
	if !n.Historizing {
		return nil, StatusBadNotReadable
	}
	var out []DataValue
	for _, dv := range n.History {
		if !startTS.IsZero() && dv.SourceTS.Before(startTS) {
			continue
		}
		if !endTS.IsZero() && dv.SourceTS.After(endTS) {
			continue
		}
		out = append(out, dv)
		if maxValues > 0 && uint32(len(out)) >= maxValues {
			break
		}
	}
	return out, StatusGood
}

type RefDesc struct {
	RefTypeID      NodeID
	IsForward      bool
	TargetID       NodeID
	BrowseName     QualifiedName
	DisplayName    LocalizedText
	NodeClass      uint32
	TypeDefinition NodeID
}

func (as *AddressSpace) Browse(nodeID NodeID, dir uint32, nodeClassMask uint32) ([]RefDesc, uint32) {
	as.mu.RLock()
	defer as.mu.RUnlock()
	n, ok := as.nodes[nodeID.String()]
	if !ok {
		return nil, StatusBadNodeIdUnknown
	}
	var out []RefDesc
	for _, r := range n.Refs {
		if dir == BrowseDirForward && !r.IsForward {
			continue
		}
		if dir == BrowseDirInverse && r.IsForward {
			continue
		}
		t := as.nodes[r.TargetID.String()]
		if t == nil {
			continue
		}
		if nodeClassMask != 0 && (t.NodeClass&nodeClassMask) == 0 {
			continue
		}
		td := NumericNodeID(0, NodeFolderType)
		if t.NodeClass == NodeClassVariable {
			td = NumericNodeID(0, NodeBaseDataVariableType)
		} else if t.NodeClass == NodeClassMethod {
			td = NumericNodeID(0, 0)
		}
		out = append(out, RefDesc{
			RefTypeID:      r.RefTypeID,
			IsForward:      r.IsForward,
			TargetID:       r.TargetID,
			BrowseName:     t.BrowseName,
			DisplayName:    t.DisplayName,
			NodeClass:      t.NodeClass,
			TypeDefinition: td,
		})
	}
	return out, StatusGood
}

func (as *AddressSpace) TranslatePath(startID NodeID, targetNames []QualifiedName) (NodeID, uint32) {
	as.mu.RLock()
	defer as.mu.RUnlock()
	cur := as.nodes[startID.String()]
	if cur == nil {
		return NodeID{}, StatusBadNodeIdUnknown
	}
	for _, qn := range targetNames {
		var next *Node
		for _, r := range cur.Refs {
			if !r.IsForward {
				continue
			}
			t := as.nodes[r.TargetID.String()]
			if t == nil {
				continue
			}
			if t.BrowseName.Name == qn.Name && (qn.Namespace == 0 || t.BrowseName.Namespace == qn.Namespace) {
				next = t
				break
			}
		}
		if next == nil {
			return NodeID{}, StatusBadNoMatch
		}
		cur = next
	}
	return cur.ID, StatusGood
}

func (as *AddressSpace) CallMethod(objID, methodID NodeID, args []Variant) ([]Variant, uint32) {
	as.mu.RLock()
	m := as.nodes[methodID.String()]
	_, objOK := as.nodes[objID.String()]
	as.mu.RUnlock()
	if !objOK || m == nil || m.NodeClass != NodeClassMethod || m.MethodFn == nil {
		return nil, StatusBadNodeIdUnknown
	}
	return m.MethodFn(args)
}
