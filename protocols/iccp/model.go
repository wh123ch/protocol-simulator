package iccp

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"protosim/core"
	"protosim/protocols/mms"
)

// Access levels for Bilateral Table (BLT) default-deny ACL.
const (
	AccessNone      = "none"
	AccessReadOnly  = "ro"
	AccessReadWrite = "rw"
)

// IdentifyInfo mirrors MMS Identify vendor/model/revision.
type IdentifyInfo struct {
	VendorName string `json:"vendorName"`
	ModelName  string `json:"modelName"`
	Revision   string `json:"revision"`
}

func DefaultIdentifyInfo() IdentifyInfo {
	return IdentifyInfo{
		VendorName: "ProtoSim",
		ModelName:  "ICCP-TASE2-SIM-01",
		Revision:   "2014.1",
	}
}

// PointEntry defines a single TASE.2 indication point (VCC or ICC scoped).
type PointEntry struct {
	Domain      string     `json:"domain"` // empty => VCC (vmd-specific)
	Name        string     `json:"name"`
	PointType   string     `json:"pointType"` // one of All20PointTypes
	Value       PointValue `json:"value"`
	Writable    bool       `json:"writable"`
	Description string     `json:"description,omitempty"`
}

func (p PointEntry) ObjectName() mms.ObjectName {
	if p.Domain == "" {
		return mms.ObjectName{Scope: "vmd", ItemID: p.Name}
	}
	return mms.ObjectName{Scope: "domain", DomainID: p.Domain, ItemID: p.Name}
}

func (p PointEntry) Key() string {
	return objKey(p.ObjectName())
}

// DataSetEntry defines a Domain-scoped TASE.2 Data Set (MMS NamedVariableList).
type DataSetEntry struct {
	Domain    string           `json:"domain"`
	Name      string           `json:"name"`
	Deletable bool             `json:"deletable"`
	Members   []mms.ObjectName `json:"members"`
}

func (d DataSetEntry) ObjectName() mms.ObjectName {
	return mms.ObjectName{Scope: "domain", DomainID: d.Domain, ItemID: d.Name}
}

// TransferSetSlot tracks one Block 2 DSTransferSet instance within an ICC domain.
type TransferSetSlot struct {
	Domain      string              `json:"domain"`
	Name        string              `json:"name"`
	Active      bool                `json:"active"`
	OwnerConnID string              `json:"ownerConnId,omitempty"`
	Params      DSTransferSetParams `json:"params"`
	LastSentAt  string              `json:"lastSentAt,omitempty"`
	SentCount   uint64              `json:"sentCount"`
}

// DeviceEntry defines a Block 5 controllable device (with optional SBO and Tag).
type DeviceEntry struct {
	Domain        string  `json:"domain"` // empty => VCC
	Name          string  `json:"name"`
	DeviceType    string  `json:"deviceType"` // Control_Command | Control_Setpoint_Discrete | Control_Setpoint_Real
	SBOEnabled    bool    `json:"sboEnabled"`
	CheckBackID   int16   `json:"checkBackId"`
	SelectedBy    string  `json:"selectedBy,omitempty"`
	SelectedAt    int64   `json:"selectedAt,omitempty"` // unix milli
	TagValue      uint8   `json:"tagValue"`             // 0..2
	TagArmed      bool    `json:"tagArmed"`
	TagReason     string  `json:"tagReason,omitempty"`
	LastValue     float64 `json:"lastValue"`
	LastOperateAt string  `json:"lastOperateAt,omitempty"`
	Description   string  `json:"description,omitempty"`
}

func (d DeviceEntry) ObjectName() mms.ObjectName {
	if d.Domain == "" {
		return mms.ObjectName{Scope: "vmd", ItemID: d.Name}
	}
	return mms.ObjectName{Scope: "domain", DomainID: d.Domain, ItemID: d.Name}
}

// BilateralTable defines peer-specific default-deny access permissions (Block 1).
type BilateralTable struct {
	ID                  string            `json:"id"`
	Name                string            `json:"name"`
	Enabled             bool              `json:"enabled"`
	APTitle             string            `json:"apTitle"`             // "" or "*" matches any AP-Title
	AEQual              int               `json:"aeQual"`              // 0 matches any AE-Qual
	CertFingerprint     string            `json:"certFingerprint"`     // optional SHA-256 hex
	RemoteIP            string            `json:"remoteIp"`            // optional IP filter
	AllowedDomains      []string          `json:"allowedDomains"`      // ICC domains visible/accessible
	DomainDefaultAccess string            `json:"domainDefaultAccess"` // "none" | "ro" | "rw"
	PointAccess         map[string]string `json:"pointAccess"`         // "DOM/ITEM" or "ITEM" -> "none"|"ro"|"rw"
	DatasetOpsAllowed   bool              `json:"datasetOpsAllowed"`
	AllowedDevices      []string          `json:"allowedDevices"` // "DOM/DEV" or "DEV"
	IMAllowed           bool              `json:"imAllowed"`
}

// InfoMessageRecord stores a Block 4 Information Message history entry.
type InfoMessageRecord struct {
	ID          uint64         `json:"id"`
	Time        string         `json:"time"`
	Direction   string         `json:"direction"` // "in" | "out"
	Domain      string         `json:"domain"`
	Header      InfoMessHeader `json:"header"`
	BufferName  string         `json:"bufferName"`
	Capacity    int            `json:"capacity"`
	PayloadHex  string         `json:"payloadHex,omitempty"`
	PayloadText string         `json:"payloadText,omitempty"`
	Valid       bool           `json:"valid"`
	Note        string         `json:"note,omitempty"`
}

// ModelSnapshot is a JSON-serializable snapshot of the ICCP store.
type ModelSnapshot struct {
	Identify        IdentifyInfo        `json:"identify"`
	Domains         []string            `json:"domains"`
	Points          []PointEntry        `json:"points"`
	DataSets        []DataSetEntry      `json:"datasets"`
	TransferSets    []TransferSetSlot   `json:"transferSets"`
	Devices         []DeviceEntry       `json:"devices"`
	BilateralTables []BilateralTable    `json:"bilateralTables"`
	InfoMessages    []InfoMessageRecord `json:"infoMessages,omitempty"`
}

// dstsRuntime tracks drift-free scheduling state for one active DSTransferSet.
type dstsRuntime struct {
	domain           string
	name             string
	connID           string
	params           DSTransferSetParams
	nextIntervalDue  time.Time
	nextIntegrityDue time.Time
	rbePending       bool
	rbeDue           time.Time
	dirtyKeys        map[string]bool
	postStopLeft     int
	lastEventCode    int16
}

// DueReport is emitted by DSTransferSetScheduler when a report must be sent.
type DueReport struct {
	Domain         string
	TSName         string
	ConnID         string
	DataSetName    mms.ObjectName
	ConditionsMask byte
	EventCode      int16
	RBEOnly        bool
	DirtyKeys      map[string]bool
	PostStop       bool
}

func objKey(on mms.ObjectName) string {
	if on.Scope == "domain" && on.DomainID != "" {
		return on.DomainID + "/" + on.ItemID
	}
	if on.Scope == "aa" {
		return "AA:" + on.ItemID
	}
	return on.ItemID
}

// ICCPStore holds the thread-safe ICCP / TASE.2 model, BLT rules, DSTS scheduler, devices, and IM buffer.
type ICCPStore struct {
	mu              sync.RWMutex
	identify        IdentifyInfo
	domains         []string
	points          []PointEntry
	datasets        []DataSetEntry
	transferSets    []TransferSetSlot
	devices         []DeviceEntry
	bilateralTables []BilateralTable
	imMessages      []InfoMessageRecord
	nextIMID        uint64
	nextCheckBack   int16
	sched           map[string]*dstsRuntime // key = "domain/DSTransferSetN"
	imEnabledByConn map[string]bool
}

func NewICCPStore() *ICCPStore {
	s := &ICCPStore{
		sched:           make(map[string]*dstsRuntime),
		imEnabledByConn: make(map[string]bool),
		nextCheckBack:   100,
	}
	s.LoadDemo()
	return s
}

func (s *ICCPStore) LoadDemo() {
	now := int32(time.Now().UTC().Unix())
	s.mu.Lock()
	defer s.mu.Unlock()
	s.identify = DefaultIdentifyInfo()
	s.domains = []string{"ICC1", "ICC2"}
	s.nextCheckBack = 100
	s.sched = make(map[string]*dstsRuntime)
	s.imEnabledByConn = make(map[string]bool)

	// Seed ALL 20 standardized IEC 60870-6-802 Data_* types across VCC & ICC1/ICC2!
	fl := FlagNormalByte // 0x03
	stClosed := (StateClosed << FlagStateShift) | fl
	suppSample := StateSupplemental{StateValue: StateClosed, TagValue: TagNone, ExpectedStateValue: StateClosed}.Byte()

	s.points = []PointEntry{
		// VCC-level examples
		{Domain: "", Name: "VCC_FREQ_HZ", PointType: TypeRealQ, Value: PointValue{RealVal: 50.02, Flags: fl, Timestamp: now}, Writable: false, Description: "VCC 系统频率 (Hz)"},
		// ICC1: all 20 Data_* types
		{Domain: "ICC1", Name: "PT_Real", PointType: TypeReal, Value: PointValue{RealVal: 220.5}, Writable: true, Description: "Data_Real: 220kV 母线电压"},
		{Domain: "ICC1", Name: "PT_Discrete", PointType: TypeDiscrete, Value: PointValue{DiscVal: 12}, Writable: true, Description: "Data_Discrete: 分接头档位"},
		{Domain: "ICC1", Name: "PT_State", PointType: TypeState, Value: PointValue{StateVal: StateClosed, Flags: stClosed}, Writable: true, Description: "Data_State: 断路器状态"},
		{Domain: "ICC1", Name: "PT_StateSupp", PointType: TypeStateSupplemental, Value: PointValue{StateVal: StateClosed, SuppByte: suppSample}, Writable: true, Description: "Data_StateSupplemental: 扩展状态"},
		{Domain: "ICC1", Name: "PT_RealQ", PointType: TypeRealQ, Value: PointValue{RealVal: 145.8, Flags: fl}, Writable: true, Description: "Data_RealQ: 有功功率 (MW)"},
		{Domain: "ICC1", Name: "PT_DiscreteQ", PointType: TypeDiscreteQ, Value: PointValue{DiscVal: 7, Flags: fl}, Writable: true, Description: "Data_DiscreteQ: 投入台数"},
		{Domain: "ICC1", Name: "PT_StateQ", PointType: TypeStateQ, Value: PointValue{StateVal: StateClosed, Flags: stClosed}, Writable: true, Description: "Data_StateQ: 联络线开关"},
		{Domain: "ICC1", Name: "PT_StateSuppQ", PointType: TypeStateSupplementalQ, Value: PointValue{StateVal: StateClosed, SuppByte: suppSample, Flags: fl}, Writable: true, Description: "Data_StateSupplementalQ"},
		{Domain: "ICC1", Name: "PT_RealQTT", PointType: TypeRealQTimeTag, Value: PointValue{RealVal: 36.4, Flags: fl, Timestamp: now}, Writable: true, Description: "Data_RealQTimeTag: 无功功率 (MVar)"},
		{Domain: "ICC1", Name: "PT_DiscQTT", PointType: TypeDiscreteQTimeTag, Value: PointValue{DiscVal: 105, Flags: fl, Timestamp: now}, Writable: true, Description: "Data_DiscreteQTimeTag"},
		{Domain: "ICC1", Name: "PT_StateQTT", PointType: TypeStateQTimeTag, Value: PointValue{StateVal: StateOpen, Flags: (StateOpen << FlagStateShift) | fl, Timestamp: now}, Writable: true, Description: "Data_StateQTimeTag"},
		{Domain: "ICC1", Name: "PT_StateSuppQTT", PointType: TypeStateSupplementalQTimeTag, Value: PointValue{StateVal: StateClosed, SuppByte: suppSample, Flags: fl, Timestamp: now}, Writable: true, Description: "Data_StateSupplementalQTimeTag"},
		{Domain: "ICC1", Name: "PT_RealExt", PointType: TypeRealExtended, Value: PointValue{RealVal: 500.2, Flags: fl, Timestamp: now, COV: 1}, Writable: true, Description: "Data_RealExtended: 500kV 负荷"},
		{Domain: "ICC1", Name: "PT_DiscExt", PointType: TypeDiscreteExtended, Value: PointValue{DiscVal: 42, Flags: fl, Timestamp: now, COV: 1}, Writable: true, Description: "Data_DiscreteExtended"},
		{Domain: "ICC1", Name: "PT_StateExt", PointType: TypeStateExtended, Value: PointValue{StateVal: StateClosed, Flags: stClosed, Timestamp: now, COV: 1}, Writable: true, Description: "Data_StateExtended"},
		{Domain: "ICC1", Name: "PT_StateSuppExt", PointType: TypeStateSupplementalExtended, Value: PointValue{StateVal: StateClosed, SuppByte: suppSample, Flags: fl, Timestamp: now, COV: 1}, Writable: true, Description: "Data_StateSupplementalExtended"},
		{Domain: "ICC1", Name: "PT_RealQTTExt", PointType: TypeRealQTimeTagExtended, Value: PointValue{RealVal: 12.34, Flags: fl, Timestamp: now, TimeMs: 250}, Writable: true, Description: "Data_RealQTimeTagExtended"},
		{Domain: "ICC1", Name: "PT_DiscQTTExt", PointType: TypeDiscreteQTimeTagExtended, Value: PointValue{DiscVal: 99, Flags: fl, Timestamp: now, TimeMs: 500}, Writable: true, Description: "Data_DiscreteQTimeTagExtended"},
		{Domain: "ICC1", Name: "PT_StateQTTExt", PointType: TypeStateQTimeTagExtended, Value: PointValue{StateVal: StateClosed, Flags: stClosed, Timestamp: now, TimeMs: 120}, Writable: true, Description: "Data_StateQTimeTagExtended"},
		{Domain: "ICC1", Name: "PT_StateSuppQTTExt", PointType: TypeStateSuppQTimeTagExtended, Value: PointValue{StateVal: StateClosed, SuppByte: suppSample, Flags: fl, Timestamp: now, TimeMs: 750}, Writable: true, Description: "Data_StateSupplementalQTimeTagExtended"},
		// ICC2 secondary peer domain (for BLT isolation demo)
		{Domain: "ICC2", Name: "PEER2_MW", PointType: TypeRealQ, Value: PointValue{RealVal: 88.0, Flags: fl}, Writable: false, Description: "ICC2 交换功率 (MW)"},
	}

	s.datasets = []DataSetEntry{
		{
			Domain:    "ICC1",
			Name:      "DS_Meas",
			Deletable: false,
			Members: []mms.ObjectName{
				{Scope: "domain", DomainID: "ICC1", ItemID: VarTransferSetName},
				{Scope: "domain", DomainID: "ICC1", ItemID: VarTransferSetTime},
				{Scope: "domain", DomainID: "ICC1", ItemID: VarDSConditionsDetect},
				{Scope: "domain", DomainID: "ICC1", ItemID: "PT_RealQ"},
				{Scope: "domain", DomainID: "ICC1", ItemID: "PT_RealExt"},
				{Scope: "domain", DomainID: "ICC1", ItemID: "PT_StateQ"},
			},
		},
		{
			Domain:    "ICC1",
			Name:      "DS_AllStatus",
			Deletable: true,
			Members: []mms.ObjectName{
				{Scope: "domain", DomainID: "ICC1", ItemID: "PT_State"},
				{Scope: "domain", DomainID: "ICC1", ItemID: "PT_StateSuppQ"},
				{Scope: "domain", DomainID: "ICC1", ItemID: "PT_DiscreteQ"},
			},
		},
	}

	s.transferSets = nil
	for _, dom := range s.domains {
		for i := 1; i <= 4; i++ {
			s.transferSets = append(s.transferSets, TransferSetSlot{
				Domain: dom,
				Name:   fmt.Sprintf("DSTransferSet%d", i),
				Params: DSTransferSetParams{
					DataSetName: mms.ObjectName{Scope: "domain", DomainID: dom, ItemID: "DS_Meas"},
				},
			})
		}
	}

	s.devices = []DeviceEntry{
		{Domain: "ICC1", Name: "CB_101", DeviceType: DevTypeCommand, SBOEnabled: true, CheckBackID: 101, LastValue: 1, Description: "101 断路器 (SBO 遥控)"},
		{Domain: "ICC1", Name: "TAP_XFMR1", DeviceType: DevTypeSetpointDiscrete, SBOEnabled: true, CheckBackID: 102, LastValue: 5, Description: "1号主变档位 (SBO 离散设定)"},
		{Domain: "ICC1", Name: "AGC_MW", DeviceType: DevTypeSetpointReal, SBOEnabled: false, CheckBackID: 103, LastValue: 150.0, Description: "AGC 功率目标 (直接设定)"},
	}

	s.bilateralTables = []BilateralTable{
		{
			ID:                  "BLT-ICC1",
			Name:                "ControlCenter-A (Full B1/B2/B4/B5)",
			Enabled:             true,
			APTitle:             "1.1.1.999.2",
			AEQual:              12,
			AllowedDomains:      []string{"ICC1"},
			DomainDefaultAccess: AccessReadWrite,
			PointAccess:         map[string]string{},
			DatasetOpsAllowed:   true,
			AllowedDevices:      []string{"ICC1/CB_101", "ICC1/TAP_XFMR1", "ICC1/AGC_MW"},
			IMAllowed:           true,
		},
		{
			ID:                  "BLT-ICC2",
			Name:                "ControlCenter-B (Read-Only ICC2)",
			Enabled:             true,
			APTitle:             "1.1.1.999.3",
			AEQual:              12,
			AllowedDomains:      []string{"ICC2"},
			DomainDefaultAccess: AccessReadOnly,
			PointAccess:         map[string]string{},
			DatasetOpsAllowed:   false,
			AllowedDevices:      []string{},
			IMAllowed:           false,
		},
	}
}

func (s *ICCPStore) Snapshot() ModelSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	pts := append([]PointEntry(nil), s.points...)
	dss := make([]DataSetEntry, len(s.datasets))
	for i, d := range s.datasets {
		cp := d
		cp.Members = append([]mms.ObjectName(nil), d.Members...)
		dss[i] = cp
	}
	tss := append([]TransferSetSlot(nil), s.transferSets...)
	devs := append([]DeviceEntry(nil), s.devices...)
	blts := make([]BilateralTable, len(s.bilateralTables))
	for i, b := range s.bilateralTables {
		cp := b
		cp.AllowedDomains = append([]string(nil), b.AllowedDomains...)
		cp.AllowedDevices = append([]string(nil), b.AllowedDevices...)
		cp.PointAccess = make(map[string]string, len(b.PointAccess))
		for k, v := range b.PointAccess {
			cp.PointAccess[k] = v
		}
		blts[i] = cp
	}
	ims := append([]InfoMessageRecord(nil), s.imMessages...)
	return ModelSnapshot{
		Identify:        s.identify,
		Domains:         append([]string(nil), s.domains...),
		Points:          pts,
		DataSets:        dss,
		TransferSets:    tss,
		Devices:         devs,
		BilateralTables: blts,
		InfoMessages:    ims,
	}
}

func (s *ICCPStore) ApplySnapshot(snap ModelSnapshot) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if snap.Identify.VendorName != "" || snap.Identify.ModelName != "" {
		s.identify = snap.Identify
	}
	if len(snap.Domains) > 0 {
		s.domains = append([]string(nil), snap.Domains...)
	}
	if len(snap.Points) > 0 {
		s.points = append([]PointEntry(nil), snap.Points...)
	}
	if snap.DataSets != nil {
		s.datasets = append([]DataSetEntry(nil), snap.DataSets...)
	}
	if len(snap.TransferSets) > 0 {
		s.transferSets = make([]TransferSetSlot, len(snap.TransferSets))
		for i, slot := range snap.TransferSets {
			slot.Active = false
			slot.OwnerConnID = ""
			s.transferSets[i] = slot
		}
	}
	if snap.Devices != nil {
		devs := make([]DeviceEntry, len(snap.Devices))
		for i, d := range snap.Devices {
			d.SelectedBy = ""
			d.SelectedAt = 0
			devs[i] = d
		}
		s.devices = devs
	}
	if len(snap.BilateralTables) > 0 {
		s.bilateralTables = append([]BilateralTable(nil), snap.BilateralTables...)
	}
}

func (s *ICCPStore) Identify() IdentifyInfo {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.identify
}

func (s *ICCPStore) SetIdentify(info IdentifyInfo) {
	s.mu.Lock()
	s.identify = info
	s.mu.Unlock()
}

// --- CRUD for UI / RPC ---

func (s *ICCPStore) AddDomain(name string) error {
	d := strings.TrimSpace(name)
	if !ValidateTASE2Identifier(d) {
		return fmt.Errorf(core.Tr("Domain 名称非法: %q", "Invalid Domain name: %q"), d)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, ex := range s.domains {
		if ex == d {
			return fmt.Errorf(core.Tr("Domain %q 已存在", "Domain %q already exists"), d)
		}
	}
	s.domains = append(s.domains, d)
	for i := 1; i <= 4; i++ {
		s.transferSets = append(s.transferSets, TransferSetSlot{
			Domain: d,
			Name:   fmt.Sprintf("DSTransferSet%d", i),
		})
	}
	return nil
}

func (s *ICCPStore) UpsertPoint(p PointEntry) error {
	p.Domain = strings.TrimSpace(p.Domain)
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" || !IsValidPointType(p.PointType) {
		return fmt.Errorf(core.Tr("点位名称或类型非法: %s (%s)", "Invalid point name or type: %s (%s)"), p.Name, p.PointType)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if p.Domain != "" {
		found := false
		for _, d := range s.domains {
			if d == p.Domain {
				found = true
				break
			}
		}
		if !found {
			s.domains = append(s.domains, p.Domain)
		}
	}
	for i := range s.points {
		if s.points[i].Domain == p.Domain && s.points[i].Name == p.Name {
			p.Value.COV = s.points[i].Value.COV + 1
			if p.Value.Timestamp <= 0 {
				p.Value.Timestamp = int32(time.Now().UTC().Unix())
			}
			s.points[i] = p
			s.markPointDirtyLocked(p.ObjectName(), time.Now())
			return nil
		}
	}
	if p.Value.Timestamp <= 0 {
		p.Value.Timestamp = int32(time.Now().UTC().Unix())
	}
	s.points = append(s.points, p)
	return nil
}

func (s *ICCPStore) DeletePoint(domain, name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.points {
		if s.points[i].Domain == domain && s.points[i].Name == name {
			s.points = append(s.points[:i], s.points[i+1:]...)
			return
		}
	}
}

func (s *ICCPStore) UpsertBLT(b BilateralTable) error {
	b.ID = strings.TrimSpace(b.ID)
	if b.ID == "" {
		return errors.New(core.Tr("BLT ID 不能为空", "BLT ID cannot be empty"))
	}
	if b.DomainDefaultAccess != AccessReadOnly && b.DomainDefaultAccess != AccessReadWrite {
		b.DomainDefaultAccess = AccessNone
	}
	if b.PointAccess == nil {
		b.PointAccess = map[string]string{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.bilateralTables {
		if s.bilateralTables[i].ID == b.ID {
			s.bilateralTables[i] = b
			return nil
		}
	}
	s.bilateralTables = append(s.bilateralTables, b)
	return nil
}

func (s *ICCPStore) DeleteBLT(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.bilateralTables {
		if s.bilateralTables[i].ID == id {
			s.bilateralTables = append(s.bilateralTables[:i], s.bilateralTables[i+1:]...)
			return
		}
	}
}

func (s *ICCPStore) SaveDataSetDirect(ds DataSetEntry) error {
	if ds.Domain == "" || ds.Name == "" {
		return errors.New(core.Tr("TASE.2 DataSet 必须指定 Domain 与名称", "TASE.2 DataSet requires Domain and name"))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.datasets {
		if s.datasets[i].Domain == ds.Domain && s.datasets[i].Name == ds.Name {
			s.datasets[i] = ds
			return nil
		}
	}
	s.datasets = append(s.datasets, ds)
	return nil
}

func (s *ICCPStore) DeleteDataSetDirect(domain, name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.datasets {
		if s.datasets[i].Domain == domain && s.datasets[i].Name == name {
			s.datasets = append(s.datasets[:i], s.datasets[i+1:]...)
			return
		}
	}
}

func (s *ICCPStore) SetDeviceTagDirect(domain, name string, tag TagState) error {
	if tag.Tag > TagCloseOnlyInhibit {
		return fmt.Errorf(core.Tr("非法 Tag 值: %d", "Invalid Tag value: %d"), tag.Tag)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.devices {
		if s.devices[i].Domain == domain && s.devices[i].Name == name {
			s.devices[i].TagValue = tag.Tag
			s.devices[i].TagArmed = tag.Armed
			s.devices[i].TagReason = TruncStr(tag.Reason, 255)
			return nil
		}
	}
	return fmt.Errorf(core.Tr("设备 %s/%s 不存在", "Device %s/%s not found"), domain, name)
}

func (s *ICCPStore) RecordIM(rec InfoMessageRecord) InfoMessageRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextIMID++
	rec.ID = s.nextIMID
	if rec.Time == "" {
		rec.Time = time.Now().Format("15:04:05.000")
	}
	s.imMessages = append(s.imMessages, rec)
	if len(s.imMessages) > 200 {
		s.imMessages = s.imMessages[len(s.imMessages)-200:]
	}
	return rec
}

func (s *ICCPStore) ClearIMs() {
	s.mu.Lock()
	s.imMessages = nil
	s.mu.Unlock()
}

// --- Bilateral Table Matching & Authorization (Default-Deny) ---

// MatchBLT finds the enabled BilateralTable matching the peer's AP-Title/AE-Qual, cert fingerprint, or IP.
func (s *ICCPStore) MatchBLT(apTitle string, aeQual int, hasAE bool, certFP, remoteIP string) *BilateralTable {
	s.mu.RLock()
	defer s.mu.RUnlock()
	normFP := normalizeFingerprint(certFP)
	var fallback *BilateralTable
	for i := range s.bilateralTables {
		b := &s.bilateralTables[i]
		if !b.Enabled {
			continue
		}
		if b.CertFingerprint != "" {
			if normFP == "" || normalizeFingerprint(b.CertFingerprint) != normFP {
				continue
			}
		}
		if b.RemoteIP != "" && b.RemoteIP != "*" && b.RemoteIP != remoteIP {
			continue
		}
		if b.APTitle == "" || b.APTitle == "*" {
			cp := *b
			fallback = &cp
			continue
		}
		if b.APTitle == apTitle {
			if b.AEQual != 0 && hasAE && b.AEQual != aeQual {
				continue
			}
			cp := *b
			return &cp
		}
	}
	return fallback
}

func (b *BilateralTable) CanSeeDomain(domain string) bool {
	if b == nil || !b.Enabled {
		return false
	}
	for _, d := range b.AllowedDomains {
		if d == domain || d == "*" {
			return true
		}
	}
	for k, acc := range b.PointAccess {
		if acc != AccessNone && strings.HasPrefix(k, domain+"/") {
			return true
		}
	}
	return false
}

func (b *BilateralTable) pointAccessLevel(on mms.ObjectName) string {
	if b == nil || !b.Enabled {
		return AccessNone
	}
	if IsProtocolInternalVar(on.ItemID) {
		if on.Scope == "domain" && !b.CanSeeDomain(on.DomainID) {
			return AccessNone
		}
		return AccessReadWrite
	}
	if on.ItemID == VarInfoMessHeader {
		if b.IMAllowed {
			return AccessReadOnly
		}
		return AccessNone
	}
	if _, ok := ParseInfoBuffCapacity(on.ItemID); ok {
		if b.IMAllowed {
			return AccessReadOnly
		}
		return AccessNone
	}
	key := objKey(on)
	if ov, ok := b.PointAccess[key]; ok {
		return ov
	}
	if ov, ok := b.PointAccess[on.ItemID]; ok {
		return ov
	}
	if on.Scope == "domain" && !b.CanSeeDomain(on.DomainID) {
		return AccessNone
	}
	return b.DomainDefaultAccess
}

func (b *BilateralTable) CanReadPoint(on mms.ObjectName) bool {
	acc := b.pointAccessLevel(on)
	return acc == AccessReadOnly || acc == AccessReadWrite
}

func (b *BilateralTable) CanWritePoint(on mms.ObjectName) bool {
	return b.pointAccessLevel(on) == AccessReadWrite
}

func (b *BilateralTable) CanManageDataSet(domain string) bool {
	if b == nil || !b.Enabled || !b.DatasetOpsAllowed {
		return false
	}
	return b.CanSeeDomain(domain)
}

func (b *BilateralTable) CanControlDevice(on mms.ObjectName) bool {
	if b == nil || !b.Enabled {
		return false
	}
	key := objKey(on)
	for _, d := range b.AllowedDevices {
		if d == "*" || d == key || d == on.ItemID {
			return true
		}
	}
	return false
}

// --- MMS Name Discovery (filtered by BLT) ---

func (s *ICCPStore) GetNameList(blt *BilateralTable, objClass int64, scope, domainID, continueAfter string, pageSize int, compat CompatOptions) ([]string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if pageSize <= 0 {
		pageSize = 50
	}
	var all []string
	switch objClass {
	case mms.ObjClassDomain:
		for _, d := range s.domains {
			if blt.CanSeeDomain(d) {
				all = append(all, d)
			}
		}
	case mms.ObjClassNamedVariableList:
		if scope == "domain" && blt.CanSeeDomain(domainID) {
			for _, ds := range s.datasets {
				if ds.Domain == domainID {
					all = append(all, ds.Name)
				}
			}
		}
	case mms.ObjClassNamedVariable:
		switch scope {
		case "aa":
			if blt != nil && blt.IMAllowed {
				all = append(all, VarIMTransferSet)
			}
		case "vmd":
			verName := VarTASE2Version
			if compat.LegacyVersionVar {
				verName = VarLegacyTASE2Version
			}
			all = append(all, verName, VarSupportedFeatures)
			for _, p := range s.points {
				if p.Domain == "" && blt.CanReadPoint(p.ObjectName()) {
					all = append(all, p.Name)
				}
			}
			for _, d := range s.devices {
				if d.Domain == "" && blt.CanControlDevice(d.ObjectName()) {
					all = append(all, d.Name)
					if d.SBOEnabled {
						all = append(all, d.Name+"_SBO")
					}
					all = append(all, d.Name+"_TAG")
				}
			}
		case "domain":
			if blt.CanSeeDomain(domainID) {
				all = append(all, VarBilateralTableID, VarNextDSTransferSet,
					VarTransferSetName, VarTransferSetTime, VarDSConditionsDetect,
					VarEventCodeDetected, VarTransferReportACK, VarTransferReportNACK)
				for _, slot := range s.transferSets {
					if slot.Domain == domainID {
						all = append(all, slot.Name)
					}
				}
				for _, p := range s.points {
					if p.Domain == domainID && blt.CanReadPoint(p.ObjectName()) {
						all = append(all, p.Name)
					}
				}
				for _, d := range s.devices {
					if d.Domain == domainID && blt.CanControlDevice(d.ObjectName()) {
						all = append(all, d.Name)
						if d.SBOEnabled {
							all = append(all, d.Name+"_SBO")
						}
						all = append(all, d.Name+"_TAG")
					}
				}
				if blt != nil && blt.IMAllowed {
					all = append(all, VarInfoMessHeader, "Info_Buff_64")
				}
			}
		}
	}
	sort.Strings(all)
	// Deduplicate
	dedup := make([]string, 0, len(all))
	for _, x := range all {
		if len(dedup) == 0 || dedup[len(dedup)-1] != x {
			dedup = append(dedup, x)
		}
	}
	start := 0
	if continueAfter != "" {
		for i, x := range dedup {
			if x > continueAfter {
				start = i
				break
			}
			start = len(dedup)
		}
	}
	end := start + pageSize
	more := false
	if end < len(dedup) {
		more = true
	} else {
		end = len(dedup)
	}
	if start >= len(dedup) {
		return []string{}, false
	}
	return dedup[start:end], more
}

// --- Point / Special / Device Lookup ---

func (s *ICCPStore) findPointLocked(on mms.ObjectName) int {
	for i := range s.points {
		if s.points[i].ObjectName().Equal(on) {
			return i
		}
	}
	return -1
}

func (s *ICCPStore) findDeviceLocked(on mms.ObjectName) (idx int, kind string) {
	// kind: "" (main), "sbo", "tag"
	for i := range s.devices {
		dev := s.devices[i]
		sameScope := (on.Scope == "vmd" && dev.Domain == "") || (on.Scope == "domain" && dev.Domain == on.DomainID)
		if !sameScope {
			continue
		}
		switch on.ItemID {
		case dev.Name:
			return i, "main"
		case dev.Name + "_SBO":
			return i, "sbo"
		case dev.Name + "_TAG":
			return i, "tag"
		}
	}
	return -1, ""
}

func (s *ICCPStore) findSlotLocked(domain, tsName string) int {
	for i := range s.transferSets {
		if s.transferSets[i].Domain == domain && s.transferSets[i].Name == tsName {
			return i
		}
	}
	return -1
}

func (s *ICCPStore) findDataSetLocked(on mms.ObjectName) int {
	if on.Scope != "domain" {
		return -1
	}
	for i := range s.datasets {
		if s.datasets[i].Domain == on.DomainID && s.datasets[i].Name == on.ItemID {
			return i
		}
	}
	return -1
}

// TypeSpecForObject returns the exact ISO 9506-2 TypeDescription for any ICCP variable.
func (s *ICCPStore) TypeSpecForObject(blt *BilateralTable, on mms.ObjectName, compat CompatOptions) ([]byte, int64) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if spec, ok := EncodeSpecialVarTypeSpec(on.ItemID, compat.TwoFieldDataSetName); ok {
		if on.Scope == "domain" && !blt.CanSeeDomain(on.DomainID) {
			return nil, mms.DAEObjectAccessDenied
		}
		return spec, -1
	}
	if strings.HasPrefix(on.ItemID, "DSTransferSet") && on.Scope == "domain" {
		if !blt.CanSeeDomain(on.DomainID) {
			return nil, mms.DAEObjectAccessDenied
		}
		if s.findSlotLocked(on.DomainID, on.ItemID) >= 0 {
			return EncodeDSTransferSetTypeSpec(compat.TwoFieldDataSetName), -1
		}
		return nil, mms.DAEObjectNonExistent
	}
	if idx := s.findPointLocked(on); idx >= 0 {
		if !blt.CanReadPoint(on) {
			return nil, mms.DAEObjectAccessDenied
		}
		return EncodePointTypeSpec(s.points[idx].PointType), -1
	}
	if idx, kind := s.findDeviceLocked(on); idx >= 0 {
		dev := s.devices[idx]
		if !blt.CanControlDevice(dev.ObjectName()) {
			return nil, mms.DAEObjectAccessDenied
		}
		switch kind {
		case "sbo":
			return EncodeSBOTypeSpec(), -1
		case "tag":
			return EncodeTagTypeSpec(), -1
		default:
			return EncodeDeviceTypeSpec(dev.DeviceType), -1
		}
	}
	return nil, mms.DAEObjectNonExistent
}

// ReadVariable reads a single variable with BLT, SBO Select, Tag Get, and Next_DSTransfer_Set handling.
func (s *ICCPStore) ReadVariable(connID string, blt *BilateralTable, on mms.ObjectName, cfg ServerConfig) (mms.AccessResult, *EventNotificationMsg) {
	s.mu.Lock()
	defer s.mu.Unlock()
	compat := cfg.compat()

	// Special VCC variables
	if on.Scope == "vmd" {
		if on.ItemID == VarTASE2Version || (compat.LegacyVersionVar && on.ItemID == VarLegacyTASE2Version) {
			v := EncodeTASE2VersionDV()
			return mms.AccessResult{OK: true, Value: &v}, nil
		}
		if on.ItemID == VarSupportedFeatures {
			v := EncodeSupportedFeatures(cfg.EnabledBlocks)
			return mms.AccessResult{OK: true, Value: &v}, nil
		}
	}
	// Special AA variable
	if on.Scope == "aa" && on.ItemID == VarIMTransferSet {
		if blt == nil || !blt.IMAllowed {
			return mms.AccessResult{OK: false, ErrorCode: mms.DAEObjectAccessDenied, ErrorName: mms.DataAccessErrorName(mms.DAEObjectAccessDenied)}, nil
		}
		v := mms.DataValue{Type: "boolean", BoolVal: s.imEnabledByConn[connID]}
		return mms.AccessResult{OK: true, Value: &v}, nil
	}
	// Special Domain variables
	if on.Scope == "domain" {
		if !blt.CanSeeDomain(on.DomainID) {
			return mms.AccessResult{OK: false, ErrorCode: mms.DAEObjectAccessDenied, ErrorName: mms.DataAccessErrorName(mms.DAEObjectAccessDenied)}, nil
		}
		switch on.ItemID {
		case VarBilateralTableID:
			v := mms.DataValue{Type: "visible-string", StrVal: blt.ID}
			return mms.AccessResult{OK: true, Value: &v}, nil
		case VarNextDSTransferSet:
			for i := range s.transferSets {
				slot := &s.transferSets[i]
				if slot.Domain == on.DomainID && !slot.Active && slot.OwnerConnID == "" {
					slot.OwnerConnID = connID
					v := EncodeTASE2ObjectName(mms.ObjectName{Scope: "domain", DomainID: slot.Domain, ItemID: slot.Name}, compat.TwoFieldDataSetName)
					return mms.AccessResult{OK: true, Value: &v}, nil
				}
			}
			// Recycle inactive slots if any
			for i := range s.transferSets {
				slot := &s.transferSets[i]
				if slot.Domain == on.DomainID && !slot.Active {
					slot.OwnerConnID = connID
					v := EncodeTASE2ObjectName(mms.ObjectName{Scope: "domain", DomainID: slot.Domain, ItemID: slot.Name}, compat.TwoFieldDataSetName)
					return mms.AccessResult{OK: true, Value: &v}, nil
				}
			}
			return mms.AccessResult{OK: false, ErrorCode: mms.DAETemporarilyUnavailable, ErrorName: mms.DataAccessErrorName(mms.DAETemporarilyUnavailable)}, nil
		case VarTransferSetName:
			v := EncodeTASE2ObjectName(mms.ObjectName{Scope: "domain", DomainID: on.DomainID, ItemID: ""}, compat.TwoFieldDataSetName)
			return mms.AccessResult{OK: true, Value: &v}, nil
		case VarTransferSetTime:
			v := mms.DataValue{Type: "integer", IntVal: time.Now().UTC().Unix()}
			return mms.AccessResult{OK: true, Value: &v}, nil
		case VarDSConditionsDetect:
			v := EncodeDSConditionsDV(0)
			return mms.AccessResult{OK: true, Value: &v}, nil
		case VarEventCodeDetected:
			v := mms.DataValue{Type: "integer", IntVal: 0}
			return mms.AccessResult{OK: true, Value: &v}, nil
		case VarTransferReportACK, VarTransferReportNACK:
			v := mms.DataValue{
				Type: "structure",
				Children: []mms.DataValue{
					EncodeTASE2ObjectName(mms.ObjectName{Scope: "domain", DomainID: on.DomainID, ItemID: "DSTransferSet1"}, compat.TwoFieldDataSetName),
					{Type: "integer", IntVal: time.Now().UTC().Unix()},
				},
			}
			return mms.AccessResult{OK: true, Value: &v}, nil
		}
		if strings.HasPrefix(on.ItemID, "DSTransferSet") {
			if idx := s.findSlotLocked(on.DomainID, on.ItemID); idx >= 0 {
				v := EncodeDSTransferSetDV(s.transferSets[idx].Params, compat.TwoFieldDataSetName)
				return mms.AccessResult{OK: true, Value: &v}, nil
			}
			return mms.AccessResult{OK: false, ErrorCode: mms.DAEObjectNonExistent, ErrorName: mms.DataAccessErrorName(mms.DAEObjectNonExistent)}, nil
		}
	}

	// Regular indication points (all 20 Data_* types)
	if idx := s.findPointLocked(on); idx >= 0 {
		if !blt.CanReadPoint(on) {
			return mms.AccessResult{OK: false, ErrorCode: mms.DAEObjectAccessDenied, ErrorName: mms.DataAccessErrorName(mms.DAEObjectAccessDenied)}, nil
		}
		v := EncodePointToMMS(s.points[idx].PointType, s.points[idx].Value, cfg.ForceBadQuality)
		return mms.AccessResult{OK: true, Value: &v}, nil
	}

	// Block 5 Device / SBO Select / Get Tag
	if idx, kind := s.findDeviceLocked(on); idx >= 0 {
		dev := &s.devices[idx]
		if !blt.CanControlDevice(dev.ObjectName()) {
			return mms.AccessResult{OK: false, ErrorCode: mms.DAEObjectAccessDenied, ErrorName: mms.DataAccessErrorName(mms.DAEObjectAccessDenied)}, nil
		}
		switch kind {
		case "sbo":
			if !dev.SBOEnabled {
				return mms.AccessResult{OK: false, ErrorCode: mms.DAEObjectAccessUnsupported, ErrorName: mms.DataAccessErrorName(mms.DAEObjectAccessUnsupported)}, nil
			}
			if dev.TagValue != TagNone {
				return mms.AccessResult{OK: false, ErrorCode: mms.DAEObjectAccessDenied, ErrorName: mms.DataAccessErrorName(mms.DAEObjectAccessDenied)}, nil
			}
			nowMs := time.Now().UnixMilli()
			timeoutMs := int64(cfg.SBOTimeoutSec) * 1000
			if dev.SelectedBy != "" && dev.SelectedBy != connID && nowMs-dev.SelectedAt < timeoutMs {
				return mms.AccessResult{OK: false, ErrorCode: mms.DAETemporarilyUnavailable, ErrorName: mms.DataAccessErrorName(mms.DAETemporarilyUnavailable)}, nil
			}
			s.nextCheckBack++
			if s.nextCheckBack <= 0 {
				s.nextCheckBack = 101
			}
			dev.CheckBackID = s.nextCheckBack
			dev.SelectedBy = connID
			dev.SelectedAt = nowMs
			if cfg.SBOForceExpire {
				dev.SelectedAt = nowMs - timeoutMs - 1000
			}
			v := mms.DataValue{Type: "integer", IntVal: int64(dev.CheckBackID)}
			return mms.AccessResult{OK: true, Value: &v}, nil

		case "tag":
			v, _ := EncodeTagValueDV(TagState{Tag: dev.TagValue, Armed: dev.TagArmed, Reason: dev.TagReason})
			return mms.AccessResult{OK: true, Value: &v}, nil

		case "main":
			if dev.DeviceType == DevTypeSetpointReal {
				v := mms.DataValue{Type: "float32", FloatVal: dev.LastValue}
				return mms.AccessResult{OK: true, Value: &v}, nil
			}
			v := mms.DataValue{Type: "integer", IntVal: int64(dev.LastValue)}
			return mms.AccessResult{OK: true, Value: &v}, nil
		}
	}

	return mms.AccessResult{OK: false, ErrorCode: mms.DAEObjectNonExistent, ErrorName: mms.DataAccessErrorName(mms.DAEObjectNonExistent)}, nil
}

// ReadDataSet reads all members of a Domain-scoped DataSet (respecting BLT).
func (s *ICCPStore) ReadDataSet(connID string, blt *BilateralTable, listName mms.ObjectName, cfg ServerConfig) ([]mms.AccessResult, bool, int64) {
	s.mu.RLock()
	if listName.Scope != "domain" || !blt.CanSeeDomain(listName.DomainID) {
		s.mu.RUnlock()
		return nil, false, mms.DAEObjectAccessDenied
	}
	idx := s.findDataSetLocked(listName)
	if idx < 0 {
		s.mu.RUnlock()
		return nil, false, mms.DAEObjectNonExistent
	}
	members := append([]mms.ObjectName(nil), s.datasets[idx].Members...)
	s.mu.RUnlock()

	results := make([]mms.AccessResult, len(members))
	for i, m := range members {
		r, _ := s.ReadVariable(connID, blt, m, cfg)
		results[i] = r
	}
	return results, true, -1
}

// WriteVariable handles Write to points, DSTransferSet (Block 2), IM_Transfer_Set (Block 4), and Device/Tag (Block 5).
func (s *ICCPStore) WriteVariable(connID string, blt *BilateralTable, on mms.ObjectName, dv mms.DataValue, cfg ServerConfig) (mms.WriteResult, *EventNotificationMsg, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	compat := cfg.compat()
	mkErr := func(code int64) mms.WriteResult {
		return mms.WriteResult{OK: false, ErrorCode: code, ErrorName: mms.DataAccessErrorName(code)}
	}

	// Block 4 AA-specific IM_Transfer_Set
	if on.Scope == "aa" && on.ItemID == VarIMTransferSet {
		if blt == nil || !blt.IMAllowed {
			return mkErr(mms.DAEObjectAccessDenied), nil, false
		}
		if dv.Type != "boolean" {
			return mkErr(mms.DAETypeInconsistent), nil, false
		}
		s.imEnabledByConn[connID] = dv.BoolVal
		return mms.WriteResult{OK: true}, nil, true
	}

	// Block 2 DSTransferSet 13-field Write (Start / Stop)
	if on.Scope == "domain" && strings.HasPrefix(on.ItemID, "DSTransferSet") {
		if !blt.CanSeeDomain(on.DomainID) {
			return mkErr(mms.DAEObjectAccessDenied), nil, false
		}
		idx := s.findSlotLocked(on.DomainID, on.ItemID)
		if idx < 0 {
			return mkErr(mms.DAEObjectNonExistent), nil, false
		}
		params, _, err := DecodeDSTransferSetDV(dv, compat.TwoFieldDataSetName)
		if err != nil {
			return mkErr(mms.DAETypeInconsistent), nil, false
		}
		if params.BlockData {
			// Block 3 compression is out of scope for v1.
			return mkErr(mms.DAEObjectAccessUnsupported), nil, false
		}
		slot := &s.transferSets[idx]
		if params.Status && slot.Active && !cfg.DuplicateStartAllow {
			return mkErr(mms.DAETemporarilyUnavailable), nil, false
		}
		if params.Status && s.findDataSetLocked(params.DataSetName) < 0 {
			return mkErr(mms.DAEObjectNonExistent), nil, false
		}
		slot.Params = params
		slot.OwnerConnID = connID
		key := on.DomainID + "/" + on.ItemID
		now := time.Now()
		if params.Status {
			slot.Active = true
			rt := &dstsRuntime{
				domain:        on.DomainID,
				name:          on.ItemID,
				connID:        connID,
				params:        params,
				dirtyKeys:     make(map[string]bool),
				lastEventCode: params.EventCodeRequested,
			}
			if params.DSConditionsRequested&DSCondIntervalTimeout != 0 && params.Interval > 0 {
				rt.nextIntervalDue = now.Add(time.Duration(params.Interval) * time.Second)
			}
			if params.DSConditionsRequested&DSCondIntegrityTimeout != 0 && params.IntegrityCheck > 0 {
				rt.nextIntegrityDue = now.Add(time.Duration(params.IntegrityCheck) * time.Second)
			}
			s.sched[key] = rt
		} else {
			wasActive := slot.Active
			slot.Active = false
			if wasActive && cfg.PostStopReportCount > 0 {
				if rt, ok := s.sched[key]; ok {
					rt.params.Status = false
					rt.postStopLeft = cfg.PostStopReportCount
				}
			} else {
				delete(s.sched, key)
			}
		}
		return mms.WriteResult{OK: true}, nil, true
	}

	// Regular indication point write
	if idx := s.findPointLocked(on); idx >= 0 {
		if !s.points[idx].Writable || !blt.CanWritePoint(on) {
			return mkErr(mms.DAEObjectAccessDenied), nil, false
		}
		pv, err := DecodeMMSPoint(s.points[idx].PointType, dv, compat)
		if err != nil {
			return mkErr(mms.DAETypeInconsistent), nil, false
		}
		if pv.Timestamp <= 0 {
			pv.Timestamp = int32(time.Now().UTC().Unix())
		}
		pv.COV = s.points[idx].Value.COV + 1
		s.points[idx].Value = pv
		s.markPointDirtyLocked(on, time.Now())
		return mms.WriteResult{OK: true}, nil, true
	}

	// Block 5 Device Control (Operate / Set Tag)
	if idx, kind := s.findDeviceLocked(on); idx >= 0 {
		dev := &s.devices[idx]
		if !blt.CanControlDevice(dev.ObjectName()) {
			return mkErr(mms.DAEObjectAccessDenied), nil, false
		}
		switch kind {
		case "sbo":
			return mkErr(mms.DAEObjectAccessDenied), nil, false

		case "tag":
			ts, err := DecodeTagValueDV(dv)
			if err != nil {
				return mkErr(mms.DAEObjectValueInvalid), nil, false
			}
			dev.TagValue = ts.Tag
			dev.TagArmed = ts.Armed
			dev.TagReason = ts.Reason
			return mms.WriteResult{OK: true}, nil, true

		case "main":
			makeEv := func(suffix string) *EventNotificationMsg {
				return &EventNotificationMsg{
					Enrollment:      dev.ObjectName(),
					Condition:       mms.ObjectName{Scope: "vmd", ItemID: dev.Name + suffix},
					Severity:        0,
					CurrentState:    2,
					HasCurrentState: true,
				}
			}
			// Check Tag inhibit
			if dev.TagValue == TagOpenAndCloseInhibit {
				return mkErr(mms.DAEObjectAccessDenied), makeEv("_fail"), false
			}
			var val float64
			switch dev.DeviceType {
			case DevTypeSetpointReal:
				if dv.Type != "float32" && dv.Type != "float64" {
					return mkErr(mms.DAETypeInconsistent), makeEv("_fail"), false
				}
				val = dv.FloatVal
			default:
				if dv.Type != "integer" {
					return mkErr(mms.DAETypeInconsistent), makeEv("_fail"), false
				}
				val = float64(dv.IntVal)
			}
			if dev.TagValue == TagCloseOnlyInhibit && val > 0 {
				return mkErr(mms.DAEObjectAccessDenied), makeEv("_fail"), false
			}
			// Check SBO Select state (consume-on-operate)
			if dev.SBOEnabled {
				nowMs := time.Now().UnixMilli()
				timeoutMs := int64(cfg.SBOTimeoutSec) * 1000
				if dev.SelectedBy == "" || dev.SelectedBy != connID {
					return mkErr(mms.DAEObjectAccessDenied), makeEv("_fail"), false
				}
				if nowMs-dev.SelectedAt > timeoutMs {
					dev.SelectedBy = ""
					dev.SelectedAt = 0
					return mkErr(mms.DAETemporarilyUnavailable), makeEv("_time"), false
				}
				dev.SelectedBy = ""
				dev.SelectedAt = 0
			}
			dev.LastValue = val
			dev.LastOperateAt = time.Now().Format("15:04:05.000")
			return mms.WriteResult{OK: true}, makeEv("_success"), true
		}
	}

	return mkErr(mms.DAEObjectNonExistent), nil, false
}

// --- DataSet lifecycle (Block 1 rules) ---

func (s *ICCPStore) DefineDataSet(blt *BilateralTable, listName mms.ObjectName, members []mms.ObjectName) (uint32, int64, string) {
	if listName.Scope != "domain" || listName.DomainID == "" {
		return mms.ErrClassDefinition, 5, "TASE.2 DataSet must be domain-specific"
	}
	if !blt.CanManageDataSet(listName.DomainID) {
		return mms.ErrClassAccess, mms.DAEObjectAccessDenied, "BLT denies dataset creation"
	}
	for _, m := range members {
		if IsSpecialReportMember(m.ItemID) && m.Scope != "domain" {
			return mms.ErrClassDefinition, 5, "special report member must be domain-specific"
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.findDataSetLocked(listName) >= 0 {
		// Standard IEC deviation: do not overwrite existing DataSet!
		return mms.ErrClassDefinition, 5, "object-exists"
	}
	s.datasets = append(s.datasets, DataSetEntry{
		Domain:    listName.DomainID,
		Name:      listName.ItemID,
		Deletable: true,
		Members:   append([]mms.ObjectName(nil), members...),
	})
	return 0, -1, ""
}

func (s *ICCPStore) GetDataSet(blt *BilateralTable, listName mms.ObjectName) (DataSetEntry, int64) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if listName.Scope != "domain" || !blt.CanSeeDomain(listName.DomainID) {
		return DataSetEntry{}, mms.DAEObjectAccessDenied
	}
	idx := s.findDataSetLocked(listName)
	if idx < 0 {
		return DataSetEntry{}, mms.DAEObjectNonExistent
	}
	ds := s.datasets[idx]
	ds.Members = append([]mms.ObjectName(nil), ds.Members...)
	return ds, -1
}

func (s *ICCPStore) DeleteDataSets(blt *BilateralTable, names []mms.ObjectName) (matched, deleted uint64, errCode int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, n := range names {
		if n.Scope != "domain" || !blt.CanManageDataSet(n.DomainID) {
			return matched, deleted, mms.DAEObjectAccessDenied
		}
		idx := s.findDataSetLocked(n)
		if idx < 0 {
			continue
		}
		matched++
		if !s.datasets[idx].Deletable {
			continue
		}
		// Reject delete if referenced by an active DSTransferSet
		inUse := false
		for _, rt := range s.sched {
			if rt.params.Status && rt.params.DataSetName.Equal(n) {
				inUse = true
				break
			}
		}
		if inUse {
			continue
		}
		s.datasets = append(s.datasets[:idx], s.datasets[idx+1:]...)
		deleted++
	}
	return matched, deleted, -1
}

// --- Connection cleanup & DSTS Scheduler ---

func (s *ICCPStore) ReleaseConn(connID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.imEnabledByConn, connID)
	for k, rt := range s.sched {
		if rt.connID == connID {
			delete(s.sched, k)
		}
	}
	for i := range s.transferSets {
		if s.transferSets[i].OwnerConnID == connID {
			s.transferSets[i].OwnerConnID = ""
			s.transferSets[i].Active = false
			s.transferSets[i].Params.Status = false
		}
	}
	for i := range s.devices {
		if s.devices[i].SelectedBy == connID {
			s.devices[i].SelectedBy = ""
			s.devices[i].SelectedAt = 0
		}
	}
}

func (s *ICCPStore) IsIMEnabled(connID string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.imEnabledByConn[connID]
}

func (s *ICCPStore) markPointDirtyLocked(on mms.ObjectName, now time.Time) {
	key := objKey(on)
	for _, rt := range s.sched {
		if !rt.params.Status || rt.params.DSConditionsRequested&DSCondObjectChange == 0 {
			continue
		}
		dsIdx := s.findDataSetLocked(rt.params.DataSetName)
		if dsIdx < 0 {
			continue
		}
		memberFound := false
		for _, m := range s.datasets[dsIdx].Members {
			if m.Equal(on) {
				memberFound = true
				break
			}
		}
		if !memberFound {
			continue
		}
		rt.dirtyKeys[key] = true
		if !rt.rbePending {
			rt.rbePending = true
			if rt.params.BufferTime > 0 {
				rt.rbeDue = now.Add(time.Duration(rt.params.BufferTime) * time.Second)
			} else {
				rt.rbeDue = now
			}
		}
	}
}

// TickScheduler returns all DSTS reports due at now (drift-free schedule advancement).
func (s *ICCPStore) TickScheduler(now time.Time) []DueReport {
	s.mu.Lock()
	defer s.mu.Unlock()
	var due []DueReport
	for k, rt := range s.sched {
		// Emit post-stop in-flight reports for testing client tolerance.
		if !rt.params.Status {
			if rt.postStopLeft > 0 {
				rt.postStopLeft--
				due = append(due, DueReport{
					Domain:         rt.domain,
					TSName:         rt.name,
					ConnID:         rt.connID,
					DataSetName:    rt.params.DataSetName,
					ConditionsMask: DSCondIntervalTimeout,
					EventCode:      rt.lastEventCode,
					PostStop:       true,
				})
				if rt.postStopLeft <= 0 {
					delete(s.sched, k)
				}
			} else {
				delete(s.sched, k)
			}
			continue
		}

		var cond byte
		if rt.params.DSConditionsRequested&DSCondIntervalTimeout != 0 && rt.params.Interval > 0 && !now.Before(rt.nextIntervalDue) {
			cond |= DSCondIntervalTimeout
			iv := time.Duration(rt.params.Interval) * time.Second
			for !rt.nextIntervalDue.After(now) {
				rt.nextIntervalDue = rt.nextIntervalDue.Add(iv)
			}
		}
		if rt.params.DSConditionsRequested&DSCondIntegrityTimeout != 0 && rt.params.IntegrityCheck > 0 && !now.Before(rt.nextIntegrityDue) {
			cond |= DSCondIntegrityTimeout
			iv := time.Duration(rt.params.IntegrityCheck) * time.Second
			for !rt.nextIntegrityDue.After(now) {
				rt.nextIntegrityDue = rt.nextIntegrityDue.Add(iv)
			}
		}
		var dirtyCopy map[string]bool
		if rt.rbePending && !now.Before(rt.rbeDue) {
			cond |= DSCondObjectChange
			rt.rbePending = false
			dirtyCopy = rt.dirtyKeys
			rt.dirtyKeys = make(map[string]bool)
		}
		if cond == 0 {
			continue
		}
		rbeOnly := rt.params.RBE && (cond == DSCondObjectChange) && len(dirtyCopy) > 0
		due = append(due, DueReport{
			Domain:         rt.domain,
			TSName:         rt.name,
			ConnID:         rt.connID,
			DataSetName:    rt.params.DataSetName,
			ConditionsMask: cond,
			EventCode:      rt.lastEventCode,
			RBEOnly:        rbeOnly,
			DirtyKeys:      dirtyCopy,
		})
	}
	return due
}

// BuildReportPDU encodes a Block 2 InformationReport filling special report members + point values.
func (s *ICCPStore) BuildReportPDU(dr DueReport, cfg ServerConfig) ([]byte, string, error) {
	s.mu.Lock()
	dsIdx := s.findDataSetLocked(dr.DataSetName)
	if dsIdx < 0 {
		s.mu.Unlock()
		return nil, "", errors.New(core.Tr("数据集不存在", "DataSet not found"))
	}
	members := append([]mms.ObjectName(nil), s.datasets[dsIdx].Members...)
	var outVars []mms.ObjectName
	var results []mms.AccessResult
	nowSec := time.Now().UTC().Unix()
	compat := cfg.compat()

	for _, m := range members {
		isSpecial := IsSpecialReportMember(m.ItemID)
		if dr.RBEOnly && !isSpecial && !dr.DirtyKeys[objKey(m)] {
			continue
		}
		var r mms.AccessResult
		switch m.ItemID {
		case VarTransferSetName:
			v := EncodeTASE2ObjectName(mms.ObjectName{Scope: "domain", DomainID: dr.Domain, ItemID: dr.TSName}, compat.TwoFieldDataSetName)
			r = mms.AccessResult{OK: true, Value: &v}
		case VarTransferSetTime:
			v := mms.DataValue{Type: "integer", IntVal: nowSec}
			r = mms.AccessResult{OK: true, Value: &v}
		case VarDSConditionsDetect:
			v := EncodeDSConditionsDV(dr.ConditionsMask)
			r = mms.AccessResult{OK: true, Value: &v}
		case VarEventCodeDetected:
			v := mms.DataValue{Type: "integer", IntVal: int64(dr.EventCode)}
			r = mms.AccessResult{OK: true, Value: &v}
		default:
			if idx := s.findPointLocked(m); idx >= 0 {
				v := EncodePointToMMS(s.points[idx].PointType, s.points[idx].Value, cfg.ForceBadQuality)
				r = mms.AccessResult{OK: true, Value: &v}
			} else {
				r = mms.AccessResult{OK: false, ErrorCode: mms.DAEObjectNonExistent}
			}
		}
		outVars = append(outVars, m)
		results = append(results, r)
	}
	if slotIdx := s.findSlotLocked(dr.Domain, dr.TSName); slotIdx >= 0 {
		s.transferSets[slotIdx].SentCount++
		s.transferSets[slotIdx].LastSentAt = time.Now().Format("15:04:05")
	}
	s.mu.Unlock()

	var spec mms.VariableAccessSpec
	if dr.RBEOnly {
		spec = mms.VariableAccessSpec{Variables: outVars}
	} else {
		spec = mms.VariableAccessSpec{IsListName: true, ListName: dr.DataSetName}
	}
	pdu, err := mms.EncodeUnconfirmedInfoReport(mms.EncodeVarAccessSpec(spec), results)
	if err != nil {
		return nil, "", err
	}
	return pdu, dr.DataSetName.String(), nil
}

// ActiveTransferSetCount returns count of currently running DSTS slots.
func (s *ICCPStore) ActiveTransferSetCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cnt := 0
	for _, slot := range s.transferSets {
		if slot.Active {
			cnt++
		}
	}
	return cnt
}

// TriggerOperatorRequest forces an operator-request report for a given DSTS (or all active ones if empty).
func (s *ICCPStore) TriggerOperatorRequest(domain, tsName string) []DueReport {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var due []DueReport
	for _, rt := range s.sched {
		if !rt.params.Status {
			continue
		}
		if domain != "" && rt.domain != domain {
			continue
		}
		if tsName != "" && rt.name != tsName {
			continue
		}
		due = append(due, DueReport{
			Domain:         rt.domain,
			TSName:         rt.name,
			ConnID:         rt.connID,
			DataSetName:    rt.params.DataSetName,
			ConditionsMask: DSCondOperatorRequest,
			EventCode:      rt.lastEventCode,
		})
	}
	return due
}

// ApplySimTick updates a point value from a core.SimRule and triggers RBE marking.
func (s *ICCPStore) ApplySimTick(rule core.SimRule, tick uint64) (bool, mms.ObjectName) {
	target := strings.TrimSpace(rule.Target)
	if target == "" {
		return false, mms.ObjectName{}
	}
	var dom, item string
	if idx := strings.IndexByte(target, '/'); idx > 0 {
		dom = target[:idx]
		item = target[idx+1:]
	} else {
		item = target
	}
	on := mms.ObjectName{Scope: "vmd", ItemID: item}
	if dom != "" {
		on = mms.ObjectName{Scope: "domain", DomainID: dom, ItemID: item}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	idx := s.findPointLocked(on)
	if idx < 0 {
		return false, on
	}
	pt := &s.points[idx]
	fam := BaseFamilyOf(pt.PointType)
	now := time.Now()
	switch fam {
	case "real":
		next := core.EvalSimValue(rule, float64(pt.Value.RealVal), tick)
		pt.Value.RealVal = float32(next)
	case "discrete":
		next := core.EvalSimValue(rule, float64(pt.Value.DiscVal), tick)
		pt.Value.DiscVal = int32(next)
	case "state":
		if pt.Value.StateVal == StateClosed {
			pt.Value.StateVal = StateOpen
		} else {
			pt.Value.StateVal = StateClosed
		}
		pt.Value.Flags = makeFlagsWithState(pt.Value.StateVal, pt.Value.Flags)
	case "supp":
		if pt.Value.StateVal == StateClosed {
			pt.Value.StateVal = StateOpen
		} else {
			pt.Value.StateVal = StateClosed
		}
		ss := DecodeStateSupplementalByte(pt.Value.SuppByte)
		ss.StateValue = pt.Value.StateVal
		pt.Value.SuppByte = ss.Byte()
	}
	pt.Value.Timestamp = int32(now.UTC().Unix())
	pt.Value.TimeMs = int16(now.UTC().Nanosecond() / 1e6)
	pt.Value.COV++
	s.markPointDirtyLocked(on, now)
	return true, on
}
