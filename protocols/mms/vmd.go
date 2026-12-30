package mms

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"protosim/core"
)

// IdentifyInfo holds vendor/model/revision returned by MMS Identify service.
type IdentifyInfo struct {
	VendorName string `json:"vendorName"`
	ModelName  string `json:"modelName"`
	Revision   string `json:"revision"`
}

func DefaultIdentifyInfo() IdentifyInfo {
	return IdentifyInfo{
		VendorName: "ProtoSim",
		ModelName:  "IED-MMS-SIM-01",
		Revision:   "1.0.0",
	}
}

// VariableEntry defines a single MMS named variable (VMD-specific or Domain-specific).
type VariableEntry struct {
	Domain      string    `json:"domain"` // empty => VMD-specific
	Name        string    `json:"name"`
	Value       DataValue `json:"value"`
	Writable    bool      `json:"writable"`
	Description string    `json:"description,omitempty"`
}

func (v VariableEntry) ObjectName() ObjectName {
	if v.Domain == "" {
		return ObjectName{Scope: "vmd", ItemID: v.Name}
	}
	return ObjectName{Scope: "domain", DomainID: v.Domain, ItemID: v.Name}
}

// DataSetEntry defines an MMS NamedVariableList (IEC 61850 DataSet).
type DataSetEntry struct {
	Domain    string       `json:"domain"` // empty => VMD-specific
	Name      string       `json:"name"`
	Deletable bool         `json:"deletable"`
	Members   []ObjectName `json:"members"`
}

func (d DataSetEntry) ObjectName() ObjectName {
	if d.Domain == "" {
		return ObjectName{Scope: "vmd", ItemID: d.Name}
	}
	return ObjectName{Scope: "domain", DomainID: d.Domain, ItemID: d.Name}
}

// VMDModelSnapshot is a serializable snapshot of the Virtual Manufacturing Device.
type VMDModelSnapshot struct {
	Identify  IdentifyInfo    `json:"identify"`
	Domains   []string        `json:"domains"`
	Variables []VariableEntry `json:"variables"`
	DataSets  []DataSetEntry  `json:"datasets"`
}

// VMDStore holds the thread-safe Virtual Manufacturing Device data model.
type VMDStore struct {
	mu        sync.RWMutex
	identify  IdentifyInfo
	domains   []string
	variables []VariableEntry
	datasets  []DataSetEntry
}

func NewVMDStore() *VMDStore {
	s := &VMDStore{}
	s.LoadDemo()
	return s
}

func (s *VMDStore) LoadDemo() {
	nowStr := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	s.mu.Lock()
	defer s.mu.Unlock()
	s.identify = DefaultIdentifyInfo()
	s.domains = []string{"IED1_LD0", "IED1_MEAS"}
	s.variables = []VariableEntry{
		{Domain: "", Name: "VMD_Mode", Value: DataValue{Type: "visible-string", StrVal: "ONLINE"}, Writable: true, Description: "VMD运行模式"},
		{Domain: "IED1_LD0", Name: "LLN0$ST$Mod$stVal", Value: DataValue{Type: "integer", IntVal: 1}, Writable: true, Description: "逻辑设备模式 (1=On)"},
		{Domain: "IED1_LD0", Name: "LLN0$ST$Health$stVal", Value: DataValue{Type: "integer", IntVal: 1}, Writable: false, Description: "健康状态 (1=Ok)"},
		{Domain: "IED1_LD0", Name: "LLN0$ST$Loc$stVal", Value: DataValue{Type: "boolean", BoolVal: false}, Writable: true, Description: "就地/远方标志"},
		{Domain: "IED1_LD0", Name: "LLN0$EX$NamPlt$vendor", Value: DataValue{Type: "visible-string", StrVal: "ProtoSim"}, Writable: false, Description: "厂商名"},
		{Domain: "IED1_LD0", Name: "XCBR1$ST$Pos$stVal", Value: DataValue{Type: "bit-string", StrVal: "10"}, Writable: true, Description: "断路器双点位置 (01=分,10=合)"},
		{Domain: "IED1_LD0", Name: "XCBR1$ST$Pos$q", Value: DataValue{Type: "bit-string", StrVal: "0000000000000"}, Writable: false, Description: "断路器位置品质位"},
		{Domain: "IED1_LD0", Name: "XCBR1$ST$Pos$t", Value: DataValue{Type: "utc-time", StrVal: nowStr}, Writable: false, Description: "断路器变位时间"},
		{Domain: "IED1_LD0", Name: "CSWI1$CO$Pos$ctlVal", Value: DataValue{Type: "boolean", BoolVal: true}, Writable: true, Description: "遥控分合命令"},
		{Domain: "IED1_MEAS", Name: "MMXU1$MX$TotW$mag$f", Value: DataValue{Type: "float32", FloatVal: 125.6}, Writable: false, Description: "总有功功率 (MW)"},
		{Domain: "IED1_MEAS", Name: "MMXU1$MX$TotVAr$mag$f", Value: DataValue{Type: "float32", FloatVal: 32.4}, Writable: false, Description: "总无功功率 (MVar)"},
		{Domain: "IED1_MEAS", Name: "MMXU1$MX$Hz$mag$f", Value: DataValue{Type: "float32", FloatVal: 50.02}, Writable: false, Description: "电网频率 (Hz)"},
		{Domain: "IED1_MEAS", Name: "MMXU1$MX$PhV$phsA$cVal$mag$f", Value: DataValue{Type: "float32", FloatVal: 220.4}, Writable: false, Description: "A相电压 (kV)"},
		{Domain: "IED1_MEAS", Name: "MMXU1$MX$A$phsA$cVal$mag$f", Value: DataValue{Type: "float32", FloatVal: 328.5}, Writable: false, Description: "A相电流 (A)"},
		{Domain: "IED1_MEAS", Name: "MMXU1$CF$desc", Value: DataValue{Type: "mms-string", StrVal: "1号主变测控单元"}, Writable: true, Description: "UTF-8 描述信息"},
	}
	s.datasets = []DataSetEntry{
		{
			Domain:    "IED1_LD0",
			Name:      "LLN0$dsStatus",
			Deletable: false,
			Members: []ObjectName{
				{Scope: "domain", DomainID: "IED1_LD0", ItemID: "LLN0$ST$Mod$stVal"},
				{Scope: "domain", DomainID: "IED1_LD0", ItemID: "XCBR1$ST$Pos$stVal"},
				{Scope: "domain", DomainID: "IED1_LD0", ItemID: "XCBR1$ST$Pos$q"},
				{Scope: "domain", DomainID: "IED1_LD0", ItemID: "XCBR1$ST$Pos$t"},
			},
		},
		{
			Domain:    "IED1_MEAS",
			Name:      "LLN0$dsMeas",
			Deletable: false,
			Members: []ObjectName{
				{Scope: "domain", DomainID: "IED1_MEAS", ItemID: "MMXU1$MX$TotW$mag$f"},
				{Scope: "domain", DomainID: "IED1_MEAS", ItemID: "MMXU1$MX$TotVAr$mag$f"},
				{Scope: "domain", DomainID: "IED1_MEAS", ItemID: "MMXU1$MX$Hz$mag$f"},
				{Scope: "domain", DomainID: "IED1_MEAS", ItemID: "MMXU1$MX$PhV$phsA$cVal$mag$f"},
			},
		},
	}
}

func (s *VMDStore) Snapshot() VMDModelSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	domains := append([]string(nil), s.domains...)
	vars := make([]VariableEntry, len(s.variables))
	copy(vars, s.variables)
	ds := make([]DataSetEntry, len(s.datasets))
	for i, d := range s.datasets {
		ds[i] = DataSetEntry{
			Domain:    d.Domain,
			Name:      d.Name,
			Deletable: d.Deletable,
			Members:   append([]ObjectName(nil), d.Members...),
		}
	}
	return VMDModelSnapshot{
		Identify:  s.identify,
		Domains:   domains,
		Variables: vars,
		DataSets:  ds,
	}
}

func (s *VMDStore) ApplySnapshot(snap VMDModelSnapshot) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if snap.Identify.VendorName != "" || snap.Identify.ModelName != "" {
		s.identify = snap.Identify
	}
	s.domains = append([]string(nil), snap.Domains...)
	s.variables = make([]VariableEntry, len(snap.Variables))
	copy(s.variables, snap.Variables)
	s.datasets = make([]DataSetEntry, len(snap.DataSets))
	for i, d := range snap.DataSets {
		s.datasets[i] = DataSetEntry{
			Domain:    d.Domain,
			Name:      d.Name,
			Deletable: d.Deletable,
			Members:   append([]ObjectName(nil), d.Members...),
		}
	}
}

func (s *VMDStore) Identify() IdentifyInfo {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.identify
}

func (s *VMDStore) SetIdentify(info IdentifyInfo) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.identify = info
}

func (s *VMDStore) AddDomain(name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return errors.New(core.Tr("Domain 名称不能为空", "Domain name cannot be empty"))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range s.domains {
		if d == name {
			return fmt.Errorf(core.Tr("Domain %q 已存在", "Domain %q already exists"), name)
		}
	}
	s.domains = append(s.domains, name)
	return nil
}

func (s *VMDStore) DeleteDomain(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	found := false
	next := make([]string, 0, len(s.domains))
	for _, d := range s.domains {
		if d == name {
			found = true
			continue
		}
		next = append(next, d)
	}
	if !found {
		return fmt.Errorf(core.Tr("Domain %q 不存在", "Domain %q not found"), name)
	}
	s.domains = next
	// Remove variables and datasets belonging to this domain.
	vars := make([]VariableEntry, 0, len(s.variables))
	for _, v := range s.variables {
		if v.Domain != name {
			vars = append(vars, v)
		}
	}
	s.variables = vars
	ds := make([]DataSetEntry, 0, len(s.datasets))
	for _, d := range s.datasets {
		if d.Domain != name {
			ds = append(ds, d)
		}
	}
	s.datasets = ds
	return nil
}

func (s *VMDStore) UpsertVariable(entry VariableEntry) error {
	entry.Domain = strings.TrimSpace(entry.Domain)
	entry.Name = strings.TrimSpace(entry.Name)
	if entry.Name == "" {
		return errors.New(core.Tr("变量名不能为空", "Variable name cannot be empty"))
	}
	if _, err := EncodeData(entry.Value); err != nil {
		return fmt.Errorf(core.Tr("变量值编码校验失败: %w", "Variable value encoding check failed: %w"), err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if entry.Domain != "" && !containsStr(s.domains, entry.Domain) {
		s.domains = append(s.domains, entry.Domain)
	}
	for i := range s.variables {
		if s.variables[i].Domain == entry.Domain && s.variables[i].Name == entry.Name {
			s.variables[i] = entry
			return nil
		}
	}
	s.variables = append(s.variables, entry)
	return nil
}

func (s *VMDStore) DeleteVariable(domain, name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.variables {
		if s.variables[i].Domain == domain && s.variables[i].Name == name {
			s.variables = append(s.variables[:i], s.variables[i+1:]...)
			return true
		}
	}
	return false
}

func (s *VMDStore) SetVariableValueDirect(domain, name string, val DataValue) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.variables {
		if s.variables[i].Domain == domain && s.variables[i].Name == name {
			s.variables[i].Value = val
			return true
		}
	}
	return false
}

func (s *VMDStore) GetVariableDirect(domain, name string) (VariableEntry, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, v := range s.variables {
		if v.Domain == domain && v.Name == name {
			return v, true
		}
	}
	return VariableEntry{}, false
}

// --- MMS Service Methods ---

func (s *VMDStore) GetNameList(objClass int64, domainID, continueAfter string, maxItems int) (names []string, moreFollows bool) {
	if maxItems <= 0 {
		maxItems = 100
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	var all []string
	switch objClass {
	case ObjClassDomain:
		all = append(all, s.domains...)
	case ObjClassNamedVariable:
		for _, v := range s.variables {
			if v.Domain == domainID {
				all = append(all, v.Name)
			}
		}
	case ObjClassNamedVariableList:
		for _, d := range s.datasets {
			if d.Domain == domainID {
				all = append(all, d.Name)
			}
		}
	default:
		return []string{}, false
	}

	sort.Strings(all)
	start := 0
	if continueAfter != "" {
		start = len(all)
		for i, n := range all {
			if n > continueAfter {
				start = i
				break
			}
		}
	}
	if start >= len(all) {
		return []string{}, false
	}
	end := start + maxItems
	if end < len(all) {
		return all[start:end], true
	}
	return all[start:], false
}

func (s *VMDStore) findVarLocked(on ObjectName) int {
	dom := on.DomainID
	if on.Scope == "vmd" || on.Scope == "aa" {
		dom = ""
	}
	for i := range s.variables {
		if s.variables[i].Domain == dom && s.variables[i].Name == on.ItemID {
			return i
		}
	}
	return -1
}

func (s *VMDStore) findDataSetLocked(on ObjectName) int {
	dom := on.DomainID
	if on.Scope == "vmd" || on.Scope == "aa" {
		dom = ""
	}
	for i := range s.datasets {
		if s.datasets[i].Domain == dom && s.datasets[i].Name == on.ItemID {
			return i
		}
	}
	return -1
}

func (s *VMDStore) ReadSpec(spec VariableAccessSpec) ([]AccessResult, VariableAccessSpec, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	targets := spec.Variables
	if spec.IsListName {
		idx := s.findDataSetLocked(spec.ListName)
		if idx < 0 {
			return []AccessResult{{OK: false, ErrorCode: DAEObjectNonExistent, ErrorName: DataAccessErrorName(DAEObjectNonExistent)}}, spec, false
		}
		targets = s.datasets[idx].Members
	}

	results := make([]AccessResult, len(targets))
	for i, on := range targets {
		idx := s.findVarLocked(on)
		if idx < 0 {
			results[i] = AccessResult{OK: false, ErrorCode: DAEObjectNonExistent, ErrorName: DataAccessErrorName(DAEObjectNonExistent)}
			continue
		}
		dv := s.variables[idx].Value
		results[i] = AccessResult{OK: true, Value: &dv}
	}
	resolved := VariableAccessSpec{Variables: targets}
	if spec.IsListName {
		resolved = spec
	}
	return results, resolved, true
}

func (s *VMDStore) WriteSpec(spec VariableAccessSpec, values []DataValue) ([]WriteResult, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	targets := spec.Variables
	if spec.IsListName {
		idx := s.findDataSetLocked(spec.ListName)
		if idx < 0 {
			return []WriteResult{{OK: false, ErrorCode: DAEObjectNonExistent, ErrorName: DataAccessErrorName(DAEObjectNonExistent)}}, false
		}
		targets = s.datasets[idx].Members
	}

	out := make([]WriteResult, len(targets))
	changed := false
	for i, on := range targets {
		if i >= len(values) {
			out[i] = WriteResult{OK: false, ErrorCode: DAEObjectValueInvalid, ErrorName: DataAccessErrorName(DAEObjectValueInvalid)}
			continue
		}
		idx := s.findVarLocked(on)
		if idx < 0 {
			out[i] = WriteResult{OK: false, ErrorCode: DAEObjectNonExistent, ErrorName: DataAccessErrorName(DAEObjectNonExistent)}
			continue
		}
		if !s.variables[idx].Writable {
			out[i] = WriteResult{OK: false, ErrorCode: DAEObjectAccessDenied, ErrorName: DataAccessErrorName(DAEObjectAccessDenied)}
			continue
		}
		curType := s.variables[idx].Value.Type
		if values[i].Type != curType {
			out[i] = WriteResult{OK: false, ErrorCode: DAETypeInconsistent, ErrorName: DataAccessErrorName(DAETypeInconsistent)}
			continue
		}
		s.variables[idx].Value = values[i]
		out[i] = WriteResult{OK: true}
		changed = true
	}
	return out, changed
}

func (s *VMDStore) GetVarAttrs(on ObjectName) (VariableEntry, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	idx := s.findVarLocked(on)
	if idx < 0 {
		return VariableEntry{}, false
	}
	return s.variables[idx], true
}

func (s *VMDStore) DefineDataSet(entry DataSetEntry) error {
	entry.Domain = strings.TrimSpace(entry.Domain)
	entry.Name = strings.TrimSpace(entry.Name)
	if entry.Name == "" {
		return errors.New(core.Tr("数据集名称不能为空", "DataSet name cannot be empty"))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if entry.Domain != "" && !containsStr(s.domains, entry.Domain) {
		return fmt.Errorf(core.Tr("Domain %q 不存在", "Domain %q not found"), entry.Domain)
	}
	on := entry.ObjectName()
	if idx := s.findDataSetLocked(on); idx >= 0 {
		return fmt.Errorf(core.Tr("数据集 %s 已存在", "DataSet %s already exists"), on.String())
	}
	s.datasets = append(s.datasets, entry)
	return nil
}

func (s *VMDStore) SaveDataSetDirect(entry DataSetEntry) error {
	entry.Domain = strings.TrimSpace(entry.Domain)
	entry.Name = strings.TrimSpace(entry.Name)
	if entry.Name == "" {
		return errors.New(core.Tr("数据集名称不能为空", "DataSet name cannot be empty"))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if entry.Domain != "" && !containsStr(s.domains, entry.Domain) {
		s.domains = append(s.domains, entry.Domain)
	}
	on := entry.ObjectName()
	if idx := s.findDataSetLocked(on); idx >= 0 {
		s.datasets[idx] = entry
		return nil
	}
	s.datasets = append(s.datasets, entry)
	return nil
}

func (s *VMDStore) GetDataSet(on ObjectName) (DataSetEntry, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	idx := s.findDataSetLocked(on)
	if idx < 0 {
		return DataSetEntry{}, false
	}
	d := s.datasets[idx]
	return DataSetEntry{
		Domain:    d.Domain,
		Name:      d.Name,
		Deletable: d.Deletable,
		Members:   append([]ObjectName(nil), d.Members...),
	}, true
}

func (s *VMDStore) DeleteDataSets(names []ObjectName) (matched, deleted uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, on := range names {
		idx := s.findDataSetLocked(on)
		if idx < 0 {
			continue
		}
		matched++
		if s.datasets[idx].Deletable {
			s.datasets = append(s.datasets[:idx], s.datasets[idx+1:]...)
			deleted++
		}
	}
	return matched, deleted
}

func (s *VMDStore) DeleteDataSetDirect(domain, name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, d := range s.datasets {
		if d.Domain == domain && d.Name == name {
			s.datasets = append(s.datasets[:i], s.datasets[i+1:]...)
			return true
		}
	}
	return false
}

func containsStr(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}
