package ldap

import (
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"protosim/core"
)

const (
	pwPrefixSSHA256 = "{SSHA256}"
	pwPrefixSHA     = "{SHA}"
)

// HashPassword produces a salted SHA-256 hash string if raw is not already hashed.
func HashPassword(raw string) string {
	if raw == "" || strings.HasPrefix(raw, pwPrefixSSHA256) || strings.HasPrefix(raw, pwPrefixSHA) {
		return raw
	}
	var salt [8]byte
	_, _ = rand.Read(salt[:])
	h := sha256.New()
	h.Write(salt[:])
	h.Write([]byte(raw))
	return pwPrefixSSHA256 + hex.EncodeToString(salt[:]) + "$" + hex.EncodeToString(h.Sum(nil))
}

// VerifyPassword checks presented plaintext against stored {SSHA256}, {SHA}, or plaintext value.
func VerifyPassword(stored, presented string) bool {
	if stored == "" || presented == "" {
		return false
	}
	if strings.HasPrefix(stored, pwPrefixSSHA256) {
		rest := strings.TrimPrefix(stored, pwPrefixSSHA256)
		parts := strings.SplitN(rest, "$", 2)
		if len(parts) != 2 {
			return false
		}
		salt, err := hex.DecodeString(parts[0])
		if err != nil {
			return false
		}
		want, err := hex.DecodeString(parts[1])
		if err != nil {
			return false
		}
		h := sha256.New()
		h.Write(salt)
		h.Write([]byte(presented))
		got := h.Sum(nil)
		return subtle.ConstantTimeCompare(got, want) == 1
	}
	if strings.HasPrefix(stored, pwPrefixSHA) {
		b64 := strings.TrimPrefix(stored, pwPrefixSHA)
		want, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return false
		}
		sum := sha1.Sum([]byte(presented))
		return subtle.ConstantTimeCompare(sum[:], want) == 1
	}
	return subtle.ConstantTimeCompare([]byte(stored), []byte(presented)) == 1
}

// DefaultSeedEntries builds the pre-seeded DIT under baseDN.
func DefaultSeedEntries(baseDN, adminDN, adminPwd string) []DITEntryData {
	if baseDN == "" {
		baseDN = "dc=example,dc=com"
	}
	if adminDN == "" {
		adminDN = "cn=admin," + baseDN
	}
	if adminPwd == "" {
		adminPwd = "admin123"
	}
	dcVal := "example"
	if parts, err := SplitRDNs(baseDN); err == nil && len(parts) > 0 {
		if _, v, perr := ParseRDN(parts[0]); perr == nil {
			dcVal = v
		}
	}
	peopleDN := "ou=people," + baseDN
	groupsDN := "ou=groups," + baseDN
	aliceDN := "uid=alice," + peopleDN
	bobDN := "uid=bob," + peopleDN
	return []DITEntryData{
		{
			DN: baseDN,
			Attrs: map[string][]string{
				"objectClass": {"top", "dcObject", "organization"},
				"dc":          {dcVal},
				"o":           {"Example Corp"},
				"description": {"ProtoSim 示例目录根节点"},
			},
		},
		{
			DN: peopleDN,
			Attrs: map[string][]string{
				"objectClass": {"top", "organizationalUnit"},
				"ou":          {"people"},
				"description": {"人员组织单元"},
			},
		},
		{
			DN: groupsDN,
			Attrs: map[string][]string{
				"objectClass": {"top", "organizationalUnit"},
				"ou":          {"groups"},
				"description": {"群组组织单元"},
			},
		},
		{
			DN: adminDN,
			Attrs: map[string][]string{
				"objectClass":  {"top", "person", "organizationalPerson", "inetOrgPerson"},
				"cn":           {"admin"},
				"sn":           {"Administrator"},
				"uid":          {"admin"},
				"mail":         {"admin@example.com"},
				"title":        {"Directory Admin"},
				"userPassword": {HashPassword(adminPwd)},
			},
		},
		{
			DN: aliceDN,
			Attrs: map[string][]string{
				"objectClass":    {"top", "person", "organizationalPerson", "inetOrgPerson"},
				"cn":             {"Alice Zhang"},
				"sn":             {"Zhang"},
				"givenName":      {"Alice"},
				"uid":            {"alice"},
				"mail":           {"alice@example.com"},
				"employeeNumber": {"1001"},
				"title":          {"Engineer"},
				"userPassword":   {HashPassword("alice123")},
			},
		},
		{
			DN: bobDN,
			Attrs: map[string][]string{
				"objectClass":    {"top", "person", "organizationalPerson", "inetOrgPerson"},
				"cn":             {"Bob Li"},
				"sn":             {"Li"},
				"givenName":      {"Bob"},
				"uid":            {"bob"},
				"mail":           {"bob@example.com"},
				"employeeNumber": {"1002"},
				"title":          {"Manager"},
				"userPassword":   {HashPassword("bob123")},
			},
		},
		{
			DN: "cn=developers," + groupsDN,
			Attrs: map[string][]string{
				"objectClass": {"top", "groupOfNames"},
				"cn":          {"developers"},
				"description": {"研发团队"},
				"member":      {aliceDN, bobDN},
			},
		},
	}
}

type ditEntry struct {
	dn          string
	attrs       map[string][]string // canonical attr name -> values
	operational map[string][]string // creatorsName, createTimestamp, modifiersName, modifyTimestamp
}

func (e *ditEntry) clone() *ditEntry {
	cp := &ditEntry{
		dn:          e.dn,
		attrs:       make(map[string][]string, len(e.attrs)),
		operational: make(map[string][]string, len(e.operational)),
	}
	for k, v := range e.attrs {
		cp.attrs[k] = append([]string(nil), v...)
	}
	for k, v := range e.operational {
		cp.operational[k] = append([]string(nil), v...)
	}
	return cp
}

func (e *ditEntry) findAttrKey(name string) (string, bool) {
	for k := range e.attrs {
		if strings.EqualFold(k, name) {
			return k, true
		}
	}
	return "", false
}

func (e *ditEntry) findOpKey(name string) (string, bool) {
	for k := range e.operational {
		if strings.EqualFold(k, name) {
			return k, true
		}
	}
	return "", false
}

func (e *ditEntry) valuesFor(name string) ([]string, bool) {
	if k, ok := e.findAttrKey(name); ok {
		return e.attrs[k], true
	}
	if k, ok := e.findOpKey(name); ok {
		return e.operational[k], true
	}
	return nil, false
}

var noUserModAttrs = map[string]bool{
	"creatorsname":          true,
	"createtimestamp":       true,
	"modifiersname":         true,
	"modifytimestamp":       true,
	"structuralobjectclass": true,
	"subschemasubentry":     true,
}

func ldapTimestamp() string {
	return time.Now().UTC().Format("20060102150405Z")
}

// DIT is a thread-safe in-memory LDAP Directory Information Tree.
type DIT struct {
	mu      sync.RWMutex
	baseDN  string
	entries map[string]*ditEntry // key = NormalizeDN(dn)
}

func NewDIT(baseDN string, seed []DITEntryData) *DIT {
	d := &DIT{
		baseDN:  baseDN,
		entries: make(map[string]*ditEntry),
	}
	d.Load(baseDN, seed)
	return d
}

// Load replaces the entire DIT contents.
func (d *DIT) Load(baseDN string, seed []DITEntryData) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.baseDN = baseDN
	d.entries = make(map[string]*ditEntry, len(seed))
	now := ldapTimestamp()
	for _, item := range seed {
		norm := NormalizeDN(item.DN)
		if norm == "" {
			continue
		}
		e := &ditEntry{
			dn:    strings.TrimSpace(item.DN),
			attrs: make(map[string][]string, len(item.Attrs)),
			operational: map[string][]string{
				"creatorsName":      {"cn=admin," + baseDN},
				"createTimestamp":   {now},
				"modifiersName":     {"cn=admin," + baseDN},
				"modifyTimestamp":   {now},
				"subschemaSubentry": {"cn=Subschema"},
			},
		}
		for k, vals := range item.Attrs {
			cp := make([]string, 0, len(vals))
			for _, v := range vals {
				if strings.EqualFold(k, "userPassword") {
					cp = append(cp, HashPassword(v))
				} else {
					cp = append(cp, v)
				}
			}
			e.attrs[k] = cp
		}
		d.entries[norm] = e
	}
}

// Export returns entries suitable for persisting in ldap-server.json (keeps password hashes).
func (d *DIT) Export() []DITEntryData {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make([]DITEntryData, 0, len(d.entries))
	for _, e := range d.entries {
		attrs := make(map[string][]string, len(e.attrs))
		for k, v := range e.attrs {
			attrs[k] = append([]string(nil), v...)
		}
		out = append(out, DITEntryData{DN: e.dn, Attrs: attrs})
	}
	sortEntries(out)
	return out
}

// SnapshotMasked returns entries for the Server GUI with userPassword values redacted.
func (d *DIT) SnapshotMasked() []DITEntryData {
	d.mu.RLock()
	defer d.mu.RUnlock()
	out := make([]DITEntryData, 0, len(d.entries))
	for _, e := range d.entries {
		attrs := make(map[string][]string, len(e.attrs))
		for k, v := range e.attrs {
			if strings.EqualFold(k, "userPassword") {
				masked := make([]string, len(v))
				for i := range v {
					masked[i] = "{SSHA256}******"
				}
				attrs[k] = masked
			} else {
				attrs[k] = append([]string(nil), v...)
			}
		}
		out = append(out, DITEntryData{DN: e.dn, Attrs: attrs})
	}
	sortEntries(out)
	return out
}

func sortEntries(list []DITEntryData) {
	sort.Slice(list, func(i, j int) bool {
		di := len(strings.Split(list[i].DN, ","))
		dj := len(strings.Split(list[j].DN, ","))
		if di != dj {
			return di < dj
		}
		return strings.ToLower(list[i].DN) < strings.ToLower(list[j].DN)
	})
}

// Authenticate verifies Simple Bind name/password against the DIT (and optional fallback admin credentials).
func (d *DIT) Authenticate(dn, password, fallbackAdminDN, fallbackAdminPwd string) LDAPResult {
	if err := ValidateDN(dn); err != nil {
		return LDAPResult{ResultCode: ResultInvalidDNSyntax, DiagnosticMessage: err.Error()}
	}
	norm := NormalizeDN(dn)
	d.mu.RLock()
	e, ok := d.entries[norm]
	var storedPws []string
	if ok {
		if k, has := e.findAttrKey("userPassword"); has {
			storedPws = append([]string(nil), e.attrs[k]...)
		}
	}
	d.mu.RUnlock()

	if ok {
		for _, sp := range storedPws {
			if VerifyPassword(sp, password) {
				return LDAPResult{ResultCode: ResultSuccess}
			}
		}
		// If admin entry exists with matching fallback plaintext config password? Only trust stored DIT hash.
		return LDAPResult{ResultCode: ResultInvalidCredentials, DiagnosticMessage: core.Tr("密码错误或该条目未设置 userPassword", "Invalid password or entry has no userPassword")}
	}
	if fallbackAdminDN != "" && fallbackAdminPwd != "" && NormalizeDN(fallbackAdminDN) == norm {
		if VerifyPassword(fallbackAdminPwd, password) {
			return LDAPResult{ResultCode: ResultSuccess}
		}
	}
	return LDAPResult{ResultCode: ResultInvalidCredentials, DiagnosticMessage: core.Tr("未找到绑定 DN 或凭证无效", "Bind DN not found or invalid credentials")}
}

// RootDSE builds the virtual RootDSE entry per RFC 4512 §5.1.
func (d *DIT) RootDSE(enableStartTLS bool, attrsReq []string, typesOnly bool) SearchResultEntry {
	d.mu.RLock()
	nc := d.baseDN
	d.mu.RUnlock()
	exts := []string{OIDWhoAmI}
	if enableStartTLS {
		exts = append([]string{OIDStartTLS}, exts...)
	}
	all := map[string][]string{
		"objectClass":             {"top", "OpenLDAProotDSE"},
		"namingContexts":          {nc},
		"supportedLDAPVersion":    {"3"},
		"supportedExtension":      exts,
		"supportedSASLMechanisms": {},
		"subschemaSubentry":       {"cn=Subschema"},
		"vendorName":              {"ProtoSim LDAPv3"},
		"vendorVersion":           {"1.0.0"},
	}
	order := []string{
		"objectClass", "namingContexts", "supportedLDAPVersion",
		"supportedExtension", "subschemaSubentry", "vendorName", "vendorVersion",
	}

	reqAll, reqNoAttrs, wantNames := parseAttrSelection(attrsReq)
	se := SearchResultEntry{ObjectName: ""}
	if reqNoAttrs {
		return se
	}
	for _, k := range order {
		vals := all[k]
		if len(vals) == 0 {
			continue
		}
		if reqAll || wantNames["+"] || wantNames[strings.ToLower(k)] {
			pa := PartialAttribute{Type: k}
			if !typesOnly {
				pa.Values = append([]string(nil), vals...)
			}
			se.Attributes = append(se.Attributes, pa)
		}
	}
	return se
}

// Search evaluates an LDAP SearchRequest against the DIT.
func (d *DIT) Search(req *SearchRequest, maxSizeLimit int, enableStartTLS bool) ([]SearchResultEntry, LDAPResult) {
	if err := ValidateDN(req.BaseObject); err != nil {
		return nil, LDAPResult{ResultCode: ResultInvalidDNSyntax, DiagnosticMessage: err.Error()}
	}
	normBase := NormalizeDN(req.BaseObject)

	// RootDSE request (RFC 4512 §5.1)
	if normBase == "" && req.Scope == ScopeBaseObject {
		fl := req.Filter
		if fl == nil {
			fl = &Filter{Kind: FilterPresent, Attr: "objectClass"}
		}
		virt := &ditEntry{
			dn: "",
			attrs: map[string][]string{
				"objectClass": {"top", "OpenLDAProotDSE"},
			},
		}
		if evalFilter(fl, virt) != tvlTrue {
			return nil, LDAPResult{ResultCode: ResultSuccess}
		}
		return []SearchResultEntry{d.RootDSE(enableStartTLS, req.Attributes, req.TypesOnly)}, LDAPResult{ResultCode: ResultSuccess}
	}

	d.mu.RLock()
	defer d.mu.RUnlock()

	if normBase != "" {
		if _, exists := d.entries[normBase]; !exists {
			return nil, LDAPResult{
				ResultCode:        ResultNoSuchObject,
				MatchedDN:         d.nearestAncestorLocked(normBase),
				DiagnosticMessage: fmt.Sprintf(core.Tr("baseObject 不存在: %s", "baseObject does not exist: %s"), req.BaseObject),
			}
		}
	}

	fl := req.Filter
	if fl == nil {
		fl = &Filter{Kind: FilterPresent, Attr: "objectClass"}
	}

	limit := maxSizeLimit
	if req.SizeLimit > 0 && (limit == 0 || req.SizeLimit < limit) {
		limit = req.SizeLimit
	}

	// Sort keys deterministically
	keys := make([]string, 0, len(d.entries))
	for k := range d.entries {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		return d.entries[keys[i]].dn < d.entries[keys[j]].dn
	})

	var results []SearchResultEntry
	exceeded := false
	for _, k := range keys {
		if !inScope(k, normBase, req.Scope) {
			continue
		}
		e := d.entries[k]
		if evalFilter(fl, e) != tvlTrue {
			continue
		}
		if limit > 0 && len(results) >= limit {
			exceeded = true
			break
		}
		results = append(results, projectEntry(e, req.Attributes, req.TypesOnly))
	}
	res := LDAPResult{ResultCode: ResultSuccess}
	if exceeded {
		res.ResultCode = ResultSizeLimitExceeded
		res.DiagnosticMessage = fmt.Sprintf(core.Tr("已达条目数量上限 (%d)", "Entry size limit reached (%d)"), limit)
	}
	return results, res
}

func inScope(entryNorm, baseNorm string, scope int) bool {
	switch scope {
	case ScopeBaseObject:
		return entryNorm == baseNorm
	case ScopeSingleLevel:
		if baseNorm == "" {
			return !strings.ContainsRune(entryNorm, ',')
		}
		return NormalizeDN(ParentDN(entryNorm)) == baseNorm
	case ScopeWholeSubtree:
		if baseNorm == "" {
			return true
		}
		return entryNorm == baseNorm || strings.HasSuffix(entryNorm, ","+baseNorm)
	default:
		return false
	}
}

func parseAttrSelection(sel []string) (allUser, noAttrs bool, explicit map[string]bool) {
	explicit = make(map[string]bool)
	if len(sel) == 0 {
		return true, false, explicit
	}
	hasOther := false
	has11 := false
	for _, s := range sel {
		t := strings.TrimSpace(s)
		if t == "" {
			continue
		}
		if t == "1.1" {
			has11 = true
			continue
		}
		hasOther = true
		if t == "*" {
			allUser = true
			continue
		}
		explicit[strings.ToLower(t)] = true
	}
	if has11 && !hasOther {
		return false, true, explicit
	}
	return allUser, false, explicit
}

func projectEntry(e *ditEntry, attrsReq []string, typesOnly bool) SearchResultEntry {
	allUser, noAttrs, explicit := parseAttrSelection(attrsReq)
	se := SearchResultEntry{ObjectName: e.dn}
	if noAttrs {
		return se
	}
	wantOp := explicit["+"]

	attrKeys := make([]string, 0, len(e.attrs))
	for k := range e.attrs {
		attrKeys = append(attrKeys, k)
	}
	sort.Strings(attrKeys)
	for _, k := range attrKeys {
		// Never return userPassword values over LDAP Search (RFC 4511 §4.5.2 / RFC 4513 §6).
		if strings.EqualFold(k, "userPassword") {
			continue
		}
		if allUser || explicit[strings.ToLower(k)] {
			pa := PartialAttribute{Type: k}
			if !typesOnly {
				pa.Values = append([]string(nil), e.attrs[k]...)
			}
			se.Attributes = append(se.Attributes, pa)
		}
	}

	opKeys := make([]string, 0, len(e.operational))
	for k := range e.operational {
		opKeys = append(opKeys, k)
	}
	sort.Strings(opKeys)
	for _, k := range opKeys {
		if wantOp || explicit[strings.ToLower(k)] {
			pa := PartialAttribute{Type: k}
			if !typesOnly {
				pa.Values = append([]string(nil), e.operational[k]...)
			}
			se.Attributes = append(se.Attributes, pa)
		}
	}
	return se
}

// Add inserts a new entry into the DIT.
func (d *DIT) Add(req *AddRequest, actorDN string) LDAPResult {
	dn := strings.TrimSpace(req.Entry)
	if dn == "" {
		return LDAPResult{ResultCode: ResultInvalidDNSyntax, DiagnosticMessage: core.Tr("条目 DN 不能为空", "Entry DN cannot be empty")}
	}
	if err := ValidateDN(dn); err != nil {
		return LDAPResult{ResultCode: ResultInvalidDNSyntax, DiagnosticMessage: err.Error()}
	}
	norm := NormalizeDN(dn)
	parent := ParentDN(dn)
	normParent := NormalizeDN(parent)

	d.mu.Lock()
	defer d.mu.Unlock()

	if _, exists := d.entries[norm]; exists {
		return LDAPResult{ResultCode: ResultEntryAlreadyExists, DiagnosticMessage: core.Tr("条目已存在: ", "Entry already exists: ") + dn}
	}
	if normParent != "" {
		if _, ok := d.entries[normParent]; !ok {
			return LDAPResult{
				ResultCode:        ResultNoSuchObject,
				MatchedDN:         d.nearestAncestorLocked(normParent),
				DiagnosticMessage: core.Tr("父条目不存在: ", "Parent entry does not exist: ") + parent,
			}
		}
	}

	e := &ditEntry{
		dn:    dn,
		attrs: make(map[string][]string),
		operational: map[string][]string{
			"creatorsName":      {actorDN},
			"createTimestamp":   {ldapTimestamp()},
			"modifiersName":     {actorDN},
			"modifyTimestamp":   {ldapTimestamp()},
			"subschemaSubentry": {"cn=Subschema"},
		},
	}
	hasObjectClass := false
	for _, a := range req.Attributes {
		name := strings.TrimSpace(a.Type)
		if name == "" {
			return LDAPResult{ResultCode: ResultInvalidAttributeSyntax, DiagnosticMessage: core.Tr("属性名为空", "Attribute name is empty")}
		}
		if noUserModAttrs[strings.ToLower(name)] {
			return LDAPResult{ResultCode: ResultConstraintViolation, DiagnosticMessage: core.Tr("禁止修改系统操作属性: ", "Modifying operational attribute is prohibited: ") + name}
		}
		if strings.EqualFold(name, "objectClass") && len(a.Values) > 0 {
			hasObjectClass = true
		}
		key := name
		if existing, ok := e.findAttrKey(name); ok {
			key = existing
		}
		for _, v := range a.Values {
			if strings.EqualFold(key, "userPassword") {
				v = HashPassword(v)
			}
			e.attrs[key] = append(e.attrs[key], v)
		}
	}
	if !hasObjectClass {
		return LDAPResult{ResultCode: ResultObjectClassViolation, DiagnosticMessage: core.Tr("新增条目必须包含 objectClass 属性", "New entry must include objectClass attribute")}
	}
	// RFC 4511 §4.7: ensure RDN attribute value is present on the entry.
	if rdnAttr, rdnVal, err := ParseRDN(FirstRDN(dn)); err == nil {
		key := rdnAttr
		if existing, ok := e.findAttrKey(rdnAttr); ok {
			key = existing
		}
		found := false
		for _, v := range e.attrs[key] {
			if strings.EqualFold(v, rdnVal) {
				found = true
				break
			}
		}
		if !found {
			e.attrs[key] = append(e.attrs[key], rdnVal)
		}
	}
	d.entries[norm] = e
	return LDAPResult{ResultCode: ResultSuccess}
}

// Modify atomically applies changes to an existing entry (RFC 4511 §4.6).
func (d *DIT) Modify(req *ModifyRequest, actorDN string) LDAPResult {
	dn := strings.TrimSpace(req.Object)
	if err := ValidateDN(dn); err != nil {
		return LDAPResult{ResultCode: ResultInvalidDNSyntax, DiagnosticMessage: err.Error()}
	}
	norm := NormalizeDN(dn)
	rdnAttr, rdnVal, _ := ParseRDN(FirstRDN(dn))

	d.mu.Lock()
	defer d.mu.Unlock()
	orig, ok := d.entries[norm]
	if !ok {
		return LDAPResult{
			ResultCode:        ResultNoSuchObject,
			MatchedDN:         d.nearestAncestorLocked(norm),
			DiagnosticMessage: core.Tr("目标条目不存在: ", "Target entry does not exist: ") + dn,
		}
	}
	work := orig.clone()

	for _, ch := range req.Changes {
		name := strings.TrimSpace(ch.Type)
		if name == "" {
			return LDAPResult{ResultCode: ResultInvalidAttributeSyntax, DiagnosticMessage: core.Tr("属性名为空", "Attribute name is empty")}
		}
		if noUserModAttrs[strings.ToLower(name)] {
			return LDAPResult{ResultCode: ResultConstraintViolation, DiagnosticMessage: core.Tr("禁止修改系统操作属性: ", "Modifying operational attribute is prohibited: ") + name}
		}
		key := name
		existingVals := []string(nil)
		if ek, found := work.findAttrKey(name); found {
			key = ek
			existingVals = work.attrs[ek]
		}

		switch ch.Operation {
		case ModifyAdd:
			for _, v := range ch.Values {
				if strings.EqualFold(key, "userPassword") {
					v = HashPassword(v)
				}
				for _, ev := range existingVals {
					if strings.EqualFold(ev, v) && !strings.EqualFold(key, "userPassword") {
						return LDAPResult{ResultCode: ResultAttributeOrValueExists, DiagnosticMessage: fmt.Sprintf(core.Tr("属性 %s 值 %q 已存在", "Attribute %s value %q already exists"), key, v)}
					}
				}
				existingVals = append(existingVals, v)
			}
			work.attrs[key] = existingVals

		case ModifyDelete:
			if len(existingVals) == 0 {
				return LDAPResult{ResultCode: ResultNoSuchAttribute, DiagnosticMessage: core.Tr("属性不存在: ", "Attribute does not exist: ") + key}
			}
			if strings.EqualFold(key, "objectClass") && len(ch.Values) == 0 {
				return LDAPResult{ResultCode: ResultObjectClassModsProhibited, DiagnosticMessage: core.Tr("禁止删除全部 objectClass", "Deleting all objectClass values is prohibited")}
			}
			if len(ch.Values) == 0 {
				if strings.EqualFold(key, rdnAttr) {
					return LDAPResult{ResultCode: ResultNotAllowedOnRDN, DiagnosticMessage: core.Tr("禁止删除 RDN 属性: ", "Deleting RDN attribute is prohibited: ") + key}
				}
				delete(work.attrs, key)
				continue
			}
			next := append([]string(nil), existingVals...)
			for _, dv := range ch.Values {
				if strings.EqualFold(key, rdnAttr) && strings.EqualFold(dv, rdnVal) {
					return LDAPResult{ResultCode: ResultNotAllowedOnRDN, DiagnosticMessage: fmt.Sprintf(core.Tr("禁止删除 RDN 区分值 %s=%s", "Deleting RDN distinguishing value %s=%s is prohibited"), rdnAttr, rdnVal)}
				}
				idx := -1
				for i, ev := range next {
					if (strings.EqualFold(key, "userPassword") && VerifyPassword(ev, dv)) || strings.EqualFold(ev, dv) {
						idx = i
						break
					}
				}
				if idx < 0 {
					return LDAPResult{ResultCode: ResultNoSuchAttribute, DiagnosticMessage: fmt.Sprintf(core.Tr("属性 %s 不存在值 %q", "Attribute %s does not contain value %q"), key, dv)}
				}
				next = append(next[:idx], next[idx+1:]...)
			}
			if len(next) == 0 {
				if strings.EqualFold(key, "objectClass") {
					return LDAPResult{ResultCode: ResultObjectClassModsProhibited, DiagnosticMessage: core.Tr("禁止清空 objectClass", "Clearing objectClass is prohibited")}
				}
				delete(work.attrs, key)
			} else {
				work.attrs[key] = next
			}

		case ModifyReplace:
			if len(ch.Values) == 0 {
				if strings.EqualFold(key, "objectClass") {
					return LDAPResult{ResultCode: ResultObjectClassModsProhibited, DiagnosticMessage: core.Tr("禁止清空 objectClass", "Clearing objectClass is prohibited")}
				}
				if strings.EqualFold(key, rdnAttr) {
					return LDAPResult{ResultCode: ResultNotAllowedOnRDN, DiagnosticMessage: core.Tr("禁止清空 RDN 属性: ", "Clearing RDN attribute is prohibited: ") + key}
				}
				delete(work.attrs, key)
				continue
			}
			if strings.EqualFold(key, rdnAttr) {
				hasRDN := false
				for _, nv := range ch.Values {
					if strings.EqualFold(nv, rdnVal) {
						hasRDN = true
						break
					}
				}
				if !hasRDN {
					return LDAPResult{ResultCode: ResultNotAllowedOnRDN, DiagnosticMessage: fmt.Sprintf(core.Tr("替换 RDN 属性时必须保留区分值 %s=%s", "Replacing RDN attribute must retain distinguishing value %s=%s"), rdnAttr, rdnVal)}
				}
			}
			next := make([]string, 0, len(ch.Values))
			for _, v := range ch.Values {
				if strings.EqualFold(key, "userPassword") {
					v = HashPassword(v)
				}
				next = append(next, v)
			}
			work.attrs[key] = next

		default:
			return LDAPResult{ResultCode: ResultProtocolError, DiagnosticMessage: fmt.Sprintf(core.Tr("未知 Modify 操作类型: %d", "Unknown Modify operation: %d"), ch.Operation)}
		}
	}

	work.operational["modifiersName"] = []string{actorDN}
	work.operational["modifyTimestamp"] = []string{ldapTimestamp()}
	d.entries[norm] = work
	return LDAPResult{ResultCode: ResultSuccess}
}

// Delete removes a leaf entry (RFC 4511 §4.8).
func (d *DIT) Delete(dn string) LDAPResult {
	dn = strings.TrimSpace(dn)
	if err := ValidateDN(dn); err != nil {
		return LDAPResult{ResultCode: ResultInvalidDNSyntax, DiagnosticMessage: err.Error()}
	}
	norm := NormalizeDN(dn)
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, ok := d.entries[norm]; !ok {
		return LDAPResult{
			ResultCode:        ResultNoSuchObject,
			MatchedDN:         d.nearestAncestorLocked(norm),
			DiagnosticMessage: core.Tr("目标条目不存在: ", "Target entry does not exist: ") + dn,
		}
	}
	suffix := "," + norm
	for k := range d.entries {
		if strings.HasSuffix(k, suffix) {
			return LDAPResult{ResultCode: ResultNotAllowedOnNonLeaf, DiagnosticMessage: core.Tr("非叶节点存在子条目，禁止删除: ", "Non-leaf entry has children; delete prohibited: ") + dn}
		}
	}
	delete(d.entries, norm)
	return LDAPResult{ResultCode: ResultSuccess}
}

// ModifyDN renames an entry and/or moves its subtree under newSuperior (RFC 4511 §4.9).
func (d *DIT) ModifyDN(req *ModifyDNRequest, actorDN string) LDAPResult {
	oldDN := strings.TrimSpace(req.Entry)
	newRDN := strings.TrimSpace(req.NewRDN)
	if err := ValidateDN(oldDN); err != nil {
		return LDAPResult{ResultCode: ResultInvalidDNSyntax, DiagnosticMessage: err.Error()}
	}
	newAttr, newVal, err := ParseRDN(newRDN)
	if err != nil {
		return LDAPResult{ResultCode: ResultInvalidDNSyntax, DiagnosticMessage: err.Error()}
	}
	oldNorm := NormalizeDN(oldDN)

	parent := ParentDN(oldDN)
	if req.HasSuperior && strings.TrimSpace(req.NewSuperior) != "" {
		parent = strings.TrimSpace(req.NewSuperior)
		if err := ValidateDN(parent); err != nil {
			return LDAPResult{ResultCode: ResultInvalidDNSyntax, DiagnosticMessage: err.Error()}
		}
	}
	newDN := newRDN
	if parent != "" {
		newDN = newRDN + "," + parent
	}
	newNorm := NormalizeDN(newDN)

	d.mu.Lock()
	defer d.mu.Unlock()
	entry, ok := d.entries[oldNorm]
	if !ok {
		return LDAPResult{
			ResultCode:        ResultNoSuchObject,
			MatchedDN:         d.nearestAncestorLocked(oldNorm),
			DiagnosticMessage: core.Tr("目标条目不存在: ", "Target entry does not exist: ") + oldDN,
		}
	}
	if req.HasSuperior && strings.TrimSpace(req.NewSuperior) != "" {
		supNorm := NormalizeDN(parent)
		if supNorm == oldNorm || strings.HasSuffix(supNorm, ","+oldNorm) {
			return LDAPResult{ResultCode: ResultLoopDetect, DiagnosticMessage: core.Tr("不能将条目移动到自身或子孙节点下", "Cannot move entry under itself or its descendant")}
		}
		if _, exists := d.entries[supNorm]; !exists {
			return LDAPResult{
				ResultCode:        ResultNoSuchObject,
				MatchedDN:         d.nearestAncestorLocked(supNorm),
				DiagnosticMessage: core.Tr("newSuperior 不存在: ", "newSuperior does not exist: ") + parent,
			}
		}
	}
	if newNorm != oldNorm {
		if _, exists := d.entries[newNorm]; exists {
			return LDAPResult{ResultCode: ResultEntryAlreadyExists, DiagnosticMessage: core.Tr("目标 DN 已存在: ", "Target DN already exists: ") + newDN}
		}
	}

	oldAttr, oldVal, _ := ParseRDN(FirstRDN(oldDN))
	// Update RDN attributes on renamed entry
	if req.DeleteOldRDN && !(strings.EqualFold(oldAttr, newAttr) && strings.EqualFold(oldVal, newVal)) {
		if ek, found := entry.findAttrKey(oldAttr); found {
			var keep []string
			for _, v := range entry.attrs[ek] {
				if !strings.EqualFold(v, oldVal) {
					keep = append(keep, v)
				}
			}
			if len(keep) == 0 {
				delete(entry.attrs, ek)
			} else {
				entry.attrs[ek] = keep
			}
		}
	}
	nk := newAttr
	if ek, found := entry.findAttrKey(newAttr); found {
		nk = ek
	}
	hasNewVal := false
	for _, v := range entry.attrs[nk] {
		if strings.EqualFold(v, newVal) {
			hasNewVal = true
			break
		}
	}
	if !hasNewVal {
		entry.attrs[nk] = append(entry.attrs[nk], newVal)
	}
	entry.operational["modifiersName"] = []string{actorDN}
	entry.operational["modifyTimestamp"] = []string{ldapTimestamp()}

	// Move entry and all descendants
	oldSuffix := "," + oldNorm
	moves := make(map[string]*ditEntry)
	for k, e := range d.entries {
		if k == oldNorm {
			e.dn = newDN
			moves[newNorm] = e
			delete(d.entries, k)
		} else if strings.HasSuffix(k, oldSuffix) {
			prefix := e.dn[:len(e.dn)-len(oldDN)]
			e.dn = prefix + newDN
			moves[NormalizeDN(e.dn)] = e
			delete(d.entries, k)
		}
	}
	for k, e := range moves {
		d.entries[k] = e
	}
	return LDAPResult{ResultCode: ResultSuccess}
}

// Compare compares an AVA against an entry attribute (RFC 4511 §4.10).
// Supports verifying plaintext against hashed userPassword.
func (d *DIT) Compare(req *CompareRequest) LDAPResult {
	dn := strings.TrimSpace(req.Entry)
	if err := ValidateDN(dn); err != nil {
		return LDAPResult{ResultCode: ResultInvalidDNSyntax, DiagnosticMessage: err.Error()}
	}
	norm := NormalizeDN(dn)
	d.mu.RLock()
	e, ok := d.entries[norm]
	if !ok {
		matched := d.nearestAncestorLocked(norm)
		d.mu.RUnlock()
		return LDAPResult{
			ResultCode:        ResultNoSuchObject,
			MatchedDN:         matched,
			DiagnosticMessage: core.Tr("目标条目不存在: ", "Target entry does not exist: ") + dn,
		}
	}
	vals, exists := e.valuesFor(req.AVA.Attr)
	valsCopy := append([]string(nil), vals...)
	d.mu.RUnlock()
	if !exists {
		return LDAPResult{ResultCode: ResultNoSuchAttribute, DiagnosticMessage: core.Tr("属性不存在: ", "Attribute does not exist: ") + req.AVA.Attr}
	}
	isPw := strings.EqualFold(req.AVA.Attr, "userPassword")
	for _, v := range valsCopy {
		if isPw {
			if VerifyPassword(v, req.AVA.Value) {
				return LDAPResult{ResultCode: ResultCompareTrue}
			}
		} else if strings.EqualFold(v, req.AVA.Value) {
			return LDAPResult{ResultCode: ResultCompareTrue}
		}
	}
	return LDAPResult{ResultCode: ResultCompareFalse}
}

// UpsertFromUI replaces or adds an entry from the Server GUI, preserving existing password hash
// when the masked placeholder "{SSHA256}******" is submitted unchanged.
func (d *DIT) UpsertFromUI(data DITEntryData, actorDN string) error {
	dn := strings.TrimSpace(data.DN)
	if err := ValidateDN(dn); err != nil {
		return err
	}
	norm := NormalizeDN(dn)
	d.mu.Lock()
	defer d.mu.Unlock()
	var oldPws []string
	if old, ok := d.entries[norm]; ok {
		if k, found := old.findAttrKey("userPassword"); found {
			oldPws = append([]string(nil), old.attrs[k]...)
		}
	}
	now := ldapTimestamp()
	e := &ditEntry{
		dn:    dn,
		attrs: make(map[string][]string, len(data.Attrs)),
		operational: map[string][]string{
			"creatorsName":      {actorDN},
			"createTimestamp":   {now},
			"modifiersName":     {actorDN},
			"modifyTimestamp":   {now},
			"subschemaSubentry": {"cn=Subschema"},
		},
	}
	for k, vals := range data.Attrs {
		if strings.EqualFold(k, "userPassword") {
			var next []string
			for i, v := range vals {
				if v == "{SSHA256}******" || v == "******" {
					if i < len(oldPws) {
						next = append(next, oldPws[i])
					}
					continue
				}
				next = append(next, HashPassword(v))
			}
			if len(next) > 0 {
				e.attrs[k] = next
			}
		} else {
			clean := make([]string, 0, len(vals))
			for _, v := range vals {
				clean = append(clean, v)
			}
			if len(clean) > 0 {
				e.attrs[k] = clean
			}
		}
	}
	d.entries[norm] = e
	return nil
}

func (d *DIT) nearestAncestorLocked(normDN string) string {
	cur := ParentDN(normDN)
	for cur != "" {
		if e, ok := d.entries[NormalizeDN(cur)]; ok {
			return e.dn
		}
		cur = ParentDN(cur)
	}
	return ""
}

// --- RFC 4511 §4.5.1.7 Three-Valued Logic Filter Evaluator ---

type tvl int

const (
	tvlFalse tvl = iota
	tvlTrue
	tvlUndef
)

func evalFilter(f *Filter, e *ditEntry) tvl {
	if f == nil {
		return tvlTrue
	}
	switch f.Kind {
	case FilterAnd:
		hasUndef := false
		for _, ch := range f.Children {
			r := evalFilter(ch, e)
			if r == tvlFalse {
				return tvlFalse
			}
			if r == tvlUndef {
				hasUndef = true
			}
		}
		if hasUndef {
			return tvlUndef
		}
		return tvlTrue

	case FilterOr:
		hasUndef := false
		for _, ch := range f.Children {
			r := evalFilter(ch, e)
			if r == tvlTrue {
				return tvlTrue
			}
			if r == tvlUndef {
				hasUndef = true
			}
		}
		if hasUndef {
			return tvlUndef
		}
		return tvlFalse

	case FilterNot:
		if len(f.Children) != 1 {
			return tvlUndef
		}
		switch evalFilter(f.Children[0], e) {
		case tvlTrue:
			return tvlFalse
		case tvlFalse:
			return tvlTrue
		default:
			return tvlUndef
		}

	case FilterPresent:
		vals, ok := e.valuesFor(f.Attr)
		if ok && len(vals) > 0 {
			return tvlTrue
		}
		return tvlFalse

	case FilterEqualityMatch:
		vals, ok := e.valuesFor(f.Attr)
		if !ok {
			return tvlFalse
		}
		isPw := strings.EqualFold(f.Attr, "userPassword")
		for _, v := range vals {
			if isPw {
				if VerifyPassword(v, f.Value) {
					return tvlTrue
				}
			} else if strings.EqualFold(v, f.Value) {
				return tvlTrue
			}
		}
		return tvlFalse

	case FilterSubstrings:
		vals, ok := e.valuesFor(f.Attr)
		if !ok || strings.EqualFold(f.Attr, "userPassword") {
			return tvlFalse
		}
		for _, v := range vals {
			if matchSubstrings(v, f.Substrings) {
				return tvlTrue
			}
		}
		return tvlFalse

	case FilterGreaterOrEqual:
		vals, ok := e.valuesFor(f.Attr)
		if !ok || strings.EqualFold(f.Attr, "userPassword") {
			return tvlFalse
		}
		for _, v := range vals {
			if compareAttrValue(v, f.Value) >= 0 {
				return tvlTrue
			}
		}
		return tvlFalse

	case FilterLessOrEqual:
		vals, ok := e.valuesFor(f.Attr)
		if !ok || strings.EqualFold(f.Attr, "userPassword") {
			return tvlFalse
		}
		for _, v := range vals {
			if compareAttrValue(v, f.Value) <= 0 {
				return tvlTrue
			}
		}
		return tvlFalse

	case FilterApproxMatch:
		vals, ok := e.valuesFor(f.Attr)
		if !ok || strings.EqualFold(f.Attr, "userPassword") {
			return tvlFalse
		}
		needle := normalizeApprox(f.Value)
		for _, v := range vals {
			hv := normalizeApprox(v)
			if hv == needle || (needle != "" && strings.Contains(hv, needle)) {
				return tvlTrue
			}
		}
		return tvlFalse

	case FilterExtensibleMatch:
		return evalExtensible(f, e)

	default:
		return tvlUndef
	}
}

func evalExtensible(f *Filter, e *ditEntry) tvl {
	exact := f.MatchingRule == "caseExactMatch" || f.MatchingRule == "2.5.13.5"
	match := func(a, b string) bool {
		if exact {
			return a == b
		}
		return strings.EqualFold(a, b)
	}
	if f.Attr != "" {
		if vals, ok := e.valuesFor(f.Attr); ok {
			for _, v := range vals {
				if match(v, f.Value) {
					return tvlTrue
				}
			}
		}
	} else {
		for k, vals := range e.attrs {
			if strings.EqualFold(k, "userPassword") {
				continue
			}
			for _, v := range vals {
				if match(v, f.Value) {
					return tvlTrue
				}
			}
		}
	}
	if f.DNAttributes {
		if parts, err := SplitRDNs(e.dn); err == nil {
			for _, p := range parts {
				a, v, perr := ParseRDN(p)
				if perr != nil {
					continue
				}
				if (f.Attr == "" || strings.EqualFold(a, f.Attr)) && match(v, f.Value) {
					return tvlTrue
				}
			}
		}
	}
	return tvlFalse
}

func matchSubstrings(val string, parts []SubstringPart) bool {
	lv := strings.ToLower(val)
	pos := 0
	for _, p := range parts {
		needle := strings.ToLower(p.Value)
		switch p.Kind {
		case SubstringInitial:
			if !strings.HasPrefix(lv, needle) {
				return false
			}
			pos = len(needle)
		case SubstringAny:
			idx := strings.Index(lv[pos:], needle)
			if idx < 0 {
				return false
			}
			pos += idx + len(needle)
		case SubstringFinal:
			if !strings.HasSuffix(lv[pos:], needle) {
				return false
			}
			pos = len(lv)
		}
	}
	return true
}

func compareAttrValue(a, b string) int {
	fa, ea := strconv.ParseFloat(strings.TrimSpace(a), 64)
	fb, eb := strconv.ParseFloat(strings.TrimSpace(b), 64)
	if ea == nil && eb == nil {
		if fa < fb {
			return -1
		}
		if fa > fb {
			return 1
		}
		return 0
	}
	return strings.Compare(strings.ToLower(a), strings.ToLower(b))
}

func normalizeApprox(s string) string {
	return strings.Join(strings.Fields(strings.ToLower(s)), "")
}
