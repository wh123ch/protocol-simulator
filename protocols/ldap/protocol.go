package ldap

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"protosim/core"
)

// Control represents an RFC 4511 §4.1.11 LDAP Control.
type Control struct {
	Type        string `json:"type"`
	Criticality bool   `json:"criticality"`
	Value       []byte `json:"value,omitempty"`
}

// PartialAttribute represents an attribute type and zero or more values.
type PartialAttribute struct {
	Type   string   `json:"type"`
	Values []string `json:"values"`
}

// AVA represents an AttributeValueAssertion.
type AVA struct {
	Attr  string `json:"attr"`
	Value string `json:"value"`
}

// ModifyChange represents a single change item inside a ModifyRequest.
type ModifyChange struct {
	Operation int      `json:"operation"` // 0=add, 1=delete, 2=replace
	Type      string   `json:"type"`
	Values    []string `json:"values"`
}

// SubstringPart represents one component of a SubstringFilter.
type SubstringPart struct {
	Kind  int    `json:"kind"` // 0=initial, 1=any, 2=final
	Value string `json:"value"`
}

// Filter represents an RFC 4511 §4.5.1 / RFC 4515 search filter AST.
type Filter struct {
	Kind         int             `json:"kind"` // FilterAnd..FilterExtensibleMatch
	Children     []*Filter       `json:"children,omitempty"`
	Attr         string          `json:"attr,omitempty"`
	Value        string          `json:"value,omitempty"`
	Substrings   []SubstringPart `json:"substrings,omitempty"`
	MatchingRule string          `json:"matchingRule,omitempty"`
	DNAttributes bool            `json:"dnAttributes,omitempty"`
}

// Format converts the filter AST back into an RFC 4515 string.
func (f *Filter) Format() string {
	if f == nil {
		return "(objectClass=*)"
	}
	switch f.Kind {
	case FilterAnd:
		var b strings.Builder
		b.WriteString("(&")
		for _, ch := range f.Children {
			b.WriteString(ch.Format())
		}
		b.WriteByte(')')
		return b.String()
	case FilterOr:
		var b strings.Builder
		b.WriteString("(|")
		for _, ch := range f.Children {
			b.WriteString(ch.Format())
		}
		b.WriteByte(')')
		return b.String()
	case FilterNot:
		if len(f.Children) > 0 {
			return "(!" + f.Children[0].Format() + ")"
		}
		return "(!(undefined))"
	case FilterEqualityMatch:
		return "(" + f.Attr + "=" + EscapeFilterValue(f.Value) + ")"
	case FilterGreaterOrEqual:
		return "(" + f.Attr + ">=" + EscapeFilterValue(f.Value) + ")"
	case FilterLessOrEqual:
		return "(" + f.Attr + "<=" + EscapeFilterValue(f.Value) + ")"
	case FilterApproxMatch:
		return "(" + f.Attr + "~=" + EscapeFilterValue(f.Value) + ")"
	case FilterPresent:
		return "(" + f.Attr + "=*)"
	case FilterSubstrings:
		var b strings.Builder
		b.WriteByte('(')
		b.WriteString(f.Attr)
		b.WriteByte('=')
		hasInit := false
		for _, p := range f.Substrings {
			if p.Kind == SubstringInitial {
				b.WriteString(EscapeFilterValue(p.Value))
				hasInit = true
				break
			}
		}
		if !hasInit {
			b.WriteByte('*')
		}
		for _, p := range f.Substrings {
			if p.Kind == SubstringAny {
				if !strings.HasSuffix(b.String(), "*") {
					b.WriteByte('*')
				}
				b.WriteString(EscapeFilterValue(p.Value))
				b.WriteByte('*')
			}
		}
		if !strings.HasSuffix(b.String(), "*") {
			b.WriteByte('*')
		}
		for _, p := range f.Substrings {
			if p.Kind == SubstringFinal {
				b.WriteString(EscapeFilterValue(p.Value))
				break
			}
		}
		b.WriteByte(')')
		return b.String()
	case FilterExtensibleMatch:
		var b strings.Builder
		b.WriteByte('(')
		b.WriteString(f.Attr)
		if f.DNAttributes {
			b.WriteString(":dn")
		}
		if f.MatchingRule != "" {
			b.WriteByte(':')
			b.WriteString(f.MatchingRule)
		}
		b.WriteString(":=")
		b.WriteString(EscapeFilterValue(f.Value))
		b.WriteByte(')')
		return b.String()
	default:
		return fmt.Sprintf("(unknown-filter-%d)", f.Kind)
	}
}

// EscapeFilterValue escapes special octets per RFC 4515 §3.
func EscapeFilterValue(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '*', '(', ')', '\\', 0x00:
			fmt.Fprintf(&b, "\\%02x", c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// LDAPResult holds common fields of LDAP result messages.
type LDAPResult struct {
	ResultCode        int      `json:"resultCode"`
	MatchedDN         string   `json:"matchedDN"`
	DiagnosticMessage string   `json:"diagnosticMessage"`
	Referrals         []string `json:"referrals,omitempty"`
}

// BindRequest represents [APPLICATION 0].
type BindRequest struct {
	Version        int
	Name           string
	AuthKind       int // AuthSimple (0) or AuthSASL (3)
	SimplePassword string
	SASLMechanism  string
	SASLCreds      []byte
	HasSASLCreds   bool
}

// BindResponse represents [APPLICATION 1].
type BindResponse struct {
	LDAPResult
	ServerSASLCreds    []byte
	HasServerSASLCreds bool
}

// SearchRequest represents [APPLICATION 3].
type SearchRequest struct {
	BaseObject   string
	Scope        int
	DerefAliases int
	SizeLimit    int
	TimeLimit    int
	TypesOnly    bool
	Filter       *Filter
	Attributes   []string
}

// SearchResultEntry represents [APPLICATION 4].
type SearchResultEntry struct {
	ObjectName string             `json:"objectName"`
	Attributes []PartialAttribute `json:"attributes"`
}

// ModifyRequest represents [APPLICATION 6].
type ModifyRequest struct {
	Object  string
	Changes []ModifyChange
}

// AddRequest represents [APPLICATION 8].
type AddRequest struct {
	Entry      string
	Attributes []PartialAttribute
}

// ModifyDNRequest represents [APPLICATION 12].
type ModifyDNRequest struct {
	Entry        string
	NewRDN       string
	DeleteOldRDN bool
	NewSuperior  string
	HasSuperior  bool
}

// CompareRequest represents [APPLICATION 14].
type CompareRequest struct {
	Entry string
	AVA   AVA
}

// ExtendedRequest represents [APPLICATION 23].
type ExtendedRequest struct {
	Name     string
	Value    []byte
	HasValue bool
}

// ExtendedResponse represents [APPLICATION 24].
type ExtendedResponse struct {
	LDAPResult
	Name     string
	Value    []byte
	HasValue bool
}

// IntermediateResponse represents [APPLICATION 25].
type IntermediateResponse struct {
	Name     string
	Value    []byte
	HasValue bool
}

// LDAPMessage represents the RFC 4511 §4.1.1 message envelope.
type LDAPMessage struct {
	MessageID int
	OpTag     int
	Controls  []Control

	BindReq      *BindRequest
	BindResp     *BindResponse
	SearchReq    *SearchRequest
	SearchEntry  *SearchResultEntry
	SearchDone   *LDAPResult
	SearchRef    []string
	ModifyReq    *ModifyRequest
	ModifyResp   *LDAPResult
	AddReq       *AddRequest
	AddResp      *LDAPResult
	DelDN        string
	DelResp      *LDAPResult
	ModDNReq     *ModifyDNRequest
	ModDNResp    *LDAPResult
	CompareReq   *CompareRequest
	CompareResp  *LDAPResult
	AbandonID    int
	ExtendedReq  *ExtendedRequest
	ExtendedResp *ExtendedResponse
	InterResp    *IntermediateResponse
}

// EncodeMessage encodes an LDAPMessage to RFC 4511 BER bytes.
func EncodeMessage(m *LDAPMessage) ([]byte, error) {
	if m == nil {
		return nil, errors.New(core.Tr("LDAPMessage 为空", "LDAPMessage is nil"))
	}
	var opNode BERNode
	switch m.OpTag {
	case OpBindRequest:
		if m.BindReq == nil {
			return nil, errors.New(core.Tr("BindReq 为空", "BindReq is nil"))
		}
		var authNode BERNode
		if m.BindReq.AuthKind == AuthSASL {
			sc := []BERNode{berString(m.BindReq.SASLMechanism)}
			if m.BindReq.HasSASLCreds {
				sc = append(sc, berOctetString(m.BindReq.SASLCreds))
			}
			authNode = berCtx(AuthSASL, true, sc...)
		} else {
			authNode = berCtxPrim(AuthSimple, []byte(m.BindReq.SimplePassword))
		}
		ver := m.BindReq.Version
		if ver == 0 {
			ver = LDAPVersion3
		}
		opNode = berApp(OpBindRequest, true, berInt(int64(ver)), berString(m.BindReq.Name), authNode)

	case OpBindResponse:
		if m.BindResp == nil {
			return nil, errors.New(core.Tr("BindResp 为空", "BindResp is nil"))
		}
		ch := encodeResultChildren(m.BindResp.LDAPResult)
		if m.BindResp.HasServerSASLCreds {
			ch = append(ch, berCtxPrim(7, m.BindResp.ServerSASLCreds))
		}
		opNode = berApp(OpBindResponse, true, ch...)

	case OpUnbindRequest:
		opNode = berAppPrim(OpUnbindRequest, nil)

	case OpSearchRequest:
		if m.SearchReq == nil {
			return nil, errors.New(core.Tr("SearchReq 为空", "SearchReq is nil"))
		}
		fl := m.SearchReq.Filter
		if fl == nil {
			fl = &Filter{Kind: FilterPresent, Attr: "objectClass"}
		}
		fNode, err := encodeFilter(fl)
		if err != nil {
			return nil, err
		}
		attrNodes := make([]BERNode, 0, len(m.SearchReq.Attributes))
		for _, a := range m.SearchReq.Attributes {
			attrNodes = append(attrNodes, berString(a))
		}
		opNode = berApp(OpSearchRequest, true,
			berString(m.SearchReq.BaseObject),
			berEnum(int64(m.SearchReq.Scope)),
			berEnum(int64(m.SearchReq.DerefAliases)),
			berInt(int64(m.SearchReq.SizeLimit)),
			berInt(int64(m.SearchReq.TimeLimit)),
			berBool(m.SearchReq.TypesOnly),
			fNode,
			berSeq(attrNodes...),
		)

	case OpSearchResultEntry:
		if m.SearchEntry == nil {
			return nil, errors.New(core.Tr("SearchEntry 为空", "SearchEntry is nil"))
		}
		paNodes := make([]BERNode, 0, len(m.SearchEntry.Attributes))
		for _, pa := range m.SearchEntry.Attributes {
			vals := make([]BERNode, 0, len(pa.Values))
			for _, v := range pa.Values {
				vals = append(vals, berString(v))
			}
			paNodes = append(paNodes, berSeq(berString(pa.Type), berSet(vals...)))
		}
		opNode = berApp(OpSearchResultEntry, true, berString(m.SearchEntry.ObjectName), berSeq(paNodes...))

	case OpSearchResultDone:
		opNode = berApp(OpSearchResultDone, true, encodeResultChildren(derefResult(m.SearchDone))...)

	case OpSearchResultReference:
		uris := make([]BERNode, 0, len(m.SearchRef))
		for _, u := range m.SearchRef {
			uris = append(uris, berString(u))
		}
		opNode = berApp(OpSearchResultReference, true, uris...)

	case OpModifyRequest:
		if m.ModifyReq == nil {
			return nil, errors.New(core.Tr("ModifyReq 为空", "ModifyReq is nil"))
		}
		chNodes := make([]BERNode, 0, len(m.ModifyReq.Changes))
		for _, c := range m.ModifyReq.Changes {
			vals := make([]BERNode, 0, len(c.Values))
			for _, v := range c.Values {
				vals = append(vals, berString(v))
			}
			chNodes = append(chNodes, berSeq(
				berEnum(int64(c.Operation)),
				berSeq(berString(c.Type), berSet(vals...)),
			))
		}
		opNode = berApp(OpModifyRequest, true, berString(m.ModifyReq.Object), berSeq(chNodes...))

	case OpModifyResponse:
		opNode = berApp(OpModifyResponse, true, encodeResultChildren(derefResult(m.ModifyResp))...)

	case OpAddRequest:
		if m.AddReq == nil {
			return nil, errors.New(core.Tr("AddReq 为空", "AddReq is nil"))
		}
		attrNodes := make([]BERNode, 0, len(m.AddReq.Attributes))
		for _, a := range m.AddReq.Attributes {
			vals := make([]BERNode, 0, len(a.Values))
			for _, v := range a.Values {
				vals = append(vals, berString(v))
			}
			attrNodes = append(attrNodes, berSeq(berString(a.Type), berSet(vals...)))
		}
		opNode = berApp(OpAddRequest, true, berString(m.AddReq.Entry), berSeq(attrNodes...))

	case OpAddResponse:
		opNode = berApp(OpAddResponse, true, encodeResultChildren(derefResult(m.AddResp))...)

	case OpDelRequest:
		opNode = berAppPrim(OpDelRequest, []byte(m.DelDN))

	case OpDelResponse:
		opNode = berApp(OpDelResponse, true, encodeResultChildren(derefResult(m.DelResp))...)

	case OpModifyDNRequest:
		if m.ModDNReq == nil {
			return nil, errors.New(core.Tr("ModDNReq 为空", "ModDNReq is nil"))
		}
		ch := []BERNode{
			berString(m.ModDNReq.Entry),
			berString(m.ModDNReq.NewRDN),
			berBool(m.ModDNReq.DeleteOldRDN),
		}
		if m.ModDNReq.HasSuperior || m.ModDNReq.NewSuperior != "" {
			ch = append(ch, berCtxPrim(0, []byte(m.ModDNReq.NewSuperior)))
		}
		opNode = berApp(OpModifyDNRequest, true, ch...)

	case OpModifyDNResponse:
		opNode = berApp(OpModifyDNResponse, true, encodeResultChildren(derefResult(m.ModDNResp))...)

	case OpCompareRequest:
		if m.CompareReq == nil {
			return nil, errors.New(core.Tr("CompareReq 为空", "CompareReq is nil"))
		}
		opNode = berApp(OpCompareRequest, true,
			berString(m.CompareReq.Entry),
			berSeq(berString(m.CompareReq.AVA.Attr), berString(m.CompareReq.AVA.Value)),
		)

	case OpCompareResponse:
		opNode = berApp(OpCompareResponse, true, encodeResultChildren(derefResult(m.CompareResp))...)

	case OpAbandonRequest:
		opNode = berAppPrim(OpAbandonRequest, encodeBERInt(int64(m.AbandonID)))

	case OpExtendedRequest:
		if m.ExtendedReq == nil {
			return nil, errors.New(core.Tr("ExtendedReq 为空", "ExtendedReq is nil"))
		}
		ch := []BERNode{berCtxPrim(0, []byte(m.ExtendedReq.Name))}
		if m.ExtendedReq.HasValue {
			ch = append(ch, berCtxPrim(1, m.ExtendedReq.Value))
		}
		opNode = berApp(OpExtendedRequest, true, ch...)

	case OpExtendedResponse:
		if m.ExtendedResp == nil {
			return nil, errors.New(core.Tr("ExtendedResp 为空", "ExtendedResp is nil"))
		}
		ch := encodeResultChildren(m.ExtendedResp.LDAPResult)
		if m.ExtendedResp.Name != "" {
			ch = append(ch, berCtxPrim(10, []byte(m.ExtendedResp.Name)))
		}
		if m.ExtendedResp.HasValue {
			ch = append(ch, berCtxPrim(11, m.ExtendedResp.Value))
		}
		opNode = berApp(OpExtendedResponse, true, ch...)

	case OpIntermediateResponse:
		if m.InterResp == nil {
			return nil, errors.New(core.Tr("InterResp 为空", "InterResp is nil"))
		}
		var ch []BERNode
		if m.InterResp.Name != "" {
			ch = append(ch, berCtxPrim(0, []byte(m.InterResp.Name)))
		}
		if m.InterResp.HasValue {
			ch = append(ch, berCtxPrim(1, m.InterResp.Value))
		}
		opNode = berApp(OpIntermediateResponse, true, ch...)

	default:
		return nil, fmt.Errorf(core.Tr("不支持编码的 LDAP protocolOp 标签: %d", "Unsupported LDAP protocolOp tag for encoding: %d"), m.OpTag)
	}

	env := []BERNode{berInt(int64(m.MessageID)), opNode}
	if len(m.Controls) > 0 {
		cn := make([]BERNode, 0, len(m.Controls))
		for _, c := range m.Controls {
			items := []BERNode{berString(c.Type)}
			if c.Criticality {
				items = append(items, berBool(true))
			}
			if len(c.Value) > 0 {
				items = append(items, berOctetString(c.Value))
			}
			cn = append(cn, berSeq(items...))
		}
		env = append(env, berCtx(0, true, cn...))
	}
	return EncodeBER(berSeq(env...)), nil
}

func derefResult(r *LDAPResult) LDAPResult {
	if r == nil {
		return LDAPResult{}
	}
	return *r
}

func encodeResultChildren(r LDAPResult) []BERNode {
	ch := []BERNode{
		berEnum(int64(r.ResultCode)),
		berString(r.MatchedDN),
		berString(r.DiagnosticMessage),
	}
	if len(r.Referrals) > 0 {
		refs := make([]BERNode, 0, len(r.Referrals))
		for _, u := range r.Referrals {
			refs = append(refs, berString(u))
		}
		ch = append(ch, berCtx(3, true, refs...))
	}
	return ch
}

func encodeFilter(f *Filter) (BERNode, error) {
	switch f.Kind {
	case FilterAnd, FilterOr:
		if len(f.Children) == 0 {
			return BERNode{}, errors.New(core.Tr("AND/OR 过滤器至少需要 1 个子条件", "AND/OR filter requires at least 1 child"))
		}
		ch := make([]BERNode, 0, len(f.Children))
		for _, c := range f.Children {
			n, err := encodeFilter(c)
			if err != nil {
				return BERNode{}, err
			}
			ch = append(ch, n)
		}
		return berCtx(f.Kind, true, ch...), nil
	case FilterNot:
		if len(f.Children) != 1 {
			return BERNode{}, errors.New(core.Tr("NOT 过滤器必须恰好包含 1 个子条件", "NOT filter must contain exactly 1 child"))
		}
		inner, err := encodeFilter(f.Children[0])
		if err != nil {
			return BERNode{}, err
		}
		// RFC 4511 §4.5.1.7: NOT is explicitly tagged in BER.
		return berCtx(FilterNot, true, inner), nil
	case FilterEqualityMatch, FilterGreaterOrEqual, FilterLessOrEqual, FilterApproxMatch:
		return berCtx(f.Kind, true, berString(f.Attr), berString(f.Value)), nil
	case FilterPresent:
		return berCtxPrim(FilterPresent, []byte(f.Attr)), nil
	case FilterSubstrings:
		parts := make([]BERNode, 0, len(f.Substrings))
		for _, p := range f.Substrings {
			parts = append(parts, berCtxPrim(p.Kind, []byte(p.Value)))
		}
		return berCtx(FilterSubstrings, true, berString(f.Attr), berSeq(parts...)), nil
	case FilterExtensibleMatch:
		var ch []BERNode
		if f.MatchingRule != "" {
			ch = append(ch, berCtxPrim(1, []byte(f.MatchingRule)))
		}
		if f.Attr != "" {
			ch = append(ch, berCtxPrim(2, []byte(f.Attr)))
		}
		ch = append(ch, berCtxPrim(3, []byte(f.Value)))
		if f.DNAttributes {
			ch = append(ch, berCtxPrim(4, []byte{0xFF}))
		}
		return berCtx(FilterExtensibleMatch, true, ch...), nil
	default:
		return BERNode{}, fmt.Errorf(core.Tr("未知过滤器类型: %d", "Unknown filter type: %d"), f.Kind)
	}
}

// DecodeMessage decodes raw BER bytes into an LDAPMessage.
func DecodeMessage(raw []byte) (*LDAPMessage, error) {
	root, used, err := DecodeBER(raw)
	if err != nil {
		return nil, err
	}
	if used != len(raw) {
		return nil, fmt.Errorf(core.Tr("LDAPMessage 存在多余尾字节 (%d 字节)", "LDAPMessage has trailing bytes (%d bytes)"), len(raw)-used)
	}
	if root.Class != ClassUniversal || !root.Constructed || root.Tag != TagSequence {
		return nil, errors.New(core.Tr("LDAPMessage 顶层必须是 BER SEQUENCE (0x30)", "LDAPMessage top-level must be BER SEQUENCE (0x30)"))
	}
	if len(root.Children) < 2 {
		return nil, fmt.Errorf(core.Tr("LDAPMessage 字段不足: 需要 >=2，实际 %d", "LDAPMessage too few fields: need >=2, got %d"), len(root.Children))
	}
	mid, err := decodeBERInt(root.Children[0].Bytes)
	if err != nil || root.Children[0].Class != ClassUniversal || root.Children[0].Tag != TagInteger {
		return nil, fmt.Errorf(core.Tr("LDAPMessage.messageID 非法: %v", "Invalid LDAPMessage.messageID: %v"), err)
	}
	if mid < 0 || mid > 2147483647 {
		return nil, fmt.Errorf(core.Tr("LDAPMessage.messageID 超出范围 (0..2147483647): %d", "LDAPMessage.messageID out of range (0..2147483647): %d"), mid)
	}
	op := root.Children[1]
	if op.Class != ClassApplication {
		return nil, fmt.Errorf(core.Tr("protocolOp 必须使用 APPLICATION 类标签，实际 class=%d tag=%d", "protocolOp must use APPLICATION tag class, got class=%d tag=%d"), op.Class, op.Tag)
	}

	msg := &LDAPMessage{MessageID: int(mid), OpTag: op.Tag}

	// Optional controls [0]
	if len(root.Children) >= 3 && root.Children[2].Class == ClassContext && root.Children[2].Tag == 0 {
		for _, cn := range root.Children[2].Children {
			if len(cn.Children) < 1 {
				return nil, errors.New(core.Tr("LDAP Control 缺少 controlType", "LDAP Control missing controlType"))
			}
			ctrl := Control{Type: string(cn.Children[0].Bytes)}
			idx := 1
			if idx < len(cn.Children) && cn.Children[idx].Class == ClassUniversal && cn.Children[idx].Tag == TagBoolean {
				v, berr := decodeBERBool(cn.Children[idx].Bytes)
				if berr != nil {
					return nil, berr
				}
				ctrl.Criticality = v
				idx++
			}
			if idx < len(cn.Children) && cn.Children[idx].Class == ClassUniversal && cn.Children[idx].Tag == TagOctetString {
				ctrl.Value = append([]byte(nil), cn.Children[idx].Bytes...)
			}
			msg.Controls = append(msg.Controls, ctrl)
		}
	}

	switch op.Tag {
	case OpBindRequest:
		if !op.Constructed || len(op.Children) < 3 {
			return nil, errors.New(core.Tr("BindRequest 缺少必需字段", "BindRequest missing required fields"))
		}
		ver, err := decodeBERInt(op.Children[0].Bytes)
		if err != nil {
			return nil, fmt.Errorf(core.Tr("BindRequest.version 非法: %w", "Invalid BindRequest.version: %w"), err)
		}
		br := &BindRequest{
			Version: int(ver),
			Name:    string(op.Children[1].Bytes),
		}
		auth := op.Children[2]
		if auth.Class != ClassContext {
			return nil, errors.New(core.Tr("BindRequest.authentication 必须为 CONTEXT 标签", "BindRequest.authentication must use CONTEXT tag"))
		}
		switch auth.Tag {
		case AuthSimple:
			br.AuthKind = AuthSimple
			br.SimplePassword = string(auth.Bytes)
		case AuthSASL:
			br.AuthKind = AuthSASL
			if len(auth.Children) < 1 {
				return nil, errors.New(core.Tr("SaslCredentials 缺少 mechanism", "SaslCredentials missing mechanism"))
			}
			br.SASLMechanism = string(auth.Children[0].Bytes)
			if len(auth.Children) >= 2 {
				br.HasSASLCreds = true
				br.SASLCreds = append([]byte(nil), auth.Children[1].Bytes...)
			}
		default:
			br.AuthKind = auth.Tag
		}
		msg.BindReq = br

	case OpBindResponse:
		res, nextIdx, err := decodeLDAPResult(op.Children)
		if err != nil {
			return nil, err
		}
		br := &BindResponse{LDAPResult: res}
		if nextIdx < len(op.Children) && op.Children[nextIdx].Class == ClassContext && op.Children[nextIdx].Tag == 7 {
			br.HasServerSASLCreds = true
			br.ServerSASLCreds = append([]byte(nil), op.Children[nextIdx].Bytes...)
		}
		msg.BindResp = br

	case OpUnbindRequest:
		if op.Constructed || len(op.Bytes) != 0 {
			return nil, errors.New(core.Tr("UnbindRequest 必须为空 NULL", "UnbindRequest must be empty NULL"))
		}

	case OpSearchRequest:
		if !op.Constructed || len(op.Children) < 8 {
			return nil, fmt.Errorf(core.Tr("SearchRequest 字段不足: 需要 8，实际 %d", "SearchRequest too few fields: need 8, got %d"), len(op.Children))
		}
		scope, err := decodeBERInt(op.Children[1].Bytes)
		if err != nil {
			return nil, err
		}
		deref, err := decodeBERInt(op.Children[2].Bytes)
		if err != nil {
			return nil, err
		}
		sizeLimit, err := decodeBERInt(op.Children[3].Bytes)
		if err != nil {
			return nil, err
		}
		timeLimit, err := decodeBERInt(op.Children[4].Bytes)
		if err != nil {
			return nil, err
		}
		typesOnly, err := decodeBERBool(op.Children[5].Bytes)
		if err != nil {
			return nil, err
		}
		fl, err := decodeFilter(op.Children[6])
		if err != nil {
			return nil, fmt.Errorf(core.Tr("SearchRequest.filter 非法: %w", "Invalid SearchRequest.filter: %w"), err)
		}
		var attrs []string
		for _, an := range op.Children[7].Children {
			attrs = append(attrs, string(an.Bytes))
		}
		msg.SearchReq = &SearchRequest{
			BaseObject:   string(op.Children[0].Bytes),
			Scope:        int(scope),
			DerefAliases: int(deref),
			SizeLimit:    int(sizeLimit),
			TimeLimit:    int(timeLimit),
			TypesOnly:    typesOnly,
			Filter:       fl,
			Attributes:   attrs,
		}

	case OpSearchResultEntry:
		if !op.Constructed || len(op.Children) < 2 {
			return nil, errors.New(core.Tr("SearchResultEntry 缺少字段", "SearchResultEntry missing fields"))
		}
		se := &SearchResultEntry{ObjectName: string(op.Children[0].Bytes)}
		for _, pa := range op.Children[1].Children {
			attr, err := decodePartialAttribute(pa)
			if err != nil {
				return nil, err
			}
			se.Attributes = append(se.Attributes, attr)
		}
		msg.SearchEntry = se

	case OpSearchResultDone:
		res, _, err := decodeLDAPResult(op.Children)
		if err != nil {
			return nil, err
		}
		msg.SearchDone = &res

	case OpSearchResultReference:
		for _, u := range op.Children {
			msg.SearchRef = append(msg.SearchRef, string(u.Bytes))
		}

	case OpModifyRequest:
		if !op.Constructed || len(op.Children) < 2 {
			return nil, errors.New(core.Tr("ModifyRequest 缺少字段", "ModifyRequest missing fields"))
		}
		mr := &ModifyRequest{Object: string(op.Children[0].Bytes)}
		for _, ch := range op.Children[1].Children {
			if len(ch.Children) < 2 {
				return nil, errors.New(core.Tr("ModifyRequest.change 缺少字段", "ModifyRequest.change missing fields"))
			}
			opCode, err := decodeBERInt(ch.Children[0].Bytes)
			if err != nil {
				return nil, err
			}
			pa, err := decodePartialAttribute(ch.Children[1])
			if err != nil {
				return nil, err
			}
			mr.Changes = append(mr.Changes, ModifyChange{
				Operation: int(opCode),
				Type:      pa.Type,
				Values:    pa.Values,
			})
		}
		msg.ModifyReq = mr

	case OpModifyResponse:
		res, _, err := decodeLDAPResult(op.Children)
		if err != nil {
			return nil, err
		}
		msg.ModifyResp = &res

	case OpAddRequest:
		if !op.Constructed || len(op.Children) < 2 {
			return nil, errors.New(core.Tr("AddRequest 缺少字段", "AddRequest missing fields"))
		}
		ar := &AddRequest{Entry: string(op.Children[0].Bytes)}
		for _, a := range op.Children[1].Children {
			pa, err := decodePartialAttribute(a)
			if err != nil {
				return nil, err
			}
			ar.Attributes = append(ar.Attributes, pa)
		}
		msg.AddReq = ar

	case OpAddResponse:
		res, _, err := decodeLDAPResult(op.Children)
		if err != nil {
			return nil, err
		}
		msg.AddResp = &res

	case OpDelRequest:
		if op.Constructed {
			return nil, errors.New(core.Tr("DelRequest 必须为原始 OCTET STRING", "DelRequest must be primitive OCTET STRING"))
		}
		msg.DelDN = string(op.Bytes)

	case OpDelResponse:
		res, _, err := decodeLDAPResult(op.Children)
		if err != nil {
			return nil, err
		}
		msg.DelResp = &res

	case OpModifyDNRequest:
		if !op.Constructed || len(op.Children) < 3 {
			return nil, errors.New(core.Tr("ModifyDNRequest 缺少字段", "ModifyDNRequest missing fields"))
		}
		delOld, err := decodeBERBool(op.Children[2].Bytes)
		if err != nil {
			return nil, err
		}
		req := &ModifyDNRequest{
			Entry:        string(op.Children[0].Bytes),
			NewRDN:       string(op.Children[1].Bytes),
			DeleteOldRDN: delOld,
		}
		if len(op.Children) >= 4 && op.Children[3].Class == ClassContext && op.Children[3].Tag == 0 {
			req.HasSuperior = true
			req.NewSuperior = string(op.Children[3].Bytes)
		}
		msg.ModDNReq = req

	case OpModifyDNResponse:
		res, _, err := decodeLDAPResult(op.Children)
		if err != nil {
			return nil, err
		}
		msg.ModDNResp = &res

	case OpCompareRequest:
		if !op.Constructed || len(op.Children) < 2 || len(op.Children[1].Children) < 2 {
			return nil, errors.New(core.Tr("CompareRequest 缺少字段", "CompareRequest missing fields"))
		}
		msg.CompareReq = &CompareRequest{
			Entry: string(op.Children[0].Bytes),
			AVA: AVA{
				Attr:  string(op.Children[1].Children[0].Bytes),
				Value: string(op.Children[1].Children[1].Bytes),
			},
		}

	case OpCompareResponse:
		res, _, err := decodeLDAPResult(op.Children)
		if err != nil {
			return nil, err
		}
		msg.CompareResp = &res

	case OpAbandonRequest:
		id, err := decodeBERInt(op.Bytes)
		if err != nil {
			return nil, err
		}
		msg.AbandonID = int(id)

	case OpExtendedRequest:
		if !op.Constructed || len(op.Children) < 1 {
			return nil, errors.New(core.Tr("ExtendedRequest 缺少 requestName", "ExtendedRequest missing requestName"))
		}
		er := &ExtendedRequest{}
		for _, ch := range op.Children {
			if ch.Class == ClassContext && ch.Tag == 0 {
				er.Name = string(ch.Bytes)
			} else if ch.Class == ClassContext && ch.Tag == 1 {
				er.HasValue = true
				er.Value = append([]byte(nil), ch.Bytes...)
			}
		}
		if er.Name == "" {
			return nil, errors.New(core.Tr("ExtendedRequest.requestName 为空", "ExtendedRequest.requestName is empty"))
		}
		msg.ExtendedReq = er

	case OpExtendedResponse:
		res, nextIdx, err := decodeLDAPResult(op.Children)
		if err != nil {
			return nil, err
		}
		er := &ExtendedResponse{LDAPResult: res}
		for i := nextIdx; i < len(op.Children); i++ {
			ch := op.Children[i]
			if ch.Class == ClassContext && ch.Tag == 10 {
				er.Name = string(ch.Bytes)
			} else if ch.Class == ClassContext && ch.Tag == 11 {
				er.HasValue = true
				er.Value = append([]byte(nil), ch.Bytes...)
			}
		}
		msg.ExtendedResp = er

	case OpIntermediateResponse:
		ir := &IntermediateResponse{}
		for _, ch := range op.Children {
			if ch.Class == ClassContext && ch.Tag == 0 {
				ir.Name = string(ch.Bytes)
			} else if ch.Class == ClassContext && ch.Tag == 1 {
				ir.HasValue = true
				ir.Value = append([]byte(nil), ch.Bytes...)
			}
		}
		msg.InterResp = ir

	default:
		return nil, fmt.Errorf(core.Tr("未识别的 LDAP protocolOp 标签: [APPLICATION %d]", "Unrecognized LDAP protocolOp tag: [APPLICATION %d]"), op.Tag)
	}
	return msg, nil
}

func decodeLDAPResult(ch []BERNode) (LDAPResult, int, error) {
	if len(ch) < 3 {
		return LDAPResult{}, 0, fmt.Errorf(core.Tr("LDAPResult 字段不足: 需要 >=3，实际 %d", "LDAPResult too few fields: need >=3, got %d"), len(ch))
	}
	code, err := decodeBERInt(ch[0].Bytes)
	if err != nil {
		return LDAPResult{}, 0, fmt.Errorf(core.Tr("LDAPResult.resultCode 非法: %w", "Invalid LDAPResult.resultCode: %w"), err)
	}
	res := LDAPResult{
		ResultCode:        int(code),
		MatchedDN:         string(ch[1].Bytes),
		DiagnosticMessage: string(ch[2].Bytes),
	}
	idx := 3
	if idx < len(ch) && ch[idx].Class == ClassContext && ch[idx].Tag == 3 {
		for _, u := range ch[idx].Children {
			res.Referrals = append(res.Referrals, string(u.Bytes))
		}
		idx++
	}
	return res, idx, nil
}

func decodePartialAttribute(n BERNode) (PartialAttribute, error) {
	if len(n.Children) < 2 {
		return PartialAttribute{}, errors.New(core.Tr("PartialAttribute 缺少 type 或 vals", "PartialAttribute missing type or vals"))
	}
	pa := PartialAttribute{Type: string(n.Children[0].Bytes)}
	for _, v := range n.Children[1].Children {
		pa.Values = append(pa.Values, string(v.Bytes))
	}
	return pa, nil
}

func decodeFilter(n BERNode) (*Filter, error) {
	if n.Class != ClassContext {
		return nil, fmt.Errorf(core.Tr("Filter 必须使用 CONTEXT 标签，实际 class=%d tag=%d", "Filter must use CONTEXT tag, got class=%d tag=%d"), n.Class, n.Tag)
	}
	switch n.Tag {
	case FilterAnd, FilterOr:
		if !n.Constructed || len(n.Children) == 0 {
			return nil, errors.New(core.Tr("AND/OR 过滤器为空", "AND/OR filter is empty"))
		}
		f := &Filter{Kind: n.Tag}
		for _, ch := range n.Children {
			sub, err := decodeFilter(ch)
			if err != nil {
				return nil, err
			}
			f.Children = append(f.Children, sub)
		}
		return f, nil
	case FilterNot:
		if !n.Constructed || len(n.Children) != 1 {
			return nil, errors.New(core.Tr("NOT 过滤器必须包裹单个子过滤器", "NOT filter must wrap a single child filter"))
		}
		sub, err := decodeFilter(n.Children[0])
		if err != nil {
			return nil, err
		}
		return &Filter{Kind: FilterNot, Children: []*Filter{sub}}, nil
	case FilterEqualityMatch, FilterGreaterOrEqual, FilterLessOrEqual, FilterApproxMatch:
		if !n.Constructed || len(n.Children) < 2 {
			return nil, errors.New(core.Tr("AVA 过滤器缺少 attributeDesc 或 assertionValue", "AVA filter missing attributeDesc or assertionValue"))
		}
		return &Filter{
			Kind:  n.Tag,
			Attr:  string(n.Children[0].Bytes),
			Value: string(n.Children[1].Bytes),
		}, nil
	case FilterPresent:
		return &Filter{Kind: FilterPresent, Attr: string(n.Bytes)}, nil
	case FilterSubstrings:
		if !n.Constructed || len(n.Children) < 2 {
			return nil, errors.New(core.Tr("SubstringFilter 缺少 type 或 substrings", "SubstringFilter missing type or substrings"))
		}
		f := &Filter{Kind: FilterSubstrings, Attr: string(n.Children[0].Bytes)}
		for _, p := range n.Children[1].Children {
			if p.Class != ClassContext || p.Tag < 0 || p.Tag > 2 {
				return nil, fmt.Errorf(core.Tr("SubstringFilter 子项标签非法: %d", "Invalid SubstringFilter choice tag: %d"), p.Tag)
			}
			f.Substrings = append(f.Substrings, SubstringPart{Kind: p.Tag, Value: string(p.Bytes)})
		}
		if len(f.Substrings) == 0 {
			return nil, errors.New(core.Tr("SubstringFilter 子项列表为空", "SubstringFilter item list is empty"))
		}
		return f, nil
	case FilterExtensibleMatch:
		f := &Filter{Kind: FilterExtensibleMatch}
		hasVal := false
		for _, ch := range n.Children {
			if ch.Class != ClassContext {
				continue
			}
			switch ch.Tag {
			case 1:
				f.MatchingRule = string(ch.Bytes)
			case 2:
				f.Attr = string(ch.Bytes)
			case 3:
				f.Value = string(ch.Bytes)
				hasVal = true
			case 4:
				v, err := decodeBERBool(ch.Bytes)
				if err != nil {
					return nil, err
				}
				f.DNAttributes = v
			}
		}
		if !hasVal {
			return nil, errors.New(core.Tr("MatchingRuleAssertion 缺少 matchValue", "MatchingRuleAssertion missing matchValue"))
		}
		if f.Attr == "" && f.MatchingRule == "" {
			return nil, errors.New(core.Tr("MatchingRuleAssertion 必须提供 type 或 matchingRule", "MatchingRuleAssertion must provide type or matchingRule"))
		}
		return f, nil
	default:
		return nil, fmt.Errorf(core.Tr("不支持的过滤器标签: [CONTEXT %d]", "Unsupported filter tag: [CONTEXT %d]"), n.Tag)
	}
}

// --- RFC 4515 Filter String Parser ---

// ParseFilter parses an RFC 4515 search filter string into a Filter AST.
func ParseFilter(s string) (*Filter, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New(core.Tr("过滤器为空", "Filter is empty"))
	}
	p := &filterParser{s: s}
	f, err := p.parseFilter()
	if err != nil {
		return nil, err
	}
	if p.pos != len(p.s) {
		return nil, fmt.Errorf(core.Tr("过滤器末尾存在多余字符: %q", "Unexpected trailing characters in filter: %q"), p.s[p.pos:])
	}
	return f, nil
}

type filterParser struct {
	s   string
	pos int
}

func (p *filterParser) parseFilter() (*Filter, error) {
	if p.pos >= len(p.s) || p.s[p.pos] != '(' {
		return nil, fmt.Errorf(core.Tr("位置 %d 期望 '('", "Expected '(' at position %d"), p.pos)
	}
	p.pos++
	if p.pos >= len(p.s) {
		return nil, errors.New(core.Tr("过滤器未闭合", "Unterminated filter"))
	}
	var f *Filter
	var err error
	switch p.s[p.pos] {
	case '&':
		p.pos++
		children, cerr := p.parseFilterList()
		if cerr != nil {
			return nil, cerr
		}
		f = &Filter{Kind: FilterAnd, Children: children}
	case '|':
		p.pos++
		children, cerr := p.parseFilterList()
		if cerr != nil {
			return nil, cerr
		}
		f = &Filter{Kind: FilterOr, Children: children}
	case '!':
		p.pos++
		child, cerr := p.parseFilter()
		if cerr != nil {
			return nil, cerr
		}
		f = &Filter{Kind: FilterNot, Children: []*Filter{child}}
	default:
		f, err = p.parseItem()
		if err != nil {
			return nil, err
		}
	}
	if p.pos >= len(p.s) || p.s[p.pos] != ')' {
		return nil, fmt.Errorf(core.Tr("位置 %d 期望 ')'", "Expected ')' at position %d"), p.pos)
	}
	p.pos++
	return f, nil
}

func (p *filterParser) parseFilterList() ([]*Filter, error) {
	var list []*Filter
	for p.pos < len(p.s) && p.s[p.pos] == '(' {
		ch, err := p.parseFilter()
		if err != nil {
			return nil, err
		}
		list = append(list, ch)
	}
	if len(list) == 0 {
		return nil, fmt.Errorf(core.Tr("位置 %d 布尔组合过滤器缺少子条件", "Boolean filter missing child condition at position %d"), p.pos)
	}
	return list, nil
}

func (p *filterParser) parseItem() (*Filter, error) {
	// Scan until closing ')' at this level (respecting backslash escapes? RFC 4515 forbids raw ')' in values).
	end := strings.IndexByte(p.s[p.pos:], ')')
	if end < 0 {
		return nil, errors.New(core.Tr("过滤器条件缺少 ')'", "Filter item missing ')'"))
	}
	body := p.s[p.pos : p.pos+end]
	p.pos += end
	eqIdx := strings.IndexByte(body, '=')
	if eqIdx < 0 {
		return nil, fmt.Errorf(core.Tr("过滤器条件 %q 缺少 '='", "Filter item %q missing '='"), body)
	}
	lhs := body[:eqIdx]
	rhs := body[eqIdx+1:]

	// Determine operator
	var op string
	if strings.HasSuffix(lhs, ">") {
		op = ">="
		lhs = lhs[:len(lhs)-1]
	} else if strings.HasSuffix(lhs, "<") {
		op = "<="
		lhs = lhs[:len(lhs)-1]
	} else if strings.HasSuffix(lhs, "~") {
		op = "~="
		lhs = lhs[:len(lhs)-1]
	} else if strings.HasSuffix(lhs, ":") {
		op = ":="
		lhs = lhs[:len(lhs)-1]
	} else {
		op = "="
	}

	if op == ":=" {
		val, err := unescapeFilterValue(rhs)
		if err != nil {
			return nil, err
		}
		return parseExtensibleLHS(lhs, val)
	}

	attr := strings.TrimSpace(lhs)
	if attr == "" {
		return nil, fmt.Errorf(core.Tr("过滤器条件 %q 缺少属性名", "Filter item %q missing attribute name"), body)
	}

	switch op {
	case ">=":
		v, err := unescapeFilterValue(rhs)
		if err != nil {
			return nil, err
		}
		return &Filter{Kind: FilterGreaterOrEqual, Attr: attr, Value: v}, nil
	case "<=":
		v, err := unescapeFilterValue(rhs)
		if err != nil {
			return nil, err
		}
		return &Filter{Kind: FilterLessOrEqual, Attr: attr, Value: v}, nil
	case "~=":
		v, err := unescapeFilterValue(rhs)
		if err != nil {
			return nil, err
		}
		return &Filter{Kind: FilterApproxMatch, Attr: attr, Value: v}, nil
	default: // "="
		if rhs == "*" {
			return &Filter{Kind: FilterPresent, Attr: attr}, nil
		}
		if strings.ContainsRune(rhs, '*') {
			segs := strings.Split(rhs, "*")
			var parts []SubstringPart
			for i, seg := range segs {
				if seg == "" {
					continue
				}
				u, err := unescapeFilterValue(seg)
				if err != nil {
					return nil, err
				}
				kind := SubstringAny
				if i == 0 {
					kind = SubstringInitial
				} else if i == len(segs)-1 {
					kind = SubstringFinal
				}
				parts = append(parts, SubstringPart{Kind: kind, Value: u})
			}
			if len(parts) == 0 {
				return &Filter{Kind: FilterPresent, Attr: attr}, nil
			}
			return &Filter{Kind: FilterSubstrings, Attr: attr, Substrings: parts}, nil
		}
		v, err := unescapeFilterValue(rhs)
		if err != nil {
			return nil, err
		}
		return &Filter{Kind: FilterEqualityMatch, Attr: attr, Value: v}, nil
	}
}

func parseExtensibleLHS(lhs, val string) (*Filter, error) {
	f := &Filter{Kind: FilterExtensibleMatch, Value: val}
	if lhs == "" {
		return nil, errors.New(core.Tr("可扩展匹配过滤器缺少属性名或匹配规则", "Extensible match filter missing attribute name or matching rule"))
	}
	parts := strings.Split(lhs, ":")
	for i, part := range parts {
		if part == "" {
			continue
		}
		if i == 0 {
			f.Attr = part
			continue
		}
		if strings.EqualFold(part, "dn") {
			f.DNAttributes = true
			continue
		}
		f.MatchingRule = part
	}
	if f.Attr == "" && f.MatchingRule == "" {
		return nil, errors.New(core.Tr("可扩展匹配过滤器必须提供属性名或 matchingRule OID", "Extensible match filter must provide attribute name or matchingRule OID"))
	}
	return f, nil
}

func unescapeFilterValue(raw string) (string, error) {
	if !strings.ContainsRune(raw, '\\') {
		if strings.ContainsAny(raw, "()") {
			return "", fmt.Errorf(core.Tr("过滤器值包含未转义括号: %q", "Filter value contains unescaped parenthesis: %q"), raw)
		}
		return raw, nil
	}
	out := make([]byte, 0, len(raw))
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == '\\' {
			if i+2 >= len(raw) {
				return "", fmt.Errorf(core.Tr("过滤器转义序列不完整: %q", "Incomplete filter escape sequence: %q"), raw[i:])
			}
			b, err := hex.DecodeString(raw[i+1 : i+3])
			if err != nil {
				return "", fmt.Errorf(core.Tr("过滤器转义序列非法 '\\%s'", "Invalid filter escape sequence '\\%s'"), raw[i+1:i+3])
			}
			out = append(out, b[0])
			i += 2
			continue
		}
		if c == '(' || c == ')' {
			return "", fmt.Errorf(core.Tr("过滤器值包含未转义括号: %q", "Filter value contains unescaped parenthesis: %q"), raw)
		}
		out = append(out, c)
	}
	return string(out), nil
}

// --- RFC 4514 DN Helpers ---

// SplitRDNs splits a DN string into RDN components respecting backslash escapes.
func SplitRDNs(dn string) ([]string, error) {
	dn = strings.TrimSpace(dn)
	if dn == "" {
		return nil, nil
	}
	var parts []string
	var cur strings.Builder
	escaped := false
	for i := 0; i < len(dn); i++ {
		c := dn[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' {
			cur.WriteByte(c)
			escaped = true
			continue
		}
		if c == ',' {
			seg := strings.TrimSpace(cur.String())
			if seg == "" {
				return nil, fmt.Errorf(core.Tr("DN 语法非法: 空 RDN (%q)", "Invalid DN syntax: empty RDN (%q)"), dn)
			}
			parts = append(parts, seg)
			cur.Reset()
			continue
		}
		cur.WriteByte(c)
	}
	if escaped {
		return nil, fmt.Errorf(core.Tr("DN 语法非法: 末尾悬挂转义符 (%q)", "Invalid DN syntax: dangling trailing escape (%q)"), dn)
	}
	seg := strings.TrimSpace(cur.String())
	if seg == "" {
		return nil, fmt.Errorf(core.Tr("DN 语法非法: 末尾空 RDN (%q)", "Invalid DN syntax: trailing empty RDN (%q)"), dn)
	}
	parts = append(parts, seg)
	return parts, nil
}

// ParseRDN parses a single RDN like "uid=alice" (or multi-valued first component) into (attr, value).
func ParseRDN(rdn string) (string, string, error) {
	rdn = strings.TrimSpace(rdn)
	eq := strings.IndexByte(rdn, '=')
	if eq <= 0 {
		return "", "", fmt.Errorf(core.Tr("RDN 语法非法: %q", "Invalid RDN syntax: %q"), rdn)
	}
	attr := strings.TrimSpace(rdn[:eq])
	val := strings.TrimSpace(rdn[eq+1:])
	if attr == "" || val == "" {
		return "", "", fmt.Errorf(core.Tr("RDN 属性或值为空: %q", "RDN attribute or value is empty: %q"), rdn)
	}
	return attr, val, nil
}

// ValidateDN verifies basic RFC 4514 DN syntax (empty DN represents RootDSE and is valid).
func ValidateDN(dn string) error {
	dn = strings.TrimSpace(dn)
	if dn == "" {
		return nil
	}
	parts, err := SplitRDNs(dn)
	if err != nil {
		return err
	}
	for _, r := range parts {
		if _, _, err := ParseRDN(r); err != nil {
			return err
		}
	}
	return nil
}

// NormalizeDN returns a canonical lowercase key for case-insensitive DN comparison.
func NormalizeDN(dn string) string {
	parts, err := SplitRDNs(dn)
	if err != nil || len(parts) == 0 {
		return strings.ToLower(strings.TrimSpace(dn))
	}
	norm := make([]string, 0, len(parts))
	for _, p := range parts {
		attr, val, err := ParseRDN(p)
		if err != nil {
			norm = append(norm, strings.ToLower(strings.TrimSpace(p)))
		} else {
			norm = append(norm, strings.ToLower(attr)+"="+strings.ToLower(val))
		}
	}
	return strings.Join(norm, ",")
}

// ParentDN returns the immediate superior DN (empty string for top-level single-RDN entries).
func ParentDN(dn string) string {
	parts, err := SplitRDNs(dn)
	if err != nil || len(parts) <= 1 {
		return ""
	}
	return strings.Join(parts[1:], ",")
}

// FirstRDN returns the leftmost RDN component of dn.
func FirstRDN(dn string) string {
	parts, err := SplitRDNs(dn)
	if err != nil || len(parts) == 0 {
		return strings.TrimSpace(dn)
	}
	return parts[0]
}

// ParseResultCode parses a decimal or 0x-hex LDAP result code string (used by fault injection).
func ParseResultCode(s string) (int, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, false
	}
	if strings.HasPrefix(strings.ToLower(s), "0x") {
		v, err := strconv.ParseInt(s[2:], 16, 32)
		return int(v), err == nil
	}
	v, err := strconv.Atoi(s)
	return v, err == nil
}
