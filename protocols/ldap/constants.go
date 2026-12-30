package ldap

import (
	"fmt"

	"protosim/core"
)

const (
	ProtocolID           = "ldap"
	DefaultPort          = 389
	DefaultLDAPSPort     = 636
	ServerConfigFileName = "ldap-server.json"
	CertsDirName         = "ldap-certs"
	LDAPVersion3         = 3
	MaxFrameSize         = 16 * 1024 * 1024 // 16 MiB defensive BER frame limit
)

// RFC 4511 Appendix B protocolOp APPLICATION tag numbers.
const (
	OpBindRequest           = 0
	OpBindResponse          = 1
	OpUnbindRequest         = 2
	OpSearchRequest         = 3
	OpSearchResultEntry     = 4
	OpSearchResultDone      = 5
	OpModifyRequest         = 6
	OpModifyResponse        = 7
	OpAddRequest            = 8
	OpAddResponse           = 9
	OpDelRequest            = 10
	OpDelResponse           = 11
	OpModifyDNRequest       = 12
	OpModifyDNResponse      = 13
	OpCompareRequest        = 14
	OpCompareResponse       = 15
	OpAbandonRequest        = 16
	OpSearchResultReference = 19
	OpExtendedRequest       = 23
	OpExtendedResponse      = 24
	OpIntermediateResponse  = 25
)

// RFC 4511 §4.5.1 Filter CONTEXT tag numbers.
const (
	FilterAnd             = 0
	FilterOr              = 1
	FilterNot             = 2
	FilterEqualityMatch   = 3
	FilterSubstrings      = 4
	FilterGreaterOrEqual  = 5
	FilterLessOrEqual     = 6
	FilterPresent         = 7
	FilterApproxMatch     = 8
	FilterExtensibleMatch = 9
)

// SubstringFilter CHOICE CONTEXT tags.
const (
	SubstringInitial = 0
	SubstringAny     = 1
	SubstringFinal   = 2
)

// Bind AuthenticationChoice CONTEXT tags.
const (
	AuthSimple = 0
	AuthSASL   = 3
)

// SearchRequest scope values.
const (
	ScopeBaseObject   = 0
	ScopeSingleLevel  = 1
	ScopeWholeSubtree = 2
)

// SearchRequest derefAliases values.
const (
	DerefNever           = 0
	DerefInSearching     = 1
	DerefFindingBaseObj  = 2
	DerefAlways          = 3
)

// ModifyRequest change operation values.
const (
	ModifyAdd     = 0
	ModifyDelete  = 1
	ModifyReplace = 2
)

// Standard LDAP Extended / Unsolicited OIDs.
const (
	OIDNoticeOfDisconnection = "1.3.6.1.4.1.1466.20036" // RFC 4511 §4.4.1
	OIDStartTLS              = "1.3.6.1.4.1.1466.20037" // RFC 4511 §4.14
	OIDWhoAmI                = "1.3.6.1.4.1.4203.1.11.3" // RFC 4532
)

// RFC 4511 §4.1.9 & Appendix A Result Codes.
const (
	ResultSuccess                      = 0
	ResultOperationsError              = 1
	ResultProtocolError                = 2
	ResultTimeLimitExceeded            = 3
	ResultSizeLimitExceeded            = 4
	ResultCompareFalse                 = 5
	ResultCompareTrue                  = 6
	ResultAuthMethodNotSupported       = 7
	ResultStrongerAuthRequired         = 8
	ResultReferral                     = 10
	ResultAdminLimitExceeded           = 11
	ResultUnavailableCriticalExtension = 12
	ResultConfidentialityRequired      = 13
	ResultSASLBindInProgress           = 14
	ResultNoSuchAttribute              = 16
	ResultUndefinedAttributeType       = 17
	ResultInappropriateMatching        = 18
	ResultConstraintViolation          = 19
	ResultAttributeOrValueExists       = 20
	ResultInvalidAttributeSyntax       = 21
	ResultNoSuchObject                 = 32
	ResultAliasProblem                 = 33
	ResultInvalidDNSyntax              = 34
	ResultAliasDereferencingProblem    = 36
	ResultInappropriateAuthentication  = 48
	ResultInvalidCredentials           = 49
	ResultInsufficientAccessRights     = 50
	ResultBusy                         = 51
	ResultUnavailable                  = 52
	ResultUnwillingToPerform           = 53
	ResultLoopDetect                   = 54
	ResultNamingViolation              = 64
	ResultObjectClassViolation         = 65
	ResultNotAllowedOnNonLeaf          = 66
	ResultNotAllowedOnRDN              = 67
	ResultEntryAlreadyExists           = 68
	ResultObjectClassModsProhibited    = 69
	ResultAffectsMultipleDSAs          = 71
	ResultOther                        = 80
)

var resultCodeMap = map[int]struct {
	name   string
	desc   string
	descEn string
}{
	ResultSuccess:                      {"success", "成功", "success"},
	ResultOperationsError:              {"operationsError", "操作顺序错误", "operations error"},
	ResultProtocolError:                {"protocolError", "协议/编码错误", "protocol/encoding error"},
	ResultTimeLimitExceeded:            {"timeLimitExceeded", "超过时间限制", "time limit exceeded"},
	ResultSizeLimitExceeded:            {"sizeLimitExceeded", "超过条目数量限制", "size limit exceeded"},
	ResultCompareFalse:                 {"compareFalse", "比较结果为假", "compare false"},
	ResultCompareTrue:                  {"compareTrue", "比较结果为真", "compare true"},
	ResultAuthMethodNotSupported:       {"authMethodNotSupported", "不支持的认证方式", "auth method not supported"},
	ResultStrongerAuthRequired:         {"strongerAuthRequired", "需要更强认证", "stronger auth required"},
	ResultReferral:                     {"referral", "引荐到其他服务器", "referral"},
	ResultAdminLimitExceeded:           {"adminLimitExceeded", "超过管理限制", "admin limit exceeded"},
	ResultUnavailableCriticalExtension: {"unavailableCriticalExtension", "不支持关键扩展控件", "unavailable critical extension"},
	ResultConfidentialityRequired:      {"confidentialityRequired", "需要传输加密 (TLS)", "confidentiality required (TLS)"},
	ResultSASLBindInProgress:           {"saslBindInProgress", "SASL 认证进行中", "SASL bind in progress"},
	ResultNoSuchAttribute:              {"noSuchAttribute", "属性或属性值不存在", "no such attribute or value"},
	ResultUndefinedAttributeType:       {"undefinedAttributeType", "未定义的属性类型", "undefined attribute type"},
	ResultInappropriateMatching:        {"inappropriateMatching", "不匹配的规则", "inappropriate matching"},
	ResultConstraintViolation:          {"constraintViolation", "违反约束", "constraint violation"},
	ResultAttributeOrValueExists:       {"attributeOrValueExists", "属性或值已存在", "attribute or value exists"},
	ResultInvalidAttributeSyntax:       {"invalidAttributeSyntax", "属性值语法非法", "invalid attribute syntax"},
	ResultNoSuchObject:                 {"noSuchObject", "目标条目或父条目不存在", "target or parent entry does not exist"},
	ResultAliasProblem:                 {"aliasProblem", "别名问题", "alias problem"},
	ResultInvalidDNSyntax:              {"invalidDNSyntax", "DN 语法非法", "invalid DN syntax"},
	ResultAliasDereferencingProblem:    {"aliasDereferencingProblem", "别名解引用失败", "alias dereferencing problem"},
	ResultInappropriateAuthentication:  {"inappropriateAuthentication", "不适当的认证", "inappropriate authentication"},
	ResultInvalidCredentials:           {"invalidCredentials", "凭证无效 (DN/密码错误)", "invalid credentials"},
	ResultInsufficientAccessRights:     {"insufficientAccessRights", "权限不足", "insufficient access rights"},
	ResultBusy:                         {"busy", "服务繁忙", "server busy"},
	ResultUnavailable:                  {"unavailable", "服务不可用", "service unavailable"},
	ResultUnwillingToPerform:           {"unwillingToPerform", "拒绝执行", "unwilling to perform"},
	ResultLoopDetect:                   {"loopDetect", "检测到循环", "loop detected"},
	ResultNamingViolation:              {"namingViolation", "违反命名约束", "naming violation"},
	ResultObjectClassViolation:         {"objectClassViolation", "违反 objectClass 约束", "objectClass violation"},
	ResultNotAllowedOnNonLeaf:          {"notAllowedOnNonLeaf", "非叶节点不允许删除", "not allowed on non-leaf"},
	ResultNotAllowedOnRDN:              {"notAllowedOnRDN", "不允许删除 RDN 属性值", "not allowed on RDN"},
	ResultEntryAlreadyExists:           {"entryAlreadyExists", "条目已存在", "entry already exists"},
	ResultObjectClassModsProhibited:    {"objectClassModsProhibited", "禁止破坏 objectClass", "objectClass mods prohibited"},
	ResultAffectsMultipleDSAs:          {"affectsMultipleDSAs", "跨多个 DSA", "affects multiple DSAs"},
	ResultOther:                        {"other", "内部错误", "internal error"},
}

// ResultCodeName returns the RFC 4511 symbolic name for code.
func ResultCodeName(code int) string {
	if info, ok := resultCodeMap[code]; ok {
		return info.name
	}
	return fmt.Sprintf("unknown(%d)", code)
}

// ResultCodeText returns a readable "code name (中文说明)" description.
func ResultCodeText(code int) string {
	if info, ok := resultCodeMap[code]; ok {
		return fmt.Sprintf("%d %s (%s)", code, info.name, core.Tr(info.desc, info.descEn))
	}
	return fmt.Sprintf(core.Tr("%d unknown (未知结果码)", "%d unknown (unknown result code)"), code)
}

// IsNonErrorResult reports whether code is a non-error result per RFC 4511 Appendix A.1.
func IsNonErrorResult(code int) bool {
	switch code {
	case ResultSuccess, ResultCompareFalse, ResultCompareTrue, ResultReferral, ResultSASLBindInProgress:
		return true
	default:
		return false
	}
}

// OpName returns the LDAPv3 protocolOp name for an APPLICATION tag number.
func OpName(tag int) string {
	switch tag {
	case OpBindRequest:
		return "BindRequest"
	case OpBindResponse:
		return "BindResponse"
	case OpUnbindRequest:
		return "UnbindRequest"
	case OpSearchRequest:
		return "SearchRequest"
	case OpSearchResultEntry:
		return "SearchResultEntry"
	case OpSearchResultDone:
		return "SearchResultDone"
	case OpModifyRequest:
		return "ModifyRequest"
	case OpModifyResponse:
		return "ModifyResponse"
	case OpAddRequest:
		return "AddRequest"
	case OpAddResponse:
		return "AddResponse"
	case OpDelRequest:
		return "DelRequest"
	case OpDelResponse:
		return "DelResponse"
	case OpModifyDNRequest:
		return "ModifyDNRequest"
	case OpModifyDNResponse:
		return "ModifyDNResponse"
	case OpCompareRequest:
		return "CompareRequest"
	case OpCompareResponse:
		return "CompareResponse"
	case OpAbandonRequest:
		return "AbandonRequest"
	case OpSearchResultReference:
		return "SearchResultReference"
	case OpExtendedRequest:
		return "ExtendedRequest"
	case OpExtendedResponse:
		return "ExtendedResponse"
	case OpIntermediateResponse:
		return "IntermediateResponse"
	default:
		return fmt.Sprintf("UnknownOp(%d)", tag)
	}
}

// ScopeName returns a human-readable SearchRequest scope label.
func ScopeName(scope int) string {
	switch scope {
	case ScopeBaseObject:
		return "baseObject(0)"
	case ScopeSingleLevel:
		return "singleLevel(1)"
	case ScopeWholeSubtree:
		return "wholeSubtree(2)"
	default:
		return fmt.Sprintf("unknown(%d)", scope)
	}
}

// DerefName returns a human-readable derefAliases label.
func DerefName(deref int) string {
	switch deref {
	case DerefNever:
		return "neverDerefAliases(0)"
	case DerefInSearching:
		return "derefInSearching(1)"
	case DerefFindingBaseObj:
		return "derefFindingBaseObj(2)"
	case DerefAlways:
		return "derefAlways(3)"
	default:
		return fmt.Sprintf("unknown(%d)", deref)
	}
}

// ModifyOpName returns a human-readable ModifyRequest change operation label.
func ModifyOpName(op int) string {
	switch op {
	case ModifyAdd:
		return "add(0)"
	case ModifyDelete:
		return "delete(1)"
	case ModifyReplace:
		return "replace(2)"
	default:
		return fmt.Sprintf("unknown(%d)", op)
	}
}
