package xmpp

import "protosim/core"

const (
	ProtocolID           = "xmpp"
	DefaultPort          = 5222
	ServerConfigFileName = "xmpp-server.json"
	DefaultCertsDirName  = "xmpp-certs"
	DefaultDomain        = "example.com"
	DefaultLang          = "en"
)

// XMPP XML namespaces (RFC 6120 / RFC 6121 / XEP-0199 / XEP-0030).
const (
	NSClient     = "jabber:client"
	NSStreams    = "http://etherx.jabber.org/streams"
	NSTLS        = "urn:ietf:params:xml:ns:xmpp-tls"
	NSSASL       = "urn:ietf:params:xml:ns:xmpp-sasl"
	NSBind       = "urn:ietf:params:xml:ns:xmpp-bind"
	NSSession    = "urn:ietf:params:xml:ns:xmpp-session"
	NSStreamErr  = "urn:ietf:params:xml:ns:xmpp-streams"
	NSStanzaErr  = "urn:ietf:params:xml:ns:xmpp-stanzas"
	NSRoster     = "jabber:iq:roster"
	NSPing       = "urn:xmpp:ping"
	NSDiscoInfo  = "http://jabber.org/protocol/disco#info"
	NSDiscoItems = "http://jabber.org/protocol/disco#items"
)

// TLS policy values.
const (
	TLSPolicyOptional = "optional"
	TLSPolicyRequired = "required"
	TLSPolicyDisabled = "disabled"
)

// Client TLS modes.
const (
	ClientTLSAuto     = "auto"
	ClientTLSStartTLS = "starttls"
	ClientTLSDisabled = "disabled"
)

// SASL mechanisms supported by this plugin.
const (
	SASLScramSHA1 = "SCRAM-SHA-1"
	SASLPlain     = "PLAIN"
	SASLAuto      = "auto"
)

var streamErrorDesc = map[string]struct{ zh, en string }{
	"bad-format":               {"XML 格式无法解析", "Malformed XML format"},
	"bad-namespace-prefix":     {"不支持或缺失的命名空间前缀", "Unsupported or missing namespace prefix"},
	"conflict":                 {"会话或流冲突", "Session or stream conflict"},
	"connection-timeout":       {"连接超时", "Connection timeout"},
	"host-gone":                {"目标域名已停用", "Target domain no longer served"},
	"host-unknown":             {"未知目标域名", "Unknown target domain"},
	"improper-addressing":      {"地址属性缺失或非法", "Missing or invalid addressing attribute"},
	"internal-server-error":    {"服务端内部错误", "Internal server error"},
	"invalid-from":             {"非法 from 属性", "Invalid from attribute"},
	"invalid-namespace":        {"非法命名空间", "Invalid namespace"},
	"invalid-xml":              {"非法 XML 内容", "Invalid XML content"},
	"not-authorized":           {"未认证或未绑定即发送节", "Stanza sent before auth or bind"},
	"not-well-formed":          {"XML 语法不完整", "XML is not well-formed"},
	"policy-violation":         {"违反策略限制", "Policy violation"},
	"remote-connection-failed": {"远端连接失败", "Remote connection failed"},
	"reset":                    {"服务端要求重置流", "Server requested stream reset"},
	"resource-constraint":      {"系统资源受限", "System resource constraint"},
	"restricted-xml":           {"包含受限 XML 语法 (注释/DTD/PI)", "Contains restricted XML syntax (comment/DTD/PI)"},
	"see-other-host":           {"重定向至其他主机", "Redirect to another host"},
	"system-shutdown":          {"服务端正在关闭", "Server shutting down"},
	"undefined-condition":      {"未定义流错误", "Undefined stream error"},
	"unsupported-encoding":     {"不支持的字符编码", "Unsupported character encoding"},
	"unsupported-feature":      {"不支持的必选流特性", "Unsupported required stream feature"},
	"unsupported-stanza-type":  {"不支持的顶层节类型", "Unsupported top-level stanza type"},
	"unsupported-version":      {"不支持的 XMPP 流版本", "Unsupported XMPP stream version"},
}

var saslErrorDesc = map[string]struct{ zh, en string }{
	"aborted":                {"客户端中止认证", "Client aborted authentication"},
	"account-disabled":       {"账号已禁用", "Account disabled"},
	"credentials-expired":    {"凭证已过期", "Credentials expired"},
	"encryption-required":    {"必须先通过 STARTTLS 加密通道", "STARTTLS encryption required first"},
	"incorrect-encoding":     {"Base64 编码错误", "Incorrect Base64 encoding"},
	"invalid-authzid":        {"授权身份非法", "Invalid authorization identity"},
	"invalid-mechanism":      {"不支持的 SASL 认证机制", "Unsupported SASL mechanism"},
	"malformed-request":      {"SASL 请求格式错误", "Malformed SASL request"},
	"mechanism-too-weak":     {"所选认证机制强度不足", "Selected authentication mechanism too weak"},
	"not-authorized":         {"用户名或密码错误", "Invalid username or password"},
	"temporary-auth-failure": {"临时认证故障", "Temporary authentication failure"},
}

var stanzaErrorDesc = map[string]struct{ zh, en string }{
	"bad-request":             {"请求语法或参数错误", "Bad request syntax or parameters"},
	"conflict":                {"资源或标识冲突", "Resource or identifier conflict"},
	"feature-not-implemented": {"功能未实现", "Feature not implemented"},
	"forbidden":               {"权限不足", "Forbidden"},
	"gone":                    {"目标已永久移除", "Target permanently removed"},
	"internal-server-error":   {"服务端内部错误", "Internal server error"},
	"item-not-found":          {"目标对象不存在", "Item not found"},
	"jid-malformed":           {"JID 格式非法", "Malformed JID"},
	"not-acceptable":          {"请求内容不被接受", "Request not acceptable"},
	"not-allowed":             {"操作不允许", "Operation not allowed"},
	"not-authorized":          {"未授权访问", "Not authorized"},
	"policy-violation":        {"违反策略", "Policy violation"},
	"recipient-unavailable":   {"接收方当前不可达", "Recipient currently unavailable"},
	"redirect":                {"目标已临时重定向", "Target temporarily redirected"},
	"registration-required":   {"需要注册账户", "Registration required"},
	"remote-server-not-found": {"远端服务器未找到", "Remote server not found"},
	"remote-server-timeout":   {"远端服务器超时", "Remote server timeout"},
	"resource-constraint":     {"资源受限", "Resource constraint"},
	"service-unavailable":     {"服务不可用", "Service unavailable"},
	"subscription-required":   {"需要订阅关系", "Subscription required"},
	"undefined-condition":     {"未定义节错误", "Undefined stanza error"},
	"unexpected-request":      {"当前状态不支持该请求", "Unexpected request in current state"},
}

func describeStreamError(cond string) string {
	if d, ok := streamErrorDesc[cond]; ok {
		return core.Tr(d.zh, d.en)
	}
	return core.Tr("流错误", "Stream error")
}

func describeSASLError(cond string) string {
	if d, ok := saslErrorDesc[cond]; ok {
		return core.Tr(d.zh, d.en)
	}
	return core.Tr("SASL 认证失败", "SASL authentication failed")
}

func describeStanzaError(cond string) string {
	if d, ok := stanzaErrorDesc[cond]; ok {
		return core.Tr(d.zh, d.en)
	}
	return core.Tr("节错误", "Stanza error")
}
