package xmpp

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

var streamErrorDesc = map[string]string{
	"bad-format":               "XML 格式无法解析",
	"bad-namespace-prefix":     "不支持或缺失的命名空间前缀",
	"conflict":                 "会话或流冲突",
	"connection-timeout":       "连接超时",
	"host-gone":                "目标域名已停用",
	"host-unknown":             "未知目标域名",
	"improper-addressing":      "地址属性缺失或非法",
	"internal-server-error":    "服务端内部错误",
	"invalid-from":             "非法 from 属性",
	"invalid-namespace":        "非法命名空间",
	"invalid-xml":              "非法 XML 内容",
	"not-authorized":           "未认证或未绑定即发送节",
	"not-well-formed":          "XML 语法不完整",
	"policy-violation":         "违反策略限制",
	"remote-connection-failed": "远端连接失败",
	"reset":                    "服务端要求重置流",
	"resource-constraint":      "系统资源受限",
	"restricted-xml":           "包含受限 XML 语法 (注释/DTD/PI)",
	"see-other-host":           "重定向至其他主机",
	"system-shutdown":          "服务端正在关闭",
	"undefined-condition":      "未定义流错误",
	"unsupported-encoding":     "不支持的字符编码",
	"unsupported-feature":      "不支持的必选流特性",
	"unsupported-stanza-type":  "不支持的顶层节类型",
	"unsupported-version":      "不支持的 XMPP 流版本",
}

var saslErrorDesc = map[string]string{
	"aborted":                "客户端中止认证",
	"account-disabled":       "账号已禁用",
	"credentials-expired":    "凭证已过期",
	"encryption-required":    "必须先通过 STARTTLS 加密通道",
	"incorrect-encoding":     "Base64 编码错误",
	"invalid-authzid":        "授权身份非法",
	"invalid-mechanism":      "不支持的 SASL 认证机制",
	"malformed-request":      "SASL 请求格式错误",
	"mechanism-too-weak":     "所选认证机制强度不足",
	"not-authorized":         "用户名或密码错误",
	"temporary-auth-failure": "临时认证故障",
}

var stanzaErrorDesc = map[string]string{
	"bad-request":             "请求语法或参数错误",
	"conflict":                "资源或标识冲突",
	"feature-not-implemented": "功能未实现",
	"forbidden":               "权限不足",
	"gone":                    "目标已永久移除",
	"internal-server-error":   "服务端内部错误",
	"item-not-found":          "目标对象不存在",
	"jid-malformed":           "JID 格式非法",
	"not-acceptable":          "请求内容不被接受",
	"not-allowed":             "操作不允许",
	"not-authorized":          "未授权访问",
	"policy-violation":        "违反策略",
	"recipient-unavailable":   "接收方当前不可达",
	"redirect":                "目标已临时重定向",
	"registration-required":   "需要注册账户",
	"remote-server-not-found": "远端服务器未找到",
	"remote-server-timeout":   "远端服务器超时",
	"resource-constraint":     "资源受限",
	"service-unavailable":     "服务不可用",
	"subscription-required":   "需要订阅关系",
	"undefined-condition":     "未定义节错误",
	"unexpected-request":      "当前状态不支持该请求",
}

func describeStreamError(cond string) string {
	if d, ok := streamErrorDesc[cond]; ok {
		return d
	}
	return "流错误"
}

func describeSASLError(cond string) string {
	if d, ok := saslErrorDesc[cond]; ok {
		return d
	}
	return "SASL 认证失败"
}

func describeStanzaError(cond string) string {
	if d, ok := stanzaErrorDesc[cond]; ok {
		return d
	}
	return "节错误"
}
