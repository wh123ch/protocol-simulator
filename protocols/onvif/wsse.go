package onvif

import (
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"regexp"
	"strings"
	"time"

	"protosim/core"
)

const (
	wssePasswordDigestType = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest"
	wssePasswordTextType   = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordText"
	wsseBase64Encoding     = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary"
)

// WSSEToken represents parsed WS-Security UsernameToken fields.
type WSSEToken struct {
	Username     string
	Password     string
	PasswordType string
	NonceB64     string
	Created      string
}

var (
	reRedactPassword = regexp.MustCompile(`(?is)(<(?:[A-Za-z0-9_-]+:)?Password(?:\s[^>]*)?>)(.*?)(</(?:[A-Za-z0-9_-]+:)?Password>)`)
	reRedactNonce    = regexp.MustCompile(`(?is)(<(?:[A-Za-z0-9_-]+:)?Nonce(?:\s[^>]*)?>)(.*?)(</(?:[A-Za-z0-9_-]+:)?Nonce>)`)
)

// ComputePasswordDigest implements OASIS WSS UsernameToken Profile 1.0:
// PasswordDigest = Base64(SHA1(NonceRaw + Created + Password)).
func ComputePasswordDigest(nonceRaw []byte, created, password string) string {
	h := sha1.New()
	h.Write(nonceRaw)
	h.Write([]byte(created))
	h.Write([]byte(password))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

// BuildUsernameTokenHeader constructs a SOAP wsse:Security header block with PasswordDigest.
func BuildUsernameTokenHeader(username, password string, now time.Time) (string, error) {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	created := now.UTC().Format(time.RFC3339)
	digest := ComputePasswordDigest(nonce, created, password)
	nonceB64 := base64.StdEncoding.EncodeToString(nonce)
	return fmt.Sprintf(
		`<wsse:Security xmlns:wsse="%s" xmlns:wsu="%s" s:mustUnderstand="1">`+
			`<wsse:UsernameToken>`+
			`<wsse:Username>%s</wsse:Username>`+
			`<wsse:Password Type="%s">%s</wsse:Password>`+
			`<wsse:Nonce EncodingType="%s">%s</wsse:Nonce>`+
			`<wsu:Created>%s</wsu:Created>`+
			`</wsse:UsernameToken>`+
			`</wsse:Security>`,
		NSWSSE, NSWSU,
		xmlEscape(username),
		wssePasswordDigestType, xmlEscape(digest),
		wsseBase64Encoding, xmlEscape(nonceB64),
		xmlEscape(created),
	), nil
}

// RedactSOAPXML masks wsse:Password (both PasswordDigest and PasswordText) and wsse:Nonce
// values so frame logs and raw hex previews never leak secrets.
func RedactSOAPXML(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	s := reRedactPassword.ReplaceAllString(string(raw), "${1}***REDACTED***${3}")
	s = reRedactNonce.ReplaceAllString(s, "${1}***REDACTED***${3}")
	return s
}

func parseWSSETime(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("invalid timestamp")
}

// VerifyUsernameToken validates WS-Security UsernameToken credentials with constant-time
// digest matching, optional clock-skew tolerance, and optional nonce replay protection.
func VerifyUsernameToken(tok *WSSEToken, users []AuthUser, maxSkew time.Duration, nonceReplay bool, nonceCache map[string]time.Time, now time.Time) (bool, string) {
	if tok == nil || strings.TrimSpace(tok.Username) == "" {
		return false, core.Tr("缺少 WS-Security UsernameToken", "Missing WS-Security UsernameToken")
	}
	var matched *AuthUser
	for i := range users {
		if users[i].UserName == tok.Username {
			matched = &users[i]
			break
		}
	}
	if matched == nil {
		return false, core.Tr("WS-Security 用户名无效", "Invalid WS-Security username")
	}

	isText := strings.HasSuffix(tok.PasswordType, "#PasswordText")
	if isText {
		if subtle.ConstantTimeCompare([]byte(tok.Password), []byte(matched.Password)) != 1 {
			return false, core.Tr("WS-Security 密码校验失败", "WS-Security password mismatch")
		}
		return true, ""
	}

	// Default and #PasswordDigest path.
	if tok.NonceB64 == "" || tok.Created == "" {
		return false, core.Tr("PasswordDigest 缺少 Nonce 或 Created", "PasswordDigest missing Nonce or Created")
	}
	nonceRaw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(tok.NonceB64))
	if err != nil {
		return false, core.Tr("WS-Security Nonce Base64 无效", "Invalid WS-Security Nonce Base64")
	}
	createdAt, err := parseWSSETime(tok.Created)
	if err != nil {
		return false, core.Tr("WS-Security Created 时间格式无效", "Invalid WS-Security Created timestamp")
	}
	if maxSkew > 0 {
		diff := now.UTC().Sub(createdAt)
		if diff < 0 {
			diff = -diff
		}
		if diff > maxSkew {
			return false, core.Tr("WS-Security Created 时间偏差超限", "WS-Security Created timestamp skew exceeded")
		}
	}

	// Prune expired entries before checking replay.
	if nonceCache != nil {
		ttl := maxSkew
		if ttl <= 0 {
			ttl = 5 * time.Minute
		}
		for k, ts := range nonceCache {
			if now.Sub(ts) > ttl {
				delete(nonceCache, k)
			}
		}
		if nonceReplay {
			if _, seen := nonceCache[tok.NonceB64]; seen {
				return false, core.Tr("检测到 WS-Security Nonce 重放", "WS-Security Nonce replay detected")
			}
		}
	}

	expected := ComputePasswordDigest(nonceRaw, strings.TrimSpace(tok.Created), matched.Password)
	if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(tok.Password)), []byte(expected)) != 1 {
		return false, core.Tr("WS-Security PasswordDigest 校验失败", "WS-Security PasswordDigest mismatch")
	}
	if nonceCache != nil && nonceReplay {
		nonceCache[tok.NonceB64] = now
	}
	return true, ""
}
