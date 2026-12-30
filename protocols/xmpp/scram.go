package xmpp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"protosim/core"
)

const defaultSCRAMIterations = 4096

func hmacSHA1(key, msg []byte) []byte {
	mac := hmac.New(sha1.New, key)
	mac.Write(msg)
	return mac.Sum(nil)
}

func sha1Sum(data []byte) []byte {
	s := sha1.Sum(data)
	return s[:]
}

func xorBytes(a, b []byte) []byte {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	out := make([]byte, n)
	for i := 0; i < n; i++ {
		out[i] = a[i] ^ b[i]
	}
	return out
}

// pbkdf2SHA1 implements RFC 2898 PBKDF2-HMAC-SHA1 using Go stdlib only.
func pbkdf2SHA1(password, salt []byte, iter, keyLen int) []byte {
	prf := hmac.New(sha1.New, password)
	hashLen := prf.Size()
	numBlocks := (keyLen + hashLen - 1) / hashLen
	var buf [4]byte
	dk := make([]byte, 0, numBlocks*hashLen)
	u := make([]byte, hashLen)
	for block := 1; block <= numBlocks; block++ {
		prf.Reset()
		prf.Write(salt)
		binary.BigEndian.PutUint32(buf[:], uint32(block))
		prf.Write(buf[:])
		dk = prf.Sum(dk)
		t := dk[len(dk)-hashLen:]
		copy(u, t)
		for n := 2; n <= iter; n++ {
			prf.Reset()
			prf.Write(u)
			u = u[:0]
			u = prf.Sum(u)
			for x := range u {
				t[x] ^= u[x]
			}
		}
	}
	return dk[:keyLen]
}

func escapeSCRAMUser(u string) string {
	u = strings.ReplaceAll(u, "=", "=3D")
	u = strings.ReplaceAll(u, ",", "=2C")
	return u
}

func unescapeSCRAMUser(u string) string {
	u = strings.ReplaceAll(u, "=2C", ",")
	u = strings.ReplaceAll(u, "=3D", "=")
	return u
}

func randomBase64(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

func parseSCRAMAttrs(msg string) map[string]string {
	out := make(map[string]string)
	for _, part := range strings.Split(msg, ",") {
		if len(part) >= 2 && part[1] == '=' {
			out[part[:1]] = part[2:]
		}
	}
	return out
}

// --- Client-side SCRAM-SHA-1 state machine (RFC 5802 / RFC 6120 §9.1.2) ---

type scramClient struct {
	username        string
	password        string
	clientNonce     string
	clientFirstBare string
	serverSig       []byte
}

func newSCRAMClient(username, password string) (*scramClient, error) {
	nonce, err := randomBase64(18)
	if err != nil {
		return nil, err
	}
	bare := fmt.Sprintf("n=%s,r=%s", escapeSCRAMUser(username), nonce)
	return &scramClient{
		username:        username,
		password:        password,
		clientNonce:     nonce,
		clientFirstBare: bare,
	}, nil
}

func (c *scramClient) clientFirstMessage() string {
	return "n,," + c.clientFirstBare
}

func (c *scramClient) processServerFirst(serverFirst string) (string, error) {
	attrs := parseSCRAMAttrs(serverFirst)
	combinedNonce := attrs["r"]
	saltB64 := attrs["s"]
	iterStr := attrs["i"]
	if combinedNonce == "" || saltB64 == "" || iterStr == "" {
		return "", errors.New(core.Tr("SCRAM-SHA-1 挑战缺少必要字段 (r/s/i)", "SCRAM-SHA-1 challenge missing required fields (r/s/i)"))
	}
	if !strings.HasPrefix(combinedNonce, c.clientNonce) {
		return "", errors.New(core.Tr("SCRAM-SHA-1 服务端 nonce 前缀不匹配", "SCRAM-SHA-1 server nonce prefix mismatch"))
	}
	salt, err := base64.StdEncoding.DecodeString(saltB64)
	if err != nil {
		return "", fmt.Errorf(core.Tr("SCRAM-SHA-1 salt Base64 错误: %w", "SCRAM-SHA-1 salt Base64 error: %w"), err)
	}
	iter, err := strconv.Atoi(iterStr)
	if err != nil || iter < 1 || iter > 1000000 {
		return "", fmt.Errorf(core.Tr("SCRAM-SHA-1 迭代次数非法: %s", "Invalid SCRAM-SHA-1 iteration count: %s"), iterStr)
	}
	saltedPassword := pbkdf2SHA1([]byte(c.password), salt, iter, sha1.Size)
	clientKey := hmacSHA1(saltedPassword, []byte("Client Key"))
	storedKey := sha1Sum(clientKey)
	serverKey := hmacSHA1(saltedPassword, []byte("Server Key"))

	clientFinalNoProof := fmt.Sprintf("c=%s,r=%s", base64.StdEncoding.EncodeToString([]byte("n,,")), combinedNonce)
	authMessage := c.clientFirstBare + "," + serverFirst + "," + clientFinalNoProof
	clientSig := hmacSHA1(storedKey, []byte(authMessage))
	clientProof := xorBytes(clientKey, clientSig)
	c.serverSig = hmacSHA1(serverKey, []byte(authMessage))

	return fmt.Sprintf("%s,p=%s", clientFinalNoProof, base64.StdEncoding.EncodeToString(clientProof)), nil
}

func (c *scramClient) verifyServerFinal(serverFinal string) error {
	attrs := parseSCRAMAttrs(serverFinal)
	if e := attrs["e"]; e != "" {
		return fmt.Errorf(core.Tr("SCRAM-SHA-1 服务端返回错误: %s", "SCRAM-SHA-1 server returned error: %s"), e)
	}
	sigB64 := attrs["v"]
	if sigB64 == "" {
		return errors.New(core.Tr("SCRAM-SHA-1 服务端成功报文缺少签名 (v)", "SCRAM-SHA-1 server final missing signature (v)"))
	}
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return fmt.Errorf(core.Tr("SCRAM-SHA-1 服务端签名 Base64 错误: %w", "SCRAM-SHA-1 server signature Base64 error: %w"), err)
	}
	if !hmac.Equal(sig, c.serverSig) {
		return errors.New(core.Tr("SCRAM-SHA-1 服务端签名校验失败", "SCRAM-SHA-1 server signature verification failed"))
	}
	return nil
}

// --- Server-side SCRAM-SHA-1 state machine ---

type scramServer struct {
	username        string
	authzid         string
	clientFirstBare string
	serverFirst     string
	combinedNonce   string
	salt            []byte
	iter            int
	saltedPassword  []byte
	userExists      bool
}

func newSCRAMServer(clientFirst string, lookup func(username string) (password string, ok bool)) (*scramServer, string, string, error) {
	// GS2 header: "n,," | "y,," | "p=...," | optionally authzid "a=...,"
	parts := strings.SplitN(clientFirst, ",", 3)
	if len(parts) < 3 {
		return nil, "", "malformed-request", errors.New(core.Tr("SCRAM client-first 缺少 GS2 头", "SCRAM client-first missing GS2 header"))
	}
	var authzid string
	if strings.HasPrefix(parts[1], "a=") {
		authzid = unescapeSCRAMUser(parts[1][2:])
	}
	bare := parts[2]
	attrs := parseSCRAMAttrs(bare)
	rawUser, hasUser := attrs["n"]
	cNonce, hasNonce := attrs["r"]
	if !hasUser || !hasNonce || cNonce == "" {
		return nil, "", "malformed-request", errors.New(core.Tr("SCRAM client-first 缺少 n 或 r", "SCRAM client-first missing n or r"))
	}
	user := unescapeSCRAMUser(rawUser)
	sNonce, err := randomBase64(18)
	if err != nil {
		return nil, "", "temporary-auth-failure", err
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, "", "temporary-auth-failure", err
	}
	combined := cNonce + sNonce
	iter := defaultSCRAMIterations
	serverFirst := fmt.Sprintf("r=%s,s=%s,i=%d", combined, base64.StdEncoding.EncodeToString(salt), iter)

	pw, ok := lookup(user)
	var salted []byte
	if ok {
		salted = pbkdf2SHA1([]byte(pw), salt, iter, sha1.Size)
	}
	return &scramServer{
		username:        user,
		authzid:         authzid,
		clientFirstBare: bare,
		serverFirst:     serverFirst,
		combinedNonce:   combined,
		salt:            salt,
		iter:            iter,
		saltedPassword:  salted,
		userExists:      ok,
	}, serverFirst, "", nil
}

func (s *scramServer) verifyClientFinal(clientFinal string) (serverFinal string, saslErr string, err error) {
	attrs := parseSCRAMAttrs(clientFinal)
	cb := attrs["c"]
	nonce := attrs["r"]
	proofB64 := attrs["p"]
	if cb == "" || nonce == "" || proofB64 == "" {
		return "", "malformed-request", errors.New(core.Tr("SCRAM client-final 缺少 c/r/p", "SCRAM client-final missing c/r/p"))
	}
	if nonce != s.combinedNonce {
		return "", "not-authorized", errors.New(core.Tr("SCRAM nonce 不匹配", "SCRAM nonce mismatch"))
	}
	proof, perr := base64.StdEncoding.DecodeString(proofB64)
	if perr != nil {
		return "", "incorrect-encoding", fmt.Errorf(core.Tr("SCRAM proof Base64 错误: %w", "SCRAM proof Base64 error: %w"), perr)
	}
	if !s.userExists || len(s.saltedPassword) == 0 {
		return "", "not-authorized", errors.New(core.Tr("用户名或密码错误", "Invalid username or password"))
	}
	pIdx := strings.Index(clientFinal, ",p=")
	if pIdx < 0 {
		return "", "malformed-request", errors.New(core.Tr("SCRAM client-final 格式错误", "Malformed SCRAM client-final"))
	}
	clientFinalNoProof := clientFinal[:pIdx]
	authMessage := s.clientFirstBare + "," + s.serverFirst + "," + clientFinalNoProof

	clientKey := hmacSHA1(s.saltedPassword, []byte("Client Key"))
	storedKey := sha1Sum(clientKey)
	clientSig := hmacSHA1(storedKey, []byte(authMessage))
	if len(proof) != len(clientSig) {
		return "", "not-authorized", errors.New(core.Tr("SCRAM proof 长度错误", "Invalid SCRAM proof length"))
	}
	recoveredKey := xorBytes(proof, clientSig)
	if !hmac.Equal(sha1Sum(recoveredKey), storedKey) {
		return "", "not-authorized", errors.New(core.Tr("用户名或密码错误", "Invalid username or password"))
	}
	serverKey := hmacSHA1(s.saltedPassword, []byte("Server Key"))
	serverSig := hmacSHA1(serverKey, []byte(authMessage))
	return "v=" + base64.StdEncoding.EncodeToString(serverSig), "", nil
}

// decodeSASLPlain decodes RFC 4616 PLAIN payload: authzid \x00 authcid \x00 passwd.
func decodeSASLPlain(b64 string) (authzid, authcid, passwd string, err error) {
	cleaned := strings.Join(strings.Fields(b64), "")
	raw, err := base64.StdEncoding.DecodeString(cleaned)
	if err != nil {
		return "", "", "", fmt.Errorf(core.Tr("PLAIN Base64 解码失败: %w", "PLAIN Base64 decode failed: %w"), err)
	}
	parts := strings.Split(string(raw), "\x00")
	if len(parts) != 3 {
		return "", "", "", errors.New(core.Tr("PLAIN 载荷格式非法，应为 authzid\\0authcid\\0password", "Invalid PLAIN payload; expected authzid\\0authcid\\0password"))
	}
	return parts[0], parts[1], parts[2], nil
}

// encodeSASLPlain encodes RFC 4616 PLAIN payload.
func encodeSASLPlain(authzid, authcid, passwd string) string {
	raw := authzid + "\x00" + authcid + "\x00" + passwd
	return base64.StdEncoding.EncodeToString([]byte(raw))
}
