package opcua

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"protosim/core"
)

// AppCert holds a self-signed RSA-2048 application instance certificate and key.
type AppCert struct {
	CertDER    []byte
	Cert       *x509.Certificate
	PrivateKey *rsa.PrivateKey
	Thumbprint []byte // 20-byte SHA-1 thumbprint
}

func GenerateSelfSignedCert(commonName, appURI string) (*AppCert, error) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	u, _ := url.Parse(appURI)
	var uris []*url.URL
	if u != nil {
		uris = append(uris, u)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: commonName, Organization: []string{"ProtoSim"}},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment | x509.KeyUsageKeyEncipherment | x509.KeyUsageDataEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		URIs:         uris,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	sum := sha1.Sum(der)
	return &AppCert{
		CertDER:    der,
		Cert:       cert,
		PrivateKey: priv,
		Thumbprint: sum[:],
	}, nil
}

func CertThumbprintSHA1(der []byte) []byte {
	sum := sha1.Sum(der)
	return sum[:]
}

// LoadOrCreateCert loads a persisted RSA certificate/key pair from PEM files,
// or generates and saves a new self-signed default pair when missing/invalid/expired.
func LoadOrCreateCert(certPath, keyPath, commonName, appURI string) (*AppCert, bool, error) {
	if ac, err := loadCertPair(certPath, keyPath); err == nil {
		return ac, false, nil
	}
	ac, err := GenerateSelfSignedCert(commonName, appURI)
	if err != nil {
		return nil, false, err
	}
	if err := os.MkdirAll(filepath.Dir(certPath), 0o755); err != nil {
		return ac, true, err
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o755); err != nil {
		return ac, true, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ac.CertDER})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(ac.PrivateKey)})
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return ac, true, err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return ac, true, err
	}
	return ac, true, nil
}

func loadCertPair(certPath, keyPath string) (*AppCert, error) {
	certDER, pub, cert, err := loadCertFile(certPath)
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	kb, _ := pem.Decode(keyPEM)
	if kb == nil {
		return nil, errors.New(core.Tr("私钥 PEM 解码失败", "Failed to decode private key PEM"))
	}
	var priv *rsa.PrivateKey
	if k, e := x509.ParsePKCS1PrivateKey(kb.Bytes); e == nil {
		priv = k
	} else if pk, e2 := x509.ParsePKCS8PrivateKey(kb.Bytes); e2 == nil {
		rk, ok := pk.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New(core.Tr("私钥非 RSA 类型", "Private key is not RSA"))
		}
		priv = rk
	} else {
		return nil, e
	}
	if priv.PublicKey.N.Cmp(pub.N) != 0 || priv.PublicKey.E != pub.E {
		return nil, errors.New(core.Tr("证书与私钥不匹配", "Certificate and private key do not match"))
	}
	if time.Now().After(cert.NotAfter) || time.Now().Before(cert.NotBefore) {
		return nil, errors.New(core.Tr("证书已过期或尚未生效", "Certificate is expired or not yet valid"))
	}
	sum := sha1.Sum(certDER)
	return &AppCert{
		CertDER:    certDER,
		Cert:       cert,
		PrivateKey: priv,
		Thumbprint: sum[:],
	}, nil
}

func loadCertFile(certPath string) ([]byte, *rsa.PublicKey, *x509.Certificate, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, nil, nil, err
	}
	cb, _ := pem.Decode(certPEM)
	if cb == nil || cb.Type != "CERTIFICATE" {
		return nil, nil, nil, errors.New(core.Tr("证书 PEM 解码失败", "Failed to decode certificate PEM"))
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, nil, nil, err
	}
	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return nil, nil, nil, errors.New(core.Tr("证书公钥非 RSA 类型", "Certificate public key is not RSA"))
	}
	return cb.Bytes, pub, cert, nil
}

// ChannelKeys holds symmetric keys derived via P_SHA256 (OPC 10000-6 §6.7.6).
type ChannelKeys struct {
	SigningKey    []byte // 32B HMAC-SHA256
	EncryptingKey []byte // 32B AES-256-CBC
	IV            []byte // 16B
}

// P_SHA256 implements the RFC 5246 / OPC 10000-6 §6.7.6 PRF with NO label.
func P_SHA256(secret, seed []byte, outLen int) []byte {
	out := make([]byte, 0, outLen+32)
	a := seed
	for len(out) < outLen {
		macA := hmac.New(sha256.New, secret)
		macA.Write(a)
		a = macA.Sum(nil)

		macP := hmac.New(sha256.New, secret)
		macP.Write(a)
		macP.Write(seed)
		out = append(out, macP.Sum(nil)...)
	}
	return out[:outLen]
}

// DeriveChannelKeys derives Basic256Sha256 symmetric keys per OPC 10000-6 §6.7.6:
// ClientKeys = P_SHA256(serverNonce, clientNonce), ServerKeys = P_SHA256(clientNonce, serverNonce).
func DeriveChannelKeys(clientNonce, serverNonce []byte) (clientKeys, serverKeys ChannelKeys) {
	cm := P_SHA256(serverNonce, clientNonce, 32+32+16)
	sm := P_SHA256(clientNonce, serverNonce, 32+32+16)
	clientKeys = ChannelKeys{SigningKey: cm[0:32], EncryptingKey: cm[32:64], IV: cm[64:80]}
	serverKeys = ChannelKeys{SigningKey: sm[0:32], EncryptingKey: sm[32:64], IV: sm[64:80]}
	return
}

func RandomNonce(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func rsaOAEPPlainBlockSize(pub *rsa.PublicKey) int {
	return pub.Size() - 2*sha1.Size - 2 // 42 bytes overhead for SHA-1 OAEP
}

func AsymEncryptRSAOAEP(pub *rsa.PublicKey, plain []byte) ([]byte, error) {
	bs := rsaOAEPPlainBlockSize(pub)
	if bs <= 0 {
		return nil, errors.New(core.Tr("RSA 密钥过短", "RSA key is too short"))
	}
	var out []byte
	for i := 0; i < len(plain); i += bs {
		end := i + bs
		if end > len(plain) {
			end = len(plain)
		}
		enc, err := rsa.EncryptOAEP(sha1.New(), rand.Reader, pub, plain[i:end], nil)
		if err != nil {
			return nil, err
		}
		out = append(out, enc...)
	}
	return out, nil
}

func AsymDecryptRSAOAEP(priv *rsa.PrivateKey, cipherBytes []byte) ([]byte, error) {
	bs := priv.Size()
	if len(cipherBytes)%bs != 0 {
		return nil, fmt.Errorf(core.Tr("RSA 密文长度(%d)不是块大小(%d)整数倍", "RSA ciphertext length (%d) is not a multiple of block size (%d)"), len(cipherBytes), bs)
	}
	var out []byte
	for i := 0; i < len(cipherBytes); i += bs {
		dec, err := rsa.DecryptOAEP(sha1.New(), rand.Reader, priv, cipherBytes[i:i+bs], nil)
		if err != nil {
			return nil, err
		}
		out = append(out, dec...)
	}
	return out, nil
}

func AsymSignRSASHA256(priv *rsa.PrivateKey, data []byte) ([]byte, error) {
	h := sha256.Sum256(data)
	return rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, h[:])
}

func AsymVerifyRSASHA256(pub *rsa.PublicKey, data, sig []byte) error {
	h := sha256.Sum256(data)
	return rsa.VerifyPKCS1v15(pub, crypto.SHA256, h[:], sig)
}

func SymSignHMACSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

func SymVerifyHMACSHA256(key, data, sig []byte) bool {
	return hmac.Equal(SymSignHMACSHA256(key, data), sig)
}

func SymEncryptAES256CBC(key, iv, plain []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if len(plain)%aes.BlockSize != 0 {
		return nil, fmt.Errorf(core.Tr("AES 明文长度 %d 未对齐 16 字节", "AES plaintext length %d is not 16-byte aligned"), len(plain))
	}
	out := make([]byte, len(plain))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, plain)
	return out, nil
}

func SymDecryptAES256CBC(key, iv, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if len(ciphertext)%aes.BlockSize != 0 {
		return nil, fmt.Errorf(core.Tr("AES 密文长度 %d 未对齐 16 字节", "AES ciphertext length %d is not 16-byte aligned"), len(ciphertext))
	}
	out := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, ciphertext)
	return out, nil
}

// EncryptUserPassword encodes [uint32 LE len(pw+nonce)][pw][serverNonce] encrypted with RSA-OAEP-SHA1.
func EncryptUserPassword(serverPub *rsa.PublicKey, password string, serverNonce []byte) ([]byte, error) {
	plain := make([]byte, 4+len(password)+len(serverNonce))
	binary.LittleEndian.PutUint32(plain[0:4], uint32(len(password)+len(serverNonce)))
	copy(plain[4:], []byte(password))
	copy(plain[4+len(password):], serverNonce)
	return AsymEncryptRSAOAEP(serverPub, plain)
}

func DecryptUserPassword(serverPriv *rsa.PrivateKey, encrypted, expectedServerNonce []byte) (string, error) {
	plain, err := AsymDecryptRSAOAEP(serverPriv, encrypted)
	if err != nil {
		return "", err
	}
	if len(plain) < 4 {
		return "", errors.New(core.Tr("密码明文过短", "Password plaintext too short"))
	}
	totalLen := int(binary.LittleEndian.Uint32(plain[0:4]))
	if 4+totalLen > len(plain) || totalLen < len(expectedServerNonce) {
		return "", errors.New(core.Tr("密码明文长度非法", "Invalid password plaintext length"))
	}
	body := plain[4 : 4+totalLen]
	pwLen := len(body) - len(expectedServerNonce)
	if len(expectedServerNonce) > 0 && !hmac.Equal(body[pwLen:], expectedServerNonce) {
		return "", errors.New(core.Tr("ServerNonce 校验失败", "ServerNonce verification failed"))
	}
	return string(body[:pwLen]), nil
}

// --- UACP Framing (OPC 10000-6 §7.1.2) ---

type UACPFrame struct {
	MsgType   string // "HEL", "ACK", "ERR", "OPN", "MSG", "CLO"
	ChunkType byte   // 'F', 'C', 'A'
	Body      []byte
	Raw       []byte
}

func ReadUACPFrame(r io.Reader, maxSize uint32) (UACPFrame, error) {
	if maxSize == 0 {
		maxSize = 16 * 1024 * 1024
	}
	var hdr [8]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return UACPFrame{}, err
	}
	msgSize := binary.LittleEndian.Uint32(hdr[4:8])
	if msgSize < 8 || msgSize > maxSize {
		return UACPFrame{MsgType: string(hdr[0:3]), ChunkType: hdr[3], Raw: hdr[:]}, fmt.Errorf(core.Tr("非法 UACP 消息长度: %d", "Invalid UACP message size: %d"), msgSize)
	}
	raw := make([]byte, msgSize)
	copy(raw[0:8], hdr[:])
	if msgSize > 8 {
		if _, err := io.ReadFull(r, raw[8:]); err != nil {
			return UACPFrame{MsgType: string(hdr[0:3]), ChunkType: hdr[3], Raw: hdr[:]}, err
		}
	}
	return UACPFrame{
		MsgType:   string(raw[0:3]),
		ChunkType: raw[3],
		Body:      raw[8:],
		Raw:       raw,
	}, nil
}

func BuildUACPFrame(msgType string, chunkType byte, body []byte) []byte {
	total := 8 + len(body)
	out := make([]byte, total)
	copy(out[0:3], msgType)
	out[3] = chunkType
	binary.LittleEndian.PutUint32(out[4:8], uint32(total))
	copy(out[8:], body)
	return out
}

type HelloMessage struct {
	ProtocolVersion   uint32
	ReceiveBufferSize uint32
	SendBufferSize    uint32
	MaxMessageSize    uint32
	MaxChunkCount     uint32
	EndpointURL       string
}

func BuildHEL(h HelloMessage) []byte {
	e := NewEncoder()
	e.Uint32(h.ProtocolVersion)
	e.Uint32(h.ReceiveBufferSize)
	e.Uint32(h.SendBufferSize)
	e.Uint32(h.MaxMessageSize)
	e.Uint32(h.MaxChunkCount)
	e.String(h.EndpointURL)
	return BuildUACPFrame("HEL", 'F', e.Bytes())
}

func ParseHEL(b []byte) (HelloMessage, error) {
	d := NewDecoder(b)
	h := HelloMessage{
		ProtocolVersion:   d.Uint32(),
		ReceiveBufferSize: d.Uint32(),
		SendBufferSize:    d.Uint32(),
		MaxMessageSize:    d.Uint32(),
		MaxChunkCount:     d.Uint32(),
		EndpointURL:       d.String(),
	}
	return h, d.Err()
}

type AckMessage struct {
	ProtocolVersion   uint32
	ReceiveBufferSize uint32
	SendBufferSize    uint32
	MaxMessageSize    uint32
	MaxChunkCount     uint32
}

func BuildACK(a AckMessage) []byte {
	e := NewEncoder()
	e.Uint32(a.ProtocolVersion)
	e.Uint32(a.ReceiveBufferSize)
	e.Uint32(a.SendBufferSize)
	e.Uint32(a.MaxMessageSize)
	e.Uint32(a.MaxChunkCount)
	return BuildUACPFrame("ACK", 'F', e.Bytes())
}

func ParseACK(b []byte) (AckMessage, error) {
	d := NewDecoder(b)
	a := AckMessage{
		ProtocolVersion:   d.Uint32(),
		ReceiveBufferSize: d.Uint32(),
		SendBufferSize:    d.Uint32(),
		MaxMessageSize:    d.Uint32(),
		MaxChunkCount:     d.Uint32(),
	}
	return a, d.Err()
}

func BuildERR(code uint32, reason string) []byte {
	e := NewEncoder()
	e.Uint32(code)
	e.String(reason)
	return BuildUACPFrame("ERR", 'F', e.Bytes())
}

func ParseERR(b []byte) (uint32, string, error) {
	d := NewDecoder(b)
	code := d.Uint32()
	reason := d.String()
	return code, reason, d.Err()
}

// --- UASC Secure Chunk Sealing / Unsealing (None & Basic256Sha256) ---

func BuildOPNChunk(channelID, seqNum, reqID uint32, policyURI string, senderCert *AppCert, receiverPub *rsa.PublicKey, receiverThumbprint []byte, body []byte) ([]byte, error) {
	// AsymmetricSecurityHeader: policyURI + senderCertDER + receiverThumbprint
	sh := NewEncoder()
	if policyURI == SecurityPolicyNone {
		sh.StringAlways(SecurityPolicyNone)
		sh.ByteString(nil)
		sh.ByteString(nil)
	} else {
		sh.StringAlways(policyURI)
		sh.ByteString(senderCert.CertDER)
		sh.ByteString(receiverThumbprint)
	}
	secHdr := sh.Bytes()

	seq := NewEncoder()
	seq.Uint32(seqNum)
	seq.Uint32(reqID)
	plain := append(seq.Bytes(), body...)

	if policyURI == SecurityPolicyNone {
		total := 12 + len(secHdr) + len(plain)
		out := make([]byte, total)
		copy(out[0:3], "OPN")
		out[3] = 'F'
		binary.LittleEndian.PutUint32(out[4:8], uint32(total))
		binary.LittleEndian.PutUint32(out[8:12], channelID)
		copy(out[12:], secHdr)
		copy(out[12+len(secHdr):], plain)
		return out, nil
	}

	// Basic256Sha256: RSA-OAEP-SHA1 + RSA-SHA256-PKCS1v15.
	plainBlock := rsaOAEPPlainBlockSize(receiverPub)
	cipherBlock := receiverPub.Size()
	sigLen := senderCert.PrivateKey.Size()

	// Pad so len(plain) + padLen + 1 + sigLen is multiple of plainBlock.
	rem := (len(plain) + 1 + sigLen) % plainBlock
	padLen := 0
	if rem != 0 {
		padLen = plainBlock - rem
	}
	// Extra padding byte omitted for <= 2048-bit RSA keys.
	pad := make([]byte, padLen+1)
	for i := range pad {
		pad[i] = byte(padLen)
	}
	toSignPlain := append(append([]byte(nil), plain...), pad...)
	encLen := ((len(toSignPlain) + sigLen) / plainBlock) * cipherBlock
	total := 12 + len(secHdr) + encLen

	prefix := make([]byte, 12+len(secHdr))
	copy(prefix[0:3], "OPN")
	prefix[3] = 'F'
	binary.LittleEndian.PutUint32(prefix[4:8], uint32(total))
	binary.LittleEndian.PutUint32(prefix[8:12], channelID)
	copy(prefix[12:], secHdr)

	sigInput := append(append([]byte(nil), prefix...), toSignPlain...)
	sig, err := AsymSignRSASHA256(senderCert.PrivateKey, sigInput)
	if err != nil {
		return nil, err
	}
	toEnc := append(toSignPlain, sig...)
	enc, err := AsymEncryptRSAOAEP(receiverPub, toEnc)
	if err != nil {
		return nil, err
	}
	return append(prefix, enc...), nil
}

type ParsedOPN struct {
	ChannelID  uint32
	PolicyURI  string
	SenderDER  []byte
	Thumbprint []byte
	SeqNum     uint32
	ReqID      uint32
	Body       []byte
}

func ParseOPNChunk(raw []byte, receiverCert *AppCert) (ParsedOPN, error) {
	if len(raw) < 12 {
		return ParsedOPN{}, errors.New(core.Tr("OPN 报头过短", "OPN header too short"))
	}
	chID := binary.LittleEndian.Uint32(raw[8:12])
	d := NewDecoder(raw[12:])
	policyURI := d.String()
	senderDER := d.ByteString()
	thumb := d.ByteString()
	if d.Err() != nil {
		return ParsedOPN{}, d.Err()
	}
	secHdrEnd := 12 + d.off
	payload := raw[secHdrEnd:]

	if policyURI == SecurityPolicyNone {
		if len(payload) < 8 {
			return ParsedOPN{}, errors.New(core.Tr("OPN SequenceHeader 过短", "OPN SequenceHeader too short"))
		}
		return ParsedOPN{
			ChannelID:  chID,
			PolicyURI:  policyURI,
			SenderDER:  senderDER,
			Thumbprint: thumb,
			SeqNum:     binary.LittleEndian.Uint32(payload[0:4]),
			ReqID:      binary.LittleEndian.Uint32(payload[4:8]),
			Body:       payload[8:],
		}, nil
	}
	if policyURI != SecurityPolicyBasic256Sha256 {
		return ParsedOPN{}, fmt.Errorf(core.Tr("不支持的安全策略: %s", "Unsupported security policy: %s"), policyURI)
	}
	if receiverCert == nil {
		return ParsedOPN{}, errors.New(core.Tr("缺少接收端证书以解密 OPN", "Missing receiver certificate to decrypt OPN"))
	}
	senderCert, err := x509.ParseCertificate(senderDER)
	if err != nil {
		return ParsedOPN{}, fmt.Errorf(core.Tr("解析对端证书失败: %w", "Failed to parse peer certificate: %w"), err)
	}
	senderPub, ok := senderCert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return ParsedOPN{}, errors.New(core.Tr("对端证书非 RSA 公钥", "Peer certificate does not contain an RSA public key"))
	}
	dec, err := AsymDecryptRSAOAEP(receiverCert.PrivateKey, payload)
	if err != nil {
		return ParsedOPN{}, fmt.Errorf(core.Tr("RSA 解密 OPN 失败: %w", "Failed to RSA-decrypt OPN: %w"), err)
	}
	sigLen := senderPub.Size()
	if len(dec) < sigLen+9 {
		return ParsedOPN{}, errors.New(core.Tr("OPN 解密长度不足", "Decrypted OPN too short"))
	}
	signedPart := dec[:len(dec)-sigLen]
	sig := dec[len(dec)-sigLen:]
	sigInput := append(append([]byte(nil), raw[:secHdrEnd]...), signedPart...)
	if err := AsymVerifyRSASHA256(senderPub, sigInput, sig); err != nil {
		return ParsedOPN{}, fmt.Errorf(core.Tr("OPN 签名校验失败: %w", "OPN signature verification failed: %w"), err)
	}
	padSize := int(signedPart[len(signedPart)-1])
	if padSize+1 >= len(signedPart) {
		return ParsedOPN{}, errors.New(core.Tr("OPN 填充长度非法", "Invalid OPN padding length"))
	}
	plain := signedPart[:len(signedPart)-1-padSize]
	if len(plain) < 8 {
		return ParsedOPN{}, errors.New(core.Tr("OPN 缺少 SequenceHeader", "OPN missing SequenceHeader"))
	}
	return ParsedOPN{
		ChannelID:  chID,
		PolicyURI:  policyURI,
		SenderDER:  senderDER,
		Thumbprint: thumb,
		SeqNum:     binary.LittleEndian.Uint32(plain[0:4]),
		ReqID:      binary.LittleEndian.Uint32(plain[4:8]),
		Body:       plain[8:],
	}, nil
}

func BuildSymChunk(msgType string, chunkType byte, channelID, tokenID, seqNum, reqID uint32, mode uint32, keys *ChannelKeys, body []byte) ([]byte, error) {
	seq := NewEncoder()
	seq.Uint32(seqNum)
	seq.Uint32(reqID)
	plain := append(seq.Bytes(), body...)

	if mode == SecurityModeNone || keys == nil {
		total := 16 + len(plain)
		out := make([]byte, total)
		copy(out[0:3], msgType)
		out[3] = chunkType
		binary.LittleEndian.PutUint32(out[4:8], uint32(total))
		binary.LittleEndian.PutUint32(out[8:12], channelID)
		binary.LittleEndian.PutUint32(out[12:16], tokenID)
		copy(out[16:], plain)
		return out, nil
	}

	const sigLen = 32 // HMAC-SHA256
	if mode == SecurityModeSign {
		total := 16 + len(plain) + sigLen
		out := make([]byte, total)
		copy(out[0:3], msgType)
		out[3] = chunkType
		binary.LittleEndian.PutUint32(out[4:8], uint32(total))
		binary.LittleEndian.PutUint32(out[8:12], channelID)
		binary.LittleEndian.PutUint32(out[12:16], tokenID)
		copy(out[16:], plain)
		sig := SymSignHMACSHA256(keys.SigningKey, out[:16+len(plain)])
		copy(out[16+len(plain):], sig)
		return out, nil
	}

	// SignAndEncrypt (AES-256-CBC + HMAC-SHA256)
	rem := (len(plain) + 1 + sigLen) % aes.BlockSize
	padLen := 0
	if rem != 0 {
		padLen = aes.BlockSize - rem
	}
	pad := make([]byte, padLen+1)
	for i := range pad {
		pad[i] = byte(padLen)
	}
	toSignPlain := append(append([]byte(nil), plain...), pad...)
	encLen := len(toSignPlain) + sigLen
	total := 16 + encLen

	prefix := make([]byte, 16)
	copy(prefix[0:3], msgType)
	prefix[3] = chunkType
	binary.LittleEndian.PutUint32(prefix[4:8], uint32(total))
	binary.LittleEndian.PutUint32(prefix[8:12], channelID)
	binary.LittleEndian.PutUint32(prefix[12:16], tokenID)

	sig := SymSignHMACSHA256(keys.SigningKey, append(append([]byte(nil), prefix...), toSignPlain...))
	enc, err := SymEncryptAES256CBC(keys.EncryptingKey, keys.IV, append(toSignPlain, sig...))
	if err != nil {
		return nil, err
	}
	return append(prefix, enc...), nil
}

type ParsedSym struct {
	ChannelID uint32
	TokenID   uint32
	SeqNum    uint32
	ReqID     uint32
	Body      []byte
}

func ParseSymChunk(raw []byte, mode uint32, keys *ChannelKeys) (ParsedSym, error) {
	if len(raw) < 16 {
		return ParsedSym{}, errors.New(core.Tr("MSG/CLO 报头过短", "MSG/CLO header too short"))
	}
	chID := binary.LittleEndian.Uint32(raw[8:12])
	tokID := binary.LittleEndian.Uint32(raw[12:16])
	payload := raw[16:]

	if mode == SecurityModeNone || keys == nil {
		if len(payload) < 8 {
			return ParsedSym{}, errors.New(core.Tr("MSG SequenceHeader 过短", "MSG SequenceHeader too short"))
		}
		return ParsedSym{
			ChannelID: chID,
			TokenID:   tokID,
			SeqNum:    binary.LittleEndian.Uint32(payload[0:4]),
			ReqID:     binary.LittleEndian.Uint32(payload[4:8]),
			Body:      payload[8:],
		}, nil
	}

	const sigLen = 32
	if mode == SecurityModeSign {
		if len(payload) < sigLen+8 {
			return ParsedSym{}, errors.New(core.Tr("MSG 签名消息过短", "Signed MSG message too short"))
		}
		signedEnd := len(raw) - sigLen
		if !SymVerifyHMACSHA256(keys.SigningKey, raw[:signedEnd], raw[signedEnd:]) {
			return ParsedSym{}, errors.New(core.Tr("MSG HMAC-SHA256 签名校验失败", "MSG HMAC-SHA256 signature verification failed"))
		}
		plain := payload[:len(payload)-sigLen]
		return ParsedSym{
			ChannelID: chID,
			TokenID:   tokID,
			SeqNum:    binary.LittleEndian.Uint32(plain[0:4]),
			ReqID:     binary.LittleEndian.Uint32(plain[4:8]),
			Body:      plain[8:],
		}, nil
	}

	dec, err := SymDecryptAES256CBC(keys.EncryptingKey, keys.IV, payload)
	if err != nil {
		return ParsedSym{}, err
	}
	if len(dec) < sigLen+9 {
		return ParsedSym{}, errors.New(core.Tr("MSG 解密长度不足", "Decrypted MSG too short"))
	}
	signedPart := dec[:len(dec)-sigLen]
	sig := dec[len(dec)-sigLen:]
	sigInput := append(append([]byte(nil), raw[:16]...), signedPart...)
	if !SymVerifyHMACSHA256(keys.SigningKey, sigInput, sig) {
		return ParsedSym{}, errors.New(core.Tr("MSG 解密后 HMAC-SHA256 校验失败", "MSG decrypted HMAC-SHA256 verification failed"))
	}
	padSize := int(signedPart[len(signedPart)-1])
	if padSize+1 >= len(signedPart) {
		return ParsedSym{}, errors.New(core.Tr("MSG 填充长度非法", "Invalid MSG padding length"))
	}
	plain := signedPart[:len(signedPart)-1-padSize]
	if len(plain) < 8 {
		return ParsedSym{}, errors.New(core.Tr("MSG 缺少 SequenceHeader", "MSG missing SequenceHeader"))
	}
	return ParsedSym{
		ChannelID: chID,
		TokenID:   tokID,
		SeqNum:    binary.LittleEndian.Uint32(plain[0:4]),
		ReqID:     binary.LittleEndian.Uint32(plain[4:8]),
		Body:      plain[8:],
	}, nil
}
