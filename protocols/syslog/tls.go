package syslog

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"protosim/core"
)

const (
	certFileName = "server.crt"
	keyFileName  = "server.key"
)

func formatFingerprint(hashLabel string, sum []byte) string {
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	return hashLabel + ":" + strings.Join(parts, ":")
}

// certFingerprints computes RFC 5425 §4.2.2 sha-1 and sha-256 fingerprints.
func certFingerprints(der []byte) (fpSHA1, fpSHA256 string) {
	s1 := sha1.Sum(der)
	s2 := sha256.Sum256(der)
	return formatFingerprint("sha-1", s1[:]), formatFingerprint("sha-256", s2[:])
}

func normalizeFingerprint(fp string) string {
	s := strings.TrimSpace(fp)
	if s == "" {
		return ""
	}
	idx := strings.IndexByte(s, ':')
	if idx <= 0 {
		return strings.ToUpper(s)
	}
	label := strings.ToLower(strings.TrimSpace(s[:idx]))
	rest := strings.ToUpper(strings.TrimSpace(s[idx+1:]))
	return label + ":" + rest
}

func buildCertInfo(cert tls.Certificate, crtPath, keyPath string) CertInfo {
	info := CertInfo{CertPath: crtPath, KeyPath: keyPath}
	if len(cert.Certificate) == 0 {
		return info
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return info
	}
	info.Subject = leaf.Subject.String()
	info.NotBefore = leaf.NotBefore.UTC().Format(time.RFC3339)
	info.NotAfter = leaf.NotAfter.UTC().Format(time.RFC3339)
	info.SHA1Fingerprint, info.SHA256Fingerprint = certFingerprints(cert.Certificate[0])
	return info
}

func buildServerTLSConfig(cert tls.Certificate, clientAuthMode string, allowedFPs []string) *tls.Config {
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}
	switch strings.ToLower(strings.TrimSpace(clientAuthMode)) {
	case ClientAuthRequest:
		cfg.ClientAuth = tls.RequestClientCert
	case ClientAuthFingerprint:
		allowSet := make(map[string]struct{}, len(allowedFPs))
		for _, fp := range allowedFPs {
			if n := normalizeFingerprint(fp); n != "" {
				allowSet[n] = struct{}{}
			}
		}
		cfg.ClientAuth = tls.RequireAnyClientCert
		cfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New(core.Tr("缺少客户端 TLS 证书（RFC 5425 指纹白名单模式）", "Missing client TLS certificate (RFC 5425 fingerprint mode)"))
			}
			fp1, fp2 := certFingerprints(rawCerts[0])
			if _, ok := allowSet[normalizeFingerprint(fp2)]; ok {
				return nil
			}
			if _, ok := allowSet[normalizeFingerprint(fp1)]; ok {
				return nil
			}
			return fmt.Errorf(core.Tr("客户端证书指纹未授权: %s", "Client certificate fingerprint not authorized: %s"), fp2)
		}
	default:
		cfg.ClientAuth = tls.NoClientCert
	}
	return cfg
}

// loadOrGenerateServerTLSConfig loads a valid ECDSA P-256 cert/key from certsDir,
// regenerating automatically when missing, invalid, or expiring within 24h.
// Enforces TLS 1.2+ per RFC 5425 §4.2.
func loadOrGenerateServerTLSConfig(certsDir, clientAuthMode string, allowedFPs []string, forceRegen bool) (*tls.Config, CertInfo, error) {
	if certsDir != "" {
		if mkErr := os.MkdirAll(certsDir, 0o755); mkErr != nil {
			return nil, CertInfo{}, fmt.Errorf(core.Tr("创建 Syslog 证书目录失败: %w", "Failed to create Syslog certificate directory: %w"), mkErr)
		}
		crtPath := filepath.Join(certsDir, certFileName)
		keyPath := filepath.Join(certsDir, keyFileName)
		if !forceRegen {
			if loaded, lerr := loadValidCert(crtPath, keyPath); lerr == nil {
				return buildServerTLSConfig(loaded, clientAuthMode, allowedFPs), buildCertInfo(loaded, crtPath, keyPath), nil
			}
		}
		crtPEM, keyPEM, gerr := generateSelfSignedECDSA()
		if gerr != nil {
			return nil, CertInfo{}, gerr
		}
		if werr := os.WriteFile(crtPath, crtPEM, 0o644); werr != nil {
			return nil, CertInfo{}, fmt.Errorf(core.Tr("写入 Syslog 证书失败: %w", "Failed to write Syslog certificate: %w"), werr)
		}
		if werr := os.WriteFile(keyPath, keyPEM, 0o600); werr != nil {
			return nil, CertInfo{}, fmt.Errorf(core.Tr("写入 Syslog 私钥失败: %w", "Failed to write Syslog private key: %w"), werr)
		}
		cert, err := tls.X509KeyPair(crtPEM, keyPEM)
		if err != nil {
			return nil, CertInfo{}, err
		}
		return buildServerTLSConfig(cert, clientAuthMode, allowedFPs), buildCertInfo(cert, crtPath, keyPath), nil
	}

	// In-memory fallback (e.g., unit tests without ConfigDir).
	crtPEM, keyPEM, err := generateSelfSignedECDSA()
	if err != nil {
		return nil, CertInfo{}, err
	}
	cert, err := tls.X509KeyPair(crtPEM, keyPEM)
	if err != nil {
		return nil, CertInfo{}, err
	}
	return buildServerTLSConfig(cert, clientAuthMode, allowedFPs), buildCertInfo(cert, "(in-memory)", "(in-memory)"), nil
}

func loadValidCert(crtPath, keyPath string) (tls.Certificate, error) {
	cert, err := tls.LoadX509KeyPair(crtPath, keyPath)
	if err != nil {
		return tls.Certificate{}, err
	}
	if len(cert.Certificate) == 0 {
		return tls.Certificate{}, errors.New(core.Tr("证书链为空", "Certificate chain is empty"))
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || now.Add(24*time.Hour).After(leaf.NotAfter) {
		return tls.Certificate{}, errors.New(core.Tr("证书已过期或即将过期", "Certificate expired or expiring soon"))
	}
	return cert, nil
}

func generateSelfSignedECDSA() (crtPEM, keyPEM []byte, err error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf(core.Tr("生成 ECDSA P-256 私钥失败: %w", "Failed to generate ECDSA P-256 private key: %w"), err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "protosim-syslog",
			Organization: []string{"ProtoSim Syslog Lab"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost", "protosim-syslog"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, fmt.Errorf(core.Tr("签发自签名 X.509 证书失败: %w", "Failed to sign self-signed X.509 certificate: %w"), err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	crtPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return crtPEM, keyPEM, nil
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	default:
		return fmt.Sprintf("0x%04X", v)
	}
}
