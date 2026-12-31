package rdp

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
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

// CertInfo describes the active RDP server TLS certificate for UI display.
type CertInfo struct {
	CertPath          string `json:"certPath"`
	KeyPath           string `json:"keyPath"`
	Subject           string `json:"subject"`
	FingerprintSHA256 string `json:"fingerprintSha256"`
	NotBefore         string `json:"notBefore"`
	NotAfter          string `json:"notAfter"`
	Valid             bool   `json:"valid"`
	Error             string `json:"error,omitempty"`
}

// CertFingerprintSHA256 returns uppercase colon-separated SHA-256 hex digest.
func CertFingerprintSHA256(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	sum := sha256.Sum256(cert.Raw)
	h := strings.ToUpper(hex.EncodeToString(sum[:]))
	var sb strings.Builder
	for i := 0; i < len(h); i += 2 {
		if i > 0 {
			sb.WriteByte(':')
		}
		sb.WriteString(h[i : i+2])
	}
	return sb.String()
}

// CertDir returns the default certificate folder inside configDir.
func CertDir(configDir string) string {
	if strings.TrimSpace(configDir) == "" {
		return ""
	}
	return filepath.Join(configDir, "rdp-certs")
}

// EnsureServerCert loads a valid self-signed ECDSA P-256 cert from certDir or generates one.
func EnsureServerCert(certDir string) (tls.Certificate, CertInfo, error) {
	if certDir == "" {
		cert, err := generateSelfSignedCert("", "")
		if err != nil {
			return tls.Certificate{}, CertInfo{Error: err.Error()}, err
		}
		return cert, certInfoFromTLS(cert, "", ""), nil
	}
	if err := os.MkdirAll(certDir, 0o755); err != nil {
		err = fmt.Errorf(core.Tr("创建 RDP 证书目录失败: %w", "Failed to create RDP certificate directory: %w"), err)
		return tls.Certificate{}, CertInfo{Error: err.Error()}, err
	}
	certPath := filepath.Join(certDir, "server.crt")
	keyPath := filepath.Join(certDir, "server.key")

	if cert, err := loadValidCert(certPath, keyPath); err == nil {
		return cert, certInfoFromTLS(cert, certPath, keyPath), nil
	}
	cert, err := generateSelfSignedCert(certPath, keyPath)
	if err != nil {
		return tls.Certificate{}, CertInfo{CertPath: certPath, KeyPath: keyPath, Error: err.Error()}, err
	}
	return cert, certInfoFromTLS(cert, certPath, keyPath), nil
}

// RegenerateServerCert unconditionally generates and saves a fresh ECDSA P-256 certificate pair.
func RegenerateServerCert(certDir string) (tls.Certificate, CertInfo, error) {
	var certPath, keyPath string
	if certDir != "" {
		if err := os.MkdirAll(certDir, 0o755); err != nil {
			return tls.Certificate{}, CertInfo{Error: err.Error()}, fmt.Errorf(core.Tr("创建 RDP 证书目录失败: %w", "Failed to create RDP certificate directory: %w"), err)
		}
		certPath = filepath.Join(certDir, "server.crt")
		keyPath = filepath.Join(certDir, "server.key")
	}
	cert, err := generateSelfSignedCert(certPath, keyPath)
	if err != nil {
		return tls.Certificate{}, CertInfo{CertPath: certPath, KeyPath: keyPath, Error: err.Error()}, err
	}
	return cert, certInfoFromTLS(cert, certPath, keyPath), nil
}

// ImportServerCertPEM validates and persists a custom PEM certificate and private key.
func ImportServerCertPEM(certDir, certPEM, keyPEM string) (tls.Certificate, CertInfo, error) {
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return tls.Certificate{}, CertInfo{Error: err.Error()}, fmt.Errorf(core.Tr("PEM 证书/私钥无效: %w", "Invalid PEM certificate/key: %w"), err)
	}
	if len(cert.Certificate) > 0 {
		if leaf, perr := x509.ParseCertificate(cert.Certificate[0]); perr == nil {
			cert.Leaf = leaf
		}
	}
	var certPath, keyPath string
	if certDir != "" {
		if err := os.MkdirAll(certDir, 0o755); err != nil {
			return tls.Certificate{}, CertInfo{Error: err.Error()}, err
		}
		certPath = filepath.Join(certDir, "server.crt")
		keyPath = filepath.Join(certDir, "server.key")
		if err := os.WriteFile(certPath, []byte(certPEM), 0o644); err != nil {
			return tls.Certificate{}, CertInfo{Error: err.Error()}, err
		}
		if err := os.WriteFile(keyPath, []byte(keyPEM), 0o600); err != nil {
			return tls.Certificate{}, CertInfo{Error: err.Error()}, err
		}
	}
	return cert, certInfoFromTLS(cert, certPath, keyPath), nil
}

func loadValidCert(certPath, keyPath string) (tls.Certificate, error) {
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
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
		return tls.Certificate{}, errors.New(core.Tr("证书即将过期或已过期", "Certificate is expired or expiring soon"))
	}
	cert.Leaf = leaf
	return cert, nil
}

func generateSelfSignedCert(certPath, keyPath string) (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf(core.Tr("生成 ECDSA P-256 私钥失败: %w", "Failed to generate ECDSA P-256 private key: %w"), err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf(core.Tr("生成证书序列号失败: %w", "Failed to generate certificate serial number: %w"), err)
	}
	now := time.Now().Add(-5 * time.Minute)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "ProtoSim RDP Server",
			Organization: []string{"ProtoSim"},
		},
		NotBefore:             now,
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost", "protosim.local"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf(core.Tr("签发自签名证书失败: %w", "Failed to create self-signed certificate: %w"), err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf(core.Tr("编码私钥失败: %w", "Failed to marshal private key: %w"), err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	if certPath != "" && keyPath != "" {
		if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
			return tls.Certificate{}, fmt.Errorf(core.Tr("写入证书文件失败: %w", "Failed to write certificate file: %w"), err)
		}
		if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
			return tls.Certificate{}, fmt.Errorf(core.Tr("写入私钥文件失败: %w", "Failed to write private key file: %w"), err)
		}
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, _ := x509.ParseCertificate(der)
	cert.Leaf = leaf
	return cert, nil
}

func certInfoFromTLS(cert tls.Certificate, certPath, keyPath string) CertInfo {
	info := CertInfo{
		CertPath: certPath,
		KeyPath:  keyPath,
		Valid:    cert.Leaf != nil,
	}
	if cert.Leaf != nil {
		info.Subject = cert.Leaf.Subject.String()
		info.FingerprintSHA256 = CertFingerprintSHA256(cert.Leaf)
		info.NotBefore = cert.Leaf.NotBefore.Format("2006-01-02 15:04:05")
		info.NotAfter = cert.Leaf.NotAfter.Format("2006-01-02 15:04:05")
	}
	return info
}
