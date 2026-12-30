package quic

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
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
	"time"

	"protosim/core"
)

// EnsureServerCert loads a valid, unexpired self-signed ECDSA P-256 certificate
// from certDir, or generates and persists a new pair (server.crt / server.key).
func EnsureServerCert(certDir string) (tls.Certificate, string, string, error) {
	if certDir == "" {
		cert, err := generateSelfSignedCert("", "")
		return cert, "", "", err
	}
	if err := os.MkdirAll(certDir, 0o755); err != nil {
		return tls.Certificate{}, "", "", fmt.Errorf(core.Tr("创建 QUIC 证书目录失败: %w", "Failed to create QUIC certificate directory: %w"), err)
	}
	certPath := filepath.Join(certDir, "server.crt")
	keyPath := filepath.Join(certDir, "server.key")

	if cert, err := loadValidCert(certPath, keyPath); err == nil {
		return cert, certPath, keyPath, nil
	}
	cert, err := generateSelfSignedCert(certPath, keyPath)
	if err != nil {
		return tls.Certificate{}, "", "", err
	}
	return cert, certPath, keyPath, nil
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
			CommonName:   "ProtoSim QUIC Lab Server",
			Organization: []string{"ProtoSim"},
		},
		NotBefore:             now,
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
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
