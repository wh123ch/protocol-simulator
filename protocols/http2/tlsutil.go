package http2

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"

	"protosim/core"
)

const (
	certFileName = "server.crt"
	keyFileName  = "server.key"
)

// EnsureServerTLSConfig loads or generates a self-signed ECDSA P-256 certificate
// persisted under certDir and returns a TLS 1.2+ config advertising ALPN "h2".
func EnsureServerTLSConfig(certDir string) (*tls.Config, string, error) {
	if certDir == "" {
		cert, err := generateSelfSignedCert()
		if err != nil {
			return nil, "", err
		}
		return buildServerTLSConfig(cert), "memory", nil
	}
	if err := os.MkdirAll(certDir, 0o755); err != nil {
		return nil, "", fmt.Errorf(core.Tr("创建证书目录失败: %w", "failed to create certificate directory: %w"), err)
	}
	certPath := filepath.Join(certDir, certFileName)
	keyPath := filepath.Join(certDir, keyFileName)

	if cert, ok := tryLoadValidCert(certPath, keyPath); ok {
		return buildServerTLSConfig(cert), certPath, nil
	}
	cert, certPEM, keyPEM, err := generateSelfSignedCertPEM()
	if err != nil {
		return nil, "", err
	}
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return nil, "", fmt.Errorf(core.Tr("写入默认证书失败: %w", "failed to write default certificate: %w"), err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return nil, "", fmt.Errorf(core.Tr("写入默认私钥失败: %w", "failed to write default private key: %w"), err)
	}
	return buildServerTLSConfig(cert), certPath, nil
}

func buildServerTLSConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12, // RFC 9113 §9.2
		NextProtos:   []string{ALPNProtocolH2},
	}
}

func tryLoadValidCert(certPath, keyPath string) (tls.Certificate, bool) {
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil || len(cert.Certificate) == 0 {
		return tls.Certificate{}, false
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return tls.Certificate{}, false
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || now.Add(24*time.Hour).After(leaf.NotAfter) {
		return tls.Certificate{}, false
	}
	return cert, true
}

func generateSelfSignedCert() (tls.Certificate, error) {
	cert, _, _, err := generateSelfSignedCertPEM()
	return cert, err
}

func generateSelfSignedCertPEM() (tls.Certificate, []byte, []byte, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, nil, fmt.Errorf(core.Tr("生成 ECDSA 私钥失败: %w", "failed to generate ECDSA private key: %w"), err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, nil, nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "ProtoSim HTTP/2 Local Server",
			Organization: []string{"ProtoSim"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, nil, nil, fmt.Errorf(core.Tr("签发自签名证书失败: %w", "failed to issue self-signed certificate: %w"), err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, nil, nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, nil, nil, err
	}
	return cert, certPEM, keyPEM, nil
}
