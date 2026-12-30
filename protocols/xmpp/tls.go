package xmpp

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

const (
	certFileName = "server.crt"
	keyFileName  = "server.key"
)

// loadOrGenerateServerTLSConfig loads an existing self-signed ECDSA P-256 cert/key
// from certsDir if valid and not expiring soon, or generates and persists a new pair.
// Enforces TLS 1.2+ per RFC 7590.
func loadOrGenerateServerTLSConfig(certsDir, domain string) (*tls.Config, string, error) {
	if domain == "" {
		domain = DefaultDomain
	}
	var cert tls.Certificate
	var err error
	if certsDir != "" {
		if mkErr := os.MkdirAll(certsDir, 0o755); mkErr != nil {
			return nil, "", fmt.Errorf(core.Tr("创建 XMPP 证书目录失败: %w", "Failed to create XMPP certificate directory: %w"), mkErr)
		}
		crtPath := filepath.Join(certsDir, certFileName)
		keyPath := filepath.Join(certsDir, keyFileName)
		if loaded, lerr := loadValidCert(crtPath, keyPath); lerr == nil {
			return &tls.Config{
				Certificates: []tls.Certificate{loaded},
				MinVersion:   tls.VersionTLS12,
			}, crtPath, nil
		}
		crtPEM, keyPEM, gerr := generateSelfSignedECDSA(domain)
		if gerr != nil {
			return nil, "", gerr
		}
		if werr := os.WriteFile(crtPath, crtPEM, 0o644); werr != nil {
			return nil, "", fmt.Errorf(core.Tr("写入 XMPP 证书失败: %w", "Failed to write XMPP certificate: %w"), werr)
		}
		if werr := os.WriteFile(keyPath, keyPEM, 0o600); werr != nil {
			return nil, "", fmt.Errorf(core.Tr("写入 XMPP 私钥失败: %w", "Failed to write XMPP private key: %w"), werr)
		}
		cert, err = tls.X509KeyPair(crtPEM, keyPEM)
		if err != nil {
			return nil, "", err
		}
		return &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
		}, crtPath, nil
	}

	// Ephemeral in-memory fallback when no config dir is provided (e.g. unit tests).
	crtPEM, keyPEM, err := generateSelfSignedECDSA(domain)
	if err != nil {
		return nil, "", err
	}
	cert, err = tls.X509KeyPair(crtPEM, keyPEM)
	if err != nil {
		return nil, "", err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}, "(in-memory)", nil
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

func generateSelfSignedECDSA(domain string) (crtPEM, keyPEM []byte, err error) {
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
	dnsNames := []string{"localhost"}
	if domain != "" && domain != "localhost" {
		dnsNames = append([]string{domain}, dnsNames...)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   domain,
			Organization: []string{"ProtoSim XMPP Lab"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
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
