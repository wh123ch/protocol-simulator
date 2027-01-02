package dns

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
	"strings"
	"time"

	"protosim/core"
)

// loadOrCreateServerTLS loads explicit cert/key if provided, otherwise reuses or
// generates a self-signed ECDSA P-256 certificate persisted in certDir (dns-certs/).
func loadOrCreateServerTLS(certDir, certFile, keyFile, listenHost string) (*tls.Config, string, error) {
	if strings.TrimSpace(certFile) != "" && strings.TrimSpace(keyFile) != "" {
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, "", fmt.Errorf(core.Tr("加载自定义 DoT TLS 证书失败: %w", "Failed to load custom DoT TLS certificate: %w"), err)
		}
		return &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
		}, certFile, nil
	}

	if strings.TrimSpace(certDir) != "" {
		cp := filepath.Join(certDir, "cert.pem")
		kp := filepath.Join(certDir, "key.pem")
		if cert, ok := tryLoadValidCert(cp, kp); ok {
			return &tls.Config{
				Certificates: []tls.Certificate{cert},
				MinVersion:   tls.VersionTLS12,
			}, cp, nil
		}
		certPEM, keyPEM, err := generateSelfSignedCert(listenHost)
		if err != nil {
			return nil, "", err
		}
		if err := os.MkdirAll(certDir, 0o755); err != nil {
			return nil, "", fmt.Errorf(core.Tr("创建 DNS 证书目录失败: %w", "Failed to create DNS certificate directory: %w"), err)
		}
		if err := os.WriteFile(cp, certPEM, 0o644); err != nil {
			return nil, "", fmt.Errorf(core.Tr("写入 DNS TLS 证书失败: %w", "Failed to write DNS TLS certificate: %w"), err)
		}
		if err := os.WriteFile(kp, keyPEM, 0o600); err != nil {
			return nil, "", fmt.Errorf(core.Tr("写入 DNS TLS 私钥失败: %w", "Failed to write DNS TLS private key: %w"), err)
		}
		cert, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return nil, "", err
		}
		return &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
		}, cp, nil
	}

	certPEM, keyPEM, err := generateSelfSignedCert(listenHost)
	if err != nil {
		return nil, "", err
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, "", err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}, "(in-memory)", nil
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

func generateSelfSignedCert(listenHost string) (certPEM, keyPEM []byte, err error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf(core.Tr("生成 ECDSA 私钥失败: %w", "Failed to generate ECDSA private key: %w"), err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	dnsNames := []string{"localhost", "dns.example.local"}
	ips := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	if h := strings.TrimSpace(listenHost); h != "" && h != "0.0.0.0" && h != "::" {
		if ip := net.ParseIP(h); ip != nil {
			ips = append(ips, ip)
		} else if h != "localhost" {
			dnsNames = append(dnsNames, h)
		}
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "ProtoSim DNS-over-TLS Server",
			Organization: []string{"ProtoSim"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              dnsNames,
		IPAddresses:           ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, fmt.Errorf(core.Tr("签发自签名证书失败: %w", "Failed to sign self-signed certificate: %w"), err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, nil
}
