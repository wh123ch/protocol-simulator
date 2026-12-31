package iccp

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

const (
	caCertFile     = "ca.crt"
	caKeyFile      = "ca.key"
	serverCertFile = "server.crt"
	serverKeyFile  = "server.key"
	clientCertFile = "client.crt"
	clientKeyFile  = "client.key"
)

// CertBundlePaths lists persisted auto-generated certificate files (never exposes private key contents).
type CertBundlePaths struct {
	Dir        string `json:"dir"`
	CACert     string `json:"caCert"`
	ServerCert string `json:"serverCert"`
	ClientCert string `json:"clientCert"`
	ServerFP   string `json:"serverFingerprint"`
	ClientFP   string `json:"clientFingerprint"`
}

func certFingerprintSHA256(der []byte) string {
	sum := sha256.Sum256(der)
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

func normalizeFingerprint(fp string) string {
	return strings.ToUpper(strings.NewReplacer(":", "", " ", "", "-", "").Replace(strings.TrimSpace(fp)))
}

func isValidCertPair(crtPath, keyPath string) (tls.Certificate, *x509.Certificate, bool) {
	cert, err := tls.LoadX509KeyPair(crtPath, keyPath)
	if err != nil || len(cert.Certificate) == 0 {
		return tls.Certificate{}, nil, false
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return tls.Certificate{}, nil, false
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || now.Add(24*time.Hour).After(leaf.NotAfter) {
		return tls.Certificate{}, nil, false
	}
	return cert, leaf, true
}

func generateECDSACA() (*x509.Certificate, *ecdsa.PrivateKey, []byte, []byte, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, nil, nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "ProtoSim ICCP Root CA", Organization: []string{"ProtoSim ICCP Lab"}},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(5 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	return cert, priv,
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), nil
}

func issueLeafECDSA(caCert *x509.Certificate, caKey *ecdsa.PrivateKey, cn string, isServer bool) ([]byte, []byte, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	eku := []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	var dnsNames []string
	var ips []net.IP
	if isServer {
		eku = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		dnsNames = []string{"localhost"}
		ips = []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"ProtoSim ICCP Lab"}},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           eku,
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
		IPAddresses:           ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &priv.PublicKey, caKey)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), nil
}

// ensureCertBundle reuses valid certs in certsDir or generates a fresh CA + server + client ECDSA P-256 bundle.
func ensureCertBundle(certsDir string) (caPool *x509.CertPool, serverCert, clientCert tls.Certificate, paths CertBundlePaths, err error) {
	if certsDir == "" {
		// In-memory fallback for unit tests without a ConfigDir.
		ca, caKey, caPEM, _, e := generateECDSACA()
		if e != nil {
			return nil, tls.Certificate{}, tls.Certificate{}, paths, e
		}
		srvPEM, srvKeyPEM, e := issueLeafECDSA(ca, caKey, "localhost", true)
		if e != nil {
			return nil, tls.Certificate{}, tls.Certificate{}, paths, e
		}
		cliPEM, cliKeyPEM, e := issueLeafECDSA(ca, caKey, "iccp-client", false)
		if e != nil {
			return nil, tls.Certificate{}, tls.Certificate{}, paths, e
		}
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(caPEM)
		sc, e := tls.X509KeyPair(srvPEM, srvKeyPEM)
		if e != nil {
			return nil, tls.Certificate{}, tls.Certificate{}, paths, e
		}
		cc, e := tls.X509KeyPair(cliPEM, cliKeyPEM)
		if e != nil {
			return nil, tls.Certificate{}, tls.Certificate{}, paths, e
		}
		return pool, sc, cc, CertBundlePaths{
			Dir:        "(in-memory)",
			ServerFP:   certFingerprintSHA256(sc.Certificate[0]),
			ClientFP:   certFingerprintSHA256(cc.Certificate[0]),
		}, nil
	}

	if mkErr := os.MkdirAll(certsDir, 0o755); mkErr != nil {
		return nil, tls.Certificate{}, tls.Certificate{}, paths, fmt.Errorf(core.Tr("创建 ICCP 证书目录失败: %w", "Failed to create ICCP certs dir: %w"), mkErr)
	}
	caCrtPath := filepath.Join(certsDir, caCertFile)
	caKeyPath := filepath.Join(certsDir, caKeyFile)
	srvCrtPath := filepath.Join(certsDir, serverCertFile)
	srvKeyPath := filepath.Join(certsDir, serverKeyFile)
	cliCrtPath := filepath.Join(certsDir, clientCertFile)
	cliKeyPath := filepath.Join(certsDir, clientKeyFile)

	var caCert *x509.Certificate
	var caKey *ecdsa.PrivateKey
	var caPEM []byte

	if caPair, leaf, ok := isValidCertPair(caCrtPath, caKeyPath); ok && leaf.IsCA {
		caCert = leaf
		caPEM, _ = os.ReadFile(caCrtPath)
		if ek, ok := caPair.PrivateKey.(*ecdsa.PrivateKey); ok {
			caKey = ek
		}
	}
	if caCert == nil || caKey == nil {
		var keyPEM []byte
		caCert, caKey, caPEM, keyPEM, err = generateECDSACA()
		if err != nil {
			return nil, tls.Certificate{}, tls.Certificate{}, paths, err
		}
		if err = os.WriteFile(caCrtPath, caPEM, 0o644); err != nil {
			return nil, tls.Certificate{}, tls.Certificate{}, paths, err
		}
		if err = os.WriteFile(caKeyPath, keyPEM, 0o600); err != nil {
			return nil, tls.Certificate{}, tls.Certificate{}, paths, err
		}
	}

	caPool = x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caPEM) {
		return nil, tls.Certificate{}, tls.Certificate{}, paths, errors.New(core.Tr("加载 ICCP Root CA 失败", "Failed to load ICCP Root CA"))
	}

	var srvLeaf, cliLeaf *x509.Certificate
	var ok bool
	serverCert, srvLeaf, ok = isValidCertPair(srvCrtPath, srvKeyPath)
	if !ok {
		srvPEM, srvKeyPEM, e := issueLeafECDSA(caCert, caKey, "localhost", true)
		if e != nil {
			return nil, tls.Certificate{}, tls.Certificate{}, paths, e
		}
		if e = os.WriteFile(srvCrtPath, srvPEM, 0o644); e != nil {
			return nil, tls.Certificate{}, tls.Certificate{}, paths, e
		}
		if e = os.WriteFile(srvKeyPath, srvKeyPEM, 0o600); e != nil {
			return nil, tls.Certificate{}, tls.Certificate{}, paths, e
		}
		serverCert, err = tls.X509KeyPair(srvPEM, srvKeyPEM)
		if err != nil {
			return nil, tls.Certificate{}, tls.Certificate{}, paths, err
		}
		srvLeaf, _ = x509.ParseCertificate(serverCert.Certificate[0])
	}

	clientCert, cliLeaf, ok = isValidCertPair(cliCrtPath, cliKeyPath)
	if !ok {
		cliPEM, cliKeyPEM, e := issueLeafECDSA(caCert, caKey, "iccp-client", false)
		if e != nil {
			return nil, tls.Certificate{}, tls.Certificate{}, paths, e
		}
		if e = os.WriteFile(cliCrtPath, cliPEM, 0o644); e != nil {
			return nil, tls.Certificate{}, tls.Certificate{}, paths, e
		}
		if e = os.WriteFile(cliKeyPath, cliKeyPEM, 0o600); e != nil {
			return nil, tls.Certificate{}, tls.Certificate{}, paths, e
		}
		clientCert, err = tls.X509KeyPair(cliPEM, cliKeyPEM)
		if err != nil {
			return nil, tls.Certificate{}, tls.Certificate{}, paths, err
		}
		cliLeaf, _ = x509.ParseCertificate(clientCert.Certificate[0])
	}

	paths = CertBundlePaths{
		Dir:        certsDir,
		CACert:     caCrtPath,
		ServerCert: srvCrtPath,
		ClientCert: cliCrtPath,
	}
	if srvLeaf != nil {
		paths.ServerFP = certFingerprintSHA256(srvLeaf.Raw)
	}
	if cliLeaf != nil {
		paths.ClientFP = certFingerprintSHA256(cliLeaf.Raw)
	}
	return caPool, serverCert, clientCert, paths, nil
}

func buildServerTLSConfig(cfg ServerConfig) (*tls.Config, CertBundlePaths, error) {
	caPool, srvCert, _, paths, err := ensureCertBundle(cfg.CertsDir)
	if err != nil {
		return nil, paths, err
	}
	tcfg := &tls.Config{
		Certificates: []tls.Certificate{srvCert},
		MinVersion:   tls.VersionTLS12,
	}
	if cfg.TLSMode == TLSModeMTLS {
		tcfg.ClientCAs = caPool
		tcfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return tcfg, paths, nil
}

func buildClientTLSConfig(cfg ClientConfig) (*tls.Config, error) {
	tcfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: cfg.SkipTLSVerify,
	}
	if cfg.CertsDir != "" || cfg.TLSMode == TLSModeMTLS {
		caPool, _, cliCert, _, err := ensureCertBundle(cfg.CertsDir)
		if err != nil {
			return nil, err
		}
		if !cfg.SkipTLSVerify {
			tcfg.RootCAs = caPool
		}
		if cfg.TLSMode == TLSModeMTLS {
			tcfg.Certificates = []tls.Certificate{cliCert}
		}
	}
	return tcfg, nil
}

func isFingerprintAllowed(fp string, pinned []string) bool {
	if len(pinned) == 0 {
		return true
	}
	norm := normalizeFingerprint(fp)
	for _, entry := range pinned {
		e := normalizeFingerprint(entry)
		if e != "" && e == norm {
			return true
		}
	}
	return false
}
