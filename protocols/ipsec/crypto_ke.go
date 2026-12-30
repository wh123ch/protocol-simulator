package ipsec

import (
	"crypto/ecdh"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"protosim/core"
)

// KESpec describes a Tier 1 Key Exchange method (MODP DH, ECP, X25519, ML-KEM).
type KESpec struct {
	Name  string
	ID    uint16
	IsKEM bool
}

var keRegistry = []KESpec{
	{Name: "modp2048", ID: KEMODP2048},
	{Name: "modp3072", ID: KEMODP3072},
	{Name: "modp4096", ID: KEMODP4096},
	{Name: "modp6144", ID: KEMODP6144},
	{Name: "modp8192", ID: KEMODP8192},
	{Name: "modp1536", ID: KEMODP1536},
	{Name: "modp1024", ID: KEMODP1024},
	{Name: "modp768", ID: KEMODP768},
	{Name: "modp1024s160", ID: KEMODP1024s160},
	{Name: "modp2048s224", ID: KEMODP2048s224},
	{Name: "modp2048s256", ID: KEMODP2048s256},
	{Name: "ecp256", ID: KEECP256},
	{Name: "ecp384", ID: KEECP384},
	{Name: "ecp521", ID: KEECP521},
	{Name: "ecp224", ID: KEECP224},
	{Name: "curve25519", ID: KECurve25519},
	{Name: "mlkem768", ID: KEMLKEM768, IsKEM: true},
	{Name: "mlkem1024", ID: KEMLKEM1024, IsKEM: true},
}

func LookupKEByName(name string) (KESpec, bool) {
	n := strings.ToLower(strings.TrimSpace(name))
	switch n {
	case "x25519":
		n = "curve25519"
	case "ml-kem-768":
		n = "mlkem768"
	case "ml-kem-1024":
		n = "mlkem1024"
	case "dh14":
		n = "modp2048"
	case "dh19":
		n = "ecp256"
	case "dh20":
		n = "ecp384"
	case "dh21":
		n = "ecp521"
	case "dh31":
		n = "curve25519"
	}
	for _, s := range keRegistry {
		if s.Name == n {
			return s, true
		}
	}
	return KESpec{}, false
}

func LookupKEByID(id uint16) (KESpec, bool) {
	for _, s := range keRegistry {
		if s.ID == id {
			return s, true
		}
	}
	return KESpec{}, false
}

func AllKENames() []string {
	out := make([]string, 0, len(keRegistry))
	for _, s := range keRegistry {
		out = append(out, s.Name)
	}
	return out
}

// KESession holds one side's ephemeral DH/ECDH/ML-KEM key state.
type KESession struct {
	Group uint16
	IsKEM bool

	// MODP DH
	p, g, q *big.Int
	privInt *big.Int
	pubLen  int

	// crypto/ecdh (P-256/P-384/P-521/X25519)
	ecdhPriv *ecdh.PrivateKey

	// legacy ECP-224 (crypto/elliptic)
	ec224Priv []byte

	// ML-KEM-768 / 1024 (initiator holds dk; responder encapsulates)
	mlkem768DK  *mlkem.DecapsulationKey768
	mlkem1024DK *mlkem.DecapsulationKey1024

	pubBytes []byte // KEi/KEr wire data
}

// NewKEInitiator creates an ephemeral KE state for the initiator (DH pubkey or KEM ek).
func NewKEInitiator(group uint16) (*KESession, error) {
	s := &KESession{Group: group}
	if mp, ok := modpGroups[group]; ok {
		p, okP := new(big.Int).SetString(mp.pHex, 16)
		g, okG := new(big.Int).SetString(mp.gHex, 16)
		if !okP || !okG {
			return nil, fmt.Errorf(core.Tr("MODP 组 %d 参数初始化失败", "Failed to initialize MODP group %d parameters"), group)
		}
		var q *big.Int
		if mp.qHex != "" {
			q, _ = new(big.Int).SetString(mp.qHex, 16)
		}
		privBytes := make([]byte, (mp.bits+7)/8)
		if _, err := rand.Read(privBytes); err != nil {
			return nil, err
		}
		priv := new(big.Int).SetBytes(privBytes)
		two := big.NewInt(2)
		if q != nil {
			priv.Mod(priv, new(big.Int).Sub(q, two))
			priv.Add(priv, two)
		} else {
			// Safe exponent range [2, p-2]
			pMinus2 := new(big.Int).Sub(p, two)
			priv.Mod(priv, pMinus2)
			priv.Add(priv, two)
		}
		pub := new(big.Int).Exp(g, priv, p)
		s.p, s.g, s.q, s.privInt = p, g, q, priv
		s.pubLen = (mp.bits + 7) / 8
		s.pubBytes = padLeftBig(pub, s.pubLen)
		return s, nil
	}

	switch group {
	case KEECP256, KEECP384, KEECP521:
		var c ecdh.Curve
		var coordLen int
		switch group {
		case KEECP256:
			c, coordLen = ecdh.P256(), 32
		case KEECP384:
			c, coordLen = ecdh.P384(), 48
		case KEECP521:
			c, coordLen = ecdh.P521(), 66 // RFC 5903 §7: pad to 528 bits per coord
		}
		priv, err := c.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		raw := priv.PublicKey().Bytes() // 0x04 || x || y
		if len(raw) != 1+2*coordLen {
			return nil, fmt.Errorf(core.Tr("ECP %d 公钥长度异常: %d", "Unexpected ECP %d public key length: %d"), group, len(raw))
		}
		s.ecdhPriv = priv
		s.pubBytes = append([]byte(nil), raw[1:]...)
		return s, nil
	case KEECP224:
		priv, x, y, err := elliptic.GenerateKey(elliptic.P224(), rand.Reader)
		if err != nil {
			return nil, err
		}
		s.ec224Priv = priv
		s.pubBytes = append(padLeftBig(x, 28), padLeftBig(y, 28)...)
		return s, nil
	case KECurve25519:
		priv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		s.ecdhPriv = priv
		s.pubBytes = append([]byte(nil), priv.PublicKey().Bytes()...)
		return s, nil
	case KEMLKEM768:
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			return nil, err
		}
		s.IsKEM = true
		s.mlkem768DK = dk
		s.pubBytes = dk.EncapsulationKey().Bytes()
		return s, nil
	case KEMLKEM1024:
		dk, err := mlkem.GenerateKey1024()
		if err != nil {
			return nil, err
		}
		s.IsKEM = true
		s.mlkem1024DK = dk
		s.pubBytes = dk.EncapsulationKey().Bytes()
		return s, nil
	default:
		return nil, fmt.Errorf(core.Tr("不支持的密钥交换组: %d", "Unsupported key exchange group: %d"), group)
	}
}

// PublicData returns the wire KE payload data (KEi or KEr).
func (s *KESession) PublicData() []byte {
	return append([]byte(nil), s.pubBytes...)
}

// ComputeShared computes the initiator's shared secret from the responder's peerKE data.
func (s *KESession) ComputeShared(peerKE []byte) ([]byte, error) {
	if s.p != nil {
		y := new(big.Int).SetBytes(peerKE)
		if err := validateMODPPub(y, s.p, s.q); err != nil {
			return nil, err
		}
		ss := new(big.Int).Exp(y, s.privInt, s.p)
		return padLeftBig(ss, s.pubLen), nil
	}
	switch s.Group {
	case KEECP256, KEECP384, KEECP521:
		var c ecdh.Curve
		var coordLen int
		switch s.Group {
		case KEECP256:
			c, coordLen = ecdh.P256(), 32
		case KEECP384:
			c, coordLen = ecdh.P384(), 48
		case KEECP521:
			c, coordLen = ecdh.P521(), 66
		}
		if len(peerKE) != 2*coordLen {
			return nil, fmt.Errorf(core.Tr("ECP %d 对端公钥长度错误: got %d, want %d", "ECP %d invalid peer public key length: got %d, want %d"), s.Group, len(peerKE), 2*coordLen)
		}
		uncomp := make([]byte, 1+len(peerKE))
		uncomp[0] = 0x04
		copy(uncomp[1:], peerKE)
		pub, err := c.NewPublicKey(uncomp)
		if err != nil {
			return nil, err
		}
		return s.ecdhPriv.ECDH(pub) // returns fixed-length x coordinate per RFC 5903 §7
	case KEECP224:
		if len(peerKE) != 56 {
			return nil, fmt.Errorf(core.Tr("ECP-224 对端公钥长度错误: got %d, want 56", "ECP-224 invalid peer public key length: got %d, want 56"), len(peerKE))
		}
		x := new(big.Int).SetBytes(peerKE[:28])
		y := new(big.Int).SetBytes(peerKE[28:])
		if !elliptic.P224().IsOnCurve(x, y) {
			return nil, errors.New(core.Tr("ECP-224 对端公钥不在曲线上", "ECP-224 peer public key is not on curve"))
		}
		sx, _ := elliptic.P224().ScalarMult(x, y, s.ec224Priv)
		if sx.Sign() == 0 {
			return nil, errors.New(core.Tr("ECP-224 共享密钥无效", "Invalid ECP-224 shared secret"))
		}
		return padLeftBig(sx, 28), nil
	case KECurve25519:
		if len(peerKE) != 32 {
			return nil, fmt.Errorf(core.Tr("X25519 对端公钥长度错误: got %d, want 32", "X25519 invalid peer public key length: got %d, want 32"), len(peerKE))
		}
		// RFC 8031 §3.2: mask MSB of final byte on receive.
		masked := append([]byte(nil), peerKE...)
		masked[31] &= 0x7F
		pub, err := ecdh.X25519().NewPublicKey(masked)
		if err != nil {
			return nil, err
		}
		return s.ecdhPriv.ECDH(pub)
	case KEMLKEM768:
		return s.mlkem768DK.Decapsulate(peerKE)
	case KEMLKEM1024:
		return s.mlkem1024DK.Decapsulate(peerKE)
	default:
		return nil, fmt.Errorf(core.Tr("不支持的密钥交换组: %d", "Unsupported key exchange group: %d"), s.Group)
	}
}

// KERespond computes the responder's KE payload (KEr / KEM ciphertext) and shared secret from KEi.
func KERespond(group uint16, initiatorKE []byte) (respKE []byte, shared []byte, err error) {
	switch group {
	case KEMLKEM768:
		ek, err := mlkem.NewEncapsulationKey768(initiatorKE)
		if err != nil {
			return nil, nil, err
		}
		ss, ct := ek.Encapsulate()
		return ct, ss, nil
	case KEMLKEM1024:
		ek, err := mlkem.NewEncapsulationKey1024(initiatorKE)
		if err != nil {
			return nil, nil, err
		}
		ss, ct := ek.Encapsulate()
		return ct, ss, nil
	default:
		sess, err := NewKEInitiator(group)
		if err != nil {
			return nil, nil, err
		}
		ss, err := sess.ComputeShared(initiatorKE)
		if err != nil {
			return nil, nil, err
		}
		return sess.PublicData(), ss, nil
	}
}

func validateMODPPub(y, p, q *big.Int) error {
	one := big.NewInt(1)
	pMinus1 := new(big.Int).Sub(p, one)
	if y.Cmp(one) <= 0 || y.Cmp(pMinus1) >= 0 {
		return errors.New(core.Tr("MODP 对端公钥超出有效范围 (1, p-1)", "MODP peer public key out of range (1, p-1)"))
	}
	if q != nil {
		// RFC 6989 §2.2 subgroup order check for RFC 5114 groups 22-24
		if new(big.Int).Exp(y, q, p).Cmp(one) != 0 {
			return errors.New(core.Tr("RFC 5114 MODP 子群阶校验失败", "RFC 5114 MODP subgroup order check failed"))
		}
	}
	return nil
}

func padLeftBig(v *big.Int, size int) []byte {
	b := v.Bytes()
	if len(b) >= size {
		return b[len(b)-size:]
	}
	out := make([]byte, size)
	copy(out[size-len(b):], b)
	return out
}
