package ipsec

import (
	"encoding/binary"
	"net"
)

// IKEv1Keys holds Phase 1 PSK derived keys (RFC 2409 §5 + App B).
type IKEv1Keys struct {
	SKEYID  []byte
	SKEYIDd []byte
	SKEYIDa []byte
	SKEYIDe []byte
	Ka      []byte
	InitIV  []byte
}

// DeriveV1PSKKeys derives SKEYID, SKEYID_d/a/e, expanded Ka, and initial Phase 1 IV (RFC 2409 §5 & App B).
func DeriveV1PSKKeys(prf PRFSpec, encr EncrSpec, psk, ni, nr, gxy, gxi, gxr []byte, ckyi, ckyr [8]byte) (*IKEv1Keys, error) {
	ninr := append(append([]byte(nil), ni...), nr...)
	skeyid, err := ComputePRF(prf, psk, ninr)
	if err != nil {
		return nil, err
	}
	base := make([]byte, 0, len(gxy)+17)
	base = append(base, gxy...)
	base = append(base, ckyi[:]...)
	base = append(base, ckyr[:]...)
	base = append(base, 0x00)
	skeyidD, err := ComputePRF(prf, skeyid, base)
	if err != nil {
		return nil, err
	}
	inA := make([]byte, 0, len(skeyidD)+len(base))
	inA = append(inA, skeyidD...)
	inA = append(inA, base[:len(base)-1]...)
	inA = append(inA, 0x01)
	skeyidA, err := ComputePRF(prf, skeyid, inA)
	if err != nil {
		return nil, err
	}
	inE := make([]byte, 0, len(skeyidA)+len(base))
	inE = append(inE, skeyidA...)
	inE = append(inE, base[:len(base)-1]...)
	inE = append(inE, 0x02)
	skeyidE, err := ComputePRF(prf, skeyid, inE)
	if err != nil {
		return nil, err
	}
	ka, err := expandV1Ka(prf, skeyidE, encr.KeyLen)
	if err != nil {
		return nil, err
	}
	ivHash := ComputeHash(prf, append(append([]byte(nil), gxi...), gxr...))
	initIV := append([]byte(nil), ivHash[:encr.BlockSize]...)
	return &IKEv1Keys{
		SKEYID:  skeyid,
		SKEYIDd: skeyidD,
		SKEYIDa: skeyidA,
		SKEYIDe: skeyidE,
		Ka:      ka,
		InitIV:  initIV,
	}, nil
}

// expandV1Ka implements RFC 2409 App B Ka expansion when len(SKEYID_e) < keySize.
func expandV1Ka(prf PRFSpec, skeyidE []byte, keyLen int) ([]byte, error) {
	if len(skeyidE) >= keyLen {
		return append([]byte(nil), skeyidE[:keyLen]...), nil
	}
	k1, err := ComputePRF(prf, skeyidE, []byte{0x00})
	if err != nil {
		return nil, err
	}
	out := append([]byte(nil), k1...)
	prev := k1
	for len(out) < keyLen {
		next, err := ComputePRF(prf, skeyidE, prev)
		if err != nil {
			return nil, err
		}
		out = append(out, next...)
		prev = next
	}
	return out[:keyLen], nil
}

// ComputeV1HashI computes HASH_I = prf(SKEYID, g^xi | g^xr | CKY-I | CKY-R | SAi_b | IDii_b).
func ComputeV1HashI(prf PRFSpec, skeyid, gxi, gxr []byte, ckyi, ckyr [8]byte, saiBody, idiiBody []byte) ([]byte, error) {
	buf := make([]byte, 0, len(gxi)+len(gxr)+16+len(saiBody)+len(idiiBody))
	buf = append(buf, gxi...)
	buf = append(buf, gxr...)
	buf = append(buf, ckyi[:]...)
	buf = append(buf, ckyr[:]...)
	buf = append(buf, saiBody...)
	buf = append(buf, idiiBody...)
	return ComputePRF(prf, skeyid, buf)
}

// ComputeV1HashR computes HASH_R = prf(SKEYID, g^xr | g^xi | CKY-R | CKY-I | SAi_b | IDir_b).
func ComputeV1HashR(prf PRFSpec, skeyid, gxi, gxr []byte, ckyi, ckyr [8]byte, saiBody, idirBody []byte) ([]byte, error) {
	buf := make([]byte, 0, len(gxr)+len(gxi)+16+len(saiBody)+len(idirBody))
	buf = append(buf, gxr...)
	buf = append(buf, gxi...)
	buf = append(buf, ckyr[:]...)
	buf = append(buf, ckyi[:]...)
	buf = append(buf, saiBody...)
	buf = append(buf, idirBody...)
	return ComputePRF(prf, skeyid, buf)
}

// DeriveV1Phase2IV computes initial Phase 2 / Informational IV = hash(lastPhase1CBCBlock | M-ID)[:blockSize].
func DeriveV1Phase2IV(prf PRFSpec, lastP1Block []byte, msgID uint32, blockSize int) []byte {
	var mid [4]byte
	binary.BigEndian.PutUint32(mid[:], msgID)
	h := ComputeHash(prf, append(append([]byte(nil), lastP1Block...), mid[:]...))
	return append([]byte(nil), h[:blockSize]...)
}

// ComputeV1QMHash1 computes HASH(1) = prf(SKEYID_a, M-ID | bodyAfterHash).
func ComputeV1QMHash1(prf PRFSpec, skeyidA []byte, msgID uint32, bodyAfterHash []byte) ([]byte, error) {
	var mid [4]byte
	binary.BigEndian.PutUint32(mid[:], msgID)
	buf := make([]byte, 0, 4+len(bodyAfterHash))
	buf = append(buf, mid[:]...)
	buf = append(buf, bodyAfterHash...)
	return ComputePRF(prf, skeyidA, buf)
}

// ComputeV1QMHash2 computes HASH(2) = prf(SKEYID_a, M-ID | Ni_b | bodyAfterHash).
func ComputeV1QMHash2(prf PRFSpec, skeyidA []byte, msgID uint32, niBody, bodyAfterHash []byte) ([]byte, error) {
	var mid [4]byte
	binary.BigEndian.PutUint32(mid[:], msgID)
	buf := make([]byte, 0, 4+len(niBody)+len(bodyAfterHash))
	buf = append(buf, mid[:]...)
	buf = append(buf, niBody...)
	buf = append(buf, bodyAfterHash...)
	return ComputePRF(prf, skeyidA, buf)
}

// ComputeV1QMHash3 computes HASH(3) = prf(SKEYID_a, 0x00 | M-ID | Ni_b | Nr_b).
func ComputeV1QMHash3(prf PRFSpec, skeyidA []byte, msgID uint32, niBody, nrBody []byte) ([]byte, error) {
	buf := make([]byte, 0, 5+len(niBody)+len(nrBody))
	buf = append(buf, 0x00)
	var mid [4]byte
	binary.BigEndian.PutUint32(mid[:], msgID)
	buf = append(buf, mid[:]...)
	buf = append(buf, niBody...)
	buf = append(buf, nrBody...)
	return ComputePRF(prf, skeyidA, buf)
}

// DeriveV1QuickKeymat expands RFC 2409 §5.5 KEYMAT for one direction (proto | SPI | Ni_b | Nr_b).
func DeriveV1QuickKeymat(prf PRFSpec, skeyidD, gqm []byte, proto byte, spi uint32, niBody, nrBody []byte, encr EncrSpec, integ IntegSpec) (encKey, intKey []byte, err error) {
	var spiB [4]byte
	binary.BigEndian.PutUint32(spiB[:], spi)
	seed := make([]byte, 0, len(gqm)+5+len(niBody)+len(nrBody))
	seed = append(seed, gqm...)
	seed = append(seed, proto)
	seed = append(seed, spiB[:]...)
	seed = append(seed, niBody...)
	seed = append(seed, nrBody...)

	encLen := encr.KeyMatLen()
	intLen := integ.KeyLen
	if encr.AEAD {
		intLen = 0
	}
	total := encLen + intLen
	var out []byte
	var prev []byte
	for len(out) < total {
		in := make([]byte, 0, len(prev)+len(seed))
		in = append(in, prev...)
		in = append(in, seed...)
		k, err := ComputePRF(prf, skeyidD, in)
		if err != nil {
			return nil, nil, err
		}
		prev = k
		out = append(out, k...)
	}
	return append([]byte(nil), out[:encLen]...), append([]byte(nil), out[encLen:encLen+intLen]...), nil
}

// ComputeV1NATD computes HASH(CKY-I | CKY-R | IP | Port) per RFC 3947 §3.2.
func ComputeV1NATD(prf PRFSpec, ckyi, ckyr [8]byte, ip net.IP, port int) []byte {
	buf := make([]byte, 0, 16+16+2)
	buf = append(buf, ckyi[:]...)
	buf = append(buf, ckyr[:]...)
	if v4 := ip.To4(); v4 != nil {
		buf = append(buf, v4...)
	} else {
		buf = append(buf, ip.To16()...)
	}
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(port))
	buf = append(buf, pb[:]...)
	return ComputeHash(prf, buf)
}
