package ipsec

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"

	"protosim/core"
)

// ReplayWindow implements RFC 4303 Appendix A / RFC 4302 Appendix B 64-bit sliding anti-replay window.
type ReplayWindow struct {
	esn     bool
	size    uint32 // default 64 (min 32)
	topHigh uint32
	topLow  uint32
	bitmap  uint64 // supports up to 64-packet window cleanly
	inited  bool
}

func NewReplayWindow(esn bool, size uint32) *ReplayWindow {
	if size == 0 || size > 64 {
		size = 64
	} else if size < 32 {
		size = 32
	}
	return &ReplayWindow{esn: esn, size: size}
}

// Check computes the candidate 64-bit sequence number and checks replay WITHOUT mutating window state.
// Per RFC 4303 §3.4.3, call Commit() ONLY after ICV verification succeeds.
func (w *ReplayWindow) Check(seqLow uint32) (fullSeq uint64, ok bool) {
	if !w.inited {
		if seqLow == 0 {
			return 0, false // RFC 4303: first packet sequence number is 1
		}
		return uint64(seqLow), true
	}
	if !w.esn {
		if seqLow > w.topLow {
			return uint64(seqLow), true
		}
		diff := w.topLow - seqLow
		if diff >= w.size {
			return 0, false
		}
		if (w.bitmap & (1 << diff)) != 0 {
			return 0, false
		}
		return uint64(seqLow), true
	}
	// RFC 4303 Appendix A2 exact ESN subspace calculation
	tl := w.topLow
	th := w.topHigh
	bl := tl - w.size + 1 // wraps mod 2^32
	var seqH uint32
	if tl >= w.size-1 {
		// Case A: window in single subspace
		if seqLow >= bl {
			seqH = th
			if seqLow <= tl {
				diff := tl - seqLow
				if diff < w.size && (w.bitmap&(1<<diff)) != 0 {
					return 0, false
				}
			}
		} else {
			seqH = th + 1
		}
	} else {
		// Case B: window spans two subspaces
		if seqLow >= bl {
			seqH = th - 1
			diff := tl - seqLow
			if diff < w.size && (w.bitmap&(1<<diff)) != 0 {
				return 0, false
			}
		} else {
			seqH = th
			if seqLow <= tl {
				diff := tl - seqLow
				if diff < w.size && (w.bitmap&(1<<diff)) != 0 {
					return 0, false
				}
			}
		}
	}
	return (uint64(seqH) << 32) | uint64(seqLow), true
}

// Commit updates the sliding window after ICV verification passes.
func (w *ReplayWindow) Commit(fullSeq uint64) {
	if !w.inited {
		w.inited = true
		w.topHigh = uint32(fullSeq >> 32)
		w.topLow = uint32(fullSeq)
		w.bitmap = 1
		return
	}
	cur := (uint64(w.topHigh) << 32) | uint64(w.topLow)
	if fullSeq > cur {
		shift := fullSeq - cur
		if shift >= uint64(w.size) {
			w.bitmap = 1
		} else {
			w.bitmap = (w.bitmap << shift) | 1
		}
		w.topHigh = uint32(fullSeq >> 32)
		w.topLow = uint32(fullSeq)
	} else {
		diff := cur - fullSeq
		if diff < uint64(w.size) {
			w.bitmap |= 1 << diff
		}
	}
}

// --- RFC 4303 ESP ---

// EncapsulateESP builds a wire RFC 4303 ESP packet (supports AEAD, GMAC, CTR, CBC, NULL, ESN).
func EncapsulateESP(spi uint32, fullSeq uint64, esn bool, nextHdr byte, payload []byte, encr EncrSpec, encKeyMat []byte, integ IntegSpec, intKey []byte, explicitIV []byte) ([]byte, error) {
	if spi == 0 {
		return nil, errors.New(core.Tr("RFC 4303: ESP SPI 禁止为 0", "RFC 4303: ESP SPI must not be 0"))
	}
	if encr.ID == EncrNULL && integ.ID == IntegNone {
		return nil, errors.New(core.Tr("RFC 4303: ESP 加密与完整性不能同时为 NULL", "RFC 4303: ESP encryption and integrity cannot both be NULL"))
	}
	iv := explicitIV
	if len(iv) != encr.IVLen {
		iv = make([]byte, encr.IVLen)
		if encr.IVLen > 0 {
			if _, err := rand.Read(iv); err != nil {
				return nil, err
			}
		}
	}
	// RFC 4303 §2.4 dual alignment:
	// 1. (payload + pad + padLen + nextHdr) multiple of cipher block size (or 4 for stream/AEAD).
	// 2. (iv + payload + pad + padLen + nextHdr) multiple of 4.
	align := encr.BlockSize
	if align < 4 {
		align = 4
	}
	baseLen := len(payload) + 2 // + PadLen + NextHdr
	padLen := 0
	for (baseLen+padLen)%align != 0 || (len(iv)+baseLen+padLen)%4 != 0 {
		padLen++
		if padLen > 255 {
			return nil, errors.New(core.Tr("ESP padding 溢出 255B", "ESP padding exceeds 255B"))
		}
	}
	plain := make([]byte, len(payload)+padLen+2)
	copy(plain, payload)
	// RFC 4303 §2.4 default sequential padding: 1, 2, 3, ...
	for i := 0; i < padLen; i++ {
		plain[len(payload)+i] = byte(i + 1)
	}
	plain[len(plain)-2] = byte(padLen)
	plain[len(plain)-1] = nextHdr

	var hdr [8]byte
	binary.BigEndian.PutUint32(hdr[0:4], spi)
	binary.BigEndian.PutUint32(hdr[4:8], uint32(fullSeq))

	if encr.AEAD {
		var aad []byte
		if encr.AuthOnly {
			// RFC 4543 §3.3: ENCR_NULL_AUTH_AES_GMAC AAD = SPI | Seq(4 or 8) | Payload | Pad | PadLen | NextHdr
			aad = make([]byte, 0, 8+4+len(plain))
			aad = append(aad, hdr[:]...)
			if esn {
				var hi [4]byte
				binary.BigEndian.PutUint32(hi[:], uint32(fullSeq>>32))
				aad = append(aad, hi[:]...)
			}
			aad = append(aad, plain...)
			tag, err := AEADSeal(encr, encKeyMat, iv, nil, aad)
			if err != nil {
				return nil, err
			}
			out := make([]byte, 0, 8+len(iv)+len(plain)+len(tag))
			out = append(out, hdr[:]...)
			out = append(out, iv...)
			out = append(out, plain...)
			out = append(out, tag...)
			return out, nil
		}
		// RFC 4106 / RFC 4309 / RFC 7634: AAD = SPI(4) | Seq(4 or 8 BE)
		if esn {
			aad = make([]byte, 12)
			binary.BigEndian.PutUint32(aad[0:4], spi)
			binary.BigEndian.PutUint64(aad[4:12], fullSeq)
		} else {
			aad = append([]byte(nil), hdr[:]...)
		}
		ct, err := AEADSeal(encr, encKeyMat, iv, plain, aad)
		if err != nil {
			return nil, err
		}
		out := make([]byte, 0, 8+len(iv)+len(ct))
		out = append(out, hdr[:]...)
		out = append(out, iv...)
		out = append(out, ct...)
		return out, nil
	}

	// Encrypt-then-MAC (RFC 4303 §3.3.2.1)
	ct, err := EncryptRaw(encr, encKeyMat, iv, plain)
	if err != nil {
		return nil, err
	}
	wire := make([]byte, 0, 8+len(iv)+len(ct)+integ.TagLen)
	wire = append(wire, hdr[:]...)
	wire = append(wire, iv...)
	wire = append(wire, ct...)
	if integ.ID != IntegNone {
		icvInput := wire
		if esn {
			// Implicit high-order 32b seq appended for ICV only (not transmitted).
			var hi [4]byte
			binary.BigEndian.PutUint32(hi[:], uint32(fullSeq>>32))
			icvInput = append(append([]byte(nil), wire...), hi[:]...)
		}
		icv, err := ComputeInteg(integ, intKey, icvInput)
		if err != nil {
			return nil, err
		}
		wire = append(wire, icv...)
	}
	return wire, nil
}

// DecapsulateESP verifies ICV, decrypts, validates sequential padding, and returns (spi, nextHdr, payload).
// Caller MUST check/commit ReplayWindow!
func DecapsulateESP(wire []byte, fullSeq uint64, esn bool, encr EncrSpec, encKeyMat []byte, integ IntegSpec, intKey []byte) (spi uint32, nextHdr byte, payload []byte, err error) {
	if len(wire) < 8+encr.IVLen+2 {
		return 0, 0, nil, errors.New(core.Tr("ESP 报文过短", "ESP packet too short"))
	}
	spi = binary.BigEndian.Uint32(wire[0:4])
	if spi == 0 {
		return 0, 0, nil, errors.New(core.Tr("ESP SPI=0 非法", "Invalid ESP SPI=0"))
	}
	iv := wire[8 : 8+encr.IVLen]
	ctStart := 8 + encr.IVLen
	var plain []byte

	if encr.AEAD {
		if len(wire)-ctStart < encr.TagLen+2 {
			return spi, 0, nil, errors.New(core.Tr("ESP AEAD 报文短于 Tag", "ESP AEAD packet shorter than tag"))
		}
		if encr.AuthOnly {
			tagStart := len(wire) - encr.TagLen
			plain = wire[ctStart:tagStart]
			tag := wire[tagStart:]
			aad := make([]byte, 0, 12+len(plain))
			aad = append(aad, wire[0:8]...)
			if esn {
				var hi [4]byte
				binary.BigEndian.PutUint32(hi[:], uint32(fullSeq>>32))
				aad = append(aad, hi[:]...)
			}
			aad = append(aad, plain...)
			if _, err := AEADOpen(encr, encKeyMat, iv, tag, aad); err != nil {
				return spi, 0, nil, fmt.Errorf(core.Tr("ESP GMAC 验签失败: %w", "ESP GMAC verification failed: %w"), err)
			}
		} else {
			var aad []byte
			if esn {
				aad = make([]byte, 12)
				binary.BigEndian.PutUint32(aad[0:4], spi)
				binary.BigEndian.PutUint64(aad[4:12], fullSeq)
			} else {
				aad = wire[0:8]
			}
			plain, err = AEADOpen(encr, encKeyMat, iv, wire[ctStart:], aad)
			if err != nil {
				return spi, 0, nil, fmt.Errorf(core.Tr("ESP AEAD 验签/解密失败: %w", "ESP AEAD verify/decrypt failed: %w"), err)
			}
		}
	} else {
		if len(wire)-ctStart < integ.TagLen+2 {
			return spi, 0, nil, errors.New(core.Tr("ESP 报文短于 ICV", "ESP packet shorter than ICV"))
		}
		icvStart := len(wire) - integ.TagLen
		if integ.ID != IntegNone {
			icvInput := wire[:icvStart]
			if esn {
				var hi [4]byte
				binary.BigEndian.PutUint32(hi[:], uint32(fullSeq>>32))
				icvInput = append(append([]byte(nil), icvInput...), hi[:]...)
			}
			want, ierr := ComputeInteg(integ, intKey, icvInput)
			if ierr != nil {
				return spi, 0, nil, ierr
			}
			if !ctEqual(want, wire[icvStart:]) {
				return spi, 0, nil, errors.New(core.Tr("ESP ICV 完整性校验失败", "ESP ICV integrity check failed"))
			}
		}
		plain, err = DecryptRaw(encr, encKeyMat, iv, wire[ctStart:icvStart])
		if err != nil {
			return spi, 0, nil, err
		}
	}

	if len(plain) < 2 {
		return spi, 0, nil, errors.New(core.Tr("ESP 明文过短", "ESP plaintext too short"))
	}
	padLen := int(plain[len(plain)-2])
	nextHdr = plain[len(plain)-1]
	if padLen+2 > len(plain) {
		return spi, 0, nil, fmt.Errorf(core.Tr("ESP PadLength 非法: %d (plain=%d)", "Invalid ESP PadLength: %d (plain=%d)"), padLen, len(plain))
	}
	pEnd := len(plain) - 2 - padLen
	for i := 0; i < padLen; i++ {
		if plain[pEnd+i] != byte(i+1) {
			return spi, 0, nil, fmt.Errorf(core.Tr("ESP 默认递增填充校验失败 (offset %d: got %d want %d)", "ESP sequential padding check failed (offset %d: got %d want %d)"), i, plain[pEnd+i], i+1)
		}
	}
	return spi, nextHdr, append([]byte(nil), plain[:pEnd]...), nil
}

// --- RFC 4302 AH (IP Protocol 51) — Complete Codec & Verification ---

// EncapsulateAHIPv4 inserts an RFC 4302 AH header into an IPv4 packet (transport mode)
// and returns the authenticated IPv4 packet. Aligns AH total length to 4B boundary (IPv4).
func EncapsulateAHIPv4(ipPkt []byte, spi uint32, fullSeq uint64, esn bool, integ IntegSpec, intKey []byte, iv8 []byte) ([]byte, error) {
	if len(ipPkt) < 20 || ipPkt[0]>>4 != 4 {
		return nil, errors.New(core.Tr("无效 IPv4 报文", "Invalid IPv4 packet"))
	}
	if spi == 0 {
		return nil, errors.New(core.Tr("RFC 4302: AH SPI 禁止为 0", "RFC 4302: AH SPI must not be 0"))
	}
	ihl := int(ipPkt[0]&0x0F) * 4
	if ihl < 20 || len(ipPkt) < ihl {
		return nil, errors.New(core.Tr("IPv4 头部长度非法", "Invalid IPv4 header length"))
	}
	origProto := ipPkt[9]
	payload := ipPkt[ihl:]

	icvFieldLen := integ.TagLen
	if integ.IsGMAC {
		if len(iv8) != 8 {
			iv8 = make([]byte, 8)
			_, _ = rand.Read(iv8)
		}
		icvFieldLen = 8 + 16 // RFC 4543 §4: 8B IV + 16B ICV
	}
	// IPv4 AH total length must be multiple of 4B (32-bit words).
	ahLen := 12 + icvFieldLen
	if rem := ahLen % 4; rem != 0 {
		ahLen += 4 - rem
	}
	payLenField := byte((ahLen / 4) - 2)

	out := make([]byte, ihl+ahLen+len(payload))
	copy(out[:ihl], ipPkt[:ihl])
	out[9] = IPProtoAH
	binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
	// AH header (ICV zeroed for calculation)
	out[ihl] = origProto
	out[ihl+1] = payLenField
	binary.BigEndian.PutUint32(out[ihl+4:ihl+8], spi)
	binary.BigEndian.PutUint32(out[ihl+8:ihl+12], uint32(fullSeq))
	if integ.IsGMAC {
		copy(out[ihl+12:ihl+20], iv8)
	}
	copy(out[ihl+ahLen:], payload)
	// Update IPv4 header checksum after changing total length & protocol.
	out[10], out[11] = 0, 0
	cs := ipChecksum(out[:ihl])
	binary.BigEndian.PutUint16(out[10:12], cs)

	icvInput := zeroMutableIPv4ForAH(out, esn, uint32(fullSeq>>32))
	var icv []byte
	var err error
	if integ.IsGMAC {
		icv, err = ComputeAHGMAC(integ, intKey, iv8, icvInput)
		if err != nil {
			return nil, err
		}
		copy(out[ihl+20:ihl+36], icv)
	} else {
		icv, err = ComputeInteg(integ, intKey, icvInput)
		if err != nil {
			return nil, err
		}
		copy(out[ihl+12:ihl+12+len(icv)], icv)
	}
	return out, nil
}

// VerifyAHIPv4 validates an RFC 4302 AH-protected IPv4 packet and strips the AH header.
func VerifyAHIPv4(ipPkt []byte, fullSeq uint64, esn bool, integ IntegSpec, intKey []byte) (spi uint32, stripped []byte, err error) {
	if len(ipPkt) < 20 || ipPkt[0]>>4 != 4 || ipPkt[9] != IPProtoAH {
		return 0, nil, errors.New(core.Tr("非 AH IPv4 报文", "Not an AH IPv4 packet"))
	}
	ihl := int(ipPkt[0]&0x0F) * 4
	if len(ipPkt) < ihl+12 {
		return 0, nil, errors.New(core.Tr("AH 头部越界", "AH header out of bounds"))
	}
	origProto := ipPkt[ihl]
	ahLen := (int(ipPkt[ihl+1]) + 2) * 4
	if len(ipPkt) < ihl+ahLen {
		return 0, nil, errors.New(core.Tr("AH 长度越界", "AH length out of bounds"))
	}
	spi = binary.BigEndian.Uint32(ipPkt[ihl+4 : ihl+8])
	tmp := append([]byte(nil), ipPkt...)
	var recvICV []byte
	if integ.IsGMAC {
		if ahLen < 12+24 {
			return spi, nil, errors.New(core.Tr("AH GMAC 长度不足", "AH GMAC length too short"))
		}
		iv8 := append([]byte(nil), tmp[ihl+12:ihl+20]...)
		recvICV = append([]byte(nil), tmp[ihl+20:ihl+36]...)
		// Zero only the 16B ICV (keep IV and any explicit align pad per RFC 4302 §3.4.4).
		for i := ihl + 20; i < ihl+36; i++ {
			tmp[i] = 0
		}
		icvInput := zeroMutableIPv4ForAH(tmp, esn, uint32(fullSeq>>32))
		want, gerr := ComputeAHGMAC(integ, intKey, iv8, icvInput)
		if gerr != nil {
			return spi, nil, gerr
		}
		if !ctEqual(want, recvICV) {
			return spi, nil, errors.New(core.Tr("AH GMAC ICV 校验失败", "AH GMAC ICV verification failed"))
		}
	} else {
		if ahLen < 12+integ.TagLen {
			return spi, nil, errors.New(core.Tr("AH ICV 长度不足", "AH ICV length too short"))
		}
		recvICV = append([]byte(nil), tmp[ihl+12:ihl+12+integ.TagLen]...)
		// Zero only the ICV field (preserve explicit align padding per RFC 4302 §3.4.4).
		for i := ihl + 12; i < ihl+12+integ.TagLen; i++ {
			tmp[i] = 0
		}
		icvInput := zeroMutableIPv4ForAH(tmp, esn, uint32(fullSeq>>32))
		want, ierr := ComputeInteg(integ, intKey, icvInput)
		if ierr != nil {
			return spi, nil, ierr
		}
		if !ctEqual(want, recvICV) {
			return spi, nil, errors.New(core.Tr("AH ICV 完整性校验失败", "AH ICV integrity check failed"))
		}
	}
	payload := ipPkt[ihl+ahLen:]
	out := make([]byte, ihl+len(payload))
	copy(out[:ihl], ipPkt[:ihl])
	out[9] = origProto
	binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
	out[10], out[11] = 0, 0
	binary.BigEndian.PutUint16(out[10:12], ipChecksum(out[:ihl]))
	copy(out[ihl:], payload)
	return spi, out, nil
}

// zeroMutableIPv4ForAH zeroes mutable IPv4 fields per RFC 4302 §3.3.3.1.1 (DSCP/ECN, Flags/FragOff, TTL, Checksum, mutable options)
// and appends implicit high-order 32-bit ESN word if enabled.
func zeroMutableIPv4ForAH(pkt []byte, esn bool, seqHigh uint32) []byte {
	out := append([]byte(nil), pkt...)
	ihl := int(out[0]&0x0F) * 4
	out[1] = 0  // DSCP + ECN
	out[6] = 0  // Flags + FragOffset hi
	out[7] = 0  // FragOffset lo
	out[8] = 0  // TTL
	out[10] = 0 // Header Checksum
	out[11] = 0
	// Process IPv4 options (immutable: 0,1,2,5,6,20,21; all others zeroed).
	for off := 20; off < ihl; {
		opt := out[off]
		if opt == 0 {
			break
		}
		if opt == 1 {
			off++
			continue
		}
		if off+1 >= ihl {
			break
		}
		optLen := int(out[off+1])
		if optLen < 2 || off+optLen > ihl {
			break
		}
		switch opt {
		case 2, 5, 6, 20, 21:
			// immutable
		default:
			for i := off; i < off+optLen; i++ {
				out[i] = 0
			}
		}
		off += optLen
	}
	if esn {
		var hi [4]byte
		binary.BigEndian.PutUint32(hi[:], seqHigh)
		out = append(out, hi[:]...)
	}
	return out
}

// AHHeaderLenIPv6 verifies RFC 4302 §2.6 8-byte alignment for IPv6 AH headers.
func AHHeaderLenIPv6(icvLen int) (totalBytes int, payloadLenField byte) {
	ahLen := 12 + icvLen
	if rem := ahLen % 8; rem != 0 {
		ahLen += 8 - rem
	}
	return ahLen, byte((ahLen / 4) - 2) // still counted in 32-bit words per RFC 4302 §2.2!
}

// BuildIPv4Header builds a minimal 20B IPv4 packet (helper for tunnel encapsulation & unit tests).
func BuildIPv4Packet(src, dst net.IP, proto byte, ttl byte, payload []byte) []byte {
	s4, d4 := src.To4(), dst.To4()
	if s4 == nil {
		s4 = net.IPv4(127, 0, 0, 1).To4()
	}
	if d4 == nil {
		d4 = net.IPv4(127, 0, 0, 1).To4()
	}
	if ttl == 0 {
		ttl = 64
	}
	out := make([]byte, 20+len(payload))
	out[0] = 0x45
	binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
	out[8] = ttl
	out[9] = proto
	copy(out[12:16], s4)
	copy(out[16:20], d4)
	binary.BigEndian.PutUint16(out[10:12], ipChecksum(out[:20]))
	copy(out[20:], payload)
	return out
}

func ipChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

// FixupTransportChecksum updates UDP/TCP checksum after NAT-T transport-mode IP change (RFC 3948 §3.1.2).
func FixupTransportChecksum(ipPkt []byte, origSrc, origDst, newSrc, newDst net.IP) {
	if len(ipPkt) < 20 || ipPkt[0]>>4 != 4 {
		return
	}
	ihl := int(ipPkt[0]&0x0F) * 4
	proto := ipPkt[9]
	if proto == IPProtoUDP && len(ipPkt) >= ihl+8 {
		// Per RFC 3948 §3.1.2, UDP checksum may be zeroed in integrity-protected transport mode.
		ipPkt[ihl+6], ipPkt[ihl+7] = 0, 0
		return
	}
	if proto == IPProtoTCP && len(ipPkt) >= ihl+20 {
		seg := ipPkt[ihl:]
		seg[16], seg[17] = 0, 0
		pseudo := make([]byte, 12+len(seg))
		copy(pseudo[0:4], newSrc.To4())
		copy(pseudo[4:8], newDst.To4())
		pseudo[9] = IPProtoTCP
		binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(seg)))
		copy(pseudo[12:], seg)
		cs := ipChecksum(pseudo)
		binary.BigEndian.PutUint16(seg[16:18], cs)
	}
	_ = origSrc
	_ = origDst
}
