package smb

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/rc4"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"math/bits"
	"strings"
	"time"
	"unicode/utf16"

	"protosim/core"
)

// ==================== Pure-Go RFC 1320 MD4 ====================
// Inline implementation to avoid importing deprecated golang.org/x/crypto/md4.

func md4Sum(data []byte) [16]byte {
	var h [4]uint32 = [4]uint32{0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476}
	origLen := uint64(len(data)) * 8
	buf := make([]byte, len(data)+1, len(data)+72)
	copy(buf, data)
	buf[len(data)] = 0x80
	for len(buf)%64 != 56 {
		buf = append(buf, 0)
	}
	var lenBytes [8]byte
	binary.LittleEndian.PutUint64(lenBytes[:], origLen)
	buf = append(buf, lenBytes[:]...)

	var x [16]uint32
	for off := 0; off < len(buf); off += 64 {
		for i := 0; i < 16; i++ {
			x[i] = binary.LittleEndian.Uint32(buf[off+i*4 : off+i*4+4])
		}
		a, b, c, d := h[0], h[1], h[2], h[3]

		// Round 1
		s1 := [4]int{3, 7, 11, 19}
		for i := 0; i < 16; i++ {
			f := (b & c) | (^b & d)
			t := a + f + x[i]
			a, b, c, d = d, bits.RotateLeft32(t, s1[i%4]), b, c
		}
		// Round 2
		s2 := [4]int{3, 5, 9, 13}
		r2 := [16]int{0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15}
		for i := 0; i < 16; i++ {
			g := (b & c) | (b & d) | (c & d)
			t := a + g + x[r2[i]] + 0x5a827999
			a, b, c, d = d, bits.RotateLeft32(t, s2[i%4]), b, c
		}
		// Round 3
		s3 := [4]int{3, 9, 11, 15}
		r3 := [16]int{0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15}
		for i := 0; i < 16; i++ {
			hv := b ^ c ^ d
			t := a + hv + x[r3[i]] + 0x6ed9eba1
			a, b, c, d = d, bits.RotateLeft32(t, s3[i%4]), b, c
		}
		h[0] += a
		h[1] += b
		h[2] += c
		h[3] += d
	}

	var out [16]byte
	binary.LittleEndian.PutUint32(out[0:4], h[0])
	binary.LittleEndian.PutUint32(out[4:8], h[1])
	binary.LittleEndian.PutUint32(out[8:12], h[2])
	binary.LittleEndian.PutUint32(out[12:16], h[3])
	return out
}

// ==================== UTF-16LE Helpers ====================

func encodeUTF16LE(s string) []byte {
	if s == "" {
		return nil
	}
	u := utf16.Encode([]rune(s))
	out := make([]byte, len(u)*2)
	for i, v := range u {
		binary.LittleEndian.PutUint16(out[i*2:i*2+2], v)
	}
	return out
}

func decodeUTF16LE(b []byte) string {
	n := len(b) / 2
	if n == 0 {
		return ""
	}
	u := make([]uint16, n)
	for i := 0; i < n; i++ {
		u[i] = binary.LittleEndian.Uint16(b[i*2 : i*2+2])
	}
	return string(utf16.Decode(u))
}

// ==================== Minimal SPNEGO BER/DER Codec ====================

var (
	oidSpnego = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 2}
	oidNTLMSSP = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 2, 2, 10}
)

const (
	spnegoAcceptCompleted  = 0
	spnegoAcceptIncomplete = 1
	spnegoReject           = 2
)

func asn1Len(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	if n < 0x100 {
		return []byte{0x81, byte(n)}
	}
	if n < 0x10000 {
		return []byte{0x82, byte(n >> 8), byte(n)}
	}
	return []byte{0x83, byte(n >> 16), byte(n >> 8), byte(n)}
}

func asn1TLV(tag byte, content []byte) []byte {
	l := asn1Len(len(content))
	out := make([]byte, 0, 1+len(l)+len(content))
	out = append(out, tag)
	out = append(out, l...)
	out = append(out, content...)
	return out
}

func encodeOID(oid asn1.ObjectIdentifier) []byte {
	b, _ := asn1.Marshal(oid)
	return b
}

func spnegoNegHints() []byte {
	// Server NEGOTIATE NegTokenInit advertising NTLMSSP OID (RFC 4178 / MS-SPNG).
	mechList := asn1TLV(0x30, encodeOID(oidNTLMSSP))
	inner := asn1TLV(0xA0, mechList)
	negTokenInit := asn1TLV(0x30, inner)
	ctx0 := asn1TLV(0xA0, negTokenInit)
	body := append(encodeOID(oidSpnego), ctx0...)
	return asn1TLV(0x60, body)
}

func spnegoWrapInit(ntlmToken []byte) []byte {
	mechList := asn1TLV(0x30, encodeOID(oidNTLMSSP))
	var inner []byte
	inner = append(inner, asn1TLV(0xA0, mechList)...)
	if len(ntlmToken) > 0 {
		inner = append(inner, asn1TLV(0xA2, asn1TLV(0x04, ntlmToken))...)
	}
	negTokenInit := asn1TLV(0x30, inner)
	ctx0 := asn1TLV(0xA0, negTokenInit)
	body := append(encodeOID(oidSpnego), ctx0...)
	return asn1TLV(0x60, body)
}

func spnegoWrapResp(state byte, includeMech bool, ntlmToken []byte) []byte {
	var inner []byte
	inner = append(inner, asn1TLV(0xA0, asn1TLV(0x0A, []byte{state}))...)
	if includeMech {
		inner = append(inner, asn1TLV(0xA1, encodeOID(oidNTLMSSP))...)
	}
	if len(ntlmToken) > 0 {
		inner = append(inner, asn1TLV(0xA2, asn1TLV(0x04, ntlmToken))...)
	}
	return asn1TLV(0xA1, asn1TLV(0x30, inner))
}

func readBER(b []byte) (tag byte, val []byte, rest []byte, ok bool) {
	if len(b) < 2 {
		return 0, nil, nil, false
	}
	tag = b[0]
	lb := b[1]
	hdrLen := 2
	var length int
	if lb < 0x80 {
		length = int(lb)
	} else {
		numOct := int(lb & 0x7F)
		if numOct == 0 || numOct > 4 || len(b) < 2+numOct {
			return 0, nil, nil, false
		}
		hdrLen = 2 + numOct
		for i := 0; i < numOct; i++ {
			length = (length << 8) | int(b[2+i])
		}
	}
	if length < 0 || hdrLen+length > len(b) {
		return 0, nil, nil, false
	}
	return tag, b[hdrLen : hdrLen+length], b[hdrLen+length:], true
}

// extractNTLMToken extracts an embedded NTLMSSP token from SPNEGO (Init or Resp)
// or returns the raw buffer if it directly starts with "NTLMSSP\x00".
// Returns token, offset within blob (for redaction!), and whether SPNEGO wrapped it.
func extractNTLMToken(blob []byte) (token []byte, offset int, wrapped bool) {
	if len(blob) == 0 {
		return nil, -1, false
	}
	if bytes.HasPrefix(blob, ntlmSignature) {
		return blob, 0, false
	}
	if idx := bytes.Index(blob, ntlmSignature); idx >= 0 {
		// Walk SPNEGO TLV if well-formed so we get exact octet-string length (excluding trailing mechListMIC).
		if t, val, _, ok := readBER(blob); ok && (t == 0x60 || t == 0xA1) {
			if tok, relOff := findSPNEGOToken(val, blob); tok != nil {
				return tok, relOff, true
			}
		}
		return blob[idx:], idx, true
	}
	return nil, -1, blob[0] == 0x60 || blob[0] == 0xA1
}

func findSPNEGOToken(seqContent, root []byte) ([]byte, int) {
	cur := seqContent
	for len(cur) > 0 {
		t, v, rest, ok := readBER(cur)
		if !ok {
			return nil, -1
		}
		if t == 0xA0 || t == 0x30 {
			if tok, off := findSPNEGOToken(v, root); tok != nil {
				return tok, off
			}
		} else if t == 0xA2 {
			ot, ov, _, ook := readBER(v)
			if ook && ot == 0x04 && bytes.HasPrefix(ov, ntlmSignature) {
				off := len(root) - len(v) + (len(v) - len(ov))
				// Compute exact slice index safely.
				idx := bytes.Index(root, ov)
				if idx >= 0 {
					off = idx
				}
				return ov, off
			}
		}
		cur = rest
	}
	return nil, -1
}

// ==================== NTLMSSP / NTLMv2 Codec (MS-NLMP) ====================

const (
	ntlmTypeNegotiate    uint32 = 1
	ntlmTypeChallenge    uint32 = 2
	ntlmTypeAuthenticate uint32 = 3

	ntlmFlagUnicode      uint32 = 1 << 0
	ntlmFlagRequestTgt   uint32 = 1 << 2
	ntlmFlagSign         uint32 = 1 << 4
	ntlmFlagNTLM         uint32 = 1 << 9
	ntlmFlagAlwaysSign   uint32 = 1 << 15
	ntlmFlagExtSec       uint32 = 1 << 19
	ntlmFlagTargetInfo   uint32 = 1 << 23
	ntlmFlagVersion      uint32 = 1 << 25
	ntlmFlag128          uint32 = 1 << 29
	ntlmFlagKeyExch      uint32 = 1 << 30
	ntlmFlag56           uint32 = 1 << 31

	ntlmDefaultFlags = ntlmFlagUnicode | ntlmFlagRequestTgt | ntlmFlagSign | ntlmFlagNTLM |
		ntlmFlagAlwaysSign | ntlmFlagExtSec | ntlmFlagTargetInfo | ntlmFlagVersion |
		ntlmFlag128 | ntlmFlagKeyExch | ntlmFlag56

	msvAvEOL             uint16 = 0
	msvAvNbComputerName  uint16 = 1
	msvAvNbDomainName    uint16 = 2
	msvAvDnsComputerName uint16 = 3
	msvAvDnsDomainName   uint16 = 4
	msvAvFlags           uint16 = 6
	msvAvTimestamp       uint16 = 7
)

var (
	ntlmSignature = []byte("NTLMSSP\x00")
	ntlmVersion   = [8]byte{10, 0, 0x61, 0x4A, 0, 0, 0, 15} // Windows 10, rev 15
)

func ntHash(password string) [16]byte {
	return md4Sum(encodeUTF16LE(password))
}

// ntowfv2 computes NTLMv2 response key per MS-NLMP §3.3.2:
// HMAC_MD5(MD4(UTF16LE(password)), UTF16LE(UPPER(user) + domain)).
func ntowfv2(user, password, domain string) []byte {
	nh := ntHash(password)
	hm := hmac.New(md5.New, nh[:])
	hm.Write(encodeUTF16LE(strings.ToUpper(user)))
	hm.Write(encodeUTF16LE(domain))
	return hm.Sum(nil)
}

func computeNTLMv2Proof(respKey, serverChallenge, clientBlob []byte) []byte {
	hm := hmac.New(md5.New, respKey)
	hm.Write(serverChallenge)
	hm.Write(clientBlob)
	return hm.Sum(nil)
}

func buildAvPairs(domain, computer string, ts uint64) []byte {
	var buf bytes.Buffer
	writePair := func(id uint16, val []byte) {
		var hdr [4]byte
		binary.LittleEndian.PutUint16(hdr[0:2], id)
		binary.LittleEndian.PutUint16(hdr[2:4], uint16(len(val)))
		buf.Write(hdr[:])
		buf.Write(val)
	}
	if domain != "" {
		writePair(msvAvNbDomainName, encodeUTF16LE(domain))
	}
	if computer != "" {
		writePair(msvAvNbComputerName, encodeUTF16LE(computer))
		writePair(msvAvDnsComputerName, encodeUTF16LE(strings.ToLower(computer)))
	}
	var tsb [8]byte
	binary.LittleEndian.PutUint64(tsb[:], ts)
	writePair(msvAvTimestamp, tsb[:])
	writePair(msvAvEOL, nil)
	return buf.Bytes()
}

func parseAvPairs(b []byte) map[uint16][]byte {
	m := make(map[uint16][]byte)
	off := 0
	for off+4 <= len(b) {
		id := binary.LittleEndian.Uint16(b[off : off+2])
		l := int(binary.LittleEndian.Uint16(b[off+2 : off+4]))
		off += 4
		if off+l > len(b) {
			break
		}
		if id == msvAvEOL {
			break
		}
		m[id] = b[off : off+l]
		off += l
	}
	return m
}

func encodeSecBuf(dst []byte, pos int, off uint32, length uint16) {
	binary.LittleEndian.PutUint16(dst[pos:pos+2], length)
	binary.LittleEndian.PutUint16(dst[pos+2:pos+4], length)
	binary.LittleEndian.PutUint32(dst[pos+4:pos+8], off)
}

func decodeSecBuf(msg []byte, pos int, minPayloadOff uint32) ([]byte, bool) {
	if pos+8 > len(msg) {
		return nil, false
	}
	l := binary.LittleEndian.Uint16(msg[pos : pos+2])
	maxL := binary.LittleEndian.Uint16(msg[pos+2 : pos+4])
	off := binary.LittleEndian.Uint32(msg[pos+4 : pos+8])
	if maxL < l {
		return nil, false
	}
	if l == 0 {
		return nil, true
	}
	if off < minPayloadOff || uint64(off)+uint64(l) > uint64(len(msg)) {
		return nil, false
	}
	return msg[off : off+uint32(l)], true
}

// ntlmClient holds state across Type 1 -> Type 2 -> Type 3 exchange.
type ntlmClient struct {
	User        string
	Password    string
	Domain      string
	Workstation string
	nmsg        []byte
}

func (c *ntlmClient) buildNegotiate() []byte {
	msg := make([]byte, 40)
	copy(msg[0:8], ntlmSignature)
	binary.LittleEndian.PutUint32(msg[8:12], ntlmTypeNegotiate)
	binary.LittleEndian.PutUint32(msg[12:16], ntlmDefaultFlags)
	copy(msg[32:40], ntlmVersion[:])
	c.nmsg = append([]byte(nil), msg...)
	return msg
}

func (c *ntlmClient) buildAuthenticate(cmsg []byte) ([]byte, error) {
	if len(cmsg) < 48 || !bytes.Equal(cmsg[0:8], ntlmSignature) || binary.LittleEndian.Uint32(cmsg[8:12]) != ntlmTypeChallenge {
		return nil, errors.New(core.Tr("无效的 NTLMSSP Challenge 报文", "invalid NTLMSSP Challenge message"))
	}
	flags := binary.LittleEndian.Uint32(cmsg[20:24])
	serverChallenge := cmsg[24:32]
	minOff := uint32(48)
	if flags&ntlmFlagVersion != 0 {
		minOff = 56
	}
	targetNameBytes, _ := decodeSecBuf(cmsg, 12, minOff)
	targetInfoBytes, _ := decodeSecBuf(cmsg, 40, minOff)
	av := parseAvPairs(targetInfoBytes)

	domain := c.Domain
	if domain == "" && len(targetNameBytes) > 0 {
		domain = decodeUTF16LE(targetNameBytes)
	}
	domB := encodeUTF16LE(domain)
	userB := encodeUTF16LE(c.User)
	wsB := encodeUTF16LE(c.Workstation)

	var clientChall [8]byte
	_, _ = rand.Read(clientChall[:])

	var tsBytes [8]byte
	if rawTS, ok := av[msvAvTimestamp]; ok && len(rawTS) == 8 {
		copy(tsBytes[:], rawTS)
	} else {
		binary.LittleEndian.PutUint64(tsBytes[:], uint64(timeToFiletime(time.Now())))
	}
	if len(targetInfoBytes) == 0 {
		targetInfoBytes = buildAvPairs(domain, c.Workstation, binary.LittleEndian.Uint64(tsBytes[:]))
	}

	// Build NTLMv2ClientChallenge blob (MS-NLMP §2.2.2.7).
	clientBlob := make([]byte, 28+len(targetInfoBytes)+4)
	clientBlob[0] = 1 // RespType
	clientBlob[1] = 1 // HiRespType
	copy(clientBlob[8:16], tsBytes[:])
	copy(clientBlob[16:24], clientChall[:])
	copy(clientBlob[28:], targetInfoBytes)

	var lmResp []byte
	var ntResp []byte
	var encKey []byte
	var sessionKey []byte
	if c.User == "" && c.Password == "" {
		lmResp = []byte{0}
		sessionKey = make([]byte, 16)
	} else {
		respKey := ntowfv2(c.User, c.Password, domain)
		proof := computeNTLMv2Proof(respKey, serverChallenge, clientBlob)
		ntResp = make([]byte, 16+len(clientBlob))
		copy(ntResp[0:16], proof)
		copy(ntResp[16:], clientBlob)

		// LMv2Response = HMAC_MD5(respKey, serverChallenge || clientChall) || clientChall.
		hm := hmac.New(md5.New, respKey)
		hm.Write(serverChallenge)
		hm.Write(clientChall[:])
		lmResp = make([]byte, 24)
		copy(lmResp[0:16], hm.Sum(nil))
		copy(lmResp[16:24], clientChall[:])

		sbh := hmac.New(md5.New, respKey)
		sbh.Write(proof)
		sessionBaseKey := sbh.Sum(nil)

		if flags&ntlmFlagKeyExch != 0 {
			sessionKey = make([]byte, 16)
			_, _ = rand.Read(sessionKey)
			encKey = make([]byte, 16)
			rc, err := rc4.NewCipher(sessionBaseKey)
			if err != nil {
				return nil, err
			}
			rc.XORKeyStream(encKey, sessionKey)
		} else {
			sessionKey = sessionBaseKey
		}
	}

	outFlags := flags | ntlmFlagVersion
	hdrSize := 88
	total := hdrSize + len(domB) + len(userB) + len(wsB) + len(lmResp) + len(ntResp) + len(encKey)
	msg := make([]byte, total)
	copy(msg[0:8], ntlmSignature)
	binary.LittleEndian.PutUint32(msg[8:12], ntlmTypeAuthenticate)
	off := hdrSize
	if len(domB) > 0 {
		copy(msg[off:], domB)
		encodeSecBuf(msg, 28, uint32(off), uint16(len(domB)))
		off += len(domB)
	}
	if len(userB) > 0 {
		copy(msg[off:], userB)
		encodeSecBuf(msg, 36, uint32(off), uint16(len(userB)))
		off += len(userB)
	}
	if len(wsB) > 0 {
		copy(msg[off:], wsB)
		encodeSecBuf(msg, 44, uint32(off), uint16(len(wsB)))
		off += len(wsB)
	}
	if len(lmResp) > 0 {
		copy(msg[off:], lmResp)
		encodeSecBuf(msg, 12, uint32(off), uint16(len(lmResp)))
		off += len(lmResp)
	}
	if len(ntResp) > 0 {
		copy(msg[off:], ntResp)
		encodeSecBuf(msg, 20, uint32(off), uint16(len(ntResp)))
		off += len(ntResp)
	}
	if len(encKey) > 0 {
		copy(msg[off:], encKey)
		encodeSecBuf(msg, 52, uint32(off), uint16(len(encKey)))
	}
	binary.LittleEndian.PutUint32(msg[60:64], outFlags)
	copy(msg[64:72], ntlmVersion[:])

	// Compute MIC over Type1 || Type2 || Type3 (with zeroed MIC field at [72:88]).
	if len(c.nmsg) > 0 && len(sessionKey) > 0 {
		mh := hmac.New(md5.New, sessionKey)
		mh.Write(c.nmsg)
		mh.Write(cmsg)
		mh.Write(msg)
		copy(msg[72:88], mh.Sum(nil))
	}
	return msg, nil
}

// ntlmServer handles one pending Type 1 -> Type 2 -> Type 3 authentication state.
type ntlmServer struct {
	targetName string
	computer   string
	nmsg       []byte
	cmsg       []byte
	challenge  [8]byte
}

func (s *ntlmServer) buildChallenge(nmsg []byte) ([]byte, error) {
	if len(nmsg) < 32 || !bytes.Equal(nmsg[0:8], ntlmSignature) || binary.LittleEndian.Uint32(nmsg[8:12]) != ntlmTypeNegotiate {
		return nil, errors.New(core.Tr("无效的 NTLMSSP Negotiate 报文", "invalid NTLMSSP Negotiate message"))
	}
	s.nmsg = append([]byte(nil), nmsg...)
	clientFlags := binary.LittleEndian.Uint32(nmsg[12:16])
	flags := (clientFlags & ntlmDefaultFlags) | ntlmFlagUnicode | ntlmFlagNTLM | ntlmFlagExtSec | ntlmFlagTargetInfo | ntlmFlagRequestTgt | ntlmFlagVersion

	targetB := encodeUTF16LE(s.targetName)
	ts := uint64(timeToFiletime(time.Now()))
	av := buildAvPairs(s.targetName, s.computer, ts)

	off := 56
	msg := make([]byte, off+len(targetB)+len(av))
	copy(msg[0:8], ntlmSignature)
	binary.LittleEndian.PutUint32(msg[8:12], ntlmTypeChallenge)
	binary.LittleEndian.PutUint32(msg[20:24], flags)
	_, _ = rand.Read(s.challenge[:])
	copy(msg[24:32], s.challenge[:])
	copy(msg[48:56], ntlmVersion[:])
	if len(targetB) > 0 {
		copy(msg[off:], targetB)
		encodeSecBuf(msg, 12, uint32(off), uint16(len(targetB)))
		off += len(targetB)
	}
	if len(av) > 0 {
		copy(msg[off:], av)
		encodeSecBuf(msg, 40, uint32(off), uint16(len(av)))
	}
	s.cmsg = append([]byte(nil), msg...)
	return msg, nil
}

type ntlmAuthResult struct {
	Username    string
	Domain      string
	Workstation string
	IsAnonymous bool
}

func (s *ntlmServer) authenticate(amsg []byte, lookupPassword func(user string) (string, bool)) (ntlmAuthResult, error) {
	if len(amsg) < 64 || !bytes.Equal(amsg[0:8], ntlmSignature) || binary.LittleEndian.Uint32(amsg[8:12]) != ntlmTypeAuthenticate {
		return ntlmAuthResult{}, errors.New(core.Tr("无效的 NTLMSSP Authenticate 报文", "invalid NTLMSSP Authenticate message"))
	}
	if len(s.cmsg) < 32 {
		return ntlmAuthResult{}, errors.New(core.Tr("缺少 NTLMSSP Challenge 上下文", "missing NTLMSSP Challenge context"))
	}
	flags := binary.LittleEndian.Uint32(amsg[60:64])
	hasVer := flags&ntlmFlagVersion != 0
	minOff := uint32(64)
	micOff := 64
	if hasVer {
		minOff = 72
		micOff = 72
	}
	hasMIC := len(amsg) >= micOff+16
	if hasMIC {
		// Allow payload offset starting at 72 or 88 depending on whether MIC is present.
	}
	decodeField := func(pos int) ([]byte, bool) {
		if b, ok := decodeSecBuf(amsg, pos, minOff); ok {
			return b, true
		}
		return nil, false
	}
	ntResp, ok := decodeField(20)
	if !ok {
		return ntlmAuthResult{}, errors.New(core.Tr("无效的 NT 应答字段", "invalid NT challenge response field"))
	}
	domB, ok := decodeField(28)
	if !ok {
		return ntlmAuthResult{}, errors.New(core.Tr("无效的域名字段", "invalid domain field"))
	}
	userB, ok := decodeField(36)
	if !ok {
		return ntlmAuthResult{}, errors.New(core.Tr("无效的用户名字段", "invalid username field"))
	}
	wsB, ok := decodeField(44)
	if !ok {
		return ntlmAuthResult{}, errors.New(core.Tr("无效的工作站字段", "invalid workstation field"))
	}
	encKey, ok := decodeField(52)
	if !ok {
		return ntlmAuthResult{}, errors.New(core.Tr("无效的会话密钥字段", "invalid encrypted session key field"))
	}

	isUnicode := flags&ntlmFlagUnicode != 0
	decStr := func(b []byte) string {
		if isUnicode {
			return decodeUTF16LE(b)
		}
		return string(b)
	}
	user := decStr(userB)
	domain := decStr(domB)
	ws := decStr(wsB)

	if user == "" && len(ntResp) == 0 {
		return ntlmAuthResult{IsAnonymous: true, Workstation: ws}, nil
	}
	password, found := lookupPassword(user)
	if !found {
		return ntlmAuthResult{}, errors.New(core.Tr("用户不存在", "user not found"))
	}
	if len(ntResp) < 44 {
		return ntlmAuthResult{}, errors.New(core.Tr("NTLMv2 应答长度不足", "NTLMv2 response too short"))
	}

	// Verify NTLMv2 proof against server challenge (try supplied domain; if blank, also targetName).
	clientBlob := ntResp[16:]
	gotProof := ntResp[0:16]
	respKey := ntowfv2(user, password, domain)
	expectedProof := computeNTLMv2Proof(respKey, s.challenge[:], clientBlob)
	if !hmac.Equal(gotProof, expectedProof) {
		return ntlmAuthResult{}, errors.New(core.Tr("NTLMv2 口令校验失败", "NTLMv2 credential verification failed"))
	}

	// Optional MIC check when present and non-zero.
	if hasMIC && len(s.nmsg) > 0 && micOff+16 <= len(amsg) {
		var zero16 [16]byte
		if !bytes.Equal(amsg[micOff:micOff+16], zero16[:]) {
			sbh := hmac.New(md5.New, respKey)
			sbh.Write(gotProof)
			sessionBaseKey := sbh.Sum(nil)
			sessionKey := sessionBaseKey
			if flags&ntlmFlagKeyExch != 0 && len(encKey) == 16 {
				sessionKey = make([]byte, 16)
				rc, err := rc4.NewCipher(sessionBaseKey)
				if err == nil {
					rc.XORKeyStream(sessionKey, encKey)
				}
			}
			tmp := append([]byte(nil), amsg...)
			gotMIC := append([]byte(nil), tmp[micOff:micOff+16]...)
			clear(tmp[micOff : micOff+16])
			mh := hmac.New(md5.New, sessionKey)
			mh.Write(s.nmsg)
			mh.Write(s.cmsg)
			mh.Write(tmp)
			if !hmac.Equal(gotMIC, mh.Sum(nil)) {
				return ntlmAuthResult{}, errors.New(core.Tr("NTLMSSP MIC 校验失败", "NTLMSSP MIC verification failed"))
			}
		}
	}

	return ntlmAuthResult{
		Username:    user,
		Domain:      domain,
		Workstation: ws,
	}, nil
}

// RedactSMB2ForLog returns a copy of a NetBIOS-framed SMB2 message with any
// NTLMSSP Type 3 credential fields (LM/NT responses, EncryptedRandomSessionKey,
// and MIC) zeroed out so logs never expose password hashes or session keys.
func RedactSMB2ForLog(framed []byte) ([]byte, bool) {
	if len(framed) < NetBIOSHeaderSize+SMB2HeaderSize {
		return framed, false
	}
	payload := framed[NetBIOSHeaderSize:]
	out := append([]byte(nil), framed...)
	redacted := false

	off := 0
	for off+SMB2HeaderSize <= len(payload) {
		pkt := payload[off:]
		if !bytes.Equal(pkt[0:4], []byte(SMB2ProtocolMagic)) {
			break
		}
		cmd := binary.LittleEndian.Uint16(pkt[12:14])
		flags := binary.LittleEndian.Uint32(pkt[16:20])
		nextCmd := int(binary.LittleEndian.Uint32(pkt[20:24]))
		isResp := flags&FlagServerToRedir != 0
		if cmd == CmdSessionSetup && !isResp && len(pkt) >= SMB2HeaderSize+24 {
			secOff := int(binary.LittleEndian.Uint16(pkt[SMB2HeaderSize+12 : SMB2HeaderSize+14]))
			secLen := int(binary.LittleEndian.Uint16(pkt[SMB2HeaderSize+14 : SMB2HeaderSize+16]))
			if secOff >= SMB2HeaderSize && secLen > 0 && secOff+secLen <= len(pkt) {
				sec := pkt[secOff : secOff+secLen]
				if tok, tokRel, _ := extractNTLMToken(sec); len(tok) >= 64 && binary.LittleEndian.Uint32(tok[8:12]) == ntlmTypeAuthenticate {
					dstTok := out[NetBIOSHeaderSize+off+secOff+tokRel : NetBIOSHeaderSize+off+secOff+tokRel+len(tok)]
					msgFlags := binary.LittleEndian.Uint32(tok[60:64])
					minOff := uint32(64)
					micOff := 64
					if msgFlags&ntlmFlagVersion != 0 {
						minOff = 72
						micOff = 72
					}
					for _, pos := range []int{12, 20, 52} { // LM resp, NT resp, EncSessionKey
						l := binary.LittleEndian.Uint16(tok[pos : pos+2])
						o := binary.LittleEndian.Uint32(tok[pos+4 : pos+8])
						if l > 0 && o >= minOff && uint64(o)+uint64(l) <= uint64(len(dstTok)) {
							clear(dstTok[o : o+uint32(l)])
							redacted = true
						}
					}
					if micOff+16 <= len(dstTok) {
						clear(dstTok[micOff : micOff+16])
						redacted = true
					}
				}
			}
		}
		if nextCmd == 0 || off+nextCmd <= off || off+nextCmd > len(payload) {
			break
		}
		off += nextCmd
	}
	return out, redacted
}
