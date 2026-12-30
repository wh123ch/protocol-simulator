package snmp

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"strings"

	"protosim/core"
)

const (
	Version1  int64 = 0
	Version2c int64 = 1
	Version3  int64 = 3

	// SNMP error status codes (RFC 1157 / RFC 3416).
	ErrNoError            int64 = 0
	ErrTooBig             int64 = 1
	ErrNoSuchName         int64 = 2
	ErrBadValue           int64 = 3
	ErrReadOnly           int64 = 4
	ErrGenErr             int64 = 5
	ErrNoAccess           int64 = 6
	ErrWrongType          int64 = 7
	ErrWrongLength        int64 = 8
	ErrWrongEncoding      int64 = 9
	ErrWrongValue         int64 = 10
	ErrNoCreation         int64 = 11
	ErrInconsistentValue  int64 = 12
	ErrResourceUnavail    int64 = 13
	ErrCommitFailed       int64 = 14
	ErrUndoFailed         int64 = 15
	ErrAuthorizationErr   int64 = 16
	ErrNotWritable        int64 = 17
	ErrInconsistentName   int64 = 18

	// USM report OIDs (RFC 3414).
	OIDStatsNotInTimeWindows = "1.3.6.1.6.3.15.1.1.2.0"
	OIDStatsUnknownUserNames = "1.3.6.1.6.3.15.1.1.3.0"
	OIDStatsUnknownEngineIDs = "1.3.6.1.6.3.15.1.1.4.0"
	OIDStatsWrongDigests     = "1.3.6.1.6.3.15.1.1.5.0"
	OIDStatsDecryptionErrors = "1.3.6.1.6.3.15.1.1.6.0"

	OIDSnmpTrapOID = "1.3.6.1.6.3.1.1.4.1.0"
	OIDSysUpTime   = "1.3.6.1.2.1.1.3.0"
)

type VarBind struct {
	OID   string
	Tag   byte
	Value []byte
}

// TrapV1Fields holds RFC 1157 §4.1.6 Trap-PDU fields (tag 0xA4).
type TrapV1Fields struct {
	Enterprise   string
	AgentAddr    string
	GenericTrap  int64
	SpecificTrap int64
	TimeStamp    uint32
}

type PDU struct {
	Type        byte
	RequestID   int32
	ErrorStatus int64 // non-repeaters for GetBulk
	ErrorIndex  int64 // max-repetitions for GetBulk
	TrapV1      *TrapV1Fields
	VarBinds    []VarBind
}

type USMParams struct {
	EngineID    []byte
	EngineBoots uint32
	EngineTime  uint32
	UserName    string
	AuthParams  []byte
	PrivParams  []byte
}

type Message struct {
	Version    int64
	Community  string
	MsgID      int32
	MsgMaxSize int32
	MsgFlags   byte // bit0=auth, bit1=priv, bit2=reportable
	USM        USMParams
	CtxEngine  []byte
	CtxName    string
	PDU        PDU
}

func pduName(t byte) string {
	switch t {
	case PduGetRequest:
		return "GetRequest"
	case PduGetNextRequest:
		return "GetNextRequest"
	case PduResponse:
		return "Response"
	case PduSetRequest:
		return "SetRequest"
	case PduTrapV1:
		return "TrapV1"
	case PduGetBulkRequest:
		return "GetBulkRequest"
	case PduInformRequest:
		return "InformRequest"
	case PduTrapV2:
		return "SNMPv2-Trap"
	case PduReport:
		return "Report"
	default:
		return fmt.Sprintf("PDU-0x%02X", t)
	}
}

func errorStatusName(st int64) string {
	switch st {
	case ErrNoError:
		return "noError"
	case ErrTooBig:
		return "tooBig"
	case ErrNoSuchName:
		return "noSuchName"
	case ErrBadValue:
		return "badValue"
	case ErrReadOnly:
		return "readOnly"
	case ErrNoAccess:
		return "noAccess"
	case ErrWrongType:
		return "wrongType"
	case ErrWrongLength:
		return "wrongLength"
	case ErrWrongValue:
		return "wrongValue"
	case ErrAuthorizationErr:
		return "authorizationError"
	case ErrNotWritable:
		return "notWritable"
	default:
		return fmt.Sprintf("err(%d)", st)
	}
}

func parseEngineID(s string) []byte {
	cleaned := strings.NewReplacer(" ", "", ":", "", "-", "").Replace(strings.TrimSpace(s))
	b, err := hex.DecodeString(cleaned)
	if err != nil || len(b) == 0 {
		return []byte{0x80, 0x00, 0x1F, 0x88, 0x80, 'P', 'S', 0x01}
	}
	return b
}

// readBERPacket reads a single complete ASN.1 BER SEQUENCE frame from TCP (RFC 3430).
func readBERPacket(r io.Reader) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0] != TagSequence {
		return nil, fmt.Errorf(core.Tr("SNMP TCP 起始 tag 非 0x30: 0x%02X", "SNMP TCP leading tag is not 0x30: 0x%02X"), hdr[0])
	}
	raw := []byte{hdr[0], hdr[1]}
	var valLen int
	if hdr[1] < 0x80 {
		valLen = int(hdr[1])
	} else {
		nb := int(hdr[1] & 0x7F)
		if nb == 0 || nb > 4 {
			return nil, errors.New(core.Tr("SNMP TCP BER 长度字节非法", "Invalid SNMP TCP BER length byte"))
		}
		lb := make([]byte, nb)
		if _, err := io.ReadFull(r, lb); err != nil {
			return nil, err
		}
		raw = append(raw, lb...)
		for _, b := range lb {
			valLen = (valLen << 8) | int(b)
		}
	}
	if valLen > 1<<20 {
		return nil, errors.New(core.Tr("SNMP TCP 报文过大", "SNMP TCP packet too large"))
	}
	val := make([]byte, valLen)
	if _, err := io.ReadFull(r, val); err != nil {
		return nil, err
	}
	return append(raw, val...), nil
}

func encodeVarBinds(vbsList []VarBind) ([]byte, error) {
	var vbs bytes.Buffer
	for _, vb := range vbsList {
		oidB, err := encodeOID(vb.OID)
		if err != nil {
			return nil, err
		}
		var item bytes.Buffer
		item.Write(oidB)
		item.Write(encodeTLV(vb.Tag, vb.Value))
		vbs.Write(encodeTLV(TagSequence, item.Bytes()))
	}
	return encodeTLV(TagSequence, vbs.Bytes()), nil
}

func decodeVarBinds(vbList berTLV) ([]VarBind, error) {
	if vbList.Tag != TagSequence {
		return nil, errors.New(core.Tr("PDU VarBindList 非法", "Invalid PDU VarBindList"))
	}
	var out []VarBind
	voff := 0
	for voff < len(vbList.Value) {
		item, nOff, err := decodeTLV(vbList.Value, voff)
		if err != nil || item.Tag != TagSequence {
			return nil, errors.New(core.Tr("VarBind 项非法", "Invalid VarBind entry"))
		}
		voff = nOff
		ot, ioff, err := decodeTLV(item.Value, 0)
		if err != nil || ot.Tag != TagOID {
			return nil, errors.New(core.Tr("VarBind OID 非法", "Invalid VarBind OID"))
		}
		oid, err := decodeOID(ot.Value)
		if err != nil {
			return nil, err
		}
		vt, _, err := decodeTLV(item.Value, ioff)
		if err != nil {
			return nil, err
		}
		out = append(out, VarBind{OID: oid, Tag: vt.Tag, Value: append([]byte(nil), vt.Value...)})
	}
	return out, nil
}

func encodePDU(p PDU) ([]byte, error) {
	vbSeq, err := encodeVarBinds(p.VarBinds)
	if err != nil {
		return nil, err
	}
	if p.Type == PduTrapV1 && p.TrapV1 != nil {
		entB, err := encodeOID(p.TrapV1.Enterprise)
		if err != nil {
			return nil, err
		}
		ip := net.ParseIP(p.TrapV1.AgentAddr).To4()
		if ip == nil {
			ip = net.IPv4(127, 0, 0, 1).To4()
		}
		var body bytes.Buffer
		body.Write(entB)
		body.Write(encodeTLV(TagIPAddress, ip))
		body.Write(encodeSignedInt(TagInteger, p.TrapV1.GenericTrap))
		body.Write(encodeSignedInt(TagInteger, p.TrapV1.SpecificTrap))
		body.Write(encodeUnsignedInt(TagTimeTicks, uint64(p.TrapV1.TimeStamp)))
		body.Write(vbSeq)
		return encodeTLV(PduTrapV1, body.Bytes()), nil
	}
	var body bytes.Buffer
	body.Write(encodeSignedInt(TagInteger, int64(p.RequestID)))
	body.Write(encodeSignedInt(TagInteger, p.ErrorStatus))
	body.Write(encodeSignedInt(TagInteger, p.ErrorIndex))
	body.Write(vbSeq)
	return encodeTLV(p.Type, body.Bytes()), nil
}

func decodePDU(tlv berTLV) (PDU, error) {
	var p PDU
	p.Type = tlv.Tag
	if tlv.Tag == PduTrapV1 {
		ent, off, err := decodeTLV(tlv.Value, 0)
		if err != nil || ent.Tag != TagOID {
			return p, errors.New(core.Tr("TrapV1 enterprise 非法", "Invalid TrapV1 enterprise"))
		}
		entOID, err := decodeOID(ent.Value)
		if err != nil {
			return p, err
		}
		ag, off, err := decodeTLV(tlv.Value, off)
		if err != nil {
			return p, err
		}
		gt, off, err := decodeTLV(tlv.Value, off)
		if err != nil {
			return p, err
		}
		st, off, err := decodeTLV(tlv.Value, off)
		if err != nil {
			return p, err
		}
		ts, off, err := decodeTLV(tlv.Value, off)
		if err != nil {
			return p, err
		}
		vbList, _, err := decodeTLV(tlv.Value, off)
		if err != nil {
			return p, err
		}
		vbs, err := decodeVarBinds(vbList)
		if err != nil {
			return p, err
		}
		p.TrapV1 = &TrapV1Fields{
			Enterprise:   entOID,
			AgentAddr:    net.IP(ag.Value).String(),
			GenericTrap:  decodeSignedInt(gt.Value),
			SpecificTrap: decodeSignedInt(st.Value),
			TimeStamp:    uint32(decodeUnsignedInt(ts.Value)),
		}
		p.VarBinds = vbs
		return p, nil
	}
	off := 0
	reqID, off, err := decodeTLV(tlv.Value, off)
	if err != nil {
		return p, err
	}
	errSt, off, err := decodeTLV(tlv.Value, off)
	if err != nil {
		return p, err
	}
	errIdx, off, err := decodeTLV(tlv.Value, off)
	if err != nil {
		return p, err
	}
	vbList, _, err := decodeTLV(tlv.Value, off)
	if err != nil {
		return p, err
	}
	vbs, err := decodeVarBinds(vbList)
	if err != nil {
		return p, err
	}
	p.RequestID = int32(decodeSignedInt(reqID.Value))
	p.ErrorStatus = decodeSignedInt(errSt.Value)
	p.ErrorIndex = decodeSignedInt(errIdx.Value)
	p.VarBinds = vbs
	return p, nil
}

func encodeScopedPDU(ctxEngine []byte, ctxName string, p PDU) ([]byte, error) {
	pb, err := encodePDU(p)
	if err != nil {
		return nil, err
	}
	var body bytes.Buffer
	body.Write(encodeTLV(TagOctetString, ctxEngine))
	body.Write(encodeTLV(TagOctetString, []byte(ctxName)))
	body.Write(pb)
	return encodeTLV(TagSequence, body.Bytes()), nil
}

func decodeScopedPDU(b []byte) ([]byte, string, PDU, error) {
	seq, _, err := decodeTLV(b, 0)
	if err != nil || seq.Tag != TagSequence {
		return nil, "", PDU{}, errors.New(core.Tr("ScopedPDU 非 SEQUENCE", "ScopedPDU is not a SEQUENCE"))
	}
	ce, off, err := decodeTLV(seq.Value, 0)
	if err != nil {
		return nil, "", PDU{}, err
	}
	cn, off, err := decodeTLV(seq.Value, off)
	if err != nil {
		return nil, "", PDU{}, err
	}
	ptlv, _, err := decodeTLV(seq.Value, off)
	if err != nil {
		return nil, "", PDU{}, err
	}
	pdu, err := decodePDU(ptlv)
	return append([]byte(nil), ce.Value...), string(cn.Value), pdu, err
}

// RFC 3414 §A.2 & RFC 7860 password-to-key (Ku) and key localization (Kul).
func localizeKey(authProto, password string, engineID []byte) ([]byte, int, func() hash.Hash) {
	var newH func() hash.Hash
	var macLen int
	switch strings.ToUpper(authProto) {
	case "MD5":
		newH = md5.New
		macLen = 12
	case "SHA1", "SHA":
		newH = sha1.New
		macLen = 12
	case "SHA224":
		newH = sha256.New224
		macLen = 16 // RFC 7860 usmHMAC128SHA224AuthProtocol
	case "SHA256":
		newH = sha256.New
		macLen = 24 // RFC 7860 usmHMAC192SHA256AuthProtocol
	case "SHA384":
		newH = sha512.New384
		macLen = 32 // RFC 7860 usmHMAC256SHA384AuthProtocol
	case "SHA512":
		newH = sha512.New
		macLen = 48 // RFC 7860 usmHMAC384SHA512AuthProtocol
	default:
		return nil, 0, nil
	}
	pw := []byte(password)
	if len(pw) == 0 {
		return nil, macLen, newH
	}
	h := newH()
	buf := make([]byte, 64)
	pos := 0
	for count := 0; count < 1048576; count += 64 {
		for i := 0; i < 64; i++ {
			buf[i] = pw[pos%len(pw)]
			pos++
		}
		h.Write(buf)
	}
	ku := h.Sum(nil)
	h2 := newH()
	h2.Write(ku)
	h2.Write(engineID)
	h2.Write(ku)
	return h2.Sum(nil), macLen, newH
}

func computeAuthMAC(authProto, password string, engineID, packetWithZeroedMAC []byte) ([]byte, error) {
	kul, macLen, newH := localizeKey(authProto, password, engineID)
	if newH == nil {
		return nil, nil
	}
	mac := hmac.New(newH, kul)
	mac.Write(packetWithZeroedMAC)
	sum := mac.Sum(nil)
	return sum[:macLen], nil
}

func derivePrivKey(authProto, privPass string, engineID []byte, needLen int) ([]byte, error) {
	kul, _, newH := localizeKey(authProto, privPass, engineID)
	if newH == nil || len(kul) == 0 {
		return nil, errors.New(core.Tr("隐私密钥派生需要认证算法", "Privacy key derivation requires an authentication protocol"))
	}
	out := append([]byte(nil), kul...)
	for len(out) < needLen {
		h := newH()
		h.Write(out)
		out = append(out, h.Sum(nil)...)
	}
	return out[:needLen], nil
}

func encryptPriv(authProto, privProto, privPass string, engineID []byte, boots, engTime uint32, plaintext []byte) ([]byte, []byte, error) {
	pp := strings.ToUpper(privProto)
	switch pp {
	case "DES":
		// RFC 3414 §8: DES-CBC, key=kul[:8], preIV=kul[8:16], IV=preIV^salt.
		pk, err := derivePrivKey(authProto, privPass, engineID, 16)
		if err != nil {
			return nil, nil, err
		}
		salt := make([]byte, 8)
		binary.BigEndian.PutUint32(salt[0:4], boots)
		_, _ = rand.Read(salt[4:8])
		iv := make([]byte, 8)
		for i := 0; i < 8; i++ {
			iv[i] = pk[8+i] ^ salt[i]
		}
		padded := append([]byte(nil), plaintext...)
		if rem := len(padded) % des.BlockSize; rem != 0 {
			padded = append(padded, make([]byte, des.BlockSize-rem)...)
		}
		blk, err := des.NewCipher(pk[:8])
		if err != nil {
			return nil, nil, err
		}
		ct := make([]byte, len(padded))
		cipher.NewCBCEncrypter(blk, iv).CryptBlocks(ct, padded)
		return ct, salt, nil
	case "AES128", "AES192", "AES256":
		keyLen := 16
		if pp == "AES192" {
			keyLen = 24
		} else if pp == "AES256" {
			keyLen = 32
		}
		pk, err := derivePrivKey(authProto, privPass, engineID, keyLen)
		if err != nil {
			return nil, nil, err
		}
		salt := make([]byte, 8)
		_, _ = rand.Read(salt)
		iv := make([]byte, 16)
		binary.BigEndian.PutUint32(iv[0:4], boots)
		binary.BigEndian.PutUint32(iv[4:8], engTime)
		copy(iv[8:16], salt)
		blk, err := aes.NewCipher(pk)
		if err != nil {
			return nil, nil, err
		}
		ct := make([]byte, len(plaintext))
		cipher.NewCFBEncrypter(blk, iv).XORKeyStream(ct, plaintext)
		return ct, salt, nil
	default:
		return plaintext, nil, nil
	}
}

func decryptPriv(authProto, privProto, privPass string, engineID []byte, boots, engTime uint32, privParams, ciphertext []byte) ([]byte, error) {
	if len(privParams) != 8 {
		return nil, errors.New(core.Tr("msgPrivacyParameters 必须为 8 字节", "msgPrivacyParameters must be 8 bytes"))
	}
	pp := strings.ToUpper(privProto)
	switch pp {
	case "DES":
		if len(ciphertext)%des.BlockSize != 0 {
			return nil, errors.New(core.Tr("DES 密文未按 8 字节对齐", "DES ciphertext is not 8-byte aligned"))
		}
		pk, err := derivePrivKey(authProto, privPass, engineID, 16)
		if err != nil {
			return nil, err
		}
		iv := make([]byte, 8)
		for i := 0; i < 8; i++ {
			iv[i] = pk[8+i] ^ privParams[i]
		}
		blk, err := des.NewCipher(pk[:8])
		if err != nil {
			return nil, err
		}
		pt := make([]byte, len(ciphertext))
		cipher.NewCBCDecrypter(blk, iv).CryptBlocks(pt, ciphertext)
		return pt, nil
	case "AES128", "AES192", "AES256":
		keyLen := 16
		if pp == "AES192" {
			keyLen = 24
		} else if pp == "AES256" {
			keyLen = 32
		}
		pk, err := derivePrivKey(authProto, privPass, engineID, keyLen)
		if err != nil {
			return nil, err
		}
		iv := make([]byte, 16)
		binary.BigEndian.PutUint32(iv[0:4], boots)
		binary.BigEndian.PutUint32(iv[4:8], engTime)
		copy(iv[8:16], privParams)
		blk, err := aes.NewCipher(pk)
		if err != nil {
			return nil, err
		}
		pt := make([]byte, len(ciphertext))
		cipher.NewCFBDecrypter(blk, iv).XORKeyStream(pt, ciphertext)
		return pt, nil
	default:
		return nil, errors.New(core.Tr("不支持的隐私加密算法", "Unsupported privacy encryption algorithm"))
	}
}

func encodeMessage(m Message, user *USMUser) ([]byte, error) {
	if m.Version == Version1 || m.Version == Version2c {
		pb, err := encodePDU(m.PDU)
		if err != nil {
			return nil, err
		}
		var body bytes.Buffer
		body.Write(encodeSignedInt(TagInteger, m.Version))
		body.Write(encodeTLV(TagOctetString, []byte(m.Community)))
		body.Write(pb)
		return encodeTLV(TagSequence, body.Bytes()), nil
	}

	scopedPlain, err := encodeScopedPDU(m.CtxEngine, m.CtxName, m.PDU)
	if err != nil {
		return nil, err
	}
	useAuth := (m.MsgFlags & 0x01) != 0
	usePriv := (m.MsgFlags & 0x02) != 0
	var authPlaceholder []byte
	var macLen int
	if useAuth && user != nil {
		_, macLen, _ = localizeKey(user.AuthProto, user.AuthPass, m.USM.EngineID)
		authPlaceholder = make([]byte, macLen)
	}
	var msgData []byte
	privParams := m.USM.PrivParams
	if usePriv && user != nil {
		ct, salt, err := encryptPriv(user.AuthProto, user.PrivProto, user.PrivPass, m.USM.EngineID, m.USM.EngineBoots, m.USM.EngineTime, scopedPlain)
		if err != nil {
			return nil, err
		}
		privParams = salt
		msgData = encodeTLV(TagOctetString, ct)
	} else {
		msgData = scopedPlain
	}

	var usmBody bytes.Buffer
	usmBody.Write(encodeTLV(TagOctetString, m.USM.EngineID))
	usmBody.Write(encodeSignedInt(TagInteger, int64(m.USM.EngineBoots)))
	usmBody.Write(encodeSignedInt(TagInteger, int64(m.USM.EngineTime)))
	usmBody.Write(encodeTLV(TagOctetString, []byte(m.USM.UserName)))
	usmBody.Write(encodeTLV(TagOctetString, authPlaceholder))
	usmBody.Write(encodeTLV(TagOctetString, privParams))
	secParams := encodeTLV(TagSequence, usmBody.Bytes())

	var gBody bytes.Buffer
	gBody.Write(encodeSignedInt(TagInteger, int64(m.MsgID)))
	if m.MsgMaxSize <= 0 {
		m.MsgMaxSize = 65507
	}
	gBody.Write(encodeSignedInt(TagInteger, int64(m.MsgMaxSize)))
	gBody.Write(encodeTLV(TagOctetString, []byte{m.MsgFlags}))
	gBody.Write(encodeSignedInt(TagInteger, 3))

	var full bytes.Buffer
	full.Write(encodeSignedInt(TagInteger, Version3))
	full.Write(encodeTLV(TagSequence, gBody.Bytes()))
	full.Write(encodeTLV(TagOctetString, secParams))
	full.Write(msgData)
	packet := encodeTLV(TagSequence, full.Bytes())

	if useAuth && user != nil && macLen > 0 {
		mac, err := computeAuthMAC(user.AuthProto, user.AuthPass, m.USM.EngineID, packet)
		if err != nil {
			return nil, err
		}
		needle := encodeTLV(TagOctetString, authPlaceholder)
		idx := bytes.Index(packet, needle)
		if idx < 0 {
			return nil, errors.New(core.Tr("无法定位 SNMPv3 msgAuthenticationParameters 偏移", "Failed to locate SNMPv3 msgAuthenticationParameters offset"))
		}
		copy(packet[idx+2:idx+2+macLen], mac)
	}
	return packet, nil
}

func decodeMessage(raw []byte, lookupUser func(userName string) *USMUser) (Message, string, error) {
	var m Message
	seq, _, err := decodeTLV(raw, 0)
	if err != nil || seq.Tag != TagSequence {
		return m, "", errors.New(core.Tr("SNMP 报文非 SEQUENCE", "SNMP message is not a SEQUENCE"))
	}
	verTLV, off, err := decodeTLV(seq.Value, 0)
	if err != nil {
		return m, "", err
	}
	m.Version = decodeSignedInt(verTLV.Value)
	if m.Version == Version1 || m.Version == Version2c {
		comm, off, err := decodeTLV(seq.Value, off)
		if err != nil {
			return m, "", err
		}
		m.Community = string(comm.Value)
		ptlv, _, err := decodeTLV(seq.Value, off)
		if err != nil {
			return m, "", err
		}
		p, err := decodePDU(ptlv)
		m.PDU = p
		return m, "", err
	}
	if m.Version != Version3 {
		return m, "", fmt.Errorf(core.Tr("不支持的 SNMP 版本: %d", "Unsupported SNMP version: %d"), m.Version)
	}

	gTLV, off, err := decodeTLV(seq.Value, off)
	if err != nil || gTLV.Tag != TagSequence {
		return m, "", errors.New(core.Tr("SNMPv3 msgGlobalData 非法", "Invalid SNMPv3 msgGlobalData"))
	}
	mid, goff, err := decodeTLV(gTLV.Value, 0)
	if err != nil {
		return m, "", err
	}
	mms, goff, err := decodeTLV(gTLV.Value, goff)
	if err != nil {
		return m, "", err
	}
	mfl, _, err := decodeTLV(gTLV.Value, goff)
	if err != nil || len(mfl.Value) == 0 {
		return m, "", errors.New(core.Tr("SNMPv3 msgFlags 非法", "Invalid SNMPv3 msgFlags"))
	}
	m.MsgID = int32(decodeSignedInt(mid.Value))
	m.MsgMaxSize = int32(decodeSignedInt(mms.Value))
	m.MsgFlags = mfl.Value[0]

	secTLV, off, err := decodeTLV(seq.Value, off)
	if err != nil || secTLV.Tag != TagOctetString {
		return m, "", errors.New(core.Tr("SNMPv3 msgSecurityParameters 非法", "Invalid SNMPv3 msgSecurityParameters"))
	}
	uSeq, _, err := decodeTLV(secTLV.Value, 0)
	if err != nil || uSeq.Tag != TagSequence {
		return m, "", errors.New(core.Tr("USM SecurityParameters 非 SEQUENCE", "USM SecurityParameters is not a SEQUENCE"))
	}
	eID, uoff, err := decodeTLV(uSeq.Value, 0)
	if err != nil {
		return m, "", err
	}
	eBoots, uoff, err := decodeTLV(uSeq.Value, uoff)
	if err != nil {
		return m, "", err
	}
	eTime, uoff, err := decodeTLV(uSeq.Value, uoff)
	if err != nil {
		return m, "", err
	}
	uName, uoff, err := decodeTLV(uSeq.Value, uoff)
	if err != nil {
		return m, "", err
	}
	aPar, uoff, err := decodeTLV(uSeq.Value, uoff)
	if err != nil {
		return m, "", err
	}
	pPar, _, err := decodeTLV(uSeq.Value, uoff)
	if err != nil {
		return m, "", err
	}
	m.USM = USMParams{
		EngineID:    append([]byte(nil), eID.Value...),
		EngineBoots: uint32(decodeUnsignedInt(eBoots.Value)),
		EngineTime:  uint32(decodeUnsignedInt(eTime.Value)),
		UserName:    string(uName.Value),
		AuthParams:  append([]byte(nil), aPar.Value...),
		PrivParams:  append([]byte(nil), pPar.Value...),
	}
	dataTLV, _, err := decodeTLV(seq.Value, off)
	if err != nil {
		return m, "", err
	}

	useAuth := (m.MsgFlags & 0x01) != 0
	usePriv := (m.MsgFlags & 0x02) != 0
	var user *USMUser
	if len(m.USM.EngineID) > 0 && lookupUser != nil && (useAuth || usePriv) {
		user = lookupUser(m.USM.UserName)
		if user == nil {
			return m, OIDStatsUnknownUserNames, errors.New(core.Tr("未知 USM 用户", "Unknown USM user"))
		}
		if useAuth {
			if len(m.USM.AuthParams) == 0 {
				return m, OIDStatsWrongDigests, errors.New(core.Tr("缺少 USM 认证摘要", "Missing USM authentication digest"))
			}
			zeroed := append([]byte(nil), raw...)
			needle := encodeTLV(TagOctetString, m.USM.AuthParams)
			if idx := bytes.Index(zeroed, needle); idx >= 0 {
				for i := 0; i < len(m.USM.AuthParams); i++ {
					zeroed[idx+2+i] = 0
				}
			}
			exp, err := computeAuthMAC(user.AuthProto, user.AuthPass, m.USM.EngineID, zeroed)
			if err != nil || !hmac.Equal(exp, m.USM.AuthParams) {
				return m, OIDStatsWrongDigests, errors.New(core.Tr("SNMPv3 HMAC 认证失败", "SNMPv3 HMAC authentication failed"))
			}
		}
	}

	scopedBytes := encodeTLV(dataTLV.Tag, dataTLV.Value)
	if usePriv {
		if len(m.USM.EngineID) == 0 {
			return m, OIDStatsUnknownEngineIDs, errors.New(core.Tr("缺少 EngineID", "Missing EngineID"))
		}
		if dataTLV.Tag != TagOctetString || user == nil {
			return m, OIDStatsDecryptionErrors, errors.New(core.Tr("SNMPv3 密文格式非法", "Invalid SNMPv3 ciphertext format"))
		}
		pt, err := decryptPriv(user.AuthProto, user.PrivProto, user.PrivPass, m.USM.EngineID, m.USM.EngineBoots, m.USM.EngineTime, m.USM.PrivParams, dataTLV.Value)
		if err != nil {
			return m, OIDStatsDecryptionErrors, err
		}
		scopedBytes = pt
	}
	ce, cn, pdu, err := decodeScopedPDU(scopedBytes)
	if err != nil {
		if usePriv {
			return m, OIDStatsDecryptionErrors, err
		}
		return m, "", err
	}
	m.CtxEngine = ce
	m.CtxName = cn
	m.PDU = pdu
	return m, "", nil
}

// isOIDInView checks RFC 3415 VACM inclusion/exclusion (longest prefix match).
func isOIDInView(oid string, view *VACMView) bool {
	if view == nil {
		return true
	}
	oid = strings.TrimPrefix(oid, ".")
	bestLen := -1
	allowed := false
	for _, inc := range view.Included {
		inc = strings.TrimPrefix(strings.TrimSpace(inc), ".")
		if inc == "" {
			continue
		}
		if oid == inc || strings.HasPrefix(oid, inc+".") {
			if len(inc) > bestLen {
				bestLen = len(inc)
				allowed = true
			}
		}
	}
	for _, exc := range view.Excluded {
		exc = strings.TrimPrefix(strings.TrimSpace(exc), ".")
		if exc == "" {
			continue
		}
		if oid == exc || strings.HasPrefix(oid, exc+".") {
			if len(exc) >= bestLen {
				bestLen = len(exc)
				allowed = false
			}
		}
	}
	return allowed
}
