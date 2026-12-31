package h323

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"

	"protosim/core"
)

// H.225.0 Protocol Identifier OIDs (packet-h225-template.c).
const (
	H225ProtocolOID = "0.0.8.2250.0.4"
)

// Codec names shared across H.225/H.245/RTP.
const (
	CodecPCMU = "PCMU"
	CodecPCMA = "PCMA"
)

// H225 message body choice tags (H323-MESSAGES.asn H323-UU-PDU.h323-message-body, 7 root).
const (
	H225BodySetup           = "setup"
	H225BodyCallProceeding  = "callProceeding"
	H225BodyConnect         = "connect"
	H225BodyAlerting        = "alerting"
	H225BodyInformation     = "information"
	H225BodyReleaseComplete = "releaseComplete"
	H225BodyFacility        = "facility"
	H225BodyProgress        = "progress"
	H225BodyEmpty           = "empty"
	H225BodyStatus          = "status"
)

// RasMessage choice indices (H323-MESSAGES.asn RasMessage, 25 root).
const (
	RASIdxGRQ = 0
	RASIdxGCF = 1
	RASIdxGRJ = 2
	RASIdxRRQ = 3
	RASIdxRCF = 4
	RASIdxRRJ = 5
	RASIdxURQ = 6
	RASIdxUCF = 7
	RASIdxURJ = 8
	RASIdxARQ = 9
	RASIdxACF = 10
	RASIdxARJ = 11
	RASIdxBRQ = 12
	RASIdxBCF = 13
	RASIdxBRJ = 14
	RASIdxDRQ = 15
	RASIdxDCF = 16
	RASIdxDRJ = 17
	RASIdxLRQ = 18
	RASIdxLCF = 19
	RASIdxLRJ = 20
	RASIdxIRQ = 21
	RASIdxIRR = 22
	RASIdxNSM = 23
	RASIdxXRS = 24
)

// RASKind strings.
const (
	RASGRQ = "GRQ"
	RASGCF = "GCF"
	RASGRJ = "GRJ"
	RASRRQ = "RRQ"
	RASRCF = "RCF"
	RASRRJ = "RRJ"
	RASURQ = "URQ"
	RASUCF = "UCF"
	RASURJ = "URJ"
	RASARQ = "ARQ"
	RASACF = "ACF"
	RASARJ = "ARJ"
	RASDRQ = "DRQ"
	RASDCF = "DCF"
	RASDRJ = "DRJ"
)

// ReleaseCompleteReason root indices (H323-MESSAGES.asn, 12 root).
const (
	RCReasonNoBandwidth            = 0
	RCReasonGatekeeperResources    = 1
	RCReasonUnreachableDestination = 2
	RCReasonDestinationRejection   = 3
	RCReasonInvalidRevision        = 4
	RCReasonNoPermission           = 5
	RCReasonUnreachableGatekeeper  = 6
	RCReasonGatewayResources       = 7
	RCReasonBadFormatAddress       = 8
	RCReasonAdaptiveBusy           = 9
	RCReasonInConf                 = 10
	RCReasonUndefinedReason        = 11
)

// FacilityReason root indices (4 root) and ext indices.
const (
	FacilityRouteToGK    = 0
	FacilityForwarded    = 1
	FacilityRouteToMC    = 2
	FacilityUndefined    = 3
	FacilityExtStartH245 = 1
)

// CallType root indices (4 root).
const (
	CallTypePointToPoint = 0
	CallTypeOneToN       = 1
	CallTypeNToOne       = 2
	CallTypeNToN         = 3
)

// CallModel root indices (2 root).
const (
	CallModelDirect           = 0
	CallModelGatekeeperRouted = 1
)

// TransportAddrIPv4 represents an IPv4 + port TransportAddress.
type TransportAddrIPv4 struct {
	IP   net.IP
	Port uint16
}

func (a TransportAddrIPv4) String() string {
	ip := a.IP.To4()
	if ip == nil {
		ip = net.IPv4(127, 0, 0, 1).To4()
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(int(a.Port)))
}

func ip4Bytes(ip net.IP) []byte {
	v4 := ip.To4()
	if v4 == nil {
		return []byte{127, 0, 0, 1}
	}
	return []byte{v4[0], v4[1], v4[2], v4[3]}
}

func parseHostToIPv4(host string) net.IP {
	ip := net.ParseIP(host)
	if v4 := ip.To4(); v4 != nil {
		if v4.IsUnspecified() {
			return net.IPv4(127, 0, 0, 1).To4()
		}
		return v4
	}
	return net.IPv4(127, 0, 0, 1).To4()
}

// AliasAddr models H.225.0 AliasAddress subset (dialledDigits or h323-ID).
type AliasAddr struct {
	DialledDigits string
	H323ID        string
	URLID         string
}

func (a AliasAddr) String() string {
	switch {
	case a.DialledDigits != "":
		return a.DialledDigits
	case a.H323ID != "":
		return a.H323ID
	default:
		return a.URLID
	}
}

func isDialledDigits(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if _, ok := dialedDigitIndex(s[i]); !ok {
			return false
		}
	}
	return true
}

func makeAlias(s string) AliasAddr {
	if isDialledDigits(s) {
		return AliasAddr{DialledDigits: s}
	}
	return AliasAddr{H323ID: s}
}

// NewGUID generates a random 16-byte GloballyUniqueID.
func NewGUID() [16]byte {
	var g [16]byte
	_, _ = rand.Read(g[:])
	return g
}

func FormatGUID(g [16]byte) string {
	h := hex.EncodeToString(g[:])
	return fmt.Sprintf("%s-%s-%s-%s-%s", h[0:8], h[8:12], h[12:16], h[16:20], h[20:32])
}

// EndpointInfo summarizes H.225.0 EndpointType.
type EndpointInfo struct {
	IsTerminal bool
	IsGatekeeper bool
	IsGateway  bool
	IsMCU      bool
	ProductID  string
	VersionID  string
}

// H323UserInformation represents the decoded H.225.0 H323-UserInformation root PDU.
type H323UserInformation struct {
	BodyKind          string
	ProtocolID        string
	H245Address       *TransportAddrIPv4
	SourceAliases     []AliasAddr
	DestAliases       []AliasAddr
	SourceInfo        EndpointInfo
	DestInfo          EndpointInfo
	ConferenceID      [16]byte
	CallIdentifier    [16]byte
	HasCallID         bool
	CallType          int
	ConferenceGoal    int // 0=create, 1=join, 2=invite
	ActiveMC          bool
	ReleaseReason     int
	HasReleaseReason  bool
	FacilityReason    int
	FacilityStartH245 bool
	H245Tunnelling    bool
}

// ---- H.225 common Aligned PER helpers ----

func writeH225TransportAddress(w *perWriter, addr TransportAddrIPv4) error {
	// TransportAddress CHOICE ext (7 root): 0=ipAddress
	w.writeBit(false)
	w.writeBits(0, 3)
	// ipAddress SEQUENCE { ip OCTET STRING(SIZE(4)), port INTEGER(0..65535) } -- NOT extensible!
	if err := w.writeFixedOctetString(ip4Bytes(addr.IP), 4); err != nil {
		return err
	}
	return w.writeConstrainedInt(uint64(addr.Port), 0, 65535)
}

func readH225TransportAddress(r *perReader) (TransportAddrIPv4, error) {
	ext, err := r.readBit()
	if err != nil {
		return TransportAddrIPv4{}, err
	}
	if ext {
		idx, err := r.readNormallySmall()
		if err != nil {
			return TransportAddrIPv4{}, err
		}
		if _, err := r.readOpenType(); err != nil {
			return TransportAddrIPv4{}, err
		}
		return TransportAddrIPv4{}, fmt.Errorf(core.Tr("不支持的 H.225 TransportAddress 扩展分支 %d", "Unsupported H.225 TransportAddress extension %d"), idx)
	}
	idx, err := r.readBits(3)
	if err != nil {
		return TransportAddrIPv4{}, err
	}
	switch idx {
	case 0: // ipAddress
		ipb, err := r.readFixedOctetString(4)
		if err != nil {
			return TransportAddrIPv4{}, err
		}
		port, err := r.readConstrainedInt(0, 65535)
		if err != nil {
			return TransportAddrIPv4{}, err
		}
		return TransportAddrIPv4{IP: net.IPv4(ipb[0], ipb[1], ipb[2], ipb[3]).To4(), Port: uint16(port)}, nil
	case 3: // ip6Address (extensible)
		if _, err := r.readBit(); err != nil {
			return TransportAddrIPv4{}, err
		}
		ipb, err := r.readFixedOctetString(16)
		if err != nil {
			return TransportAddrIPv4{}, err
		}
		port, err := r.readConstrainedInt(0, 65535)
		if err != nil {
			return TransportAddrIPv4{}, err
		}
		return TransportAddrIPv4{IP: net.IP(ipb), Port: uint16(port)}, nil
	default:
		return TransportAddrIPv4{}, fmt.Errorf(core.Tr("不支持的 H.225 TransportAddress 分支 %d", "Unsupported H.225 TransportAddress choice %d"), idx)
	}
}

func writeAliasAddress(w *perWriter, a AliasAddr) error {
	if a.DialledDigits != "" {
		w.writeBit(false) // root
		w.writeBit(false) // 0=dialledDigits (2 root -> 1 bit)
		return w.writeDialledDigits(a.DialledDigits)
	}
	if a.H323ID != "" {
		w.writeBit(false)
		w.writeBit(true) // 1=h323-ID
		return w.writeBMPString(a.H323ID, 1, 256)
	}
	if a.URLID != "" {
		w.writeBit(true)
		if err := w.writeNormallySmall(0); err != nil {
			return err
		}
		sw := newPERWriter()
		if err := sw.writeIA5String(a.URLID, 1, 512); err != nil {
			return err
		}
		return w.writeOpenType(sw.bytes())
	}
	w.writeBit(false)
	w.writeBit(true)
	return w.writeBMPString("h323", 1, 256)
}

func readAliasAddress(r *perReader) (AliasAddr, error) {
	ext, err := r.readBit()
	if err != nil {
		return AliasAddr{}, err
	}
	if ext {
		idx, err := r.readNormallySmall()
		if err != nil {
			return AliasAddr{}, err
		}
		ot, err := r.readOpenType()
		if err != nil {
			return AliasAddr{}, err
		}
		if idx == 0 {
			sr := newPERReader(ot)
			s, err := sr.readIA5String(1, 512)
			if err == nil {
				return AliasAddr{URLID: s}, nil
			}
		}
		return AliasAddr{H323ID: fmt.Sprintf("ext-%d", idx)}, nil
	}
	idx, err := r.readBit()
	if err != nil {
		return AliasAddr{}, err
	}
	if !idx {
		s, err := r.readDialledDigits()
		return AliasAddr{DialledDigits: s}, err
	}
	s, err := r.readBMPString(1, 256)
	return AliasAddr{H323ID: s}, err
}

func writeAliasSeq(w *perWriter, list []AliasAddr) error {
	if err := w.writeLength(len(list)); err != nil {
		return err
	}
	for _, a := range list {
		if err := writeAliasAddress(w, a); err != nil {
			return err
		}
	}
	return nil
}

func readAliasSeq(r *perReader) ([]AliasAddr, error) {
	n, err := r.readLength()
	if err != nil {
		return nil, err
	}
	if n > 64 {
		return nil, fmt.Errorf(core.Tr("AliasAddress 列表过长: %d", "AliasAddress sequence too large: %d"), n)
	}
	out := make([]AliasAddr, n)
	for i := 0; i < n; i++ {
		a, err := readAliasAddress(r)
		if err != nil {
			return nil, err
		}
		out[i] = a
	}
	return out, nil
}

func writeTransportSeq(w *perWriter, list []TransportAddrIPv4) error {
	if err := w.writeLength(len(list)); err != nil {
		return err
	}
	for _, a := range list {
		if err := writeH225TransportAddress(w, a); err != nil {
			return err
		}
	}
	return nil
}

func readTransportSeq(r *perReader) ([]TransportAddrIPv4, error) {
	n, err := r.readLength()
	if err != nil {
		return nil, err
	}
	if n > 64 {
		return nil, fmt.Errorf(core.Tr("TransportAddress 列表过长: %d", "TransportAddress sequence too large: %d"), n)
	}
	out := make([]TransportAddrIPv4, 0, n)
	for i := 0; i < n; i++ {
		a, err := readH225TransportAddress(r)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}

func writeVendorID(w *perWriter, productID, versionID string) error {
	w.writeBit(false) // VendorIdentifier ext
	w.writeBit(productID != "")
	w.writeBit(versionID != "")
	// H221NonStandard: ext + t35CountryCode(0..255) + t35Extension(0..255) + manufacturerCode(0..65535)
	w.writeBit(false)
	_ = w.writeConstrainedInt(181, 0, 255) // USA / generic T.35
	_ = w.writeConstrainedInt(0, 0, 255)
	_ = w.writeConstrainedInt(0x0042, 0, 65535)
	if productID != "" {
		if err := w.writeConstrainedOctetString([]byte(productID), 1, 256); err != nil {
			return err
		}
	}
	if versionID != "" {
		if err := w.writeConstrainedOctetString([]byte(versionID), 1, 256); err != nil {
			return err
		}
	}
	return nil
}

func readVendorID(r *perReader) (productID, versionID string, err error) {
	ext, err := r.readBit()
	if err != nil {
		return "", "", err
	}
	bm, err := r.readBitmap(2)
	if err != nil {
		return "", "", err
	}
	// H221NonStandard
	if _, err := r.readBit(); err != nil {
		return "", "", err
	}
	if _, err := r.readConstrainedInt(0, 255); err != nil {
		return "", "", err
	}
	if _, err := r.readConstrainedInt(0, 255); err != nil {
		return "", "", err
	}
	if _, err := r.readConstrainedInt(0, 65535); err != nil {
		return "", "", err
	}
	if bm[0] {
		pb, err := r.readConstrainedOctetString(1, 256)
		if err != nil {
			return "", "", err
		}
		productID = string(pb)
	}
	if bm[1] {
		vb, err := r.readConstrainedOctetString(1, 256)
		if err != nil {
			return "", "", err
		}
		versionID = string(vb)
	}
	if ext {
		if _, err := r.readExtAdditions(); err != nil {
			return "", "", err
		}
	}
	return productID, versionID, nil
}

func writeEndpointType(w *perWriter, ep EndpointInfo) error {
	// EndpointType root has 6 optionals:
	// 0=nonStandardData, 1=vendor, 2=gatekeeper, 3=gateway, 4=mcu, 5=terminal
	hasVendor := ep.ProductID != "" || ep.VersionID != ""
	w.writeBit(false) // ext
	w.writeBit(false) // nonStandardData
	w.writeBit(hasVendor)
	w.writeBit(ep.IsGatekeeper)
	w.writeBit(ep.IsGateway)
	w.writeBit(ep.IsMCU)
	w.writeBit(ep.IsTerminal)
	if hasVendor {
		if err := writeVendorID(w, ep.ProductID, ep.VersionID); err != nil {
			return err
		}
	}
	if ep.IsGatekeeper {
		// GatekeeperInfo ::= SEQUENCE { nonStandardData OPT, ... }
		w.writeBit(false)
		w.writeBit(false)
	}
	if ep.IsGateway {
		// GatewayInfo ::= SEQUENCE { protocol OPT, nonStandardData OPT, ... }
		w.writeBit(false)
		w.writeBit(false)
		w.writeBit(false)
	}
	if ep.IsMCU {
		// McuInfo ::= SEQUENCE { nonStandardData OPT, ... }
		w.writeBit(false)
		w.writeBit(false)
	}
	if ep.IsTerminal {
		// TerminalInfo ::= SEQUENCE { nonStandardData OPT, ... }
		w.writeBit(false)
		w.writeBit(false)
	}
	w.writeBit(ep.IsMCU) // mc
	w.writeBit(false)    // undefinedNode
	return nil
}

func skipNonStandardParameter(r *perReader) error {
	// NonStandardIdentifier CHOICE ext (2 root: 0=object, 1=h221NonStandard)
	ext, err := r.readBit()
	if err != nil {
		return err
	}
	if ext {
		if _, err := r.readNormallySmall(); err != nil {
			return err
		}
		if _, err := r.readOpenType(); err != nil {
			return err
		}
	} else {
		alt, err := r.readBit()
		if err != nil {
			return err
		}
		if !alt {
			if _, err := r.readOID(); err != nil {
				return err
			}
		} else {
			if _, err := r.readBit(); err != nil {
				return err
			}
			for _, ub := range []uint64{255, 255, 65535} {
				if _, err := r.readConstrainedInt(0, ub); err != nil {
					return err
				}
			}
		}
	}
	_, err = r.readOpenType() // data OCTET STRING
	return err
}

func readEndpointType(r *perReader) (EndpointInfo, error) {
	var ep EndpointInfo
	ext, err := r.readBit()
	if err != nil {
		return ep, err
	}
	bm, err := r.readBitmap(6)
	if err != nil {
		return ep, err
	}
	if bm[0] {
		if err := skipNonStandardParameter(r); err != nil {
			return ep, err
		}
	}
	if bm[1] {
		ep.ProductID, ep.VersionID, err = readVendorID(r)
		if err != nil {
			return ep, err
		}
	}
	if bm[2] { // GatekeeperInfo
		ep.IsGatekeeper = true
		gext, err := r.readBit()
		if err != nil {
			return ep, err
		}
		gopt, err := r.readBit()
		if err != nil {
			return ep, err
		}
		if gopt {
			if err := skipNonStandardParameter(r); err != nil {
				return ep, err
			}
		}
		if gext {
			if _, err := r.readExtAdditions(); err != nil {
				return ep, err
			}
		}
	}
	if bm[3] { // GatewayInfo (best-effort skip)
		ep.IsGateway = true
		gext, err := r.readBit()
		if err != nil {
			return ep, err
		}
		gbm, err := r.readBitmap(2)
		if err != nil {
			return ep, err
		}
		if gbm[0] {
			return ep, errors.New(core.Tr("暂不支持含 SupportedProtocols 的 GatewayInfo", "GatewayInfo with SupportedProtocols not supported"))
		}
		if gbm[1] {
			if err := skipNonStandardParameter(r); err != nil {
				return ep, err
			}
		}
		if gext {
			if _, err := r.readExtAdditions(); err != nil {
				return ep, err
			}
		}
	}
	if bm[4] { // McuInfo
		ep.IsMCU = true
		mext, err := r.readBit()
		if err != nil {
			return ep, err
		}
		mopt, err := r.readBit()
		if err != nil {
			return ep, err
		}
		if mopt {
			if err := skipNonStandardParameter(r); err != nil {
				return ep, err
			}
		}
		if mext {
			if _, err := r.readExtAdditions(); err != nil {
				return ep, err
			}
		}
	}
	if bm[5] { // TerminalInfo
		ep.IsTerminal = true
		text, err := r.readBit()
		if err != nil {
			return ep, err
		}
		topt, err := r.readBit()
		if err != nil {
			return ep, err
		}
		if topt {
			if err := skipNonStandardParameter(r); err != nil {
				return ep, err
			}
		}
		if text {
			if _, err := r.readExtAdditions(); err != nil {
				return ep, err
			}
		}
	}
	mc, err := r.readBit()
	if err != nil {
		return ep, err
	}
	if mc {
		ep.IsMCU = true
	}
	if _, err := r.readBit(); err != nil { // undefinedNode
		return ep, err
	}
	if ext {
		if _, err := r.readExtAdditions(); err != nil {
			return ep, err
		}
	}
	return ep, nil
}

func encodeCallIdentifier(guid [16]byte) []byte {
	sw := newPERWriter()
	sw.writeBit(false) // CallIdentifier ext
	_ = sw.writeFixedOctetString(guid[:], 16)
	return sw.bytes()
}

func decodeCallIdentifier(ot []byte) ([16]byte, error) {
	var g [16]byte
	sr := newPERReader(ot)
	if _, err := sr.readBit(); err != nil {
		return g, err
	}
	bs, err := sr.readFixedOctetString(16)
	if err != nil {
		return g, err
	}
	copy(g[:], bs)
	return g, nil
}

func writeCallType(w *perWriter, ct int) {
	w.writeBit(false) // ext
	w.writeBits(uint64(ct&3), 2)
}

func readCallType(r *perReader) (int, error) {
	ext, err := r.readBit()
	if err != nil {
		return 0, err
	}
	if ext {
		if _, err := r.readNormallySmall(); err != nil {
			return 0, err
		}
		_, err := r.readOpenType()
		return 0, err
	}
	v, err := r.readBits(2)
	return int(v), err
}

func writeCallModel(w *perWriter, cm int) {
	w.writeBit(false)
	w.writeBit(cm != 0)
}

func readCallModel(r *perReader) (int, error) {
	ext, err := r.readBit()
	if err != nil {
		return 0, err
	}
	if ext {
		if _, err := r.readNormallySmall(); err != nil {
			return 0, err
		}
		_, err := r.readOpenType()
		return 0, err
	}
	b, err := r.readBit()
	if b {
		return 1, err
	}
	return 0, err
}

func writeBoolOpenType(v bool) []byte {
	sw := newPERWriter()
	sw.writeBit(v)
	return sw.bytes()
}

// ---- H323-UserInformation Encode / Decode ----

// EncodeH323UserInformation encodes H323-UserInformation per H323-MESSAGES.asn Aligned PER.
func EncodeH323UserInformation(u *H323UserInformation) ([]byte, error) {
	if u == nil {
		return nil, errors.New(core.Tr("H323-UserInformation 为空", "H323-UserInformation is nil"))
	}
	if u.ProtocolID == "" {
		u.ProtocolID = H225ProtocolOID
	}
	w := newPERWriter()
	// H323-UserInformation ::= SEQUENCE { h323-uu-pdu, user-data OPTIONAL, ... }
	w.writeBit(false) // ext
	w.writeBit(false) // user-data absent

	// H323-UU-PDU ::= SEQUENCE { h323-message-body, nonStandardData OPT, ..., h4501(0), h245Tunnelling(1), ... }
	w.writeBit(true)  // ext present (for h245Tunnelling)
	w.writeBit(false) // nonStandardData absent

	switch u.BodyKind {
	case H225BodySetup:
		w.writeBit(false)
		w.writeBits(0, 3)
		if err := writeSetupUUIE(w, u); err != nil {
			return nil, err
		}
	case H225BodyCallProceeding:
		w.writeBit(false)
		w.writeBits(1, 3)
		if err := writeCallProceedingUUIE(w, u); err != nil {
			return nil, err
		}
	case H225BodyConnect:
		w.writeBit(false)
		w.writeBits(2, 3)
		if err := writeConnectUUIE(w, u); err != nil {
			return nil, err
		}
	case H225BodyAlerting:
		w.writeBit(false)
		w.writeBits(3, 3)
		if err := writeAlertingUUIE(w, u); err != nil {
			return nil, err
		}
	case H225BodyInformation:
		w.writeBit(false)
		w.writeBits(4, 3)
		if err := writeInformationUUIE(w, u); err != nil {
			return nil, err
		}
	case H225BodyReleaseComplete:
		w.writeBit(false)
		w.writeBits(5, 3)
		if err := writeReleaseCompleteUUIE(w, u); err != nil {
			return nil, err
		}
	case H225BodyFacility:
		w.writeBit(false)
		w.writeBits(6, 3)
		if err := writeFacilityUUIE(w, u); err != nil {
			return nil, err
		}
	case H225BodyEmpty:
		w.writeBit(true)
		if err := w.writeNormallySmall(1); err != nil {
			return nil, err
		}
		if err := w.writeOpenType([]byte{0x00}); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf(core.Tr("未知 H.225 消息体类型: %s", "Unknown H.225 body kind: %s"), u.BodyKind)
	}

	// H323-UU-PDU extensions: [0]=h4501 (nil), [1]=h245Tunnelling (bool)
	if err := w.writeExtAdditions([][]byte{nil, writeBoolOpenType(u.H245Tunnelling)}); err != nil {
		return nil, err
	}
	return w.bytes(), nil
}

func writeSetupUUIE(w *perWriter, u *H323UserInformation) error {
	// Setup-UUIE root has 7 optionals:
	// 0=h245Address, 1=sourceAddress, 2=destinationAddress, 3=destCallSignalAddress,
	// 4=destExtraCallInfo, 5=destExtraCRV, 6=callServices
	w.writeBit(u.HasCallID) // ext
	w.writeBit(u.H245Address != nil)
	w.writeBit(len(u.SourceAliases) > 0)
	w.writeBit(len(u.DestAliases) > 0)
	w.writeBit(false) // destCallSignalAddress
	w.writeBit(false) // destExtraCallInfo
	w.writeBit(false) // destExtraCRV
	w.writeBit(false) // callServices

	if err := w.writeOID(u.ProtocolID); err != nil {
		return err
	}
	if u.H245Address != nil {
		if err := writeH225TransportAddress(w, *u.H245Address); err != nil {
			return err
		}
	}
	if len(u.SourceAliases) > 0 {
		if err := writeAliasSeq(w, u.SourceAliases); err != nil {
			return err
		}
	}
	if err := writeEndpointType(w, u.SourceInfo); err != nil {
		return err
	}
	if len(u.DestAliases) > 0 {
		if err := writeAliasSeq(w, u.DestAliases); err != nil {
			return err
		}
	}
	w.writeBit(u.ActiveMC)
	if err := w.writeFixedOctetString(u.ConferenceID[:], 16); err != nil {
		return err
	}
	// conferenceGoal CHOICE ext (3 root): 0=create, 1=join, 2=invite
	w.writeBit(false)
	w.writeBits(uint64(u.ConferenceGoal&3), 2)
	writeCallType(w, u.CallType)

	if u.HasCallID {
		// Setup-UUIE ext: 0=sourceCallSignalAddress, 1=remoteExtensionAddress, 2=callIdentifier
		return w.writeExtAdditions([][]byte{nil, nil, encodeCallIdentifier(u.CallIdentifier)})
	}
	return nil
}

func writeCallProceedingUUIE(w *perWriter, u *H323UserInformation) error {
	// Root 1 optional: h245Address
	w.writeBit(u.HasCallID)
	w.writeBit(u.H245Address != nil)
	if err := w.writeOID(u.ProtocolID); err != nil {
		return err
	}
	if err := writeEndpointType(w, u.DestInfo); err != nil {
		return err
	}
	if u.H245Address != nil {
		if err := writeH225TransportAddress(w, *u.H245Address); err != nil {
			return err
		}
	}
	if u.HasCallID {
		return w.writeExtAdditions([][]byte{encodeCallIdentifier(u.CallIdentifier)})
	}
	return nil
}

func writeAlertingUUIE(w *perWriter, u *H323UserInformation) error {
	return writeCallProceedingUUIE(w, u)
}

func writeConnectUUIE(w *perWriter, u *H323UserInformation) error {
	// Connect-UUIE root 1 optional: h245Address
	w.writeBit(u.HasCallID)
	w.writeBit(u.H245Address != nil)
	if err := w.writeOID(u.ProtocolID); err != nil {
		return err
	}
	if u.H245Address != nil {
		if err := writeH225TransportAddress(w, *u.H245Address); err != nil {
			return err
		}
	}
	if err := writeEndpointType(w, u.DestInfo); err != nil {
		return err
	}
	if err := w.writeFixedOctetString(u.ConferenceID[:], 16); err != nil {
		return err
	}
	if u.HasCallID {
		return w.writeExtAdditions([][]byte{encodeCallIdentifier(u.CallIdentifier)})
	}
	return nil
}

func writeInformationUUIE(w *perWriter, u *H323UserInformation) error {
	w.writeBit(u.HasCallID)
	if err := w.writeOID(u.ProtocolID); err != nil {
		return err
	}
	if u.HasCallID {
		return w.writeExtAdditions([][]byte{encodeCallIdentifier(u.CallIdentifier)})
	}
	return nil
}

func writeReleaseCompleteUUIE(w *perWriter, u *H323UserInformation) error {
	w.writeBit(u.HasCallID)
	w.writeBit(u.HasReleaseReason)
	if err := w.writeOID(u.ProtocolID); err != nil {
		return err
	}
	if u.HasReleaseReason {
		// ReleaseCompleteReason CHOICE ext (12 root -> 4 bits)
		w.writeBit(false)
		w.writeBits(uint64(u.ReleaseReason&0x0F), 4)
	}
	if u.HasCallID {
		return w.writeExtAdditions([][]byte{encodeCallIdentifier(u.CallIdentifier)})
	}
	return nil
}

func writeFacilityUUIE(w *perWriter, u *H323UserInformation) error {
	// Root 3 optionals: alternativeAddress, alternativeAliasAddress, conferenceID
	hasExt := u.HasCallID || u.H245Address != nil
	w.writeBit(hasExt)
	w.writeBit(false)
	w.writeBit(false)
	w.writeBit(false)
	if err := w.writeOID(u.ProtocolID); err != nil {
		return err
	}
	if u.FacilityStartH245 {
		w.writeBit(true) // ext
		if err := w.writeNormallySmall(FacilityExtStartH245); err != nil {
			return err
		}
		if err := w.writeOpenType([]byte{0x00}); err != nil {
			return err
		}
	} else {
		w.writeBit(false)
		w.writeBits(uint64(u.FacilityReason&3), 2)
	}
	if hasExt {
		exts := make([][]byte, 7)
		if u.HasCallID {
			exts[0] = encodeCallIdentifier(u.CallIdentifier)
		}
		if u.H245Address != nil {
			sw := newPERWriter()
			if err := writeH225TransportAddress(sw, *u.H245Address); err != nil {
				return err
			}
			exts[6] = sw.bytes()
		}
		return w.writeExtAdditions(exts)
	}
	return nil
}

// DecodeH323UserInformation decodes an Aligned PER H323-UserInformation byte slice.
func DecodeH323UserInformation(data []byte) (*H323UserInformation, error) {
	r := newPERReader(data)
	rootExt, err := r.readBit()
	if err != nil {
		return nil, err
	}
	hasUserData, err := r.readBit()
	if err != nil {
		return nil, err
	}

	// H323-UU-PDU
	pduExt, err := r.readBit()
	if err != nil {
		return nil, err
	}
	hasNSD, err := r.readBit()
	if err != nil {
		return nil, err
	}
	bodyExt, err := r.readBit()
	if err != nil {
		return nil, err
	}

	u := &H323UserInformation{}
	if bodyExt {
		extIdx, err := r.readNormallySmall()
		if err != nil {
			return nil, err
		}
		ot, err := r.readOpenType()
		if err != nil {
			return nil, err
		}
		switch extIdx {
		case 0:
			u.BodyKind = H225BodyProgress
			_ = decodeCommonUUIE(ot, u)
		case 1:
			u.BodyKind = H225BodyEmpty
		case 2:
			u.BodyKind = H225BodyStatus
			_ = decodeCommonUUIE(ot, u)
		default:
			u.BodyKind = fmt.Sprintf("ext-%d", extIdx)
		}
	} else {
		idx, err := r.readBits(3)
		if err != nil {
			return nil, err
		}
		switch idx {
		case 0:
			u.BodyKind = H225BodySetup
			if err := readSetupUUIE(r, u); err != nil {
				return nil, err
			}
		case 1:
			u.BodyKind = H225BodyCallProceeding
			if err := readCallProceedingUUIE(r, u); err != nil {
				return nil, err
			}
		case 2:
			u.BodyKind = H225BodyConnect
			if err := readConnectUUIE(r, u); err != nil {
				return nil, err
			}
		case 3:
			u.BodyKind = H225BodyAlerting
			if err := readCallProceedingUUIE(r, u); err != nil {
				return nil, err
			}
		case 4:
			u.BodyKind = H225BodyInformation
			if err := readInformationUUIE(r, u); err != nil {
				return nil, err
			}
		case 5:
			u.BodyKind = H225BodyReleaseComplete
			if err := readReleaseCompleteUUIE(r, u); err != nil {
				return nil, err
			}
		case 6:
			u.BodyKind = H225BodyFacility
			if err := readFacilityUUIE(r, u); err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf(core.Tr("非法 H.225 消息体索引: %d", "Invalid H.225 body index: %d"), idx)
		}
	}

	if hasNSD {
		if err := skipNonStandardParameter(r); err != nil {
			return nil, err
		}
	}
	if pduExt {
		exts, err := r.readExtAdditions()
		if err != nil {
			return nil, err
		}
		if len(exts) > 1 && len(exts[1]) > 0 {
			sr := newPERReader(exts[1])
			u.H245Tunnelling, _ = sr.readBit()
		}
	}
	if hasUserData {
		if _, err := r.readBit(); err == nil {
			_, _ = r.readConstrainedInt(0, 255)
			_, _ = r.readConstrainedOctetString(1, 131)
		}
	}
	_ = rootExt
	return u, nil
}

func decodeCommonUUIE(ot []byte, u *H323UserInformation) error {
	sr := newPERReader(ot)
	oid, err := sr.readOID()
	if err == nil {
		u.ProtocolID = oid
	}
	return err
}

func readSetupUUIE(r *perReader, u *H323UserInformation) error {
	ext, err := r.readBit()
	if err != nil {
		return err
	}
	bm, err := r.readBitmap(7)
	if err != nil {
		return err
	}
	u.ProtocolID, err = r.readOID()
	if err != nil {
		return err
	}
	if bm[0] {
		a, err := readH225TransportAddress(r)
		if err != nil {
			return err
		}
		u.H245Address = &a
	}
	if bm[1] {
		u.SourceAliases, err = readAliasSeq(r)
		if err != nil {
			return err
		}
	}
	u.SourceInfo, err = readEndpointType(r)
	if err != nil {
		return err
	}
	if bm[2] {
		u.DestAliases, err = readAliasSeq(r)
		if err != nil {
			return err
		}
	}
	if bm[3] {
		if _, err := readH225TransportAddress(r); err != nil {
			return err
		}
	}
	if bm[4] {
		if _, err := readAliasSeq(r); err != nil {
			return err
		}
	}
	if bm[5] {
		n, err := r.readLength()
		if err != nil {
			return err
		}
		for i := 0; i < n; i++ {
			if _, err := r.readConstrainedInt(0, 65535); err != nil {
				return err
			}
		}
	}
	u.ActiveMC, err = r.readBit()
	if err != nil {
		return err
	}
	cid, err := r.readFixedOctetString(16)
	if err != nil {
		return err
	}
	copy(u.ConferenceID[:], cid)
	goalExt, err := r.readBit()
	if err != nil {
		return err
	}
	if goalExt {
		_, _ = r.readNormallySmall()
		_, _ = r.readOpenType()
	} else {
		g, err := r.readBits(2)
		if err != nil {
			return err
		}
		u.ConferenceGoal = int(g)
	}
	if bm[6] { // QseriesOptions: ext + 7 bools + Q954Details (ext + 2 bools)
		qext, err := r.readBit()
		if err != nil {
			return err
		}
		if _, err := r.readBitmap(7); err != nil {
			return err
		}
		dext, err := r.readBit()
		if err != nil {
			return err
		}
		if _, err := r.readBitmap(2); err != nil {
			return err
		}
		if dext {
			_, _ = r.readExtAdditions()
		}
		if qext {
			_, _ = r.readExtAdditions()
		}
	}
	u.CallType, err = readCallType(r)
	if err != nil {
		return err
	}
	if ext {
		exts, err := r.readExtAdditions()
		if err != nil {
			return err
		}
		if len(exts) > 2 && len(exts[2]) > 0 {
			if g, err := decodeCallIdentifier(exts[2]); err == nil {
				u.CallIdentifier = g
				u.HasCallID = true
			}
		}
	}
	return nil
}

func readCallProceedingUUIE(r *perReader, u *H323UserInformation) error {
	ext, err := r.readBit()
	if err != nil {
		return err
	}
	hasH245, err := r.readBit()
	if err != nil {
		return err
	}
	u.ProtocolID, err = r.readOID()
	if err != nil {
		return err
	}
	u.DestInfo, err = readEndpointType(r)
	if err != nil {
		return err
	}
	if hasH245 {
		a, err := readH225TransportAddress(r)
		if err != nil {
			return err
		}
		u.H245Address = &a
	}
	if ext {
		exts, err := r.readExtAdditions()
		if err != nil {
			return err
		}
		if len(exts) > 0 && len(exts[0]) > 0 {
			if g, err := decodeCallIdentifier(exts[0]); err == nil {
				u.CallIdentifier = g
				u.HasCallID = true
			}
		}
	}
	return nil
}

func readConnectUUIE(r *perReader, u *H323UserInformation) error {
	ext, err := r.readBit()
	if err != nil {
		return err
	}
	hasH245, err := r.readBit()
	if err != nil {
		return err
	}
	u.ProtocolID, err = r.readOID()
	if err != nil {
		return err
	}
	if hasH245 {
		a, err := readH225TransportAddress(r)
		if err != nil {
			return err
		}
		u.H245Address = &a
	}
	u.DestInfo, err = readEndpointType(r)
	if err != nil {
		return err
	}
	cid, err := r.readFixedOctetString(16)
	if err != nil {
		return err
	}
	copy(u.ConferenceID[:], cid)
	if ext {
		exts, err := r.readExtAdditions()
		if err != nil {
			return err
		}
		if len(exts) > 0 && len(exts[0]) > 0 {
			if g, err := decodeCallIdentifier(exts[0]); err == nil {
				u.CallIdentifier = g
				u.HasCallID = true
			}
		}
	}
	return nil
}

func readInformationUUIE(r *perReader, u *H323UserInformation) error {
	ext, err := r.readBit()
	if err != nil {
		return err
	}
	u.ProtocolID, err = r.readOID()
	if err != nil {
		return err
	}
	if ext {
		exts, err := r.readExtAdditions()
		if err != nil {
			return err
		}
		if len(exts) > 0 && len(exts[0]) > 0 {
			if g, err := decodeCallIdentifier(exts[0]); err == nil {
				u.CallIdentifier = g
				u.HasCallID = true
			}
		}
	}
	return nil
}

func readReleaseCompleteUUIE(r *perReader, u *H323UserInformation) error {
	ext, err := r.readBit()
	if err != nil {
		return err
	}
	hasReason, err := r.readBit()
	if err != nil {
		return err
	}
	u.ProtocolID, err = r.readOID()
	if err != nil {
		return err
	}
	if hasReason {
		u.HasReleaseReason = true
		rext, err := r.readBit()
		if err != nil {
			return err
		}
		if rext {
			_, _ = r.readNormallySmall()
			_, _ = r.readOpenType()
			u.ReleaseReason = RCReasonUndefinedReason
		} else {
			v, err := r.readBits(4)
			if err != nil {
				return err
			}
			u.ReleaseReason = int(v)
		}
	}
	if ext {
		exts, err := r.readExtAdditions()
		if err != nil {
			return err
		}
		if len(exts) > 0 && len(exts[0]) > 0 {
			if g, err := decodeCallIdentifier(exts[0]); err == nil {
				u.CallIdentifier = g
				u.HasCallID = true
			}
		}
	}
	return nil
}

func readFacilityUUIE(r *perReader, u *H323UserInformation) error {
	ext, err := r.readBit()
	if err != nil {
		return err
	}
	bm, err := r.readBitmap(3)
	if err != nil {
		return err
	}
	u.ProtocolID, err = r.readOID()
	if err != nil {
		return err
	}
	if bm[0] {
		a, err := readH225TransportAddress(r)
		if err != nil {
			return err
		}
		u.H245Address = &a
	}
	if bm[1] {
		if _, err := readAliasSeq(r); err != nil {
			return err
		}
	}
	if bm[2] {
		cid, err := r.readFixedOctetString(16)
		if err != nil {
			return err
		}
		copy(u.ConferenceID[:], cid)
	}
	fext, err := r.readBit()
	if err != nil {
		return err
	}
	if fext {
		fidx, err := r.readNormallySmall()
		if err != nil {
			return err
		}
		_, _ = r.readOpenType()
		if fidx == FacilityExtStartH245 {
			u.FacilityStartH245 = true
		}
	} else {
		f, err := r.readBits(2)
		if err != nil {
			return err
		}
		u.FacilityReason = int(f)
	}
	if ext {
		exts, err := r.readExtAdditions()
		if err != nil {
			return err
		}
		if len(exts) > 0 && len(exts[0]) > 0 {
			if g, err := decodeCallIdentifier(exts[0]); err == nil {
				u.CallIdentifier = g
				u.HasCallID = true
			}
		}
		if len(exts) > 6 && len(exts[6]) > 0 {
			sr := newPERReader(exts[6])
			if a, err := readH225TransportAddress(sr); err == nil {
				u.H245Address = &a
			}
		}
	}
	return nil
}

// ---- H.225.0 RAS (UDP 1719) ----

// RASMessage represents the core H.225.0 RAS messages (GRQ/GCF/GRJ, RRQ/RCF/RRJ,
// URQ/UCF/URJ, ARQ/ACF/ARJ, DRQ/DCF/DRJ).
type RASMessage struct {
	Kind                  string
	RawIndex              int
	RequestSeqNum         uint16 // 1..65535
	ProtocolID            string
	GatekeeperID          string
	EndpointID            string
	RASAddress            *TransportAddrIPv4
	RASAddresses          []TransportAddrIPv4
	CallSignalAddresses   []TransportAddrIPv4
	DestCallSignalAddress *TransportAddrIPv4
	Aliases               []AliasAddr
	SrcAliases            []AliasAddr
	DestAliases           []AliasAddr
	EndpointInfo          EndpointInfo
	DiscoveryComplete     bool
	TimeToLive            uint32
	KeepAlive             bool
	BandWidth             uint32 // in 100s of bits/s (640 = 64 kbps, 1280 = 128 kbps)
	CallType              int
	CallModel             int
	CallRefValue          uint16
	ConferenceID          [16]byte
	CallIdentifier        [16]byte
	HasCallID             bool
	ActiveMC              bool
	AnswerCall            bool
	DisengageReason       int
	RejectReason          int
}

// EncodeRAS encodes m as an Aligned PER RasMessage datagram.
func EncodeRAS(m *RASMessage) ([]byte, error) {
	if m == nil {
		return nil, errors.New(core.Tr("RAS 消息为空", "RAS message is nil"))
	}
	if m.RequestSeqNum == 0 {
		m.RequestSeqNum = 1
	}
	if m.ProtocolID == "" {
		m.ProtocolID = H225ProtocolOID
	}
	w := newPERWriter()
	w.writeBit(false) // RasMessage CHOICE ext=0

	switch m.Kind {
	case RASGRQ:
		w.writeBits(RASIdxGRQ, 5)
		w.writeBit(false) // ext
		w.writeBit(false) // nonStandardData
		w.writeBit(m.GatekeeperID != "")
		w.writeBit(false) // callServices
		w.writeBit(len(m.Aliases) > 0)
		_ = w.writeConstrainedInt(uint64(m.RequestSeqNum), 1, 65535)
		if err := w.writeOID(m.ProtocolID); err != nil {
			return nil, err
		}
		ras := TransportAddrIPv4{IP: net.IPv4(127, 0, 0, 1).To4(), Port: 0}
		if m.RASAddress != nil {
			ras = *m.RASAddress
		}
		if err := writeH225TransportAddress(w, ras); err != nil {
			return nil, err
		}
		if err := writeEndpointType(w, m.EndpointInfo); err != nil {
			return nil, err
		}
		if m.GatekeeperID != "" {
			if err := w.writeBMPString(m.GatekeeperID, 1, 128); err != nil {
				return nil, err
			}
		}
		if len(m.Aliases) > 0 {
			if err := writeAliasSeq(w, m.Aliases); err != nil {
				return nil, err
			}
		}

	case RASGCF:
		w.writeBits(RASIdxGCF, 5)
		w.writeBit(false)
		w.writeBit(false)
		w.writeBit(m.GatekeeperID != "")
		_ = w.writeConstrainedInt(uint64(m.RequestSeqNum), 1, 65535)
		if err := w.writeOID(m.ProtocolID); err != nil {
			return nil, err
		}
		if m.GatekeeperID != "" {
			if err := w.writeBMPString(m.GatekeeperID, 1, 128); err != nil {
				return nil, err
			}
		}
		ras := TransportAddrIPv4{IP: net.IPv4(127, 0, 0, 1).To4(), Port: DefaultRASPort}
		if m.RASAddress != nil {
			ras = *m.RASAddress
		}
		if err := writeH225TransportAddress(w, ras); err != nil {
			return nil, err
		}

	case RASGRJ:
		w.writeBits(RASIdxGRJ, 5)
		w.writeBit(false)
		w.writeBit(false)
		w.writeBit(m.GatekeeperID != "")
		_ = w.writeConstrainedInt(uint64(m.RequestSeqNum), 1, 65535)
		if err := w.writeOID(m.ProtocolID); err != nil {
			return nil, err
		}
		if m.GatekeeperID != "" {
			if err := w.writeBMPString(m.GatekeeperID, 1, 128); err != nil {
				return nil, err
			}
		}
		w.writeBit(false)
		w.writeBits(uint64(m.RejectReason&3), 2)

	case RASRRQ:
		w.writeBits(RASIdxRRQ, 5)
		hasExt := m.TimeToLive > 0 || m.KeepAlive || m.EndpointID != ""
		w.writeBit(hasExt)
		w.writeBit(false) // nonStandardData
		w.writeBit(len(m.Aliases) > 0)
		w.writeBit(m.GatekeeperID != "")
		_ = w.writeConstrainedInt(uint64(m.RequestSeqNum), 1, 65535)
		if err := w.writeOID(m.ProtocolID); err != nil {
			return nil, err
		}
		w.writeBit(m.DiscoveryComplete)
		if err := writeTransportSeq(w, m.CallSignalAddresses); err != nil {
			return nil, err
		}
		if err := writeTransportSeq(w, m.RASAddresses); err != nil {
			return nil, err
		}
		if err := writeEndpointType(w, m.EndpointInfo); err != nil {
			return nil, err
		}
		if len(m.Aliases) > 0 {
			if err := writeAliasSeq(w, m.Aliases); err != nil {
				return nil, err
			}
		}
		if m.GatekeeperID != "" {
			if err := w.writeBMPString(m.GatekeeperID, 1, 128); err != nil {
				return nil, err
			}
		}
		if err := writeVendorID(w, m.EndpointInfo.ProductID, m.EndpointInfo.VersionID); err != nil {
			return nil, err
		}
		if hasExt {
			exts := make([][]byte, 7)
			if m.TimeToLive > 0 {
				sw := newPERWriter()
				_ = sw.writeConstrainedInt(uint64(m.TimeToLive), 1, 4294967295)
				exts[1] = sw.bytes()
			}
			if m.KeepAlive {
				exts[5] = writeBoolOpenType(true)
			}
			if m.EndpointID != "" {
				sw := newPERWriter()
				if err := sw.writeBMPString(m.EndpointID, 1, 128); err != nil {
					return nil, err
				}
				exts[6] = sw.bytes()
			}
			if err := w.writeExtAdditions(exts); err != nil {
				return nil, err
			}
		}

	case RASRCF:
		w.writeBits(RASIdxRCF, 5)
		hasExt := m.TimeToLive > 0
		w.writeBit(hasExt)
		w.writeBit(false) // nonStandardData
		w.writeBit(len(m.Aliases) > 0)
		w.writeBit(m.GatekeeperID != "")
		_ = w.writeConstrainedInt(uint64(m.RequestSeqNum), 1, 65535)
		if err := w.writeOID(m.ProtocolID); err != nil {
			return nil, err
		}
		if err := writeTransportSeq(w, m.CallSignalAddresses); err != nil {
			return nil, err
		}
		if len(m.Aliases) > 0 {
			if err := writeAliasSeq(w, m.Aliases); err != nil {
				return nil, err
			}
		}
		if m.GatekeeperID != "" {
			if err := w.writeBMPString(m.GatekeeperID, 1, 128); err != nil {
				return nil, err
			}
		}
		epID := m.EndpointID
		if epID == "" {
			epID = "EP-1"
		}
		if err := w.writeBMPString(epID, 1, 128); err != nil {
			return nil, err
		}
		if hasExt {
			sw := newPERWriter()
			_ = sw.writeConstrainedInt(uint64(m.TimeToLive), 1, 4294967295)
			if err := w.writeExtAdditions([][]byte{nil, sw.bytes()}); err != nil {
				return nil, err
			}
		}

	case RASRRJ:
		w.writeBits(RASIdxRRJ, 5)
		w.writeBit(false)
		w.writeBit(false)
		w.writeBit(m.GatekeeperID != "")
		_ = w.writeConstrainedInt(uint64(m.RequestSeqNum), 1, 65535)
		if err := w.writeOID(m.ProtocolID); err != nil {
			return nil, err
		}
		w.writeBit(false)
		w.writeBits(uint64(m.RejectReason&7), 3)
		if m.RejectReason == 4 { // duplicateAlias
			if err := writeAliasSeq(w, m.Aliases); err != nil {
				return nil, err
			}
		}
		if m.GatekeeperID != "" {
			if err := w.writeBMPString(m.GatekeeperID, 1, 128); err != nil {
				return nil, err
			}
		}

	case RASURQ:
		w.writeBits(RASIdxURQ, 5)
		w.writeBit(false)
		w.writeBit(len(m.Aliases) > 0)
		w.writeBit(false) // nonStandardData
		w.writeBit(m.EndpointID != "")
		_ = w.writeConstrainedInt(uint64(m.RequestSeqNum), 1, 65535)
		if err := writeTransportSeq(w, m.CallSignalAddresses); err != nil {
			return nil, err
		}
		if len(m.Aliases) > 0 {
			if err := writeAliasSeq(w, m.Aliases); err != nil {
				return nil, err
			}
		}
		if m.EndpointID != "" {
			if err := w.writeBMPString(m.EndpointID, 1, 128); err != nil {
				return nil, err
			}
		}

	case RASUCF:
		w.writeBits(RASIdxUCF, 5)
		w.writeBit(false)
		w.writeBit(false)
		_ = w.writeConstrainedInt(uint64(m.RequestSeqNum), 1, 65535)

	case RASURJ:
		w.writeBits(RASIdxURJ, 5)
		w.writeBit(false)
		w.writeBit(false)
		_ = w.writeConstrainedInt(uint64(m.RequestSeqNum), 1, 65535)
		w.writeBit(false)
		w.writeBits(uint64(m.RejectReason&3), 2)

	case RASARQ:
		w.writeBits(RASIdxARQ, 5)
		w.writeBit(m.HasCallID)
		// 7 optionals: callModel(0), destinationInfo(1), destCallSignalAddress(2),
		// destExtraCallInfo(3), srcCallSignalAddress(4), nonStandardData(5), callServices(6)
		w.writeBit(true) // callModel
		w.writeBit(len(m.DestAliases) > 0)
		w.writeBit(m.DestCallSignalAddress != nil)
		w.writeBit(false) // destExtraCallInfo
		w.writeBit(false) // srcCallSignalAddress
		w.writeBit(false) // nonStandardData
		w.writeBit(false) // callServices
		_ = w.writeConstrainedInt(uint64(m.RequestSeqNum), 1, 65535)
		writeCallType(w, m.CallType)
		writeCallModel(w, m.CallModel)
		epID := m.EndpointID
		if epID == "" {
			epID = "EP-1"
		}
		if err := w.writeBMPString(epID, 1, 128); err != nil {
			return nil, err
		}
		if len(m.DestAliases) > 0 {
			if err := writeAliasSeq(w, m.DestAliases); err != nil {
				return nil, err
			}
		}
		if m.DestCallSignalAddress != nil {
			if err := writeH225TransportAddress(w, *m.DestCallSignalAddress); err != nil {
				return nil, err
			}
		}
		if err := writeAliasSeq(w, m.SrcAliases); err != nil {
			return nil, err
		}
		bw := m.BandWidth
		if bw == 0 {
			bw = 1280
		}
		_ = w.writeConstrainedInt(uint64(bw), 0, 4294967295)
		_ = w.writeConstrainedInt(uint64(m.CallRefValue), 0, 65535)
		if err := w.writeFixedOctetString(m.ConferenceID[:], 16); err != nil {
			return nil, err
		}
		w.writeBit(m.ActiveMC)
		w.writeBit(m.AnswerCall)
		if m.HasCallID {
			if err := w.writeExtAdditions([][]byte{writeBoolOpenType(true), encodeCallIdentifier(m.CallIdentifier)}); err != nil {
				return nil, err
			}
		}

	case RASACF:
		w.writeBits(RASIdxACF, 5)
		w.writeBit(false)
		w.writeBit(false) // irrFrequency
		w.writeBit(false) // nonStandardData
		_ = w.writeConstrainedInt(uint64(m.RequestSeqNum), 1, 65535)
		bw := m.BandWidth
		if bw == 0 {
			bw = 1280
		}
		_ = w.writeConstrainedInt(uint64(bw), 0, 4294967295)
		writeCallModel(w, m.CallModel)
		dst := TransportAddrIPv4{IP: net.IPv4(127, 0, 0, 1).To4(), Port: DefaultPort}
		if m.DestCallSignalAddress != nil {
			dst = *m.DestCallSignalAddress
		}
		if err := writeH225TransportAddress(w, dst); err != nil {
			return nil, err
		}

	case RASARJ:
		w.writeBits(RASIdxARJ, 5)
		w.writeBit(false)
		w.writeBit(false)
		_ = w.writeConstrainedInt(uint64(m.RequestSeqNum), 1, 65535)
		w.writeBit(false)
		w.writeBits(uint64(m.RejectReason&7), 3)

	case RASDRQ:
		w.writeBits(RASIdxDRQ, 5)
		w.writeBit(m.HasCallID)
		w.writeBit(false) // nonStandardData
		_ = w.writeConstrainedInt(uint64(m.RequestSeqNum), 1, 65535)
		epID := m.EndpointID
		if epID == "" {
			epID = "EP-1"
		}
		if err := w.writeBMPString(epID, 1, 128); err != nil {
			return nil, err
		}
		if err := w.writeFixedOctetString(m.ConferenceID[:], 16); err != nil {
			return nil, err
		}
		_ = w.writeConstrainedInt(uint64(m.CallRefValue), 0, 65535)
		w.writeBit(false) // DisengageReason CHOICE ext
		w.writeBits(uint64(m.DisengageReason&3), 2)
		if m.HasCallID {
			if err := w.writeExtAdditions([][]byte{encodeCallIdentifier(m.CallIdentifier)}); err != nil {
				return nil, err
			}
		}

	case RASDCF:
		w.writeBits(RASIdxDCF, 5)
		w.writeBit(false)
		w.writeBit(false)
		_ = w.writeConstrainedInt(uint64(m.RequestSeqNum), 1, 65535)

	case RASDRJ:
		w.writeBits(RASIdxDRJ, 5)
		w.writeBit(false)
		w.writeBit(false)
		_ = w.writeConstrainedInt(uint64(m.RequestSeqNum), 1, 65535)
		w.writeBit(false)
		w.writeBit(m.RejectReason != 0)

	default:
		return nil, fmt.Errorf(core.Tr("未知 RAS 消息类型: %s", "Unknown RAS message kind: %s"), m.Kind)
	}
	return w.bytes(), nil
}

// DecodeRAS decodes an Aligned PER RasMessage UDP datagram.
func DecodeRAS(data []byte) (*RASMessage, error) {
	r := newPERReader(data)
	ext, err := r.readBit()
	if err != nil {
		return nil, err
	}
	if ext {
		idx, err := r.readNormallySmall()
		if err != nil {
			return nil, err
		}
		_, _ = r.readOpenType()
		return &RASMessage{Kind: fmt.Sprintf("RAS-EXT-%d", idx), RawIndex: int(idx) + 25}, nil
	}
	idx, err := r.readBits(5)
	if err != nil {
		return nil, err
	}
	m := &RASMessage{RawIndex: int(idx)}
	switch idx {
	case RASIdxGRQ:
		m.Kind = RASGRQ
		_, err := r.readBit()
		if err != nil {
			return nil, err
		}
		bm, err := r.readBitmap(4)
		if err != nil {
			return nil, err
		}
		seq, err := r.readConstrainedInt(1, 65535)
		if err != nil {
			return nil, err
		}
		m.RequestSeqNum = uint16(seq)
		m.ProtocolID, err = r.readOID()
		if err != nil {
			return nil, err
		}
		if bm[0] {
			if err := skipNonStandardParameter(r); err != nil {
				return nil, err
			}
		}
		ras, err := readH225TransportAddress(r)
		if err != nil {
			return nil, err
		}
		m.RASAddress = &ras
		m.EndpointInfo, err = readEndpointType(r)
		if err != nil {
			return nil, err
		}
		if bm[1] {
			m.GatekeeperID, err = r.readBMPString(1, 128)
			if err != nil {
				return nil, err
			}
		}
		if bm[2] {
			// QseriesOptions skip
			qext, _ := r.readBit()
			_, _ = r.readBitmap(7)
			dext, _ := r.readBit()
			_, _ = r.readBitmap(2)
			if dext {
				_, _ = r.readExtAdditions()
			}
			if qext {
				_, _ = r.readExtAdditions()
			}
		}
		if bm[3] {
			m.Aliases, err = readAliasSeq(r)
			if err != nil {
				return nil, err
			}
		}

	case RASIdxGCF:
		m.Kind = RASGCF
		_, err := r.readBit()
		if err != nil {
			return nil, err
		}
		bm, err := r.readBitmap(2)
		if err != nil {
			return nil, err
		}
		seq, err := r.readConstrainedInt(1, 65535)
		if err != nil {
			return nil, err
		}
		m.RequestSeqNum = uint16(seq)
		m.ProtocolID, err = r.readOID()
		if err != nil {
			return nil, err
		}
		if bm[0] {
			if err := skipNonStandardParameter(r); err != nil {
				return nil, err
			}
		}
		if bm[1] {
			m.GatekeeperID, err = r.readBMPString(1, 128)
			if err != nil {
				return nil, err
			}
		}
		ras, err := readH225TransportAddress(r)
		if err != nil {
			return nil, err
		}
		m.RASAddress = &ras

	case RASIdxGRJ:
		m.Kind = RASGRJ
		_, _ = r.readBit()
		bm, err := r.readBitmap(2)
		if err != nil {
			return nil, err
		}
		seq, err := r.readConstrainedInt(1, 65535)
		if err != nil {
			return nil, err
		}
		m.RequestSeqNum = uint16(seq)
		m.ProtocolID, err = r.readOID()
		if err != nil {
			return nil, err
		}
		if bm[0] {
			_ = skipNonStandardParameter(r)
		}
		if bm[1] {
			m.GatekeeperID, _ = r.readBMPString(1, 128)
		}
		rext, err := r.readBit()
		if err != nil {
			return nil, err
		}
		if !rext {
			v, _ := r.readBits(2)
			m.RejectReason = int(v)
		}

	case RASIdxRRQ:
		m.Kind = RASRRQ
		rext, err := r.readBit()
		if err != nil {
			return nil, err
		}
		bm, err := r.readBitmap(3)
		if err != nil {
			return nil, err
		}
		seq, err := r.readConstrainedInt(1, 65535)
		if err != nil {
			return nil, err
		}
		m.RequestSeqNum = uint16(seq)
		m.ProtocolID, err = r.readOID()
		if err != nil {
			return nil, err
		}
		if bm[0] {
			_ = skipNonStandardParameter(r)
		}
		m.DiscoveryComplete, err = r.readBit()
		if err != nil {
			return nil, err
		}
		m.CallSignalAddresses, err = readTransportSeq(r)
		if err != nil {
			return nil, err
		}
		m.RASAddresses, err = readTransportSeq(r)
		if err != nil {
			return nil, err
		}
		m.EndpointInfo, err = readEndpointType(r)
		if err != nil {
			return nil, err
		}
		if bm[1] {
			m.Aliases, err = readAliasSeq(r)
			if err != nil {
				return nil, err
			}
		}
		if bm[2] {
			m.GatekeeperID, err = r.readBMPString(1, 128)
			if err != nil {
				return nil, err
			}
		}
		prod, ver, err := readVendorID(r)
		if err == nil {
			if m.EndpointInfo.ProductID == "" {
				m.EndpointInfo.ProductID = prod
			}
			if m.EndpointInfo.VersionID == "" {
				m.EndpointInfo.VersionID = ver
			}
		}
		if rext {
			exts, err := r.readExtAdditions()
			if err == nil {
				if len(exts) > 1 && len(exts[1]) > 0 {
					sr := newPERReader(exts[1])
					if ttl, err := sr.readConstrainedInt(1, 4294967295); err == nil {
						m.TimeToLive = uint32(ttl)
					}
				}
				if len(exts) > 5 && len(exts[5]) > 0 {
					sr := newPERReader(exts[5])
					m.KeepAlive, _ = sr.readBit()
				}
				if len(exts) > 6 && len(exts[6]) > 0 {
					sr := newPERReader(exts[6])
					m.EndpointID, _ = sr.readBMPString(1, 128)
				}
			}
		}

	case RASIdxRCF:
		m.Kind = RASRCF
		rext, err := r.readBit()
		if err != nil {
			return nil, err
		}
		bm, err := r.readBitmap(3)
		if err != nil {
			return nil, err
		}
		seq, err := r.readConstrainedInt(1, 65535)
		if err != nil {
			return nil, err
		}
		m.RequestSeqNum = uint16(seq)
		m.ProtocolID, err = r.readOID()
		if err != nil {
			return nil, err
		}
		if bm[0] {
			_ = skipNonStandardParameter(r)
		}
		m.CallSignalAddresses, err = readTransportSeq(r)
		if err != nil {
			return nil, err
		}
		if bm[1] {
			m.Aliases, err = readAliasSeq(r)
			if err != nil {
				return nil, err
			}
		}
		if bm[2] {
			m.GatekeeperID, err = r.readBMPString(1, 128)
			if err != nil {
				return nil, err
			}
		}
		m.EndpointID, err = r.readBMPString(1, 128)
		if err != nil {
			return nil, err
		}
		if rext {
			exts, err := r.readExtAdditions()
			if err == nil && len(exts) > 1 && len(exts[1]) > 0 {
				sr := newPERReader(exts[1])
				if ttl, err := sr.readConstrainedInt(1, 4294967295); err == nil {
					m.TimeToLive = uint32(ttl)
				}
			}
		}

	case RASIdxRRJ:
		m.Kind = RASRRJ
		_, _ = r.readBit()
		bm, err := r.readBitmap(2)
		if err != nil {
			return nil, err
		}
		seq, err := r.readConstrainedInt(1, 65535)
		if err != nil {
			return nil, err
		}
		m.RequestSeqNum = uint16(seq)
		m.ProtocolID, err = r.readOID()
		if err != nil {
			return nil, err
		}
		if bm[0] {
			_ = skipNonStandardParameter(r)
		}
		rext, err := r.readBit()
		if err != nil {
			return nil, err
		}
		if !rext {
			v, _ := r.readBits(3)
			m.RejectReason = int(v)
			if v == 4 {
				m.Aliases, _ = readAliasSeq(r)
			}
		}
		if bm[1] {
			m.GatekeeperID, _ = r.readBMPString(1, 128)
		}

	case RASIdxURQ:
		m.Kind = RASURQ
		_, _ = r.readBit()
		bm, err := r.readBitmap(3)
		if err != nil {
			return nil, err
		}
		seq, err := r.readConstrainedInt(1, 65535)
		if err != nil {
			return nil, err
		}
		m.RequestSeqNum = uint16(seq)
		m.CallSignalAddresses, err = readTransportSeq(r)
		if err != nil {
			return nil, err
		}
		if bm[0] {
			m.Aliases, err = readAliasSeq(r)
			if err != nil {
				return nil, err
			}
		}
		if bm[1] {
			_ = skipNonStandardParameter(r)
		}
		if bm[2] {
			m.EndpointID, err = r.readBMPString(1, 128)
			if err != nil {
				return nil, err
			}
		}

	case RASIdxUCF:
		m.Kind = RASUCF
		_, _ = r.readBit()
		_, _ = r.readBit()
		seq, err := r.readConstrainedInt(1, 65535)
		if err != nil {
			return nil, err
		}
		m.RequestSeqNum = uint16(seq)

	case RASIdxURJ:
		m.Kind = RASURJ
		_, _ = r.readBit()
		_, _ = r.readBit()
		seq, err := r.readConstrainedInt(1, 65535)
		if err != nil {
			return nil, err
		}
		m.RequestSeqNum = uint16(seq)
		rext, err := r.readBit()
		if err == nil && !rext {
			v, _ := r.readBits(2)
			m.RejectReason = int(v)
		}

	case RASIdxARQ:
		m.Kind = RASARQ
		rext, err := r.readBit()
		if err != nil {
			return nil, err
		}
		bm, err := r.readBitmap(7)
		if err != nil {
			return nil, err
		}
		seq, err := r.readConstrainedInt(1, 65535)
		if err != nil {
			return nil, err
		}
		m.RequestSeqNum = uint16(seq)
		m.CallType, err = readCallType(r)
		if err != nil {
			return nil, err
		}
		if bm[0] {
			m.CallModel, err = readCallModel(r)
			if err != nil {
				return nil, err
			}
		}
		m.EndpointID, err = r.readBMPString(1, 128)
		if err != nil {
			return nil, err
		}
		if bm[1] {
			m.DestAliases, err = readAliasSeq(r)
			if err != nil {
				return nil, err
			}
		}
		if bm[2] {
			a, err := readH225TransportAddress(r)
			if err != nil {
				return nil, err
			}
			m.DestCallSignalAddress = &a
		}
		if bm[3] {
			if _, err := readAliasSeq(r); err != nil {
				return nil, err
			}
		}
		m.SrcAliases, err = readAliasSeq(r)
		if err != nil {
			return nil, err
		}
		if bm[4] {
			if _, err := readH225TransportAddress(r); err != nil {
				return nil, err
			}
		}
		if bm[5] {
			if err := skipNonStandardParameter(r); err != nil {
				return nil, err
			}
		}
		if bm[6] {
			qext, _ := r.readBit()
			_, _ = r.readBitmap(7)
			dext, _ := r.readBit()
			_, _ = r.readBitmap(2)
			if dext {
				_, _ = r.readExtAdditions()
			}
			if qext {
				_, _ = r.readExtAdditions()
			}
		}
		bw, err := r.readConstrainedInt(0, 4294967295)
		if err != nil {
			return nil, err
		}
		m.BandWidth = uint32(bw)
		crv, err := r.readConstrainedInt(0, 65535)
		if err != nil {
			return nil, err
		}
		m.CallRefValue = uint16(crv)
		cid, err := r.readFixedOctetString(16)
		if err != nil {
			return nil, err
		}
		copy(m.ConferenceID[:], cid)
		m.ActiveMC, err = r.readBit()
		if err != nil {
			return nil, err
		}
		m.AnswerCall, err = r.readBit()
		if err != nil {
			return nil, err
		}
		if rext {
			exts, err := r.readExtAdditions()
			if err == nil && len(exts) > 1 && len(exts[1]) > 0 {
				if g, err := decodeCallIdentifier(exts[1]); err == nil {
					m.CallIdentifier = g
					m.HasCallID = true
				}
			}
		}

	case RASIdxACF:
		m.Kind = RASACF
		_, _ = r.readBit()
		bm, err := r.readBitmap(2)
		if err != nil {
			return nil, err
		}
		seq, err := r.readConstrainedInt(1, 65535)
		if err != nil {
			return nil, err
		}
		m.RequestSeqNum = uint16(seq)
		bw, err := r.readConstrainedInt(0, 4294967295)
		if err != nil {
			return nil, err
		}
		m.BandWidth = uint32(bw)
		m.CallModel, err = readCallModel(r)
		if err != nil {
			return nil, err
		}
		dst, err := readH225TransportAddress(r)
		if err != nil {
			return nil, err
		}
		m.DestCallSignalAddress = &dst
		if bm[0] {
			_, _ = r.readConstrainedInt(1, 65535)
		}

	case RASIdxARJ:
		m.Kind = RASARJ
		_, _ = r.readBit()
		_, _ = r.readBit()
		seq, err := r.readConstrainedInt(1, 65535)
		if err != nil {
			return nil, err
		}
		m.RequestSeqNum = uint16(seq)
		rext, err := r.readBit()
		if err == nil && !rext {
			v, _ := r.readBits(3)
			m.RejectReason = int(v)
		}

	case RASIdxDRQ:
		m.Kind = RASDRQ
		rext, err := r.readBit()
		if err != nil {
			return nil, err
		}
		_, err = r.readBit()
		if err != nil {
			return nil, err
		}
		seq, err := r.readConstrainedInt(1, 65535)
		if err != nil {
			return nil, err
		}
		m.RequestSeqNum = uint16(seq)
		m.EndpointID, err = r.readBMPString(1, 128)
		if err != nil {
			return nil, err
		}
		cid, err := r.readFixedOctetString(16)
		if err != nil {
			return nil, err
		}
		copy(m.ConferenceID[:], cid)
		crv, err := r.readConstrainedInt(0, 65535)
		if err != nil {
			return nil, err
		}
		m.CallRefValue = uint16(crv)
		dext, err := r.readBit()
		if err == nil && !dext {
			v, _ := r.readBits(2)
			m.DisengageReason = int(v)
		}
		if rext {
			exts, err := r.readExtAdditions()
			if err == nil && len(exts) > 0 && len(exts[0]) > 0 {
				if g, err := decodeCallIdentifier(exts[0]); err == nil {
					m.CallIdentifier = g
					m.HasCallID = true
				}
			}
		}

	case RASIdxDCF:
		m.Kind = RASDCF
		_, _ = r.readBit()
		_, _ = r.readBit()
		seq, err := r.readConstrainedInt(1, 65535)
		if err != nil {
			return nil, err
		}
		m.RequestSeqNum = uint16(seq)

	case RASIdxDRJ:
		m.Kind = RASDRJ
		_, _ = r.readBit()
		_, _ = r.readBit()
		seq, err := r.readConstrainedInt(1, 65535)
		if err != nil {
			return nil, err
		}
		m.RequestSeqNum = uint16(seq)
		rext, err := r.readBit()
		if err == nil && !rext {
			b, _ := r.readBit()
			if b {
				m.RejectReason = 1
			}
		}

	default:
		names := []string{
			"GRQ", "GCF", "GRJ", "RRQ", "RCF", "RRJ", "URQ", "UCF", "URJ",
			"ARQ", "ACF", "ARJ", "BRQ", "BCF", "BRJ", "DRQ", "DCF", "DRJ",
			"LRQ", "LCF", "LRJ", "IRQ", "IRR", "NSM", "XRS",
		}
		if int(idx) < len(names) {
			m.Kind = names[idx]
		} else {
			m.Kind = fmt.Sprintf("RAS-%d", idx)
		}
	}
	return m, nil
}
