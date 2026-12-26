// Package ipsec implements a full-featured, PSK-based IPsec protocol simulator
// covering IKEv2 (RFC 7296 + RFC 4555 MOBIKE + RFC 7383 SKF + RFC 8019 DDoS/Puzzle
// + RFC 8784 PPK + RFC 9242 IKE_INTERMEDIATE + RFC 9370 Multiple KE),
// IKEv1 (RFC 2407/2408/2409 Main Mode + Quick Mode + RFC 3947 NAT-T + RFC 3706 DPD),
// RFC 4303 ESP, RFC 4302 AH (codec & unit tests), RFC 3948 UDP 4500, and RFC 9329 TCP 4500.
package ipsec

import "fmt"

const (
	ProtocolID           = "ipsec"
	DefaultIKEPort       = 500
	DefaultNATT          = 4500
	DefaultTCPPort       = 4500
	ServerConfigFileName = "ipsec-server.json"

	HeaderLen    = 28
	GenHdrLen    = 4
	TCPMagicText = "IKETCP" // RFC 9329 §4: 49 4B 45 54 43 50
)

// Protocol IDs (RFC 7296 §3.3.1 / RFC 2407 §4.4.1).
const (
	ProtoIKE    byte = 1 // IKE / PROTO_ISAKMP
	ProtoAH     byte = 2 // PROTO_IPSEC_AH
	ProtoESP    byte = 3 // PROTO_IPSEC_ESP
	ProtoIPComp byte = 4 // PROTO_IPCOMP (IKEv1)
)

// IKEv2 Exchange Types (RFC 7296 §3.1, RFC 9242 §3.2, RFC 9370 §3).
const (
	V2ExchIKESAInit      byte = 34
	V2ExchIKEAuth        byte = 35
	V2ExchCreateChildSA  byte = 36
	V2ExchInformational  byte = 37
	V2ExchIntermediate   byte = 43 // RFC 9242
	V2ExchFollowupKE     byte = 44 // RFC 9370
)

// IKEv2 Header Flags (RFC 7296 §3.1).
const (
	V2FlagResponse  byte = 0x20
	V2FlagVersion   byte = 0x10
	V2FlagInitiator byte = 0x08
)

// IKEv2 Payload Types (RFC 7296 §3.2, RFC 7383 §6, RFC 8019 §11).
const (
	V2PayloadNone    byte = 0
	V2PayloadSA      byte = 33
	V2PayloadKE      byte = 34
	V2PayloadIDi     byte = 35
	V2PayloadIDr     byte = 36
	V2PayloadCERT    byte = 37
	V2PayloadCERTREQ byte = 38
	V2PayloadAUTH    byte = 39
	V2PayloadNonce   byte = 40
	V2PayloadNotify  byte = 41
	V2PayloadDelete  byte = 42
	V2PayloadVendor  byte = 43
	V2PayloadTSi     byte = 44
	V2PayloadTSr     byte = 45
	V2PayloadSK      byte = 46
	V2PayloadCP      byte = 47
	V2PayloadEAP     byte = 48
	V2PayloadSKF     byte = 53 // RFC 7383
	V2PayloadPS      byte = 54 // RFC 8019
)

// IKEv2 Transform Types (RFC 7296 §3.3.2, RFC 9370 §3).
const (
	TTypeENCR   byte = 1
	TTypePRF    byte = 2
	TTypeINTEG  byte = 3
	TTypeKE     byte = 4 // D-H / KE
	TTypeESN    byte = 5
	TTypeADDKE1 byte = 6
	TTypeADDKE2 byte = 7
	TTypeADDKE3 byte = 8
	TTypeADDKE4 byte = 9
	TTypeADDKE5 byte = 10
	TTypeADDKE6 byte = 11
	TTypeADDKE7 byte = 12
)

// Transform Attribute Types (RFC 7296 §3.3.5).
const (
	TAttrKeyLength uint16 = 14 // encoded as 0x800E (AF=1 TV)
)

// IKEv2 ENCR Transform IDs (RFC 7296, RFC 5282, RFC 7634, RFC 8247, RFC 8221).
const (
	EncrDES             uint16 = 2
	Encr3DES            uint16 = 3
	EncrCAST            uint16 = 6
	EncrBlowfish        uint16 = 7
	EncrNULL            uint16 = 11
	EncrAESCBC          uint16 = 12
	EncrAESCTR          uint16 = 13
	EncrAESCCM8         uint16 = 14
	EncrAESCCM12        uint16 = 15
	EncrAESCCM16        uint16 = 16
	EncrAESGCM8         uint16 = 18
	EncrAESGCM12        uint16 = 19
	EncrAESGCM16        uint16 = 20
	EncrNullAuthAESGMAC uint16 = 21 // Note: IKEv1 ESP is 23!
	EncrChaCha20Poly    uint16 = 28
)

// IKEv2 PRF Transform IDs (RFC 7296, RFC 4434, RFC 4615, RFC 4868).
const (
	PRFHMACMD5    uint16 = 1
	PRFHMACSHA1   uint16 = 2
	PRFAES128XCBC uint16 = 4
	PRFHMACSHA256 uint16 = 5
	PRFHMACSHA384 uint16 = 6
	PRFHMACSHA512 uint16 = 7
	PRFAES128CMAC uint16 = 8
)

// IKEv2 INTEG Transform IDs (RFC 7296, RFC 3566, RFC 4494, RFC 4543, RFC 4868).
const (
	IntegNone         uint16 = 0
	IntegHMACMD5_96   uint16 = 1
	IntegHMACSHA1_96  uint16 = 2
	IntegAESXCBC_96   uint16 = 5
	IntegHMACMD5_128  uint16 = 6
	IntegHMACSHA1_160 uint16 = 7
	IntegAESCMAC_96   uint16 = 8
	IntegAES128GMAC   uint16 = 9
	IntegAES192GMAC   uint16 = 10
	IntegAES256GMAC   uint16 = 11
	IntegHMACSHA256   uint16 = 12 // 128-bit tag
	IntegHMACSHA384   uint16 = 13 // 192-bit tag
	IntegHMACSHA512   uint16 = 14 // 256-bit tag
)

// Key Exchange (DH / ECDH / ML-KEM) Method IDs (IANA / RFC 3526 / 5114 / 5903 / 8031 / strongSwan key_exchange.h).
const (
	KENone        uint16 = 0
	KEMODP768     uint16 = 1
	KEMODP1024    uint16 = 2
	KEMODP1536    uint16 = 5
	KEMODP2048    uint16 = 14
	KEMODP3072    uint16 = 15
	KEMODP4096    uint16 = 16
	KEMODP6144    uint16 = 17
	KEMODP8192    uint16 = 18
	KEECP256      uint16 = 19
	KEECP384      uint16 = 20
	KEECP521      uint16 = 21
	KEMODP1024s160 uint16 = 22
	KEMODP2048s224 uint16 = 23
	KEMODP2048s256 uint16 = 24
	KEECP224      uint16 = 26
	KECurve25519  uint16 = 31
	KEMLKEM768    uint16 = 36 // Go 1.25 crypto/mlkem (strongSwan key_exchange.h:73)
	KEMLKEM1024   uint16 = 37 // Go 1.25 crypto/mlkem (strongSwan key_exchange.h:74)
)

// ESN Transform IDs (RFC 7296 §3.3.2).
const (
	ESNNone uint16 = 0
	ESNOn   uint16 = 1
)

// IKEv2 Auth Methods (RFC 7296 §3.8, RFC 7427 §3).
const (
	AuthRSASig     byte = 1
	AuthPSK        byte = 2
	AuthDSSSig     byte = 3
	AuthDigitalSig byte = 14 // RFC 7427 (excluded: no certs)
)

// ID Types (RFC 7296 §3.5 / RFC 2407 §4.6.2.1).
const (
	IDIPv4Addr   byte = 1
	IDFQDN       byte = 2
	IDRFC822Addr byte = 3
	IDIPv4Subnet byte = 4 // IKEv1 DOI=1
	IDIPv6Addr   byte = 5
	IDIPv6Subnet byte = 6 // IKEv1 DOI=1
	IDIPv4Range  byte = 7 // IKEv1 DOI=1
	IDIPv6Range  byte = 8 // IKEv1 DOI=1
	IDDERASN1DN  byte = 9
	IDDERASN1GN  byte = 10
	IDKeyID      byte = 11
)

// Traffic Selector Types (RFC 7296 §3.13.1).
const (
	TSIPv4Range byte = 7
	TSIPv6Range byte = 8
)

// IKEv2 Notify Message Types (RFC 7296, 4555, 7383, 7427, 8019, 8784, 9242, 9370).
const (
	NUnsupportedCriticalPayload  uint16 = 1
	NInvalidIKESPI               uint16 = 4
	NInvalidMajorVersion         uint16 = 5
	NInvalidSyntax               uint16 = 7
	NInvalidMessageID            uint16 = 9
	NInvalidSPI                  uint16 = 11
	NNoProposalChosen            uint16 = 14
	NInvalidKEPayload            uint16 = 17
	NAuthenticationFailed        uint16 = 24
	NSinglePairRequired          uint16 = 34
	NNoAdditionalSAs             uint16 = 35
	NInternalAddressFailure      uint16 = 36
	NFailedCPRequired            uint16 = 37
	NTSUnacceptable              uint16 = 38
	NInvalidSelectors            uint16 = 39
	NUnacceptableAddresses       uint16 = 40
	NUnexpectedNATDetected       uint16 = 41
	NTemporaryFailure            uint16 = 43
	NChildSANotFound             uint16 = 44
	NStateNotFound               uint16 = 47 // RFC 9370
	NInitialContact              uint16 = 16384
	NSetWindowSize               uint16 = 16385
	NAdditionalTSPossible        uint16 = 16386
	NIPCompSupported             uint16 = 16387
	NNATDetectionSourceIP        uint16 = 16388
	NNATDetectionDestinationIP   uint16 = 16389
	NCookie                      uint16 = 16390
	NUseTransportMode            uint16 = 16391
	NHTTPCertLookupSupported     uint16 = 16392
	NRekeySA                     uint16 = 16393
	NESPTFCPaddingNotSupported   uint16 = 16394
	NNonFirstFragmentsAlso       uint16 = 16395
	NMOBIKESupported             uint16 = 16396
	NAdditionalIP4Address        uint16 = 16397
	NAdditionalIP6Address        uint16 = 16398
	NNoAdditionalAddresses       uint16 = 16399
	NUpdateSAAddresses           uint16 = 16400
	NCookie2                     uint16 = 16401
	NNoNATsAllowed               uint16 = 16402
	NMultipleAuthSupported       uint16 = 16404
	NEAPOnlyAuthentication       uint16 = 16417
	NChildlessIKEv2Supported     uint16 = 16418
	NIKEv2FragmentationSupported uint16 = 16430
	NSignatureHashAlgorithms     uint16 = 16431 // RFC 7427 (ignored)
	NPuzzle                      uint16 = 16434 // RFC 8019
	NUsePPK                      uint16 = 16435 // RFC 8784
	NPPKIdentity                 uint16 = 16436 // RFC 8784
	NNoPPKAuth                   uint16 = 16437 // RFC 8784
	NIntermediateExchSupported   uint16 = 16438 // RFC 9242
	NAdditionalKeyExchange       uint16 = 16441 // RFC 9370
)

// RFC 8784 PPK_ID Types.
const (
	PPKIDOpaque byte = 1
	PPKIDFixed  byte = 2 // Compatible with strongSwan
)

// IKEv1 / ISAKMP Constants (RFC 2407, 2408, 2409, 3706, 3947).
const (
	V1DOIISAKMP uint32 = 0
	V1DOIIPsec  uint32 = 1

	V1SitIdentityOnly uint32 = 1

	V1ExchBase          byte = 1
	V1ExchIdentityProt  byte = 2 // Main Mode
	V1ExchAuthOnly      byte = 3
	V1ExchAggressive    byte = 4
	V1ExchInformational byte = 5
	V1ExchQuickMode     byte = 32
	V1ExchNewGroup      byte = 33

	V1FlagEncryption byte = 0x01
	V1FlagCommit     byte = 0x02
	V1FlagAuthOnly   byte = 0x04

	V1PayloadNone  byte = 0
	V1PayloadSA    byte = 1
	V1PayloadP     byte = 2
	V1PayloadT     byte = 3
	V1PayloadKE    byte = 4
	V1PayloadID    byte = 5
	V1PayloadCERT  byte = 6
	V1PayloadCR    byte = 7
	V1PayloadHASH  byte = 8
	V1PayloadSIG   byte = 9
	V1PayloadNonce byte = 10
	V1PayloadN     byte = 11
	V1PayloadD     byte = 12
	V1PayloadVID   byte = 13
	V1PayloadNATD  byte = 20 // RFC 3947
	V1PayloadNATOA byte = 21 // RFC 3947

	// IKEv1 Phase 1 Transform ID
	V1TransKeyIKE byte = 1

	// IKEv1 Phase 1 Attributes (RFC 2409 App A)
	V1AttrP1Encr         uint16 = 1
	V1AttrP1Hash         uint16 = 2
	V1AttrP1AuthMethod   uint16 = 3
	V1AttrP1GroupDesc    uint16 = 4
	V1AttrP1LifeType     uint16 = 11
	V1AttrP1LifeDuration uint16 = 12
	V1AttrP1PRF          uint16 = 13
	V1AttrP1KeyLength    uint16 = 14

	// IKEv1 Phase 1 ENCR values (DIFFERENT from IKEv2!)
	V1EncrDESCBC      uint16 = 1
	V1EncrBlowfishCBC uint16 = 3
	V1Encr3DESCBC     uint16 = 5
	V1EncrCASTCBC     uint16 = 6
	V1EncrAESCBC      uint16 = 7

	// IKEv1 Phase 1 HASH values (DIFFERENT from IKEv2!)
	V1HashMD5    uint16 = 1
	V1HashSHA1   uint16 = 2
	V1HashSHA256 uint16 = 4
	V1HashSHA384 uint16 = 5
	V1HashSHA512 uint16 = 6

	V1AuthPSK uint16 = 1

	V1LifeSeconds   uint16 = 1
	V1LifeKilobytes uint16 = 2

	// IKEv1 Phase 2 Attributes (RFC 2407 §4.5)
	V1AttrP2LifeType     uint16 = 1
	V1AttrP2LifeDuration uint16 = 2
	V1AttrP2GroupDesc    uint16 = 3
	V1AttrP2EncapMode    uint16 = 4
	V1AttrP2AuthAlg      uint16 = 5
	V1AttrP2KeyLength    uint16 = 6

	// IKEv1 Encapsulation Mode (RFC 2407 §4.5, RFC 3947 §5.1)
	V1EncapTunnel       uint16 = 1
	V1EncapTransport    uint16 = 2
	V1EncapUDPTunnel    uint16 = 3
	V1EncapUDPTransport uint16 = 4

	// IKEv1 ESP Transform IDs (NOTE: NULL_AUTH_AES_GMAC is 23 in IKEv1 vs 21 in IKEv2!)
	V1ESPNulAuthAESGMAC byte = 23

	// IKEv1 AH Transform IDs (RFC 2407 §4.4.3 / strongSwan)
	V1AHMD5     byte = 2
	V1AHSHA1    byte = 3
	V1AHSHA256  byte = 5
	V1AHSHA384  byte = 6
	V1AHSHA512  byte = 7
	V1AHAESXCBC byte = 9
	V1AHGMAC128 byte = 11
	V1AHGMAC192 byte = 12
	V1AHGMAC256 byte = 13

	// IKEv1 Phase 2 Attr 5 Auth Alg (DIFFERENT from IKEv2 INTEG!)
	V1P2AuthHMACMD5    uint16 = 1
	V1P2AuthHMACSHA1   uint16 = 2
	V1P2AuthHMACSHA256 uint16 = 5
	V1P2AuthHMACSHA384 uint16 = 6
	V1P2AuthHMACSHA512 uint16 = 7
	V1P2AuthAESXCBC    uint16 = 9
	V1P2AuthAES128GMAC uint16 = 11
	V1P2AuthAES192GMAC uint16 = 12
	V1P2AuthAES256GMAC uint16 = 13

	// IKEv1 Notify Types (RFC 2408, 2407, 3706)
	V1NInvalidPayloadType   uint16 = 1
	V1NInvalidCookie        uint16 = 4
	V1NInvalidMajorVersion  uint16 = 5
	V1NInvalidExchangeType  uint16 = 7
	V1NInvalidMessageID     uint16 = 9
	V1NInvalidSPI           uint16 = 11
	V1NNoProposalChosen     uint16 = 14
	V1NPayloadMalformed     uint16 = 16
	V1NInvalidKeyInfo       uint16 = 17
	V1NInvalidIDInfo        uint16 = 18
	V1NInvalidHashInfo      uint16 = 23
	V1NAuthenticationFailed uint16 = 24
	V1NConnected            uint16 = 16384
	V1NResponderLifetime    uint16 = 24576
	V1NReplayStatus         uint16 = 24577
	V1NInitialContact       uint16 = 24578
	V1NRUThere              uint16 = 36136 // RFC 3706 DPD
	V1NRUThereAck           uint16 = 36137 // RFC 3706 DPD
)

// Well-known Vendor IDs.
var (
	VIDRFC3947 = []byte{0x4a, 0x13, 0x1c, 0x81, 0x07, 0x03, 0x58, 0x45, 0x5c, 0x57, 0x28, 0xf2, 0x0e, 0x95, 0x45, 0x2f}
	VIDDPD     = []byte{0xaf, 0xca, 0xd7, 0x13, 0x68, 0xa1, 0xf1, 0xc9, 0x6b, 0x86, 0x96, 0xfc, 0x77, 0x57, 0x01, 0x00}
)

const (
	IPProtoICMP byte = 1
	IPProtoIPv4 byte = 4
	IPProtoTCP  byte = 6
	IPProtoUDP  byte = 17
	IPProtoIPv6 byte = 41
	IPProtoESP  byte = 50
	IPProtoAH   byte = 51
	IPProtoNone byte = 59 // TFC dummy packet
)

func V2ExchangeName(t byte) string {
	switch t {
	case V2ExchIKESAInit:
		return "IKE_SA_INIT"
	case V2ExchIKEAuth:
		return "IKE_AUTH"
	case V2ExchCreateChildSA:
		return "CREATE_CHILD_SA"
	case V2ExchInformational:
		return "INFORMATIONAL"
	case V2ExchIntermediate:
		return "IKE_INTERMEDIATE"
	case V2ExchFollowupKE:
		return "IKE_FOLLOWUP_KE"
	default:
		return fmt.Sprintf("V2_EXCH_%d", t)
	}
}

func V1ExchangeName(t byte) string {
	switch t {
	case V1ExchBase:
		return "Base"
	case V1ExchIdentityProt:
		return "MainMode"
	case V1ExchAuthOnly:
		return "AuthOnly"
	case V1ExchAggressive:
		return "Aggressive"
	case V1ExchInformational:
		return "Informational"
	case V1ExchQuickMode:
		return "QuickMode"
	case V1ExchNewGroup:
		return "NewGroup"
	default:
		return fmt.Sprintf("V1_EXCH_%d", t)
	}
}

func V2PayloadName(t byte) string {
	switch t {
	case V2PayloadNone:
		return "NONE"
	case V2PayloadSA:
		return "SA"
	case V2PayloadKE:
		return "KE"
	case V2PayloadIDi:
		return "IDi"
	case V2PayloadIDr:
		return "IDr"
	case V2PayloadCERT:
		return "CERT"
	case V2PayloadCERTREQ:
		return "CERTREQ"
	case V2PayloadAUTH:
		return "AUTH"
	case V2PayloadNonce:
		return "Ni/Nr"
	case V2PayloadNotify:
		return "N"
	case V2PayloadDelete:
		return "D"
	case V2PayloadVendor:
		return "V"
	case V2PayloadTSi:
		return "TSi"
	case V2PayloadTSr:
		return "TSr"
	case V2PayloadSK:
		return "SK"
	case V2PayloadCP:
		return "CP"
	case V2PayloadEAP:
		return "EAP"
	case V2PayloadSKF:
		return "SKF"
	case V2PayloadPS:
		return "PS"
	default:
		return fmt.Sprintf("P(%d)", t)
	}
}

func V1PayloadName(t byte) string {
	switch t {
	case V1PayloadNone:
		return "NONE"
	case V1PayloadSA:
		return "SA"
	case V1PayloadP:
		return "P"
	case V1PayloadT:
		return "T"
	case V1PayloadKE:
		return "KE"
	case V1PayloadID:
		return "ID"
	case V1PayloadCERT:
		return "CERT"
	case V1PayloadCR:
		return "CR"
	case V1PayloadHASH:
		return "HASH"
	case V1PayloadSIG:
		return "SIG"
	case V1PayloadNonce:
		return "NONCE"
	case V1PayloadN:
		return "N"
	case V1PayloadD:
		return "D"
	case V1PayloadVID:
		return "VID"
	case V1PayloadNATD:
		return "NAT-D"
	case V1PayloadNATOA:
		return "NAT-OA"
	default:
		return fmt.Sprintf("P1(%d)", t)
	}
}

func NotifyName(t uint16, v1 bool) string {
	if v1 {
		switch t {
		case V1NInvalidPayloadType:
			return "INVALID-PAYLOAD-TYPE (1)"
		case V1NInvalidCookie:
			return "INVALID-COOKIE (4)"
		case V1NInvalidMajorVersion:
			return "INVALID-MAJOR-VERSION (5)"
		case V1NInvalidExchangeType:
			return "INVALID-EXCHANGE-TYPE (7)"
		case V1NInvalidMessageID:
			return "INVALID-MESSAGE-ID (9)"
		case V1NInvalidSPI:
			return "INVALID-SPI (11)"
		case V1NNoProposalChosen:
			return "NO-PROPOSAL-CHOSEN (14)"
		case V1NPayloadMalformed:
			return "PAYLOAD-MALFORMED (16)"
		case V1NInvalidKeyInfo:
			return "INVALID-KEY-INFORMATION (17)"
		case V1NInvalidIDInfo:
			return "INVALID-ID-INFORMATION (18)"
		case V1NInvalidHashInfo:
			return "INVALID-HASH-INFORMATION (23)"
		case V1NAuthenticationFailed:
			return "AUTHENTICATION-FAILED (24)"
		case V1NConnected:
			return "CONNECTED (16384)"
		case V1NResponderLifetime:
			return "RESPONDER-LIFETIME (24576)"
		case V1NReplayStatus:
			return "REPLAY-STATUS (24577)"
		case V1NInitialContact:
			return "INITIAL-CONTACT (24578)"
		case V1NRUThere:
			return "R-U-THERE (36136)"
		case V1NRUThereAck:
			return "R-U-THERE-ACK (36137)"
		default:
			return fmt.Sprintf("V1_NOTIFY(%d)", t)
		}
	}
	switch t {
	case NUnsupportedCriticalPayload:
		return "UNSUPPORTED_CRITICAL_PAYLOAD (1)"
	case NInvalidIKESPI:
		return "INVALID_IKE_SPI (4)"
	case NInvalidMajorVersion:
		return "INVALID_MAJOR_VERSION (5)"
	case NInvalidSyntax:
		return "INVALID_SYNTAX (7)"
	case NInvalidMessageID:
		return "INVALID_MESSAGE_ID (9)"
	case NInvalidSPI:
		return "INVALID_SPI (11)"
	case NNoProposalChosen:
		return "NO_PROPOSAL_CHOSEN (14)"
	case NInvalidKEPayload:
		return "INVALID_KE_PAYLOAD (17)"
	case NAuthenticationFailed:
		return "AUTHENTICATION_FAILED (24)"
	case NSinglePairRequired:
		return "SINGLE_PAIR_REQUIRED (34)"
	case NNoAdditionalSAs:
		return "NO_ADDITIONAL_SAS (35)"
	case NInternalAddressFailure:
		return "INTERNAL_ADDRESS_FAILURE (36)"
	case NFailedCPRequired:
		return "FAILED_CP_REQUIRED (37)"
	case NTSUnacceptable:
		return "TS_UNACCEPTABLE (38)"
	case NInvalidSelectors:
		return "INVALID_SELECTORS (39)"
	case NUnacceptableAddresses:
		return "UNACCEPTABLE_ADDRESSES (40)"
	case NUnexpectedNATDetected:
		return "UNEXPECTED_NAT_DETECTED (41)"
	case NTemporaryFailure:
		return "TEMPORARY_FAILURE (43)"
	case NChildSANotFound:
		return "CHILD_SA_NOT_FOUND (44)"
	case NStateNotFound:
		return "STATE_NOT_FOUND (47)"
	case NInitialContact:
		return "INITIAL_CONTACT (16384)"
	case NSetWindowSize:
		return "SET_WINDOW_SIZE (16385)"
	case NAdditionalTSPossible:
		return "ADDITIONAL_TS_POSSIBLE (16386)"
	case NIPCompSupported:
		return "IPCOMP_SUPPORTED (16387)"
	case NNATDetectionSourceIP:
		return "NAT_DETECTION_SOURCE_IP (16388)"
	case NNATDetectionDestinationIP:
		return "NAT_DETECTION_DESTINATION_IP (16389)"
	case NCookie:
		return "COOKIE (16390)"
	case NUseTransportMode:
		return "USE_TRANSPORT_MODE (16391)"
	case NRekeySA:
		return "REKEY_SA (16393)"
	case NMOBIKESupported:
		return "MOBIKE_SUPPORTED (16396)"
	case NAdditionalIP4Address:
		return "ADDITIONAL_IP4_ADDRESS (16397)"
	case NAdditionalIP6Address:
		return "ADDITIONAL_IP6_ADDRESS (16398)"
	case NNoAdditionalAddresses:
		return "NO_ADDITIONAL_ADDRESSES (16399)"
	case NUpdateSAAddresses:
		return "UPDATE_SA_ADDRESSES (16400)"
	case NCookie2:
		return "COOKIE2 (16401)"
	case NNoNATsAllowed:
		return "NO_NATS_ALLOWED (16402)"
	case NChildlessIKEv2Supported:
		return "CHILDLESS_IKEV2_SUPPORTED (16418)"
	case NIKEv2FragmentationSupported:
		return "IKEV2_FRAGMENTATION_SUPPORTED (16430)"
	case NSignatureHashAlgorithms:
		return "SIGNATURE_HASH_ALGORITHMS (16431)"
	case NPuzzle:
		return "PUZZLE (16434)"
	case NUsePPK:
		return "USE_PPK (16435)"
	case NPPKIdentity:
		return "PPK_IDENTITY (16436)"
	case NNoPPKAuth:
		return "NO_PPK_AUTH (16437)"
	case NIntermediateExchSupported:
		return "INTERMEDIATE_EXCHANGE_SUPPORTED (16438)"
	case NAdditionalKeyExchange:
		return "ADDITIONAL_KEY_EXCHANGE (16441)"
	default:
		return fmt.Sprintf("NOTIFY(%d)", t)
	}
}
