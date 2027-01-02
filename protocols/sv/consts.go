package sv

const (
	// ProtocolID is the ProtoSim registry identifier for IEC 61850-9-2LE SV.
	ProtocolID = "sv"
	// ServerConfigFileName is the persisted server config filename inside host.ConfigDir().
	ServerConfigFileName = "sv-server.json"

	// EtherTypeSV is the IEEE EtherType assigned to IEC 61850 Sampled Values (0x88BA).
	// Defined locally here so core/l2_types.go remains untouched.
	EtherTypeSV uint16 = 0x88BA

	// DefaultAPPID is the start of the standard SV APPID range (0x4000..0x7FFF).
	DefaultAPPID uint16 = 0x4000
	MinSVAPPID   uint16 = 0x4000
	MaxSVAPPID   uint16 = 0x7FFF

	// DefaultVLANPrio is the IEC 61850-9-2LE recommended 802.1Q priority (PCP=4).
	DefaultVLANPrio uint8 = 4

	// DefaultUDPPort is used only by the optional non-standard UDP loopback simulator.
	DefaultUDPPort = 10289

	// SVHeaderLen is the fixed 8-byte SV PDU header (APPID, Length, Reserved1, Reserved2).
	SVHeaderLen = 8

	// Reserve1SimulatedBit is bit 15 of Reserved1 (IEC 61850-9-2 Ed 2.1 / Wireshark packet-sv.c).
	Reserve1SimulatedBit uint16 = 0x8000

	// PhsMeas1Size is the fixed 64-byte IEC 61850-9-2LE PhsMeas1 payload size:
	// 4x(int32 Current + uint32 Quality) + 4x(int32 Voltage + uint32 Quality).
	PhsMeas1Size = 64
	ChannelCount = 8

	// CurrentScaleMaPerLSB is 1 mA per LSB for Ia/Ib/Ic/In int32 values.
	CurrentScaleMaPerLSB = 1.0
	// VoltageScaleMvPerLSB is 10 mV per LSB for Va/Vb/Vc/Vn int32 values.
	VoltageScaleMvPerLSB = 10.0

	// ASN.1 BER tags per IEC 61850-9-2 / Wireshark packet-sv.c / libiec61850.
	TagSavPdu   byte = 0x60
	TagNoASDU   byte = 0x80
	TagSecurity byte = 0x81
	TagSeqASDU  byte = 0xA2
	TagASDU     byte = 0x30

	TagSVID     byte = 0x80
	TagDatSet   byte = 0x81
	TagSmpCnt   byte = 0x82
	TagConfRev  byte = 0x83
	TagRefrTm   byte = 0x84
	TagSmpSynch byte = 0x85
	TagSmpRate  byte = 0x86
	TagSeqData  byte = 0x87
	TagSmpMod   byte = 0x88
	TagGmidData byte = 0x89

	// SmpSynch values.
	SmpSynchNone   uint8 = 0
	SmpSynchLocal  uint8 = 1
	SmpSynchGlobal uint8 = 2

	// SmpMod values.
	SmpModPerNormalPeriod uint16 = 0
	SmpModPerSecond       uint16 = 1
	SmpModSecondsPerSamp  uint16 = 2

	// Quality bit definitions (IEC 61850-8-1 §8.2 / IEC 61850-9-2 Ed 2.1 Table 21 / packet-sv.c).
	QualValidityMask         uint32 = 0x0003
	QualValidityGood         uint32 = 0x0000
	QualValidityInvalidBW    uint32 = 0x0001
	QualValidityInvalid      uint32 = 0x0002
	QualValidityQuestionable uint32 = 0x0003
	QualOverflow             uint32 = 1 << 2
	QualOutOfRange           uint32 = 1 << 3
	QualBadReference         uint32 = 1 << 4
	QualOscillatory          uint32 = 1 << 5
	QualFailure              uint32 = 1 << 6
	QualOldData              uint32 = 1 << 7
	QualInconsistent         uint32 = 1 << 8
	QualInaccurate           uint32 = 1 << 9
	QualSourceSubstituted    uint32 = 1 << 10
	QualTest                 uint32 = 1 << 11
	QualOperatorBlocked      uint32 = 1 << 12
	QualDerived              uint32 = 1 << 13

	// UDP loopback simulator control beacons (never used on standard L2 0x88BA).
	udpSimSubMagic   = "SVSUB001"
	udpSimUnsubMagic = "SVUNS001"

	// Transport mode identifiers.
	TransportL2     = "l2"
	TransportUDPSim = "udp-sim"
)

// DefaultDstMAC is the default IEC 61850-9-2LE SV multicast MAC address.
var DefaultDstMAC = [6]byte{0x01, 0x0C, 0xCD, 0x04, 0x00, 0x01}

// DefaultSrcMAC is a locally-administered fallback MAC when the user leaves L2 MAC empty.
var DefaultSrcMAC = [6]byte{0x02, 0x61, 0x85, 0x00, 0x00, 0x01}

// ChannelNames gives the canonical IEC 61850-9-2LE PhsMeas1 channel order.
var ChannelNames = [ChannelCount]string{"Ia", "Ib", "Ic", "In", "Va", "Vb", "Vc", "Vn"}

// IsValidSVMulticastMAC reports whether mac is inside 01:0C:CD:04:00:00..01:0C:CD:04:01:FF.
func IsValidSVMulticastMAC(mac [6]byte) bool {
	return mac[0] == 0x01 && mac[1] == 0x0C && mac[2] == 0xCD && mac[3] == 0x04 && mac[4] <= 0x01
}

// IsCurrentChannel reports whether channel idx (0..7) is a current channel (Ia..In).
func IsCurrentChannel(idx int) bool {
	return idx >= 0 && idx < 4
}
