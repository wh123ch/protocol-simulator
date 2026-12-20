package opcua

import "fmt"

// OPC UA Security Policy & Transport URIs (OPC 10000-7).
const (
	SecurityPolicyNone           = "http://opcfoundation.org/UA/SecurityPolicy#None"
	SecurityPolicyBasic256Sha256 = "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256"

	TransportProfileBinary = "http://opcfoundation.org/UA-Profile/Transport/uatcp-uasc-uabinary"

	AlgRSASHA256    = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
	AlgRSAOAEP      = "http://www.w3.org/2001/04/xmlenc#rsa-oaep"
	AlgAES256CBC    = "http://www.w3.org/2001/04/xmlenc#aes256-cbc"
	AlgHMACSHA256   = "http://www.w3.org/2000/09/xmldsig#hmac-sha256"
)

// MessageSecurityMode (OPC 10000-4 §7.14).
const (
	SecurityModeInvalid        uint32 = 0
	SecurityModeNone           uint32 = 1
	SecurityModeSign           uint32 = 2
	SecurityModeSignAndEncrypt uint32 = 3
)

// SecurityTokenRequestType (OPC 10000-4 §7.31).
const (
	TokenReqIssue uint32 = 0
	TokenReqRenew uint32 = 1
)

// UserTokenType (OPC 10000-4 §7.37).
const (
	UserTokenAnonymous uint32 = 0
	UserTokenUserName  uint32 = 1
	UserTokenCert      uint32 = 2
)

// Built-in DataType IDs (OPC 10000-6 Table 1).
const (
	TypeBoolean        byte = 1
	TypeSByte          byte = 2
	TypeByte           byte = 3
	TypeInt16          byte = 4
	TypeUInt16         byte = 5
	TypeInt32          byte = 6
	TypeUInt32         byte = 7
	TypeInt64          byte = 8
	TypeUInt64         byte = 9
	TypeFloat          byte = 10
	TypeDouble         byte = 11
	TypeString         byte = 12
	TypeDateTime       byte = 13
	TypeGuid           byte = 14
	TypeByteString     byte = 15
	TypeXmlElement     byte = 16
	TypeNodeId         byte = 17
	TypeExpandedNodeId byte = 18
	TypeStatusCode     byte = 19
	TypeQualifiedName  byte = 20
	TypeLocalizedText  byte = 21
	TypeExtensionObj   byte = 22
	TypeDataValue      byte = 23
	TypeVariant        byte = 24
	TypeDiagnosticInfo byte = 25
)

// Standard NodeIds (OPC 10000-3 / Annex A).
const (
	NodeRootFolder            uint32 = 84
	NodeObjectsFolder         uint32 = 85
	NodeTypesFolder           uint32 = 86
	NodeViewsFolder           uint32 = 87
	NodeHierarchicalRefs      uint32 = 33
	NodeOrganizes             uint32 = 35
	NodeHasTypeDefinition     uint32 = 40
	NodeHasComponent          uint32 = 47
	NodeHasProperty           uint32 = 46
	NodeFolderType            uint32 = 61
	NodeBaseDataVariableType  uint32 = 63
	NodePropertyType          uint32 = 68
	NodeServer                uint32 = 2253
	NodeServerNamespaceArray  uint32 = 2255
	NodeServerStatus          uint32 = 2256
	NodeServerStatusStartTime uint32 = 2257
	NodeServerStatusCurrTime  uint32 = 2258
	NodeServerStatusState     uint32 = 2259
)

// NodeClass bitmask (OPC 10000-3 §8.29).
const (
	NodeClassUnspecified   uint32 = 0
	NodeClassObject        uint32 = 1
	NodeClassVariable      uint32 = 2
	NodeClassMethod        uint32 = 4
	NodeClassObjectType    uint32 = 8
	NodeClassVariableType  uint32 = 16
	NodeClassReferenceType uint32 = 32
	NodeClassDataType      uint32 = 64
	NodeClassView          uint32 = 128
)

// AttributeIds (OPC 10000-6 Annex A.1).
const (
	AttrNodeId                  uint32 = 1
	AttrNodeClass               uint32 = 2
	AttrBrowseName              uint32 = 3
	AttrDisplayName             uint32 = 4
	AttrDescription             uint32 = 5
	AttrWriteMask               uint32 = 6
	AttrUserWriteMask           uint32 = 7
	AttrIsAbstract              uint32 = 8
	AttrValue                   uint32 = 13
	AttrDataType                uint32 = 14
	AttrValueRank               uint32 = 15
	AttrAccessLevel             uint32 = 17
	AttrUserAccessLevel         uint32 = 18
	AttrMinimumSamplingInterval uint32 = 19
	AttrHistorizing             uint32 = 20
	AttrExecutable              uint32 = 21
	AttrUserExecutable          uint32 = 22
)

// AccessLevel bits.
const (
	AccessLevelCurrentRead  byte = 0x01
	AccessLevelCurrentWrite byte = 0x02
	AccessLevelHistoryRead  byte = 0x04
)

// BrowseDirection.
const (
	BrowseDirForward uint32 = 0
	BrowseDirInverse uint32 = 1
	BrowseDirBoth    uint32 = 2
)

// Service & ExtensionObject Binary Encoding TypeIds (verified against Wireshark opcua_serviceids.h & opcua_extensionobjectids.h).
const (
	IDAnonymousIdentityToken  uint32 = 321
	IDUserNameIdentityToken   uint32 = 324
	IDX509IdentityToken       uint32 = 327
	IDServiceFault            uint32 = 397
	IDFindServersReq          uint32 = 422
	IDFindServersRes          uint32 = 425
	IDGetEndpointsReq         uint32 = 428
	IDGetEndpointsRes         uint32 = 431
	IDOpenSecureChannelReq    uint32 = 446
	IDOpenSecureChannelRes    uint32 = 449
	IDCloseSecureChannelReq   uint32 = 452
	IDCloseSecureChannelRes   uint32 = 455
	IDCreateSessionReq        uint32 = 461
	IDCreateSessionRes        uint32 = 464
	IDActivateSessionReq      uint32 = 467
	IDActivateSessionRes      uint32 = 470
	IDCloseSessionReq         uint32 = 473
	IDCloseSessionRes         uint32 = 476
	IDCancelReq               uint32 = 479
	IDCancelRes               uint32 = 482
	IDBrowseReq               uint32 = 527
	IDBrowseRes               uint32 = 530
	IDBrowseNextReq           uint32 = 533
	IDBrowseNextRes           uint32 = 536
	IDTranslateBrowsePathsReq uint32 = 554
	IDTranslateBrowsePathsRes uint32 = 557
	IDRegisterNodesReq        uint32 = 560
	IDRegisterNodesRes        uint32 = 563
	IDUnregisterNodesReq      uint32 = 566
	IDUnregisterNodesRes      uint32 = 569
	IDReadReq                 uint32 = 631
	IDReadRes                 uint32 = 634
	IDReadRawModifiedDetails  uint32 = 649
	IDHistoryData             uint32 = 658
	IDHistoryReadReq          uint32 = 664
	IDHistoryReadRes          uint32 = 667
	IDWriteReq                uint32 = 673
	IDWriteRes                uint32 = 676
	IDCallReq                 uint32 = 712
	IDCallRes                 uint32 = 715
	IDDataChangeFilter        uint32 = 724
	IDCreateMonitoredItemsReq uint32 = 751
	IDCreateMonitoredItemsRes uint32 = 754
	IDModifyMonitoredItemsReq uint32 = 763
	IDModifyMonitoredItemsRes uint32 = 766
	IDDeleteMonitoredItemsReq uint32 = 781
	IDDeleteMonitoredItemsRes uint32 = 784
	IDCreateSubscriptionReq   uint32 = 787
	IDCreateSubscriptionRes   uint32 = 790
	IDModifySubscriptionReq   uint32 = 793
	IDModifySubscriptionRes   uint32 = 796
	IDSetPublishingModeReq    uint32 = 799
	IDSetPublishingModeRes    uint32 = 802
	IDDataChangeNotification  uint32 = 811
	IDStatusChangeNotif       uint32 = 820
	IDPublishReq              uint32 = 826
	IDPublishRes              uint32 = 829
	IDRepublishReq            uint32 = 832
	IDRepublishRes            uint32 = 835
	IDDeleteSubscriptionsReq  uint32 = 847
	IDDeleteSubscriptionsRes  uint32 = 850
)

// StatusCodes (verified against Wireshark opcua_statuscode.c).
const (
	StatusGood                    uint32 = 0x00000000
	StatusBadUnexpectedError      uint32 = 0x80010000
	StatusBadInternalError        uint32 = 0x80020000
	StatusBadTimeout              uint32 = 0x800A0000
	StatusBadServiceUnsupported   uint32 = 0x800B0000
	StatusBadNothingToDo          uint32 = 0x800F0000
	StatusBadSecurityChecksFailed uint32 = 0x80130000
	StatusBadUserAccessDenied     uint32 = 0x801F0000
	StatusBadIdentityTokenInvalid uint32 = 0x80200000
	StatusBadSecureChannelInvalid uint32 = 0x80220000
	StatusBadNonceInvalid         uint32 = 0x80240000
	StatusBadSessionIdInvalid     uint32 = 0x80250000
	StatusBadSessionNotActivated  uint32 = 0x80270000
	StatusBadSubscriptionInvalid  uint32 = 0x80280000
	StatusBadNodeIdUnknown        uint32 = 0x80340000
	StatusBadAttributeIdInvalid   uint32 = 0x80350000
	StatusBadNotReadable          uint32 = 0x803A0000
	StatusBadNotWritable          uint32 = 0x803B0000
	StatusBadOutOfRange           uint32 = 0x803C0000
	StatusBadMonitoredItemInvalid uint32 = 0x80420000
	StatusBadSecurityModeRejected uint32 = 0x80540000
	StatusBadSecurityPolicyRej    uint32 = 0x80550000
	StatusBadNoMatch              uint32 = 0x806F0000
	StatusBadWriteNotSupported    uint32 = 0x80730000
	StatusBadTypeMismatch         uint32 = 0x80740000
	StatusBadNoSubscription       uint32 = 0x80790000
	StatusBadMessageNotAvailable  uint32 = 0x807B0000
	StatusBadInvalidArgument      uint32 = 0x80AB0000
)

func StatusCodeName(code uint32) string {
	switch code {
	case StatusGood:
		return "Good (0x00000000)"
	case StatusBadServiceUnsupported:
		return "BadServiceUnsupported (0x800B0000)"
	case StatusBadNothingToDo:
		return "BadNothingToDo (0x800F0000)"
	case StatusBadSecurityChecksFailed:
		return "BadSecurityChecksFailed (0x80130000)"
	case StatusBadUserAccessDenied:
		return "BadUserAccessDenied (0x801F0000)"
	case StatusBadIdentityTokenInvalid:
		return "BadIdentityTokenInvalid (0x80200000)"
	case StatusBadSecureChannelInvalid:
		return "BadSecureChannelIdInvalid (0x80220000)"
	case StatusBadNonceInvalid:
		return "BadNonceInvalid (0x80240000)"
	case StatusBadSessionIdInvalid:
		return "BadSessionIdInvalid (0x80250000)"
	case StatusBadSessionNotActivated:
		return "BadSessionNotActivated (0x80270000)"
	case StatusBadSubscriptionInvalid:
		return "BadSubscriptionIdInvalid (0x80280000)"
	case StatusBadNodeIdUnknown:
		return "BadNodeIdUnknown (0x80340000)"
	case StatusBadAttributeIdInvalid:
		return "BadAttributeIdInvalid (0x80350000)"
	case StatusBadNotReadable:
		return "BadNotReadable (0x803A0000)"
	case StatusBadNotWritable:
		return "BadNotWritable (0x803B0000)"
	case StatusBadOutOfRange:
		return "BadOutOfRange (0x803C0000)"
	case StatusBadMonitoredItemInvalid:
		return "BadMonitoredItemIdInvalid (0x80420000)"
	case StatusBadSecurityModeRejected:
		return "BadSecurityModeRejected (0x80540000)"
	case StatusBadSecurityPolicyRej:
		return "BadSecurityPolicyRejected (0x80550000)"
	case StatusBadNoMatch:
		return "BadNoMatch (0x806F0000)"
	case StatusBadWriteNotSupported:
		return "BadWriteNotSupported (0x80730000)"
	case StatusBadTypeMismatch:
		return "BadTypeMismatch (0x80740000)"
	case StatusBadNoSubscription:
		return "BadNoSubscription (0x80790000)"
	case StatusBadMessageNotAvailable:
		return "BadMessageNotAvailable (0x807B0000)"
	case StatusBadInvalidArgument:
		return "BadInvalidArgument (0x80AB0000)"
	default:
		return fmt.Sprintf("0x%08X", code)
	}
}

func ServiceName(id uint32) string {
	switch id {
	case IDServiceFault:
		return "ServiceFault"
	case IDFindServersReq, IDFindServersRes:
		return "FindServers"
	case IDGetEndpointsReq, IDGetEndpointsRes:
		return "GetEndpoints"
	case IDOpenSecureChannelReq, IDOpenSecureChannelRes:
		return "OpenSecureChannel"
	case IDCloseSecureChannelReq, IDCloseSecureChannelRes:
		return "CloseSecureChannel"
	case IDCreateSessionReq, IDCreateSessionRes:
		return "CreateSession"
	case IDActivateSessionReq, IDActivateSessionRes:
		return "ActivateSession"
	case IDCloseSessionReq, IDCloseSessionRes:
		return "CloseSession"
	case IDCancelReq, IDCancelRes:
		return "Cancel"
	case IDBrowseReq, IDBrowseRes:
		return "Browse"
	case IDBrowseNextReq, IDBrowseNextRes:
		return "BrowseNext"
	case IDTranslateBrowsePathsReq, IDTranslateBrowsePathsRes:
		return "TranslateBrowsePaths"
	case IDRegisterNodesReq, IDRegisterNodesRes:
		return "RegisterNodes"
	case IDUnregisterNodesReq, IDUnregisterNodesRes:
		return "UnregisterNodes"
	case IDReadReq, IDReadRes:
		return "Read"
	case IDWriteReq, IDWriteRes:
		return "Write"
	case IDHistoryReadReq, IDHistoryReadRes:
		return "HistoryRead"
	case IDCallReq, IDCallRes:
		return "Call"
	case IDCreateSubscriptionReq, IDCreateSubscriptionRes:
		return "CreateSubscription"
	case IDModifySubscriptionReq, IDModifySubscriptionRes:
		return "ModifySubscription"
	case IDSetPublishingModeReq, IDSetPublishingModeRes:
		return "SetPublishingMode"
	case IDCreateMonitoredItemsReq, IDCreateMonitoredItemsRes:
		return "CreateMonitoredItems"
	case IDModifyMonitoredItemsReq, IDModifyMonitoredItemsRes:
		return "ModifyMonitoredItems"
	case IDDeleteMonitoredItemsReq, IDDeleteMonitoredItemsRes:
		return "DeleteMonitoredItems"
	case IDPublishReq, IDPublishRes:
		return "Publish"
	case IDRepublishReq, IDRepublishRes:
		return "Republish"
	case IDDeleteSubscriptionsReq, IDDeleteSubscriptionsRes:
		return "DeleteSubscriptions"
	default:
		return fmt.Sprintf("Service(%d)", id)
	}
}
