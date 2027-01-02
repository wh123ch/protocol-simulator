package someip

import (
	"fmt"

	"protosim/core"
)

const (
	ProtocolID           = "someip"
	ProtocolName         = "SOME/IP"
	ProtocolVersionStr   = "AUTOSAR R22-11 / SD"
	DefaultPort          = 30490
	DefaultSDMulticast   = "224.224.224.245"
	ServerConfigFileName = "someip-server.json"

	HeaderLen         = 16
	HeaderPart1Len    = 8 // ServiceID(2) + MethodID(2) + Length(4)
	HeaderPart2Len    = 8 // ClientID(2) + SessionID(2) + ProtoVer(1) + IfaceVer(1) + MsgType(1) + RetCode(1)
	TPHeaderLen       = 4
	SOMEIPProtoVer    = 0x01
	MaxMessagePayload = 1 << 20 // 1 MiB safe payload cap
	MaxLengthField    = HeaderPart2Len + MaxMessagePayload

	// Message Types (from Wireshark packet-someip.c)
	MsgTypeRequest         byte = 0x00
	MsgTypeRequestNoReturn byte = 0x01
	MsgTypeNotification    byte = 0x02
	MsgTypeResponse        byte = 0x80
	MsgTypeError           byte = 0x81

	MsgTypeAckMask     byte = 0x40
	MsgTypeTPMask      byte = 0x20
	MsgTypeFlagsMask   byte = 0x60
	MsgTypeNoFlagsMask byte = 0x9F

	// SOME/IP-TP header masks
	TPOffsetMask       uint32 = 0xFFFFFFF0
	TPFlagsMask        uint32 = 0x0000000F
	TPReservedMask     uint32 = 0x0000000E
	TPMoreSegmentsMask uint32 = 0x00000001

	// Return Codes (AUTOSAR / packet-someip.c)
	RetOK                    byte = 0x00
	RetNotOK                 byte = 0x01
	RetUnknownService        byte = 0x02
	RetUnknownMethod         byte = 0x03
	RetNotReady              byte = 0x04
	RetNotReachable          byte = 0x05
	RetTimeout               byte = 0x06
	RetWrongProtocolVersion  byte = 0x07
	RetWrongInterfaceVersion byte = 0x08
	RetMalformedMessage      byte = 0x09
	RetWrongMessageType      byte = 0x0A

	// SOME/IP-SD well-known IDs & header flags
	SDServiceID        uint16 = 0xFFFF
	SDMethodID         uint16 = 0x8100
	SDClientID         uint16 = 0x0000
	SDInterfaceVersion byte   = 0x01
	SDOtherServiceID   uint16 = 0xFFFE
	SDMinPayloadLen           = 12 // Flags(1) + Reserved(3) + EntriesLen(4) + OptionsLen(4)
	SDEntryLen                = 16
	SDOptionMinLen            = 3
	SDOptionIPv4Len           = 12
	SDOptionIPv6Len           = 24
	SDOptionLBLen             = 8
	SDMaxOptions              = 271

	SDFlagReboot          byte = 0x80
	SDFlagUnicast         byte = 0x40
	SDFlagExplicitInitReq byte = 0x20

	// SD Entry Types
	SDEntryFindService         byte = 0x00
	SDEntryOfferService        byte = 0x01 // TTL>0 Offer, TTL=0 StopOffer
	SDEntrySubscribeEventgroup byte = 0x06 // TTL>0 Subscribe, TTL=0 StopSubscribe
	SDEntrySubscribeAck        byte = 0x07 // TTL>0 Ack, TTL=0 Nack

	SDEventInitFlagMask byte = 0x80
	SDEventRes2Mask     byte = 0x70
	SDEventCounterMask  byte = 0x0F

	// SD Option Types
	SDOptionUnknown        byte = 0x00
	SDOptionConfiguration  byte = 0x01
	SDOptionLoadBalancing  byte = 0x02
	SDOptionIPv4Endpoint   byte = 0x04
	SDOptionIPv6Endpoint   byte = 0x06
	SDOptionIPv4Multicast  byte = 0x14
	SDOptionIPv6Multicast  byte = 0x16
	SDOptionIPv4SDEndpoint byte = 0x24
	SDOptionIPv6SDEndpoint byte = 0x26

	// L4 Transport Protocol numbers for SD Endpoint options
	L4ProtoTCP byte = 6
	L4ProtoUDP byte = 17

	// Wildcards used in SD FindService
	SDAnyServiceID    uint16 = 0xFFFF
	SDAnyInstanceID   uint16 = 0xFFFF
	SDAnyEventgroupID uint16 = 0xFFFF
	SDAnyMajorVer     byte   = 0xFF
	SDAnyMinorVer     uint32 = 0xFFFFFFFF

	// Event ID marker bit (MSB of MethodID/EventID)
	EventIDBitMask uint16 = 0x8000
)

func IsValidBaseMessageType(mt byte) bool {
	base := mt & MsgTypeNoFlagsMask
	switch base {
	case MsgTypeRequest, MsgTypeRequestNoReturn, MsgTypeNotification, MsgTypeResponse, MsgTypeError:
		return true
	default:
		return false
	}
}

func MessageTypeName(mt byte) string {
	base := mt & MsgTypeNoFlagsMask
	var name string
	switch base {
	case MsgTypeRequest:
		name = "REQUEST"
	case MsgTypeRequestNoReturn:
		name = "REQUEST_NO_RETURN"
	case MsgTypeNotification:
		name = "NOTIFICATION"
	case MsgTypeResponse:
		name = "RESPONSE"
	case MsgTypeError:
		name = "ERROR"
	default:
		name = fmt.Sprintf("UNKNOWN(0x%02X)", mt)
	}
	if mt&MsgTypeAckMask != 0 && IsValidBaseMessageType(mt) {
		name += "+ACK"
	}
	if mt&MsgTypeTPMask != 0 && IsValidBaseMessageType(mt) {
		name += "+TP"
	}
	return name
}

func ReturnCodeName(rc byte) string {
	switch rc {
	case RetOK:
		return "E_OK"
	case RetNotOK:
		return "E_NOT_OK"
	case RetUnknownService:
		return "E_UNKNOWN_SERVICE"
	case RetUnknownMethod:
		return "E_UNKNOWN_METHOD"
	case RetNotReady:
		return "E_NOT_READY"
	case RetNotReachable:
		return "E_NOT_REACHABLE"
	case RetTimeout:
		return "E_TIMEOUT"
	case RetWrongProtocolVersion:
		return "E_WRONG_PROTOCOL_VERSION"
	case RetWrongInterfaceVersion:
		return "E_WRONG_INTERFACE_VERSION"
	case RetMalformedMessage:
		return "E_MALFORMED_MESSAGE"
	case RetWrongMessageType:
		return "E_WRONG_MESSAGE_TYPE"
	default:
		return fmt.Sprintf("UNKNOWN(0x%02X)", rc)
	}
}

func ReturnCodeDesc(rc byte) string {
	switch rc {
	case RetOK:
		return core.Tr("0x00 E_OK (成功)", "0x00 E_OK (Success)")
	case RetNotOK:
		return core.Tr("0x01 E_NOT_OK (通用错误)", "0x01 E_NOT_OK (Unspecified error)")
	case RetUnknownService:
		return core.Tr("0x02 E_UNKNOWN_SERVICE (未知服务)", "0x02 E_UNKNOWN_SERVICE (Unknown Service)")
	case RetUnknownMethod:
		return core.Tr("0x03 E_UNKNOWN_METHOD (未知方法/事件)", "0x03 E_UNKNOWN_METHOD (Unknown Method/Event)")
	case RetNotReady:
		return core.Tr("0x04 E_NOT_READY (服务未就绪)", "0x04 E_NOT_READY (Not Ready)")
	case RetNotReachable:
		return core.Tr("0x05 E_NOT_REACHABLE (不可达)", "0x05 E_NOT_REACHABLE (Not Reachable)")
	case RetTimeout:
		return core.Tr("0x06 E_TIMEOUT (超时)", "0x06 E_TIMEOUT (Timeout)")
	case RetWrongProtocolVersion:
		return core.Tr("0x07 E_WRONG_PROTOCOL_VERSION (协议版本错误)", "0x07 E_WRONG_PROTOCOL_VERSION (Wrong Protocol Version)")
	case RetWrongInterfaceVersion:
		return core.Tr("0x08 E_WRONG_INTERFACE_VERSION (接口版本错误)", "0x08 E_WRONG_INTERFACE_VERSION (Wrong Interface Version)")
	case RetMalformedMessage:
		return core.Tr("0x09 E_MALFORMED_MESSAGE (报文格式错误)", "0x09 E_MALFORMED_MESSAGE (Malformed Message)")
	case RetWrongMessageType:
		return core.Tr("0x0A E_WRONG_MESSAGE_TYPE (消息类型错误)", "0x0A E_WRONG_MESSAGE_TYPE (Wrong Message Type)")
	default:
		return fmt.Sprintf(core.Tr("0x%02X 未知返回码", "0x%02X Unknown Return Code"), rc)
	}
}

func SDEntryTypeName(entryType byte, ttl uint32) string {
	if ttl == 0 {
		switch entryType {
		case SDEntryOfferService:
			return "StopOfferService"
		case SDEntrySubscribeEventgroup:
			return "StopSubscribeEventgroup"
		case SDEntrySubscribeAck:
			return "SubscribeEventgroupNack"
		case SDEntryFindService:
			return "FindService(TTL=0)"
		default:
			return fmt.Sprintf("Unknown(0x%02X,TTL=0)", entryType)
		}
	}
	switch entryType {
	case SDEntryFindService:
		return "FindService"
	case SDEntryOfferService:
		return "OfferService"
	case SDEntrySubscribeEventgroup:
		return "SubscribeEventgroup"
	case SDEntrySubscribeAck:
		return "SubscribeEventgroupAck"
	default:
		return fmt.Sprintf("Unknown(0x%02X)", entryType)
	}
}

func SDOptionTypeName(optType byte) string {
	switch optType {
	case SDOptionConfiguration:
		return "Configuration"
	case SDOptionLoadBalancing:
		return "LoadBalancing"
	case SDOptionIPv4Endpoint:
		return "IPv4 Endpoint"
	case SDOptionIPv6Endpoint:
		return "IPv6 Endpoint"
	case SDOptionIPv4Multicast:
		return "IPv4 Multicast"
	case SDOptionIPv6Multicast:
		return "IPv6 Multicast"
	case SDOptionIPv4SDEndpoint:
		return "IPv4 SD Endpoint"
	case SDOptionIPv6SDEndpoint:
		return "IPv6 SD Endpoint"
	default:
		return fmt.Sprintf("Unknown(0x%02X)", optType)
	}
}

func L4ProtoName(proto byte) string {
	switch proto {
	case L4ProtoTCP:
		return "TCP"
	case L4ProtoUDP:
		return "UDP"
	default:
		return fmt.Sprintf("Proto(%d)", proto)
	}
}

func IsSDHeader(h Header) bool {
	return h.ServiceID == SDServiceID && h.MethodID == SDMethodID
}

func IsEventID(methodOrEventID uint16) bool {
	return methodOrEventID&EventIDBitMask != 0
}
