package quic

import (
	"crypto/tls"
	"fmt"

	"protosim/core"
)

const (
	ProtocolID           = "quic"
	DefaultPort          = 4433
	ServerConfigFileName = "quic-server.json"
	CertDirName          = "quic-certs"
	DefaultALPN          = "protosim-quic"

	// QUICVersion1 is RFC 9000 v1.
	QUICVersion1 uint32 = 0x00000001
	// QUICVersionNegotiation is reserved per RFC 9000 §15.
	QUICVersionNegotiation uint32 = 0x00000000

	// MinInitialDatagramSize is RFC 9000 §14.1 minimum client Initial UDP payload size.
	MinInitialDatagramSize = 1200
	// MaxPacketPayloadSize keeps outgoing UDP datagrams safely within IPv6 minimum MTU.
	MaxPacketPayloadSize = 1200
	// MaxStreamChunkSize leaves room for 1-RTT header, PN, STREAM header, and 16B AEAD tag.
	MaxStreamChunkSize = 1100
	// MaxCryptoChunkSize leaves room for Long header, PN, CRYPTO header, and 16B AEAD tag.
	MaxCryptoChunkSize = 1080
	// MaxCIDLen is RFC 9000 §17.2 max connection ID length for v1.
	MaxCIDLen = 20
	// AEADTagLen is 16 bytes for all RFC 9001 §5.3 supported cipher suites.
	AEADTagLen = 16
	// HPSampleLen is 16 bytes for AES-ECB and ChaCha20 header protection.
	HPSampleLen = 16
)

// InitialSaltV1 is RFC 9001 §5.2 salt for QUIC v1 Initial secret derivation.
var InitialSaltV1 = []byte{
	0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
	0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
}

// EncLevel identifies QUIC packet number space / encryption level.
type EncLevel int

const (
	EncInitial     EncLevel = 0
	EncHandshake   EncLevel = 1
	EncApplication EncLevel = 2 // 1-RTT (shares PN space with 0-RTT)
	Enc0RTT        EncLevel = 3
)

func (e EncLevel) String() string {
	switch e {
	case EncInitial:
		return "Initial"
	case EncHandshake:
		return "Handshake"
	case EncApplication:
		return "1-RTT"
	case Enc0RTT:
		return "0-RTT"
	default:
		return "Unknown"
	}
}

// Long Header packet types (RFC 9000 §17.2 Table 5).
const (
	LongTypeInitial   uint8 = 0x00
	LongType0RTT      uint8 = 0x01
	LongTypeHandshake uint8 = 0x02
	LongTypeRetry     uint8 = 0x03
)

// Core QUIC Frame Type values (RFC 9000 §12.4 Table 3).
const (
	FramePadding            uint64 = 0x00
	FramePing               uint64 = 0x01
	FrameAck                uint64 = 0x02
	FrameAckECN             uint64 = 0x03
	FrameResetStream        uint64 = 0x04
	FrameStopSending        uint64 = 0x05
	FrameCrypto             uint64 = 0x06
	FrameNewToken           uint64 = 0x07
	FrameStreamBase         uint64 = 0x08
	FrameStreamEnd          uint64 = 0x0f
	FrameMaxData            uint64 = 0x10
	FrameMaxStreamData      uint64 = 0x11
	FrameMaxStreamsBidi     uint64 = 0x12
	FrameMaxStreamsUni      uint64 = 0x13
	FrameDataBlocked        uint64 = 0x14
	FrameStreamDataBlocked  uint64 = 0x15
	FrameStreamsBlockedBidi uint64 = 0x16
	FrameStreamsBlockedUni  uint64 = 0x17
	FrameNewConnectionID    uint64 = 0x18
	FrameRetireConnectionID uint64 = 0x19
	FramePathChallenge      uint64 = 0x1a
	FramePathResponse       uint64 = 0x1b
	FrameConnectionClose    uint64 = 0x1c
	FrameConnectionCloseApp uint64 = 0x1d
	FrameHandshakeDone      uint64 = 0x1e
)

// QUIC Transport Parameter IDs (RFC 9000 §18.2 Table 6).
const (
	TPOriginalDestConnID          uint64 = 0x00
	TPMaxIdleTimeout              uint64 = 0x01
	TPStatelessResetToken         uint64 = 0x02
	TPMaxUDPPayloadSize           uint64 = 0x03
	TPInitialMaxData              uint64 = 0x04
	TPInitialMaxStreamDataBidiLoc uint64 = 0x05
	TPInitialMaxStreamDataBidiRem uint64 = 0x06
	TPInitialMaxStreamDataUni     uint64 = 0x07
	TPInitialMaxStreamsBidi       uint64 = 0x08
	TPInitialMaxStreamsUni        uint64 = 0x09
	TPAckDelayExponent            uint64 = 0x0a
	TPMaxAckDelay                 uint64 = 0x0b
	TPDisableActiveMigration      uint64 = 0x0c
	TPPreferredAddress            uint64 = 0x0d
	TPActiveConnIDLimit           uint64 = 0x0e
	TPInitialSourceConnID         uint64 = 0x0f
	TPRetrySourceConnID           uint64 = 0x10
)

// QUIC Transport Error Codes (RFC 9000 §20.1).
const (
	ErrNoError                uint64 = 0x00
	ErrInternalError          uint64 = 0x01
	ErrConnectionRefused      uint64 = 0x02
	ErrFlowControlError       uint64 = 0x03
	ErrStreamLimitError       uint64 = 0x04
	ErrStreamStateError       uint64 = 0x05
	ErrFinalSizeError         uint64 = 0x06
	ErrFrameEncodingError     uint64 = 0x07
	ErrTransportParamError    uint64 = 0x08
	ErrConnIDLimitError       uint64 = 0x09
	ErrProtocolViolation      uint64 = 0x0a
	ErrInvalidToken           uint64 = 0x0b
	ErrApplicationError       uint64 = 0x0c
	ErrCryptoBufferExceeded   uint64 = 0x0d
	ErrKeyUpdateError         uint64 = 0x0e
	ErrAEADLimitReached       uint64 = 0x0f
	ErrNoViablePath           uint64 = 0x10
	ErrCryptoErrorBase        uint64 = 0x0100
	ErrNoApplicationProtocol  uint64 = 0x0178
)

// ErrorCodeText formats a QUIC transport error code with hex and Chinese explanation.
func ErrorCodeText(code uint64) string {
	switch code {
	case ErrNoError:
		return core.Tr("0x00 NO_ERROR（正常关闭）", "0x00 NO_ERROR")
	case ErrInternalError:
		return core.Tr("0x01 INTERNAL_ERROR（内部错误）", "0x01 INTERNAL_ERROR")
	case ErrConnectionRefused:
		return core.Tr("0x02 CONNECTION_REFUSED（服务端拒绝连接）", "0x02 CONNECTION_REFUSED")
	case ErrFlowControlError:
		return core.Tr("0x03 FLOW_CONTROL_ERROR（流控超限）", "0x03 FLOW_CONTROL_ERROR")
	case ErrStreamLimitError:
		return core.Tr("0x04 STREAM_LIMIT_ERROR（流数量超限）", "0x04 STREAM_LIMIT_ERROR")
	case ErrStreamStateError:
		return core.Tr("0x05 STREAM_STATE_ERROR（流状态错误）", "0x05 STREAM_STATE_ERROR")
	case ErrFinalSizeError:
		return core.Tr("0x06 FINAL_SIZE_ERROR（流最终长度不一致）", "0x06 FINAL_SIZE_ERROR")
	case ErrFrameEncodingError:
		return core.Tr("0x07 FRAME_ENCODING_ERROR（帧编码错误）", "0x07 FRAME_ENCODING_ERROR")
	case ErrTransportParamError:
		return core.Tr("0x08 TRANSPORT_PARAMETER_ERROR（传输参数错误）", "0x08 TRANSPORT_PARAMETER_ERROR")
	case ErrConnIDLimitError:
		return core.Tr("0x09 CONNECTION_ID_LIMIT_ERROR（连接 ID 数量超限）", "0x09 CONNECTION_ID_LIMIT_ERROR")
	case ErrProtocolViolation:
		return core.Tr("0x0A PROTOCOL_VIOLATION（违反协议规范）", "0x0A PROTOCOL_VIOLATION")
	case ErrInvalidToken:
		return core.Tr("0x0B INVALID_TOKEN（无效令牌）", "0x0B INVALID_TOKEN")
	case ErrApplicationError:
		return core.Tr("0x0C APPLICATION_ERROR（应用层错误）", "0x0C APPLICATION_ERROR")
	case ErrCryptoBufferExceeded:
		return core.Tr("0x0D CRYPTO_BUFFER_EXCEEDED（CRYPTO 缓冲超限）", "0x0D CRYPTO_BUFFER_EXCEEDED")
	case ErrKeyUpdateError:
		return core.Tr("0x0E KEY_UPDATE_ERROR（密钥更新错误）", "0x0E KEY_UPDATE_ERROR")
	case ErrAEADLimitReached:
		return core.Tr("0x0F AEAD_LIMIT_REACHED（AEAD 使用次数超限）", "0x0F AEAD_LIMIT_REACHED")
	case ErrNoViablePath:
		return core.Tr("0x10 NO_VIABLE_PATH（无可用网络路径）", "0x10 NO_VIABLE_PATH")
	case ErrNoApplicationProtocol:
		return core.Tr("0x0178 CRYPTO_ERROR(no_application_protocol)（ALPN 协商失败）", "0x0178 CRYPTO_ERROR(no_application_protocol)")
	default:
		if code >= 0x0100 && code <= 0x01ff {
			return fmt.Sprintf("0x%04X CRYPTO_ERROR(TLS Alert %d)", code, code-0x0100)
		}
		return fmt.Sprintf(core.Tr("0x%X UNKNOWN_ERROR（未知错误码）", "0x%X UNKNOWN_ERROR"), code)
	}
}

// CipherSuiteName returns the human-readable TLS 1.3 cipher suite name.
func CipherSuiteName(suite uint16) string {
	switch suite {
	case tls.TLS_AES_128_GCM_SHA256:
		return "TLS_AES_128_GCM_SHA256"
	case tls.TLS_AES_256_GCM_SHA384:
		return "TLS_AES_256_GCM_SHA384"
	case tls.TLS_CHACHA20_POLY1305_SHA256:
		return "TLS_CHACHA20_POLY1305_SHA256"
	case 0:
		return "AES-128-GCM(Initial)"
	default:
		return fmt.Sprintf("0x%04X", suite)
	}
}

// FrameTypeName returns the RFC 9000 name of a frame type.
func FrameTypeName(ft uint64) string {
	if ft >= FrameStreamBase && ft <= FrameStreamEnd {
		return "STREAM"
	}
	switch ft {
	case FramePadding:
		return "PADDING"
	case FramePing:
		return "PING"
	case FrameAck:
		return "ACK"
	case FrameAckECN:
		return "ACK_ECN"
	case FrameResetStream:
		return "RESET_STREAM"
	case FrameStopSending:
		return "STOP_SENDING"
	case FrameCrypto:
		return "CRYPTO"
	case FrameNewToken:
		return "NEW_TOKEN"
	case FrameMaxData:
		return "MAX_DATA"
	case FrameMaxStreamData:
		return "MAX_STREAM_DATA"
	case FrameMaxStreamsBidi:
		return "MAX_STREAMS_BIDI"
	case FrameMaxStreamsUni:
		return "MAX_STREAMS_UNI"
	case FrameDataBlocked:
		return "DATA_BLOCKED"
	case FrameStreamDataBlocked:
		return "STREAM_DATA_BLOCKED"
	case FrameStreamsBlockedBidi:
		return "STREAMS_BLOCKED_BIDI"
	case FrameStreamsBlockedUni:
		return "STREAMS_BLOCKED_UNI"
	case FrameNewConnectionID:
		return "NEW_CONNECTION_ID"
	case FrameRetireConnectionID:
		return "RETIRE_CONNECTION_ID"
	case FramePathChallenge:
		return "PATH_CHALLENGE"
	case FramePathResponse:
		return "PATH_RESPONSE"
	case FrameConnectionClose:
		return "CONNECTION_CLOSE"
	case FrameConnectionCloseApp:
		return "CONNECTION_CLOSE_APP"
	case FrameHandshakeDone:
		return "HANDSHAKE_DONE"
	default:
		return fmt.Sprintf("UNKNOWN(0x%X)", ft)
	}
}
