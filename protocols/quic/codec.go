package quic

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"

	"protosim/core"
)

const MaxVarInt uint64 = (1 << 62) - 1

// VarIntLen returns the minimum encoded byte length of v per RFC 9000 §16.
func VarIntLen(v uint64) int {
	switch {
	case v <= 63:
		return 1
	case v <= 16383:
		return 2
	case v <= 1073741823:
		return 4
	default:
		return 8
	}
}

// AppendVarInt appends a QUIC variable-length integer to dst.
func AppendVarInt(dst []byte, v uint64) []byte {
	switch {
	case v <= 63:
		return append(dst, byte(v))
	case v <= 16383:
		return append(dst, byte(0x40|(v>>8)), byte(v))
	case v <= 1073741823:
		return append(dst,
			byte(0x80|(v>>24)),
			byte(v>>16),
			byte(v>>8),
			byte(v),
		)
	default:
		if v > MaxVarInt {
			v = MaxVarInt
		}
		return append(dst,
			byte(0xc0|(v>>56)),
			byte(v>>48),
			byte(v>>40),
			byte(v>>32),
			byte(v>>24),
			byte(v>>16),
			byte(v>>8),
			byte(v),
		)
	}
}

// ReadVarInt decodes a QUIC variable-length integer starting at b[0].
func ReadVarInt(b []byte) (val uint64, n int, err error) {
	if len(b) == 0 {
		return 0, 0, errors.New(core.Tr("变长整数缓冲区为空", "Varint buffer is empty"))
	}
	prefix := b[0] >> 6
	length := 1 << prefix
	if len(b) < length {
		return 0, 0, fmt.Errorf(core.Tr("变长整数被截断: 需要 %dB, 实际 %dB", "Varint truncated: need %dB, got %dB"), length, len(b))
	}
	v := uint64(b[0] & 0x3f)
	for i := 1; i < length; i++ {
		v = (v << 8) | uint64(b[i])
	}
	return v, length, nil
}

// EncodePacketNumber chooses the packet number length (1..4B) per RFC 9000 §17.1 / Appendix A.2.
// largestAcked < 0 indicates no packet has been acknowledged yet in this PN space.
func EncodePacketNumber(fullPN uint64, largestAcked int64) (encoded []byte, pnLen int) {
	var numUnacked uint64
	if largestAcked < 0 {
		numUnacked = fullPN + 1
	} else if fullPN > uint64(largestAcked) {
		numUnacked = fullPN - uint64(largestAcked)
	} else {
		numUnacked = 1
	}
	minBits := bits.Len64(numUnacked) + 1
	if minBits <= 8 {
		pnLen = 1
	} else if minBits <= 16 {
		pnLen = 2
	} else if minBits <= 24 {
		pnLen = 3
	} else {
		pnLen = 4
	}
	buf := make([]byte, pnLen)
	for i := 0; i < pnLen; i++ {
		buf[pnLen-1-i] = byte(fullPN >> (8 * i))
	}
	return buf, pnLen
}

// DecodePacketNumber reconstructs the full packet number per RFC 9000 Appendix A.3.
// largestPN < 0 means no prior packet was received in this space.
func DecodePacketNumber(largestPN int64, truncatedPN uint64, pnNBits int) uint64 {
	var expectedPN uint64
	if largestPN >= 0 {
		expectedPN = uint64(largestPN) + 1
	}
	pnWin := uint64(1) << uint(pnNBits)
	pnHWin := pnWin / 2
	pnMask := pnWin - 1
	candidatePN := (expectedPN &^ pnMask) | (truncatedPN & pnMask)
	if candidatePN+pnHWin <= expectedPN && candidatePN < (uint64(1)<<62)-pnWin {
		return candidatePN + pnWin
	}
	if candidatePN > expectedPN+pnHWin && candidatePN >= pnWin {
		return candidatePN - pnWin
	}
	return candidatePN
}

// TransportParams models core RFC 9000 §18.2 transport parameters.
type TransportParams struct {
	OriginalDestConnID          []byte
	HasOriginalDestConnID       bool
	MaxIdleTimeoutMs            uint64
	StatelessResetToken         []byte
	MaxUDPPayloadSize           uint64
	HasMaxUDPPayloadSize        bool
	InitialMaxData              uint64
	InitialMaxStreamDataBidiLoc uint64
	InitialMaxStreamDataBidiRem uint64
	InitialMaxStreamDataUni     uint64
	InitialMaxStreamsBidi       uint64
	InitialMaxStreamsUni        uint64
	AckDelayExponent            uint64
	HasAckDelayExponent         bool
	MaxAckDelayMs               uint64
	HasMaxAckDelay              bool
	DisableActiveMigration      bool
	ActiveConnIDLimit           uint64
	HasActiveConnIDLimit        bool
	InitialSourceConnID         []byte
	HasInitialSourceConnID      bool
	RetrySourceConnID           []byte
	HasRetrySourceConnID        bool
	RawUnknownCount             int
}

func appendTPBytes(dst []byte, id uint64, val []byte) []byte {
	dst = AppendVarInt(dst, id)
	dst = AppendVarInt(dst, uint64(len(val)))
	return append(dst, val...)
}

func appendTPVarInt(dst []byte, id, val uint64) []byte {
	var tmp [8]byte
	encoded := AppendVarInt(tmp[:0], val)
	return appendTPBytes(dst, id, encoded)
}

// EncodeTransportParams serializes transport parameters per RFC 9000 §18.
func EncodeTransportParams(tp TransportParams, isServer bool) []byte {
	var out []byte
	if isServer && tp.HasOriginalDestConnID {
		out = appendTPBytes(out, TPOriginalDestConnID, tp.OriginalDestConnID)
	}
	if tp.MaxIdleTimeoutMs > 0 {
		out = appendTPVarInt(out, TPMaxIdleTimeout, tp.MaxIdleTimeoutMs)
	}
	if isServer && len(tp.StatelessResetToken) == 16 {
		out = appendTPBytes(out, TPStatelessResetToken, tp.StatelessResetToken)
	}
	if tp.HasMaxUDPPayloadSize && tp.MaxUDPPayloadSize >= 1200 {
		out = appendTPVarInt(out, TPMaxUDPPayloadSize, tp.MaxUDPPayloadSize)
	}
	if tp.InitialMaxData > 0 {
		out = appendTPVarInt(out, TPInitialMaxData, tp.InitialMaxData)
	}
	if tp.InitialMaxStreamDataBidiLoc > 0 {
		out = appendTPVarInt(out, TPInitialMaxStreamDataBidiLoc, tp.InitialMaxStreamDataBidiLoc)
	}
	if tp.InitialMaxStreamDataBidiRem > 0 {
		out = appendTPVarInt(out, TPInitialMaxStreamDataBidiRem, tp.InitialMaxStreamDataBidiRem)
	}
	if tp.InitialMaxStreamDataUni > 0 {
		out = appendTPVarInt(out, TPInitialMaxStreamDataUni, tp.InitialMaxStreamDataUni)
	}
	if tp.InitialMaxStreamsBidi > 0 {
		out = appendTPVarInt(out, TPInitialMaxStreamsBidi, tp.InitialMaxStreamsBidi)
	}
	if tp.InitialMaxStreamsUni > 0 {
		out = appendTPVarInt(out, TPInitialMaxStreamsUni, tp.InitialMaxStreamsUni)
	}
	if tp.HasAckDelayExponent {
		out = appendTPVarInt(out, TPAckDelayExponent, tp.AckDelayExponent)
	}
	if tp.HasMaxAckDelay {
		out = appendTPVarInt(out, TPMaxAckDelay, tp.MaxAckDelayMs)
	}
	if tp.DisableActiveMigration {
		out = appendTPBytes(out, TPDisableActiveMigration, nil)
	}
	if tp.HasActiveConnIDLimit && tp.ActiveConnIDLimit >= 2 {
		out = appendTPVarInt(out, TPActiveConnIDLimit, tp.ActiveConnIDLimit)
	}
	if tp.HasInitialSourceConnID {
		out = appendTPBytes(out, TPInitialSourceConnID, tp.InitialSourceConnID)
	}
	if isServer && tp.HasRetrySourceConnID {
		out = appendTPBytes(out, TPRetrySourceConnID, tp.RetrySourceConnID)
	}
	return out
}

// DecodeTransportParams parses and validates RFC 9000 §18.2 transport parameters.
func DecodeTransportParams(raw []byte, peerIsServer bool) (TransportParams, error) {
	tp := TransportParams{
		MaxUDPPayloadSize: 65527,
		AckDelayExponent:  3,
		MaxAckDelayMs:     25,
		ActiveConnIDLimit: 2,
	}
	seen := make(map[uint64]bool)
	pos := 0
	for pos < len(raw) {
		id, n, err := ReadVarInt(raw[pos:])
		if err != nil {
			return tp, fmt.Errorf(core.Tr("传输参数 ID 解析失败: %w", "Failed to parse transport parameter ID: %w"), err)
		}
		pos += n
		if seen[id] {
			return tp, fmt.Errorf(core.Tr("重复传输参数 ID 0x%X", "Duplicate transport parameter ID 0x%X"), id)
		}
		seen[id] = true

		l, ln, err := ReadVarInt(raw[pos:])
		if err != nil {
			return tp, fmt.Errorf(core.Tr("传输参数 0x%X 长度解析失败: %w", "Failed to parse transport parameter 0x%X length: %w"), id, err)
		}
		pos += ln
		if uint64(len(raw)-pos) < l {
			return tp, fmt.Errorf(core.Tr("传输参数 0x%X 值被截断", "Transport parameter 0x%X value truncated"), id)
		}
		val := raw[pos : pos+int(l)]
		pos += int(l)

		if !peerIsServer {
			switch id {
			case TPOriginalDestConnID, TPPreferredAddress, TPRetrySourceConnID, TPStatelessResetToken:
				return tp, fmt.Errorf(core.Tr("客户端禁止发送服务端专属传输参数 0x%X", "Client must not send server-only transport parameter 0x%X"), id)
			}
		}

		readExactVarInt := func() (uint64, error) {
			v, vn, verr := ReadVarInt(val)
			if verr != nil || vn != len(val) {
				return 0, fmt.Errorf(core.Tr("传输参数 0x%X 整数编码非法", "Invalid integer encoding for transport parameter 0x%X"), id)
			}
			return v, nil
		}

		switch id {
		case TPOriginalDestConnID:
			tp.OriginalDestConnID = append([]byte(nil), val...)
			tp.HasOriginalDestConnID = true
		case TPMaxIdleTimeout:
			v, verr := readExactVarInt()
			if verr != nil {
				return tp, verr
			}
			tp.MaxIdleTimeoutMs = v
		case TPStatelessResetToken:
			if len(val) != 16 {
				return tp, errors.New(core.Tr("stateless_reset_token 长度必须为 16 字节", "stateless_reset_token must be 16 bytes"))
			}
			tp.StatelessResetToken = append([]byte(nil), val...)
		case TPMaxUDPPayloadSize:
			v, verr := readExactVarInt()
			if verr != nil || v < 1200 {
				return tp, errors.New(core.Tr("max_udp_payload_size 必须 >= 1200", "max_udp_payload_size must be >= 1200"))
			}
			tp.MaxUDPPayloadSize = v
			tp.HasMaxUDPPayloadSize = true
		case TPInitialMaxData:
			v, verr := readExactVarInt()
			if verr != nil {
				return tp, verr
			}
			tp.InitialMaxData = v
		case TPInitialMaxStreamDataBidiLoc:
			v, verr := readExactVarInt()
			if verr != nil {
				return tp, verr
			}
			tp.InitialMaxStreamDataBidiLoc = v
		case TPInitialMaxStreamDataBidiRem:
			v, verr := readExactVarInt()
			if verr != nil {
				return tp, verr
			}
			tp.InitialMaxStreamDataBidiRem = v
		case TPInitialMaxStreamDataUni:
			v, verr := readExactVarInt()
			if verr != nil {
				return tp, verr
			}
			tp.InitialMaxStreamDataUni = v
		case TPInitialMaxStreamsBidi:
			v, verr := readExactVarInt()
			if verr != nil || v > (1<<60) {
				return tp, errors.New(core.Tr("initial_max_streams_bidi 超出范围", "initial_max_streams_bidi out of range"))
			}
			tp.InitialMaxStreamsBidi = v
		case TPInitialMaxStreamsUni:
			v, verr := readExactVarInt()
			if verr != nil || v > (1<<60) {
				return tp, errors.New(core.Tr("initial_max_streams_uni 超出范围", "initial_max_streams_uni out of range"))
			}
			tp.InitialMaxStreamsUni = v
		case TPAckDelayExponent:
			v, verr := readExactVarInt()
			if verr != nil || v > 20 {
				return tp, errors.New(core.Tr("ack_delay_exponent 必须 <= 20", "ack_delay_exponent must be <= 20"))
			}
			tp.AckDelayExponent = v
			tp.HasAckDelayExponent = true
		case TPMaxAckDelay:
			v, verr := readExactVarInt()
			if verr != nil || v >= (1<<14) {
				return tp, errors.New(core.Tr("max_ack_delay 必须 < 16384", "max_ack_delay must be < 16384"))
			}
			tp.MaxAckDelayMs = v
			tp.HasMaxAckDelay = true
		case TPDisableActiveMigration:
			if len(val) != 0 {
				return tp, errors.New(core.Tr("disable_active_migration 必须为空值", "disable_active_migration must be empty"))
			}
			tp.DisableActiveMigration = true
		case TPActiveConnIDLimit:
			v, verr := readExactVarInt()
			if verr != nil || v < 2 {
				return tp, errors.New(core.Tr("active_connection_id_limit 必须 >= 2", "active_connection_id_limit must be >= 2"))
			}
			tp.ActiveConnIDLimit = v
			tp.HasActiveConnIDLimit = true
		case TPInitialSourceConnID:
			tp.InitialSourceConnID = append([]byte(nil), val...)
			tp.HasInitialSourceConnID = true
		case TPRetrySourceConnID:
			tp.RetrySourceConnID = append([]byte(nil), val...)
			tp.HasRetrySourceConnID = true
		default:
			tp.RawUnknownCount++
		}
	}
	return tp, nil
}

// AckRange represents an RFC 9000 §19.3.1 Gap + ACK Range Length pair.
type AckRange struct {
	Gap    uint64
	Length uint64
}

// Frame is a decoded RFC 9000 §19 QUIC frame.
type Frame struct {
	Type uint64

	// PADDING
	PadLen int

	// ACK / ACK_ECN
	LargestAck uint64
	AckDelay   uint64
	FirstRange uint64
	AckRanges  []AckRange
	HasECN     bool
	ECT0       uint64
	ECT1       uint64
	ECNCE      uint64

	// CRYPTO / STREAM / NEW_TOKEN / RESET_STREAM / STOP_SENDING
	StreamID  uint64
	Offset    uint64
	Data      []byte
	Fin       bool
	HasOff    bool
	HasLen    bool
	ErrorCode uint64
	FinalSize uint64

	// Flow control / Stream limit
	MaxVal uint64

	// NEW_CONNECTION_ID / RETIRE_CONNECTION_ID
	SeqNum        uint64
	RetirePriorTo uint64
	ConnID        []byte
	ResetToken    [16]byte

	// PATH_CHALLENGE / PATH_RESPONSE
	PathData [8]byte

	// CONNECTION_CLOSE
	IsAppClose bool
	FrameType  uint64
	Reason     string
}

// IsAckEliciting returns true if the frame triggers an ACK per RFC 9000 §13.2.
func (f Frame) IsAckEliciting() bool {
	switch f.Type {
	case FramePadding, FrameAck, FrameAckECN, FrameConnectionClose, FrameConnectionCloseApp:
		return false
	default:
		return true
	}
}

// AnyAckEliciting reports whether any frame in frames is ack-eliciting.
func AnyAckEliciting(frames []Frame) bool {
	for _, f := range frames {
		if f.IsAckEliciting() {
			return true
		}
	}
	return false
}

// EncodeFrame appends a single QUIC frame to dst.
func EncodeFrame(dst []byte, f Frame) []byte {
	switch {
	case f.Type == FramePadding:
		n := f.PadLen
		if n <= 0 {
			n = 1
		}
		for i := 0; i < n; i++ {
			dst = append(dst, 0x00)
		}
		return dst

	case f.Type == FramePing:
		return append(dst, byte(FramePing))

	case f.Type == FrameAck || f.Type == FrameAckECN:
		ft := FrameAck
		if f.HasECN {
			ft = FrameAckECN
		}
		dst = AppendVarInt(dst, ft)
		dst = AppendVarInt(dst, f.LargestAck)
		dst = AppendVarInt(dst, f.AckDelay)
		dst = AppendVarInt(dst, uint64(len(f.AckRanges)))
		dst = AppendVarInt(dst, f.FirstRange)
		for _, r := range f.AckRanges {
			dst = AppendVarInt(dst, r.Gap)
			dst = AppendVarInt(dst, r.Length)
		}
		if f.HasECN {
			dst = AppendVarInt(dst, f.ECT0)
			dst = AppendVarInt(dst, f.ECT1)
			dst = AppendVarInt(dst, f.ECNCE)
		}
		return dst

	case f.Type == FrameResetStream:
		dst = AppendVarInt(dst, FrameResetStream)
		dst = AppendVarInt(dst, f.StreamID)
		dst = AppendVarInt(dst, f.ErrorCode)
		return AppendVarInt(dst, f.FinalSize)

	case f.Type == FrameStopSending:
		dst = AppendVarInt(dst, FrameStopSending)
		dst = AppendVarInt(dst, f.StreamID)
		return AppendVarInt(dst, f.ErrorCode)

	case f.Type == FrameCrypto:
		dst = AppendVarInt(dst, FrameCrypto)
		dst = AppendVarInt(dst, f.Offset)
		dst = AppendVarInt(dst, uint64(len(f.Data)))
		return append(dst, f.Data...)

	case f.Type == FrameNewToken:
		dst = AppendVarInt(dst, FrameNewToken)
		dst = AppendVarInt(dst, uint64(len(f.Data)))
		return append(dst, f.Data...)

	case f.Type >= FrameStreamBase && f.Type <= FrameStreamEnd:
		ft := FrameStreamBase
		if f.Offset > 0 || f.HasOff {
			ft |= 0x04
		}
		// Always set LEN bit when composing frames so multi-frame packets stay unambiguous.
		ft |= 0x02
		if f.Fin {
			ft |= 0x01
		}
		dst = append(dst, byte(ft))
		dst = AppendVarInt(dst, f.StreamID)
		if ft&0x04 != 0 {
			dst = AppendVarInt(dst, f.Offset)
		}
		dst = AppendVarInt(dst, uint64(len(f.Data)))
		return append(dst, f.Data...)

	case f.Type == FrameMaxData, f.Type == FrameMaxStreamsBidi, f.Type == FrameMaxStreamsUni,
		f.Type == FrameDataBlocked, f.Type == FrameStreamsBlockedBidi, f.Type == FrameStreamsBlockedUni:
		dst = AppendVarInt(dst, f.Type)
		return AppendVarInt(dst, f.MaxVal)

	case f.Type == FrameMaxStreamData, f.Type == FrameStreamDataBlocked:
		dst = AppendVarInt(dst, f.Type)
		dst = AppendVarInt(dst, f.StreamID)
		return AppendVarInt(dst, f.MaxVal)

	case f.Type == FrameNewConnectionID:
		dst = AppendVarInt(dst, FrameNewConnectionID)
		dst = AppendVarInt(dst, f.SeqNum)
		dst = AppendVarInt(dst, f.RetirePriorTo)
		dst = append(dst, byte(len(f.ConnID)))
		dst = append(dst, f.ConnID...)
		return append(dst, f.ResetToken[:]...)

	case f.Type == FrameRetireConnectionID:
		dst = AppendVarInt(dst, FrameRetireConnectionID)
		return AppendVarInt(dst, f.SeqNum)

	case f.Type == FramePathChallenge, f.Type == FramePathResponse:
		dst = AppendVarInt(dst, f.Type)
		return append(dst, f.PathData[:]...)

	case f.Type == FrameConnectionClose || f.Type == FrameConnectionCloseApp:
		ft := FrameConnectionClose
		if f.IsAppClose || f.Type == FrameConnectionCloseApp {
			ft = FrameConnectionCloseApp
		}
		dst = AppendVarInt(dst, ft)
		dst = AppendVarInt(dst, f.ErrorCode)
		if ft == FrameConnectionClose {
			dst = AppendVarInt(dst, f.FrameType)
		}
		rb := []byte(f.Reason)
		dst = AppendVarInt(dst, uint64(len(rb)))
		return append(dst, rb...)

	case f.Type == FrameHandshakeDone:
		return append(dst, byte(FrameHandshakeDone))

	default:
		return dst
	}
}

// EncodeFrames serializes a slice of frames into a packet payload.
func EncodeFrames(frames []Frame) []byte {
	var out []byte
	for _, f := range frames {
		out = EncodeFrame(out, f)
	}
	return out
}

// DecodeFrames parses all QUIC frames inside a decrypted packet payload.
func DecodeFrames(payload []byte) ([]Frame, error) {
	if len(payload) == 0 {
		return nil, errors.New(core.Tr("空帧载荷（PROTOCOL_VIOLATION）", "Empty frame payload (PROTOCOL_VIOLATION)"))
	}
	var frames []Frame
	pos := 0
	for pos < len(payload) {
		// Collapse consecutive PADDING bytes into a single Frame entry for readable logs.
		if payload[pos] == 0x00 {
			start := pos
			for pos < len(payload) && payload[pos] == 0x00 {
				pos++
			}
			frames = append(frames, Frame{Type: FramePadding, PadLen: pos - start})
			continue
		}
		ft, fn, err := ReadVarInt(payload[pos:])
		if err != nil {
			return frames, fmt.Errorf(core.Tr("帧类型解析失败: %w", "Failed to parse frame type: %w"), err)
		}
		pos += fn
		f := Frame{Type: ft}

		switch {
		case ft == FramePing || ft == FrameHandshakeDone:
			frames = append(frames, f)

		case ft == FrameAck || ft == FrameAckECN:
			largest, n1, err := ReadVarInt(payload[pos:])
			if err != nil {
				return frames, fmt.Errorf(core.Tr("ACK Largest 解析失败: %w", "Failed to parse ACK Largest: %w"), err)
			}
			pos += n1
			delay, n2, err := ReadVarInt(payload[pos:])
			if err != nil {
				return frames, fmt.Errorf(core.Tr("ACK Delay 解析失败: %w", "Failed to parse ACK Delay: %w"), err)
			}
			pos += n2
			rcnt, n3, err := ReadVarInt(payload[pos:])
			if err != nil {
				return frames, fmt.Errorf(core.Tr("ACK RangeCount 解析失败: %w", "Failed to parse ACK RangeCount: %w"), err)
			}
			pos += n3
			first, n4, err := ReadVarInt(payload[pos:])
			if err != nil {
				return frames, fmt.Errorf(core.Tr("ACK FirstRange 解析失败: %w", "Failed to parse ACK FirstRange: %w"), err)
			}
			pos += n4
			if first > largest {
				return frames, errors.New(core.Tr("ACK FirstRange 大于 LargestAck", "ACK FirstRange exceeds LargestAck"))
			}
			f.LargestAck, f.AckDelay, f.FirstRange = largest, delay, first
			if rcnt > 256 {
				return frames, errors.New(core.Tr("ACK RangeCount 过多", "Too many ACK ranges"))
			}
			smallest := largest - first
			for i := uint64(0); i < rcnt; i++ {
				gap, ng, err := ReadVarInt(payload[pos:])
				if err != nil {
					return frames, fmt.Errorf(core.Tr("ACK Gap 解析失败: %w", "Failed to parse ACK Gap: %w"), err)
				}
				pos += ng
				rlen, nr, err := ReadVarInt(payload[pos:])
				if err != nil {
					return frames, fmt.Errorf(core.Tr("ACK RangeLen 解析失败: %w", "Failed to parse ACK RangeLen: %w"), err)
				}
				pos += nr
				if smallest < gap+2 {
					return frames, errors.New(core.Tr("ACK Gap 越界（负包号）", "ACK Gap out of range (negative PN)"))
				}
				rLargest := smallest - gap - 2
				if rlen > rLargest {
					return frames, errors.New(core.Tr("ACK RangeLen 越界（负包号）", "ACK RangeLen out of range (negative PN)"))
				}
				smallest = rLargest - rlen
				f.AckRanges = append(f.AckRanges, AckRange{Gap: gap, Length: rlen})
			}
			if ft == FrameAckECN {
				f.HasECN = true
				for _, dstPtr := range []*uint64{&f.ECT0, &f.ECT1, &f.ECNCE} {
					v, vn, verr := ReadVarInt(payload[pos:])
					if verr != nil {
						return frames, fmt.Errorf(core.Tr("ACK ECN 计数解析失败: %w", "Failed to parse ACK ECN counter: %w"), verr)
					}
					pos += vn
					*dstPtr = v
				}
			}
			frames = append(frames, f)

		case ft == FrameResetStream:
			sid, n1, err := ReadVarInt(payload[pos:])
			if err != nil {
				return frames, err
			}
			pos += n1
			ec, n2, err := ReadVarInt(payload[pos:])
			if err != nil {
				return frames, err
			}
			pos += n2
			fs, n3, err := ReadVarInt(payload[pos:])
			if err != nil {
				return frames, err
			}
			pos += n3
			f.StreamID, f.ErrorCode, f.FinalSize = sid, ec, fs
			frames = append(frames, f)

		case ft == FrameStopSending:
			sid, n1, err := ReadVarInt(payload[pos:])
			if err != nil {
				return frames, err
			}
			pos += n1
			ec, n2, err := ReadVarInt(payload[pos:])
			if err != nil {
				return frames, err
			}
			pos += n2
			f.StreamID, f.ErrorCode = sid, ec
			frames = append(frames, f)

		case ft == FrameCrypto:
			off, n1, err := ReadVarInt(payload[pos:])
			if err != nil {
				return frames, fmt.Errorf(core.Tr("CRYPTO Offset 解析失败: %w", "Failed to parse CRYPTO Offset: %w"), err)
			}
			pos += n1
			ln, n2, err := ReadVarInt(payload[pos:])
			if err != nil {
				return frames, fmt.Errorf(core.Tr("CRYPTO Length 解析失败: %w", "Failed to parse CRYPTO Length: %w"), err)
			}
			pos += n2
			if uint64(len(payload)-pos) < ln {
				return frames, fmt.Errorf(core.Tr("CRYPTO 数据截断: 需要 %dB, 剩余 %dB", "CRYPTO data truncated: need %dB, remaining %dB"), ln, len(payload)-pos)
			}
			f.Offset = off
			f.Data = append([]byte(nil), payload[pos:pos+int(ln)]...)
			pos += int(ln)
			frames = append(frames, f)

		case ft == FrameNewToken:
			ln, n1, err := ReadVarInt(payload[pos:])
			if err != nil || ln == 0 || uint64(len(payload)-pos-n1) < ln {
				return frames, errors.New(core.Tr("NEW_TOKEN 编码非法", "Invalid NEW_TOKEN encoding"))
			}
			pos += n1
			f.Data = append([]byte(nil), payload[pos:pos+int(ln)]...)
			pos += int(ln)
			frames = append(frames, f)

		case ft >= FrameStreamBase && ft <= FrameStreamEnd:
			f.HasOff = (ft & 0x04) != 0
			f.HasLen = (ft & 0x02) != 0
			f.Fin = (ft & 0x01) != 0
			sid, n1, err := ReadVarInt(payload[pos:])
			if err != nil {
				return frames, fmt.Errorf(core.Tr("STREAM ID 解析失败: %w", "Failed to parse STREAM ID: %w"), err)
			}
			pos += n1
			f.StreamID = sid
			if f.HasOff {
				off, n2, err := ReadVarInt(payload[pos:])
				if err != nil {
					return frames, fmt.Errorf(core.Tr("STREAM Offset 解析失败: %w", "Failed to parse STREAM Offset: %w"), err)
				}
				pos += n2
				f.Offset = off
			}
			var dataLen int
			if f.HasLen {
				ln, n3, err := ReadVarInt(payload[pos:])
				if err != nil {
					return frames, fmt.Errorf(core.Tr("STREAM Length 解析失败: %w", "Failed to parse STREAM Length: %w"), err)
				}
				pos += n3
				if uint64(len(payload)-pos) < ln {
					return frames, fmt.Errorf(core.Tr("STREAM 数据截断: 需要 %dB, 剩余 %dB", "STREAM data truncated: need %dB, remaining %dB"), ln, len(payload)-pos)
				}
				dataLen = int(ln)
			} else {
				dataLen = len(payload) - pos
			}
			f.Data = append([]byte(nil), payload[pos:pos+dataLen]...)
			pos += dataLen
			frames = append(frames, f)

		case ft == FrameMaxData, ft == FrameMaxStreamsBidi, ft == FrameMaxStreamsUni,
			ft == FrameDataBlocked, ft == FrameStreamsBlockedBidi, ft == FrameStreamsBlockedUni:
			v, n1, err := ReadVarInt(payload[pos:])
			if err != nil {
				return frames, err
			}
			pos += n1
			f.MaxVal = v
			frames = append(frames, f)

		case ft == FrameMaxStreamData, ft == FrameStreamDataBlocked:
			sid, n1, err := ReadVarInt(payload[pos:])
			if err != nil {
				return frames, err
			}
			pos += n1
			v, n2, err := ReadVarInt(payload[pos:])
			if err != nil {
				return frames, err
			}
			pos += n2
			f.StreamID, f.MaxVal = sid, v
			frames = append(frames, f)

		case ft == FrameNewConnectionID:
			seq, n1, err := ReadVarInt(payload[pos:])
			if err != nil {
				return frames, err
			}
			pos += n1
			ret, n2, err := ReadVarInt(payload[pos:])
			if err != nil || ret > seq {
				return frames, errors.New(core.Tr("NEW_CONNECTION_ID retire_prior_to 非法", "Invalid NEW_CONNECTION_ID retire_prior_to"))
			}
			pos += n2
			if pos >= len(payload) {
				return frames, errors.New(core.Tr("NEW_CONNECTION_ID 缺少 CID 长度", "NEW_CONNECTION_ID missing CID length"))
			}
			clen := int(payload[pos])
			pos++
			if clen < 1 || clen > MaxCIDLen || len(payload)-pos < clen+16 {
				return frames, errors.New(core.Tr("NEW_CONNECTION_ID CID/Token 非法", "Invalid NEW_CONNECTION_ID CID/Token"))
			}
			f.SeqNum, f.RetirePriorTo = seq, ret
			f.ConnID = append([]byte(nil), payload[pos:pos+clen]...)
			pos += clen
			copy(f.ResetToken[:], payload[pos:pos+16])
			pos += 16
			frames = append(frames, f)

		case ft == FrameRetireConnectionID:
			seq, n1, err := ReadVarInt(payload[pos:])
			if err != nil {
				return frames, err
			}
			pos += n1
			f.SeqNum = seq
			frames = append(frames, f)

		case ft == FramePathChallenge, ft == FramePathResponse:
			if len(payload)-pos < 8 {
				return frames, fmt.Errorf(core.Tr("%s 长度不足 8 字节", "%s shorter than 8 bytes"), FrameTypeName(ft))
			}
			copy(f.PathData[:], payload[pos:pos+8])
			pos += 8
			frames = append(frames, f)

		case ft == FrameConnectionClose || ft == FrameConnectionCloseApp:
			f.IsAppClose = (ft == FrameConnectionCloseApp)
			ec, n1, err := ReadVarInt(payload[pos:])
			if err != nil {
				return frames, err
			}
			pos += n1
			f.ErrorCode = ec
			if !f.IsAppClose {
				trig, n2, err := ReadVarInt(payload[pos:])
				if err != nil {
					return frames, err
				}
				pos += n2
				f.FrameType = trig
			}
			rlen, n3, err := ReadVarInt(payload[pos:])
			if err != nil || uint64(len(payload)-pos-n3) < rlen {
				return frames, errors.New(core.Tr("CONNECTION_CLOSE Reason 截断", "CONNECTION_CLOSE Reason truncated"))
			}
			pos += n3
			f.Reason = string(payload[pos : pos+int(rlen)])
			pos += int(rlen)
			frames = append(frames, f)

		default:
			return frames, fmt.Errorf(core.Tr("未知帧类型 0x%X (FRAME_ENCODING_ERROR)", "Unknown frame type 0x%X (FRAME_ENCODING_ERROR)"), ft)
		}
	}
	return frames, nil
}

// ParsedHeader holds the unprotected prefix of a QUIC Long or Short header packet.
type ParsedHeader struct {
	IsLong      bool
	FirstByte   byte
	FixedBit    bool
	LongType    uint8
	Version     uint32
	DCID        []byte
	SCID        []byte
	Token       []byte
	Length      uint64
	PNOffset    int
	PacketLen   int // total byte length of this packet within the UDP datagram
	IsVersionNg bool
	IsRetry     bool
	Versions    []uint32 // for Version Negotiation
	RetryTag    [16]byte
	SpinBit     bool
}

// ParsePacketHeader parses the unprotected outer fields of the first QUIC packet in datagram.
func ParsePacketHeader(datagram []byte, shortDCIDLen int) (ParsedHeader, error) {
	var h ParsedHeader
	if len(datagram) < 1 {
		return h, errors.New(core.Tr("QUIC 数据报为空", "QUIC datagram is empty"))
	}
	h.FirstByte = datagram[0]
	h.IsLong = (datagram[0] & 0x80) != 0
	h.FixedBit = (datagram[0] & 0x40) != 0

	if !h.IsLong {
		if !h.FixedBit {
			return h, errors.New(core.Tr("Short Header Fixed Bit 为 0", "Short Header Fixed Bit is 0"))
		}
		if len(datagram) < 1+shortDCIDLen {
			return h, fmt.Errorf(core.Tr("Short Header 长度不足 DCID (%dB)", "Short Header shorter than DCID (%dB)"), shortDCIDLen)
		}
		h.SpinBit = (datagram[0] & 0x20) != 0
		h.DCID = append([]byte(nil), datagram[1:1+shortDCIDLen]...)
		h.PNOffset = 1 + shortDCIDLen
		h.PacketLen = len(datagram)
		return h, nil
	}

	if len(datagram) < 6 {
		return h, fmt.Errorf(core.Tr("Long Header 过短 (%dB)", "Long Header too short (%dB)"), len(datagram))
	}
	h.Version = binary.BigEndian.Uint32(datagram[1:5])
	pos := 5
	dcidLen := int(datagram[pos])
	pos++
	if h.Version == QUICVersion1 && dcidLen > MaxCIDLen {
		return h, fmt.Errorf(core.Tr("DCID 长度 %d 超过 RFC 9000 上限 20", "DCID length %d exceeds RFC 9000 limit 20"), dcidLen)
	}
	if len(datagram)-pos < dcidLen+1 {
		return h, errors.New(core.Tr("Long Header DCID/SCID 截断", "Long Header DCID/SCID truncated"))
	}
	h.DCID = append([]byte(nil), datagram[pos:pos+dcidLen]...)
	pos += dcidLen
	scidLen := int(datagram[pos])
	pos++
	if h.Version == QUICVersion1 && scidLen > MaxCIDLen {
		return h, fmt.Errorf(core.Tr("SCID 长度 %d 超过 RFC 9000 上限 20", "SCID length %d exceeds RFC 9000 limit 20"), scidLen)
	}
	if len(datagram)-pos < scidLen {
		return h, errors.New(core.Tr("Long Header SCID 截断", "Long Header SCID truncated"))
	}
	h.SCID = append([]byte(nil), datagram[pos:pos+scidLen]...)
	pos += scidLen

	if h.Version == QUICVersionNegotiation {
		h.IsVersionNg = true
		h.PacketLen = len(datagram)
		for pos+4 <= len(datagram) {
			h.Versions = append(h.Versions, binary.BigEndian.Uint32(datagram[pos:pos+4]))
			pos += 4
		}
		return h, nil
	}

	if !h.FixedBit {
		return h, errors.New(core.Tr("Long Header Fixed Bit 为 0", "Long Header Fixed Bit is 0"))
	}
	h.LongType = (datagram[0] & 0x30) >> 4
	if h.LongType == LongTypeRetry {
		h.IsRetry = true
		h.PacketLen = len(datagram)
		if len(datagram)-pos < 16 {
			return h, errors.New(core.Tr("Retry 包缺少 16B Integrity Tag", "Retry packet missing 16B Integrity Tag"))
		}
		h.Token = append([]byte(nil), datagram[pos:len(datagram)-16]...)
		copy(h.RetryTag[:], datagram[len(datagram)-16:])
		return h, nil
	}

	if h.LongType == LongTypeInitial {
		tlen, tn, err := ReadVarInt(datagram[pos:])
		if err != nil {
			return h, fmt.Errorf(core.Tr("Initial Token 长度解析失败: %w", "Failed to parse Initial Token length: %w"), err)
		}
		pos += tn
		if uint64(len(datagram)-pos) < tlen {
			return h, errors.New(core.Tr("Initial Token 被截断", "Initial Token truncated"))
		}
		h.Token = append([]byte(nil), datagram[pos:pos+int(tlen)]...)
		pos += int(tlen)
	}

	plen, pln, err := ReadVarInt(datagram[pos:])
	if err != nil {
		return h, fmt.Errorf(core.Tr("Long Header Length 解析失败: %w", "Failed to parse Long Header Length: %w"), err)
	}
	pos += pln
	h.Length = plen
	h.PNOffset = pos
	if uint64(len(datagram)-pos) < plen {
		return h, fmt.Errorf(core.Tr("Long Header 载荷截断: 声明 %dB, 剩余 %dB", "Long Header payload truncated: declared %dB, remaining %dB"), plen, len(datagram)-pos)
	}
	h.PacketLen = pos + int(plen)
	return h, nil
}
