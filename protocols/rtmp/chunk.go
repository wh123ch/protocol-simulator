package rtmp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"protosim/core"
)

// RTMP message type IDs (Adobe RTMP 1.0 §5.4 & §7.1).
const (
	MsgSetChunkSize     uint8 = 1
	MsgAbort            uint8 = 2
	MsgAck              uint8 = 3
	MsgUserControl      uint8 = 4
	MsgWindowAckSize    uint8 = 5
	MsgSetPeerBandwidth uint8 = 6

	MsgAudio uint8 = 8
	MsgVideo uint8 = 9

	MsgAMF3Data uint8 = 15
	MsgAMF3SO   uint8 = 16
	MsgAMF3Cmd  uint8 = 17
	MsgAMF0Data uint8 = 18
	MsgAMF0SO   uint8 = 19
	MsgAMF0Cmd  uint8 = 20
	MsgAggregate uint8 = 22
)

// User Control Message event types (Adobe RTMP 1.0 §7.1.7).
const (
	UCMStreamBegin      uint16 = 0
	UCMStreamEOF        uint16 = 1
	UCMStreamDry        uint16 = 2
	UCMSetBufferLength  uint16 = 3
	UCMStreamIsRecorded uint16 = 4
	UCMPingRequest      uint16 = 6
	UCMPingResponse     uint16 = 7
)

// Set Peer Bandwidth limit types (RTMP 1.0 §5.4.5).
const (
	BandwidthHard    uint8 = 0
	BandwidthSoft    uint8 = 1
	BandwidthDynamic uint8 = 2
)

// Conventional chunk stream IDs.
const (
	CSIDControl uint32 = 2
	CSIDCommand uint32 = 3
	CSIDData    uint32 = 4
	CSIDVideo   uint32 = 5
	CSIDAudio   uint32 = 6
)

const (
	DefaultChunkSize      uint32 = 128
	MaxChunkSize          uint32 = 0x7FFFFFFF
	MaxRTMPMessageLen     uint32 = 16 * 1024 * 1024 // 16 MiB OOM guard
	MaxTrackedChunkStreams        = 1024
	ExtTimestampSentinel  uint32 = 0xFFFFFF
)

// ChunkHeader captures parsed wire fields of the first (or continuation) chunk header.
type ChunkHeader struct {
	Fmt            uint8
	CSID           uint32
	BasicHdrLen    int
	RawTS          uint32 // 3-byte timestamp or delta field
	HasExtTS       bool
	ExtTS          uint32
	CalcTimestamp  uint32
	MsgLen         uint32
	MsgTypeID      uint8
	MsgStreamID    uint32
	IsContinuation bool
	RawHeader      []byte
}

// Message is a fully reassembled RTMP message.
type Message struct {
	CSID      uint32
	Timestamp uint32
	MsgLen    uint32
	TypeID    uint8
	StreamID  uint32
	Payload   []byte
	Header    ChunkHeader
}

type chunkInState struct {
	lastTimestamp uint32
	lastDelta     uint32
	msgLen        uint32
	msgTypeID     uint8
	msgStreamID   uint32
	hasExtTS      bool
	lastExtTS     uint32
	buf           []byte
	firstHdr      ChunkHeader
}

// ChunkReader demultiplexes and reassembles RTMP chunk streams independently per direction.
type ChunkReader struct {
	r         io.Reader
	chunkSize uint32
	states    map[uint32]*chunkInState
	bytesRead uint64
	lastAcked uint64
	onBytes   func(n uint64)
}

// NewChunkReader creates a ChunkReader initialized with default chunk size 128B.
func NewChunkReader(r io.Reader) *ChunkReader {
	return &ChunkReader{
		r:         r,
		chunkSize: DefaultChunkSize,
		states:    make(map[uint32]*chunkInState),
	}
}

// SetByteCallback registers a callback invoked with wire bytes consumed per read step.
func (cr *ChunkReader) SetByteCallback(fn func(n uint64)) {
	cr.onBytes = fn
}

// ChunkSize returns the current inbound chunk size.
func (cr *ChunkReader) ChunkSize() uint32 {
	return cr.chunkSize
}

// SetChunkSize updates the inbound chunk size (1..2147483647).
func (cr *ChunkReader) SetChunkSize(sz uint32) error {
	if sz == 0 || sz > MaxChunkSize {
		return fmt.Errorf(core.Tr("非法 Chunk Size: %d (合法范围 1..2147483647)", "Invalid Chunk Size: %d (allowed 1..2147483647)"), sz)
	}
	cr.chunkSize = sz
	return nil
}

// Abort discards any partially received message on csid (Control Message Type 2).
func (cr *ChunkReader) Abort(csid uint32) {
	if st, ok := cr.states[csid]; ok {
		st.buf = nil
	}
}

// BytesRead returns total wire bytes consumed since handshake finished.
func (cr *ChunkReader) BytesRead() uint64 {
	return cr.bytesRead
}

// ShouldAck returns (seq, true) when received bytes crossed windowAckSize since last Ack.
func (cr *ChunkReader) ShouldAck(windowAckSize uint32) (uint32, bool) {
	if windowAckSize == 0 {
		return 0, false
	}
	if cr.bytesRead-cr.lastAcked >= uint64(windowAckSize) {
		cr.lastAcked = cr.bytesRead
		return uint32(cr.bytesRead), true
	}
	return 0, false
}

func (cr *ChunkReader) readFull(p []byte) error {
	n, err := io.ReadFull(cr.r, p)
	if n > 0 {
		cr.bytesRead += uint64(n)
		if cr.onBytes != nil {
			cr.onBytes(uint64(n))
		}
	}
	return err
}

func readUint24BE(b []byte) uint32 {
	return uint32(b[0])<<16 | uint32(b[1])<<8 | uint32(b[2])
}

func putUint24BE(b []byte, v uint32) {
	b[0] = byte(v >> 16)
	b[1] = byte(v >> 8)
	b[2] = byte(v)
}

// ReadMessage reads chunks until a complete RTMP message is assembled.
// Type 1 (Set Chunk Size) and Type 2 (Abort) are NOT auto-applied inside ReadMessage
// so callers can log them cleanly before mutating state — wait: callers should apply immediately!
func (cr *ChunkReader) ReadMessage() (*Message, error) {
	for {
		var b0 [1]byte
		if err := cr.readFull(b0[:]); err != nil {
			return nil, err
		}
		rawHdr := make([]byte, 0, 18)
		rawHdr = append(rawHdr, b0[0])

		fmtType := b0[0] >> 6
		csidLow := uint32(b0[0] & 0x3F)
		var csid uint32
		basicLen := 1
		switch csidLow {
		case 0:
			var b1 [1]byte
			if err := cr.readFull(b1[:]); err != nil {
				return nil, err
			}
			rawHdr = append(rawHdr, b1[0])
			csid = 64 + uint32(b1[0])
			basicLen = 2
		case 1:
			var b12 [2]byte
			if err := cr.readFull(b12[:]); err != nil {
				return nil, err
			}
			rawHdr = append(rawHdr, b12[:]...)
			// RTMP §5.3.1.1: 3-byte extended CSID is Little-Endian!
			csid = 64 + uint32(b12[0]) + uint32(b12[1])*256
			basicLen = 3
		default:
			csid = csidLow
		}

		st, exists := cr.states[csid]
		if !exists {
			if fmtType != 0 {
				return nil, fmt.Errorf(core.Tr("Chunk Stream %d 首包必须为 fmt=0，收到 fmt=%d", "Chunk Stream %d first chunk must be fmt=0, got fmt=%d"), csid, fmtType)
			}
			if len(cr.states) >= MaxTrackedChunkStreams {
				return nil, errors.New(core.Tr("Chunk Stream 数量超过上限", "Chunk Stream count exceeded limit"))
			}
			st = &chunkInState{}
			cr.states[csid] = st
		}

		isCont := len(st.buf) > 0
		hdr := ChunkHeader{
			Fmt:            fmtType,
			CSID:           csid,
			BasicHdrLen:    basicLen,
			IsContinuation: isCont,
		}

		switch fmtType {
		case 0:
			var mh [11]byte
			if err := cr.readFull(mh[:]); err != nil {
				return nil, err
			}
			rawHdr = append(rawHdr, mh[:]...)
			rawTS := readUint24BE(mh[0:3])
			msgLen := readUint24BE(mh[3:6])
			msgType := mh[6]
			// RTMP §5.3.1.2.5: fmt=0 Message Stream ID is 4-byte Little-Endian!
			streamID := binary.LittleEndian.Uint32(mh[7:11])

			if msgLen > MaxRTMPMessageLen {
				return nil, fmt.Errorf(core.Tr("RTMP 消息长度超过上限: %d", "RTMP message length exceeded limit: %d"), msgLen)
			}
			hasExt := rawTS == ExtTimestampSentinel
			ts := rawTS
			if hasExt {
				var ext [4]byte
				if err := cr.readFull(ext[:]); err != nil {
					return nil, err
				}
				rawHdr = append(rawHdr, ext[:]...)
				ts = binary.BigEndian.Uint32(ext[:])
				st.lastExtTS = ts
			}
			st.buf = nil // New fmt=0 resets any stale partial payload
			st.hasExtTS = hasExt
			st.lastTimestamp = ts
			st.lastDelta = ts // Spec §5.3.1.2.4: fmt=3 after fmt=0 uses fmt=0 timestamp as delta
			st.msgLen = msgLen
			st.msgTypeID = msgType
			st.msgStreamID = streamID

			hdr.RawTS = rawTS
			hdr.HasExtTS = hasExt
			hdr.ExtTS = st.lastExtTS
			hdr.CalcTimestamp = ts
			hdr.MsgLen = msgLen
			hdr.MsgTypeID = msgType
			hdr.MsgStreamID = streamID
			hdr.IsContinuation = false

		case 1:
			var mh [7]byte
			if err := cr.readFull(mh[:]); err != nil {
				return nil, err
			}
			rawHdr = append(rawHdr, mh[:]...)
			rawDelta := readUint24BE(mh[0:3])
			msgLen := readUint24BE(mh[3:6])
			msgType := mh[6]
			if msgLen > MaxRTMPMessageLen {
				return nil, fmt.Errorf(core.Tr("RTMP 消息长度超过上限: %d", "RTMP message length exceeded limit: %d"), msgLen)
			}
			hasExt := rawDelta == ExtTimestampSentinel
			delta := rawDelta
			if hasExt {
				var ext [4]byte
				if err := cr.readFull(ext[:]); err != nil {
					return nil, err
				}
				rawHdr = append(rawHdr, ext[:]...)
				delta = binary.BigEndian.Uint32(ext[:])
				st.lastExtTS = delta
			}
			st.buf = nil
			st.hasExtTS = hasExt
			st.lastDelta = delta
			st.lastTimestamp += delta // uint32 modular wrap per RTMP §4
			st.msgLen = msgLen
			st.msgTypeID = msgType

			hdr.RawTS = rawDelta
			hdr.HasExtTS = hasExt
			hdr.ExtTS = st.lastExtTS
			hdr.CalcTimestamp = st.lastTimestamp
			hdr.MsgLen = msgLen
			hdr.MsgTypeID = msgType
			hdr.MsgStreamID = st.msgStreamID
			hdr.IsContinuation = false

		case 2:
			var mh [3]byte
			if err := cr.readFull(mh[:]); err != nil {
				return nil, err
			}
			rawHdr = append(rawHdr, mh[:]...)
			rawDelta := readUint24BE(mh[0:3])
			hasExt := rawDelta == ExtTimestampSentinel
			delta := rawDelta
			if hasExt {
				var ext [4]byte
				if err := cr.readFull(ext[:]); err != nil {
					return nil, err
				}
				rawHdr = append(rawHdr, ext[:]...)
				delta = binary.BigEndian.Uint32(ext[:])
				st.lastExtTS = delta
			}
			st.buf = nil
			st.hasExtTS = hasExt
			st.lastDelta = delta
			st.lastTimestamp += delta

			hdr.RawTS = rawDelta
			hdr.HasExtTS = hasExt
			hdr.ExtTS = st.lastExtTS
			hdr.CalcTimestamp = st.lastTimestamp
			hdr.MsgLen = st.msgLen
			hdr.MsgTypeID = st.msgTypeID
			hdr.MsgStreamID = st.msgStreamID
			hdr.IsContinuation = false

		case 3:
			// Critical interop rule (RTMP §5.3.1.3 & Wireshark #15718):
			// When the preceding fmt 0/1/2 on this csid carried an Extended Timestamp,
			// fmt 3 continuation chunks MUST repeat the 4-byte BE Extended Timestamp!
			if st.hasExtTS {
				var ext [4]byte
				if err := cr.readFull(ext[:]); err != nil {
					return nil, err
				}
				rawHdr = append(rawHdr, ext[:]...)
				extVal := binary.BigEndian.Uint32(ext[:])
				st.lastExtTS = extVal
				hdr.HasExtTS = true
				hdr.ExtTS = extVal
				if !isCont {
					st.lastDelta = extVal
					st.lastTimestamp += extVal
				}
			} else if !isCont {
				st.lastTimestamp += st.lastDelta
			}
			hdr.RawTS = st.lastDelta
			hdr.CalcTimestamp = st.lastTimestamp
			hdr.MsgLen = st.msgLen
			hdr.MsgTypeID = st.msgTypeID
			hdr.MsgStreamID = st.msgStreamID
		}

		hdr.RawHeader = rawHdr
		if len(st.buf) == 0 {
			st.firstHdr = hdr
		}

		remaining := int(st.msgLen) - len(st.buf)
		if remaining < 0 {
			return nil, errors.New(core.Tr("RTMP Chunk 分片长度溢出", "RTMP Chunk fragment length overflow"))
		}
		if remaining > 0 {
			toRead := remaining
			if uint32(toRead) > cr.chunkSize {
				toRead = int(cr.chunkSize)
			}
			// Progressive buffer growth: NEVER pre-allocate st.msgLen upfront!
			chunk := make([]byte, toRead)
			if err := cr.readFull(chunk); err != nil {
				return nil, err
			}
			st.buf = append(st.buf, chunk...)
		}

		if len(st.buf) >= int(st.msgLen) {
			payload := st.buf
			st.buf = nil
			msg := &Message{
				CSID:      csid,
				Timestamp: st.firstHdr.CalcTimestamp,
				MsgLen:    st.msgLen,
				TypeID:    st.msgTypeID,
				StreamID:  st.msgStreamID,
				Payload:   payload,
				Header:    st.firstHdr,
			}
			return msg, nil
		}
	}
}

type chunkOutState struct {
	initialized bool
	lastTS      uint32
	lastDelta   uint32
	msgLen      uint32
	msgTypeID   uint8
	msgStreamID uint32
	hasExtTS    bool
}

// ChunkWriter serializes RTMP messages into chunks independently per direction.
type ChunkWriter struct {
	w         io.Writer
	chunkSize uint32
	states    map[uint32]*chunkOutState
}

// NewChunkWriter creates a ChunkWriter initialized with default chunk size 128B.
func NewChunkWriter(w io.Writer) *ChunkWriter {
	return &ChunkWriter{
		w:         w,
		chunkSize: DefaultChunkSize,
		states:    make(map[uint32]*chunkOutState),
	}
}

// ChunkSize returns the current outbound chunk size.
func (cw *ChunkWriter) ChunkSize() uint32 {
	return cw.chunkSize
}

// SetChunkSize updates outbound chunk size (1..2147483647).
func (cw *ChunkWriter) SetChunkSize(sz uint32) error {
	if sz == 0 || sz > MaxChunkSize {
		return fmt.Errorf(core.Tr("非法 Chunk Size: %d", "Invalid Chunk Size: %d"), sz)
	}
	cw.chunkSize = sz
	return nil
}

func appendBasicHeader(dst []byte, fmtType uint8, csid uint32) ([]byte, error) {
	fb := (fmtType & 0x03) << 6
	switch {
	case csid >= 2 && csid <= 63:
		return append(dst, fb|byte(csid)), nil
	case csid >= 64 && csid <= 319:
		return append(dst, fb|0, byte(csid-64)), nil
	case csid >= 320 && csid <= 65599:
		v := csid - 64
		// RTMP §5.3.1.1: 3-byte Basic Header extended CSID is Little-Endian!
		return append(dst, fb|1, byte(v&0xFF), byte((v>>8)&0xFF)), nil
	default:
		return nil, fmt.Errorf(core.Tr("非法 CSID: %d (范围 2..65599)", "Invalid CSID: %d (range 2..65599)"), csid)
	}
}

// WriteMessage writes msg as one or more chunks and returns its ChunkHeader metadata
// (suitable for FrameLog field decoding) plus total wire bytes written.
func (cw *ChunkWriter) WriteMessage(csid uint32, timestamp uint32, msgType uint8, streamID uint32, payload []byte) (ChunkHeader, int, error) {
	msgLen := uint32(len(payload))
	if msgLen > MaxRTMPMessageLen {
		return ChunkHeader{}, 0, fmt.Errorf(core.Tr("消息超过上限 %dB", "Message exceeded limit %dB"), MaxRTMPMessageLen)
	}

	st, ok := cw.states[csid]
	if !ok {
		st = &chunkOutState{}
		cw.states[csid] = st
	}

	var fmtType uint8
	var tsField uint32
	var hasExt bool
	var extVal uint32

	delta := timestamp - st.lastTS
	if !st.initialized || streamID != st.msgStreamID || int32(timestamp-st.lastTS) < 0 {
		fmtType = 0
		tsField = timestamp
		if timestamp >= ExtTimestampSentinel {
			hasExt = true
			extVal = timestamp
			tsField = ExtTimestampSentinel
		}
	} else if msgLen != st.msgLen || msgType != st.msgTypeID {
		fmtType = 1
		tsField = delta
		if delta >= ExtTimestampSentinel {
			hasExt = true
			extVal = delta
			tsField = ExtTimestampSentinel
		}
	} else if delta != st.lastDelta || st.hasExtTS || delta >= ExtTimestampSentinel || timestamp >= ExtTimestampSentinel {
		// Avoid emitting fmt=3 as a new-message header when extended timestamps are active.
		fmtType = 2
		tsField = delta
		if delta >= ExtTimestampSentinel {
			hasExt = true
			extVal = delta
			tsField = ExtTimestampSentinel
		}
	} else {
		fmtType = 3
		tsField = delta
	}

	var buf bytes.Buffer
	firstHdrBytes, err := appendBasicHeader(nil, fmtType, csid)
	if err != nil {
		return ChunkHeader{}, 0, err
	}
	basicLen := len(firstHdrBytes)

	switch fmtType {
	case 0:
		var mh [11]byte
		putUint24BE(mh[0:3], tsField)
		putUint24BE(mh[3:6], msgLen)
		mh[6] = msgType
		binary.LittleEndian.PutUint32(mh[7:11], streamID) // LE!
		firstHdrBytes = append(firstHdrBytes, mh[:]...)
	case 1:
		var mh [7]byte
		putUint24BE(mh[0:3], tsField)
		putUint24BE(mh[3:6], msgLen)
		mh[6] = msgType
		firstHdrBytes = append(firstHdrBytes, mh[:]...)
	case 2:
		var mh [3]byte
		putUint24BE(mh[0:3], tsField)
		firstHdrBytes = append(firstHdrBytes, mh[:]...)
	}
	if hasExt {
		var ext [4]byte
		binary.BigEndian.PutUint32(ext[:], extVal)
		firstHdrBytes = append(firstHdrBytes, ext[:]...)
	}

	// Update outbound state
	st.initialized = true
	st.lastTS = timestamp
	if fmtType == 0 {
		st.lastDelta = timestamp
	} else {
		st.lastDelta = delta
	}
	st.msgLen = msgLen
	st.msgTypeID = msgType
	st.msgStreamID = streamID
	st.hasExtTS = hasExt

	hdr := ChunkHeader{
		Fmt:           fmtType,
		CSID:          csid,
		BasicHdrLen:   basicLen,
		RawTS:         tsField,
		HasExtTS:      hasExt,
		ExtTS:         extVal,
		CalcTimestamp: timestamp,
		MsgLen:        msgLen,
		MsgTypeID:     msgType,
		MsgStreamID:   streamID,
		RawHeader:     append([]byte(nil), firstHdrBytes...),
	}

	// Write first chunk
	cs := int(cw.chunkSize)
	firstEnd := len(payload)
	if firstEnd > cs {
		firstEnd = cs
	}
	buf.Write(firstHdrBytes)
	if firstEnd > 0 {
		buf.Write(payload[:firstEnd])
	}

	// Write continuation chunks (fmt=3, repeating 4B BE Extended Timestamp if hasExt!)
	off := firstEnd
	for off < len(payload) {
		contHdr, _ := appendBasicHeader(nil, 3, csid)
		if hasExt {
			var ext [4]byte
			binary.BigEndian.PutUint32(ext[:], extVal)
			contHdr = append(contHdr, ext[:]...)
		}
		end := off + cs
		if end > len(payload) {
			end = len(payload)
		}
		buf.Write(contHdr)
		buf.Write(payload[off:end])
		off = end
	}

	data := buf.Bytes()
	n, err := cw.w.Write(data)
	return hdr, n, err
}

// Control message builders (all sent on CSID=2, streamID=0).

func BuildSetChunkSize(sz uint32) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], sz&MaxChunkSize)
	return b[:]
}

func BuildAbort(csid uint32) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], csid)
	return b[:]
}

func BuildAck(seq uint32) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], seq)
	return b[:]
}

func BuildUserControl(event uint16, data []byte) []byte {
	b := make([]byte, 2+len(data))
	binary.BigEndian.PutUint16(b[0:2], event)
	copy(b[2:], data)
	return b
}

func BuildStreamBegin(streamID uint32) []byte {
	var d [4]byte
	binary.BigEndian.PutUint32(d[:], streamID)
	return BuildUserControl(UCMStreamBegin, d[:])
}

func BuildStreamEOF(streamID uint32) []byte {
	var d [4]byte
	binary.BigEndian.PutUint32(d[:], streamID)
	return BuildUserControl(UCMStreamEOF, d[:])
}

func BuildStreamDry(streamID uint32) []byte {
	var d [4]byte
	binary.BigEndian.PutUint32(d[:], streamID)
	return BuildUserControl(UCMStreamDry, d[:])
}

func BuildStreamIsRecorded(streamID uint32) []byte {
	var d [4]byte
	binary.BigEndian.PutUint32(d[:], streamID)
	return BuildUserControl(UCMStreamIsRecorded, d[:])
}

func BuildSetBufferLength(streamID, bufferMs uint32) []byte {
	var d [8]byte
	binary.BigEndian.PutUint32(d[0:4], streamID)
	binary.BigEndian.PutUint32(d[4:8], bufferMs)
	return BuildUserControl(UCMSetBufferLength, d[:])
}

func BuildPingRequest(ts uint32) []byte {
	var d [4]byte
	binary.BigEndian.PutUint32(d[:], ts)
	return BuildUserControl(UCMPingRequest, d[:])
}

func BuildPingResponse(ts uint32) []byte {
	var d [4]byte
	binary.BigEndian.PutUint32(d[:], ts)
	return BuildUserControl(UCMPingResponse, d[:])
}

func BuildWindowAckSize(sz uint32) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], sz)
	return b[:]
}

func BuildSetPeerBandwidth(sz uint32, limitType uint8) []byte {
	var b [5]byte
	binary.BigEndian.PutUint32(b[0:4], sz)
	b[4] = limitType
	return b[:]
}

// ParseAggregate unpacks RTMP Aggregate Message (Type 22).
// Each sub-message: Type(1) + Len(3 BE) + TS(3 BE) + ExtTS(1) + StreamID(3 BE) + Body(Len) + BackPtr(4 BE).
func ParseAggregate(payload []byte, outerStreamID uint32) ([]*Message, error) {
	var out []*Message
	off := 0
	for off < len(payload) {
		if off+11 > len(payload) {
			return out, errors.New(core.Tr("Aggregate 子消息头长度不足", "Aggregate sub-message header truncated"))
		}
		subType := payload[off]
		subLen := int(readUint24BE(payload[off+1 : off+4]))
		tsLow := readUint24BE(payload[off+4 : off+7])
		tsExt := uint32(payload[off+7])
		ts := (tsExt << 24) | tsLow
		// StreamID in Aggregate sub-header is 3B BE; spec §7.1.6 says outer overrides sub.
		off += 11
		if off+subLen+4 > len(payload) {
			return out, errors.New(core.Tr("Aggregate 子消息载荷或 BackPtr 越界", "Aggregate sub-message body or BackPtr out of bounds"))
		}
		body := append([]byte(nil), payload[off:off+subLen]...)
		off += subLen + 4 // skip BackPtr
		out = append(out, &Message{
			Timestamp: ts,
			MsgLen:    uint32(subLen),
			TypeID:    subType,
			StreamID:  outerStreamID,
			Payload:   body,
		})
	}
	return out, nil
}

// MsgTypeName returns a human-readable RTMP message type name.
func MsgTypeName(t uint8) string {
	switch t {
	case MsgSetChunkSize:
		return "SetChunkSize"
	case MsgAbort:
		return "Abort"
	case MsgAck:
		return "Ack"
	case MsgUserControl:
		return "UserControl"
	case MsgWindowAckSize:
		return "WindowAckSize"
	case MsgSetPeerBandwidth:
		return "SetPeerBandwidth"
	case MsgAudio:
		return "Audio"
	case MsgVideo:
		return "Video"
	case MsgAMF3Data:
		return "AMF3Data"
	case MsgAMF3SO:
		return "AMF3SharedObject"
	case MsgAMF3Cmd:
		return "AMF3Command"
	case MsgAMF0Data:
		return "AMF0Data"
	case MsgAMF0SO:
		return "AMF0SharedObject"
	case MsgAMF0Cmd:
		return "AMF0Command"
	case MsgAggregate:
		return "Aggregate"
	default:
		return fmt.Sprintf("Type(%d)", t)
	}
}

// UCMEventName returns a human-readable User Control event name.
func UCMEventName(ev uint16) string {
	switch ev {
	case UCMStreamBegin:
		return "StreamBegin"
	case UCMStreamEOF:
		return "StreamEOF"
	case UCMStreamDry:
		return "StreamDry"
	case UCMSetBufferLength:
		return "SetBufferLength"
	case UCMStreamIsRecorded:
		return "StreamIsRecorded"
	case UCMPingRequest:
		return "PingRequest"
	case UCMPingResponse:
		return "PingResponse"
	default:
		return fmt.Sprintf("Event(%d)", ev)
	}
}
