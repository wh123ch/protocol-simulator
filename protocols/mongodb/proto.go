package mongodb

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"strings"

	"protosim/core"
)

// DefaultPort is the conventional MongoDB wire protocol TCP port.
const DefaultPort = 27017

// Wire protocol framing limits and header constants.
const (
	MsgHeaderLen        = 16
	MaxMessageSizeBytes = 48000000 // 48 MB per OP_MSG / handshake spec
	MaxWriteBatchSize   = 100000
	MaxWireVersion      = 21 // MongoDB 7.0
	MinWireVersion      = 0
)

// MongoDB Wire Protocol OpCodes (per packet-mongo.c and OP_MSG.md).
const (
	OpReply       int32 = 1
	OpUpdate      int32 = 2001
	OpInsert      int32 = 2002
	OpQuery       int32 = 2004
	OpGetMore     int32 = 2005
	OpDelete      int32 = 2006
	OpKillCursors int32 = 2007
	OpCompressed  int32 = 2012
	OpMsg         int32 = 2013
)

// OP_MSG flagBits (uint32 LE).
const (
	FlagChecksumPresent uint32 = 1 << 0
	FlagMoreToCome      uint32 = 1 << 1
	FlagExhaustAllowed  uint32 = 1 << 16
	// Bits 2..15 are reserved required bits; recipients must error if set.
	FlagRequiredUnknownMask uint32 = 0x0000FFFC
)

// OP_MSG section payloadType values.
const (
	SectionKindBody      byte = 0
	SectionKindDocSeq    byte = 1
	SectionKindTelemetry byte = 3
)

// OP_QUERY flags (uint32 LE).
const (
	QueryFlagTailableCursor  uint32 = 1 << 1
	QueryFlagSlaveOk         uint32 = 1 << 2
	QueryFlagOplogReplay     uint32 = 1 << 3
	QueryFlagNoCursorTimeout uint32 = 1 << 4
	QueryFlagAwaitData       uint32 = 1 << 5
	QueryFlagExhaust         uint32 = 1 << 6
	QueryFlagPartial         uint32 = 1 << 7
)

// OP_REPLY responseFlags (uint32 LE).
const (
	ReplyFlagCursorNotFound   uint32 = 1 << 0
	ReplyFlagQueryFailure     uint32 = 1 << 1
	ReplyFlagShardConfigStale uint32 = 1 << 2
	ReplyFlagAwaitCapable     uint32 = 1 << 3
)

// Common MongoDB server error codes.
const (
	ErrCodeBadValue              int32 = 2
	ErrCodeFailedToParse         int32 = 9
	ErrCodeUnauthorized          int32 = 13
	ErrCodeIllegalOperation      int32 = 20
	ErrCodeNamespaceNotFound     int32 = 26
	ErrCodeCursorNotFound        int32 = 43
	ErrCodeNamespaceExists       int32 = 48
	ErrCodeCommandNotFound       int32 = 59
	ErrCodeDuplicateKey          int32 = 11000
	ErrCodeInterruptedAtShutdown int32 = 11600
)

var castagnoliTable = crc32.MakeTable(crc32.Castagnoli)

// CRC32C computes CRC-32C (Castagnoli) used by OP_MSG checksumPresent.
func CRC32C(data []byte) uint32 {
	return crc32.Checksum(data, castagnoliTable)
}

// MsgHeader represents the 16-byte little-endian MongoDB wire message header.
type MsgHeader struct {
	MessageLength int32
	RequestID     int32
	ResponseTo    int32
	OpCode        int32
}

// WireMessage holds the raw bytes and parsed 16-byte header of one message.
type WireMessage struct {
	Header MsgHeader
	Body   []byte
	Raw    []byte
}

// OpMsgSection represents a single section in OP_MSG (kind 0, 1, or 3).
type OpMsgSection struct {
	Kind  byte
	Body  Doc    // kind 0 or kind 3
	SeqID string // kind 1 identifier
	Docs  []Doc  // kind 1 documents
}

// OpMsgFrame represents a decoded OP_MSG (2013) message.
type OpMsgFrame struct {
	Header        MsgHeader
	FlagBits      uint32
	Sections      []OpMsgSection
	HasChecksum   bool
	Checksum      uint32
	ChecksumValid bool
}

// OpQueryFrame represents a legacy OP_QUERY (2004) message.
type OpQueryFrame struct {
	Header               MsgHeader
	Flags                uint32
	FullCollectionName   string
	NumberToSkip         int32
	NumberToReturn       int32
	Query                Doc
	ReturnFieldsSelector Doc
	HasSelector          bool
}

// OpReplyFrame represents a legacy OP_REPLY (1) message.
type OpReplyFrame struct {
	Header         MsgHeader
	ResponseFlags  uint32
	CursorID       int64
	StartingFrom   int32
	NumberReturned int32
	Documents      []Doc
}

// OpCodeName returns the human-readable MongoDB opcode name.
func OpCodeName(op int32) string {
	switch op {
	case OpReply:
		return "OP_REPLY"
	case OpUpdate:
		return "OP_UPDATE"
	case OpInsert:
		return "OP_INSERT"
	case OpQuery:
		return "OP_QUERY"
	case OpGetMore:
		return "OP_GET_MORE"
	case OpDelete:
		return "OP_DELETE"
	case OpKillCursors:
		return "OP_KILL_CURSORS"
	case OpCompressed:
		return "OP_COMPRESSED"
	case OpMsg:
		return "OP_MSG"
	default:
		return fmt.Sprintf("OP_%d", op)
	}
}

// ErrorCodeName returns the MongoDB codeName for common numeric error codes.
func ErrorCodeName(code int32) string {
	switch code {
	case ErrCodeBadValue:
		return "BadValue"
	case ErrCodeFailedToParse:
		return "FailedToParse"
	case ErrCodeUnauthorized:
		return "Unauthorized"
	case ErrCodeIllegalOperation:
		return "IllegalOperation"
	case ErrCodeNamespaceNotFound:
		return "NamespaceNotFound"
	case ErrCodeCursorNotFound:
		return "CursorNotFound"
	case ErrCodeNamespaceExists:
		return "NamespaceExists"
	case ErrCodeCommandNotFound:
		return "CommandNotFound"
	case ErrCodeDuplicateKey:
		return "DuplicateKey"
	case ErrCodeInterruptedAtShutdown:
		return "InterruptedAtShutdown"
	default:
		return "UnknownError"
	}
}

// ErrorDoc builds a standard MongoDB error response document.
func ErrorDoc(code int32, codeName, msg string) Doc {
	if codeName == "" {
		codeName = ErrorCodeName(code)
	}
	return Doc{
		{Key: "ok", Value: float64(0)},
		{Key: "errmsg", Value: msg},
		{Key: "code", Value: code},
		{Key: "codeName", Value: codeName},
	}
}

// FormatHeader writes a 16-byte LE MsgHeader into dst.
func FormatHeader(dst []byte, h MsgHeader) {
	binary.LittleEndian.PutUint32(dst[0:4], uint32(h.MessageLength))
	binary.LittleEndian.PutUint32(dst[4:8], uint32(h.RequestID))
	binary.LittleEndian.PutUint32(dst[8:12], uint32(h.ResponseTo))
	binary.LittleEndian.PutUint32(dst[12:16], uint32(h.OpCode))
}

// ParseHeader decodes a 16-byte LE MsgHeader from src.
func ParseHeader(src []byte) (MsgHeader, error) {
	if len(src) < MsgHeaderLen {
		return MsgHeader{}, fmt.Errorf(core.Tr("MsgHeader 过短: %d (< 16)", "MsgHeader too short: %d (< 16)"), len(src))
	}
	return MsgHeader{
		MessageLength: int32(binary.LittleEndian.Uint32(src[0:4])),
		RequestID:     int32(binary.LittleEndian.Uint32(src[4:8])),
		ResponseTo:    int32(binary.LittleEndian.Uint32(src[8:12])),
		OpCode:        int32(binary.LittleEndian.Uint32(src[12:16])),
	}, nil
}

// ReadMessage strictly reads one framed MongoDB wire message using io.ReadFull.
// Handles TCP coalescing and byte-by-byte fragmentation cleanly.
func ReadMessage(r io.Reader) (*WireMessage, error) {
	var hdrBuf [MsgHeaderLen]byte
	if _, err := io.ReadFull(r, hdrBuf[:]); err != nil {
		return nil, err
	}
	hdr, err := ParseHeader(hdrBuf[:])
	if err != nil {
		return nil, err
	}
	if hdr.MessageLength < MsgHeaderLen {
		return nil, fmt.Errorf(core.Tr("非法 messageLength: %d (< 16)", "Invalid messageLength: %d (< 16)"), hdr.MessageLength)
	}
	if hdr.MessageLength > MaxMessageSizeBytes {
		return nil, fmt.Errorf(core.Tr("messageLength %d 超过上限 %d", "messageLength %d exceeds limit %d"), hdr.MessageLength, MaxMessageSizeBytes)
	}
	raw := make([]byte, hdr.MessageLength)
	copy(raw[0:MsgHeaderLen], hdrBuf[:])
	if hdr.MessageLength > MsgHeaderLen {
		if _, err := io.ReadFull(r, raw[MsgHeaderLen:]); err != nil {
			return nil, err
		}
	}
	return &WireMessage{
		Header: hdr,
		Body:   raw[MsgHeaderLen:],
		Raw:    raw,
	}, nil
}

// EncodeOpMsg serializes an OP_MSG (2013) frame with optional CRC-32C Castagnoli LE checksum.
func EncodeOpMsg(reqID, respTo int32, flagBits uint32, sections []OpMsgSection, includeChecksum bool) (*WireMessage, error) {
	if includeChecksum {
		flagBits |= FlagChecksumPresent
	} else {
		flagBits &^= FlagChecksumPresent
	}

	buf := make([]byte, MsgHeaderLen+4, 128)
	binary.LittleEndian.PutUint32(buf[MsgHeaderLen:MsgHeaderLen+4], flagBits)

	for _, sec := range sections {
		switch sec.Kind {
		case SectionKindBody, SectionKindTelemetry:
			encoded, err := EncodeDoc(sec.Body)
			if err != nil {
				return nil, err
			}
			buf = append(buf, sec.Kind)
			buf = append(buf, encoded...)

		case SectionKindDocSeq:
			if strings.IndexByte(sec.SeqID, 0) >= 0 {
				return nil, fmt.Errorf(core.Tr("OP_MSG 文档序列标识 %q 含非法空字节", "OP_MSG document sequence id %q contains NUL byte"), sec.SeqID)
			}
			seqPayload := make([]byte, 4, 64)
			seqPayload = appendCString(seqPayload, sec.SeqID)
			for _, d := range sec.Docs {
				encoded, err := EncodeDoc(d)
				if err != nil {
					return nil, err
				}
				seqPayload = append(seqPayload, encoded...)
			}
			binary.LittleEndian.PutUint32(seqPayload[0:4], uint32(len(seqPayload)))
			buf = append(buf, SectionKindDocSeq)
			buf = append(buf, seqPayload...)

		default:
			return nil, fmt.Errorf(core.Tr("不支持的 OP_MSG section kind: %d", "Unsupported OP_MSG section kind: %d"), sec.Kind)
		}
	}

	if includeChecksum {
		var crcBuf [4]byte
		buf = append(buf, crcBuf[:]...)
	}
	if len(buf) > MaxMessageSizeBytes {
		return nil, fmt.Errorf(core.Tr("OP_MSG 总长 %d 超过上限 %d", "OP_MSG length %d exceeds limit %d"), len(buf), MaxMessageSizeBytes)
	}
	hdr := MsgHeader{
		MessageLength: int32(len(buf)),
		RequestID:     reqID,
		ResponseTo:    respTo,
		OpCode:        OpMsg,
	}
	FormatHeader(buf[0:MsgHeaderLen], hdr)
	if includeChecksum {
		crc := CRC32C(buf[:len(buf)-4])
		binary.LittleEndian.PutUint32(buf[len(buf)-4:], crc)
	}
	return &WireMessage{
		Header: hdr,
		Body:   buf[MsgHeaderLen:],
		Raw:    buf,
	}, nil
}

// DecodeOpMsg parses and validates an OP_MSG (2013) message including optional CRC-32C checksum.
func DecodeOpMsg(msg *WireMessage) (*OpMsgFrame, error) {
	if msg == nil || msg.Header.OpCode != OpMsg {
		return nil, errors.New(core.Tr("不是 OP_MSG (2013) 报文", "Not an OP_MSG (2013) message"))
	}
	if len(msg.Body) < 4 {
		return nil, fmt.Errorf(core.Tr("OP_MSG 负载过短: %d (< 4)", "OP_MSG body too short: %d (< 4)"), len(msg.Body))
	}
	flags := binary.LittleEndian.Uint32(msg.Body[0:4])
	if flags&FlagRequiredUnknownMask != 0 {
		return nil, fmt.Errorf(core.Tr("OP_MSG 包含未知必选 flagBits: 0x%08X", "OP_MSG has unknown required flagBits: 0x%08X"), flags)
	}
	out := &OpMsgFrame{
		Header:        msg.Header,
		FlagBits:      flags,
		ChecksumValid: true,
	}
	bodyEnd := len(msg.Body)
	if flags&FlagChecksumPresent != 0 {
		if bodyEnd < 8 {
			return nil, errors.New(core.Tr("OP_MSG checksumPresent 置位但缺少 4 字节校验和", "OP_MSG checksumPresent set but missing 4-byte checksum"))
		}
		out.HasChecksum = true
		bodyEnd -= 4
		gotCRC := binary.LittleEndian.Uint32(msg.Body[bodyEnd : bodyEnd+4])
		wantCRC := CRC32C(msg.Raw[:len(msg.Raw)-4])
		out.Checksum = gotCRC
		out.ChecksumValid = gotCRC == wantCRC
	}

	off := 4
	bodyCount := 0
	seqSeen := make(map[string]bool)
	for off < bodyEnd {
		kind := msg.Body[off]
		off++
		switch kind {
		case SectionKindBody, SectionKindTelemetry:
			doc, n, err := DecodeDocPrefix(msg.Body[off:bodyEnd], 0)
			if err != nil {
				return nil, fmt.Errorf(core.Tr("OP_MSG kind=%d 文档解析失败: %w", "OP_MSG kind=%d doc decode failed: %w"), kind, err)
			}
			off += n
			if kind == SectionKindBody {
				bodyCount++
			}
			out.Sections = append(out.Sections, OpMsgSection{Kind: kind, Body: doc})

		case SectionKindDocSeq:
			if off+4 > bodyEnd {
				return nil, errors.New(core.Tr("OP_MSG kind=1 size 字段截断", "OP_MSG kind=1 size truncated"))
			}
			seqSize := int(int32(binary.LittleEndian.Uint32(msg.Body[off : off+4])))
			if seqSize < 5 || off+seqSize > bodyEnd {
				return nil, fmt.Errorf(core.Tr("OP_MSG kind=1 size 非法: %d", "Invalid OP_MSG kind=1 size: %d"), seqSize)
			}
			seqSlice := msg.Body[off : off+seqSize]
			id, next, err := readCString(seqSlice, 4)
			if err != nil {
				return nil, fmt.Errorf(core.Tr("OP_MSG kind=1 identifier 非法: %w", "Invalid OP_MSG kind=1 identifier: %w"), err)
			}
			if seqSeen[id] {
				return nil, fmt.Errorf(core.Tr("OP_MSG 文档序列标识重复: %q", "Duplicate OP_MSG document sequence identifier: %q"), id)
			}
			seqSeen[id] = true
			var docs []Doc
			pos := next
			for pos < len(seqSlice) {
				d, dn, derr := DecodeDocPrefix(seqSlice[pos:], 0)
				if derr != nil {
					return nil, fmt.Errorf(core.Tr("OP_MSG kind=1(%s) 文档解析失败: %w", "OP_MSG kind=1(%s) doc decode failed: %w"), id, derr)
				}
				docs = append(docs, d)
				pos += dn
			}
			off += seqSize
			out.Sections = append(out.Sections, OpMsgSection{Kind: SectionKindDocSeq, SeqID: id, Docs: docs})

		default:
			return nil, fmt.Errorf(core.Tr("未知 OP_MSG section kind: %d", "Unknown OP_MSG section kind: %d"), kind)
		}
	}
	if bodyCount != 1 {
		return nil, fmt.Errorf(core.Tr("OP_MSG 必须包含恰好 1 个 kind=0 文档段，实际=%d", "OP_MSG must contain exactly 1 kind=0 body section, got %d"), bodyCount)
	}
	return out, nil
}

// PrimaryDoc returns the single kind=0 body document of the OP_MSG.
func (m *OpMsgFrame) PrimaryDoc() Doc {
	for _, s := range m.Sections {
		if s.Kind == SectionKindBody {
			return s.Body
		}
	}
	return nil
}

// EffectiveCommandDoc returns a cloned kind=0 body document with any kind=1
// document sequences merged as BSON arrays (e.g., "documents", "updates", "deletes").
func (m *OpMsgFrame) EffectiveCommandDoc() Doc {
	base := m.PrimaryDoc().Clone()
	for _, s := range m.Sections {
		if s.Kind == SectionKindDocSeq {
			arr := make([]any, len(s.Docs))
			for i, d := range s.Docs {
				arr[i] = d.Clone()
			}
			base.Set(s.SeqID, arr)
		}
	}
	return base
}

// CommandName returns the first key of the kind=0 body document (MongoDB convention).
func (m *OpMsgFrame) CommandName() string {
	d := m.PrimaryDoc()
	if len(d) == 0 {
		return ""
	}
	return d[0].Key
}

// EncodeOpQuery encodes a legacy OP_QUERY (2004) message.
func EncodeOpQuery(reqID int32, flags uint32, fullColl string, skip, ret int32, query Doc, selector *Doc) (*WireMessage, error) {
	if strings.IndexByte(fullColl, 0) >= 0 {
		return nil, errors.New(core.Tr("fullCollectionName 含非法空字节", "fullCollectionName contains NUL byte"))
	}
	qBytes, err := EncodeDoc(query)
	if err != nil {
		return nil, err
	}
	var sBytes []byte
	if selector != nil {
		sBytes, err = EncodeDoc(*selector)
		if err != nil {
			return nil, err
		}
	}
	buf := make([]byte, MsgHeaderLen+4, 128)
	binary.LittleEndian.PutUint32(buf[MsgHeaderLen:MsgHeaderLen+4], flags)
	buf = appendCString(buf, fullColl)
	var tail [8]byte
	binary.LittleEndian.PutUint32(tail[0:4], uint32(skip))
	binary.LittleEndian.PutUint32(tail[4:8], uint32(ret))
	buf = append(buf, tail[:]...)
	buf = append(buf, qBytes...)
	buf = append(buf, sBytes...)

	hdr := MsgHeader{
		MessageLength: int32(len(buf)),
		RequestID:     reqID,
		ResponseTo:    0,
		OpCode:        OpQuery,
	}
	FormatHeader(buf[0:MsgHeaderLen], hdr)
	return &WireMessage{Header: hdr, Body: buf[MsgHeaderLen:], Raw: buf}, nil
}

// DecodeOpQuery decodes a legacy OP_QUERY (2004) message.
func DecodeOpQuery(msg *WireMessage) (*OpQueryFrame, error) {
	if msg == nil || msg.Header.OpCode != OpQuery {
		return nil, errors.New(core.Tr("不是 OP_QUERY (2004) 报文", "Not an OP_QUERY (2004) message"))
	}
	if len(msg.Body) < 14 {
		return nil, fmt.Errorf(core.Tr("OP_QUERY 负载过短: %d", "OP_QUERY body too short: %d"), len(msg.Body))
	}
	flags := binary.LittleEndian.Uint32(msg.Body[0:4])
	fcn, next, err := readCString(msg.Body, 4)
	if err != nil {
		return nil, fmt.Errorf(core.Tr("OP_QUERY fullCollectionName 非法: %w", "Invalid OP_QUERY fullCollectionName: %w"), err)
	}
	if next+8 > len(msg.Body) {
		return nil, errors.New(core.Tr("OP_QUERY skip/return 字段截断", "OP_QUERY skip/return truncated"))
	}
	skip := int32(binary.LittleEndian.Uint32(msg.Body[next : next+4]))
	ret := int32(binary.LittleEndian.Uint32(msg.Body[next+4 : next+8]))
	off := next + 8
	qDoc, qn, err := DecodeDocPrefix(msg.Body[off:], 0)
	if err != nil {
		return nil, fmt.Errorf(core.Tr("OP_QUERY 查询文档解析失败: %w", "OP_QUERY query doc decode failed: %w"), err)
	}
	off += qn
	out := &OpQueryFrame{
		Header:             msg.Header,
		Flags:              flags,
		FullCollectionName: fcn,
		NumberToSkip:       skip,
		NumberToReturn:     ret,
		Query:              qDoc,
	}
	if off < len(msg.Body) {
		sel, sn, serr := DecodeDocPrefix(msg.Body[off:], 0)
		if serr != nil {
			return nil, fmt.Errorf(core.Tr("OP_QUERY 投影文档解析失败: %w", "OP_QUERY projection doc decode failed: %w"), serr)
		}
		out.ReturnFieldsSelector = sel
		out.HasSelector = true
		off += sn
	}
	if off != len(msg.Body) {
		return nil, fmt.Errorf(core.Tr("OP_QUERY 末尾存在多余字节 (%d)", "OP_QUERY has trailing bytes (%d)"), len(msg.Body)-off)
	}
	return out, nil
}

// EncodeOpReply encodes a legacy OP_REPLY (1) message.
func EncodeOpReply(reqID, respTo int32, flags uint32, cursorID int64, startingFrom int32, docs []Doc) (*WireMessage, error) {
	buf := make([]byte, MsgHeaderLen+20, 128)
	binary.LittleEndian.PutUint32(buf[MsgHeaderLen:MsgHeaderLen+4], flags)
	binary.LittleEndian.PutUint64(buf[MsgHeaderLen+4:MsgHeaderLen+12], uint64(cursorID))
	binary.LittleEndian.PutUint32(buf[MsgHeaderLen+12:MsgHeaderLen+16], uint32(startingFrom))
	binary.LittleEndian.PutUint32(buf[MsgHeaderLen+16:MsgHeaderLen+20], uint32(len(docs)))
	for _, d := range docs {
		encoded, err := EncodeDoc(d)
		if err != nil {
			return nil, err
		}
		buf = append(buf, encoded...)
	}
	hdr := MsgHeader{
		MessageLength: int32(len(buf)),
		RequestID:     reqID,
		ResponseTo:    respTo,
		OpCode:        OpReply,
	}
	FormatHeader(buf[0:MsgHeaderLen], hdr)
	return &WireMessage{Header: hdr, Body: buf[MsgHeaderLen:], Raw: buf}, nil
}

// DecodeOpReply decodes a legacy OP_REPLY (1) message.
func DecodeOpReply(msg *WireMessage) (*OpReplyFrame, error) {
	if msg == nil || msg.Header.OpCode != OpReply {
		return nil, errors.New(core.Tr("不是 OP_REPLY (1) 报文", "Not an OP_REPLY (1) message"))
	}
	if len(msg.Body) < 20 {
		return nil, fmt.Errorf(core.Tr("OP_REPLY 负载过短: %d (< 20)", "OP_REPLY body too short: %d (< 20)"), len(msg.Body))
	}
	flags := binary.LittleEndian.Uint32(msg.Body[0:4])
	cursorID := int64(binary.LittleEndian.Uint64(msg.Body[4:12]))
	startingFrom := int32(binary.LittleEndian.Uint32(msg.Body[12:16]))
	numRet := int32(binary.LittleEndian.Uint32(msg.Body[16:20]))
	if numRet < 0 {
		return nil, fmt.Errorf(core.Tr("OP_REPLY numberReturned 非法: %d", "Invalid OP_REPLY numberReturned: %d"), numRet)
	}
	off := 20
	docs := make([]Doc, 0, numRet)
	for i := int32(0); i < numRet; i++ {
		d, n, err := DecodeDocPrefix(msg.Body[off:], 0)
		if err != nil {
			return nil, fmt.Errorf(core.Tr("OP_REPLY 文档[%d]解析失败: %w", "OP_REPLY doc[%d] decode failed: %w"), i, err)
		}
		docs = append(docs, d)
		off += n
	}
	if off != len(msg.Body) {
		return nil, fmt.Errorf(core.Tr("OP_REPLY 末尾存在多余字节 (%d)", "OP_REPLY has trailing bytes (%d)"), len(msg.Body)-off)
	}
	return &OpReplyFrame{
		Header:         msg.Header,
		ResponseFlags:  flags,
		CursorID:       cursorID,
		StartingFrom:   startingFrom,
		NumberReturned: numRet,
		Documents:      docs,
	}, nil
}

// FormatOpMsgFlags formats OP_MSG flagBits as a readable string.
func FormatOpMsgFlags(flags uint32) string {
	var parts []string
	if flags&FlagChecksumPresent != 0 {
		parts = append(parts, "checksumPresent")
	}
	if flags&FlagMoreToCome != 0 {
		parts = append(parts, "moreToCome")
	}
	if flags&FlagExhaustAllowed != 0 {
		parts = append(parts, "exhaustAllowed")
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, "|")
}

// FormatReplyFlags formats OP_REPLY responseFlags.
func FormatReplyFlags(flags uint32) string {
	var parts []string
	if flags&ReplyFlagCursorNotFound != 0 {
		parts = append(parts, "cursorNotFound")
	}
	if flags&ReplyFlagQueryFailure != 0 {
		parts = append(parts, "queryFailure")
	}
	if flags&ReplyFlagShardConfigStale != 0 {
		parts = append(parts, "shardConfigStale")
	}
	if flags&ReplyFlagAwaitCapable != 0 {
		parts = append(parts, "awaitCapable")
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, "|")
}

// FormatQueryFlags formats OP_QUERY flags.
func FormatQueryFlags(flags uint32) string {
	var parts []string
	if flags&QueryFlagTailableCursor != 0 {
		parts = append(parts, "tailableCursor")
	}
	if flags&QueryFlagSlaveOk != 0 {
		parts = append(parts, "slaveOk")
	}
	if flags&QueryFlagNoCursorTimeout != 0 {
		parts = append(parts, "noCursorTimeout")
	}
	if flags&QueryFlagAwaitData != 0 {
		parts = append(parts, "awaitData")
	}
	if flags&QueryFlagExhaust != 0 {
		parts = append(parts, "exhaust")
	}
	if flags&QueryFlagPartial != 0 {
		parts = append(parts, "partial")
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, "|")
}

// SplitFullCollectionName splits "db.coll" into ("db", "coll").
func SplitFullCollectionName(fcn string) (string, string) {
	idx := strings.IndexByte(fcn, '.')
	if idx < 0 {
		return fcn, ""
	}
	return fcn[:idx], fcn[idx+1:]
}
