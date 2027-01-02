package kafka

import (
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"io"
	"time"
)

const (
	RecordBatchMagicV2     int8   = 2
	RecordBatchHeaderBytes int    = 61 // 12 (baseOffset+batchLength) + 49 fixed header fields
	AttrCompressionMask    int16  = 0x07
	AttrTimestampTypeMask  int16  = 0x08
	AttrTransactionalMask  int16  = 0x10
	AttrControlBatchMask   int16  = 0x20
)

var crc32cTable = crc32.MakeTable(crc32.Castagnoli)

// ComputeCRC32C returns the CRC-32C (Castagnoli) checksum matching Apache Kafka RecordBatch v2.
func ComputeCRC32C(data []byte) uint32 {
	return crc32.Checksum(data, crc32cTable)
}

// RecordHeader models a single key/value header inside a Kafka v2 Record.
type RecordHeader struct {
	Key   string `json:"key"`
	Value []byte `json:"-"`
}

// Record models a single Kafka v2 Record.
type Record struct {
	Attributes     int8           `json:"attributes"`
	TimestampDelta int64          `json:"timestampDelta"`
	OffsetDelta    int32          `json:"offsetDelta"`
	Key            []byte         `json:"-"`
	HasKey         bool           `json:"hasKey"`
	Value          []byte         `json:"-"`
	HasValue       bool           `json:"hasValue"`
	Headers        []RecordHeader `json:"-"`
}

// RecordBatch models a Kafka RecordBatch v2 (magic=2, KIP-98).
type RecordBatch struct {
	BaseOffset           int64    `json:"baseOffset"`
	BatchLength          int32    `json:"batchLength"`
	PartitionLeaderEpoch int32    `json:"partitionLeaderEpoch"`
	Magic                int8     `json:"magic"`
	CRC                  uint32   `json:"crc"`
	ComputedCRC          uint32   `json:"computedCrc"`
	Attributes           int16    `json:"attributes"`
	LastOffsetDelta      int32    `json:"lastOffsetDelta"`
	BaseTimestamp        int64    `json:"baseTimestamp"`
	MaxTimestamp         int64    `json:"maxTimestamp"`
	ProducerID           int64    `json:"producerId"`
	ProducerEpoch        int16    `json:"producerEpoch"`
	BaseSequence         int32    `json:"baseSequence"`
	Records              []Record `json:"records"`
}

// RecordHeaderView is a JSON-safe header view (zero raw []byte).
type RecordHeaderView struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// RecordView is a JSON-safe message view (zero raw []byte).
type RecordView struct {
	Offset    int64              `json:"offset"`
	Timestamp int64              `json:"timestamp"`
	TimeText  string             `json:"timeText"`
	Key       string             `json:"key"`
	HasKey    bool               `json:"hasKey"`
	Value     string             `json:"value"`
	ValueLen  int                `json:"valueLen"`
	CRC32C    string             `json:"crc32c"`
	Headers   []RecordHeaderView `json:"headers,omitempty"`
}

// EncodeRecordBatchV2 serializes a RecordBatch v2 with a freshly computed Castagnoli CRC-32C.
func EncodeRecordBatchV2(b RecordBatch) ([]byte, uint32, error) {
	compression := b.Attributes & AttrCompressionMask
	if compression != 0 {
		return nil, 0, &KafkaError{Code: ErrUnsupportedCompression, Message: fmt.Sprintf("compression codec %d unsupported", compression)}
	}
	if b.Magic == 0 {
		b.Magic = RecordBatchMagicV2
	}
	if b.Magic != RecordBatchMagicV2 {
		return nil, 0, &KafkaError{Code: ErrUnsupportedMsgFormat, Message: fmt.Sprintf("magic=%d unsupported", b.Magic)}
	}
	if b.ProducerID == 0 && b.ProducerEpoch == 0 && b.BaseSequence == 0 {
		b.ProducerID = -1
		b.ProducerEpoch = -1
		b.BaseSequence = -1
	}

	var recsBuf Writer
	lastOffsetDelta := int32(0)
	maxTS := b.BaseTimestamp
	for i, rec := range b.Records {
		od := rec.OffsetDelta
		if i > 0 && od == 0 {
			od = int32(i)
		}
		if od > lastOffsetDelta {
			lastOffsetDelta = od
		}
		if ts := b.BaseTimestamp + rec.TimestampDelta; ts > maxTS {
			maxTS = ts
		}
		var body Writer
		body.WriteInt8(rec.Attributes)
		body.WriteVarint(rec.TimestampDelta)
		body.WriteVarint(int64(od))
		if !rec.HasKey && rec.Key == nil {
			body.WriteVarint(-1)
		} else {
			body.WriteVarint(int64(len(rec.Key)))
			body.WriteRaw(rec.Key)
		}
		if !rec.HasValue && rec.Value == nil {
			body.WriteVarint(-1)
		} else {
			body.WriteVarint(int64(len(rec.Value)))
			body.WriteRaw(rec.Value)
		}
		body.WriteVarint(int64(len(rec.Headers)))
		for _, hdr := range rec.Headers {
			body.WriteVarint(int64(len(hdr.Key)))
			body.WriteRaw([]byte(hdr.Key))
			if hdr.Value == nil {
				body.WriteVarint(-1)
			} else {
				body.WriteVarint(int64(len(hdr.Value)))
				body.WriteRaw(hdr.Value)
			}
		}
		rawBody := body.Bytes()
		recsBuf.WriteVarint(int64(len(rawBody)))
		recsBuf.WriteRaw(rawBody)
	}
	if len(b.Records) == 0 {
		lastOffsetDelta = 0
	} else if b.LastOffsetDelta > lastOffsetDelta {
		lastOffsetDelta = b.LastOffsetDelta
	}
	if b.MaxTimestamp > maxTS {
		maxTS = b.MaxTimestamp
	}

	recordsBytes := recsBuf.Bytes()
	batchLength := int32(49 + len(recordsBytes))
	total := RecordBatchHeaderBytes + len(recordsBytes)
	out := make([]byte, total)

	binary.BigEndian.PutUint64(out[0:8], uint64(b.BaseOffset))
	binary.BigEndian.PutUint32(out[8:12], uint32(batchLength))
	binary.BigEndian.PutUint32(out[12:16], uint32(b.PartitionLeaderEpoch))
	out[16] = byte(RecordBatchMagicV2)
	// out[17:21] filled after CRC computation
	binary.BigEndian.PutUint16(out[21:23], uint16(b.Attributes))
	binary.BigEndian.PutUint32(out[23:27], uint32(lastOffsetDelta))
	binary.BigEndian.PutUint64(out[27:35], uint64(b.BaseTimestamp))
	binary.BigEndian.PutUint64(out[35:43], uint64(maxTS))
	binary.BigEndian.PutUint64(out[43:51], uint64(b.ProducerID))
	binary.BigEndian.PutUint16(out[51:53], uint16(b.ProducerEpoch))
	binary.BigEndian.PutUint32(out[53:57], uint32(b.BaseSequence))
	binary.BigEndian.PutUint32(out[57:61], uint32(len(b.Records)))
	copy(out[61:], recordsBytes)

	crc := ComputeCRC32C(out[21:])
	binary.BigEndian.PutUint32(out[17:21], crc)
	return out, crc, nil
}

// DecodeRecordBatches decodes one or more concatenated RecordBatch v2 frames.
// When verifyCRC is true, magic!=2, unsupported compression, or CRC-32C mismatch returns a *KafkaError.
func DecodeRecordBatches(raw []byte, verifyCRC bool) ([]RecordBatch, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var out []RecordBatch
	pos := 0
	for pos < len(raw) {
		if len(raw)-pos < 12 {
			return nil, &KafkaError{Code: ErrCorruptMessage, Message: fmt.Sprintf("truncated batch prefix: %d bytes left", len(raw)-pos)}
		}
		baseOffset := int64(binary.BigEndian.Uint64(raw[pos : pos+8]))
		batchLen := int32(binary.BigEndian.Uint32(raw[pos+8 : pos+12]))
		if batchLen < 49 || pos+12+int(batchLen) > len(raw) {
			return nil, &KafkaError{Code: ErrCorruptMessage, Message: fmt.Sprintf("invalid batchLength=%d (remaining=%d)", batchLen, len(raw)-pos-12)}
		}
		batchEnd := pos + 12 + int(batchLen)
		slice := raw[pos:batchEnd]

		epoch := int32(binary.BigEndian.Uint32(slice[12:16]))
		magic := int8(slice[16])
		if magic != RecordBatchMagicV2 {
			return nil, &KafkaError{Code: ErrUnsupportedMsgFormat, Message: fmt.Sprintf("unsupported magic=%d (expected 2)", magic)}
		}
		crcGot := binary.BigEndian.Uint32(slice[17:21])
		crcCalc := ComputeCRC32C(slice[21:])
		if verifyCRC && crcGot != crcCalc {
			return nil, &KafkaError{
				Code:    ErrCorruptMessage,
				Message: fmt.Sprintf("CRC-32C mismatch: got=0x%08X computed=0x%08X", crcGot, crcCalc),
			}
		}

		attrs := int16(binary.BigEndian.Uint16(slice[21:23]))
		codec := attrs & AttrCompressionMask
		if codec != 0 {
			return nil, &KafkaError{Code: ErrUnsupportedCompression, Message: fmt.Sprintf("compression codec %d unsupported", codec)}
		}
		lastOffsetDelta := int32(binary.BigEndian.Uint32(slice[23:27]))
		baseTS := int64(binary.BigEndian.Uint64(slice[27:35]))
		maxTS := int64(binary.BigEndian.Uint64(slice[35:43]))
		producerID := int64(binary.BigEndian.Uint64(slice[43:51]))
		producerEpoch := int16(binary.BigEndian.Uint16(slice[51:53]))
		baseSeq := int32(binary.BigEndian.Uint32(slice[53:57]))
		recCount := int32(binary.BigEndian.Uint32(slice[57:61]))
		if recCount < 0 || recCount > 100000 {
			return nil, &KafkaError{Code: ErrCorruptMessage, Message: fmt.Sprintf("invalid recordsCount=%d", recCount)}
		}

		r := NewReader(slice[61:])
		recs := make([]Record, 0, recCount)
		for i := int32(0); i < recCount; i++ {
			rec, err := decodeSingleRecordV2(r)
			if err != nil {
				return nil, &KafkaError{Code: ErrCorruptMessage, Message: fmt.Sprintf("record[%d] decode failed: %v", i, err)}
			}
			recs = append(recs, rec)
		}

		out = append(out, RecordBatch{
			BaseOffset:           baseOffset,
			BatchLength:          batchLen,
			PartitionLeaderEpoch: epoch,
			Magic:                magic,
			CRC:                  crcGot,
			ComputedCRC:          crcCalc,
			Attributes:           attrs,
			LastOffsetDelta:      lastOffsetDelta,
			BaseTimestamp:        baseTS,
			MaxTimestamp:         maxTS,
			ProducerID:           producerID,
			ProducerEpoch:        producerEpoch,
			BaseSequence:         baseSeq,
			Records:              recs,
		})
		pos = batchEnd
	}
	return out, nil
}

func decodeSingleRecordV2(r *Reader) (Record, error) {
	recLen, err := r.ReadVarint()
	if err != nil {
		return Record{}, err
	}
	if recLen < 0 || int(recLen) > r.Remaining() {
		return Record{}, io.ErrUnexpectedEOF
	}
	raw, err := r.ReadRaw(int(recLen))
	if err != nil {
		return Record{}, err
	}
	rr := NewReader(raw)
	attrs, err := rr.ReadInt8()
	if err != nil {
		return Record{}, err
	}
	tsDelta, err := rr.ReadVarint()
	if err != nil {
		return Record{}, err
	}
	offDelta, err := rr.ReadVarint()
	if err != nil {
		return Record{}, err
	}
	keyLen, err := rr.ReadVarint()
	if err != nil {
		return Record{}, err
	}
	var key []byte
	hasKey := false
	if keyLen >= 0 {
		kraw, err := rr.ReadRaw(int(keyLen))
		if err != nil {
			return Record{}, err
		}
		key = make([]byte, len(kraw))
		copy(key, kraw)
		hasKey = true
	}
	valLen, err := rr.ReadVarint()
	if err != nil {
		return Record{}, err
	}
	var val []byte
	hasVal := false
	if valLen >= 0 {
		vraw, err := rr.ReadRaw(int(valLen))
		if err != nil {
			return Record{}, err
		}
		val = make([]byte, len(vraw))
		copy(val, vraw)
		hasVal = true
	}
	hdrCount, err := rr.ReadVarint()
	if err != nil {
		return Record{}, err
	}
	if hdrCount < 0 || hdrCount > 1024 {
		return Record{}, fmt.Errorf("invalid header count=%d", hdrCount)
	}
	var headers []RecordHeader
	if hdrCount > 0 {
		headers = make([]RecordHeader, 0, hdrCount)
		for i := int64(0); i < hdrCount; i++ {
			hkLen, err := rr.ReadVarint()
			if err != nil {
				return Record{}, err
			}
			hkRaw, err := rr.ReadRaw(int(hkLen))
			if err != nil {
				return Record{}, err
			}
			hvLen, err := rr.ReadVarint()
			if err != nil {
				return Record{}, err
			}
			var hv []byte
			if hvLen >= 0 {
				hvRaw, err := rr.ReadRaw(int(hvLen))
				if err != nil {
					return Record{}, err
				}
				hv = make([]byte, len(hvRaw))
				copy(hv, hvRaw)
			}
			headers = append(headers, RecordHeader{Key: string(hkRaw), Value: hv})
		}
	}
	return Record{
		Attributes:     attrs,
		TimestampDelta: tsDelta,
		OffsetDelta:    int32(offDelta),
		Key:            key,
		HasKey:         hasKey,
		Value:          val,
		HasValue:       hasVal,
		Headers:        headers,
	}, nil
}

// BuildSingleRecordBatch creates a single-record RecordBatch v2 payload ready for Produce.
func BuildSingleRecordBatch(key, value []byte, hasKey bool, headers []RecordHeader, tsMs int64) ([]byte, uint32, error) {
	if tsMs <= 0 {
		tsMs = time.Now().UnixMilli()
	}
	var k []byte
	if hasKey {
		k = key
	}
	b := RecordBatch{
		BaseOffset:           0,
		PartitionLeaderEpoch: 0,
		Magic:                RecordBatchMagicV2,
		Attributes:           0,
		LastOffsetDelta:      0,
		BaseTimestamp:        tsMs,
		MaxTimestamp:         tsMs,
		ProducerID:           -1,
		ProducerEpoch:        -1,
		BaseSequence:         -1,
		Records: []Record{
			{
				OffsetDelta:    0,
				TimestampDelta: 0,
				Key:            k,
				HasKey:         hasKey,
				Value:          value,
				HasValue:       true,
				Headers:        headers,
			},
		},
	}
	return EncodeRecordBatchV2(b)
}

func formatEpochMs(ms int64) string {
	if ms <= 0 {
		return ""
	}
	return time.UnixMilli(ms).Format("2006-01-02 15:04:05.000")
}
