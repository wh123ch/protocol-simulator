package kafka

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"protosim/core"
)

type storedRecord struct {
	Offset    int64
	Timestamp int64
	Key       []byte
	HasKey    bool
	Value     []byte
	HasValue  bool
	Headers   []RecordHeader
	CRC32C    uint32
}

type partitionLog struct {
	Index          int32
	LogStartOffset int64
	NextOffset     int64
	Records        []storedRecord
	TotalProduced  uint64
	TotalBytes     uint64
}

type topicState struct {
	Name       string
	IsInternal bool
	CreatedAt  string
	Partitions []*partitionLog
}

type committedOffsetEntry struct {
	Offset    int64  `json:"offset"`
	Metadata  string `json:"metadata"`
	UpdatedAt string `json:"updatedAt"`
}

type memberEntry struct {
	MemberID      string `json:"memberId"`
	GenerationID  int32  `json:"generationId"`
	LastHeartbeat string `json:"lastHeartbeat"`
}

// --- JSON-Safe View Structs (zero raw []byte) ---

type PartitionSummary struct {
	Index          int32  `json:"index"`
	LogStartOffset int64  `json:"logStartOffset"`
	HighWatermark  int64  `json:"highWatermark"`
	RecordCount    int    `json:"recordCount"`
	TotalProduced  uint64 `json:"totalProduced"`
	TotalBytes     uint64 `json:"totalBytes"`
}

type TopicSummary struct {
	Name           string             `json:"name"`
	IsInternal     bool               `json:"isInternal"`
	CreatedAt      string             `json:"createdAt"`
	PartitionCount int                `json:"partitionCount"`
	TotalRecords   int                `json:"totalRecords"`
	Partitions     []PartitionSummary `json:"partitions"`
}

type GroupOffsetView struct {
	GroupID   string `json:"groupId"`
	Topic     string `json:"topic"`
	Partition int32  `json:"partition"`
	Offset    int64  `json:"offset"`
	Metadata  string `json:"metadata"`
	UpdatedAt string `json:"updatedAt"`
	Lag       int64  `json:"lag"`
}

type GroupSummary struct {
	GroupID string            `json:"groupId"`
	Members []memberEntry     `json:"members"`
	Offsets []GroupOffsetView `json:"offsets"`
}

// Broker is a thread-safe in-memory single-node Kafka broker store.
type Broker struct {
	mu                sync.RWMutex
	maxRecordsPerPart int
	topics            map[string]*topicState
	offsets           map[string]map[string]map[int32]committedOffsetEntry // group -> topic -> partition
	members           map[string]map[string]memberEntry                    // group -> memberID
}

// NewBroker constructs an empty Kafka broker store.
func NewBroker(maxRecordsPerPart int) *Broker {
	if maxRecordsPerPart < 50 {
		maxRecordsPerPart = DefaultMaxRecordsLog
	}
	return &Broker{
		maxRecordsPerPart: maxRecordsPerPart,
		topics:            make(map[string]*topicState),
		offsets:           make(map[string]map[string]map[int32]committedOffsetEntry),
		members:           make(map[string]map[string]memberEntry),
	}
}

func (b *Broker) SetMaxRecordsPerPart(n int) {
	if n < 50 {
		return
	}
	b.mu.Lock()
	b.maxRecordsPerPart = n
	b.mu.Unlock()
}

// SeedDemo initializes sample topics ("demo-events" with 2 partitions, "telemetry" with 1 partition) and records.
func (b *Broker) SeedDemo() {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	nowStr := now.Format("15:04:05")

	ensureTopic := func(name string, parts int32) *topicState {
		t, ok := b.topics[name]
		if !ok {
			t = &topicState{
				Name:       name,
				CreatedAt:  nowStr,
				Partitions: make([]*partitionLog, 0, parts),
			}
			for i := int32(0); i < parts; i++ {
				t.Partitions = append(t.Partitions, &partitionLog{Index: i})
			}
			b.topics[name] = t
		}
		return t
	}

	ev := ensureTopic("demo-events", 2)
	if ev.Partitions[0].NextOffset == 0 {
		b.appendRecordLocked(ev.Partitions[0], []byte("order-1001"), true, []byte(`{"event":"created","amount":199.5}`), []RecordHeader{{Key: "source", Value: []byte("protosim")}}, now.Add(-10*time.Second).UnixMilli())
		b.appendRecordLocked(ev.Partitions[0], []byte("order-1002"), true, []byte(`{"event":"paid","amount":88.0}`), nil, now.Add(-5*time.Second).UnixMilli())
	}
	if len(ev.Partitions) > 1 && ev.Partitions[1].NextOffset == 0 {
		b.appendRecordLocked(ev.Partitions[1], []byte("user-42"), true, []byte(`{"event":"login","region":"ap-east"}`), nil, now.Add(-3*time.Second).UnixMilli())
	}

	tel := ensureTopic("telemetry", 1)
	if tel.Partitions[0].NextOffset == 0 {
		b.appendRecordLocked(tel.Partitions[0], []byte("sensor-a"), true, []byte(`{"temp":24.6,"humidity":58.2}`), nil, now.Add(-8*time.Second).UnixMilli())
		b.appendRecordLocked(tel.Partitions[0], []byte("sensor-b"), true, []byte(`{"temp":25.1,"humidity":55.9}`), nil, now.Add(-2*time.Second).UnixMilli())
	}

	// Seed a demo consumer group offset so the broker UI immediately shows group lag.
	b.commitOffsetLocked("demo-group", "demo-events", 0, 1, "seed-cursor")
	b.commitOffsetLocked("demo-group", "telemetry", 0, 1, "seed-cursor")
}

func validTopicName(name string) bool {
	if name == "" || len(name) > 249 || name == "." || name == ".." {
		return false
	}
	for _, ch := range name {
		ok := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
			(ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-'
		if !ok {
			return false
		}
	}
	return true
}

// CreateTopic creates a new topic (validateOnly checks constraints without mutating state).
func (b *Broker) CreateTopic(name string, numPartitions int32, defaultPartitions int32, validateOnly bool) (int16, string) {
	if !validTopicName(name) {
		return ErrInvalidTopic, core.Tr("主题名称非法（仅支持字母/数字/._-）", "Invalid topic name (allowed: alphanumeric, ., _, -)")
	}
	if numPartitions == -1 {
		numPartitions = defaultPartitions
	}
	if numPartitions <= 0 || numPartitions > 64 {
		return ErrInvalidPartitions, core.Tr("分区数必须在 1..64 之间", "Partition count must be between 1 and 64")
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	if _, exists := b.topics[name]; exists {
		return ErrTopicAlreadyExists, fmt.Sprintf(core.Tr("主题 %s 已存在", "Topic %s already exists"), name)
	}
	if validateOnly {
		return ErrNone, ""
	}
	t := &topicState{
		Name:       name,
		CreatedAt:  time.Now().Format("15:04:05"),
		Partitions: make([]*partitionLog, 0, numPartitions),
	}
	for i := int32(0); i < numPartitions; i++ {
		t.Partitions = append(t.Partitions, &partitionLog{Index: i})
	}
	b.topics[name] = t
	return ErrNone, ""
}

// DeleteTopic deletes a topic and its committed offsets.
func (b *Broker) DeleteTopic(name string) int16 {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, exists := b.topics[name]; !exists {
		return ErrUnknownTopicOrPartition
	}
	delete(b.topics, name)
	for gid, tmap := range b.offsets {
		delete(tmap, name)
		if len(tmap) == 0 {
			delete(b.offsets, gid)
		}
	}
	return ErrNone
}

// MetadataTopics builds MetadataResponse topic list.
// When allTopics is true, returns all topics. Otherwise returns requested topics (with error code 3 if missing).
func (b *Broker) MetadataTopics(reqNames []string, allTopics bool, brokerID int32, autoCreate bool, defaultPartitions int32) []MetadataTopic {
	b.mu.Lock()
	defer b.mu.Unlock()

	buildTopic := func(t *topicState) MetadataTopic {
		parts := make([]MetadataPartition, 0, len(t.Partitions))
		for _, p := range t.Partitions {
			parts = append(parts, MetadataPartition{
				ErrorCode:      ErrNone,
				PartitionIndex: p.Index,
				LeaderID:       brokerID,
				ReplicaNodes:   []int32{brokerID},
				IsrNodes:       []int32{brokerID},
			})
		}
		return MetadataTopic{
			ErrorCode:  ErrNone,
			Name:       t.Name,
			IsInternal: t.IsInternal,
			Partitions: parts,
		}
	}

	if allTopics {
		names := make([]string, 0, len(b.topics))
		for n := range b.topics {
			names = append(names, n)
		}
		sort.Strings(names)
		out := make([]MetadataTopic, 0, len(names))
		for _, n := range names {
			out = append(out, buildTopic(b.topics[n]))
		}
		return out
	}

	out := make([]MetadataTopic, 0, len(reqNames))
	for _, name := range reqNames {
		t, ok := b.topics[name]
		if !ok && autoCreate && validTopicName(name) {
			np := defaultPartitions
			if np <= 0 {
				np = 1
			}
			t = &topicState{
				Name:       name,
				CreatedAt:  time.Now().Format("15:04:05"),
				Partitions: make([]*partitionLog, 0, np),
			}
			for i := int32(0); i < np; i++ {
				t.Partitions = append(t.Partitions, &partitionLog{Index: i})
			}
			b.topics[name] = t
			ok = true
		}
		if !ok {
			out = append(out, MetadataTopic{
				ErrorCode:  ErrUnknownTopicOrPartition,
				Name:       name,
				IsInternal: false,
				Partitions: []MetadataPartition{},
			})
			continue
		}
		out = append(out, buildTopic(t))
	}
	return out
}

func (b *Broker) appendRecordLocked(p *partitionLog, key []byte, hasKey bool, value []byte, headers []RecordHeader, tsMs int64) int64 {
	if tsMs <= 0 {
		tsMs = time.Now().UnixMilli()
	}
	off := p.NextOffset
	p.NextOffset++
	var kcp []byte
	if hasKey && key != nil {
		kcp = append([]byte(nil), key...)
	}
	vcp := append([]byte(nil), value...)
	var hcp []RecordHeader
	if len(headers) > 0 {
		hcp = make([]RecordHeader, len(headers))
		for i, h := range headers {
			var hv []byte
			if h.Value != nil {
				hv = append([]byte(nil), h.Value...)
			}
			hcp[i] = RecordHeader{Key: h.Key, Value: hv}
		}
	}
	_, crc, _ := BuildSingleRecordBatch(kcp, vcp, hasKey, hcp, tsMs)
	p.Records = append(p.Records, storedRecord{
		Offset:    off,
		Timestamp: tsMs,
		Key:       kcp,
		HasKey:    hasKey,
		Value:     vcp,
		HasValue:  true,
		Headers:   hcp,
		CRC32C:    crc,
	})
	p.TotalProduced++
	p.TotalBytes += uint64(len(kcp) + len(vcp))
	if len(p.Records) > b.maxRecordsPerPart {
		drop := len(p.Records) - b.maxRecordsPerPart
		p.Records = append([]storedRecord(nil), p.Records[drop:]...)
		p.LogStartOffset = p.Records[0].Offset
	}
	return off
}

// AppendBatch validates RecordBatch v2 bytes (magic=2, CRC-32C Castagnoli) and appends all records.
func (b *Broker) AppendBatch(topic string, partition int32, raw []byte, autoCreate bool, defaultPartitions int32) (baseOffset, logStartOffset int64, batches []RecordBatch, errCode int16, errMsg string) {
	if len(raw) == 0 {
		return -1, -1, nil, ErrInvalidRequest, "empty record batch"
	}
	decoded, derr := DecodeRecordBatches(raw, true)
	if derr != nil {
		var ke *KafkaError
		if errors.As(derr, &ke) {
			return -1, -1, nil, ke.Code, ke.Message
		}
		return -1, -1, nil, ErrCorruptMessage, derr.Error()
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	t, ok := b.topics[topic]
	if !ok {
		if autoCreate && validTopicName(topic) {
			np := defaultPartitions
			if np <= 0 {
				np = 1
			}
			t = &topicState{
				Name:       topic,
				CreatedAt:  time.Now().Format("15:04:05"),
				Partitions: make([]*partitionLog, 0, np),
			}
			for i := int32(0); i < np; i++ {
				t.Partitions = append(t.Partitions, &partitionLog{Index: i})
			}
			b.topics[topic] = t
		} else {
			return -1, -1, decoded, ErrUnknownTopicOrPartition, ""
		}
	}
	if partition < 0 || int(partition) >= len(t.Partitions) {
		return -1, -1, decoded, ErrUnknownTopicOrPartition, ""
	}
	p := t.Partitions[partition]
	firstOffset := int64(-1)
	nowMs := time.Now().UnixMilli()
	for _, batch := range decoded {
		baseTS := batch.BaseTimestamp
		if baseTS <= 0 {
			baseTS = nowMs
		}
		for _, rec := range batch.Records {
			off := b.appendRecordLocked(p, rec.Key, rec.HasKey, rec.Value, rec.Headers, baseTS+rec.TimestampDelta)
			if firstOffset < 0 {
				firstOffset = off
			}
		}
	}
	if firstOffset < 0 {
		firstOffset = p.NextOffset
	}
	return firstOffset, p.LogStartOffset, decoded, ErrNone, ""
}

// ProduceSingle appends a single record directly (used by server UI publisher).
func (b *Broker) ProduceSingle(topic string, partition int32, key, value string, hasKey bool, headers []RecordHeader) (RecordView, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	t, ok := b.topics[topic]
	if !ok {
		return RecordView{}, &KafkaError{Code: ErrUnknownTopicOrPartition, Message: fmt.Sprintf("topic %s not found", topic)}
	}
	if partition < 0 || int(partition) >= len(t.Partitions) {
		return RecordView{}, &KafkaError{Code: ErrUnknownTopicOrPartition, Message: fmt.Sprintf("partition %s[%d] not found", topic, partition)}
	}
	p := t.Partitions[partition]
	var kBytes []byte
	if hasKey {
		kBytes = []byte(key)
	}
	ts := time.Now().UnixMilli()
	off := b.appendRecordLocked(p, kBytes, hasKey, []byte(value), headers, ts)
	rec := p.Records[len(p.Records)-1]
	return storedToView(rec), func() error {
		if off < 0 {
			return errors.New("append failed")
		}
		return nil
	}()
}

// ReadPartition returns encoded RecordBatch v2 bytes starting at fetchOffset up to maxBytes.
func (b *Broker) ReadPartition(topic string, partition int32, fetchOffset int64, maxBytes int32) (hwm, logStart int64, batchBytes []byte, batchCRC uint32, recCount int, errCode int16) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	t, ok := b.topics[topic]
	if !ok || partition < 0 || int(partition) >= len(t.Partitions) {
		return -1, -1, nil, 0, 0, ErrUnknownTopicOrPartition
	}
	p := t.Partitions[partition]
	hwm = p.NextOffset
	logStart = p.LogStartOffset
	if fetchOffset < logStart || fetchOffset > hwm {
		return hwm, logStart, nil, 0, 0, ErrOffsetOutOfRange
	}
	if fetchOffset == hwm || len(p.Records) == 0 {
		return hwm, logStart, nil, 0, 0, ErrNone
	}
	limit := int(maxBytes)
	if limit <= 0 {
		limit = 1024 * 1024
	}
	var selected []storedRecord
	accum := RecordBatchHeaderBytes
	for _, rec := range p.Records {
		if rec.Offset < fetchOffset {
			continue
		}
		est := 24 + len(rec.Key) + len(rec.Value)
		if len(selected) > 0 && accum+est > limit {
			break
		}
		selected = append(selected, rec)
		accum += est
	}
	if len(selected) == 0 {
		return hwm, logStart, nil, 0, 0, ErrNone
	}
	baseOff := selected[0].Offset
	baseTS := selected[0].Timestamp
	maxTS := baseTS
	recs := make([]Record, 0, len(selected))
	for _, sr := range selected {
		if sr.Timestamp > maxTS {
			maxTS = sr.Timestamp
		}
		recs = append(recs, Record{
			TimestampDelta: sr.Timestamp - baseTS,
			OffsetDelta:    int32(sr.Offset - baseOff),
			Key:            sr.Key,
			HasKey:         sr.HasKey,
			Value:          sr.Value,
			HasValue:       sr.HasValue,
			Headers:        sr.Headers,
		})
	}
	batch := RecordBatch{
		BaseOffset:           baseOff,
		PartitionLeaderEpoch: 0,
		Magic:                RecordBatchMagicV2,
		Attributes:           0,
		LastOffsetDelta:      int32(selected[len(selected)-1].Offset - baseOff),
		BaseTimestamp:        baseTS,
		MaxTimestamp:         maxTS,
		ProducerID:           -1,
		ProducerEpoch:        -1,
		BaseSequence:         -1,
		Records:              recs,
	}
	wire, crc, err := EncodeRecordBatchV2(batch)
	if err != nil {
		return hwm, logStart, nil, 0, 0, ErrUnknownServer
	}
	return hwm, logStart, wire, crc, len(selected), ErrNone
}

// ListOffset resolves sentinel timestamps (-2 earliest, -1 latest) or explicit millisecond timestamps.
func (b *Broker) ListOffset(topic string, partition int32, reqTS int64) (offset, ts int64, errCode int16) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	t, ok := b.topics[topic]
	if !ok || partition < 0 || int(partition) >= len(t.Partitions) {
		return -1, -1, ErrUnknownTopicOrPartition
	}
	p := t.Partitions[partition]
	switch reqTS {
	case OffsetEarliest:
		return p.LogStartOffset, -1, ErrNone
	case OffsetLatest:
		return p.NextOffset, -1, ErrNone
	default:
		for _, rec := range p.Records {
			if rec.Timestamp >= reqTS {
				return rec.Offset, rec.Timestamp, ErrNone
			}
		}
		return p.NextOffset, -1, ErrNone
	}
}

func (b *Broker) commitOffsetLocked(groupID, topic string, partition int32, offset int64, meta string) {
	if _, ok := b.offsets[groupID]; !ok {
		b.offsets[groupID] = make(map[string]map[int32]committedOffsetEntry)
	}
	if _, ok := b.offsets[groupID][topic]; !ok {
		b.offsets[groupID][topic] = make(map[int32]committedOffsetEntry)
	}
	b.offsets[groupID][topic][partition] = committedOffsetEntry{
		Offset:    offset,
		Metadata:  meta,
		UpdatedAt: time.Now().Format("15:04:05"),
	}
}

// CommitOffset persists a consumer group's offset for a topic/partition.
func (b *Broker) CommitOffset(groupID, topic string, partition int32, offset int64, meta string) int16 {
	if strings.TrimSpace(groupID) == "" {
		return ErrInvalidRequest
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	t, ok := b.topics[topic]
	if !ok || partition < 0 || int(partition) >= len(t.Partitions) {
		return ErrUnknownTopicOrPartition
	}
	b.commitOffsetLocked(groupID, topic, partition, offset, meta)
	return ErrNone
}

// FetchOffsets retrieves committed offsets for a group (returns -1 when no offset is committed yet).
func (b *Broker) FetchOffsets(groupID string, reqTopics []OffsetFetchTopicReq, allTopics bool) []OffsetFetchTopicResp {
	b.mu.RLock()
	defer b.mu.RUnlock()
	gmap := b.offsets[groupID]

	if allTopics {
		tnames := make([]string, 0, len(gmap))
		for tn := range gmap {
			tnames = append(tnames, tn)
		}
		sort.Strings(tnames)
		out := make([]OffsetFetchTopicResp, 0, len(tnames))
		for _, tn := range tnames {
			pmap := gmap[tn]
			pidxs := make([]int32, 0, len(pmap))
			for pi := range pmap {
				pidxs = append(pidxs, pi)
			}
			sort.Slice(pidxs, func(i, j int) bool { return pidxs[i] < pidxs[j] })
			parts := make([]OffsetFetchPartitionResp, 0, len(pidxs))
			for _, pi := range pidxs {
				ent := pmap[pi]
				meta := ent.Metadata
				parts = append(parts, OffsetFetchPartitionResp{
					PartitionIndex:  pi,
					CommittedOffset: ent.Offset,
					Metadata:        &meta,
					ErrorCode:       ErrNone,
					ErrorName:       ErrorCodeName(ErrNone),
				})
			}
			out = append(out, OffsetFetchTopicResp{Name: tn, Partitions: parts})
		}
		return out
	}

	out := make([]OffsetFetchTopicResp, 0, len(reqTopics))
	for _, rt := range reqTopics {
		parts := make([]OffsetFetchPartitionResp, 0, len(rt.PartitionIndexes))
		for _, pi := range rt.PartitionIndexes {
			if gmap != nil && gmap[rt.Name] != nil {
				if ent, ok := gmap[rt.Name][pi]; ok {
					meta := ent.Metadata
					parts = append(parts, OffsetFetchPartitionResp{
						PartitionIndex:  pi,
						CommittedOffset: ent.Offset,
						Metadata:        &meta,
						ErrorCode:       ErrNone,
						ErrorName:       ErrorCodeName(ErrNone),
					})
					continue
				}
			}
			empty := ""
			parts = append(parts, OffsetFetchPartitionResp{
				PartitionIndex:  pi,
				CommittedOffset: -1,
				Metadata:        &empty,
				ErrorCode:       ErrNone,
				ErrorName:       ErrorCodeName(ErrNone),
			})
		}
		out = append(out, OffsetFetchTopicResp{Name: rt.Name, Partitions: parts})
	}
	return out
}

// DeleteGroupOffset removes one committed offset entry (for server UI).
func (b *Broker) DeleteGroupOffset(groupID, topic string, partition int32) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if g := b.offsets[groupID]; g != nil {
		if t := g[topic]; t != nil {
			delete(t, partition)
			if len(t) == 0 {
				delete(g, topic)
			}
		}
		if len(g) == 0 {
			delete(b.offsets, groupID)
		}
	}
}

// RecordHeartbeat tracks a consumer group member heartbeat.
func (b *Broker) RecordHeartbeat(groupID, memberID string, genID int32) int16 {
	if strings.TrimSpace(groupID) == "" {
		return ErrInvalidRequest
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.members[groupID]; !ok {
		b.members[groupID] = make(map[string]memberEntry)
	}
	b.members[groupID][memberID] = memberEntry{
		MemberID:      memberID,
		GenerationID:  genID,
		LastHeartbeat: time.Now().Format("15:04:05"),
	}
	return ErrNone
}

// RemoveMember removes a member from a consumer group on LeaveGroup.
func (b *Broker) RemoveMember(groupID, memberID string) int16 {
	if strings.TrimSpace(groupID) == "" {
		return ErrInvalidRequest
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if g := b.members[groupID]; g != nil {
		delete(g, memberID)
		if len(g) == 0 {
			delete(b.members, groupID)
		}
	}
	return ErrNone
}

// SnapshotTopics returns JSON-safe summaries of all topics and partitions.
func (b *Broker) SnapshotTopics() []TopicSummary {
	b.mu.RLock()
	defer b.mu.RUnlock()
	names := make([]string, 0, len(b.topics))
	for n := range b.topics {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]TopicSummary, 0, len(names))
	for _, n := range names {
		t := b.topics[n]
		ps := make([]PartitionSummary, 0, len(t.Partitions))
		totalRec := 0
		for _, p := range t.Partitions {
			totalRec += len(p.Records)
			ps = append(ps, PartitionSummary{
				Index:          p.Index,
				LogStartOffset: p.LogStartOffset,
				HighWatermark:  p.NextOffset,
				RecordCount:    len(p.Records),
				TotalProduced:  p.TotalProduced,
				TotalBytes:     p.TotalBytes,
			})
		}
		out = append(out, TopicSummary{
			Name:           t.Name,
			IsInternal:     t.IsInternal,
			CreatedAt:      t.CreatedAt,
			PartitionCount: len(t.Partitions),
			TotalRecords:   totalRec,
			Partitions:     ps,
		})
	}
	return out
}

// ListPartitionRecords returns JSON-safe views of records in a topic/partition (for broker browser UI).
func (b *Broker) ListPartitionRecords(topic string, partition int32, limit int) []RecordView {
	b.mu.RLock()
	defer b.mu.RUnlock()
	t, ok := b.topics[topic]
	if !ok || partition < 0 || int(partition) >= len(t.Partitions) {
		return []RecordView{}
	}
	p := t.Partitions[partition]
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	start := 0
	if len(p.Records) > limit {
		start = len(p.Records) - limit
	}
	out := make([]RecordView, 0, len(p.Records)-start)
	for i := len(p.Records) - 1; i >= start; i-- {
		out = append(out, storedToView(p.Records[i]))
	}
	return out
}

// SnapshotGroups returns JSON-safe summaries of consumer groups, committed offsets, and lag.
func (b *Broker) SnapshotGroups() []GroupSummary {
	b.mu.RLock()
	defer b.mu.RUnlock()
	gset := make(map[string]struct{})
	for g := range b.offsets {
		gset[g] = struct{}{}
	}
	for g := range b.members {
		gset[g] = struct{}{}
	}
	gids := make([]string, 0, len(gset))
	for g := range gset {
		gids = append(gids, g)
	}
	sort.Strings(gids)
	out := make([]GroupSummary, 0, len(gids))
	for _, gid := range gids {
		var mems []memberEntry
		if mm := b.members[gid]; mm != nil {
			for _, m := range mm {
				mems = append(mems, m)
			}
			sort.Slice(mems, func(i, j int) bool { return mems[i].MemberID < mems[j].MemberID })
		}
		var offs []GroupOffsetView
		if tm := b.offsets[gid]; tm != nil {
			tnames := make([]string, 0, len(tm))
			for tn := range tm {
				tnames = append(tnames, tn)
			}
			sort.Strings(tnames)
			for _, tn := range tnames {
				pm := tm[tn]
				pidxs := make([]int32, 0, len(pm))
				for pi := range pm {
					pidxs = append(pidxs, pi)
				}
				sort.Slice(pidxs, func(i, j int) bool { return pidxs[i] < pidxs[j] })
				for _, pi := range pidxs {
					ent := pm[pi]
					lag := int64(0)
					if t, ok := b.topics[tn]; ok && pi >= 0 && int(pi) < len(t.Partitions) {
						if l := t.Partitions[pi].NextOffset - ent.Offset; l > 0 {
							lag = l
						}
					}
					offs = append(offs, GroupOffsetView{
						GroupID:   gid,
						Topic:     tn,
						Partition: pi,
						Offset:    ent.Offset,
						Metadata:  ent.Metadata,
						UpdatedAt: ent.UpdatedAt,
						Lag:       lag,
					})
				}
			}
		}
		out = append(out, GroupSummary{GroupID: gid, Members: mems, Offsets: offs})
	}
	return out
}

func (b *Broker) Counts() (topics, partitions, records, groups int) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	topics = len(b.topics)
	for _, t := range b.topics {
		partitions += len(t.Partitions)
		for _, p := range t.Partitions {
			records += len(p.Records)
		}
	}
	gset := make(map[string]struct{})
	for g := range b.offsets {
		gset[g] = struct{}{}
	}
	for g := range b.members {
		gset[g] = struct{}{}
	}
	groups = len(gset)
	return
}

func storedToView(sr storedRecord) RecordView {
	var hdrs []RecordHeaderView
	for _, h := range sr.Headers {
		hdrs = append(hdrs, RecordHeaderView{Key: h.Key, Value: string(h.Value)})
	}
	return RecordView{
		Offset:    sr.Offset,
		Timestamp: sr.Timestamp,
		TimeText:  formatEpochMs(sr.Timestamp),
		Key:       string(sr.Key),
		HasKey:    sr.HasKey,
		Value:     string(sr.Value),
		ValueLen:  len(sr.Value),
		CRC32C:    fmt.Sprintf("0x%08X", sr.CRC32C),
		Headers:   hdrs,
	}
}
