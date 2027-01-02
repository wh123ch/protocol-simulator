package kafka

import (
	"fmt"
	"io"
)

// --- ApiVersions (18) ---

type ApiVersionsRequest struct {
	ClientSoftwareName    string
	ClientSoftwareVersion string
}

func DecodeApiVersionsRequest(r *Reader, ver int16) (ApiVersionsRequest, error) {
	var req ApiVersionsRequest
	if ver >= 3 {
		name, err := r.ReadCompactString()
		if err != nil {
			return req, err
		}
		swVer, err := r.ReadCompactString()
		if err != nil {
			return req, err
		}
		if _, err := r.SkipTaggedFields(); err != nil {
			return req, err
		}
		req.ClientSoftwareName = name
		req.ClientSoftwareVersion = swVer
	}
	return req, nil
}

func EncodeApiVersionsRequest(w *Writer, req ApiVersionsRequest, ver int16) {
	if ver >= 3 {
		w.WriteCompactString(req.ClientSoftwareName)
		w.WriteCompactString(req.ClientSoftwareVersion)
		w.WriteEmptyTaggedFields()
	}
}

type ApiVersionEntry struct {
	APIKey     int16 `json:"apiKey"`
	Name       string `json:"name,omitempty"`
	MinVersion int16 `json:"minVersion"`
	MaxVersion int16 `json:"maxVersion"`
}

type ApiVersionsResponse struct {
	ErrorCode      int16             `json:"errorCode"`
	ApiKeys        []ApiVersionEntry `json:"apiKeys"`
	ThrottleTimeMs int32             `json:"throttleTimeMs"`
}

func EncodeApiVersionsResponse(w *Writer, resp ApiVersionsResponse, ver int16) {
	w.WriteInt16(resp.ErrorCode)
	if ver >= 3 {
		w.WriteCompactArrayLen(len(resp.ApiKeys))
		for _, k := range resp.ApiKeys {
			w.WriteInt16(k.APIKey)
			w.WriteInt16(k.MinVersion)
			w.WriteInt16(k.MaxVersion)
			w.WriteEmptyTaggedFields()
		}
		w.WriteInt32(resp.ThrottleTimeMs)
		w.WriteEmptyTaggedFields()
		return
	}
	w.WriteInt32(int32(len(resp.ApiKeys)))
	for _, k := range resp.ApiKeys {
		w.WriteInt16(k.APIKey)
		w.WriteInt16(k.MinVersion)
		w.WriteInt16(k.MaxVersion)
	}
	if ver >= 1 {
		w.WriteInt32(resp.ThrottleTimeMs)
	}
}

func DecodeApiVersionsResponse(r *Reader, ver int16) (ApiVersionsResponse, error) {
	var resp ApiVersionsResponse
	ec, err := r.ReadInt16()
	if err != nil {
		return resp, err
	}
	resp.ErrorCode = ec
	var n int
	if ver >= 3 {
		n, err = r.ReadCompactArrayLen()
	} else {
		var n32 int32
		n32, err = r.ReadInt32()
		n = int(n32)
	}
	if err != nil {
		return resp, err
	}
	if n < 0 {
		return resp, fmt.Errorf("invalid ApiKeys array length %d", n)
	}
	resp.ApiKeys = make([]ApiVersionEntry, 0, n)
	for i := 0; i < n; i++ {
		ak, err := r.ReadInt16()
		if err != nil {
			return resp, err
		}
		mn, err := r.ReadInt16()
		if err != nil {
			return resp, err
		}
		mx, err := r.ReadInt16()
		if err != nil {
			return resp, err
		}
		if ver >= 3 {
			if _, err := r.SkipTaggedFields(); err != nil {
				return resp, err
			}
		}
		resp.ApiKeys = append(resp.ApiKeys, ApiVersionEntry{
			APIKey:     ak,
			Name:       APIName(ak),
			MinVersion: mn,
			MaxVersion: mx,
		})
	}
	if ver >= 1 {
		tt, err := r.ReadInt32()
		if err != nil {
			return resp, err
		}
		resp.ThrottleTimeMs = tt
	}
	if ver >= 3 {
		if _, err := r.SkipTaggedFields(); err != nil {
			return resp, err
		}
	}
	return resp, nil
}

// --- Metadata (3) v1..v4 ---

type MetadataRequest struct {
	Topics                 []string // nil = all topics
	AllTopics              bool
	AllowAutoTopicCreation bool
}

func DecodeMetadataRequest(r *Reader, ver int16) (MetadataRequest, error) {
	var req MetadataRequest
	n, err := r.ReadInt32()
	if err != nil {
		return req, err
	}
	if n < 0 {
		req.AllTopics = true
	} else {
		req.Topics = make([]string, 0, n)
		for i := int32(0); i < n; i++ {
			name, err := r.ReadString()
			if err != nil {
				return req, err
			}
			req.Topics = append(req.Topics, name)
		}
	}
	if ver >= 4 {
		allow, err := r.ReadBool()
		if err != nil {
			return req, err
		}
		req.AllowAutoTopicCreation = allow
	}
	return req, nil
}

func EncodeMetadataRequest(w *Writer, req MetadataRequest, ver int16) {
	if req.AllTopics || req.Topics == nil {
		w.WriteInt32(-1)
	} else {
		w.WriteInt32(int32(len(req.Topics)))
		for _, t := range req.Topics {
			w.WriteString(t)
		}
	}
	if ver >= 4 {
		w.WriteBool(req.AllowAutoTopicCreation)
	}
}

type MetadataBroker struct {
	NodeID int32   `json:"nodeId"`
	Host   string  `json:"host"`
	Port   int32   `json:"port"`
	Rack   *string `json:"rack,omitempty"`
}

type MetadataPartition struct {
	ErrorCode      int16   `json:"errorCode"`
	PartitionIndex int32   `json:"partitionIndex"`
	LeaderID       int32   `json:"leaderId"`
	ReplicaNodes   []int32 `json:"replicaNodes"`
	IsrNodes       []int32 `json:"isrNodes"`
}

type MetadataTopic struct {
	ErrorCode  int16               `json:"errorCode"`
	Name       string              `json:"name"`
	IsInternal bool                `json:"isInternal"`
	Partitions []MetadataPartition `json:"partitions"`
}

type MetadataResponse struct {
	ThrottleTimeMs int32            `json:"throttleTimeMs"`
	Brokers        []MetadataBroker `json:"brokers"`
	ClusterID      *string          `json:"clusterId,omitempty"`
	ControllerID   int32            `json:"controllerId"`
	Topics         []MetadataTopic  `json:"topics"`
}

func EncodeMetadataResponse(w *Writer, resp MetadataResponse, ver int16) {
	if ver >= 3 {
		w.WriteInt32(resp.ThrottleTimeMs)
	}
	w.WriteInt32(int32(len(resp.Brokers)))
	for _, b := range resp.Brokers {
		w.WriteInt32(b.NodeID)
		w.WriteString(b.Host)
		w.WriteInt32(b.Port)
		w.WriteNullableString(b.Rack)
	}
	if ver >= 2 {
		w.WriteNullableString(resp.ClusterID)
	}
	w.WriteInt32(resp.ControllerID)
	w.WriteInt32(int32(len(resp.Topics)))
	for _, t := range resp.Topics {
		w.WriteInt16(t.ErrorCode)
		w.WriteString(t.Name)
		w.WriteBool(t.IsInternal)
		w.WriteInt32(int32(len(t.Partitions)))
		for _, p := range t.Partitions {
			w.WriteInt16(p.ErrorCode)
			w.WriteInt32(p.PartitionIndex)
			w.WriteInt32(p.LeaderID)
			w.WriteInt32(int32(len(p.ReplicaNodes)))
			for _, id := range p.ReplicaNodes {
				w.WriteInt32(id)
			}
			w.WriteInt32(int32(len(p.IsrNodes)))
			for _, id := range p.IsrNodes {
				w.WriteInt32(id)
			}
		}
	}
}

func DecodeMetadataResponse(r *Reader, ver int16) (MetadataResponse, error) {
	var resp MetadataResponse
	if ver >= 3 {
		tt, err := r.ReadInt32()
		if err != nil {
			return resp, err
		}
		resp.ThrottleTimeMs = tt
	}
	nb, err := r.ReadInt32()
	if err != nil {
		return resp, err
	}
	if nb < 0 {
		return resp, io.ErrUnexpectedEOF
	}
	resp.Brokers = make([]MetadataBroker, 0, nb)
	for i := int32(0); i < nb; i++ {
		id, err := r.ReadInt32()
		if err != nil {
			return resp, err
		}
		host, err := r.ReadString()
		if err != nil {
			return resp, err
		}
		port, err := r.ReadInt32()
		if err != nil {
			return resp, err
		}
		rack, err := r.ReadNullableString()
		if err != nil {
			return resp, err
		}
		resp.Brokers = append(resp.Brokers, MetadataBroker{NodeID: id, Host: host, Port: port, Rack: rack})
	}
	if ver >= 2 {
		cid, err := r.ReadNullableString()
		if err != nil {
			return resp, err
		}
		resp.ClusterID = cid
	}
	ctrlID, err := r.ReadInt32()
	if err != nil {
		return resp, err
	}
	resp.ControllerID = ctrlID
	nt, err := r.ReadInt32()
	if err != nil {
		return resp, err
	}
	if nt < 0 {
		return resp, io.ErrUnexpectedEOF
	}
	resp.Topics = make([]MetadataTopic, 0, nt)
	for i := int32(0); i < nt; i++ {
		ec, err := r.ReadInt16()
		if err != nil {
			return resp, err
		}
		name, err := r.ReadString()
		if err != nil {
			return resp, err
		}
		isInt, err := r.ReadBool()
		if err != nil {
			return resp, err
		}
		np, err := r.ReadInt32()
		if err != nil {
			return resp, err
		}
		parts := make([]MetadataPartition, 0, max(0, int(np)))
		for j := int32(0); j < np; j++ {
			pec, err := r.ReadInt16()
			if err != nil {
				return resp, err
			}
			pidx, err := r.ReadInt32()
			if err != nil {
				return resp, err
			}
			leader, err := r.ReadInt32()
			if err != nil {
				return resp, err
			}
			nr, err := r.ReadInt32()
			if err != nil {
				return resp, err
			}
			reps := make([]int32, 0, max(0, int(nr)))
			for k := int32(0); k < nr; k++ {
				rid, err := r.ReadInt32()
				if err != nil {
					return resp, err
				}
				reps = append(reps, rid)
			}
			ni, err := r.ReadInt32()
			if err != nil {
				return resp, err
			}
			isr := make([]int32, 0, max(0, int(ni)))
			for k := int32(0); k < ni; k++ {
				iid, err := r.ReadInt32()
				if err != nil {
					return resp, err
				}
				isr = append(isr, iid)
			}
			parts = append(parts, MetadataPartition{
				ErrorCode:      pec,
				PartitionIndex: pidx,
				LeaderID:       leader,
				ReplicaNodes:   reps,
				IsrNodes:       isr,
			})
		}
		resp.Topics = append(resp.Topics, MetadataTopic{
			ErrorCode:  ec,
			Name:       name,
			IsInternal: isInt,
			Partitions: parts,
		})
	}
	return resp, nil
}

// --- Produce (0) v3..v5 ---

type ProducePartitionReq struct {
	Index   int32
	Records []byte
}

type ProduceTopicReq struct {
	Name       string
	Partitions []ProducePartitionReq
}

type ProduceRequest struct {
	TransactionalID *string
	Acks            int16
	TimeoutMs       int32
	Topics          []ProduceTopicReq
}

func DecodeProduceRequest(r *Reader, ver int16) (ProduceRequest, error) {
	var req ProduceRequest
	txn, err := r.ReadNullableString()
	if err != nil {
		return req, err
	}
	acks, err := r.ReadInt16()
	if err != nil {
		return req, err
	}
	timeout, err := r.ReadInt32()
	if err != nil {
		return req, err
	}
	nt, err := r.ReadInt32()
	if err != nil {
		return req, err
	}
	if nt < 0 {
		return req, io.ErrUnexpectedEOF
	}
	req.TransactionalID = txn
	req.Acks = acks
	req.TimeoutMs = timeout
	req.Topics = make([]ProduceTopicReq, 0, nt)
	for i := int32(0); i < nt; i++ {
		name, err := r.ReadString()
		if err != nil {
			return req, err
		}
		np, err := r.ReadInt32()
		if err != nil {
			return req, err
		}
		if np < 0 {
			return req, io.ErrUnexpectedEOF
		}
		parts := make([]ProducePartitionReq, 0, np)
		for j := int32(0); j < np; j++ {
			idx, err := r.ReadInt32()
			if err != nil {
				return req, err
			}
			recs, err := r.ReadNullableBytes()
			if err != nil {
				return req, err
			}
			parts = append(parts, ProducePartitionReq{Index: idx, Records: recs})
		}
		req.Topics = append(req.Topics, ProduceTopicReq{Name: name, Partitions: parts})
	}
	return req, nil
}

func EncodeProduceRequest(w *Writer, req ProduceRequest, ver int16) {
	w.WriteNullableString(req.TransactionalID)
	w.WriteInt16(req.Acks)
	w.WriteInt32(req.TimeoutMs)
	w.WriteInt32(int32(len(req.Topics)))
	for _, t := range req.Topics {
		w.WriteString(t.Name)
		w.WriteInt32(int32(len(t.Partitions)))
		for _, p := range t.Partitions {
			w.WriteInt32(p.Index)
			w.WriteNullableBytes(p.Records)
		}
	}
}

type ProducePartitionResp struct {
	Index           int32 `json:"index"`
	ErrorCode       int16 `json:"errorCode"`
	ErrorName       string `json:"errorName,omitempty"`
	BaseOffset      int64 `json:"baseOffset"`
	LogAppendTimeMs int64 `json:"logAppendTimeMs"`
	LogStartOffset  int64 `json:"logStartOffset"`
}

type ProduceTopicResp struct {
	Name       string                 `json:"name"`
	Partitions []ProducePartitionResp `json:"partitions"`
}

type ProduceResponse struct {
	Responses      []ProduceTopicResp `json:"responses"`
	ThrottleTimeMs int32              `json:"throttleTimeMs"`
}

func EncodeProduceResponse(w *Writer, resp ProduceResponse, ver int16) {
	w.WriteInt32(int32(len(resp.Responses)))
	for _, t := range resp.Responses {
		w.WriteString(t.Name)
		w.WriteInt32(int32(len(t.Partitions)))
		for _, p := range t.Partitions {
			w.WriteInt32(p.Index)
			w.WriteInt16(p.ErrorCode)
			w.WriteInt64(p.BaseOffset)
			w.WriteInt64(p.LogAppendTimeMs)
			if ver >= 5 {
				w.WriteInt64(p.LogStartOffset)
			}
		}
	}
	w.WriteInt32(resp.ThrottleTimeMs)
}

func DecodeProduceResponse(r *Reader, ver int16) (ProduceResponse, error) {
	var resp ProduceResponse
	nt, err := r.ReadInt32()
	if err != nil {
		return resp, err
	}
	if nt < 0 {
		return resp, io.ErrUnexpectedEOF
	}
	resp.Responses = make([]ProduceTopicResp, 0, nt)
	for i := int32(0); i < nt; i++ {
		name, err := r.ReadString()
		if err != nil {
			return resp, err
		}
		np, err := r.ReadInt32()
		if err != nil {
			return resp, err
		}
		parts := make([]ProducePartitionResp, 0, max(0, int(np)))
		for j := int32(0); j < np; j++ {
			idx, err := r.ReadInt32()
			if err != nil {
				return resp, err
			}
			ec, err := r.ReadInt16()
			if err != nil {
				return resp, err
			}
			bo, err := r.ReadInt64()
			if err != nil {
				return resp, err
			}
			lat, err := r.ReadInt64()
			if err != nil {
				return resp, err
			}
			lso := int64(-1)
			if ver >= 5 {
				lso, err = r.ReadInt64()
				if err != nil {
					return resp, err
				}
			}
			parts = append(parts, ProducePartitionResp{
				Index:           idx,
				ErrorCode:       ec,
				ErrorName:       ErrorCodeName(ec),
				BaseOffset:      bo,
				LogAppendTimeMs: lat,
				LogStartOffset:  lso,
			})
		}
		resp.Responses = append(resp.Responses, ProduceTopicResp{Name: name, Partitions: parts})
	}
	tt, err := r.ReadInt32()
	if err != nil {
		return resp, err
	}
	resp.ThrottleTimeMs = tt
	return resp, nil
}

// --- Fetch (1) v4..v7 ---

type FetchPartitionReq struct {
	Partition         int32
	FetchOffset       int64
	LogStartOffset    int64
	PartitionMaxBytes int32
}

type FetchTopicReq struct {
	Topic      string
	Partitions []FetchPartitionReq
}

type ForgottenTopic struct {
	Topic      string
	Partitions []int32
}

type FetchRequest struct {
	ReplicaID       int32
	MaxWaitMs       int32
	MinBytes        int32
	MaxBytes        int32
	IsolationLevel  int8
	SessionID       int32
	SessionEpoch    int32
	Topics          []FetchTopicReq
	ForgottenTopics []ForgottenTopic
}

func DecodeFetchRequest(r *Reader, ver int16) (FetchRequest, error) {
	var req FetchRequest
	var err error
	if req.ReplicaID, err = r.ReadInt32(); err != nil {
		return req, err
	}
	if req.MaxWaitMs, err = r.ReadInt32(); err != nil {
		return req, err
	}
	if req.MinBytes, err = r.ReadInt32(); err != nil {
		return req, err
	}
	if req.MaxBytes, err = r.ReadInt32(); err != nil {
		return req, err
	}
	if req.IsolationLevel, err = r.ReadInt8(); err != nil {
		return req, err
	}
	if ver >= 7 {
		if req.SessionID, err = r.ReadInt32(); err != nil {
			return req, err
		}
		if req.SessionEpoch, err = r.ReadInt32(); err != nil {
			return req, err
		}
	}
	nt, err := r.ReadInt32()
	if err != nil {
		return req, err
	}
	if nt < 0 {
		return req, io.ErrUnexpectedEOF
	}
	req.Topics = make([]FetchTopicReq, 0, nt)
	for i := int32(0); i < nt; i++ {
		name, err := r.ReadString()
		if err != nil {
			return req, err
		}
		np, err := r.ReadInt32()
		if err != nil {
			return req, err
		}
		parts := make([]FetchPartitionReq, 0, max(0, int(np)))
		for j := int32(0); j < np; j++ {
			idx, err := r.ReadInt32()
			if err != nil {
				return req, err
			}
			fo, err := r.ReadInt64()
			if err != nil {
				return req, err
			}
			lso := int64(-1)
			if ver >= 5 {
				if lso, err = r.ReadInt64(); err != nil {
					return req, err
				}
			}
			pmb, err := r.ReadInt32()
			if err != nil {
				return req, err
			}
			parts = append(parts, FetchPartitionReq{
				Partition:         idx,
				FetchOffset:       fo,
				LogStartOffset:    lso,
				PartitionMaxBytes: pmb,
			})
		}
		req.Topics = append(req.Topics, FetchTopicReq{Topic: name, Partitions: parts})
	}
	if ver >= 7 {
		nf, err := r.ReadInt32()
		if err != nil {
			return req, err
		}
		if nf > 0 {
			req.ForgottenTopics = make([]ForgottenTopic, 0, nf)
			for i := int32(0); i < nf; i++ {
				tname, err := r.ReadString()
				if err != nil {
					return req, err
				}
				np, err := r.ReadInt32()
				if err != nil {
					return req, err
				}
				ps := make([]int32, 0, max(0, int(np)))
				for j := int32(0); j < np; j++ {
					p, err := r.ReadInt32()
					if err != nil {
						return req, err
					}
					ps = append(ps, p)
				}
				req.ForgottenTopics = append(req.ForgottenTopics, ForgottenTopic{Topic: tname, Partitions: ps})
			}
		}
	}
	return req, nil
}

func EncodeFetchRequest(w *Writer, req FetchRequest, ver int16) {
	w.WriteInt32(req.ReplicaID)
	w.WriteInt32(req.MaxWaitMs)
	w.WriteInt32(req.MinBytes)
	w.WriteInt32(req.MaxBytes)
	w.WriteInt8(req.IsolationLevel)
	if ver >= 7 {
		w.WriteInt32(req.SessionID)
		w.WriteInt32(req.SessionEpoch)
	}
	w.WriteInt32(int32(len(req.Topics)))
	for _, t := range req.Topics {
		w.WriteString(t.Topic)
		w.WriteInt32(int32(len(t.Partitions)))
		for _, p := range t.Partitions {
			w.WriteInt32(p.Partition)
			w.WriteInt64(p.FetchOffset)
			if ver >= 5 {
				w.WriteInt64(p.LogStartOffset)
			}
			w.WriteInt32(p.PartitionMaxBytes)
		}
	}
	if ver >= 7 {
		w.WriteInt32(int32(len(req.ForgottenTopics)))
		for _, f := range req.ForgottenTopics {
			w.WriteString(f.Topic)
			w.WriteInt32(int32(len(f.Partitions)))
			for _, p := range f.Partitions {
				w.WriteInt32(p)
			}
		}
	}
}

type AbortedTransaction struct {
	ProducerID  int64 `json:"producerId"`
	FirstOffset int64 `json:"firstOffset"`
}

type FetchPartitionResp struct {
	PartitionIndex      int32                `json:"partitionIndex"`
	ErrorCode           int16                `json:"errorCode"`
	ErrorName           string               `json:"errorName,omitempty"`
	HighWatermark       int64                `json:"highWatermark"`
	LastStableOffset    int64                `json:"lastStableOffset"`
	LogStartOffset      int64                `json:"logStartOffset"`
	AbortedTransactions []AbortedTransaction `json:"abortedTransactions,omitempty"`
	RecordsRaw          []byte               `json:"-"`
	Records             []RecordView         `json:"records,omitempty"`
}

type FetchTopicResp struct {
	Topic      string               `json:"topic"`
	Partitions []FetchPartitionResp `json:"partitions"`
}

type FetchResponse struct {
	ThrottleTimeMs int32            `json:"throttleTimeMs"`
	ErrorCode      int16            `json:"errorCode"`
	SessionID      int32            `json:"sessionId"`
	Responses      []FetchTopicResp `json:"responses"`
}

func EncodeFetchResponse(w *Writer, resp FetchResponse, ver int16) {
	w.WriteInt32(resp.ThrottleTimeMs)
	if ver >= 7 {
		w.WriteInt16(resp.ErrorCode)
		w.WriteInt32(resp.SessionID)
	}
	w.WriteInt32(int32(len(resp.Responses)))
	for _, t := range resp.Responses {
		w.WriteString(t.Topic)
		w.WriteInt32(int32(len(t.Partitions)))
		for _, p := range t.Partitions {
			w.WriteInt32(p.PartitionIndex)
			w.WriteInt16(p.ErrorCode)
			w.WriteInt64(p.HighWatermark)
			w.WriteInt64(p.LastStableOffset)
			if ver >= 5 {
				w.WriteInt64(p.LogStartOffset)
			}
			if p.AbortedTransactions == nil {
				w.WriteInt32(-1)
			} else {
				w.WriteInt32(int32(len(p.AbortedTransactions)))
				for _, at := range p.AbortedTransactions {
					w.WriteInt64(at.ProducerID)
					w.WriteInt64(at.FirstOffset)
				}
			}
			w.WriteNullableBytes(p.RecordsRaw)
		}
	}
}

func DecodeFetchResponse(r *Reader, ver int16) (FetchResponse, error) {
	var resp FetchResponse
	var err error
	if resp.ThrottleTimeMs, err = r.ReadInt32(); err != nil {
		return resp, err
	}
	if ver >= 7 {
		if resp.ErrorCode, err = r.ReadInt16(); err != nil {
			return resp, err
		}
		if resp.SessionID, err = r.ReadInt32(); err != nil {
			return resp, err
		}
	}
	nt, err := r.ReadInt32()
	if err != nil {
		return resp, err
	}
	resp.Responses = make([]FetchTopicResp, 0, max(0, int(nt)))
	for i := int32(0); i < nt; i++ {
		tname, err := r.ReadString()
		if err != nil {
			return resp, err
		}
		np, err := r.ReadInt32()
		if err != nil {
			return resp, err
		}
		parts := make([]FetchPartitionResp, 0, max(0, int(np)))
		for j := int32(0); j < np; j++ {
			pidx, err := r.ReadInt32()
			if err != nil {
				return resp, err
			}
			ec, err := r.ReadInt16()
			if err != nil {
				return resp, err
			}
			hwm, err := r.ReadInt64()
			if err != nil {
				return resp, err
			}
			lso, err := r.ReadInt64()
			if err != nil {
				return resp, err
			}
			logStart := int64(-1)
			if ver >= 5 {
				if logStart, err = r.ReadInt64(); err != nil {
					return resp, err
				}
			}
			na, err := r.ReadInt32()
			if err != nil {
				return resp, err
			}
			var aborted []AbortedTransaction
			if na > 0 {
				aborted = make([]AbortedTransaction, 0, na)
				for k := int32(0); k < na; k++ {
					pid, err := r.ReadInt64()
					if err != nil {
						return resp, err
					}
					fo, err := r.ReadInt64()
					if err != nil {
						return resp, err
					}
					aborted = append(aborted, AbortedTransaction{ProducerID: pid, FirstOffset: fo})
				}
			}
			recsRaw, err := r.ReadNullableBytes()
			if err != nil {
				return resp, err
			}
			var views []RecordView
			if len(recsRaw) > 0 {
				if batches, berr := DecodeRecordBatches(recsRaw, true); berr == nil {
					for _, b := range batches {
						crcHex := fmt.Sprintf("0x%08X", b.CRC)
						for k, rec := range b.Records {
							ts := b.BaseTimestamp + rec.TimestampDelta
							od := rec.OffsetDelta
							if k > 0 && od == 0 {
								od = int32(k)
							}
							var hdrs []RecordHeaderView
							for _, h := range rec.Headers {
								hdrs = append(hdrs, RecordHeaderView{Key: h.Key, Value: string(h.Value)})
							}
							views = append(views, RecordView{
								Offset:    b.BaseOffset + int64(od),
								Timestamp: ts,
								TimeText:  formatEpochMs(ts),
								Key:       string(rec.Key),
								HasKey:    rec.HasKey,
								Value:     string(rec.Value),
								ValueLen:  len(rec.Value),
								CRC32C:    crcHex,
								Headers:   hdrs,
							})
						}
					}
				}
			}
			parts = append(parts, FetchPartitionResp{
				PartitionIndex:      pidx,
				ErrorCode:           ec,
				ErrorName:           ErrorCodeName(ec),
				HighWatermark:       hwm,
				LastStableOffset:    lso,
				LogStartOffset:      logStart,
				AbortedTransactions: aborted,
				RecordsRaw:          recsRaw,
				Records:             views,
			})
		}
		resp.Responses = append(resp.Responses, FetchTopicResp{Topic: tname, Partitions: parts})
	}
	return resp, nil
}

// --- ListOffsets (2) v1..v2 ---

type ListOffsetsPartitionReq struct {
	PartitionIndex int32
	Timestamp      int64
}

type ListOffsetsTopicReq struct {
	Name       string
	Partitions []ListOffsetsPartitionReq
}

type ListOffsetsRequest struct {
	ReplicaID      int32
	IsolationLevel int8
	Topics         []ListOffsetsTopicReq
}

func DecodeListOffsetsRequest(r *Reader, ver int16) (ListOffsetsRequest, error) {
	var req ListOffsetsRequest
	var err error
	if req.ReplicaID, err = r.ReadInt32(); err != nil {
		return req, err
	}
	if ver >= 2 {
		if req.IsolationLevel, err = r.ReadInt8(); err != nil {
			return req, err
		}
	}
	nt, err := r.ReadInt32()
	if err != nil {
		return req, err
	}
	req.Topics = make([]ListOffsetsTopicReq, 0, max(0, int(nt)))
	for i := int32(0); i < nt; i++ {
		name, err := r.ReadString()
		if err != nil {
			return req, err
		}
		np, err := r.ReadInt32()
		if err != nil {
			return req, err
		}
		parts := make([]ListOffsetsPartitionReq, 0, max(0, int(np)))
		for j := int32(0); j < np; j++ {
			idx, err := r.ReadInt32()
			if err != nil {
				return req, err
			}
			ts, err := r.ReadInt64()
			if err != nil {
				return req, err
			}
			parts = append(parts, ListOffsetsPartitionReq{PartitionIndex: idx, Timestamp: ts})
		}
		req.Topics = append(req.Topics, ListOffsetsTopicReq{Name: name, Partitions: parts})
	}
	return req, nil
}

func EncodeListOffsetsRequest(w *Writer, req ListOffsetsRequest, ver int16) {
	w.WriteInt32(req.ReplicaID)
	if ver >= 2 {
		w.WriteInt8(req.IsolationLevel)
	}
	w.WriteInt32(int32(len(req.Topics)))
	for _, t := range req.Topics {
		w.WriteString(t.Name)
		w.WriteInt32(int32(len(t.Partitions)))
		for _, p := range t.Partitions {
			w.WriteInt32(p.PartitionIndex)
			w.WriteInt64(p.Timestamp)
		}
	}
}

type ListOffsetsPartitionResp struct {
	PartitionIndex int32  `json:"partitionIndex"`
	ErrorCode      int16  `json:"errorCode"`
	ErrorName      string `json:"errorName,omitempty"`
	Timestamp      int64  `json:"timestamp"`
	Offset         int64  `json:"offset"`
}

type ListOffsetsTopicResp struct {
	Name       string                     `json:"name"`
	Partitions []ListOffsetsPartitionResp `json:"partitions"`
}

type ListOffsetsResponse struct {
	ThrottleTimeMs int32                  `json:"throttleTimeMs"`
	Topics         []ListOffsetsTopicResp `json:"topics"`
}

func EncodeListOffsetsResponse(w *Writer, resp ListOffsetsResponse, ver int16) {
	if ver >= 2 {
		w.WriteInt32(resp.ThrottleTimeMs)
	}
	w.WriteInt32(int32(len(resp.Topics)))
	for _, t := range resp.Topics {
		w.WriteString(t.Name)
		w.WriteInt32(int32(len(t.Partitions)))
		for _, p := range t.Partitions {
			w.WriteInt32(p.PartitionIndex)
			w.WriteInt16(p.ErrorCode)
			w.WriteInt64(p.Timestamp)
			w.WriteInt64(p.Offset)
		}
	}
}

func DecodeListOffsetsResponse(r *Reader, ver int16) (ListOffsetsResponse, error) {
	var resp ListOffsetsResponse
	if ver >= 2 {
		tt, err := r.ReadInt32()
		if err != nil {
			return resp, err
		}
		resp.ThrottleTimeMs = tt
	}
	nt, err := r.ReadInt32()
	if err != nil {
		return resp, err
	}
	resp.Topics = make([]ListOffsetsTopicResp, 0, max(0, int(nt)))
	for i := int32(0); i < nt; i++ {
		name, err := r.ReadString()
		if err != nil {
			return resp, err
		}
		np, err := r.ReadInt32()
		if err != nil {
			return resp, err
		}
		parts := make([]ListOffsetsPartitionResp, 0, max(0, int(np)))
		for j := int32(0); j < np; j++ {
			idx, err := r.ReadInt32()
			if err != nil {
				return resp, err
			}
			ec, err := r.ReadInt16()
			if err != nil {
				return resp, err
			}
			ts, err := r.ReadInt64()
			if err != nil {
				return resp, err
			}
			off, err := r.ReadInt64()
			if err != nil {
				return resp, err
			}
			parts = append(parts, ListOffsetsPartitionResp{
				PartitionIndex: idx,
				ErrorCode:      ec,
				ErrorName:      ErrorCodeName(ec),
				Timestamp:      ts,
				Offset:         off,
			})
		}
		resp.Topics = append(resp.Topics, ListOffsetsTopicResp{Name: name, Partitions: parts})
	}
	return resp, nil
}

// --- CreateTopics (19) v1..v2 ---

type CreatableTopic struct {
	Name              string
	NumPartitions     int32
	ReplicationFactor int16
}

type CreateTopicsRequest struct {
	Topics       []CreatableTopic
	TimeoutMs    int32
	ValidateOnly bool
}

func DecodeCreateTopicsRequest(r *Reader, ver int16) (CreateTopicsRequest, error) {
	var req CreateTopicsRequest
	nt, err := r.ReadInt32()
	if err != nil {
		return req, err
	}
	req.Topics = make([]CreatableTopic, 0, max(0, int(nt)))
	for i := int32(0); i < nt; i++ {
		name, err := r.ReadString()
		if err != nil {
			return req, err
		}
		parts, err := r.ReadInt32()
		if err != nil {
			return req, err
		}
		rf, err := r.ReadInt16()
		if err != nil {
			return req, err
		}
		// Skip manual assignments.
		na, err := r.ReadInt32()
		if err != nil {
			return req, err
		}
		for a := int32(0); a < na; a++ {
			if _, err := r.ReadInt32(); err != nil {
				return req, err
			}
			nb, err := r.ReadInt32()
			if err != nil {
				return req, err
			}
			for b := int32(0); b < nb; b++ {
				if _, err := r.ReadInt32(); err != nil {
					return req, err
				}
			}
		}
		// Skip custom configs.
		nc, err := r.ReadInt32()
		if err != nil {
			return req, err
		}
		for c := int32(0); c < nc; c++ {
			if _, err := r.ReadString(); err != nil {
				return req, err
			}
			if _, err := r.ReadNullableString(); err != nil {
				return req, err
			}
		}
		req.Topics = append(req.Topics, CreatableTopic{
			Name:              name,
			NumPartitions:     parts,
			ReplicationFactor: rf,
		})
	}
	if req.TimeoutMs, err = r.ReadInt32(); err != nil {
		return req, err
	}
	if req.ValidateOnly, err = r.ReadBool(); err != nil {
		return req, err
	}
	return req, nil
}

func EncodeCreateTopicsRequest(w *Writer, req CreateTopicsRequest, ver int16) {
	w.WriteInt32(int32(len(req.Topics)))
	for _, t := range req.Topics {
		w.WriteString(t.Name)
		w.WriteInt32(t.NumPartitions)
		w.WriteInt16(t.ReplicationFactor)
		w.WriteInt32(0) // assignments
		w.WriteInt32(0) // configs
	}
	w.WriteInt32(req.TimeoutMs)
	w.WriteBool(req.ValidateOnly)
}

type CreateTopicResult struct {
	Name         string  `json:"name"`
	ErrorCode    int16   `json:"errorCode"`
	ErrorName    string  `json:"errorName,omitempty"`
	ErrorMessage *string `json:"errorMessage,omitempty"`
}

type CreateTopicsResponse struct {
	ThrottleTimeMs int32               `json:"throttleTimeMs"`
	Topics         []CreateTopicResult `json:"topics"`
}

func EncodeCreateTopicsResponse(w *Writer, resp CreateTopicsResponse, ver int16) {
	if ver >= 2 {
		w.WriteInt32(resp.ThrottleTimeMs)
	}
	w.WriteInt32(int32(len(resp.Topics)))
	for _, t := range resp.Topics {
		w.WriteString(t.Name)
		w.WriteInt16(t.ErrorCode)
		w.WriteNullableString(t.ErrorMessage)
	}
}

func DecodeCreateTopicsResponse(r *Reader, ver int16) (CreateTopicsResponse, error) {
	var resp CreateTopicsResponse
	if ver >= 2 {
		tt, err := r.ReadInt32()
		if err != nil {
			return resp, err
		}
		resp.ThrottleTimeMs = tt
	}
	nt, err := r.ReadInt32()
	if err != nil {
		return resp, err
	}
	resp.Topics = make([]CreateTopicResult, 0, max(0, int(nt)))
	for i := int32(0); i < nt; i++ {
		name, err := r.ReadString()
		if err != nil {
			return resp, err
		}
		ec, err := r.ReadInt16()
		if err != nil {
			return resp, err
		}
		msg, err := r.ReadNullableString()
		if err != nil {
			return resp, err
		}
		resp.Topics = append(resp.Topics, CreateTopicResult{
			Name:         name,
			ErrorCode:    ec,
			ErrorName:    ErrorCodeName(ec),
			ErrorMessage: msg,
		})
	}
	return resp, nil
}

// --- DeleteTopics (20) v1 ---

type DeleteTopicsRequest struct {
	TopicNames []string
	TimeoutMs  int32
}

func DecodeDeleteTopicsRequest(r *Reader) (DeleteTopicsRequest, error) {
	var req DeleteTopicsRequest
	n, err := r.ReadInt32()
	if err != nil {
		return req, err
	}
	req.TopicNames = make([]string, 0, max(0, int(n)))
	for i := int32(0); i < n; i++ {
		name, err := r.ReadString()
		if err != nil {
			return req, err
		}
		req.TopicNames = append(req.TopicNames, name)
	}
	if req.TimeoutMs, err = r.ReadInt32(); err != nil {
		return req, err
	}
	return req, nil
}

func EncodeDeleteTopicsRequest(w *Writer, req DeleteTopicsRequest) {
	w.WriteInt32(int32(len(req.TopicNames)))
	for _, n := range req.TopicNames {
		w.WriteString(n)
	}
	w.WriteInt32(req.TimeoutMs)
}

type DeleteTopicResult struct {
	Name      string `json:"name"`
	ErrorCode int16  `json:"errorCode"`
	ErrorName string `json:"errorName,omitempty"`
}

type DeleteTopicsResponse struct {
	ThrottleTimeMs int32               `json:"throttleTimeMs"`
	Responses      []DeleteTopicResult `json:"responses"`
}

func EncodeDeleteTopicsResponse(w *Writer, resp DeleteTopicsResponse) {
	w.WriteInt32(resp.ThrottleTimeMs)
	w.WriteInt32(int32(len(resp.Responses)))
	for _, t := range resp.Responses {
		w.WriteString(t.Name)
		w.WriteInt16(t.ErrorCode)
	}
}

func DecodeDeleteTopicsResponse(r *Reader) (DeleteTopicsResponse, error) {
	var resp DeleteTopicsResponse
	var err error
	if resp.ThrottleTimeMs, err = r.ReadInt32(); err != nil {
		return resp, err
	}
	n, err := r.ReadInt32()
	if err != nil {
		return resp, err
	}
	resp.Responses = make([]DeleteTopicResult, 0, max(0, int(n)))
	for i := int32(0); i < n; i++ {
		name, err := r.ReadString()
		if err != nil {
			return resp, err
		}
		ec, err := r.ReadInt16()
		if err != nil {
			return resp, err
		}
		resp.Responses = append(resp.Responses, DeleteTopicResult{Name: name, ErrorCode: ec, ErrorName: ErrorCodeName(ec)})
	}
	return resp, nil
}

// --- FindCoordinator (10) v1 ---

type FindCoordinatorRequest struct {
	Key     string
	KeyType int8 // 0=Group, 1=Transaction
}

func DecodeFindCoordinatorRequest(r *Reader) (FindCoordinatorRequest, error) {
	var req FindCoordinatorRequest
	var err error
	if req.Key, err = r.ReadString(); err != nil {
		return req, err
	}
	if req.KeyType, err = r.ReadInt8(); err != nil {
		return req, err
	}
	return req, nil
}

func EncodeFindCoordinatorRequest(w *Writer, req FindCoordinatorRequest) {
	w.WriteString(req.Key)
	w.WriteInt8(req.KeyType)
}

type FindCoordinatorResponse struct {
	ThrottleTimeMs int32   `json:"throttleTimeMs"`
	ErrorCode      int16   `json:"errorCode"`
	ErrorName      string  `json:"errorName,omitempty"`
	ErrorMessage   *string `json:"errorMessage,omitempty"`
	NodeID         int32   `json:"nodeId"`
	Host           string  `json:"host"`
	Port           int32   `json:"port"`
}

func EncodeFindCoordinatorResponse(w *Writer, resp FindCoordinatorResponse) {
	w.WriteInt32(resp.ThrottleTimeMs)
	w.WriteInt16(resp.ErrorCode)
	w.WriteNullableString(resp.ErrorMessage)
	w.WriteInt32(resp.NodeID)
	w.WriteString(resp.Host)
	w.WriteInt32(resp.Port)
}

func DecodeFindCoordinatorResponse(r *Reader) (FindCoordinatorResponse, error) {
	var resp FindCoordinatorResponse
	var err error
	if resp.ThrottleTimeMs, err = r.ReadInt32(); err != nil {
		return resp, err
	}
	if resp.ErrorCode, err = r.ReadInt16(); err != nil {
		return resp, err
	}
	resp.ErrorName = ErrorCodeName(resp.ErrorCode)
	if resp.ErrorMessage, err = r.ReadNullableString(); err != nil {
		return resp, err
	}
	if resp.NodeID, err = r.ReadInt32(); err != nil {
		return resp, err
	}
	if resp.Host, err = r.ReadString(); err != nil {
		return resp, err
	}
	if resp.Port, err = r.ReadInt32(); err != nil {
		return resp, err
	}
	return resp, nil
}

// --- OffsetCommit (8) v2 ---

type OffsetCommitPartitionReq struct {
	PartitionIndex    int32
	CommittedOffset   int64
	CommittedMetadata *string
}

type OffsetCommitTopicReq struct {
	Name       string
	Partitions []OffsetCommitPartitionReq
}

type OffsetCommitRequest struct {
	GroupID         string
	GenerationID    int32
	MemberID        string
	RetentionTimeMs int64
	Topics          []OffsetCommitTopicReq
}

func DecodeOffsetCommitRequest(r *Reader) (OffsetCommitRequest, error) {
	var req OffsetCommitRequest
	var err error
	if req.GroupID, err = r.ReadString(); err != nil {
		return req, err
	}
	if req.GenerationID, err = r.ReadInt32(); err != nil {
		return req, err
	}
	if req.MemberID, err = r.ReadString(); err != nil {
		return req, err
	}
	if req.RetentionTimeMs, err = r.ReadInt64(); err != nil {
		return req, err
	}
	nt, err := r.ReadInt32()
	if err != nil {
		return req, err
	}
	req.Topics = make([]OffsetCommitTopicReq, 0, max(0, int(nt)))
	for i := int32(0); i < nt; i++ {
		name, err := r.ReadString()
		if err != nil {
			return req, err
		}
		np, err := r.ReadInt32()
		if err != nil {
			return req, err
		}
		parts := make([]OffsetCommitPartitionReq, 0, max(0, int(np)))
		for j := int32(0); j < np; j++ {
			idx, err := r.ReadInt32()
			if err != nil {
				return req, err
			}
			off, err := r.ReadInt64()
			if err != nil {
				return req, err
			}
			meta, err := r.ReadNullableString()
			if err != nil {
				return req, err
			}
			parts = append(parts, OffsetCommitPartitionReq{
				PartitionIndex:    idx,
				CommittedOffset:   off,
				CommittedMetadata: meta,
			})
		}
		req.Topics = append(req.Topics, OffsetCommitTopicReq{Name: name, Partitions: parts})
	}
	return req, nil
}

func EncodeOffsetCommitRequest(w *Writer, req OffsetCommitRequest) {
	w.WriteString(req.GroupID)
	w.WriteInt32(req.GenerationID)
	w.WriteString(req.MemberID)
	w.WriteInt64(req.RetentionTimeMs)
	w.WriteInt32(int32(len(req.Topics)))
	for _, t := range req.Topics {
		w.WriteString(t.Name)
		w.WriteInt32(int32(len(t.Partitions)))
		for _, p := range t.Partitions {
			w.WriteInt32(p.PartitionIndex)
			w.WriteInt64(p.CommittedOffset)
			w.WriteNullableString(p.CommittedMetadata)
		}
	}
}

type OffsetCommitPartitionResp struct {
	PartitionIndex int32  `json:"partitionIndex"`
	ErrorCode      int16  `json:"errorCode"`
	ErrorName      string `json:"errorName,omitempty"`
}

type OffsetCommitTopicResp struct {
	Name       string                      `json:"name"`
	Partitions []OffsetCommitPartitionResp `json:"partitions"`
}

type OffsetCommitResponse struct {
	Topics []OffsetCommitTopicResp `json:"topics"`
}

func EncodeOffsetCommitResponse(w *Writer, resp OffsetCommitResponse) {
	w.WriteInt32(int32(len(resp.Topics)))
	for _, t := range resp.Topics {
		w.WriteString(t.Name)
		w.WriteInt32(int32(len(t.Partitions)))
		for _, p := range t.Partitions {
			w.WriteInt32(p.PartitionIndex)
			w.WriteInt16(p.ErrorCode)
		}
	}
}

func DecodeOffsetCommitResponse(r *Reader) (OffsetCommitResponse, error) {
	var resp OffsetCommitResponse
	nt, err := r.ReadInt32()
	if err != nil {
		return resp, err
	}
	resp.Topics = make([]OffsetCommitTopicResp, 0, max(0, int(nt)))
	for i := int32(0); i < nt; i++ {
		name, err := r.ReadString()
		if err != nil {
			return resp, err
		}
		np, err := r.ReadInt32()
		if err != nil {
			return resp, err
		}
		parts := make([]OffsetCommitPartitionResp, 0, max(0, int(np)))
		for j := int32(0); j < np; j++ {
			idx, err := r.ReadInt32()
			if err != nil {
				return resp, err
			}
			ec, err := r.ReadInt16()
			if err != nil {
				return resp, err
			}
			parts = append(parts, OffsetCommitPartitionResp{PartitionIndex: idx, ErrorCode: ec, ErrorName: ErrorCodeName(ec)})
		}
		resp.Topics = append(resp.Topics, OffsetCommitTopicResp{Name: name, Partitions: parts})
	}
	return resp, nil
}

// --- OffsetFetch (9) v1..v3 ---

type OffsetFetchTopicReq struct {
	Name             string
	PartitionIndexes []int32
}

type OffsetFetchRequest struct {
	GroupID   string
	Topics    []OffsetFetchTopicReq
	AllTopics bool // v2+ null topics array
}

func DecodeOffsetFetchRequest(r *Reader, ver int16) (OffsetFetchRequest, error) {
	var req OffsetFetchRequest
	gid, err := r.ReadString()
	if err != nil {
		return req, err
	}
	req.GroupID = gid
	nt, err := r.ReadInt32()
	if err != nil {
		return req, err
	}
	if nt < 0 {
		if ver >= 2 {
			req.AllTopics = true
			return req, nil
		}
		return req, io.ErrUnexpectedEOF
	}
	req.Topics = make([]OffsetFetchTopicReq, 0, nt)
	for i := int32(0); i < nt; i++ {
		name, err := r.ReadString()
		if err != nil {
			return req, err
		}
		np, err := r.ReadInt32()
		if err != nil {
			return req, err
		}
		ps := make([]int32, 0, max(0, int(np)))
		for j := int32(0); j < np; j++ {
			idx, err := r.ReadInt32()
			if err != nil {
				return req, err
			}
			ps = append(ps, idx)
		}
		req.Topics = append(req.Topics, OffsetFetchTopicReq{Name: name, PartitionIndexes: ps})
	}
	return req, nil
}

func EncodeOffsetFetchRequest(w *Writer, req OffsetFetchRequest, ver int16) {
	w.WriteString(req.GroupID)
	if req.AllTopics && ver >= 2 {
		w.WriteInt32(-1)
		return
	}
	w.WriteInt32(int32(len(req.Topics)))
	for _, t := range req.Topics {
		w.WriteString(t.Name)
		w.WriteInt32(int32(len(t.PartitionIndexes)))
		for _, p := range t.PartitionIndexes {
			w.WriteInt32(p)
		}
	}
}

type OffsetFetchPartitionResp struct {
	PartitionIndex  int32   `json:"partitionIndex"`
	CommittedOffset int64   `json:"committedOffset"`
	Metadata        *string `json:"metadata,omitempty"`
	ErrorCode       int16   `json:"errorCode"`
	ErrorName       string  `json:"errorName,omitempty"`
}

type OffsetFetchTopicResp struct {
	Name       string                     `json:"name"`
	Partitions []OffsetFetchPartitionResp `json:"partitions"`
}

type OffsetFetchResponse struct {
	ThrottleTimeMs int32                  `json:"throttleTimeMs"`
	Topics         []OffsetFetchTopicResp `json:"topics"`
	ErrorCode      int16                  `json:"errorCode"`
}

func EncodeOffsetFetchResponse(w *Writer, resp OffsetFetchResponse, ver int16) {
	if ver >= 3 {
		w.WriteInt32(resp.ThrottleTimeMs)
	}
	w.WriteInt32(int32(len(resp.Topics)))
	for _, t := range resp.Topics {
		w.WriteString(t.Name)
		w.WriteInt32(int32(len(t.Partitions)))
		for _, p := range t.Partitions {
			w.WriteInt32(p.PartitionIndex)
			w.WriteInt64(p.CommittedOffset)
			w.WriteNullableString(p.Metadata)
			w.WriteInt16(p.ErrorCode)
		}
	}
	if ver >= 2 {
		w.WriteInt16(resp.ErrorCode)
	}
}

func DecodeOffsetFetchResponse(r *Reader, ver int16) (OffsetFetchResponse, error) {
	var resp OffsetFetchResponse
	if ver >= 3 {
		tt, err := r.ReadInt32()
		if err != nil {
			return resp, err
		}
		resp.ThrottleTimeMs = tt
	}
	nt, err := r.ReadInt32()
	if err != nil {
		return resp, err
	}
	resp.Topics = make([]OffsetFetchTopicResp, 0, max(0, int(nt)))
	for i := int32(0); i < nt; i++ {
		name, err := r.ReadString()
		if err != nil {
			return resp, err
		}
		np, err := r.ReadInt32()
		if err != nil {
			return resp, err
		}
		parts := make([]OffsetFetchPartitionResp, 0, max(0, int(np)))
		for j := int32(0); j < np; j++ {
			idx, err := r.ReadInt32()
			if err != nil {
				return resp, err
			}
			off, err := r.ReadInt64()
			if err != nil {
				return resp, err
			}
			meta, err := r.ReadNullableString()
			if err != nil {
				return resp, err
			}
			ec, err := r.ReadInt16()
			if err != nil {
				return resp, err
			}
			parts = append(parts, OffsetFetchPartitionResp{
				PartitionIndex:  idx,
				CommittedOffset: off,
				Metadata:        meta,
				ErrorCode:       ec,
				ErrorName:       ErrorCodeName(ec),
			})
		}
		resp.Topics = append(resp.Topics, OffsetFetchTopicResp{Name: name, Partitions: parts})
	}
	if ver >= 2 {
		ec, err := r.ReadInt16()
		if err != nil {
			return resp, err
		}
		resp.ErrorCode = ec
	}
	return resp, nil
}

// --- Heartbeat (12) v1 ---

type HeartbeatRequest struct {
	GroupID      string
	GenerationID int32
	MemberID     string
}

func DecodeHeartbeatRequest(r *Reader) (HeartbeatRequest, error) {
	var req HeartbeatRequest
	var err error
	if req.GroupID, err = r.ReadString(); err != nil {
		return req, err
	}
	if req.GenerationID, err = r.ReadInt32(); err != nil {
		return req, err
	}
	if req.MemberID, err = r.ReadString(); err != nil {
		return req, err
	}
	return req, nil
}

func EncodeHeartbeatRequest(w *Writer, req HeartbeatRequest) {
	w.WriteString(req.GroupID)
	w.WriteInt32(req.GenerationID)
	w.WriteString(req.MemberID)
}

type HeartbeatResponse struct {
	ThrottleTimeMs int32  `json:"throttleTimeMs"`
	ErrorCode      int16  `json:"errorCode"`
	ErrorName      string `json:"errorName,omitempty"`
}

func EncodeHeartbeatResponse(w *Writer, resp HeartbeatResponse) {
	w.WriteInt32(resp.ThrottleTimeMs)
	w.WriteInt16(resp.ErrorCode)
}

func DecodeHeartbeatResponse(r *Reader) (HeartbeatResponse, error) {
	var resp HeartbeatResponse
	var err error
	if resp.ThrottleTimeMs, err = r.ReadInt32(); err != nil {
		return resp, err
	}
	if resp.ErrorCode, err = r.ReadInt16(); err != nil {
		return resp, err
	}
	resp.ErrorName = ErrorCodeName(resp.ErrorCode)
	return resp, nil
}

// --- LeaveGroup (13) v1 ---

type LeaveGroupRequest struct {
	GroupID  string
	MemberID string
}

func DecodeLeaveGroupRequest(r *Reader) (LeaveGroupRequest, error) {
	var req LeaveGroupRequest
	var err error
	if req.GroupID, err = r.ReadString(); err != nil {
		return req, err
	}
	if req.MemberID, err = r.ReadString(); err != nil {
		return req, err
	}
	return req, nil
}

func EncodeLeaveGroupRequest(w *Writer, req LeaveGroupRequest) {
	w.WriteString(req.GroupID)
	w.WriteString(req.MemberID)
}

type LeaveGroupResponse struct {
	ThrottleTimeMs int32  `json:"throttleTimeMs"`
	ErrorCode      int16  `json:"errorCode"`
	ErrorName      string `json:"errorName,omitempty"`
}

func EncodeLeaveGroupResponse(w *Writer, resp LeaveGroupResponse) {
	w.WriteInt32(resp.ThrottleTimeMs)
	w.WriteInt16(resp.ErrorCode)
}

func DecodeLeaveGroupResponse(r *Reader) (LeaveGroupResponse, error) {
	var resp LeaveGroupResponse
	var err error
	if resp.ThrottleTimeMs, err = r.ReadInt32(); err != nil {
		return resp, err
	}
	if resp.ErrorCode, err = r.ReadInt16(); err != nil {
		return resp, err
	}
	resp.ErrorName = ErrorCodeName(resp.ErrorCode)
	return resp, nil
}
