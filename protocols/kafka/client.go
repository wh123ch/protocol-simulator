package kafka

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"protosim/core"
)

// ClientStatus exposes live Kafka client connection state to the UI.
type ClientStatus struct {
	State             string            `json:"state"`
	Connected         bool              `json:"connected"`
	Peer              string            `json:"peer"`
	ClientID          string            `json:"clientId"`
	LastError         string            `json:"lastError"`
	TXCount           uint64            `json:"txCount"`
	RXCount           uint64            `json:"rxCount"`
	ErrCount          uint64            `json:"errCount"`
	ReconnectAttempts uint64            `json:"reconnectAttempts"`
	SupportedAPIs     []ApiVersionEntry `json:"supportedApis,omitempty"`
}

// Client is a pure-Go plaintext Apache Kafka client built on core.TCPReqRespClient
// for instant idle disconnect detection and automatic/manual reconnection.
type Client struct {
	host core.Host

	mu                sync.RWMutex
	cfg               ClientConfig
	tcp               *core.TCPReqRespClient
	corrID            atomic.Int32
	supportedAPIs     []ApiVersionEntry
	txCount           atomic.Uint64
	rxCount           atomic.Uint64
	errCount          atomic.Uint64
	reconnectAttempts atomic.Uint64
}

// NewClient constructs a stopped Kafka client simulator.
func NewClient(host core.Host) *Client {
	return &Client{
		host: host,
		cfg:  DefaultClientConfig(),
	}
}

func (c *Client) GetConfig() ClientConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg
}

func (c *Client) Status() ClientStatus {
	c.mu.RLock()
	tcp := c.tcp
	cfg := c.cfg
	apis := append([]ApiVersionEntry(nil), c.supportedAPIs...)
	c.mu.RUnlock()

	state, lastErr, connected, peer := core.ConnStateStopped, "", false, ""
	if tcp != nil {
		state, lastErr, connected, peer = tcp.State()
	}
	return ClientStatus{
		State:             state,
		Connected:         connected,
		Peer:              peer,
		ClientID:          cfg.ClientID,
		LastError:         lastErr,
		TXCount:           c.txCount.Load(),
		RXCount:           c.rxCount.Load(),
		ErrCount:          c.errCount.Load(),
		ReconnectAttempts: c.reconnectAttempts.Load(),
		SupportedAPIs:     apis,
	}
}

func (c *Client) SnapshotMap() map[string]any {
	return map[string]any{
		"config": c.GetConfig(),
		"status": c.Status(),
	}
}

func (c *Client) emitSnapshot() {
	if c.host != nil {
		c.host.Emit("kafka:client", c.SnapshotMap())
	}
}

func (c *Client) logSys(fc, summary, peer string, isErr bool) {
	if c.host == nil {
		return
	}
	c.host.Log(core.FrameLog{
		Direction: core.DirSYS,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		IsError:   isErr,
	})
}

func (c *Client) logFrame(dir core.Direction, peer, fc, summary, rawHex string, fields []core.FieldDetail, isErr bool) {
	if c.host == nil {
		return
	}
	if len(fields) == 0 {
		fields = []core.FieldDetail{{Name: "Kafka.Frame", Raw: fc, Value: summary}}
	}
	c.host.Log(core.FrameLog{
		Direction: dir,
		Peer:      peer,
		FC:        fc,
		Summary:   summary,
		RawHex:    rawHex,
		Fields:    fields,
		IsError:   isErr,
	})
}

// Start connects to the Kafka broker and launches background idle disconnect & reconnect monitoring.
func (c *Client) Start(cfg ClientConfig) error {
	cfg.normalize()
	c.mu.Lock()
	if c.tcp != nil {
		c.mu.Unlock()
		return nil
	}
	c.cfg = cfg
	c.mu.Unlock()

	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	tcp := core.NewTCPReqRespClient(core.TCPReqRespOptions{
		AutoReconnect:     cfg.AutoReconnect,
		ReconnectInterval: time.Duration(cfg.ReconnectIntervalMs) * time.Millisecond,
		RequestTimeout:    time.Duration(cfg.RequestTimeoutMs) * time.Millisecond,
		DialAndHandshake: func() (net.Conn, error) {
			return net.DialTimeout("tcp", addr, time.Duration(cfg.ConnectTimeoutMs)*time.Millisecond)
		},
		ReadFrame: func(conn net.Conn) ([]byte, error) {
			return ReadFrame(conn, cfg.MaxFrameBytes)
		},
		OnDisconnected: func(peer string, err error, willReconnect bool) {
			c.logSys("DISCONNECT", fmt.Sprintf(core.Tr("与 Kafka Broker 连接已断开: %v", "Disconnected from Kafka broker: %v"), err), peer, true)
			c.emitSnapshot()
		},
		OnReconnectResult: func(peer string, err error) {
			c.reconnectAttempts.Add(1)
			if err != nil {
				c.logSys("RECONNECT", fmt.Sprintf(core.Tr("Kafka 重连失败: %v", "Kafka reconnect failed: %v"), err), addr, true)
			} else {
				c.logSys("RECONNECT", fmt.Sprintf(core.Tr("Kafka 已自动重连至 %s", "Kafka reconnected to %s"), peer), peer, false)
			}
			c.emitSnapshot()
		},
		OnStateChange: func(state, lastErr string) {
			c.emitSnapshot()
		},
	})

	peer, err := tcp.Start()
	if err != nil {
		c.logSys("ERROR", fmt.Sprintf(core.Tr("连接 Kafka Broker 失败 (%s): %v", "Kafka connect failed (%s): %v"), addr, err), addr, true)
		c.emitSnapshot()
		return err
	}

	c.mu.Lock()
	c.tcp = tcp
	c.mu.Unlock()

	c.logSys("CONNECT", fmt.Sprintf(core.Tr("已连接 Kafka Broker %s (clientId=%s)", "Connected to Kafka broker %s (clientId=%s)"), peer, cfg.ClientID), peer, false)
	if cfg.AutoApiVersions {
		_, _ = c.ApiVersions(3)
	}
	c.emitSnapshot()
	return nil
}

// Stop disconnects cleanly and stops background loops.
func (c *Client) Stop() error {
	c.mu.Lock()
	tcp := c.tcp
	c.tcp = nil
	c.mu.Unlock()
	if tcp == nil {
		return nil
	}
	_, _, _, peer := tcp.State()
	tcp.Stop(nil)
	c.logSys("STOP", core.Tr("Kafka 客户端已停止", "Kafka client stopped"), peer, false)
	c.emitSnapshot()
	return nil
}

// Reconnect drops the active socket and triggers an immediate reconnect attempt.
func (c *Client) Reconnect() error {
	c.mu.RLock()
	tcp := c.tcp
	c.mu.RUnlock()
	if tcp == nil {
		return errors.New(core.Tr("客户端未启动", "Client not started"))
	}
	return tcp.Reconnect()
}

func (c *Client) nextCorr() int32 {
	return c.corrID.Add(1)
}

func (c *Client) reqTimeout() time.Duration {
	c.mu.RLock()
	ms := c.cfg.RequestTimeoutMs
	c.mu.RUnlock()
	return time.Duration(ms) * time.Millisecond
}

func (c *Client) clientID() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg.ClientID
}

func (c *Client) sendRequest(apiKey, apiVersion int16, encodeBody func(w *Writer), extraTX []core.FieldDetail) (int32, []byte, string, error) {
	c.mu.RLock()
	tcp := c.tcp
	c.mu.RUnlock()
	if tcp == nil {
		return 0, nil, "", errors.New(core.Tr("未连接 Kafka Broker", "Not connected to Kafka broker"))
	}
	corr := c.nextCorr()
	cid := c.clientID()
	hdr := RequestHeader{
		APIKey:        apiKey,
		APIVersion:    apiVersion,
		CorrelationID: corr,
		ClientID:      &cid,
		Flexible:      IsRequestFlexible(apiKey, apiVersion),
	}
	w := NewWriter(128)
	EncodeRequestHeader(w, hdr)
	if encodeBody != nil {
		encodeBody(w)
	}
	frame := WrapFrame(w.Bytes())
	fc, sum, fields := DescribeRequestSummary(hdr, frame, extraTX...)

	respFrame, err := tcp.RoundTrip(frame, c.reqTimeout(), func(peer string) {
		c.txCount.Add(1)
		c.logFrame(core.DirTX, peer, fc, sum, BytesToHex(frame), fields, false)
	})
	if err != nil {
		c.errCount.Add(1)
		return corr, nil, "", err
	}
	_, _, _, peer := tcp.State()
	c.rxCount.Add(1)
	return corr, respFrame, peer, nil
}

// ApiVersions queries broker supported API versions (supports v0..v3; v3 uses Request Header v2 + Response Header v0).
func (c *Client) ApiVersions(version int16) (ApiVersionsResponse, error) {
	if version < 0 {
		version = 3
	}
	corr, respFrame, peer, err := c.sendRequest(APIApiVersions, version, func(w *Writer) {
		EncodeApiVersionsRequest(w, ApiVersionsRequest{
			ClientSoftwareName:    "protosim-kafka",
			ClientSoftwareVersion: "1.0.0",
		}, version)
	}, nil)
	if err != nil {
		return ApiVersionsResponse{}, err
	}
	if len(respFrame) < 8 {
		c.errCount.Add(1)
		fc, sum, fields := DescribeMalformedFrame(respFrame, errors.New("short ApiVersions response"))
		c.logFrame(core.DirRX, peer, fc, sum, BytesToHex(respFrame), fields, true)
		return ApiVersionsResponse{}, errors.New(sum)
	}
	rcorr, r, err := DecodeResponseHeader(respFrame[4:], false) // Always v0!
	if err != nil {
		return ApiVersionsResponse{}, err
	}
	respVer := version
	resp, err := DecodeApiVersionsResponse(r, respVer)
	if err != nil && version > 0 {
		// KIP-511 fallback: broker may have replied with v0 UNSUPPORTED_VERSION body.
		_, r0, _ := DecodeResponseHeader(respFrame[4:], false)
		if fallback, ferr := DecodeApiVersionsResponse(r0, 0); ferr == nil {
			resp = fallback
			respVer = 0
			err = nil
		}
	}
	if err != nil {
		c.errCount.Add(1)
		fc, sum, fields := DescribeMalformedFrame(respFrame, err)
		c.logFrame(core.DirRX, peer, fc, sum, BytesToHex(respFrame), fields, true)
		return ApiVersionsResponse{}, err
	}
	if rcorr != corr {
		c.errCount.Add(1)
	}
	if resp.ErrorCode != ErrNone {
		c.errCount.Add(1)
	} else {
		c.mu.Lock()
		c.supportedAPIs = append([]ApiVersionEntry(nil), resp.ApiKeys...)
		c.mu.Unlock()
	}
	fc, sum, fields, isErr := DescribeResponseSummary(APIApiVersions, respVer, rcorr, resp.ErrorCode, respFrame, false,
		fmt.Sprintf("apis=%d err=%d (%s)", len(resp.ApiKeys), resp.ErrorCode, ErrorCodeName(resp.ErrorCode)),
		core.FieldDetail{Name: "ApiVersions.Count", Raw: strconv.Itoa(len(resp.ApiKeys)), Value: core.Tr("服务端支持 API 数", "Supported APIs")},
	)
	c.logFrame(core.DirRX, peer, fc, sum, BytesToHex(respFrame), fields, isErr)
	c.emitSnapshot()
	return resp, nil
}

// Metadata queries cluster/topic/partition metadata (v1..v4; default v4).
func (c *Client) Metadata(version int16, topics []string, allTopics, allowAutoCreate bool) (MetadataResponse, error) {
	if version < 1 || version > 4 {
		version = 4
	}
	corr, respFrame, peer, err := c.sendRequest(APIMetadata, version, func(w *Writer) {
		EncodeMetadataRequest(w, MetadataRequest{
			Topics:                 topics,
			AllTopics:              allTopics,
			AllowAutoTopicCreation: allowAutoCreate,
		}, version)
	}, nil)
	if err != nil {
		return MetadataResponse{}, err
	}
	rcorr, r, err := DecodeResponseHeader(respFrame[4:], false)
	if err != nil {
		return MetadataResponse{}, err
	}
	resp, err := DecodeMetadataResponse(r, version)
	if err != nil {
		c.errCount.Add(1)
		fc, sum, fields := DescribeMalformedFrame(respFrame, err)
		c.logFrame(core.DirRX, peer, fc, sum, BytesToHex(respFrame), fields, true)
		return MetadataResponse{}, err
	}
	firstErr := ErrNone
	for _, t := range resp.Topics {
		if t.ErrorCode != ErrNone {
			firstErr = t.ErrorCode
			break
		}
	}
	if firstErr != ErrNone || rcorr != corr {
		c.errCount.Add(1)
	}
	fc, sum, fields, isErr := DescribeResponseSummary(APIMetadata, version, rcorr, firstErr, respFrame, false,
		fmt.Sprintf("brokers=%d topics=%d err=%d (%s)", len(resp.Brokers), len(resp.Topics), firstErr, ErrorCodeName(firstErr)),
	)
	c.logFrame(core.DirRX, peer, fc, sum, BytesToHex(respFrame), fields, isErr)
	return resp, nil
}

// CreateTopic sends CreateTopics v1..v2 (default v2).
func (c *Client) CreateTopic(version int16, name string, numPartitions int32, rf int16, validateOnly bool) (CreateTopicsResponse, error) {
	if version < 1 || version > 2 {
		version = 2
	}
	if rf <= 0 {
		rf = 1
	}
	if numPartitions <= 0 {
		numPartitions = 1
	}
	_, respFrame, peer, err := c.sendRequest(APICreateTopics, version, func(w *Writer) {
		EncodeCreateTopicsRequest(w, CreateTopicsRequest{
			Topics:       []CreatableTopic{{Name: name, NumPartitions: numPartitions, ReplicationFactor: rf}},
			TimeoutMs:    5000,
			ValidateOnly: validateOnly,
		}, version)
	}, []core.FieldDetail{{Name: "CreateTopic.Name", Raw: name, Value: fmt.Sprintf("partitions=%d", numPartitions)}})
	if err != nil {
		return CreateTopicsResponse{}, err
	}
	rcorr, r, err := DecodeResponseHeader(respFrame[4:], false)
	if err != nil {
		return CreateTopicsResponse{}, err
	}
	resp, err := DecodeCreateTopicsResponse(r, version)
	if err != nil {
		c.errCount.Add(1)
		fc, sum, fields := DescribeMalformedFrame(respFrame, err)
		c.logFrame(core.DirRX, peer, fc, sum, BytesToHex(respFrame), fields, true)
		return CreateTopicsResponse{}, err
	}
	ec := ErrNone
	if len(resp.Topics) > 0 {
		ec = resp.Topics[0].ErrorCode
	}
	if ec != ErrNone {
		c.errCount.Add(1)
	}
	fc, sum, fields, isErr := DescribeResponseSummary(APICreateTopics, version, rcorr, ec, respFrame, false,
		fmt.Sprintf("topic=%s err=%d (%s)", name, ec, ErrorCodeName(ec)),
	)
	c.logFrame(core.DirRX, peer, fc, sum, BytesToHex(respFrame), fields, isErr)
	return resp, nil
}

// DeleteTopic sends DeleteTopics v1.
func (c *Client) DeleteTopic(name string) (DeleteTopicsResponse, error) {
	_, respFrame, peer, err := c.sendRequest(APIDeleteTopics, 1, func(w *Writer) {
		EncodeDeleteTopicsRequest(w, DeleteTopicsRequest{TopicNames: []string{name}, TimeoutMs: 5000})
	}, []core.FieldDetail{{Name: "DeleteTopic.Name", Raw: name, Value: "delete"}})
	if err != nil {
		return DeleteTopicsResponse{}, err
	}
	rcorr, r, err := DecodeResponseHeader(respFrame[4:], false)
	if err != nil {
		return DeleteTopicsResponse{}, err
	}
	resp, err := DecodeDeleteTopicsResponse(r)
	if err != nil {
		c.errCount.Add(1)
		fc, sum, fields := DescribeMalformedFrame(respFrame, err)
		c.logFrame(core.DirRX, peer, fc, sum, BytesToHex(respFrame), fields, true)
		return DeleteTopicsResponse{}, err
	}
	ec := ErrNone
	if len(resp.Responses) > 0 {
		ec = resp.Responses[0].ErrorCode
	}
	if ec != ErrNone {
		c.errCount.Add(1)
	}
	fc, sum, fields, isErr := DescribeResponseSummary(APIDeleteTopics, 1, rcorr, ec, respFrame, false,
		fmt.Sprintf("topic=%s err=%d (%s)", name, ec, ErrorCodeName(ec)),
	)
	c.logFrame(core.DirRX, peer, fc, sum, BytesToHex(respFrame), fields, isErr)
	return resp, nil
}

// Produce encodes a single RecordBatch v2 and sends Produce v3..v5 (default v5).
func (c *Client) Produce(version int16, topic string, partition int32, key, value string, hasKey bool, headers []RecordHeader, acks int16) (ProduceResponse, error) {
	if version < 3 || version > 5 {
		version = 5
	}
	var kBytes []byte
	if hasKey {
		kBytes = []byte(key)
	}
	batchRaw, crc, err := BuildSingleRecordBatch(kBytes, []byte(value), hasKey, headers, time.Now().UnixMilli())
	if err != nil {
		return ProduceResponse{}, err
	}
	return c.ProduceRawBatch(version, topic, partition, batchRaw, crc, acks)
}

// ProduceRawBatch sends pre-encoded RecordBatch v2 bytes (enables corrupt CRC tests!).
func (c *Client) ProduceRawBatch(version int16, topic string, partition int32, batchRaw []byte, crc uint32, acks int16) (ProduceResponse, error) {
	if version < 3 || version > 5 {
		version = 5
	}
	c.mu.RLock()
	tcp := c.tcp
	c.mu.RUnlock()
	if tcp == nil {
		return ProduceResponse{}, errors.New(core.Tr("未连接 Kafka Broker", "Not connected to Kafka broker"))
	}
	extraTX := []core.FieldDetail{
		{Name: "Produce.Topic", Raw: fmt.Sprintf("%s[%d]", topic, partition), Value: fmt.Sprintf("acks=%d", acks)},
		{Name: "RecordBatch.CRC32C", Raw: fmt.Sprintf("0x%08X", crc), Value: fmt.Sprintf("%d bytes", len(batchRaw))},
	}

	if acks == 0 {
		corr := c.nextCorr()
		cid := c.clientID()
		hdr := RequestHeader{APIKey: APIProduce, APIVersion: version, CorrelationID: corr, ClientID: &cid}
		w := NewWriter(128 + len(batchRaw))
		EncodeRequestHeader(w, hdr)
		EncodeProduceRequest(w, ProduceRequest{
			Acks:      0,
			TimeoutMs: 5000,
			Topics:    []ProduceTopicReq{{Name: topic, Partitions: []ProducePartitionReq{{Index: partition, Records: batchRaw}}}},
		}, version)
		frame := WrapFrame(w.Bytes())
		fc, sum, fields := DescribeRequestSummary(hdr, frame, extraTX...)
		err := tcp.SendOnly(frame, c.reqTimeout(), func(peer string) {
			c.txCount.Add(1)
			c.logFrame(core.DirTX, peer, fc, sum, BytesToHex(frame), fields, false)
		})
		return ProduceResponse{}, err
	}

	_, respFrame, peer, err := c.sendRequest(APIProduce, version, func(w *Writer) {
		EncodeProduceRequest(w, ProduceRequest{
			Acks:      acks,
			TimeoutMs: 5000,
			Topics:    []ProduceTopicReq{{Name: topic, Partitions: []ProducePartitionReq{{Index: partition, Records: batchRaw}}}},
		}, version)
	}, extraTX)
	if err != nil {
		return ProduceResponse{}, err
	}
	rcorr, r, err := DecodeResponseHeader(respFrame[4:], false)
	if err != nil {
		return ProduceResponse{}, err
	}
	resp, err := DecodeProduceResponse(r, version)
	if err != nil {
		c.errCount.Add(1)
		fc, sum, fields := DescribeMalformedFrame(respFrame, err)
		c.logFrame(core.DirRX, peer, fc, sum, BytesToHex(respFrame), fields, true)
		return ProduceResponse{}, err
	}
	ec := ErrNone
	bo := int64(-1)
	if len(resp.Responses) > 0 && len(resp.Responses[0].Partitions) > 0 {
		ec = resp.Responses[0].Partitions[0].ErrorCode
		bo = resp.Responses[0].Partitions[0].BaseOffset
	}
	if ec != ErrNone {
		c.errCount.Add(1)
	}
	fc, sum, fields, isErr := DescribeResponseSummary(APIProduce, version, rcorr, ec, respFrame, false,
		fmt.Sprintf("%s[%d]@%d err=%d (%s)", topic, partition, bo, ec, ErrorCodeName(ec)),
	)
	c.logFrame(core.DirRX, peer, fc, sum, BytesToHex(respFrame), fields, isErr)
	return resp, nil
}

// Fetch reads RecordBatch v2 records from a partition (v4..v7; default v7).
func (c *Client) Fetch(version int16, topic string, partition int32, offset int64, maxBytes int32) (FetchResponse, error) {
	if version < 4 || version > 7 {
		version = 7
	}
	if maxBytes <= 0 {
		maxBytes = 1048576
	}
	_, respFrame, peer, err := c.sendRequest(APIFetch, version, func(w *Writer) {
		EncodeFetchRequest(w, FetchRequest{
			ReplicaID:      -1,
			MaxWaitMs:      500,
			MinBytes:       1,
			MaxBytes:       maxBytes,
			IsolationLevel: 0,
			SessionID:      0,
			SessionEpoch:   -1,
			Topics: []FetchTopicReq{{
				Topic: topic,
				Partitions: []FetchPartitionReq{{
					Partition:         partition,
					FetchOffset:       offset,
					LogStartOffset:    -1,
					PartitionMaxBytes: maxBytes,
				}},
			}},
		}, version)
	}, []core.FieldDetail{{Name: "Fetch.Target", Raw: fmt.Sprintf("%s[%d]@%d", topic, partition, offset), Value: fmt.Sprintf("maxBytes=%d", maxBytes)}})
	if err != nil {
		return FetchResponse{}, err
	}
	rcorr, r, err := DecodeResponseHeader(respFrame[4:], false)
	if err != nil {
		return FetchResponse{}, err
	}
	resp, err := DecodeFetchResponse(r, version)
	if err != nil {
		c.errCount.Add(1)
		fc, sum, fields := DescribeMalformedFrame(respFrame, err)
		c.logFrame(core.DirRX, peer, fc, sum, BytesToHex(respFrame), fields, true)
		return FetchResponse{}, err
	}
	ec := resp.ErrorCode
	recs := 0
	var extra []core.FieldDetail
	if len(resp.Responses) > 0 && len(resp.Responses[0].Partitions) > 0 {
		p := resp.Responses[0].Partitions[0]
		if ec == ErrNone {
			ec = p.ErrorCode
		}
		recs = len(p.Records)
		if len(p.RecordsRaw) > 0 {
			if batches, berr := DecodeRecordBatches(p.RecordsRaw, true); berr == nil {
				for _, b := range batches {
					extra = append(extra, batchFields("Fetch", b)...)
				}
			}
		}
	}
	if ec != ErrNone {
		c.errCount.Add(1)
	}
	fc, sum, fields, isErr := DescribeResponseSummary(APIFetch, version, rcorr, ec, respFrame, false,
		fmt.Sprintf("%s[%d] records=%d err=%d (%s)", topic, partition, recs, ec, ErrorCodeName(ec)), extra...,
	)
	c.logFrame(core.DirRX, peer, fc, sum, BytesToHex(respFrame), fields, isErr)
	return resp, nil
}

// ListOffsets resolves earliest (-2), latest (-1), or timestamp offset (v1..v2; default v2).
func (c *Client) ListOffsets(version int16, topic string, partition int32, timestamp int64) (ListOffsetsResponse, error) {
	if version < 1 || version > 2 {
		version = 2
	}
	_, respFrame, peer, err := c.sendRequest(APIListOffsets, version, func(w *Writer) {
		EncodeListOffsetsRequest(w, ListOffsetsRequest{
			ReplicaID:      -1,
			IsolationLevel: 0,
			Topics: []ListOffsetsTopicReq{{
				Name:       topic,
				Partitions: []ListOffsetsPartitionReq{{PartitionIndex: partition, Timestamp: timestamp}},
			}},
		}, version)
	}, []core.FieldDetail{{Name: "ListOffsets.Target", Raw: fmt.Sprintf("%s[%d]", topic, partition), Value: listOffsetTimestampDesc(timestamp)}})
	if err != nil {
		return ListOffsetsResponse{}, err
	}
	rcorr, r, err := DecodeResponseHeader(respFrame[4:], false)
	if err != nil {
		return ListOffsetsResponse{}, err
	}
	resp, err := DecodeListOffsetsResponse(r, version)
	if err != nil {
		c.errCount.Add(1)
		fc, sum, fields := DescribeMalformedFrame(respFrame, err)
		c.logFrame(core.DirRX, peer, fc, sum, BytesToHex(respFrame), fields, true)
		return ListOffsetsResponse{}, err
	}
	ec := ErrNone
	off := int64(-1)
	if len(resp.Topics) > 0 && len(resp.Topics[0].Partitions) > 0 {
		ec = resp.Topics[0].Partitions[0].ErrorCode
		off = resp.Topics[0].Partitions[0].Offset
	}
	if ec != ErrNone {
		c.errCount.Add(1)
	}
	fc, sum, fields, isErr := DescribeResponseSummary(APIListOffsets, version, rcorr, ec, respFrame, false,
		fmt.Sprintf("%s[%d] offset=%d err=%d (%s)", topic, partition, off, ec, ErrorCodeName(ec)),
	)
	c.logFrame(core.DirRX, peer, fc, sum, BytesToHex(respFrame), fields, isErr)
	return resp, nil
}

// FindCoordinator locates the group/transaction coordinator (v1).
func (c *Client) FindCoordinator(key string, keyType int8) (FindCoordinatorResponse, error) {
	_, respFrame, peer, err := c.sendRequest(APIFindCoordinator, 1, func(w *Writer) {
		EncodeFindCoordinatorRequest(w, FindCoordinatorRequest{Key: key, KeyType: keyType})
	}, []core.FieldDetail{{Name: "Coordinator.Key", Raw: key, Value: fmt.Sprintf("keyType=%d", keyType)}})
	if err != nil {
		return FindCoordinatorResponse{}, err
	}
	rcorr, r, err := DecodeResponseHeader(respFrame[4:], false)
	if err != nil {
		return FindCoordinatorResponse{}, err
	}
	resp, err := DecodeFindCoordinatorResponse(r)
	if err != nil {
		return FindCoordinatorResponse{}, err
	}
	if resp.ErrorCode != ErrNone {
		c.errCount.Add(1)
	}
	fc, sum, fields, isErr := DescribeResponseSummary(APIFindCoordinator, 1, rcorr, resp.ErrorCode, respFrame, false,
		fmt.Sprintf("node=%d %s:%d", resp.NodeID, resp.Host, resp.Port),
	)
	c.logFrame(core.DirRX, peer, fc, sum, BytesToHex(respFrame), fields, isErr)
	return resp, nil
}

// OffsetCommit commits a consumer group offset (v2).
func (c *Client) OffsetCommit(groupID, topic string, partition int32, offset int64, metadata string) (OffsetCommitResponse, error) {
	m := metadata
	_, respFrame, peer, err := c.sendRequest(APIOffsetCommit, 2, func(w *Writer) {
		EncodeOffsetCommitRequest(w, OffsetCommitRequest{
			GroupID:         groupID,
			GenerationID:    -1,
			MemberID:        "",
			RetentionTimeMs: -1,
			Topics: []OffsetCommitTopicReq{{
				Name: topic,
				Partitions: []OffsetCommitPartitionReq{{
					PartitionIndex:    partition,
					CommittedOffset:   offset,
					CommittedMetadata: &m,
				}},
			}},
		})
	}, []core.FieldDetail{{Name: "OffsetCommit.Target", Raw: fmt.Sprintf("%s %s[%d]=%d", groupID, topic, partition, offset), Value: metadata}})
	if err != nil {
		return OffsetCommitResponse{}, err
	}
	rcorr, r, err := DecodeResponseHeader(respFrame[4:], false)
	if err != nil {
		return OffsetCommitResponse{}, err
	}
	resp, err := DecodeOffsetCommitResponse(r)
	if err != nil {
		return OffsetCommitResponse{}, err
	}
	ec := ErrNone
	if len(resp.Topics) > 0 && len(resp.Topics[0].Partitions) > 0 {
		ec = resp.Topics[0].Partitions[0].ErrorCode
	}
	if ec != ErrNone {
		c.errCount.Add(1)
	}
	fc, sum, fields, isErr := DescribeResponseSummary(APIOffsetCommit, 2, rcorr, ec, respFrame, false,
		fmt.Sprintf("group=%s %s[%d]=%d err=%d", groupID, topic, partition, offset, ec),
	)
	c.logFrame(core.DirRX, peer, fc, sum, BytesToHex(respFrame), fields, isErr)
	return resp, nil
}

// OffsetFetch retrieves committed offsets for a consumer group (v1..v3; default v3).
func (c *Client) OffsetFetch(version int16, groupID, topic string, partitions []int32, allTopics bool) (OffsetFetchResponse, error) {
	if version < 1 || version > 3 {
		version = 3
	}
	var topics []OffsetFetchTopicReq
	if !allTopics && topic != "" {
		if len(partitions) == 0 {
			partitions = []int32{0}
		}
		topics = []OffsetFetchTopicReq{{Name: topic, PartitionIndexes: partitions}}
	}
	_, respFrame, peer, err := c.sendRequest(APIOffsetFetch, version, func(w *Writer) {
		EncodeOffsetFetchRequest(w, OffsetFetchRequest{
			GroupID:   groupID,
			Topics:    topics,
			AllTopics: allTopics && version >= 2,
		}, version)
	}, []core.FieldDetail{{Name: "OffsetFetch.Group", Raw: groupID, Value: fmt.Sprintf("all=%v topic=%s", allTopics, topic)}})
	if err != nil {
		return OffsetFetchResponse{}, err
	}
	rcorr, r, err := DecodeResponseHeader(respFrame[4:], false)
	if err != nil {
		return OffsetFetchResponse{}, err
	}
	resp, err := DecodeOffsetFetchResponse(r, version)
	if err != nil {
		return OffsetFetchResponse{}, err
	}
	if resp.ErrorCode != ErrNone {
		c.errCount.Add(1)
	}
	fc, sum, fields, isErr := DescribeResponseSummary(APIOffsetFetch, version, rcorr, resp.ErrorCode, respFrame, false,
		fmt.Sprintf("group=%s topics=%d err=%d", groupID, len(resp.Topics), resp.ErrorCode),
	)
	c.logFrame(core.DirRX, peer, fc, sum, BytesToHex(respFrame), fields, isErr)
	return resp, nil
}

// Heartbeat sends a Heartbeat v1 frame.
func (c *Client) Heartbeat(groupID string, generationID int32, memberID string) (HeartbeatResponse, error) {
	_, respFrame, peer, err := c.sendRequest(APIHeartbeat, 1, func(w *Writer) {
		EncodeHeartbeatRequest(w, HeartbeatRequest{GroupID: groupID, GenerationID: generationID, MemberID: memberID})
	}, []core.FieldDetail{{Name: "Heartbeat.Group", Raw: groupID, Value: memberID}})
	if err != nil {
		return HeartbeatResponse{}, err
	}
	rcorr, r, err := DecodeResponseHeader(respFrame[4:], false)
	if err != nil {
		return HeartbeatResponse{}, err
	}
	resp, err := DecodeHeartbeatResponse(r)
	if err != nil {
		return HeartbeatResponse{}, err
	}
	fc, sum, fields, isErr := DescribeResponseSummary(APIHeartbeat, 1, rcorr, resp.ErrorCode, respFrame, false,
		fmt.Sprintf("group=%s err=%d", groupID, resp.ErrorCode),
	)
	c.logFrame(core.DirRX, peer, fc, sum, BytesToHex(respFrame), fields, isErr)
	return resp, nil
}

// LeaveGroup sends a LeaveGroup v1 frame.
func (c *Client) LeaveGroup(groupID, memberID string) (LeaveGroupResponse, error) {
	_, respFrame, peer, err := c.sendRequest(APILeaveGroup, 1, func(w *Writer) {
		EncodeLeaveGroupRequest(w, LeaveGroupRequest{GroupID: groupID, MemberID: memberID})
	}, []core.FieldDetail{{Name: "LeaveGroup.Group", Raw: groupID, Value: memberID}})
	if err != nil {
		return LeaveGroupResponse{}, err
	}
	rcorr, r, err := DecodeResponseHeader(respFrame[4:], false)
	if err != nil {
		return LeaveGroupResponse{}, err
	}
	resp, err := DecodeLeaveGroupResponse(r)
	if err != nil {
		return LeaveGroupResponse{}, err
	}
	fc, sum, fields, isErr := DescribeResponseSummary(APILeaveGroup, 1, rcorr, resp.ErrorCode, respFrame, false,
		fmt.Sprintf("group=%s err=%d", groupID, resp.ErrorCode),
	)
	c.logFrame(core.DirRX, peer, fc, sum, BytesToHex(respFrame), fields, isErr)
	return resp, nil
}

// SendRawHex transmits an arbitrary hex-encoded Kafka frame (prepended with 4B length prefix if addPrefix=true).
func (c *Client) SendRawHex(hexStr string, addSizePrefix bool, waitReply bool) (string, error) {
	raw, err := ParseHexString(hexStr)
	if err != nil {
		return "", err
	}
	frame := raw
	if addSizePrefix {
		frame = WrapFrame(raw)
	}
	c.mu.RLock()
	tcp := c.tcp
	c.mu.RUnlock()
	if tcp == nil {
		return "", errors.New(core.Tr("未连接 Kafka Broker", "Not connected to Kafka broker"))
	}
	fc, sum, fields := DescribeRawRequestBestEffort(frame)
	if !waitReply {
		err = tcp.SendOnly(frame, c.reqTimeout(), func(peer string) {
			c.txCount.Add(1)
			c.logFrame(core.DirTX, peer, fc, sum, BytesToHex(frame), fields, false)
		})
		return "", err
	}
	respFrame, err := tcp.RoundTrip(frame, c.reqTimeout(), func(peer string) {
		c.txCount.Add(1)
		c.logFrame(core.DirTX, peer, fc, sum, BytesToHex(frame), fields, false)
	})
	if err != nil {
		c.errCount.Add(1)
		return "", err
	}
	_, _, _, peer := tcp.State()
	c.rxCount.Add(1)
	rfc, rsum, rfields := DescribeRawResponseBestEffort(respFrame, 0, 0)
	c.logFrame(core.DirRX, peer, rfc, rsum, BytesToHex(respFrame), rfields, false)
	return BytesToHex(respFrame), nil
}
