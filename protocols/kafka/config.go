package kafka

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"protosim/core"
)

const (
	ProtocolID           = "kafka"
	DefaultPort          = 9092
	ServerConfigFileName = "kafka-server.json"
	DefaultClusterID     = "protosim-kafka-cluster"
	DefaultBrokerID      = int32(1)
	DefaultMaxFrameBytes = 16 * 1024 * 1024 // 16 MiB
	DefaultMaxRecordsLog = 5000
)

// Core Apache Kafka API Keys.
const (
	APIProduce         int16 = 0
	APIFetch           int16 = 1
	APIListOffsets     int16 = 2
	APIMetadata        int16 = 3
	APIOffsetCommit    int16 = 8
	APIOffsetFetch     int16 = 9
	APIFindCoordinator int16 = 10
	APIHeartbeat       int16 = 12
	APILeaveGroup      int16 = 13
	APIApiVersions     int16 = 18
	APICreateTopics    int16 = 19
	APIDeleteTopics    int16 = 20
)

// Standard Apache Kafka error codes (from Kafka Errors.java / Wireshark packet-kafka.c).
const (
	ErrUnknownServer           int16 = -1
	ErrNone                    int16 = 0
	ErrOffsetOutOfRange        int16 = 1
	ErrCorruptMessage          int16 = 2
	ErrUnknownTopicOrPartition int16 = 3
	ErrInvalidMessageSize      int16 = 4
	ErrLeaderNotAvailable      int16 = 5
	ErrMessageTooLarge         int16 = 10
	ErrCoordinatorNotAvailable int16 = 15
	ErrInvalidTopic            int16 = 17
	ErrIllegalGeneration       int16 = 22
	ErrUnknownMemberID         int16 = 25
	ErrUnsupportedVersion      int16 = 35
	ErrTopicAlreadyExists      int16 = 36
	ErrInvalidPartitions       int16 = 37
	ErrInvalidRequest          int16 = 42
	ErrUnsupportedMsgFormat    int16 = 43
	ErrUnsupportedCompression  int16 = 76
)

// ListOffsets sentinel timestamps.
const (
	OffsetEarliest int64 = -2
	OffsetLatest   int64 = -1
)

// APIRange describes the minimum and maximum supported versions of a Kafka API.
type APIRange struct {
	APIKey     int16  `json:"apiKey"`
	Name       string `json:"name"`
	MinVersion int16  `json:"minVersion"`
	MaxVersion int16  `json:"maxVersion"`
	FlexibleAt int16  `json:"flexibleAt"` // -1 if none supported
}

// SupportedAPIs returns all APIs implemented by this broker in canonical order.
func SupportedAPIs() []APIRange {
	return []APIRange{
		{APIProduce, "Produce", 3, 5, -1},
		{APIFetch, "Fetch", 4, 7, -1},
		{APIListOffsets, "ListOffsets", 1, 2, -1},
		{APIMetadata, "Metadata", 1, 4, -1},
		{APIOffsetCommit, "OffsetCommit", 2, 2, -1},
		{APIOffsetFetch, "OffsetFetch", 1, 3, -1},
		{APIFindCoordinator, "FindCoordinator", 1, 1, -1},
		{APIHeartbeat, "Heartbeat", 1, 1, -1},
		{APILeaveGroup, "LeaveGroup", 1, 1, -1},
		{APIApiVersions, "ApiVersions", 0, 3, 3},
		{APICreateTopics, "CreateTopics", 1, 2, -1},
		{APIDeleteTopics, "DeleteTopics", 1, 1, -1},
	}
}

// LookupAPI returns metadata for an API key.
func LookupAPI(key int16) (APIRange, bool) {
	for _, r := range SupportedAPIs() {
		if r.APIKey == key {
			return r, true
		}
	}
	return APIRange{}, false
}

// APIName returns the canonical Kafka API name.
func APIName(key int16) string {
	if r, ok := LookupAPI(key); ok {
		return r.Name
	}
	switch key {
	case 4:
		return "LeaderAndIsr"
	case 5:
		return "StopReplica"
	case 6:
		return "UpdateMetadata"
	case 7:
		return "ControlledShutdown"
	case 11:
		return "JoinGroup"
	case 14:
		return "SyncGroup"
	case 15:
		return "DescribeGroups"
	case 16:
		return "ListGroups"
	case 17:
		return "SaslHandshake"
	case 22:
		return "InitProducerId"
	case 32:
		return "DescribeConfigs"
	case 36:
		return "SaslAuthenticate"
	case 60:
		return "DescribeCluster"
	default:
		return fmt.Sprintf("API(%d)", key)
	}
}

// IsRequestFlexible reports whether apiKey/apiVersion uses Request Header v2.
func IsRequestFlexible(apiKey, apiVersion int16) bool {
	if apiKey == APIApiVersions {
		return apiVersion >= 3
	}
	return false
}

// ErrorCodeName returns the canonical Kafka enum name for an error code.
func ErrorCodeName(code int16) string {
	switch code {
	case ErrUnknownServer:
		return "UNKNOWN_SERVER_ERROR"
	case ErrNone:
		return "NONE"
	case ErrOffsetOutOfRange:
		return "OFFSET_OUT_OF_RANGE"
	case ErrCorruptMessage:
		return "CORRUPT_MESSAGE"
	case ErrUnknownTopicOrPartition:
		return "UNKNOWN_TOPIC_OR_PARTITION"
	case ErrInvalidMessageSize:
		return "INVALID_MESSAGE_SIZE"
	case ErrLeaderNotAvailable:
		return "LEADER_NOT_AVAILABLE"
	case ErrMessageTooLarge:
		return "MESSAGE_TOO_LARGE"
	case ErrCoordinatorNotAvailable:
		return "COORDINATOR_NOT_AVAILABLE"
	case ErrInvalidTopic:
		return "INVALID_TOPIC_EXCEPTION"
	case ErrIllegalGeneration:
		return "ILLEGAL_GENERATION"
	case ErrUnknownMemberID:
		return "UNKNOWN_MEMBER_ID"
	case ErrUnsupportedVersion:
		return "UNSUPPORTED_VERSION"
	case ErrTopicAlreadyExists:
		return "TOPIC_ALREADY_EXISTS"
	case ErrInvalidPartitions:
		return "INVALID_PARTITIONS"
	case ErrInvalidRequest:
		return "INVALID_REQUEST"
	case ErrUnsupportedMsgFormat:
		return "UNSUPPORTED_FOR_MESSAGE_FORMAT"
	case ErrUnsupportedCompression:
		return "UNSUPPORTED_COMPRESSION_TYPE"
	default:
		return fmt.Sprintf("ERR_%d", code)
	}
}

// ErrorCodeDesc returns a bilingual human-readable explanation for an error code.
func ErrorCodeDesc(code int16) string {
	switch code {
	case ErrNone:
		return core.Tr("无错误 (NONE)", "No error (NONE)")
	case ErrOffsetOutOfRange:
		return core.Tr("偏移量越界 (OFFSET_OUT_OF_RANGE)", "Offset out of range (OFFSET_OUT_OF_RANGE)")
	case ErrCorruptMessage:
		return core.Tr("消息损坏/CRC-32C 校验失败 (CORRUPT_MESSAGE)", "Corrupt message / bad CRC-32C (CORRUPT_MESSAGE)")
	case ErrUnknownTopicOrPartition:
		return core.Tr("未知主题或分区 (UNKNOWN_TOPIC_OR_PARTITION)", "Unknown topic or partition (UNKNOWN_TOPIC_OR_PARTITION)")
	case ErrInvalidMessageSize:
		return core.Tr("消息长度非法 (INVALID_MESSAGE_SIZE)", "Invalid message size (INVALID_MESSAGE_SIZE)")
	case ErrMessageTooLarge:
		return core.Tr("消息超过大小限制 (MESSAGE_TOO_LARGE)", "Message too large (MESSAGE_TOO_LARGE)")
	case ErrInvalidTopic:
		return core.Tr("主题名非法 (INVALID_TOPIC_EXCEPTION)", "Invalid topic name (INVALID_TOPIC_EXCEPTION)")
	case ErrUnsupportedVersion:
		return core.Tr("不支持的 API 版本 (UNSUPPORTED_VERSION)", "Unsupported API version (UNSUPPORTED_VERSION)")
	case ErrTopicAlreadyExists:
		return core.Tr("主题已存在 (TOPIC_ALREADY_EXISTS)", "Topic already exists (TOPIC_ALREADY_EXISTS)")
	case ErrInvalidPartitions:
		return core.Tr("分区数非法 (INVALID_PARTITIONS)", "Invalid partition count (INVALID_PARTITIONS)")
	case ErrInvalidRequest:
		return core.Tr("非法请求 (INVALID_REQUEST)", "Invalid request (INVALID_REQUEST)")
	case ErrUnsupportedMsgFormat:
		return core.Tr("不支持的消息格式 (仅支持 magic=2)", "Unsupported message format (magic=2 only)")
	case ErrUnsupportedCompression:
		return core.Tr("不支持的压缩类型 (仅支持无压缩 codec=0)", "Unsupported compression type (codec=0 only)")
	default:
		return fmt.Sprintf("%s (%d)", ErrorCodeName(code), code)
	}
}

// KafkaError represents a structured Kafka protocol error code.
type KafkaError struct {
	Code    int16
	Message string
}

func (e *KafkaError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("kafka error %d (%s): %s", e.Code, ErrorCodeName(e.Code), e.Message)
	}
	return fmt.Sprintf("kafka error %d (%s): %s", e.Code, ErrorCodeName(e.Code), ErrorCodeDesc(e.Code))
}

// ServerConfig holds persisted broker settings.
type ServerConfig struct {
	Host                 string                `json:"host"`
	Port                 int                   `json:"port"`
	Transport            string                `json:"transport"`
	AdvertisedHost       string                `json:"advertisedHost"`
	AdvertisedPort       int                   `json:"advertisedPort"`
	BrokerID             int32                 `json:"brokerId"`
	ClusterID            string                `json:"clusterId"`
	Rack                 string                `json:"rack"`
	AutoCreateTopics     bool                  `json:"autoCreateTopics"`
	DefaultPartitions    int32                 `json:"defaultPartitions"`
	MaxFrameBytes        int                   `json:"maxFrameBytes"`
	MaxRecordsPerPart    int                   `json:"maxRecordsPerPartition"`
	IdleTimeoutSec       int                   `json:"idleTimeoutSec"`
	SeedDemoData         bool                  `json:"seedDemoData"`
	Governance           core.GovernanceConfig `json:"governance"`
}

// ServerFileConfig wraps ServerConfig inside kafka-server.json.
type ServerFileConfig struct {
	Version int          `json:"version"`
	Server  ServerConfig `json:"server"`
}

// DefaultServerConfig returns default Kafka broker configuration.
func DefaultServerConfig() ServerConfig {
	return ServerConfig{
		Host:              "0.0.0.0",
		Port:              DefaultPort,
		Transport:         "tcp",
		AdvertisedHost:    "",
		AdvertisedPort:    0,
		BrokerID:          DefaultBrokerID,
		ClusterID:         DefaultClusterID,
		Rack:              "rack-a",
		AutoCreateTopics:  false,
		DefaultPartitions: 1,
		MaxFrameBytes:     DefaultMaxFrameBytes,
		MaxRecordsPerPart: DefaultMaxRecordsLog,
		IdleTimeoutSec:    600,
		SeedDemoData:      true,
		Governance:        core.DefaultGovernanceConfig(),
	}
}

func (c *ServerConfig) normalize() {
	c.Host = strings.TrimSpace(c.Host)
	if c.Host == "" {
		c.Host = "0.0.0.0"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	c.Transport = "tcp"
	c.AdvertisedHost = strings.TrimSpace(c.AdvertisedHost)
	if c.AdvertisedPort < 0 || c.AdvertisedPort > 65535 {
		c.AdvertisedPort = 0
	}
	if c.BrokerID <= 0 {
		c.BrokerID = DefaultBrokerID
	}
	c.ClusterID = strings.TrimSpace(c.ClusterID)
	if c.ClusterID == "" {
		c.ClusterID = DefaultClusterID
	}
	if c.DefaultPartitions <= 0 {
		c.DefaultPartitions = 1
	} else if c.DefaultPartitions > 64 {
		c.DefaultPartitions = 64
	}
	if c.MaxFrameBytes < 4096 {
		c.MaxFrameBytes = DefaultMaxFrameBytes
	} else if c.MaxFrameBytes > 64*1024*1024 {
		c.MaxFrameBytes = 64 * 1024 * 1024
	}
	if c.MaxRecordsPerPart < 50 {
		c.MaxRecordsPerPart = DefaultMaxRecordsLog
	} else if c.MaxRecordsPerPart > 100000 {
		c.MaxRecordsPerPart = 100000
	}
	if c.IdleTimeoutSec < 10 {
		c.IdleTimeoutSec = 600
	} else if c.IdleTimeoutSec > 7200 {
		c.IdleTimeoutSec = 7200
	}
	c.Governance = core.NormalizeGovernanceConfig(c.Governance)
}

func (c ServerConfig) effectiveAdvertised(listenHost string, listenPort int) (string, int32) {
	h := c.AdvertisedHost
	if h == "" {
		h = listenHost
		if h == "" || h == "0.0.0.0" || h == "::" {
			h = "127.0.0.1"
		}
	}
	p := c.AdvertisedPort
	if p <= 0 {
		p = listenPort
	}
	return h, int32(p)
}

func defaultServerFileConfig() ServerFileConfig {
	return ServerFileConfig{Version: 1, Server: DefaultServerConfig()}
}

func marshalServerFileConfig(fc ServerFileConfig) ([]byte, error) {
	fc.Version = 1
	fc.Server.normalize()
	return json.MarshalIndent(fc, "", "  ")
}

func saveServerFileConfig(path string, fc ServerFileConfig) error {
	if path == "" {
		return errors.New(core.Tr("配置文件路径为空", "Config file path is empty"))
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := marshalServerFileConfig(fc)
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

func loadServerFileConfig(path string) (ServerFileConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ServerFileConfig{}, err
	}
	fc := defaultServerFileConfig()
	if err := json.Unmarshal(raw, &fc); err != nil {
		return ServerFileConfig{}, fmt.Errorf(core.Tr("解析 Kafka 配置文件失败: %w", "Failed to parse Kafka config file: %w"), err)
	}
	fc.Server.normalize()
	return fc, nil
}

// ClientConfig holds Kafka client simulator connection parameters.
type ClientConfig struct {
	Host                string `json:"host"`
	Port                int    `json:"port"`
	Transport           string `json:"transport"`
	ClientID            string `json:"clientId"`
	AutoReconnect       bool   `json:"autoReconnect"`
	ReconnectIntervalMs int    `json:"reconnectIntervalMs"`
	ConnectTimeoutMs    int    `json:"connectTimeoutMs"`
	RequestTimeoutMs    int    `json:"requestTimeoutMs"`
	MaxFrameBytes       int    `json:"maxFrameBytes"`
	AutoApiVersions     bool   `json:"autoApiVersions"`
}

// DefaultClientConfig returns default Kafka client parameters.
func DefaultClientConfig() ClientConfig {
	return ClientConfig{
		Host:                "127.0.0.1",
		Port:                DefaultPort,
		Transport:           "tcp",
		ClientID:            "protosim-kafka",
		AutoReconnect:       true,
		ReconnectIntervalMs: core.DefaultReconnectIntervalMs,
		ConnectTimeoutMs:    5000,
		RequestTimeoutMs:    5000,
		MaxFrameBytes:       DefaultMaxFrameBytes,
		AutoApiVersions:     false,
	}
}

func (c *ClientConfig) normalize() {
	c.Host = strings.TrimSpace(c.Host)
	if c.Host == "" {
		c.Host = "127.0.0.1"
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	c.Transport = "tcp"
	if strings.TrimSpace(c.ClientID) == "" {
		c.ClientID = "protosim-kafka"
	}
	c.ReconnectIntervalMs = core.NormalizeReconnectIntervalMs(c.ReconnectIntervalMs)
	if c.ConnectTimeoutMs < 500 {
		c.ConnectTimeoutMs = 5000
	} else if c.ConnectTimeoutMs > 60000 {
		c.ConnectTimeoutMs = 60000
	}
	if c.RequestTimeoutMs < 500 {
		c.RequestTimeoutMs = 5000
	} else if c.RequestTimeoutMs > 60000 {
		c.RequestTimeoutMs = 60000
	}
	if c.MaxFrameBytes < 4096 {
		c.MaxFrameBytes = DefaultMaxFrameBytes
	}
}
