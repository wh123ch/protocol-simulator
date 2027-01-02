package kafka

import (
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"

	"protosim/core"
)

func baseFrameSizeFields(frame []byte) []core.FieldDetail {
	size := 0
	raw := ""
	if len(frame) >= 4 {
		size = int(binary.BigEndian.Uint32(frame[0:4]))
		raw = BytesToHex(frame[0:4])
	} else {
		raw = BytesToHex(frame)
	}
	return []core.FieldDetail{
		{
			Name:  "Kafka.MessageSize",
			Raw:   raw,
			Value: fmt.Sprintf(core.Tr("帧载荷长度 %d B（不含 4B 帧头）", "Payload size %d B (excl. 4B prefix)"), size),
		},
	}
}

// DescribeRequestHeaderFields returns guaranteed non-empty structured fields for a Kafka request.
func DescribeRequestHeaderFields(frame []byte, hdr RequestHeader, extra ...core.FieldDetail) []core.FieldDetail {
	hdrVer := "v1"
	if hdr.Flexible {
		hdrVer = "v2 (flexible)"
	}
	fields := baseFrameSizeFields(frame)
	fields = append(fields,
		core.FieldDetail{Name: "Kafka.HeaderVersion", Raw: hdrVer, Value: core.Tr("请求头版本", "Request header version")},
		core.FieldDetail{Name: "Kafka.ApiKey", Raw: strconv.Itoa(int(hdr.APIKey)), Value: APIName(hdr.APIKey)},
		core.FieldDetail{Name: "Kafka.ApiVersion", Raw: strconv.Itoa(int(hdr.APIVersion)), Value: fmt.Sprintf("v%d", hdr.APIVersion)},
		core.FieldDetail{Name: "Kafka.CorrelationID", Raw: strconv.Itoa(int(hdr.CorrelationID)), Value: core.Tr("请求关联 ID", "Correlation ID")},
		core.FieldDetail{Name: "Kafka.ClientID", Raw: derefStr(hdr.ClientID), Value: core.Tr("客户端标识（2B NULLABLE_STRING）", "Client identifier (2B NULLABLE_STRING)")},
	)
	if hdr.Flexible {
		fields = append(fields, core.FieldDetail{
			Name:  "Kafka.HeaderTags",
			Raw:   strconv.Itoa(hdr.TagCount),
			Value: core.Tr("KIP-482 可选标签数", "KIP-482 tagged field count"),
		})
	}
	return append(fields, extra...)
}

// DescribeResponseHeaderFields returns guaranteed non-empty structured fields for a Kafka response.
func DescribeResponseHeaderFields(frame []byte, apiKey, apiVersion int16, corrID int32, respHdrFlexible bool, extra ...core.FieldDetail) []core.FieldDetail {
	hdrVer := "v0"
	if respHdrFlexible {
		hdrVer = "v1 (flexible)"
	}
	fields := baseFrameSizeFields(frame)
	fields = append(fields,
		core.FieldDetail{Name: "Kafka.HeaderVersion", Raw: hdrVer, Value: core.Tr("响应头版本（ApiVersions 恒为 v0）", "Response header version (ApiVersions is always v0)")},
		core.FieldDetail{Name: "Kafka.ApiKey", Raw: strconv.Itoa(int(apiKey)), Value: APIName(apiKey)},
		core.FieldDetail{Name: "Kafka.ApiVersion", Raw: strconv.Itoa(int(apiVersion)), Value: fmt.Sprintf("v%d", apiVersion)},
		core.FieldDetail{Name: "Kafka.CorrelationID", Raw: strconv.Itoa(int(corrID)), Value: core.Tr("回显关联 ID", "Echoed correlation ID")},
	)
	return append(fields, extra...)
}

// DescribeRequestSummary produces a concise bilingual summary + FC tag + Fields for a decoded request.
func DescribeRequestSummary(hdr RequestHeader, frame []byte, extra ...core.FieldDetail) (fc, summary string, fields []core.FieldDetail) {
	name := APIName(hdr.APIKey)
	fc = strings.ToUpper(name)
	summary = fmt.Sprintf(core.Tr("C: %s v%d corr=%d client=%s", "C: %s v%d corr=%d client=%s"), name, hdr.APIVersion, hdr.CorrelationID, derefStr(hdr.ClientID))
	fields = DescribeRequestHeaderFields(frame, hdr, extra...)
	return fc, summary, fields
}

// DescribeResponseSummary produces a concise bilingual summary + FC tag + Fields for a response.
func DescribeResponseSummary(apiKey, apiVersion int16, corrID int32, errCode int16, frame []byte, respHdrFlexible bool, detail string, extra ...core.FieldDetail) (fc, summary string, fields []core.FieldDetail, isErr bool) {
	name := APIName(apiKey)
	fc = strings.ToUpper(name)
	isErr = errCode != ErrNone
	if detail != "" {
		summary = fmt.Sprintf("S: %s v%d corr=%d %s", name, apiVersion, corrID, detail)
	} else {
		summary = fmt.Sprintf("S: %s v%d corr=%d err=%d (%s)", name, apiVersion, corrID, errCode, ErrorCodeName(errCode))
	}
	allExtra := make([]core.FieldDetail, 0, len(extra)+1)
	allExtra = append(allExtra, core.FieldDetail{
		Name:  "Kafka.ErrorCode",
		Raw:   strconv.Itoa(int(errCode)),
		Value: ErrorCodeDesc(errCode),
	})
	allExtra = append(allExtra, extra...)
	fields = DescribeResponseHeaderFields(frame, apiKey, apiVersion, corrID, respHdrFlexible, allExtra...)
	return fc, summary, fields, isErr
}

// DescribeRawRequestBestEffort inspects an arbitrary raw Kafka request frame (e.g. Raw HEX tool).
func DescribeRawRequestBestEffort(frame []byte) (fc, summary string, fields []core.FieldDetail) {
	if len(frame) < 4 {
		return "RAW", core.Tr("C: 原始过短帧", "C: short raw frame"), []core.FieldDetail{
			{Name: "Kafka.RawLen", Raw: strconv.Itoa(len(frame)), Value: core.Tr("不足 4B 帧头", "Shorter than 4B length prefix")},
		}
	}
	hdr, _, err := DecodeRequestHeader(frame[4:])
	if err != nil {
		f := baseFrameSizeFields(frame)
		f = append(f, core.FieldDetail{Name: "Kafka.RawError", Raw: "PARSE_ERR", Value: err.Error()})
		return "RAW", fmt.Sprintf(core.Tr("C: 原始帧 (%d B)", "C: raw frame (%d B)"), len(frame)), f
	}
	return DescribeRequestSummary(hdr, frame)
}

// DescribeRawResponseBestEffort inspects an arbitrary raw Kafka response frame.
func DescribeRawResponseBestEffort(frame []byte, apiKey, apiVersion int16) (fc, summary string, fields []core.FieldDetail) {
	if len(frame) < 8 {
		return "RAW_RESP", core.Tr("S: 原始过短应答帧", "S: short raw response"), []core.FieldDetail{
			{Name: "Kafka.RawLen", Raw: strconv.Itoa(len(frame)), Value: core.Tr("不足 8B（size + corrID）", "Shorter than 8B (size + corrID)")},
		}
	}
	corrID := int32(binary.BigEndian.Uint32(frame[4:8]))
	fields = DescribeResponseHeaderFields(frame, apiKey, apiVersion, corrID, false,
		core.FieldDetail{Name: "Kafka.PayloadLen", Raw: strconv.Itoa(len(frame) - 8), Value: core.Tr("响应体字节数", "Response body bytes")},
	)
	return "RAW_RESP", fmt.Sprintf(core.Tr("S: 原始应答 corr=%d (%d B)", "S: raw response corr=%d (%d B)"), corrID, len(frame)), fields
}

// DescribeMalformedFrame formats malformed incoming TCP frames with non-empty Fields.
func DescribeMalformedFrame(raw []byte, parseErr error) (fc, summary string, fields []core.FieldDetail) {
	msg := ""
	if parseErr != nil {
		msg = parseErr.Error()
	}
	fields = []core.FieldDetail{
		{Name: "Kafka.Error", Raw: "MALFORMED", Value: msg},
		{Name: "Kafka.RawLen", Raw: strconv.Itoa(len(raw)), Value: fmt.Sprintf(core.Tr("捕获 %d 字节", "Captured %d byte(s)"), len(raw))},
	}
	return "MALFORMED", fmt.Sprintf(core.Tr("C: 非法 Kafka 帧 (%s)", "C: malformed Kafka frame (%s)"), msg), fields
}

// DescribeRawFault logs fault-injected corrupted or truncated frames with non-empty Fields.
func DescribeRawFault(action string, apiKey int16, corrID int32, raw []byte) (fc, summary string, fields []core.FieldDetail) {
	return "FAULT",
		fmt.Sprintf(core.Tr("S: 异常注入 (%s) %s corr=%d", "S: fault injected (%s) %s corr=%d"), action, APIName(apiKey), corrID),
		[]core.FieldDetail{
			{Name: "Kafka.FaultAction", Raw: action, Value: fmt.Sprintf(core.Tr("发送变异/截断帧 %d B", "Sent mutated/truncated frame (%d B)"), len(raw))},
			{Name: "Kafka.ApiKey", Raw: strconv.Itoa(int(apiKey)), Value: APIName(apiKey)},
			{Name: "Kafka.CorrelationID", Raw: strconv.Itoa(int(corrID)), Value: core.Tr("关联 ID", "Correlation ID")},
		}
}

func batchFields(prefix string, b RecordBatch) []core.FieldDetail {
	crcOK := b.CRC == b.ComputedCRC
	return []core.FieldDetail{
		{Name: prefix + ".Magic", Raw: strconv.Itoa(int(b.Magic)), Value: "RecordBatch v2"},
		{Name: prefix + ".BaseOffset", Raw: strconv.FormatInt(b.BaseOffset, 10), Value: core.Tr("批次起始偏移", "Batch base offset")},
		{Name: prefix + ".RecordsCount", Raw: strconv.Itoa(len(b.Records)), Value: fmt.Sprintf(core.Tr("%d 条记录", "%d record(s)"), len(b.Records))},
		{Name: prefix + ".CRC32C", Raw: fmt.Sprintf("0x%08X", b.CRC), Value: fmt.Sprintf(core.Tr("Castagnoli 校验=%v (计算值 0x%08X)", "Castagnoli valid=%v (calc 0x%08X)"), crcOK, b.ComputedCRC)},
	}
}
