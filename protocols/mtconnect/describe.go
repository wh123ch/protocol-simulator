package mtconnect

import (
	"protosim/core"
)

// DescribeHTTPFields builds structured field details for MTConnect HTTP requests/responses.
func DescribeHTTPFields(endpoint, url, contentType, size string) []core.FieldDetail {
	return []core.FieldDetail{
		{Name: "MTConnect.Endpoint", Raw: endpoint, Value: endpoint},
		{Name: "HTTP.URI", Raw: url, Value: url},
		{Name: "HTTP.ContentType", Raw: contentType, Value: contentType},
		{Name: "HTTP.Length", Raw: size, Value: size + core.Tr(" 字节", " bytes")},
	}
}
