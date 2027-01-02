package rdns

import "protosim/core"

const (
	ProtocolID           = "rdns"
	DefaultPort          = 53
	ServerConfigFileName = "rdns-server.json"
	MaxBatchScanCount    = 256
)

// FCrDNS verification status constants.
const (
	FCrDNSPass      = "PASS"
	FCrDNSMismatch  = "MISMATCH"
	FCrDNSNoPTR     = "NO_PTR"
	FCrDNSNoForward = "NO_FORWARD"
	FCrDNSError     = "ERROR"
)

// FCrDNSStatusText returns a bilingual label for an FCrDNS verdict.
func FCrDNSStatusText(status string) string {
	switch status {
	case FCrDNSPass:
		return core.Tr("PASS (正反向一致)", "PASS (Forward-confirmed)")
	case FCrDNSMismatch:
		return core.Tr("MISMATCH (IP 不匹配)", "MISMATCH (IP mismatch)")
	case FCrDNSNoPTR:
		return core.Tr("NO_PTR (无反向 PTR)", "NO_PTR (No PTR record)")
	case FCrDNSNoForward:
		return core.Tr("NO_FORWARD (无正向 A/AAAA)", "NO_FORWARD (No A/AAAA record)")
	case FCrDNSError:
		return core.Tr("ERROR (查询失败)", "ERROR (Lookup error)")
	default:
		return status
	}
}
