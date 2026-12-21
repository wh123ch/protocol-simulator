package ocpp

import (
	"encoding/json"
	"fmt"

	"protosim/core"
)

// DescribeFields decodes an OCPP-J JSON-RPC array frame into FieldDetail rows.
func DescribeFields(raw string) []core.FieldDetail {
	var arr []json.RawMessage
	if err := json.Unmarshal([]byte(raw), &arr); err != nil || len(arr) < 3 {
		return nil
	}
	var mtype int
	var uid string
	_ = json.Unmarshal(arr[0], &mtype)
	_ = json.Unmarshal(arr[1], &uid)
	typeName := map[int]string{2: "CALL", 3: "CALLRESULT", 4: "CALLERROR"}[mtype]
	fields := []core.FieldDetail{
		{Name: "OCPP.MessageTypeId", Raw: fmt.Sprintf("%d", mtype), Value: typeName},
		{Name: "OCPP.UniqueId", Raw: uid, Value: uid},
	}
	if mtype == 2 && len(arr) >= 4 {
		var action string
		_ = json.Unmarshal(arr[2], &action)
		fields = append(fields,
			core.FieldDetail{Name: "OCPP.Action", Raw: action, Value: action},
			core.FieldDetail{Name: "OCPP.Payload", Raw: string(arr[3]), Value: string(arr[3])},
		)
	} else {
		fields = append(fields, core.FieldDetail{Name: "OCPP.Payload", Raw: string(arr[2]), Value: string(arr[2])})
	}
	return fields
}
