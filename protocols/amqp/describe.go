package amqp

import (
	"fmt"
	"strings"

	"protosim/core"
)

// DescribeFields builds structured field details for AMQP 0-9-1 log entries.
func DescribeFields(fc, exchange, routing, body string) []core.FieldDetail {
	return []core.FieldDetail{
		{Name: "AMQP.Method", Raw: fc, Value: fc},
		{Name: "AMQP.Exchange", Raw: exchange, Value: exchange},
		{Name: "AMQP.RoutingKey", Raw: routing, Value: routing},
		{Name: "AMQP.Body", Raw: fmt.Sprintf("%d B", len(body)), Value: body},
	}
}

// matchTopic implements AMQP 0-9-1 topic wildcard matching (* single word, # zero or more words).
func matchTopic(pattern, key string) bool {
	if pattern == key || pattern == "#" {
		return true
	}
	pp := strings.Split(pattern, ".")
	kp := strings.Split(key, ".")
	var match func(pi, ki int) bool
	match = func(pi, ki int) bool {
		if pi == len(pp) && ki == len(kp) {
			return true
		}
		if pi == len(pp) {
			return false
		}
		if pp[pi] == "#" {
			if match(pi+1, ki) {
				return true
			}
			return ki < len(kp) && match(pi, ki+1)
		}
		if ki == len(kp) {
			return false
		}
		if pp[pi] == "*" || pp[pi] == kp[ki] {
			return match(pi+1, ki+1)
		}
		return false
	}
	return match(0, 0)
}
