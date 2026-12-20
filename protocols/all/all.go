// Package all registers every protocol plugin supported by the simulator.
package all

import (
	"protosim/core"
	_ "protosim/protocols/coap"
	_ "protosim/protocols/dnp3"
	_ "protosim/protocols/enip"
	_ "protosim/protocols/ftp"
	_ "protosim/protocols/http"
	_ "protosim/protocols/iec104"
	_ "protosim/protocols/mms"
	_ "protosim/protocols/modbustcp"
	_ "protosim/protocols/mqtt"
	_ "protosim/protocols/opcua"
	_ "protosim/protocols/oracle"
	_ "protosim/protocols/profinetio"
	_ "protosim/protocols/s7"
	_ "protosim/protocols/sip"
	_ "protosim/protocols/snmp"
	_ "protosim/protocols/telnet"
	_ "protosim/protocols/trdp"
)

func init() {
	core.SetOrder("modbus-tcp", "mms", "iec104", "ftp", "dnp3", "telnet", "s7", "mqtt", "http", "opcua", "enip", "coap", "profinet-io", "snmp", "sip", "trdp", "oracle")
}
