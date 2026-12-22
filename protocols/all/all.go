// Package all registers every protocol plugin supported by the simulator.
package all

import (
	"protosim/core"
	_ "protosim/protocols/amqp"
	_ "protosim/protocols/bacnetip"
	_ "protosim/protocols/coap"
	_ "protosim/protocols/dlmscosem"
	_ "protosim/protocols/dnp3"
	_ "protosim/protocols/enip"
	_ "protosim/protocols/fins"
	_ "protosim/protocols/ftp"
	_ "protosim/protocols/hartip"
	_ "protosim/protocols/hj212"
	_ "protosim/protocols/http"
	_ "protosim/protocols/iec104"
	_ "protosim/protocols/knxnetip"
	_ "protosim/protocols/mc"
	_ "protosim/protocols/mms"
	_ "protosim/protocols/modbusrtu"
	_ "protosim/protocols/modbustcp"
	_ "protosim/protocols/mqtt"
	_ "protosim/protocols/mtconnect"
	_ "protosim/protocols/ocpp"
	_ "protosim/protocols/opcua"
	_ "protosim/protocols/oracle"
	_ "protosim/protocols/profinetio"
	_ "protosim/protocols/s7"
	_ "protosim/protocols/secsgem"
	_ "protosim/protocols/sip"
	_ "protosim/protocols/snmp"
	_ "protosim/protocols/sparkplugb"
	_ "protosim/protocols/telnet"
	_ "protosim/protocols/trdp"
)

func init() {
	core.SetOrder(
		"modbus-tcp", "modbus-rtu", "mms", "iec104", "ftp", "dnp3", "telnet", "s7", "mqtt", "http", "opcua",
		"enip", "coap", "profinet-io", "snmp", "sip", "trdp", "oracle",
		"bacnet-ip", "knxnet-ip", "dlms-cosem", "hart-ip", "secs-gem", "sparkplug-b",
		"mtconnect", "hj212", "ocpp", "amqp", "fins", "mc",
	)
}
