// Package all registers every protocol plugin supported by the simulator.
package all

import (
	"protosim/core"
	_ "protosim/protocols/amqp"
	_ "protosim/protocols/bacnetip"
	_ "protosim/protocols/can"
	_ "protosim/protocols/canopen"
	_ "protosim/protocols/cjt188"
	_ "protosim/protocols/coap"
	_ "protosim/protocols/dds"
	_ "protosim/protocols/devicenet"
	_ "protosim/protocols/dhcp"
	_ "protosim/protocols/dlmscosem"
	_ "protosim/protocols/dlt645"
	_ "protosim/protocols/dlt698"
	_ "protosim/protocols/dnp3"
	_ "protosim/protocols/enip"
	_ "protosim/protocols/ethercat"
	_ "protosim/protocols/fins"
	_ "protosim/protocols/ftp"
	_ "protosim/protocols/gbt26875"
	_ "protosim/protocols/gbt32960"
	_ "protosim/protocols/hartip"
	_ "protosim/protocols/hj212"
	_ "protosim/protocols/http"
	_ "protosim/protocols/iec101"
	_ "protosim/protocols/iec104"
	_ "protosim/protocols/ipsec"
	_ "protosim/protocols/jtt808"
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
	_ "protosim/protocols/profibus"
	_ "protosim/protocols/profinetio"
	_ "protosim/protocols/qgdw1376"
	_ "protosim/protocols/qgdw273"
	_ "protosim/protocols/s7"
	_ "protosim/protocols/secsgem"
	_ "protosim/protocols/sip"
	_ "protosim/protocols/sl651"
	_ "protosim/protocols/snmp"
	_ "protosim/protocols/sparkplugb"
	_ "protosim/protocols/szy206"
	_ "protosim/protocols/telnet"
	_ "protosim/protocols/trdp"
	_ "protosim/protocols/ykc"
)

func init() {
	core.SetOrder(
		"modbus-tcp", "modbus-rtu", "mms", "iec104", "iec101", "ftp", "dnp3", "telnet", "s7", "mqtt", "http", "opcua",
		"enip", "coap", "dds", "dhcp", "profibus-dp", "profinet-io", "ethercat", "can", "canopen", "devicenet", "snmp", "sip", "trdp", "oracle",
		"bacnet-ip", "knxnet-ip", "dlms-cosem", "hart-ip", "secs-gem", "sparkplug-b",
		"mtconnect", "hj212", "ocpp", "amqp", "fins", "mc",
		"jtt808", "gbt32960", "dlt645", "dlt698", "qgdw1376", "qgdw273", "sl651", "szy206", "cjt188", "ykc", "gbt26875", "ipsec",
	)
}
