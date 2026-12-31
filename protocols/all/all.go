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
	_ "protosim/protocols/http2"
	_ "protosim/protocols/iccp"
	_ "protosim/protocols/iec101"
	_ "protosim/protocols/iec104"
	_ "protosim/protocols/ipsec"
	_ "protosim/protocols/jtt808"
	_ "protosim/protocols/knxnetip"
	_ "protosim/protocols/ldap"
	_ "protosim/protocols/mc"
	_ "protosim/protocols/mms"
	_ "protosim/protocols/modbusascii"
	_ "protosim/protocols/modbusrtu"
	_ "protosim/protocols/modbustcp"
	_ "protosim/protocols/mqtt"
	_ "protosim/protocols/mtconnect"
	_ "protosim/protocols/nfs"
	_ "protosim/protocols/ntp"
	_ "protosim/protocols/ocpp"
	_ "protosim/protocols/opcua"
	_ "protosim/protocols/oracle"
	_ "protosim/protocols/profibus"
	_ "protosim/protocols/profinetio"
	_ "protosim/protocols/qgdw1376"
	_ "protosim/protocols/qgdw273"
	_ "protosim/protocols/quic"
	_ "protosim/protocols/radius"
	_ "protosim/protocols/rdp"
	_ "protosim/protocols/rtmp"
	_ "protosim/protocols/rtsp"
	_ "protosim/protocols/s7"
	_ "protosim/protocols/secsgem"
	_ "protosim/protocols/sip"
	_ "protosim/protocols/sl651"
	_ "protosim/protocols/snmp"
	_ "protosim/protocols/socks5"
	_ "protosim/protocols/sparkplugb"
	_ "protosim/protocols/szy206"
	_ "protosim/protocols/syslog"
	_ "protosim/protocols/telnet"
	_ "protosim/protocols/tftp"
	_ "protosim/protocols/trdp"
	_ "protosim/protocols/vnc"
	_ "protosim/protocols/xmpp"
	_ "protosim/protocols/ykc"
)

func init() {
	core.SetOrder(
		"modbus-tcp", "modbus-rtu", "modbus-ascii", "mms", "iec104", "iec101", "ftp", "tftp", "dnp3", "telnet", "s7", "mqtt", "http", "http2", "opcua",
		"enip", "coap", "dds", "dhcp", "profibus-dp", "profinet-io", "ethercat", "can", "canopen", "devicenet", "snmp", "sip", "trdp", "oracle",
		"bacnet-ip", "knxnet-ip", "dlms-cosem", "hart-ip", "secs-gem", "sparkplug-b",
		"mtconnect", "hj212", "ocpp", "amqp", "fins", "mc",
		"jtt808", "gbt32960", "dlt645", "dlt698", "qgdw1376", "qgdw273", "sl651", "szy206", "cjt188", "ykc", "gbt26875", "ipsec",
		"radius", "socks5", "ntp", "ldap", "xmpp", "nfs", "quic", "syslog", "vnc", "iccp", "rtmp", "rtsp", "rdp",
	)
}
