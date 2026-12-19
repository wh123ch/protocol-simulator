// Package all registers every protocol plugin supported by the simulator.
package all

import (
	"protosim/core"
	_ "protosim/protocols/dnp3"
	_ "protosim/protocols/ftp"
	_ "protosim/protocols/iec104"
	_ "protosim/protocols/mms"
	_ "protosim/protocols/modbustcp"
)

func init() {
	core.SetOrder("modbus-tcp", "mms", "iec104", "ftp", "dnp3")
}
