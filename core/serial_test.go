package core

import (
	"reflect"
	"sort"
	"testing"
)

func TestSerialConfigNormalizeValidateAndFormat(t *testing.T) {
	cfg := NormalizeSerialConfig(SerialConfig{PortName: " COM3 ", BaudRate: 0, DataBits: 99, Parity: "even", StopBits: ""}, 9600, 8, "E", "1", 1000)
	if cfg.PortName != "COM3" || cfg.BaudRate != 9600 || cfg.DataBits != 8 || cfg.Parity != "E" || cfg.StopBits != "1" || cfg.TimeoutMs != 1000 {
		t.Fatalf("unexpected normalized config: %+v", cfg)
	}
	if got := FormatSerialSummary(cfg); got != "9600 8E1" {
		t.Fatalf("FormatSerialSummary = %q, want 9600 8E1", got)
	}
	if err := ValidateSerialConfig(SerialConfig{BaudRate: 9600, DataBits: 8, Parity: "E", StopBits: "1"}); err == nil {
		t.Fatal("expected error for empty portName")
	}
	if _, err := SerialMode(cfg); err != nil {
		t.Fatalf("SerialMode unexpected error: %v", err)
	}
}

func TestSerialPortNaturalSort(t *testing.T) {
	ports := []string{"COM10", "COM2", "COM1", "COM20", "COM3"}
	sort.Slice(ports, func(i, j int) bool { return serialPortLess(ports[i], ports[j]) })
	want := []string{"COM1", "COM2", "COM3", "COM10", "COM20"}
	if !reflect.DeepEqual(ports, want) {
		t.Fatalf("got %v, want %v", ports, want)
	}
}

func TestListSerialPortsDoesNotPanic(t *testing.T) {
	ports, err := ListSerialPorts()
	if err != nil {
		t.Fatalf("ListSerialPorts error: %v", err)
	}
	t.Logf("detected %d serial port(s): %+v", len(ports), ports)
}
