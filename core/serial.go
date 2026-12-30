package core

import (
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"go.bug.st/serial"
)

// SerialConfig defines standard RS-232/RS-485 serial port parameters shared by
// every serial protocol simulator (Modbus-RTU, DL/T 645, CJ/T 188, etc.).
type SerialConfig struct {
	PortName   string `json:"portName"`
	BaudRate   int    `json:"baudRate"`
	DataBits   int    `json:"dataBits"`
	Parity     string `json:"parity"`     // "N" (无), "E" (偶), "O" (奇)
	StopBits   string `json:"stopBits"`   // "1", "1.5", "2"
	TimeoutMs  int    `json:"timeoutMs"`  // response/read timeout
	FrameGapMs int    `json:"frameGapMs"` // 0 = auto per protocol spec (e.g. t3.5)
}

// SerialPortInfo represents an OS-enumerated serial port entry.
type SerialPortInfo struct {
	Name string `json:"name"`
}

// DefaultSerialConfig returns a standard default config for a protocol.
func DefaultSerialConfig(baud int, dataBits int, parity, stopBits string, timeoutMs int) SerialConfig {
	return NormalizeSerialConfig(SerialConfig{
		BaudRate:  baud,
		DataBits:  dataBits,
		Parity:    parity,
		StopBits:  stopBits,
		TimeoutMs: timeoutMs,
	}, baud, dataBits, parity, stopBits, timeoutMs)
}

// NormalizeSerialConfig trims and fills sensible defaults without altering PortName.
func NormalizeSerialConfig(cfg SerialConfig, defBaud, defDataBits int, defParity, defStopBits string, defTimeoutMs int) SerialConfig {
	cfg.PortName = strings.TrimSpace(cfg.PortName)
	if cfg.BaudRate <= 0 {
		cfg.BaudRate = defBaud
	}
	if cfg.BaudRate <= 0 {
		cfg.BaudRate = 9600
	}
	if cfg.DataBits < 5 || cfg.DataBits > 8 {
		cfg.DataBits = defDataBits
	}
	if cfg.DataBits < 5 || cfg.DataBits > 8 {
		cfg.DataBits = 8
	}
	cfg.Parity = normalizeParity(cfg.Parity)
	if cfg.Parity == "" {
		cfg.Parity = normalizeParity(defParity)
	}
	if cfg.Parity == "" {
		cfg.Parity = "N"
	}
	cfg.StopBits = normalizeStopBits(cfg.StopBits)
	if cfg.StopBits == "" {
		cfg.StopBits = normalizeStopBits(defStopBits)
	}
	if cfg.StopBits == "" {
		cfg.StopBits = "1"
	}
	if cfg.TimeoutMs < 50 {
		if defTimeoutMs >= 50 {
			cfg.TimeoutMs = defTimeoutMs
		} else {
			cfg.TimeoutMs = 1000
		}
	} else if cfg.TimeoutMs > 60000 {
		cfg.TimeoutMs = 60000
	}
	if cfg.FrameGapMs < 0 {
		cfg.FrameGapMs = 0
	} else if cfg.FrameGapMs > 5000 {
		cfg.FrameGapMs = 5000
	}
	return cfg
}

func normalizeParity(p string) string {
	switch strings.ToUpper(strings.TrimSpace(p)) {
	case "N", "NONE":
		return "N"
	case "E", "EVEN":
		return "E"
	case "O", "ODD":
		return "O"
	default:
		return ""
	}
}

func normalizeStopBits(s string) string {
	switch strings.TrimSpace(s) {
	case "1":
		return "1"
	case "1.5":
		return "1.5"
	case "2":
		return "2"
	default:
		return ""
	}
}

// ValidateSerialConfig checks required fields before opening a real OS serial port.
func ValidateSerialConfig(cfg SerialConfig) error {
	if strings.TrimSpace(cfg.PortName) == "" {
		return errors.New(Tr("请先选择或填写串口号（如 COM3）", "Please select or enter a serial port name (e.g. COM3)"))
	}
	if cfg.BaudRate <= 0 {
		return fmt.Errorf(Tr("无效波特率: %d", "Invalid baud rate: %d"), cfg.BaudRate)
	}
	if cfg.DataBits < 5 || cfg.DataBits > 8 {
		return fmt.Errorf(Tr("无效数据位: %d (支持 5/6/7/8)", "Invalid data bits: %d (supported: 5/6/7/8)"), cfg.DataBits)
	}
	if normalizeParity(cfg.Parity) == "" {
		return fmt.Errorf(Tr("无效校验位: %q (支持 N/E/O)", "Invalid parity: %q (supported: N/E/O)"), cfg.Parity)
	}
	if normalizeStopBits(cfg.StopBits) == "" {
		return fmt.Errorf(Tr("无效停止位: %q (支持 1/1.5/2)", "Invalid stop bits: %q (supported: 1/1.5/2)"), cfg.StopBits)
	}
	return nil
}

// FormatSerialSummary renders compact serial line notation such as "9600 8E1".
func FormatSerialSummary(cfg SerialConfig) string {
	p := normalizeParity(cfg.Parity)
	if p == "" {
		p = "N"
	}
	sb := normalizeStopBits(cfg.StopBits)
	if sb == "" {
		sb = "1"
	}
	return fmt.Sprintf("%d %d%s%s", cfg.BaudRate, cfg.DataBits, p, sb)
}

// SerialMode converts SerialConfig to go.bug.st/serial.Mode.
func SerialMode(cfg SerialConfig) (*serial.Mode, error) {
	if err := ValidateSerialConfig(cfg); err != nil {
		return nil, err
	}
	var parity serial.Parity
	switch normalizeParity(cfg.Parity) {
	case "E":
		parity = serial.EvenParity
	case "O":
		parity = serial.OddParity
	default:
		parity = serial.NoParity
	}
	var stop serial.StopBits
	switch normalizeStopBits(cfg.StopBits) {
	case "1.5":
		stop = serial.OnePointFiveStopBits
	case "2":
		stop = serial.TwoStopBits
	default:
		stop = serial.OneStopBit
	}
	return &serial.Mode{
		BaudRate: cfg.BaudRate,
		DataBits: cfg.DataBits,
		Parity:   parity,
		StopBits: stop,
	}, nil
}

// ListSerialPorts queries the OS for available serial port names, sorted naturally
// (e.g. COM2 before COM10). Returns an empty slice when no ports are attached.
func ListSerialPorts() ([]SerialPortInfo, error) {
	names, err := serial.GetPortsList()
	if err != nil {
		return []SerialPortInfo{}, fmt.Errorf(Tr("枚举系统串口失败: %w", "Failed to enumerate serial ports: %w"), err)
	}
	sort.Slice(names, func(i, j int) bool {
		return serialPortLess(names[i], names[j])
	})
	out := make([]SerialPortInfo, 0, len(names))
	for _, n := range names {
		if n = strings.TrimSpace(n); n != "" {
			out = append(out, SerialPortInfo{Name: n})
		}
	}
	return out, nil
}

func serialPortLess(a, b string) bool {
	ua, ub := strings.ToUpper(a), strings.ToUpper(b)
	if strings.HasPrefix(ua, "COM") && strings.HasPrefix(ub, "COM") {
		na, ea := strconv.Atoi(ua[3:])
		nb, eb := strconv.Atoi(ub[3:])
		if ea == nil && eb == nil {
			return na < nb
		}
	}
	return ua < ub
}

// SerialPortReadTimeout is used by OpenSerial so background read loops wake up
// promptly on Stop() without blocking forever inside OS serial reads.
const SerialPortReadTimeout = 50 * time.Millisecond

// OpenSerial opens a real OS serial port with a short non-sticky read timeout
// suitable for frame-gap parsing and prompt shutdown on Windows.
func OpenSerial(cfg SerialConfig) (io.ReadWriteCloser, error) {
	mode, err := SerialMode(cfg)
	if err != nil {
		return nil, err
	}
	port, err := serial.Open(cfg.PortName, mode)
	if err != nil {
		return nil, fmt.Errorf(Tr("打开串口 %s (%s) 失败: %w", "Failed to open serial port %s (%s): %w"), cfg.PortName, FormatSerialSummary(cfg), err)
	}
	if err := port.SetReadTimeout(SerialPortReadTimeout); err != nil {
		_ = port.Close()
		return nil, fmt.Errorf(Tr("设置串口 %s 读取超时失败: %w", "Failed to set read timeout on serial port %s: %w"), cfg.PortName, err)
	}
	return port, nil
}
