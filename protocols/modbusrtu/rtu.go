package modbusrtu

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"

	"protosim/core"
)

// Serial Line V1.02 framing limits & serial-only function codes.
const (
	MaxRTUFrameLen = 256 // 1B slave + 253B PDU + 2B CRC16
	MinRTUFrameLen = 4   // 1B slave + 1B FC + 2B CRC16

	FCReadExceptionStatus byte = 0x07
	FCDiagnostics         byte = 0x08
	FCGetCommEventCounter byte = 0x0B
	FCReportServerID      byte = 0x11

	DiagReturnQueryData      uint16 = 0x0000
	DiagClearCounters        uint16 = 0x000A
	DiagBusMessageCount      uint16 = 0x000B
	DiagBusCommErrorCount    uint16 = 0x000C
	DiagBusExceptionCount    uint16 = 0x000D
	DiagSlaveMessageCount    uint16 = 0x000E
	DiagSlaveNoResponseCount uint16 = 0x000F
)

// CRC16Modbus computes Modbus RTU CRC-16 (poly 0xA001, init 0xFFFF, LSB-first).
func CRC16Modbus(data []byte) uint16 {
	var crc uint16 = 0xFFFF
	for _, b := range data {
		crc ^= uint16(b)
		for i := 0; i < 8; i++ {
			if crc&0x0001 != 0 {
				crc = (crc >> 1) ^ 0xA001
			} else {
				crc >>= 1
			}
		}
	}
	return crc
}

// EncodeRTUFrame builds [SlaveAddr][PDU...][CRC_Lo][CRC_Hi] per Serial Line V1.02 §2.5.1.
func EncodeRTUFrame(slaveAddr uint8, pdu []byte) ([]byte, error) {
	if len(pdu) == 0 {
		return nil, errors.New("Modbus-RTU PDU 不能为空")
	}
	if 1+len(pdu)+2 > MaxRTUFrameLen {
		return nil, fmt.Errorf("Modbus-RTU ADU 超过最大长度 256 字节 (实际 %d)", 1+len(pdu)+2)
	}
	out := make([]byte, 1+len(pdu)+2)
	out[0] = slaveAddr
	copy(out[1:], pdu)
	crc := CRC16Modbus(out[:1+len(pdu)])
	binary.LittleEndian.PutUint16(out[1+len(pdu):], crc)
	return out, nil
}

// RTUFrame represents a decoded Modbus-RTU ADU.
type RTUFrame struct {
	SlaveAddr uint8
	PDU       []byte
	CRC       uint16
	CalcCRC   uint16
	CRCValid  bool
	Raw       []byte
}

// DecodeRTUFrame validates length and CRC-16 (little-endian trailing 2 bytes).
func DecodeRTUFrame(raw []byte) (RTUFrame, error) {
	f := RTUFrame{Raw: append([]byte(nil), raw...)}
	if len(raw) < MinRTUFrameLen {
		return f, fmt.Errorf("RTU 帧过短 (%d B < 4 B)", len(raw))
	}
	if len(raw) > MaxRTUFrameLen {
		return f, fmt.Errorf("RTU 帧超长 (%d B > 256 B)", len(raw))
	}
	f.SlaveAddr = raw[0]
	f.PDU = append([]byte(nil), raw[1:len(raw)-2]...)
	f.CRC = binary.LittleEndian.Uint16(raw[len(raw)-2:])
	f.CalcCRC = CRC16Modbus(raw[:len(raw)-2])
	f.CRCValid = f.CRC == f.CalcCRC
	if !f.CRCValid {
		return f, fmt.Errorf("CRC16 校验失败: 帧值=0x%04X 计算值=0x%04X", f.CRC, f.CalcCRC)
	}
	return f, nil
}

// SpecFrameGap returns the exact Modbus Serial Line V1.02 §2.5.1.1 t3.5 silent interval.
func SpecFrameGap(cfg core.SerialConfig) time.Duration {
	if cfg.BaudRate > 19200 {
		return 1750 * time.Microsecond
	}
	baud := cfg.BaudRate
	if baud <= 0 {
		baud = 9600
	}
	// Spec uses 11-bit character time for RTU (1 start + 8 data + parity/stop).
	bits := 11.0
	if cfg.DataBits >= 5 && cfg.DataBits <= 8 {
		p := 0.0
		if cfg.Parity == "E" || cfg.Parity == "O" {
			p = 1.0
		}
		sb := 1.0
		if cfg.StopBits == "2" {
			sb = 2.0
		} else if cfg.StopBits == "1.5" {
			sb = 1.5
		}
		bits = 1.0 + float64(cfg.DataBits) + p + sb
	}
	us := (3.5 * bits * 1_000_000.0) / float64(baud)
	return time.Duration(us) * time.Microsecond
}

// EffectiveFrameGap returns the practical inter-frame gap used for stream reading
// (user override if >0, else max(t3.5, 15ms) so Windows timer resolution stays deterministic).
func EffectiveFrameGap(cfg core.SerialConfig) time.Duration {
	if cfg.FrameGapMs > 0 {
		return time.Duration(cfg.FrameGapMs) * time.Millisecond
	}
	g := SpecFrameGap(cfg)
	if g < 15*time.Millisecond {
		return 15 * time.Millisecond
	}
	return g
}

type serialChunk struct {
	data []byte
	err  error
}

// rtuStreamReader reads silent-gap-delimited Modbus-RTU frames from either a real
// serial.Port (which returns n=0, err=nil on timeout) or an in-memory io.Pipe().
type rtuStreamReader struct {
	rwc     io.ReadWriteCloser
	gap     time.Duration
	chunkCh chan serialChunk
	doneCh  chan struct{}
}

func newRTUStreamReader(rwc io.ReadWriteCloser, gap time.Duration) *rtuStreamReader {
	if gap < 5*time.Millisecond {
		gap = 15 * time.Millisecond
	}
	sr := &rtuStreamReader{
		rwc:     rwc,
		gap:     gap,
		chunkCh: make(chan serialChunk, 64),
		doneCh:  make(chan struct{}),
	}
	go sr.pump()
	return sr
}

func (sr *rtuStreamReader) pump() {
	defer close(sr.doneCh)
	buf := make([]byte, 512)
	for {
		n, err := sr.rwc.Read(buf)
		if n > 0 {
			cp := make([]byte, n)
			copy(cp, buf[:n])
			select {
			case sr.chunkCh <- serialChunk{data: cp}:
			case <-sr.doneCh:
				return
			}
		}
		if err != nil {
			sr.chunkCh <- serialChunk{err: err}
			return
		}
	}
}

func (sr *rtuStreamReader) readFrame(stopCh <-chan struct{}, overallTimeout time.Duration) ([]byte, error) {
	var frame []byte
	var gapTimer *time.Timer
	var gapC <-chan time.Time

	var deadlineC <-chan time.Time
	var deadlineTimer *time.Timer
	if overallTimeout > 0 {
		deadlineTimer = time.NewTimer(overallTimeout)
		deadlineC = deadlineTimer.C
		defer deadlineTimer.Stop()
	}
	defer func() {
		if gapTimer != nil {
			gapTimer.Stop()
		}
	}()

	for {
		select {
		case <-stopCh:
			return nil, io.EOF
		case <-deadlineC:
			if len(frame) > 0 {
				return frame, nil
			}
			return nil, errTimeout
		case <-gapC:
			return frame, nil
		case ch := <-sr.chunkCh:
			if len(ch.data) > 0 {
				frame = append(frame, ch.data...)
				if len(frame) > MaxRTUFrameLen {
					return frame, nil
				}
				if gapTimer == nil {
					gapTimer = time.NewTimer(sr.gap)
				} else {
					if !gapTimer.Stop() {
						select {
						case <-gapTimer.C:
						default:
						}
					}
					gapTimer.Reset(sr.gap)
				}
				gapC = gapTimer.C
			}
			if ch.err != nil {
				if len(frame) > 0 {
					return frame, nil
				}
				return nil, ch.err
			}
		}
	}
}

var errTimeout = errors.New("等待 Modbus-RTU 应答超时")
