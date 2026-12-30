package modbusascii

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"

	"protosim/core"
)

// Serial Line V1.02 §2.5.2 framing limits & serial-only function codes.
const (
	ASCIIStartByte byte = ':'  // 0x3A
	ASCIIEndCR     byte = '\r' // 0x0D
	ASCIIEndLF     byte = '\n' // 0x0A

	MaxASCIIFrameLen     = 513 // ':'(1) + (1B slave + 253B PDU + 1B LRC)*2(510) + CRLF(2)
	MinASCIIFrameLen     = 9   // ':'(1) + (1B slave + 1B FC + 1B LRC)*2(6) + CRLF(2)
	MaxASCIIPayloadBytes = 255 // 1B slave + 253B PDU + 1B LRC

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

var (
	errTimeout          = errors.New("等待 Modbus-ASCII 应答超时")
	errInterCharTimeout = errors.New("Modbus-ASCII 帧内字符间超时")
)

const upperHex = "0123456789ABCDEF"

// LRC computes the Modbus-ASCII Longitudinal Redundancy Check per Serial Line V1.02 §2.5.2.2 & Appendix B:
// two's complement of the modulo-256 sum of binary message bytes (SlaveAddr + PDU).
func LRC(data []byte) byte {
	var sum byte
	for _, b := range data {
		sum += b
	}
	return byte(0 - sum)
}

// EncodeASCIIFrame builds ':' + uppercase hex(SlaveAddr + PDU + LRC) + '\r\n'.
func EncodeASCIIFrame(slaveAddr uint8, pdu []byte) ([]byte, error) {
	if len(pdu) == 0 {
		return nil, errors.New(core.Tr("Modbus-ASCII PDU 不能为空", "Modbus-ASCII PDU cannot be empty"))
	}
	binLen := 1 + len(pdu) + 1
	if binLen > MaxASCIIPayloadBytes {
		return nil, fmt.Errorf(core.Tr("Modbus-ASCII ADU 超过最大长度 513 字符 (二进制载荷 %d > %d)", "Modbus-ASCII ADU exceeds 513-char limit (binary payload %d > %d)"), binLen, MaxASCIIPayloadBytes)
	}
	bin := make([]byte, binLen)
	bin[0] = slaveAddr
	copy(bin[1:], pdu)
	bin[binLen-1] = LRC(bin[:binLen-1])

	out := make([]byte, 1+binLen*2+2)
	out[0] = ASCIIStartByte
	for i, b := range bin {
		out[1+i*2] = upperHex[b>>4]
		out[1+i*2+1] = upperHex[b&0x0F]
	}
	out[len(out)-2] = ASCIIEndCR
	out[len(out)-1] = ASCIIEndLF
	return out, nil
}

// CorruptASCIILRC flips the last LRC ASCII hex digit before CRLF (or last non-CRLF char)
// so the frame remains properly delimited and triggers a real LRC error on the peer.
func CorruptASCIILRC(raw []byte) []byte {
	if len(raw) == 0 {
		return raw
	}
	out := append([]byte(nil), raw...)
	idx := len(out) - 1
	if len(out) >= MinASCIIFrameLen && out[len(out)-2] == ASCIIEndCR && out[len(out)-1] == ASCIIEndLF {
		idx = len(out) - 3
	}
	c := out[idx]
	switch {
	case c >= '0' && c < '9':
		out[idx] = c + 1
	case c == '9':
		out[idx] = '0'
	case c >= 'A' && c < 'F':
		out[idx] = c + 1
	case c == 'F':
		out[idx] = '0'
	case c >= 'a' && c < 'f':
		out[idx] = c + 1
	case c == 'f':
		out[idx] = '0'
	default:
		out[idx] ^= 0x01
	}
	return out
}

// ASCIIFrame represents a decoded Modbus-ASCII ADU.
type ASCIIFrame struct {
	SlaveAddr    uint8
	PDU          []byte
	LRC          uint8
	CalcLRC      uint8
	LRCValid     bool
	HasLowercase bool
	RawASCII     []byte
	RawBytes     []byte
}

func fromHexNibble(c byte) (val byte, isLower bool, ok bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', false, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, false, true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true, true
	default:
		return 0, false, false
	}
}

// DecodeASCIIFrame validates framing (':' .. CRLF), length (9..513), hex encoding, and LRC.
func DecodeASCIIFrame(raw []byte, strictUppercase bool) (ASCIIFrame, error) {
	f := ASCIIFrame{RawASCII: append([]byte(nil), raw...)}
	if len(raw) == 0 {
		return f, errors.New(core.Tr("ASCII 帧为空", "ASCII frame is empty"))
	}
	if raw[0] != ASCIIStartByte {
		return f, fmt.Errorf(core.Tr("ASCII 帧起始符非法: 期望 ':' (0x3A)，实际 0x%02X", "Invalid ASCII frame start byte: expected ':' (0x3A), got 0x%02X"), raw[0])
	}
	if len(raw) < 3 || raw[len(raw)-2] != ASCIIEndCR || raw[len(raw)-1] != ASCIIEndLF {
		return f, errors.New(core.Tr("ASCII 帧缺少合法结束符 CR LF (0x0D 0x0A)", "ASCII frame missing valid CR LF (0x0D 0x0A) trailer"))
	}
	if len(raw) > MaxASCIIFrameLen {
		return f, fmt.Errorf(core.Tr("ASCII 帧超长 (%d 字符 > %d)", "ASCII frame too long (%d chars > %d)"), len(raw), MaxASCIIFrameLen)
	}
	body := raw[1 : len(raw)-2]
	if len(body)%2 != 0 {
		return f, fmt.Errorf(core.Tr("ASCII 帧十六进制载荷长度为奇数 (%d 字符)", "ASCII frame hex payload has odd length (%d chars)"), len(body))
	}
	bin := make([]byte, len(body)/2)
	for i := 0; i < len(bin); i++ {
		hi, lo1, ok1 := fromHexNibble(body[i*2])
		if !ok1 {
			return f, fmt.Errorf(core.Tr("ASCII 帧偏移 %d 含非法十六进制字符 0x%02X", "ASCII frame offset %d has invalid hex char 0x%02X"), 1+i*2, body[i*2])
		}
		lo, lo2, ok2 := fromHexNibble(body[i*2+1])
		if !ok2 {
			return f, fmt.Errorf(core.Tr("ASCII 帧偏移 %d 含非法十六进制字符 0x%02X", "ASCII frame offset %d has invalid hex char 0x%02X"), 2+i*2, body[i*2+1])
		}
		if lo1 || lo2 {
			f.HasLowercase = true
		}
		bin[i] = (hi << 4) | lo
	}
	f.RawBytes = bin
	if len(raw) < MinASCIIFrameLen || len(bin) < 3 {
		return f, fmt.Errorf(core.Tr("ASCII 帧过短 (%d 字符 < %d)", "ASCII frame too short (%d chars < %d)"), len(raw), MinASCIIFrameLen)
	}
	f.SlaveAddr = bin[0]
	f.PDU = append([]byte(nil), bin[1:len(bin)-1]...)
	f.LRC = bin[len(bin)-1]
	f.CalcLRC = LRC(bin[:len(bin)-1])
	var sum byte
	for _, b := range bin {
		sum += b
	}
	f.LRCValid = sum == 0 && f.LRC == f.CalcLRC

	if strictUppercase && f.HasLowercase {
		return f, errors.New(core.Tr("ASCII 帧包含小写十六进制字符 (a-f)，严格模式下仅允许大写 0-9, A-F", "ASCII frame contains lowercase hex chars (a-f); strict mode allows only uppercase 0-9, A-F"))
	}
	if !f.LRCValid {
		return f, fmt.Errorf(core.Tr("LRC 校验失败: 帧值=0x%02X 计算值=0x%02X", "LRC check failed: frame=0x%02X calc=0x%02X"), f.LRC, f.CalcLRC)
	}
	return f, nil
}

// DecodeErrFC classifies a Modbus-ASCII decode failure into a loggable FC label.
func DecodeErrFC(raw []byte, strictUppercase bool) string {
	if len(raw) == 0 {
		return "SHORT"
	}
	if raw[0] != ASCIIStartByte {
		return "BADSTART"
	}
	if len(raw) > MaxASCIIFrameLen {
		return "OVERLEN"
	}
	if len(raw) < 3 || raw[len(raw)-2] != ASCIIEndCR || raw[len(raw)-1] != ASCIIEndLF {
		return "BADEND"
	}
	body := raw[1 : len(raw)-2]
	if len(body)%2 != 0 {
		return "ODDLEN"
	}
	hasLower := false
	for _, c := range body {
		_, l, ok := fromHexNibble(c)
		if !ok {
			return "BADHEX"
		}
		if l {
			hasLower = true
		}
	}
	if len(raw) < MinASCIIFrameLen {
		return "SHORT"
	}
	if strictUppercase && hasLower {
		return "LOWERCASE"
	}
	return "LRCERR"
}

// isBroadcastAllowed checks Modbus Serial Line V1.02 §2.2 broadcast rules.
func isBroadcastAllowed(pdu []byte) (bool, string) {
	if len(pdu) == 0 {
		return false, core.Tr("广播帧 PDU 不能为空", "Broadcast PDU cannot be empty")
	}
	fc := pdu[0]
	switch fc {
	case 0x05, 0x06, 0x0F, 0x10, 0x16:
		return true, ""
	case FCDiagnostics:
		if len(pdu) == 5 && binary.BigEndian.Uint16(pdu[1:3]) == DiagClearCounters {
			return true, ""
		}
		return false, core.Tr("广播地址 0 下功能码 0x08 仅允许子功能 0x000A (清除计数器，5B PDU)", "Broadcast address 0 with FC 0x08 only permits sub-function 0x000A (Clear Counters, 5B PDU)")
	default:
		return false, fmt.Sprintf(core.Tr("规范禁止对功能码 0x%02X 使用广播地址 0（仅允许写功能码 0x05/0x06/0x0F/0x10/0x16 与 0x08/0x000A）", "Broadcast address 0 is prohibited for FC 0x%02X (only write FCs 0x05/0x06/0x0F/0x10/0x16 and 0x08/0x000A allowed)"), fc)
	}
}

type serialChunk struct {
	data []byte
	err  error
}

// asciiStreamReader implements the V1.02 §2.5.2.1 Figure 18 state machine over
// either a real serial.Port or an in-memory io.Pipe().
// Key properties:
//   - Any ':' received mid-frame discards the partial buffer and starts a fresh frame.
//   - Preserves leftover bytes in pending so back-to-back frames are never dropped.
//   - Enforces inter-character timeout (default 1000ms) once frame bytes start arriving.
//   - Surfaces non-':' lines ending in '\n' (or timing out) so callers can log BADSTART.
type asciiStreamReader struct {
	rwc              io.ReadWriteCloser
	interCharTimeout time.Duration
	chunkCh          chan serialChunk
	pending          []byte
	stopCh           chan struct{}
	doneCh           chan struct{}
}

func newASCIIStreamReader(rwc io.ReadWriteCloser, interCharTimeout time.Duration) *asciiStreamReader {
	if interCharTimeout < 50*time.Millisecond {
		interCharTimeout = DefaultInterCharTimeout * time.Millisecond
	}
	sr := &asciiStreamReader{
		rwc:              rwc,
		interCharTimeout: interCharTimeout,
		chunkCh:          make(chan serialChunk, 64),
		stopCh:           make(chan struct{}),
		doneCh:           make(chan struct{}),
	}
	go sr.pump()
	return sr
}

func (sr *asciiStreamReader) setInterCharTimeout(d time.Duration) {
	if d < 50*time.Millisecond {
		d = DefaultInterCharTimeout * time.Millisecond
	}
	sr.interCharTimeout = d
}

func (sr *asciiStreamReader) close() {
	if sr == nil {
		return
	}
	select {
	case <-sr.stopCh:
	default:
		close(sr.stopCh)
	}
}

func (sr *asciiStreamReader) pump() {
	defer close(sr.doneCh)
	buf := make([]byte, 1024)
	for {
		n, err := sr.rwc.Read(buf)
		if n > 0 {
			cp := make([]byte, n)
			copy(cp, buf[:n])
			select {
			case sr.chunkCh <- serialChunk{data: cp}:
			case <-sr.stopCh:
				return
			}
		}
		if err != nil {
			select {
			case sr.chunkCh <- serialChunk{err: err}:
			case <-sr.stopCh:
			}
			return
		}
	}
}

func resetTimer(t *time.Timer, d time.Duration) *time.Timer {
	if t == nil {
		return time.NewTimer(d)
	}
	if !t.Stop() {
		select {
		case <-t.C:
		default:
		}
	}
	t.Reset(d)
	return t
}

func (sr *asciiStreamReader) readFrame(stopCh <-chan struct{}, overallTimeout time.Duration) ([]byte, error) {
	var frame []byte
	var garbage []byte
	inFrame := false
	sawCR := false
	drainingOverlen := false
	drained := 0

	var icTimer *time.Timer
	var icC <-chan time.Time
	defer func() {
		if icTimer != nil {
			icTimer.Stop()
		}
	}()

	var dlTimer *time.Timer
	var dlC <-chan time.Time
	if overallTimeout > 0 {
		dlTimer = time.NewTimer(overallTimeout)
		dlC = dlTimer.C
		defer dlTimer.Stop()
	}

	process := func(data []byte) (out []byte, rest []byte, done bool) {
		for i, b := range data {
			if drainingOverlen {
				drained++
				if b == ASCIIStartByte {
					return frame, data[i:], true
				}
				if b == ASCIIEndLF || drained >= 2048 {
					return frame, data[i+1:], true
				}
				continue
			}

			if !inFrame {
				if b == ASCIIStartByte {
					garbage = nil
					inFrame = true
					sawCR = false
					frame = append(frame[:0], b)
					icTimer = resetTimer(icTimer, sr.interCharTimeout)
					icC = icTimer.C
					continue
				}
				garbage = append(garbage, b)
				icTimer = resetTimer(icTimer, sr.interCharTimeout)
				icC = icTimer.C
				if b == ASCIIEndLF || len(garbage) > MaxASCIIFrameLen {
					return garbage, data[i+1:], true
				}
				continue
			}

			// In-frame state machine (V1.02 Figure 18).
			if b == ASCIIStartByte {
				// Any ':' mid-frame discards previous incomplete buffer and starts fresh.
				frame = append(frame[:0], b)
				sawCR = false
				icTimer = resetTimer(icTimer, sr.interCharTimeout)
				icC = icTimer.C
				continue
			}

			frame = append(frame, b)
			icTimer = resetTimer(icTimer, sr.interCharTimeout)
			icC = icTimer.C

			if sawCR && b == ASCIIEndLF {
				return frame, data[i+1:], true
			}
			sawCR = (b == ASCIIEndCR)

			if len(frame) > MaxASCIIFrameLen {
				drainingOverlen = true
				drained = 0
			}
		}
		return nil, nil, false
	}

	// Drain any bytes left over from a previous coalesced chunk first.
	if len(sr.pending) > 0 {
		cur := sr.pending
		sr.pending = nil
		if out, rest, done := process(cur); done {
			if len(rest) > 0 {
				sr.pending = append([]byte(nil), rest...)
			}
			return out, nil
		}
	}

	for {
		select {
		case <-stopCh:
			return nil, io.EOF
		case <-dlC:
			if inFrame && len(frame) > 0 {
				return frame, errTimeout
			}
			if len(garbage) > 0 {
				return garbage, errTimeout
			}
			return nil, errTimeout
		case <-icC:
			if inFrame && len(frame) > 0 {
				return frame, errInterCharTimeout
			}
			if len(garbage) > 0 {
				return garbage, errInterCharTimeout
			}
			icC = nil
		case ch := <-sr.chunkCh:
			if len(ch.data) > 0 {
				if out, rest, done := process(ch.data); done {
					if len(rest) > 0 {
						sr.pending = append([]byte(nil), rest...)
					}
					return out, nil
				}
			}
			if ch.err != nil {
				if inFrame && len(frame) > 0 {
					return frame, ch.err
				}
				if len(garbage) > 0 {
					return garbage, ch.err
				}
				return nil, ch.err
			}
		}
	}
}
