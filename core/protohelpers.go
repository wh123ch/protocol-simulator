package core

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// FormatHexBytes formats bytes as uppercase space-separated hex.
func FormatHexBytes(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	var sb strings.Builder
	sb.Grow(len(b)*3 - 1)
	const hexd = "0123456789ABCDEF"
	for i, v := range b {
		if i > 0 {
			sb.WriteByte(' ')
		}
		sb.WriteByte(hexd[v>>4])
		sb.WriteByte(hexd[v&0x0F])
	}
	return sb.String()
}

// ParseHexString strips spaces/colons/hyphens/0x prefixes and decodes hex bytes.
func ParseHexString(s string) ([]byte, error) {
	cleaned := strings.NewReplacer(" ", "", "\t", "", "\r", "", "\n", "", "-", "", ":", "", "0x", "", "0X", "").Replace(strings.TrimSpace(s))
	if cleaned == "" {
		return nil, nil
	}
	if len(cleaned)%2 != 0 {
		return nil, errors.New(Tr("HEX 字符串长度必须为偶数", "HEX string length must be even"))
	}
	return hex.DecodeString(cleaned)
}

// ReverseBytesCopy returns a reversed copy of src.
func ReverseBytesCopy(src []byte) []byte {
	out := make([]byte, len(src))
	for i := range src {
		out[len(src)-1-i] = src[i]
	}
	return out
}

// EncodeBCDDigits encodes decimal/hex nibbles (0-9, A-F) into n packed bytes (left zero-padded).
// Supports wildcard addresses like DL/T 645 / CJ/T 188 "AA..AA".
// If littleEndian is true, bytes are reversed (LSB byte first, as in DL/T 645 and CJ/T 188).
func EncodeBCDDigits(digits string, n int, littleEndian bool) []byte {
	var clean strings.Builder
	for _, ch := range digits {
		switch {
		case ch >= '0' && ch <= '9':
			clean.WriteRune(ch)
		case ch >= 'a' && ch <= 'f':
			clean.WriteRune(ch - 'a' + 'A')
		case ch >= 'A' && ch <= 'F':
			clean.WriteRune(ch)
		}
	}
	s := clean.String()
	want := n * 2
	if len(s) > want {
		s = s[len(s)-want:]
	} else if len(s) < want {
		s = strings.Repeat("0", want-len(s)) + s
	}
	nibble := func(c byte) byte {
		if c >= '0' && c <= '9' {
			return c - '0'
		}
		return c - 'A' + 10
	}
	out := make([]byte, n)
	for i := 0; i < n; i++ {
		out[i] = (nibble(s[i*2]) << 4) | nibble(s[i*2+1])
	}
	if littleEndian {
		return ReverseBytesCopy(out)
	}
	return out
}

// DecodeBCDDigits decodes packed BCD bytes into a hex/digit string.
// If littleEndian is true, reverses byte order first.
func DecodeBCDDigits(b []byte, littleEndian bool) string {
	src := b
	if littleEndian {
		src = ReverseBytesCopy(b)
	}
	var sb strings.Builder
	sb.Grow(len(src) * 2)
	const hexd = "0123456789ABCDEF"
	for _, v := range src {
		sb.WriteByte(hexd[v>>4])
		sb.WriteByte(hexd[v&0x0F])
	}
	return sb.String()
}

// Sum8 returns modulo-256 arithmetic sum.
func Sum8(b []byte) byte {
	var s byte
	for _, v := range b {
		s += v
	}
	return s
}

// XOR8 returns byte-wise XOR (BCC).
func XOR8(b []byte) byte {
	var x byte
	for _, v := range b {
		x ^= v
	}
	return x
}

// CRC8E5 computes SZY 206-2016 CRC-8 (init 0x00, poly 0xE5).
func CRC8E5(data []byte) byte {
	var crc byte
	for _, v := range data {
		crc ^= v
		for i := 0; i < 8; i++ {
			if crc&0x80 != 0 {
				crc = (crc << 1) ^ 0xE5
			} else {
				crc <<= 1
			}
		}
	}
	return crc
}

// CRC16Modbus computes CRC-16/MODBUS (init 0xFFFF, reflected poly 0xA001).
func CRC16Modbus(data []byte) uint16 {
	var crc uint16 = 0xFFFF
	for _, v := range data {
		crc ^= uint16(v)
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

// CRC16X25 computes CRC-16/X.25 used by DL/T 698.45 HCS/FCS (init 0xFFFF, reflected poly 0x8408, xorout 0xFFFF).
func CRC16X25(data []byte) uint16 {
	var crc uint16 = 0xFFFF
	for _, v := range data {
		crc ^= uint16(v)
		for i := 0; i < 8; i++ {
			if crc&0x0001 != 0 {
				crc = (crc >> 1) ^ 0x8408
			} else {
				crc >>= 1
			}
		}
	}
	return ^crc
}

// CRC16YKC computes YKC V1.5/V1.6 CRC-16.
// Per YKC V1.6 PDF Appendix 13.2 (ModbusCRC gabyCRCHi/gabyCRCLo table) and sample frames
// 0x02 (DA 4C) / 0x06 (8E 2F), this is CRC-16/MODBUS (written little-endian on wire);
// the "0x180D" mention on p.6 of the PDF is a specification typo.
//
// Deprecated: use CRC16Modbus directly.
func CRC16YKC(data []byte) uint16 {
	return CRC16Modbus(data)
}

// WriteJSONFileAtomic saves v as pretty-printed JSON with atomic rename fallback.
func WriteJSONFileAtomic(path string, v any) error {
	if strings.TrimSpace(path) == "" {
		return errors.New(Tr("配置文件路径不能为空", "Config file path cannot be empty"))
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return os.WriteFile(path, data, 0o644)
	}
	return nil
}

// ReadJSONFile reads JSON from path into dst.
func ReadJSONFile(path string, dst any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, dst)
}

// TimeToBCD6 encodes t as 6-byte BCD (YY MM DD hh mm ss).
func TimeToBCD6(t time.Time) []byte {
	return EncodeBCDDigits(fmt.Sprintf("%02d%02d%02d%02d%02d%02d", t.Year()%100, int(t.Month()), t.Day(), t.Hour(), t.Minute(), t.Second()), 6, false)
}

// SerialFrameReader buffers reads from serial ports (handling 0, nil timeouts) or io.Pipe() tests
// and yields complete frames extracted by a caller-supplied extractor callback.
type SerialFrameReader struct {
	chunks chan []byte
	errCh  chan error
	stopCh chan struct{}
	doneCh chan struct{}
	buf    []byte
}

// NewSerialFrameReader starts a pump goroutine reading from r. Close r and call Close() to stop the pump cleanly.
func NewSerialFrameReader(r io.Reader) *SerialFrameReader {
	sr := &SerialFrameReader{
		chunks: make(chan []byte, 32),
		errCh:  make(chan error, 1),
		stopCh: make(chan struct{}),
		doneCh: make(chan struct{}),
	}
	go func() {
		defer close(sr.doneCh)
		defer close(sr.chunks)
		tmp := make([]byte, 512)
		for {
			n, err := r.Read(tmp)
			if n > 0 {
				cp := make([]byte, n)
				copy(cp, tmp[:n])
				select {
				case sr.chunks <- cp:
				case <-sr.stopCh:
					return
				}
			}
			if err != nil {
				select {
				case sr.errCh <- err:
				default:
				}
				return
			}
		}
	}()
	return sr
}

// Close signals the background pump goroutine to stop sending chunks without deadlocking.
func (sr *SerialFrameReader) Close() {
	if sr == nil || sr.stopCh == nil {
		return
	}
	select {
	case <-sr.stopCh:
	default:
		close(sr.stopCh)
	}
}

// ReadFrame waits until extract returns a non-empty frame (and how many bytes to consume from buffer),
// or until stopCh closes or timeout expires (timeout <= 0 waits indefinitely).
func (sr *SerialFrameReader) ReadFrame(
	stopCh <-chan struct{},
	timeout time.Duration,
	extract func(buf []byte) (frame []byte, drop int),
) ([]byte, error) {
	var timer *time.Timer
	var timerC <-chan time.Time
	if timeout > 0 {
		timer = time.NewTimer(timeout)
		defer timer.Stop()
		timerC = timer.C
	}
	for {
		if len(sr.buf) > 0 {
			frame, drop := extract(sr.buf)
			if drop > 0 {
				if drop >= len(sr.buf) {
					sr.buf = nil
				} else {
					sr.buf = append([]byte(nil), sr.buf[drop:]...)
				}
			}
			if len(frame) > 0 {
				return frame, nil
			}
			if drop > 0 {
				continue
			}
		}
		select {
		case <-stopCh:
			return nil, errors.New(Tr("已停止", "Stopped"))
		case <-timerC:
			return nil, errors.New(Tr("等待应答超时", "Timed out waiting for response"))
		case chunk, ok := <-sr.chunks:
			if !ok {
				if len(sr.buf) > 0 {
					frame, drop := extract(sr.buf)
					if drop > 0 && drop < len(sr.buf) {
						sr.buf = sr.buf[drop:]
					} else if drop >= len(sr.buf) {
						sr.buf = nil
					}
					if len(frame) > 0 {
						return frame, nil
					}
				}
				select {
				case err := <-sr.errCh:
					if err != nil {
						return nil, err
					}
				default:
				}
				return nil, io.EOF
			}
			sr.buf = append(sr.buf, chunk...)
			if len(sr.buf) > 16384 {
				sr.buf = sr.buf[len(sr.buf)-4096:]
			}
		}
	}
}
