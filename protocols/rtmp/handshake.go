package rtmp

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"protosim/core"
)

const (
	HandshakeVersion    byte = 0x03
	HandshakePacketSize      = 1536
)

// HandshakeInfo summarizes a single RTMP handshake packet exchange for logging/diagnostics.
type HandshakeInfo struct {
	Stage           string // "C0+C1" | "S0+S1+S2" | "C2" | "S0+S1" | "S2" | "C0" | "S0"
	Version         byte
	Time            uint32
	Time2           uint32
	Zero            uint32
	ComplexDetected bool
	EchoMatch       *bool
	RandomLen       int
	RandomPrefixHex string
	Mode            string // "simple" | "complex_fallback" | "rtmpe_rejected" | "unsupported"
}

func isRTMPEVersion(v byte) bool {
	return v == 0x06 || v == 0x08 || v == 0x09
}

func fillHandshake1(dst []byte, epoch uint32) {
	binary.BigEndian.PutUint32(dst[0:4], epoch)
	binary.BigEndian.PutUint32(dst[4:8], 0) // Simple handshake MUST set zero=0
	_, _ = rand.Read(dst[8:HandshakePacketSize])
}

func fillHandshake2(dst []byte, peerC1S1 []byte, localEpoch uint32) {
	copy(dst[0:4], peerC1S1[0:4])
	binary.BigEndian.PutUint32(dst[4:8], localEpoch)
	copy(dst[8:HandshakePacketSize], peerC1S1[8:HandshakePacketSize])
}

func makeHSInfo(stage string, ver byte, pkt []byte, mode string) HandshakeInfo {
	info := HandshakeInfo{
		Stage:   stage,
		Version: ver,
		Mode:    mode,
	}
	if len(pkt) >= 8 {
		info.Time = binary.BigEndian.Uint32(pkt[0:4])
		if stage == "C2" || stage == "S2" || stage == "S0+S1+S2" {
			info.Time2 = binary.BigEndian.Uint32(pkt[4:8])
		} else {
			info.Zero = binary.BigEndian.Uint32(pkt[4:8])
			if info.Zero != 0 {
				info.ComplexDetected = true
			}
		}
	}
	if len(pkt) >= 16 {
		info.RandomLen = len(pkt) - 8
		info.RandomPrefixHex = strings.ToUpper(hex.EncodeToString(pkt[8:16]))
	}
	return info
}

// HandshakeLogFunc receives each handshake exchange event for structured FieldDetail logging.
type HandshakeLogFunc func(dir core.Direction, info HandshakeInfo, rawPreview []byte, isErr bool)

func localEpochMs() uint32 {
	return uint32(time.Now().UnixMilli())
}

// ServerHandshake performs RTMP 1.0 Simple Handshake on the server side.
// - Rejects RTMPE versions (0x06/0x08/0x09) explicitly.
// - Falls back to Simple S0/S1/S2 echo if C0==0x03 and C1[4:8]!=0 (OBS/FFmpeg complex handshake compatibility).
// - Merges S0+S1+S2 into a single write for lower RTT and Wireshark compatibility.
func ServerHandshake(rw io.ReadWriter, verifyEcho bool, logFn HandshakeLogFunc) (HandshakeInfo, error) {
	var c0 [1]byte
	if _, err := io.ReadFull(rw, c0[:]); err != nil {
		return HandshakeInfo{}, fmt.Errorf(core.Tr("读取 C0 握手字节失败: %w", "Failed to read C0 handshake byte: %w"), err)
	}
	if isRTMPEVersion(c0[0]) {
		info := HandshakeInfo{Stage: "C0", Version: c0[0], Mode: "rtmpe_rejected"}
		if logFn != nil {
			logFn(core.DirRX, info, c0[:], true)
		}
		return info, fmt.Errorf(core.Tr("拒绝 RTMPE 加密握手 (C0=0x%02X)：本模拟器仅支持明文/RTMPS Simple Handshake", "Rejected RTMPE encrypted handshake (C0=0x%02X): simulator supports only plain/RTMPS Simple Handshake"), c0[0])
	}
	if c0[0] != HandshakeVersion {
		info := HandshakeInfo{Stage: "C0", Version: c0[0], Mode: "unsupported"}
		if logFn != nil {
			logFn(core.DirRX, info, c0[:], true)
		}
		return info, fmt.Errorf(core.Tr("不支持的 RTMP 握手版本: 0x%02X (仅支持 0x03)", "Unsupported RTMP handshake version: 0x%02X (only 0x03 supported)"), c0[0])
	}

	c1 := make([]byte, HandshakePacketSize)
	if _, err := io.ReadFull(rw, c1); err != nil {
		return HandshakeInfo{}, fmt.Errorf(core.Tr("读取 C1 握手包失败: %w", "Failed to read C1 handshake packet: %w"), err)
	}
	c1Zero := binary.BigEndian.Uint32(c1[4:8])
	mode := "simple"
	if c1Zero != 0 {
		mode = "complex_fallback"
	}
	c01Info := makeHSInfo("C0+C1", c0[0], c1, mode)
	if logFn != nil {
		prev := make([]byte, 1+16)
		prev[0] = c0[0]
		copy(prev[1:], c1[:16])
		logFn(core.DirRX, c01Info, prev, false)
	}

	// Build merged S0 + S1 + S2
	s012 := make([]byte, 1+HandshakePacketSize+HandshakePacketSize)
	s012[0] = HandshakeVersion
	s1 := s012[1 : 1+HandshakePacketSize]
	s2 := s012[1+HandshakePacketSize:]
	ep := localEpochMs()
	fillHandshake1(s1, ep)
	fillHandshake2(s2, c1, ep)

	if _, err := rw.Write(s012); err != nil {
		return c01Info, fmt.Errorf(core.Tr("发送 S0+S1+S2 握手响应失败: %w", "Failed to write S0+S1+S2 handshake response: %w"), err)
	}
	sInfo := makeHSInfo("S0+S1+S2", HandshakeVersion, s1, mode)
	sInfo.Time2 = binary.BigEndian.Uint32(s2[4:8])
	if logFn != nil {
		prev := make([]byte, 1+16)
		prev[0] = HandshakeVersion
		copy(prev[1:], s1[:16])
		logFn(core.DirTX, sInfo, prev, false)
	}

	// Read C2
	c2 := make([]byte, HandshakePacketSize)
	if _, err := io.ReadFull(rw, c2); err != nil {
		return c01Info, fmt.Errorf(core.Tr("读取 C2 握手包失败: %w", "Failed to read C2 handshake packet: %w"), err)
	}
	match := bytes.Equal(c2[8:], s1[8:])
	c2Info := makeHSInfo("C2", HandshakeVersion, c2, mode)
	c2Info.EchoMatch = &match
	c2Info.ComplexDetected = c01Info.ComplexDetected
	if logFn != nil {
		logFn(core.DirRX, c2Info, c2[:16], verifyEcho && !match)
	}
	if verifyEcho && !match {
		return c2Info, errors.New(core.Tr("C2 随机回显校验不匹配", "C2 random echo verification mismatch"))
	}
	return c2Info, nil
}

// ClientHandshake performs RTMP 1.0 Simple Handshake on the client side.
func ClientHandshake(rw io.ReadWriter, verifyEcho bool, logFn HandshakeLogFunc) (HandshakeInfo, error) {
	c01 := make([]byte, 1+HandshakePacketSize)
	c01[0] = HandshakeVersion
	c1 := c01[1:]
	fillHandshake1(c1, localEpochMs())
	if _, err := rw.Write(c01); err != nil {
		return HandshakeInfo{}, fmt.Errorf(core.Tr("发送 C0+C1 握手包失败: %w", "Failed to write C0+C1 handshake packet: %w"), err)
	}
	if logFn != nil {
		cInfo := makeHSInfo("C0+C1", HandshakeVersion, c1, "simple")
		prev := make([]byte, 1+16)
		prev[0] = HandshakeVersion
		copy(prev[1:], c1[:16])
		logFn(core.DirTX, cInfo, prev, false)
	}

	var s0 [1]byte
	if _, err := io.ReadFull(rw, s0[:]); err != nil {
		return HandshakeInfo{}, fmt.Errorf(core.Tr("读取 S0 握手字节失败: %w", "Failed to read S0 handshake byte: %w"), err)
	}
	if isRTMPEVersion(s0[0]) {
		info := HandshakeInfo{Stage: "S0", Version: s0[0], Mode: "rtmpe_rejected"}
		if logFn != nil {
			logFn(core.DirRX, info, s0[:], true)
		}
		return info, fmt.Errorf(core.Tr("服务端返回 RTMPE 加密版本 (S0=0x%02X)，客户端不支持", "Server responded with RTMPE version (S0=0x%02X), not supported"), s0[0])
	}
	if s0[0] != HandshakeVersion {
		info := HandshakeInfo{Stage: "S0", Version: s0[0], Mode: "unsupported"}
		if logFn != nil {
			logFn(core.DirRX, info, s0[:], true)
		}
		return info, fmt.Errorf(core.Tr("不支持的服务端握手版本: 0x%02X", "Unsupported server handshake version: 0x%02X"), s0[0])
	}

	s1 := make([]byte, HandshakePacketSize)
	if _, err := io.ReadFull(rw, s1); err != nil {
		return HandshakeInfo{}, fmt.Errorf(core.Tr("读取 S1 握手包失败: %w", "Failed to read S1 handshake packet: %w"), err)
	}
	mode := "simple"
	if binary.BigEndian.Uint32(s1[4:8]) != 0 {
		mode = "complex_fallback"
	}
	if logFn != nil {
		sInfo := makeHSInfo("S0+S1", s0[0], s1, mode)
		prev := make([]byte, 1+16)
		prev[0] = s0[0]
		copy(prev[1:], s1[:16])
		logFn(core.DirRX, sInfo, prev, false)
	}

	// Send C2 echoing S1 concurrently while reading S2 so neither
	// merged S0+S1+S2 servers (including unbuffered net.Pipe) nor
	// strict C2-before-S2 servers can deadlock.
	c2 := make([]byte, HandshakePacketSize)
	fillHandshake2(c2, s1, localEpochMs())
	writeErrCh := make(chan error, 1)
	go func() {
		_, werr := rw.Write(c2)
		writeErrCh <- werr
	}()

	s2 := make([]byte, HandshakePacketSize)
	_, readErr := io.ReadFull(rw, s2)
	writeErr := <-writeErrCh
	if writeErr != nil {
		return HandshakeInfo{}, fmt.Errorf(core.Tr("发送 C2 握手包失败: %w", "Failed to write C2 handshake packet: %w"), writeErr)
	}
	if logFn != nil {
		c2Info := makeHSInfo("C2", HandshakeVersion, c2, mode)
		logFn(core.DirTX, c2Info, c2[:16], false)
	}
	if readErr != nil {
		return HandshakeInfo{}, fmt.Errorf(core.Tr("读取 S2 握手包失败: %w", "Failed to read S2 handshake packet: %w"), readErr)
	}
	match := bytes.Equal(s2[8:], c1[8:])
	s2Info := makeHSInfo("S2", s0[0], s2, mode)
	s2Info.EchoMatch = &match
	if logFn != nil {
		logFn(core.DirRX, s2Info, s2[:16], verifyEcho && !match)
	}
	if verifyEcho && !match {
		return s2Info, errors.New(core.Tr("S2 随机回显校验不匹配", "S2 random echo verification mismatch"))
	}
	return s2Info, nil
}
