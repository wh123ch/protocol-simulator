package smb

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"

	"protosim/core"
)

// ==================== FILETIME Conversion ====================

const windowsEpochDiffSec int64 = 11644473600

func timeToFiletime(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return (t.Unix() + windowsEpochDiffSec)*10000000 + int64(t.Nanosecond()/100)
}

func filetimeToTime(ft int64) time.Time {
	if ft <= 0 {
		return time.Time{}
	}
	sec := ft/10000000 - windowsEpochDiffSec
	nsec := (ft % 10000000) * 100
	return time.Unix(sec, nsec)
}

// ==================== NetBIOS Session Service 4B Framing ====================

// FrameNetBIOS prepends the 4-byte direct-TCP framing prefix (0x00 + 24-bit BE length).
func FrameNetBIOS(payload []byte) []byte {
	n := len(payload)
	out := make([]byte, NetBIOSHeaderSize+n)
	out[0] = 0x00
	out[1] = byte(n >> 16)
	out[2] = byte(n >> 8)
	out[3] = byte(n)
	copy(out[NetBIOSHeaderSize:], payload)
	return out
}

// ReadNetBIOS reads a single direct-TCP NetBIOS-framed SMB2 message strictly via io.ReadFull.
// Returns (payload, rawFramed, error).
func ReadNetBIOS(r io.Reader) ([]byte, []byte, error) {
	var hdr [NetBIOSHeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, nil, err
	}
	if hdr[0] != 0x00 {
		return nil, hdr[:], fmt.Errorf(core.Tr("非法 NetBIOS 会话头类型: 0x%02X (期望 0x00)", "invalid NetBIOS session header type: 0x%02X (expected 0x00)"), hdr[0])
	}
	length := int(hdr[1])<<16 | int(hdr[2])<<8 | int(hdr[3])
	if length <= 0 || length > MaxNetBIOSPayload {
		return nil, hdr[:], fmt.Errorf(core.Tr("NetBIOS 载荷长度越界: %d", "NetBIOS payload length out of range: %d"), length)
	}
	raw := make([]byte, NetBIOSHeaderSize+length)
	copy(raw[:NetBIOSHeaderSize], hdr[:])
	if _, err := io.ReadFull(r, raw[NetBIOSHeaderSize:]); err != nil {
		return nil, raw, err
	}
	return raw[NetBIOSHeaderSize:], raw, nil
}

// ==================== SMB2 64-byte Header & Compounding ====================

// Header models the fixed 64-byte SMB2 header (MS-SMB2 §2.2.1.2).
type Header struct {
	CreditCharge uint16
	Status       uint32
	Command      uint16
	Credits      uint16
	Flags        uint32
	NextCommand  uint32
	MessageID    uint64
	AsyncID      uint64 // used when Flags&FlagAsyncCommand != 0
	TreeID       uint32
	SessionID    uint64
	Signature    [16]byte
}

func (h Header) IsResponse() bool { return h.Flags&FlagServerToRedir != 0 }
func (h Header) IsRelated() bool  { return h.Flags&FlagRelatedOps != 0 }

func EncodeHeader(h Header) []byte {
	out := make([]byte, SMB2HeaderSize)
	copy(out[0:4], SMB2ProtocolMagic)
	binary.LittleEndian.PutUint16(out[4:6], SMB2HeaderSize)
	binary.LittleEndian.PutUint16(out[6:8], h.CreditCharge)
	binary.LittleEndian.PutUint32(out[8:12], h.Status)
	binary.LittleEndian.PutUint16(out[12:14], h.Command)
	binary.LittleEndian.PutUint16(out[14:16], h.Credits)
	binary.LittleEndian.PutUint32(out[16:20], h.Flags)
	binary.LittleEndian.PutUint32(out[20:24], h.NextCommand)
	binary.LittleEndian.PutUint64(out[24:32], h.MessageID)
	if h.Flags&FlagAsyncCommand != 0 {
		binary.LittleEndian.PutUint64(out[32:40], h.AsyncID)
	} else {
		binary.LittleEndian.PutUint32(out[36:40], h.TreeID)
	}
	binary.LittleEndian.PutUint64(out[40:48], h.SessionID)
	copy(out[48:64], h.Signature[:])
	return out
}

func DecodeHeader(b []byte) (Header, error) {
	var h Header
	if len(b) < SMB2HeaderSize {
		return h, fmt.Errorf(core.Tr("SMB2 头长度不足: %d < 64", "SMB2 header too short: %d < 64"), len(b))
	}
	if string(b[0:4]) != SMB2ProtocolMagic {
		if string(b[0:4]) == SMB1ProtocolMagic {
			return h, errors.New(core.Tr("不支持 SMB1 协议头 (0xFFSMB)，请使用 SMB2/3", "SMB1 header (0xFFSMB) is not supported; use SMB2/3"))
		}
		return h, fmt.Errorf(core.Tr("无效的 SMB2 魔数: %02X %02X %02X %02X", "invalid SMB2 protocol magic: %02X %02X %02X %02X"), b[0], b[1], b[2], b[3])
	}
	if ss := binary.LittleEndian.Uint16(b[4:6]); ss != SMB2HeaderSize {
		return h, fmt.Errorf(core.Tr("无效的 SMB2 头结构长度: %d (期望 64)", "invalid SMB2 header StructureSize: %d (expected 64)"), ss)
	}
	h.CreditCharge = binary.LittleEndian.Uint16(b[6:8])
	h.Status = binary.LittleEndian.Uint32(b[8:12])
	h.Command = binary.LittleEndian.Uint16(b[12:14])
	h.Credits = binary.LittleEndian.Uint16(b[14:16])
	h.Flags = binary.LittleEndian.Uint32(b[16:20])
	h.NextCommand = binary.LittleEndian.Uint32(b[20:24])
	h.MessageID = binary.LittleEndian.Uint64(b[24:32])
	if h.Flags&FlagAsyncCommand != 0 {
		h.AsyncID = binary.LittleEndian.Uint64(b[32:40])
	} else {
		h.TreeID = binary.LittleEndian.Uint32(b[36:40])
	}
	h.SessionID = binary.LittleEndian.Uint64(b[40:48])
	copy(h.Signature[:], b[48:64])
	return h, nil
}

// FileID is the 16-byte SMB2 file identifier (Persistent + Volatile LE).
type FileID struct {
	Persistent uint64
	Volatile   uint64
}

func (f FileID) IsSentinel() bool {
	return f.Persistent == ^uint64(0) && f.Volatile == ^uint64(0)
}

func (f FileID) Bytes() [16]byte {
	var out [16]byte
	binary.LittleEndian.PutUint64(out[0:8], f.Persistent)
	binary.LittleEndian.PutUint64(out[8:16], f.Volatile)
	return out
}

func DecodeFileID(b []byte) FileID {
	if len(b) < 16 {
		return FileID{}
	}
	return FileID{
		Persistent: binary.LittleEndian.Uint64(b[0:8]),
		Volatile:   binary.LittleEndian.Uint64(b[8:16]),
	}
}

func (f FileID) String() string {
	return fmt.Sprintf("%016X-%016X", f.Persistent, f.Volatile)
}

// BuildPacket concatenates a 64-byte header and command body.
func BuildPacket(h Header, body []byte) []byte {
	out := make([]byte, SMB2HeaderSize+len(body))
	copy(out[:SMB2HeaderSize], EncodeHeader(h))
	copy(out[SMB2HeaderSize:], body)
	return out
}

// Align8 rounds n up to the next multiple of 8.
func Align8(n int) int {
	if rem := n % 8; rem != 0 {
		return n + (8 - rem)
	}
	return n
}

// JoinCompound packs one or more SMB2 packets into a single compounded payload
// with 8-byte alignment and NextCommand offsets populated (MS-SMB2 §3.2.4.1.4).
func JoinCompound(packets [][]byte) []byte {
	if len(packets) == 0 {
		return nil
	}
	if len(packets) == 1 {
		out := make([]byte, len(packets[0]))
		copy(out, packets[0])
		if len(out) >= SMB2HeaderSize {
			binary.LittleEndian.PutUint32(out[20:24], 0)
		}
		return out
	}
	var out []byte
	for i, p := range packets {
		cp := make([]byte, len(p))
		copy(cp, p)
		if i < len(packets)-1 {
			aligned := Align8(len(cp))
			if len(cp) >= SMB2HeaderSize {
				binary.LittleEndian.PutUint32(cp[20:24], uint32(aligned))
			}
			out = append(out, cp...)
			if pad := aligned - len(cp); pad > 0 {
				out = append(out, make([]byte, pad)...)
			}
		} else {
			if len(cp) >= SMB2HeaderSize {
				binary.LittleEndian.PutUint32(cp[20:24], 0)
			}
			out = append(out, cp...)
		}
	}
	return out
}

// SplitCompound slices a NetBIOS payload into individual SMB2 packet slices
// following NextCommand offsets. Guards against loops and out-of-bounds offsets.
func SplitCompound(payload []byte) ([][]byte, error) {
	if len(payload) < SMB2HeaderSize {
		return nil, fmt.Errorf(core.Tr("SMB2 载荷过短: %d < 64", "SMB2 payload too short: %d < 64"), len(payload))
	}
	var parts [][]byte
	off := 0
	for count := 0; count < 128; count++ {
		if off+SMB2HeaderSize > len(payload) {
			return nil, errors.New(core.Tr("复合链偏移越界", "compound NextCommand offset out of range"))
		}
		nextCmd := int(binary.LittleEndian.Uint32(payload[off+20 : off+24]))
		if nextCmd == 0 {
			parts = append(parts, payload[off:])
			return parts, nil
		}
		if nextCmd < SMB2HeaderSize || off+nextCmd > len(payload) {
			return nil, fmt.Errorf(core.Tr("非法 NextCommand 偏移: %d", "invalid NextCommand offset: %d"), nextCmd)
		}
		parts = append(parts, payload[off:off+nextCmd])
		off += nextCmd
	}
	return nil, errors.New(core.Tr("复合链长度超过上限", "compound chain length limit exceeded"))
}

// ==================== Command Payload Encoders ====================

// ErrorResponseBody encodes MS-SMB2 §2.2.2 error response (9 bytes).
func ErrorResponseBody() []byte {
	b := make([]byte, 9)
	binary.LittleEndian.PutUint16(b[0:2], 9)
	return b
}

// NegotiateContext models an SMB 3.1.1 negotiate context TLV.
type NegotiateContext struct {
	Type uint16
	Data []byte
}

func EncodeNegotiateContexts(ctxs []NegotiateContext) []byte {
	var out []byte
	for i, c := range ctxs {
		var hdr [8]byte
		binary.LittleEndian.PutUint16(hdr[0:2], c.Type)
		binary.LittleEndian.PutUint16(hdr[2:4], uint16(len(c.Data)))
		out = append(out, hdr[:]...)
		out = append(out, c.Data...)
		if i < len(ctxs)-1 {
			if pad := Align8(len(out)) - len(out); pad > 0 {
				out = append(out, make([]byte, pad)...)
			}
		}
	}
	return out
}

func DecodeNegotiateContexts(buf []byte, count int) []NegotiateContext {
	var ctxs []NegotiateContext
	off := 0
	for i := 0; i < count && off+8 <= len(buf); i++ {
		ct := binary.LittleEndian.Uint16(buf[off : off+2])
		dl := int(binary.LittleEndian.Uint16(buf[off+2 : off+4]))
		off += 8
		if off+dl > len(buf) {
			break
		}
		data := make([]byte, dl)
		copy(data, buf[off:off+dl])
		ctxs = append(ctxs, NegotiateContext{Type: ct, Data: data})
		off = Align8(off + dl)
	}
	return ctxs
}

func EncodePreauthContext(salt []byte) NegotiateContext {
	d := make([]byte, 4+2+len(salt))
	binary.LittleEndian.PutUint16(d[0:2], 1)                 // HashAlgorithmCount
	binary.LittleEndian.PutUint16(d[2:4], uint16(len(salt))) // SaltLength
	binary.LittleEndian.PutUint16(d[4:6], HashAlgSHA512)
	copy(d[6:], salt)
	return NegotiateContext{Type: NegCtxPreauthIntegrity, Data: d}
}

func EncodeEncryptionContext(ciphers []uint16) NegotiateContext {
	d := make([]byte, 2+2*len(ciphers))
	binary.LittleEndian.PutUint16(d[0:2], uint16(len(ciphers)))
	for i, c := range ciphers {
		binary.LittleEndian.PutUint16(d[2+i*2:4+i*2], c)
	}
	return NegotiateContext{Type: NegCtxEncryption, Data: d}
}

func EncodeNegotiateReq(dialects []uint16, clientGUID [16]byte, secMode uint16, ctxs []NegotiateContext) []byte {
	fixed := 36 + len(dialects)*2
	var ctxOffset int
	var ctxBytes []byte
	var pad int
	if len(ctxs) > 0 {
		pad = Align8(SMB2HeaderSize+fixed) - (SMB2HeaderSize + fixed)
		ctxOffset = SMB2HeaderSize + fixed + pad
		ctxBytes = EncodeNegotiateContexts(ctxs)
	}
	b := make([]byte, fixed+pad+len(ctxBytes))
	binary.LittleEndian.PutUint16(b[0:2], 36)
	binary.LittleEndian.PutUint16(b[2:4], uint16(len(dialects)))
	binary.LittleEndian.PutUint16(b[4:6], secMode)
	binary.LittleEndian.PutUint32(b[8:12], CapLargeMTU)
	copy(b[12:28], clientGUID[:])
	if len(ctxs) > 0 {
		binary.LittleEndian.PutUint32(b[28:32], uint32(ctxOffset))
		binary.LittleEndian.PutUint16(b[32:34], uint16(len(ctxs)))
	}
	for i, d := range dialects {
		binary.LittleEndian.PutUint16(b[36+i*2:38+i*2], d)
	}
	if len(ctxBytes) > 0 {
		copy(b[fixed+pad:], ctxBytes)
	}
	return b
}

func EncodeNegotiateResp(dialect, secMode uint16, serverGUID [16]byte, caps, maxSize uint32, secBuf []byte, ctxs []NegotiateContext) []byte {
	secOff := SMB2HeaderSize + 64
	secEnd := secOff + len(secBuf)
	var pad int
	var ctxOff int
	var ctxBytes []byte
	if len(ctxs) > 0 && dialect == Dialect311 {
		pad = Align8(secEnd) - secEnd
		ctxOff = secEnd + pad
		ctxBytes = EncodeNegotiateContexts(ctxs)
	}
	b := make([]byte, 64+len(secBuf)+pad+len(ctxBytes))
	binary.LittleEndian.PutUint16(b[0:2], 65)
	binary.LittleEndian.PutUint16(b[2:4], secMode)
	binary.LittleEndian.PutUint16(b[4:6], dialect)
	if len(ctxs) > 0 && dialect == Dialect311 {
		binary.LittleEndian.PutUint16(b[6:8], uint16(len(ctxs)))
	}
	copy(b[8:24], serverGUID[:])
	binary.LittleEndian.PutUint32(b[24:28], caps)
	binary.LittleEndian.PutUint32(b[28:32], maxSize)
	binary.LittleEndian.PutUint32(b[32:36], maxSize)
	binary.LittleEndian.PutUint32(b[36:40], maxSize)
	nowFT := uint64(timeToFiletime(time.Now()))
	binary.LittleEndian.PutUint64(b[40:48], nowFT)
	binary.LittleEndian.PutUint64(b[48:56], nowFT)
	if len(secBuf) > 0 {
		binary.LittleEndian.PutUint16(b[56:58], uint16(secOff))
		binary.LittleEndian.PutUint16(b[58:60], uint16(len(secBuf)))
		copy(b[64:], secBuf)
	}
	if len(ctxBytes) > 0 {
		binary.LittleEndian.PutUint32(b[60:64], uint32(ctxOff))
		copy(b[64+len(secBuf)+pad:], ctxBytes)
	}
	return b
}

func EncodeSessionSetupReq(secBuf []byte, prevSessionID uint64) []byte {
	secOff := SMB2HeaderSize + 24
	b := make([]byte, 24+len(secBuf))
	binary.LittleEndian.PutUint16(b[0:2], 25)
	b[3] = byte(SecModeSigningEnabled)
	if len(secBuf) > 0 {
		binary.LittleEndian.PutUint16(b[12:14], uint16(secOff))
		binary.LittleEndian.PutUint16(b[14:16], uint16(len(secBuf)))
		copy(b[24:], secBuf)
	}
	binary.LittleEndian.PutUint64(b[16:24], prevSessionID)
	return b
}

func EncodeSessionSetupResp(sessionFlags uint16, secBuf []byte) []byte {
	secOff := SMB2HeaderSize + 8
	b := make([]byte, 8+len(secBuf))
	binary.LittleEndian.PutUint16(b[0:2], 9)
	binary.LittleEndian.PutUint16(b[2:4], sessionFlags)
	if len(secBuf) > 0 {
		binary.LittleEndian.PutUint16(b[4:6], uint16(secOff))
		binary.LittleEndian.PutUint16(b[6:8], uint16(len(secBuf)))
		copy(b[8:], secBuf)
	}
	return b
}

func EncodeLogoffOrEchoBody() []byte {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint16(b[0:2], 4)
	return b
}

func EncodeTreeConnectReq(uncPath string) []byte {
	pb := encodeUTF16LE(uncPath)
	b := make([]byte, 8+len(pb))
	binary.LittleEndian.PutUint16(b[0:2], 9)
	binary.LittleEndian.PutUint16(b[4:6], uint16(SMB2HeaderSize+8))
	binary.LittleEndian.PutUint16(b[6:8], uint16(len(pb)))
	copy(b[8:], pb)
	return b
}

func EncodeTreeConnectResp(shareType uint8, shareFlags, caps, maximalAccess uint32) []byte {
	b := make([]byte, 16)
	binary.LittleEndian.PutUint16(b[0:2], 16)
	b[2] = shareType
	binary.LittleEndian.PutUint32(b[4:8], shareFlags)
	binary.LittleEndian.PutUint32(b[8:12], caps)
	binary.LittleEndian.PutUint32(b[12:16], maximalAccess)
	return b
}

func EncodeCreateReq(path string, desiredAccess, fileAttrs, shareAccess, disposition, options uint32) []byte {
	nb := encodeUTF16LE(path)
	if len(nb) == 0 {
		// MS-SMB2 §2.2.13 allows empty name (root of share) with 1-byte buffer placeholder.
		b := make([]byte, 57)
		binary.LittleEndian.PutUint16(b[0:2], 57)
		binary.LittleEndian.PutUint32(b[4:8], 2) // Impersonation = Impersonation
		binary.LittleEndian.PutUint32(b[24:28], desiredAccess)
		binary.LittleEndian.PutUint32(b[28:32], fileAttrs)
		binary.LittleEndian.PutUint32(b[32:36], shareAccess)
		binary.LittleEndian.PutUint32(b[36:40], disposition)
		binary.LittleEndian.PutUint32(b[40:44], options)
		binary.LittleEndian.PutUint16(b[44:46], uint16(SMB2HeaderSize+56))
		return b
	}
	b := make([]byte, 56+len(nb))
	binary.LittleEndian.PutUint16(b[0:2], 57)
	binary.LittleEndian.PutUint32(b[4:8], 2) // Impersonation = Impersonation
	binary.LittleEndian.PutUint32(b[24:28], desiredAccess)
	binary.LittleEndian.PutUint32(b[28:32], fileAttrs)
	binary.LittleEndian.PutUint32(b[32:36], shareAccess)
	binary.LittleEndian.PutUint32(b[36:40], disposition)
	binary.LittleEndian.PutUint32(b[40:44], options)
	binary.LittleEndian.PutUint16(b[44:46], uint16(SMB2HeaderSize+56))
	binary.LittleEndian.PutUint16(b[46:48], uint16(len(nb)))
	copy(b[56:], nb)
	return b
}

func EncodeCreateResp(action uint32, ctime, atime, wtime, chgtime time.Time, allocSize, eof uint64, attrs uint32, fid FileID) []byte {
	b := make([]byte, 88)
	binary.LittleEndian.PutUint16(b[0:2], 89)
	binary.LittleEndian.PutUint32(b[4:8], action)
	binary.LittleEndian.PutUint64(b[8:16], uint64(timeToFiletime(ctime)))
	binary.LittleEndian.PutUint64(b[16:24], uint64(timeToFiletime(atime)))
	binary.LittleEndian.PutUint64(b[24:32], uint64(timeToFiletime(wtime)))
	binary.LittleEndian.PutUint64(b[32:40], uint64(timeToFiletime(chgtime)))
	binary.LittleEndian.PutUint64(b[40:48], allocSize)
	binary.LittleEndian.PutUint64(b[48:56], eof)
	binary.LittleEndian.PutUint32(b[56:60], attrs)
	fb := fid.Bytes()
	copy(b[64:80], fb[:])
	return b
}

func EncodeCloseReq(fid FileID, flags uint16) []byte {
	b := make([]byte, 24)
	binary.LittleEndian.PutUint16(b[0:2], 24)
	binary.LittleEndian.PutUint16(b[2:4], flags)
	fb := fid.Bytes()
	copy(b[8:24], fb[:])
	return b
}

func EncodeCloseResp(flags uint16, ctime, atime, wtime, chgtime time.Time, allocSize, eof uint64, attrs uint32) []byte {
	b := make([]byte, 60)
	binary.LittleEndian.PutUint16(b[0:2], 60)
	binary.LittleEndian.PutUint16(b[2:4], flags)
	binary.LittleEndian.PutUint64(b[8:16], uint64(timeToFiletime(ctime)))
	binary.LittleEndian.PutUint64(b[16:24], uint64(timeToFiletime(atime)))
	binary.LittleEndian.PutUint64(b[24:32], uint64(timeToFiletime(wtime)))
	binary.LittleEndian.PutUint64(b[32:40], uint64(timeToFiletime(chgtime)))
	binary.LittleEndian.PutUint64(b[40:48], allocSize)
	binary.LittleEndian.PutUint64(b[48:56], eof)
	binary.LittleEndian.PutUint32(b[56:60], attrs)
	return b
}

func EncodeFlushReq(fid FileID) []byte {
	b := make([]byte, 24)
	binary.LittleEndian.PutUint16(b[0:2], 24)
	fb := fid.Bytes()
	copy(b[8:24], fb[:])
	return b
}

func EncodeReadReq(fid FileID, offset uint64, length uint32) []byte {
	b := make([]byte, 49)
	binary.LittleEndian.PutUint16(b[0:2], 49)
	b[2] = SMB2HeaderSize + 16 // Padding
	binary.LittleEndian.PutUint32(b[4:8], length)
	binary.LittleEndian.PutUint64(b[8:16], offset)
	fb := fid.Bytes()
	copy(b[16:32], fb[:])
	return b
}

func EncodeReadResp(data []byte) []byte {
	b := make([]byte, 16+len(data))
	binary.LittleEndian.PutUint16(b[0:2], 17)
	b[2] = byte(SMB2HeaderSize + 16) // DataOffset = 80
	binary.LittleEndian.PutUint32(b[4:8], uint32(len(data)))
	copy(b[16:], data)
	return b
}

func EncodeWriteReq(fid FileID, offset uint64, data []byte) []byte {
	b := make([]byte, 48+len(data))
	binary.LittleEndian.PutUint16(b[0:2], 49)
	binary.LittleEndian.PutUint16(b[2:4], uint16(SMB2HeaderSize+48)) // DataOffset
	binary.LittleEndian.PutUint32(b[4:8], uint32(len(data)))
	binary.LittleEndian.PutUint64(b[8:16], offset)
	fb := fid.Bytes()
	copy(b[16:32], fb[:])
	copy(b[48:], data)
	return b
}

func EncodeWriteResp(count uint32) []byte {
	b := make([]byte, 16)
	binary.LittleEndian.PutUint16(b[0:2], 17)
	binary.LittleEndian.PutUint32(b[4:8], count)
	return b
}

func EncodeQueryDirReq(fid FileID, infoClass, flags uint8, pattern string, maxOut uint32) []byte {
	pb := encodeUTF16LE(pattern)
	if len(pb) == 0 {
		pb = encodeUTF16LE("*")
	}
	b := make([]byte, 32+len(pb))
	binary.LittleEndian.PutUint16(b[0:2], 33)
	b[2] = infoClass
	b[3] = flags
	fb := fid.Bytes()
	copy(b[8:24], fb[:])
	binary.LittleEndian.PutUint16(b[24:26], uint16(SMB2HeaderSize+32))
	binary.LittleEndian.PutUint16(b[26:28], uint16(len(pb)))
	binary.LittleEndian.PutUint32(b[28:32], maxOut)
	copy(b[32:], pb)
	return b
}

func EncodeQueryDirResp(buf []byte) []byte {
	b := make([]byte, 8+len(buf))
	binary.LittleEndian.PutUint16(b[0:2], 9)
	binary.LittleEndian.PutUint16(b[2:4], uint16(SMB2HeaderSize+8))
	binary.LittleEndian.PutUint32(b[4:8], uint32(len(buf)))
	copy(b[8:], buf)
	return b
}

func EncodeQueryInfoReq(fid FileID, infoType, infoClass uint8, maxOut uint32) []byte {
	b := make([]byte, 41)
	binary.LittleEndian.PutUint16(b[0:2], 41)
	b[2] = infoType
	b[3] = infoClass
	binary.LittleEndian.PutUint32(b[4:8], maxOut)
	fb := fid.Bytes()
	copy(b[24:40], fb[:])
	return b
}

func EncodeQueryInfoResp(buf []byte) []byte {
	b := make([]byte, 8+len(buf))
	binary.LittleEndian.PutUint16(b[0:2], 9)
	binary.LittleEndian.PutUint16(b[2:4], uint16(SMB2HeaderSize+8))
	binary.LittleEndian.PutUint32(b[4:8], uint32(len(buf)))
	copy(b[8:], buf)
	return b
}

func EncodeSetInfoReq(fid FileID, infoType, infoClass uint8, buf []byte) []byte {
	b := make([]byte, 32+len(buf))
	binary.LittleEndian.PutUint16(b[0:2], 33)
	b[2] = infoType
	b[3] = infoClass
	binary.LittleEndian.PutUint32(b[4:8], uint32(len(buf)))
	binary.LittleEndian.PutUint16(b[8:10], uint16(SMB2HeaderSize+32))
	fb := fid.Bytes()
	copy(b[16:32], fb[:])
	copy(b[32:], buf)
	return b
}

func EncodeSetInfoResp() []byte {
	b := make([]byte, 2)
	binary.LittleEndian.PutUint16(b[0:2], 2)
	return b
}

func EncodeRenameInfoType2(newName string, replaceIfExists bool) []byte {
	nb := encodeUTF16LE(newName)
	b := make([]byte, 20+len(nb))
	if replaceIfExists {
		b[0] = 1
	}
	binary.LittleEndian.PutUint32(b[16:20], uint32(len(nb)))
	copy(b[20:], nb)
	return b
}

func EncodeDispositionInfo(deleteOnClose bool) []byte {
	if deleteOnClose {
		return []byte{1}
	}
	return []byte{0}
}

func EncodeFileBasicInfo(ctime, atime, wtime, chgtime time.Time, attrs uint32) []byte {
	b := make([]byte, 40)
	binary.LittleEndian.PutUint64(b[0:8], uint64(timeToFiletime(ctime)))
	binary.LittleEndian.PutUint64(b[8:16], uint64(timeToFiletime(atime)))
	binary.LittleEndian.PutUint64(b[16:24], uint64(timeToFiletime(wtime)))
	binary.LittleEndian.PutUint64(b[24:32], uint64(timeToFiletime(chgtime)))
	binary.LittleEndian.PutUint32(b[32:36], attrs)
	return b
}

func EncodeFileStandardInfo(allocSize, eof uint64, links uint32, deletePending, isDir bool) []byte {
	b := make([]byte, 24)
	binary.LittleEndian.PutUint64(b[0:8], allocSize)
	binary.LittleEndian.PutUint64(b[8:16], eof)
	binary.LittleEndian.PutUint32(b[16:20], links)
	if deletePending {
		b[20] = 1
	}
	if isDir {
		b[21] = 1
	}
	return b
}

func EncodeFileFsVolumeInfo(label string, serial uint32) []byte {
	lb := encodeUTF16LE(label)
	b := make([]byte, 18+len(lb))
	binary.LittleEndian.PutUint64(b[0:8], uint64(timeToFiletime(time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC))))
	binary.LittleEndian.PutUint32(b[8:12], serial)
	binary.LittleEndian.PutUint32(b[12:16], uint32(len(lb)))
	copy(b[18:], lb)
	return b
}

func EncodeFileFsSizeInfo(totalUnits, availUnits uint64, secPerUnit, bytesPerSec uint32) []byte {
	b := make([]byte, 24)
	binary.LittleEndian.PutUint64(b[0:8], totalUnits)
	binary.LittleEndian.PutUint64(b[8:16], availUnits)
	binary.LittleEndian.PutUint32(b[16:20], secPerUnit)
	binary.LittleEndian.PutUint32(b[20:24], bytesPerSec)
	return b
}

func EncodeFileFsFullSizeInfo(totalUnits, callerAvail, actualAvail uint64, secPerUnit, bytesPerSec uint32) []byte {
	b := make([]byte, 32)
	binary.LittleEndian.PutUint64(b[0:8], totalUnits)
	binary.LittleEndian.PutUint64(b[8:16], callerAvail)
	binary.LittleEndian.PutUint64(b[16:24], actualAvail)
	binary.LittleEndian.PutUint32(b[24:28], secPerUnit)
	binary.LittleEndian.PutUint32(b[28:32], bytesPerSec)
	return b
}

func EncodeFileFsAttributeInfo(fsName string) []byte {
	nb := encodeUTF16LE(fsName)
	b := make([]byte, 12+len(nb))
	binary.LittleEndian.PutUint32(b[0:4], 0x0000000F) // case preserving/unicode/persistent ACLs
	binary.LittleEndian.PutUint32(b[4:8], 255)
	binary.LittleEndian.PutUint32(b[8:12], uint32(len(nb)))
	copy(b[12:], nb)
	return b
}

func EncodeFileFsDeviceInfo() []byte {
	b := make([]byte, 8)
	binary.LittleEndian.PutUint32(b[0:4], 7) // FILE_DEVICE_DISK
	binary.LittleEndian.PutUint32(b[4:8], 0x20)
	return b
}

// DirEntry holds metadata used to encode QueryDirectory entries.
type DirEntry struct {
	Name      string
	IsDir     bool
	Size      uint64
	FileID    uint64
	ModTime   time.Time
	Attrs     uint32
}

func allocSizeFor(sz uint64) uint64 {
	if sz == 0 {
		return 0
	}
	return ((sz + 4095) / 4096) * 4096
}

func EncodeDirEntries(entries []DirEntry, infoClass uint8, maxOut uint32) []byte {
	if len(entries) == 0 {
		return nil
	}
	var out []byte
	lastStart := -1
	for _, e := range entries {
		nb := encodeUTF16LE(e.Name)
		var rec []byte
		ctime := uint64(timeToFiletime(e.ModTime))
		alloc := allocSizeFor(e.Size)
		attrs := e.Attrs
		if attrs == 0 {
			if e.IsDir {
				attrs = FileAttrDirectory
			} else {
				attrs = FileAttrNormal
			}
		}
		switch infoClass {
		case FileNamesInformation:
			rec = make([]byte, 12+len(nb))
			binary.LittleEndian.PutUint32(rec[8:12], uint32(len(nb)))
			copy(rec[12:], nb)
		case FileFullDirectoryInformation:
			rec = make([]byte, 68+len(nb))
			binary.LittleEndian.PutUint64(rec[8:16], ctime)
			binary.LittleEndian.PutUint64(rec[16:24], ctime)
			binary.LittleEndian.PutUint64(rec[24:32], ctime)
			binary.LittleEndian.PutUint64(rec[32:40], ctime)
			binary.LittleEndian.PutUint64(rec[40:48], e.Size)
			binary.LittleEndian.PutUint64(rec[48:56], alloc)
			binary.LittleEndian.PutUint32(rec[56:60], attrs)
			binary.LittleEndian.PutUint32(rec[60:64], uint32(len(nb)))
			copy(rec[68:], nb)
		case FileBothDirectoryInformation:
			rec = make([]byte, 96+len(nb))
			binary.LittleEndian.PutUint64(rec[8:16], ctime)
			binary.LittleEndian.PutUint64(rec[16:24], ctime)
			binary.LittleEndian.PutUint64(rec[24:32], ctime)
			binary.LittleEndian.PutUint64(rec[32:40], ctime)
			binary.LittleEndian.PutUint64(rec[40:48], e.Size)
			binary.LittleEndian.PutUint64(rec[48:56], alloc)
			binary.LittleEndian.PutUint32(rec[56:60], attrs)
			binary.LittleEndian.PutUint32(rec[60:64], uint32(len(nb)))
			copy(rec[96:], nb)
		case FileIdBothDirectoryInformation:
			rec = make([]byte, 104+len(nb))
			binary.LittleEndian.PutUint64(rec[8:16], ctime)
			binary.LittleEndian.PutUint64(rec[16:24], ctime)
			binary.LittleEndian.PutUint64(rec[24:32], ctime)
			binary.LittleEndian.PutUint64(rec[32:40], ctime)
			binary.LittleEndian.PutUint64(rec[40:48], e.Size)
			binary.LittleEndian.PutUint64(rec[48:56], alloc)
			binary.LittleEndian.PutUint32(rec[56:60], attrs)
			binary.LittleEndian.PutUint32(rec[60:64], uint32(len(nb)))
			binary.LittleEndian.PutUint64(rec[96:104], e.FileID)
			copy(rec[104:], nb)
		default: // FileDirectoryInformation (1)
			rec = make([]byte, 64+len(nb))
			binary.LittleEndian.PutUint64(rec[8:16], ctime)
			binary.LittleEndian.PutUint64(rec[16:24], ctime)
			binary.LittleEndian.PutUint64(rec[24:32], ctime)
			binary.LittleEndian.PutUint64(rec[32:40], ctime)
			binary.LittleEndian.PutUint64(rec[40:48], e.Size)
			binary.LittleEndian.PutUint64(rec[48:56], alloc)
			binary.LittleEndian.PutUint32(rec[56:60], attrs)
			binary.LittleEndian.PutUint32(rec[60:64], uint32(len(nb)))
			copy(rec[64:], nb)
		}

		// Align previous entry start->next offset before appending.
		var pad int
		if lastStart >= 0 {
			pad = Align8(len(out)) - len(out)
		}
		if maxOut > 0 && uint32(len(out)+pad+len(rec)) > maxOut && len(out) > 0 {
			break
		}
		if lastStart >= 0 {
			binary.LittleEndian.PutUint32(out[lastStart:lastStart+4], uint32((len(out)+pad)-lastStart))
			if pad > 0 {
				out = append(out, make([]byte, pad)...)
			}
		}
		lastStart = len(out)
		out = append(out, rec...)
	}
	return out
}

func DecodeDirEntries(buf []byte, infoClass uint8) []DirEntryItem {
	var out []DirEntryItem
	off := 0
	for count := 0; count < 4096 && off+12 <= len(buf); count++ {
		nextOff := int(binary.LittleEndian.Uint32(buf[off : off+4]))
		var item DirEntryItem
		switch infoClass {
		case FileNamesInformation:
			nameLen := int(binary.LittleEndian.Uint32(buf[off+8 : off+12]))
			if off+12+nameLen <= len(buf) {
				item.Name = decodeUTF16LE(buf[off+12 : off+12+nameLen])
			}
		default:
			if off+64 > len(buf) {
				return out
			}
			wtime := int64(binary.LittleEndian.Uint64(buf[off+24 : off+32]))
			sz := binary.LittleEndian.Uint64(buf[off+40 : off+48])
			attrs := binary.LittleEndian.Uint32(buf[off+56 : off+60])
			nameLen := int(binary.LittleEndian.Uint32(buf[off+60 : off+64]))
			nameOff := 64
			switch infoClass {
			case FileFullDirectoryInformation:
				nameOff = 68
			case FileBothDirectoryInformation:
				nameOff = 96
			case FileIdBothDirectoryInformation:
				nameOff = 104
				if off+104 <= len(buf) {
					item.FileID = binary.LittleEndian.Uint64(buf[off+96 : off+104])
				}
			}
			if off+nameOff+nameLen > len(buf) {
				return out
			}
			item.Name = decodeUTF16LE(buf[off+nameOff : off+nameOff+nameLen])
			item.Size = sz
			item.Attrs = attrs
			item.IsDir = attrs&FileAttrDirectory != 0
			if t := filetimeToTime(wtime); !t.IsZero() {
				item.ModifiedAt = t.Format("2006-01-02 15:04:05")
			}
		}
		if item.Name != "" {
			out = append(out, item)
		}
		if nextOff == 0 || off+nextOff <= off || off+nextOff > len(buf) {
			break
		}
		off += nextOff
	}
	return out
}
