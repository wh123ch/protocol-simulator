package trdp

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"strings"
)

const (
	ProtocolVersion uint16 = 0x0100
	PDHeaderLen            = 40
	MDHeaderLen            = 116

	MsgPr = "Pr" // PD Request
	MsgPp = "Pp" // PD Reply
	MsgPd = "Pd" // PD Data
	MsgPe = "Pe" // PD Error

	MsgMn = "Mn" // MD Notification (no reply)
	MsgMr = "Mr" // MD Request
	MsgMp = "Mp" // MD Reply (no confirm)
	MsgMq = "Mq" // MD Reply Query (requires confirm Mc)
	MsgMc = "Mc" // MD Confirm
	MsgMe = "Me" // MD Error
)

// PDPacket represents an IEC 61375-2-3 Process Data PDU (40B header, FCS LE @ 36).
type PDPacket struct {
	SeqCounter   uint32
	Version      uint16
	MsgType      string
	ComID        uint32
	EtbTopoCnt   uint32
	OpTrnTopoCnt uint32
	ReplyComID   uint32
	ReplyIP      uint32
	Dataset      []byte
}

// MDPacket represents an IEC 61375-2-3 Message Data PDU (116B header, FCS LE @ 112).
type MDPacket struct {
	SeqCounter   uint32
	Version      uint16
	MsgType      string
	ComID        uint32
	EtbTopoCnt   uint32
	OpTrnTopoCnt uint32
	ReplyStatus  int32
	SessionID    [16]byte
	ReplyTimeout uint32
	SourceURI    string
	DestURI      string
	Dataset      []byte
}

func newSessionID() [16]byte {
	var id [16]byte
	_, _ = rand.Read(id[:])
	return id
}

func paddedLen(n int) int {
	if rem := n % 4; rem != 0 {
		return n + (4 - rem)
	}
	return n
}

func encodePD(p PDPacket) []byte {
	if p.Version == 0 {
		p.Version = ProtocolVersion
	}
	pad := paddedLen(len(p.Dataset))
	buf := make([]byte, PDHeaderLen+pad)
	binary.BigEndian.PutUint32(buf[0:4], p.SeqCounter)
	binary.BigEndian.PutUint16(buf[4:6], p.Version)
	copy(buf[6:8], p.MsgType)
	binary.BigEndian.PutUint32(buf[8:12], p.ComID)
	binary.BigEndian.PutUint32(buf[12:16], p.EtbTopoCnt)
	binary.BigEndian.PutUint32(buf[16:20], p.OpTrnTopoCnt)
	binary.BigEndian.PutUint32(buf[20:24], uint32(len(p.Dataset)))
	// 24..27 reserved = 0
	binary.BigEndian.PutUint32(buf[28:32], p.ReplyComID)
	binary.BigEndian.PutUint32(buf[32:36], p.ReplyIP)
	// IEC 61375-2-3: headerFcs is IEEE 802.3 CRC-32 encoded Little-Endian!
	fcs := crc32.ChecksumIEEE(buf[:36])
	binary.LittleEndian.PutUint32(buf[36:40], fcs)
	copy(buf[PDHeaderLen:], p.Dataset)
	return buf
}

func decodePD(raw []byte) (PDPacket, error) {
	if len(raw) < PDHeaderLen {
		return PDPacket{}, errors.New("TRDP PD 报文不足 40 字节")
	}
	ver := binary.BigEndian.Uint16(raw[4:6])
	if ver != ProtocolVersion {
		return PDPacket{}, fmt.Errorf("TRDP 协议版本不匹配: 0x%04X (期望 0x0100)", ver)
	}
	gotFCS := binary.LittleEndian.Uint32(raw[36:40])
	expFCS := crc32.ChecksumIEEE(raw[:36])
	if gotFCS != expFCS {
		return PDPacket{}, fmt.Errorf("TRDP PD headerFcs CRC32 校验失败: got=0x%08X exp=0x%08X", gotFCS, expFCS)
	}
	dsLen := int(binary.BigEndian.Uint32(raw[20:24]))
	if PDHeaderLen+dsLen > len(raw) {
		return PDPacket{}, errors.New("TRDP PD datasetLength 越界")
	}
	return PDPacket{
		SeqCounter:   binary.BigEndian.Uint32(raw[0:4]),
		Version:      ver,
		MsgType:      string(raw[6:8]),
		ComID:        binary.BigEndian.Uint32(raw[8:12]),
		EtbTopoCnt:   binary.BigEndian.Uint32(raw[12:16]),
		OpTrnTopoCnt: binary.BigEndian.Uint32(raw[16:20]),
		ReplyComID:   binary.BigEndian.Uint32(raw[28:32]),
		ReplyIP:      binary.BigEndian.Uint32(raw[32:36]),
		Dataset:      append([]byte(nil), raw[PDHeaderLen:PDHeaderLen+dsLen]...),
	}, nil
}

func encodeMD(m MDPacket) []byte {
	if m.Version == 0 {
		m.Version = ProtocolVersion
	}
	pad := paddedLen(len(m.Dataset))
	buf := make([]byte, MDHeaderLen+pad)
	binary.BigEndian.PutUint32(buf[0:4], m.SeqCounter)
	binary.BigEndian.PutUint16(buf[4:6], m.Version)
	copy(buf[6:8], m.MsgType)
	binary.BigEndian.PutUint32(buf[8:12], m.ComID)
	binary.BigEndian.PutUint32(buf[12:16], m.EtbTopoCnt)
	binary.BigEndian.PutUint32(buf[16:20], m.OpTrnTopoCnt)
	binary.BigEndian.PutUint32(buf[20:24], uint32(len(m.Dataset)))
	binary.BigEndian.PutUint32(buf[24:28], uint32(m.ReplyStatus))
	copy(buf[28:44], m.SessionID[:])
	binary.BigEndian.PutUint32(buf[44:48], m.ReplyTimeout)
	copy(buf[48:80], []byte(m.SourceURI))
	copy(buf[80:112], []byte(m.DestURI))
	fcs := crc32.ChecksumIEEE(buf[:112])
	binary.LittleEndian.PutUint32(buf[112:116], fcs)
	copy(buf[MDHeaderLen:], m.Dataset)
	return buf
}

func decodeMDHeader(hdr []byte) (MDPacket, uint32, error) {
	if len(hdr) < MDHeaderLen {
		return MDPacket{}, 0, errors.New("TRDP MD 报文头不足 116 字节")
	}
	ver := binary.BigEndian.Uint16(hdr[4:6])
	if ver != ProtocolVersion {
		return MDPacket{}, 0, fmt.Errorf("TRDP 协议版本不匹配: 0x%04X", ver)
	}
	gotFCS := binary.LittleEndian.Uint32(hdr[112:116])
	expFCS := crc32.ChecksumIEEE(hdr[:112])
	if gotFCS != expFCS {
		return MDPacket{}, 0, fmt.Errorf("TRDP MD headerFcs CRC32 校验失败: got=0x%08X exp=0x%08X", gotFCS, expFCS)
	}
	var sid [16]byte
	copy(sid[:], hdr[28:44])
	dsLen := binary.BigEndian.Uint32(hdr[20:24])
	return MDPacket{
		SeqCounter:   binary.BigEndian.Uint32(hdr[0:4]),
		Version:      ver,
		MsgType:      string(hdr[6:8]),
		ComID:        binary.BigEndian.Uint32(hdr[8:12]),
		EtbTopoCnt:   binary.BigEndian.Uint32(hdr[12:16]),
		OpTrnTopoCnt: binary.BigEndian.Uint32(hdr[16:20]),
		ReplyStatus:  int32(binary.BigEndian.Uint32(hdr[24:28])),
		SessionID:    sid,
		ReplyTimeout: binary.BigEndian.Uint32(hdr[44:48]),
		SourceURI:    strings.TrimRight(string(hdr[48:80]), "\x00"),
		DestURI:      strings.TrimRight(string(hdr[80:112]), "\x00"),
	}, dsLen, nil
}

func decodeMD(raw []byte) (MDPacket, error) {
	m, dsLen, err := decodeMDHeader(raw)
	if err != nil {
		return m, err
	}
	if MDHeaderLen+int(dsLen) > len(raw) {
		return m, errors.New("TRDP MD datasetLength 越界")
	}
	m.Dataset = append([]byte(nil), raw[MDHeaderLen:MDHeaderLen+int(dsLen)]...)
	return m, nil
}

func readTCPMD(r io.Reader) (MDPacket, []byte, error) {
	hdr := make([]byte, MDHeaderLen)
	if _, err := io.ReadFull(r, hdr); err != nil {
		return MDPacket{}, nil, err
	}
	m, dsLen, err := decodeMDHeader(hdr)
	if err != nil {
		return m, hdr, err
	}
	if dsLen > 65536 {
		return m, hdr, fmt.Errorf("TRDP MD dataset 过大: %d", dsLen)
	}
	pad := paddedLen(int(dsLen))
	body := make([]byte, pad)
	if pad > 0 {
		if _, err := io.ReadFull(r, body); err != nil {
			return m, hdr, err
		}
	}
	m.Dataset = append([]byte(nil), body[:dsLen]...)
	return m, append(hdr, body...), nil
}

func formatHex(b []byte) string {
	if len(b) > 256 {
		b = b[:256]
	}
	if len(b) == 0 {
		return ""
	}
	var sb strings.Builder
	const h = "0123456789ABCDEF"
	for i, v := range b {
		if i > 0 {
			sb.WriteByte(' ')
		}
		sb.WriteByte(h[v>>4])
		sb.WriteByte(h[v&0x0F])
	}
	return sb.String()
}

func parseHexBytes(s string) ([]byte, error) {
	cleaned := strings.NewReplacer(" ", "", ":", "", "-", "", "\t", "", "\r", "", "\n", "").Replace(strings.TrimSpace(s))
	if cleaned == "" {
		return nil, nil
	}
	if len(cleaned)%2 != 0 {
		return nil, errors.New("十六进制长度必须为偶数")
	}
	return hex.DecodeString(cleaned)
}
