package mc

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"protosim/core"
)

// RandomDevice identifies a single word/dword device address for MC 0403 / 1402.
type RandomDevice struct {
	Device string
	Addr   uint32
	Value  uint32 // used by WriteRandom (uint16 for words, uint32 for dwords)
}

// execExtendedCommand implements Random Read (0x0403) and Random Write (0x1402).
func (s *Server) execExtendedCommand(cmd, subcmd uint16, req []byte) (uint16, []byte, bool) {
	_ = subcmd
	switch cmd {
	case 0x0403: // Read Random (Word + DWord)
		if len(req) < 6 {
			return 0xC059, nil, true
		}
		wCnt := int(req[4])
		dwCnt := int(req[5])
		if len(req) < 6+(wCnt+dwCnt)*4 {
			return 0xC051, nil, true
		}
		s.mu.RLock()
		defer s.mu.RUnlock()
		var out []byte
		pos := 6
		for i := 0; i < wCnt; i++ {
			addr := int(req[pos]) | int(req[pos+1])<<8 | int(req[pos+2])<<16
			dev := req[pos+3]
			pos += 4
			ws, ok := s.words[dev]
			if !ok || addr >= len(ws) {
				return 0xC056, nil, true
			}
			var b [2]byte
			binary.LittleEndian.PutUint16(b[:], ws[addr])
			out = append(out, b[:]...)
		}
		for i := 0; i < dwCnt; i++ {
			addr := int(req[pos]) | int(req[pos+1])<<8 | int(req[pos+2])<<16
			dev := req[pos+3]
			pos += 4
			ws, ok := s.words[dev]
			if !ok || addr+1 >= len(ws) {
				return 0xC056, nil, true
			}
			var b [4]byte
			binary.LittleEndian.PutUint16(b[0:2], ws[addr])
			binary.LittleEndian.PutUint16(b[2:4], ws[addr+1])
			out = append(out, b[:]...)
		}
		return 0, out, true

	case 0x1402: // Write Random (Word + DWord)
		if len(req) < 6 {
			return 0xC059, nil, true
		}
		wCnt := int(req[4])
		dwCnt := int(req[5])
		if len(req) < 6+wCnt*6+dwCnt*8 {
			return 0xC051, nil, true
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		pos := 6
		for i := 0; i < wCnt; i++ {
			addr := int(req[pos]) | int(req[pos+1])<<8 | int(req[pos+2])<<16
			dev := req[pos+3]
			val := binary.LittleEndian.Uint16(req[pos+4 : pos+6])
			pos += 6
			ws, ok := s.words[dev]
			if !ok || addr >= len(ws) {
				return 0xC056, nil, true
			}
			ws[addr] = val
		}
		for i := 0; i < dwCnt; i++ {
			addr := int(req[pos]) | int(req[pos+1])<<8 | int(req[pos+2])<<16
			dev := req[pos+3]
			lo := binary.LittleEndian.Uint16(req[pos+4 : pos+6])
			hi := binary.LittleEndian.Uint16(req[pos+6 : pos+8])
			pos += 8
			ws, ok := s.words[dev]
			if !ok || addr+1 >= len(ws) {
				return 0xC056, nil, true
			}
			ws[addr] = lo
			ws[addr+1] = hi
		}
		return 0, nil, true

	default:
		return 0, nil, false
	}
}

// --- SLMP ASCII 3E/4E Codec & Dispatcher ---

func asciiDevCode(dev byte) string {
	switch dev {
	case DevD:
		return "D*"
	case DevW:
		return "W*"
	case DevR:
		return "R*"
	case DevZR:
		return "ZR"
	case DevM:
		return "M*"
	case DevX:
		return "X*"
	case DevY:
		return "Y*"
	case DevB:
		return "B*"
	default:
		return "D*"
	}
}

func parseASCIIDevCode(code string) byte {
	switch strings.ToUpper(code) {
	case "D*":
		return DevD
	case "W*":
		return DevW
	case "R*":
		return DevR
	case "ZR":
		return DevZR
	case "M*":
		return DevM
	case "X*":
		return DevX
	case "Y*":
		return DevY
	case "B*":
		return DevB
	default:
		return DevD
	}
}

// EncodeASCIIRequest builds a SLMP 3E ("5000") or 4E ("5400") ASCII frame for 0101, 0401, or 1401 word commands.
func EncodeASCIIRequest(is4E bool, serial uint16, cmd, subcmd uint16, dev byte, head uint32, pts uint16, writeVals []uint16) string {
	var body strings.Builder
	fmt.Fprintf(&body, "0010%04X%04X", cmd, subcmd)
	if cmd == 0x0401 || cmd == 0x1401 {
		fmt.Fprintf(&body, "%s%06d%04X", asciiDevCode(dev), head, pts)
		for _, v := range writeVals {
			fmt.Fprintf(&body, "%04X", v)
		}
	}
	payload := body.String()
	route := "00FF03FF00"
	if is4E {
		return fmt.Sprintf("5400%04X0000%s%04X%s", serial, route, len(payload), payload)
	}
	return fmt.Sprintf("5000%s%04X%s", route, len(payload), payload)
}

func (s *Server) processASCIIFrame(peer, frame string) string {
	frame = strings.ToUpper(strings.TrimSpace(frame))
	is4E := strings.HasPrefix(frame, "5400")
	pos := 4
	serial := "0000"
	if is4E {
		if len(frame) < 26 {
			return "D40000000000FF03FF000004C059"
		}
		serial = frame[4:8]
		pos = 12
	}
	if len(frame) < pos+14 {
		return "D00000FF03FF000004C059"
	}
	route := frame[pos : pos+10]
	dlen, err := strconv.ParseUint(frame[pos+10:pos+14], 16, 16)
	if err != nil || len(frame) < pos+14+int(dlen) {
		return "D000" + route + "0004C059"
	}
	data := frame[pos+14 : pos+14+int(dlen)]
	if len(data) < 12 {
		return "D000" + route + "0004C059"
	}
	cmdU, _ := strconv.ParseUint(data[4:8], 16, 16)
	subU, _ := strconv.ParseUint(data[8:12], 16, 16)
	// Convert ASCII command into binary request format expected by execCommand
	binReq := make([]byte, 4)
	binary.LittleEndian.PutUint16(binReq[0:2], uint16(cmdU))
	binary.LittleEndian.PutUint16(binReq[2:4], uint16(subU))
	if cmdU == 0x0401 || cmdU == 0x1401 {
		if len(data) < 24 {
			return "D000" + route + "0004C059"
		}
		dev := parseASCIIDevCode(data[12:14])
		head, _ := strconv.ParseUint(data[14:20], 10, 32)
		pts, _ := strconv.ParseUint(data[20:24], 16, 16)
		binReq = append(binReq, byte(head), byte(head>>8), byte(head>>16), dev, byte(pts), byte(pts>>8))
		if cmdU == 0x1401 {
			hexVals := data[24:]
			for i := 0; i+4 <= len(hexVals); i += 4 {
				v, _ := strconv.ParseUint(hexVals[i:i+4], 16, 16)
				binReq = append(binReq, byte(v), byte(v>>8))
			}
		}
	}
	ec, respData := s.execCommand(peer, binReq)
	var outData strings.Builder
	fmt.Fprintf(&outData, "%04X", ec)
	if cmdU == 0x0401 && subU == 0x0000 {
		for i := 0; i+2 <= len(respData); i += 2 {
			fmt.Fprintf(&outData, "%04X", binary.LittleEndian.Uint16(respData[i:i+2]))
		}
	} else if cmdU == 0x0101 {
		outData.WriteString(strings.ToUpper(hex.EncodeToString(respData)))
	}
	od := outData.String()
	if is4E {
		return fmt.Sprintf("D400%s0000%s%04X%s", serial, route, len(od), od)
	}
	return fmt.Sprintf("D000%s%04X%s", route, len(od), od)
}

func (s *Server) serveASCII(c net.Conn, prefix [2]byte) {
	peer := c.RemoteAddr().String()
	first := true
	for {
		var sub [4]byte
		if first {
			sub[0], sub[1] = prefix[0], prefix[1]
			if _, err := io.ReadFull(c, sub[2:4]); err != nil {
				return
			}
			first = false
		} else {
			if _, err := io.ReadFull(c, sub[:]); err != nil {
				return
			}
		}
		is4E := string(sub[:]) == "5400"
		if !is4E && string(sub[:]) != "5000" {
			return
		}
		var ser [8]byte
		if is4E {
			if _, err := io.ReadFull(c, ser[:]); err != nil {
				return
			}
		}
		var hdr [14]byte // route(10) + dataLen(4)
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return
		}
		dl, err := strconv.ParseUint(string(hdr[10:14]), 16, 16)
		if err != nil || dl > 32768 {
			return
		}
		body := make([]byte, dl)
		if _, err := io.ReadFull(c, body); err != nil {
			return
		}
		var full strings.Builder
		full.Write(sub[:])
		if is4E {
			full.Write(ser[:])
		}
		full.Write(hdr[:])
		full.Write(body)
		resp := s.processASCIIFrame(peer, full.String())
		_, _ = c.Write([]byte(resp))
	}
}

// --- UDP Transport Server ---

func (s *Server) ListenUDP(addr string) (*net.UDPConn, error) {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	uc, err := net.ListenUDP("udp", ua)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	if s.stopCh == nil {
		s.stopCh = make(chan struct{})
	}
	s.uconn = uc
	ch := s.stopCh
	s.mu.Unlock()
	s.wg.Add(1)
	go s.udpLoop(uc, ch)
	return uc, nil
}

func (s *Server) udpLoop(uc *net.UDPConn, stopCh chan struct{}) {
	defer s.wg.Done()
	buf := make([]byte, 4096)
	for {
		n, remote, err := uc.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				continue
			}
		}
		raw := buf[:n]
		if n >= 4 && ((raw[0] == '5' && raw[1] == '0') || (raw[0] == '5' && raw[1] == '4')) {
			resp := s.processASCIIFrame(remote.String(), string(raw))
			_, _ = uc.WriteToUDP([]byte(resp), remote)
			continue
		}
		if n < 15 {
			continue
		}
		is4E := raw[0] == 0x54 && raw[1] == 0x00
		off := 2
		if is4E {
			off = 6
		}
		if n < off+9 {
			continue
		}
		route := raw[off : off+5]
		ec, rdata := s.execCommand(remote.String(), raw[off+9:])
		var resp []byte
		if is4E {
			resp = append(resp, 0xD4, 0x00, raw[2], raw[3], raw[4], raw[5])
		} else {
			resp = append(resp, 0xD0, 0x00)
		}
		resp = append(resp, route...)
		var dl, ecb [2]byte
		binary.LittleEndian.PutUint16(dl[:], uint16(2+len(rdata)))
		binary.LittleEndian.PutUint16(ecb[:], ec)
		resp = append(resp, dl[:]...)
		resp = append(resp, ecb[:]...)
		resp = append(resp, rdata...)
		_, _ = uc.WriteToUDP(resp, remote)
		if s.host != nil {
			s.host.Log(core.FrameLog{Time: time.Now().Format("15:04:05.000"), Direction: core.DirTX, Peer: remote.String(), FC: fmt.Sprintf("EC=%04X", ec), Summary: fmt.Sprintf("UDP EndCode=0x%04X len=%d", ec, len(rdata)), RawHex: strings.ToUpper(hex.EncodeToString(resp)), Fields: DescribeCommandFields(raw[off+9:]), IsError: ec != 0})
		}
	}
}

// --- Client extension methods ---

func (c *Client) ReadRandom(words, dwords []RandomDevice) ([]uint16, []uint32, error) {
	p := []byte{byte(len(words)), byte(len(dwords))}
	for _, w := range words {
		dev, _ := parseDeviceCode(w.Device)
		p = append(p, byte(w.Addr), byte(w.Addr>>8), byte(w.Addr>>16), dev)
	}
	for _, d := range dwords {
		dev, _ := parseDeviceCode(d.Device)
		p = append(p, byte(d.Addr), byte(d.Addr>>8), byte(d.Addr>>16), dev)
	}
	data, err := c.exchange(0x0403, 0x0000, p)
	if err != nil {
		return nil, nil, err
	}
	if len(data) < len(words)*2+len(dwords)*4 {
		return nil, nil, errors.New(core.Tr("MC 0403 应答长度不足", "MC 0403 response too short"))
	}
	wOut := make([]uint16, len(words))
	pos := 0
	for i := range wOut {
		wOut[i] = binary.LittleEndian.Uint16(data[pos : pos+2])
		pos += 2
	}
	dwOut := make([]uint32, len(dwords))
	for i := range dwOut {
		dwOut[i] = binary.LittleEndian.Uint32(data[pos : pos+4])
		pos += 4
	}
	return wOut, dwOut, nil
}

func (c *Client) WriteRandom(words, dwords []RandomDevice) error {
	p := []byte{byte(len(words)), byte(len(dwords))}
	for _, w := range words {
		dev, _ := parseDeviceCode(w.Device)
		p = append(p, byte(w.Addr), byte(w.Addr>>8), byte(w.Addr>>16), dev, byte(w.Value), byte(w.Value>>8))
	}
	for _, d := range dwords {
		dev, _ := parseDeviceCode(d.Device)
		p = append(p, byte(d.Addr), byte(d.Addr>>8), byte(d.Addr>>16), dev, byte(d.Value), byte(d.Value>>8), byte(d.Value>>16), byte(d.Value>>24))
	}
	_, err := c.exchange(0x1402, 0x0000, p)
	return err
}

// ExchangeASCIIUDP sends a single ASCII 3E/4E frame over UDP and returns the response string.
func ExchangeASCIIUDP(addr string, is4E bool, cmd, subcmd uint16, dev byte, head uint32, pts uint16, writeVals []uint16) (string, error) {
	conn, err := net.DialTimeout("udp", addr, 2*time.Second)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	req := EncodeASCIIRequest(is4E, 1, cmd, subcmd, dev, head, pts, writeVals)
	if _, err := conn.Write([]byte(req)); err != nil {
		return "", err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return "", err
	}
	return string(buf[:n]), nil
}
