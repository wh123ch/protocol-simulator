package quic

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"protosim/core"
)

func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func tlsLevelToEnc(lvl tls.QUICEncryptionLevel) EncLevel {
	switch lvl {
	case tls.QUICEncryptionLevelInitial:
		return EncInitial
	case tls.QUICEncryptionLevelEarly:
		return Enc0RTT
	case tls.QUICEncryptionLevelHandshake:
		return EncHandshake
	case tls.QUICEncryptionLevelApplication:
		return EncApplication
	default:
		return EncApplication
	}
}

func encToTLSLevel(lvl EncLevel) tls.QUICEncryptionLevel {
	switch lvl {
	case EncInitial:
		return tls.QUICEncryptionLevelInitial
	case Enc0RTT:
		return tls.QUICEncryptionLevelEarly
	case EncHandshake:
		return tls.QUICEncryptionLevelHandshake
	default:
		return tls.QUICEncryptionLevelApplication
	}
}

type byteChunk struct {
	offset uint64
	data   []byte
}

// byteReassembler reconstructs an ordered byte stream (CRYPTO or STREAM) from out-of-order chunks.
type byteReassembler struct {
	nextOffset uint64
	chunks     []byteChunk
	finKnown   bool
	finalSize  uint64
	delivered  bool
	buf        []byte // contiguous unconsumed bytes (for STREAM)
}

func (r *byteReassembler) push(offset uint64, data []byte, fin bool) (contiguous []byte, gotFin bool) {
	if fin {
		r.finKnown = true
		r.finalSize = offset + uint64(len(data))
	}
	if len(data) > 0 {
		end := offset + uint64(len(data))
		if end > r.nextOffset {
			if offset < r.nextOffset {
				data = data[r.nextOffset-offset:]
				offset = r.nextOffset
			}
			cp := append([]byte(nil), data...)
			r.chunks = append(r.chunks, byteChunk{offset: offset, data: cp})
			sort.Slice(r.chunks, func(i, j int) bool { return r.chunks[i].offset < r.chunks[j].offset })
			for len(r.chunks) > 0 {
				c := r.chunks[0]
				if c.offset > r.nextOffset {
					break
				}
				cEnd := c.offset + uint64(len(c.data))
				if cEnd <= r.nextOffset {
					r.chunks = r.chunks[1:]
					continue
				}
				slice := c.data[r.nextOffset-c.offset:]
				contiguous = append(contiguous, slice...)
				r.buf = append(r.buf, slice...)
				r.nextOffset += uint64(len(slice))
				r.chunks = r.chunks[1:]
			}
		}
	}
	if r.finKnown && !r.delivered && r.nextOffset >= r.finalSize {
		r.delivered = true
		gotFin = true
	}
	return contiguous, gotFin
}

func (r *byteReassembler) takeAll() []byte {
	out := r.buf
	r.buf = nil
	return out
}

type quicStream struct {
	id         uint64
	in         *byteReassembler
	outOffset  uint64
	finSent    bool
	createdAt  time.Time
}

type logPacketEvent struct {
	dir     string // "TX" | "RX"
	raw     []byte
	enc     string
	suite   uint16
	pn      *uint64
	kp      bool
	summary string
	frames  []Frame
	errMsg  string
}

type streamEvent struct {
	streamID uint64
	data     []byte
	fin      bool
}

type sessionCallbacks struct {
	onLogPacket    func(ev logPacketEvent)
	onStreamData   func(streamID uint64, data []byte, fin bool)
	onPathResponse func(data [8]byte)
	onHandshake    func(suite uint16, alpn string, tp TransportParams)
	onClosed       func(code uint64, reason string)
	onAck1RTT      func(pn uint64)
}

// quicConn is the shared RFC 9000/9001/9002 connection engine for both server and client.
type quicConn struct {
	mu sync.Mutex

	isServer bool
	udpConn  *net.UDPConn
	peerAddr *net.UDPAddr

	localCID       []byte
	peerDCID       []byte
	origClientDCID []byte
	gotServerCID   bool

	alpn      string
	localTP   TransportParams
	peerTP    TransportParams
	hasPeerTP bool

	tlsConn            *tls.QUICConn
	tlsSuite           uint16
	protRead           [3]*PacketProtector
	protWrite          [3]*PacketProtector
	spaces             [3]*pnSpace
	cryptoIn           [3]*byteReassembler
	cryptoOutOffset    [3]uint64
	pendingCryptoOut   [3][]Frame
	pendingHandshakeIn [][]byte // raw Handshake pkts received before key install
	pending1RTTIn      [][]byte // raw 1-RTT pkts received before handshakeDone (RFC 9001 §5.7)

	handshakeDone      bool
	handshakeConfirmed bool
	sendHandshakeDone  bool
	closed             bool
	closeCode          uint64
	closeReason        string
	spinBit            bool
	nextClientBidiID   uint64

	streams            map[uint64]*quicStream
	pendingAppFrames   []Frame
	pendingPathResp    [][8]byte
	pendingPing        bool
	rtt                *rttEstimator

	connectedAt time.Time
	lastActive  time.Time
	rxBytes     uint64
	txBytes     uint64
	idleTimeout time.Duration

	cb sessionCallbacks
}

func newQuicConn(
	isServer bool,
	udpConn *net.UDPConn,
	peerAddr *net.UDPAddr,
	localCID, peerDCID, origClientDCID []byte,
	tlsCfg *tls.Config,
	localTP TransportParams,
	idleTimeout time.Duration,
	cb sessionCallbacks,
) (*quicConn, error) {
	if len(origClientDCID) == 0 {
		return nil, errors.New(core.Tr("origClientDCID 不能为空", "origClientDCID must not be empty"))
	}
	cliInitSec, srvInitSec := DeriveInitialSecrets(origClientDCID)
	var readSec, writeSec []byte
	if isServer {
		readSec, writeSec = cliInitSec, srvInitSec
	} else {
		readSec, writeSec = srvInitSec, cliInitSec
	}
	rp, err := NewPacketProtector(tls.TLS_AES_128_GCM_SHA256, readSec)
	if err != nil {
		return nil, err
	}
	wp, err := NewPacketProtector(tls.TLS_AES_128_GCM_SHA256, writeSec)
	if err != nil {
		return nil, err
	}
	localTP.InitialSourceConnID = append([]byte(nil), localCID...)
	localTP.HasInitialSourceConnID = true
	if isServer {
		localTP.OriginalDestConnID = append([]byte(nil), origClientDCID...)
		localTP.HasOriginalDestConnID = true
	}

	qcfg := &tls.QUICConfig{TLSConfig: tlsCfg}
	var qtls *tls.QUICConn
	if isServer {
		qtls = tls.QUICServer(qcfg)
	} else {
		qtls = tls.QUICClient(qcfg)
	}
	now := time.Now()
	c := &quicConn{
		isServer:       isServer,
		udpConn:        udpConn,
		peerAddr:       peerAddr,
		localCID:       append([]byte(nil), localCID...),
		peerDCID:       append([]byte(nil), peerDCID...),
		origClientDCID: append([]byte(nil), origClientDCID...),
		gotServerCID:   isServer,
		localTP:        localTP,
		tlsConn:        qtls,
		rtt:            newRTTEstimator(),
		streams:        make(map[uint64]*quicStream),
		connectedAt:    now,
		lastActive:     now,
		idleTimeout:    idleTimeout,
		cb:             cb,
	}
	for i := 0; i < 3; i++ {
		c.spaces[i] = newPNSpace(EncLevel(i))
		c.cryptoIn[i] = &byteReassembler{}
	}
	c.protRead[EncInitial] = rp
	c.protWrite[EncInitial] = wp
	return c, nil
}

func (c *quicConn) startHandshake(ctx context.Context) error {
	c.mu.Lock()
	err := c.tlsConn.Start(ctx)
	var logs []logPacketEvent
	var dgrams [][]byte
	if err == nil {
		err = c.drainTLSEventsLocked()
	}
	if err == nil {
		dgrams, logs = c.buildOutboundDatagramsLocked(time.Now())
	}
	c.mu.Unlock()
	c.dispatchIO(dgrams, logs, nil, nil, nil, false, 0, "")
	return err
}

func (c *quicConn) drainTLSEventsLocked() error {
	for {
		ev := c.tlsConn.NextEvent()
		switch ev.Kind {
		case tls.QUICNoEvent:
			return nil
		case tls.QUICSetReadSecret:
			lvl := tlsLevelToEnc(ev.Level)
			if lvl == Enc0RTT {
				continue
			}
			p, err := NewPacketProtector(ev.Suite, ev.Data)
			if err != nil {
				return err
			}
			c.protRead[lvl] = p
			c.tlsSuite = ev.Suite
		case tls.QUICSetWriteSecret:
			lvl := tlsLevelToEnc(ev.Level)
			if lvl == Enc0RTT {
				continue
			}
			p, err := NewPacketProtector(ev.Suite, ev.Data)
			if err != nil {
				return err
			}
			c.protWrite[lvl] = p
			c.tlsSuite = ev.Suite
		case tls.QUICWriteData:
			lvl := tlsLevelToEnc(ev.Level)
			if lvl == Enc0RTT || len(ev.Data) == 0 {
				continue
			}
			off := c.cryptoOutOffset[lvl]
			data := append([]byte(nil), ev.Data...)
			for len(data) > 0 {
				chunk := len(data)
				if chunk > MaxCryptoChunkSize {
					chunk = MaxCryptoChunkSize
				}
				c.pendingCryptoOut[lvl] = append(c.pendingCryptoOut[lvl], Frame{
					Type:   FrameCrypto,
					Offset: off,
					Data:   data[:chunk],
				})
				off += uint64(chunk)
				data = data[chunk:]
			}
			c.cryptoOutOffset[lvl] = off
		case tls.QUICTransportParameters:
			tp, err := DecodeTransportParams(ev.Data, !c.isServer)
			if err != nil {
				return err
			}
			c.peerTP = tp
			c.hasPeerTP = true
		case tls.QUICTransportParametersRequired:
			encoded := EncodeTransportParams(c.localTP, c.isServer)
			c.tlsConn.SetTransportParameters(encoded)
		case tls.QUICHandshakeDone:
			cs := c.tlsConn.ConnectionState()
			c.alpn = cs.NegotiatedProtocol
			c.tlsSuite = cs.CipherSuite
			c.handshakeDone = true
			if c.isServer {
				c.handshakeConfirmed = true
				c.sendHandshakeDone = true
			}
		case tls.QUICStoreSession:
			// 0-RTT resumption intentionally omitted (documented boundary).
		default:
			// Ignore future optional events safely.
		}
	}
}

type pendingCloseInfo struct {
	fire   bool
	code   uint64
	reason string
}

func (c *quicConn) handleDatagram(datagram []byte, now time.Time) {
	if len(datagram) == 0 {
		return
	}
	var (
		logs        []logPacketEvent
		dgrams      [][]byte
		streamEvs   []streamEvent
		pathResps   [][8]byte
		hsJustDone  bool
		hsSuite     uint16
		hsALPN      string
		hsTP        TransportParams
		closeInfo   pendingCloseInfo
		acked1RTT   []uint64
	)

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.lastActive = now
	c.rxBytes += uint64(len(datagram))

	wasHSDone := c.handshakeDone
	var fatalErr error
	var fatalCode uint64 = ErrProtocolViolation

	pos := 0
pktLoop:
	for pos < len(datagram) {
		rem := datagram[pos:]
		hdr, herr := ParsePacketHeader(rem, len(c.localCID))
		if herr != nil {
			logs = append(logs, logPacketEvent{
				dir:    "RX",
				raw:    append([]byte(nil), rem...),
				suite:  c.tlsSuite,
				errMsg: herr.Error(),
			})
			break
		}
		pktRaw := append([]byte(nil), rem[:hdr.PacketLen]...)
		pos += hdr.PacketLen

		if hdr.IsVersionNg {
			logs = append(logs, logPacketEvent{
				dir:     "RX",
				raw:     pktRaw,
				enc:     "Unprotected",
				summary: fmt.Sprintf("Version Negotiation (%d versions)", len(hdr.Versions)),
			})
			continue
		}
		if hdr.IsRetry {
			logs = append(logs, logPacketEvent{
				dir:     "RX",
				raw:     pktRaw,
				enc:     "Retry",
				summary: fmt.Sprintf("Retry Token (%dB)", len(hdr.Token)),
			})
			continue
		}

		var lvl EncLevel
		if hdr.IsLong {
			if hdr.Version != QUICVersion1 {
				logs = append(logs, logPacketEvent{
					dir:    "RX",
					raw:    pktRaw,
					enc:    longTypeName(hdr.LongType),
					errMsg: fmt.Sprintf(core.Tr("不支持的 QUIC 版本 0x%08X", "Unsupported QUIC version 0x%08X"), hdr.Version),
				})
				continue
			}
			switch hdr.LongType {
			case LongTypeInitial:
				lvl = EncInitial
				if c.isServer && len(datagram) < MinInitialDatagramSize && !c.handshakeDone {
					logs = append(logs, logPacketEvent{
						dir:    "RX",
						raw:    pktRaw,
						enc:    "Initial",
						errMsg: fmt.Sprintf(core.Tr("客户端 Initial 数据报不足 1200B (%dB, RFC 9000 §14.1)", "Client Initial datagram shorter than 1200B (%dB, RFC 9000 §14.1)"), len(datagram)),
					})
					continue pktLoop
				}
			case LongTypeHandshake:
				lvl = EncHandshake
			default:
				logs = append(logs, logPacketEvent{
					dir:    "RX",
					raw:    pktRaw,
					enc:    longTypeName(hdr.LongType),
					errMsg: core.Tr("暂不支持 0-RTT 数据包处理", "0-RTT packet processing is not supported"),
				})
				continue
			}
		} else {
			lvl = EncApplication
		}

		if c.spaces[lvl].discarded || c.protRead[lvl] == nil {
			if lvl == EncHandshake && !c.handshakeDone {
				c.pendingHandshakeIn = append(c.pendingHandshakeIn, pktRaw)
			} else if lvl == EncApplication && !c.handshakeDone {
				c.pending1RTTIn = append(c.pending1RTTIn, pktRaw)
			}
			continue
		}
		// RFC 9001 §5.7: never decrypt/process 1-RTT packets before handshake finishes.
		if lvl == EncApplication && !c.handshakeDone {
			c.pending1RTTIn = append(c.pending1RTTIn, pktRaw)
			continue
		}

		if err := c.processSinglePacketLocked(pktRaw, hdr, lvl, now, &logs, &streamEvs, &pathResps, &closeInfo, &acked1RTT); err != nil {
			fatalErr = err
			fatalCode = ErrProtocolViolation
			if strings.Contains(err.Error(), "TLS") {
				fatalCode = ErrCryptoErrorBase + 40
			}
			break
		}

		// Replay buffered Handshake packets once Initial installs Handshake read key.
		if lvl == EncInitial && c.protRead[EncHandshake] != nil && len(c.pendingHandshakeIn) > 0 {
			queued := c.pendingHandshakeIn
			c.pendingHandshakeIn = nil
			for _, qp := range queued {
				qhdr, qerr := ParsePacketHeader(qp, len(c.localCID))
				if qerr == nil {
					_ = c.processSinglePacketLocked(qp, qhdr, EncHandshake, now, &logs, &streamEvs, &pathResps, &closeInfo, &acked1RTT)
				}
			}
		}
		// Replay buffered 1-RTT packets once handshake completes.
		if c.handshakeDone && c.protRead[EncApplication] != nil && len(c.pending1RTTIn) > 0 {
			queued := c.pending1RTTIn
			c.pending1RTTIn = nil
			for _, qp := range queued {
				qhdr, qerr := ParsePacketHeader(qp, len(c.localCID))
				if qerr == nil {
					_ = c.processSinglePacketLocked(qp, qhdr, EncApplication, now, &logs, &streamEvs, &pathResps, &closeInfo, &acked1RTT)
				}
			}
		}
		if closeInfo.fire {
			break
		}
	}

	if fatalErr != nil && !c.closed {
		c.closed = true
		c.closeCode = fatalCode
		c.closeReason = fatalErr.Error()
		closeInfo = pendingCloseInfo{fire: true, code: fatalCode, reason: fatalErr.Error()}
	}

	if !wasHSDone && c.handshakeDone {
		hsJustDone = true
		hsSuite = c.tlsSuite
		hsALPN = c.alpn
		hsTP = c.peerTP
	}

	if !c.closed {
		outDgrams, outLogs := c.buildOutboundDatagramsLocked(now)
		dgrams = append(dgrams, outDgrams...)
		logs = append(logs, outLogs...)
	}
	c.mu.Unlock()

	c.dispatchIO(dgrams, logs, streamEvs, pathResps, acked1RTT, hsJustDone, hsSuite, hsALPN)
	_ = hsTP
	if hsJustDone && c.cb.onHandshake != nil {
		c.cb.onHandshake(hsSuite, hsALPN, hsTP)
	}
	if closeInfo.fire && c.cb.onClosed != nil {
		c.cb.onClosed(closeInfo.code, closeInfo.reason)
	}
}

func (c *quicConn) processSinglePacketLocked(
	pktRaw []byte,
	hdr ParsedHeader,
	lvl EncLevel,
	now time.Time,
	logs *[]logPacketEvent,
	streamEvs *[]streamEvent,
	pathResps *[][8]byte,
	closeInfo *pendingCloseInfo,
	acked1RTT *[]uint64,
) error {
	prot := c.protRead[lvl]
	sp := c.spaces[lvl]
	res, err := prot.UnprotectPacket(pktRaw, hdr.PNOffset, sp.acks.largestRecv)
	if err != nil {
		*logs = append(*logs, logPacketEvent{
			dir:    "RX",
			raw:    pktRaw,
			enc:    lvl.String(),
			suite:  prot.Suite,
			errMsg: err.Error(),
		})
		return nil // drop unauthentic packets without tearing down (RFC 9001 §5.5)
	}
	if sp.acks.isDuplicate(res.FullPN) {
		return nil
	}
	// Update server CID on client side upon first authenticated Initial/Handshake.
	if !c.isServer && !c.gotServerCID && hdr.IsLong && len(hdr.SCID) > 0 {
		c.peerDCID = append([]byte(nil), hdr.SCID...)
		c.gotServerCID = true
	}
	// Update spin bit reflection on server (RFC 9000 §17.4).
	if lvl == EncApplication && int64(res.FullPN) > sp.acks.largestRecv {
		if c.isServer {
			c.spinBit = res.SpinBit
		} else {
			c.spinBit = !res.SpinBit
		}
	}

	frames, ferr := DecodeFrames(res.Plaintext)
	pnCopy := res.FullPN
	ev := logPacketEvent{
		dir:    "RX",
		raw:    pktRaw,
		enc:    lvl.String(),
		suite:  prot.Suite,
		pn:     &pnCopy,
		kp:     res.KeyPhase,
		frames: frames,
	}
	if ferr != nil {
		ev.errMsg = ferr.Error()
		*logs = append(*logs, ev)
		return ferr
	}
	*logs = append(*logs, ev)

	// Record packet number for ACK generation.
	sp.acks.record(res.FullPN, AnyAckEliciting(frames), now)

	// Server discards Initial keys after successfully processing first Handshake packet (RFC 9001 §4.9.1).
	if c.isServer && lvl == EncHandshake && !c.spaces[EncInitial].discarded {
		c.spaces[EncInitial].discard()
		c.protRead[EncInitial] = nil
		c.protWrite[EncInitial] = nil
	}

	for _, f := range frames {
		switch {
		case f.Type == FramePadding || f.Type == FramePing:
			// PING triggers ACK via AnyAckEliciting.

		case f.Type == FrameAck || f.Type == FrameAckECN:
			newly := sp.onAckReceived(f, now, c.rtt, c.peerTP.AckDelayExponent, c.handshakeConfirmed)
			if lvl == EncApplication {
				for _, np := range newly {
					*acked1RTT = append(*acked1RTT, np.pn)
				}
			}

		case f.Type == FrameCrypto:
			contig, _ := c.cryptoIn[lvl].push(f.Offset, f.Data, false)
			if len(contig) > 0 {
				if herr := c.tlsConn.HandleData(encToTLSLevel(lvl), contig); herr != nil {
					return fmt.Errorf(core.Tr("TLS HandleData(%s) 失败: %w", "TLS HandleData(%s) failed: %w"), lvl.String(), herr)
				}
				if derr := c.drainTLSEventsLocked(); derr != nil {
					return derr
				}
			}

		case f.Type >= FrameStreamBase && f.Type <= FrameStreamEnd:
			st := c.getOrCreateStreamLocked(f.StreamID)
			_, gotFin := st.in.push(f.Offset, f.Data, f.Fin)
			data := st.in.takeAll()
			if len(data) > 0 || gotFin {
				*streamEvs = append(*streamEvs, streamEvent{
					streamID: f.StreamID,
					data:     data,
					fin:      gotFin,
				})
			}

		case f.Type == FramePathChallenge:
			c.pendingPathResp = append(c.pendingPathResp, f.PathData)

		case f.Type == FramePathResponse:
			*pathResps = append(*pathResps, f.PathData)

		case f.Type == FrameHandshakeDone:
			if !c.isServer {
				c.handshakeConfirmed = true
				c.spaces[EncHandshake].discard()
				c.protRead[EncHandshake] = nil
				c.protWrite[EncHandshake] = nil
			}

		case f.Type == FrameConnectionClose || f.Type == FrameConnectionCloseApp:
			c.closed = true
			c.closeCode = f.ErrorCode
			c.closeReason = f.Reason
			*closeInfo = pendingCloseInfo{fire: true, code: f.ErrorCode, reason: f.Reason}
			return nil

		default:
			// MAX_DATA, MAX_STREAM_DATA, MAX_STREAMS, NEW_CONNECTION_ID, etc. accepted cleanly.
		}
	}
	return nil
}

func (c *quicConn) getOrCreateStreamLocked(id uint64) *quicStream {
	st, ok := c.streams[id]
	if !ok {
		st = &quicStream{
			id:        id,
			in:        &byteReassembler{},
			createdAt: time.Now(),
		}
		c.streams[id] = st
	}
	return st
}

func (c *quicConn) buildOnePacketLocked(lvl EncLevel, frames []Frame, minTotalDatagram int, now time.Time) ([]byte, logPacketEvent, uint64, error) {
	wp := c.protWrite[lvl]
	sp := c.spaces[lvl]
	if wp == nil || sp.discarded {
		return nil, logPacketEvent{}, 0, errors.New("encryption level unavailable")
	}
	pn := sp.nextPN
	sp.nextPN++
	pnBytes, pnLen := EncodePacketNumber(pn, sp.largestAcked)
	payload := EncodeFrames(frames)

	// Minimum payload length for 16B header protection sample (RFC 9001 §5.4.2).
	minHP := 4 + HPSampleLen - AEADTagLen - pnLen
	if len(payload) < minHP {
		pad := minHP - len(payload)
		payload = append(payload, make([]byte, pad)...)
		frames = append(frames, Frame{Type: FramePadding, PadLen: pad})
	}

	buildHeader := func(pLen int) ([]byte, int) {
		var hdr []byte
		if lvl == EncApplication {
			b0 := byte(0x40) | byte(pnLen-1)
			if c.spinBit {
				b0 |= 0x20
			}
			hdr = append(hdr, b0)
			hdr = append(hdr, c.peerDCID...)
			pnOff := len(hdr)
			hdr = append(hdr, pnBytes...)
			return hdr, pnOff
		}
		lt := LongTypeInitial
		if lvl == EncHandshake {
			lt = LongTypeHandshake
		}
		b0 := byte(0xc0) | (lt << 4) | byte(pnLen-1)
		hdr = append(hdr, b0)
		var vbuf [4]byte
		binary.BigEndian.PutUint32(vbuf[:], QUICVersion1)
		hdr = append(hdr, vbuf[:]...)
		hdr = append(hdr, byte(len(c.peerDCID)))
		hdr = append(hdr, c.peerDCID...)
		hdr = append(hdr, byte(len(c.localCID)))
		hdr = append(hdr, c.localCID...)
		if lvl == EncInitial {
			hdr = AppendVarInt(hdr, 0) // Token length = 0
		}
		hdr = AppendVarInt(hdr, uint64(pnLen+pLen+AEADTagLen))
		pnOff := len(hdr)
		hdr = append(hdr, pnBytes...)
		return hdr, pnOff
	}

	if minTotalDatagram > 0 {
		// Iteratively add PADDING so total protected packet reaches minTotalDatagram.
		for {
			hdr, _ := buildHeader(len(payload))
			total := len(hdr) + len(payload) + AEADTagLen
			if total >= minTotalDatagram {
				break
			}
			diff := minTotalDatagram - total
			payload = append(payload, make([]byte, diff)...)
			frames = append(frames, Frame{Type: FramePadding, PadLen: diff})
		}
	}

	hdr, pnOff := buildHeader(len(payload))
	pktRaw, err := wp.ProtectPacket(hdr, pnOff, pnLen, payload, pn)
	if err != nil {
		return nil, logPacketEvent{}, 0, err
	}
	sp.onPacketSent(pn, len(pktRaw), frames, now)
	c.txBytes += uint64(len(pktRaw))
	pnCopy := pn
	ev := logPacketEvent{
		dir:    "TX",
		raw:    pktRaw,
		enc:    lvl.String(),
		suite:  wp.Suite,
		pn:     &pnCopy,
		frames: frames,
	}
	return pktRaw, ev, pn, nil
}

func (c *quicConn) buildOutboundDatagramsLocked(now time.Time) ([][]byte, []logPacketEvent) {
	var dgrams [][]byte
	var logs []logPacketEvent

	// 1. Initial & Handshake packets (coalesce when total fits in one 1200B datagram).
	var coalesce []byte
	hasInitial := false
	initialAckEliciting := false

	flushCoalesce := func() {
		if len(coalesce) == 0 {
			return
		}
		dgrams = append(dgrams, coalesce)
		coalesce = nil
		hasInitial = false
		initialAckEliciting = false
	}

	for _, lvl := range []EncLevel{EncInitial, EncHandshake} {
		sp := c.spaces[lvl]
		if sp.discarded || c.protWrite[lvl] == nil {
			continue
		}
		for {
			var frames []Frame
			budget := MaxCryptoChunkSize
			if sp.acks.shouldSendAck() {
				if af, ok := sp.acks.buildAckFrame(now, c.localTP.AckDelayExponent, true); ok {
					frames = append(frames, af)
					budget -= 32
				}
			}
			for len(c.pendingCryptoOut[lvl]) > 0 {
				f := c.pendingCryptoOut[lvl][0]
				if len(frames) > 0 && len(f.Data) > budget {
					break
				}
				frames = append(frames, f)
				budget -= len(f.Data) + 12
				c.pendingCryptoOut[lvl] = c.pendingCryptoOut[lvl][1:]
				if budget <= 64 {
					break
				}
			}
			if len(frames) == 0 {
				break
			}
			minSz := 0
			if lvl == EncInitial && (!c.isServer || AnyAckEliciting(frames)) {
				minSz = MinInitialDatagramSize
			}
			pkt, ev, _, err := c.buildOnePacketLocked(lvl, frames, minSz, now)
			if err != nil {
				break
			}
			logs = append(logs, ev)
			if len(coalesce) > 0 && len(coalesce)+len(pkt) > MaxPacketPayloadSize {
				flushCoalesce()
			}
			coalesce = append(coalesce, pkt...)
			if lvl == EncInitial {
				hasInitial = true
				if AnyAckEliciting(frames) {
					initialAckEliciting = true
				}
			}
			// Per RFC 9001 §4.9.1: client discards Initial keys when it first sends a Handshake packet.
			if !c.isServer && lvl == EncHandshake && !c.spaces[EncInitial].discarded {
				c.spaces[EncInitial].discard()
				c.protRead[EncInitial] = nil
				c.protWrite[EncInitial] = nil
			}
			if lvl == EncInitial && !c.isServer {
				flushCoalesce()
			}
		}
	}

	// Ensure server Initial datagram meets >= 1200B if ack-eliciting (RFC 9000 §14.1).
	if hasInitial && initialAckEliciting && len(coalesce) < MinInitialDatagramSize {
		flushCoalesce()
	} else {
		flushCoalesce()
	}

	// 2. 1-RTT packets
	appSP := c.spaces[EncApplication]
	if !appSP.discarded && c.protWrite[EncApplication] != nil {
		for {
			var frames []Frame
			budget := MaxStreamChunkSize
			if appSP.acks.shouldSendAck() {
				if af, ok := appSP.acks.buildAckFrame(now, c.localTP.AckDelayExponent, true); ok {
					frames = append(frames, af)
					budget -= 32
				}
			}
			if c.sendHandshakeDone {
				frames = append(frames, Frame{Type: FrameHandshakeDone})
				c.sendHandshakeDone = false
				budget -= 1
			}
			if c.pendingPing {
				frames = append(frames, Frame{Type: FramePing})
				c.pendingPing = false
				budget -= 1
			}
			for len(c.pendingPathResp) > 0 && budget >= 10 {
				var f Frame
				f.Type = FramePathResponse
				f.PathData = c.pendingPathResp[0]
				c.pendingPathResp = c.pendingPathResp[1:]
				frames = append(frames, f)
				budget -= 9
			}
			for len(c.pendingAppFrames) > 0 {
				f := c.pendingAppFrames[0]
				flen := 16 + len(f.Data)
				if len(frames) > 0 && flen > budget {
					break
				}
				frames = append(frames, f)
				budget -= flen
				c.pendingAppFrames = c.pendingAppFrames[1:]
				if budget <= 64 {
					break
				}
			}
			if len(frames) == 0 {
				break
			}
			pkt, ev, _, err := c.buildOnePacketLocked(EncApplication, frames, 0, now)
			if err != nil {
				break
			}
			logs = append(logs, ev)
			dgrams = append(dgrams, pkt)
		}
	}
	return dgrams, logs
}

func (c *quicConn) queueStreamData(streamID uint64, data []byte, fin bool) error {
	c.mu.Lock()
	if c.closed || c.protWrite[EncApplication] == nil {
		c.mu.Unlock()
		return errors.New(core.Tr("QUIC 1-RTT 会话未就绪", "QUIC 1-RTT session is not ready"))
	}
	st := c.getOrCreateStreamLocked(streamID)
	off := st.outOffset
	rem := data
	if len(rem) == 0 && fin {
		c.pendingAppFrames = append(c.pendingAppFrames, Frame{
			Type:     FrameStreamBase | 0x03,
			StreamID: streamID,
			Offset:   off,
			Fin:      true,
		})
		st.finSent = true
	} else {
		for len(rem) > 0 {
			n := len(rem)
			if n > MaxStreamChunkSize {
				n = MaxStreamChunkSize
			}
			isLast := (n == len(rem))
			chunk := append([]byte(nil), rem[:n]...)
			ft := FrameStreamBase | 0x02
			if off > 0 {
				ft |= 0x04
			}
			if fin && isLast {
				ft |= 0x01
				st.finSent = true
			}
			c.pendingAppFrames = append(c.pendingAppFrames, Frame{
				Type:     ft,
				StreamID: streamID,
				Offset:   off,
				Data:     chunk,
				Fin:      fin && isLast,
				HasOff:   off > 0,
				HasLen:   true,
			})
			off += uint64(n)
			rem = rem[n:]
		}
	}
	st.outOffset = off
	dgrams, logs := c.buildOutboundDatagramsLocked(time.Now())
	c.mu.Unlock()
	c.dispatchIO(dgrams, logs, nil, nil, nil, false, 0, "")
	return nil
}

func (c *quicConn) sendPing() (uint64, error) {
	c.mu.Lock()
	if c.closed || c.protWrite[EncApplication] == nil {
		c.mu.Unlock()
		return 0, errors.New(core.Tr("QUIC 1-RTT 会话未就绪", "QUIC 1-RTT session is not ready"))
	}
	pkt, ev, pn, err := c.buildOnePacketLocked(EncApplication, []Frame{{Type: FramePing}}, 0, time.Now())
	c.mu.Unlock()
	if err != nil {
		return 0, err
	}
	c.dispatchIO([][]byte{pkt}, []logPacketEvent{ev}, nil, nil, nil, false, 0, "")
	return pn, nil
}

func (c *quicConn) sendPathChallenge(data [8]byte) error {
	c.mu.Lock()
	if c.closed || c.protWrite[EncApplication] == nil {
		c.mu.Unlock()
		return errors.New(core.Tr("QUIC 1-RTT 会话未就绪", "QUIC 1-RTT session is not ready"))
	}
	pkt, ev, _, err := c.buildOnePacketLocked(EncApplication, []Frame{{Type: FramePathChallenge, PathData: data}}, 0, time.Now())
	c.mu.Unlock()
	if err != nil {
		return err
	}
	c.dispatchIO([][]byte{pkt}, []logPacketEvent{ev}, nil, nil, nil, false, 0, "")
	return nil
}

func (c *quicConn) sendConnectionClose(code uint64, reason string) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	c.closeCode = code
	c.closeReason = reason
	lvl := EncApplication
	if c.protWrite[EncApplication] == nil {
		if c.protWrite[EncHandshake] != nil {
			lvl = EncHandshake
		} else {
			lvl = EncInitial
		}
	}
	var dgrams [][]byte
	var logs []logPacketEvent
	if c.protWrite[lvl] != nil && !c.spaces[lvl].discarded {
		minSz := 0
		if lvl == EncInitial && !c.isServer {
			minSz = MinInitialDatagramSize
		}
		pkt, ev, _, err := c.buildOnePacketLocked(lvl, []Frame{{
			Type:      FrameConnectionClose,
			ErrorCode: code,
			FrameType: 0,
			Reason:    reason,
		}}, minSz, time.Now())
		if err == nil {
			dgrams = append(dgrams, pkt)
			logs = append(logs, ev)
		}
	}
	c.mu.Unlock()
	c.dispatchIO(dgrams, logs, nil, nil, nil, false, 0, "")
}

func (c *quicConn) tickPTO(now time.Time) (idleExpired bool) {
	var dgrams [][]byte
	var logs []logPacketEvent
	var closeInfo pendingCloseInfo

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return false
	}
	if c.idleTimeout > 0 && now.Sub(c.lastActive) > c.idleTimeout {
		reason := core.Tr("空闲超时", "Idle timeout")
		c.closed = true
		c.closeReason = reason
		closeInfo = pendingCloseInfo{fire: true, code: ErrNoError, reason: reason}
		c.mu.Unlock()
		if c.cb.onClosed != nil {
			c.cb.onClosed(closeInfo.code, closeInfo.reason)
		}
		return true
	}

	// RFC 9002 §6.2 PTO retransmission across active PN spaces.
	for _, lvl := range []EncLevel{EncInitial, EncHandshake, EncApplication} {
		sp := c.spaces[lvl]
		if sp.discarded || c.protWrite[lvl] == nil || len(sp.sent) == 0 {
			continue
		}
		if lvl == EncApplication && !c.handshakeConfirmed {
			continue
		}
		oldest := sp.oldestUnacked()
		if oldest == nil {
			continue
		}
		pto := c.rtt.pto(lvl)
		if now.Sub(oldest.sentAt) < pto {
			continue
		}
		if c.rtt.ptoCount >= 6 {
			reason := core.Tr("PTO 重传超限", "PTO retransmission limit exceeded")
			c.closed = true
			c.closeReason = reason
			closeInfo = pendingCloseInfo{fire: true, code: ErrNoViablePath, reason: reason}
			break
		}
		c.rtt.ptoCount++
		frames := oldest.frames
		if len(frames) == 0 {
			frames = []Frame{{Type: FramePing}}
		}
		minSz := 0
		if lvl == EncInitial && !c.isServer {
			minSz = MinInitialDatagramSize
		}
		// Replace the timed-out tracking entry with the new packet number to avoid stale PTO loops.
		delete(sp.sent, oldest.pn)
		pkt, ev, _, err := c.buildOnePacketLocked(lvl, frames, minSz, now)
		if err == nil {
			dgrams = append(dgrams, pkt)
			logs = append(logs, ev)
		}
	}
	c.mu.Unlock()
	c.dispatchIO(dgrams, logs, nil, nil, nil, false, 0, "")
	if closeInfo.fire && c.cb.onClosed != nil {
		c.cb.onClosed(closeInfo.code, closeInfo.reason)
		return true
	}
	return false
}

func (c *quicConn) dispatchIO(
	dgrams [][]byte,
	logs []logPacketEvent,
	streamEvs []streamEvent,
	pathResps [][8]byte,
	acked1RTT []uint64,
	hsJustDone bool,
	hsSuite uint16,
	hsALPN string,
) {
	for _, ev := range logs {
		if ev.dir == "RX" && c.cb.onLogPacket != nil {
			c.cb.onLogPacket(ev)
		}
	}
	for _, dg := range dgrams {
		if c.udpConn != nil && c.peerAddr != nil {
			_, _ = c.udpConn.WriteToUDP(dg, c.peerAddr)
		}
	}
	for _, ev := range logs {
		if ev.dir == "TX" && c.cb.onLogPacket != nil {
			c.cb.onLogPacket(ev)
		}
	}
	for _, pn := range acked1RTT {
		if c.cb.onAck1RTT != nil {
			c.cb.onAck1RTT(pn)
		}
	}
	for _, pr := range pathResps {
		if c.cb.onPathResponse != nil {
			c.cb.onPathResponse(pr)
		}
	}
	for _, se := range streamEvs {
		if c.cb.onStreamData != nil {
			c.cb.onStreamData(se.streamID, se.data, se.fin)
		}
	}
}

func (c *quicConn) snapshot(id string) SessionRecord {
	c.mu.Lock()
	defer c.mu.Unlock()
	st := "握手中"
	if c.closed {
		st = "已关闭"
	} else if c.handshakeDone {
		st = "已建立"
	}
	peer := ""
	if c.peerAddr != nil {
		peer = c.peerAddr.String()
	}
	return SessionRecord{
		ID:             id,
		Peer:           peer,
		LocalCID:       strings.ToUpper(hex.EncodeToString(c.localCID)),
		PeerCID:        strings.ToUpper(hex.EncodeToString(c.peerDCID)),
		ALPN:           c.alpn,
		CipherSuite:    CipherSuiteName(c.tlsSuite),
		State:          st,
		RTTMs:          c.rtt.rttMs(),
		RxBytes:        c.rxBytes,
		TxBytes:        c.txBytes,
		StreamCount:    len(c.streams),
		ConnectedAt:    c.connectedAt.Format("15:04:05"),
		LastActive:     c.lastActive.Format("15:04:05"),
		PeerMaxData:    c.peerTP.InitialMaxData,
		PeerMaxStreams: c.peerTP.InitialMaxStreamsBidi,
	}
}

func (c *quicConn) nextClientStreamID() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	id := c.nextClientBidiID
	c.nextClientBidiID += 4
	return id
}

func (c *quicConn) closeLocal() {
	c.mu.Lock()
	c.closed = true
	if c.tlsConn != nil {
		_ = c.tlsConn.Close()
	}
	c.mu.Unlock()
}

func (c *quicConn) isClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}
