package h323

import (
	"errors"
	"fmt"
	"net"

	"protosim/core"
)

// H.245 Protocol Identifier OID (packet-h245-template.c).
const H245ProtocolOID = "0.0.8.245.0.13"

// H.245 message kind constants.
const (
	H245TCS        = "TCS"
	H245TCSAck     = "TCSAck"
	H245TCSReject  = "TCSReject"
	H245MSD        = "MSD"
	H245MSDAck     = "MSDAck"
	H245MSDReject  = "MSDReject"
	H245OLC        = "OLC"
	H245OLCAck     = "OLCAck"
	H245OLCReject  = "OLCReject"
	H245OLCConfirm = "OLCConfirm"
	H245CLC        = "CLC"
	H245CLCAck     = "CLCAck"
	H245EndSession = "EndSession"
)

// AudioCapability root indices (MULTIMEDIA-SYSTEM-CONTROL.asn, 14 root).
const (
	AudioCapG711Alaw64k = 1
	AudioCapG711Ulaw64k = 3
)

// H245Message represents a decoded/outgoing H.245 MultimediaSystemControlMessage subset.
type H245Message struct {
	Kind string

	// TCS / TCSAck / TCSReject
	SeqNum uint8
	Codecs []string // e.g. ["PCMU", "PCMA"]
	Frames uint16   // audio frames per packet (default 20 = 20 ms G.711)

	// MSD / MSDAck
	TerminalType  uint8
	StatusNumber  uint32 // 0..16777215
	MasterSlaveIs string // "master" | "slave"

	// OLC / OLCAck / CLC / CLCAck
	ForwardLCN      uint16
	ReverseLCN      uint16
	SessionID       uint8
	Codec           string // "PCMU" | "PCMA"
	MediaChannel    *TransportAddrIPv4
	MediaControlCh  *TransportAddrIPv4
	RevMediaChannel *TransportAddrIPv4
	RevControlCh    *TransportAddrIPv4
	CLCSource       string // "user" | "lcse"
	RejectCause     int
}

// Per MULTIMEDIA-SYSTEM-CONTROL.asn line 1785, H.245 UnicastAddress.iPAddress IS extensible (...),
// unlike H.225 TransportAddress.ipAddress.
func writeH245TransportAddress(w *perWriter, addr TransportAddrIPv4) error {
	// TransportAddress CHOICE ext (2 root: 0=unicastAddress, 1=multicastAddress)
	w.writeBit(false)
	w.writeBit(false)
	// UnicastAddress CHOICE ext (5 root -> 3 bits: 0=iPAddress)
	w.writeBit(false)
	w.writeBits(0, 3)
	// iPAddress SEQUENCE { network OCTET STRING(SIZE(4)), tsapIdentifier INTEGER(0..65535), ... }
	w.writeBit(false) // ext bit!
	if err := w.writeFixedOctetString(ip4Bytes(addr.IP), 4); err != nil {
		return err
	}
	return w.writeConstrainedInt(uint64(addr.Port), 0, 65535)
}

func readH245TransportAddress(r *perReader) (TransportAddrIPv4, error) {
	ext, err := r.readBit()
	if err != nil {
		return TransportAddrIPv4{}, err
	}
	if ext {
		_, _ = r.readNormallySmall()
		_, _ = r.readOpenType()
		return TransportAddrIPv4{}, errors.New(core.Tr("不支持的 H.245 TransportAddress 扩展", "Unsupported H.245 TransportAddress extension"))
	}
	isMulti, err := r.readBit()
	if err != nil {
		return TransportAddrIPv4{}, err
	}
	if isMulti {
		return TransportAddrIPv4{}, errors.New(core.Tr("暂不支持 H.245 multicastAddress", "H.245 multicastAddress not supported"))
	}
	uext, err := r.readBit()
	if err != nil {
		return TransportAddrIPv4{}, err
	}
	if uext {
		_, _ = r.readNormallySmall()
		_, _ = r.readOpenType()
		return TransportAddrIPv4{}, errors.New(core.Tr("不支持的 H.245 UnicastAddress 扩展", "Unsupported H.245 UnicastAddress extension"))
	}
	uidx, err := r.readBits(3)
	if err != nil {
		return TransportAddrIPv4{}, err
	}
	switch uidx {
	case 0: // iPAddress
		ipExt, err := r.readBit()
		if err != nil {
			return TransportAddrIPv4{}, err
		}
		ipb, err := r.readFixedOctetString(4)
		if err != nil {
			return TransportAddrIPv4{}, err
		}
		port, err := r.readConstrainedInt(0, 65535)
		if err != nil {
			return TransportAddrIPv4{}, err
		}
		if ipExt {
			_, _ = r.readExtAdditions()
		}
		return TransportAddrIPv4{IP: net.IPv4(ipb[0], ipb[1], ipb[2], ipb[3]).To4(), Port: uint16(port)}, nil
	default:
		return TransportAddrIPv4{}, fmt.Errorf(core.Tr("不支持的 H.245 UnicastAddress 分支 %d", "Unsupported H.245 UnicastAddress choice %d"), uidx)
	}
}

func writeAudioCapability(w *perWriter, codec string, frames uint16) error {
	if frames == 0 || frames > 256 {
		frames = 20
	}
	w.writeBit(false) // AudioCapability ext
	if codec == CodecPCMA {
		w.writeBits(AudioCapG711Alaw64k, 4)
	} else {
		w.writeBits(AudioCapG711Ulaw64k, 4)
	}
	return w.writeConstrainedInt(uint64(frames), 1, 256)
}

func readAudioCapability(r *perReader) (codec string, frames uint16, err error) {
	ext, err := r.readBit()
	if err != nil {
		return "", 0, err
	}
	if ext {
		_, _ = r.readNormallySmall()
		_, _ = r.readOpenType()
		return "ext", 0, nil
	}
	idx, err := r.readBits(4)
	if err != nil {
		return "", 0, err
	}
	switch idx {
	case AudioCapG711Alaw64k:
		f, err := r.readConstrainedInt(1, 256)
		return CodecPCMA, uint16(f), err
	case AudioCapG711Ulaw64k:
		f, err := r.readConstrainedInt(1, 256)
		return CodecPCMU, uint16(f), err
	case 2: // g711Alaw56k
		f, err := r.readConstrainedInt(1, 256)
		return "G711A-56k", uint16(f), err
	case 4: // g711Ulaw56k
		f, err := r.readConstrainedInt(1, 256)
		return "G711U-56k", uint16(f), err
	case 5, 6, 7, 9, 10, 11:
		f, err := r.readConstrainedInt(1, 256)
		return fmt.Sprintf("audio-%d", idx), uint16(f), err
	default:
		return fmt.Sprintf("audio-%d", idx), 0, nil
	}
}

func encodeH2250LCParams(sessionID uint8, media, ctrl *TransportAddrIPv4) ([]byte, error) {
	sw := newPERWriter()
	// H2250LogicalChannelParameters root has 10 optionals:
	// 0=nonStandard, 1=associatedSessionID, 2=mediaChannel, 3=mediaGuaranteedDelivery,
	// 4=mediaControlChannel, 5=mediaControlGuaranteedDelivery, 6=silenceSuppression,
	// 7=destination, 8=dynamicRTPPayloadType, 9=mediaPacketization
	sw.writeBit(false) // ext
	sw.writeBit(false) // nonStandard
	sw.writeBit(false) // associatedSessionID
	sw.writeBit(media != nil)
	sw.writeBit(false) // mediaGuaranteedDelivery
	sw.writeBit(ctrl != nil)
	sw.writeBit(false) // mediaControlGuaranteedDelivery
	sw.writeBit(false) // silenceSuppression
	sw.writeBit(false) // destination
	sw.writeBit(false) // dynamicRTPPayloadType
	sw.writeBit(false) // mediaPacketization
	_ = sw.writeConstrainedInt(uint64(sessionID), 0, 255)
	if media != nil {
		if err := writeH245TransportAddress(sw, *media); err != nil {
			return nil, err
		}
	}
	if ctrl != nil {
		if err := writeH245TransportAddress(sw, *ctrl); err != nil {
			return nil, err
		}
	}
	return sw.bytes(), nil
}

func decodeH2250LCParams(ot []byte) (sessionID uint8, media, ctrl *TransportAddrIPv4, err error) {
	sr := newPERReader(ot)
	ext, err := sr.readBit()
	if err != nil {
		return 0, nil, nil, err
	}
	bm, err := sr.readBitmap(10)
	if err != nil {
		return 0, nil, nil, err
	}
	if bm[0] {
		n, err := sr.readLength()
		if err != nil {
			return 0, nil, nil, err
		}
		for i := 0; i < n; i++ {
			if err := skipNonStandardParameter(sr); err != nil {
				return 0, nil, nil, err
			}
		}
	}
	sid, err := sr.readConstrainedInt(0, 255)
	if err != nil {
		return 0, nil, nil, err
	}
	sessionID = uint8(sid)
	if bm[1] {
		_, _ = sr.readConstrainedInt(1, 255)
	}
	if bm[2] {
		a, err := readH245TransportAddress(sr)
		if err != nil {
			return 0, nil, nil, err
		}
		media = &a
	}
	if bm[3] {
		_, _ = sr.readBit()
	}
	if bm[4] {
		a, err := readH245TransportAddress(sr)
		if err != nil {
			return 0, nil, nil, err
		}
		ctrl = &a
	}
	if bm[5] {
		_, _ = sr.readBit()
	}
	if bm[6] {
		_, _ = sr.readBit()
	}
	if bm[7] { // TerminalLabel
		_, _ = sr.readBit()
		_, _ = sr.readConstrainedInt(0, 192)
		_, _ = sr.readConstrainedInt(0, 192)
	}
	if bm[8] {
		_, _ = sr.readConstrainedInt(96, 127)
	}
	if bm[9] {
		pext, _ := sr.readBit()
		if pext {
			_, _ = sr.readNormallySmall()
			_, _ = sr.readOpenType()
		}
	}
	if ext {
		_, _ = sr.readExtAdditions()
	}
	return sessionID, media, ctrl, nil
}

// EncodeH245 encodes an H.245 MultimediaSystemControlMessage in Aligned PER.
func EncodeH245(m *H245Message) ([]byte, error) {
	if m == nil {
		return nil, errors.New(core.Tr("H.245 消息为空", "H.245 message is nil"))
	}
	w := newPERWriter()
	w.writeBit(false) // MultimediaSystemControlMessage ext

	switch m.Kind {
	case H245MSD:
		w.writeBits(0, 2) // request
		w.writeBit(false) // RequestMessage ext
		w.writeBits(1, 4) // masterSlaveDetermination
		w.writeBit(false) // MSD ext
		tt := m.TerminalType
		if tt == 0 {
			tt = 50
		}
		_ = w.writeConstrainedInt(uint64(tt), 0, 255)
		_ = w.writeConstrainedInt(uint64(m.StatusNumber&0xFFFFFF), 0, 16777215)

	case H245TCS:
		w.writeBits(0, 2) // request
		w.writeBit(false) // RequestMessage ext
		w.writeBits(2, 4) // terminalCapabilitySet
		codecs := m.Codecs
		if len(codecs) == 0 {
			codecs = []string{CodecPCMU, CodecPCMA}
		}
		frames := m.Frames
		if frames == 0 {
			frames = 20
		}
		w.writeBit(false) // TCS ext
		w.writeBit(false) // multiplexCapability absent
		w.writeBit(true)  // capabilityTable present
		w.writeBit(true)  // capabilityDescriptors present
		_ = w.writeConstrainedInt(uint64(m.SeqNum), 0, 255)
		if err := w.writeOID(H245ProtocolOID); err != nil {
			return nil, err
		}
		// SET SIZE(1..256) OF CapabilityTableEntry
		_ = w.writeConstrainedInt(uint64(len(codecs)), 1, 256)
		for i, c := range codecs {
			w.writeBit(true) // capability present (non-ext SEQ)
			_ = w.writeConstrainedInt(uint64(i+1), 1, 65535)
			w.writeBit(false) // Capability ext
			w.writeBits(6, 4) // receiveAndTransmitAudioCapability
			if err := writeAudioCapability(w, c, frames); err != nil {
				return nil, err
			}
		}
		// SET SIZE(1..256) OF CapabilityDescriptor
		_ = w.writeConstrainedInt(1, 1, 256)
		w.writeBit(true) // simultaneousCapabilities present
		_ = w.writeConstrainedInt(0, 0, 255)
		// SET SIZE(1..256) OF AlternativeCapabilitySet
		_ = w.writeConstrainedInt(1, 1, 256)
		_ = w.writeConstrainedInt(uint64(len(codecs)), 1, 256)
		for i := range codecs {
			_ = w.writeConstrainedInt(uint64(i+1), 1, 65535)
		}

	case H245OLC:
		w.writeBits(0, 2) // request
		w.writeBit(false) // RequestMessage ext
		w.writeBits(3, 4) // openLogicalChannel
		lcn := m.ForwardLCN
		if lcn == 0 {
			lcn = 1
		}
		sid := m.SessionID
		if sid == 0 {
			sid = 1
		}
		codec := m.Codec
		if codec == "" {
			codec = CodecPCMU
		}
		w.writeBit(false) // OLC ext
		w.writeBit(false) // reverseLogicalChannelParameters absent (unidirectional or simple fwd)
		_ = w.writeConstrainedInt(uint64(lcn), 1, 65535)
		// forwardLogicalChannelParameters: ext + portNumber OPT
		w.writeBit(false)
		w.writeBit(false)
		// dataType: DataType CHOICE ext (6 root -> 3 bits: 3=audioData)
		w.writeBit(false)
		w.writeBits(3, 3)
		if err := writeAudioCapability(w, codec, m.Frames); err != nil {
			return nil, err
		}
		// multiplexParameters: CHOICE ext (3 root, ext 0=h2250LogicalChannelParameters)
		w.writeBit(true)
		if err := w.writeNormallySmall(0); err != nil {
			return nil, err
		}
		params, err := encodeH2250LCParams(sid, m.MediaChannel, m.MediaControlCh)
		if err != nil {
			return nil, err
		}
		if err := w.writeOpenType(params); err != nil {
			return nil, err
		}

	case H245CLC:
		w.writeBits(0, 2) // request
		w.writeBit(false)
		w.writeBits(4, 4) // closeLogicalChannel
		lcn := m.ForwardLCN
		if lcn == 0 {
			lcn = 1
		}
		w.writeBit(false) // CLC ext
		_ = w.writeConstrainedInt(uint64(lcn), 1, 65535)
		w.writeBit(m.CLCSource == "lcse")

	case H245MSDAck:
		w.writeBits(1, 2) // response
		w.writeBit(false)
		w.writeBits(1, 5) // masterSlaveDeterminationAck (19 root -> 5 bits)
		w.writeBit(false) // ext
		w.writeBit(m.MasterSlaveIs == "slave")

	case H245MSDReject:
		w.writeBits(1, 2)
		w.writeBit(false)
		w.writeBits(2, 5) // masterSlaveDeterminationReject
		w.writeBit(false)
		w.writeBit(false) // identicalNumbers

	case H245TCSAck:
		w.writeBits(1, 2)
		w.writeBit(false)
		w.writeBits(3, 5) // terminalCapabilitySetAck
		w.writeBit(false)
		_ = w.writeConstrainedInt(uint64(m.SeqNum), 0, 255)

	case H245TCSReject:
		w.writeBits(1, 2)
		w.writeBit(false)
		w.writeBits(4, 5) // terminalCapabilitySetReject
		w.writeBit(false)
		_ = w.writeConstrainedInt(uint64(m.SeqNum), 0, 255)
		w.writeBit(false) // cause ext
		w.writeBits(uint64(m.RejectCause&3), 2)

	case H245OLCAck:
		w.writeBits(1, 2)
		w.writeBit(false)
		w.writeBits(5, 5) // openLogicalChannelAck
		lcn := m.ForwardLCN
		if lcn == 0 {
			lcn = 1
		}
		w.writeBit(true)  // ext (for forwardMultiplexAckParameters)
		w.writeBit(false) // reverseLogicalChannelParameters absent
		_ = w.writeConstrainedInt(uint64(lcn), 1, 65535)
		// OpenLogicalChannelAck ext: 0=separateStack, 1=forwardMultiplexAckParameters
		fw := newPERWriter()
		fw.writeBit(false) // CHOICE ext=0, single root h2250LogicalChannelAckParameters
		fw.writeBit(false) // H2250LCAckParams ext
		fw.writeBit(false) // nonStandard
		fw.writeBit(m.SessionID > 0)
		fw.writeBit(m.MediaChannel != nil)
		fw.writeBit(m.MediaControlCh != nil)
		fw.writeBit(false) // dynamicRTPPayloadType
		if m.SessionID > 0 {
			_ = fw.writeConstrainedInt(uint64(m.SessionID), 1, 255)
		}
		if m.MediaChannel != nil {
			if err := writeH245TransportAddress(fw, *m.MediaChannel); err != nil {
				return nil, err
			}
		}
		if m.MediaControlCh != nil {
			if err := writeH245TransportAddress(fw, *m.MediaControlCh); err != nil {
				return nil, err
			}
		}
		if err := w.writeExtAdditions([][]byte{nil, fw.bytes()}); err != nil {
			return nil, err
		}

	case H245OLCReject:
		w.writeBits(1, 2)
		w.writeBit(false)
		w.writeBits(6, 5) // openLogicalChannelReject
		lcn := m.ForwardLCN
		if lcn == 0 {
			lcn = 1
		}
		w.writeBit(false)
		_ = w.writeConstrainedInt(uint64(lcn), 1, 65535)
		w.writeBit(false) // cause ext (6 root -> 3 bits)
		w.writeBits(uint64(m.RejectCause&7), 3)

	case H245CLCAck:
		w.writeBits(1, 2)
		w.writeBit(false)
		w.writeBits(7, 5) // closeLogicalChannelAck
		lcn := m.ForwardLCN
		if lcn == 0 {
			lcn = 1
		}
		w.writeBit(false)
		_ = w.writeConstrainedInt(uint64(lcn), 1, 65535)

	case H245EndSession:
		w.writeBits(2, 2) // command (7 root -> 3 bits)
		w.writeBit(false)
		w.writeBits(5, 3) // endSessionCommand
		w.writeBit(false) // EndSessionCommand CHOICE ext (3 root -> 2 bits)
		w.writeBits(1, 2) // disconnect (NULL)

	case H245OLCConfirm:
		w.writeBits(3, 2) // indication (14 root -> 4 bits)
		w.writeBit(false)
		w.writeBits(4, 4) // openLogicalChannelConfirm
		lcn := m.ForwardLCN
		if lcn == 0 {
			lcn = 1
		}
		w.writeBit(false)
		_ = w.writeConstrainedInt(uint64(lcn), 1, 65535)

	default:
		return nil, fmt.Errorf(core.Tr("未知 H.245 消息类型: %s", "Unknown H.245 message kind: %s"), m.Kind)
	}
	return w.bytes(), nil
}

// EncodeH245TPKT encodes m and wraps it in a 4-byte TPKT header.
func EncodeH245TPKT(m *H245Message) ([]byte, error) {
	b, err := EncodeH245(m)
	if err != nil {
		return nil, err
	}
	return WrapTPKT(b)
}

// DecodeH245 decodes an Aligned PER MultimediaSystemControlMessage.
func DecodeH245(data []byte) (*H245Message, error) {
	r := newPERReader(data)
	topExt, err := r.readBit()
	if err != nil {
		return nil, err
	}
	if topExt {
		idx, err := r.readNormallySmall()
		if err != nil {
			return nil, err
		}
		_, _ = r.readOpenType()
		return &H245Message{Kind: fmt.Sprintf("H245-EXT-%d", idx)}, nil
	}
	topCat, err := r.readBits(2)
	if err != nil {
		return nil, err
	}
	m := &H245Message{}

	switch topCat {
	case 0: // RequestMessage (11 root -> 4 bits)
		rext, err := r.readBit()
		if err != nil {
			return nil, err
		}
		if rext {
			idx, _ := r.readNormallySmall()
			_, _ = r.readOpenType()
			m.Kind = fmt.Sprintf("REQ-EXT-%d", idx)
			return m, nil
		}
		idx, err := r.readBits(4)
		if err != nil {
			return nil, err
		}
		switch idx {
		case 1: // MSD
			m.Kind = H245MSD
			_, err = r.readBit()
			if err != nil {
				return nil, err
			}
			tt, err := r.readConstrainedInt(0, 255)
			if err != nil {
				return nil, err
			}
			sn, err := r.readConstrainedInt(0, 16777215)
			if err != nil {
				return nil, err
			}
			m.TerminalType = uint8(tt)
			m.StatusNumber = uint32(sn)

		case 2: // TCS
			m.Kind = H245TCS
			_, err = r.readBit()
			if err != nil {
				return nil, err
			}
			bm, err := r.readBitmap(3)
			if err != nil {
				return nil, err
			}
			seq, err := r.readConstrainedInt(0, 255)
			if err != nil {
				return nil, err
			}
			m.SeqNum = uint8(seq)
			if _, err := r.readOID(); err != nil {
				return nil, err
			}
			if bm[0] {
				mext, err := r.readBit()
				if err != nil {
					return nil, err
				}
				if mext {
					_, _ = r.readNormallySmall()
					_, _ = r.readOpenType()
				}
			}
			if bm[1] {
				n, err := r.readConstrainedInt(1, 256)
				if err != nil {
					return nil, err
				}
				for i := uint64(0); i < n; i++ {
					hasCap, err := r.readBit()
					if err != nil {
						return nil, err
					}
					if _, err := r.readConstrainedInt(1, 65535); err != nil {
						return nil, err
					}
					if hasCap {
						cext, err := r.readBit()
						if err != nil {
							return nil, err
						}
						if cext {
							_, _ = r.readNormallySmall()
							_, _ = r.readOpenType()
							continue
						}
						cidx, err := r.readBits(4)
						if err != nil {
							return nil, err
						}
						if cidx == 4 || cidx == 5 || cidx == 6 {
							codec, frames, err := readAudioCapability(r)
							if err != nil {
								return nil, err
							}
							m.Codecs = append(m.Codecs, codec)
							if frames > 0 {
								m.Frames = frames
							}
						} else {
							return nil, fmt.Errorf(core.Tr("暂不支持 TCS 能力类型索引 %d", "Unsupported TCS capability index %d"), cidx)
						}
					}
				}
			}

		case 3: // OLC
			m.Kind = H245OLC
			oext, err := r.readBit()
			if err != nil {
				return nil, err
			}
			hasRev, err := r.readBit()
			if err != nil {
				return nil, err
			}
			lcn, err := r.readConstrainedInt(1, 65535)
			if err != nil {
				return nil, err
			}
			m.ForwardLCN = uint16(lcn)
			// forwardLogicalChannelParameters
			fext, err := r.readBit()
			if err != nil {
				return nil, err
			}
			hasPort, err := r.readBit()
			if err != nil {
				return nil, err
			}
			if hasPort {
				_, _ = r.readConstrainedInt(0, 65535)
			}
			dext, err := r.readBit()
			if err != nil {
				return nil, err
			}
			if !dext {
				didx, err := r.readBits(3)
				if err != nil {
					return nil, err
				}
				if didx == 3 { // audioData
					codec, frames, err := readAudioCapability(r)
					if err != nil {
						return nil, err
					}
					m.Codec = codec
					m.Frames = frames
				}
			}
			mext, err := r.readBit()
			if err != nil {
				return nil, err
			}
			if mext {
				midx, err := r.readNormallySmall()
				if err != nil {
					return nil, err
				}
				ot, err := r.readOpenType()
				if err != nil {
					return nil, err
				}
				if midx == 0 {
					sid, med, ctl, err := decodeH2250LCParams(ot)
					if err == nil {
						m.SessionID = sid
						m.MediaChannel = med
						m.MediaControlCh = ctl
					}
				}
			}
			if fext {
				_, _ = r.readExtAdditions()
			}
			if hasRev {
				rext2, _ := r.readBit()
				hasRevMux, _ := r.readBit()
				rdext, _ := r.readBit()
				if !rdext {
					rdidx, _ := r.readBits(3)
					if rdidx == 3 {
						codec, frames, _ := readAudioCapability(r)
						if m.Codec == "" {
							m.Codec = codec
							m.Frames = frames
						}
					}
				}
				if hasRevMux {
					rmext, _ := r.readBit()
					if rmext {
						rmidx, _ := r.readNormallySmall()
						ot, _ := r.readOpenType()
						if rmidx == 0 {
							_, med, ctl, err := decodeH2250LCParams(ot)
							if err == nil {
								m.RevMediaChannel = med
								m.RevControlCh = ctl
							}
						}
					}
				}
				if rext2 {
					_, _ = r.readExtAdditions()
				}
			}
			if oext {
				_, _ = r.readExtAdditions()
			}

		case 4: // CLC
			m.Kind = H245CLC
			_, err = r.readBit()
			if err != nil {
				return nil, err
			}
			lcn, err := r.readConstrainedInt(1, 65535)
			if err != nil {
				return nil, err
			}
			m.ForwardLCN = uint16(lcn)
			src, err := r.readBit()
			if err != nil {
				return nil, err
			}
			if src {
				m.CLCSource = "lcse"
			} else {
				m.CLCSource = "user"
			}

		default:
			m.Kind = fmt.Sprintf("REQ-%d", idx)
		}

	case 1: // ResponseMessage (19 root -> 5 bits)
		rext, err := r.readBit()
		if err != nil {
			return nil, err
		}
		if rext {
			idx, _ := r.readNormallySmall()
			_, _ = r.readOpenType()
			m.Kind = fmt.Sprintf("RESP-EXT-%d", idx)
			return m, nil
		}
		idx, err := r.readBits(5)
		if err != nil {
			return nil, err
		}
		switch idx {
		case 1: // MSDAck
			m.Kind = H245MSDAck
			_, err = r.readBit()
			if err != nil {
				return nil, err
			}
			dec, err := r.readBit()
			if err != nil {
				return nil, err
			}
			if dec {
				m.MasterSlaveIs = "slave"
			} else {
				m.MasterSlaveIs = "master"
			}

		case 2: // MSDReject
			m.Kind = H245MSDReject

		case 3: // TCSAck
			m.Kind = H245TCSAck
			_, err = r.readBit()
			if err != nil {
				return nil, err
			}
			seq, err := r.readConstrainedInt(0, 255)
			if err != nil {
				return nil, err
			}
			m.SeqNum = uint8(seq)

		case 4: // TCSReject
			m.Kind = H245TCSReject
			_, _ = r.readBit()
			seq, err := r.readConstrainedInt(0, 255)
			if err != nil {
				return nil, err
			}
			m.SeqNum = uint8(seq)
			cext, err := r.readBit()
			if err == nil && !cext {
				c, _ := r.readBits(2)
				m.RejectCause = int(c)
			}

		case 5: // OLCAck
			m.Kind = H245OLCAck
			oext, err := r.readBit()
			if err != nil {
				return nil, err
			}
			hasRev, err := r.readBit()
			if err != nil {
				return nil, err
			}
			lcn, err := r.readConstrainedInt(1, 65535)
			if err != nil {
				return nil, err
			}
			m.ForwardLCN = uint16(lcn)
			if hasRev {
				rext2, _ := r.readBit()
				rbm, _ := r.readBitmap(2)
				rlcn, _ := r.readConstrainedInt(1, 65535)
				m.ReverseLCN = uint16(rlcn)
				if rbm[0] {
					_, _ = r.readConstrainedInt(0, 65535)
				}
				if rbm[1] {
					rmext, _ := r.readBit()
					if rmext {
						rmidx, _ := r.readNormallySmall()
						ot, _ := r.readOpenType()
						if rmidx == 0 {
							_, med, ctl, err := decodeH2250LCParams(ot)
							if err == nil {
								m.RevMediaChannel = med
								m.RevControlCh = ctl
							}
						}
					}
				}
				if rext2 {
					_, _ = r.readExtAdditions()
				}
			}
			if oext {
				exts, err := r.readExtAdditions()
				if err == nil && len(exts) > 1 && len(exts[1]) > 0 {
					sr := newPERReader(exts[1])
					cext, err := sr.readBit()
					if err == nil && !cext {
						// Remaining bits of exts[1] after the 1-bit CHOICE ext flag hold H2250LogicalChannelAckParameters.
						// Wait: decode in-place from sr so bit alignment is exact!
						pext, err := sr.readBit()
						if err == nil {
							bm, err := sr.readBitmap(5)
							if err == nil {
								if bm[0] {
									if n, err := sr.readLength(); err == nil {
										for i := 0; i < n; i++ {
											_ = skipNonStandardParameter(sr)
										}
									}
								}
								if bm[1] {
									if sid, err := sr.readConstrainedInt(1, 255); err == nil {
										m.SessionID = uint8(sid)
									}
								}
								if bm[2] {
									if a, err := readH245TransportAddress(sr); err == nil {
										m.MediaChannel = &a
									}
								}
								if bm[3] {
									if a, err := readH245TransportAddress(sr); err == nil {
										m.MediaControlCh = &a
									}
								}
								if bm[4] {
									_, _ = sr.readConstrainedInt(96, 127)
								}
								if pext {
									_, _ = sr.readExtAdditions()
								}
							}
						}
					}
				}
			}

		case 6: // OLCReject
			m.Kind = H245OLCReject
			_, _ = r.readBit()
			lcn, err := r.readConstrainedInt(1, 65535)
			if err != nil {
				return nil, err
			}
			m.ForwardLCN = uint16(lcn)
			cext, err := r.readBit()
			if err == nil && !cext {
				c, _ := r.readBits(3)
				m.RejectCause = int(c)
			}

		case 7: // CLCAck
			m.Kind = H245CLCAck
			_, err = r.readBit()
			if err != nil {
				return nil, err
			}
			lcn, err := r.readConstrainedInt(1, 65535)
			if err != nil {
				return nil, err
			}
			m.ForwardLCN = uint16(lcn)

		default:
			m.Kind = fmt.Sprintf("RESP-%d", idx)
		}

	case 2: // CommandMessage (7 root -> 3 bits)
		cext, err := r.readBit()
		if err != nil {
			return nil, err
		}
		if cext {
			idx, _ := r.readNormallySmall()
			_, _ = r.readOpenType()
			m.Kind = fmt.Sprintf("CMD-EXT-%d", idx)
			return m, nil
		}
		idx, err := r.readBits(3)
		if err != nil {
			return nil, err
		}
		if idx == 5 {
			m.Kind = H245EndSession
		} else {
			m.Kind = fmt.Sprintf("CMD-%d", idx)
		}

	case 3: // IndicationMessage (14 root -> 4 bits)
		iext, err := r.readBit()
		if err != nil {
			return nil, err
		}
		if iext {
			idx, _ := r.readNormallySmall()
			_, _ = r.readOpenType()
			m.Kind = fmt.Sprintf("IND-EXT-%d", idx)
			return m, nil
		}
		idx, err := r.readBits(4)
		if err != nil {
			return nil, err
		}
		if idx == 4 {
			m.Kind = H245OLCConfirm
			_, _ = r.readBit()
			if lcn, err := r.readConstrainedInt(1, 65535); err == nil {
				m.ForwardLCN = uint16(lcn)
			}
		} else {
			m.Kind = fmt.Sprintf("IND-%d", idx)
		}
	}
	return m, nil
}
