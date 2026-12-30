package nfs

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"protosim/core"
)

// OpaqueAuth encodes RFC 5531 §8.2 opaque_auth.
type OpaqueAuth struct {
	Flavor uint32
	Body   []byte
}

// AuthSysParms encodes RFC 5531 Appendix A AUTH_SYS / AUTH_UNIX credentials.
type AuthSysParms struct {
	Stamp       uint32
	MachineName string
	UID         uint32
	GID         uint32
	GIDs        []uint32
}

// RPCCall represents a decoded ONC RPC v2 CALL message (RFC 5531 §9).
type RPCCall struct {
	XID     uint32
	RPCVers uint32
	Prog    uint32
	Vers    uint32
	Proc    uint32
	Cred    OpaqueAuth
	Verf    OpaqueAuth
	Args    []byte
}

// RPCReply represents a decoded ONC RPC v2 REPLY message (RFC 5531 §9).
type RPCReply struct {
	XID        uint32
	ReplyStat  uint32 // ReplyAccepted | ReplyDenied
	Verf       OpaqueAuth
	AcceptStat uint32
	RejectStat uint32
	AuthStat   uint32
	Low        uint32
	High       uint32
	Results    []byte
}

// WriteRecord writes an ONC RPC v2 record over a byte-stream transport (TCP)
// using a single record-marking fragment (RFC 5531 §11).
func WriteRecord(w io.Writer, msg []byte) error {
	return WriteRecordFragments(w, msg, 0)
}

// WriteRecordFragments writes msg using one or more RFC 5531 §11 fragments.
// If maxFrag <= 0, msg is written as a single fragment.
func WriteRecordFragments(w io.Writer, msg []byte, maxFrag int) error {
	if len(msg) > MaxRPCRecordSize {
		return fmt.Errorf(core.Tr("RPC 记录长度 %d 超出上限 %d", "RPC record length %d exceeds limit %d"), len(msg), MaxRPCRecordSize)
	}
	if maxFrag <= 0 || len(msg) <= maxFrag {
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], 0x80000000|uint32(len(msg)))
		buf := make([]byte, 4+len(msg))
		copy(buf[:4], hdr[:])
		copy(buf[4:], msg)
		_, err := w.Write(buf)
		return err
	}
	for off := 0; off < len(msg); off += maxFrag {
		end := off + maxFrag
		last := uint32(0)
		if end >= len(msg) {
			end = len(msg)
			last = 0x80000000
		}
		chunk := msg[off:end]
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], last|uint32(len(chunk)))
		if _, err := w.Write(hdr[:]); err != nil {
			return err
		}
		if _, err := w.Write(chunk); err != nil {
			return err
		}
	}
	return nil
}

// FrameRecord prepends a single 4B RFC 5531 §11 record mark header to msg.
func FrameRecord(msg []byte) []byte {
	out := make([]byte, 4+len(msg))
	binary.BigEndian.PutUint32(out[:4], 0x80000000|uint32(len(msg)))
	copy(out[4:], msg)
	return out
}

// ReadRecord reads and reassembles one complete RFC 5531 §11 TCP record.
func ReadRecord(r io.Reader) (payload []byte, rawWithFirstHdr []byte, err error) {
	var hdr [4]byte
	for {
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return nil, nil, err
		}
		rm := binary.BigEndian.Uint32(hdr[:])
		lastFrag := (rm & 0x80000000) != 0
		fragLen := int(rm & 0x7FFFFFFF)
		if fragLen > MaxRPCRecordSize || len(payload)+fragLen > MaxRPCRecordSize {
			return nil, nil, fmt.Errorf(core.Tr("RPC TCP 分片长度 %d 超出上限", "RPC TCP fragment length %d exceeds limit"), fragLen)
		}
		chunk := make([]byte, fragLen)
		if fragLen > 0 {
			if _, err := io.ReadFull(r, chunk); err != nil {
				return nil, nil, err
			}
		}
		payload = append(payload, chunk...)
		if lastFrag {
			break
		}
	}
	return payload, FrameRecord(payload), nil
}

func EncodeAuthSys(p AuthSysParms) []byte {
	e := NewXDREncoder()
	e.WriteUint32(p.Stamp)
	name := p.MachineName
	if len(name) > 255 {
		name = name[:255]
	}
	e.WriteString(name)
	e.WriteUint32(p.UID)
	e.WriteUint32(p.GID)
	gids := p.GIDs
	if len(gids) > 16 {
		gids = gids[:16]
	}
	e.WriteUint32(uint32(len(gids)))
	for _, g := range gids {
		e.WriteUint32(g)
	}
	return e.Bytes()
}

func DecodeAuthSys(body []byte) (AuthSysParms, error) {
	d := NewXDRDecoder(body)
	var p AuthSysParms
	var err error
	if p.Stamp, err = d.ReadUint32(); err != nil {
		return p, err
	}
	if p.MachineName, err = d.ReadString(255); err != nil {
		return p, err
	}
	if p.UID, err = d.ReadUint32(); err != nil {
		return p, err
	}
	if p.GID, err = d.ReadUint32(); err != nil {
		return p, err
	}
	ng, err := d.ReadUint32()
	if err != nil {
		return p, err
	}
	if ng > 16 {
		return p, fmt.Errorf(core.Tr("AUTH_SYS 附加组数量 %d 超过上限 16", "AUTH_SYS auxiliary group count %d exceeds limit 16"), ng)
	}
	p.GIDs = make([]uint32, 0, ng)
	for i := uint32(0); i < ng; i++ {
		g, err := d.ReadUint32()
		if err != nil {
			return p, err
		}
		p.GIDs = append(p.GIDs, g)
	}
	return p, nil
}

func writeOpaqueAuth(e *XDREncoder, a OpaqueAuth) {
	e.WriteUint32(a.Flavor)
	e.WriteOpaque(a.Body)
}

func readOpaqueAuth(d *XDRDecoder) (OpaqueAuth, error) {
	var a OpaqueAuth
	var err error
	if a.Flavor, err = d.ReadUint32(); err != nil {
		return a, err
	}
	if a.Body, err = d.ReadOpaque(MaxOpaqueAuthLen); err != nil {
		return a, err
	}
	return a, nil
}

// EncodeCall builds a serialized ONC RPC v2 CALL message (without TCP record mark).
func EncodeCall(xid, prog, vers, proc uint32, cred, verf OpaqueAuth, args []byte) []byte {
	e := NewXDREncoder()
	e.WriteUint32(xid)
	e.WriteUint32(MsgCall)
	e.WriteUint32(RPCVersion)
	e.WriteUint32(prog)
	e.WriteUint32(vers)
	e.WriteUint32(proc)
	writeOpaqueAuth(e, cred)
	writeOpaqueAuth(e, verf)
	if len(args) > 0 {
		e.WriteRaw(args)
	}
	return e.Bytes()
}

// DecodeCall parses an ONC RPC v2 CALL message (without TCP record mark).
func DecodeCall(msg []byte) (RPCCall, error) {
	d := NewXDRDecoder(msg)
	var c RPCCall
	var err error
	if c.XID, err = d.ReadUint32(); err != nil {
		return c, err
	}
	mt, err := d.ReadUint32()
	if err != nil {
		return c, err
	}
	if mt != MsgCall {
		return c, fmt.Errorf(core.Tr("非 RPC CALL 消息类型: %d", "not an RPC CALL message type: %d"), mt)
	}
	if c.RPCVers, err = d.ReadUint32(); err != nil {
		return c, err
	}
	if c.Prog, err = d.ReadUint32(); err != nil {
		return c, err
	}
	if c.Vers, err = d.ReadUint32(); err != nil {
		return c, err
	}
	if c.Proc, err = d.ReadUint32(); err != nil {
		return c, err
	}
	if c.Cred, err = readOpaqueAuth(d); err != nil {
		return c, err
	}
	if c.Verf, err = readOpaqueAuth(d); err != nil {
		return c, err
	}
	c.Args = d.Rest()
	return c, nil
}

// EncodeAcceptedReply encodes a MSG_ACCEPTED reply.
func EncodeAcceptedReply(xid, acceptStat uint32, verf OpaqueAuth, results []byte) []byte {
	e := NewXDREncoder()
	e.WriteUint32(xid)
	e.WriteUint32(MsgReply)
	e.WriteUint32(ReplyAccepted)
	writeOpaqueAuth(e, verf)
	e.WriteUint32(acceptStat)
	if acceptStat == AcceptSuccess && len(results) > 0 {
		e.WriteRaw(results)
	}
	return e.Bytes()
}

// EncodeProgMismatchReply encodes a PROG_MISMATCH accepted reply.
func EncodeProgMismatchReply(xid, low, high uint32) []byte {
	e := NewXDREncoder()
	e.WriteUint32(xid)
	e.WriteUint32(MsgReply)
	e.WriteUint32(ReplyAccepted)
	writeOpaqueAuth(e, OpaqueAuth{Flavor: AuthNone})
	e.WriteUint32(AcceptProgMismatch)
	e.WriteUint32(low)
	e.WriteUint32(high)
	return e.Bytes()
}

// EncodeRPCMismatchReply encodes a MSG_DENIED / RPC_MISMATCH reply.
func EncodeRPCMismatchReply(xid, low, high uint32) []byte {
	e := NewXDREncoder()
	e.WriteUint32(xid)
	e.WriteUint32(MsgReply)
	e.WriteUint32(ReplyDenied)
	e.WriteUint32(RejectRPCMismatch)
	e.WriteUint32(low)
	e.WriteUint32(high)
	return e.Bytes()
}

// EncodeAuthErrorReply encodes a MSG_DENIED / AUTH_ERROR reply.
func EncodeAuthErrorReply(xid, authStat uint32) []byte {
	e := NewXDREncoder()
	e.WriteUint32(xid)
	e.WriteUint32(MsgReply)
	e.WriteUint32(ReplyDenied)
	e.WriteUint32(RejectAuthError)
	e.WriteUint32(authStat)
	return e.Bytes()
}

// DecodeReply parses an ONC RPC v2 REPLY message (without TCP record mark).
func DecodeReply(msg []byte) (RPCReply, error) {
	d := NewXDRDecoder(msg)
	var r RPCReply
	var err error
	if r.XID, err = d.ReadUint32(); err != nil {
		return r, err
	}
	mt, err := d.ReadUint32()
	if err != nil {
		return r, err
	}
	if mt != MsgReply {
		return r, fmt.Errorf(core.Tr("非 RPC REPLY 消息类型: %d", "not an RPC REPLY message type: %d"), mt)
	}
	if r.ReplyStat, err = d.ReadUint32(); err != nil {
		return r, err
	}
	switch r.ReplyStat {
	case ReplyAccepted:
		if r.Verf, err = readOpaqueAuth(d); err != nil {
			return r, err
		}
		if r.AcceptStat, err = d.ReadUint32(); err != nil {
			return r, err
		}
		if r.AcceptStat == AcceptProgMismatch {
			if r.Low, err = d.ReadUint32(); err != nil {
				return r, err
			}
			if r.High, err = d.ReadUint32(); err != nil {
				return r, err
			}
		} else if r.AcceptStat == AcceptSuccess {
			r.Results = d.Rest()
		}
	case ReplyDenied:
		if r.RejectStat, err = d.ReadUint32(); err != nil {
			return r, err
		}
		switch r.RejectStat {
		case RejectRPCMismatch:
			if r.Low, err = d.ReadUint32(); err != nil {
				return r, err
			}
			if r.High, err = d.ReadUint32(); err != nil {
				return r, err
			}
		case RejectAuthError:
			if r.AuthStat, err = d.ReadUint32(); err != nil {
				return r, err
			}
		default:
			return r, fmt.Errorf(core.Tr("未知 reject_stat: %d", "unknown reject_stat: %d"), r.RejectStat)
		}
	default:
		return r, fmt.Errorf(core.Tr("未知 reply_stat: %d", "unknown reply_stat: %d"), r.ReplyStat)
	}
	return r, nil
}

// PeekMsgType extracts (xid, msgType) from raw RPC payload (no TCP record mark).
func PeekMsgType(msg []byte) (uint32, uint32, error) {
	if len(msg) < 8 {
		return 0, 0, errors.New(core.Tr("RPC 报文不足 8B", "RPC packet shorter than 8B"))
	}
	return binary.BigEndian.Uint32(msg[:4]), binary.BigEndian.Uint32(msg[4:8]), nil
}
