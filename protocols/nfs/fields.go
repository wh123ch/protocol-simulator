package nfs

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"

	"protosim/core"
)

func fmtHexPreview(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	if len(b) > 48 {
		return strings.ToUpper(hex.EncodeToString(b[:48])) + fmt.Sprintf("...(%dB)", len(b))
	}
	return strings.ToUpper(hex.EncodeToString(b))
}

// DescribeRPCPacket decodes any raw ONC RPC v2 message (TCP with 4B record mark
// or UDP without record mark), including malformed/short packets, into non-empty
// FieldDetail entries for ProtoSim frame logging.
func DescribeRPCPacket(raw []byte, isTCP bool) (summary, fc string, fields []core.FieldDetail, isErr bool) {
	return describeRPC(raw, isTCP, 0, 0, 0)
}

// DescribeRPCReply decodes an ONC RPC v2 reply with known calling (prog, vers, proc)
// context so nfsstat3 / mountstat3 / Portmap results are parsed cleanly.
func DescribeRPCReply(raw []byte, isTCP bool, prog, vers, proc uint32) (summary, fc string, fields []core.FieldDetail, isErr bool) {
	return describeRPC(raw, isTCP, prog, vers, proc)
}

func describeRPC(raw []byte, isTCP bool, ctxProg, ctxVers, ctxProc uint32) (summary, fc string, fields []core.FieldDetail, isErr bool) {
	if len(raw) == 0 {
		return core.Tr("RPC 空报文 (0B)", "RPC empty packet (0B)"), "ERR", []core.FieldDetail{
			{Name: "RPC.Error", Raw: "EMPTY", Value: core.Tr("报文长度为 0 字节", "Packet length is 0 bytes")},
		}, true
	}

	payload := raw
	if isTCP {
		if len(raw) < 4 {
			return fmt.Sprintf(core.Tr("RPC/TCP 异常短帧 (%dB)", "RPC/TCP short frame (%dB)"), len(raw)), "ERR", []core.FieldDetail{
				{Name: "RPC.RecordMark", Raw: fmtHexPreview(raw), Value: fmt.Sprintf(core.Tr("不足 4 字节记录标记头 (%dB)", "Shorter than 4-byte record mark header (%dB)"), len(raw))},
			}, true
		}
		rm := binary.BigEndian.Uint32(raw[:4])
		lastFrag := (rm & 0x80000000) != 0
		fragLen := rm & 0x7FFFFFFF
		lastStr := core.Tr("0 (非末片)", "0 (more fragments)")
		if lastFrag {
			lastStr = core.Tr("1 (末片)", "1 (last fragment)")
		}
		fields = append(fields, core.FieldDetail{
			Name:  "RPC.RecordMark",
			Raw:   fmt.Sprintf("0x%08X", rm),
			Value: fmt.Sprintf("LastFrag=%s, FragLen=%dB", lastStr, fragLen),
		})
		payload = raw[4:]
	}

	if len(payload) < 8 {
		fields = append(fields,
			core.FieldDetail{Name: "RPC.Raw", Raw: fmtHexPreview(payload), Value: fmt.Sprintf(core.Tr("%d 字节", "%d bytes"), len(payload))},
			core.FieldDetail{Name: "RPC.Error", Raw: "SHORT", Value: core.Tr("ONC RPC 公共头不足 8 字节 (XID + MsgType)", "ONC RPC header shorter than 8 bytes (XID + MsgType)")},
		)
		return fmt.Sprintf(core.Tr("RPC 异常短帧 (%dB)", "RPC short frame (%dB)"), len(raw)), "ERR", fields, true
	}

	xid := binary.BigEndian.Uint32(payload[:4])
	mtype := binary.BigEndian.Uint32(payload[4:8])
	fields = append(fields,
		core.FieldDetail{Name: "RPC.XID", Raw: fmt.Sprintf("0x%08X", xid), Value: fmt.Sprintf("%d", xid)},
		core.FieldDetail{Name: "RPC.MsgType", Raw: fmt.Sprintf("%d", mtype), Value: msgTypeName(mtype)},
	)

	switch mtype {
	case MsgCall:
		call, err := DecodeCall(payload)
		if err != nil {
			fields = append(fields,
				core.FieldDetail{Name: "RPC.Raw", Raw: fmtHexPreview(payload), Value: fmt.Sprintf(core.Tr("%d 字节", "%d bytes"), len(payload))},
				core.FieldDetail{Name: "RPC.Error", Raw: "DECODE_ERR", Value: err.Error()},
			)
			return fmt.Sprintf(core.Tr("RPC CALL 解析失败 XID=0x%08X: %s", "RPC CALL decode failed XID=0x%08X: %s"), xid, err.Error()), "ERR", fields, true
		}
		pName := ProgramName(call.Prog)
		procName := ProcName(call.Prog, call.Proc)
		fc = fmt.Sprintf("%s.%s", pName, procName)
		fields = append(fields,
			core.FieldDetail{Name: "RPC.RPCVers", Raw: fmt.Sprintf("%d", call.RPCVers), Value: fmt.Sprintf("v%d", call.RPCVers)},
			core.FieldDetail{Name: "RPC.Program", Raw: fmt.Sprintf("%d", call.Prog), Value: pName},
			core.FieldDetail{Name: "RPC.Version", Raw: fmt.Sprintf("%d", call.Vers), Value: fmt.Sprintf("v%d", call.Vers)},
			core.FieldDetail{Name: "RPC.Procedure", Raw: fmt.Sprintf("%d", call.Proc), Value: procName},
			core.FieldDetail{Name: "RPC.AuthFlavor", Raw: fmt.Sprintf("%d", call.Cred.Flavor), Value: AuthFlavorName(call.Cred.Flavor)},
		)
		if call.Cred.Flavor == AuthSys {
			if ap, aerr := DecodeAuthSys(call.Cred.Body); aerr == nil {
				fields = append(fields, core.FieldDetail{
					Name:  "RPC.AuthSys",
					Raw:   fmt.Sprintf("uid=%d gid=%d", ap.UID, ap.GID),
					Value: fmt.Sprintf("host=%s uid=%d gid=%d gids=%v stamp=%d", ap.MachineName, ap.UID, ap.GID, ap.GIDs, ap.Stamp),
				})
			} else {
				fields = append(fields, core.FieldDetail{
					Name:  "RPC.AuthSys",
					Raw:   "INVALID",
					Value: aerr.Error(),
				})
				isErr = true
			}
		}
		fields = append(fields, core.FieldDetail{
			Name:  "RPC.VerfFlavor",
			Raw:   fmt.Sprintf("%d", call.Verf.Flavor),
			Value: AuthFlavorName(call.Verf.Flavor),
		})
		argFields, argSummary := describeCallArgs(call.Prog, call.Vers, call.Proc, call.Args)
		fields = append(fields, argFields...)
		sum := fmt.Sprintf("CALL %s v%d %s XID=0x%08X", pName, call.Vers, procName, xid)
		if argSummary != "" {
			sum += " " + argSummary
		}
		if call.RPCVers != RPCVersion {
			isErr = true
		}
		return sum, fc, fields, isErr

	case MsgReply:
		rep, err := DecodeReply(payload)
		if err != nil {
			fields = append(fields,
				core.FieldDetail{Name: "RPC.Raw", Raw: fmtHexPreview(payload), Value: fmt.Sprintf(core.Tr("%d 字节", "%d bytes"), len(payload))},
				core.FieldDetail{Name: "RPC.Error", Raw: "DECODE_ERR", Value: err.Error()},
			)
			return fmt.Sprintf(core.Tr("RPC REPLY 解析失败 XID=0x%08X: %s", "RPC REPLY decode failed XID=0x%08X: %s"), xid, err.Error()), "ERR", fields, true
		}
		rsName := "MSG_ACCEPTED (0)"
		if rep.ReplyStat == ReplyDenied {
			rsName = "MSG_DENIED (1)"
		}
		fields = append(fields, core.FieldDetail{
			Name:  "RPC.ReplyStat",
			Raw:   fmt.Sprintf("%d", rep.ReplyStat),
			Value: rsName,
		})
		prefix := "REPLY"
		if ctxProg != 0 {
			prefix = fmt.Sprintf("REPLY %s.%s", ProgramName(ctxProg), ProcName(ctxProg, ctxProc))
			fc = fmt.Sprintf("%s.%s", ProgramName(ctxProg), ProcName(ctxProg, ctxProc))
			fields = append(fields,
				core.FieldDetail{Name: "RPC.Program", Raw: fmt.Sprintf("%d", ctxProg), Value: ProgramName(ctxProg)},
				core.FieldDetail{Name: "RPC.Procedure", Raw: fmt.Sprintf("%d", ctxProc), Value: ProcName(ctxProg, ctxProc)},
			)
		} else {
			fc = "REPLY"
		}
		if rep.ReplyStat == ReplyDenied {
			fields = append(fields, core.FieldDetail{
				Name:  "RPC.RejectStat",
				Raw:   fmt.Sprintf("%d", rep.RejectStat),
				Value: RejectStatText(rep.RejectStat),
			})
			if rep.RejectStat == RejectRPCMismatch {
				fields = append(fields, core.FieldDetail{
					Name:  "RPC.MismatchRange",
					Raw:   fmt.Sprintf("%d..%d", rep.Low, rep.High),
					Value: fmt.Sprintf(core.Tr("支持 RPC 版本 %d..%d", "Supported RPC versions %d..%d"), rep.Low, rep.High),
				})
			} else {
				fields = append(fields, core.FieldDetail{
					Name:  "RPC.AuthStat",
					Raw:   fmt.Sprintf("%d", rep.AuthStat),
					Value: AuthStatText(rep.AuthStat),
				})
			}
			return fmt.Sprintf("%s DENIED XID=0x%08X %s", prefix, xid, RejectStatText(rep.RejectStat)), fc, fields, true
		}

		fields = append(fields,
			core.FieldDetail{Name: "RPC.VerfFlavor", Raw: fmt.Sprintf("%d", rep.Verf.Flavor), Value: AuthFlavorName(rep.Verf.Flavor)},
			core.FieldDetail{Name: "RPC.AcceptStat", Raw: fmt.Sprintf("%d", rep.AcceptStat), Value: AcceptStatText(rep.AcceptStat)},
		)
		if rep.AcceptStat == AcceptProgMismatch {
			fields = append(fields, core.FieldDetail{
				Name:  "RPC.MismatchRange",
				Raw:   fmt.Sprintf("%d..%d", rep.Low, rep.High),
				Value: fmt.Sprintf(core.Tr("支持程序版本 %d..%d", "Supported program versions %d..%d"), rep.Low, rep.High),
			})
			return fmt.Sprintf("%s PROG_MISMATCH (%d..%d) XID=0x%08X", prefix, rep.Low, rep.High, xid), fc, fields, true
		}
		if rep.AcceptStat != AcceptSuccess {
			return fmt.Sprintf("%s %s XID=0x%08X", prefix, AcceptStatText(rep.AcceptStat), xid), fc, fields, true
		}

		resFields, resSum, resErr := describeReplyResults(ctxProg, ctxVers, ctxProc, rep.Results)
		fields = append(fields, resFields...)
		sum := fmt.Sprintf("%s XID=0x%08X", prefix, xid)
		if resSum != "" {
			sum += " " + resSum
		}
		return sum, fc, fields, resErr

	default:
		fields = append(fields, core.FieldDetail{
			Name:  "RPC.Error",
			Raw:   fmt.Sprintf("%d", mtype),
			Value: fmt.Sprintf(core.Tr("非法 msg_type (%d)，规范仅允许 0=CALL 或 1=REPLY", "Invalid msg_type (%d); spec allows only 0=CALL or 1=REPLY"), mtype),
		})
		return fmt.Sprintf(core.Tr("RPC 非法消息类型=%d XID=0x%08X", "RPC invalid message type=%d XID=0x%08X"), mtype, xid), "ERR", fields, true
	}
}

func msgTypeName(m uint32) string {
	switch m {
	case MsgCall:
		return core.Tr("CALL (0 调用)", "CALL (0)")
	case MsgReply:
		return core.Tr("REPLY (1 应答)", "REPLY (1)")
	default:
		return fmt.Sprintf("UNKNOWN_%d", m)
	}
}

func describeCallArgs(prog, vers, proc uint32, args []byte) ([]core.FieldDetail, string) {
	if len(args) == 0 {
		return nil, ""
	}
	d := NewXDRDecoder(args)
	var out []core.FieldDetail
	switch prog {
	case ProgPortmap:
		if proc == PmapProcGetPort || proc == PmapProcSet || proc == PmapProcUnset {
			mp, e1 := d.ReadUint32()
			mv, e2 := d.ReadUint32()
			mprot, e3 := d.ReadUint32()
			if e1 == nil && e2 == nil && e3 == nil {
				protName := fmt.Sprintf("%d", mprot)
				if mprot == IPProtoTCP {
					protName = "TCP(6)"
				} else if mprot == IPProtoUDP {
					protName = "UDP(17)"
				}
				out = append(out, core.FieldDetail{
					Name:  "PMAP.Mapping",
					Raw:   fmt.Sprintf("%d/v%d/%d", mp, mv, mprot),
					Value: fmt.Sprintf("prog=%s(%d) vers=%d prot=%s", ProgramName(mp), mp, mv, protName),
				})
				return out, fmt.Sprintf("query=%s/v%d/%s", ProgramName(mp), mv, protName)
			}
		}
	case ProgMount:
		if proc == MountProcMnt || proc == MountProcUmnt {
			if p, err := d.ReadString(MntPathLen); err == nil {
				out = append(out, core.FieldDetail{Name: "MOUNT.Dirpath", Raw: p, Value: p})
				return out, "path=" + p
			}
		}
	case ProgNFS:
		switch proc {
		case NFS3ProcGetAttr, NFS3ProcFSStat, NFS3ProcFSInfo, NFS3ProcPathConf, NFS3ProcReadLink:
			if fh, err := d.ReadOpaque(NFS3FHSize); err == nil {
				out = append(out, core.FieldDetail{Name: "NFS3.FH", Raw: fmtHexPreview(fh), Value: fmt.Sprintf("%dB", len(fh))})
			}
		case NFS3ProcLookup, NFS3ProcRemove, NFS3ProcRmdir:
			if fh, name, err := readDirOpArgs3(d); err == nil {
				out = append(out,
					core.FieldDetail{Name: "NFS3.DirFH", Raw: fmtHexPreview(fh), Value: fmt.Sprintf("%dB", len(fh))},
					core.FieldDetail{Name: "NFS3.Name", Raw: name, Value: name},
				)
				return out, "name=" + name
			}
		case NFS3ProcCreate:
			if fh, name, err := readDirOpArgs3(d); err == nil {
				out = append(out,
					core.FieldDetail{Name: "NFS3.DirFH", Raw: fmtHexPreview(fh), Value: fmt.Sprintf("%dB", len(fh))},
					core.FieldDetail{Name: "NFS3.Name", Raw: name, Value: name},
				)
				if mode, merr := d.ReadUint32(); merr == nil {
					out = append(out, core.FieldDetail{Name: "NFS3.CreateMode", Raw: fmt.Sprintf("%d", mode), Value: CreateModeName(mode)})
					return out, fmt.Sprintf("name=%s mode=%d", name, mode)
				}
				return out, "name=" + name
			}
		case NFS3ProcMkdir:
			if fh, name, err := readDirOpArgs3(d); err == nil {
				out = append(out,
					core.FieldDetail{Name: "NFS3.DirFH", Raw: fmtHexPreview(fh), Value: fmt.Sprintf("%dB", len(fh))},
					core.FieldDetail{Name: "NFS3.Name", Raw: name, Value: name},
				)
				return out, "dir=" + name
			}
		case NFS3ProcRename:
			if ffh, fn, e1 := readDirOpArgs3(d); e1 == nil {
				if tfh, tn, e2 := readDirOpArgs3(d); e2 == nil {
					out = append(out,
						core.FieldDetail{Name: "NFS3.FromDirFH", Raw: fmtHexPreview(ffh), Value: fn},
						core.FieldDetail{Name: "NFS3.ToDirFH", Raw: fmtHexPreview(tfh), Value: tn},
					)
					return out, fmt.Sprintf("%s -> %s", fn, tn)
				}
			}
		case NFS3ProcRead:
			if fh, err := d.ReadOpaque(NFS3FHSize); err == nil {
				off, e1 := d.ReadUint64()
				cnt, e2 := d.ReadUint32()
				if e1 == nil && e2 == nil {
					out = append(out,
						core.FieldDetail{Name: "NFS3.FH", Raw: fmtHexPreview(fh), Value: fmt.Sprintf("%dB", len(fh))},
						core.FieldDetail{Name: "NFS3.Offset", Raw: fmt.Sprintf("%d", off), Value: fmt.Sprintf("%d", off)},
						core.FieldDetail{Name: "NFS3.Count", Raw: fmt.Sprintf("%d", cnt), Value: fmt.Sprintf("%dB", cnt)},
					)
					return out, fmt.Sprintf("off=%d cnt=%d", off, cnt)
				}
			}
		case NFS3ProcWrite:
			if fh, err := d.ReadOpaque(NFS3FHSize); err == nil {
				off, e1 := d.ReadUint64()
				cnt, e2 := d.ReadUint32()
				stable, e3 := d.ReadUint32()
				if e1 == nil && e2 == nil && e3 == nil {
					out = append(out,
						core.FieldDetail{Name: "NFS3.FH", Raw: fmtHexPreview(fh), Value: fmt.Sprintf("%dB", len(fh))},
						core.FieldDetail{Name: "NFS3.Offset", Raw: fmt.Sprintf("%d", off), Value: fmt.Sprintf("%d", off)},
						core.FieldDetail{Name: "NFS3.Count", Raw: fmt.Sprintf("%d", cnt), Value: fmt.Sprintf("%dB", cnt)},
						core.FieldDetail{Name: "NFS3.Stable", Raw: fmt.Sprintf("%d", stable), Value: StableHowName(stable)},
					)
					return out, fmt.Sprintf("off=%d cnt=%d stable=%d", off, cnt, stable)
				}
			}
		case NFS3ProcCommit:
			if fh, err := d.ReadOpaque(NFS3FHSize); err == nil {
				off, e1 := d.ReadUint64()
				cnt, e2 := d.ReadUint32()
				if e1 == nil && e2 == nil {
					out = append(out,
						core.FieldDetail{Name: "NFS3.FH", Raw: fmtHexPreview(fh), Value: fmt.Sprintf("%dB", len(fh))},
						core.FieldDetail{Name: "NFS3.CommitRange", Raw: fmt.Sprintf("%d+%d", off, cnt), Value: fmt.Sprintf("offset=%d count=%d", off, cnt)},
					)
					return out, fmt.Sprintf("off=%d cnt=%d", off, cnt)
				}
			}
		case NFS3ProcReadDir, NFS3ProcReadDirPlus:
			if fh, err := d.ReadOpaque(NFS3FHSize); err == nil {
				ck, _ := d.ReadUint64()
				out = append(out,
					core.FieldDetail{Name: "NFS3.DirFH", Raw: fmtHexPreview(fh), Value: fmt.Sprintf("%dB", len(fh))},
					core.FieldDetail{Name: "NFS3.Cookie", Raw: fmt.Sprintf("%d", ck), Value: fmt.Sprintf("%d", ck)},
				)
				return out, fmt.Sprintf("cookie=%d", ck)
			}
		}
	}
	if len(out) == 0 {
		out = append(out, core.FieldDetail{
			Name:  "RPC.Args",
			Raw:   fmtHexPreview(args),
			Value: fmt.Sprintf(core.Tr("%d 字节参数", "%d bytes args"), len(args)),
		})
	}
	return out, ""
}

func describeReplyResults(prog, vers, proc uint32, res []byte) ([]core.FieldDetail, string, bool) {
	_ = vers
	if len(res) == 0 {
		return []core.FieldDetail{
			{Name: "RPC.Results", Raw: "", Value: core.Tr("0 字节 (void)", "0 bytes (void)")},
		}, "OK", false
	}
	d := NewXDRDecoder(res)
	switch prog {
	case ProgPortmap:
		if proc == PmapProcGetPort {
			if port, err := d.ReadUint32(); err == nil {
				return []core.FieldDetail{
					{Name: "PMAP.Port", Raw: fmt.Sprintf("%d", port), Value: fmt.Sprintf(core.Tr("端口 %d", "Port %d"), port)},
				}, fmt.Sprintf("port=%d", port), port == 0
			}
		}
	case ProgMount:
		if proc == MountProcMnt {
			if st, err := d.ReadUint32(); err == nil {
				out := []core.FieldDetail{
					{Name: "MOUNT.Status", Raw: fmt.Sprintf("%d", st), Value: MountStatText(st)},
				}
				if st == Mnt3OK {
					if fh, ferr := d.ReadOpaque(FHSize3); ferr == nil {
						out = append(out, core.FieldDetail{Name: "MOUNT.RootFH", Raw: fmtHexPreview(fh), Value: fmt.Sprintf("%dB", len(fh))})
					}
				}
				return out, MountStatText(st), st != Mnt3OK
			}
		}
	case ProgNFS:
		if proc != NFS3ProcNull {
			if st, err := d.ReadUint32(); err == nil {
				out := []core.FieldDetail{
					{Name: "NFS3.Status", Raw: fmt.Sprintf("%d", st), Value: NFSStatText(st)},
				}
				if len(res) > 4 {
					out = append(out, core.FieldDetail{
						Name:  "RPC.PayloadLen",
						Raw:   fmt.Sprintf("%d", len(res)),
						Value: fmt.Sprintf(core.Tr("%d 字节应答载荷", "%d bytes reply payload"), len(res)),
					})
				}
				return out, NFSStatText(st), st != NFS3OK
			}
		}
	}
	return []core.FieldDetail{
		{Name: "RPC.Results", Raw: fmtHexPreview(res), Value: fmt.Sprintf(core.Tr("%d 字节应答载荷", "%d bytes reply payload"), len(res))},
	}, fmt.Sprintf("OK (%dB)", len(res)), false
}
