package nfs

import (
	"fmt"

	"protosim/core"
)

const (
	ProtocolID           = "nfs"
	DefaultPort          = 2049
	DefaultPortmapPort   = 111
	ServerConfigFileName = "nfs-server.json"
	DefaultFilesDirName  = "nfs-files"
	DefaultExportPath    = "/export"
)

// ONC RPC v2 program numbers and versions (RFC 5531 Appendix C, RFC 1813, RFC 1833).
const (
	RPCVersion uint32 = 2

	ProgPortmap   uint32 = 100000
	VersPortmapV2 uint32 = 2

	ProgNFS  uint32 = 100003
	VersNFS3 uint32 = 3

	ProgMount  uint32 = 100005
	VersMount3 uint32 = 3

	IPProtoTCP uint32 = 6
	IPProtoUDP uint32 = 17
)

// ONC RPC v2 message types & status enums (RFC 5531 §8.2, §9).
const (
	MsgCall  uint32 = 0
	MsgReply uint32 = 1

	ReplyAccepted uint32 = 0
	ReplyDenied   uint32 = 1

	AcceptSuccess      uint32 = 0
	AcceptProgUnavail  uint32 = 1
	AcceptProgMismatch uint32 = 2
	AcceptProcUnavail  uint32 = 3
	AcceptGarbageArgs  uint32 = 4
	AcceptSystemErr    uint32 = 5

	RejectRPCMismatch uint32 = 0
	RejectAuthError   uint32 = 1

	AuthOK           uint32 = 0
	AuthBadCred      uint32 = 1
	AuthRejectedCred uint32 = 2
	AuthBadVerf      uint32 = 3
	AuthRejectedVerf uint32 = 4
	AuthTooWeak      uint32 = 5
	AuthInvalidResp  uint32 = 6
	AuthFailed       uint32 = 7

	AuthNone  uint32 = 0
	AuthSys   uint32 = 1
	AuthShort uint32 = 2
	AuthDH    uint32 = 3
	AuthGSS   uint32 = 6

	MaxOpaqueAuthLen = 400
	MaxRPCRecordSize = 16 * 1024 * 1024
)

// Portmap v2 procedures (RFC 1833 §3.1).
const (
	PmapProcNull    uint32 = 0
	PmapProcSet     uint32 = 1
	PmapProcUnset   uint32 = 2
	PmapProcGetPort uint32 = 3
	PmapProcDump    uint32 = 4
	PmapProcCallIt  uint32 = 5
)

// Mount v3 procedures & sizes (RFC 1813 §5).
const (
	MountProcNull    uint32 = 0
	MountProcMnt     uint32 = 1
	MountProcDump    uint32 = 2
	MountProcUmnt    uint32 = 3
	MountProcUmntAll uint32 = 4
	MountProcExport  uint32 = 5

	MntPathLen = 1024
	MntNameLen = 255
	FHSize3    = 64
)

// Mount v3 status codes (mountstat3, RFC 1813 §5.1.5).
const (
	Mnt3OK             uint32 = 0
	Mnt3ErrPerm        uint32 = 1
	Mnt3ErrNoEnt       uint32 = 2
	Mnt3ErrIO          uint32 = 5
	Mnt3ErrAcces       uint32 = 13
	Mnt3ErrNotDir      uint32 = 20
	Mnt3ErrInval       uint32 = 22
	Mnt3ErrNameTooLong uint32 = 63
	Mnt3ErrNotSupp     uint32 = 10004
	Mnt3ErrServerFault uint32 = 10006
)

// NFSv3 sizes & procedures (RFC 1813 §2.4, §3).
const (
	NFS3FHSize         = 64
	NFS3CookieVerfSize = 8
	NFS3CreateVerfSize = 8
	NFS3WriteVerfSize  = 8

	NFS3ProcNull        uint32 = 0
	NFS3ProcGetAttr     uint32 = 1
	NFS3ProcSetAttr     uint32 = 2
	NFS3ProcLookup      uint32 = 3
	NFS3ProcAccess      uint32 = 4
	NFS3ProcReadLink    uint32 = 5
	NFS3ProcRead        uint32 = 6
	NFS3ProcWrite       uint32 = 7
	NFS3ProcCreate      uint32 = 8
	NFS3ProcMkdir       uint32 = 9
	NFS3ProcSymlink     uint32 = 10
	NFS3ProcMknod       uint32 = 11
	NFS3ProcRemove      uint32 = 12
	NFS3ProcRmdir       uint32 = 13
	NFS3ProcRename      uint32 = 14
	NFS3ProcLink        uint32 = 15
	NFS3ProcReadDir     uint32 = 16
	NFS3ProcReadDirPlus uint32 = 17
	NFS3ProcFSStat      uint32 = 18
	NFS3ProcFSInfo      uint32 = 19
	NFS3ProcPathConf    uint32 = 20
	NFS3ProcCommit      uint32 = 21
)

// NFSv3 status codes (nfsstat3, RFC 1813 §2.5).
const (
	NFS3OK             uint32 = 0
	NFS3ErrPerm        uint32 = 1
	NFS3ErrNoEnt       uint32 = 2
	NFS3ErrIO          uint32 = 5
	NFS3ErrNXIO        uint32 = 6
	NFS3ErrAcces       uint32 = 13
	NFS3ErrExist       uint32 = 17
	NFS3ErrXDev        uint32 = 18
	NFS3ErrNoDev       uint32 = 19
	NFS3ErrNotDir      uint32 = 20
	NFS3ErrIsDir       uint32 = 21
	NFS3ErrInval       uint32 = 22
	NFS3ErrFBig        uint32 = 27
	NFS3ErrNoSpc       uint32 = 28
	NFS3ErrROFS        uint32 = 30
	NFS3ErrMLink       uint32 = 31
	NFS3ErrNameTooLong uint32 = 63
	NFS3ErrNotEmpty    uint32 = 66
	NFS3ErrDQuot       uint32 = 69
	NFS3ErrStale       uint32 = 70
	NFS3ErrRemote      uint32 = 71
	NFS3ErrBadHandle   uint32 = 10001
	NFS3ErrNotSync     uint32 = 10002
	NFS3ErrBadCookie   uint32 = 10003
	NFS3ErrNotSupp     uint32 = 10004
	NFS3ErrTooSmall    uint32 = 10005
	NFS3ErrServerFault uint32 = 10006
	NFS3ErrBadType     uint32 = 10007
	NFS3ErrJukebox     uint32 = 10008
)

// ftype3 (RFC 1813 §2.6).
const (
	NF3Reg  uint32 = 1
	NF3Dir  uint32 = 2
	NF3Blk  uint32 = 3
	NF3Chr  uint32 = 4
	NF3Lnk  uint32 = 5
	NF3Sock uint32 = 6
	NF3FIFO uint32 = 7
)

// ACCESS3 bit flags (RFC 1813 §3.3.4).
const (
	Access3Read    uint32 = 0x0001
	Access3Lookup  uint32 = 0x0002
	Access3Modify  uint32 = 0x0004
	Access3Extend  uint32 = 0x0008
	Access3Delete  uint32 = 0x0010
	Access3Execute uint32 = 0x0020
)

// stable_how (RFC 1813 §3.3.7).
const (
	UnstableHow uint32 = 0
	DataSyncHow uint32 = 1
	FileSyncHow uint32 = 2
)

// createmode3 (RFC 1813 §3.3.8).
const (
	CreateUnchecked uint32 = 0
	CreateGuarded   uint32 = 1
	CreateExclusive uint32 = 2
)

// time_how (RFC 1813 §2.6 sattr3).
const (
	TimeDontChange      uint32 = 0
	TimeSetToServerTime uint32 = 1
	TimeSetToClientTime uint32 = 2
)

// FSINFO3 property bits (RFC 1813 §3.3.19).
const (
	FSF3Link        uint32 = 0x0001
	FSF3Symlink     uint32 = 0x0002
	FSF3Homogeneous uint32 = 0x0008
	FSF3CanSetTime  uint32 = 0x0010
)

func ProgramName(prog uint32) string {
	switch prog {
	case ProgPortmap:
		return "PORTMAP"
	case ProgNFS:
		return "NFS"
	case ProgMount:
		return "MOUNT"
	default:
		return fmt.Sprintf("PROG_%d", prog)
	}
}

func ProcName(prog, proc uint32) string {
	switch prog {
	case ProgNFS:
		switch proc {
		case NFS3ProcNull:
			return "NULL"
		case NFS3ProcGetAttr:
			return "GETATTR"
		case NFS3ProcSetAttr:
			return "SETATTR"
		case NFS3ProcLookup:
			return "LOOKUP"
		case NFS3ProcAccess:
			return "ACCESS"
		case NFS3ProcReadLink:
			return "READLINK"
		case NFS3ProcRead:
			return "READ"
		case NFS3ProcWrite:
			return "WRITE"
		case NFS3ProcCreate:
			return "CREATE"
		case NFS3ProcMkdir:
			return "MKDIR"
		case NFS3ProcSymlink:
			return "SYMLINK"
		case NFS3ProcMknod:
			return "MKNOD"
		case NFS3ProcRemove:
			return "REMOVE"
		case NFS3ProcRmdir:
			return "RMDIR"
		case NFS3ProcRename:
			return "RENAME"
		case NFS3ProcLink:
			return "LINK"
		case NFS3ProcReadDir:
			return "READDIR"
		case NFS3ProcReadDirPlus:
			return "READDIRPLUS"
		case NFS3ProcFSStat:
			return "FSSTAT"
		case NFS3ProcFSInfo:
			return "FSINFO"
		case NFS3ProcPathConf:
			return "PATHCONF"
		case NFS3ProcCommit:
			return "COMMIT"
		}
	case ProgMount:
		switch proc {
		case MountProcNull:
			return "NULL"
		case MountProcMnt:
			return "MNT"
		case MountProcDump:
			return "DUMP"
		case MountProcUmnt:
			return "UMNT"
		case MountProcUmntAll:
			return "UMNTALL"
		case MountProcExport:
			return "EXPORT"
		}
	case ProgPortmap:
		switch proc {
		case PmapProcNull:
			return "NULL"
		case PmapProcSet:
			return "SET"
		case PmapProcUnset:
			return "UNSET"
		case PmapProcGetPort:
			return "GETPORT"
		case PmapProcDump:
			return "DUMP"
		case PmapProcCallIt:
			return "CALLIT"
		}
	}
	return fmt.Sprintf("PROC_%d", proc)
}

func OpKey(prog, proc uint32) string {
	switch prog {
	case ProgNFS:
		return "NFS3_" + ProcName(prog, proc)
	case ProgMount:
		return "MOUNT3_" + ProcName(prog, proc)
	case ProgPortmap:
		return "PMAP2_" + ProcName(prog, proc)
	default:
		return fmt.Sprintf("RPC_%d_%d", prog, proc)
	}
}

func AuthFlavorName(flavor uint32) string {
	switch flavor {
	case AuthNone:
		return core.Tr("AUTH_NONE (无认证)", "AUTH_NONE (no auth)")
	case AuthSys:
		return core.Tr("AUTH_SYS/AUTH_UNIX (系统凭证)", "AUTH_SYS/AUTH_UNIX (system creds)")
	case AuthShort:
		return "AUTH_SHORT"
	case AuthDH:
		return "AUTH_DH"
	case AuthGSS:
		return "RPCSEC_GSS"
	default:
		return fmt.Sprintf("AUTH_%d", flavor)
	}
}

func AcceptStatText(stat uint32) string {
	switch stat {
	case AcceptSuccess:
		return core.Tr("SUCCESS (0 成功)", "SUCCESS (0)")
	case AcceptProgUnavail:
		return core.Tr("PROG_UNAVAIL (1 程序未导出)", "PROG_UNAVAIL (1 program unavailable)")
	case AcceptProgMismatch:
		return core.Tr("PROG_MISMATCH (2 程序版本不匹配)", "PROG_MISMATCH (2 version mismatch)")
	case AcceptProcUnavail:
		return core.Tr("PROC_UNAVAIL (3 过程不支持)", "PROC_UNAVAIL (3 procedure unavailable)")
	case AcceptGarbageArgs:
		return core.Tr("GARBAGE_ARGS (4 参数解码失败)", "GARBAGE_ARGS (4 garbage arguments)")
	case AcceptSystemErr:
		return core.Tr("SYSTEM_ERR (5 系统错误)", "SYSTEM_ERR (5 system error)")
	default:
		return fmt.Sprintf("ACCEPT_STAT_%d", stat)
	}
}

func RejectStatText(stat uint32) string {
	switch stat {
	case RejectRPCMismatch:
		return core.Tr("RPC_MISMATCH (0 RPC版本不匹配)", "RPC_MISMATCH (0 RPC version mismatch)")
	case RejectAuthError:
		return core.Tr("AUTH_ERROR (1 认证失败)", "AUTH_ERROR (1 authentication error)")
	default:
		return fmt.Sprintf("REJECT_STAT_%d", stat)
	}
}

func AuthStatText(stat uint32) string {
	switch stat {
	case AuthOK:
		return "AUTH_OK (0)"
	case AuthBadCred:
		return core.Tr("AUTH_BADCRED (1 凭证损坏)", "AUTH_BADCRED (1 bad credential)")
	case AuthRejectedCred:
		return core.Tr("AUTH_REJECTEDCRED (2 凭证被拒)", "AUTH_REJECTEDCRED (2 rejected credential)")
	case AuthBadVerf:
		return core.Tr("AUTH_BADVERF (3 校验器损坏)", "AUTH_BADVERF (3 bad verifier)")
	case AuthRejectedVerf:
		return core.Tr("AUTH_REJECTEDVERF (4 校验器失效)", "AUTH_REJECTEDVERF (4 rejected verifier)")
	case AuthTooWeak:
		return core.Tr("AUTH_TOOWEAK (5 认证强度不足)", "AUTH_TOOWEAK (5 too weak)")
	case AuthInvalidResp:
		return core.Tr("AUTH_INVALIDRESP (6 响应校验无效)", "AUTH_INVALIDRESP (6 invalid response verifier)")
	case AuthFailed:
		return core.Tr("AUTH_FAILED (7 未知认证错误)", "AUTH_FAILED (7 authentication failed)")
	default:
		return fmt.Sprintf("AUTH_STAT_%d", stat)
	}
}

func NFSStatText(stat uint32) string {
	switch stat {
	case NFS3OK:
		return core.Tr("NFS3_OK (0/0x00 成功)", "NFS3_OK (0/0x00)")
	case NFS3ErrPerm:
		return core.Tr("NFS3ERR_PERM (1/0x01 非属主/无特权)", "NFS3ERR_PERM (1/0x01 not owner/no privilege)")
	case NFS3ErrNoEnt:
		return core.Tr("NFS3ERR_NOENT (2/0x02 文件或目录不存在)", "NFS3ERR_NOENT (2/0x02 no such file or directory)")
	case NFS3ErrIO:
		return core.Tr("NFS3ERR_IO (5/0x05 I/O错误)", "NFS3ERR_IO (5/0x05 I/O error)")
	case NFS3ErrNXIO:
		return core.Tr("NFS3ERR_NXIO (6/0x06 设备或地址不存在)", "NFS3ERR_NXIO (6/0x06 no such device or address)")
	case NFS3ErrAcces:
		return core.Tr("NFS3ERR_ACCES (13/0x0D 权限拒绝)", "NFS3ERR_ACCES (13/0x0D permission denied)")
	case NFS3ErrExist:
		return core.Tr("NFS3ERR_EXIST (17/0x11 文件或目录已存在)", "NFS3ERR_EXIST (17/0x11 already exists)")
	case NFS3ErrXDev:
		return core.Tr("NFS3ERR_XDEV (18/0x12 跨设备操作)", "NFS3ERR_XDEV (18/0x12 cross-device link)")
	case NFS3ErrNoDev:
		return core.Tr("NFS3ERR_NODEV (19/0x13 无此设备)", "NFS3ERR_NODEV (19/0x13 no such device)")
	case NFS3ErrNotDir:
		return core.Tr("NFS3ERR_NOTDIR (20/0x14 不是目录)", "NFS3ERR_NOTDIR (20/0x14 not a directory)")
	case NFS3ErrIsDir:
		return core.Tr("NFS3ERR_ISDIR (21/0x15 目标是目录)", "NFS3ERR_ISDIR (21/0x15 is a directory)")
	case NFS3ErrInval:
		return core.Tr("NFS3ERR_INVAL (22/0x16 参数非法)", "NFS3ERR_INVAL (22/0x16 invalid argument)")
	case NFS3ErrFBig:
		return core.Tr("NFS3ERR_FBIG (27/0x1B 文件过大)", "NFS3ERR_FBIG (27/0x1B file too large)")
	case NFS3ErrNoSpc:
		return core.Tr("NFS3ERR_NOSPC (28/0x1C 空间不足)", "NFS3ERR_NOSPC (28/0x1C no space left)")
	case NFS3ErrROFS:
		return core.Tr("NFS3ERR_ROFS (30/0x1E 只读文件系统)", "NFS3ERR_ROFS (30/0x1E read-only filesystem)")
	case NFS3ErrMLink:
		return core.Tr("NFS3ERR_MLINK (31/0x1F 硬链接过多)", "NFS3ERR_MLINK (31/0x1F too many links)")
	case NFS3ErrNameTooLong:
		return core.Tr("NFS3ERR_NAMETOOLONG (63/0x3F 文件名过长)", "NFS3ERR_NAMETOOLONG (63/0x3F filename too long)")
	case NFS3ErrNotEmpty:
		return core.Tr("NFS3ERR_NOTEMPTY (66/0x42 目录非空)", "NFS3ERR_NOTEMPTY (66/0x42 directory not empty)")
	case NFS3ErrDQuot:
		return core.Tr("NFS3ERR_DQUOT (69/0x45 超出配额)", "NFS3ERR_DQUOT (69/0x45 quota exceeded)")
	case NFS3ErrStale:
		return core.Tr("NFS3ERR_STALE (70/0x46 文件句柄已失效)", "NFS3ERR_STALE (70/0x46 stale file handle)")
	case NFS3ErrRemote:
		return core.Tr("NFS3ERR_REMOTE (71/0x47 远程层级过深)", "NFS3ERR_REMOTE (71/0x47 too many remote levels)")
	case NFS3ErrBadHandle:
		return core.Tr("NFS3ERR_BADHANDLE (10001/0x2711 非法文件句柄)", "NFS3ERR_BADHANDLE (10001/0x2711 illegal file handle)")
	case NFS3ErrNotSync:
		return core.Tr("NFS3ERR_NOT_SYNC (10002/0x2712 更新同步校验不匹配)", "NFS3ERR_NOT_SYNC (10002/0x2712 update sync mismatch)")
	case NFS3ErrBadCookie:
		return core.Tr("NFS3ERR_BAD_COOKIE (10003/0x2713 READDIR Cookie 失效)", "NFS3ERR_BAD_COOKIE (10003/0x2713 stale READDIR cookie)")
	case NFS3ErrNotSupp:
		return core.Tr("NFS3ERR_NOTSUPP (10004/0x2714 操作不支持)", "NFS3ERR_NOTSUPP (10004/0x2714 not supported)")
	case NFS3ErrTooSmall:
		return core.Tr("NFS3ERR_TOOSMALL (10005/0x2715 缓冲区过小)", "NFS3ERR_TOOSMALL (10005/0x2715 buffer too small)")
	case NFS3ErrServerFault:
		return core.Tr("NFS3ERR_SERVERFAULT (10006/0x2716 服务端内部错误)", "NFS3ERR_SERVERFAULT (10006/0x2716 server fault)")
	case NFS3ErrBadType:
		return core.Tr("NFS3ERR_BADTYPE (10007/0x2717 对象类型不支持)", "NFS3ERR_BADTYPE (10007/0x2717 unsupported object type)")
	case NFS3ErrJukebox:
		return core.Tr("NFS3ERR_JUKEBOX (10008/0x2718 资源暂不可用)", "NFS3ERR_JUKEBOX (10008/0x2718 resource temporarily unavailable)")
	default:
		return fmt.Sprintf("NFS3ERR_%d (0x%X)", stat, stat)
	}
}

func MountStatText(stat uint32) string {
	switch stat {
	case Mnt3OK:
		return core.Tr("MNT3_OK (0/0x00 挂载成功)", "MNT3_OK (0/0x00)")
	case Mnt3ErrPerm:
		return core.Tr("MNT3ERR_PERM (1/0x01 无特权)", "MNT3ERR_PERM (1/0x01 not owner)")
	case Mnt3ErrNoEnt:
		return core.Tr("MNT3ERR_NOENT (2/0x02 导出目录不存在)", "MNT3ERR_NOENT (2/0x02 export not found)")
	case Mnt3ErrIO:
		return core.Tr("MNT3ERR_IO (5/0x05 I/O错误)", "MNT3ERR_IO (5/0x05 I/O error)")
	case Mnt3ErrAcces:
		return core.Tr("MNT3ERR_ACCES (13/0x0D 访问被拒)", "MNT3ERR_ACCES (13/0x0D access denied)")
	case Mnt3ErrNotDir:
		return core.Tr("MNT3ERR_NOTDIR (20/0x14 不是目录)", "MNT3ERR_NOTDIR (20/0x14 not a directory)")
	case Mnt3ErrInval:
		return core.Tr("MNT3ERR_INVAL (22/0x16 参数非法)", "MNT3ERR_INVAL (22/0x16 invalid argument)")
	case Mnt3ErrNameTooLong:
		return core.Tr("MNT3ERR_NAMETOOLONG (63/0x3F 路径过长)", "MNT3ERR_NAMETOOLONG (63/0x3F path too long)")
	case Mnt3ErrNotSupp:
		return core.Tr("MNT3ERR_NOTSUPP (10004/0x2714 操作不支持)", "MNT3ERR_NOTSUPP (10004/0x2714 not supported)")
	case Mnt3ErrServerFault:
		return core.Tr("MNT3ERR_SERVERFAULT (10006/0x2716 服务端内部错误)", "MNT3ERR_SERVERFAULT (10006/0x2716 server fault)")
	default:
		return fmt.Sprintf("MNT3ERR_%d (0x%X)", stat, stat)
	}
}

func FTypeName(ft uint32) string {
	switch ft {
	case NF3Reg:
		return core.Tr("NF3REG(文件)", "NF3REG(file)")
	case NF3Dir:
		return core.Tr("NF3DIR(目录)", "NF3DIR(dir)")
	case NF3Blk:
		return core.Tr("NF3BLK(块设备)", "NF3BLK(block)")
	case NF3Chr:
		return core.Tr("NF3CHR(字符设备)", "NF3CHR(char)")
	case NF3Lnk:
		return core.Tr("NF3LNK(符号链接)", "NF3LNK(symlink)")
	case NF3Sock:
		return core.Tr("NF3SOCK(套接字)", "NF3SOCK(socket)")
	case NF3FIFO:
		return core.Tr("NF3FIFO(管道)", "NF3FIFO(fifo)")
	default:
		return fmt.Sprintf("FTYPE_%d", ft)
	}
}

func StableHowName(how uint32) string {
	switch how {
	case UnstableHow:
		return core.Tr("UNSTABLE (0 异步缓存)", "UNSTABLE (0 async cache)")
	case DataSyncHow:
		return core.Tr("DATA_SYNC (1 数据落盘)", "DATA_SYNC (1 data sync)")
	case FileSyncHow:
		return core.Tr("FILE_SYNC (2 数据与元数据同步落盘)", "FILE_SYNC (2 data & metadata sync)")
	default:
		return fmt.Sprintf("STABLE_%d", how)
	}
}

func CreateModeName(m uint32) string {
	switch m {
	case CreateUnchecked:
		return core.Tr("UNCHECKED (0 覆盖创建)", "UNCHECKED (0 overwrite)")
	case CreateGuarded:
		return core.Tr("GUARDED (1 防覆盖创建)", "GUARDED (1 fail if exists)")
	case CreateExclusive:
		return core.Tr("EXCLUSIVE (2 排他创建)", "EXCLUSIVE (2 exclusive)")
	default:
		return fmt.Sprintf("MODE_%d", m)
	}
}
