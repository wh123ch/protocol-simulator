package nfs

import "fmt"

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
		return "AUTH_NONE (无认证)"
	case AuthSys:
		return "AUTH_SYS/AUTH_UNIX (系统凭证)"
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
		return "SUCCESS (0 成功)"
	case AcceptProgUnavail:
		return "PROG_UNAVAIL (1 程序未导出)"
	case AcceptProgMismatch:
		return "PROG_MISMATCH (2 程序版本不匹配)"
	case AcceptProcUnavail:
		return "PROC_UNAVAIL (3 过程不支持)"
	case AcceptGarbageArgs:
		return "GARBAGE_ARGS (4 参数解码失败)"
	case AcceptSystemErr:
		return "SYSTEM_ERR (5 系统错误)"
	default:
		return fmt.Sprintf("ACCEPT_STAT_%d", stat)
	}
}

func RejectStatText(stat uint32) string {
	switch stat {
	case RejectRPCMismatch:
		return "RPC_MISMATCH (0 RPC版本不匹配)"
	case RejectAuthError:
		return "AUTH_ERROR (1 认证失败)"
	default:
		return fmt.Sprintf("REJECT_STAT_%d", stat)
	}
}

func AuthStatText(stat uint32) string {
	switch stat {
	case AuthOK:
		return "AUTH_OK (0)"
	case AuthBadCred:
		return "AUTH_BADCRED (1 凭证损坏)"
	case AuthRejectedCred:
		return "AUTH_REJECTEDCRED (2 凭证被拒)"
	case AuthBadVerf:
		return "AUTH_BADVERF (3 校验器损坏)"
	case AuthRejectedVerf:
		return "AUTH_REJECTEDVERF (4 校验器失效)"
	case AuthTooWeak:
		return "AUTH_TOOWEAK (5 认证强度不足)"
	case AuthInvalidResp:
		return "AUTH_INVALIDRESP (6 响应校验无效)"
	case AuthFailed:
		return "AUTH_FAILED (7 未知认证错误)"
	default:
		return fmt.Sprintf("AUTH_STAT_%d", stat)
	}
}

func NFSStatText(stat uint32) string {
	switch stat {
	case NFS3OK:
		return "NFS3_OK (0/0x00 成功)"
	case NFS3ErrPerm:
		return "NFS3ERR_PERM (1/0x01 非属主/无特权)"
	case NFS3ErrNoEnt:
		return "NFS3ERR_NOENT (2/0x02 文件或目录不存在)"
	case NFS3ErrIO:
		return "NFS3ERR_IO (5/0x05 I/O错误)"
	case NFS3ErrNXIO:
		return "NFS3ERR_NXIO (6/0x06 设备或地址不存在)"
	case NFS3ErrAcces:
		return "NFS3ERR_ACCES (13/0x0D 权限拒绝)"
	case NFS3ErrExist:
		return "NFS3ERR_EXIST (17/0x11 文件或目录已存在)"
	case NFS3ErrXDev:
		return "NFS3ERR_XDEV (18/0x12 跨设备操作)"
	case NFS3ErrNoDev:
		return "NFS3ERR_NODEV (19/0x13 无此设备)"
	case NFS3ErrNotDir:
		return "NFS3ERR_NOTDIR (20/0x14 不是目录)"
	case NFS3ErrIsDir:
		return "NFS3ERR_ISDIR (21/0x15 目标是目录)"
	case NFS3ErrInval:
		return "NFS3ERR_INVAL (22/0x16 参数非法)"
	case NFS3ErrFBig:
		return "NFS3ERR_FBIG (27/0x1B 文件过大)"
	case NFS3ErrNoSpc:
		return "NFS3ERR_NOSPC (28/0x1C 空间不足)"
	case NFS3ErrROFS:
		return "NFS3ERR_ROFS (30/0x1E 只读文件系统)"
	case NFS3ErrMLink:
		return "NFS3ERR_MLINK (31/0x1F 硬链接过多)"
	case NFS3ErrNameTooLong:
		return "NFS3ERR_NAMETOOLONG (63/0x3F 文件名过长)"
	case NFS3ErrNotEmpty:
		return "NFS3ERR_NOTEMPTY (66/0x42 目录非空)"
	case NFS3ErrDQuot:
		return "NFS3ERR_DQUOT (69/0x45 超出配额)"
	case NFS3ErrStale:
		return "NFS3ERR_STALE (70/0x46 文件句柄已失效)"
	case NFS3ErrRemote:
		return "NFS3ERR_REMOTE (71/0x47 远程层级过深)"
	case NFS3ErrBadHandle:
		return "NFS3ERR_BADHANDLE (10001/0x2711 非法文件句柄)"
	case NFS3ErrNotSync:
		return "NFS3ERR_NOT_SYNC (10002/0x2712 更新同步校验不匹配)"
	case NFS3ErrBadCookie:
		return "NFS3ERR_BAD_COOKIE (10003/0x2713 READDIR Cookie 失效)"
	case NFS3ErrNotSupp:
		return "NFS3ERR_NOTSUPP (10004/0x2714 操作不支持)"
	case NFS3ErrTooSmall:
		return "NFS3ERR_TOOSMALL (10005/0x2715 缓冲区过小)"
	case NFS3ErrServerFault:
		return "NFS3ERR_SERVERFAULT (10006/0x2716 服务端内部错误)"
	case NFS3ErrBadType:
		return "NFS3ERR_BADTYPE (10007/0x2717 对象类型不支持)"
	case NFS3ErrJukebox:
		return "NFS3ERR_JUKEBOX (10008/0x2718 资源暂不可用)"
	default:
		return fmt.Sprintf("NFS3ERR_%d (0x%X)", stat, stat)
	}
}

func MountStatText(stat uint32) string {
	switch stat {
	case Mnt3OK:
		return "MNT3_OK (0/0x00 挂载成功)"
	case Mnt3ErrPerm:
		return "MNT3ERR_PERM (1/0x01 无特权)"
	case Mnt3ErrNoEnt:
		return "MNT3ERR_NOENT (2/0x02 导出目录不存在)"
	case Mnt3ErrIO:
		return "MNT3ERR_IO (5/0x05 I/O错误)"
	case Mnt3ErrAcces:
		return "MNT3ERR_ACCES (13/0x0D 访问被拒)"
	case Mnt3ErrNotDir:
		return "MNT3ERR_NOTDIR (20/0x14 不是目录)"
	case Mnt3ErrInval:
		return "MNT3ERR_INVAL (22/0x16 参数非法)"
	case Mnt3ErrNameTooLong:
		return "MNT3ERR_NAMETOOLONG (63/0x3F 路径过长)"
	case Mnt3ErrNotSupp:
		return "MNT3ERR_NOTSUPP (10004/0x2714 操作不支持)"
	case Mnt3ErrServerFault:
		return "MNT3ERR_SERVERFAULT (10006/0x2716 服务端内部错误)"
	default:
		return fmt.Sprintf("MNT3ERR_%d (0x%X)", stat, stat)
	}
}

func FTypeName(ft uint32) string {
	switch ft {
	case NF3Reg:
		return "NF3REG(文件)"
	case NF3Dir:
		return "NF3DIR(目录)"
	case NF3Blk:
		return "NF3BLK(块设备)"
	case NF3Chr:
		return "NF3CHR(字符设备)"
	case NF3Lnk:
		return "NF3LNK(符号链接)"
	case NF3Sock:
		return "NF3SOCK(套接字)"
	case NF3FIFO:
		return "NF3FIFO(管道)"
	default:
		return fmt.Sprintf("FTYPE_%d", ft)
	}
}

func StableHowName(how uint32) string {
	switch how {
	case UnstableHow:
		return "UNSTABLE (0 异步缓存)"
	case DataSyncHow:
		return "DATA_SYNC (1 数据落盘)"
	case FileSyncHow:
		return "FILE_SYNC (2 数据与元数据同步落盘)"
	default:
		return fmt.Sprintf("STABLE_%d", how)
	}
}

func CreateModeName(m uint32) string {
	switch m {
	case CreateUnchecked:
		return "UNCHECKED (0 覆盖创建)"
	case CreateGuarded:
		return "GUARDED (1 防覆盖创建)"
	case CreateExclusive:
		return "EXCLUSIVE (2 排他创建)"
	default:
		return fmt.Sprintf("MODE_%d", m)
	}
}
