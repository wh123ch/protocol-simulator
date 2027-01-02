// Package smb implements a plaintext MS-SMB2 (SMB 2.0.2–3.1.1) protocol simulator
// with NetBIOS direct-TCP framing, compound command chaining, pure-Go NTLMv2 auth
// (inline RFC 1320 MD4 + HMAC-MD5), and sandboxed file-share operations.
package smb

import (
	"fmt"

	"protosim/core"
)

const (
	ProtocolID           = "smb"
	DefaultPort          = 445
	ServerConfigFileName = "smb-server.json"
	DefaultFilesDirName  = "smb-files"
	DefaultShareName     = "share"

	// MaxNetBIOSPayload caps a single direct-TCP SMB2 message (16 MiB).
	MaxNetBIOSPayload = 16 * 1024 * 1024

	// SMB2HeaderSize is the fixed SMB2 packet header length (MS-SMB2 §2.2.1.2).
	SMB2HeaderSize = 64

	// NetBIOSHeaderSize is the 4-byte direct-TCP framing prefix (0x00 + 24-bit BE length).
	NetBIOSHeaderSize = 4

	// ProtocolId magic bytes (MS-SMB2 §2.2.1.2).
	SMB2ProtocolMagic = "\xFESMB"
	SMB1ProtocolMagic = "\xFFSMB"
)

// SMB2 Dialect revisions (MS-SMB2 §2.2.3 / §2.2.4, Wireshark packet-smb2.c).
const (
	Dialect202 uint16 = 0x0202
	Dialect210 uint16 = 0x0210
	Dialect300 uint16 = 0x0300
	Dialect302 uint16 = 0x0302
	Dialect311 uint16 = 0x0311
)

// AllDialects lists supported dialects from oldest to newest.
var AllDialects = []uint16{Dialect202, Dialect210, Dialect300, Dialect302, Dialect311}

func DialectName(d uint16) string {
	switch d {
	case Dialect202:
		return "SMB 2.0.2"
	case Dialect210:
		return "SMB 2.1"
	case Dialect300:
		return "SMB 3.0"
	case Dialect302:
		return "SMB 3.0.2"
	case Dialect311:
		return "SMB 3.1.1"
	default:
		return fmt.Sprintf("0x%04X", d)
	}
}

func ParseDialectString(s string) uint16 {
	switch s {
	case "2.0.2", "0x0202":
		return Dialect202
	case "2.1", "2.1.0", "0x0210":
		return Dialect210
	case "3.0", "3.0.0", "0x0300":
		return Dialect300
	case "3.0.2", "0x0302":
		return Dialect302
	case "3.1.1", "0x0311":
		return Dialect311
	default:
		return 0 // auto
	}
}

// SMB2 Command codes (MS-SMB2 §2.2.1.2, Wireshark packet-smb2.h).
// Note: IOCTL is 0x000B and ECHO (KeepAlive) is 0x000D.
const (
	CmdNegotiate      uint16 = 0x0000
	CmdSessionSetup   uint16 = 0x0001
	CmdLogoff         uint16 = 0x0002
	CmdTreeConnect    uint16 = 0x0003
	CmdTreeDisconnect uint16 = 0x0004
	CmdCreate         uint16 = 0x0005
	CmdClose          uint16 = 0x0006
	CmdFlush          uint16 = 0x0007
	CmdRead           uint16 = 0x0008
	CmdWrite          uint16 = 0x0009
	CmdLock           uint16 = 0x000A
	CmdIOCtl          uint16 = 0x000B
	CmdCancel         uint16 = 0x000C
	CmdEcho           uint16 = 0x000D
	CmdQueryDirectory uint16 = 0x000E
	CmdChangeNotify   uint16 = 0x000F
	CmdQueryInfo      uint16 = 0x0010
	CmdSetInfo        uint16 = 0x0011
	CmdOplockBreak    uint16 = 0x0012
)

func CommandName(cmd uint16) string {
	switch cmd {
	case CmdNegotiate:
		return "NEGOTIATE"
	case CmdSessionSetup:
		return "SESSION_SETUP"
	case CmdLogoff:
		return "LOGOFF"
	case CmdTreeConnect:
		return "TREE_CONNECT"
	case CmdTreeDisconnect:
		return "TREE_DISCONNECT"
	case CmdCreate:
		return "CREATE"
	case CmdClose:
		return "CLOSE"
	case CmdFlush:
		return "FLUSH"
	case CmdRead:
		return "READ"
	case CmdWrite:
		return "WRITE"
	case CmdLock:
		return "LOCK"
	case CmdIOCtl:
		return "IOCTL"
	case CmdCancel:
		return "CANCEL"
	case CmdEcho:
		return "ECHO"
	case CmdQueryDirectory:
		return "QUERY_DIRECTORY"
	case CmdChangeNotify:
		return "CHANGE_NOTIFY"
	case CmdQueryInfo:
		return "QUERY_INFO"
	case CmdSetInfo:
		return "SET_INFO"
	case CmdOplockBreak:
		return "OPLOCK_BREAK"
	default:
		return fmt.Sprintf("CMD_0x%04X", cmd)
	}
}

// SMB2 Header Flags (MS-SMB2 §2.2.1.2).
const (
	FlagServerToRedir    uint32 = 0x00000001
	FlagAsyncCommand     uint32 = 0x00000002
	FlagRelatedOps       uint32 = 0x00000004
	FlagSigned           uint32 = 0x00000008
	FlagDFSOperations    uint32 = 0x10000000
	FlagReplayOperation  uint32 = 0x20000000
)

// Security mode bits (MS-SMB2 §2.2.3 / §2.2.4).
const (
	SecModeSigningEnabled  uint16 = 0x0001
	SecModeSigningRequired uint16 = 0x0002
)

// Global capabilities (MS-SMB2 §2.2.3 / §2.2.4).
const (
	CapDFS               uint32 = 0x00000001
	CapLeasing           uint32 = 0x00000002
	CapLargeMTU          uint32 = 0x00000004
	CapMultiChannel      uint32 = 0x00000008
	CapPersistentHandles uint32 = 0x00000010
	CapDirectoryLeasing  uint32 = 0x00000020
	CapEncryption        uint32 = 0x00000040
)

// SMB 3.1.1 Negotiate Context Types (MS-SMB2 §2.2.3.1).
const (
	NegCtxPreauthIntegrity uint16 = 0x0001
	NegCtxEncryption       uint16 = 0x0002
	NegCtxCompression      uint16 = 0x0003
	NegCtxNetname          uint16 = 0x0005
	NegCtxTransport        uint16 = 0x0006
	NegCtxRDMATransform    uint16 = 0x0007
	NegCtxSigning          uint16 = 0x0008
	NegCtxPOSIX            uint16 = 0x0100

	HashAlgSHA512 uint16 = 0x0001

	CipherAES128CCM uint16 = 0x0001
	CipherAES128GCM uint16 = 0x0002
	CipherAES256CCM uint16 = 0x0003
	CipherAES256GCM uint16 = 0x0004
)

func NegCtxName(t uint16) string {
	switch t {
	case NegCtxPreauthIntegrity:
		return "PREAUTH_INTEGRITY_CAPABILITIES"
	case NegCtxEncryption:
		return "ENCRYPTION_CAPABILITIES"
	case NegCtxCompression:
		return "COMPRESSION_CAPABILITIES"
	case NegCtxNetname:
		return "NETNAME_NEGOTIATE_CONTEXT_ID"
	case NegCtxTransport:
		return "TRANSPORT_CAPABILITIES"
	case NegCtxRDMATransform:
		return "RDMA_TRANSFORM_CAPABILITIES"
	case NegCtxSigning:
		return "SIGNING_CAPABILITIES"
	case NegCtxPOSIX:
		return "POSIX_EXTENSIONS_CAPABILITIES"
	default:
		return fmt.Sprintf("0x%04X", t)
	}
}

// Session flags (MS-SMB2 §2.2.6).
const (
	SessionFlagIsGuest uint16 = 0x0001
	SessionFlagIsNull  uint16 = 0x0002
)

// Share types (MS-SMB2 §2.2.10).
const (
	ShareTypeDisk  uint8 = 0x01
	ShareTypePipe  uint8 = 0x02
	ShareTypePrint uint8 = 0x03
)

// File attributes (MS-FSCC §2.6).
const (
	FileAttrReadOnly  uint32 = 0x00000001
	FileAttrHidden    uint32 = 0x00000002
	FileAttrSystem    uint32 = 0x00000004
	FileAttrDirectory uint32 = 0x00000010
	FileAttrArchive   uint32 = 0x00000020
	FileAttrNormal    uint32 = 0x00000080
)

// Create dispositions (MS-SMB2 §2.2.13).
const (
	FileSupersede   uint32 = 0
	FileOpen        uint32 = 1
	FileCreate      uint32 = 2
	FileOpenIf      uint32 = 3
	FileOverwrite   uint32 = 4
	FileOverwriteIf uint32 = 5
)

// Create actions (MS-SMB2 §2.2.14).
const (
	CreateActionSuperseded  uint32 = 0
	CreateActionOpened      uint32 = 1
	CreateActionCreated     uint32 = 2
	CreateActionOverwritten uint32 = 3
)

// Create options (MS-SMB2 §2.2.13).
const (
	CreateOptDirectoryFile    uint32 = 0x00000001
	CreateOptNonDirectoryFile uint32 = 0x00000040
	CreateOptDeleteOnClose    uint32 = 0x00001000
)

// Access mask bits (MS-SMB2 §2.2.13.1).
const (
	AccessReadData    uint32 = 0x00000001
	AccessWriteData   uint32 = 0x00000002
	AccessAppendData  uint32 = 0x00000004
	AccessDelete      uint32 = 0x00010000
	AccessGenericAll  uint32 = 0x10000000
	AccessGenericRead uint32 = 0x80000000
	AccessGenericWrite uint32 = 0x40000000
	AccessMaximalDisk uint32 = 0x001F01FF
	AccessMaximalRead uint32 = 0x00120089
	AccessMaximalPipe uint32 = 0x001F01FF
)

// Share access flags.
const (
	FileShareRead   uint32 = 0x00000001
	FileShareWrite  uint32 = 0x00000002
	FileShareDelete uint32 = 0x00000004
)

// QueryDirectory flags (MS-SMB2 §2.2.33).
const (
	QDFlagRestartScans       uint8 = 0x01
	QDFlagReturnSingleEntry  uint8 = 0x02
	QDFlagIndexSpecified     uint8 = 0x04
	QDFlagReopen             uint8 = 0x10
)

// Close flags (MS-SMB2 §2.2.15).
const (
	CloseFlagPostQueryAttrib uint16 = 0x0001
)

// QueryInfo / SetInfo InfoType (MS-SMB2 §2.2.37 / §2.2.39).
const (
	InfoTypeFile       uint8 = 0x01
	InfoTypeFileSystem uint8 = 0x02
	InfoTypeSecurity   uint8 = 0x03
	InfoTypeQuota      uint8 = 0x04
)

// FileInformationClass (MS-FSCC §2.4).
const (
	FileDirectoryInformation       uint8 = 1
	FileFullDirectoryInformation   uint8 = 2
	FileBothDirectoryInformation   uint8 = 3
	FileBasicInformation           uint8 = 4
	FileStandardInformation        uint8 = 5
	FileInternalInformation        uint8 = 6
	FileRenameInformation          uint8 = 10
	FileNamesInformation           uint8 = 12
	FileDispositionInformation     uint8 = 13
	FileAllInformation             uint8 = 18
	FileEndOfFileInformation       uint8 = 20
	FileNetworkOpenInformation     uint8 = 34
	FileIdBothDirectoryInformation uint8 = 37
)

// FsInformationClass (MS-FSCC §2.5).
const (
	FileFsVolumeInformation    uint8 = 1
	FileFsSizeInformation      uint8 = 3
	FileFsDeviceInformation    uint8 = 4
	FileFsAttributeInformation uint8 = 5
	FileFsFullSizeInformation  uint8 = 7
)

func InfoClassName(infoType, class uint8) string {
	switch infoType {
	case InfoTypeFileSystem:
		switch class {
		case FileFsVolumeInformation:
			return "FileFsVolumeInformation"
		case FileFsSizeInformation:
			return "FileFsSizeInformation"
		case FileFsDeviceInformation:
			return "FileFsDeviceInformation"
		case FileFsAttributeInformation:
			return "FileFsAttributeInformation"
		case FileFsFullSizeInformation:
			return "FileFsFullSizeInformation"
		}
	case InfoTypeFile:
		switch class {
		case FileDirectoryInformation:
			return "FileDirectoryInformation"
		case FileFullDirectoryInformation:
			return "FileFullDirectoryInformation"
		case FileBothDirectoryInformation:
			return "FileBothDirectoryInformation"
		case FileBasicInformation:
			return "FileBasicInformation"
		case FileStandardInformation:
			return "FileStandardInformation"
		case FileInternalInformation:
			return "FileInternalInformation"
		case FileRenameInformation:
			return "FileRenameInformation"
		case FileNamesInformation:
			return "FileNamesInformation"
		case FileDispositionInformation:
			return "FileDispositionInformation"
		case FileAllInformation:
			return "FileAllInformation"
		case FileEndOfFileInformation:
			return "FileEndOfFileInformation"
		case FileNetworkOpenInformation:
			return "FileNetworkOpenInformation"
		case FileIdBothDirectoryInformation:
			return "FileIdBothDirectoryInformation"
		}
	}
	return fmt.Sprintf("type=%d/class=%d", infoType, class)
}

// NTSTATUS codes (MS-ERREF §2.3).
const (
	StatusSuccess                uint32 = 0x00000000
	StatusNoMoreFiles            uint32 = 0x80000006
	StatusInfoLengthMismatch     uint32 = 0xC0000004
	StatusInvalidParameter       uint32 = 0xC000000D
	StatusNoSuchFile             uint32 = 0xC000000F
	StatusInvalidDeviceRequest   uint32 = 0xC0000010
	StatusEndOfFile              uint32 = 0xC0000011
	StatusMoreProcessingRequired uint32 = 0xC0000016
	StatusAccessDenied           uint32 = 0xC0000022
	StatusObjectNameInvalid      uint32 = 0xC0000033
	StatusObjectNameNotFound     uint32 = 0xC0000034
	StatusObjectNameCollision    uint32 = 0xC0000035
	StatusObjectPathNotFound     uint32 = 0xC000003A
	StatusLogonFailure           uint32 = 0xC000006D
	StatusFileIsADirectory       uint32 = 0xC00000BA
	StatusNotSupported           uint32 = 0xC00000BB
	StatusBadNetworkName         uint32 = 0xC00000CC
	StatusNetworkNameDeleted     uint32 = 0xC00000C9
	StatusDirectoryNotEmpty      uint32 = 0xC0000101
	StatusNotADirectory          uint32 = 0xC0000103
	StatusCancelled              uint32 = 0xC0000120
	StatusFileClosed             uint32 = 0xC0000128
	StatusUserSessionDeleted     uint32 = 0xC0000203
)

func NTStatusName(code uint32) string {
	switch code {
	case StatusSuccess:
		return "STATUS_SUCCESS"
	case StatusNoMoreFiles:
		return "STATUS_NO_MORE_FILES"
	case StatusInfoLengthMismatch:
		return "STATUS_INFO_LENGTH_MISMATCH"
	case StatusInvalidParameter:
		return "STATUS_INVALID_PARAMETER"
	case StatusNoSuchFile:
		return "STATUS_NO_SUCH_FILE"
	case StatusInvalidDeviceRequest:
		return "STATUS_INVALID_DEVICE_REQUEST"
	case StatusEndOfFile:
		return "STATUS_END_OF_FILE"
	case StatusMoreProcessingRequired:
		return "STATUS_MORE_PROCESSING_REQUIRED"
	case StatusAccessDenied:
		return "STATUS_ACCESS_DENIED"
	case StatusObjectNameInvalid:
		return "STATUS_OBJECT_NAME_INVALID"
	case StatusObjectNameNotFound:
		return "STATUS_OBJECT_NAME_NOT_FOUND"
	case StatusObjectNameCollision:
		return "STATUS_OBJECT_NAME_COLLISION"
	case StatusObjectPathNotFound:
		return "STATUS_OBJECT_PATH_NOT_FOUND"
	case StatusLogonFailure:
		return "STATUS_LOGON_FAILURE"
	case StatusFileIsADirectory:
		return "STATUS_FILE_IS_A_DIRECTORY"
	case StatusNotSupported:
		return "STATUS_NOT_SUPPORTED"
	case StatusBadNetworkName:
		return "STATUS_BAD_NETWORK_NAME"
	case StatusNetworkNameDeleted:
		return "STATUS_NETWORK_NAME_DELETED"
	case StatusDirectoryNotEmpty:
		return "STATUS_DIRECTORY_NOT_EMPTY"
	case StatusNotADirectory:
		return "STATUS_NOT_A_DIRECTORY"
	case StatusCancelled:
		return "STATUS_CANCELLED"
	case StatusFileClosed:
		return "STATUS_FILE_CLOSED"
	case StatusUserSessionDeleted:
		return "STATUS_USER_SESSION_DELETED"
	default:
		return fmt.Sprintf("NTSTATUS_0x%08X", code)
	}
}

func NTStatusError(code uint32) error {
	return fmt.Errorf("%s (0x%08X): %s", NTStatusName(code), code, ntStatusDesc(code))
}

func ntStatusDesc(code uint32) string {
	switch code {
	case StatusSuccess:
		return core.Tr("操作成功", "Success")
	case StatusNoMoreFiles:
		return core.Tr("目录已无更多文件", "No more files in directory")
	case StatusMoreProcessingRequired:
		return core.Tr("需要继续认证交互", "Additional authentication round required")
	case StatusEndOfFile:
		return core.Tr("已到达文件末尾", "End of file reached")
	case StatusAccessDenied:
		return core.Tr("拒绝访问或只读共享", "Access denied or read-only share")
	case StatusObjectNameInvalid:
		return core.Tr("非法对象名或路径穿越", "Invalid object name or path traversal")
	case StatusObjectNameNotFound:
		return core.Tr("未找到指定文件或目录", "File or directory not found")
	case StatusObjectNameCollision:
		return core.Tr("目标名称已存在", "Object name already exists")
	case StatusObjectPathNotFound:
		return core.Tr("父目录路径不存在", "Parent path not found")
	case StatusLogonFailure:
		return core.Tr("用户名或密码认证失败", "Authentication failure")
	case StatusFileIsADirectory:
		return core.Tr("目标为目录，不可按文件读写", "Target is a directory")
	case StatusNotSupported:
		return core.Tr("当前模拟器不支持该命令或选项", "Operation not supported by simulator")
	case StatusBadNetworkName:
		return core.Tr("共享名不存在", "Share name does not exist")
	case StatusDirectoryNotEmpty:
		return core.Tr("目录非空", "Directory is not empty")
	case StatusNotADirectory:
		return core.Tr("目标不是目录", "Target is not a directory")
	case StatusFileClosed:
		return core.Tr("文件句柄已关闭或无效", "Invalid or closed FileId")
	case StatusUserSessionDeleted:
		return core.Tr("会话无效或已注销", "Session invalid or logged off")
	case StatusNetworkNameDeleted:
		return core.Tr("树连接无效或已断开", "Tree connection invalid or disconnected")
	case StatusInvalidParameter:
		return core.Tr("参数无效", "Invalid parameter")
	default:
		return core.Tr("SMB2 错误", "SMB2 error")
	}
}
