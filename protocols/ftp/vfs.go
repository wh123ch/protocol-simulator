package ftp

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"protosim/core"
)

// FileEntry describes a file or directory inside the FTP virtual filesystem (server or remote listing).
type FileEntry struct {
	Name       string `json:"name"`
	Path       string `json:"path"`
	IsDir      bool   `json:"isDir"`
	Size       int64  `json:"size"`
	ModifiedAt string `json:"modifiedAt"`
	ModifyFact string `json:"modifyFact"` // YYYYMMDDHHMMSS UTC per RFC 3659
	Perm       string `json:"perm"`       // RFC 3659 perm fact letters
}

// VFS provides a sandboxed virtual root directory for the FTP server.
type VFS struct {
	mu      sync.RWMutex
	rootDir string
}

func NewVFS(rootDir string) *VFS {
	v := &VFS{}
	if rootDir != "" {
		_ = v.SetRootDir(rootDir)
	}
	return v
}

func (v *VFS) RootDir() string {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.rootDir
}

func (v *VFS) SetRootDir(dir string) error {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return errors.New(core.Tr("FTP 根目录不能为空", "FTP root directory cannot be empty"))
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(abs, 0o755); err != nil {
		return err
	}
	v.mu.Lock()
	v.rootDir = abs
	v.mu.Unlock()
	return nil
}

// NormalizeVirtual joins cwd and arg into a clean POSIX virtual path anchored at "/".
func NormalizeVirtual(cwd, arg string) string {
	arg = strings.ReplaceAll(arg, "\\", "/")
	if arg == "" {
		if cwd == "" {
			return "/"
		}
		return path.Clean("/" + cwd)
	}
	if strings.HasPrefix(arg, "/") {
		return path.Clean(arg)
	}
	return path.Clean("/" + cwd + "/" + arg)
}

// Resolve maps a virtual path anchored at userHome to an OS path inside rootDir, rejecting traversal escapes.
func (v *VFS) Resolve(cwd, userHome, target string) (virtPath string, osPath string, err error) {
	v.mu.RLock()
	root := v.rootDir
	v.mu.RUnlock()
	if root == "" {
		return "", "", errors.New(core.Tr("FTP 根目录尚未初始化", "FTP root directory is not initialized"))
	}
	// Reject Windows drive letters inside FTP virtual path.
	if len(target) >= 2 && target[1] == ':' && ((target[0] >= 'a' && target[0] <= 'z') || (target[0] >= 'A' && target[0] <= 'Z')) {
		return "", "", errors.New(core.Tr("路径不允许包含盘符", "Drive letters are not allowed in path"))
	}
	base := NormalizeVirtual("/", userHome)
	virt := NormalizeVirtual(cwd, target)
	if base != "/" && virt != base && !strings.HasPrefix(virt, base+"/") {
		return "", "", errors.New(core.Tr("越权路径访问被拒绝", "Unauthorized path access denied"))
	}
	rel := strings.TrimPrefix(virt, "/")
	joined := filepath.Join(root, filepath.FromSlash(rel))
	cleanRoot := filepath.Clean(root)
	cleanJoined := filepath.Clean(joined)
	if cleanJoined != cleanRoot && !strings.HasPrefix(strings.ToLower(cleanJoined), strings.ToLower(cleanRoot)+string(filepath.Separator)) {
		return "", "", errors.New(core.Tr("非法路径穿越", "Invalid path traversal"))
	}
	// Guard against symlink escape if path already exists.
	if resolved, rerr := filepath.EvalSymlinks(cleanJoined); rerr == nil {
		if resolvedRoot, rrerr := filepath.EvalSymlinks(cleanRoot); rrerr == nil {
			if resolved != resolvedRoot && !strings.HasPrefix(strings.ToLower(resolved), strings.ToLower(resolvedRoot)+string(filepath.Separator)) {
				return "", "", errors.New(core.Tr("禁止通过符号链接逃逸根目录", "Symlink escape outside root directory is forbidden"))
			}
		}
	}
	return virt, cleanJoined, nil
}

// EnsureDemoFiles seeds sample directories and files if rootDir is currently empty.
func (v *VFS) EnsureDemoFiles() error {
	v.mu.RLock()
	root := v.rootDir
	v.mu.RUnlock()
	if root == "" {
		return nil
	}
	entries, err := os.ReadDir(root)
	if err == nil && len(entries) > 0 {
		return nil
	}
	return v.ForceSeedDemoFiles()
}

func (v *VFS) ForceSeedDemoFiles() error {
	v.mu.RLock()
	root := v.rootDir
	v.mu.RUnlock()
	if root == "" {
		return errors.New(core.Tr("FTP 根目录尚未初始化", "FTP root directory is not initialized"))
	}
	files := map[string][]byte{
		"readme.txt":         []byte("Welcome to ProtocolSim FTP Server.\r\nSupports RFC 959 / 2389 / 2428 / 2640 / 3659.\r\n中文文件名与 UTF-8 路径支持已启用。\r\n"),
		"config/device.json": []byte("{\n  \"station\": \"Substation-A\",\n  \"protocol\": \"FTP\",\n  \"port\": 21\n}\n"),
		"logs/event.log":     []byte("2026-12-20 03:00:00 INFO system boot\n2026-12-20 03:05:12 INFO link ready\n"),
	}
	bin := make([]byte, 4096)
	for i := range bin {
		bin[i] = byte((i*31 + 17) & 0xFF)
	}
	files["data/sample.bin"] = bin
	for rel, content := range files {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(full, content, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func BuildEntry(name, virtPath string, info os.FileInfo, canRead, canWrite, canDelete bool) FileEntry {
	mt := info.ModTime().UTC()
	var perm strings.Builder
	if info.IsDir() {
		if canRead {
			perm.WriteString("el")
		}
		if canWrite {
			perm.WriteString("cm")
		}
		if canDelete {
			perm.WriteString("dp")
		}
		if canWrite && canDelete {
			perm.WriteByte('f')
		}
	} else {
		if canRead {
			perm.WriteByte('r')
		}
		if canWrite {
			perm.WriteString("aw")
		}
		if canDelete {
			perm.WriteByte('d')
		}
		if canWrite && canDelete {
			perm.WriteByte('f')
		}
	}
	return FileEntry{
		Name:       name,
		Path:       virtPath,
		IsDir:      info.IsDir(),
		Size:       info.Size(),
		ModifiedAt: info.ModTime().Format("2006-01-02 15:04:05"),
		ModifyFact: mt.Format("20060102150405"),
		Perm:       perm.String(),
	}
}

func (v *VFS) ListVirtual(virtDir, osDir string, canRead, canWrite, canDelete bool) ([]FileEntry, error) {
	items, err := os.ReadDir(osDir)
	if err != nil {
		return nil, err
	}
	out := make([]FileEntry, 0, len(items))
	for _, it := range items {
		info, ierr := it.Info()
		if ierr != nil {
			continue
		}
		childVirt := path.Join(virtDir, it.Name())
		if !strings.HasPrefix(childVirt, "/") {
			childVirt = "/" + childVirt
		}
		out = append(out, BuildEntry(it.Name(), childVirt, info, canRead, canWrite, canDelete))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsDir != out[j].IsDir {
			return out[i].IsDir
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out, nil
}

// UniqueName generates a collision-free filename in osDir for STOU (RFC 959 §4.1.3).
func UniqueName(osDir string) (string, error) {
	var b [6]byte
	for i := 0; i < 8; i++ {
		_, _ = rand.Read(b[:])
		name := "stou_" + hex.EncodeToString(b[:]) + ".bin"
		if _, err := os.Stat(filepath.Join(osDir, name)); os.IsNotExist(err) {
			return name, nil
		}
	}
	return "", errors.New(core.Tr("无法生成唯一文件名", "Failed to generate unique filename"))
}

// FormatUnixLIST formats directory entries in classic Unix ls -l style for LIST clients.
func FormatUnixLIST(entries []FileEntry) string {
	var buf strings.Builder
	for _, e := range entries {
		mode := "-rw-r--r--"
		if e.IsDir {
			mode = "drwxr-xr-x"
		}
		t := time.Now()
		if parsed, err := time.Parse("2006-01-02 15:04:05", e.ModifiedAt); err == nil {
			t = parsed
		}
		dateStr := t.Format("Jan _2 15:04")
		fmt.Fprintf(&buf, "%s 1 ftp ftp %10d %s %s\r\n", mode, e.Size, dateStr, e.Name)
	}
	return buf.String()
}

// FormatMLSTLine formats one RFC 3659 §7.5 fact line (without leading space).
func FormatMLSTLine(e FileEntry, displayName string) string {
	kind := "file"
	if e.IsDir {
		kind = "dir"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "type=%s;", kind)
	if !e.IsDir {
		fmt.Fprintf(&b, "size=%d;", e.Size)
	}
	if e.ModifyFact != "" {
		fmt.Fprintf(&b, "modify=%s;", e.ModifyFact)
	}
	fmt.Fprintf(&b, "perm=%s; %s", e.Perm, displayName)
	return b.String()
}

// ParseMLSD parses RFC 3659 MLSD response payload into FileEntry slice.
func ParseMLSD(cwd, text string) []FileEntry {
	lines := strings.Split(text, "\n")
	out := make([]FileEntry, 0, len(lines))
	for _, raw := range lines {
		line := strings.TrimRight(raw, "\r")
		line = strings.TrimLeft(line, " ")
		sp := strings.IndexByte(line, ' ')
		if sp <= 0 {
			continue
		}
		factPart := line[:sp]
		name := line[sp+1:]
		if name == "" || name == "." || name == ".." {
			continue
		}
		var e FileEntry
		e.Name = name
		e.Path = NormalizeVirtual(cwd, name)
		skip := false
		for _, tok := range strings.Split(factPart, ";") {
			if tok == "" {
				continue
			}
			eq := strings.IndexByte(tok, '=')
			if eq <= 0 {
				continue
			}
			k := strings.ToLower(tok[:eq])
			val := tok[eq+1:]
			switch k {
			case "type":
				lv := strings.ToLower(val)
				if lv == "cdir" || lv == "pdir" {
					skip = true
				}
				e.IsDir = lv == "dir"
			case "size":
				if sz, err := strconv.ParseInt(val, 10, 64); err == nil {
					e.Size = sz
				}
			case "modify":
				e.ModifyFact = val
				if t, err := time.Parse("20060102150405", strings.Split(val, ".")[0]); err == nil {
					e.ModifiedAt = t.Local().Format("2006-01-02 15:04:05")
				}
			case "perm":
				e.Perm = val
			}
		}
		if skip {
			continue
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsDir != out[j].IsDir {
			return out[i].IsDir
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out
}

// ParseLIST parses classic Unix LIST output as fallback when MLSD isn't used.
func ParseLIST(cwd, text string) []FileEntry {
	lines := strings.Split(text, "\n")
	out := make([]FileEntry, 0, len(lines))
	for _, raw := range lines {
		line := strings.TrimRight(raw, "\r")
		if line == "" || strings.HasPrefix(line, "total ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 9 {
			continue
		}
		name := fields[8]
		// Preserve spaces inside filenames by slicing after the 8th whitespace-delimited field.
		if idx := indexAfterNFields(line, 8); idx >= 0 {
			name = line[idx:]
		}
		if name == "." || name == ".." {
			continue
		}
		sz, _ := strconv.ParseInt(fields[4], 10, 64)
		out = append(out, FileEntry{
			Name:       name,
			Path:       NormalizeVirtual(cwd, name),
			IsDir:      strings.HasPrefix(fields[0], "d"),
			Size:       sz,
			ModifiedAt: strings.Join(fields[5:8], " "),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsDir != out[j].IsDir {
			return out[i].IsDir
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out
}

func indexAfterNFields(s string, n int) int {
	inSpace := true
	count := 0
	for i := 0; i < len(s); i++ {
		ws := s[i] == ' ' || s[i] == '\t'
		if inSpace && !ws {
			count++
			if count > n {
				return i
			}
		}
		inSpace = ws
	}
	return -1
}

// ToNVTASCII converts LF line endings to CRLF (RFC 959 §3.1.1.1).
func ToNVTASCII(src []byte) []byte {
	var out bytes.Buffer
	out.Grow(len(src) + 16)
	var prev byte
	for _, b := range src {
		if b == '\n' && prev != '\r' {
			out.WriteByte('\r')
		}
		out.WriteByte(b)
		prev = b
	}
	return out.Bytes()
}

// FromNVTASCII converts CRLF line endings to LF.
func FromNVTASCII(src []byte) []byte {
	return bytes.ReplaceAll(src, []byte("\r\n"), []byte("\n"))
}

// CalcTransferSize returns exact octet count transmitted over STREAM mode (RFC 3659 §4).
func CalcTransferSize(osPath string, ascii bool) (int64, error) {
	info, err := os.Stat(osPath)
	if err != nil {
		return 0, err
	}
	if info.IsDir() {
		return 0, errors.New(core.Tr("目标为目录", "Target is a directory"))
	}
	if !ascii {
		return info.Size(), nil
	}
	f, err := os.Open(osPath)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	buf := make([]byte, 32*1024)
	var total int64
	var prev byte
	for {
		n, rerr := f.Read(buf)
		for i := 0; i < n; i++ {
			b := buf[i]
			if b == '\n' && prev != '\r' {
				total++
			}
			total++
			prev = b
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return 0, rerr
		}
	}
	return total, nil
}
