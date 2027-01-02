package smb

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"protosim/core"
)

// EnsureDemoFiles creates sample files in dir if it does not yet have any entries.
func EnsureDemoFiles(dir string) error {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) > 0 {
		return err
	}
	readme := "ProtoSim SMB2/3 Server (MS-SMB2 2.0.2-3.1.1)\r\n" +
		"Plaintext TCP/445 simulator with pure-Go NTLMv2 auth & Guest access.\r\n" +
		"No Kerberos or AES-CCM/GCM session encryption is performed.\r\n"
	if err := os.WriteFile(filepath.Join(dir, "README.txt"), []byte(readme), 0o644); err != nil {
		return err
	}
	demoDir := filepath.Join(dir, "demo")
	if err := os.MkdirAll(demoDir, 0o755); err != nil {
		return err
	}
	csv := "id,name,voltage_v,current_a,status\r\n" +
		"1,Feeder-A,220.4,12.8,OK\r\n" +
		"2,Feeder-B,219.9,15.2,OK\r\n" +
		"3,Feeder-C,221.1,9.6,OK\r\n"
	return os.WriteFile(filepath.Join(demoDir, "sample.csv"), []byte(csv), 0o644)
}

// cleanSMBRelPath normalizes SMB backslash paths into safe POSIX relative paths ("" = share root).
// Rejects null bytes, drive letters, parent traversal (".."), and absolute root prefixes.
func cleanSMBRelPath(raw string) (string, error) {
	if strings.ContainsRune(raw, 0) {
		return "", errors.New(core.Tr("路径包含非法空字符", "path contains illegal null byte"))
	}
	s := strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
	// Reject Windows drive letters like "C:" or "C:/foo" or embedded "foo/C:/bar".
	if len(s) >= 2 && s[1] == ':' && ((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= 'A' && s[0] <= 'Z')) {
		return "", errors.New(core.Tr("禁止盘符路径", "drive letter paths are forbidden"))
	}
	// Trim leading slashes commonly passed in SMB2 CREATE (e.g. "\demo\sample.csv").
	// Note: reject UNC-like double slashes trying to jump hosts/shares.
	if strings.HasPrefix(s, "//") {
		return "", errors.New(core.Tr("禁止跨共享 UNC 路径", "cross-share UNC paths are forbidden"))
	}
	s = strings.TrimLeft(s, "/")
	if s == "" || s == "." {
		return "", nil
	}
	for _, seg := range strings.Split(s, "/") {
		if seg == ".." {
			return "", errors.New(core.Tr("禁止路径穿越 (..)", "path traversal (..) is forbidden"))
		}
		if len(seg) >= 2 && seg[1] == ':' {
			return "", errors.New(core.Tr("禁止盘符段", "drive letter segment is forbidden"))
		}
		if strings.ContainsAny(seg, "<>:\"|?*") {
			return "", errors.New(core.Tr("文件名包含非法字符", "filename contains illegal characters"))
		}
	}
	cleaned := path.Clean("/" + s)
	cleaned = strings.TrimPrefix(cleaned, "/")
	if cleaned == "." || cleaned == "" {
		return "", nil
	}
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", errors.New(core.Tr("禁止路径穿越 (..)", "path traversal (..) is forbidden"))
	}
	return cleaned, nil
}

// safeJoin resolves an SMB relative path strictly inside rootDir.
func safeJoin(rootDir, smbPath string) (rel string, fullPath string, err error) {
	if strings.TrimSpace(rootDir) == "" {
		return "", "", errors.New(core.Tr("未配置共享根目录", "share root directory is not configured"))
	}
	rel, err = cleanSMBRelPath(smbPath)
	if err != nil {
		return "", "", err
	}
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return "", "", err
	}
	absRoot = filepath.Clean(absRoot)
	var target string
	if rel == "" {
		target = absRoot
	} else {
		target = filepath.Clean(filepath.Join(absRoot, filepath.FromSlash(rel)))
	}
	relCheck, err := filepath.Rel(absRoot, target)
	if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
		return "", "", errors.New(core.Tr("路径超出共享根目录", "path escapes share root directory"))
	}
	// Symlink escape guard when target already exists.
	if resolvedTarget, rerr := filepath.EvalSymlinks(target); rerr == nil {
		if resolvedRoot, rrerr := filepath.EvalSymlinks(absRoot); rrerr == nil {
			chk, cerr := filepath.Rel(resolvedRoot, resolvedTarget)
			if cerr != nil || chk == ".." || strings.HasPrefix(chk, ".."+string(filepath.Separator)) {
				return "", "", errors.New(core.Tr("禁止符号链接逃逸共享目录", "symlink escape outside share root is forbidden"))
			}
		}
	}
	return rel, target, nil
}

// extractShareName parses "\\host\share" or "\share" into the share name.
func extractShareName(uncPath string) string {
	s := strings.ReplaceAll(strings.TrimSpace(uncPath), "/", "\\")
	s = strings.TrimLeft(s, "\\")
	parts := strings.Split(s, "\\")
	if len(parts) >= 2 && parts[0] != "" {
		return parts[1]
	}
	if len(parts) == 1 && parts[0] != "" {
		return parts[0]
	}
	return ""
}

// matchSMBWildcard performs case-insensitive wildcard matching supporting '*' and '?'.
func matchSMBWildcard(pattern, name string) bool {
	if pattern == "" || pattern == "*" || pattern == "*.*" {
		return true
	}
	p := []rune(strings.ToLower(pattern))
	n := []rune(strings.ToLower(name))
	// DP/iterative two-pointer glob match.
	pi, ni := 0, 0
	starIdx, matchIdx := -1, 0
	for ni < len(n) {
		if pi < len(p) && (p[pi] == '?' || p[pi] == n[ni]) {
			pi++
			ni++
		} else if pi < len(p) && p[pi] == '*' {
			starIdx = pi
			matchIdx = ni
			pi++
		} else if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			ni = matchIdx
		} else {
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

func stableFileID64(rel string) uint64 {
	if rel == "" {
		return 1
	}
	sum := sha256.Sum256([]byte("smb-fid:" + strings.ToLower(rel)))
	v := binary.LittleEndian.Uint64(sum[:8])
	if v == 0 {
		v = 2
	}
	return v
}

func fileInfoToAttrs(fi os.FileInfo) uint32 {
	if fi.IsDir() {
		return FileAttrDirectory
	}
	a := FileAttrArchive
	if fi.Mode()&0o200 == 0 {
		a |= FileAttrReadOnly
	}
	return a
}

func listShareFiles(shareName, rootDir string) []FileItem {
	if strings.TrimSpace(rootDir) == "" {
		return []FileItem{}
	}
	_ = os.MkdirAll(rootDir, 0o755)
	var out []FileItem
	_ = filepath.WalkDir(rootDir, func(full string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, rerr := filepath.Rel(rootDir, full)
		if rerr != nil || rel == "." {
			return nil
		}
		fi, ierr := d.Info()
		if ierr != nil {
			return nil
		}
		out = append(out, FileItem{
			Share:      shareName,
			Path:       filepath.ToSlash(rel),
			IsDir:      d.IsDir(),
			Size:       fi.Size(),
			ModifiedAt: fi.ModTime().Format("2006-01-02 15:04:05"),
		})
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	if out == nil {
		return []FileItem{}
	}
	return out
}

func formatTimeOrEmpty(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format("2006-01-02 15:04:05")
}
