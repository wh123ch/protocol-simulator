package nfs

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"path"
	"path/filepath"
	"strings"
	"sync"

	"protosim/core"
)

const (
	fhMagic    = "NFS3"
	fhExportID = uint32(1)
	fhLen      = 16
)

// handleTable maintains deterministic, collision-safe mappings between opaque
// 16-byte NFSv3 file handles and sanitized export-relative POSIX paths ("" = root).
type handleTable struct {
	mu           sync.RWMutex
	handleToPath map[string]string // uppercase hex -> rel posix path
	pathToHandle map[string]string // rel posix path -> uppercase hex
	saltSeq      uint32
}

func newHandleTable() *handleTable {
	ht := &handleTable{
		handleToPath: make(map[string]string),
		pathToHandle: make(map[string]string),
	}
	ht.getOrCreate("")
	return ht
}

func normalizeRelPath(rel string) string {
	r := strings.ReplaceAll(strings.TrimSpace(rel), "\\", "/")
	r = strings.TrimPrefix(r, "/")
	if r == "" || r == "." {
		return ""
	}
	cleaned := path.Clean("/" + r)
	cleaned = strings.TrimPrefix(cleaned, "/")
	if cleaned == "." {
		return ""
	}
	return cleaned
}

func makeHandleBytes(rel string, salt uint32) []byte {
	h := sha256.New()
	h.Write([]byte("protosim-nfs3:"))
	var sb [4]byte
	binary.BigEndian.PutUint32(sb[:], salt)
	h.Write(sb[:])
	h.Write([]byte(rel))
	sum := h.Sum(nil)
	out := make([]byte, fhLen)
	copy(out[0:4], fhMagic)
	binary.BigEndian.PutUint32(out[4:8], fhExportID)
	copy(out[8:16], sum[:8])
	return out
}

func fileIDForPath(rel string) uint64 {
	if rel == "" {
		return 1
	}
	sum := sha256.Sum256([]byte("fid:" + rel))
	v := binary.BigEndian.Uint64(sum[:8])
	// RFC 1813 §3.3.16: avoid returning fileid == 0.
	if v == 0 {
		v = 2
	}
	return v
}

func (ht *handleTable) reset() {
	ht.mu.Lock()
	ht.handleToPath = make(map[string]string)
	ht.pathToHandle = make(map[string]string)
	ht.saltSeq = 0
	ht.mu.Unlock()
	ht.getOrCreate("")
}

func (ht *handleTable) getOrCreate(rel string) []byte {
	rel = normalizeRelPath(rel)
	ht.mu.Lock()
	defer ht.mu.Unlock()
	if hx, ok := ht.pathToHandle[rel]; ok {
		b, _ := hex.DecodeString(hx)
		return b
	}
	salt := uint32(0)
	for {
		cand := makeHandleBytes(rel, salt)
		hx := strings.ToUpper(hex.EncodeToString(cand))
		if existing, taken := ht.handleToPath[hx]; !taken || existing == rel {
			ht.handleToPath[hx] = rel
			ht.pathToHandle[rel] = hx
			return cand
		}
		ht.saltSeq++
		salt = ht.saltSeq
	}
}

func (ht *handleTable) root() []byte {
	return ht.getOrCreate("")
}

// resolve validates an incoming opaque file handle and returns its relative POSIX path.
// Returns NFS3ErrBadHandle for malformed handles and NFS3ErrStale for unknown/revoked handles.
func (ht *handleTable) resolve(fh []byte) (string, uint32) {
	if len(fh) != fhLen || string(fh[0:4]) != fhMagic || binary.BigEndian.Uint32(fh[4:8]) != fhExportID {
		return "", NFS3ErrBadHandle
	}
	hx := strings.ToUpper(hex.EncodeToString(fh))
	ht.mu.RLock()
	rel, ok := ht.handleToPath[hx]
	ht.mu.RUnlock()
	if !ok {
		return "", NFS3ErrStale
	}
	return rel, NFS3OK
}

// remove invalidates handles for rel and any nested children (e.g. removed subtree).
func (ht *handleTable) remove(rel string) {
	rel = normalizeRelPath(rel)
	if rel == "" {
		return
	}
	prefix := rel + "/"
	ht.mu.Lock()
	defer ht.mu.Unlock()
	for p, hx := range ht.pathToHandle {
		if p == rel || strings.HasPrefix(p, prefix) {
			delete(ht.pathToHandle, p)
			delete(ht.handleToPath, hx)
		}
	}
}

// rename updates handle mappings so existing handles remain valid across RENAME
// (RFC 1813 §3.3.14).
func (ht *handleTable) rename(oldRel, newRel string) {
	oldRel = normalizeRelPath(oldRel)
	newRel = normalizeRelPath(newRel)
	if oldRel == "" || newRel == "" || oldRel == newRel {
		return
	}
	oldPrefix := oldRel + "/"
	ht.mu.Lock()
	defer ht.mu.Unlock()

	// Evict any overwritten target handle(s).
	newPrefix := newRel + "/"
	for p, hx := range ht.pathToHandle {
		if p == newRel || strings.HasPrefix(p, newPrefix) {
			delete(ht.pathToHandle, p)
			delete(ht.handleToPath, hx)
		}
	}

	type pair struct{ oldP, newP, hx string }
	var moves []pair
	for p, hx := range ht.pathToHandle {
		if p == oldRel {
			moves = append(moves, pair{p, newRel, hx})
		} else if strings.HasPrefix(p, oldPrefix) {
			moves = append(moves, pair{p, newRel + "/" + strings.TrimPrefix(p, oldPrefix), hx})
		}
	}
	for _, m := range moves {
		delete(ht.pathToHandle, m.oldP)
	}
	for _, m := range moves {
		ht.pathToHandle[m.newP] = m.hx
		ht.handleToPath[m.hx] = m.newP
	}
}

// validateName validates a single NFSv3 filename component (RFC 1813 §3.2).
func validateName(name string) uint32 {
	if name == "" || strings.ContainsRune(name, 0) || strings.Contains(name, "/") || strings.Contains(name, "\\") {
		return NFS3ErrAcces
	}
	if len(name) > MntNameLen {
		return NFS3ErrNameTooLong
	}
	return NFS3OK
}

// safeJoin resolves rel inside rootDir and strictly rejects traversal outside rootDir.
func safeJoin(rootDir, rel string) (string, error) {
	if strings.TrimSpace(rootDir) == "" {
		return "", errors.New(core.Tr("未配置 NFS 导出根目录", "NFS export root directory is not configured"))
	}
	if strings.ContainsRune(rel, 0) {
		return "", errors.New(core.Tr("非法空字符路径", "path contains illegal null byte"))
	}
	norm := strings.ReplaceAll(strings.TrimSpace(rel), "\\", "/")
	if strings.HasPrefix(norm, "/") || (len(norm) >= 2 && norm[1] == ':') {
		return "", errors.New(core.Tr("禁止绝对路径或盘符", "absolute paths and drive letters are forbidden"))
	}
	if norm != "" && norm != "." {
		for _, seg := range strings.Split(norm, "/") {
			if seg == ".." {
				return "", errors.New(core.Tr("禁止路径穿越 (..)", "path traversal (..) is forbidden"))
			}
			if len(seg) >= 2 && seg[1] == ':' {
				return "", errors.New(core.Tr("禁止盘符段", "drive letter path segment is forbidden"))
			}
		}
	}
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return "", err
	}
	var absTarget string
	if norm == "" || norm == "." {
		absTarget = absRoot
	} else {
		absTarget, err = filepath.Abs(filepath.Join(absRoot, filepath.FromSlash(norm)))
		if err != nil {
			return "", err
		}
	}
	relCheck, err := filepath.Rel(absRoot, absTarget)
	if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
		return "", errors.New(core.Tr("路径超出 NFS 导出根目录", "path escapes NFS export root directory"))
	}
	return absTarget, nil
}
