package mms

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"protosim/core"
)

const (
	maxConcurrentOpenFiles = 64
	maxMMSFileSizeBytes    = 256 * 1024 * 1024 // 256 MiB safety cap
)

type openFileEntry struct {
	id         int32
	file       *os.File
	mmsName    string
	size       uint64
	lastActive time.Time
}

// FileStore manages local files exposed through IEC 61850 MMS File Services.
type FileStore struct {
	mu        sync.Mutex
	rootDir   string
	nextFRSM  int32
	openFiles map[int32]*openFileEntry
}

func NewFileStore(rootDir string) *FileStore {
	fs := &FileStore{
		nextFRSM:  1,
		openFiles: make(map[int32]*openFileEntry),
	}
	if rootDir != "" {
		_ = fs.SetRootDir(rootDir)
	}
	return fs
}

func (s *FileStore) RootDir() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rootDir
}

func (s *FileStore) SetRootDir(dir string) error {
	cleaned := strings.TrimSpace(dir)
	if cleaned == "" {
		return errors.New(core.Tr("文件目录不能为空", "File directory cannot be empty"))
	}
	abs, err := filepath.Abs(cleaned)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(abs, 0o755); err != nil {
		return fmt.Errorf(core.Tr("创建 MMS 文件目录失败: %w", "Failed to create MMS file directory: %w"), err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for id, ent := range s.openFiles {
		_ = ent.file.Close()
		delete(s.openFiles, id)
	}
	s.rootDir = abs
	return nil
}

// NormalizeMMSFileName normalizes an MMS FileName to a clean slash-prefixed path (e.g. "/COMTRADE/sample.cfg").
// It rejects traversal segments (".."), Windows drive prefixes, colons, and NUL bytes.
func NormalizeMMSFileName(raw string) (string, error) {
	if strings.ContainsRune(raw, 0) {
		return "", errors.New(core.Tr("文件名包含非法 NUL 字符", "File name contains invalid NUL char"))
	}
	norm := strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
	if norm == "" {
		return "", errors.New(core.Tr("文件名不能为空", "File name cannot be empty"))
	}
	if len(norm) >= 2 && norm[1] == ':' {
		return "", errors.New(core.Tr("不允许使用驱动器绝对路径", "Drive absolute path is not allowed"))
	}
	if strings.Contains(norm, ":") {
		return "", errors.New(core.Tr("文件名不允许包含冒号", "File name cannot contain colons"))
	}
	parts := strings.Split(norm, "/")
	cleanParts := make([]string, 0, len(parts))
	for _, p := range parts {
		if p == "" || p == "." {
			continue
		}
		if p == ".." {
			return "", errors.New(core.Tr("文件名不允许包含路径穿越 '..'", "File name cannot contain path traversal '..'"))
		}
		cleanParts = append(cleanParts, p)
	}
	if len(cleanParts) == 0 {
		return "", errors.New(core.Tr("文件名不能为空", "File name cannot be empty"))
	}
	return "/" + strings.Join(cleanParts, "/"), nil
}

func (s *FileStore) resolveLocked(raw string) (absPath string, norm string, err error) {
	if s.rootDir == "" {
		return "", "", errors.New(core.Tr("未配置 MMS 文件目录", "MMS file directory not configured"))
	}
	norm, err = NormalizeMMSFileName(raw)
	if err != nil {
		return "", "", err
	}
	rel := filepath.FromSlash(strings.TrimPrefix(norm, "/"))
	candidate := filepath.Join(s.rootDir, rel)
	absTarget, err := filepath.Abs(candidate)
	if err != nil {
		return "", "", err
	}
	relCheck, err := filepath.Rel(s.rootDir, absTarget)
	if err != nil || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
		return "", "", errors.New(core.Tr("路径超出允许的根目录", "Path escapes allowed root directory"))
	}
	return absTarget, norm, nil
}

func (s *FileStore) ResolvePath(raw string) (absPath string, norm string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.resolveLocked(raw)
}

func formatMMSLastModified(t time.Time) string {
	return t.UTC().Format("20060102150405Z")
}

// EnsureDemoFiles seeds sample COMTRADE-style files when the file store directory is empty.
func (s *FileStore) EnsureDemoFiles() error {
	s.mu.Lock()
	root := s.rootDir
	s.mu.Unlock()
	if root == "" {
		return errors.New(core.Tr("未配置 MMS 文件目录", "MMS file directory not configured"))
	}
	if err := os.MkdirAll(root, 0o755); err != nil {
		return err
	}
	entries, _, err := s.List("", "", 1)
	if err == nil && len(entries) > 0 {
		return nil
	}
	demos := map[string]string{
		"/README.txt": "ProtoSim IEC 61850 MMS File Store\n" +
			"支持 FileDirectory / FileOpen / FileRead / FileClose / FileRename / FileDelete / ObtainFile。\n",
		"/COMTRADE/sample.cfg": "IED1,REC1,1999\n" +
			"2,1A,1D\n" +
			"1,Ua,A,V,V,0.1,0,0,-32767,32767,100,1,P\n" +
			"1,Trip,1,0,0\n" +
			"50\n" +
			"1\n" +
			"1000,4\n" +
			"20/12/2026,00:00:00.000000\n" +
			"20/12/2026,00:00:00.001000\n" +
			"ASCII\n" +
			"1\n",
		"/COMTRADE/sample.dat": "1,0,0,0\n2,1000,309,0\n3,2000,588,1\n4,3000,809,1\n",
	}
	for name, content := range demos {
		if code, msg := s.WriteFileAtomic(name, []byte(content)); code >= 0 {
			return fmt.Errorf(core.Tr("写入示例文件 %s 失败: %s", "Failed to write sample file %s: %s"), name, msg)
		}
	}
	return nil
}

// ForceSeedDemoFiles writes the built-in sample files regardless of whether other files exist.
func (s *FileStore) ForceSeedDemoFiles() error {
	s.mu.Lock()
	root := s.rootDir
	s.mu.Unlock()
	if root == "" {
		return errors.New(core.Tr("未配置 MMS 文件目录", "MMS file directory not configured"))
	}
	demos := map[string]string{
		"/README.txt": "ProtoSim IEC 61850 MMS File Store\n" +
			"支持 FileDirectory / FileOpen / FileRead / FileClose / FileRename / FileDelete / ObtainFile。\n",
		"/COMTRADE/sample.cfg": "IED1,REC1,1999\n" +
			"2,1A,1D\n" +
			"1,Ua,A,V,V,0.1,0,0,-32767,32767,100,1,P\n" +
			"1,Trip,1,0,0\n" +
			"50\n" +
			"1\n" +
			"1000,4\n" +
			"20/12/2026,00:00:00.000000\n" +
			"20/12/2026,00:00:00.001000\n" +
			"ASCII\n" +
			"1\n",
		"/COMTRADE/sample.dat": "1,0,0,0\n2,1000,309,0\n3,2000,588,1\n4,3000,809,1\n",
	}
	for name, content := range demos {
		if code, msg := s.WriteFileAtomic(name, []byte(content)); code >= 0 {
			return fmt.Errorf(core.Tr("写入示例文件 %s 失败: %s", "Failed to write sample file %s: %s"), name, msg)
		}
	}
	return nil
}

func matchFileSpec(mmsName, spec string) bool {
	s := strings.ReplaceAll(strings.TrimSpace(spec), "\\", "/")
	if s == "" || s == "/" || s == "*" || s == "/*" {
		return true
	}
	if !strings.HasPrefix(s, "/") {
		s = "/" + s
	}
	if strings.HasSuffix(s, "/") {
		return strings.HasPrefix(mmsName, s)
	}
	if strings.ContainsAny(s, "*?") {
		if ok, _ := path.Match(s, mmsName); ok {
			return true
		}
		// Also match basename when spec has no directory segment besides leading slash.
		if strings.Count(s, "/") == 1 {
			if ok, _ := path.Match(strings.TrimPrefix(s, "/"), path.Base(mmsName)); ok {
				return true
			}
		}
		return false
	}
	return mmsName == s || strings.HasPrefix(mmsName, s+"/")
}

// List enumerates files in the store using IEC 61850 FileDirectory semantics.
func (s *FileStore) List(fileSpec, continueAfter string, maxEntries int) ([]FileDirectoryEntry, bool, error) {
	s.mu.Lock()
	root := s.rootDir
	s.mu.Unlock()
	if root == "" {
		return nil, false, errors.New(core.Tr("未配置 MMS 文件目录", "MMS file directory not configured"))
	}
	if err := os.MkdirAll(root, 0o755); err != nil {
		return nil, false, err
	}
	if maxEntries <= 0 {
		maxEntries = 100
	}

	var all []FileDirectoryEntry
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			return nil
		}
		name := d.Name()
		if strings.HasSuffix(name, ".mms-tmp") {
			return nil
		}
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil {
			return nil
		}
		mmsName := "/" + filepath.ToSlash(rel)
		if !matchFileSpec(mmsName, fileSpec) {
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil {
			return nil
		}
		all = append(all, FileDirectoryEntry{
			FileName:     mmsName,
			SizeOfFile:   uint64(info.Size()),
			LastModified: formatMMSLastModified(info.ModTime()),
		})
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	sort.Slice(all, func(i, j int) bool { return all[i].FileName < all[j].FileName })

	start := 0
	if ca := strings.ReplaceAll(strings.TrimSpace(continueAfter), "\\", "/"); ca != "" {
		if !strings.HasPrefix(ca, "/") {
			ca = "/" + ca
		}
		for i, e := range all {
			if e.FileName > ca {
				start = i
				break
			}
			start = len(all)
		}
	}
	if start >= len(all) {
		return []FileDirectoryEntry{}, false, nil
	}
	end := start + maxEntries
	more := false
	if end < len(all) {
		more = true
	} else {
		end = len(all)
	}
	return all[start:end], more, nil
}

// Open opens a file for reading and returns an frsmID. fileErr is -1 on success.
func (s *FileStore) Open(rawName string, initialPos uint64) (int32, FileAttributes, int64, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	absPath, norm, err := s.resolveLocked(rawName)
	if err != nil {
		return 0, FileAttributes{}, FileErrFilenameSyntaxError, err.Error()
	}
	if len(s.openFiles) >= maxConcurrentOpenFiles {
		return 0, FileAttributes{}, FileErrFileBusy, core.Tr("打开文件数已达上限", "Max open files reached")
	}
	info, err := os.Stat(absPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, FileAttributes{}, FileErrFileNonExistent, core.Tr("文件不存在: ", "File not found: ") + norm
		}
		return 0, FileAttributes{}, FileErrFileAccessDenied, err.Error()
	}
	if info.IsDir() {
		return 0, FileAttributes{}, FileErrFileNonExistent, core.Tr("目标为目录而非文件: ", "Target is a directory, not a file: ") + norm
	}
	size := uint64(info.Size())
	if initialPos > size {
		return 0, FileAttributes{}, FileErrPositionInvalid, fmt.Sprintf(core.Tr("initialPosition (%d) 超出文件大小 (%d)", "initialPosition (%d) exceeds file size (%d)"), initialPos, size)
	}
	f, err := os.Open(absPath)
	if err != nil {
		return 0, FileAttributes{}, FileErrFileAccessDenied, err.Error()
	}
	if initialPos > 0 {
		if _, err := f.Seek(int64(initialPos), io.SeekStart); err != nil {
			_ = f.Close()
			return 0, FileAttributes{}, FileErrPositionInvalid, err.Error()
		}
	}
	id := s.nextFRSM
	s.nextFRSM++
	if s.nextFRSM <= 0 {
		s.nextFRSM = 1
	}
	s.openFiles[id] = &openFileEntry{
		id:         id,
		file:       f,
		mmsName:    norm,
		size:       size,
		lastActive: time.Now(),
	}
	return id, FileAttributes{
		SizeOfFile:   size,
		LastModified: formatMMSLastModified(info.ModTime()),
	}, -1, ""
}

// Read reads up to chunkSize bytes from frsmID. fileErr is -1 on success.
func (s *FileStore) Read(frsmID int32, chunkSize int) ([]byte, bool, int64, string) {
	if chunkSize < 64 {
		chunkSize = 64
	}
	if chunkSize > 32768 {
		chunkSize = 32768
	}
	s.mu.Lock()
	ent, ok := s.openFiles[frsmID]
	if !ok {
		s.mu.Unlock()
		return nil, false, FileErrFileNonExistent, fmt.Sprintf(core.Tr("无效的 frsmID: %d", "Invalid frsmID: %d"), frsmID)
	}
	ent.lastActive = time.Now()
	buf := make([]byte, chunkSize)
	n, err := ent.file.Read(buf)
	if err != nil && !errors.Is(err, io.EOF) {
		s.mu.Unlock()
		return nil, false, FileErrOther, err.Error()
	}
	cur, serr := ent.file.Seek(0, io.SeekCurrent)
	more := false
	if serr == nil && uint64(cur) < ent.size && n > 0 {
		more = true
	}
	s.mu.Unlock()
	return buf[:n], more, -1, ""
}

// Close closes an open frsmID handle. fileErr is -1 on success.
func (s *FileStore) Close(frsmID int32) (int64, string) {
	s.mu.Lock()
	ent, ok := s.openFiles[frsmID]
	if ok {
		delete(s.openFiles, frsmID)
	}
	s.mu.Unlock()
	if !ok {
		return FileErrFileNonExistent, fmt.Sprintf(core.Tr("无效的 frsmID: %d", "Invalid frsmID: %d"), frsmID)
	}
	_ = ent.file.Close()
	return -1, ""
}

// CloseAll closes all open file handles.
func (s *FileStore) CloseAll() {
	s.mu.Lock()
	list := make([]*openFileEntry, 0, len(s.openFiles))
	for id, ent := range s.openFiles {
		list = append(list, ent)
		delete(s.openFiles, id)
	}
	s.mu.Unlock()
	for _, ent := range list {
		_ = ent.file.Close()
	}
}

// Rename renames a file within the store. fileErr is -1 on success; specificSide is 0=source, 1=dest.
func (s *FileStore) Rename(oldRaw, newRaw string) (int64, int64, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	oldAbs, oldNorm, err := s.resolveLocked(oldRaw)
	if err != nil {
		return FileErrFilenameSyntaxError, 0, err.Error()
	}
	newAbs, newNorm, err := s.resolveLocked(newRaw)
	if err != nil {
		return FileErrFilenameSyntaxError, 1, err.Error()
	}
	if _, err := os.Stat(oldAbs); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return FileErrFileNonExistent, 0, core.Tr("源文件不存在: ", "Source file not found: ") + oldNorm
		}
		return FileErrFileAccessDenied, 0, err.Error()
	}
	if oldAbs == newAbs {
		return -1, 0, ""
	}
	if _, err := os.Stat(newAbs); err == nil {
		return FileErrDuplicateFilename, 1, core.Tr("目标文件已存在: ", "Destination file already exists: ") + newNorm
	}
	if err := os.MkdirAll(filepath.Dir(newAbs), 0o755); err != nil {
		return FileErrFileAccessDenied, 1, err.Error()
	}
	if err := os.Rename(oldAbs, newAbs); err != nil {
		return FileErrFileAccessDenied, 1, err.Error()
	}
	return -1, 0, ""
}

// Delete deletes a file within the store. fileErr is -1 on success.
func (s *FileStore) Delete(rawName string) (int64, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	absPath, norm, err := s.resolveLocked(rawName)
	if err != nil {
		return FileErrFilenameSyntaxError, err.Error()
	}
	info, err := os.Stat(absPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return FileErrFileNonExistent, core.Tr("文件不存在: ", "File not found: ") + norm
		}
		return FileErrFileAccessDenied, err.Error()
	}
	if info.IsDir() {
		return FileErrFileAccessDenied, core.Tr("不允许删除目录: ", "Cannot delete directory: ") + norm
	}
	for _, ent := range s.openFiles {
		if ent.mmsName == norm {
			return FileErrFileBusy, core.Tr("文件正在被读取: ", "File is currently open for reading: ") + norm
		}
	}
	if err := os.Remove(absPath); err != nil {
		return FileErrFileAccessDenied, err.Error()
	}
	return -1, ""
}

// WriteFileAtomic writes data to an MMS file atomically. fileErr is -1 on success.
func (s *FileStore) WriteFileAtomic(rawName string, data []byte) (int64, string) {
	if len(data) > maxMMSFileSizeBytes {
		return FileErrInsufficientSpace, core.Tr("文件大小超过限制", "File size exceeds limit")
	}
	absPath, _, err := s.ResolvePath(rawName)
	if err != nil {
		return FileErrFilenameSyntaxError, err.Error()
	}
	if err := os.MkdirAll(filepath.Dir(absPath), 0o755); err != nil {
		return FileErrFileAccessDenied, err.Error()
	}
	tmp := absPath + ".mms-tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return FileErrInsufficientSpace, err.Error()
	}
	if err := os.Rename(tmp, absPath); err != nil {
		_ = os.Remove(tmp)
		return FileErrFileAccessDenied, err.Error()
	}
	return -1, ""
}

// CreateTempTarget creates a temp file alongside the resolved destination for streaming ObtainFile writes.
func (s *FileStore) CreateTempTarget(rawName string) (tmpPath, finalPath, norm string, fileErr int64, msg string) {
	absPath, normName, err := s.ResolvePath(rawName)
	if err != nil {
		return "", "", "", FileErrFilenameSyntaxError, err.Error()
	}
	if err := os.MkdirAll(filepath.Dir(absPath), 0o755); err != nil {
		return "", "", "", FileErrFileAccessDenied, err.Error()
	}
	f, err := os.CreateTemp(filepath.Dir(absPath), "*.mms-tmp")
	if err != nil {
		return "", "", "", FileErrInsufficientSpace, err.Error()
	}
	name := f.Name()
	_ = f.Close()
	return name, absPath, normName, -1, ""
}

// CommitTempTarget moves a finished temp file into place atomically.
func (s *FileStore) CommitTempTarget(tmpPath, finalPath string) (int64, string) {
	if err := os.Rename(tmpPath, finalPath); err != nil {
		// On Windows, replacing an existing file sometimes needs explicit remove first.
		_ = os.Remove(finalPath)
		if err2 := os.Rename(tmpPath, finalPath); err2 != nil {
			_ = os.Remove(tmpPath)
			return FileErrFileAccessDenied, err2.Error()
		}
	}
	return -1, ""
}

// ImportLocalFile copies a local file into the MMS file store.
func (s *FileStore) ImportLocalFile(srcLocalPath, destMMSName string) (FileDirectoryEntry, error) {
	srcPath := strings.TrimSpace(srcLocalPath)
	if srcPath == "" {
		return FileDirectoryEntry{}, errors.New(core.Tr("本地源文件路径不能为空", "Local source file path cannot be empty"))
	}
	destName := strings.TrimSpace(destMMSName)
	if destName == "" {
		destName = "/" + filepath.Base(srcPath)
	}
	tmpPath, finalPath, norm, code, msg := s.CreateTempTarget(destName)
	if code >= 0 {
		return FileDirectoryEntry{}, errors.New(msg)
	}
	src, err := os.Open(srcPath)
	if err != nil {
		_ = os.Remove(tmpPath)
		return FileDirectoryEntry{}, err
	}
	defer src.Close()
	dst, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		_ = os.Remove(tmpPath)
		return FileDirectoryEntry{}, err
	}
	written, err := io.Copy(dst, io.LimitReader(src, maxMMSFileSizeBytes+1))
	cerr := dst.Close()
	if err != nil || cerr != nil {
		_ = os.Remove(tmpPath)
		if err != nil {
			return FileDirectoryEntry{}, err
		}
		return FileDirectoryEntry{}, cerr
	}
	if written > maxMMSFileSizeBytes {
		_ = os.Remove(tmpPath)
		return FileDirectoryEntry{}, errors.New(core.Tr("文件大小超过 256MB 限制", "File size exceeds 256MB limit"))
	}
	if code, msg := s.CommitTempTarget(tmpPath, finalPath); code >= 0 {
		return FileDirectoryEntry{}, errors.New(msg)
	}
	info, err := os.Stat(finalPath)
	if err != nil {
		return FileDirectoryEntry{FileName: norm, SizeOfFile: uint64(written)}, nil
	}
	return FileDirectoryEntry{
		FileName:     norm,
		SizeOfFile:   uint64(info.Size()),
		LastModified: formatMMSLastModified(info.ModTime()),
	}, nil
}

// ExportToLocalFile copies an MMS file to a chosen local OS path.
func (s *FileStore) ExportToLocalFile(mmsName, dstLocalPath string) error {
	absPath, norm, err := s.ResolvePath(mmsName)
	if err != nil {
		return err
	}
	dstPath := strings.TrimSpace(dstLocalPath)
	if dstPath == "" {
		return errors.New(core.Tr("导出路径不能为空", "Export path cannot be empty"))
	}
	src, err := os.Open(absPath)
	if err != nil {
		return fmt.Errorf(core.Tr("打开 %s 失败: %w", "Failed to open %s: %w"), norm, err)
	}
	defer src.Close()
	if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
		return err
	}
	dst, err := os.Create(dstPath)
	if err != nil {
		return err
	}
	if _, err := io.Copy(dst, src); err != nil {
		_ = dst.Close()
		return err
	}
	return dst.Close()
}
