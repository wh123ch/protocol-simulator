package iec104

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"protosim/core"
)

const (
	maxIEC104FileSize = 16*1024*1024 - 1 // LOF is 3-byte unsigned (uint24)
	fileIndexName     = "index.json"
)

// FileEntry describes a file mapped to an IEC 104 16-bit NOF identifier.
type FileEntry struct {
	NOF          uint16 `json:"nof"`
	FileName     string `json:"fileName"`
	Size         uint32 `json:"size"`
	ModifiedAt   string `json:"modifiedAt"`
	ModifiedUnix int64  `json:"modifiedUnix"`
}

type fileIndexItem struct {
	NOF      uint16 `json:"nof"`
	FileName string `json:"fileName"`
}

// FileStore maps IEC 104 16-bit NOFs to safe local files inside a root directory.
type FileStore struct {
	mu      sync.Mutex
	rootDir string
	items   map[uint16]string // NOF -> safe basename
}

func NewFileStore(rootDir string) *FileStore {
	fs := &FileStore{items: make(map[uint16]string)}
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

func sanitizeBaseName(name string) (string, error) {
	cleaned := strings.TrimSpace(filepath.Base(strings.ReplaceAll(name, "\\", "/")))
	if cleaned == "" || cleaned == "." || cleaned == ".." || strings.ContainsAny(cleaned, ":\x00") || cleaned == fileIndexName {
		return "", fmt.Errorf(core.Tr("非法文件名: %q", "Invalid file name: %q"), name)
	}
	return cleaned, nil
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
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rootDir = abs
	s.loadIndexLocked()
	return nil
}

func (s *FileStore) indexPathLocked() string {
	return filepath.Join(s.rootDir, fileIndexName)
}

func (s *FileStore) loadIndexLocked() {
	s.items = make(map[uint16]string)
	data, err := os.ReadFile(s.indexPathLocked())
	if err == nil {
		var list []fileIndexItem
		if json.Unmarshal(data, &list) == nil {
			for _, it := range list {
				if it.NOF == 0 {
					continue
				}
				base, berr := sanitizeBaseName(it.FileName)
				if berr != nil {
					continue
				}
				if _, err := os.Stat(filepath.Join(s.rootDir, base)); err == nil {
					s.items[it.NOF] = base
				}
			}
		}
	}
	// Auto-register any unindexed files already in the directory.
	s.syncDirLocked()
}

func (s *FileStore) saveIndexLocked() {
	if s.rootDir == "" {
		return
	}
	list := make([]fileIndexItem, 0, len(s.items))
	for nof, name := range s.items {
		list = append(list, fileIndexItem{NOF: nof, FileName: name})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].NOF < list[j].NOF })
	if data, err := json.MarshalIndent(list, "", "  "); err == nil {
		_ = os.WriteFile(s.indexPathLocked(), append(data, '\n'), 0o644)
	}
}

func (s *FileStore) syncDirLocked() {
	if s.rootDir == "" {
		return
	}
	known := make(map[string]bool, len(s.items))
	for nof, name := range s.items {
		if _, err := os.Stat(filepath.Join(s.rootDir, name)); err != nil {
			delete(s.items, nof)
			continue
		}
		known[name] = true
	}
	entries, err := os.ReadDir(s.rootDir)
	if err != nil {
		return
	}
	changed := false
	for _, de := range entries {
		if de.IsDir() {
			continue
		}
		n := de.Name()
		if n == fileIndexName || strings.HasSuffix(n, ".tmp") || known[n] {
			continue
		}
		nof := s.allocNOFLocked()
		if nof == 0 {
			break
		}
		s.items[nof] = n
		known[n] = true
		changed = true
	}
	if changed {
		s.saveIndexLocked()
	}
}

func (s *FileStore) allocNOFLocked() uint16 {
	for i := 1; i <= 65535; i++ {
		if _, exists := s.items[uint16(i)]; !exists {
			return uint16(i)
		}
	}
	return 0
}

func (s *FileStore) EnsureDemoFiles() error {
	list, err := s.List()
	if err == nil && len(list) > 0 {
		return nil
	}
	return s.ForceSeedDemoFiles()
}

func (s *FileStore) ForceSeedDemoFiles() error {
	demos := []struct {
		nof  uint16
		name string
		data string
	}{
		{1, "README.txt", "ProtoSim IEC 60870-5-104 File Store (TypeID 120-126, COT=13)\n"},
		{2, "COMTRADE_sample.cfg", "RTU1,BAY1,1999\n2,1A,1D\n1,Ua,A,V,V,0.1,0,0,-32767,32767,100,1,P\n1,Breaker,1,0,0\n50\n1\n1000,4\n20/12/2026,01:00:00.000000\n20/12/2026,01:00:00.001000\nASCII\n1\n"},
		{3, "COMTRADE_sample.dat", "1,0,0,0\n2,1000,309,0\n3,2000,588,1\n4,3000,809,1\n"},
	}
	for _, d := range demos {
		if err := s.SaveBytes(d.nof, d.name, []byte(d.data)); err != nil {
			return err
		}
	}
	return nil
}

func (s *FileStore) List() ([]FileEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rootDir == "" {
		return nil, errors.New(core.Tr("未配置 IEC 104 文件目录", "IEC 104 file directory not configured"))
	}
	s.syncDirLocked()
	out := make([]FileEntry, 0, len(s.items))
	for nof, name := range s.items {
		info, err := os.Stat(filepath.Join(s.rootDir, name))
		if err != nil {
			continue
		}
		out = append(out, FileEntry{
			NOF:          nof,
			FileName:     name,
			Size:         uint32(info.Size()),
			ModifiedAt:   info.ModTime().Format("2006-01-02 15:04:05"),
			ModifiedUnix: info.ModTime().UnixMilli(),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].NOF < out[j].NOF })
	return out, nil
}

func (s *FileStore) ReadBytes(nof uint16) ([]byte, FileEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rootDir == "" {
		return nil, FileEntry{}, errors.New(core.Tr("未配置 IEC 104 文件目录", "IEC 104 file directory not configured"))
	}
	name, ok := s.items[nof]
	if !ok {
		return nil, FileEntry{}, fmt.Errorf(core.Tr("NOF=%d 文件不存在", "File NOF=%d not found"), nof)
	}
	full := filepath.Join(s.rootDir, name)
	data, err := os.ReadFile(full)
	if err != nil {
		return nil, FileEntry{}, err
	}
	info, err := os.Stat(full)
	if err != nil {
		return nil, FileEntry{}, err
	}
	return data, FileEntry{
		NOF:          nof,
		FileName:     name,
		Size:         uint32(len(data)),
		ModifiedAt:   info.ModTime().Format("2006-01-02 15:04:05"),
		ModifiedUnix: info.ModTime().UnixMilli(),
	}, nil
}

func (s *FileStore) SaveBytes(nof uint16, name string, data []byte) error {
	if len(data) > maxIEC104FileSize {
		return fmt.Errorf(core.Tr("文件超出 IEC 104 LOF(3B) 上限 16MB: %d", "File exceeds IEC 104 LOF(3B) 16MB limit: %d"), len(data))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rootDir == "" {
		return errors.New(core.Tr("未配置 IEC 104 文件目录", "IEC 104 file directory not configured"))
	}
	if nof == 0 {
		nof = s.allocNOFLocked()
		if nof == 0 {
			return errors.New(core.Tr("NOF 编号空间已满", "NOF ID space exhausted"))
		}
	}
	if name == "" {
		if existing, ok := s.items[nof]; ok {
			name = existing
		} else {
			name = fmt.Sprintf("file_%d.bin", nof)
		}
	}
	base, err := sanitizeBaseName(name)
	if err != nil {
		return err
	}
	full := filepath.Join(s.rootDir, base)
	tmp := full + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, full); err != nil {
		_ = os.Remove(finalOrClean(full, tmp))
		if err2 := os.WriteFile(full, data, 0o644); err2 != nil {
			return err2
		}
	}
	// Remove previous mapping if the same filename moved NOFs.
	for k, v := range s.items {
		if v == base && k != nof {
			delete(s.items, k)
		}
	}
	s.items[nof] = base
	s.saveIndexLocked()
	return nil
}

func finalOrClean(full, tmp string) string {
	_ = os.Remove(full)
	return tmp
}

func (s *FileStore) Delete(nof uint16) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	name, ok := s.items[nof]
	if !ok {
		return fmt.Errorf(core.Tr("NOF=%d 文件不存在", "File NOF=%d not found"), nof)
	}
	_ = os.Remove(filepath.Join(s.rootDir, name))
	delete(s.items, nof)
	s.saveIndexLocked()
	return nil
}

func (s *FileStore) ImportLocalFile(localPath string, nof uint16) (FileEntry, error) {
	data, err := os.ReadFile(localPath)
	if err != nil {
		return FileEntry{}, err
	}
	base, err := sanitizeBaseName(localPath)
	if err != nil {
		return FileEntry{}, err
	}
	if nof == 0 {
		s.mu.Lock()
		nof = s.allocNOFLocked()
		s.mu.Unlock()
	}
	if err := s.SaveBytes(nof, base, data); err != nil {
		return FileEntry{}, err
	}
	list, _ := s.List()
	for _, e := range list {
		if e.NOF == nof {
			return e, nil
		}
	}
	return FileEntry{NOF: nof, FileName: base, Size: uint32(len(data)), ModifiedAt: time.Now().Format("2006-01-02 15:04:05")}, nil
}

func (s *FileStore) ExportToLocalFile(nof uint16, dstPath string) error {
	data, _, err := s.ReadBytes(nof)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
		return err
	}
	return os.WriteFile(dstPath, data, 0o644)
}

func fileChecksum(data []byte) uint8 {
	var sum byte
	for _, b := range data {
		sum += b
	}
	return sum
}

func maxFileSegmentDataLen(p AppParams) int {
	p = p.normalized()
	m := MaxASDULen - p.headerLen() - p.SizeIOA - 4
	if m < 32 {
		m = 32
	}
	if m > 236 {
		m = 236
	}
	return m
}
