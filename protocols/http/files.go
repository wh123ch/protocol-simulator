package http

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"protosim/core"
)

// FileInfo describes a file stored in the HTTP server fileStoreDir.
type FileInfo struct {
	Name        string `json:"name"`
	Size        int64  `json:"size"`
	ETag        string `json:"etag"`
	ModTime     string `json:"modTime"`
	ContentType string `json:"contentType"`
	DownloadURL string `json:"downloadUrl"`
}

func resolveFileStoreDir(dir string) string {
	d := strings.TrimSpace(dir)
	if d == "" {
		return filepath.Join(".", "protocolSim", "http-files")
	}
	return d
}

// resolveSafeFilePath prevents path traversal outside root.
func resolveSafeFilePath(root, relRaw string) (string, string, error) {
	if root == "" {
		return "", "", errors.New(core.Tr("文件目录未配置", "File directory is not configured"))
	}
	decoded, err := url.PathUnescape(relRaw)
	if err != nil {
		return "", "", fmt.Errorf(core.Tr("非法文件名编码: %w", "Invalid filename encoding: %w"), err)
	}
	if strings.ContainsRune(decoded, '\x00') {
		return "", "", errors.New(core.Tr("文件名包含空字符", "Filename contains NUL character"))
	}
	decoded = strings.TrimSpace(strings.ReplaceAll(decoded, "\\", "/"))
	decoded = strings.TrimPrefix(decoded, "/")
	if decoded == "" || decoded == "." || decoded == ".." {
		return "", "", errors.New(core.Tr("文件名不能为空", "Filename cannot be empty"))
	}
	// Restrict to single flat filename or safe relative path inside root without "..".
	for _, seg := range strings.Split(decoded, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", "", fmt.Errorf(core.Tr("非法文件路径: %s", "Invalid file path: %s"), decoded)
		}
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", "", err
	}
	target := filepath.Join(absRoot, filepath.FromSlash(decoded))
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return "", "", err
	}
	rel, err := filepath.Rel(absRoot, absTarget)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", "", fmt.Errorf(core.Tr("拒绝越界路径访问: %s", "Rejected out-of-bounds path access: %s"), decoded)
	}
	return absTarget, filepath.ToSlash(rel), nil
}

func detectContentType(name string) string {
	ext := strings.ToLower(filepath.Ext(name))
	switch ext {
	case ".txt", ".log", ".md", ".csv":
		return "text/plain; charset=utf-8"
	case ".json":
		return "application/json; charset=utf-8"
	case ".xml":
		return "application/xml; charset=utf-8"
	case ".html", ".htm":
		return "text/html; charset=utf-8"
	case ".bin", ".dat":
		return "application/octet-stream"
	}
	if ext != "" {
		if ct := mime.TypeByExtension(ext); ct != "" {
			return ct
		}
	}
	return "application/octet-stream"
}

// formatContentDisposition formats RFC 6266 Content-Disposition with ASCII fallback and UTF-8 filename*.
func formatContentDisposition(filename string, attachment bool) string {
	disp := "attachment"
	if !attachment {
		disp = "inline"
	}
	base := filepath.Base(filename)
	ascii := make([]byte, 0, len(base))
	for i := 0; i < len(base); i++ {
		c := base[i]
		if c >= 0x20 && c <= 0x7E && c != '"' && c != '\\' && c != ';' {
			ascii = append(ascii, c)
		} else {
			ascii = append(ascii, '_')
		}
	}
	encoded := strings.ReplaceAll(url.QueryEscape(base), "+", "%20")
	return fmt.Sprintf(`%s; filename="%s"; filename*=UTF-8''%s`, disp, string(ascii), encoded)
}

// parseContentDispositionFilename extracts filename from RFC 6266 Content-Disposition.
func parseContentDispositionFilename(hdr string) string {
	if hdr == "" {
		return ""
	}
	_, params, err := mime.ParseMediaType(hdr)
	if err == nil {
		if fn := params["filename"]; fn != "" {
			return filepath.Base(fn)
		}
	}
	// Fallback manual scan for filename*=UTF-8''...
	for _, part := range strings.Split(hdr, ";") {
		p := strings.TrimSpace(part)
		low := strings.ToLower(p)
		if strings.HasPrefix(low, "filename*=") {
			val := p[len("filename*="):]
			if idx := strings.Index(val, "''"); idx >= 0 {
				if dec, derr := url.PathUnescape(val[idx+2:]); derr == nil && dec != "" {
					return filepath.Base(dec)
				}
			}
		} else if strings.HasPrefix(low, "filename=") {
			val := strings.Trim(p[len("filename="):], ` "`)
			if val != "" {
				return filepath.Base(val)
			}
		}
	}
	return ""
}

func computeFileETag(size int64, modTime time.Time) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%d:%d", size, modTime.UnixNano())))
	return fmt.Sprintf(`"%s"`, hex.EncodeToString(sum[:8]))
}

// parseByteRange parses a single RFC 9110 §14.1.2 bytes range header:
// "bytes=start-end", "bytes=start-", or "bytes=-suffix".
// Returns (start, endInclusive, satisfiable, ok).
func parseByteRange(hdr string, total int64) (int64, int64, bool, bool) {
	s := strings.TrimSpace(hdr)
	if !strings.HasPrefix(strings.ToLower(s), "bytes=") {
		return 0, 0, false, false
	}
	spec := strings.TrimSpace(s[6:])
	if spec == "" || strings.Contains(spec, ",") {
		return 0, 0, false, false // multi-range not supported -> treat as ignore or single range only
	}
	dash := strings.IndexByte(spec, '-')
	if dash < 0 {
		return 0, 0, false, false
	}
	if total <= 0 {
		return 0, 0, false, true
	}
	firstStr := strings.TrimSpace(spec[:dash])
	lastStr := strings.TrimSpace(spec[dash+1:])
	if firstStr == "" && lastStr == "" {
		return 0, 0, false, false
	}
	if firstStr == "" {
		// Suffix range: bytes=-N
		suffix, err := strconv.ParseInt(lastStr, 10, 64)
		if err != nil || suffix <= 0 {
			return 0, 0, false, true
		}
		if suffix >= total {
			return 0, total - 1, true, true
		}
		return total - suffix, total - 1, true, true
	}
	start, err := strconv.ParseInt(firstStr, 10, 64)
	if err != nil || start < 0 {
		return 0, 0, false, true
	}
	if start >= total {
		return 0, 0, false, true
	}
	if lastStr == "" {
		return start, total - 1, true, true
	}
	end, err := strconv.ParseInt(lastStr, 10, 64)
	if err != nil || end < start {
		return 0, 0, false, true
	}
	if end >= total {
		end = total - 1
	}
	return start, end, true, true
}

func writeFileAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func (s *Server) ensureFileStore() (string, error) {
	s.mu.RLock()
	dir := resolveFileStoreDir(s.cfg.FileStoreDir)
	s.mu.RUnlock()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	entries, err := os.ReadDir(dir)
	if err == nil && len(entries) == 0 {
		_ = os.WriteFile(filepath.Join(dir, "readme.txt"), []byte("ProtoSim HTTP/1.1 File Store\r\nSupports RFC 9110 Range (206/416), ETag (304), RFC 6266 Content-Disposition, and PUT/multipart upload.\r\n"), 0o644)
		_ = os.WriteFile(filepath.Join(dir, "sample.json"), []byte("{\"protocol\":\"HTTP/1.1\",\"rfc\":[\"9110\",\"9112\",\"6266\",\"7578\"],\"demo\":true}\n"), 0o644)
	}
	return dir, nil
}

func (s *Server) ListFiles() ([]FileInfo, error) {
	dir, err := s.ensureFileStore()
	if err != nil {
		return nil, err
	}
	var out []FileInfo
	err = filepath.WalkDir(dir, func(p string, d os.DirEntry, werr error) error {
		if werr != nil || d.IsDir() {
			return nil
		}
		if strings.HasSuffix(d.Name(), ".tmp") {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		parts := strings.Split(relSlash, "/")
		for i := range parts {
			parts[i] = url.PathEscape(parts[i])
		}
		out = append(out, FileInfo{
			Name:        relSlash,
			Size:        fi.Size(),
			ETag:        computeFileETag(fi.Size(), fi.ModTime()),
			ModTime:     fi.ModTime().UTC().Format(time.RFC1123),
			ContentType: detectContentType(relSlash),
			DownloadURL: "/files/" + strings.Join(parts, "/"),
		})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	if out == nil {
		out = []FileInfo{}
	}
	return out, nil
}

func (s *Server) DeleteLocalFile(name string) error {
	dir, err := s.ensureFileStore()
	if err != nil {
		return err
	}
	target, _, err := resolveSafeFilePath(dir, name)
	if err != nil {
		return err
	}
	if err := os.Remove(target); err != nil {
		return err
	}
	if list, lerr := s.ListFiles(); lerr == nil {
		s.host.Emit("http:files", list)
	}
	return nil
}

func (s *Server) ImportLocalFile(srcPath string) (FileInfo, error) {
	dir, err := s.ensureFileStore()
	if err != nil {
		return FileInfo{}, err
	}
	data, err := os.ReadFile(srcPath)
	if err != nil {
		return FileInfo{}, err
	}
	base := filepath.Base(srcPath)
	target, rel, err := resolveSafeFilePath(dir, base)
	if err != nil {
		return FileInfo{}, err
	}
	if err := writeFileAtomic(target, data); err != nil {
		return FileInfo{}, err
	}
	fi, err := os.Stat(target)
	if err != nil {
		return FileInfo{}, err
	}
	info := FileInfo{
		Name:        rel,
		Size:        fi.Size(),
		ETag:        computeFileETag(fi.Size(), fi.ModTime()),
		ModTime:     fi.ModTime().UTC().Format(time.RFC1123),
		ContentType: detectContentType(rel),
		DownloadURL: "/files/" + url.PathEscape(rel),
	}
	if list, lerr := s.ListFiles(); lerr == nil {
		s.host.Emit("http:files", list)
	}
	return info, nil
}

func (s *Server) ExportLocalFile(name, dstPath string) (int64, error) {
	dir, err := s.ensureFileStore()
	if err != nil {
		return 0, err
	}
	target, _, err := resolveSafeFilePath(dir, name)
	if err != nil {
		return 0, err
	}
	data, err := os.ReadFile(target)
	if err != nil {
		return 0, err
	}
	if err := writeFileAtomic(dstPath, data); err != nil {
		return 0, err
	}
	return int64(len(data)), nil
}

func (s *Server) handleFilesCollection(cfg ServerConfig, req HTTPRequest) (int, []HeaderKV, []byte, bool) {
	if req.Method == "OPTIONS" {
		hdrs := []HeaderKV{{Key: "Allow", Value: "GET, HEAD, POST, OPTIONS"}}
		if cfg.EnableCORS {
			hdrs = append(hdrs, HeaderKV{Key: "Access-Control-Allow-Methods", Value: "GET, HEAD, POST, PUT, DELETE, OPTIONS"})
			hdrs = append(hdrs, HeaderKV{Key: "Access-Control-Allow-Headers", Value: "Content-Type, Range, If-Range, If-None-Match, Content-Disposition"})
		}
		return 204, hdrs, nil, false
	}
	switch req.Method {
	case "GET", "HEAD":
		files, err := s.ListFiles()
		if err != nil {
			return 500, []HeaderKV{{Key: "Content-Type", Value: "application/json"}}, []byte(fmt.Sprintf(`{"error":%q}`, err.Error())), false
		}
		b, _ := json.Marshal(files)
		return 200, []HeaderKV{{Key: "Content-Type", Value: "application/json; charset=utf-8"}}, b, false

	case "POST":
		if !cfg.AllowFileUpload {
			return 403, []HeaderKV{{Key: "Content-Type", Value: "application/json"}}, []byte(`{"error":"File upload disabled"}`), false
		}
		return s.handleFileUploadPOST(cfg, req)

	default:
		return 405, []HeaderKV{{Key: "Allow", Value: "GET, HEAD, POST, OPTIONS"}, {Key: "Content-Type", Value: "application/json"}}, []byte(`{"error":"Method Not Allowed"}`), false
	}
}

func (s *Server) handleFileUploadPOST(cfg ServerConfig, req HTTPRequest) (int, []HeaderKV, []byte, bool) {
	dir, err := s.ensureFileStore()
	if err != nil {
		return 500, []HeaderKV{{Key: "Content-Type", Value: "application/json"}}, []byte(fmt.Sprintf(`{"error":%q}`, err.Error())), false
	}
	ct := getHeader(req.Headers, "Content-Type")
	mediaType, params, _ := mime.ParseMediaType(ct)

	var saved []FileInfo
	if strings.EqualFold(mediaType, "multipart/form-data") && params["boundary"] != "" {
		mr := multipart.NewReader(bytes.NewReader(req.Body), params["boundary"])
		for {
			part, perr := mr.NextPart()
			if errors.Is(perr, io.EOF) {
				break
			}
			if perr != nil {
				return 400, []HeaderKV{{Key: "Content-Type", Value: "application/json"}}, []byte(fmt.Sprintf(`{"error":%q}`, core.Tr("multipart 解析失败: ", "Failed to parse multipart: ")+perr.Error())), false
			}
			fn := part.FileName()
			if fn == "" {
				_, _ = io.Copy(io.Discard, part)
				continue
			}
			data, rerr := io.ReadAll(part)
			_ = part.Close()
			if rerr != nil {
				return 400, []HeaderKV{{Key: "Content-Type", Value: "application/json"}}, []byte(fmt.Sprintf(`{"error":%q}`, rerr.Error())), false
			}
			target, rel, serr := resolveSafeFilePath(dir, filepath.Base(fn))
			if serr != nil {
				return 400, []HeaderKV{{Key: "Content-Type", Value: "application/json"}}, []byte(fmt.Sprintf(`{"error":%q}`, serr.Error())), false
			}
			if werr := writeFileAtomic(target, data); werr != nil {
				return 500, []HeaderKV{{Key: "Content-Type", Value: "application/json"}}, []byte(fmt.Sprintf(`{"error":%q}`, werr.Error())), false
			}
			fi, _ := os.Stat(target)
			saved = append(saved, FileInfo{
				Name:        rel,
				Size:        fi.Size(),
				ETag:        computeFileETag(fi.Size(), fi.ModTime()),
				ModTime:     fi.ModTime().UTC().Format(time.RFC1123),
				ContentType: detectContentType(rel),
				DownloadURL: "/files/" + url.PathEscape(rel),
			})
		}
		if len(saved) == 0 {
			return 400, []HeaderKV{{Key: "Content-Type", Value: "application/json"}}, []byte(fmt.Sprintf(`{"error":%q}`, core.Tr("multipart 中未找到文件字段", "No file field found in multipart payload"))), false
		}
	} else {
		name := req.Query.Get("name")
		if name == "" {
			name = parseContentDispositionFilename(getHeader(req.Headers, "Content-Disposition"))
		}
		if name == "" {
			name = fmt.Sprintf("upload-%d.bin", time.Now().UnixMilli())
		}
		target, rel, serr := resolveSafeFilePath(dir, name)
		if serr != nil {
			return 400, []HeaderKV{{Key: "Content-Type", Value: "application/json"}}, []byte(fmt.Sprintf(`{"error":%q}`, serr.Error())), false
		}
		if werr := writeFileAtomic(target, req.Body); werr != nil {
			return 500, []HeaderKV{{Key: "Content-Type", Value: "application/json"}}, []byte(fmt.Sprintf(`{"error":%q}`, werr.Error())), false
		}
		fi, _ := os.Stat(target)
		saved = append(saved, FileInfo{
			Name:        rel,
			Size:        fi.Size(),
			ETag:        computeFileETag(fi.Size(), fi.ModTime()),
			ModTime:     fi.ModTime().UTC().Format(time.RFC1123),
			ContentType: detectContentType(rel),
			DownloadURL: "/files/" + url.PathEscape(rel),
		})
	}

	if list, lerr := s.ListFiles(); lerr == nil {
		s.host.Emit("http:files", list)
	}
	b, _ := json.Marshal(map[string]any{"uploaded": saved})
	hdrs := []HeaderKV{{Key: "Content-Type", Value: "application/json; charset=utf-8"}}
	if len(saved) == 1 {
		hdrs = append(hdrs, HeaderKV{Key: "Location", Value: saved[0].DownloadURL})
		hdrs = append(hdrs, HeaderKV{Key: "ETag", Value: saved[0].ETag})
	}
	return 201, hdrs, b, false
}

func (s *Server) handleSingleFile(cfg ServerConfig, req HTTPRequest, relRaw string) (int, []HeaderKV, []byte, bool) {
	if req.Method == "OPTIONS" {
		hdrs := []HeaderKV{{Key: "Allow", Value: "GET, HEAD, PUT, DELETE, OPTIONS"}}
		if cfg.EnableCORS {
			hdrs = append(hdrs, HeaderKV{Key: "Access-Control-Allow-Methods", Value: "GET, HEAD, PUT, DELETE, OPTIONS"})
			hdrs = append(hdrs, HeaderKV{Key: "Access-Control-Allow-Headers", Value: "Content-Type, Range, If-Range, If-None-Match"})
		}
		return 204, hdrs, nil, false
	}
	dir, err := s.ensureFileStore()
	if err != nil {
		return 500, []HeaderKV{{Key: "Content-Type", Value: "application/json"}}, []byte(fmt.Sprintf(`{"error":%q}`, err.Error())), false
	}
	target, rel, err := resolveSafeFilePath(dir, relRaw)
	if err != nil {
		return 400, []HeaderKV{{Key: "Content-Type", Value: "application/json"}}, []byte(fmt.Sprintf(`{"error":%q}`, err.Error())), false
	}

	switch req.Method {
	case "GET", "HEAD":
		fi, serr := os.Stat(target)
		if serr != nil || fi.IsDir() {
			return 404, []HeaderKV{{Key: "Content-Type", Value: "application/json"}}, []byte(`{"error":"file not found"}`), false
		}
		etag := computeFileETag(fi.Size(), fi.ModTime())
		lastMod := fi.ModTime().UTC().Format(time.RFC1123)
		ct := detectContentType(rel)
		attachment := req.Query.Get("inline") != "1"
		disp := formatContentDisposition(rel, attachment)

		if ETagMatch(getHeader(req.Headers, "If-None-Match"), etag) {
			return 304, []HeaderKV{
				{Key: "ETag", Value: etag},
				{Key: "Last-Modified", Value: lastMod},
			}, nil, false
		}

		hdrs := []HeaderKV{
			{Key: "Content-Type", Value: ct},
			{Key: "Content-Disposition", Value: disp},
			{Key: "Accept-Ranges", Value: "bytes"},
			{Key: "ETag", Value: etag},
			{Key: "Last-Modified", Value: lastMod},
		}

		// RFC 9110 §14 Range + §13.1.5 If-Range support.
		rangeHdr := getHeader(req.Headers, "Range")
		ifRange := getHeader(req.Headers, "If-Range")
		useRange := rangeHdr != ""
		if useRange && ifRange != "" {
			if !strings.EqualFold(strings.TrimSpace(ifRange), etag) && strings.TrimSpace(ifRange) != lastMod {
				useRange = false // validator mismatch -> send full 200 representation
			}
		}

		if useRange {
			start, end, ok, valid := parseByteRange(rangeHdr, fi.Size())
			if valid {
				if !ok {
					// RFC 9110 §15.5.17: 416 with Content-Range: bytes */<total>
					return 416, []HeaderKV{
						{Key: "Accept-Ranges", Value: "bytes"},
						{Key: "Content-Range", Value: fmt.Sprintf("bytes */%d", fi.Size())},
						{Key: "ETag", Value: etag},
					}, nil, false
				}
				partLen := end - start + 1
				hdrs = append(hdrs, HeaderKV{Key: "Content-Range", Value: fmt.Sprintf("bytes %d-%d/%d", start, end, fi.Size())})
				hdrs = append(hdrs, HeaderKV{Key: "Content-Length", Value: strconv.FormatInt(partLen, 10)})
				if req.Method == "HEAD" {
					return 206, hdrs, nil, false
				}
				f, oerr := os.Open(target)
				if oerr != nil {
					return 500, []HeaderKV{{Key: "Content-Type", Value: "application/json"}}, []byte(fmt.Sprintf(`{"error":%q}`, oerr.Error())), false
				}
				defer func() { _ = f.Close() }()
				if _, seekErr := f.Seek(start, io.SeekStart); seekErr != nil {
					return 500, nil, nil, false
				}
				buf := make([]byte, partLen)
				if _, rerr := io.ReadFull(f, buf); rerr != nil {
					return 500, nil, nil, false
				}
				return 206, hdrs, buf, false
			}
		}

		useChunked := req.Query.Get("chunked") == "1"
		if !useChunked {
			hdrs = append(hdrs, HeaderKV{Key: "Content-Length", Value: strconv.FormatInt(fi.Size(), 10)})
		}
		if req.Method == "HEAD" {
			return 200, hdrs, nil, false
		}
		data, rerr := os.ReadFile(target)
		if rerr != nil {
			return 500, []HeaderKV{{Key: "Content-Type", Value: "application/json"}}, []byte(fmt.Sprintf(`{"error":%q}`, rerr.Error())), false
		}
		return 200, hdrs, data, useChunked

	case "PUT":
		if !cfg.AllowFileUpload {
			return 403, []HeaderKV{{Key: "Content-Type", Value: "application/json"}}, []byte(`{"error":"File upload disabled"}`), false
		}
		_, statErr := os.Stat(target)
		existed := statErr == nil
		if werr := writeFileAtomic(target, req.Body); werr != nil {
			return 500, []HeaderKV{{Key: "Content-Type", Value: "application/json"}}, []byte(fmt.Sprintf(`{"error":%q}`, werr.Error())), false
		}
		fi, _ := os.Stat(target)
		etag := computeFileETag(fi.Size(), fi.ModTime())
		info := FileInfo{
			Name:        rel,
			Size:        fi.Size(),
			ETag:        etag,
			ModTime:     fi.ModTime().UTC().Format(time.RFC1123),
			ContentType: detectContentType(rel),
			DownloadURL: "/files/" + url.PathEscape(rel),
		}
		if list, lerr := s.ListFiles(); lerr == nil {
			s.host.Emit("http:files", list)
		}
		code := 201
		if existed {
			code = 200
		}
		b, _ := json.Marshal(info)
		return code, []HeaderKV{
			{Key: "Content-Type", Value: "application/json; charset=utf-8"},
			{Key: "Location", Value: info.DownloadURL},
			{Key: "ETag", Value: etag},
		}, b, false

	case "DELETE":
		if !cfg.AllowFileDelete {
			return 403, []HeaderKV{{Key: "Content-Type", Value: "application/json"}}, []byte(`{"error":"File delete disabled"}`), false
		}
		if rerr := os.Remove(target); rerr != nil {
			if errors.Is(rerr, os.ErrNotExist) {
				return 404, []HeaderKV{{Key: "Content-Type", Value: "application/json"}}, []byte(`{"error":"file not found"}`), false
			}
			return 500, []HeaderKV{{Key: "Content-Type", Value: "application/json"}}, []byte(fmt.Sprintf(`{"error":%q}`, rerr.Error())), false
		}
		if list, lerr := s.ListFiles(); lerr == nil {
			s.host.Emit("http:files", list)
		}
		return 204, nil, nil, false

	default:
		return 405, []HeaderKV{{Key: "Allow", Value: "GET, HEAD, PUT, DELETE, OPTIONS"}, {Key: "Content-Type", Value: "application/json"}}, []byte(`{"error":"Method Not Allowed"}`), false
	}
}
