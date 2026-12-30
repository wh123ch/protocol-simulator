package http

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"mime/multipart"
	"net/textproto"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"protosim/core"
)

type DownloadFileInput struct {
	Target      string `json:"target"`      // e.g. "/files/readme.txt"
	SavePath    string `json:"savePath"`    // local destination file path
	RangeHeader string `json:"rangeHeader"` // optional e.g. "bytes=0-1023"
	IfRange     string `json:"ifRange"`     // optional ETag/Last-Modified
	Resume      bool   `json:"resume"`      // if true, auto-detect local size and append on 206
	UseChunked  bool   `json:"useChunked"`  // append ?chunked=1
}

type DownloadFileResult struct {
	StatusCode   int    `json:"statusCode"`
	Reason       string `json:"reason"`
	Filename     string `json:"filename"`
	ContentType  string `json:"contentType"`
	ContentRange string `json:"contentRange"`
	ETag         string `json:"etag"`
	SavedPath    string `json:"savedPath"`
	BytesWritten int64  `json:"bytesWritten"`
	Resumed      bool   `json:"resumed"`
	Chunked      bool   `json:"chunked"`
	ElapsedMs    int64  `json:"elapsedMs"`
}

type UploadFileInput struct {
	LocalPath      string `json:"localPath"`
	RemoteName     string `json:"remoteName"`     // optional override (defaults to basename)
	Mode           string `json:"mode"`           // "put" (default), "multipart", "post_raw"
	SendChunked    bool   `json:"sendChunked"`    // Transfer-Encoding: chunked
	ExpectContinue bool   `json:"expectContinue"` // Expect: 100-continue
}

type UploadFileResult struct {
	StatusCode int    `json:"statusCode"`
	Reason     string `json:"reason"`
	RemoteName string `json:"remoteName"`
	Mode       string `json:"mode"`
	BytesSent  int64  `json:"bytesSent"`
	ETag       string `json:"etag"`
	Location   string `json:"location"`
	Got100     bool   `json:"got100"`
	Body       string `json:"body"`
	ElapsedMs  int64  `json:"elapsedMs"`
}

func (c *Client) ListRemoteFiles() ([]FileInfo, error) {
	res, err := c.SendRequest(RequestInput{Method: "GET", Target: "/files"})
	if err != nil {
		return nil, err
	}
	if res.StatusCode >= 400 {
		return nil, fmt.Errorf(core.Tr("获取文件列表失败: HTTP %d %s %s", "Failed to list files: HTTP %d %s %s"), res.StatusCode, res.Reason, res.Body)
	}
	var list []FileInfo
	if err := json.Unmarshal([]byte(res.Body), &list); err != nil {
		return nil, fmt.Errorf(core.Tr("解析文件列表 JSON 失败: %w", "Failed to parse file list JSON: %w"), err)
	}
	if list == nil {
		list = []FileInfo{}
	}
	return list, nil
}

func (c *Client) DeleteRemoteFile(name string) (map[string]any, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return nil, errors.New(core.Tr("文件名不能为空", "Filename cannot be empty"))
	}
	parts := strings.Split(strings.ReplaceAll(trimmed, "\\", "/"), "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	res, err := c.SendRequest(RequestInput{Method: "DELETE", Target: "/files/" + strings.Join(parts, "/")})
	if err != nil {
		return nil, err
	}
	if res.StatusCode >= 400 {
		return nil, fmt.Errorf(core.Tr("删除失败: HTTP %d %s %s", "Delete failed: HTTP %d %s %s"), res.StatusCode, res.Reason, res.Body)
	}
	return map[string]any{"ok": true, "statusCode": res.StatusCode}, nil
}

func (c *Client) DownloadFile(in DownloadFileInput) (DownloadFileResult, error) {
	target := strings.TrimSpace(in.Target)
	if target == "" {
		return DownloadFileResult{}, errors.New(core.Tr("下载路径不能为空", "Download path cannot be empty"))
	}
	if in.UseChunked {
		if strings.Contains(target, "?") {
			target += "&chunked=1"
		} else {
			target += "?chunked=1"
		}
	}
	c.mu.RLock()
	cfg := c.cfg
	c.mu.RUnlock()

	var headers []HeaderKV
	rangeHdr := strings.TrimSpace(in.RangeHeader)
	resumedFrom := int64(0)
	if in.Resume && rangeHdr == "" && in.SavePath != "" {
		if fi, err := os.Stat(in.SavePath); err == nil && fi.Size() > 0 {
			resumedFrom = fi.Size()
			rangeHdr = fmt.Sprintf("bytes=%d-", resumedFrom)
		}
	}
	if rangeHdr != "" {
		headers = append(headers, HeaderKV{Key: "Range", Value: rangeHdr})
		if strings.TrimSpace(in.IfRange) != "" {
			headers = append(headers, HeaderKV{Key: "If-Range", Value: strings.TrimSpace(in.IfRange)})
		}
	}

	start := time.Now()
	resp, err := c.sendSingle(cfg, "GET", target, headers, nil, false, false, "")
	if err != nil {
		return DownloadFileResult{}, err
	}
	elapsed := time.Since(start).Milliseconds()

	fn := parseContentDispositionFilename(getHeader(resp.Headers, "Content-Disposition"))
	if fn == "" {
		u, _ := url.Parse(target)
		if u != nil && u.Path != "" {
			fn = filepath.Base(u.Path)
		}
	}
	ct := getHeader(resp.Headers, "Content-Type")
	cr := getHeader(resp.Headers, "Content-Range")
	etag := getHeader(resp.Headers, "ETag")

	result := DownloadFileResult{
		StatusCode:   resp.StatusCode,
		Reason:       resp.Reason,
		Filename:     fn,
		ContentType:  ct,
		ContentRange: cr,
		ETag:         etag,
		SavedPath:    in.SavePath,
		Chunked:      resp.Chunked,
		ElapsedMs:    elapsed,
	}

	if resp.StatusCode == 416 {
		return result, fmt.Errorf("HTTP 416 Range Not Satisfiable (Content-Range: %s)", cr)
	}
	if resp.StatusCode == 304 {
		return result, nil
	}
	if resp.StatusCode >= 400 {
		return result, fmt.Errorf(core.Tr("下载失败: HTTP %d %s (%s)", "Download failed: HTTP %d %s (%s)"), resp.StatusCode, resp.Reason, strings.TrimSpace(string(resp.Body)))
	}

	if strings.TrimSpace(in.SavePath) != "" {
		if err := os.MkdirAll(filepath.Dir(in.SavePath), 0o755); err != nil {
			return result, err
		}
		if in.Resume && resumedFrom > 0 && resp.StatusCode == 206 {
			f, err := os.OpenFile(in.SavePath, os.O_WRONLY|os.O_APPEND, 0o644)
			if err != nil {
				return result, err
			}
			n, werr := f.Write(resp.Body)
			_ = f.Close()
			if werr != nil {
				return result, werr
			}
			result.BytesWritten = int64(n)
			result.Resumed = true
		} else {
			if err := writeFileAtomic(in.SavePath, resp.Body); err != nil {
				return result, err
			}
			result.BytesWritten = int64(len(resp.Body))
		}
	} else {
		result.BytesWritten = int64(len(resp.Body))
	}
	return result, nil
}

func (c *Client) UploadFile(in UploadFileInput) (UploadFileResult, error) {
	if strings.TrimSpace(in.LocalPath) == "" {
		return UploadFileResult{}, errors.New(core.Tr("请选择要上传的本地文件", "Please select a local file to upload"))
	}
	data, err := os.ReadFile(in.LocalPath)
	if err != nil {
		return UploadFileResult{}, fmt.Errorf(core.Tr("读取本地文件失败: %w", "Failed to read local file: %w"), err)
	}
	remoteName := strings.TrimSpace(in.RemoteName)
	if remoteName == "" {
		remoteName = filepath.Base(in.LocalPath)
	}
	mode := strings.ToLower(strings.TrimSpace(in.Mode))
	if mode == "" {
		mode = "put"
	}

	c.mu.RLock()
	cfg := c.cfg
	c.mu.RUnlock()

	var method, target string
	var headers []HeaderKV
	var body []byte

	switch mode {
	case "put":
		method = "PUT"
		parts := strings.Split(strings.ReplaceAll(remoteName, "\\", "/"), "/")
		for i := range parts {
			parts[i] = url.PathEscape(parts[i])
		}
		target = "/files/" + strings.Join(parts, "/")
		headers = []HeaderKV{
			{Key: "Content-Type", Value: detectContentType(remoteName)},
		}
		body = data

	case "post_raw":
		method = "POST"
		target = "/files?name=" + url.QueryEscape(remoteName)
		headers = []HeaderKV{
			{Key: "Content-Type", Value: detectContentType(remoteName)},
			{Key: "Content-Disposition", Value: formatContentDisposition(remoteName, true)},
		}
		body = data

	case "multipart":
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		h := make(textproto.MIMEHeader)
		h.Set("Content-Disposition", fmt.Sprintf(`form-data; name="file"; filename="%s"`, filepath.Base(remoteName)))
		h.Set("Content-Type", detectContentType(remoteName))
		pw, perr := mw.CreatePart(h)
		if perr != nil {
			return UploadFileResult{}, perr
		}
		if _, werr := pw.Write(data); werr != nil {
			return UploadFileResult{}, werr
		}
		if cerr := mw.Close(); cerr != nil {
			return UploadFileResult{}, cerr
		}
		method = "POST"
		target = "/files"
		headers = []HeaderKV{
			{Key: "Content-Type", Value: mw.FormDataContentType()},
		}
		body = buf.Bytes()

	default:
		return UploadFileResult{}, fmt.Errorf(core.Tr("不支持的上传模式: %s (支持 put / multipart / post_raw)", "Unsupported upload mode: %s (supported: put / multipart / post_raw)"), mode)
	}

	start := time.Now()
	resp, err := c.sendSingle(cfg, method, target, headers, body, in.SendChunked, in.ExpectContinue, "")
	if err != nil {
		return UploadFileResult{}, err
	}
	res := UploadFileResult{
		StatusCode: resp.StatusCode,
		Reason:     resp.Reason,
		RemoteName: remoteName,
		Mode:       mode,
		BytesSent:  int64(len(data)),
		ETag:       getHeader(resp.Headers, "ETag"),
		Location:   getHeader(resp.Headers, "Location"),
		Got100:     resp.Got100,
		Body:       string(resp.Body),
		ElapsedMs:  time.Since(start).Milliseconds(),
	}
	if resp.StatusCode >= 400 {
		return res, fmt.Errorf(core.Tr("上传失败: HTTP %d %s (%s)", "Upload failed: HTTP %d %s (%s)"), resp.StatusCode, resp.Reason, strings.TrimSpace(res.Body))
	}
	return res, nil
}
