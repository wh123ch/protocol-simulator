package mail

import (
	"encoding/base64"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"protosim/core"
)

// Default folder names created for every mailbox account.
const (
	FolderINBOX  = "INBOX"
	FolderSent   = "Sent"
	FolderDrafts = "Drafts"
	FolderTrash  = "Trash"
)

// EventType identifies mailbox mutation events delivered to subscribers (e.g. IMAP IDLE).
const (
	EventAppend       = "append"
	EventExpunge      = "expunge"
	EventFlags        = "flags"
	EventFolderCreate = "folder_create"
	EventFolderDelete = "folder_delete"
	EventFolderRename = "folder_rename"
)

// DefaultDemoDomain is used for pre-seeded demo accounts.
const DefaultDemoDomain = "example.com"

// Account stores an internal mailbox user record (password stays private to Store).
type Account struct {
	Email       string
	Username    string
	Password    string
	DisplayName string
	Enabled     bool
	QuotaBytes  int64
	CreatedAt   time.Time
}

// AccountView is a password-free, JSON-safe snapshot of an account.
type AccountView struct {
	Email        string       `json:"email"`
	Username     string       `json:"username"`
	DisplayName  string       `json:"displayName"`
	Enabled      bool         `json:"enabled"`
	QuotaBytes   int64        `json:"quotaBytes"`
	CreatedAt    string       `json:"createdAt"`
	MessageCount int          `json:"messageCount"`
	UnreadCount  int          `json:"unreadCount"`
	UsedBytes    int64        `json:"usedBytes"`
	Folders      []FolderInfo `json:"folders,omitempty"`
}

// FolderInfo describes a mailbox folder metadata snapshot.
type FolderInfo struct {
	Name        string `json:"name"`
	ReadOnly    bool   `json:"readOnly"`
	UIDValidity uint32 `json:"uidValidity"`
	UIDNext     uint32 `json:"uidNext"`
	Exists      int    `json:"exists"`
	Unseen      int    `json:"unseen"`
	Recent      int    `json:"recent"`
	TotalSize   int64  `json:"totalSize"`
	Delimiter   string `json:"delimiter"`
	SpecialUse  string `json:"specialUse,omitempty"`
}

// MessageSummary is a lightweight, JSON-safe message view (no raw []byte).
type MessageSummary struct {
	UID             uint32           `json:"uid"`
	Seq             uint32           `json:"seq"`
	Folder          string           `json:"folder"`
	Owner           string           `json:"owner"`
	EnvelopeFrom    string           `json:"envelopeFrom"`
	EnvelopeTo      []string         `json:"envelopeTo,omitempty"`
	From            string           `json:"from"`
	To              []string         `json:"to,omitempty"`
	Cc              []string         `json:"cc,omitempty"`
	Subject         string           `json:"subject"`
	Date            string           `json:"date"`
	MessageID       string           `json:"messageId"`
	InternalDate    string           `json:"internalDate"`
	Size            int              `json:"size"`
	Flags           []string         `json:"flags"`
	Recent          bool             `json:"recent"`
	HasAttachments  bool             `json:"hasAttachments"`
	AttachmentCount int              `json:"attachmentCount"`
	Attachments     []AttachmentMeta `json:"attachments,omitempty"`
	Snippet         string           `json:"snippet,omitempty"`
}

// MessageView is a full, JSON-safe message view including RFC 5322 raw text and MIME parts.
type MessageView struct {
	MessageSummary
	Raw         string              `json:"raw"`
	TextBody    string              `json:"textBody"`
	HTMLBody    string              `json:"htmlBody,omitempty"`
	Headers     map[string][]string `json:"headers,omitempty"`
	Parts       []*MIMEPart         `json:"parts,omitempty"`
	RootPart    *MIMEPart           `json:"rootPart,omitempty"`
	LineCount   int                 `json:"lineCount"`
	ContentType string              `json:"contentType"`
}

// Event describes a mailbox mutation pushed to Subscribe channels (for IMAP IDLE / UI sync).
type Event struct {
	Type      string   `json:"type"`
	User      string   `json:"user"`
	Folder    string   `json:"folder"`
	UID       uint32   `json:"uid,omitempty"`
	Seq       uint32   `json:"seq,omitempty"`
	Exists    int      `json:"exists"`
	Recent    int      `json:"recent"`
	Flags     []string `json:"flags,omitempty"`
	Timestamp string   `json:"timestamp"`
}

// StoreStats reports aggregate counts across the mailbox store.
type StoreStats struct {
	AccountCount  int   `json:"accountCount"`
	TotalMessages int   `json:"totalMessages"`
	TotalUnread   int   `json:"totalUnread"`
	TotalBytes    int64 `json:"totalBytes"`
}

type storedMessage struct {
	uid          uint32
	envelopeFrom string
	envelopeTo   []string
	raw          string
	size         int
	internalDate time.Time
	flags        []string
	recent       bool
	parsed       *ParsedMessage
}

type mailboxFolder struct {
	name        string
	readOnly    bool
	uidValidity uint32
	uidNext     uint32
	specialUse  string
	messages    []*storedMessage
}

type userMailbox struct {
	account Account
	folders map[string]*mailboxFolder // keyed by canonical fold key (INBOX uppercase, others trimmed)
}

type subscriber struct {
	id     uint64
	user   string // "" = all users
	folder string // "" = all folders
	ch     chan Event
}

// Store is a thread-safe in-memory mail store shared across SMTP, POP3, and IMAP.
type Store struct {
	mu           sync.RWMutex
	users        map[string]*userMailbox // keyed by lowercase email
	nextUIDValid uint32
	nextSubID    uint64
	subs         map[uint64]*subscriber
}

var (
	defaultStoreOnce sync.Once
	defaultStoreInst *Store
)

// DefaultStore returns the process-wide shared mailbox store pre-seeded with
// demo accounts, standard folders, and sample messages.
func DefaultStore() *Store {
	defaultStoreOnce.Do(func() {
		defaultStoreInst = NewSeededStore()
	})
	return defaultStoreInst
}

// NewStore creates an empty mailbox store (useful for isolated unit tests).
func NewStore() *Store {
	return &Store{
		users:        make(map[string]*userMailbox),
		nextUIDValid: 1,
		subs:         make(map[uint64]*subscriber),
	}
}

// NewSeededStore creates a mailbox store populated with demo accounts
// (alice, bob, admin @example.com), default folders, and 3 sample messages
// including one with a small CSV attachment.
func NewSeededStore() *Store {
	s := NewStore()
	s.SeedDefaults()
	return s
}

// SeedDefaults populates the default demo accounts and sample messages if missing.
func (s *Store) SeedDefaults() {
	defaults := []struct {
		email   string
		pass    string
		display string
	}{
		{"alice@" + DefaultDemoDomain, "alice123", "Alice Chen"},
		{"bob@" + DefaultDemoDomain, "bob123", "Bob Lin"},
		{"admin@" + DefaultDemoDomain, "admin123", "Postmaster Admin"},
	}
	for _, d := range defaults {
		if !s.HasAccount(d.email) {
			_ = s.UpsertAccount(d.email, d.pass, d.display, true, 100*1024*1024)
		}
	}

	now := time.Now()
	aliceMsgs, _ := s.List("alice@"+DefaultDemoDomain, FolderINBOX)
	if len(aliceMsgs) == 0 {
		welcome, err := BuildMessage(MessageInput{
			From:     "Postmaster Admin <admin@example.com>",
			To:       []string{"alice@example.com"},
			Subject:  "欢迎使用 ProtoSim 邮件协议模拟器",
			Date:     now.Add(-2 * time.Hour),
			TextBody: "你好 Alice，\n\n这是一封预置示例邮件，SMTP 投递后可直接通过 POP3 / IMAP 读取。\n当前邮件模拟器采用纯明文 TCP 模式（不启用 TLS/STARTTLS）。\n\n-- ProtoSim Mail",
			HTMLBody: "<html><body><h3>欢迎使用 ProtoSim 邮件协议模拟器</h3><p>你好 <b>Alice</b>，这是一封包含纯文本与 HTML 的 <code>multipart/alternative</code> 示例邮件。</p></body></html>",
		})
		if err == nil {
			_, _ = s.Append("alice@"+DefaultDemoDomain, FolderINBOX, welcome, nil, now.Add(-2*time.Hour))
		}

		csvBytes := []byte("timestamp,temp_c,humidity_pct\r\n2026-12-31T08:00:00Z,23.5,48.2\r\n2026-12-31T09:00:00Z,24.1,46.9\r\n")
		report, err := BuildMessage(MessageInput{
			From:     "Bob Lin <bob@example.com>",
			To:       []string{"alice@example.com"},
			Cc:       []string{"admin@example.com"},
			Subject:  "传感器采样报表 metrics.csv（含附件）",
			Date:     now.Add(-45 * time.Minute),
			TextBody: "Alice 你好，\n\n附件为今日上午的温度与湿度采样 CSV 报表，请查收。\n\nBob",
			Attachments: []AttachmentInput{
				{
					Filename:      "metrics.csv",
					ContentType:   "text/csv",
					ContentBase64: base64.StdEncoding.EncodeToString(csvBytes),
				},
			},
		})
		if err == nil {
			_, _ = s.Append("alice@"+DefaultDemoDomain, FolderINBOX, report, nil, now.Add(-45*time.Minute))
		}
	}

	bobMsgs, _ := s.List("bob@"+DefaultDemoDomain, FolderINBOX)
	if len(bobMsgs) == 0 {
		hello, err := BuildMessage(MessageInput{
			From:     "Alice Chen <alice@example.com>",
			To:       []string{"bob@example.com"},
			Subject:  "Hello Bob — SMTP/POP3/IMAP Interop Test",
			Date:     now.Add(-20 * time.Minute),
			TextBody: "Hi Bob,\n\nLet's verify dot-stuffing on the next line:\n.leading dot line preserved!\n\nBest,\nAlice",
		})
		if err == nil {
			_, _ = s.Append("bob@"+DefaultDemoDomain, FolderINBOX, hello, nil, now.Add(-20*time.Minute))
			_, _ = s.Append("alice@"+DefaultDemoDomain, FolderSent, hello, []string{FlagSeen}, now.Add(-20*time.Minute))
		}
	}
}

func canonicalEmail(email string) string {
	return NormalizeAddress(email)
}

func canonicalFolderKey(name string) string {
	n := strings.TrimSpace(name)
	if strings.EqualFold(n, FolderINBOX) {
		return FolderINBOX
	}
	return n
}

func (s *Store) findFolderLocked(mb *userMailbox, name string) (*mailboxFolder, string, bool) {
	if mb == nil {
		return nil, "", false
	}
	key := canonicalFolderKey(name)
	if f, ok := mb.folders[key]; ok {
		return f, key, true
	}
	for k, f := range mb.folders {
		if strings.EqualFold(k, key) {
			return f, k, true
		}
	}
	return nil, key, false
}

func (s *Store) ensureFolderLocked(mb *userMailbox, name, specialUse string) *mailboxFolder {
	if f, _, ok := s.findFolderLocked(mb, name); ok {
		return f
	}
	key := canonicalFolderKey(name)
	uv := s.nextUIDValid
	s.nextUIDValid++
	f := &mailboxFolder{
		name:        key,
		uidValidity: uv,
		uidNext:     1,
		specialUse:  specialUse,
	}
	mb.folders[key] = f
	return f
}

func (s *Store) ensureDefaultFoldersLocked(mb *userMailbox) {
	s.ensureFolderLocked(mb, FolderINBOX, "")
	s.ensureFolderLocked(mb, FolderSent, `\Sent`)
	s.ensureFolderLocked(mb, FolderDrafts, `\Drafts`)
	s.ensureFolderLocked(mb, FolderTrash, `\Trash`)
}

func (s *Store) resolveUserLocked(identity string) (string, *userMailbox, bool) {
	id := canonicalEmail(identity)
	if id == "" {
		return "", nil, false
	}
	if mb, ok := s.users[id]; ok {
		return id, mb, true
	}
	// Support matching bare username local-part (e.g. "alice" -> "alice@example.com").
	if !strings.Contains(id, "@") {
		var keys []string
		for k, mb := range s.users {
			if strings.EqualFold(mb.account.Username, id) {
				keys = append(keys, k)
			}
		}
		if len(keys) > 0 {
			sort.Strings(keys)
			return keys[0], s.users[keys[0]], true
		}
	}
	return "", nil, false
}

func folderInfoLocked(f *mailboxFolder) FolderInfo {
	var unseen, recent int
	var totalSize int64
	for _, m := range f.messages {
		totalSize += int64(m.size)
		if !hasFlag(m.flags, FlagSeen) {
			unseen++
		}
		if m.recent {
			recent++
		}
	}
	return FolderInfo{
		Name:        f.name,
		ReadOnly:    f.readOnly,
		UIDValidity: f.uidValidity,
		UIDNext:     f.uidNext,
		Exists:      len(f.messages),
		Unseen:      unseen,
		Recent:      recent,
		TotalSize:   totalSize,
		Delimiter:   "/",
		SpecialUse:  f.specialUse,
	}
}

func hasFlag(flags []string, target string) bool {
	for _, fl := range flags {
		if strings.EqualFold(fl, target) {
			return true
		}
	}
	return false
}

func normalizeFlags(flags []string) []string {
	if len(flags) == 0 {
		return []string{}
	}
	seen := make(map[string]bool, len(flags))
	out := make([]string, 0, len(flags))
	for _, fl := range flags {
		t := strings.TrimSpace(fl)
		if t == "" {
			continue
		}
		low := strings.ToLower(t)
		switch low {
		case `\seen`:
			t = FlagSeen
		case `\answered`:
			t = FlagAnswered
		case `\flagged`:
			t = FlagFlagged
		case `\deleted`:
			t = FlagDeleted
		case `\draft`:
			t = FlagDraft
		case `\recent`:
			continue // \Recent is session-managed, not client-writable per RFC 3501
		}
		if !seen[strings.ToLower(t)] {
			seen[strings.ToLower(t)] = true
			out = append(out, t)
		}
	}
	return out
}

func (s *Store) notifyLocked(ev Event) {
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().Format("15:04:05.000")
	}
	for _, sub := range s.subs {
		if sub.user != "" && !strings.EqualFold(sub.user, ev.User) {
			continue
		}
		if sub.folder != "" && !strings.EqualFold(sub.folder, ev.Folder) {
			continue
		}
		select {
		case sub.ch <- ev:
		default:
			// Drop if slow consumer buffer is full so Store never deadlocks.
		}
	}
}

// Subscribe registers a non-blocking event channel for mailbox mutations.
// Empty user matches all users; empty folder matches all folders for that user.
func (s *Store) Subscribe(user, folder string) (<-chan Event, func()) {
	s.mu.Lock()
	s.nextSubID++
	id := s.nextSubID
	sub := &subscriber{
		id:     id,
		user:   canonicalEmail(user),
		folder: canonicalFolderKey(folder),
		ch:     make(chan Event, 64),
	}
	if strings.TrimSpace(folder) == "" {
		sub.folder = ""
	}
	s.subs[id] = sub
	s.mu.Unlock()

	var once sync.Once
	cancel := func() {
		once.Do(func() {
			s.mu.Lock()
			if existing, ok := s.subs[id]; ok {
				delete(s.subs, id)
				close(existing.ch)
			}
			s.mu.Unlock()
		})
	}
	return sub.ch, cancel
}

// CreateAccount creates a new mailbox account with default folders.
func (s *Store) CreateAccount(email, password, displayName string) error {
	addr := canonicalEmail(email)
	if addr == "" || !strings.Contains(addr, "@") {
		return errors.New(core.Tr("邮箱地址格式非法，需包含 @", "Invalid email address, must contain @"))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.users[addr]; exists {
		return fmt.Errorf(core.Tr("邮箱账号已存在: %s", "Mailbox account already exists: %s"), addr)
	}
	mb := &userMailbox{
		account: Account{
			Email:       addr,
			Username:    LocalPartOf(addr),
			Password:    password,
			DisplayName: strings.TrimSpace(displayName),
			Enabled:     true,
			QuotaBytes:  100 * 1024 * 1024,
			CreatedAt:   time.Now(),
		},
		folders: make(map[string]*mailboxFolder),
	}
	s.ensureDefaultFoldersLocked(mb)
	s.users[addr] = mb
	return nil
}

// UpsertAccount creates or updates an account while preserving existing folders and messages.
func (s *Store) UpsertAccount(email, password, displayName string, enabled bool, quotaBytes int64) error {
	addr := canonicalEmail(email)
	if addr == "" || !strings.Contains(addr, "@") {
		return errors.New(core.Tr("邮箱地址格式非法，需包含 @", "Invalid email address, must contain @"))
	}
	if quotaBytes <= 0 {
		quotaBytes = 100 * 1024 * 1024
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if mb, exists := s.users[addr]; exists {
		if password != "" {
			mb.account.Password = password
		}
		if strings.TrimSpace(displayName) != "" {
			mb.account.DisplayName = strings.TrimSpace(displayName)
		}
		mb.account.Enabled = enabled
		mb.account.QuotaBytes = quotaBytes
		s.ensureDefaultFoldersLocked(mb)
		return nil
	}
	mb := &userMailbox{
		account: Account{
			Email:       addr,
			Username:    LocalPartOf(addr),
			Password:    password,
			DisplayName: strings.TrimSpace(displayName),
			Enabled:     enabled,
			QuotaBytes:  quotaBytes,
			CreatedAt:   time.Now(),
		},
		folders: make(map[string]*mailboxFolder),
	}
	s.ensureDefaultFoldersLocked(mb)
	s.users[addr] = mb
	return nil
}

// UpdateAccount selectively updates mutable fields on an existing account.
func (s *Store) UpdateAccount(email string, password *string, displayName *string, enabled *bool, quotaBytes *int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, mb, ok := s.resolveUserLocked(email)
	if !ok {
		return fmt.Errorf(core.Tr("邮箱账号不存在: %s", "Mailbox account not found: %s"), email)
	}
	if password != nil {
		mb.account.Password = *password
	}
	if displayName != nil {
		mb.account.DisplayName = strings.TrimSpace(*displayName)
	}
	if enabled != nil {
		mb.account.Enabled = *enabled
	}
	if quotaBytes != nil && *quotaBytes > 0 {
		mb.account.QuotaBytes = *quotaBytes
	}
	return nil
}

// DeleteAccount removes an account and all of its folders/messages.
func (s *Store) DeleteAccount(email string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key, _, ok := s.resolveUserLocked(email)
	if !ok {
		return fmt.Errorf(core.Tr("邮箱账号不存在: %s", "Mailbox account not found: %s"), email)
	}
	delete(s.users, key)
	return nil
}

// HasAccount reports whether an account exists (accepts full email or local-part).
func (s *Store) HasAccount(email string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, _, ok := s.resolveUserLocked(email)
	return ok
}

// Authenticate verifies username/email + password against enabled accounts.
func (s *Store) Authenticate(identity, password string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	key, mb, ok := s.resolveUserLocked(identity)
	if !ok || !mb.account.Enabled {
		return "", false
	}
	if mb.account.Password != password {
		return "", false
	}
	return key, true
}

func (s *Store) buildAccountViewLocked(mb *userMailbox) AccountView {
	var msgCount, unreadCount int
	var usedBytes int64
	folders := make([]FolderInfo, 0, len(mb.folders))
	for _, f := range mb.folders {
		fi := folderInfoLocked(f)
		folders = append(folders, fi)
		msgCount += fi.Exists
		unreadCount += fi.Unseen
		usedBytes += fi.TotalSize
	}
	sortFolders(folders)
	return AccountView{
		Email:        mb.account.Email,
		Username:     mb.account.Username,
		DisplayName:  mb.account.DisplayName,
		Enabled:      mb.account.Enabled,
		QuotaBytes:   mb.account.QuotaBytes,
		CreatedAt:    mb.account.CreatedAt.Format("2006-01-02 15:04:05"),
		MessageCount: msgCount,
		UnreadCount:  unreadCount,
		UsedBytes:    usedBytes,
		Folders:      folders,
	}
}

func sortFolders(folders []FolderInfo) {
	rank := func(name string) int {
		switch strings.ToUpper(name) {
		case "INBOX":
			return 0
		case "SENT":
			return 1
		case "DRAFTS":
			return 2
		case "TRASH":
			return 3
		default:
			return 4
		}
	}
	sort.Slice(folders, func(i, j int) bool {
		ri, rj := rank(folders[i].Name), rank(folders[j].Name)
		if ri != rj {
			return ri < rj
		}
		return strings.ToLower(folders[i].Name) < strings.ToLower(folders[j].Name)
	})
}

// GetAccount returns a password-free AccountView snapshot.
func (s *Store) GetAccount(email string) (AccountView, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, mb, ok := s.resolveUserLocked(email)
	if !ok {
		return AccountView{}, false
	}
	return s.buildAccountViewLocked(mb), true
}

// ListAccounts returns sorted password-free AccountView snapshots.
func (s *Store) ListAccounts() []AccountView {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]AccountView, 0, len(s.users))
	for _, mb := range s.users {
		out = append(out, s.buildAccountViewLocked(mb))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Email < out[j].Email })
	return out
}

// ExportAccountsConfig returns account metadata (with passwords) strictly for
// server JSON config persistence. Never return this directly in status snapshots.
func (s *Store) ExportAccountsConfig() []Account {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Account, 0, len(s.users))
	for _, mb := range s.users {
		out = append(out, mb.account)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Email < out[j].Email })
	return out
}

// Stats returns aggregate store statistics.
func (s *Store) Stats() StoreStats {
	s.mu.RLock()
	defer s.mu.RUnlock()
	st := StoreStats{AccountCount: len(s.users)}
	for _, mb := range s.users {
		for _, f := range mb.folders {
			for _, m := range f.messages {
				st.TotalMessages++
				st.TotalBytes += int64(m.size)
				if !hasFlag(m.flags, FlagSeen) {
					st.TotalUnread++
				}
			}
		}
	}
	return st
}

// CreateFolder creates a new folder under user's mailbox.
func (s *Store) CreateFolder(user, name string) (FolderInfo, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return FolderInfo{}, errors.New(core.Tr("文件夹名称不能为空", "Folder name cannot be empty"))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key, mb, ok := s.resolveUserLocked(user)
	if !ok {
		return FolderInfo{}, fmt.Errorf(core.Tr("邮箱账号不存在: %s", "Mailbox account not found: %s"), user)
	}
	if _, _, exists := s.findFolderLocked(mb, trimmed); exists {
		return FolderInfo{}, fmt.Errorf(core.Tr("文件夹已存在: %s", "Folder already exists: %s"), trimmed)
	}
	f := s.ensureFolderLocked(mb, trimmed, "")
	fi := folderInfoLocked(f)
	s.notifyLocked(Event{Type: EventFolderCreate, User: key, Folder: f.name, Exists: 0, Recent: 0})
	return fi, nil
}

// DeleteFolder deletes a non-INBOX folder under user's mailbox.
func (s *Store) DeleteFolder(user, name string) error {
	if strings.EqualFold(strings.TrimSpace(name), FolderINBOX) {
		return errors.New(core.Tr("禁止删除 INBOX 收件箱", "Deleting INBOX is forbidden"))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	userKey, mb, ok := s.resolveUserLocked(user)
	if !ok {
		return fmt.Errorf(core.Tr("邮箱账号不存在: %s", "Mailbox account not found: %s"), user)
	}
	f, fkey, exists := s.findFolderLocked(mb, name)
	if !exists {
		return fmt.Errorf(core.Tr("文件夹不存在: %s", "Folder not found: %s"), name)
	}
	delete(mb.folders, fkey)
	s.notifyLocked(Event{Type: EventFolderDelete, User: userKey, Folder: f.name})
	return nil
}

// RenameFolder renames a non-INBOX folder under user's mailbox.
func (s *Store) RenameFolder(user, oldName, newName string) error {
	if strings.EqualFold(strings.TrimSpace(oldName), FolderINBOX) {
		return errors.New(core.Tr("禁止重命名 INBOX 收件箱", "Renaming INBOX is forbidden"))
	}
	target := canonicalFolderKey(newName)
	if target == "" {
		return errors.New(core.Tr("新文件夹名称不能为空", "New folder name cannot be empty"))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	userKey, mb, ok := s.resolveUserLocked(user)
	if !ok {
		return fmt.Errorf(core.Tr("邮箱账号不存在: %s", "Mailbox account not found: %s"), user)
	}
	f, oldKey, exists := s.findFolderLocked(mb, oldName)
	if !exists {
		return fmt.Errorf(core.Tr("原文件夹不存在: %s", "Source folder not found: %s"), oldName)
	}
	if _, _, dup := s.findFolderLocked(mb, target); dup {
		return fmt.Errorf(core.Tr("目标文件夹已存在: %s", "Target folder already exists: %s"), target)
	}
	delete(mb.folders, oldKey)
	f.name = target
	mb.folders[target] = f
	s.notifyLocked(Event{Type: EventFolderRename, User: userKey, Folder: target, Exists: len(f.messages)})
	return nil
}

// SetFolderReadOnly toggles the read-only flag on a mailbox folder.
func (s *Store) SetFolderReadOnly(user, name string, readOnly bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, mb, ok := s.resolveUserLocked(user)
	if !ok {
		return fmt.Errorf(core.Tr("邮箱账号不存在: %s", "Mailbox account not found: %s"), user)
	}
	f, _, exists := s.findFolderLocked(mb, name)
	if !exists {
		return fmt.Errorf(core.Tr("文件夹不存在: %s", "Folder not found: %s"), name)
	}
	f.readOnly = readOnly
	return nil
}

// GetFolder returns metadata for a single mailbox folder.
func (s *Store) GetFolder(user, name string) (FolderInfo, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, mb, ok := s.resolveUserLocked(user)
	if !ok {
		return FolderInfo{}, false
	}
	f, _, exists := s.findFolderLocked(mb, name)
	if !exists {
		return FolderInfo{}, false
	}
	return folderInfoLocked(f), true
}

// ListFolders returns sorted folder metadata for user.
func (s *Store) ListFolders(user string) ([]FolderInfo, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, mb, ok := s.resolveUserLocked(user)
	if !ok {
		return nil, fmt.Errorf(core.Tr("邮箱账号不存在: %s", "Mailbox account not found: %s"), user)
	}
	out := make([]FolderInfo, 0, len(mb.folders))
	for _, f := range mb.folders {
		out = append(out, folderInfoLocked(f))
	}
	sortFolders(out)
	return out, nil
}

func makeSnippet(p *ParsedMessage) string {
	if p == nil {
		return ""
	}
	src := strings.TrimSpace(p.TextBody)
	if src == "" {
		return ""
	}
	src = strings.Join(strings.Fields(src), " ")
	r := []rune(src)
	if len(r) > 120 {
		return string(r[:120]) + "..."
	}
	return src
}

func stripAttachmentPayloads(atts []AttachmentMeta) []AttachmentMeta {
	if len(atts) == 0 {
		return nil
	}
	out := make([]AttachmentMeta, len(atts))
	for i, a := range atts {
		a.ContentBase64 = ""
		out[i] = a
	}
	return out
}

func toMessageSummary(owner, folder string, seq uint32, m *storedMessage) MessageSummary {
	p := m.parsed
	sum := MessageSummary{
		UID:          m.uid,
		Seq:          seq,
		Folder:       folder,
		Owner:        owner,
		EnvelopeFrom: m.envelopeFrom,
		EnvelopeTo:   append([]string(nil), m.envelopeTo...),
		InternalDate: m.internalDate.Format("2006-01-02 15:04:05"),
		Size:         m.size,
		Flags:        append([]string(nil), m.flags...),
		Recent:       m.recent,
	}
	if sum.Flags == nil {
		sum.Flags = []string{}
	}
	if p != nil {
		sum.From = p.From
		sum.To = append([]string(nil), p.To...)
		sum.Cc = append([]string(nil), p.Cc...)
		sum.Subject = p.Subject
		sum.Date = p.Date
		sum.MessageID = p.MessageID
		sum.AttachmentCount = len(p.Attachments)
		sum.HasAttachments = len(p.Attachments) > 0
		sum.Attachments = stripAttachmentPayloads(p.Attachments)
		sum.Snippet = makeSnippet(p)
	}
	return sum
}

func toMessageView(owner, folder string, seq uint32, m *storedMessage) MessageView {
	mv := MessageView{
		MessageSummary: toMessageSummary(owner, folder, seq, m),
		Raw:            m.raw,
	}
	if m.parsed != nil {
		mv.TextBody = m.parsed.TextBody
		mv.HTMLBody = m.parsed.HTMLBody
		mv.Headers = m.parsed.Headers
		mv.Parts = m.parsed.Parts
		mv.RootPart = m.parsed.RootPart
		mv.LineCount = m.parsed.LineCount
		mv.ContentType = m.parsed.ContentType
		mv.Attachments = append([]AttachmentMeta(nil), m.parsed.Attachments...)
	}
	return mv
}

func (s *Store) appendLocked(userKey string, mb *userMailbox, f *mailboxFolder, envelopeFrom string, envelopeTo []string, raw string, flags []string, internalDate time.Time, markRecent bool) MessageSummary {
	normRaw := EnsureCRLF(raw)
	if internalDate.IsZero() {
		internalDate = time.Now()
	}
	parsed, _ := ParseMessage(normRaw)
	uid := f.uidNext
	f.uidNext++
	sm := &storedMessage{
		uid:          uid,
		envelopeFrom: envelopeFrom,
		envelopeTo:   append([]string(nil), envelopeTo...),
		raw:          normRaw,
		size:         len(normRaw),
		internalDate: internalDate,
		flags:        normalizeFlags(flags),
		recent:       markRecent,
		parsed:       parsed,
	}
	f.messages = append(f.messages, sm)
	seq := uint32(len(f.messages))
	fi := folderInfoLocked(f)
	s.notifyLocked(Event{
		Type:   EventAppend,
		User:   userKey,
		Folder: f.name,
		UID:    uid,
		Seq:    seq,
		Exists: fi.Exists,
		Recent: fi.Recent,
		Flags:  append([]string(nil), sm.flags...),
	})
	return toMessageSummary(userKey, f.name, seq, sm)
}

// Append inserts a raw RFC 5322 message into user's target folder.
func (s *Store) Append(user, folder, raw string, flags []string, internalDate time.Time) (MessageSummary, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	userKey, mb, ok := s.resolveUserLocked(user)
	if !ok {
		return MessageSummary{}, fmt.Errorf(core.Tr("邮箱账号不存在: %s", "Mailbox account not found: %s"), user)
	}
	f, _, exists := s.findFolderLocked(mb, folder)
	if !exists {
		return MessageSummary{}, fmt.Errorf(core.Tr("文件夹不存在: %s", "Folder not found: %s"), folder)
	}
	if f.readOnly {
		return MessageSummary{}, fmt.Errorf(core.Tr("文件夹为只读: %s", "Folder is read-only: %s"), f.name)
	}
	return s.appendLocked(userKey, mb, f, "", []string{userKey}, raw, flags, internalDate, true), nil
}

// DeliverOne delivers a single RFC 5322 message into recipient's INBOX.
func (s *Store) DeliverOne(recipient, envelopeFrom, raw string, autoCreateAccount bool) (MessageSummary, error) {
	addr := canonicalEmail(recipient)
	if addr == "" || !strings.Contains(addr, "@") {
		return MessageSummary{}, fmt.Errorf(core.Tr("非法收件人地址: %s", "Invalid recipient address: %s"), recipient)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	userKey, mb, ok := s.resolveUserLocked(addr)
	if !ok {
		if !autoCreateAccount {
			return MessageSummary{}, fmt.Errorf(core.Tr("收件人邮箱不存在: %s", "Recipient mailbox not found: %s"), addr)
		}
		mb = &userMailbox{
			account: Account{
				Email:       addr,
				Username:    LocalPartOf(addr),
				Password:    "123456",
				DisplayName: LocalPartOf(addr),
				Enabled:     true,
				QuotaBytes:  100 * 1024 * 1024,
				CreatedAt:   time.Now(),
			},
			folders: make(map[string]*mailboxFolder),
		}
		s.ensureDefaultFoldersLocked(mb)
		s.users[addr] = mb
		userKey = addr
	}
	inbox := s.ensureFolderLocked(mb, FolderINBOX, "")
	return s.appendLocked(userKey, mb, inbox, envelopeFrom, []string{userKey}, raw, nil, time.Now(), true), nil
}

// Deliver delivers a message to each recipient's INBOX. It returns delivered and
// rejected recipient slices; err is non-nil only if zero recipients succeeded.
func (s *Store) Deliver(envelopeFrom string, envelopeTo []string, raw string, autoCreateAccount bool) (delivered []string, rejected []string, err error) {
	seen := make(map[string]bool, len(envelopeTo))
	for _, rcpt := range envelopeTo {
		addr := canonicalEmail(rcpt)
		if addr == "" || seen[addr] {
			continue
		}
		seen[addr] = true
		if _, derr := s.DeliverOne(addr, envelopeFrom, raw, autoCreateAccount); derr != nil {
			rejected = append(rejected, addr)
			continue
		}
		delivered = append(delivered, addr)
	}
	if len(delivered) == 0 {
		return nil, rejected, errors.New(core.Tr("未能投递给任何收件人", "Failed to deliver to any recipient"))
	}
	return delivered, rejected, nil
}

// List returns lightweight MessageSummary records for all messages in user/folder.
func (s *Store) List(user, folder string) ([]MessageSummary, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	userKey, mb, ok := s.resolveUserLocked(user)
	if !ok {
		return nil, fmt.Errorf(core.Tr("邮箱账号不存在: %s", "Mailbox account not found: %s"), user)
	}
	f, _, exists := s.findFolderLocked(mb, folder)
	if !exists {
		return nil, fmt.Errorf(core.Tr("文件夹不存在: %s", "Folder not found: %s"), folder)
	}
	out := make([]MessageSummary, len(f.messages))
	for i, m := range f.messages {
		out[i] = toMessageSummary(userKey, f.name, uint32(i+1), m)
	}
	return out, nil
}

// Get returns a full MessageView by 1-based sequence number.
func (s *Store) Get(user, folder string, seq uint32) (MessageView, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	userKey, mb, ok := s.resolveUserLocked(user)
	if !ok {
		return MessageView{}, fmt.Errorf(core.Tr("邮箱账号不存在: %s", "Mailbox account not found: %s"), user)
	}
	f, _, exists := s.findFolderLocked(mb, folder)
	if !exists {
		return MessageView{}, fmt.Errorf(core.Tr("文件夹不存在: %s", "Folder not found: %s"), folder)
	}
	if seq == 0 || int(seq) > len(f.messages) {
		return MessageView{}, fmt.Errorf(core.Tr("邮件序号越界: %d", "Message sequence out of range: %d"), seq)
	}
	return toMessageView(userKey, f.name, seq, f.messages[seq-1]), nil
}

// GetByUID returns a full MessageView by stable folder UID.
func (s *Store) GetByUID(user, folder string, uid uint32) (MessageView, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	userKey, mb, ok := s.resolveUserLocked(user)
	if !ok {
		return MessageView{}, fmt.Errorf(core.Tr("邮箱账号不存在: %s", "Mailbox account not found: %s"), user)
	}
	f, _, exists := s.findFolderLocked(mb, folder)
	if !exists {
		return MessageView{}, fmt.Errorf(core.Tr("文件夹不存在: %s", "Folder not found: %s"), folder)
	}
	for i, m := range f.messages {
		if m.uid == uid {
			return toMessageView(userKey, f.name, uint32(i+1), m), nil
		}
	}
	return MessageView{}, fmt.Errorf(core.Tr("未找到 UID=%d 的邮件", "Message UID=%d not found"), uid)
}

// GetRaw returns the raw RFC 5322 string by 1-based sequence number.
func (s *Store) GetRaw(user, folder string, seq uint32) (string, error) {
	mv, err := s.Get(user, folder, seq)
	if err != nil {
		return "", err
	}
	return mv.Raw, nil
}

// GetRawByUID returns the raw RFC 5322 string by UID.
func (s *Store) GetRawByUID(user, folder string, uid uint32) (string, error) {
	mv, err := s.GetByUID(user, folder, uid)
	if err != nil {
		return "", err
	}
	return mv.Raw, nil
}

// Delete removes a message immediately by 1-based sequence number.
func (s *Store) Delete(user, folder string, seq uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	userKey, mb, ok := s.resolveUserLocked(user)
	if !ok {
		return fmt.Errorf(core.Tr("邮箱账号不存在: %s", "Mailbox account not found: %s"), user)
	}
	f, _, exists := s.findFolderLocked(mb, folder)
	if !exists {
		return fmt.Errorf(core.Tr("文件夹不存在: %s", "Folder not found: %s"), folder)
	}
	if f.readOnly {
		return fmt.Errorf(core.Tr("文件夹为只读: %s", "Folder is read-only: %s"), f.name)
	}
	if seq == 0 || int(seq) > len(f.messages) {
		return fmt.Errorf(core.Tr("邮件序号越界: %d", "Message sequence out of range: %d"), seq)
	}
	idx := int(seq - 1)
	removed := f.messages[idx]
	f.messages = append(f.messages[:idx], f.messages[idx+1:]...)
	fi := folderInfoLocked(f)
	s.notifyLocked(Event{Type: EventExpunge, User: userKey, Folder: f.name, UID: removed.uid, Seq: seq, Exists: fi.Exists, Recent: fi.Recent})
	return nil
}

// DeleteByUID removes a message immediately by UID.
func (s *Store) DeleteByUID(user, folder string, uid uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	userKey, mb, ok := s.resolveUserLocked(user)
	if !ok {
		return fmt.Errorf(core.Tr("邮箱账号不存在: %s", "Mailbox account not found: %s"), user)
	}
	f, _, exists := s.findFolderLocked(mb, folder)
	if !exists {
		return fmt.Errorf(core.Tr("文件夹不存在: %s", "Folder not found: %s"), folder)
	}
	if f.readOnly {
		return fmt.Errorf(core.Tr("文件夹为只读: %s", "Folder is read-only: %s"), f.name)
	}
	for i, m := range f.messages {
		if m.uid == uid {
			f.messages = append(f.messages[:i], f.messages[i+1:]...)
			fi := folderInfoLocked(f)
			s.notifyLocked(Event{Type: EventExpunge, User: userKey, Folder: f.name, UID: uid, Seq: uint32(i + 1), Exists: fi.Exists, Recent: fi.Recent})
			return nil
		}
	}
	return fmt.Errorf(core.Tr("未找到 UID=%d 的邮件", "Message UID=%d not found"), uid)
}

// ClearFolder removes all messages from user/folder.
func (s *Store) ClearFolder(user, folder string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	userKey, mb, ok := s.resolveUserLocked(user)
	if !ok {
		return fmt.Errorf(core.Tr("邮箱账号不存在: %s", "Mailbox account not found: %s"), user)
	}
	f, _, exists := s.findFolderLocked(mb, folder)
	if !exists {
		return fmt.Errorf(core.Tr("文件夹不存在: %s", "Folder not found: %s"), folder)
	}
	f.messages = nil
	s.notifyLocked(Event{Type: EventExpunge, User: userKey, Folder: f.name, Exists: 0, Recent: 0})
	return nil
}

// Copy duplicates messages identified by uids from srcFolder to dstFolder.
// Returns the newly assigned UIDs in dstFolder.
func (s *Store) Copy(user, srcFolder, dstFolder string, uids []uint32) ([]uint32, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	userKey, mb, ok := s.resolveUserLocked(user)
	if !ok {
		return nil, fmt.Errorf(core.Tr("邮箱账号不存在: %s", "Mailbox account not found: %s"), user)
	}
	src, _, okSrc := s.findFolderLocked(mb, srcFolder)
	if !okSrc {
		return nil, fmt.Errorf(core.Tr("源文件夹不存在: %s", "Source folder not found: %s"), srcFolder)
	}
	dst, _, okDst := s.findFolderLocked(mb, dstFolder)
	if !okDst {
		return nil, fmt.Errorf(core.Tr("目标文件夹不存在: %s", "Destination folder not found: %s"), dstFolder)
	}
	if dst.readOnly {
		return nil, fmt.Errorf(core.Tr("目标文件夹为只读: %s", "Destination folder is read-only: %s"), dst.name)
	}
	want := make(map[uint32]bool, len(uids))
	for _, u := range uids {
		want[u] = true
	}
	var newUIDs []uint32
	for _, m := range src.messages {
		if !want[m.uid] {
			continue
		}
		sum := s.appendLocked(userKey, mb, dst, m.envelopeFrom, m.envelopeTo, m.raw, m.flags, m.internalDate, m.recent)
		newUIDs = append(newUIDs, sum.UID)
	}
	return newUIDs, nil
}

// Move copies messages to dstFolder and removes them from srcFolder.
// Returns the newly assigned UIDs in dstFolder.
func (s *Store) Move(user, srcFolder, dstFolder string, uids []uint32) ([]uint32, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	userKey, mb, ok := s.resolveUserLocked(user)
	if !ok {
		return nil, fmt.Errorf(core.Tr("邮箱账号不存在: %s", "Mailbox account not found: %s"), user)
	}
	src, _, okSrc := s.findFolderLocked(mb, srcFolder)
	if !okSrc {
		return nil, fmt.Errorf(core.Tr("源文件夹不存在: %s", "Source folder not found: %s"), srcFolder)
	}
	dst, _, okDst := s.findFolderLocked(mb, dstFolder)
	if !okDst {
		return nil, fmt.Errorf(core.Tr("目标文件夹不存在: %s", "Destination folder not found: %s"), dstFolder)
	}
	if src.readOnly || dst.readOnly {
		return nil, errors.New(core.Tr("源或目标文件夹为只读", "Source or destination folder is read-only"))
	}
	want := make(map[uint32]bool, len(uids))
	for _, u := range uids {
		want[u] = true
	}
	var newUIDs []uint32
	var remaining []*storedMessage
	for i := 0; i < len(src.messages); i++ {
		m := src.messages[i]
		if want[m.uid] {
			sum := s.appendLocked(userKey, mb, dst, m.envelopeFrom, m.envelopeTo, m.raw, m.flags, m.internalDate, m.recent)
			newUIDs = append(newUIDs, sum.UID)
			continue
		}
		remaining = append(remaining, m)
	}
	if len(newUIDs) > 0 {
		src.messages = remaining
		fi := folderInfoLocked(src)
		s.notifyLocked(Event{Type: EventExpunge, User: userKey, Folder: src.name, Exists: fi.Exists, Recent: fi.Recent})
	}
	return newUIDs, nil
}

func applyFlags(current []string, mode string, flags []string) []string {
	incoming := normalizeFlags(flags)
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "add", "+":
		merged := append([]string(nil), current...)
		for _, fl := range incoming {
			if !hasFlag(merged, fl) {
				merged = append(merged, fl)
			}
		}
		return merged
	case "remove", "-":
		var out []string
		for _, fl := range current {
			if !hasFlag(incoming, fl) {
				out = append(out, fl)
			}
		}
		if out == nil {
			out = []string{}
		}
		return out
	default: // "replace"
		return incoming
	}
}

// SetFlags updates flags for a message identified by UID.
// mode may be "replace" (default), "add" ("+"), or "remove" ("-").
func (s *Store) SetFlags(user, folder string, uid uint32, mode string, flags []string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	userKey, mb, ok := s.resolveUserLocked(user)
	if !ok {
		return nil, fmt.Errorf(core.Tr("邮箱账号不存在: %s", "Mailbox account not found: %s"), user)
	}
	f, _, exists := s.findFolderLocked(mb, folder)
	if !exists {
		return nil, fmt.Errorf(core.Tr("文件夹不存在: %s", "Folder not found: %s"), folder)
	}
	if f.readOnly {
		return nil, fmt.Errorf(core.Tr("文件夹为只读: %s", "Folder is read-only: %s"), f.name)
	}
	for i, m := range f.messages {
		if m.uid == uid {
			m.flags = applyFlags(m.flags, mode, flags)
			fi := folderInfoLocked(f)
			cp := append([]string(nil), m.flags...)
			s.notifyLocked(Event{Type: EventFlags, User: userKey, Folder: f.name, UID: uid, Seq: uint32(i + 1), Exists: fi.Exists, Recent: fi.Recent, Flags: cp})
			return cp, nil
		}
	}
	return nil, fmt.Errorf(core.Tr("未找到 UID=%d 的邮件", "Message UID=%d not found"), uid)
}

// SetFlagsBySeq updates flags for a message identified by 1-based sequence number.
func (s *Store) SetFlagsBySeq(user, folder string, seq uint32, mode string, flags []string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	userKey, mb, ok := s.resolveUserLocked(user)
	if !ok {
		return nil, fmt.Errorf(core.Tr("邮箱账号不存在: %s", "Mailbox account not found: %s"), user)
	}
	f, _, exists := s.findFolderLocked(mb, folder)
	if !exists {
		return nil, fmt.Errorf(core.Tr("文件夹不存在: %s", "Folder not found: %s"), folder)
	}
	if f.readOnly {
		return nil, fmt.Errorf(core.Tr("文件夹为只读: %s", "Folder is read-only: %s"), f.name)
	}
	if seq == 0 || int(seq) > len(f.messages) {
		return nil, fmt.Errorf(core.Tr("邮件序号越界: %d", "Message sequence out of range: %d"), seq)
	}
	m := f.messages[seq-1]
	m.flags = applyFlags(m.flags, mode, flags)
	fi := folderInfoLocked(f)
	cp := append([]string(nil), m.flags...)
	s.notifyLocked(Event{Type: EventFlags, User: userKey, Folder: f.name, UID: m.uid, Seq: seq, Exists: fi.Exists, Recent: fi.Recent, Flags: cp})
	return cp, nil
}

// ClearRecent clears the \Recent indicator on all messages in user/folder.
func (s *Store) ClearRecent(user, folder string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, mb, ok := s.resolveUserLocked(user)
	if !ok {
		return
	}
	f, _, exists := s.findFolderLocked(mb, folder)
	if !exists {
		return
	}
	for _, m := range f.messages {
		m.recent = false
	}
}

// Expunge permanently removes all messages flagged \Deleted from user/folder.
// Returned seqs follow IMAP RFC 3501 §7.4.1 live sequence numbering as each
// message is removed sequentially.
func (s *Store) Expunge(user, folder string) (expungedSeqs []uint32, expungedUIDs []uint32, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	userKey, mb, ok := s.resolveUserLocked(user)
	if !ok {
		return nil, nil, fmt.Errorf(core.Tr("邮箱账号不存在: %s", "Mailbox account not found: %s"), user)
	}
	f, _, exists := s.findFolderLocked(mb, folder)
	if !exists {
		return nil, nil, fmt.Errorf(core.Tr("文件夹不存在: %s", "Folder not found: %s"), folder)
	}
	if f.readOnly {
		return nil, nil, fmt.Errorf(core.Tr("文件夹为只读: %s", "Folder is read-only: %s"), f.name)
	}
	kept := make([]*storedMessage, 0, len(f.messages))
	var liveSeq uint32 = 1
	for _, m := range f.messages {
		if hasFlag(m.flags, FlagDeleted) {
			expungedSeqs = append(expungedSeqs, liveSeq)
			expungedUIDs = append(expungedUIDs, m.uid)
			continue
		}
		kept = append(kept, m)
		liveSeq++
	}
	f.messages = kept
	if len(expungedUIDs) > 0 {
		fi := folderInfoLocked(f)
		for i := range expungedUIDs {
			s.notifyLocked(Event{
				Type:   EventExpunge,
				User:   userKey,
				Folder: f.name,
				UID:    expungedUIDs[i],
				Seq:    expungedSeqs[i],
				Exists: fi.Exists,
				Recent: fi.Recent,
			})
		}
	}
	return expungedSeqs, expungedUIDs, nil
}
