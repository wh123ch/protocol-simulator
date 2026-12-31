package mail

import (
	"encoding/base64"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestDotStuffAndUnstuff(t *testing.T) {
	orig := "Line 1\r\n.leading dot\r\n..double dot\r\n.\r\nLast line"
	stuffed := DotStuff(orig)
	if !strings.Contains(stuffed, "\r\n..leading dot\r\n") {
		t.Fatalf("expected leading dot doubled, got:\n%q", stuffed)
	}
	if !strings.Contains(stuffed, "\r\n...double dot\r\n") {
		t.Fatalf("expected double dot tripled, got:\n%q", stuffed)
	}
	unstuffed := DotUnstuff(stuffed + "\r\n.\r\nshould be ignored")
	if unstuffed != orig {
		t.Fatalf("round-trip mismatch:\ngot:  %q\nwant: %q", unstuffed, orig)
	}
}

func TestBuildAndParseMultipartMessage(t *testing.T) {
	attContent := []byte("col1,col2\n10,20\n")
	raw, err := BuildMessage(MessageInput{
		From:    "Alice Chen <alice@example.com>",
		To:      []string{"bob@example.com"},
		Cc:      []string{"admin@example.com"},
		Subject: "测试邮件：中文主题与附件",
		Date:    time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC),
		TextBody: "你好 Bob，\n这是一封纯文本正文。",
		HTMLBody: "<p>你好 <b>Bob</b>，这是一封 HTML 正文。</p>",
		Attachments: []AttachmentInput{
			{
				Filename:      "数据报表.csv",
				ContentType:   "text/csv",
				ContentBase64: base64.StdEncoding.EncodeToString(attContent),
			},
		},
	})
	if err != nil {
		t.Fatalf("BuildMessage: %v", err)
	}
	if !strings.Contains(raw, "MIME-Version: 1.0") {
		t.Fatalf("missing MIME-Version header")
	}
	if !strings.Contains(raw, "=?UTF-8?") && !strings.Contains(raw, "=?utf-8?") {
		t.Fatalf("expected RFC 2047 encoded Subject, got:\n%s", raw[:min(400, len(raw))])
	}

	pm, err := ParseMessage(raw)
	if err != nil {
		t.Fatalf("ParseMessage: %v", err)
	}
	if pm.Subject != "测试邮件：中文主题与附件" {
		t.Fatalf("subject mismatch: got %q", pm.Subject)
	}
	if !strings.Contains(pm.TextBody, "这是一封纯文本正文") {
		t.Fatalf("textBody mismatch: got %q", pm.TextBody)
	}
	if !strings.Contains(pm.HTMLBody, "<b>Bob</b>") {
		t.Fatalf("htmlBody mismatch: got %q", pm.HTMLBody)
	}
	if len(pm.Attachments) != 1 {
		t.Fatalf("expected 1 attachment, got %d", len(pm.Attachments))
	}
	att := pm.Attachments[0]
	if att.Filename != "数据报表.csv" {
		t.Fatalf("attachment filename mismatch: %q", att.Filename)
	}
	decoded, err := DecodeBase64String(att.ContentBase64)
	if err != nil || string(decoded) != string(attContent) {
		t.Fatalf("attachment payload mismatch: got %q err=%v", string(decoded), err)
	}

	// Verify IMAP-style section lookup
	part11, ok := FindMIMEPart(pm.RootPart, "1.1")
	if !ok || part11.MediaSubtype != "plain" {
		t.Fatalf("expected section 1.1 text/plain, got ok=%v part=%+v", ok, part11)
	}
	part2, ok := FindMIMEPart(pm.RootPart, "2")
	if !ok || part2.MediaType != "text" || part2.Filename != "数据报表.csv" {
		t.Fatalf("expected section 2 attachment, got ok=%v part=%+v", ok, part2)
	}
}

func TestQuotedPrintableAndRFC2047(t *testing.T) {
	src := "中文测试 + café = 100%"
	qp := EncodeQuotedPrintable(src)
	got, err := DecodeQuotedPrintable(qp)
	if err != nil || got != src {
		t.Fatalf("QP round-trip mismatch: got=%q want=%q err=%v", got, src, err)
	}
	enc := EncodeRFC2047("会议纪要 Meeting Notes")
	if dec := DecodeRFC2047(enc); dec != "会议纪要 Meeting Notes" {
		t.Fatalf("RFC 2047 round-trip mismatch: got=%q", dec)
	}
	if plain := EncodeRFC2047("Plain ASCII"); plain != "Plain ASCII" {
		t.Fatalf("ASCII should stay unencoded, got=%q", plain)
	}
}

func TestStoreSeededAccountsAndCRUD(t *testing.T) {
	st := NewSeededStore()
	if !st.HasAccount("alice@example.com") || !st.HasAccount("bob") || !st.HasAccount("admin@example.com") {
		t.Fatalf("seeded accounts missing")
	}
	email, ok := st.Authenticate("alice", "alice123")
	if !ok || email != "alice@example.com" {
		t.Fatalf("auth by local-part failed: %q %v", email, ok)
	}
	if _, ok := st.Authenticate("alice@example.com", "wrong"); ok {
		t.Fatalf("expected bad password to fail")
	}
	aliceMsgs, err := st.List("alice@example.com", FolderINBOX)
	if err != nil || len(aliceMsgs) < 2 {
		t.Fatalf("expected >=2 seeded messages for alice, got %d err=%v", len(aliceMsgs), err)
	}
	foundAtt := false
	for _, m := range aliceMsgs {
		if m.HasAttachments && m.AttachmentCount > 0 {
			foundAtt = true
		}
	}
	if !foundAtt {
		t.Fatalf("expected at least one seeded message with attachment")
	}

	// Folder CRUD
	if _, err := st.CreateFolder("alice@example.com", "Archive"); err != nil {
		t.Fatalf("CreateFolder: %v", err)
	}
	if err := st.RenameFolder("alice@example.com", "Archive", "Archive2026"); err != nil {
		t.Fatalf("RenameFolder: %v", err)
	}
	if err := st.DeleteFolder("alice@example.com", FolderINBOX); err == nil {
		t.Fatalf("expected deleting INBOX to fail")
	}

	// Subscribe + Deliver + Flags + Copy + Move + Expunge
	evCh, cancel := st.Subscribe("bob@example.com", FolderINBOX)
	defer cancel()

	raw, _ := BuildMessage(MessageInput{
		From:     "alice@example.com",
		To:       []string{"bob@example.com"},
		Subject:  "Live Event Test",
		TextBody: "Ping IMAP IDLE",
	})
	deliv, rej, err := st.Deliver("alice@example.com", []string{"bob@example.com", "nobody@example.com"}, raw, false)
	if err != nil {
		t.Fatalf("Deliver: %v", err)
	}
	if len(deliv) != 1 || deliv[0] != "bob@example.com" || len(rej) != 1 {
		t.Fatalf("unexpected deliver result: deliv=%v rej=%v", deliv, rej)
	}

	select {
	case ev := <-evCh:
		if ev.Type != EventAppend || ev.Folder != FolderINBOX {
			t.Fatalf("unexpected event: %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for subscribe event")
	}

	bobMsgs, _ := st.List("bob@example.com", FolderINBOX)
	targetUID := bobMsgs[len(bobMsgs)-1].UID
	flags, err := st.SetFlags("bob@example.com", FolderINBOX, targetUID, "add", []string{FlagSeen, FlagFlagged})
	if err != nil || !hasFlag(flags, FlagSeen) || !hasFlag(flags, FlagFlagged) {
		t.Fatalf("SetFlags add failed: flags=%v err=%v", flags, err)
	}

	// Copy to Trash & Move back test
	copied, err := st.Copy("bob@example.com", FolderINBOX, "Trash", []uint32{targetUID})
	if err != nil || len(copied) != 1 {
		t.Fatalf("Copy failed: copied=%v err=%v", copied, err)
	}
	moved, err := st.Move("bob@example.com", "Trash", "Drafts", copied)
	if err != nil || len(moved) != 1 {
		t.Fatalf("Move failed: moved=%v err=%v", moved, err)
	}
	// Mark Deleted & Expunge
	_, err = st.SetFlags("bob@example.com", FolderINBOX, targetUID, "add", []string{FlagDeleted})
	if err != nil {
		t.Fatalf("SetFlags deleted failed: %v", err)
	}
	seqs, uids, err := st.Expunge("bob@example.com", FolderINBOX)
	if err != nil || len(uids) != 1 || uids[0] != targetUID || len(seqs) != 1 {
		t.Fatalf("Expunge failed: seqs=%v uids=%v err=%v", seqs, uids, err)
	}
	if _, err := st.GetByUID("bob@example.com", FolderINBOX, targetUID); err == nil {
		t.Fatalf("expected expunged message to be removed")
	}
	if err := st.DeleteFolder("alice@example.com", "Archive2026"); err != nil {
		t.Fatalf("DeleteFolder: %v", err)
	}
}

func TestNoRawByteSlicesInExportedViews(t *testing.T) {
	types := []reflect.Type{
		reflect.TypeOf(AccountView{}),
		reflect.TypeOf(FolderInfo{}),
		reflect.TypeOf(MessageSummary{}),
		reflect.TypeOf(MessageView{}),
		reflect.TypeOf(AttachmentMeta{}),
		reflect.TypeOf(AttachmentInput{}),
		reflect.TypeOf(MIMEPart{}),
		reflect.TypeOf(ParsedMessage{}),
		reflect.TypeOf(Event{}),
		reflect.TypeOf(StoreStats{}),
	}
	var walk func(t reflect.Type, seen map[reflect.Type]bool)
	walk = func(rt reflect.Type, seen map[reflect.Type]bool) {
		for rt.Kind() == reflect.Ptr || rt.Kind() == reflect.Slice || rt.Kind() == reflect.Array || rt.Kind() == reflect.Map {
			if rt.Kind() == reflect.Slice && rt.Elem().Kind() == reflect.Uint8 {
				t.Fatalf("forbidden []byte/[]uint8 found in exported view type!")
			}
			rt = rt.Elem()
		}
		if rt.Kind() != reflect.Struct || seen[rt] {
			return
		}
		seen[rt] = true
		for i := 0; i < rt.NumField(); i++ {
			walk(rt.Field(i).Type, seen)
		}
	}
	for _, rt := range types {
		walk(rt, map[reflect.Type]bool{})
	}
	// Ensure JSON marshal works cleanly on MessageView
	st := NewSeededStore()
	msgs, _ := st.List("alice@example.com", FolderINBOX)
	mv, err := st.GetByUID("alice@example.com", FolderINBOX, msgs[0].UID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := json.Marshal(mv); err != nil {
		t.Fatalf("json.Marshal(MessageView): %v", err)
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
