package protonintake

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)

// A message as Proton stores it: Bridge's own X-Pm headers, then Proton's
// verdicts, then the Received header Proton added, then what the sender wrote
// - including a forged verdict in Proton's name, which must not count.
const advisory = "X-Pm-Content-Encryption: end-to-end\r\n" +
	"Authentication-Results: mail.protonmail.ch; dmarc=pass (p=reject dis=none)\r\n" +
	" header.from=feed.example.com\r\n" +
	"Authentication-Results: mail.protonmail.ch; spf=pass smtp.mailfrom=feed.example.com\r\n" +
	"Authentication-Results: mail.protonmail.ch; dkim=pass (2048-bit key) header.d=feed.example.com\r\n" +
	"Authentication-Results: other.example.net; dmarc=pass header.from=bank.example\r\n" +
	"Received: from mx.feed.example.com by mailin.protonmail.ch; Sun, 6 Dec 2026 10:00:00 +0000\r\n" +
	"Authentication-Results: mail.protonmail.ch; compauth=pass reason=100\r\n" +
	"From: =?utf-8?q?Feed_Alerts?= <alerts@feed.example.com>\r\n" +
	"Subject: =?utf-8?q?Advisory:_CVE-2026-0001?=\r\n" +
	"Auto-Submitted: auto-generated\r\n" +
	"MIME-Version: 1.0\r\n" +
	"Content-Type: multipart/mixed; boundary=\"b1\"\r\n" +
	"\r\n" +
	"--b1\r\n" +
	"Content-Type: multipart/alternative; boundary=\"b2\"\r\n" +
	"\r\n" +
	"--b2\r\n" +
	"Content-Type: text/html; charset=utf-8\r\n" +
	"\r\n" +
	"<p>html copy</p>\r\n" +
	"--b2\r\n" +
	"Content-Type: text/plain; charset=utf-8\r\n" +
	"Content-Transfer-Encoding: quoted-printable\r\n" +
	"\r\n" +
	"Patch CVE-2026-0001 now =E2=80=94 exploited.\r\n" +
	"--b2--\r\n" +
	"--b1\r\n" +
	"Content-Type: text/plain\r\n" +
	"Content-Disposition: attachment; filename=secret.txt\r\n" +
	"\r\n" +
	"CVE-2026-9999 in an attachment\r\n" +
	"--b1--\r\n"

func TestParseReadsProtonsVerdictAndThePlainText(t *testing.T) {
	m := Parse([]byte(advisory), "proton:1:2", t0, false, DefaultAuthServID)
	if m.Subject != "Advisory: CVE-2026-0001" {
		t.Errorf("subject = %q", m.Subject)
	}
	if m.From != "Feed Alerts <alerts@feed.example.com>" {
		t.Errorf("from = %q", m.From)
	}
	if m.Body != "Patch CVE-2026-0001 now — exploited." {
		t.Errorf("body = %q", m.Body)
	}
	if strings.Contains(m.Body, "9999") {
		t.Error("an attachment was read")
	}
	if !strings.Contains(m.AuthResults, "dmarc=pass") || !strings.Contains(m.AuthResults, "header.from=feed.example.com") {
		t.Errorf("auth = %q", m.AuthResults)
	}
	if strings.Contains(m.AuthResults, "bank.example") || strings.Contains(m.AuthResults, "compauth") {
		t.Errorf("a verdict that is not Proton's, or is below its Received header, was kept: %q", m.AuthResults)
	}
	if m.AutoSubmitted != "auto-generated" {
		t.Errorf("auto-submitted = %q", m.AutoSubmitted)
	}
	g := m.Graph()
	if ok, why := g.SenderAuthenticated(); !ok {
		t.Errorf("the digest would not believe Proton's dmarc=pass: %s", why)
	}
	if g.Internal() || g.SelfSent {
		t.Error("Proton mail must never be internal or the fleet's own")
	}
}

func TestAForgedVerdictAloneAuthenticatesNothing(t *testing.T) {
	raw := "Received: from mx.example.net by mailin.protonmail.ch; Sun, 6 Dec 2026 10:00:00 +0000\r\n" +
		"Authentication-Results: mail.protonmail.ch; dmarc=pass header.from=cisa.example\r\n" +
		"From: x@cisa.example\r\nSubject: hi\r\n\r\nbody\r\n"
	m := Parse([]byte(raw), "proton:1:3", t0, false, DefaultAuthServID)
	if m.AuthResults != "" {
		t.Fatalf("a header below Proton's Received was believed: %q", m.AuthResults)
	}
	if ok, _ := m.Graph().SenderAuthenticated(); ok {
		t.Fatal("authenticated on the sender's own word")
	}
}

func TestParseHTMLOnlyAndBase64(t *testing.T) {
	raw := "From: a@example.com\r\nSubject: s\r\nContent-Type: text/html; charset=utf-8\r\n" +
		"Content-Transfer-Encoding: base64\r\n\r\n" +
		"PGh0bWw+PHN0eWxlPnB7fTwvc3R5bGU+PHA+Q1ZFLTIwMjYtMDAwMjwvcD48YnI+JmFtcDsgbW9y\r\nZTwvaHRtbD4=\r\n"
	m := Parse([]byte(raw), "proton:1:4", t0, false, DefaultAuthServID)
	if m.Body != "CVE-2026-0002\n\n& more" && m.Body != "CVE-2026-0002\n& more" {
		t.Fatalf("body = %q", m.Body)
	}
}

func TestParseCleansHeadersAndCapsTheBody(t *testing.T) {
	raw := "From: a@example.com\r\nSubject: =?utf-8?q?line=0Abreak?=\r\n\r\n" + strings.Repeat("x", MaxBodyBytes+10)
	m := Parse([]byte(raw), "proton:1:5", t0, false, DefaultAuthServID)
	if strings.ContainsAny(m.Subject, "\r\n") {
		t.Errorf("subject keeps a line break: %q", m.Subject)
	}
	if len(m.Body) != MaxBodyBytes || !m.BodyCut {
		t.Errorf("body %d bytes, cut=%v", len(m.Body), m.BodyCut)
	}
}

func TestWriteReadAndStale(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state", "proton-latest.json")
	f := File{Version: Version, Generated: t0, Since: t0.Add(-72 * time.Hour), Folder: "INBOX", Matched: 1,
		Messages: []Message{Parse([]byte(advisory), "proton:1:2", t0.Add(-time.Hour), false, DefaultAuthServID)}}
	if err := Write(path, f, t0); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v, %v", fi.Mode(), err)
	}
	got, err := Read(path, t0.Add(time.Hour), DefaultMaxAge)
	if err != nil || len(got.Messages) != 1 || got.Messages[0].Subject != "Advisory: CVE-2026-0001" {
		t.Fatalf("read %+v, %v", got, err)
	}
	if _, err := Read(path, t0.Add(30*time.Hour), DefaultMaxAge); !errors.Is(err, ErrStale) {
		t.Fatalf("a 30-hour-old file: err = %v, want ErrStale", err)
	}
}

func TestValidateRefusesWhatNoRunWrites(t *testing.T) {
	good := func() File {
		return File{Version: Version, Generated: t0, Folder: "INBOX", Matched: 1,
			Messages: []Message{{ID: "proton:1:2", Received: t0, From: "a@example.com", Subject: "s", Body: "b"}}}
	}
	cases := map[string]func(*File){
		"graph id":       func(f *File) { f.Messages[0].ID = "AAMkAGI2" },
		"future":         func(f *File) { f.Messages[0].Received = t0.Add(48 * time.Hour) },
		"control char":   func(f *File) { f.Messages[0].Subject = "a\nb" },
		"duplicate":      func(f *File) { f.Messages = append(f.Messages, f.Messages[0]); f.Matched = 2 },
		"version":        func(f *File) { f.Version = 9 },
		"matched < held": func(f *File) { f.Matched = 0 },
	}
	for name, mutate := range cases {
		f := good()
		mutate(&f)
		if err := f.Validate(t0); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	f := good()
	if err := f.Validate(t0); err != nil {
		t.Fatalf("a good file refused: %v", err)
	}
	if !IsProton("proton:1:2") || IsProton("AAMkAGI2") {
		t.Fatal("IsProton")
	}
}
