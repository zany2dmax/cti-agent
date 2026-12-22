package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zany2dmax/cti-agent/internal/imapread"
	"github.com/zany2dmax/cti-agent/internal/protonintake"
)

var now = time.Date(2026, 12, 6, 5, 45, 0, 0, time.UTC)

type fakeSession struct {
	msgs    map[uint32]time.Time
	fetched []uint32
	closed  bool
}

func (f *fakeSession) Examine(string) (imapread.Mailbox, error) {
	return imapread.Mailbox{Exists: len(f.msgs), UIDValidity: 42}, nil
}

func (f *fakeSession) SearchSince(time.Time) ([]uint32, error) {
	var out []uint32
	for u := uint32(1); u <= uint32(len(f.msgs)); u++ {
		out = append(out, u)
	}
	return out, nil
}

func (f *fakeSession) Fetch(uid uint32, _ int) (imapread.Fetched, error) {
	f.fetched = append(f.fetched, uid)
	raw := fmt.Sprintf("From: a@example.com\r\nSubject: CVE-2026-%04d\r\n\r\nbody %d\r\n", uid, uid)
	return imapread.Fetched{UID: uid, Size: len(raw), InternalDate: f.msgs[uid], Raw: []byte(raw)}, nil
}

func (f *fakeSession) Close() error { f.closed = true; return nil }

func fake(n int, oldest time.Duration) *fakeSession {
	f := &fakeSession{msgs: map[uint32]time.Time{}}
	for i := 1; i <= n; i++ {
		// UID 1 is the oldest, as on a real server.
		f.msgs[uint32(i)] = now.Add(-oldest + time.Duration(i)*time.Hour)
	}
	return f
}

func runWith(t *testing.T, f *fakeSession, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	rc := run(args, &out, &errb, deps{
		open: func(settings) (session, error) { return f, nil },
		now:  func() time.Time { return now },
	})
	return rc, out.String(), errb.String()
}

func TestWritesTheWindowNewestFirst(t *testing.T) {
	f := fake(5, 100*time.Hour) // UIDs 1-5 at 99h..95h ago: none in 72h
	f.msgs[6] = now.Add(-2 * time.Hour)
	f.msgs[7] = now.Add(-time.Hour)
	path := filepath.Join(t.TempDir(), "proton-latest.json")
	rc, _, stderr := runWith(t, f, "--out", path)
	if rc != 0 {
		t.Fatalf("rc=%d: %s", rc, stderr)
	}
	got, err := protonintake.Read(path, now, protonintake.DefaultMaxAge)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Messages) != 2 || got.Messages[0].ID != "proton:42:7" || got.Truncated {
		t.Fatalf("file = %+v", got)
	}
	if !f.closed {
		t.Error("session not closed")
	}
}

func TestMaxKeepsTheNewestAndSaysSo(t *testing.T) {
	f := fake(10, 11*time.Hour)
	path := filepath.Join(t.TempDir(), "p.json")
	rc, _, stderr := runWith(t, f, "--out", path, "--max", "3")
	if rc != 0 {
		t.Fatal(stderr)
	}
	got, _ := protonintake.Read(path, now, protonintake.DefaultMaxAge)
	if len(got.Messages) != 3 || !got.Truncated || got.Matched != 10 || got.Messages[0].ID != "proton:42:10" {
		t.Fatalf("file = %+v", got)
	}
	if len(f.fetched) != 4 {
		t.Errorf("fetched %v: past --max it should count, not fetch", f.fetched)
	}
	if !strings.Contains(stderr, "WARNING") {
		t.Errorf("no warning: %s", stderr)
	}
}

func TestCheckReadsNothing(t *testing.T) {
	f := fake(3, 5*time.Hour)
	rc, out, _ := runWith(t, f, "--check")
	if rc != 0 || !strings.HasPrefix(out, "OK: ") || len(f.fetched) != 0 {
		t.Fatalf("rc=%d out=%q fetched=%v", rc, out, f.fetched)
	}
}

func TestCheckFailureIsOneLine(t *testing.T) {
	var out, errb bytes.Buffer
	rc := run([]string{"--check"}, &out, &errb, deps{
		open: func(settings) (session, error) { return nil, errors.New("connect to Bridge: refused") },
		now:  func() time.Time { return now },
	})
	if rc != 1 || !strings.HasPrefix(out.String(), "FAIL: ") {
		t.Fatalf("rc=%d out=%q", rc, out.String())
	}
}

func TestUsage(t *testing.T) {
	// In a temp directory: if a refusal ever stops refusing, the file it
	// writes does not land beside the source.
	x := filepath.Join(t.TempDir(), "x")
	for _, args := range [][]string{nil, {"--check", "--out", x}, {"--out", x, "--max", "0"}, {"--out", x, "--lookback", "10m"}, {"extra"}} {
		if rc, _, _ := runWith(t, fake(0, 0), args...); rc != 2 {
			t.Errorf("%v: rc=%d, want 2", args, rc)
		}
	}
}

func TestOpenRefusesMissingLogin(t *testing.T) {
	if _, err := openBridge(settings{addr: "127.0.0.1:1143", security: "starttls"}); err == nil {
		t.Fatal("opened with no user or password")
	}
}

// The intake reads. Moving mail is the mailclean lane's, and this command
// never opens a folder for it.
func TestTheIntakeNeverMoves(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(src), "OpenMover") || strings.Contains(string(src), "smtpsend") {
		t.Fatal("cti-proton can move or send mail")
	}
}
