package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/zany2dmax/cti-agent/internal/mailbrief"
	"github.com/zany2dmax/cti-agent/internal/modelcall"
	"github.com/zany2dmax/cti-agent/internal/protonintake"
	"github.com/zany2dmax/cti-agent/internal/smtpsend"
)

var now = time.Date(2026, 12, 7, 7, 0, 0, 0, time.UTC)

type fakeJudge struct{ fail bool }

func (fakeJudge) Name() string { return "fake" }
func (f fakeJudge) Judge(_ context.Context, in string) (string, error) {
	switch {
	case f.fail:
		return "", errors.New("model down")
	case strings.Contains(in, "Subject: WIN"):
		return `{"category":"junk","summary":"a prize scam","phishing":true}`, nil
	case strings.Contains(in, "Subject: dinner"):
		return `{"category":"needs_reply","summary":"Ann asks about Friday"}`, nil
	}
	return `{"category":"routine","summary":"a receipt"}`, nil
}

type sent struct{ msgs []smtpsend.Message }

func setup(t *testing.T) (string, string) {
	t.Helper()
	home := t.TempDir()
	for k, v := range map[string]string{
		"FLEET_HOME": home, "MAILBRIEF_TO": "me@example.com", "MAILBRIEF_ALLOW_TO": "me@example.com",
		"PROTON_BRIDGE_USER": "me@example.com", "FLEET_DEV_EMAIL": "dev@example.com", "FLEET_LANES": "proton mailbrief mailclean",
		"MAILBRIEF_VIP": "", "MAILBRIEF_KNOWN": "", "FLEET_ATTRIBUTION": "", "AUDIT_DIR": "off",
	} {
		t.Setenv(k, v)
	}
	in := filepath.Join(home, "intake.json")
	auth := "mx.protonmail.ch; dmarc=pass header.from=example.com"
	f := protonintake.File{Version: protonintake.Version, Generated: now, Since: now.Add(-48 * time.Hour), Folder: "INBOX",
		Messages: []protonintake.Message{
			{ID: "proton:7:1", Received: now.Add(-3 * time.Hour), From: "Ann <ann@example.com>", Subject: "dinner", Body: "Friday?", AuthResults: auth},
			{ID: "proton:7:2", Received: now.Add(-2 * time.Hour), From: "Prize <p@spam.example>", Subject: "WIN", Body: "click"},
			{ID: "proton:7:3", Received: now.Add(-1 * time.Hour), From: "me@example.com", Subject: "Your mail", Body: "x", AutoSubmitted: "auto-generated"},
		}}
	f.Matched = len(f.Messages)
	if err := protonintake.Write(in, f, now); err != nil {
		t.Fatal(err)
	}
	return home, in
}

func depsWith(j mailbrief.Judge, s *sent) deps {
	return deps{
		now:   func() time.Time { return now },
		judge: func() (mailbrief.Judge, error) { return j, nil },
		send:  func(_ mailbrief.Bridge, m smtpsend.Message) error { s.msgs = append(s.msgs, m); return nil },
		check: func(mailbrief.Bridge) error { return nil },
		ping:  func(mailbrief.Judge) error { return nil },
	}
}

// refusingJudge is a model whose login is refused, counting the calls.
type refusingJudge struct{ calls *int }

func (refusingJudge) Name() string { return "refusing" }
func (r refusingJudge) Judge(context.Context, string) (string, error) {
	*r.calls++
	return "", fmt.Errorf("%w: Failed to authenticate. API Error: 401 OAuth access token is invalid.", modelcall.ErrCredential)
}

// A refused login stops the calls: once, not once per message. The rollup
// still goes out, with every message Not sorted, and says why.
func TestARefusedLoginIsTriedOnce(t *testing.T) {
	_, in := setup(t)
	var s sent
	var errb bytes.Buffer
	calls := 0
	if code := run([]string{"--in", in, "--out", t.TempDir(), "--for-real"}, &bytes.Buffer{}, &errb, depsWith(refusingJudge{&calls}, &s)); code != 0 {
		t.Fatal(errb.String())
	}
	if calls != 1 {
		t.Errorf("the model was called %d times after its login was refused", calls)
	}
	if n := strings.Count(errb.String(), "401"); n != 1 {
		t.Errorf("the 401 was logged %d times:\n%s", n, errb.String())
	}
	if !strings.Contains(errb.String(), "cti-agent-secrets set CLAUDE_CODE_OAUTH_TOKEN") {
		t.Errorf("the log does not say how to fix it:\n%s", errb.String())
	}
	if len(s.msgs) != 1 || !strings.Contains(s.msgs[0].Text, "NOT SORTED (2)") || !strings.Contains(s.msgs[0].Text, "refused this box's Claude login") {
		t.Errorf("rollup:\n%v", s.msgs)
	}
	if strings.Contains(s.msgs[0].Text, "Sorted by") {
		t.Errorf("the rollup credits a model that sorted nothing:\n%s", s.msgs[0].Text)
	}
}

// --check makes a test call, so a revoked token fails the check instead of
// passing it and then refusing every message of the next run.
func TestCheckTestsTheModelLogin(t *testing.T) {
	setup(t)
	d := depsWith(fakeJudge{}, &sent{})
	var out bytes.Buffer
	if code := run([]string{"--check"}, &out, &bytes.Buffer{}, d); code != 0 || !strings.Contains(out.String(), "OK:   fake answered a test call") {
		t.Fatalf("a working model failed the check (%d):\n%s", code, out.String())
	}
	d.ping = func(mailbrief.Judge) error {
		return fmt.Errorf("%w: API Error: 401", modelcall.ErrCredential)
	}
	out.Reset()
	if code := run([]string{"--check"}, &out, &bytes.Buffer{}, d); code == 0 || !strings.Contains(out.String(), "FAIL: fake: the login was refused") ||
		!strings.Contains(out.String(), "claude setup-token") {
		t.Fatalf("a refused login passed the check (%d):\n%s", code, out.String())
	}
	d.ping = func(mailbrief.Judge) error { return errors.New("model down") }
	out.Reset()
	if code := run([]string{"--check"}, &out, &bytes.Buffer{}, d); code == 0 || !strings.Contains(out.String(), "no answer to a test call") {
		t.Fatalf("a model that did not answer passed the check (%d):\n%s", code, out.String())
	}
}

func TestNoModeNoRun(t *testing.T) {
	_, in := setup(t)
	var s sent
	var errb bytes.Buffer
	if code := run([]string{"--in", in, "--out", t.TempDir()}, &bytes.Buffer{}, &errb, depsWith(fakeJudge{}, &s)); code != 2 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
}

func TestForRealSendsOnceAndRecords(t *testing.T) {
	home, in := setup(t)
	var s sent
	out := t.TempDir()
	var errb bytes.Buffer
	if code := run([]string{"--in", in, "--out", out, "--for-real"}, &bytes.Buffer{}, &errb, depsWith(fakeJudge{}, &s)); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if len(s.msgs) != 1 || s.msgs[0].To[0] != "me@example.com" || s.msgs[0].From != "me@example.com" {
		t.Fatalf("sent %+v", s.msgs)
	}
	if strings.Contains(s.msgs[0].Text, "Your mail\n") || !strings.Contains(s.msgs[0].Text, "Ann asks about Friday") {
		t.Errorf("text:\n%s", s.msgs[0].Text)
	}
	seen, err := mailbrief.ReadSeen(filepath.Join(home, "state", "mailbrief-seen.json"), now)
	if err != nil || len(seen.Entries) != 2 || seen.Entries["proton:7:2"].Category != mailbrief.Junk || !seen.LastRollup.Equal(now) {
		t.Fatalf("seen %+v %v", seen, err)
	}
	// The next run lists nothing again.
	s.msgs = nil
	if code := run([]string{"--in", in, "--out", out, "--for-real"}, &bytes.Buffer{}, &errb, depsWith(fakeJudge{}, &s)); code != 0 {
		t.Fatal(errb.String())
	}
	if !strings.Contains(s.msgs[0].Subject, "nothing needs you") {
		t.Errorf("second rollup: %q", s.msgs[0].Subject)
	}
}

func TestDryRunAndTestSendRecordNothing(t *testing.T) {
	home, in := setup(t)
	for _, mode := range []string{"--dry-run", "--to-dev"} {
		var s sent
		out := t.TempDir()
		var errb bytes.Buffer
		if code := run([]string{"--in", in, "--out", out, mode}, &bytes.Buffer{}, &errb, depsWith(fakeJudge{}, &s)); code != 0 {
			t.Fatalf("%s: exit %d: %s", mode, code, errb.String())
		}
		if mode == "--dry-run" && len(s.msgs) != 0 {
			t.Errorf("a dry run sent mail")
		}
		if mode == "--to-dev" && (len(s.msgs) != 1 || s.msgs[0].To[0] != "dev@example.com" || !strings.HasPrefix(s.msgs[0].Subject, "[DEV TEST]")) {
			t.Errorf("test send %+v", s.msgs)
		}
		if _, err := os.Stat(filepath.Join(out, "rollup.html")); err != nil {
			t.Errorf("%s: no rollup.html", mode)
		}
		if _, err := os.Stat(filepath.Join(home, "state", "mailbrief-seen.json")); err == nil {
			t.Fatalf("%s recorded a rollup", mode)
		}
	}
}

func TestAModelThatFailsSortsNothingAndRecordsNothing(t *testing.T) {
	home, in := setup(t)
	var s sent
	var errb bytes.Buffer
	if code := run([]string{"--in", in, "--out", t.TempDir(), "--for-real"}, &bytes.Buffer{}, &errb, depsWith(fakeJudge{fail: true}, &s)); code != 0 {
		t.Fatal(errb.String())
	}
	if !strings.Contains(s.msgs[0].Text, "NOT SORTED (2)") {
		t.Errorf("text:\n%s", s.msgs[0].Text)
	}
	seen, _ := mailbrief.ReadSeen(filepath.Join(home, "state", "mailbrief-seen.json"), now)
	if len(seen.Entries) != 0 {
		t.Fatalf("unsorted mail was recorded (the cleanup could act on it): %+v", seen.Entries)
	}
}

func TestNoAllowlistNoSend(t *testing.T) {
	_, in := setup(t)
	t.Setenv("MAILBRIEF_ALLOW_TO", "")
	var s sent
	var errb bytes.Buffer
	if code := run([]string{"--in", in, "--out", t.TempDir(), "--for-real"}, &bytes.Buffer{}, &errb, depsWith(fakeJudge{}, &s)); code != 1 || len(s.msgs) != 0 {
		t.Fatalf("exit %d, sent %d", code, len(s.msgs))
	}
	t.Setenv("MAILBRIEF_ALLOW_TO", "me@example.com")
	t.Setenv("MAILBRIEF_TO", "someone@example.net")
	if code := run([]string{"--in", in, "--out", t.TempDir(), "--for-real"}, &bytes.Buffer{}, &errb, depsWith(fakeJudge{}, &s)); code != 1 || len(s.msgs) != 0 {
		t.Fatalf("a recipient outside the allowlist: exit %d, sent %d", code, len(s.msgs))
	}
}

// The rollup lane sends mail and must never be able to move it: it does not
// open a mailbox at all.
func TestTheRollupNeverOpensAMailbox(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	if m := regexp.MustCompile(`OpenMover|\.IMAP\(|imapread\.Dial`).Find(src); m != nil {
		t.Fatalf("cti-mailbrief calls %s", m)
	}
}

func TestRecipientsHaveNoFallback(t *testing.T) {
	if _, err := checkRecipients("me@example.com", "", ""); err == nil {
		t.Fatal("no allowlist, but it would send")
	}
	if _, err := checkRecipients("", "me@example.com", ""); err == nil {
		t.Fatal("no recipients, but it would send")
	}
	if _, err := checkRecipients("you@example.net", "me@example.com", ""); err == nil {
		t.Fatal("a recipient outside the allowlist")
	}
	if _, err := checkRecipients("Me <me@example.com>", "me@example.com", ""); err == nil {
		t.Fatal("a display-name address")
	}
	if got, err := checkRecipients("ME@example.com, op@example.com", "me@example.com", "op@example.com"); err != nil || len(got) != 2 {
		t.Fatalf("%v %v", got, err)
	}
}
