package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/zany2dmax/cti-agent/internal/mailbrief"
)

var now = time.Date(2026, 12, 8, 6, 30, 0, 0, time.UTC)

type fakeMover struct {
	validity uint32
	flags    map[uint32][]string
	gone     map[uint32]bool
	moved    []uint32
	failOn   uint32
}

func (f *fakeMover) UIDValidity() uint32 { return f.validity }
func (f *fakeMover) Flags(uid uint32) ([]string, bool, error) {
	if f.gone[uid] {
		return nil, false, nil
	}
	return f.flags[uid], true, nil
}
func (f *fakeMover) Move(uid uint32) error {
	if uid == f.failOn {
		return errors.New("NO server error")
	}
	f.moved = append(f.moved, uid)
	return nil
}

func setup(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("FLEET_HOME", home)
	t.Setenv("MAILBRIEF_VIP", "")
	t.Setenv("MAILBRIEF_KNOWN", "friend@example.com")
	t.Setenv("AUDIT_DIR", "off")
	day := now.Add(-25 * time.Hour)
	s := mailbrief.Seen{Version: mailbrief.SeenVersion, LastRollup: day, Entries: map[string]mailbrief.Listed{
		"proton:7:1": {Listed: day, Category: mailbrief.Junk, From: "a@spam.example", Subject: "win"},
		"proton:7:2": {Listed: day, Category: mailbrief.Junk, From: "b@spam.example", Subject: "flagged by owner"},
		"proton:7:3": {Listed: day, Category: mailbrief.Junk, From: "c@spam.example", Subject: "owner deleted it"},
		"proton:7:4": {Listed: day, Category: mailbrief.Junk, From: "friend@example.com", Subject: "known now"},
		"proton:7:5": {Listed: day, Category: mailbrief.Routine, From: "shop@example.com", Subject: "receipt"},
		"proton:7:6": {Listed: now.Add(-time.Hour), Category: mailbrief.Junk, From: "d@spam.example", Subject: "too new"},
		"proton:6:9": {Listed: day, Category: mailbrief.Junk, From: "e@spam.example", Subject: "old numbering"},
	}}
	if err := mailbrief.WriteSeen(filepath.Join(home, "state", "mailbrief-seen.json"), s, now); err != nil {
		t.Fatal(err)
	}
	return home
}

func deps1(m *fakeMover, opened *bool) deps {
	return deps{
		now: func() time.Time { return now },
		open: func(mailbrief.Bridge, string) (mover, func(), error) {
			*opened = true
			return m, func() {}, nil
		},
		check: func(mailbrief.Bridge) (string, error) { return "ok", nil },
	}
}

func TestNoModeNoRun(t *testing.T) {
	setup(t)
	opened := false
	if code := run(nil, &bytes.Buffer{}, &bytes.Buffer{}, deps1(&fakeMover{}, &opened)); code != 2 || opened {
		t.Fatalf("exit %d, opened %v", code, opened)
	}
	if code := run([]string{"--to-dev"}, &bytes.Buffer{}, &bytes.Buffer{}, deps1(&fakeMover{}, &opened)); code != 2 {
		t.Fatalf("--to-dev: exit %d", code)
	}
}

func TestDryRunConnectsToNothing(t *testing.T) {
	setup(t)
	opened := false
	var errb bytes.Buffer
	if code := run([]string{"--dry-run"}, &bytes.Buffer{}, &errb, deps1(&fakeMover{}, &opened)); code != 0 || opened {
		t.Fatalf("exit %d, opened %v: %s", code, opened, errb.String())
	}
	if !strings.Contains(errb.String(), "would move proton:7:1") || strings.Contains(errb.String(), "proton:7:5") {
		t.Errorf("%s", errb.String())
	}
}

func TestMovesOnlyWhatTheOwnerSawAsJunk(t *testing.T) {
	home := setup(t)
	m := &fakeMover{validity: 7, flags: map[uint32][]string{2: {`\Seen`, `\Flagged`}}, gone: map[uint32]bool{3: true}}
	opened := false
	var errb bytes.Buffer
	if code := run([]string{"--for-real"}, &bytes.Buffer{}, &errb, deps1(m, &opened)); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if len(m.moved) != 1 || m.moved[0] != 1 {
		t.Fatalf("moved %v", m.moved)
	}
	moves, err := mailbrief.ReadMoves(filepath.Join(home, "state", "mailclean-moves.json"), now)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"proton:7:1": mailbrief.Moved, "proton:7:2": mailbrief.Kept, "proton:7:3": mailbrief.Gone, "proton:6:9": mailbrief.Kept}
	for id, o := range want {
		if moves.Entries[id].Outcome != o {
			t.Errorf("%s: %q, want %q", id, moves.Entries[id].Outcome, o)
		}
	}
	for _, id := range []string{"proton:7:4", "proton:7:5", "proton:7:6"} {
		if _, ok := moves.Entries[id]; ok {
			t.Errorf("%s was touched", id)
		}
	}
	// A second run moves nothing again.
	m.moved = nil
	if code := run([]string{"--for-real"}, &bytes.Buffer{}, &errb, deps1(m, &opened)); code != 0 || len(m.moved) != 0 {
		t.Fatalf("second run moved %v", m.moved)
	}
}

func TestAFailedMoveStopsTheRunAndKeepsWhatWasDone(t *testing.T) {
	home := setup(t)
	t.Setenv("MAILBRIEF_KNOWN", "")
	m := &fakeMover{validity: 7, failOn: 4}
	opened := false
	if code := run([]string{"--for-real"}, &bytes.Buffer{}, &bytes.Buffer{}, deps1(m, &opened)); code != 1 {
		t.Fatalf("exit %d", code)
	}
	moves, _ := mailbrief.ReadMoves(filepath.Join(home, "state", "mailclean-moves.json"), now)
	if moves.Entries["proton:7:1"].Outcome != mailbrief.Moved {
		t.Fatal("the move before the failure was not recorded")
	}
}

func TestADamagedSeenLogMovesNothing(t *testing.T) {
	home := setup(t)
	_ = os.WriteFile(filepath.Join(home, "state", "mailbrief-seen.json"), []byte("{"), 0o600)
	opened := false
	if code := run([]string{"--for-real"}, &bytes.Buffer{}, &bytes.Buffer{}, deps1(&fakeMover{validity: 7}, &opened)); code != 1 || opened {
		t.Fatalf("exit %d, opened %v", code, opened)
	}
}

// Moving is all this command may do to mail: imapread's Mover is the only
// change it can make, and it never deletes.
func TestOnlyMoves(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	code := regexp.MustCompile(`(?m)^\s*//.*$`).ReplaceAllString(string(src), "")
	if m := regexp.MustCompile(`smtpsend|\bExpunge|\bStore\(|\bDelete\(`).FindString(code); m != "" {
		t.Fatalf("cti-mailclean uses %s", m)
	}
}
