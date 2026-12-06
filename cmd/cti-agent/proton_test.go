package main

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/zany2dmax/cti-agent/internal/protonintake"
)

func TestProtonMessagesFiltersTheWindowAndSkipsAStaleFile(t *testing.T) {
	now := time.Date(2026, 12, 6, 6, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "proton-latest.json")
	f := protonintake.File{Version: protonintake.Version, Generated: now.Add(-15 * time.Minute),
		Since: now.Add(-72 * time.Hour), Folder: "INBOX", Matched: 2,
		Messages: []protonintake.Message{
			{ID: "proton:1:2", Received: now.Add(-time.Hour), From: "a@example.com", Subject: "CVE-2026-0001", Body: "x"},
			{ID: "proton:1:1", Received: now.Add(-30 * time.Hour), From: "a@example.com", Subject: "old", Body: "y"},
		}}
	if err := protonintake.Write(path, f, now); err != nil {
		t.Fatal(err)
	}
	got := protonMessages(path, now.Add(-24*time.Hour), now)
	if len(got) != 1 || got[0].ID != "proton:1:2" || got[0].BodyText != "x" {
		t.Fatalf("got %+v", got)
	}
	if got := protonMessages(path, now.Add(-24*time.Hour), now.Add(48*time.Hour)); got != nil {
		t.Fatalf("a stale file was read: %+v", got)
	}
	if got := protonMessages(filepath.Join(t.TempDir(), "none.json"), now, now); got != nil {
		t.Fatal("a missing file returned messages")
	}
}
