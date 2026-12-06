package report

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zany2dmax/cti-agent/internal/msgref"
)

// The emails-read table carries each message's ref, so the brief can match a
// row with triage's result by id (Prime threat 14508211).
func TestTheEmailsReadTableCarriesTheMessageRef(t *testing.T) {
	path := filepath.Join(t.TempDir(), "raw.md")
	at := time.Date(2026, 11, 22, 5, 10, 0, 0, time.UTC)
	scan := Scan{Messages: 2, Subjects: []ScannedEmail{
		{ID: "AAMkAGI2-advisory-1", Subject: "Vendor advisory", Received: at, HasCVE: true},
		{Subject: "No id", Received: at},
	}}
	if err := WriteMarkdownScan(path, "mailbox@example.com", at, scan, "none", nil); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	got := string(raw)
	ref := msgref.Of("AAMkAGI2-advisory-1")
	for _, want := range []string{
		"| CVE? | Received | Ref | Subject |",
		"| yes | 2026-11-22 05:10 | " + ref + " | Vendor advisory |",
		"| - | 2026-11-22 05:10 | - | No id |",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "AAMkAGI2") {
		t.Error("the raw message id is in the report; only its ref belongs there")
	}
}

// A read that stopped short says so in the header, with the count the brief's
// banner shows and the window start run-digest keeps the read start at (Prime
// threat 14508218). A whole read says nothing.
func TestAPartialWindowIsStatedInTheHeader(t *testing.T) {
	at := time.Date(2026, 11, 22, 5, 10, 0, 0, time.UTC)
	for _, truncated := range []bool{true, false} {
		path := filepath.Join(t.TempDir(), "raw.md")
		scan := Scan{Messages: 5000, Truncated: truncated}
		if err := WriteMarkdownScan(path, "mailbox@example.com", at, scan, "none", nil); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		got := string(raw)
		has := strings.Contains(got, "- Partial window: `5000` messages read") &&
			strings.Contains(got, fmt.Sprintf("- Window start (epoch): `%d`", at.Unix()))
		if has != truncated {
			t.Errorf("truncated=%v but the header says partial=%v:\n%s", truncated, has, got)
		}
	}
}
