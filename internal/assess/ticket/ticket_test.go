package ticket

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/zany2dmax/cti-agent/internal/ticketref"
)

func TestSafeDeckURL(t *testing.T) {
	ok := "https://example.sharepoint.com/sites/x/_layouts/15/Doc.aspx?sourcedoc=%7BA-1%7D&action=edit"
	if got := SafeDeckURL(ok); got != ok {
		t.Errorf("%q", got)
	}
	for _, bad := range []string{"", "http://example.sharepoint.com/a", "https://example.com/a", "https://sharepoint.com.example.com/a",
		"https://evilsharepoint.com/a", "javascript:alert(1)", "https://example.sharepoint.com/a|b", "https://example.sharepoint.com/a]b",
		"https://example.sharepoint.com/a\"b", "https://user@example.sharepoint.com/a", "https://example.sharepoint.com/a b"} {
		if got := SafeDeckURL(bad); got != "" {
			t.Errorf("%q passed as %q", bad, got)
		}
	}
}

func TestHashIsTheDecksFactsAlone(t *testing.T) {
	f := File{Schema: Schema, Generated: time.Now(), Month: "January 2099", Deck: "2099-01-12"}
	a := Action{Slug: "mfa", Place: 1, Title: "Enforce MFA", Severity: "High", Findings: []Finding{{ID: "2a.a", Text: "x", Count: "9", Now: "9"}}}
	h := f.Hash(a)
	b := a
	b.Place, b.Why = 4, "another reason"
	b.Findings = []Finding{{ID: "2a.a", Text: "x", Count: "9", Now: "12"}}
	if f.Hash(b) != h {
		t.Error("CrowdStrike's reading or the AI's order changed the hash: a repeat run would comment")
	}
	b.Findings = []Finding{{ID: "2a.a", Text: "x", Count: "10"}}
	if f.Hash(b) == h {
		t.Error("a new count kept the hash")
	}
	f.Deck = "2099-02-12"
	if f.Hash(a) == h {
		t.Error("a new deck kept the hash")
	}
}

func TestReadRefusesAnotherFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.json")
	f := File{Schema: "other/1"}
	_ = Write(p, f)
	if _, err := Read(p); err == nil {
		t.Error("another schema was read")
	}
	if _, err := ReadRefs(p + ".missing"); err == nil {
		t.Error("a missing refs file is not an error")
	}
}

func TestWords(t *testing.T) {
	if got := Words(nil); got != Unknown {
		t.Errorf("%q", got)
	}
	if got := Words(&ticketref.Ref{Action: "error"}); got == "" || got == Unknown {
		t.Errorf("an error reads %q", got)
	}
}
