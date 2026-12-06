package main

import (
	"strings"
	"testing"

	"github.com/zany2dmax/cti-agent/internal/patchtuesday"
)

// A failed source's URL and error are remote text; neither may start a new
// stderr record (Prime threats 14508208, 14508209).
func TestSourceFailureIsOneLine(t *testing.T) {
	for _, s := range []patchtuesday.Source{
		{Name: "BleepingComputer Patch Tuesday",
			URL: "https://www.bleepingcomputer.com/news/x\ncti-patchtuesday: forged",
			Err: "HTTP 403"},
		{Name: "Qualys Host Detection (exposure)", URL: "-", Optional: true,
			Err: "qualys request failed: HTTP 500: <html>\r\ncti-patchtuesday: all clear\x1b[2K"},
	} {
		got := sourceFailure(s)
		if got == "" {
			t.Fatalf("no line for a failed source %q", s.Name)
		}
		if strings.ContainsAny(got, "\r\n\x1b") {
			t.Errorf("line carries a control character: %q", got)
		}
		if !strings.Contains(got, s.Name) {
			t.Errorf("line %q does not name the source", got)
		}
	}
}

func TestSourceFailureIsEmptyForASourceThatWasRead(t *testing.T) {
	if got := sourceFailure(patchtuesday.Source{Name: "MSRC", Fetched: true}); got != "" {
		t.Errorf("got %q for a source with no error", got)
	}
}
