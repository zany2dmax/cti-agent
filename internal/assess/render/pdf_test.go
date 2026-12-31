package render

import (
	"bytes"
	"compress/zlib"
	"encoding/hex"
	"html"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/zany2dmax/cti-agent/internal/assess/judge"
	"github.com/zany2dmax/cti-agent/internal/assess/rank"
)

var (
	streamRe = regexp.MustCompile(`(?s)/FlateDecode >>\nstream\n(.*?)\nendstream`)
	shownRe  = regexp.MustCompile(`<([0-9a-f]*)> Tj`)
	spaceRe  = regexp.MustCompile(`\s+`)
)

// pdfText is the text a PDF of ours shows, without spaces: a cell is wrapped
// into lines, so where the spaces fall is not the brief's.
func pdfText(t *testing.T, b []byte) string {
	t.Helper()
	var out strings.Builder
	for _, m := range streamRe.FindAllSubmatch(b, -1) {
		r, err := zlib.NewReader(bytes.NewReader(m[1]))
		if err != nil {
			t.Fatal(err)
		}
		page, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range shownRe.FindAllSubmatch(page, -1) {
			x, err := hex.DecodeString(string(s[1]))
			if err != nil {
				t.Fatal(err)
			}
			out.Write(x)
		}
	}
	return spaceRe.ReplaceAllString(out.String(), "")
}

func withChoice(in Input) Input {
	pool, _ := judge.Pool(rank.Group(in.Candidates), in.Live)
	in.Choice = &judge.Choice{Unsure: "It's close between the first & second."}
	for _, c := range pool[:3] {
		in.Choice.Picks = append(in.Choice.Picks, judge.Pick{ID: c.ID(), Reason: "It's a wide gap.", Facts: []string{"fact one", "fact two"}})
	}
	return in
}

// Every word of the HTML brief's body is in the PDF.
func TestThePDFSaysWhatTheHTMLBriefSays(t *testing.T) {
	plain := sampleInput(t)
	offline := sampleInput(t)
	offline.Live = nil
	for name, in := range map[string]Input{"points": plain, "ai": withChoice(sampleInput(t)), "no crowdstrike": offline} {
		got := pdfText(t, BriefPDF(in))
		h := Brief(in)
		h = h[strings.Index(h, "<body"):]
		words := 0
		for _, w := range strings.Fields(html.UnescapeString(regexp.MustCompile(`<[^>]*>`).ReplaceAllString(h, " "))) {
			if strings.IndexFunc(w, func(r rune) bool { return r > 126 }) >= 0 {
				continue // written in another encoding
			}
			words++
			if !strings.Contains(got, w) {
				t.Errorf("%s: %q is in the HTML brief and not in the PDF", name, w)
			}
		}
		if words < 200 {
			t.Errorf("%s: only %d words compared", name, words)
		}
	}
}

func TestDeckTextIsOnlyTextInThePDF(t *testing.T) {
	in := sampleInput(t)
	in.Deck.Sections[0].Items[0].Text = "XA observed 3 hosts ) Tj /JavaScript (x) <b>bold</b> named ‘host-a.example.test’."
	in.Candidates, in.Leads = rank.Rank(in.Deck)
	b := BriefPDF(in)
	for _, s := range []string{"/JavaScript", "/URI", "/Annots", "/OpenAction", "/EmbeddedFile"} {
		if bytes.Contains(b, []byte(s)) {
			t.Errorf("the PDF holds %s", s)
		}
	}
	got := pdfText(t, b)
	if strings.Contains(got, "host-a") {
		t.Error("a quoted name reached the PDF")
	}
	if !strings.Contains(got, "<b>bold</b>") {
		t.Error("markup in the deck's text was dropped, not shown as text")
	}
}

func TestTheAIsWordsAreEscapedOnce(t *testing.T) {
	in := withChoice(sampleInput(t))
	for name, out := range map[string]string{"email": HTML(in), "brief": Brief(in)} {
		if strings.Contains(out, "&amp;#39;") || strings.Contains(out, "&amp;amp;") {
			t.Errorf("%s: text is escaped twice", name)
		}
		if !strings.Contains(out, "It&#39;s close between the first &amp; second.") {
			t.Errorf("%s: the AI's closest call is missing", name)
		}
	}
}

// PDF_OUT=dir writes the sample PDFs, to look at.
func TestWriteSamplePDF(t *testing.T) {
	dir := os.Getenv("PDF_OUT")
	if dir == "" {
		t.Skip("PDF_OUT is not set")
	}
	if err := os.WriteFile(filepath.Join(dir, "sample.pdf"), BriefPDF(withChoice(sampleInput(t))), 0o600); err != nil {
		t.Fatal(err)
	}
}
