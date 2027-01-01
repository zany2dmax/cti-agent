// Package pdftext reads the text out of a PDF, for threat reports that arrive
// as an attachment with the indicators only in the PDF.
//
// It is the smallest reader that does that job: no rendering, no scripts, no
// links followed, no embedded files opened, no fonts run. The file comes from
// outside, so every loop here is bounded (see the limits below), nothing is
// trusted because the file says so, and a file it can't read is an error,
// never a partial answer that looks whole. It uses the standard library only:
// the usual C and C++ PDF libraries have a long history of memory bugs, and
// this runs on mail.
//
// Encrypted files, scanned pages (pictures of text) and fonts that don't say
// what their glyphs mean are not read. Result says when that happened.
package pdftext

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Limits. A real report is under 1 MB and 20 pages.
const (
	MaxFile = 10 << 20 // the largest file read, in bytes
	MaxText = 128 << 10

	maxPages     = 100
	maxObjects   = 200_000
	maxStream    = 16 << 20 // one stream, inflated
	maxInflated  = 64 << 20 // all streams together, inflated
	maxTokens    = 8_000_000
	maxDepth     = 40
	maxFormDepth = 6
	maxCMap      = 200_000
)

// Errors a caller may want to name.
var (
	ErrNotPDF    = errors.New("not a PDF")
	ErrTooLarge  = fmt.Errorf("larger than %d MB", MaxFile>>20)
	ErrEncrypted = errors.New("the PDF is encrypted")
	ErrNoText    = errors.New("no readable text in the PDF (a scan, or fonts that can't be read)")
	errLimit     = errors.New("the PDF is more complex than is read")
)

// Result is what was read.
type Result struct {
	Text  string
	Pages int
	// Partial is why some of the file was not read, or "".
	Partial string
}

// IsPDF reports whether b starts like a PDF. The header may follow a little
// junk, as readers have always allowed.
func IsPDF(b []byte) bool {
	return bytes.Contains(b[:min(len(b), 1024)], []byte("%PDF-"))
}

// Text reads a PDF's text in the order the file writes it, which for a
// document a word processor exported is reading order, table cell by table
// cell. Hashes a narrow column wrapped are put back together (see joinHashes).
func Text(data []byte) (res Result, err error) {
	// The parser is bounds-checked and fuzzed. A bug left in it must cost
	// one attachment, not the day's digest.
	defer func() {
		if r := recover(); r != nil {
			res, err = Result{}, errors.New("the PDF could not be parsed")
		}
	}()
	if len(data) > MaxFile {
		return Result{}, ErrTooLarge
	}
	if !IsPDF(data) {
		return Result{}, ErrNotPDF
	}
	d := &doc{data: data, objs: map[int]object{}, fonts: map[ref]*font{}}
	if err := d.load(); err != nil {
		return Result{}, err
	}
	out := &writer{}
	pages, err := d.pages()
	if err != nil {
		return Result{}, err
	}
	var partial []string
	if len(pages) > maxPages {
		partial = append(partial, fmt.Sprintf("only the first %d of %d pages were read", maxPages, len(pages)))
		pages = pages[:maxPages]
	}
	bad := 0
	for _, p := range pages {
		if err := d.page(p, out); err != nil {
			if errors.Is(err, errLimit) {
				return Result{}, err
			}
			bad++
		}
		out.newline()
		if out.full {
			break
		}
	}
	if bad > 0 {
		partial = append(partial, fmt.Sprintf("%d page(s) could not be read", bad))
	}
	if out.unreadable > 0 {
		partial = append(partial, "some text is in a font that can't be read")
	}
	if out.full {
		partial = append(partial, fmt.Sprintf("only the first %d KB of text was kept", MaxText>>10))
	}
	text := joinHashes(out.b.String())
	if strings.TrimSpace(text) == "" {
		return Result{}, ErrNoText
	}
	return Result{Text: text, Pages: len(pages), Partial: strings.Join(partial, "; ")}, nil
}

// joinHashes puts back together a file hash that a narrow table column
// wrapped. The pieces are lines of nothing but hex digits, one after another.
// They are joined only when they add up to exactly an MD5, SHA-1 or SHA-256,
// and only when they look wrapped: every line but the last about as long as
// the first, and the last no longer. Anything else is left as it was.
func joinHashes(text string) string {
	lines := strings.Split(text, "\n")
	out := make([]string, 0, len(lines))
	for i := 0; i < len(lines); {
		n := hashRun(lines[i:])
		if n < 2 {
			out = append(out, lines[i])
			i++
			continue
		}
		var b strings.Builder
		for _, l := range lines[i : i+n] {
			b.WriteString(strings.TrimSpace(l))
		}
		i += n
		// The next cell usually says what kind of hash it is and what file it
		// belongs to. On the same line, it describes the hash to whoever
		// reads a sighting of it.
		if i < len(lines) && hashLabel.MatchString(lines[i]) {
			b.WriteString(" " + strings.TrimSpace(lines[i]))
			i++
		}
		out = append(out, b.String())
	}
	return strings.Join(out, "\n")
}

var hashLabel = regexp.MustCompile(`(?i)^\s*(?:SHA-?(?:1|256)|MD-?5)\b`)

const (
	maxHashLines = 8
	wrapSlack    = 6 // digits and letters differ in width, so lines differ in length
)

// hashRun is how many of the first lines make one wrapped hash, or 0.
func hashRun(lines []string) int {
	first, total, best := 0, 0, 0
	for i := 0; i < len(lines) && i < maxHashLines; i++ {
		l := strings.TrimSpace(lines[i])
		if !isHex(l) {
			break
		}
		if i == 0 {
			first = len(l)
			if isHashLen(first) {
				return 0 // whole already
			}
		} else if len(l) > first+wrapSlack {
			break
		}
		total += len(l)
		if total > 64 {
			break
		}
		if i > 0 && isHashLen(total) {
			best = i + 1
		}
		if len(l) < first-wrapSlack {
			break // a short line ends the cell
		}
	}
	return best
}

func isHashLen(n int) bool { return n == 32 || n == 40 || n == 64 }

func isHex(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i] | 0x20
		if (s[i] < '0' || s[i] > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
