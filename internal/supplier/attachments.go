package supplier

import (
	"context"
	"fmt"
	"strings"
	"unicode"

	"github.com/zany2dmax/cti-agent/internal/graph"
)

// Attachment is what the lane knows about a file before deciding to open it.
type Attachment struct {
	ID          string
	Name        string
	ContentType string
	Size        int64
	Inline      bool
	IsFile      bool
}

// Source is where attachments come from. It is an interface so the one rule
// that matters - the tax and bank files are never opened - is tested against a
// fake that records every download.
type Source interface {
	Attachments(ctx context.Context, messageID string) ([]Attachment, error)
	Content(ctx context.Context, messageID, attachmentID string, maxBytes int64) ([]byte, error)
}

// GraphSource reads a mailbox's attachments through Graph, read-only.
type GraphSource struct {
	Client  *graph.Client
	Mailbox string
}

func (g GraphSource) Attachments(ctx context.Context, messageID string) ([]Attachment, error) {
	infos, err := g.Client.Attachments(ctx, g.Mailbox, messageID)
	if err != nil {
		return nil, err
	}
	out := make([]Attachment, len(infos))
	for i, a := range infos {
		out[i] = Attachment{ID: a.ID, Name: a.Name, ContentType: a.ContentType, Size: a.Size, Inline: a.Inline, IsFile: a.IsFile}
	}
	return out, nil
}

func (g GraphSource) Content(ctx context.Context, messageID, attachmentID string, maxBytes int64) ([]byte, error) {
	return g.Client.AttachmentContent(ctx, g.Mailbox, messageID, attachmentID, maxBytes)
}

// Policy decides which attachments may be opened. The default reads .xlsx
// files only, so the scanned W-9 and bank PDFs (tax ids and account numbers)
// are never fetched at all, and a spreadsheet that is named like a tax or bank
// form is refused as well.
type Policy struct {
	// Exts are the file extensions that may be read, lowercase with the dot.
	// Empty means ".xlsx".
	Exts []string
	// MaxBytes is the largest file to download. Zero means 2 MiB; a real form
	// is about 50 KB.
	MaxBytes int64
}

func (p Policy) exts() []string {
	if len(p.Exts) == 0 {
		return []string{".xlsx"}
	}
	return p.Exts
}

func (p Policy) max() int64 {
	if p.MaxBytes <= 0 {
		return 2 << 20
	}
	return p.MaxBytes
}

// sensitiveWords are words that mark a file as a tax or bank document. They are
// matched as whole words of the file name, so "first" is not "irs".
var sensitiveWords = map[string]bool{
	"w9": true, "bank": true, "banking": true, "routing": true,
	"void": true, "voided": true, "tax": true, "irs": true, "ach": true,
}

// foldName maps the look-alikes of ASCII in a file name to ASCII before the
// name is matched against sensitiveWords. A name written with a Unicode
// hyphen (U+2010) between "w" and "9", or with fullwidth letters for "bank",
// passed the filter, and the tax or bank spreadsheet was downloaded and
// parsed (Prime threat 14508214). The fold is explicit, because the module
// takes no dependencies (so no NFKC from golang.org/x/text):
//
//   - every Unicode dash (category Pd) and the minus signs become "-";
//   - every Unicode space (category Zs) becomes " ";
//   - invisible format characters (category Cf: zero-width space, joiners,
//     soft hyphen) are removed, so "ba<ZWSP>nk" is "bank";
//   - fullwidth ASCII (U+FF01 to U+FF5E) becomes the ASCII it stands for;
//   - accented Latin letters (Latin-1 Supplement and Latin Extended-A) become
//     their base letters, and combining marks are dropped, so a name typed
//     "Jos\u00e9" or saved by a Mac as "Jose\u0301" reads as "Jose", and an
//     accent cannot hide "bank".
//
// The second result is false when a letter, digit or mark that is not ASCII
// is left after the fold (Cyrillic, Greek, mathematical letters and the like),
// and Readable refuses such a name: a Cyrillic a (U+0430) in "bank" cannot be
// told from the Latin one by a fold this small. A form that is not opened
// costs a person a look; a bank form that is opened is the leak.
func foldName(name string) (string, bool) {
	clean := true
	var b strings.Builder
	for _, r := range name {
		switch {
		case r < 0x80:
			b.WriteRune(r)
		case unicode.Is(unicode.Pd, r), r == '\u2212', r == '\u2796', r == '\ufe63':
			b.WriteByte('-')
		case unicode.Is(unicode.Zs, r):
			b.WriteByte(' ')
		case unicode.Is(unicode.Cf, r), unicode.Is(unicode.Mn, r):
			// invisible, or an accent combined with the letter before it
		case r >= 0xFF01 && r <= 0xFF5E:
			b.WriteRune(r - 0xFEE0)
		case r >= 0xC0 && r < 0x180 && latinFold[r-0xC0] != "":
			b.WriteString(latinFold[r-0xC0])
		default:
			if unicode.IsLetter(r) || unicode.IsNumber(r) || unicode.IsMark(r) {
				clean = false
			}
			b.WriteRune(r)
		}
	}
	return b.String(), clean
}

// latinFold is the base ASCII of each letter from U+00C0 to U+017F (Latin-1
// Supplement and Latin Extended-A); "" for the two signs among them.
var latinFold = [0x180 - 0xC0]string{
	"A", "A", "A", "A", "A", "A", "AE", "C", "E", "E", "E", "E", "I", "I", "I", "I", // U+00C0
	"D", "N", "O", "O", "O", "O", "O", "", "O", "U", "U", "U", "U", "Y", "TH", "ss", // U+00D0
	"a", "a", "a", "a", "a", "a", "ae", "c", "e", "e", "e", "e", "i", "i", "i", "i", // U+00E0
	"d", "n", "o", "o", "o", "o", "o", "", "o", "u", "u", "u", "u", "y", "th", "y", // U+00F0
	"A", "a", "A", "a", "A", "a", "C", "c", "C", "c", "C", "c", "C", "c", "D", "d", // U+0100
	"D", "d", "E", "e", "E", "e", "E", "e", "E", "e", "E", "e", "G", "g", "G", "g", // U+0110
	"G", "g", "G", "g", "H", "h", "H", "h", "I", "i", "I", "i", "I", "i", "I", "i", // U+0120
	"I", "i", "IJ", "ij", "J", "j", "K", "k", "k", "L", "l", "L", "l", "L", "l", "L", // U+0130
	"l", "L", "l", "N", "n", "N", "n", "N", "n", "n", "N", "n", "O", "o", "O", "o", // U+0140
	"O", "o", "OE", "oe", "R", "r", "R", "r", "R", "r", "S", "s", "S", "s", "S", "s", // U+0150
	"S", "s", "T", "t", "T", "t", "T", "t", "U", "u", "U", "u", "U", "u", "U", "u", // U+0160
	"U", "u", "U", "u", "W", "w", "Y", "y", "Y", "Z", "z", "Z", "z", "Z", "z", "s", // U+0170
}

// words splits a file name into lowercase words, with "w-9", "w 9" and "w_9"
// all becoming "w9". The name is folded first (see foldName).
func words(name string) []string {
	folded, _ := foldName(name)
	n := strings.ToLower(folded)
	for _, sep := range []string{"w-9", "w 9", "w_9"} {
		n = strings.ReplaceAll(n, sep, "w9")
	}
	return strings.FieldsFunc(n, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
}

// Readable reports whether an attachment may be opened, and if not, why.
func (p Policy) Readable(a Attachment) (bool, string) {
	switch {
	case !a.IsFile:
		return false, "not a file attachment"
	case a.Inline:
		return false, "inline image"
	}
	ext := ""
	if i := strings.LastIndex(a.Name, "."); i >= 0 {
		ext = strings.ToLower(a.Name[i:])
	}
	ok := false
	for _, e := range p.exts() {
		if ext == e {
			ok = true
		}
	}
	if !ok {
		return false, "type not read"
	}
	for _, w := range words(a.Name) {
		if sensitiveWords[w] {
			return false, "named like a tax or bank form"
		}
	}
	if _, clean := foldName(a.Name); !clean {
		return false, "named with letters that cannot be checked against the tax and bank words"
	}
	if a.Size > p.max() {
		return false, "too large"
	}
	return true, ""
}

// maxFormsPerMessage is the most spreadsheets opened from one message. A real
// request carries one form; the limit keeps a message with fifty from costing
// fifty downloads and parses.
const maxFormsPerMessage = 4

// maxFormsPerThread is the most spreadsheets opened from one thread in one run.
const maxFormsPerThread = 8

// Skipped is an attachment that was not opened, and why. Names are kept so the
// lane can say what it left alone.
type Skipped struct {
	Name   string
	Reason string
}

// FormRead is one readable attachment and what came of reading it as a form.
type FormRead struct {
	Name string
	Form Form
	// Err is set when the file was opened but is not a supplier form (or could
	// not be downloaded). The lane treats the request as having no readable form.
	Err error
}

// ReadForms lists a message's attachments, opens only those Policy allows, and
// reads each as a supplier form. Content is requested for no other attachment:
// this is the only path from a message to attachment bytes.
func ReadForms(ctx context.Context, src Source, p Policy, messageID string) ([]FormRead, []Skipped, error) {
	atts, err := src.Attachments(ctx, messageID)
	if err != nil {
		return nil, nil, fmt.Errorf("listing attachments: %w", err)
	}
	var reads []FormRead
	var skipped []Skipped
	opened := 0
	for _, a := range atts {
		if ok, why := p.Readable(a); !ok {
			if why != "inline image" { // signature images are noise, not a decision
				skipped = append(skipped, Skipped{Name: a.Name, Reason: why})
			}
			continue
		}
		if opened >= maxFormsPerMessage {
			skipped = append(skipped, Skipped{Name: a.Name, Reason: "too many spreadsheets on one message"})
			continue
		}
		opened++
		data, err := src.Content(ctx, messageID, a.ID, p.max())
		if err != nil {
			reads = append(reads, FormRead{Name: a.Name, Err: err})
			continue
		}
		f, err := Parse(data)
		reads = append(reads, FormRead{Name: a.Name, Form: f, Err: err})
	}
	return reads, skipped, nil
}
