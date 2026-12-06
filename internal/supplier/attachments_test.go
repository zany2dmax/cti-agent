package supplier

import (
	"context"
	"errors"
	"testing"

	"github.com/zany2dmax/cti-agent/internal/xlsx/xlsxtest"
)

// fakeSource records every download, so a test can say which files were opened.
type fakeSource struct {
	atts    []Attachment
	content map[string][]byte
	opened  []string
}

func (f *fakeSource) Attachments(context.Context, string) ([]Attachment, error) { return f.atts, nil }

func (f *fakeSource) Content(_ context.Context, _, id string, _ int64) ([]byte, error) {
	f.opened = append(f.opened, id)
	b, ok := f.content[id]
	if !ok {
		return nil, errors.New("no such attachment")
	}
	return b, nil
}

func file(id, name string, size int64) Attachment {
	return Attachment{ID: id, Name: name, Size: size, IsFile: true}
}

func TestOnlyTheFormIsEverDownloaded(t *testing.T) {
	form := workbook(t, completeForm)
	src := &fakeSource{
		atts: []Attachment{
			file("form", "New Supplier Form 02.01.26 (1).xlsx", 47000),
			file("w9pdf", "2026 Example W-9 (2).pdf", 438000),
			file("w9xlsx", "Example W9.xlsx", 20000),
			file("w9dash", "w-9_example.xlsx", 20000),
			file("bank", "Example Banking Remit Instructions.pdf", 476000),
			file("bankx", "Banking Info.xlsx", 20000),
			file("void", "voided check.xlsx", 20000),
			file("big", "Another Supplier Form.xlsx", 50<<20),
			{ID: "logo", Name: "image001.png", Size: 3000, Inline: true, IsFile: true},
			{ID: "msg", Name: "forwarded.xlsx", IsFile: false},
			file("doc", "terms.docx", 1000),
		},
		content: map[string][]byte{"form": form},
	}
	reads, skipped, err := ReadForms(context.Background(), src, Policy{}, "m1")
	if err != nil {
		t.Fatal(err)
	}
	if len(src.opened) != 1 || src.opened[0] != "form" {
		t.Fatalf("downloaded %v, want only the form", src.opened)
	}
	if len(reads) != 1 || reads[0].Err != nil || reads[0].Form.Name != "Example Geo Services, Inc." {
		t.Fatalf("reads = %+v", reads)
	}
	// Everything but the form and the inline image is reported as left alone.
	if len(skipped) != 9 {
		t.Errorf("skipped %d, want 9: %+v", len(skipped), skipped)
	}
	for _, s := range skipped {
		if s.Name == "image001.png" {
			t.Error("an inline signature image was reported as a decision")
		}
	}
}

func TestAWordInsideAnotherWordIsNotATaxForm(t *testing.T) {
	p := Policy{}
	for _, name := range []string{"First Choice Supplier Form.xlsx", "Banksia Landscaping Form.xlsx", "Tax-Free Supplies Form.xlsx"} {
		ok, why := p.Readable(file("x", name, 1000))
		want := name != "Tax-Free Supplies Form.xlsx" // "tax" is a whole word there
		if ok != want {
			t.Errorf("%q readable=%v (%s), want %v", name, ok, why, want)
		}
	}
}

func TestThePolicyCanAllowOtherTypesButNeverASensitiveName(t *testing.T) {
	p := Policy{Exts: []string{".xlsx", ".xlsm"}, MaxBytes: 1000}
	if ok, _ := p.Readable(file("a", "form.xlsm", 500)); !ok {
		t.Error("an allowed type was refused")
	}
	if ok, _ := p.Readable(file("a", "form.xlsm", 5000)); ok {
		t.Error("a file over the size limit was allowed")
	}
	if ok, _ := p.Readable(file("a", "W-9.xlsm", 500)); ok {
		t.Error("a sensitive name was allowed")
	}
}

func TestAFileThatIsNotTheFormIsReportedNotDropped(t *testing.T) {
	other := xlsxtest.Build(t, map[string][][]string{"Budget": {{"a"}}}, []string{"Budget"})
	src := &fakeSource{
		atts:    []Attachment{file("b", "budget.xlsx", 1000), file("gone", "missing.xlsx", 1000)},
		content: map[string][]byte{"b": other},
	}
	reads, _, err := ReadForms(context.Background(), src, Policy{}, "m")
	if err != nil || len(reads) != 2 {
		t.Fatalf("reads %d, err %v", len(reads), err)
	}
	if reads[0].Err == nil || reads[1].Err == nil {
		t.Errorf("a non-form or a failed download looked like a form: %+v", reads)
	}
}

// A message with fifty spreadsheets does not cost fifty downloads and parses.
func TestOnlyAFewSpreadsheetsAreOpenedPerMessage(t *testing.T) {
	src := &fakeSource{content: map[string][]byte{}}
	for i := 0; i < 20; i++ {
		id := "f" + string(rune('a'+i))
		src.atts = append(src.atts, file(id, "Form "+id+".xlsx", 1000))
		src.content[id] = []byte("not a workbook")
	}
	reads, skipped, err := ReadForms(context.Background(), src, Policy{}, "m1")
	if err != nil {
		t.Fatal(err)
	}
	if len(src.opened) != maxFormsPerMessage || len(reads) != maxFormsPerMessage {
		t.Fatalf("opened %d, read %d, want %d", len(src.opened), len(reads), maxFormsPerMessage)
	}
	if len(skipped) != 20-maxFormsPerMessage || skipped[0].Reason != "too many spreadsheets on one message" {
		t.Errorf("skipped = %+v", skipped)
	}
}

// Prime threat 14508214: a Unicode dash, a Unicode space, an invisible
// character or fullwidth letters in a sensitive word no longer slip past the
// filter, and a name with other non-ASCII letters is not opened at all.
func TestUnicodeLookAlikesInANameDoNotHideATaxOrBankForm(t *testing.T) {
	p := Policy{}
	refused := []string{
		"Example W\u20109.xlsx",                              // U+2010 hyphen
		"Example W\u20139.xlsx",                              // en dash
		"Example W\u22129.xlsx",                              // minus sign
		"Example W\u00a09.xlsx",                              // no-break space
		"Example W\u30009.xlsx",                              // ideographic space
		"Example \uff37\uff19.xlsx",                          // fullwidth W9
		"\uff22\uff41\uff4e\uff4b info.xlsx",                 // fullwidth Bank
		"ba\u200bnk info.xlsx",                               // zero-width space inside "bank"
		"Example W\u00ad-9.xlsx",                             // soft hyphen before the dash
		"b\u0430nk info.xlsx",                                // Cyrillic a
		"\U0001d41b\U0001d41a\U0001d427\U0001d424 info.xlsx", // mathematical bold "bank"
	}
	for _, name := range refused {
		if ok, _ := p.Readable(file("x", name, 1000)); ok {
			t.Errorf("%q was allowed", name)
		}
	}
	// Plain names, and punctuation that is not a letter, still read.
	for _, name := range []string{"New Supplier Form 02.01.26 (1).xlsx", "Supplier Form \u2013 final.xlsx", "Form\u00a0v2.xlsx"} {
		if ok, why := p.Readable(file("x", name, 1000)); !ok {
			t.Errorf("%q was refused: %s", name, why)
		}
	}
}

// Accented Latin names are folded, not refused: an accent cannot hide a tax or
// bank word, and a supplier with an accented name still has its form read.
func TestAccentedLatinNamesAreFoldedNotRefused(t *testing.T) {
	p := Policy{}
	for _, name := range []string{"Jos\u00e9 Supplier Form.xlsx", "A\u00f1o Supplier Form.xlsx",
		"Soci\u00e9t\u00e9 Exemple Form.xlsx", "Jose\u0301 Supplier Form.xlsx", "\u0141\u00f3d\u017a Supplies Form.xlsx"} {
		if ok, why := p.Readable(file("x", name, 1000)); !ok {
			t.Errorf("%q was refused: %s", name, why)
		}
	}
	for _, name := range []string{"b\u00e1nk info.xlsx", "ba\u0301nk info.xlsx", "T\u00c0X form.xlsx", "\u0174-9.xlsx"} {
		if ok, _ := p.Readable(file("x", name, 1000)); ok {
			t.Errorf("%q was allowed", name)
		}
	}
	for _, name := range []string{"\u0392ank info.xlsx", "\u0431\u0430\u043d\u043a.xlsx"} { // Greek B, Cyrillic
		if ok, _ := p.Readable(file("x", name, 1000)); ok {
			t.Errorf("%q was allowed", name)
		}
	}
}
