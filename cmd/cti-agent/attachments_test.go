package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/zany2dmax/cti-agent/internal/graph"
)

type fakeFiles struct {
	list    []graph.AttachmentInfo
	data    map[string][]byte
	listErr error
	fetched []string
}

func (f *fakeFiles) Attachments(context.Context, string, string) ([]graph.AttachmentInfo, error) {
	return f.list, f.listErr
}

func (f *fakeFiles) AttachmentContent(_ context.Context, _, _, id string, _ int64) ([]byte, error) {
	f.fetched = append(f.fetched, id)
	if b, ok := f.data[id]; ok {
		return b, nil
	}
	return nil, errors.New("HTTP 500")
}

func testPDF(text string) []byte {
	var b bytes.Buffer
	c := "BT /F1 10 Tf (" + text + ") Tj ET"
	fmt.Fprintf(&b, "%%PDF-1.7\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj 2 0 obj<</Kids[3 0 R]>>endobj "+
		"3 0 obj<</Contents 4 0 R/Resources<</Font<</F1 5 0 R>>>>>>endobj 4 0 obj<</Length %d>>stream\n%s\nendstream endobj "+
		"5 0 obj<</Type/Font/Subtype/TrueType>>endobj trailer<</Root 1 0 R>>", len(c), c)
	return b.Bytes()
}

func pdfInfo(id, name string) graph.AttachmentInfo {
	return graph.AttachmentInfo{ID: id, Name: name, ContentType: "application/pdf", Size: 1000, IsFile: true}
}

func intelMail() graph.Message {
	return graph.Message{ID: "m1", From: "cti@intel.example", Subject: "Early warning", HasAttachments: true,
		AuthenticationResults: "dmarc=pass action=none header.from=intel.example;compauth=pass"}
}

// The mailbox also gets tax forms, bank details and invoices. Nothing is even
// listed unless the message is from an authenticated threat-intel sender.
func TestOnlyIntelSendersHaveTheirPDFsOpened(t *testing.T) {
	r := &attachmentReader{intel: []string{"@intel.example", "@qualys.com"}}
	if !r.wants(intelMail()) {
		t.Fatal("an authenticated intel sender's PDF was not wanted")
	}
	for name, change := range map[string]func(*graph.Message){
		"another sender":  func(m *graph.Message) { m.From = "ap@supplier.example" },
		"a forged sender": func(m *graph.Message) { m.AuthenticationResults = "dmarc=fail header.from=intel.example" },
		"a colleague":     func(m *graph.Message) { m.From = "me@corp.example"; m.AuthAs = "Internal" },
		"the scanner": func(m *graph.Message) {
			m.From = "noreply@qualys.com"
			m.AuthenticationResults = "dmarc=pass header.from=qualys.com"
		},
		"an auto-reply": func(m *graph.Message) { m.Subject = "Automatic reply: Early warning" },
		"no attachment": func(m *graph.Message) { m.HasAttachments = false },
		"Proton mail":   func(m *graph.Message) { m.ID = "proton:1" },
	} {
		m := intelMail()
		change(&m)
		if r.wants(m) {
			t.Errorf("%s: attachments would be opened", name)
		}
	}
}

func TestPDFTextJoinsTheMessageAndTheRestIsNamed(t *testing.T) {
	f := &fakeFiles{data: map[string][]byte{"a": testPDF("C2 at evil[.]example, CVE-2026-1234"), "bad": []byte("%PDF-1.7 junk")},
		list: []graph.AttachmentInfo{
			pdfInfo("a", "report.pdf"),
			{ID: "logo", Name: "logo.png", ContentType: "image/png", Inline: true, IsFile: true},
			{ID: "doc", Name: "iocs.docx", ContentType: "application/msword", IsFile: true},
			{ID: "msg", Name: "forwarded.pdf", IsFile: false},
			pdfInfo("bad", "broken.pdf"),
			pdfInfo("gone", "gone.pdf"),
			pdfInfo("b", "fourth.pdf"),
		}}
	r := &attachmentReader{src: f, mailbox: "box@corp.example"}
	text, notes := r.read(context.Background(), intelMail())
	if !strings.Contains(text, `Attachment (PDF) "report.pdf":`) || !strings.Contains(text, "evil[.]example, CVE-2026-1234") {
		t.Fatalf("text = %q", text)
	}
	if got := strings.Join(f.fetched, " "); got != "a bad gone" {
		t.Errorf("fetched %q", got)
	}
	all := strings.Join(notes, "\n")
	for _, want := range []string{`"iocs.docx" was not read: only PDFs`, `"forwarded.pdf" was not read`, `"broken.pdf" was not read`,
		`"gone.pdf" was not read: the download failed`, `"fourth.pdf" was not read: over the cap of 3 PDFs per message`} {
		if !strings.Contains(all, want) {
			t.Errorf("no note %q in\n%s", want, all)
		}
	}
	if len(notes) != 5 || strings.Contains(all, "logo") {
		t.Errorf("notes:\n%s", all)
	}
}

func TestACatalogueIsNotRead(t *testing.T) {
	var b strings.Builder
	for i := 0; i <= maxCVEsPerMessage; i++ {
		fmt.Fprintf(&b, "CVE-2026-%d ", 10000+i)
	}
	r := &attachmentReader{src: &fakeFiles{list: []graph.AttachmentInfo{pdfInfo("a", "all.pdf")}, data: map[string][]byte{"a": testPDF(b.String())}}}
	text, notes := r.read(context.Background(), intelMail())
	if text != "" || len(notes) != 1 || !strings.Contains(notes[0], "it names 301 CVEs") {
		t.Fatalf("text %d bytes, notes %v", len(text), notes)
	}
}

func TestAListingThatFailsIsANoteNotAFailure(t *testing.T) {
	r := &attachmentReader{src: &fakeFiles{listErr: context.DeadlineExceeded}}
	text, notes := r.read(context.Background(), intelMail())
	if text != "" || len(notes) != 1 || !strings.Contains(notes[0], "out of time") {
		t.Fatalf("%q %v", text, notes)
	}
}
