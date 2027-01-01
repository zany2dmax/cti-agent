package main

// The PDFs on threat-intel mail. Some senders put the report, and every
// indicator in it, in a PDF and only a summary in the mail. Its text is added
// to the message before anything reads it, so the CVEs in it reach the digest
// and the rest reaches advisory triage exactly as the mail's own text does.
//
// Only mail from an authenticated sender on TRIAGE_SENDERS has its PDFs
// opened (intelSource), and never the scanner's: this mailbox also gets tax
// forms, bank details and invoices, and those are never fetched. Only PDFs
// are read. Any other file but a picture is named in the brief as not read.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/zany2dmax/cti-agent/internal/cti"
	"github.com/zany2dmax/cti-agent/internal/graph"
	"github.com/zany2dmax/cti-agent/internal/mailbox"
	"github.com/zany2dmax/cti-agent/internal/pdftext"
	"github.com/zany2dmax/cti-agent/internal/protonintake"
	"github.com/zany2dmax/cti-agent/internal/safelog"
	"github.com/zany2dmax/cti-agent/internal/triage"
)

// Bounds on what one message and one run may cost.
const (
	maxPDFsPerMessage = 3
	maxPDFsPerRun     = 40
	attachmentBudget  = 3 * time.Minute
)

// attachmentSource lists and downloads attachments. An interface so the tests
// can show which files were fetched.
type attachmentSource interface {
	Attachments(ctx context.Context, mailbox, messageID string) ([]graph.AttachmentInfo, error)
	AttachmentContent(ctx context.Context, mailbox, messageID, attachmentID string, maxBytes int64) ([]byte, error)
}

// attachmentReader reads the PDFs of one run's messages.
type attachmentReader struct {
	src     attachmentSource
	mailbox string
	intel   []string
	opened  int
}

// wants reports whether a message's attachments may be looked at.
func (r *attachmentReader) wants(msg graph.Message) bool {
	return msg.HasAttachments && !protonintake.IsProton(msg.ID) &&
		!msg.IsAutoReply() && !mailbox.AutoReplySubject(msg.Subject) &&
		!mailbox.ScannerSender(msg.From) && intelSource(msg, r.intel)
}

// read returns the text of a message's PDFs, each under a line naming it, and
// a note for everything that was not read. It never fails the run: a PDF that
// can't be read costs its own text, and the brief says so.
func (r *attachmentReader) read(ctx context.Context, msg graph.Message) (text string, notes []string) {
	atts, err := r.src.Attachments(ctx, r.mailbox, msg.ID)
	if err != nil {
		return "", []string{"the attachments could not be listed, so none was read: " + reason(err)}
	}
	var b strings.Builder
	here := 0
	for _, a := range atts {
		isPDF := strings.HasSuffix(strings.ToLower(strings.TrimSpace(a.Name)), ".pdf") ||
			strings.EqualFold(a.ContentType, "application/pdf")
		if !isPDF && (a.Inline || strings.HasPrefix(strings.ToLower(a.ContentType), "image/")) {
			continue // a signature's logo is not worth a line
		}
		t, note := "", ""
		switch {
		case !a.IsFile || !isPDF:
			note = "only PDFs are read"
		case a.Size > pdftext.MaxFile+pdftext.MaxFile/2: // Graph's size includes its own overhead
			note = pdftext.ErrTooLarge.Error()
		case here >= maxPDFsPerMessage:
			note = fmt.Sprintf("over the cap of %d PDFs per message", maxPDFsPerMessage)
		case r.opened >= maxPDFsPerRun:
			note = fmt.Sprintf("over the cap of %d PDFs per run", maxPDFsPerRun)
		default:
			here++
			r.opened++
			t, note = r.pdf(ctx, msg.ID, a)
		}
		switch {
		case t == "":
			notes = append(notes, fmt.Sprintf("attachment %q was not read: %s", attachmentName(a), note))
			continue
		case note != "":
			notes = append(notes, fmt.Sprintf("attachment %q was read in part: %s", attachmentName(a), note))
		}
		fmt.Fprintf(&b, "\n\nAttachment (PDF) %q:\n%s\n", attachmentName(a), t)
	}
	if b.Len() > 0 && len(msg.BodyText)+b.Len() > triage.MaxAdvisoryBody {
		notes = append(notes, "the message and its attachments are longer than triage reads; the end was left out")
	}
	return b.String(), notes
}

func (r *attachmentReader) pdf(ctx context.Context, messageID string, a graph.AttachmentInfo) (text, note string) {
	data, err := r.src.AttachmentContent(ctx, r.mailbox, messageID, a.ID, pdftext.MaxFile)
	if err != nil {
		return "", "the download failed: " + reason(err)
	}
	res, err := pdftext.Text(data)
	if err != nil {
		return "", reason(err)
	}
	// A catalogue: each CVE is a live scanner lookup, so a list this long
	// would use up the day's lookups.
	if n := len(cti.ExtractCVEs(res.Text)); n > maxCVEsPerMessage {
		return "", fmt.Sprintf("it names %d CVEs, more than %d", n, maxCVEsPerMessage)
	}
	return res.Text, res.Partial
}

func attachmentName(a graph.AttachmentInfo) string {
	return safelog.LineMax(a.Name, 120)
}

func reason(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "out of time"
	}
	return safelog.LineMax(err.Error(), 200)
}
