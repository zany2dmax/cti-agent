// Package protonintake is the hand-off between the proton lane and the
// digest: the mail cti-proton read from a Proton mailbox through Proton Mail
// Bridge, as text, in one state file the digest reads.
//
// # WHY A FILE, NOT A CALL
//
// The digest could have read Bridge itself, but then its unit would hold the
// Bridge password, and a Bridge that is down would be the digest's failure.
// As a lane of its own, the proton lane holds that credential (as do the
// personal mail lanes, which are not the digest), it fails on its own (with its own alert), and the digest reads
// a file: when the file is missing or stale the digest says so and goes on
// with the Graph mailbox.
//
// # WHAT THE DIGEST MAY AND MAY NOT DO WITH IT
//
// A message here is outside mail, as untrusted as any in the Graph mailbox.
// It goes through the same checks: a sender is believed only when Proton
// authenticated it (Authentication-Results, see Parse), the same triage
// rules, the same caps. Its ID starts with "proton:", and the digest leaves
// such messages out of the processed-message log: that log is the mailbox
// cleanup's authority to move Graph mail, and these are not Graph mail. The
// digest never moves or changes Proton mail.
package protonintake

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/zany2dmax/cti-agent/internal/graph"
	"github.com/zany2dmax/cti-agent/internal/statefile"
)

// Version is the file format.
const Version = 1

// Limits, enforced when the file is written and again when it is read.
const (
	MaxMessages    = 500
	MaxBodyBytes   = 256 << 10 // as triage.MaxAdvisoryBody: no reader wants more
	MaxSubjectLen  = 1000
	MaxFromLen     = 512
	MaxHeaderLen   = 4000
	MaxFileBytes   = 64 << 20
	MaxFutureSkew  = time.Hour
	IDPrefix       = "proton:"
	DefaultMaxAge  = 26 * time.Hour
	maxFolderLen   = 255
	maxMessageIDLn = 64
)

// File is the state file.
type File struct {
	Version   int       `json:"version"`
	Generated time.Time `json:"generated"`
	Since     time.Time `json:"since"`
	Folder    string    `json:"folder"`
	// Matched is how many messages the server had in the window; Messages
	// holds at most MaxMessages of the newest. Truncated says some were left.
	Matched   int       `json:"matched"`
	Truncated bool      `json:"truncated"`
	Messages  []Message `json:"messages"`
}

// Message is one message, as text.
type Message struct {
	ID       string    `json:"id"` // proton:<uidvalidity>:<uid>
	Received time.Time `json:"received"`
	From     string    `json:"from"`
	Subject  string    `json:"subject"`
	Body     string    `json:"body"`
	// BodyCut: the body was longer than MaxBodyBytes, or the message was
	// bigger than the lane fetches, and only the start is here.
	BodyCut bool `json:"body_cut,omitempty"`
	// The headers the digest's checks read, as graph.Message has them.
	AutoSubmitted        string `json:"auto_submitted,omitempty"`
	AutoResponseSuppress string `json:"auto_response_suppress,omitempty"`
	// AuthResults is Proton's verdict on the sender: the results of the
	// Authentication-Results headers Proton itself added (see Parse), joined
	// with "; ". Empty when there were none.
	AuthResults string `json:"auth_results,omitempty"`
}

var idRE = regexp.MustCompile(`^proton:[0-9]{1,10}:[0-9]{1,10}$`)

// IsProton reports whether a message ID came from this intake.
func IsProton(id string) bool { return strings.HasPrefix(id, IDPrefix) }

// MessageID is the intake's ID for a message: stable while the folder's
// UIDVALIDITY is.
func MessageID(uidValidity, uid uint32) string {
	return fmt.Sprintf("%s%d:%d", IDPrefix, uidValidity, uid)
}

// Validate checks the file against the limits. now bounds the dates.
func (f *File) Validate(now time.Time) error {
	if f.Version != Version {
		return fmt.Errorf("version %d, want %d", f.Version, Version)
	}
	if f.Generated.IsZero() || f.Generated.After(now.Add(MaxFutureSkew)) {
		return errors.New("generated time missing or in the future")
	}
	if len(f.Folder) > maxFolderLen || !clean(f.Folder) {
		return errors.New("bad folder name")
	}
	if len(f.Messages) > MaxMessages {
		return fmt.Errorf("%d messages, over %d", len(f.Messages), MaxMessages)
	}
	if f.Matched < len(f.Messages) {
		return errors.New("matched is less than the messages held")
	}
	seen := map[string]bool{}
	for i, m := range f.Messages {
		switch {
		case !idRE.MatchString(m.ID) || len(m.ID) > maxMessageIDLn:
			return fmt.Errorf("message %d: bad id", i)
		case seen[m.ID]:
			return fmt.Errorf("message %d: duplicate id", i)
		case m.Received.IsZero() || m.Received.After(now.Add(MaxFutureSkew)):
			return fmt.Errorf("message %d: received time missing or in the future", i)
		case len(m.Subject) > MaxSubjectLen || !clean(m.Subject):
			return fmt.Errorf("message %d: bad subject", i)
		case len(m.From) > MaxFromLen || !clean(m.From):
			return fmt.Errorf("message %d: bad sender", i)
		case len(m.Body) > MaxBodyBytes || !utf8.ValidString(m.Body):
			return fmt.Errorf("message %d: body over %d bytes or not UTF-8", i, MaxBodyBytes)
		case len(m.AuthResults) > MaxHeaderLen || !clean(m.AuthResults),
			len(m.AutoSubmitted) > 200 || !clean(m.AutoSubmitted),
			len(m.AutoResponseSuppress) > 200 || !clean(m.AutoResponseSuppress):
			return fmt.Errorf("message %d: bad header field", i)
		}
		seen[m.ID] = true
	}
	return nil
}

// clean is valid UTF-8 with no control characters: a header-like field.
func clean(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// Write validates f and writes it atomically, mode 0600.
func Write(path string, f File, now time.Time) error {
	return statefile.Write(path, &f, statefile.Options{
		MaxBytes: MaxFileBytes,
		Validate: func() error { return f.Validate(now) },
	})
}

// ErrStale is wrapped when the file is older than the caller allows.
var ErrStale = errors.New("the Proton intake is stale")

// Read reads and validates the file, and refuses one generated more than
// maxAge before now: an old file means the proton lane has stopped, and its
// mail would be read again as if it were new.
func Read(path string, now time.Time, maxAge time.Duration) (File, error) {
	var f File
	err := statefile.Read(path, &f, statefile.Options{
		MaxBytes: MaxFileBytes,
		Validate: func() error { return f.Validate(now) },
	})
	if err != nil {
		return File{}, err
	}
	if maxAge > 0 && now.Sub(f.Generated) > maxAge {
		return File{}, fmt.Errorf("%w: written %s ago, at %s (the proton lane has not run since)",
			ErrStale, now.Sub(f.Generated).Round(time.Minute), f.Generated.Format(time.RFC3339))
	}
	return f, nil
}

// Graph is the message as the digest's graph.Message, so it goes through the
// same checks as Graph mail. It is never internal mail (AuthAs is empty) and
// never the fleet's own (SelfSent false: the fleet does not send to Proton).
func (m Message) Graph() graph.Message {
	return graph.Message{
		ID:                    m.ID,
		Subject:               m.Subject,
		ReceivedDateTime:      m.Received,
		From:                  m.From,
		BodyText:              m.Body,
		AutoSubmitted:         m.AutoSubmitted,
		AutoResponseSuppress:  m.AutoResponseSuppress,
		AuthenticationResults: m.AuthResults,
	}
}
