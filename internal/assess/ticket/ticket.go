// Package ticket is what the assess lane and the Jira step hand each other: the
// month's actions to file (cti-assess --tickets-out, cti-jira
// --assess-tickets), and what became of each (cti-jira --ref-out, cti-assess
// --stamp-tickets).
//
// Counts only, as in the email: finding IDs, severities, counts and short
// summaries with names replaced. The deck itself never goes on a ticket, only
// a link to it, which opens for people who may read that SharePoint site.
package ticket

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/zany2dmax/cti-agent/internal/statefile"
	"github.com/zany2dmax/cti-agent/internal/ticketref"
)

// Schema names the tickets file's format.
const Schema = "cti-assess-tickets/1"

// Bounds on one file: the top list is at most 50 long.
const (
	maxActions  = 50
	MaxFindings = 40 // rows in one ticket's table; the rest are counted
	MaxAdvice   = 8  // the assessor's recommendations shown on one ticket
	maxBytes    = 4 << 20
)

// File is one deck's actions to file.
type File struct {
	Schema    string    `json:"schema"`
	Generated time.Time `json:"generated"`
	Month     string    `json:"month"` // "January 2027"
	Deck      string    `json:"deck"`  // the deck's date: which month a ticket was last told about
	Assessor  string    `json:"assessor"`
	DeckURL   string    `json:"deck_url,omitempty"`
	ByAI      bool      `json:"by_ai,omitempty"` // a model chose the list and wrote Why
	Actions   []Action  `json:"actions"`
}

// Action is one ticket: one piece of work.
type Action struct {
	Slug     string    `json:"slug"` // names the action from month to month; the ticket's own label ends in it
	Place    int       `json:"place"`
	Title    string    `json:"title"`
	Why      string    `json:"why,omitempty"`
	Severity string    `json:"severity,omitempty"` // the worst the assessor gave; "" for none
	Lead     bool      `json:"lead,omitempty"`     // a possible sign of compromise
	Findings []Finding `json:"findings"`
	More     int       `json:"more,omitempty"` // findings past MaxFindings
	Advice   []string  `json:"advice,omitempty"`
}

// Finding is one row of the ticket's table.
type Finding struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Text     string `json:"text"`
	Count    string `json:"count"`
	Change   string `json:"change,omitempty"`
	Now      string `json:"now"` // what CrowdStrike says of it now
}

var reSlug = regexp.MustCompile(`^[a-z][a-z0-9-]{1,40}$`)

// Validate refuses a file the Jira step should not act on.
func (f File) Validate() error {
	if f.Schema != Schema {
		return fmt.Errorf("not a %s file", Schema)
	}
	if f.Deck == "" {
		return errors.New("the deck has no date")
	}
	if len(f.Actions) > maxActions {
		return fmt.Errorf("%d actions, more than %d", len(f.Actions), maxActions)
	}
	if f.DeckURL != "" && SafeDeckURL(f.DeckURL) == "" {
		return errors.New("the deck's link is not a SharePoint address")
	}
	seen := map[string]bool{}
	for _, a := range f.Actions {
		if !reSlug.MatchString(a.Slug) || seen[a.Slug] {
			return errors.New("an action has no valid, unique name")
		}
		seen[a.Slug] = true
		if strings.TrimSpace(a.Title) == "" || len(a.Findings) == 0 || len(a.Findings) > MaxFindings || len(a.Advice) > MaxAdvice {
			return fmt.Errorf("action %s has no title, no findings, or too many", a.Slug)
		}
	}
	return nil
}

// Hash is what a ticket was last told: a new deck changes it, and so does an
// edit to this one. CrowdStrike's readings are left out, since they move every
// day and a second run on the same deck must not comment again.
func (f File) Hash(a Action) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "deck=%s\nseverity=%s\n", f.Deck, a.Severity)
	for _, x := range a.Findings {
		_, _ = fmt.Fprintf(h, "%q %q %q %q\n", x.ID, x.Severity, x.Text, x.Count)
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// Read reads and checks a tickets file.
func Read(path string) (File, error) {
	var f File
	err := statefile.Read(path, &f, statefile.Options{MaxBytes: maxBytes, Validate: func() error { return f.Validate() }})
	return f, err
}

// Write writes one (0600).
func Write(path string, f File) error {
	return statefile.Write(path, f, statefile.Options{MaxBytes: maxBytes, Validate: func() error { return f.Validate() }})
}

// SafeDeckURL is a deck's web address if it is https on SharePoint and holds
// nothing that could end a link in HTML or in Jira's markup, else "".
func SafeDeckURL(s string) string {
	if len(s) > 2000 || strings.ContainsAny(s, "|[]{}<>\"'\\`^ ") {
		return ""
	}
	for _, r := range s {
		if r <= 0x20 || r >= 0x7f {
			return ""
		}
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Port() != "" ||
		!strings.HasSuffix(strings.ToLower(u.Hostname()), ".sharepoint.com") {
		return ""
	}
	return s
}

// Refs is what the Jira step did with each action, by its slug.
type Refs struct {
	Actions map[string]ticketref.Ref `json:"actions"`
}

// ReadRefs reads the Jira step's --ref-out file.
func ReadRefs(path string) (*Refs, error) {
	var r Refs
	err := statefile.Read(path, &r, statefile.Options{MaxBytes: maxBytes, Validate: func() error {
		for k := range r.Actions {
			if !reSlug.MatchString(k) {
				return errors.New("the ticket refs name an action that is not one")
			}
		}
		return nil
	}})
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// Unknown is what the email says when the Jira step did not report.
const Unknown = "status unavailable"

// Words is an action's ticket in a few words, for the email. r is nil when the
// Jira step said nothing of it.
func Words(r *ticketref.Ref) string {
	if r == nil {
		return Unknown
	}
	k := r.SafeKey()
	switch r.Action {
	case "created":
		return k + " filed"
	case "commented":
		return k + " updated" + r.SafeStatus()
	case "resolved-earlier":
		return k + " closed since this deck"
	case "would-create":
		return "would be filed (rehearsal)"
	case "would-comment":
		return k + " would be updated (rehearsal)"
	case "gate-closed":
		return strings.TrimSpace(k + " not written: the Jira write gate is closed")
	case "error":
		if k != "" {
			return k + " NOT updated: " + r.SafeNote()
		}
		return "NOT filed: " + r.SafeNote()
	}
	if k == "" {
		return Unknown
	}
	return k + r.SafeStatus()
}
