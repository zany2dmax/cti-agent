// Package mailbrief is the personal mail assistant: the daily rollup of a
// Proton mailbox (the mailbrief lane) and the junk cleanup that follows it
// (the mailclean lane).
//
// # THE SHAPE
//
// Each morning cti-mailbrief reads what the proton intake read, sorts every new
// message into one of five categories, mails the owner one rollup, and records
// what it listed in the seen log. cti-mailclean reads that log and moves what
// the rollup called Junk, once the owner has had a day to see it, into one
// folder. Nothing is ever deleted.
//
// # WHO DECIDES
//
// Code first: the owner's own lists (MAILBRIEF_VIP, MAILBRIEF_KNOWN) and the
// fleet's own mail are decided before any model is asked. Then a model with no
// tools reads each message and answers a category and one line. Code checks
// the answer and can only make it more careful: a sender the owner listed is
// never Junk, a message the model could not sort is never Junk, and an answer
// that is not one of the five is not an answer. A prompt injection in a
// message can, at worst, mis-sort that one message, which the owner sees in
// the rollup before anything is moved.
//
// # TWO FILES, ONE WRITER EACH
//
// The seen log (state/mailbrief-seen.json) is written only by cti-mailbrief;
// the moves log (state/mailclean-moves.json) only by cti-mailclean. Each reads
// the other's. The seen log is the mailclean lane's only authority to move a
// message, the way the processed-message log is the Graph mailbox cleanup's.
package mailbrief

import (
	"errors"
	"fmt"
	"net/mail"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/zany2dmax/cti-agent/internal/protonintake"
	"github.com/zany2dmax/cti-agent/internal/statefile"
)

// Category is where a message goes in the rollup.
type Category string

// The five categories, in the rollup's order.
const (
	NeedsYou   Category = "needs_you"
	NeedsReply Category = "needs_reply"
	WorthALook Category = "worth_a_look"
	Routine    Category = "routine"
	Junk       Category = "junk"
)

// Categories lists them in the rollup's order.
var Categories = []Category{NeedsYou, NeedsReply, WorthALook, Routine, Junk}

// Valid reports whether c is one of the five.
func (c Category) Valid() bool {
	for _, k := range Categories {
		if c == k {
			return true
		}
	}
	return false
}

// Title is the category's heading in the rollup.
func (c Category) Title() string {
	switch c {
	case NeedsYou:
		return "Needs you"
	case NeedsReply:
		return "Needs a reply"
	case WorthALook:
		return "Worth a look"
	case Routine:
		return "Routine"
	case Junk:
		return "Junk"
	}
	return "Not sorted"
}

// Lists are the owner's sender lists. An entry is an address
// (someone@example.com) or a whole domain (@example.com).
type Lists struct {
	VIP   []string // always Needs you, never Junk, never moved
	Known []string // never Junk, never moved
}

// ParseList splits a comma- or space-separated list into lower-case entries,
// refusing what is neither an address nor @domain.
func ParseList(name, raw string) ([]string, error) {
	var out []string
	for _, f := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || unicode.IsSpace(r) }) {
		f = strings.ToLower(strings.TrimSpace(f))
		if f == "" {
			continue
		}
		if !entryRE.MatchString(f) {
			return nil, fmt.Errorf("%s: %q is neither an address nor @domain", name, f)
		}
		out = append(out, f)
	}
	return out, nil
}

var entryRE = regexp.MustCompile(`^([a-z0-9._%+\-]+)?@[a-z0-9.\-]+\.[a-z]{2,}$`)

// match reports whether addr is on list.
func match(list []string, addr string) bool {
	addr = strings.ToLower(addr)
	_, domain, ok := strings.Cut(addr, "@")
	if !ok {
		return false
	}
	for _, e := range list {
		if e == addr || e == "@"+domain {
			return true
		}
	}
	return false
}

// IsVIP and IsKnown say whether a sender is on the owner's lists.
func (l Lists) IsVIP(addr string) bool   { return match(l.VIP, addr) }
func (l Lists) IsKnown(addr string) bool { return match(l.VIP, addr) || match(l.Known, addr) }

// Sender splits a From header into a display name and a lower-case address.
// A From that does not parse gives the raw text as the name and no address.
func Sender(from string) (name, addr string) {
	a, err := mail.ParseAddress(from)
	if err != nil {
		return oneLine(from, 80), ""
	}
	return oneLine(a.Name, 80), strings.ToLower(a.Address)
}

// Domain is an address's domain.
func Domain(addr string) string {
	_, d, _ := strings.Cut(addr, "@")
	return d
}

// ---- the seen log -----------------------------------------------------------

// SeenVersion is the seen log's format.
const SeenVersion = 1

// Retention: entries older than this are dropped from both logs.
const Retention = 30 * 24 * time.Hour

// Seen is the seen log: every message a rollup listed.
type Seen struct {
	Version int `json:"version"`
	// LastRollup is when the last rollup went out: moves since then are
	// listed in the next one.
	LastRollup time.Time         `json:"last_rollup"`
	Entries    map[string]Listed `json:"entries"`
}

// Listed is one message as a rollup listed it.
type Listed struct {
	Listed   time.Time `json:"listed"` // when the rollup that listed it went out
	Category Category  `json:"category"`
	From     string    `json:"from"`    // the sender's address
	Subject  string    `json:"subject"` // clipped, for the moves list
	Phishing bool      `json:"phishing,omitempty"`
}

var protonIDRE = regexp.MustCompile(`^proton:[0-9]{1,10}:[0-9]{1,10}$`)

// Validate checks the log. now bounds the dates.
func (s *Seen) Validate(now time.Time) error {
	if s.Version != SeenVersion {
		return fmt.Errorf("seen log version %d, want %d", s.Version, SeenVersion)
	}
	if s.LastRollup.After(now.Add(time.Hour)) {
		return errors.New("seen log: last rollup is in the future")
	}
	if len(s.Entries) > 20000 {
		return errors.New("seen log: too many entries")
	}
	for id, e := range s.Entries {
		if !protonIDRE.MatchString(id) {
			return fmt.Errorf("seen log: bad id %q", oneLine(id, 40))
		}
		if e.Listed.IsZero() || e.Listed.After(now.Add(time.Hour)) {
			return fmt.Errorf("seen log: %s has a bad date", id)
		}
		if !e.Category.Valid() {
			return fmt.Errorf("seen log: %s has a bad category", id)
		}
		if len(e.From) > 320 || len(e.Subject) > 200 || strings.ContainsAny(e.From+e.Subject, "\r\n\x00") {
			return fmt.Errorf("seen log: %s has a bad sender or subject", id)
		}
	}
	return nil
}

// ReadSeen reads the seen log. A missing file is an empty log; a damaged one
// is an error (the mailclean lane must not guess what the owner saw).
func ReadSeen(path string, now time.Time) (Seen, error) {
	s := Seen{Version: SeenVersion, Entries: map[string]Listed{}}
	err := statefile.Read(path, &s, statefile.Options{Validate: func() error { return s.Validate(now) }})
	if errors.Is(err, os.ErrNotExist) {
		return Seen{Version: SeenVersion, Entries: map[string]Listed{}}, nil
	}
	if err != nil {
		return Seen{}, err
	}
	if s.Entries == nil {
		s.Entries = map[string]Listed{}
	}
	return s, nil
}

// WriteSeen prunes entries past Retention and writes the log.
func WriteSeen(path string, s Seen, now time.Time) error {
	for id, e := range s.Entries {
		if now.Sub(e.Listed) > Retention {
			delete(s.Entries, id)
		}
	}
	return statefile.Write(path, &s, statefile.Options{Validate: func() error { return s.Validate(now) }})
}

// ---- the moves log ----------------------------------------------------------

// MovesVersion is the moves log's format.
const MovesVersion = 1

// What cti-mailclean did with a message.
const (
	Moved = "moved" // into the junk folder
	Kept  = "kept"  // left where it was, for good: see Why
	Gone  = "gone"  // no longer in the folder (the owner moved or deleted it)
)

// Moves is the moves log.
type Moves struct {
	Version int             `json:"version"`
	Entries map[string]Move `json:"entries"`
}

// Move is one decision.
type Move struct {
	At      time.Time `json:"at"`
	Outcome string    `json:"outcome"`
	Why     string    `json:"why,omitempty"`
	Folder  string    `json:"folder,omitempty"` // where it went
	From    string    `json:"from"`
	Subject string    `json:"subject"`
}

// Validate checks the log.
func (m *Moves) Validate(now time.Time) error {
	if m.Version != MovesVersion {
		return fmt.Errorf("moves log version %d, want %d", m.Version, MovesVersion)
	}
	if len(m.Entries) > 20000 {
		return errors.New("moves log: too many entries")
	}
	for id, e := range m.Entries {
		if !protonIDRE.MatchString(id) {
			return fmt.Errorf("moves log: bad id %q", oneLine(id, 40))
		}
		if e.At.IsZero() || e.At.After(now.Add(time.Hour)) {
			return fmt.Errorf("moves log: %s has a bad date", id)
		}
		if e.Outcome != Moved && e.Outcome != Kept && e.Outcome != Gone {
			return fmt.Errorf("moves log: %s has a bad outcome", id)
		}
		if len(e.From)+len(e.Subject)+len(e.Why)+len(e.Folder) > 1000 ||
			strings.ContainsAny(e.From+e.Subject+e.Why+e.Folder, "\r\n\x00") {
			return fmt.Errorf("moves log: %s has a bad field", id)
		}
	}
	return nil
}

// ReadMoves reads the moves log; a missing file is an empty log.
func ReadMoves(path string, now time.Time) (Moves, error) {
	m := Moves{Version: MovesVersion, Entries: map[string]Move{}}
	err := statefile.Read(path, &m, statefile.Options{Validate: func() error { return m.Validate(now) }})
	if errors.Is(err, os.ErrNotExist) {
		return Moves{Version: MovesVersion, Entries: map[string]Move{}}, nil
	}
	if err != nil {
		return Moves{}, err
	}
	if m.Entries == nil {
		m.Entries = map[string]Move{}
	}
	return m, nil
}

// WriteMoves prunes entries past Retention and writes the log.
func WriteMoves(path string, m Moves, now time.Time) error {
	for id, e := range m.Entries {
		if now.Sub(e.At) > Retention {
			delete(m.Entries, id)
		}
	}
	return statefile.Write(path, &m, statefile.Options{Validate: func() error { return m.Validate(now) }})
}

// MovedSince is what was moved after t, oldest first.
func (m Moves) MovedSince(t time.Time) []Move {
	var out []Move
	for _, e := range m.Entries {
		if e.Outcome == Moved && e.At.After(t) {
			out = append(out, e)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].At.Before(out[j].At) })
	return out
}

// ---- candidates for the cleanup ---------------------------------------------

// Candidate is a message the cleanup may move.
type Candidate struct {
	ID          string
	UIDValidity uint32
	UID         uint32
	Listed      Listed
}

// Candidates are the messages the cleanup may move now: listed as Junk by a
// rollup that went out at least wait ago, not already decided, and from a
// sender that is not on the owner's lists today (a sender added since the
// rollup is respected). Oldest first, at most max.
func Candidates(s Seen, m Moves, l Lists, wait time.Duration, max int, now time.Time) []Candidate {
	var out []Candidate
	for id, e := range s.Entries {
		if e.Category != Junk || now.Sub(e.Listed) < wait {
			continue
		}
		if _, done := m.Entries[id]; done {
			continue
		}
		if e.From != "" && l.IsKnown(e.From) {
			continue
		}
		var v, u uint32
		if _, err := fmt.Sscanf(id, "proton:%d:%d", &v, &u); err != nil || u == 0 {
			continue
		}
		out = append(out, Candidate{ID: id, UIDValidity: v, UID: u, Listed: e})
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Listed.Listed.Equal(out[j].Listed.Listed) {
			return out[i].Listed.Listed.Before(out[j].Listed.Listed)
		}
		return out[i].ID < out[j].ID
	})
	if max > 0 && len(out) > max {
		out = out[:max]
	}
	return out
}

// ---- helpers ----------------------------------------------------------------

// oneLine makes s one line of at most n runes, without control characters.
func oneLine(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		if unicode.IsControl(r) || r == utf8.RuneError || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return -1
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if utf8.RuneCountInString(s) > n {
		r := []rune(s)
		s = string(r[:n-1]) + "…"
	}
	return s
}

// OneLine is oneLine for the commands.
func OneLine(s string, n int) string { return oneLine(s, n) }

// The intake's message, re-exported so the commands read one name.
type Message = protonintake.Message
