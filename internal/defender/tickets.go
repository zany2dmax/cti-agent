package defender

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/zany2dmax/cti-agent/internal/ticketref"
)

// TICKETS (design section 7, D3, D5, D8)
//
// One Jira ticket per attack path, never per run. cti-defender writes the
// tickets file: every open path at or above the minimum risk (so a ticket
// Jira refused last run is filed this run), and every path that closed this
// run. cti-jira --defender-paths files or updates them, finds each by its own
// label, and writes what it did (--ref-out); cti-defender --stamp-tickets puts
// that in the email before the send.
//
// A path with a CVE on CISA KEV is URGENT (D3: the host is ours by
// definition, since Defender found it in our subscriptions). The ticket is
// commented on only when its hash changes, and the hash covers the same facts
// as "worse": the risk, the KEV CVEs and the vulnerable software.

// TicketsSchema names the tickets file format.
const TicketsSchema = "cti-defender-tickets/1"

// maxTicketPaths bounds the file: far above any real run.
const maxTicketPaths = 500

// TicketsFile is what cti-defender hands cti-jira.
type TicketsFile struct {
	Schema    string         `json:"schema"`
	Generated time.Time      `json:"generated"`
	Open      []TicketPath   `json:"open"`
	Closed    []TicketClosed `json:"closed,omitempty"`
	// KEVUnavailable: no CVE could be checked against KEV, so no path is
	// marked urgent this run; the ticket text says so.
	KEVUnavailable bool `json:"kevUnavailable,omitempty"`
}

// TicketPath is one open path's ticket content.
type TicketPath struct {
	ID       string   `json:"id"`
	Host     string   `json:"host"`
	Headline string   `json:"headline"`
	Risk     string   `json:"risk"`
	Urgent   bool     `json:"urgent"`
	KEV      []string `json:"kev,omitempty"`
	Hash     string   `json:"hash"`
	// Facts are label and value pairs, in the email's order.
	Facts    [][2]string `json:"facts"`
	Software []string    `json:"software,omitempty"`
	More     int         `json:"more,omitempty"`
	Portal   string      `json:"portal,omitempty"`
}

// TicketClosed is a path that closed this run.
type TicketClosed struct {
	ID   string `json:"id"`
	Host string `json:"host"`
	Line string `json:"line"`
}

// Validate refuses a file a bug or an edit could have produced: cti-jira
// writes into Jira from it.
func (t TicketsFile) Validate() error {
	if t.Schema != TicketsSchema {
		return fmt.Errorf("not a %s file", TicketsSchema)
	}
	if len(t.Open)+len(t.Closed) > maxTicketPaths {
		return fmt.Errorf("%d paths, more than %d", len(t.Open)+len(t.Closed), maxTicketPaths)
	}
	seen := map[string]bool{}
	for _, p := range t.Open {
		if !IsGUID(p.ID) || seen[p.ID] {
			return errors.New("an open path has no valid, unique ID")
		}
		seen[p.ID] = true
		if len(p.Facts) > 30 || len(p.Software) > 50 || len(p.KEV) > 5000 {
			return fmt.Errorf("path %s lists too much", p.ID)
		}
	}
	for _, c := range t.Closed {
		if !IsGUID(c.ID) || seen[c.ID] {
			return errors.New("a closed path has no valid, unique ID")
		}
		seen[c.ID] = true
	}
	return nil
}

// ReadTickets reads and checks a tickets file.
func ReadTickets(path string) (TicketsFile, error) {
	// #nosec G304 -- the runner's own file.
	b, err := os.ReadFile(path)
	if err != nil {
		return TicketsFile{}, err
	}
	if len(b) > 8<<20 {
		return TicketsFile{}, errors.New("tickets file is over 8 MiB")
	}
	var t TicketsFile
	if err := json.Unmarshal(b, &t); err != nil {
		return TicketsFile{}, err
	}
	return t, t.Validate()
}

// WriteTickets writes the file 0600.
func WriteTickets(path string, t TicketsFile) error {
	if err := t.Validate(); err != nil {
		return err
	}
	b, err := json.MarshalIndent(t, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

// Tickets builds the tickets file from this run's findings (open paths at
// or above minRisk) and the paths that closed.
func Tickets(findings []Finding, changes []Change, minRisk string, kevUnavailable bool, now time.Time) TicketsFile {
	t := TicketsFile{Schema: TicketsSchema, Generated: now.UTC(), KEVUnavailable: kevUnavailable}
	for i := range findings {
		f := &findings[i]
		if RiskRank(f.Path.Risk) < RiskRank(minRisk) {
			continue
		}
		c := Change{Kind: New, Finding: f, ID: f.Path.ID}
		tp := TicketPath{
			ID: f.Path.ID, Host: f.HostName(), Headline: headline(c), Risk: f.Path.Risk,
			Urgent: len(f.KEV) > 0, KEV: f.KEV, Hash: ticketHash(f), Portal: PortalURL(f.Path),
		}
		for _, kv := range facts(c, kevUnavailable) {
			if kv[0] == "First seen" || kv[0] == "Portal" {
				continue
			}
			tp.Facts = append(tp.Facts, kv)
		}
		for i, s := range f.Software {
			if i == maxSoftwareLines {
				tp.More = len(f.Software) - i
				break
			}
			tp.Software = append(tp.Software, softwareLine(s))
		}
		t.Open = append(t.Open, tp)
	}
	for _, c := range changes {
		if c.Kind == Closed {
			host := ""
			if c.Prev != nil {
				host = c.Prev.Host
			}
			t.Closed = append(t.Closed, TicketClosed{ID: c.ID, Host: host, Line: closedLine(c)})
		}
	}
	return t
}

// ticketHash is the facts whose change is worth a comment.
func ticketHash(f *Finding) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "risk=%s\n", f.Path.Risk)
	for _, k := range f.KEV {
		_, _ = fmt.Fprintf(h, "kev=%s\n", k)
	}
	for _, s := range f.SoftwareNames() {
		_, _ = fmt.Fprintf(h, "sw=%s\n", s)
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// TicketRefs is what cti-jira did with each path, for the email.
type TicketRefs struct {
	Paths map[string]ticketref.Ref `json:"paths"`
}

// slotPrefix marks where a path's ticket line goes in the rendered email. It
// is letters, digits and dashes only, so it survives HTML escaping unchanged.
const slotPrefix = "CTIDEFENDERTICKETSLOT-"

func slot(id string) string { return slotPrefix + id }

// Stamp fills every ticket slot in the HTML and text, from refs (nil: the
// ticket step did not run or its answer could not be read).
func Stamp(htmlBody, text string, refs *TicketRefs, why string) (string, string) {
	ids := slotIDs(text)
	for _, id := range ids {
		var r *ticketref.Ref
		if refs != nil {
			if got, ok := refs.Paths[id]; ok {
				r = &got
			}
		}
		words := ticketWords(r, why)
		htmlLine := html.EscapeString(words)
		if r != nil {
			if k, u := r.SafeKey(), r.SafeURL(); k != "" && u != "" {
				htmlLine = `<a href="` + html.EscapeString(u) + `">` + html.EscapeString(k) + `</a>` +
					html.EscapeString(strings.TrimPrefix(words, k))
			}
		}
		htmlBody = strings.ReplaceAll(htmlBody, slot(id), htmlLine)
		text = strings.ReplaceAll(text, slot(id), words)
	}
	return htmlBody, text
}

func slotIDs(s string) []string {
	var ids []string
	seen := map[string]bool{}
	for {
		i := strings.Index(s, slotPrefix)
		if i < 0 {
			break
		}
		s = s[i+len(slotPrefix):]
		if len(s) >= 36 && IsGUID(s[:36]) && !seen[s[:36]] {
			seen[s[:36]] = true
			ids = append(ids, s[:36])
		}
	}
	sort.Strings(ids)
	return ids
}

// ticketWords is a ticket outcome in a sentence.
func ticketWords(r *ticketref.Ref, why string) string {
	if r == nil {
		if why == "" {
			why = "the ticket step did not report"
		}
		return "status unavailable (" + why + ")"
	}
	k := r.SafeKey()
	status := ""
	if r.Status != "" {
		status = ", " + clean(r.Status, 30)
	}
	switch r.Action {
	case "created":
		return k + " filed this run"
	case "commented":
		return k + " updated this run" + status
	case "unchanged":
		return k + status
	case "would-create":
		return "a ticket would be filed (rehearsal)"
	case "would-comment":
		return k + " would be updated (rehearsal)"
	case "gate-closed":
		if k != "" {
			return k + " not updated: the Jira write gate is closed (JIRA_ALLOW_CREATE)"
		}
		return "not filed: the Jira write gate is closed (JIRA_ALLOW_CREATE)"
	case "skipped":
		return "not filed this run: " + clean(r.Note, 120)
	case "error":
		if k != "" {
			return k + " NOT updated: " + clean(r.Note, 120)
		}
		return "NOT filed: " + clean(r.Note, 120)
	case "none":
		return "no open ticket"
	}
	if k != "" {
		return k + status
	}
	return clean(r.Action, 30)
}

// ReadRefs reads cti-jira's --ref-out file.
func ReadRefs(path string) (*TicketRefs, error) {
	// #nosec G304 -- the runner's own file.
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(b) > 4<<20 {
		return nil, errors.New("ticket refs file is over 4 MiB")
	}
	var r TicketRefs
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	for id := range r.Paths {
		if !IsGUID(id) {
			return nil, errors.New("ticket refs name a path that is not an ID")
		}
	}
	return &r, nil
}
