// Package iocrecheck looks the indicators of recent advisories up in Falcon
// again, so a host that meets one after its advisory was triaged is found.
//
// # WHY
//
// Advisory triage (cti-triage --batch) looks each indicator up once, when the
// advisory arrives. "Not seen" then is only "not seen yet": a phishing domain
// or a C2 address in Tuesday's threat-intel mail can reach a host on Friday, and
// nothing would ever look again. The daily triage reports keep every
// indicator they looked up (indicators_checked); this package reads the last
// N days of them, asks Falcon again, and reports each indicator now seen on
// more hosts than the last answer said.
//
// A run that finds nothing is believed only after ProveSeenOn has shown the
// lookups work (cti-falcon --canary).
//
// One of our own addresses, or a site so busy it filled the answer the first
// time anything looked, is listed once (Ordinary) and not escalated: in
// December 2026 nine of them buried five card-skimmer addresses.
//
// Only an indicator that was on no host and now is on one is a new sighting,
// the result the runner escalates. A count that rises from one already above
// zero is recorded and listed as a rise, and is not escalated: anyone can
// mail the fleet a list of busy, harmless domains, whose counts rise every
// run, and that must not become an alert every 4 hours. Indicators from an
// authenticated threat-intel sender are looked up first, so mail from anyone
// else cannot push them past the lookup cap.
//
// # TRUST
//
// Every value here came from mail anyone can send, and sat on disk between
// two processes. Each is checked again for its exact shape
// (falcon.ClassifyIndicator) and its claimed type before any lookup; a value
// that fails is counted, never looked up. Subjects are cleaned of control
// characters and capped. Nothing here writes to Falcon: it only counts the
// hosts that saw an indicator.
//
// It does not import the triage package, which carries the model call, so
// the command that runs it holds only the Falcon credentials.
package iocrecheck

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/zany2dmax/cti-agent/internal/falcon"
)

// Schemas.
const (
	ReportSchema = "cti-advisories/1" // what it reads: cti-triage --batch's daily report
	OutSchema    = "cti-ioc-recheck/1"
	StateSchema  = "cti-ioc-recheck-state/1"
)

// Limits.
const (
	MaxDays          = 90
	DefaultDays      = 30
	DefaultLookups   = 500
	MaxLookups       = 2000
	maxReportBytes   = 32 << 20
	maxOrigins       = 5
	maxErrors        = 5
	maxSubjectRunes  = 200
	maxStateBytes    = 16 << 20
	maxStateEntries  = 20000
	reportNameFormat = "enriched-%s-advisories.json"
)

// Source is what the lookups go to: *falcon.Client in use, a fake in tests.
type Source interface {
	SeenOn(ctx context.Context, indicator string) (int, error)
}

// Origin is one advisory an indicator came from.
type Origin struct {
	Day       string `json:"day"`
	Subject   string `json:"subject"`
	Sender    string `json:"sender,omitempty"`
	MessageID string `json:"message_id"`
}

// Candidate is one indicator to look up again, with the most hosts any
// advisory's triage saw it on. Trusted: at least one of its advisories came
// from an authenticated threat-intel sender (the report's trusted_sender).
type Candidate struct {
	Type     string
	Value    string
	Baseline int
	Trusted  bool
	// Unchecked: no advisory's triage got an answer for it (the lookup failed
	// or was over the cap), so Baseline 0 is "not known", not "not seen".
	Unchecked bool
	// Context is an advisory's own words about it (triage.IndicatorFact).
	Context string
	Origins []Origin
}

func (c Candidate) key() string { return c.Type + ":" + c.Value }

// Sighting is an indicator now seen on more hosts than the last answer.
// Lead: it was on no host when its advisories were triaged, so its being on
// one at all is the news. Without it the indicator was already on our hosts
// at triage, which that day's brief said, and this is only a larger count.
type Sighting struct {
	Value  string `json:"value"`
	Type   string `json:"type"`
	Hosts  int    `json:"hosts_seen_on"`
	Before int    `json:"hosts_before"`
	Lead   bool   `json:"lead"`
	// Group: "" is an outside indicator to look at; "own" and "common" are
	// listed by the brief and never escalated (falcon.SightingGroup).
	Group string `json:"group,omitempty"`
	// FirstLook: nothing had looked it up before, so Before is not known.
	FirstLook  bool      `json:"first_look,omitempty"`
	Context    string    `json:"context,omitempty"`
	Noticed    time.Time `json:"noticed"`
	Advisories []Origin  `json:"advisories"`
}

// Loaded is what the reports gave.
type Loaded struct {
	Reports    int         // daily reports read
	Missing    int         // days with no report
	Unreadable []string    // reports that could not be used, with why
	Refused    int         // saved values that failed the shape check
	Candidates []Candidate // trusted senders' first, then newest advisory first
}

// Result is one run.
type Result struct {
	Schema     string     `json:"schema"`
	Ran        time.Time  `json:"ran"`
	Days       int        `json:"days"`
	Reports    int        `json:"reports_read"`
	Missing    int        `json:"days_without_report"`
	Unreadable []string   `json:"reports_unreadable,omitempty"`
	Refused    int        `json:"values_refused,omitempty"`
	Indicators int        `json:"indicators"`
	LookedUp   int        `json:"looked_up"`
	OverCap    int        `json:"over_cap,omitempty"`
	Failed     int        `json:"lookups_failed,omitempty"`
	Errors     []string   `json:"errors,omitempty"`
	New        []Sighting `json:"new"`          // from no host to some: what the runner escalates
	Ordinary   []Sighting `json:"ordinary"`     // the same, but our own address or a very busy site: listed once, not escalated
	Rises      []Sighting `json:"rises"`        // from some hosts to more: listed, not escalated
	Recent     []Sighting `json:"since_triage"` // everything noticed in the window, newest first; the three above included
}

// State is what earlier runs noticed, so a sighting is escalated once and
// a further rise is listed, not escalated again.
type State struct {
	Schema string              `json:"schema"`
	Seen   map[string]Sighting `json:"seen"`
}

// ReportPath is the daily triage report for a day, in dir.
func ReportPath(dir, day string) string {
	return filepath.Join(dir, fmt.Sprintf(reportNameFormat, day))
}

// savedReport is the part of a cti-advisories/1 report read here.
type savedReport struct {
	Schema  string `json:"schema"`
	Results []struct {
		MessageID string        `json:"message_id"`
		Subject   string        `json:"subject"`
		Sender    string        `json:"sender"`
		Trusted   bool          `json:"trusted_sender"`
		Checked   []savedLookup `json:"indicators_checked"`
		Verdicts  *struct {
			Sightings []savedLookup `json:"sightings"`
		} `json:"verdicts"`
	} `json:"results"`
}

type savedLookup struct {
	Value   string `json:"value"`
	Type    string `json:"type"`
	Hosts   int    `json:"hosts_seen_on"`
	Skipped string `json:"not_looked_up"`
	Error   string `json:"lookup_error"`
	Context string `json:"context"`
}

// Load reads the reports for today and the days full days before it, newest
// first, and returns each indicator once, with every advisory it came from:
// those an authenticated threat-intel sender named first, then the rest,
// newest first within each, so the lookup cap cuts unauthenticated mail
// before a feed.
// Today's report is read when it exists but is not missed when it doesn't:
// the runs before the morning digest come before it is written.
func Load(dir string, days int, now time.Time) Loaded {
	var l Loaded
	byKey := map[string]int{}
	for d := 0; d <= days; d++ {
		day := now.AddDate(0, 0, -d).Format("2006-01-02")
		rep, err := readReport(ReportPath(dir, day))
		if errors.Is(err, os.ErrNotExist) {
			if d > 0 {
				l.Missing++
			}
			continue
		}
		if err != nil {
			l.Unreadable = append(l.Unreadable, day+": "+err.Error())
			continue
		}
		l.Reports++
		for _, r := range rep.Results {
			o := Origin{Day: day, Subject: clean(r.Subject, maxSubjectRunes), Sender: clean(r.Sender, 100),
				MessageID: clean(r.MessageID, 200)}
			lookups := r.Checked
			if r.Verdicts != nil {
				// A report from before indicators_checked still names what was seen.
				lookups = append(append([]savedLookup(nil), lookups...), r.Verdicts.Sightings...)
			}
			for _, s := range lookups {
				typ, val, err := falcon.ClassifyIndicator(s.Value)
				if err != nil || typ != s.Type || s.Hosts < 0 {
					l.Refused++
					continue
				}
				answered := s.Skipped == "" && s.Error == ""
				if !answered {
					s.Hosts = 0
				}
				k := typ + ":" + val
				i, ok := byKey[k]
				if !ok {
					byKey[k] = len(l.Candidates)
					l.Candidates = append(l.Candidates, Candidate{Type: typ, Value: val, Baseline: s.Hosts, Trusted: r.Trusted,
						Unchecked: !answered, Context: clean(s.Context, maxSubjectRunes), Origins: []Origin{o}})
					continue
				}
				c := &l.Candidates[i]
				c.Trusted = c.Trusted || r.Trusted
				c.Unchecked = c.Unchecked && !answered
				if c.Context == "" {
					c.Context = clean(s.Context, maxSubjectRunes)
				}
				if s.Hosts > c.Baseline {
					c.Baseline = s.Hosts
				}
				if len(c.Origins) < maxOrigins && !hasOrigin(c.Origins, o) {
					c.Origins = append(c.Origins, o)
				}
			}
		}
	}
	sort.SliceStable(l.Candidates, func(i, j int) bool {
		return l.Candidates[i].Trusted && !l.Candidates[j].Trusted
	})
	return l
}

func hasOrigin(os []Origin, o Origin) bool {
	for _, x := range os {
		if x.MessageID == o.MessageID && x.Day == o.Day {
			return true
		}
	}
	return false
}

func readReport(path string) (*savedReport, error) {
	b, err := readCapped(path, maxReportBytes)
	if err != nil {
		return nil, err
	}
	var r savedReport
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("not JSON: %v", err)
	}
	if r.Schema != ReportSchema {
		return nil, fmt.Errorf("schema %q, want %q", clean(r.Schema, 40), ReportSchema)
	}
	return &r, nil
}

func readCapped(path string, max int64) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- a fleet state path
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("larger than %d bytes", max)
	}
	return b, nil
}

// Run looks up at most maxLookups candidates, in Load's order, and compares
// each answer with the most hosts seen before: at triage, or by an earlier
// run (st). A rise from no host is a new sighting (New); a rise from some
// hosts is a rise (Rises). Both are recorded in st, so each is reported
// once. It returns an error only when lookups were made and every one
// failed: Falcon refused them all, which must not read as a quiet day.
func Run(ctx context.Context, src Source, l Loaded, st *State, days, maxLookups int, now time.Time) (Result, error) {
	res := Result{Schema: OutSchema, Ran: now.UTC(), Days: days, Reports: l.Reports, Missing: l.Missing,
		Unreadable: l.Unreadable, Refused: l.Refused, Indicators: len(l.Candidates), New: []Sighting{}, Ordinary: []Sighting{}, Rises: []Sighting{}, Recent: []Sighting{}}
	if st.Seen == nil {
		st.Seen = map[string]Sighting{}
	}
	for i, c := range l.Candidates {
		if i >= maxLookups {
			res.OverCap = len(l.Candidates) - maxLookups
			break
		}
		if ctx.Err() != nil {
			res.OverCap = len(l.Candidates) - i
			res.Errors = appendCapped(res.Errors, "ran out of time; the rest were not looked up")
			break
		}
		res.LookedUp++
		n, err := src.SeenOn(ctx, c.Value)
		if err != nil {
			res.Failed++
			res.Errors = appendCapped(res.Errors, err.Error())
			continue
		}
		before := c.Baseline
		prev, known := st.Seen[c.key()]
		if known && prev.Hosts > before {
			before = prev.Hosts
		}
		if n > before {
			first := c.Unchecked && !known
			group := falcon.SightingGroup(c.Type, c.Value, n, first)
			if group == falcon.GroupLead && known {
				group = prev.Group
			}
			if group != falcon.GroupLead && before > 0 {
				continue // listed once; its count moves with ordinary use
			}
			s := Sighting{Value: c.Value, Type: c.Type, Hosts: n, Before: before, Lead: c.Baseline == 0 && group == falcon.GroupLead,
				Group: group, FirstLook: first, Context: c.Context, Noticed: now.UTC(), Advisories: c.Origins}
			// Only the first host is escalated. A count already above zero
			// moves with ordinary use of a busy domain, and whoever sent the
			// advisory may have chosen it for that.
			if group != falcon.GroupLead {
				res.Ordinary = append(res.Ordinary, s)
			} else if before == 0 {
				res.New = append(res.New, s)
			} else {
				res.Rises = append(res.Rises, s)
			}
			st.Seen[c.key()] = s
		}
	}
	// Keep what was noticed inside the window; the report lists it all, so
	// the brief can show what has been seen since triage, not only today.
	cutoff := now.AddDate(0, 0, -days)
	for k, s := range st.Seen {
		if s.Noticed.Before(cutoff) {
			delete(st.Seen, k)
			continue
		}
		res.Recent = append(res.Recent, s)
	}
	sort.Slice(res.Recent, func(i, j int) bool {
		if !res.Recent[i].Noticed.Equal(res.Recent[j].Noticed) {
			return res.Recent[i].Noticed.After(res.Recent[j].Noticed)
		}
		return res.Recent[i].Value < res.Recent[j].Value
	})
	if res.LookedUp > 0 && res.Failed == res.LookedUp {
		return res, fmt.Errorf("all %d lookups failed: %s", res.Failed, res.Errors[0])
	}
	return res, nil
}

func appendCapped(xs []string, s string) []string {
	s = clean(s, 300)
	for _, x := range xs {
		if x == s {
			return xs
		}
	}
	if len(xs) < maxErrors {
		xs = append(xs, s)
	}
	return xs
}

// ReadState reads the state file; a missing one is an empty state.
func ReadState(path string) (*State, error) {
	b, err := readCapped(path, maxStateBytes)
	if errors.Is(err, os.ErrNotExist) {
		return &State{Schema: StateSchema, Seen: map[string]Sighting{}}, nil
	}
	if err != nil {
		return nil, err
	}
	var st State
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, fmt.Errorf("%s: not JSON: %v", path, err)
	}
	if st.Schema != StateSchema {
		return nil, fmt.Errorf("%s: schema %q, want %q", path, clean(st.Schema, 40), StateSchema)
	}
	if len(st.Seen) > maxStateEntries {
		return nil, fmt.Errorf("%s: %d entries, more than %d", path, len(st.Seen), maxStateEntries)
	}
	// The file is ours, but it sits on disk: drop anything that is not
	// exactly what this package writes.
	for k, s := range st.Seen {
		typ, val, err := falcon.ClassifyIndicator(s.Value)
		if err != nil || typ != s.Type || k != typ+":"+val || s.Hosts < 0 || s.Before < 0 {
			delete(st.Seen, k)
			continue
		}
		// A state from before groups were recorded counted our own addresses
		// as leads.
		if falcon.OwnAddress(typ, val) {
			s.Group = falcon.GroupOwn
		} else if s.Group != falcon.GroupCommon {
			s.Group = falcon.GroupLead
		}
		// A state from before "lead" was recorded: a rise from no host is one.
		s.Lead = s.Group == falcon.GroupLead && (s.Lead || s.Before == 0)
		st.Seen[k] = s
	}
	if st.Seen == nil {
		st.Seen = map[string]Sighting{}
	}
	return &st, nil
}

// WriteJSON writes v to path, 0600, atomically.
func WriteJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-"+filepath.Base(path)+"-")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// clean drops control characters and caps the length in runes.
func clean(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == ' ' || r == ' ' {
			return -1
		}
		return r
	}, s)
	if r := []rune(s); len(r) > max {
		s = string(r[:max])
	}
	return strings.TrimSpace(s)
}
