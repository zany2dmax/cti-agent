package defender

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"time"

	"github.com/zany2dmax/cti-agent/internal/statefile"
)

// STATE (design section 5, D15)
//
// state/defender-paths.json, keyed on the attack path ID. Azure gives a path
// no timestamps, so first seen and last seen are the lane's own. The state is
// what stops Microsoft's re-sent, unchanged path from becoming a repeat
// email: a path already in state is mailed again only when it got WORSE:
//
//   - its risk level went up,
//   - a CVE on it is now on KEV, or
//   - it has a vulnerable software package it did not have before.
//
// A higher raw CVE count is not worse: it moves every Patch Tuesday. A path no
// longer returned is CLOSED, mailed once as one line (D8), and kept so a
// path that comes back (the same UUIDv5 ID) is reported as reopened.

// StateVersion is the state file's format.
const StateVersion = 1

// keepClosed is how long a closed path stays in state, to notice it reopen.
const keepClosed = 180 * 24 * time.Hour

// maxPaths bounds the state. Two paths are open today.
const maxPaths = 5000

// State is the lane's record of every path it has seen.
type State struct {
	Version int                   `json:"version"`
	Paths   map[string]*PathState `json:"paths"`
}

// PathState is one path as last seen.
type PathState struct {
	FirstSeen   time.Time  `json:"firstSeen"`
	LastSeen    time.Time  `json:"lastSeen"`
	Risk        string     `json:"risk"`
	Host        string     `json:"host"`
	Software    []string   `json:"software,omitempty"`
	KEV         []string   `json:"kev,omitempty"`
	LastEmailed *time.Time `json:"lastEmailed,omitempty"`
	ClosedAt    *time.Time `json:"closedAt,omitempty"`
}

// Validate refuses a state a bug or a damaged file could have produced.
func (s State) Validate(now time.Time) error {
	if s.Version != StateVersion {
		return fmt.Errorf("state version %d, want %d", s.Version, StateVersion)
	}
	if len(s.Paths) > maxPaths {
		return fmt.Errorf("%d paths, more than %d", len(s.Paths), maxPaths)
	}
	future := now.Add(48 * time.Hour)
	for id, p := range s.Paths {
		if !IsGUID(id) || p == nil {
			return errors.New("a path key is not an attack path ID")
		}
		for _, t := range []*time.Time{&p.FirstSeen, &p.LastSeen, p.LastEmailed, p.ClosedAt} {
			if t != nil && t.After(future) {
				return fmt.Errorf("path %s has a time in the future", id)
			}
		}
		if len(p.Software) > 500 || len(p.KEV) > 5000 {
			return fmt.Errorf("path %s lists too much", id)
		}
	}
	return nil
}

// LoadState reads the state; a missing file is an empty state (the first
// run), a damaged one is an error, since starting fresh would re-mail every
// open path.
func LoadState(path string, now time.Time) (State, error) {
	s := State{Version: StateVersion, Paths: map[string]*PathState{}}
	err := statefile.Read(path, &s, statefile.Options{Validate: func() error { return s.Validate(now) }})
	if errors.Is(err, os.ErrNotExist) {
		return State{Version: StateVersion, Paths: map[string]*PathState{}}, nil
	}
	if err != nil {
		return State{}, err
	}
	if s.Paths == nil {
		s.Paths = map[string]*PathState{}
	}
	return s, nil
}

// SaveState writes the state atomically, 0600.
func SaveState(path string, s State, now time.Time) error {
	return statefile.Write(path, s, statefile.Options{Validate: func() error { return s.Validate(now) }})
}

// ChangeKind says why a path is in this run's email.
type ChangeKind string

const (
	New      ChangeKind = "new"
	Reopened ChangeKind = "reopened"
	Worse    ChangeKind = "worse"
	Closed   ChangeKind = "closed"
)

// Change is one path the email reports.
type Change struct {
	Kind    ChangeKind
	Finding *Finding // nil for Closed
	ID      string
	Prev    *PathState // nil for New
	Why     []string   // for Worse: what got worse
}

// Diff compares this run's findings with the state and returns the changes to
// report and the state to write once they are reported. Findings below
// minRisk are left out entirely (not tracked, not reported); a risk level the
// lane does not know counts as at or above it (RiskAtOrAbove). complete says
// the run read every subscription it meant to; when false, a path missing
// from this run is NOT closed, since the run may simply not have seen it.
func Diff(prev State, findings []Finding, minRisk string, complete bool, now time.Time) ([]Change, State) {
	now = now.UTC()
	next := State{Version: StateVersion, Paths: map[string]*PathState{}}
	for id, p := range prev.Paths {
		cp := *p
		next.Paths[id] = &cp
	}
	var changes []Change
	seen := map[string]bool{}
	for i := range findings {
		f := &findings[i]
		if !RiskAtOrAbove(f.Path.Risk, minRisk) {
			continue
		}
		id := f.Path.ID
		seen[id] = true
		cur := &PathState{
			FirstSeen: now, LastSeen: now, Risk: f.Path.Risk, Host: f.HostName(),
			Software: f.SoftwareNames(), KEV: append([]string(nil), f.KEV...),
		}
		old, had := prev.Paths[id]
		switch {
		case !had:
			changes = append(changes, Change{Kind: New, Finding: f, ID: id})
		case old.ClosedAt != nil:
			cur.FirstSeen = old.FirstSeen
			changes = append(changes, Change{Kind: Reopened, Finding: f, ID: id, Prev: old})
		default:
			cur.FirstSeen = old.FirstSeen
			cur.LastEmailed = old.LastEmailed
			if why := worse(old, cur); len(why) > 0 {
				changes = append(changes, Change{Kind: Worse, Finding: f, ID: id, Prev: old, Why: why})
			}
		}
		next.Paths[id] = cur
	}
	if complete {
		for id, p := range prev.Paths {
			if seen[id] || p.ClosedAt != nil {
				continue
			}
			cp := *p
			t := now
			cp.ClosedAt = &t
			next.Paths[id] = &cp
			changes = append(changes, Change{Kind: Closed, ID: id, Prev: p})
		}
	}
	for id, p := range next.Paths {
		if p.ClosedAt != nil && now.Sub(*p.ClosedAt) > keepClosed {
			delete(next.Paths, id)
		}
	}
	sort.SliceStable(changes, func(i, j int) bool { return changeOrder(changes[i]) < changeOrder(changes[j]) })
	return changes, next
}

// MarkEmailed records that the changes went out.
func MarkEmailed(s State, changes []Change, now time.Time) {
	t := now.UTC()
	for _, c := range changes {
		if p, ok := s.Paths[c.ID]; ok {
			tt := t
			p.LastEmailed = &tt
		}
	}
}

func changeOrder(c Change) int {
	switch c.Kind {
	case New, Reopened:
		return 0
	case Worse:
		return 1
	}
	return 2
}

func worse(old, cur *PathState) []string {
	var why []string
	if RiskRank(cur.Risk) > RiskRank(old.Risk) {
		why = append(why, "risk went from "+old.Risk+" to "+cur.Risk)
	}
	if added := missing(cur.KEV, old.KEV); len(added) > 0 {
		why = append(why, plural(len(added), "CVE", "CVEs")+" now on CISA KEV: "+joinMax(added, 5))
	}
	if added := missing(cur.Software, old.Software); len(added) > 0 {
		why = append(why, "newly vulnerable software: "+joinMax(added, 5))
	}
	return why
}

// missing is what is in a but not in b.
func missing(a, b []string) []string {
	in := map[string]bool{}
	for _, x := range b {
		in[x] = true
	}
	var out []string
	for _, x := range a {
		if !in[x] {
			out = append(out, x)
		}
	}
	return out
}

func joinMax(list []string, n int) string {
	if len(list) <= n {
		return join(list)
	}
	return join(list[:n]) + fmt.Sprintf(" and %d more", len(list)-n)
}

func join(list []string) string {
	out := ""
	for i, s := range list {
		if i > 0 {
			out += ", "
		}
		out += s
	}
	return out
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}
