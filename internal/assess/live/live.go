// Package live sets each number in the deck beside what CrowdStrike says now.
//
// The assessor pulls its numbers from CrowdStrike weeks before the deck
// arrives. This reads the same counts again and says, for each number,
// whether it is the same, higher or lower, or why it cannot be compared.
//
// The rule that matters: nothing is called fixed because CrowdStrike stopped
// looking. A stale check, a check that cannot run, a pass over nothing and a
// rule that has gone from the list are "not measured".
//
// Counts and rule names only. No host, user, resource or account is read
// into a result.
package live

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/zany2dmax/cti-agent/internal/falcon"
	"github.com/zany2dmax/cti-agent/internal/safelog"
)

// Reader is the part of the CrowdStrike client this needs.
type Reader interface {
	CloudRules(context.Context) ([]falcon.CloudRule, error)
	SaaSChecks(context.Context) ([]falcon.SaaSCheck, error)
	Vulns(context.Context) (*falcon.VulnTotals, error)
	Endpoints(context.Context) (*falcon.EndpointCounts, error)
}

// Snapshot is what CrowdStrike said, once. A source that could not be read
// is nil, with the reason in Failed.
type Snapshot struct {
	Taken     time.Time
	Cloud     []falcon.CloudRule
	SaaS      []falcon.SaaSCheck
	Vulns     *falcon.VulnTotals
	Endpoints *falcon.EndpointCounts
	Failed    map[string]string // why, in words fit for the email
	Detail    map[string]string // the error itself, for the log only
}

// The sources, by the name the email uses.
const (
	SrcCloud     = "Cloud Security"
	SrcSaaS      = "SaaS Security"
	SrcVulns     = "Vulnerabilities"
	SrcEndpoints = "Endpoints"
)

var errEmpty = errors.New("it returned nothing")

// Read asks CrowdStrike for everything. One source failing never stops the
// others, and none stops the email.
func Read(ctx context.Context, r Reader, now time.Time) *Snapshot {
	s := &Snapshot{Taken: now, Failed: map[string]string{}, Detail: map[string]string{}}
	var mu sync.Mutex
	fail := func(src string, err error) {
		if err != nil {
			mu.Lock()
			defer mu.Unlock()
			s.Failed[src], s.Detail[src] = reason(err), safelog.LineMax(err.Error(), 300)
		}
	}
	// Side by side, so one slow source does not use up the others' time.
	var wg sync.WaitGroup
	for _, read := range []func(){
		func() {
			rules, err := r.CloudRules(ctx)
			if err == nil && len(rules) == 0 {
				err = errEmpty
			}
			s.Cloud = rules
			fail(SrcCloud, err)
		},
		func() {
			checks, err := r.SaaSChecks(ctx)
			if err == nil && len(checks) == 0 {
				err = errEmpty
			}
			s.SaaS = checks
			fail(SrcSaaS, err)
		},
		func() {
			v, err := r.Vulns(ctx)
			if err != nil {
				v = nil
			}
			s.Vulns = v
			fail(SrcVulns, err)
		},
		func() {
			e, err := r.Endpoints(ctx)
			if err == nil && (e == nil || e.Hosts == 0) {
				err = errEmpty
			}
			s.Endpoints = e
			fail(SrcEndpoints, err)
		},
	} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			read()
		}()
	}
	wg.Wait()
	return s
}

// State is how one number compares.
type State string

// States. The first five are readings; the rest say why there is none.
const (
	Same    State = "same"
	Higher  State = "higher"
	Lower   State = "lower"
	Failing State = "still failing" // a setting, which has no count
	Passing State = "passes now"

	Approximate   State = "approximate"    // a live count by the lane's own definition
	NotMeasured   State = "not measured"   // CrowdStrike has no current reading
	NotMatched    State = "not matched"    // no rule with this wording
	NotComparable State = "not comparable" // the assessor's filter is not known
	NoSource      State = "no live source" // the fleet cannot read it
	NotRead       State = "not read"       // the source failed this run
)

// Compared reports whether the state is a like-for-like reading.
func (s State) Compared() bool {
	switch s {
	case Same, Higher, Lower, Failing, Passing:
		return true
	}
	return false
}

// Number is one number in the deck beside CrowdStrike's.
type Number struct {
	ID    string `json:"id"`             // "3a.c", or the area for a trend row
	Name  string `json:"name"`           // CrowdStrike's rule, or the trend row
	Deck  *int   `json:"deck,omitempty"` // nil for a setting
	Live  *int   `json:"live,omitempty"`
	State State  `json:"state"`
	Note  string `json:"note,omitempty"`
	Total bool   `json:"total,omitempty"` // an area's total of numbers already listed

	failing int  // how many SaaS checks behind it fail
	checks  int  // how many SaaS checks it covers
	skipped bool // the finding has another number that is not compared
}

// Result is the whole comparison.
type Result struct {
	Taken   time.Time          `json:"taken"`
	Numbers []Number           `json:"numbers"`
	Vulns   *falcon.VulnTotals `json:"vulns,omitempty"`
	Failed  map[string]string  `json:"failed,omitempty"`
}

// Tally counts the numbers in each state, area totals left out: they repeat
// numbers already counted.
func (r *Result) Tally() map[State]int {
	out := map[State]int{}
	for _, n := range r.Numbers {
		if !n.Total {
			out[n.State]++
		}
	}
	return out
}

// Now says where a group of findings stands: "still open" when any still
// fails, "none left" only when every number was read and all are clear.
func (r *Result) Now(ids []string) string {
	want := map[string]bool{}
	for _, id := range ids {
		want[id] = true
	}
	open, clear, blind := 0, 0, 0
	for _, n := range r.Numbers {
		if !want[n.ID] || n.Total {
			continue
		}
		switch {
		case n.State == Failing, n.Live != nil && *n.Live > 0:
			open++
		case n.State == Passing, n.State.Compared() && n.Live != nil:
			clear++
			if n.skipped {
				blind++
			}
		default:
			blind++
		}
	}
	switch {
	case open > 0:
		return "still open"
	case blind > 0 && clear > 0:
		return "partly measured"
	case blind > 0:
		return "not measured"
	case clear > 0:
		return "none left"
	}
	return "—"
}

// plain is a rule's name on one line, without control or direction characters.
func plain(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return ' '
		case !unicode.IsPrint(r):
			return -1
		}
		return r
	}, s)
	return safelog.LineMax(strings.Join(strings.Fields(s), " "), 200)
}

// reason is why a read failed, in fixed words: an error's own text can hold
// addresses and whatever the API sent.
func reason(err error) string {
	var he *falcon.HTTPError
	switch {
	case errors.Is(err, errEmpty):
		return errEmpty.Error()
	case errors.As(err, &he) && he.Status == http.StatusForbidden:
		return "access denied, HTTP 403"
	case errors.As(err, &he):
		return fmt.Sprintf("HTTP %d", he.Status)
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return "it took too long"
	}
	return "no usable answer; the run's log has the error"
}
