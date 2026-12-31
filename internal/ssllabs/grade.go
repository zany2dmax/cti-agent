package ssllabs

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"
)

// gradeRank orders the grades best first. T (not trusted) and M (name
// mismatch) are ranked below F: SSL Labs gives them when it cannot grade the
// configuration at all, and a reader must never see one as better than an F.
var gradeRank = map[string]int{
	"A+": 0, "A": 1, "A-": 2, "B": 3, "C": 4, "D": 5, "E": 6, "F": 7, "M": 8, "T": 9,
}

// Known says whether g is a grade SSL Labs gives.
func Known(g string) bool { _, ok := gradeRank[g]; return ok }

// Passing is the fleet's rule: any A (A+, A, A-) is fine, anything else is not.
func Passing(g string) bool { r, ok := gradeRank[g]; return ok && r <= 2 }

// Worse says whether a is a worse grade than b. An unknown grade is worse
// than any known one.
func Worse(a, b string) bool {
	ra, oka := gradeRank[a]
	rb, okb := gradeRank[b]
	switch {
	case !oka:
		return okb
	case !okb:
		return false
	}
	return ra > rb
}

// Worst is the host's grade: the worst of its graded endpoints, since a
// visitor may land on any of them. ok is false when no endpoint was graded;
// why then says why, in SSL Labs's own words.
func Worst(h Host) (grade string, graded, total int, why string) {
	for _, e := range h.Endpoints {
		if !Known(e.Grade) {
			if why == "" {
				why = oneLine(e.StatusMessage)
			}
			continue
		}
		graded++
		if grade == "" || Worse(e.Grade, grade) {
			grade = e.Grade
		}
	}
	total = len(h.Endpoints)
	if graded == 0 {
		switch {
		case h.Status == "ERROR" && h.StatusMessage != "":
			why = oneLine(h.StatusMessage)
		case why == "":
			why = "no endpoint was graded"
		}
	}
	return grade, graded, total, why
}

// Result is one host's outcome this run.
type Result struct {
	Host string
	// Grade is the worst endpoint's grade, or "" when none was graded.
	Grade string
	// Graded and Endpoints count the host's servers: graded of all.
	Graded, Endpoints int
	Tested            time.Time
	// Why is SSL Labs's reason there is no grade, or the call's error.
	Why string
	// Public is true when SSL Labs put the result on its public boards. It
	// never should: publish is never sent.
	Public bool
	// Failed is true when the call itself failed (not SSL Labs's verdict on
	// the host), so an older grade is kept.
	Failed bool
	err    error
}

// Options bound one run.
type Options struct {
	// MaxConcurrent caps tests at once; the API's own limit lowers it further.
	MaxConcurrent int
	// Poll intervals: before the test is under way, and after.
	PollStarting, PollRunning time.Duration
	// MaxWait bounds one host's test. Zero means 15 minutes.
	MaxWait time.Duration
	// Sleep waits d or until ctx ends; nil is the real clock. For tests.
	Sleep func(ctx context.Context, d time.Duration) error
	// Now is the clock; nil is time.Now. For tests.
	Now func() time.Time
}

func (o Options) sleep(ctx context.Context, d time.Duration) error {
	if o.Sleep != nil {
		return o.Sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (o Options) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

// Summary is what a run did, beside the per-host results.
type Summary struct {
	Info Info
	// Stopped is why no more tests were started (the service asked us to
	// stay away, or the address is not registered), or "".
	Stopped string
	// Unreached are the hosts never started: the time budget ran out, or
	// Stopped.
	Unreached []string
}

// API is the part of Client a run uses, so tests can stand in for it.
type API interface {
	Info(ctx context.Context) (Info, error)
	Start(ctx context.Context, host string) (Host, error)
	Poll(ctx context.Context, host string) (Host, error)
}

// Grade tests hosts in the order given until ctx ends (the caller's time
// budget). Results come back for every host started; the rest are listed in
// Summary.Unreached. err is non-nil only when nothing could run at all (info
// failed).
func Grade(ctx context.Context, api API, hosts []string, o Options) ([]Result, Summary, error) {
	var sum Summary
	info, err := api.Info(ctx)
	if err != nil {
		return nil, sum, err
	}
	sum.Info = info
	workers := o.MaxConcurrent
	if workers <= 0 {
		workers = 1
	}
	if free := info.MaxAssessments - info.CurrentAssessments; info.MaxAssessments > 0 && free < workers {
		workers = free
	}
	if workers < 1 {
		workers = 1
	}
	if o.PollStarting <= 0 {
		o.PollStarting = 5 * time.Second
	}
	if o.PollRunning <= 0 {
		o.PollRunning = 10 * time.Second
	}
	if o.MaxWait <= 0 {
		o.MaxWait = 15 * time.Minute
	}

	var (
		mu       sync.Mutex
		results  []Result
		next     int
		stopped  string
		lastNew  time.Time
		coolOff  = info.CoolOff()
		startsMu sync.Mutex // one new test at a time, spaced by the cool-off
	)
	take := func() (string, bool) {
		mu.Lock()
		defer mu.Unlock()
		if stopped != "" || ctx.Err() != nil || next >= len(hosts) {
			return "", false
		}
		h := hosts[next]
		next++
		return h, true
	}
	stop := func(why string) {
		mu.Lock()
		if stopped == "" {
			stopped = why
		}
		mu.Unlock()
	}
	isStopped := func() bool {
		mu.Lock()
		defer mu.Unlock()
		return stopped != ""
	}
	// start spaces new tests by the cool-off and backs off on 429. It
	// returns the started host's first answer, or the error that stopped it.
	start := func(host string) (Host, error) {
		startsMu.Lock()
		defer startsMu.Unlock()
		backoff := 30 * time.Second
		for attempt := 0; ; attempt++ {
			if isStopped() {
				return Host{}, errors.New("not started: " + stoppedWhy(&mu, &stopped))
			}
			if wait := coolOff - o.now().Sub(lastNew); !lastNew.IsZero() && wait > 0 {
				if err := o.sleep(ctx, wait); err != nil {
					return Host{}, err
				}
			}
			h, err := api.Start(ctx, host)
			lastNew = o.now()
			if !RateLimited(err) || attempt >= 3 {
				return h, err
			}
			// No jitter needed: new tests start one at a time (startsMu).
			if err := o.sleep(ctx, backoff); err != nil {
				return Host{}, err
			}
			backoff *= 2
		}
	}

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				host, ok := take()
				if !ok {
					return
				}
				r := gradeOne(ctx, api, host, start, o)
				if r.Failed {
					switch {
					case Unavailable(errFrom(r)):
						stop("SSL Labs asked clients to wait (" + r.Why + ")")
					case Unregistered(errFrom(r)):
						stop(r.Why)
					}
				}
				mu.Lock()
				results = append(results, r)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	sum.Stopped = stopped
	if sum.Stopped == "" && ctx.Err() != nil && next < len(hosts) {
		sum.Stopped = "the time budget ran out"
	}
	sum.Unreached = append(sum.Unreached, hosts[next:]...)
	// A host started but cut off by the budget is unreached too, not failed:
	// its older grade stands and it goes first next week.
	kept := results[:0]
	for _, r := range results {
		if r.Failed && (errors.Is(r.err, context.DeadlineExceeded) || errors.Is(r.err, context.Canceled)) {
			sum.Unreached = append(sum.Unreached, r.Host)
			continue
		}
		kept = append(kept, r)
	}
	return kept, sum, nil
}

func stoppedWhy(mu *sync.Mutex, s *string) string {
	mu.Lock()
	defer mu.Unlock()
	return *s
}

// gradeOne starts host once and polls it to the end.
func gradeOne(ctx context.Context, api API, host string, start func(string) (Host, error), o Options) Result {
	r := Result{Host: host}
	fail := func(err error) Result {
		r.Failed, r.err, r.Why = true, err, oneLine(err.Error())
		return r
	}
	h, err := start(host)
	if err != nil {
		return fail(err)
	}
	deadline := o.now().Add(o.MaxWait)
	errs := 0
	for !h.Done() {
		if o.now().After(deadline) {
			return fail(errors.New("SSL Labs did not finish the test in time"))
		}
		wait := o.PollRunning
		if h.Status != "IN_PROGRESS" {
			wait = o.PollStarting
		}
		if err := o.sleep(ctx, wait); err != nil {
			return fail(err)
		}
		next, err := api.Poll(ctx, host)
		if err != nil {
			// A 500 or a dropped connection mid-poll: try a few more times,
			// then give this host up. 503/529 end the run's new tests, but a
			// test already under way may still be read later.
			errs++
			if errs > 3 || Unavailable(err) || Unregistered(err) || ctx.Err() != nil {
				return fail(err)
			}
			continue
		}
		errs = 0
		h = next
	}
	r.Public = h.IsPublic
	r.Tested = h.Tested()
	if r.Tested.IsZero() {
		r.Tested = o.now().UTC()
	}
	r.Grade, r.Graded, r.Endpoints, r.Why = Worst(h)
	return r
}

func errFrom(r Result) error { return r.err }

// SortKey normalises a host for comparison: lower case, no trailing dot.
func SortKey(h string) string { return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".") }
