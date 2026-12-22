package qualysrl

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// The edges of the limiter: the exact count at which the reserve holds, the
// exact wait that is still slept, and what it says about itself.

func hdr(kv ...any) map[string]int {
	h := map[string]int{}
	for i := 0; i < len(kv); i += 2 {
		h[kv[i].(string)] = kv[i+1].(int)
	}
	return h
}

func TestDefaultsAndTheSettingsThatMayBeZero(t *testing.T) {
	t.Setenv("QUALYS_RL_RESERVE", "")
	t.Setenv("QUALYS_RL_MAX_WAIT", "")
	l := New()
	if l.Reserve != 5 || l.MaxWait != 5*time.Minute {
		t.Fatalf("defaults: reserve %d, max wait %s", l.Reserve, l.MaxWait)
	}
	if got := l.WaitBudget(); got != 25*time.Minute {
		t.Errorf("WaitBudget = %s, want a wait before each of %d attempts and one more", got, maxAttempts)
	}
	// Zero is a real choice: no reserve, and never wait.
	t.Setenv("QUALYS_RL_RESERVE", "0")
	t.Setenv("QUALYS_RL_MAX_WAIT", "0s")
	if l := New(); l.Reserve != 0 || l.MaxWait != 0 {
		t.Errorf("zero settings: reserve %d, max wait %s", l.Reserve, l.MaxWait)
	}
	// A negative value is a mistake and the default stands.
	t.Setenv("QUALYS_RL_RESERVE", "-1")
	t.Setenv("QUALYS_RL_MAX_WAIT", "-5s")
	if l := New(); l.Reserve != DefaultReserve || l.MaxWait != DefaultMaxWait {
		t.Errorf("negative settings: reserve %d, max wait %s", l.Reserve, l.MaxWait)
	}
}

func TestTheStateLineShowsWhatIsKnown(t *testing.T) {
	if s := (State{Calls: 3}).String(); !strings.Contains(s, "3 call") || !strings.Contains(s, "no rate-limit headers") {
		t.Errorf("no headers seen: %q", s)
	}
	unknown := State{Seen: true, Calls: 1, Limit: -1, Remaining: -1, ConcLimit: -1}.String()
	if strings.Count(unknown, "?") != 3 || strings.Contains(unknown, "-1") {
		t.Errorf("unknown values: %q", unknown)
	}
	// Zero left is a number, not an unknown.
	zero := State{Seen: true, Limit: 300, WindowSec: 3600, Remaining: 0, ConcLimit: 2, ConcRunning: 1}.String()
	if !strings.Contains(zero, "0 of 300 left") || strings.Contains(zero, "?") {
		t.Errorf("zero remaining: %q", zero)
	}
	if strings.Contains(zero, "next call allowed") || strings.Contains(zero, "waited") {
		t.Errorf("nothing to wait for, but: %q", zero)
	}
	busy := State{Seen: true, Limit: 300, Remaining: 0, ToWaitSec: 42, Waited: 90 * time.Second}.String()
	if !strings.Contains(busy, "next call allowed in 42s") || !strings.Contains(busy, "waited 1m30s") {
		t.Errorf("waiting: %q", busy)
	}
}

func TestTheFirstResponseLeavesWhatItDidNotSayUnknown(t *testing.T) {
	l, _ := limiter(&fake{steps: []step{{200, hdr("X-RateLimit-Window-Sec", 3600)}}})
	if _, err := post(t, l); err != nil {
		t.Fatal(err)
	}
	s := l.Snapshot()
	if !s.Seen || s.Limit != -1 || s.Remaining != -1 || s.ConcLimit != -1 {
		t.Fatalf("state: %+v", s)
	}
}

// The reserve holds at exactly the reserved count, not one below it.
func TestTheReserveHoldsAtExactlyTheReservedCount(t *testing.T) {
	for _, c := range []struct {
		remaining int
		refused   bool
	}{{3, false}, {2, true}, {0, true}} {
		l, _ := limiter(&fake{steps: []step{ok(c.remaining)}}) // Reserve is 2
		if _, err := post(t, l); err != nil {
			t.Fatal(err)
		}
		_, err := post(t, l)
		if got := errors.Is(err, ErrBudget); got != c.refused {
			t.Errorf("%d left with 2 reserved: err %v", c.remaining, err)
		}
	}
	// A count Qualys did not give cannot be said to be in the reserve.
	l, _ := limiter(&fake{steps: []step{{200, hdr("X-RateLimit-Limit", 300)}}})
	for i := 0; i < 3; i++ {
		if _, err := post(t, l); err != nil {
			t.Fatalf("call %d with the remaining count unknown: %v", i, err)
		}
	}
}

func waitThen(toWait, remaining int) step {
	return step{200, hdr("X-RateLimit-Limit", 300, "X-RateLimit-Window-Sec", 3600,
		"X-RateLimit-Remaining", remaining, "X-RateLimit-ToWait-Sec", toWait)}
}

// A wait of exactly MaxWait is slept; one second more is refused. After the
// wait, the count from before it is forgotten.
func TestAnAnnouncedWaitUpToMaxWaitIsSlept(t *testing.T) {
	l, slept := limiter(&fake{steps: []step{waitThen(60, 0), ok(250)}}) // MaxWait is a minute
	if _, err := post(t, l); err != nil {
		t.Fatal(err)
	}
	if _, err := post(t, l); err != nil {
		t.Fatalf("a wait of exactly MaxWait, with 0 left before it: %v", err)
	}
	if len(*slept) != 1 || (*slept)[0] != time.Minute {
		t.Fatalf("slept %v", *slept)
	}
	if w := l.Snapshot().Waited; w != time.Minute {
		t.Errorf("Waited = %s", w)
	}

	l, slept = limiter(&fake{steps: []step{waitThen(61, 250)}})
	if _, err := post(t, l); err != nil {
		t.Fatal(err)
	}
	if _, err := post(t, l); !errors.Is(err, ErrBudget) || len(*slept) != 0 {
		t.Fatalf("a wait past MaxWait: err %v, slept %v", err, *slept)
	}
}

func TestAWaitThatHasAlreadyPassedIsNotSlept(t *testing.T) {
	f := &fake{steps: []step{waitThen(20, 250), ok(250)}}
	l, slept := limiter(f)
	if _, err := post(t, l); err != nil {
		t.Fatal(err)
	}
	_ = l.pause(context.Background(), 20*time.Second) // advances the fake clock
	*slept = nil
	if _, err := post(t, l); err != nil || len(*slept) != 0 {
		t.Fatalf("err %v, slept %v", err, *slept)
	}
}

// Numbers describe the window they came from until it has fully passed, and
// a response that names no window never goes stale.
func TestTheStateLastsExactlyItsWindow(t *testing.T) {
	l, _ := limiter(&fake{steps: []step{ok(1), ok(299)}})
	if _, err := post(t, l); err != nil {
		t.Fatal(err)
	}
	_ = l.pause(context.Background(), 3600*time.Second) // advances the fake clock
	if _, err := post(t, l); !errors.Is(err, ErrBudget) {
		t.Fatalf("at exactly the window's end the reserve still holds: %v", err)
	}
	_ = l.pause(context.Background(), time.Second) // advances the fake clock
	if _, err := post(t, l); err != nil {
		t.Fatalf("one second past the window: %v", err)
	}

	l, _ = limiter(&fake{steps: []step{{200, hdr("X-RateLimit-Remaining", 1)}}})
	if _, err := post(t, l); err != nil {
		t.Fatal(err)
	}
	_ = l.pause(context.Background(), 100*time.Hour) // advances the fake clock
	if _, err := post(t, l); !errors.Is(err, ErrBudget) {
		t.Fatalf("with no window named, the count went stale: %v", err)
	}
}

func refusal(toWait int) step {
	return step{http.StatusTooManyRequests, hdr("X-RateLimit-Remaining", 0, "X-RateLimit-ToWait-Sec", toWait)}
}

func TestARefusalWaitsWhatQualysSaidElseHalfAMinute(t *testing.T) {
	// Exactly MaxWait is still waited out and retried.
	f := &fake{steps: []step{refusal(60), refusal(15), ok(299)}}
	l, slept := limiter(f)
	resp, err := post(t, l)
	if err != nil || resp.StatusCode != 200 || f.sent != 3 {
		t.Fatalf("resp %v err %v after %d sends", resp, err, f.sent)
	}
	if fmt.Sprint(*slept) != fmt.Sprint([]time.Duration{time.Minute, 15 * time.Second}) {
		t.Errorf("slept %v", *slept)
	}
	if w := l.Snapshot().Waited; w != 75*time.Second {
		t.Errorf("Waited = %s, want both waits", w)
	}

	// No wait named: thirty seconds.
	f = &fake{steps: []step{{http.StatusTooManyRequests, nil}, ok(299)}}
	l, slept = limiter(f)
	if _, err := post(t, l); err != nil || len(*slept) != 1 || (*slept)[0] != 30*time.Second {
		t.Fatalf("err %v, slept %v", err, *slept)
	}

	// One second past MaxWait: the refusal is handed back, unslept.
	f = &fake{steps: []step{refusal(61)}}
	l, slept = limiter(f)
	resp, err = post(t, l)
	if err != nil || resp.StatusCode != http.StatusTooManyRequests || f.sent != 1 || len(*slept) != 0 {
		t.Fatalf("resp %v err %v sends %d slept %v", resp, err, f.sent, *slept)
	}
}

// A body that cannot be read twice cannot be resent, and the limiter says so
// rather than sending an empty one. A request with no body is simply retried.
func TestARetryNeedsABodyItCanSendAgain(t *testing.T) {
	f := &fake{steps: []step{refusal(5), ok(299)}}
	l, _ := limiter(f)
	req, _ := http.NewRequest(http.MethodPost, "https://qualysapi.example.com/x", nil)
	req.Body, req.GetBody = io.NopCloser(strings.NewReader("once")), nil
	if _, err := l.RoundTrip(req); err == nil || f.sent != 1 {
		t.Fatalf("err %v after %d sends: a spent body was resent", err, f.sent)
	}

	f = &fake{steps: []step{refusal(5), ok(299)}}
	l, _ = limiter(f)
	req, _ = http.NewRequest(http.MethodGet, "https://qualysapi.example.com/x", nil)
	if resp, err := l.RoundTrip(req); err != nil || resp.StatusCode != 200 || f.sent != 2 {
		t.Fatalf("a request with no body: resp %v err %v sends %d", resp, err, f.sent)
	}
}

func conflict(h map[string]int) *http.Response {
	hh := http.Header{}
	for k, v := range h {
		hh.Set(k, fmt.Sprint(v))
	}
	return &http.Response{StatusCode: http.StatusConflict, Header: hh}
}

func TestAConflictIsARefusalOnlyWhenAHeaderSaysTheLimitWasWhy(t *testing.T) {
	for _, c := range []struct {
		name string
		h    map[string]int
		want bool
	}{
		{"a wait is named", hdr("X-RateLimit-ToWait-Sec", 1), true},
		{"a wait of zero", hdr("X-RateLimit-ToWait-Sec", 0, "X-RateLimit-Remaining", 0), false},
		{"more running than allowed", hdr("X-Concurrency-Limit-Limit", 2, "X-Concurrency-Limit-Running", 3), true},
		{"running at the limit", hdr("X-Concurrency-Limit-Limit", 2, "X-Concurrency-Limit-Running", 2), false},
		{"a limit of zero", hdr("X-Concurrency-Limit-Limit", 0, "X-Concurrency-Limit-Running", 3), false},
		{"only the running count", hdr("X-Concurrency-Limit-Running", 3), false},
		{"only the limit", hdr("X-Concurrency-Limit-Limit", 2), false},
		{"no headers", nil, false},
	} {
		if got := refused(conflict(c.h)); got != c.want {
			t.Errorf("%s: refused = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestTheLowBudgetWarningComesOnceAtAFifthLeft(t *testing.T) {
	lowAt := func(remaining int, h map[string]int) int {
		if h == nil {
			h = ok(remaining).h
		}
		l, _ := limiter(&fake{steps: []step{{200, h}}})
		l.Reserve = 0
		warnings := 0
		l.Logf = func(format string, _ ...any) {
			if strings.Contains(format, "low") {
				warnings++
			}
		}
		for i := 0; i < 3; i++ {
			if _, err := post(t, l); err != nil {
				t.Fatal(err)
			}
		}
		return warnings
	}
	if n := lowAt(61, nil); n != 0 {
		t.Errorf("61 of 300 left: %d warnings, want none", n)
	}
	if n := lowAt(60, nil); n != 1 {
		t.Errorf("60 of 300 left (a fifth): %d warnings, want one over three calls", n)
	}
	if n := lowAt(0, hdr("X-RateLimit-Remaining", 1)); n != 0 {
		t.Errorf("limit unknown: %d warnings", n)
	}
	if n := lowAt(0, hdr("X-RateLimit-Limit", 300)); n != 0 {
		t.Errorf("remaining unknown: %d warnings", n)
	}
	if n := lowAt(0, hdr("X-RateLimit-Limit", 0, "X-RateLimit-Remaining", 5)); n != 0 {
		t.Errorf("a limit of zero: %d warnings", n)
	}
}
