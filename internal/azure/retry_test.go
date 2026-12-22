package azure

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// Waiting, retrying, paging and the token cache: the parts of the client that
// decide how long a run takes and when it gives up.

func TestBackoffHonoursRetryAfterUpToAMinute(t *testing.T) {
	for _, c := range []struct {
		retryAfter string
		try        int
		want       time.Duration
	}{
		{"0", 3, 0},
		{" 7 ", 1, 7 * time.Second},
		{"60", 1, 60 * time.Second},
		{"61", 1, 60 * time.Second},
		{"3600", 1, 60 * time.Second},
		// Nothing usable from the server: wait longer each time.
		{"", 1, 2 * time.Second},
		{"", 2, 8 * time.Second},
		{"", 3, 18 * time.Second},
		{"-5", 2, 8 * time.Second},
		{"Wed, 21 Oct 2099 07:28:00 GMT", 1, 2 * time.Second},
	} {
		if got := backoff(c.retryAfter, c.try); got != c.want {
			t.Errorf("backoff(%q, %d) = %s, want %s", c.retryAfter, c.try, got, c.want)
		}
	}
}

func TestTheClientTimesOutEachRequest(t *testing.T) {
	c, err := New(tenant, client, "s3cret-value")
	if err != nil {
		t.Fatal(err)
	}
	if c.http.Timeout != 90*time.Second {
		t.Errorf("request timeout %s, want 90s", c.http.Timeout)
	}
}

// tokenServer answers /token with the given lifetime and counts the requests;
// /query answers one empty page.
func tokenServer(t *testing.T, expiresIn string) (*Client, *int) {
	t.Helper()
	tokens := 0
	c := testClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			tokens++
			_, _ = io.WriteString(w, `{"access_token":"tok","expires_in":`+expiresIn+`}`)
			return
		}
		_, _ = io.WriteString(w, `{"data":[]}`)
	}))
	return c, &tokens
}

func TestATokenWithUnderFiveMinutesLeftIsReplaced(t *testing.T) {
	for _, c := range []struct {
		expiresIn string
		want      int
	}{
		{"3600", 1}, // plenty left: one token for both queries
		{"299", 2},  // under five minutes: asked for again
		{"0", 2},
	} {
		cl, tokens := tokenServer(t, c.expiresIn)
		for i := 0; i < 2; i++ {
			if _, err := cl.Query(context.Background(), "q", nil, 10); err != nil {
				t.Fatal(err)
			}
		}
		if *tokens != c.want {
			t.Errorf("expires_in %s: %d token requests, want %d", c.expiresIn, *tokens, c.want)
		}
	}
}

func TestATokenAnswerWithNoTokenIsAnError(t *testing.T) {
	for _, body := range []string{`{"access_token":""}`, `{}`, `not json`} {
		c := testClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/token" {
				t.Error("a query was sent with no token")
			}
			_, _ = io.WriteString(w, body)
		}))
		if _, err := c.Query(context.Background(), "q", nil, 10); err == nil {
			t.Errorf("token body %q was accepted", body)
		}
	}
}

func TestEntraCodeGivesTheErrorAndTheFirstCode(t *testing.T) {
	for body, want := range map[string]string{
		`{"error":"invalid_client","error_codes":[7000215,50126]}`: " invalid_client (AADSTS7000215)",
		`{"error":"invalid_client"}`:                               " invalid_client",
		`{"error_codes":[7000222]}`:                                " (AADSTS7000222)",
		`{}`:                                                       "",
		`<html>proxy error</html>`:                                 "",
	} {
		if got := entraCode([]byte(body)); got != want {
			t.Errorf("entraCode(%s) = %q, want %q", body, got, want)
		}
	}
}

func TestArmCodeNeedsACode(t *testing.T) {
	if got := armCode([]byte(`{"error":{"code":"InvalidQuery","message":"bad query"}}`)); got != ": InvalidQuery bad query" {
		t.Errorf("armCode = %q", got)
	}
	for _, body := range []string{`{"error":{"message":"no code"}}`, `not json`, `{}`} {
		if got := armCode([]byte(body)); got != "" {
			t.Errorf("armCode(%s) = %q, want nothing", body, got)
		}
	}
}

// queryBodies runs one query against a server that answers a single empty
// page, and returns the request bodies it received.
func queryBodies(t *testing.T, subs []string, pageSize int) []map[string]any {
	t.Helper()
	var got []map[string]any
	c := testClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_, _ = io.WriteString(w, `{"access_token":"tok","expires_in":3600}`)
			return
		}
		var b map[string]any
		_ = json.NewDecoder(r.Body).Decode(&b)
		got = append(got, b)
		_, _ = io.WriteString(w, `{"data":[]}`)
	}))
	if _, err := c.Query(context.Background(), "q", subs, pageSize); err != nil {
		t.Fatal(err)
	}
	return got
}

func TestThePageSizeIsKeptInsideWhatResourceGraphAllows(t *testing.T) {
	for in, want := range map[int]float64{1: 1, 500: 500, 1000: 1000, 0: 1000, -3: 1000, 1001: 1000} {
		b := queryBodies(t, nil, in)
		if top := b[0]["options"].(map[string]any)["$top"]; top != want {
			t.Errorf("page size %d sent $top %v, want %v", in, top, want)
		}
	}
}

func TestNoSubscriptionsMeansTheFieldIsLeftOut(t *testing.T) {
	if b := queryBodies(t, nil, 10); len(b) != 1 || b[0]["subscriptions"] != nil {
		t.Errorf("body: %v", b)
	}
	if _, ok := queryBodies(t, nil, 10)[0]["options"].(map[string]any)["$skipToken"]; ok {
		t.Error("the first page carried a skip token")
	}
	if b := queryBodies(t, []string{sub}, 10); b[0]["subscriptions"] == nil {
		t.Errorf("body: %v", b)
	}
}

func TestAQueryThatNeverEndsIsRefusedNotCut(t *testing.T) {
	pages := 0
	c := testClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_, _ = io.WriteString(w, `{"access_token":"tok","expires_in":3600}`)
			return
		}
		pages++
		_, _ = io.WriteString(w, `{"data":[{"n":1}],"$skipToken":"more"}`)
	}))
	rows, err := c.Query(context.Background(), "q", nil, 10)
	if err == nil || rows != nil {
		t.Fatalf("%d rows and err %v: a partial answer was returned", len(rows), err)
	}
	if pages != maxPages {
		t.Errorf("%d pages fetched, want %d", pages, maxPages)
	}
}

func TestOnlyThrottlingAndServerErrorsAreRetried(t *testing.T) {
	for _, c := range []struct {
		status    int
		wantCalls int
	}{
		{http.StatusTooManyRequests, maxTries},
		{http.StatusInternalServerError, maxTries},
		{http.StatusServiceUnavailable, maxTries},
		{http.StatusBadRequest, 1},
		{http.StatusNotFound, 1},
		{499, 1},
	} {
		calls := 0
		var waits []time.Duration
		cl := testClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/token" {
				_, _ = io.WriteString(w, `{"access_token":"tok","expires_in":3600}`)
				return
			}
			calls++
			w.Header().Set("Retry-After", "3")
			w.WriteHeader(c.status)
		}))
		cl.sleep = func(d time.Duration) { waits = append(waits, d) }
		_, err := cl.Query(context.Background(), "q", nil, 10)
		if err == nil || !strings.Contains(err.Error(), "HTTP ") {
			t.Errorf("status %d: err %v", c.status, err)
		}
		if calls != c.wantCalls || len(waits) != c.wantCalls-1 {
			t.Errorf("status %d: %d calls and %d waits, want %d and %d", c.status, calls, len(waits), c.wantCalls, c.wantCalls-1)
		}
		for _, d := range waits {
			if d != 3*time.Second {
				t.Errorf("status %d: waited %s, want the server's 3s", c.status, d)
			}
		}
	}
}

func TestAThrottledQueryThatThenAnswersSucceeds(t *testing.T) {
	calls := 0
	c := testClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_, _ = io.WriteString(w, `{"access_token":"tok","expires_in":3600}`)
			return
		}
		calls++
		if calls < maxTries {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = io.WriteString(w, `{"data":[{"n":1}]}`)
	}))
	rows, err := c.Query(context.Background(), "q", nil, 10)
	if err != nil || len(rows) != 1 || calls != maxTries {
		t.Fatalf("rows=%d calls=%d err=%v: the last allowed try must still count", len(rows), calls, err)
	}
}
