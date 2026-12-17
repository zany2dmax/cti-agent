package azure

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Invented IDs only: the repository is public.
const (
	tenant = "00000000-1111-2222-3333-444444444444"
	client = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	sub    = "12345678-90ab-cdef-1234-567890abcdef"
)

func testClient(t *testing.T, h http.Handler) *Client {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	c, err := New(tenant, client, "s3cret-value")
	if err != nil {
		t.Fatal(err)
	}
	c.tokenURL = srv.URL + "/token"
	c.queryURL = srv.URL + "/query"
	c.sleep = func(time.Duration) {}
	return c
}

func TestNewRefusesValuesThatAreNotIDs(t *testing.T) {
	for name, args := range map[string][3]string{
		"tenant with a slash": {"evil.example/x", client, "s"},
		"client not a GUID":   {tenant, "not-a-guid", "s"},
		"empty secret":        {tenant, client, ""},
	} {
		if _, err := New(args[0], args[1], args[2]); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := New("contoso.onmicrosoft.com", client, "s"); err != nil {
		t.Errorf("a tenant domain was refused: %v", err)
	}
}

func TestQueryFollowsSkipTokenAndCachesTheToken(t *testing.T) {
	tokens, pages := 0, 0
	c := testClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			tokens++
			_ = r.ParseForm()
			if r.Form.Get("scope") != "https://management.azure.com/.default" || r.Form.Get("grant_type") != "client_credentials" {
				t.Errorf("token form: %v", r.Form)
			}
			_, _ = io.WriteString(w, `{"access_token":"tok","expires_in":3600}`)
		case "/query":
			pages++
			if r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer tok" {
				t.Errorf("query request: %s %q", r.Method, r.Header.Get("Authorization"))
			}
			var body struct {
				Subscriptions []string       `json:"subscriptions"`
				Options       map[string]any `json:"options"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if len(body.Subscriptions) != 1 || body.Subscriptions[0] != sub {
				t.Errorf("subscriptions: %v", body.Subscriptions)
			}
			if body.Options["$skipToken"] == nil {
				_, _ = io.WriteString(w, `{"data":[{"n":1},{"n":2}],"$skipToken":"next"}`)
				return
			}
			_, _ = io.WriteString(w, `{"data":[{"n":3}]}`)
		}
	}))
	rows, err := c.Query(context.Background(), "resources | take 3", []string{sub}, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 || pages != 2 || tokens != 1 {
		t.Fatalf("rows=%d pages=%d tokens=%d", len(rows), pages, tokens)
	}
}

func TestQueryRetriesThrottlingThenGivesUp(t *testing.T) {
	calls := 0
	c := testClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_, _ = io.WriteString(w, `{"access_token":"tok","expires_in":3600}`)
			return
		}
		calls++
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"error":{"code":"RateLimiting","message":"slow down"}}`)
	}))
	_, err := c.Query(context.Background(), "q", nil, 10)
	if err == nil || calls != maxTries || !strings.Contains(err.Error(), "RateLimiting") {
		t.Fatalf("calls=%d err=%v", calls, err)
	}
}

func TestARefusedTokenNamesTheCodeNotTheBody(t *testing.T) {
	c := testClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"error":"invalid_client","error_description":"secret s3cret-value is wrong","error_codes":[7000215]}`)
	}))
	_, err := c.Query(context.Background(), "q", nil, 10)
	if err == nil {
		t.Fatal("no error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "AADSTS7000215") || strings.Contains(msg, "s3cret") {
		t.Fatalf("error: %s", msg)
	}
}

func TestQueryRefusesASubscriptionThatIsNotAnID(t *testing.T) {
	c := testClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("a request was sent")
	}))
	if _, err := c.Query(context.Background(), "q", []string{"all"}, 10); err == nil {
		t.Fatal("accepted")
	}
}

func TestAccessDeniedIsAnError(t *testing.T) {
	c := testClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/token" {
			_, _ = io.WriteString(w, `{"access_token":"tok","expires_in":3600}`)
			return
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"error":{"code":"AuthorizationFailed","message":"no access"}}`)
	}))
	_, err := c.Query(context.Background(), "q", nil, 10)
	if err == nil || !strings.Contains(err.Error(), "AuthorizationFailed") {
		t.Fatalf("err=%v", err)
	}
}
