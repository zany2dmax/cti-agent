package qualys

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

// scopeServer answers one detection page and records the query it was sent.
func scopeServer(t *testing.T, got *url.Values) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*got = r.URL.Query()
		_, _ = fmt.Fprint(w, detectionPage([]string{"192.0.2.1"}, ""))
	}))
}

func TestATagScopeLimitsTheDetectionQueryByID(t *testing.T) {
	var q url.Values
	srv := scopeServer(t, &q)
	defer srv.Close()
	c := New(srv.URL, "u", "p", "", time.Hour)
	c.SetTagScope("123, 456", "Cloud Agent")

	if _, err := c.HostDetections(context.Background(), []int{100}); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"use_tags": "1", "tag_set_by": "id",
		"tag_include_selector": "any", "tag_set_include": "123,456"}
	for k, v := range want {
		if q.Get(k) != v {
			t.Errorf("%s = %q, want %q", k, q.Get(k), v)
		}
	}
	if s := c.Scope(); s != "hosts tagged Cloud Agent in Qualys" {
		t.Errorf("Scope() = %q", s)
	}
}

func TestNoTagScopeSendsNoTagParameters(t *testing.T) {
	var q url.Values
	srv := scopeServer(t, &q)
	defer srv.Close()
	c := New(srv.URL, "u", "p", "", time.Hour)
	c.SetTagScope("", "Cloud Agent")

	if _, err := c.HostDetections(context.Background(), []int{100}); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"use_tags", "tag_set_by", "tag_set_include"} {
		if q.Has(k) {
			t.Errorf("%s sent with no tag IDs set: %q", k, q.Get(k))
		}
	}
	if c.Scope() != "" {
		t.Errorf("Scope() = %q with no tags, want empty (every host)", c.Scope())
	}
}

func TestAScopeWithoutALabelNamesTheIDs(t *testing.T) {
	c := New("https://qualys.invalid", "u", "p", "", time.Hour)
	c.SetTagScope("123,456", "")
	if s := c.Scope(); s != "hosts with Qualys tag ID 123 or 456" {
		t.Errorf("Scope() = %q", s)
	}
}
