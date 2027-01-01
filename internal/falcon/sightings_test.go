package falcon

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestIndicatorsAreClassifiedExactly(t *testing.T) {
	good := map[string]string{
		"Evil.Example":          IOCDomain,
		"203.0.113.9":           IOCIPv4,
		"2001:db8::1":           IOCIPv6,
		strings.Repeat("a", 32): IOCMD5,
		strings.Repeat("B", 64): IOCSHA256,
	}
	for in, want := range good {
		if typ, _, err := ClassifyIndicator(in); err != nil || typ != want {
			t.Errorf("ClassifyIndicator(%q) = %q, %v; want %q", in, typ, err, want)
		}
	}
	for _, bad := range []string{"", "evil", "evil.example/path", "a@b.example", "evil.example'+x", strings.Repeat("a", 40), "-x.example", "1.2.3"} {
		if typ, _, err := ClassifyIndicator(bad); err == nil {
			t.Errorf("ClassifyIndicator(%q) = %q, want refused", bad, typ)
		}
	}
}

func TestSeenOnCountsAndTheServicesEmptyAnswerIsNone(t *testing.T) {
	f, c := newFake(t)
	var got []string
	f.routes["/iocs/queries/indicators/devices/v1"] = func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		got = append(got, q.Get("type")+"="+q.Get("value"))
		if q.Get("value") == "quiet.example" {
			w.WriteHeader(404)
			_, _ = w.Write([]byte(`{"meta":{"trace_id":"t"},"resources":[],"errors":[{"code":404,"message":"No resources found"}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"meta":{"pagination":{"total":3}},"resources":["a","b","c"]}`))
	}
	if n, err := c.SeenOn(context.Background(), "Loud.Example"); err != nil || n != 3 {
		t.Fatalf("loud: %d %v", n, err)
	}
	if n, err := c.SeenOn(context.Background(), "quiet.example"); err != nil || n != 0 {
		t.Fatalf("quiet: %d %v", n, err)
	}
	if _, err := c.SeenOn(context.Background(), "not an indicator"); err == nil {
		t.Fatal("a bad indicator was looked up")
	}
	if strings.Join(got, " ") != "domain=loud.example domain=quiet.example" {
		t.Fatalf("asked %v", got)
	}
}

func TestTechniqueAlertsAsksForTheParentInTheWindow(t *testing.T) {
	f, c := newFake(t)
	var filter string
	f.routes["/alerts/queries/alerts/v2"] = func(w http.ResponseWriter, r *http.Request) {
		filter = r.URL.Query().Get("filter")
		_, _ = w.Write([]byte(`{"meta":{"pagination":{"total":7}},"resources":[]}`))
	}
	since := time.Date(2026, 10, 19, 0, 0, 0, 0, time.UTC)
	n, asked, err := c.TechniqueAlerts(context.Background(), "t1566.002", since)
	if err != nil || n != 7 || asked != "T1566" {
		t.Fatalf("%d %q %v", n, asked, err)
	}
	if filter != "technique_id:'T1566'+created_timestamp:>'2026-10-19T00:00:00Z'" {
		t.Fatalf("filter = %q", filter)
	}
	if _, _, err := c.TechniqueAlerts(context.Background(), "T1566'+x", since); err == nil {
		t.Fatal("a hostile technique was looked up")
	}
}

func TestSensorsCountsOnlyRecentHosts(t *testing.T) {
	f, c := newFake(t)
	var filter string
	f.routes["/devices/queries/devices/v1"] = func(w http.ResponseWriter, r *http.Request) {
		filter = r.URL.Query().Get("filter")
		ok(2100)(w, r)
	}
	if n, err := c.Sensors(context.Background()); err != nil || n != 2100 {
		t.Fatalf("%d %v", n, err)
	}
	if !strings.HasPrefix(filter, "last_seen:>'") {
		t.Fatalf("filter = %q", filter)
	}
}

// The live route sends a pagination block with no total. Reading that as a
// total of 0 hid every sighting from November 20 to December 29, 2026.
func TestSeenOnBelievesTheListedHostsNotAMissingOrSmallTotal(t *testing.T) {
	f, c := newFake(t)
	for body, want := range map[string]int{
		`{"meta":{"pagination":{"limit":100,"offset":"x"}},"resources":["a","b"]}`: 2,
		`{"meta":{"pagination":{"total":0}},"resources":["a","b"]}`:                2,
		`{"meta":{},"resources":["a"]}`:                                            1,
		`{"meta":{"pagination":{"total":480}},"resources":["a"]}`:                  480,
		`{"meta":{"pagination":{"limit":100}},"resources":[]}`:                     0,
	} {
		f.routes["/iocs/queries/indicators/devices/v1"] = func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }
		if n, err := c.SeenOn(context.Background(), "a.example"); err != nil || n != want {
			t.Errorf("%s: %d, %v; want %d", body, n, err, want)
		}
	}
}

type canned struct {
	n   int
	err error
}

func (c canned) SeenOn(context.Context, string) (int, error) { return c.n, c.err }

func TestProveSeenOnFailsOnZeroOnErrorAndOnAValueThatIsNoDomain(t *testing.T) {
	ctx := context.Background()
	if err := ProveSeenOn(ctx, canned{n: 1}, "login.example.com"); err != nil {
		t.Errorf("one host is proof: %v", err)
	}
	for _, x := range []struct {
		c      canned
		canary string
	}{{canned{}, "login.example.com"}, {canned{err: context.DeadlineExceeded}, "login.example.com"}, {canned{n: 5}, "203.0.113.9"}, {canned{n: 5}, "nope"}} {
		if err := ProveSeenOn(ctx, x.c, x.canary); err == nil {
			t.Errorf("%+v: want an error", x)
		}
	}
}

func TestSightingGroups(t *testing.T) {
	for _, x := range []struct {
		typ, val string
		hosts    int
		first    bool
		want     string
	}{
		{IOCIPv4, "172.16.4.9", 57, true, GroupOwn},
		{IOCIPv4, "169.254.169.254", 100, false, GroupOwn},
		{IOCIPv4, "100.64.1.1", 1, true, GroupOwn},
		{IOCIPv6, "fd00::1", 1, true, GroupOwn},
		{IOCIPv4, "172.32.0.1", 1, true, GroupLead},
		{IOCDomain, "cdn.example", 100, true, GroupCommon},
		// From nobody to a hundred is news, and so is a file on that many.
		{IOCDomain, "cdn.example", 100, false, GroupLead},
		{IOCSHA256, strings.Repeat("a", 64), 100, true, GroupLead},
		{IOCDomain, "skimmer.example", 10, true, GroupLead},
	} {
		if got := SightingGroup(x.typ, x.val, x.hosts, x.first); got != x.want {
			t.Errorf("%+v: %q", x, got)
		}
	}
	if HostsText(100) != "100 or more" || HostsText(99) != "99" || HostsText(480) != "480" {
		t.Error("HostsText")
	}
}
