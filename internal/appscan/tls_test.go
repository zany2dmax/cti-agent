package appscan

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zany2dmax/cti-agent/internal/health"
	"github.com/zany2dmax/cti-agent/internal/ssllabs"
)

// Invented hosts only: this repository is public.

func TestTLSHostKeepsWwwAndDropsTheRest(t *testing.T) {
	for in, want := range map[string]string{
		"https://WWW.Example.test:8443/login": "www.example.test",
		"example.test.":                       "example.test",
		"shop.example.test/path":              "shop.example.test",
		"https://exa mple.test":               "",
		"x@example.test":                      "",
		"":                                    "",
	} {
		if got := TLSHost(in); got != want {
			t.Errorf("TLSHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTLSTargetsJoinsAppsAndSitesByHost(t *testing.T) {
	apps := []App{{ID: "1", Name: "Portal", URL: "https://portal.example.test/"},
		{ID: "2", Name: "Shop", URL: "https://www.example.test"}, {ID: "3", Name: "No URL"}}
	sites := []Site{{Domain: "example.test", Host: "www.example.test"}, {Domain: "other.test", Host: "other.test"}}
	got := TLSTargets(apps, sites)
	if len(got) != 3 {
		t.Fatalf("targets %+v", got)
	}
	if got[2].Host != "www.example.test" || len(got[2].Apps) != 1 || len(got[2].Sites) != 1 {
		t.Errorf("joined host: %+v", got[2])
	}
}

func TestPrivateHostsAreNeverSent(t *testing.T) {
	resolve := func(m map[string][]string) Resolver {
		return func(h string) ([]net.IP, error) {
			var ips []net.IP
			for _, s := range m[h] {
				ips = append(ips, net.ParseIP(s))
			}
			if ips == nil {
				return nil, &net.DNSError{Err: "no such host", Name: h, IsNotFound: true}
			}
			return ips, nil
		}
	}(map[string][]string{
		"public.example.test":   {"10.0.0.5", "192.0.2.10"},
		"internal.example.test": {"10.1.2.3", "fd00::1"},
		"cgnat.example.test":    {"100.64.1.1"},
	})
	for host, want := range map[string]bool{
		"public.example.test": true, "internal.example.test": false, "cgnat.example.test": false,
		"gone.example.test": false, "intranet": false, "127.0.0.1": false, "192.0.2.10": true,
	} {
		if ok, _, err := PublicHost(host, resolve); ok != want || err != nil {
			t.Errorf("%s: public %v, err %v", host, ok, err)
		}
	}
}

func TestOldestGradeGoesFirst(t *testing.T) {
	d := func(day int) time.Time { return time.Date(2026, 12, day, 0, 0, 0, 0, time.UTC) }
	st := TLSState{Hosts: map[string]TLSGrade{
		"a.example.test": {Grade: "A", Tested: d(20)},
		"b.example.test": {Grade: "A", Tested: d(10)},
	}}
	got := TLSOrder([]string{"a.example.test", "b.example.test", "c.example.test"}, st)
	if strings.Join(got, ",") != "c.example.test,b.example.test,a.example.test" {
		t.Errorf("order %v", got)
	}
}

func TestMergeKeepsOlderGradesWhenACallFailed(t *testing.T) {
	old := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	now := old.Add(7 * 24 * time.Hour)
	st := TLSState{Hosts: map[string]TLSGrade{
		"a.example.test":    {Grade: "A", Tested: old},
		"b.example.test":    {Grade: "B", Tested: old},
		"gone.example.test": {Grade: "F", Tested: old},
	}}
	targets := []TLSTarget{{Host: "a.example.test"}, {Host: "b.example.test"}, {Host: "c.example.test"}, {Host: "in.example.test"}}
	res := []ssllabs.Result{
		{Host: "a.example.test", Failed: true, Why: "SSL Labs answered 500"},
		{Host: "b.example.test", Grade: "A+", Tested: now, Graded: 2, Endpoints: 2},
		{Host: "c.example.test", Why: "Unable to connect to the server", Tested: now},
	}
	next := MergeTLS(st, targets, map[string]string{"in.example.test": "resolves only to private addresses"}, res, ssllabs.Summary{}, "", now)
	if g := next.Hosts["a.example.test"]; g.Grade != "A" || !g.Tested.Equal(old) {
		t.Errorf("a failed call replaced the older grade: %+v", g)
	}
	if next.Hosts["b.example.test"].Grade != "A+" {
		t.Errorf("b: %+v", next.Hosts["b.example.test"])
	}
	if g := next.Hosts["c.example.test"]; g.Grade != "" || g.Why == "" {
		t.Errorf("c: %+v", g)
	}
	if _, ok := next.Hosts["gone.example.test"]; ok {
		t.Error("a host on neither list was kept")
	}
	if !next.Hosts["in.example.test"].NotPublic || next.Run.Graded != 2 {
		t.Errorf("run %+v hosts %+v", next.Run, next.Hosts)
	}
}

// A resolver that does not answer says nothing about the host. Read as "not
// public" it replaced every grade on file and no gap was reported.
func TestAFailedLookupKeepsTheGradeAndIsReported(t *testing.T) {
	for _, down := range []error{errors.New("dial udp: connection refused"),
		&net.DNSError{Err: "server misbehaving", Name: "f.example.test", IsTemporary: true}} {
		ok, why, err := PublicHost("f.example.test", func(string) ([]net.IP, error) { return nil, down })
		if ok || why != "" || !errors.Is(err, down) {
			t.Fatalf("%v: ok %v why %q err %v", down, ok, why, err)
		}
	}
	old := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	now := old.Add(7 * 24 * time.Hour)
	st := TLSState{Hosts: map[string]TLSGrade{"f.example.test": {Grade: "F", Tested: old}}}
	targets := []TLSTarget{{Host: "f.example.test"}, {Host: "never.example.test"}}
	res := []ssllabs.Result{{Host: "f.example.test", Failed: true, Why: "the name lookup failed"},
		{Host: "never.example.test", Failed: true, Why: "the name lookup failed"}}
	next := MergeTLS(st, targets, nil, res, ssllabs.Summary{}, "", now)
	if g := next.Hosts["f.example.test"]; g.Grade != "F" || !g.Tested.Equal(old) || len(next.BelowA()) != 1 {
		t.Errorf("the grade on file was lost: %+v", next.Hosts)
	}
	r := health.New("appscan", now)
	TLSHealth(&r, next, targets, true, now)
	got := map[string]string{}
	for _, g := range r.Gaps {
		got[g.Subject] = g.Kind
	}
	if got["SSL Labs"] != "ssllabs_unavailable" || got["never.example.test"] != "ssllabs_stale" {
		t.Errorf("gaps %+v", r.Gaps)
	}
}

// A website list that could not be read is not an empty list: its hosts keep
// their grades and the health report says so.
func TestAnUnreadableListDropsNoGrades(t *testing.T) {
	old := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	now := old.Add(7 * 24 * time.Hour)
	st := TLSState{Hosts: map[string]TLSGrade{"app.example.test": {Grade: "B", Tested: old},
		"site.example.test": {Grade: "F", Tested: old}}}
	targets := []TLSTarget{{Host: "app.example.test"}}
	res := []ssllabs.Result{{Host: "app.example.test", Grade: "A", Tested: now, Graded: 1, Endpoints: 1}}
	next := MergeTLS(st, targets, nil, res, ssllabs.Summary{}, "the live-websites list", now)
	if next.Hosts["site.example.test"].Grade != "F" || next.Hosts["app.example.test"].Grade != "A" {
		t.Errorf("hosts %+v", next.Hosts)
	}
	r := health.New("appscan", now)
	TLSHealth(&r, next, targets, true, now)
	if len(r.Gaps) != 1 || !strings.Contains(r.Gaps[0].Detail, "the live-websites list could not be read - 1 host(s)") {
		t.Errorf("gaps %+v", r.Gaps)
	}
	// Nothing was kept because of it: nothing to report (a box without the
	// domains lane never has the list).
	if n := MergeTLS(TLSState{}, targets, nil, res, ssllabs.Summary{}, "the live-websites list", now); n.Run.ListProblem != "" {
		t.Errorf("list problem %q with no grades at stake", n.Run.ListProblem)
	}
}

func TestSaveAndLoadRoundTripAndRefuseNonsense(t *testing.T) {
	p := filepath.Join(t.TempDir(), "appscan-ssllabs.json")
	if st, err := LoadTLS(p); err != nil || len(st.Hosts) != 0 {
		t.Fatalf("missing file: %+v %v", st, err)
	}
	st := TLSState{Hosts: map[string]TLSGrade{"a.example.test": {Grade: "A-", Tested: time.Now().UTC()}}}
	if err := SaveTLS(p, st); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode().Perm())
	}
	back, err := LoadTLS(p)
	if err != nil || back.Hosts["a.example.test"].Grade != "A-" {
		t.Errorf("back %+v %v", back, err)
	}
	if err := SaveTLS(p, TLSState{Hosts: map[string]TLSGrade{"a.example.test": {Grade: "<b>"}}}); err == nil {
		t.Error("an unknown grade was written")
	}
	if err := SaveTLS(p, TLSState{Hosts: map[string]TLSGrade{"bad host\n": {Grade: "A"}}}); err == nil {
		t.Error("a host that is not a host name was written")
	}
}

func testTLS() *TLSState {
	d := time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)
	return &TLSState{Hosts: map[string]TLSGrade{
		"portal.example.test": {Grade: "A+", Tested: d, Graded: 1, Endpoints: 1},
		"old.example.test":    {Grade: "C", Tested: d, Graded: 2, Endpoints: 2},
		"site.example.test":   {Grade: "T", Tested: d},
		"down.example.test":   {Why: "Unable to connect to the server", Tested: d},
		"in.example.test":     {NotPublic: true, Why: "resolves only to private addresses", Tested: d},
		"pub.example.test":    {Grade: "A", Tested: d, Public: true},
	}}
}

func TestTheLineSaysTheGradeAndWhetherItIsBelowA(t *testing.T) {
	st := testTLS()
	for host, want := range map[string]string{
		"portal.example.test": "TLS: A+ (SSL Labs, 2026-12-31)",
		"old.example.test":    "TLS: C (SSL Labs, 2026-12-31) - below A",
		"site.example.test":   "TLS: T (SSL Labs, 2026-12-31) - below A",
		"down.example.test":   "TLS: no grade (SSL Labs, 2026-12-31: Unable to connect to the server)",
		"in.example.test":     "TLS: not tested - resolves only to private addresses",
		"pub.example.test":    "TLS: A (SSL Labs, 2026-12-31) - FAULT: SSL Labs lists this result publicly",
	} {
		if got, _, _ := st.TLSLine(host); got != want {
			t.Errorf("%s: %q", host, got)
		}
	}
	if _, _, ok := st.TLSLine("never.example.test"); ok {
		t.Error("a host with no entry got a line")
	}
	h, _, _ := st.TLSLineHTML("old.example.test")
	if !strings.Contains(h, `href="https://www.ssllabs.com/ssltest/analyze.html?d=old.example.test&amp;hideResults=on"`) {
		t.Errorf("link: %s", h)
	}
	if h, _, _ := st.TLSLineHTML("in.example.test"); strings.Contains(h, "<a ") {
		t.Errorf("a host never sent got a link: %s", h)
	}
	if got := strings.Join(st.BelowA(), ","); got != "old.example.test,site.example.test" {
		t.Errorf("below A: %s", got)
	}
}

func TestTheWeeklyReportShowsEveryGrade(t *testing.T) {
	week := []ScanResult{{Provider: "qualys-was", App: "Portal", AppID: "1", Reference: "was/1",
		Complete: true, AppURL: "https://portal.example.test/"}}
	apps := []App{{ID: "1", Name: "Portal", URL: "https://portal.example.test/"},
		{ID: "2", Name: "Old App", URL: "https://old.example.test"}}
	b := RenderReportTLS(week, apps, testTLS(), time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC), false)
	for _, want := range []string{
		"2 website(s) below A on TLS.",
		"TLS: A+ (SSL Labs, 2026-12-31)",          // under Portal's OPEN NOW row
		"TLS: C (SSL Labs, 2026-12-31) - below A", // under Old App, NOT SCANNED
		"TLS, OTHER WEBSITES (4)",
		"site.example.test",
	} {
		if !strings.Contains(b.Text, want) {
			t.Errorf("text has no %q:\n%s", want, b.Text)
		}
	}
	if !strings.Contains(b.HTML, "ssllabs.com/ssltest/analyze.html?d=portal.example.test") {
		t.Error("the HTML has no link to the results page")
	}
	// Other websites: below A first.
	i, j := strings.Index(b.Text, "site.example.test"), strings.Index(b.Text, "down.example.test")
	if i < 0 || j < 0 || i > j {
		t.Error("below-A hosts are not listed first")
	}
	// Off: the report is as it was.
	plain := RenderReport(week, apps, time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC), false)
	if strings.Contains(plain.Text, "TLS") {
		t.Error("TLS lines with grading off")
	}
}

func TestTheOwnerEmailShowsItsWebsitesGrade(t *testing.T) {
	d := Delivery{App: "Old App", AppID: "2", URL: "https://old.example.test/", TLS: testTLS()}
	m := RenderOwnerMail(d, "", "")
	if !strings.Contains(m.HTML, "TLS: C (SSL Labs, 2026-12-31) - below A") {
		t.Errorf("no grade in the owner email")
	}
	d.TLS = nil
	if strings.Contains(RenderOwnerMail(d, "", "").HTML, "SSL Labs") {
		t.Error("a grade with grading off")
	}
}

func TestHealthSaysWhenGradingStoppedOrWentStale(t *testing.T) {
	now := time.Date(2027, 1, 31, 0, 0, 0, 0, time.UTC)
	targets := []TLSTarget{{Host: "fresh.example.test"}, {Host: "old.example.test"}, {Host: "skipped.example.test"},
		{Host: "new.example.test"}, {Host: "in.example.test"}}
	st := TLSState{
		Run: TLSRun{At: now.Add(-24 * time.Hour), Problem: "SSL Labs answered 441", Unreached: []string{"skipped.example.test"}},
		Hosts: map[string]TLSGrade{
			"fresh.example.test": {Grade: "A", Tested: now.Add(-48 * time.Hour)},
			"old.example.test":   {Grade: "A", Tested: now.Add(-30 * 24 * time.Hour)},
			"in.example.test":    {NotPublic: true, Tested: now.Add(-60 * 24 * time.Hour)},
		}}
	r := health.New("appscan", now)
	TLSHealth(&r, st, targets, true, now)
	got := map[string]string{}
	for _, g := range r.Gaps {
		got[g.Subject] = g.Kind
	}
	want := map[string]string{"SSL Labs": "ssllabs_unavailable", "old.example.test": "ssllabs_stale",
		"skipped.example.test": "ssllabs_stale"}
	if len(got) != len(want) {
		t.Errorf("gaps %+v", r.Gaps)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %q", k, got[k])
		}
	}
	off := health.New("appscan", now)
	TLSHealth(&off, st, targets, false, now)
	if len(off.Gaps) != 0 {
		t.Error("gaps with grading off")
	}
}
