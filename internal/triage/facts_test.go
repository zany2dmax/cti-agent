package triage

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/zany2dmax/cti-agent/internal/falcon"
)

type fakeSource struct {
	apps    map[string]*falcon.AppSearch
	seen    map[string]int
	alerts  map[string]int
	asked   []string
	sawName []string
}

func (f *fakeSource) FindApps(_ context.Context, name string, _ falcon.FindOpts) (*falcon.AppSearch, error) {
	f.sawName = append(f.sawName, name)
	if r, ok := f.apps[name]; ok {
		return r, nil
	}
	return &falcon.AppSearch{}, nil
}

func (f *fakeSource) SeenOn(_ context.Context, ind string) (int, error) {
	f.asked = append(f.asked, ind)
	if ind == "boom.example" {
		return 0, errors.New("falcon down")
	}
	return f.seen[ind], nil
}

func (f *fakeSource) TechniqueAlerts(_ context.Context, t string, _ time.Time) (int, string, error) {
	parent := strings.SplitN(t, ".", 2)[0]
	return f.alerts[parent], parent, nil
}

func (f *fakeSource) Sensors(context.Context) (int, error) { return 2128, nil }

func TestCompareVersions(t *testing.T) {
	cases := []struct {
		a, b string
		c    int
		ok   bool
	}{
		{"157.0.8089.0", "157.0.8100", -1, true},
		{"131.0.6778.86", "131.0.6778.86", 0, true},
		{"131.0.6778.86.0", "131.0.6778.86", 0, true},
		{"132", "131.9.9", 1, true},
		{"5.0 (1018.5.5)", "5.1", 0, false},
		{"2.43-2ubuntu2.7", "2.44", 0, false},
	}
	for _, c := range cases {
		got, ok := compareVersions(c.a, c.b)
		if got != c.c || ok != c.ok {
			t.Errorf("compareVersions(%q, %q) = %d, %v; want %d, %v", c.a, c.b, got, ok, c.c, c.ok)
		}
	}
}

func TestIndicatorsAreRefangedAndLinksOnlyWhenDefanged(t *testing.T) {
	body := "C2 at evil[.]example and 203.0.113.9; payload sha256 " + strings.Repeat("a", 64) +
		". See hxxps://drop[.]example/x and https://www.microsoft.com/advisory" +
		"\nIt fetches b[.]php and run[.]ps1"
	ex := Extract(body)
	got := strings.Join(indicators(body, ex), " ")
	for _, want := range []string{"evil.example", "203.0.113.9", strings.Repeat("a", 64), "drop.example"} {
		if !strings.Contains(got, want) {
			t.Errorf("indicators %q missing %q", got, want)
		}
	}
	if strings.Contains(got, "b.php") || strings.Contains(got, "run.ps1") {
		t.Errorf("a file name was treated as a domain: %q", got)
	}
	if strings.Contains(got, "microsoft.com") {
		t.Errorf("an ordinary reference link was treated as an indicator: %q", got)
	}
}

func TestGatherBuildsTheSheetFromFactsOnly(t *testing.T) {
	src := &fakeSource{
		apps: map[string]*falcon.AppSearch{"Chrome": {Total: 30, Apps: []falcon.AppSummary{{
			Vendor: "Google LLC", Name: "Google Chrome", Hosts: 10,
			Versions:  map[string]int{"131.0.6778.85": 6, "131.0.6778.86": 3, "weird": 1},
			HostTypes: map[string]int{"Workstation": 9, "Server": 1}, Exposure: map[string]int{"unknown": 10},
		}}}},
		seen:   map[string]int{"evil.example": 2},
		alerts: map[string]int{"T1566": 4},
	}
	body := "Chrome before 131.0.6778.86 is exploited. C2 evil[.]example, boom[.]example, 198.51.100.7 (T1566.002)."
	ex := Extract(body)
	subj := &Subjects{Schema: SubjectsSchema, Items: []Subject{
		{Product: "Chrome", Vendor: "Google", FixedIn: "131.0.6778.86", Techniques: []string{"T1566.002", "T1203"}, Inferred: []string{"T1203"}},
		{Product: "x'+vendor:*", Title: "hostile"},
	}}
	fs := Gather(context.Background(), src, body, ex, subj, nil, time.Now(), "Site A; Site B")
	if fs.Sensors != 2128 || fs.BlindSpots != "Site A; Site B" {
		t.Errorf("sheet header = %+v", fs)
	}
	chrome := fs.Subjects[0]
	if len(chrome.Apps) != 1 {
		t.Fatalf("chrome = %+v", chrome)
	}
	a := chrome.Apps[0]
	if !a.VendorMatches || a.BelowFixed == nil || *a.BelowFixed != 6 || a.UncomparedHosts != 1 || a.Exposure != nil {
		t.Errorf("app fact = %+v", a)
	}
	if fs.Subjects[1].Skipped == "" || len(src.sawName) != 1 {
		t.Errorf("a hostile product name reached the lookup: %v / %+v", src.sawName, fs.Subjects[1])
	}
	byVal := map[string]IndicatorFact{}
	for _, i := range fs.Indicators {
		byVal[i.Value] = i
	}
	if byVal["evil.example"].Hosts != 2 || byVal["boom.example"].Error == "" || byVal["198.51.100.7"].Type != falcon.IOCIPv4 {
		t.Errorf("indicators = %+v", fs.Indicators)
	}
	var srcs []string
	for _, tf := range fs.Techniques {
		srcs = append(srcs, tf.ID+"="+tf.Source)
	}
	if strings.Join(srcs, " ") != "T1566.002=advisory T1203=reader" || fs.Techniques[0].Alerts != 4 || fs.Techniques[0].Asked != "T1566" {
		t.Errorf("techniques = %+v", fs.Techniques)
	}
}

func TestIndicatorLookupsAreCapped(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 40; i++ {
		b.WriteString("host" + string(rune('a'+i%26)) + string(rune('a'+i/26)) + "[.]example ")
	}
	src := &fakeSource{}
	fs := Gather(context.Background(), src, b.String(), Extract(b.String()), nil, nil, time.Now(), "")
	if len(src.asked) != maxIndicatorLookups || len(fs.Indicators) != 40 {
		t.Fatalf("asked %d, listed %d", len(src.asked), len(fs.Indicators))
	}
}

// The indicator cap counts lookups made: a link or junk value that is not an
// indicator must not use up a place. What the cap leaves out is said in a
// note, and Checked lists every indicator, looked up or not, for the
// re-check: one the cap left out is looked up there instead.
func TestIndicatorCapCountsLookupsAndIsReported(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 30; i++ { // defanged, so extracted, but neither an IP nor a domain
		fmt.Fprintf(&b, " 192[.]0[.]2[.]%d", 300+i)
	}
	for i := 0; i < maxIndicatorLookups+3; i++ {
		b.WriteString(" c2-" + strings.Repeat("a", i+1) + "[.]example")
	}
	body := b.String()
	src := &fakeSource{seen: map[string]int{"c2-a.example": 2}}
	sheet := Gather(context.Background(), src, body, Extract(body), nil, nil, time.Now(), "")
	junk := 0
	for _, i := range sheet.Indicators[:30] {
		if i.Type == "" && i.Skipped != "" {
			junk++
		}
	}
	if junk != 30 {
		t.Fatalf("%d of the first 30 candidates are the unusable values, want 30: the test no longer exercises the cap", junk)
	}
	if len(src.asked) != maxIndicatorLookups {
		t.Fatalf("%d lookups made, want the cap of %d", len(src.asked), maxIndicatorLookups)
	}
	notes := CapNotes(sheet)
	if len(notes) != 1 || !strings.HasPrefix(notes[0], "3 indicator(s) not looked up") {
		t.Errorf("cap notes = %q, want one line counting the 3 left out", notes)
	}
	checked := Checked(sheet)
	if len(checked) != maxIndicatorLookups+3 {
		t.Fatalf("Checked has %d, want the %d looked up and the 3 over the cap", len(checked), maxIndicatorLookups)
	}
	if checked[0].Value != "c2-a.example" || checked[0].Hosts != 2 || checked[0].Type != falcon.IOCDomain {
		t.Errorf("first checked = %+v, want c2-a.example, domain, 2 hosts", checked[0])
	}
}

func TestCheckedKeepsUnansweredLookupsAndMarksThem(t *testing.T) {
	sheet := FactSheet{Indicators: []IndicatorFact{
		{Value: "ok.example", Type: falcon.IOCDomain},
		{Value: "boom.example", Type: falcon.IOCDomain, Error: "falcon down"},
		{Value: "later.example", Type: falcon.IOCDomain, Skipped: overCap + " 25 indicator lookups"},
		{Value: "not one", Skipped: "not a domain, IP or hash Falcon can look up"},
	}}
	got := Checked(sheet)
	if len(got) != 3 || got[0].Error+got[0].Skipped != "" || got[1].Error == "" || got[2].Skipped == "" {
		t.Errorf("Checked = %+v, want the three indicators, the last two marked unanswered", got)
	}
	if n := CapNotes(FactSheet{}); n != nil {
		t.Errorf("an uncapped sheet has notes %q", n)
	}
}
