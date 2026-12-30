package live

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zany2dmax/cti-agent/internal/assess/deck"
	"github.com/zany2dmax/cti-agent/internal/falcon"
)

// The rules, findings and counts here are invented.

func item(letter, text string) deck.Item {
	return deck.Item{Letter: letter, Severity: deck.High, Text: text, Count: deck.FirstCount(text)}
}

func sample() (deck.Deck, *Snapshot) {
	d := deck.Deck{
		CurrentPull: "January 4, 2027",
		Areas: []deck.Area{
			{ID: "1", Name: "Azure Widget Misconfigurations", Metrics: []deck.Metric{{Name: "Total Number of Misconfigurations", Current: 23}}},
			{ID: "2", Name: "Mailer SaaS Security Checks", Metrics: []deck.Metric{{Name: "Total Number of Checks", Current: 7}}},
			{ID: "3", Name: "Password Policy Best Practices", Metrics: []deck.Metric{{Name: "Compromised Passwords", Current: 9}}},
			{ID: "4", Name: "Operating System Security Features Not Enabled", Metrics: []deck.Metric{{Name: "Credential Guard disabled", Current: 50}, {Name: "IOMMU Protection disabled", Current: 4}}},
			{ID: "5", Name: "Vulnerable Assets", Metrics: []deck.Metric{{Name: "Total Number of CVEs Present", Current: 100}}},
		},
		Sections: []deck.Section{
			{ID: "1a", Name: "Azure Widget Misconfigurations", Items: []deck.Item{
				item("a", "XA observed 10 widgets that allow telnet access from any source and Two (2) widgets that allow gopher access from any source. Restrict them."),
				item("b", "XA identified 5 Cogs [an increase of 2] and Three (3) Sprockets [an increase of One (1)] that do not have end-to-end lubrication enabled. More than 1 is bad."),
				item("c", "XA identified Three (3) flanges whose gasket is not tightened in 90 days."),
			}},
			{ID: "2a", Name: "Mailer SaaS Security Checks – Posting", Items: []deck.Item{
				item("a", "XA identified a Global Mailer Security Check reporting that there is no stamp duty enforced on parcels."),
				item("b", "XA identified a Mailer Security Check reporting that 12 envelopes [an increase of 3] are missing glue."),
				item("c", "XA identified a Mailer Security Check reporting that there are 40 shared letterboxes with a broken flap."),
				item("d", "XA identified a Mailer Security Check reporting that there are 8 carrier pigeons without a licence."),
				item("e", "XA identified a Global Mailer Security Check reporting that Franking for bulk post with Inbound/Outbound Filters is off."),
				item("f", "XA identified a Mailer Security Check reporting that 6 couriers are asleep on duty."),
			}},
		},
	}
	s := &Snapshot{Taken: time.Date(2027, 1, 20, 0, 0, 0, 0, time.UTC), Failed: map[string]string{},
		Cloud: []falcon.CloudRule{
			{Name: "Widget allows telnet access from any source", Provider: "azure", Failing: 14, Assessed: 30},
			{Name: "Widget allows gopher access from any source", Provider: "azure", Failing: 0, Assessed: 30},
			{Name: "Widget allows telnet access from any source", Provider: "aws", Failing: 900, Assessed: 900},
			{Name: "Cog does not have end-to-end lubrication enabled", Provider: "azure", Failing: 5, Assessed: 9},
			{Name: "Sprocket does not have end-to-end lubrication enabled", Provider: "azure", Failing: 1, Assessed: 9},
			{Name: "Flange gasket not tightened in 90 days", Provider: "azure", Failing: 0, Assessed: 0},
			{Name: "Pulley is not painted", Provider: "azure", Failing: 77, Assessed: 90},
		},
		SaaS: []falcon.SaaSCheck{
			{App: "Mailer", Name: "Stamp Duty Enforced On Parcels", Status: "Failed", Looked: 1},
			{App: "Mailer", Name: "Envelopes Missing Glue", Status: "Stale", Affected: 11, Looked: 50},
			{App: "Mailer", Name: "Shared Letterboxes With Broken Flap", Status: "Passed"},
			{App: "Mailer", Name: "Franking For Bulk Post With Inbound Filters", Status: "Passed", Looked: 1},
			{App: "Mailer", Name: "Franking For Bulk Post With Outbound Filters", Status: "Failed", Looked: 1},
			{App: "Mailer", Name: "Couriers Asleep On Duty", Status: "Failed", Affected: 6, Looked: 9},
			{App: "Other", Name: "Carrier Pigeons Without Licence", Status: "Failed", Affected: 8, Looked: 9},
		},
		Vulns: &falcon.VulnTotals{Open: 90},
		Endpoints: &falcon.EndpointCounts{Hosts: 60, ProtectionKnown: map[string]int{falcon.CredentialGuard: 60},
			ProtectionOff: map[string]int{falcon.CredentialGuard: 41}},
	}
	return d, s
}

func num(p *int) int {
	if p == nil {
		return -1
	}
	return *p
}

func TestEachNumberIsSetBesideItsOwnRule(t *testing.T) {
	d, s := sample()
	r := Compare(d, s)
	type want struct {
		id, name   string
		deck, live int
		state      State
	}
	wants := []want{
		{"1", "Azure Widget Misconfigurations", 23, -1, NotMeasured},
		{"1a.a", "Widget allows telnet access from any source", 10, 14, Higher},
		{"1a.a", "Widget allows gopher access from any source", 2, 0, Lower},
		{"1a.b", "Cog does not have end-to-end lubrication enabled", 5, 5, Same},
		{"1a.b", "Sprocket does not have end-to-end lubrication enabled", 3, 1, Lower},
		{"1a.c", "Flange gasket not tightened in 90 days", 3, -1, NotMeasured},
		{"2", "Mailer SaaS Security Checks", 7, -1, NotMeasured},
		{"2a.a", "Stamp Duty Enforced On Parcels", -1, -1, Failing},
		{"2a.b", "Envelopes Missing Glue", 12, -1, NotMeasured},
		{"2a.c", "Shared Letterboxes With Broken Flap", 40, -1, NotMeasured},
		{"2a.d", "—", 8, -1, NotMatched},
		{"2a.e", "Franking For Bulk Post With Inbound/Outbound Filters", -1, -1, Failing},
		{"2a.f", "Couriers Asleep On Duty", 6, 6, Same},
		{"3", "Password Policy Best Practices", 9, -1, NoSource},
		{"4", "Credential Guard disabled", 50, 41, Approximate},
		{"4", "IOMMU Protection disabled", 4, -1, NotMeasured},
		{"5", "Vulnerable Assets", 100, 90, Lower},
	}
	if len(r.Numbers) != len(wants) {
		t.Fatalf("%d numbers, want %d: %+v", len(r.Numbers), len(wants), r.Numbers)
	}
	for i, w := range wants {
		n := r.Numbers[i]
		if n.ID != w.id || n.Name != w.name || num(n.Deck) != w.deck || num(n.Live) != w.live || n.State != w.state {
			t.Errorf("row %d = %s %q deck %d live %d %s (%s), want %+v", i, n.ID, n.Name, num(n.Deck), num(n.Live), n.State, n.Note, w)
		}
	}
	if got := r.Tally()[NotMeasured]; got != 4 {
		t.Errorf("tally counts area totals: not measured = %d, want 4", got)
	}
}

// A rule that has gone from CrowdStrike's list must leave its finding
// unmatched, not hand it the next rule's count.
func TestAMissingRuleIsNotReplacedByItsNeighbor(t *testing.T) {
	d, s := sample()
	for i := range s.Cloud {
		missing := s.Cloud[i]
		if missing.Provider != "azure" || missing.Failing == 77 {
			continue
		}
		cut := *s
		cut.Cloud = append(append([]falcon.CloudRule(nil), s.Cloud[:i]...), s.Cloud[i+1:]...)
		unmatched := 0
		for _, n := range Compare(d, &cut).Numbers {
			if n.State == NotMatched && n.ID != "2a.d" {
				unmatched++
			}
		}
		if unmatched != 1 {
			t.Errorf("without %q, %d findings are unmatched, want 1", missing.Name, unmatched)
		}
	}
}

func TestATotalNeedsEveryPart(t *testing.T) {
	d, s := sample()
	s.Cloud[5].Assessed, s.Cloud[5].Failing = 9, 3
	n := Compare(d, s).Numbers[0]
	if num(n.Live) != 14+0+5+1+3 || !n.Total || n.State != Same {
		t.Errorf("total = %+v live %d", n, num(n.Live))
	}
}

func TestAResolvedFindingStillReportedSaysSo(t *testing.T) {
	d, s := sample()
	d.Sections[0].Items[0].Resolved = true
	r := Compare(d, s)
	if n := r.Numbers[1]; n.Note == "" || n.State != Higher {
		t.Errorf("got %+v", n)
	}
	if n := r.Numbers[2]; n.Note != "" {
		t.Errorf("a rule at zero says it is still reported: %+v", n)
	}
}

func TestNowNeverCallsAnUnmeasuredFindingClear(t *testing.T) {
	d, s := sample()
	s.Cloud[0].Failing = 0
	r := Compare(d, s)
	for _, c := range []struct {
		ids  []string
		want string
	}{
		{[]string{"1a.a"}, "none left"},
		{[]string{"1a.a", "1a.c"}, "partly measured"},
		{[]string{"1a.c"}, "not measured"},
		{[]string{"1a.b", "1a.c"}, "still open"},
		{[]string{"2a.a"}, "still open"},
		{[]string{"3"}, "not measured"},
		{[]string{"9"}, "—"},
	} {
		if got := r.Now(c.ids); got != c.want {
			t.Errorf("Now(%v) = %q, want %q", c.ids, got, c.want)
		}
	}
}

type fakeReader struct{ s *Snapshot }

func (f fakeReader) CloudRules(context.Context) ([]falcon.CloudRule, error) {
	return nil, errors.New("falcon: HTTP 403: scope\nmissing")
}
func (f fakeReader) SaaSChecks(context.Context) ([]falcon.SaaSCheck, error) { return nil, nil }
func (f fakeReader) Vulns(context.Context) (*falcon.VulnTotals, error)      { return f.s.Vulns, nil }
func (f fakeReader) Endpoints(context.Context) (*falcon.EndpointCounts, error) {
	return nil, errors.New("timed out")
}

func TestOneSourceFailingLeavesTheOthers(t *testing.T) {
	d, full := sample()
	s := Read(context.Background(), fakeReader{full}, full.Taken)
	if len(s.Failed) != 3 {
		t.Fatalf("failed = %v", s.Failed)
	}
	for _, n := range Compare(d, s).Numbers {
		switch {
		case n.Total:
			if n.State != NotMeasured {
				t.Errorf("%+v", n)
			}
		case n.ID == "5":
			if n.State != Lower {
				t.Errorf("%+v", n)
			}
		case n.ID != "3" && n.State != NotRead:
			t.Errorf("%s is %s after its source failed", n.ID, n.State)
		}
	}
}

// one compares a single cloud finding with the rules given.
func one(text string, rules ...falcon.CloudRule) []Number {
	for i := range rules {
		rules[i].Provider = "azure"
	}
	// Other rules, so words have weights.
	for _, n := range []string{"Pulley is not painted", "Crane is rusty", "Winch has no operator", "Ladder is too short"} {
		rules = append(rules, falcon.CloudRule{Name: n, Provider: "azure", Failing: 1, Assessed: 1})
	}
	return Compare(deck.Deck{Sections: []deck.Section{{ID: "1a", Name: "Azure Widget Misconfigurations",
		Items: []deck.Item{item("a", text)}}}}, &Snapshot{Cloud: rules}).Numbers
}

func TestAnAlmostIdenticalRuleIsNotTheRule(t *testing.T) {
	for _, c := range []struct {
		text, rule string
		match      bool
	}{
		{"XA observed 4 widgets that have remote polishing enabled.", "Widget has remote polishing enabled", true},
		{"XA observed 4 widgets that do not have remote polishing enabled.", "Widget has remote polishing enabled", false},
		{"XA observed 4 widgets that have remote polishing disabled.", "Widget does not have remote polishing enabled", true},
		{"XA observed 4 widgets that allow SSH access from any source.", "Widget allows RDP access from any source", false},
		{"XA observed 4 widgets that allow outbound access to any source.", "Widget allows inbound access from any source", false},
		{"XA observed 4 widgets not polished in 30 days.", "Widget not polished in 90 days", false},
	} {
		n := one(c.text, falcon.CloudRule{Name: c.rule, Failing: 4, Assessed: 9})
		if len(n) != 1 || (n[0].State == Same) != c.match || !c.match && n[0].State != NotMatched {
			t.Errorf("%q against %q: %+v", c.text, c.rule, n)
		}
	}
}

func TestALaterCountTakesItsDirectionFromTheFirstSentence(t *testing.T) {
	n := one("XA observed 14 widgets that take inbound parcels through the painted hatch. Another Two (2) widgets take parcels through the rusty chute.",
		falcon.CloudRule{Name: "Widget takes inbound parcels through painted hatch", Failing: 14, Assessed: 30},
		falcon.CloudRule{Name: "Widget takes inbound parcels through rusty chute", Failing: 3, Assessed: 30})
	if len(n) != 2 || n[0].State != Same || n[1].State != Higher {
		t.Errorf("got %+v", n)
	}
}

func TestALaterCountWithNoRuleIsStillListed(t *testing.T) {
	n := one("XA observed 14 widgets that allow telnet access. Also, Three (3) giraffes wear hats.",
		falcon.CloudRule{Name: "Widget allows telnet access", Failing: 14, Assessed: 30})
	if len(n) != 2 || n[0].State != Same || n[1].State != NotMatched || num(n[1].Deck) != 3 {
		t.Errorf("got %+v", n)
	}
}

func TestACloudPairReadsBothRules(t *testing.T) {
	n := one("XA observed 9 widgets with unrestricted Inbound/Outbound traffic.",
		falcon.CloudRule{Name: "Widget with unrestricted Inbound traffic", Failing: 4, Assessed: 30},
		falcon.CloudRule{Name: "Widget with unrestricted Outbound traffic", Failing: 5, Assessed: 30})
	if len(n) != 1 || n[0].State != Same || num(n[0].Live) != 9 {
		t.Errorf("got %+v", n)
	}
}

func TestZeroOutOfUnknownIsNotMeasured(t *testing.T) {
	n := one("XA observed 14 widgets that allow telnet access.",
		falcon.CloudRule{Name: "Widget allows telnet access", Failing: 0, Assessed: -1})
	if len(n) != 1 || n[0].State != NotMeasured {
		t.Errorf("got %+v", n)
	}
}

func TestATotalIsOnlyComparedWhenItsPartsAreAllThere(t *testing.T) {
	complete := func() (deck.Deck, *Snapshot) {
		d, s := sample()
		s.Cloud[5].Assessed, s.Cloud[5].Failing = 9, 3
		return d, s
	}
	for name, c := range map[string]struct {
		change func(*deck.Deck)
		want   State
	}{
		"a slide unread":   {func(d *deck.Deck) { d.Unread = []deck.Unread{{ID: "1b"}} }, NotMeasured},
		"an unknown slide": {func(d *deck.Deck) { d.Unread = []deck.Unread{{}} }, NotMeasured},
		"another area's":   {func(d *deck.Deck) { d.Unread = []deck.Unread{{ID: "2b"}} }, Same},
		"parts do not add": {func(d *deck.Deck) { d.Areas[0].Metrics[0].Current = 24 }, NotComparable},
		"more than one row": {func(d *deck.Deck) {
			d.Areas[0].Metrics = append(d.Areas[0].Metrics, deck.Metric{Name: "Other", Current: 2})
		}, NotComparable},
	} {
		d, s := complete()
		c.change(&d)
		if n := Compare(d, s).Numbers[0]; !n.Total || n.State != c.want {
			t.Errorf("%s: %+v, want %s", name, n, c.want)
		}
	}
}

func TestOnlyTheRowForAllCVEsIsComparedWithAllOfThem(t *testing.T) {
	d, s := sample()
	d.Areas[4].Metrics = []deck.Metric{{Name: "Total Number of CVEs Present", Current: 100}, {Name: "Critical CVEs", Current: 3}, {Name: "CVEs on servers", Current: 3}}
	n := Compare(d, s).Numbers
	n = n[len(n)-3:]
	if n[0].State != Lower || n[1].State != NotComparable || n[2].State != NotComparable {
		t.Errorf("got %+v", n)
	}
}

func TestAFailingCheckWithoutACountIsNotAPartialSum(t *testing.T) {
	d, s := sample()
	s.SaaS = append(s.SaaS, falcon.SaaSCheck{App: "Mailer", Name: "Couriers Asleep On Duty", Status: "Failed"})
	for _, n := range Compare(d, s).Numbers {
		if n.ID == "2a.f" && n.State != NotMeasured {
			t.Errorf("got %+v", n)
		}
	}
}

func TestNamesAndReasonsAreFitForTheEmail(t *testing.T) {
	n := one("XA observed 14 widgets that allow telnet access.",
		falcon.CloudRule{Name: "Widget allows\n telnet\x1b access\u202e", Failing: 14, Assessed: 20})
	if len(n) != 1 || n[0].Name != "Widget allows telnet access" {
		t.Errorf("got %+v", n)
	}
	_, full := sample()
	s := Read(context.Background(), fakeReader{full}, full.Taken)
	for src, why := range s.Failed {
		if why == "" || why == s.Detail[src] && src != SrcSaaS {
			t.Errorf("%s: the email would carry the raw error %q", src, why)
		}
	}
}

func TestTheOppositeRuleOrANeighborIsNotTheRule(t *testing.T) {
	for _, c := range []struct {
		text, rule string
		match      bool
	}{
		{"XA observed 7 widgets whose lids are not varnished at rest.", "Widget lids are varnished at rest", false},
		{"XA observed 7 widgets whose lids are not varnished at rest.", "Widget lids are not varnished at rest", true},
		{"XA observed 7 widgets that allow anonymous visits.", "Widget does not allow anonymous visits", false},
		{"XA observed 7 widgets that do not have moon replication.", "Widget has moon replication enabled", false},
		{"XA observed 7 widgets with public tours enabled without a guide.", "Widget has public tours disabled", false},
		{"XA observed 7 widgets with public tours enabled without a guide.", "Widget has public tours enabled", true},
		{"XA observed 7 winch cogs not oiled with a named lubricant.", "Crane cogs not oiled with a named lubricant", false},
		{"XA observed 7 widgets with fewer than 2 keepers assigned.", "Widget has fewer than 2 keepers", true},
	} {
		n := one(c.text, falcon.CloudRule{Name: c.rule, Failing: 7, Assessed: 9})
		if len(n) != 1 || (n[0].State == Same) != c.match || !c.match && n[0].State != NotMatched {
			t.Errorf("%q against %q: %+v", c.text, c.rule, n)
		}
	}
}

func TestTwoFindingsThatFitEachOthersRulesAreNotMatched(t *testing.T) {
	d, s := sample()
	d.Sections = []deck.Section{{ID: "1a", Name: "Azure Widget Misconfigurations", Items: []deck.Item{
		item("a", "XA observed 4 widgets with chrome paint, brass trim."), item("b", "XA observed 6 widgets with brass trim, chrome paint."),
	}}}
	s.Cloud = append(s.Cloud, falcon.CloudRule{Name: "Widget with chrome paint trim", Provider: "azure", Failing: 4, Assessed: 9},
		falcon.CloudRule{Name: "Widget with brass trim paint", Provider: "azure", Failing: 6, Assessed: 9})
	for _, n := range Compare(d, s).Numbers {
		if !n.Total && strings.HasPrefix(n.ID, "1a") && (n.State != NotMatched || !strings.Contains(n.Note, "equally")) {
			t.Errorf("got %+v", n)
		}
	}
}

func TestASkippedLaterNumberIsNeverNoneLeft(t *testing.T) {
	d, s := sample()
	d.Sections = []deck.Section{{ID: "1a", Name: "Azure Widget Misconfigurations", Items: []deck.Item{
		item("a", "XA observed 10 widgets that allow telnet access from any source. Also, 4 cogs squeak.")}}}
	s.Cloud[0].Failing = 0
	if got := Compare(d, s).Now([]string{"1a.a"}); got != "partly measured" {
		t.Errorf("got %q", got)
	}
}

func TestAPairWithOneRuleGoneIsNotMeasured(t *testing.T) {
	n := one("XA observed 14 widgets with unrestricted Inbound/Outbound traffic.",
		falcon.CloudRule{Name: "Widget with unrestricted Inbound traffic", Failing: 5, Assessed: 30})
	if len(n) != 1 || n[0].State != NotMeasured {
		t.Errorf("got %+v", n)
	}
}

func TestAPairBelongsOnlyToTheCountThatNamesIt(t *testing.T) {
	n := one("XA observed 9 widgets with unrestricted Inbound/Outbound traffic. Another Two (2) cranes accept Inbound telnet sessions.",
		falcon.CloudRule{Name: "Widget with unrestricted Inbound traffic", Failing: 4, Assessed: 30},
		falcon.CloudRule{Name: "Widget with unrestricted Outbound traffic", Failing: 5, Assessed: 30},
		falcon.CloudRule{Name: "Crane accepts Inbound telnet sessions", Failing: 2, Assessed: 30},
		falcon.CloudRule{Name: "Crane accepts Outbound telnet sessions", Failing: 50, Assessed: 60})
	if len(n) != 2 || num(n[0].Live) != 9 || num(n[1].Live) != 2 {
		t.Errorf("got %+v", n)
	}
}

func TestASaaSTotalCountsChecksAndNeedsThemAll(t *testing.T) {
	d, s := sample()
	items := d.Sections[1].Items
	d.Sections[1].Items = []deck.Item{items[0], items[4], items[5]} // four checks: one is a pair, half of it passing
	d.Areas[1].Metrics[0].Current = 4
	total := func() Number {
		for _, n := range Compare(d, s).Numbers {
			if n.ID == "2" {
				return n
			}
		}
		return Number{}
	}
	if n := total(); n.State != Lower || num(n.Live) != 3 {
		t.Errorf("got %+v live %d", n, num(n.Live))
	}
	s.SaaS[3].Status = "Failed" // now both halves of the pair fail
	if n := total(); n.State != Same || num(n.Live) != 4 {
		t.Errorf("got %+v live %d", n, num(n.Live))
	}
	d.Areas[1].Metrics[0].Current = 8
	if n := total(); n.State != NotComparable {
		t.Errorf("a list with checks missing: %+v", n)
	}
}

func TestAnAreaForSomeVulnerabilitiesIsNotComparedWithAll(t *testing.T) {
	d, s := sample()
	for _, name := range []string{"Critical Vulnerabilities", "External Vulnerabilities"} {
		d.Areas[4].Name = name
		n := Compare(d, s).Numbers
		if last := n[len(n)-1]; last.State != NotComparable && last.State != NoSource {
			t.Errorf("%s: %+v", name, last)
		}
	}
}

// together is a reader whose reads each wait for the other three.
type together struct {
	fakeReader
	wg *sync.WaitGroup
}

func (r together) meet(ctx context.Context) error {
	r.wg.Done()
	all := make(chan struct{})
	go func() { r.wg.Wait(); close(all) }()
	select {
	case <-all:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (r together) CloudRules(ctx context.Context) ([]falcon.CloudRule, error) {
	return r.s.Cloud, r.meet(ctx)
}
func (r together) SaaSChecks(ctx context.Context) ([]falcon.SaaSCheck, error) {
	return r.s.SaaS, r.meet(ctx)
}
func (r together) Vulns(ctx context.Context) (*falcon.VulnTotals, error) {
	return r.s.Vulns, r.meet(ctx)
}
func (r together) Endpoints(ctx context.Context) (*falcon.EndpointCounts, error) {
	return r.s.Endpoints, r.meet(ctx)
}

func TestTheFourReadsRunTogether(t *testing.T) {
	_, full := sample()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	wg := &sync.WaitGroup{}
	wg.Add(4)
	if s := Read(ctx, together{fakeReader{full}, wg}, full.Taken); len(s.Failed) != 0 {
		t.Errorf("one read waited for another: %v", s.Failed)
	}
}

func TestASaaSFindingWithASecondNumberIsNeverNoneLeft(t *testing.T) {
	d, s := sample()
	s.SaaS[5] = falcon.SaaSCheck{App: "Mailer", Name: "Couriers Asleep On Duty", Status: "Passed", Looked: 9}
	if got := Compare(d, s).Now([]string{"2a.f"}); got != NoneLeft {
		t.Fatalf("one number, passing: %q", got)
	}
	d.Sections[1].Items[5].Text += " Four (4) toasters lack crumb trays."
	if got := Compare(d, s).Now([]string{"2a.f"}); got != "partly measured" {
		t.Errorf("a second number: %q", got)
	}
}
