package vmscan

import (
	"strings"
	"testing"
	"time"
)

var testNames = map[int][2]string{
	5: {"VMSCAN_SLA_DAYS_SEV5", "VMSCAN_TICKET_AFTER_SEV5"},
	4: {"VMSCAN_SLA_DAYS_SEV4", "VMSCAN_TICKET_AFTER_SEV4"},
	3: {"VMSCAN_SLA_DAYS_SEV3", "VMSCAN_TICKET_AFTER_SEV3"},
}

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestParseSLAPolicy(t *testing.T) {
	p, err := ParseSLAPolicy(testNames, env(map[string]string{
		"VMSCAN_SLA_DAYS_SEV5": "14", "VMSCAN_SLA_DAYS_SEV4": "30", "VMSCAN_SLA_DAYS_SEV3": " 30 ",
		"VMSCAN_TICKET_AFTER_SEV5": "180",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if p.Days[5] != 14 || p.Days[4] != 30 || p.Days[3] != 30 || p.TicketAfter[5] != 180 {
		t.Errorf("policy = %+v", p)
	}
	if _, ok := p.TicketAfter[4]; ok {
		t.Error("sev4 has a ticket age it was not given")
	}
	if got := p.Severities(); len(got) != 3 || got[0] != 5 || got[2] != 3 {
		t.Errorf("severities = %v", got)
	}
	for name, m := range map[string]map[string]string{
		"none set":              {},
		"not a number":          {"VMSCAN_SLA_DAYS_SEV5": "two weeks"},
		"zero":                  {"VMSCAN_SLA_DAYS_SEV5": "0"},
		"ticket without SLA":    {"VMSCAN_SLA_DAYS_SEV5": "14", "VMSCAN_TICKET_AFTER_SEV4": "60"},
		"ticket before the SLA": {"VMSCAN_SLA_DAYS_SEV5": "14", "VMSCAN_TICKET_AFTER_SEV5": "7"},
	} {
		if _, err := ParseSLAPolicy(testNames, env(m)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParseGroupRules(t *testing.T) {
	r, problems := ParseGroupRules(`# comment
java-se 1001, 1002 1003   # trailing comment
alone 2001
Bad_Name 3001
qid-9 3002
empty
java-se 1001
other x 4001
`)
	if r.named[1002] != "java-se" || !r.alone[2001] || r.named[4001] != "other" {
		t.Errorf("rules = %+v", r)
	}
	if r.Len() != 5 {
		t.Errorf("Len = %d, want 5", r.Len())
	}
	if len(problems) != 5 {
		t.Errorf("problems = %d, want 5 (bad name, qid- name, empty, duplicate, not a QID):\n%s",
			len(problems), strings.Join(problems, "\n"))
	}
}

func TestSlugify(t *testing.T) {
	if got := slugify("microsoft/office+microsoft/365_apps"); got != "microsoft-office-microsoft-365-apps" {
		t.Errorf("slug = %q", got)
	}
	long := strings.Repeat("vendor/product+", 6)
	a, b := slugify(long), slugify(long+"x")
	if len(a) > 48 || a == b {
		t.Errorf("long slugs %q %q", a, b)
	}
}

// slaFixture: sev5 SLA 14 with tickets after 180, sev4 SLA 30 and no tickets.
func slaFixture(t *testing.T) (*SLABook, []KBVuln) {
	t.Helper()
	pol, err := ParseSLAPolicy(testNames, env(map[string]string{
		"VMSCAN_SLA_DAYS_SEV5": "14", "VMSCAN_SLA_DAYS_SEV4": "30", "VMSCAN_TICKET_AFTER_SEV5": "180",
	}))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	ago := func(d int) time.Time { return now.AddDate(0, 0, -d) }
	b := NewSLABook(now, pol)
	c := "Confirmed"
	b.AddAll([]Detection{
		// The Java family: two QIDs, one fix.
		{HostID: "h1", QID: 101, Severity: 5, Type: c, FirstFound: ago(300)},
		{HostID: "h2", QID: 101, Severity: 5, Type: c, FirstFound: ago(100)},
		{HostID: "h3", QID: 102, Severity: 4, Type: c, FirstFound: ago(60)},
		// The Windows monthly update (KB refs) and a Store app (CVE refs only).
		{HostID: "h1", QID: 201, Severity: 5, Type: c, FirstFound: ago(200)},
		{HostID: "h2", QID: 202, Severity: 5, Type: c, FirstFound: ago(250)},
		{HostID: "h3", QID: 203, Severity: 4, Type: c, FirstFound: ago(90)},
		// Not patchable: alone. Not in the KnowledgeBase: alone.
		{HostID: "h1", QID: 301, Severity: 5, Type: c, FirstFound: ago(400)},
		{HostID: "h1", QID: 401, Severity: 5, Type: c, FirstFound: ago(20)},
		// Not overdue, not judged, not counted.
		{HostID: "h4", QID: 101, Severity: 5, Type: c, FirstFound: ago(10)},
		{HostID: "h4", QID: 501, Severity: 3, Type: c, FirstFound: ago(900)},
		{HostID: "h4", QID: 101, Severity: 5, Type: "Potential", FirstFound: ago(900)},
		{HostID: "h4", QID: 101, Severity: 5, Type: c},
	})
	b.AddCurrent([]Detection{{HostID: "h1", QID: 101, Severity: 5, Type: c}, {HostID: "h1", QID: 201, Severity: 5, Type: c}})
	kb := []KBVuln{
		{QID: 101, Title: "Java CPU October", Patchable: "1", Software: []string{"oracle/java"}},
		{QID: 102, Title: "Java CPU July", Patchable: "1", Software: []string{"Oracle/Java"}},
		{QID: 201, Title: "Windows November update", Patchable: "1", Software: []string{"microsoft/windows"}, VendorRefs: []string{"KB5000001"}},
		{QID: 202, Title: "Windows October update", Patchable: "1", Software: []string{"microsoft/windows"}, VendorRefs: []string{"KB5000002", "KB5000003"}},
		{QID: 203, Title: "Raw Image Extension", Patchable: "1", Software: []string{"microsoft/windows"}, VendorRefs: []string{"CVE-2026-0001"}},
		{QID: 301, Title: "Null session", Patchable: "0", Software: []string{"example/backup"}},
	}
	return b, kb
}

func findGroup(gs []SLAGroup, slug string) *SLAGroup {
	for i := range gs {
		if gs[i].Slug == slug {
			return &gs[i]
		}
	}
	return nil
}

func TestSLAGroups(t *testing.T) {
	b, kb := slaFixture(t)
	if b.Skipped.Potential != 1 || b.Skipped.NoDate != 1 || b.Skipped.OtherSev != 1 {
		t.Errorf("skipped = %+v", b.Skipped)
	}
	if got := b.OverdueQIDs(); len(got) != 7 || got[0] != 101 || got[6] != 401 {
		t.Errorf("overdue QIDs = %v", got)
	}
	gs := b.Groups(kb, GroupRules{})
	slugs := make([]string, len(gs))
	for i, g := range gs {
		slugs[i] = g.Slug
	}
	// Ticketed first, by severity then ticket hosts then slug; then the rest.
	want := []string{"microsoft-windows-kb", "oracle-java", "qid-301", "qid-401", "qid-203"}
	if strings.Join(slugs, " ") != strings.Join(want, " ") {
		t.Fatalf("groups = %v, want %v", slugs, want)
	}
	java := findGroup(gs, "oracle-java")
	if java.How != HowSoftware || len(java.QIDs) != 2 || java.Sev != 5 || java.OldestDays != 300 {
		t.Errorf("java = %+v", java)
	}
	if len(java.OverdueHosts) != 3 || len(java.TicketHosts) != 1 || java.TicketHosts[0] != "h1" {
		t.Errorf("java hosts = %v / %v", java.OverdueHosts, java.TicketHosts)
	}
	if !java.QIDs[0].Current || java.QIDs[1].Current {
		t.Errorf("current marks = %+v", java.QIDs)
	}
	win := findGroup(gs, "microsoft-windows-kb")
	if win.How != HowMonthly || len(win.QIDs) != 2 || len(win.TicketHosts) != 2 {
		t.Errorf("windows monthly = %+v", win)
	}
	if g := findGroup(gs, "qid-203"); g == nil || g.How != HowAlone || g.Ticketed() {
		t.Errorf("store app = %+v", g)
	}
	if g := findGroup(gs, "qid-301"); g == nil || g.How != HowAlone || !g.Ticketed() {
		t.Errorf("not patchable = %+v", g)
	}
	if g := findGroup(gs, "qid-401"); g == nil || g.How != HowNotInKB || g.Ticketed() {
		t.Errorf("not in KB = %+v", g)
	}

	sum := b.Summary()
	if len(sum) != 2 || sum[0].Sev != 5 || sum[0].Open != 7 || sum[0].Overdue != 6 || sum[0].Ticket != 4 ||
		sum[1].Sev != 4 || sum[1].Overdue != 2 || sum[1].Ticket != 0 {
		t.Errorf("summary = %+v", sum)
	}
}

func TestSLAGroupsFileWins(t *testing.T) {
	b, kb := slaFixture(t)
	r, problems := ParseGroupRules("store-and-java 203 102\nalone 101\nmicrosoft-windows-kb 401\n")
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	gs := b.Groups(kb, r)
	g := findGroup(gs, "store-and-java")
	if g == nil || g.How != HowFile || len(g.QIDs) != 2 {
		t.Fatalf("named group = %+v", g)
	}
	if g := findGroup(gs, "qid-101"); g == nil || g.How != HowFile {
		t.Errorf("alone = %+v", g)
	}
	// The file's name matches the software slug: they must not share it.
	seen := map[string]bool{}
	for _, g := range gs {
		if seen[g.Slug] {
			t.Errorf("slug %q used twice", g.Slug)
		}
		seen[g.Slug] = true
	}
}
