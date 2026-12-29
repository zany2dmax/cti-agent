package deck

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"

	"github.com/zany2dmax/cti-agent/internal/assess/decktest"
)

func parseSample(t *testing.T) Deck {
	t.Helper()
	slides, err := ReadSlides(decktest.Sample())
	if err != nil {
		t.Fatal(err)
	}
	return Parse(slides)
}

func section(t *testing.T, d Deck, id string) Section {
	t.Helper()
	for _, s := range d.Sections {
		if s.ID == id {
			return s
		}
	}
	t.Fatalf("no section %s in %v", id, d)
	return Section{}
}

func TestSlidesComeInPresentationOrderNotFileOrder(t *testing.T) {
	slides, err := ReadSlides(decktest.Sample())
	if err != nil {
		t.Fatal(err)
	}
	if len(slides) != 11 || !strings.Contains(slides[0].Text(), "Compromise Assessment Report") {
		t.Fatalf("first slide = %q (of %d)", slides[0].Text(), len(slides))
	}
	if !slides[0].Lines[0].Title {
		t.Error("the cover's title placeholder is not marked as a title")
	}
}

func TestReadsTheHeader(t *testing.T) {
	d := parseSample(t)
	if d.ReportDate != "January 12, 2027" || d.PreviousPull != "November 3, 2026" || d.CurrentPull != "January 4, 2027" {
		t.Errorf("dates: %q %q %q", d.ReportDate, d.PreviousPull, d.CurrentPull)
	}
	if d.RiskLevel != "MEDIUM" || d.ActiveFindings != 8 {
		t.Errorf("risk %q, active %d", d.RiskLevel, d.ActiveFindings)
	}
	if len(d.Unread) != 0 {
		t.Errorf("unread: %+v", d.Unread)
	}
}

func TestReadsTheTrendTables(t *testing.T) {
	d := parseSample(t)
	if len(d.Areas) != 8 {
		t.Fatalf("%d areas: %+v", len(d.Areas), d.Areas)
	}
	a := d.Areas[5]
	if a.ID != "6" || a.Name != "Password Policy Best Practices" || len(a.Metrics) != 2 {
		t.Fatalf("area 6 = %+v", a)
	}
	m := a.Metrics[0]
	if m.Name != "Compromised Passwords" || m.Previous != 12 || m.Current != 9 || m.Change != "3" || m.Delta() != -3 {
		t.Errorf("metric = %+v", m)
	}
	if mon := d.Areas[4].Metrics[0]; mon.Change != "-" || mon.Delta() != 2 {
		t.Errorf("monitor = %+v", mon)
	}
}

func TestReadsLetteredItems(t *testing.T) {
	d := parseSample(t)
	s := section(t, d, "1a")
	if s.Name != "Cloud Network Security Group Misconfigurations" || s.AreaID() != "1" || len(s.Items) != 3 {
		t.Fatalf("1a = %+v", s)
	}
	a, b, c := s.Items[0], s.Items[1], s.Items[2]
	if a.Severity != High || *a.Count != 14 || a.Delta != nil || !strings.HasPrefix(a.Recommendation, "XA recommends restricting") {
		t.Errorf("a = %+v", a)
	}
	if b.Severity != Medium || !b.New || *b.Count != 2 || *b.Delta != 2 {
		t.Errorf("b = %+v", b)
	}
	if c.Severity != Low || !c.Resolved {
		t.Errorf("c = %+v", c)
	}
	mfa := section(t, d, "2a").Items[0]
	if mfa.Count != nil {
		t.Errorf("a finding with no number has count %d", *mfa.Count)
	}
	roles := section(t, d, "2a").Items[2]
	if *roles.Count != 31 || *roles.Delta != -4 {
		t.Errorf("roles = %+v", roles)
	}
}

func TestFindsAWordAndDigitsThatDisagree(t *testing.T) {
	b := section(t, parseSample(t), "2a").Items[1]
	if len(b.WordDigit) != 1 || b.WordDigit[0].Word != 5 || b.WordDigit[0].Digits != 7 {
		t.Errorf("mismatches = %+v", b.WordDigit)
	}
}

func TestKeepsPlainSectionsAsText(t *testing.T) {
	d := parseSample(t)
	if s := section(t, d, "7"); !strings.Contains(s.Text, "640 accounts") || strings.Contains(s.Text, "password") {
		t.Errorf("7 = %+v", s)
	}
	s := section(t, d, "6")
	if len(s.Items) != 0 || !strings.Contains(s.Text, "compromised passwords") || strings.Contains(s.Text, "Legend") {
		t.Errorf("6 = %+v", s)
	}
}

func TestReadsPowerPointsOwnLetters(t *testing.T) {
	d := parseSample(t)
	s := section(t, d, "2a")
	if s.Name != "Directory SaaS Security Checks – Access Control" || len(s.Items) != 3 {
		t.Fatalf("2a = %+v", s)
	}
	for i, want := range []string{"a", "b", "c"} {
		if it := s.Items[i]; it.Letter != want || !strings.HasPrefix(it.Recommendation, "XA recommends") || strings.Contains(it.Text, "recommends") {
			t.Errorf("item %d = %+v", i, it)
		}
	}
}

func TestTwoFindingsOnASlideKeepTheirOwnText(t *testing.T) {
	d := parseSample(t)
	four, five := section(t, d, "4"), section(t, d, "5")
	if len(four.Items) != 2 || *four.Items[0].Count != 40 || four.Items[1].Letter != "b" {
		t.Errorf("4 = %+v", four)
	}
	if len(five.Items) != 1 || *five.Items[0].Count != 3 || five.Items[0].Letter != "a" {
		t.Errorf("5 = %+v", five)
	}
	// The closing paragraph is advice on the whole list, not the last item's text.
	for _, it := range four.Items {
		if strings.Contains(it.Text, "In accordance") || !strings.Contains(it.Recommendation, "remediating these") {
			t.Errorf("4.%s = %+v", it.Letter, it)
		}
	}
}

func TestAHiddenSlideIsNotReported(t *testing.T) {
	d := parseSample(t)
	for _, s := range d.Sections {
		if s.ID == "9" || s.ID == "1" {
			t.Errorf("read %s from a hidden or numbered-steps slide", s.ID)
		}
	}
	if d.Slides != 11 {
		t.Errorf("%d slides", d.Slides)
	}
}

func TestTextUnderAMergedCellIsNotRead(t *testing.T) {
	if n := parseSample(t).Areas[0].Metrics[0].Name; n != "Total Number of Misconfigurations" {
		t.Errorf("metric = %q", n)
	}
}

func parseSlides(t *testing.T, s ...decktest.Slide) Deck {
	t.Helper()
	slides, err := ReadSlides(decktest.Build(s...))
	if err != nil {
		t.Fatal(err)
	}
	return Parse(slides)
}

func hasUnread(d Deck, id, reason string) bool {
	for _, u := range d.Unread {
		if u.ID == id && strings.Contains(u.Reason, reason) {
			return true
		}
	}
	return false
}

func TestAnAreaWithNoFindingSlideIsReported(t *testing.T) {
	d := parseSlides(t, decktest.Slide{decktest.Table(decktest.TrendHeader,
		[]string{"1", "Example Area", "", "", "", ""}, []string{"Total Number of Checks", decktest.Merged(""), "2", "3", "", "1"})})
	if !hasUnread(d, "1", "no finding slide was read") {
		t.Errorf("unread = %+v", d.Unread)
	}
}

func TestReadsPositionsInsideAGroup(t *testing.T) {
	date := []decktest.Shape{decktest.Text("Data Pull Date: January 4, 2027")}
	low := decktest.Finding(250, "2", "Second Area", "[LOW] XA observed 5 things that are second.")
	for i := range low {
		low[i].Group = true
	}
	d := parseSlides(t, decktest.Join(date, low, decktest.Finding(130, "1", "First Area", "[HIGH] XA observed 9 things that are first.")))
	if s := section(t, d, "1"); len(s.Items) != 1 || *s.Items[0].Count != 9 {
		t.Errorf("1 = %+v", s)
	}
	if s := section(t, d, "2"); len(s.Items) != 1 || *s.Items[0].Count != 5 {
		t.Errorf("2 = %+v", s)
	}
}

func TestWhatCannotBePlacedIsReported(t *testing.T) {
	date := []decktest.Shape{decktest.Text("Data Pull Date: January 4, 2027")}
	d := parseSlides(t, decktest.Join(date, []decktest.Shape{{Paras: []string{"3"}, X: 40, Y: 96}}))
	if !hasUnread(d, "3", "no heading beside it") {
		t.Errorf("no heading: %+v", d.Unread)
	}
	d = parseSlides(t, decktest.Join(date, decktest.Finding(91, "1", "One Area", "= Some text."), decktest.Finding(300, "2", "Two Area", "= More text."),
		[]decktest.Shape{decktest.Text("[HIGH] XA observed 4 things somewhere.")}))
	if !hasUnread(d, "", "no position") {
		t.Errorf("no position: %+v", d.Unread)
	}
	d = parseSlides(t, decktest.Join(date, decktest.Finding(91, "1", "One Area", "[HIGH] XA observed 4 things.", "= [LOW] XA observed 2 more, unlettered.")))
	if !hasUnread(d, "1", "2 lines with severity tags but 1") {
		t.Errorf("missed item: %+v", d.Unread)
	}
}

func TestCounts(t *testing.T) {
	for _, c := range []struct {
		text string
		want int // -1: none
	}{
		{"XA observed 1,200 accounts, an increase of 60", 1200},
		{"XA identified Five (5) Applications with rights", 5},
		{"XA identified One (1) Firewall instance with TCP port 25 open", 1},
		{"XA observed a route of 0.0.0.0/0 to the internet", -1},
		{"there is no Conditional Access Policy enforcing MFA", -1},
		{"XA found TLS 1.2 missing on 7 apps", 7},
		{"XA observed Microsoft 365 mailboxes where Six (6) have rules", 6},
		{"XA observed open ports 22 and 3389 on Four (4) hosts", 4},
		{"XA observed Windows 11 on 40 hosts", 40},
		{"XA observed Twenty-One (21) accounts", 21},
		{"Two sentences. Then 40 more items", -1},
	} {
		got := FirstCount(c.text)
		if (got == nil) != (c.want < 0) || (got != nil && *got != c.want) {
			t.Errorf("%q: got %v, want %d", c.text, got, c.want)
		}
	}
	if n := Change("[a decrease of 30]"); n == nil || *n != -30 {
		t.Errorf("decrease = %v", n)
	}
	if Itoa(2345678) != "2,345,678" || Itoa(-1000) != "-1,000" || Itoa(999) != "999" {
		t.Error("Itoa")
	}
}

func TestATaggedSlideWithNoReadableItemIsReportedNotGuessed(t *testing.T) {
	data := decktest.Build(decktest.Slide{
		decktest.Title("9 Some Area – NIST CSF Protect"),
		decktest.Text("a [HIGH] XA observed things, but the letter has no bracket."),
	})
	slides, err := ReadSlides(data)
	if err != nil {
		t.Fatal(err)
	}
	d := Parse(slides)
	found := false
	for _, u := range d.Unread {
		if u.ID == "9" && strings.Contains(u.Reason, "no lettered item") {
			found = true
		}
	}
	if !found {
		t.Errorf("unread = %+v", d.Unread)
	}
}

func TestRefusesWhatIsNotADeck(t *testing.T) {
	if _, err := ReadSlides([]byte("not a zip")); err == nil {
		t.Error("read a non-zip")
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("ppt/slides/slide1.xml")
	_, _ = w.Write([]byte(strings.Repeat(" ", maxPartBytes+10)))
	_ = zw.Close()
	if _, err := ReadSlides(buf.Bytes()); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("oversized part: %v", err)
	}
	if _, err := ReadSlides(decktest.Build()); err == nil {
		t.Error("read a deck with no slides")
	}
}

func TestIDOrder(t *testing.T) {
	if !IDLess("2", "3a.b") || !IDLess("3a.b", "3a.c") || !IDLess("9b", "10") || IDLess("26", "3g.b") {
		t.Error("IDLess")
	}
}

var pullDate = []decktest.Shape{decktest.Text("Data Pull Date: January 4, 2027")}

func trend(rows ...[]string) decktest.Shape {
	return decktest.Table(append([][]string{decktest.TrendHeader}, rows...)...)
}

func TestTrendRowsAreReadByColumn(t *testing.T) {
	merged := decktest.Merged("")
	d := parseSlides(t, decktest.Slide{trend(
		[]string{"7", "Old Systems", "", "", "", ""},
		[]string{"Hosts on Windows 11", merged, "60", "80", "x", "20"},
		[]string{"90-Day Inactive Hosts", merged, "10", "50", "x", "40"},
		[]string{"Not Counted Before", merged, "-", "12", "x", "12"},
		[]string{"Blank Before", merged, "", "14", "", "14"},
		[]string{"Words Before", merged, "many", "15", "", ""})},
		decktest.Slide{trend([]string{"Continued From Before", merged, "10", "500", "", "490"})})
	if len(d.Areas) != 1 {
		t.Fatalf("areas = %+v", d.Areas)
	}
	want := []Metric{
		{Name: "Hosts on Windows 11", Previous: 60, Current: 80, Change: "20"},
		{Name: "90-Day Inactive Hosts", Previous: 10, Current: 50, Change: "40"},
		{Name: "Not Counted Before", Current: 12, Change: "12", New: true},
		{Name: "Blank Before", Current: 14, Change: "14", New: true},
	}
	got := d.Areas[0].Metrics
	if len(got) != len(want) {
		t.Fatalf("metrics = %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("metric %d = %+v, want %+v", i, got[i], want[i])
		}
	}
	if got[2].Delta() != 0 {
		t.Error("a change from nothing was made up")
	}
	if !hasUnread(d, "7", "Words Before") || !hasUnread(d, "", "Continued From Before") {
		t.Errorf("unread = %+v", d.Unread)
	}
}

func TestSeverityTagsInAnyCaseAreRead(t *testing.T) {
	d := parseSlides(t, decktest.Join(pullDate, decktest.Finding(91, "3", "Area",
		"[HIGH] XA observed 5 first things.", "[High] XA observed 9 second things.", "[ LOW ] [New] XA observed 8 third things.",
		"[SEVERE] XA observed 7 fourth things.", "> XA recommends something for the fourth.", "[LOW] XA observed 6 fifth things.")))
	s := section(t, d, "3")
	if len(s.Items) != 4 || s.Items[1].Severity != High || !s.Items[2].New || s.Items[3].Letter != "e" {
		t.Fatalf("3 = %+v", s)
	}
	for _, it := range s.Items {
		if strings.Contains(it.Text+it.Recommendation, "fourth") {
			t.Errorf("an unread finding became part of 3.%s: %+v", it.Letter, it)
		}
	}
	if !hasUnread(d, "3.d", "no severity tag that could be read") {
		t.Errorf("unread = %+v", d.Unread)
	}
	d = parseSlides(t, decktest.Join(pullDate, decktest.Finding(91, "3", "Area", "[SEVERE] XA observed 7 things.")))
	if !hasUnread(d, "3", "no lettered item") {
		t.Errorf("all tags unknown: %+v", d.Unread)
	}
}

func TestASecondFindingNeverJoinsTheFirst(t *testing.T) {
	second := func(id string, name ...string) Deck {
		return parseSlides(t, decktest.Join(pullDate, decktest.Finding(91, "4", "First", "[LOW] XA observed 5 first things."), []decktest.Shape{
			{Paras: []string{"[HIGH] XA observed 9 second things."}, X: 50, Y: 255, Bullet: "auto"},
			{Paras: []string{id}, X: 40, Y: 260}, {Paras: name, X: 77, Y: 260}}))
	}
	for _, c := range []struct{ id, want string }{{"5.", "5"}, {"5A", "5a"}, {"5", "5"}} {
		d := second(c.id, "Second Area", "NIST CSF Protect")
		if a, b := section(t, d, "4"), section(t, d, c.want); len(a.Items) != 1 || len(b.Items) != 1 || *b.Items[0].Count != 9 {
			t.Errorf("%s: %+v / %+v", c.id, a, b)
		}
	}
	// Text that starts far above its heading lands under the first finding.
	d := parseSlides(t, decktest.Join(pullDate, decktest.Finding(91, "4", "First", "[LOW] XA observed 5 first things."), []decktest.Shape{
		{Paras: []string{"[HIGH] XA observed 9 second things."}, X: 50, Y: 200, Bullet: "auto"},
		{Paras: []string{"5"}, X: 40, Y: 260}, {Paras: []string{"Second"}, X: 77, Y: 260}}))
	if !hasUnread(d, "4", "letters repeat") {
		t.Errorf("unread = %+v", d.Unread)
	}
}

func TestNumbersThatAreNotFindingIDs(t *testing.T) {
	d := parseSlides(t, decktest.Join(pullDate, decktest.Finding(91, "3", "Area", "[HIGH] XA observed 16 accounts."), []decktest.Shape{
		{Paras: []string{"16"}, X: 400, Y: 200}, {Paras: []string{"Accounts in all"}, X: 440, Y: 200},
		{Paras: []string{"9"}, X: 600, Y: 100}, {Paras: []string{"Level with the heading"}, X: 640, Y: 100},
		{Paras: []string{"12"}, X: 20, Y: 510}, {Paras: []string{"Confidential"}, X: 400, Y: 510}}))
	if len(d.Sections) != 1 || len(d.Sections[0].Items) != 1 {
		t.Errorf("sections = %+v", d.Sections)
	}
	d = parseSlides(t, decktest.Slide{decktest.Title("30 Day Plan"), decktest.Text("Do things.")})
	if len(d.Sections) != 0 {
		t.Errorf("a plan is not finding 30: %+v", d.Sections)
	}
}

func TestATrendTableIsATableNotThreeWords(t *testing.T) {
	d := parseSlides(t, decktest.Join(pullDate, decktest.Finding(91, "3b", "Area",
		"[HIGH] XA observed 9 vaults. This metric compares the current pull with the previous one.")))
	if s := section(t, d, "3b"); len(s.Items) != 1 {
		t.Errorf("3b = %+v", s)
	}
	if !hasUnread(d, "3a", "found 3b but no finding slide before it") {
		t.Errorf("a missing 3a was not reported: %+v", d.Unread)
	}
}

func TestFindingsInATableAreReported(t *testing.T) {
	d := parseSlides(t, decktest.Join(pullDate, decktest.Finding(91, "3", "Area", "= XA observed the following."),
		[]decktest.Shape{{Rows: [][]string{{"a) [HIGH] XA observed 9 vaults."}, {"EX-1 [LOW]"}}, X: 50, Y: 150}}))
	if !hasUnread(d, "3", "1 findings are in a table") {
		t.Errorf("unread = %+v", d.Unread)
	}
}

func TestShortDatesAreRead(t *testing.T) {
	d := parseSlides(t, decktest.Slide{decktest.Title("Report"), decktest.Text("Jan 12, 2027")})
	if d.ReportDate != "January 12, 2027" {
		t.Errorf("date = %q", d.ReportDate)
	}
	if d = parseSlides(t, decktest.Slide{decktest.Title("Report")}); !hasUnread(d, "", "report date") {
		t.Errorf("unread = %+v", d.Unread)
	}
}

func TestSentencesAndNumberWords(t *testing.T) {
	for in, want := range map[string]string{
		"XA observed Example Inc. Users have 5 roles. More.":       "XA observed Example Inc. Users have 5 roles",
		"XA observed 3 users (e.g. admins) with rights. More":      "XA observed 3 users (e.g. admins) with rights",
		"XA observed 8 hosts without it. vTPM is a feature. More.": "XA observed 8 hosts without it",
		"No stop": "No stop",
	} {
		if got := FirstSentence(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
	if m := WordDigitMismatches("Twenty-One (21) accounts and Thirty Two (32) hosts"); len(m) != 0 {
		t.Errorf("mismatches = %+v", m)
	}
	if m := WordDigitMismatches("Twenty-One (22) accounts"); len(m) != 1 || m[0].Word != 21 {
		t.Errorf("mismatches = %+v", m)
	}
	if n := Change("[an increase of Twenty-One (21)]"); n == nil || *n != 21 {
		t.Errorf("change = %v", n)
	}
}
