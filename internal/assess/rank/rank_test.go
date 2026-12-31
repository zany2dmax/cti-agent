package rank

import (
	"strings"
	"testing"

	"github.com/zany2dmax/cti-agent/internal/assess/deck"
	"github.com/zany2dmax/cti-agent/internal/assess/decktest"
)

func sample(t *testing.T) deck.Deck {
	t.Helper()
	slides, err := deck.ReadSlides(decktest.Sample())
	if err != nil {
		t.Fatal(err)
	}
	return deck.Parse(slides)
}

func TestScoresTheSample(t *testing.T) {
	cs, leads := Rank(sample(t))
	byKey := map[string]Candidate{}
	for _, c := range cs {
		byKey[c.Key] = c
	}
	if _, ok := byKey["1a.c"]; ok {
		t.Error("a RESOLVED item is a candidate")
	}
	if c := byKey["1a.a"]; c.Score != 55 || c.Reasons[1] != "internet-facing" {
		t.Errorf("1a.a = %+v", c)
	}
	if c := byKey["2a.a"]; c.Score != 55 || c.Theme != "mfa" || c.Reasons[1] != "tenant-wide setting" {
		t.Errorf("2a.a = %+v", c)
	}
	if c := byKey["3a.a"]; c.Score != 30 || !c.Required || c.Lead == "" {
		t.Errorf("3a.a = %+v", c)
	}
	if c := byKey["6"]; c.Score != 40 || !c.Required || *c.Count != 9 || *c.Delta != -3 {
		t.Errorf("6 = %+v", c)
	}
	if cs[0].Key != "1a.a" {
		t.Errorf("first = %s", cs[0].Key)
	}
	if len(leads) != 3 || leads[0].Key != "6" || leads[1].Key != "3a.a" || leads[2].Key != "8" {
		t.Errorf("leads = %+v", leads)
	}
}

func item(letter, sev, text string) deck.Item {
	return deck.Item{Letter: letter, Severity: sev, Text: text, Count: deck.FirstCount(text)}
}

func TestOneActionPerGroupOfRelatedFindings(t *testing.T) {
	one := func(n int) []deck.Metric {
		return []deck.Metric{{Name: "Total Number of Accounts", Previous: n, Current: n}}
	}
	d := deck.Deck{
		Sections: []deck.Section{
			{ID: "1", Name: "Network", Items: []deck.Item{
				item("a", deck.High, "XA observed 9 gateways open to the internet."),
				item("b", deck.High, "XA observed 8 vaults that allow access from all networks."),
				item("c", deck.High, "XA observed 7 disks with public access."),
				item("d", deck.High, "XA observed 6 apps with public access."),
				item("e", deck.High, "XA observed 5 databases with public access.")}},
			{ID: "2", Name: "Directory", Items: []deck.Item{
				item("a", deck.High, "XA identified a Global Security Check reporting that there is no Conditional Access Policy enforcing MFA for all users."),
				item("b", deck.Medium, "XA observed that SMTP Auth is enabled."),
				item("c", deck.Medium, "XA identified a Global Security Check reporting that the password hint is on."),
				item("d", deck.Low, "XA observed 40 external users [an increase of 4] with access to the directory.")}},
		},
		Areas: []deck.Area{
			{ID: "3", Name: "LDAP Signing Not Enabled", Metrics: one(6)},
			{ID: "4", Name: "KRBTGT not reset", Metrics: one(2)},
			{ID: "5", Name: "Guest Account Enabled", Metrics: one(1)},
			{ID: "7", Name: "Stale Accounts", Metrics: one(900)},
			{ID: "6", Name: "Escalation", Metrics: []deck.Metric{{Name: "Attack Path to Privilege Escalation", Current: 90}, {Name: "Stealthy Privileges", Current: 3}}},
		},
	}
	cs, leads := Rank(d)
	got := map[string]Candidate{}
	gs := Group(cs)
	for _, c := range gs {
		got[c.Key] = c
	}
	if gs[0].Key != "public-exposure" || gs[1].Key != "mfa" {
		t.Errorf("order = %s, %s", gs[0].Key, gs[1].Key)
	}
	if c := got["public-exposure"]; c.Score != 70 || c.IDs(2) != "1.a, 1.b +3" || c.IDs(0) != "1.a, 1.b, 1.c, 1.d, 1.e" {
		t.Errorf("exposure (four more findings add no more than the cap) = %+v", c)
	}
	if c := got["mfa"]; c.Score != 60 || c.Severity != deck.High || c.Summary != "Enforce MFA and block risky sign-ins. No Conditional Access Policy enforcing MFA for all users (and 1 more)" {
		t.Errorf("mfa = %+v", c)
	}
	if c := got["domain-controllers"]; c.IDs(0) != "3, 4, 6" {
		t.Errorf("domain controllers = %+v", c)
	}
	if c := got["local-admins"]; c.IDs(0) != "6" || c.Score != 15 {
		t.Errorf("an attack-path row beside a lead was lost: %+v", c)
	}
	if c := got["2.c"]; c.Score != 25 || c.Action != "" || c.IDs(0) != "2.c" {
		t.Errorf("a Medium tenant-wide setting = %+v", c)
	}
	if c := got["5"]; c.Score != 15 || c.Lead == "" {
		t.Errorf("a weak lead gets no points: %+v", c)
	}
	if c := got["stale-accounts"]; c.IDs(0) != "2.d, 7" {
		t.Errorf("stale accounts = %+v", c)
	}
	if len(leads) != 3 {
		t.Errorf("grouping must not change the leads: %+v", leads)
	}
}

func TestAGroupStaysRequired(t *testing.T) {
	cs, _ := Rank(sample(t))
	need := map[string]bool{}
	for _, c := range Top(Group(cs), 2) {
		need[c.Key] = true
	}
	if !need["inbox-rules"] || !need["compromised-passwords"] {
		t.Errorf("top 2 = %v", need)
	}
}

func TestTopKeepsTheRequiredLeads(t *testing.T) {
	cs, _ := Rank(sample(t))
	top := Top(cs, 2)
	if len(top) != 2 || top[0].Key != "3a.a" && top[1].Key != "3a.a" {
		t.Errorf("top = %+v", top)
	}
	n := 0
	for _, c := range top {
		if c.Required {
			n++
		}
	}
	if n != 2 {
		t.Errorf("%d required in a top 2 with two required leads: %+v", n, top)
	}
	if Top(nil, 10) != nil || len(Top(cs, 100)) != len(cs) {
		t.Error("Top edges")
	}
}

func TestSummaries(t *testing.T) {
	for in, want := range map[string]string{
		"XA identified a Global Directory Security Check reporting that there is no Conditional Access Policy enforcing MFA for all users. More.": "No Conditional Access Policy enforcing MFA for all users",
		"XA observed 14 network security groups that allow RDP access from any source.":                                                           "14 network security groups that allow RDP access from any source",
		"XA identified a Directory Security Check reporting that Five (7) Applications have rights such as ‘app-sample-one’.":                     "Five (7) Applications have rights such as [name]",
		"XA has observed Two (2) accounts in the CORP.EXAMPLE domain [an increase of Two (2)] that are stale.":                                    "Two (2) accounts in the [domain] domain that are stale",
		"XA observed One (1) host HQ-DC01 at 10.1.2.3 owned by CORP\\jdoe and ops@example.test with a route to 0.0.0.0/0.":                        "One (1) host [name] at [address] owned by [account] and [email] with a route to 0.0.0.0/0",
		"XA identified a Device Security Check reporting that there is not a Device Compliance Policy within the organization.":                   "There is not a Device Compliance Policy within the organization",
		"XA identified a CRM Security Check reporting that a One (1) Connected Application has no IP limits.":                                     "One (1) Connected Application has no IP limits",
		"XA Identified that 28 disks are unattached.":                                                                                             "28 disks are unattached",
		"XA observed One (1) entity where Organization Sharing with Example Partner Co is enabled.":                                               "One (1) entity where Organization Sharing with [name] is enabled",
		"XA observed Two (2) Point-to-Site gateways with Anti-Malware off.":                                                                       "Two (2) Point-to-Site gateways with Anti-Malware off",
	} {
		if got := Summarize(in); got != want {
			t.Errorf("Summarize(%q)\n got %q\nwant %q", in, got, want)
		}
	}
}

func TestACountsOnlyCandidateSaysWhatIsCounted(t *testing.T) {
	d := deck.Deck{Areas: []deck.Area{
		{ID: "1", Name: "External Media", Metrics: []deck.Metric{{Name: "Total Number of Files", Current: 5}}},
		{ID: "2", Name: "Vulnerable Assets", Metrics: []deck.Metric{{Name: "Total Number of CVEs", Current: 7}, {Name: "Other", Current: 1}}},
	}}
	cs, _ := Rank(d)
	got := map[string]string{}
	for _, c := range cs {
		got[c.Key] = c.Summary
	}
	if got["1"] != "External Media: 5" || got["2"] != "Vulnerable Assets, Total Number of CVEs: 7" {
		t.Errorf("summaries = %v", got)
	}
}

func TestLeadsComeFromWhatTheFindingSays(t *testing.T) {
	d := deck.Deck{
		Sections: []deck.Section{{ID: "2", Items: []deck.Item{
			item("a", deck.High, "XA observed 30 users that do not have MFA configured. A compromised password would be enough."),
			item("b", deck.Low, "XA observed 42 Suspicious Inbox Rules."),
			item("c", deck.High, "XA observed 3 inbox rules that send mail outside.")}}},
		Areas: []deck.Area{
			{ID: "6", Name: "Passwords", Metrics: []deck.Metric{{Name: "Compromised Passwords", Previous: 9, Current: 9}}},
			{ID: "8", Name: "Remote Monitoring Tools", Metrics: []deck.Metric{{Name: "Tools", Current: 7}, {Name: "Hosts", Current: 120}}},
			{ID: "9", Name: "Other", Metrics: []deck.Metric{{Name: "First", Current: 0}, {Name: "Second", Current: 900}}},
		},
	}
	cs, leads := Rank(d)
	var got []string
	for _, l := range leads {
		got = append(got, l.Key+" "+l.Label+" "+deck.Itoa(*l.Count))
	}
	want := []string{"6 Accounts using known-compromised passwords 9", "2.c Inbox rules forwarding or redirecting mail 3", "2.b Inbox rules forwarding or redirecting mail 42",
		"8 Remote monitoring and management (RMM) tools, Hosts 120", "8 Remote monitoring and management (RMM) tools, Tools 7"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("leads = %q", got)
	}
	n, second := 0, false
	for _, c := range Group(cs) {
		if c.IDs(0) == "8" {
			n++
		}
		second = second || c.Summary == "Second: 900"
	}
	if n != 1 || !second {
		t.Errorf("one RMM action %d, area with a zero first %v", n, second)
	}
}

func TestRedactsHarderNames(t *testing.T) {
	for in, want := range map[string]string{
		"One (1) account named 'jane roe' on SITEDC01":     "One (1) account named [name] on [name]",
		"One (1) host HQ\u2011DC01 with guests":            "One (1) host [name] with guests",
		"One (1) app ‘Pat’s App’ and the org’s own policy": "One (1) app [name] and the org’s own policy",
		"The domain's policy and the users' rights":        "The domain's policy and the users' rights",
	} {
		if got := Redact(in); got != want {
			t.Errorf("Redact(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestAnActionDoesNotSayExploitedWithoutAReading(t *testing.T) {
	cs, _ := Rank(deck.Deck{Areas: []deck.Area{{ID: "3", Name: "Vulnerable Assets", Metrics: []deck.Metric{{Name: "Total CVEs", Current: 700}}}}})
	if g := Group(cs)[0]; strings.Contains(g.Summary, "the known-exploited") || strings.Contains(g.Summary, "CISA") || !strings.Contains(g.Summary, "any known") {
		t.Errorf("got %q", g.Summary)
	}
}

func TestExploitedVulnerabilitiesAreNotRankedAsHygiene(t *testing.T) {
	d := deck.Deck{Areas: []deck.Area{
		{ID: "1", Name: "Low Drive Space", Metrics: []deck.Metric{{Name: "Hosts", Current: 9000}}},
		{ID: "2", Name: "External Vulnerabilities", Metrics: []deck.Metric{{Name: "CVEs", Current: 3}}},
		{ID: "3", Name: "Vulnerable Assets", Metrics: []deck.Metric{{Name: "Total CVEs", Current: 700}}},
	}}
	cs, _ := Rank(d)
	if got := WithExploited(cs, 0); got[0].Key != "1" {
		t.Errorf("none exploited: %+v", got[0])
	}
	got := WithExploited(cs, 12)
	if got[0].Key != "3" || got[0].Score != unratedPoints+exploitedPoints || !strings.Contains(got[0].Summary, "12 open on CISA's") {
		t.Errorf("got %+v", got[0])
	}
	for _, c := range got[1:] {
		if strings.Contains(c.Summary, "CISA") {
			t.Errorf("the count of all of them is on %+v", c)
		}
	}
	if strings.Contains(cs[0].Summary+cs[1].Summary+cs[2].Summary, "CISA") {
		t.Error("the input was changed")
	}
}

func TestRedactsShortHostsAndIPv6(t *testing.T) {
	for in, want := range map[string]string{
		"Six (6) hosts including WEB01, dc01, FS1 and srv1 allow RDP": "Six (6) hosts including [name], [name], [name] and [name] allow RDP",
		"One (1) account on host app2 at 2001:db8::15":                "One (1) account on host [name] at [address]",
		"Reached from fe80::1, ::1 and 2001:db8:0:0:0:0:0:15/64":      "Reached from [address], [address] and [address]",
		"Two (2) servers SQL01 and TLS01 are stale":                   "Two (2) servers [name] and [name] are stale",
	} {
		if got := Redact(in); got != want {
			t.Errorf("Redact(%q)\n got %q\nwant %q", in, got, want)
		}
	}
}

// What a summary says of settings, versions and periods must stay readable.
func TestRedactLeavesOrdinaryWordsAlone(t *testing.T) {
	for _, s := range []string{
		"40 accounts have not signed in for 90 days",
		"MFA is not enforced for 1,200 users",
		"Six (6) servers allow TLS 1.2 and SMBv1",
		"14 hosts run Windows 10 and Three (3) run Server 2019",
		"Two (2) apps use SHA1, MD5 or RC4, and One (1) uses AES256 with RSA2048",
		"NTLMv1, SSLv3, TLS12 and IPv6 are enabled on Win11",
		"Nine (9) Tier0 accounts have no MFA in FY27",
		"Five (5) instances allow IMDSv1 on EC2",
		"The backup ran at 12:30:45 and took 2:05",
		"A route to 0.0.0.0/0 on ports 22 and 3389",
		"Office365 mailboxes: 12, a ratio of 3:1",
		"Patch KB5001234 is missing on 30 hosts",
	} {
		if got := Redact(s); got != s {
			t.Errorf("Redact(%q) = %q", s, got)
		}
	}
}

// A trend table's area and row names are the assessor's words too.
func TestNamesInATrendTableAreRedacted(t *testing.T) {
	d := deck.Deck{Areas: []deck.Area{
		{ID: "7", Name: "Stale Accounts on WEB01", Metrics: []deck.Metric{{Name: "Accounts on dc01.corp.example.test", Current: 9}}},
		{ID: "8", Name: "Remote Monitoring Tools", Metrics: []deck.Metric{{Name: "Tools on HQ-APP02", Current: 7}, {Name: "Hosts like srv1", Current: 120}}},
		{ID: "9", Name: "Stale Hosts", Metrics: []deck.Metric{{Name: "Total Number of Hosts", Current: 4}, {Name: strings.Repeat("long ", 100), Current: 0}}},
	}}
	cs, leads := Rank(d)
	got := map[string]string{}
	for _, c := range cs {
		got[c.ID()] = c.Summary
	}
	if got["7 Accounts on dc01.corp.example.test"] != "Accounts on [domain]: 9" || got["8 Tools on HQ-APP02"] != "Tools on [name]: 7" ||
		got["9 Total Number of Hosts"] != "Stale Hosts, Total Number of Hosts: 4" {
		t.Errorf("summaries = %q", got)
	}
	for _, l := range leads {
		if strings.Contains(l.Label, "HQ-APP02") || strings.Contains(l.Label, "srv1") {
			t.Errorf("lead %q", l.Label)
		}
	}
	if len(leads) != 2 {
		t.Errorf("leads = %+v", leads)
	}
	if l := Label(strings.Repeat("long ", 100)); len([]rune(l)) > maxSummary {
		t.Errorf("a label of %d characters", len([]rune(l)))
	}
}
