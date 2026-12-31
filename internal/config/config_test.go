package config

import (
	"os"
	"sort"
	"strings"
	"testing"
	"time"
)

// TestMain clears every variable this package reads before any test runs.
//
// A config test that inherits the developer's shell is not testing the code,
// it is testing the machine - and it fails on one laptop and passes on
// another with no change to the repository. That is exactly what happened:
// TestTheMailboxWindowMustExceedTheGrace pinned the two mailbox variables,
// inherited GRAPH_LOOKBACK_HOURS, and broke the day a new constraint made the
// result depend on it. The ambient value was 168, left exported in a shell
// from a legitimate catch-up run.
//
// Clearing here rather than in each test means a variable added later cannot
// quietly reintroduce the same hazard: a test that needs a value must say so.
func TestMain(m *testing.M) {
	for _, k := range []string{
		"TENANT_ID", "CLIENT_ID", "CLIENT_SECRET",
		"GRAPH_MAILBOX", "GRAPH_FOLDER", "GRAPH_LOOKBACK_HOURS",
		"LOOKUP_PROVIDER",
		"QUALYS_BASE_URL", "QUALYS_USERNAME", "QUALYS_PASSWORD",
		"QUALYS_KB_CACHE", "QUALYS_KB_MAX_AGE_HOURS",
		"REPORT_PATH",
		"MAILBOX_LOOKBACK_HOURS", "MAILBOX_MIN_AGE_HOURS", "MAILBOX_SELF_MIN_AGE_HOURS",
		"MAILBOX_STALE_DAYS", "MAILBOX_STALE_FOLDER", "MAILBOX_STALE_MAX",
		"JIRA_BASE_URL", "JIRA_CLOUD_ID", "JIRA_EMAIL", "JIRA_API_TOKEN",
		"JIRA_PROJECT_KEY", "JIRA_ISSUE_TYPE", "JIRA_ALLOW_CREATE",
		"JIRA_DOMAINS_PROJECT_KEY", "JIRA_DOMAINS_ISSUE_TYPE", "JIRA_VMSCAN_PROJECT_KEY", "JIRA_VMSCAN_ISSUE_TYPE", "SUPPLIER_JIRA_PROJECT", "DIGEST_SKIP_SUBJECTS",
	} {
		_ = os.Unsetenv(k)
	}
	os.Exit(m.Run())
}

var (
	graphVars  = []string{"TENANT_ID", "CLIENT_ID", "CLIENT_SECRET", "GRAPH_MAILBOX"}
	qualysVars = []string{"QUALYS_BASE_URL", "QUALYS_USERNAME", "QUALYS_PASSWORD"}
	jiraVars   = []string{"JIRA_BASE_URL", "JIRA_EMAIL", "JIRA_API_TOKEN", "JIRA_PROJECT_KEY", "JIRA_ISSUE_TYPE"}
)

// blank clears every variable load() reads, so a test sees the same
// environment whether or not the developer has the settings files exported in
// their shell. Without this, "is TENANT_ID reported missing?" answers differently
// on the prod box than on a laptop.
func blank(t *testing.T) {
	t.Helper()
	for _, k := range append(append([]string{}, graphVars...), qualysVars...) {
		t.Setenv(k, "")
	}
	t.Setenv("LOOKUP_PROVIDER", "")
	t.Setenv("GRAPH_LOOKBACK_HOURS", "")
	t.Setenv("QUALYS_KB_MAX_AGE_HOURS", "")
}

func set(t *testing.T, names ...string) {
	t.Helper()
	for _, n := range names {
		t.Setenv(n, "value-of-"+n)
	}
}

// missingNames pulls the variable names back out of the error. The message is
// the whole user interface of this function: an operator reads that list and
// goes looking in the settings files, so the list is what is worth asserting on.
func missingNames(t *testing.T, err error) []string {
	t.Helper()
	if err == nil {
		t.Fatal("expected an error naming the missing variables, got nil")
	}
	const prefix = "missing required environment variables: ["
	msg := err.Error()
	i := strings.Index(msg, prefix)
	if i < 0 {
		t.Fatalf("error does not look like a missing-variable report: %v", err)
	}
	inner := strings.TrimSuffix(msg[i+len(prefix):], "]")
	if strings.TrimSpace(inner) == "" {
		return nil
	}
	return strings.Fields(inner)
}

func assertSameSet(t *testing.T, got, want []string, context string) {
	t.Helper()
	g, w := append([]string{}, got...), append([]string{}, want...)
	sort.Strings(g)
	sort.Strings(w)
	if strings.Join(g, " ") != strings.Join(w, " ") {
		t.Errorf("%s\n  reported missing: %v\n  should have been:  %v", context, g, w)
	}
}

// Every loader, every combination of what is present, in one table. The point
// of the three entry points is that a command fails on the credentials it
// needs and no others -- twice now a lane has refused to run over settings it
// never reads, and both times the operator went looking in the wrong file.
func TestEachLoaderAsksOnlyForWhatItsCommandUses(t *testing.T) {
	cases := []struct {
		name    string
		load    func() (Config, error)
		present []string
		missing []string
	}{
		{"Load with nothing set wants all seven", Load, nil,
			append(append([]string{}, graphVars...), qualysVars...)},
		{"Load with only Graph still wants Qualys", Load, graphVars, qualysVars},
		{"Load with only Qualys still wants Graph", Load, qualysVars, graphVars},
		{"Load satisfied", Load, append(append([]string{}, graphVars...), qualysVars...), nil},

		// cti-patchtuesday. It correlates against Host Detection and hands its
		// output to cti-mailer; it never opens a mailbox.
		{"LoadVulnLookup wants Qualys only", LoadVulnLookup, nil, qualysVars},
		{"LoadVulnLookup runs on Qualys alone, no Graph", LoadVulnLookup, qualysVars, nil},

		// cti-mailbox. It reads the inbox and moves messages; it never asks the
		// scanner anything. This is the run that failed on a box with a
		// complete set of settings, naming three variables it has no use for.
		{"LoadGraphOnly wants Graph only", LoadGraphOnly, nil, graphVars},
		{"LoadGraphOnly runs on Graph alone, no Qualys", LoadGraphOnly, graphVars, nil},

		// cti-jira's Defender and assessment tickets. Their units are not given
		// the scanner's login, so asking for it would stop every ticket.
		{"LoadJiraOnly runs on Jira alone, no Qualys", LoadJiraOnly, jiraVars, nil},
		{"LoadJira still wants Qualys", LoadJira, jiraVars, qualysVars},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			blank(t)
			set(t, c.present...)

			cfg, err := c.load()
			if len(c.missing) == 0 {
				if err != nil {
					t.Fatalf("want success with %v set, got: %v", c.present, err)
				}
				return
			}
			assertSameSet(t, missingNames(t, err), c.missing,
				"with "+strings.Join(c.present, ",")+" set:")
			if cfg != (Config{}) {
				t.Error("a failed load returned a partly-populated Config; " +
					"a caller that ignores the error would run on it")
			}
		})
	}
}

// The names come out of a map, so an unsorted list printed a different order
// on each run and made one misconfiguration look like several faults.
func TestTheMissingListIsSorted(t *testing.T) {
	blank(t)
	_, err := Load()
	got := missingNames(t, err)
	want := append([]string{}, got...)
	sort.Strings(want)
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("missing list is not sorted:\n  got  %v\n  want %v", got, want)
	}
}

// LOOKUP_PROVIDER is how a deployment turns Qualys off. If the requirement
// did not follow the provider, setting it to "none" would still demand three
// credentials for a scanner nothing is going to call.
func TestANonQualysProviderNeedsNoQualysCredentials(t *testing.T) {
	blank(t)
	set(t, graphVars...)
	t.Setenv("LOOKUP_PROVIDER", "none")

	if _, err := Load(); err != nil {
		t.Errorf("LOOKUP_PROVIDER=none should not require Qualys credentials: %v", err)
	}
}

func TestDefaultsAndDurations(t *testing.T) {
	blank(t)
	set(t, graphVars...)
	set(t, qualysVars...)
	t.Setenv("GRAPH_LOOKBACK_HOURS", "6")
	t.Setenv("QUALYS_KB_MAX_AGE_HOURS", "48")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.GraphLookback != 6*time.Hour {
		t.Errorf("GraphLookback = %v, want 6h", cfg.GraphLookback)
	}
	if cfg.QualysKBMaxAge != 48*time.Hour {
		t.Errorf("QualysKBMaxAge = %v, want 48h", cfg.QualysKBMaxAge)
	}
	if cfg.GraphFolder != "inbox" {
		t.Errorf("GraphFolder = %q, want %q", cfg.GraphFolder, "inbox")
	}
	if cfg.LookupProvider != "qualys" {
		t.Errorf("LookupProvider = %q, want %q", cfg.LookupProvider, "qualys")
	}
}

// A zero or unparseable window is not a small window; it is a lane that reads
// nothing and reports no error. Both hour settings have to refuse it.
func TestBadHourSettingsAreRefused(t *testing.T) {
	for _, key := range []string{"GRAPH_LOOKBACK_HOURS", "QUALYS_KB_MAX_AGE_HOURS"} {
		for _, bad := range []string{"0", "-1", "abc", "24h", "1.5"} {
			t.Run(key+"="+bad, func(t *testing.T) {
				blank(t)
				set(t, graphVars...)
				set(t, qualysVars...)
				t.Setenv(key, bad)

				if _, err := Load(); err == nil {
					t.Errorf("%s=%q was accepted", key, bad)
				} else if !strings.Contains(err.Error(), key) {
					t.Errorf("%s=%q was refused, but the error does not name it: %v",
						key, bad, err)
				}
			})
		}
	}
}

// No default mail recipient, ever. A hardcoded fallback here once shipped one
// organisation's internal distribution list as every other deployment's
// default, and an unconfigured install read that mailbox instead of refusing
// to start.
func TestGraphMailboxHasNoDefault(t *testing.T) {
	blank(t)
	set(t, "TENANT_ID", "CLIENT_ID", "CLIENT_SECRET")
	set(t, qualysVars...)

	cfg, err := Load()
	if err == nil {
		t.Fatalf("Load succeeded with no GRAPH_MAILBOX and defaulted it to %q", cfg.GraphMailbox)
	}
	assertSameSet(t, missingNames(t, err), []string{"GRAPH_MAILBOX"},
		"with everything but GRAPH_MAILBOX set:")
}

// ValidateLookback guards a catch-up window an operator types by hand, which
// is the only place in this system where a single mistyped number turns a
// two-minute run into one that reads years of mailbox.
func TestValidateLookbackRejectsNonsenseAndAcceptsARealCatchUp(t *testing.T) {
	cases := []struct {
		name string
		d    time.Duration
		ok   bool
		why  string
	}{
		{"a week, the actual use case", 168 * time.Hour, true,
			"the lane was off for six days"},
		{"a day", 24 * time.Hour, true, "same as the usual default"},
		{"a minute", time.Minute, true,
			"short is odd but not wrong - it is a real window"},
		{"exactly the maximum", MaxLookback, true, "the boundary is inclusive"},

		{"zero", 0, false,
			"an unset shell variable expands to this, and a flag that was " +
				"passed and then ignored is the silence this repo keeps finding"},
		{"negative", -time.Hour, false, "a window into the future reads nothing"},
		{"one over the maximum", MaxLookback + time.Nanosecond, false,
			"the boundary has to actually bite"},
		{"the typo case", 168000 * time.Hour, false,
			"168000h is 19 years; the operator meant 168h"},
	}
	for _, c := range cases {
		err := ValidateLookback(c.d)
		if c.ok && err != nil {
			t.Errorf("%s: ValidateLookback(%s) = %v, want nil (%s)",
				c.name, c.d, err, c.why)
		}
		if !c.ok && err == nil {
			t.Errorf("%s: ValidateLookback(%s) accepted it, want an error (%s)",
				c.name, c.d, c.why)
		}
	}
}

// The error has to name the value and the limit. An operator who mistyped a
// duration needs to see what was read, not just that it was refused.
func TestTheLookbackErrorNamesTheValueAndTheLimit(t *testing.T) {
	err := ValidateLookback(168000 * time.Hour)
	if err == nil {
		t.Fatal("expected an error")
	}
	for _, want := range []string{"168000h", MaxLookback.String()} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
	if err := ValidateLookback(0); err == nil ||
		!strings.Contains(err.Error(), "positive") {
		t.Errorf("zero should be refused for being non-positive, got %v", err)
	}
}

func TestTheMailboxWindowMustExceedTheGrace(t *testing.T) {
	// The trap: a grace at least as long as the window means a message is
	// never both old enough to archive AND still visible, so the cleanup lane
	// silently does nothing and reports a clean run forever. Refused at
	// startup rather than discovered from an inbox that never empties.
	// Pin EVERY variable the result depends on, including the ones this test
	// is not about.
	//
	// It previously set only the two mailbox variables and inherited
	// GRAPH_LOOKBACK_HOURS from the environment. That was invisible until a
	// constraint made the result depend on it, and then the test failed on a
	// developer machine whose shell had GRAPH_LOOKBACK_HOURS=168 exported from
	// a catch-up run - a real value, in a real .env, for a real reason.
	//
	// A test that reads ambient configuration is not testing the code; it is
	// testing the machine.
	t.Setenv("LOOKUP_PROVIDER", "none")
	t.Setenv("GRAPH_LOOKBACK_HOURS", "24")

	for _, tc := range []struct {
		lookback, minAge string
		wantErr          bool
	}{
		{"72", "24", false},
		{"48", "24", false},
		{"24", "24", true},  // equal - nothing ever qualifies
		{"24", "48", true},  // grace longer than the window
		{"72", "0", false},  // grace disabled is legitimate
		{"0", "24", true},   // a zero window is not a window
		{"72", "-1", true},  // negative grace
		{"abc", "24", true}, // not a number
	} {
		t.Setenv("MAILBOX_LOOKBACK_HOURS", tc.lookback)
		t.Setenv("MAILBOX_MIN_AGE_HOURS", tc.minAge)
		_, err := LoadVulnLookup()
		if (err != nil) != tc.wantErr {
			t.Errorf("lookback=%s minAge=%s: err=%v, wantErr=%v",
				tc.lookback, tc.minAge, err, tc.wantErr)
		}
		if tc.wantErr && err != nil && tc.lookback == "24" && tc.minAge == "24" {
			if !strings.Contains(err.Error(), "does nothing at all") {
				t.Errorf("the equal case does not explain the consequence: %v", err)
			}
		}
	}
}

func TestTheCleanupCannotArchiveMailTheDigestStillNeeds(t *testing.T) {
	// cti-agent ingests from the INBOX over GRAPH_LOOKBACK_HOURS and rebuilds
	// its report every run. Archiving a message still inside that window
	// removes it from the next ingest, so a CVE reported only by that message
	// drops out of tomorrow's digest - not because exposure changed, but
	// because the mail was filed.
	//
	// That happened on 1 October: a manual cleanup archived three advisories
	// hours after they arrived, and the next digest was missing what only
	// they had reported.
	t.Setenv("LOOKUP_PROVIDER", "none")

	for _, tc := range []struct {
		graph, minAge, window string
		wantErr               bool
		why                   string
	}{
		{"24", "48", "72", false, "the shipped defaults"},
		{"24", "24", "72", false, "equal is allowed, just tight"},
		{"24", "12", "72", true, "grace shorter than the ingest window"},
		{"48", "24", "72", true, "a longer ingest window makes a 24h grace too short"},
		{"24", "0", "72", false, "grace disabled is an explicit choice, not a mistake"},
		{"168", "48", "72", true, "catch-up lookback outruns the grace"},
	} {
		t.Setenv("GRAPH_LOOKBACK_HOURS", tc.graph)
		t.Setenv("MAILBOX_MIN_AGE_HOURS", tc.minAge)
		t.Setenv("MAILBOX_LOOKBACK_HOURS", tc.window)

		_, err := LoadVulnLookup()
		if (err != nil) != tc.wantErr {
			t.Errorf("graph=%s minAge=%s window=%s (%s): err=%v, wantErr=%v",
				tc.graph, tc.minAge, tc.window, tc.why, err, tc.wantErr)
		}
		if tc.wantErr && err != nil &&
			!strings.Contains(err.Error(), "drop out") &&
			!strings.Contains(err.Error(), "does nothing at all") {
			t.Errorf("%s: the error does not explain the consequence: %v", tc.why, err)
		}
	}
}

func TestJiraCloudIDIsRead(t *testing.T) {
	blank(t)
	set(t, append(append([]string{}, qualysVars...), "JIRA_BASE_URL", "JIRA_EMAIL",
		"JIRA_API_TOKEN", "JIRA_PROJECT_KEY", "JIRA_ISSUE_TYPE")...)
	t.Setenv("JIRA_CLOUD_ID", "")
	cfg, err := LoadJira()
	if err != nil {
		t.Fatalf("LoadJira: %v", err)
	}
	if cfg.JiraCloudID != "" {
		t.Errorf("JiraCloudID = %q, want empty when unset", cfg.JiraCloudID)
	}
	t.Setenv("JIRA_CLOUD_ID", "11111111-2222-3333-4444-555555555555")
	cfg, err = LoadJira()
	if err != nil {
		t.Fatalf("LoadJira: %v", err)
	}
	if cfg.JiraCloudID != "11111111-2222-3333-4444-555555555555" {
		t.Errorf("JiraCloudID = %q", cfg.JiraCloudID)
	}
}

// Qualys's weekly knowledge-base mail names 5,292 CVEs that say nothing about
// our estate; reading them ran the daily out of its hour (2026-11-02).
func TestTheKnowledgeBaseMailIsSkippedByDefault(t *testing.T) {
	cfg := Config{DigestSkipSubjects: strings.Join(DefaultDigestSkipSubjects, ",")}
	for _, subj := range []string{
		"Latest Vulnerabilities Added to the Knowledge Base",
		"Qualys: LATEST VULNERABILITIES ADDED to their Knowledge Base - week 44",
		"Fwd: New QIDs added to the Knowledge Base",
	} {
		if _, skip := cfg.SkipsSubject(subj); !skip {
			t.Errorf("%q should be skipped", subj)
		}
	}
	for _, subj := range []string{
		"CISA adds three vulnerabilities to the KEV catalog",
		"Microsoft Patch Tuesday, November 2026",
		"",
	} {
		if p, skip := cfg.SkipsSubject(subj); skip {
			t.Errorf("%q must not be skipped (matched %q)", subj, p)
		}
	}
}

func TestDigestSkipSubjectsIsConfigurable(t *testing.T) {
	t.Setenv("DIGEST_SKIP_SUBJECTS", " Scan Results , weekly report ,, ")
	got := skipSubjects()
	if len(got) != 2 || got[0] != "scan results" || got[1] != "weekly report" {
		t.Errorf("got %q, want the two trimmed, lowercased patterns", got)
	}
	t.Setenv("DIGEST_SKIP_SUBJECTS", "")
	if got := skipSubjects(); len(got) != 0 {
		t.Errorf("set but empty must skip nothing, got %q", got)
	}
	_ = os.Unsetenv("DIGEST_SKIP_SUBJECTS")
	if got := skipSubjects(); len(got) != len(DefaultDigestSkipSubjects) {
		t.Errorf("unset must give the default, got %q", got)
	}
}

func TestOwnReportGraceDefaultsToAWeekAndMustFitTheWindow(t *testing.T) {
	t.Setenv("LOOKUP_PROVIDER", "none")
	t.Setenv("GRAPH_LOOKBACK_HOURS", "24")
	t.Setenv("MAILBOX_LOOKBACK_HOURS", "336")
	t.Setenv("MAILBOX_MIN_AGE_HOURS", "48")
	cfg, err := LoadVulnLookup()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MailboxSelfMinAge != 168*time.Hour {
		t.Errorf("default = %s, want 168h", cfg.MailboxSelfMinAge)
	}
	// Unset, a short window caps the default instead of refusing to start.
	t.Setenv("MAILBOX_LOOKBACK_HOURS", "72")
	if cfg, err := LoadVulnLookup(); err != nil || cfg.MailboxSelfMinAge != 71*time.Hour {
		t.Errorf("short window: got %v %v, want 71h", cfg.MailboxSelfMinAge, err)
	}
	t.Setenv("MAILBOX_LOOKBACK_HOURS", "336")
	t.Setenv("MAILBOX_SELF_MIN_AGE_HOURS", "336")
	if _, err := LoadVulnLookup(); err == nil {
		t.Error("a grace as long as the window must be refused")
	}
	t.Setenv("MAILBOX_SELF_MIN_AGE_HOURS", "0")
	if cfg, err := LoadVulnLookup(); err != nil || cfg.MailboxSelfMinAge != 0 {
		t.Errorf("0 must mean archive on sight, got %v %v", cfg.MailboxSelfMinAge, err)
	}
}

func TestMailboxStaleSweepSettings(t *testing.T) {
	t.Setenv("LOOKUP_PROVIDER", "none")
	cfg, err := LoadVulnLookup()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MailboxStaleAge != 30*24*time.Hour || cfg.MailboxStaleFolder != "Unhandled" || cfg.MailboxStaleMax != 200 {
		t.Errorf("defaults = %s %q %d, want 720h \"Unhandled\" 200",
			cfg.MailboxStaleAge, cfg.MailboxStaleFolder, cfg.MailboxStaleMax)
	}
	t.Setenv("MAILBOX_STALE_DAYS", "0")
	if cfg, err := LoadVulnLookup(); err != nil || cfg.MailboxStaleAge != 0 {
		t.Errorf("0 must turn the sweep off, got %v %v", cfg.MailboxStaleAge, err)
	}
	// Inside the daily window, a message could be left for a person and
	// swept by age in the same run.
	t.Setenv("MAILBOX_STALE_DAYS", "14")
	if _, err := LoadVulnLookup(); err == nil {
		t.Error("a sweep at the 14-day window must be refused")
	}
	t.Setenv("MAILBOX_STALE_DAYS", "30")
	for _, bad := range []string{"Inbox/Unhandled", " x", ""} {
		t.Setenv("MAILBOX_STALE_FOLDER", bad)
		if bad == "" {
			continue // unset-or-empty is the default
		}
		if _, err := LoadVulnLookup(); err == nil {
			t.Errorf("folder %q accepted", bad)
		}
	}
	t.Setenv("MAILBOX_STALE_FOLDER", "Unhandled")
	for _, bad := range []string{"0", "-1", "9999", "lots"} {
		t.Setenv("MAILBOX_STALE_MAX", bad)
		if _, err := LoadVulnLookup(); err == nil {
			t.Errorf("MAILBOX_STALE_MAX=%s accepted", bad)
		}
	}
}

func TestTeamSendersDefaultToTheMailboxDomain(t *testing.T) {
	for _, c := range []struct {
		mailbox, env string
		want         []string
	}{
		{"cyber@Corp.Example", "", []string{"@corp.example"}},
		{"cyber@corp.example", "none", nil},
		{"cyber@corp.example", "NONE", nil},
		{"cyber@corp.example", " ana@corp.example, @soc.example ", []string{"ana@corp.example", "@soc.example"}},
		{"", "", nil},
		{"broken@", "", nil},
	} {
		got := Config{GraphMailbox: c.mailbox, MailboxTeamSenders: c.env}.TeamSenders()
		if strings.Join(got, ",") != strings.Join(c.want, ",") {
			t.Errorf("%q / %q: got %v, want %v", c.mailbox, c.env, got, c.want)
		}
	}
}

func TestQualysTagIDsAreNumbers(t *testing.T) {
	for raw, want := range map[string]string{
		"":          "",
		" 123 ":     "123",
		"123, 456,": "123,456",
		"00123":     "123",
	} {
		got, err := ParseTagIDs(raw)
		if err != nil || got != want {
			t.Errorf("ParseTagIDs(%q) = %q, %v; want %q", raw, got, err, want)
		}
	}
	// A tag NAME would be sent as an ID and match no host - which reads as
	// "nothing affected". Refused instead.
	for _, raw := range []string{"Cloud Agent", "123,Cloud Agent", "0", "-5"} {
		if _, err := ParseTagIDs(raw); err == nil {
			t.Errorf("ParseTagIDs(%q) accepted a non-ID", raw)
		}
	}
}

func TestJiraPrioritySettings(t *testing.T) {
	blank(t)
	set(t, append(append([]string{}, qualysVars...), "JIRA_BASE_URL", "JIRA_EMAIL",
		"JIRA_API_TOKEN", "JIRA_PROJECT_KEY", "JIRA_ISSUE_TYPE")...)
	for _, k := range []string{"JIRA_PRIORITY_CRITICAL", "JIRA_PRIORITY_HIGH", "JIRA_PRIORITY_MEDIUM",
		"JIRA_PRIORITY_LOW", "JIRA_PRIORITY_RAISE"} {
		t.Setenv(k, "")
	}
	cfg, err := LoadJira()
	if err != nil {
		t.Fatalf("LoadJira: %v", err)
	}
	if !cfg.JiraPriorityRaise || cfg.JiraPriorityCritical != "" {
		t.Errorf("unset: raise %v, critical %q; want raise on and no names", cfg.JiraPriorityRaise, cfg.JiraPriorityCritical)
	}
	t.Setenv("JIRA_PRIORITY_LOW", "Normal (Low)")
	t.Setenv("JIRA_PRIORITY_RAISE", "0")
	if cfg, err = LoadJira(); err != nil || cfg.JiraPriorityRaise || cfg.JiraPriorityLow != "Normal (Low)" {
		t.Errorf("raise %v low %q err %v", cfg.JiraPriorityRaise, cfg.JiraPriorityLow, err)
	}
	t.Setenv("JIRA_PRIORITY_RAISE", "yes")
	if _, err := LoadJira(); err == nil || !strings.Contains(err.Error(), "JIRA_PRIORITY_RAISE") {
		t.Errorf("JIRA_PRIORITY_RAISE=yes: %v, want refused", err)
	}
}
