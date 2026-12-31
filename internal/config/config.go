package config

import (
	"fmt"
	"github.com/zany2dmax/cti-agent/internal/fleetenv"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	TenantID     string
	ClientID     string
	ClientSecret string
	GraphMailbox string
	GraphFolder  string
	// DigestSkipSubjects are comma-separated case-insensitive substrings of a
	// subject (a string, not a slice, so Config stays comparable). The
	// digest reads no CVEs from a message whose subject contains one, and says
	// so in the log. See DefaultDigestSkipSubjects.
	DigestSkipSubjects string
	GraphLookback      time.Duration
	LookupProvider     string
	QualysBaseURL      string
	QualysUsername     string
	QualysPassword     string
	QualysKBCachePath  string
	QualysKBMaxAge     time.Duration
	// QualysTagIDs limits every host-detection lookup to hosts carrying at
	// least one of these Qualys asset tags (QUALYS_TAG_IDS, comma-separated
	// numeric IDs). Empty: every host, as before. Fleet-wide, because the
	// daily, the weekly, Patch Tuesday and the Jira tickets must all count the
	// same machines. QualysTagLabel is how tickets name that scope
	// (QUALYS_TAG_LABEL, e.g. "Cloud Agent"); empty names the IDs.
	QualysTagIDs   string // normalised: "123,456"
	QualysTagLabel string
	ReportPath     string

	// MailboxLookback is how far back the CLEANUP lane looks, and it is
	// deliberately NOT GraphLookback.
	//
	// It used to share it, and 24h for both meant the window equalled the
	// interval between runs: a message arriving in the hour before the
	// cleanup fires is processed later that day, and by the next run it has
	// already fallen out of a 24h window. Never archived, ever. Four
	// advisories a day quietly accumulating in a shared inbox, looking like
	// the lane "sometimes misses some".
	//
	// This must exceed the time between runs with room for a missed one.
	MailboxLookback time.Duration
	// MailboxMinAge is how long a processed advisory stays in the inbox
	// before being filed away, so that behaviour does not depend on what time
	// the lane happens to run and a colleague reading this morning's roundup
	// still finds it where they left it.
	MailboxMinAge time.Duration
	// MailboxSelfMinAge is the same wait for the fleet's own reports that come
	// back to the inbox: a week by default, then Archive. Zero archives them
	// on sight.
	MailboxSelfMinAge time.Duration
	// MailboxStaleAge is MAILBOX_STALE_DAYS: inbox mail older than this that
	// no rule above moved goes to MailboxStaleFolder (not Archive, not
	// Deleted Items), so the inbox stops collecting what fell out of every
	// lane's window. Zero turns the sweep off. Always longer than
	// MailboxLookback, so the sweep only sees mail the daily plan no longer can.
	MailboxStaleAge time.Duration
	// MailboxStaleFolder is MAILBOX_STALE_FOLDER, the folder under GRAPH_FOLDER
	// the sweep moves into ("Unhandled"); created on the first real run.
	MailboxStaleFolder string
	// MailboxStaleMax is MAILBOX_STALE_MAX, the most messages one run sweeps,
	// so a first run against a deep inbox spreads over days.
	MailboxStaleMax int
	// MailboxDigestSenders is MAILBOX_DIGEST_SENDERS: the exact addresses the
	// quarantine digest ("End User Digest") comes from, comma-separated.
	// Empty turns the quarantine-digest cleanup rule off (mailbox.QuarantineDigest).
	// Kept as written - Config is compared with == in tests, so no slices.
	MailboxDigestSenders string
	// MailboxFeedSenders is MAILBOX_FEED_SENDERS: the senders the fleet reads
	// besides Qualys (built in) - "name@example.com" exactly, or "@example.com"
	// for a domain. A quarantine digest holding mail from one is kept and the
	// operator told (mailbox.HeldForFleet).
	MailboxFeedSenders string
	// MailboxTeamSenders is MAILBOX_TEAM_SENDERS: the people who may mail a
	// CVE in to be checked - "name@example.com" or "@example.com", like the
	// feed senders. Unset means the mailbox's own domain; "none" turns it
	// off. See TeamSenders.
	MailboxTeamSenders string

	JiraBaseURL string
	// JiraCloudID, when set, sends API calls through the Atlassian gateway
	// (required by a scoped API token); JiraBaseURL still makes the links.
	JiraCloudID    string
	JiraEmail      string
	JiraAPIToken   string
	JiraProjectKey string
	JiraIssueType  string
	// JiraDomainsProject and JiraDomainsIssueType send the domains lane's
	// weekly lock-down ticket somewhere other than JiraProjectKey: IT tracks
	// that work in the INF project, while CVE and AppSec tickets stay where
	// they are. Empty means "same as JIRA_PROJECT_KEY / JIRA_ISSUE_TYPE", so an
	// install that never sets them behaves exactly as before. Read them through
	// DomainsProject and DomainsIssueType.
	JiraDomainsProject   string
	JiraDomainsIssueType string
	// JiraVMScanProject and JiraVMScanIssueType send the VM scan lane's
	// spreadsheet-fixes ticket elsewhere; unset, it goes where JiraProjectKey
	// puts tickets (the help desk), unassigned, for the help desk to assign.
	JiraVMScanProject   string
	JiraVMScanIssueType string
	// JiraDefenderProject and JiraDefenderIssueType send the Defender lane's
	// attack-path tickets elsewhere; unset, they go where JiraProjectKey puts
	// tickets.
	JiraDefenderProject   string
	JiraDefenderIssueType string
	// JiraSupplierProject is where the supplier lane files its Kanban items
	// (SUPPLIER_JIRA_PROJECT), so the daily follow-up can list them too.
	JiraSupplierProject string
	// JiraAllowCreate is the project-key allowlist, and it is deliberately the
	// same shape as VM_ALLOW_TO: a comma-separated list the fleet may write
	// to, with no default. A ticket filed into the wrong project is the same
	// class of mistake as mail sent to the wrong distribution list, and both
	// are mistakes you cannot take back - a Jira issue, once created, has been
	// seen by whatever automation watches that project.
	JiraAllowCreate string
	// JiraAllowClose is a second, separate allowlist for the one thing that
	// changes a ticket's status: closing the AppSec ticket of an application
	// that is no longer defined in the scanner. Same shape and same default
	// as JiraAllowCreate (empty: never). JiraCloseTransition optionally names
	// the workflow transition to use when a project has more than one that
	// ends in a done status, and JiraCloseResolution the resolution to set
	// when its screen asks for one (empty: Jira's stock "Done").
	// JiraTrustedReporters are Jira account ids (comma-separated) whose
	// tickets the fleet adopts besides the ones its own account filed
	// (JIRA_TRUSTED_REPORTERS). Empty: only its own.
	JiraTrustedReporters string
	// JiraPriority* name the priority each fleet tier gets
	// (JIRA_PRIORITY_CRITICAL, _HIGH, _MEDIUM, _LOW): names from the
	// project's priority scheme, which differ by scheme ("Normal (Low)" in
	// CR). Empty: that tier is filed without a priority, the project
	// default. JiraPriorityRaise (JIRA_PRIORITY_RAISE, 1 unless set to 0)
	// lets the fleet raise a priority it set when the finding gets worse.
	JiraPriorityCritical string
	JiraPriorityHigh     string
	JiraPriorityMedium   string
	JiraPriorityLow      string
	JiraPriorityRaise    bool
	JiraAllowClose       string
	JiraCloseTransition  string
	JiraCloseResolution  string
	// JiraDefenderDismissTransition and JiraDefenderDismissResolution close
	// the ticket of Defender alerts that were all Dismissed (a false
	// positive or accepted risk), when the project has a separate way to say
	// so ("Won't Do"). Both empty: the same close as a resolved alert.
	JiraDefenderDismissTransition string
	JiraDefenderDismissResolution string
}

// DefaultDigestSkipSubjects is what the digest ignores when
// DIGEST_SKIP_SUBJECTS is unset: Qualys's weekly "Latest Vulnerabilities Added
// to the Knowledge Base". That email lists everything Qualys can newly detect -
// 5,292 CVEs on 2026-11-02 - which is a catalogue, not news about our estate,
// and each CVE costs a live scanner lookup (about 3.5 s), so the daily ran out
// of its hour and sent nothing.
var DefaultDigestSkipSubjects = []string{
	"latest vulnerabilities added",
	"added to the knowledge base",
}

// skipSubjects reads DIGEST_SKIP_SUBJECTS: comma-separated substrings. Unset
// means the default; set but empty means skip nothing.
func skipSubjects() []string {
	raw, ok := os.LookupEnv("DIGEST_SKIP_SUBJECTS")
	if !ok {
		return append([]string(nil), DefaultDigestSkipSubjects...)
	}
	var out []string
	for _, p := range strings.Split(raw, ",") {
		if p = strings.ToLower(strings.TrimSpace(p)); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// SkipsSubject reports whether the digest should read no CVEs from a message
// with this subject, and which pattern matched.
func (c Config) SkipsSubject(subject string) (string, bool) {
	s := strings.ToLower(subject)
	for _, p := range strings.Split(c.DigestSkipSubjects, ",") {
		if p != "" && strings.Contains(s, strings.ToLower(p)) {
			return p, true
		}
	}
	return "", false
}

// DomainsProject is where the domains lane files its lock-down ticket.
func (c Config) DomainsProject() string {
	if k := strings.TrimSpace(c.JiraDomainsProject); k != "" {
		return k
	}
	return c.JiraProjectKey
}

// DomainsIssueType is the issue type for that ticket. It follows the project:
// a separate project has its own issue types, so the main JIRA_ISSUE_TYPE is
// not assumed to exist there.
func (c Config) DomainsIssueType() string {
	if t := strings.TrimSpace(c.JiraDomainsIssueType); t != "" {
		return t
	}
	return c.JiraIssueType
}

// VMScanProject is where the VM scan lane files its spreadsheet-fixes ticket.
func (c Config) VMScanProject() string {
	if k := strings.TrimSpace(c.JiraVMScanProject); k != "" {
		return k
	}
	return c.JiraProjectKey
}

// VMScanIssueType is that ticket's issue type; like DomainsIssueType, it
// follows its project.
func (c Config) VMScanIssueType() string {
	if t := strings.TrimSpace(c.JiraVMScanIssueType); t != "" {
		return t
	}
	return c.JiraIssueType
}

// DefenderProject is where the Defender lane files its attack-path tickets.
func (c Config) DefenderProject() string {
	if k := strings.TrimSpace(c.JiraDefenderProject); k != "" {
		return k
	}
	return c.JiraProjectKey
}

// DefenderIssueType is those tickets' issue type; it follows its project.
func (c Config) DefenderIssueType() string {
	if t := strings.TrimSpace(c.JiraDefenderIssueType); t != "" {
		return t
	}
	return c.JiraIssueType
}

// Load returns the full configuration, Graph included. For commands that read
// the mailbox or send mail.
func Load() (Config, error) { return load(true, true, false) }

// LoadVulnLookup returns the configuration for a command that only queries the
// vulnerability scanner.
//
// cti-patchtuesday correlates against Host Detection but never touches a
// mailbox - cti-mailer is the single outbound channel and the runner hands this
// command's output to it. Requiring Graph credentials to do a Qualys lookup
// meant a replay on a workstation failed with
//
//	missing required environment variables: [TENANT_ID CLIENT_ID
//	CLIENT_SECRET GRAPH_MAILBOX QUALYS_USERNAME QUALYS_PASSWORD QUALYS_BASE_URL]
//
// naming four variables it had no use for, and it meant a Graph credential
// rotation would take the monthly exposure figures down with it and report
// them as "NOT MEASURED". A command should only be able to fail on the
// credentials it actually needs.
func LoadVulnLookup() (Config, error) { return load(false, true, false) }

// LoadGraphOnly returns the configuration for a command that only talks to
// the mailbox.
//
// cti-mailbox reads the inbox and moves messages. It never asks the scanner
// anything, and it failed on a box with complete settings with:
//
//	missing required environment variables: [CLIENT_ID CLIENT_SECRET
//	GRAPH_MAILBOX QUALYS_BASE_URL QUALYS_PASSWORD QUALYS_USERNAME TENANT_ID]
//
// Three of those seven it has no use for. This is the same mistake as
// cti-patchtuesday demanding Graph credentials to do a Qualys lookup, in the
// opposite direction: a command should be able to fail on the credentials it
// needs and no others, because a list that includes irrelevant names sends
// the reader looking in the wrong file.
func LoadGraphOnly() (Config, error) { return load(true, false, false) }

// MaxLookback is the largest window a catch-up run may ask for.
//
// Ninety days. Not a performance limit - a typo limit. The failure this
// guards against is `--lookback 168000h` meaning "168000 hours" when the
// operator meant 168: nineteen years of mailbox, one Graph page at a time,
// and an enrich pass against NVD for every CVE in it. A window nobody
// intended is indistinguishable from a hung lane while it runs.
const MaxLookback = 90 * 24 * time.Hour

// ValidateLookback checks an operator-supplied catch-up window.
//
// Separate from the flag parsing so it can be tested without a process. Zero
// is rejected rather than treated as "use the default": a flag that was
// passed and then ignored is the kind of silence this codebase keeps finding,
// and `--lookback 0` almost certainly means the value came from an empty
// shell variable.
func ValidateLookback(d time.Duration) error {
	switch {
	case d <= 0:
		return fmt.Errorf("lookback must be positive, got %s "+
			"(an empty shell variable expands to this)", d)
	case d > MaxLookback:
		return fmt.Errorf("lookback %s is longer than the %s maximum; "+
			"if that was deliberate, raise config.MaxLookback deliberately too",
			d, MaxLookback)
	}
	return nil
}

// LoadJira returns the configuration for the ticketing lane: Jira plus the
// scanner it reads host counts from, and no Graph.
//
// Split for the same reason LoadVulnLookup is: cti-jira does not send mail -
// the digest runner does that - so demanding TENANT_ID to file a ticket would
// make a replay on a workstation fail on credentials it never uses.
func LoadJira() (Config, error) { return load(false, true, true) }

// LoadJiraOnly returns the configuration for ticketing that never asks the
// scanner anything: the Defender and assessment tickets, whose facts come in
// the file they are filed from. Their units read text an outsider can write
// and are not given the scanner's login, so it must not be demanded here.
func LoadJiraOnly() (Config, error) { return load(false, false, true) }

func load(needGraph, needQualys, needJira bool) (Config, error) {
	lookbackHours, err := strconv.Atoi(getenvDefault("GRAPH_LOOKBACK_HOURS", "24"))
	if err != nil || lookbackHours <= 0 {
		return Config{}, fmt.Errorf("GRAPH_LOOKBACK_HOURS must be a positive integer")
	}

	// How long a CVE->QID cache stays trustworthy. Past this the agent
	// refreshes it, because an expired mapping silently turns every newer CVE
	// into UNKNOWN, which reads like "not affected".
	kbMaxAgeHours, err := strconv.Atoi(getenvDefault("QUALYS_KB_MAX_AGE_HOURS", "168"))
	if err != nil || kbMaxAgeHours <= 0 {
		return Config{}, fmt.Errorf("QUALYS_KB_MAX_AGE_HOURS must be a positive integer")
	}

	tagIDs, err := ParseTagIDs(os.Getenv("QUALYS_TAG_IDS"))
	if err != nil {
		return Config{}, err
	}

	mailboxLookbackHours, err := strconv.Atoi(getenvDefault("MAILBOX_LOOKBACK_HOURS", "336"))
	if err != nil || mailboxLookbackHours <= 0 {
		return Config{}, fmt.Errorf("MAILBOX_LOOKBACK_HOURS must be a positive integer")
	}
	mailboxMinAgeHours, err := strconv.Atoi(getenvDefault("MAILBOX_MIN_AGE_HOURS", "48"))
	if err != nil || mailboxMinAgeHours < 0 {
		return Config{}, fmt.Errorf("MAILBOX_MIN_AGE_HOURS must be zero or a positive integer")
	}
	// Left unset, the week is capped to fit inside the window, so an install
	// that already runs a short MAILBOX_LOOKBACK_HOURS keeps starting. Set
	// explicitly, a value that cannot fit is refused: at or past the window a
	// report is never both old enough and still visible, so none is archived.
	selfDefault := 168
	if selfDefault >= mailboxLookbackHours {
		selfDefault = mailboxLookbackHours - 1
	}
	mailboxSelfMinAgeHours, err := strconv.Atoi(getenvDefault("MAILBOX_SELF_MIN_AGE_HOURS", strconv.Itoa(selfDefault)))
	if err != nil || mailboxSelfMinAgeHours < 0 {
		return Config{}, fmt.Errorf("MAILBOX_SELF_MIN_AGE_HOURS must be zero or a positive integer")
	}
	if mailboxSelfMinAgeHours >= mailboxLookbackHours {
		return Config{}, fmt.Errorf(
			"MAILBOX_SELF_MIN_AGE_HOURS (%d) must be less than MAILBOX_LOOKBACK_HOURS (%d); "+
				"otherwise our own reports are never both old enough to archive and "+
				"still inside the window",
			mailboxSelfMinAgeHours, mailboxLookbackHours)
	}
	// The stale sweep. Its cutoff has to sit past the daily plan's window:
	// inside it, one message could be both "left for a person" by the plan
	// and swept by age in the same run.
	staleDays, err := strconv.Atoi(getenvDefault("MAILBOX_STALE_DAYS", "30"))
	if err != nil || staleDays < 0 {
		return Config{}, fmt.Errorf("MAILBOX_STALE_DAYS must be zero (off) or a positive number of days")
	}
	if staleDays > 0 && staleDays*24 <= mailboxLookbackHours {
		return Config{}, fmt.Errorf(
			"MAILBOX_STALE_DAYS (%d) must be longer than MAILBOX_LOOKBACK_HOURS (%d hours); "+
				"otherwise the sweep would move mail the daily cleanup is still deciding about",
			staleDays, mailboxLookbackHours)
	}
	staleMax, err := strconv.Atoi(getenvDefault("MAILBOX_STALE_MAX", "200"))
	if err != nil || staleMax <= 0 || staleMax > 5000 {
		return Config{}, fmt.Errorf("MAILBOX_STALE_MAX must be between 1 and 5000")
	}
	staleFolder := getenvDefault("MAILBOX_STALE_FOLDER", "Unhandled")
	if err := validStaleFolder(staleFolder); err != nil {
		return Config{}, fmt.Errorf("MAILBOX_STALE_FOLDER: %w", err)
	}

	// THE CLEANUP MUST NOT ARCHIVE MAIL THE DIGEST STILL NEEDS.
	//
	// cti-agent ingests from the INBOX over GRAPH_LOOKBACK_HOURS and rebuilds
	// its report from scratch every run. Archiving a message that is still
	// inside that window removes it from the next ingest, so any CVE reported
	// only by that message vanishes from tomorrow's digest - not because the
	// exposure changed, but because the mail was filed. The digest becomes a
	// function of mailbox tidiness rather than of the estate.
	//
	// This is not hypothetical. On 1 October a manual --for-real cleanup
	// archived three advisories hours after they arrived, and the next
	// morning's digest was missing what only they had reported.
	//
	// So the grace must be at least as long as the ingest window, with margin
	// - the two lanes run on independent timers and nothing synchronises them.
	if mailboxMinAgeHours > 0 && time.Duration(mailboxMinAgeHours)*time.Hour < cfg0GraphLookback(lookbackHours) {
		return Config{}, fmt.Errorf(
			"MAILBOX_MIN_AGE_HOURS (%d) must be at least GRAPH_LOOKBACK_HOURS (%d); "+
				"otherwise the cleanup lane archives advisories the digest has not "+
				"finished reading, and CVEs reported only by those messages drop out "+
				"of the next digest",
			mailboxMinAgeHours, lookbackHours)
	}
	// The trap this guards: a grace period at least as long as the window
	// means nothing is ever old enough AND still visible, so the lane
	// silently archives nothing and reports a clean run forever.
	if mailboxMinAgeHours >= mailboxLookbackHours {
		return Config{}, fmt.Errorf(
			"MAILBOX_MIN_AGE_HOURS (%d) must be less than MAILBOX_LOOKBACK_HOURS (%d); "+
				"otherwise a message is never both old enough to archive and still "+
				"inside the window, and the cleanup lane does nothing at all",
			mailboxMinAgeHours, mailboxLookbackHours)
	}

	cfg := Config{
		TenantID:     fleetenv.Secret("TENANT_ID"),
		ClientID:     fleetenv.Secret("CLIENT_ID"),
		ClientSecret: fleetenv.Secret("CLIENT_SECRET"),
		// No default. A hardcoded address here shipped one organisation's
		// internal distribution list as the fallback for everyone else's
		// deployment, and an unconfigured install read that mailbox instead
		// of refusing to start. Same rule as the mailer: never guess an
		// address, fail and say which variable is missing.
		GraphMailbox:         os.Getenv("GRAPH_MAILBOX"),
		GraphFolder:          getenvDefault("GRAPH_FOLDER", "inbox"),
		DigestSkipSubjects:   strings.Join(skipSubjects(), ","),
		GraphLookback:        time.Duration(lookbackHours) * time.Hour,
		LookupProvider:       getenvDefault("LOOKUP_PROVIDER", "qualys"),
		QualysBaseURL:        fleetenv.Secret("QUALYS_BASE_URL"),
		QualysUsername:       fleetenv.Secret("QUALYS_USERNAME"),
		QualysPassword:       fleetenv.Secret("QUALYS_PASSWORD"),
		QualysKBCachePath:    getenvDefault("QUALYS_KB_CACHE", defaultKBCache()),
		QualysKBMaxAge:       time.Duration(kbMaxAgeHours) * time.Hour,
		QualysTagIDs:         tagIDs,
		QualysTagLabel:       strings.TrimSpace(os.Getenv("QUALYS_TAG_LABEL")),
		ReportPath:           getenvDefault("REPORT_PATH", "./cti-agent-report.md"),
		MailboxLookback:      time.Duration(mailboxLookbackHours) * time.Hour,
		MailboxMinAge:        time.Duration(mailboxMinAgeHours) * time.Hour,
		MailboxSelfMinAge:    time.Duration(mailboxSelfMinAgeHours) * time.Hour,
		MailboxStaleAge:      time.Duration(staleDays) * 24 * time.Hour,
		MailboxStaleFolder:   staleFolder,
		MailboxStaleMax:      staleMax,
		MailboxDigestSenders: os.Getenv("MAILBOX_DIGEST_SENDERS"),
		MailboxFeedSenders:   os.Getenv("MAILBOX_FEED_SENDERS"),
		MailboxTeamSenders:   os.Getenv("MAILBOX_TEAM_SENDERS"),

		JiraBaseURL:  fleetenv.Secret("JIRA_BASE_URL"),
		JiraCloudID:  fleetenv.Secret("JIRA_CLOUD_ID"),
		JiraEmail:    fleetenv.Secret("JIRA_EMAIL"),
		JiraAPIToken: fleetenv.Secret("JIRA_API_TOKEN"),
		// No defaults, on purpose. "Task" would have been the obvious one and
		// it is WRONG here: the CR project is a Service Management desk whose
		// issue types are IT Support, Off-Boarding, New-Hire IT Request and so
		// on - there is no Task at all, so a default would have failed at the
		// first create with a field error instead of at startup with a clear
		// one. Destinations get named explicitly in this codebase.
		JiraProjectKey:  os.Getenv("JIRA_PROJECT_KEY"),
		JiraIssueType:   os.Getenv("JIRA_ISSUE_TYPE"),
		JiraAllowCreate: os.Getenv("JIRA_ALLOW_CREATE"),

		JiraDomainsProject:    os.Getenv("JIRA_DOMAINS_PROJECT_KEY"),
		JiraDomainsIssueType:  os.Getenv("JIRA_DOMAINS_ISSUE_TYPE"),
		JiraVMScanProject:     os.Getenv("JIRA_VMSCAN_PROJECT_KEY"),
		JiraDefenderProject:   os.Getenv("JIRA_DEFENDER_PROJECT_KEY"),
		JiraDefenderIssueType: os.Getenv("JIRA_DEFENDER_ISSUE_TYPE"),
		JiraVMScanIssueType:   os.Getenv("JIRA_VMSCAN_ISSUE_TYPE"),
		JiraSupplierProject:   os.Getenv("SUPPLIER_JIRA_PROJECT"),

		JiraAllowClose:                os.Getenv("JIRA_ALLOW_CLOSE"),
		JiraTrustedReporters:          os.Getenv("JIRA_TRUSTED_REPORTERS"),
		JiraCloseTransition:           os.Getenv("JIRA_CLOSE_TRANSITION"),
		JiraCloseResolution:           os.Getenv("JIRA_CLOSE_RESOLUTION"),
		JiraDefenderDismissTransition: os.Getenv("JIRA_DEFENDER_DISMISS_TRANSITION"),
		JiraDefenderDismissResolution: os.Getenv("JIRA_DEFENDER_DISMISS_RESOLUTION"),

		JiraPriorityCritical: os.Getenv("JIRA_PRIORITY_CRITICAL"),
		JiraPriorityHigh:     os.Getenv("JIRA_PRIORITY_HIGH"),
		JiraPriorityMedium:   os.Getenv("JIRA_PRIORITY_MEDIUM"),
		JiraPriorityLow:      os.Getenv("JIRA_PRIORITY_LOW"),
	}
	switch strings.TrimSpace(os.Getenv("JIRA_PRIORITY_RAISE")) {
	case "", "1":
		cfg.JiraPriorityRaise = true
	case "0":
	default:
		return Config{}, fmt.Errorf("JIRA_PRIORITY_RAISE must be 0 or 1")
	}

	missing := []string{}
	if needGraph {
		for name, value := range map[string]string{
			"TENANT_ID":     cfg.TenantID,
			"CLIENT_ID":     cfg.ClientID,
			"CLIENT_SECRET": cfg.ClientSecret,
			"GRAPH_MAILBOX": cfg.GraphMailbox,
		} {
			if value == "" {
				missing = append(missing, name)
			}
		}
	}

	if needQualys && cfg.LookupProvider == "qualys" {
		for name, value := range map[string]string{
			"QUALYS_BASE_URL": cfg.QualysBaseURL,
			"QUALYS_USERNAME": cfg.QualysUsername,
			"QUALYS_PASSWORD": cfg.QualysPassword,
		} {
			if value == "" {
				missing = append(missing, name)
			}
		}
	}
	if needJira {
		for name, value := range map[string]string{
			"JIRA_BASE_URL":    cfg.JiraBaseURL,
			"JIRA_EMAIL":       cfg.JiraEmail,
			"JIRA_API_TOKEN":   cfg.JiraAPIToken,
			"JIRA_PROJECT_KEY": cfg.JiraProjectKey,
			"JIRA_ISSUE_TYPE":  cfg.JiraIssueType,
		} {
			if value == "" {
				missing = append(missing, name)
			}
		}
		// JIRA_ALLOW_CREATE is NOT in that list, because an empty allowlist is
		// a valid and meaningful state: it means "create nothing". Requiring
		// it here would make the error "you forgot a variable" when the honest
		// answer is "this install is configured to read Jira, not write it".
	}

	if len(missing) > 0 {
		// Sorted because the names come out of a map: the same misconfiguration
		// printed a differently-ordered list on each run, which makes two logs
		// look like two different faults.
		sort.Strings(missing)
		return Config{}, fmt.Errorf("missing required environment variables: %v", missing)
	}

	return cfg, nil
}

// cfg0GraphLookback is the ingest window as a Duration, from the already
// validated hour count. Named rather than inlined so the comparison above
// reads as the question it is asking.
func cfg0GraphLookback(hours int) time.Duration {
	return time.Duration(hours) * time.Hour
}

// defaultKBCache is where the Qualys KB cache goes when QUALYS_KB_CACHE is
// unset: the fleet's state folder, so a box that does not set it (the core
// settings file leaves it commented out unless a lane needs a different
// place) does not write the cache into whatever directory a command ran
// from. Outside a fleet (no FLEET_HOME), the working directory as before.
func defaultKBCache() string {
	if h := strings.TrimSpace(os.Getenv("FLEET_HOME")); h != "" {
		return h + "/state/qualys_kb_cache.json"
	}
	return "./qualys_kb_cache.json"
}

// ParseTagIDs reads QUALYS_TAG_IDS: Qualys asset tag IDs, comma-separated,
// returned normalised ("123,456"; "" for none).
// Each must be a positive number - the value goes into the detection query, and
// a tag NAME here would be sent as an ID and match nothing, which reads as "no
// host is affected". Refused instead, with the variable named.
func ParseTagIDs(raw string) (string, error) {
	var ids []string
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		n, err := strconv.ParseUint(part, 10, 64)
		if err != nil || n == 0 {
			return "", fmt.Errorf("QUALYS_TAG_IDS must be Qualys tag IDs (numbers), comma-separated; %q is not one", part)
		}
		ids = append(ids, strconv.FormatUint(n, 10))
	}
	return strings.Join(ids, ","), nil
}

func getenvDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// validStaleFolder is graph.ValidFolderName, repeated here because config
// does not import graph: the name becomes a folder in a shared mailbox.
func validStaleFolder(name string) error {
	n := strings.TrimSpace(name)
	switch {
	case n == "":
		return fmt.Errorf("is empty")
	case n != name:
		return fmt.Errorf("%q has leading or trailing spaces", name)
	case len(n) > 64:
		return fmt.Errorf("is longer than 64 characters")
	case strings.ContainsAny(n, "/\\"):
		return fmt.Errorf("%q has a path separator in it", name)
	}
	for _, r := range n {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("has a control character in it")
		}
	}
	return nil
}

// TeamSenders is who may mail a CVE in for the digest to check and always
// list ("Asked about"): MAILBOX_TEAM_SENDERS, or the mailbox's own domain
// when that is unset, so a colleague's mail counts with no configuration.
// "none" is nobody. A match also needs Exchange to have authenticated the
// sender - the digest checks that, not this.
func (c Config) TeamSenders() []string {
	v := strings.TrimSpace(c.MailboxTeamSenders)
	if strings.EqualFold(v, "none") {
		return nil
	}
	if v == "" {
		at := strings.LastIndex(c.GraphMailbox, "@")
		if at < 0 || at == len(c.GraphMailbox)-1 {
			return nil
		}
		return []string{"@" + strings.ToLower(strings.TrimSpace(c.GraphMailbox[at+1:]))}
	}
	var out []string
	for _, a := range strings.Split(v, ",") {
		if a = strings.TrimSpace(a); a != "" {
			out = append(out, a)
		}
	}
	return out
}
