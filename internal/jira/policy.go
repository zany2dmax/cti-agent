// Package jira files and tracks remediation tickets for confirmed exposure.
//
// This file is the policy: what a ticket says, how duplicates are recognised,
// and which project may be written to. It is pure - no network, no files, no
// environment reads - so the ticket shape and the duplicate-suppression key
// can be tested against a table rather than against example.atlassian.net.
//
// # WHY DUPLICATE SUPPRESSION IS THE HARD PART
//
// The daily digest reports the same CVE every day until it is remediated. A
// naive "file a ticket for each Sev5" therefore files the same ticket every
// morning, and ~441 hosts across three overdue KEV entries would have produced
// a dozen tickets in the first week. The operator's instruction was explicit:
//
//	We do not want to ticket storm the IT dept.
//
// So the identity of a ticket is the CVE, not the run. One ticket per CVE,
// carrying every QID and every host for that CVE, found again on later runs by
// a label rather than by remembering - see IdempotencyLabel.
package jira

import (
	"encoding/csv"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zany2dmax/cti-agent/internal/fleetenv"
)

// MaxSummary is Jira's limit on the summary field. Exceeding it is a 400 on
// create, so the summary is truncated rather than the ticket lost.
const MaxSummary = 255

// Finding is everything needed to file and describe one ticket.
//
// Deliberately not the digest's own row type: this package must not acquire a
// dependency on the report format, or changing a column in the email becomes a
// change to the ticketing contract.
type Finding struct {
	CVE string
	// QIDs are the scanner's detection IDs for the CVE. When QIDsDetected is
	// set they are only the ones found on at least one host; otherwise every
	// QID the KnowledgeBase maps to the CVE (an older lookup, or a provider
	// that cannot say which are on hosts).
	QIDs []string
	// QIDsDetected says QIDs holds only detected QIDs. Kept in the ticket's
	// stored state too, so a list of every mapped QID is never diffed against
	// a list of detected ones and reported as QIDs "no longer detected".
	QIDsDetected bool
	Hosts        []string
	// HostQIDs maps each name in Hosts to the QIDs detected on it. Nil when
	// the scanner could not say; the CSV then lists every QID on every row.
	HostQIDs map[string][]string
	// Evidence maps a name in Hosts, then a QID, to what the scanner saw on
	// that host: the missing KB with installed and required versions, or a
	// path and version. Nil when the scanner was not asked.
	Evidence map[string]map[string]string
	// Fixes is the KnowledgeBase fix record of each detected QID, keyed by
	// QID. Nil when it could not be read; the ticket then says so.
	Fixes map[string]Fix
	// KEVAction is CISA's required action for a KEV entry, word for word.
	KEVAction string
	KEV       bool
	KEVDueOn  time.Time // zero when not a KEV entry
	Severity  int       // 5..1, 5 highest
	CVSS      string
	Title     string
	// Product is what the CVE is about - "Google Chrome", "PHP" - from the
	// CISA KEV catalog, NVD's CPE data, or failing both the scanner's titles
	// for the QIDs on our hosts, named by cti-enrich. Empty when none had one.
	Product string
	// ProductSource is where Product came from: "CISA KEV", "NVD", or the
	// scanner ("Qualys"). A retitle never swaps a name for one from a weaker
	// source.
	ProductSource string
	// QDS is the highest Qualys Detection Score among the CVE's detections,
	// 0 when unknown. Above HighQDS it earns a ticket on its own.
	QDS int
	QQL string // the Qualys query that reproduces the host list
	// Scope says which hosts the count covers ("hosts tagged Cloud Agent in
	// Qualys"); empty is every host the scanner reports.
	Scope     string
	FirstSeen time.Time

	// HostCount is the authoritative number of affected machines, which is
	// NOT always len(Hosts). When the scanner truncates its per-QID host
	// lists the union is short, and deriving the count from the names it
	// managed to return understates the estate. Zero means "use len(Hosts)",
	// which keeps callers that only have a list working.
	HostCount int
	// CountIsFloor means the scanner truncated, so HostCount is a lower
	// bound and the names in Hosts are incomplete.
	CountIsFloor bool

	// UnverifiedSource means no trusted sender mentioned the CVE in the mail
	// that put it in the digest. "Trusted" is a sender the fleet reads (Qualys,
	// or MAILBOX_FEED_SENDERS) whom the receiving server authenticated. Anyone
	// can mail the mailbox a real CVE, so a ticket whose only source was such
	// a message is still filed, since the scanner confirmed the exposure, but
	// it is labelled and says so (PrimeSec attack vector 10786589).
	UnverifiedSource bool
}

// UnverifiedSourceLabel marks a ticket whose CVE no trusted sender mentioned.
const UnverifiedSourceLabel = "cti-unverified-source"

// RemediationLabel puts a ticket in the help desk's security remediation
// queue, past their triage. IT chose the name and their queue filters on it,
// so the case matters. It goes on every ticket that asks someone to fix a
// security weakness: CVE, AppSec, Defender, compromise assessment and domains
// lock-down. It does not go on supplier reviews, the network spreadsheet corrections or test tickets.
const RemediationLabel = "Security-Remediation"

// Count is the number to print. Always this, never len(f.Hosts).
func (f Finding) Count() int {
	if f.HostCount > 0 {
		return f.HostCount
	}
	return len(f.Hosts)
}

// HostFloor reports whether the count is a lower bound rather than a
// measurement - either because the provider said so, or because it returned
// fewer names than it counted.
//
// This used to guess from a magic 1000. The provider knows, so ask it: saying
// "441 hosts" when the truth is "at least 441" is the kind of false precision
// this codebase has been burned by before.
func (f Finding) HostFloor() bool {
	return f.CountIsFloor || (f.HostCount > 0 && len(f.Hosts) < f.HostCount)
}

// IdempotencyLabel is how a ticket is recognised on a later run.
//
// A LABEL, not a local database. A ledger on the Fedora box would be the
// obvious choice and it is the wrong one: it goes stale the moment anybody
// closes, moves, clones or bulk-edits a ticket in the Jira UI, and then the
// fleet files a second ticket for a CVE that already has one. The label lives
// on the ticket itself, so Jira is the single source of truth about what Jira
// contains.
//
// Lowercased because Jira labels are case-sensitive and CVE ids are not
// consistently cased in the wild: CVE-2026-85880 and cve-2026-85880 must not
// become two tickets.
func IdempotencyLabel(cve string) string {
	return "cti-" + strings.ToLower(strings.TrimSpace(cve))
}

// Labels are what goes on a new ticket. The idempotency label first, then
// markers a human can filter on.
func Labels(f Finding) []string {
	out := []string{IdempotencyLabel(f.CVE), "cti-agent"}
	if f.KEV {
		out = append(out, "cisa-kev")
	}
	if IsCriticalCVSS(f) {
		out = append(out, "cvss-critical")
	}
	if IsHighQDS(f) {
		out = append(out, "qds-high")
	}
	out = append(out, fmt.Sprintf("sev%d", f.Severity))
	if f.UnverifiedSource {
		out = append(out, UnverifiedSourceLabel)
	}
	return append(out, RemediationLabel)
}

// WHICH TICKETS ARE THE FLEET'S
//
// The fleet finds its own tickets by label, and a label is text anyone who can
// create or edit an issue in the project can write. Adopting a ticket on its
// label alone let a project member plant a decoy that the fleet then updated
// (diverting its updates and host lists), or relabel a real one so the bot
// posted a false all-clear on it. So every lookup also requires that the BOT
// filed the ticket: reporter = currentUser(), the account the fleet signs in
// as. A person who legitimately files one by hand (the lock-down ticket, say)
// is trusted by listing their Jira account id in JIRA_TRUSTED_REPORTERS.

var (
	trustedMu        sync.RWMutex
	trustedReporters []string
	accountIDRE      = regexp.MustCompile(`^[A-Za-z0-9:_-]{1,128}$`)
)

// SetTrustedReporters sets the extra Jira account ids whose tickets the fleet
// adopts besides its own (JIRA_TRUSTED_REPORTERS, comma-separated). Entries
// that are not account ids are dropped and returned.
func SetTrustedReporters(list string) (bad []string) {
	var ok []string
	for _, e := range strings.Split(list, ",") {
		e = strings.TrimSpace(e)
		switch {
		case e == "":
		case accountIDRE.MatchString(e):
			ok = append(ok, e)
		default:
			bad = append(bad, e)
		}
	}
	trustedMu.Lock()
	trustedReporters = ok
	trustedMu.Unlock()
	return bad
}

// ReporterClause is the JQL condition that limits a search to tickets the
// fleet filed (or a trusted reporter did). It is part of every lookup that
// decides "this ticket is ours".
func ReporterClause() string {
	trustedMu.RLock()
	defer trustedMu.RUnlock()
	if len(trustedReporters) == 0 {
		return "reporter = currentUser()"
	}
	q := make([]string, len(trustedReporters))
	for i, id := range trustedReporters {
		q[i] = fmt.Sprintf("%q", id)
	}
	return "reporter in (currentUser(), " + strings.Join(q, ", ") + ")"
}

// FindJQL is the query that finds an existing ticket for this CVE.
//
// Scoped to the project and NOT scoped by status: a resolved ticket still
// counts as "already filed". Re-opening a closed ticket, or filing a fresh one
// when the vulnerability genuinely came back, is a judgement for a person -
// the fleet's job is to avoid filing a second ticket for the same thing while
// the first is still the right place to talk about it.
func FindJQL(projectKey, cve string) string {
	return fmt.Sprintf("project = %q AND labels = %q AND %s ORDER BY created ASC",
		projectKey, IdempotencyLabel(cve), ReporterClause())
}

// Summary is the ticket title.
//
// Leads with the CVE because that is what somebody searches for, then the host
// count because that is what decides priority, and says OVERDUE outright when
// a KEV deadline has passed. A title that reads well but hides the deadline
// makes the deadline somebody else's job to notice.
func Summary(f Finding, now time.Time) string {
	var b strings.Builder
	if f.KEV && !f.KEVDueOn.IsZero() && now.After(f.KEVDueOn) {
		b.WriteString("[OVERDUE] ")
	}
	b.WriteString(f.CVE)
	b.WriteString(" - ")
	// Right after the CVE: "which product?" is the first thing a person
	// scanning the queue needs, and a long title must not truncate it away.
	if p := strings.TrimSpace(f.Product); p != "" {
		b.WriteString(p)
		b.WriteString(" - ")
	}

	b.WriteString(hostPhrase(f))

	if f.KEV {
		b.WriteString(", CISA KEV")
	}
	if v, ok := CVSSScore(f); ok && v >= CriticalCVSS {
		// The reason it was filed, when KEV is not: a queue reader should not
		// have to open it to see why a "Sev4" is a ticket.
		b.WriteString(", CVSS " + strconv.FormatFloat(v, 'f', -1, 64))
	}
	if IsHighQDS(f) {
		b.WriteString(", QDS " + strconv.Itoa(f.QDS))
	}
	if t := strings.TrimSpace(f.Title); t != "" {
		b.WriteString(" - " + t)
	}

	// Collapse whitespace before truncating: a newline in a summary is both a
	// rendering bug and, in a field that ends up in email notifications, a
	// header-injection primitive.
	s := strings.Join(strings.Fields(b.String()), " ")
	return truncate(s, MaxSummary)
}

// truncate cuts to n BYTES while never splitting a rune, and marks that it
// cut. Jira counts the limit in characters, so this is conservative - which is
// the correct direction for a field that 400s when exceeded.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	const mark = "..."
	cut := n - len(mark)
	for cut > 0 && !isRuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + mark
}

func isRuneStart(b byte) bool { return b&0xC0 != 0x80 }

// Description is the ticket body, in Jira wiki markup.
//
// Wiki markup, not Atlassian Document Format, because this client talks to
// REST API v2. v3 requires description as an ADF document tree, which means
// hand-assembling nested JSON for every paragraph and table - more code, more
// to get wrong, and no benefit for a ticket that is mostly a table and a list.
//
// The host list is NOT here. It goes in the CSV attachment, because 441
// hostnames inline is a description nobody reads and a page nobody can scroll,
// and because whoever does the patching wants a file they can sort and filter.
func Description(f Finding, now time.Time, csvName string) string {
	var b strings.Builder

	b.WriteString("Filed automatically by the CTI agent from confirmed scanner detections. ")
	b.WriteString("Host counts are from Qualys Host Detection, not inferred from a CVE mapping.\n\n")
	if f.UnverifiedSource {
		b.WriteString("*Unverified source:* no sender the fleet trusts mentioned this CVE; " +
			"only mail from other senders did. The scanner's detections above are " +
			"real, but check why the CVE was raised before treating it as advised.\n\n")
	}

	b.WriteString("||Field||Value||\n")
	b.WriteString(row("CVE", f.CVE))
	if p := strings.TrimSpace(f.Product); p != "" {
		b.WriteString(row("Product", p))
	}
	if t := strings.TrimSpace(f.Title); t != "" {
		b.WriteString(row("Title", t))
	}
	b.WriteString(row("Severity", fmt.Sprintf("Sev%d", f.Severity)))
	if f.CVSS != "" {
		b.WriteString(row("CVSS", f.CVSS))
	}
	if f.QDS > 0 {
		b.WriteString(row("QDS", strconv.Itoa(f.QDS)))
	}

	hostCount := fmt.Sprintf("%d", f.Count())
	if f.HostFloor() {
		// No newline: this lands inside a |table cell| in Jira wiki markup,
		// and a line break there ends the row early.
		hostCount = "at least " + hostCount +
			" (the scanner truncated its host lists, so this is a floor; " +
			"the attached CSV names the ones it did return)"
	}
	b.WriteString(row("Affected hosts", hostCount))
	if s := strings.TrimSpace(f.Scope); s != "" {
		// The console query below is not limited the same way, so it can
		// show more hosts than this ticket counts. Say which ones count.
		b.WriteString(row("Hosts counted", "only "+s))
	}

	if len(f.QIDs) > 0 {
		label := "Qualys QIDs"
		if f.QIDsDetected {
			// Only the QIDs on our hosts. The full CVE-to-QID mapping ran to
			// 250 QIDs for one host's kernel bug, most of them for systems
			// we do not run.
			label = "Detected QIDs"
		}
		b.WriteString(row(label, strings.Join(sortedCopy(f.QIDs), ", ")))
	}

	if f.KEV {
		b.WriteString(row("CISA KEV", "yes"))
		if !f.KEVDueOn.IsZero() {
			due := f.KEVDueOn.Format("2006-01-02")
			if now.After(f.KEVDueOn) {
				days := int(now.Sub(f.KEVDueOn).Hours() / 24)
				due = fmt.Sprintf("%s - *OVERDUE by %d days*", due, days)
			}
			b.WriteString(row("KEV remediation due", due))
		}
	}
	if !f.FirstSeen.IsZero() {
		b.WriteString(row("First reported by CTI", f.FirstSeen.Format("2006-01-02")))
	}
	b.WriteString("\n")

	if csvName != "" {
		// _, _ = because a strings.Builder write cannot fail - Builder.Write
		// is documented to always return a nil error. Explicit at the call
		// site rather than hidden in an errcheck exclusion, which is this
		// repo's rule: the reader can see the decision was made.
		_, _ = fmt.Fprintf(&b, "The full host list is attached as [^%s].\n\n", csvName)
	}

	// After the facts and before the console query: what IT came to the
	// ticket for. See remediation.go.
	b.WriteString(FixSection(f, csvName))

	if q := strings.TrimSpace(f.QQL); q != "" {
		b.WriteString("h3. Reproduce in the Qualys console\n")
		b.WriteString("{code}\n" + q + "\n{code}\n\n")
	}

	b.WriteString("h3. Closing this ticket\n")
	b.WriteString("Close it when the QIDs above no longer report detections. ")
	b.WriteString("The CTI daily digest will keep listing this CVE, with this ticket's key, ")
	b.WriteString("until the scanner stops finding it - so a ticket closed while detections ")
	b.WriteString("remain will reappear in the digest rather than go quiet.\n")

	return b.String()
}

// row emits one wiki-markup table row, and sanitises the value because the
// value is not ours.
//
// Titles and descriptions come from NVD. In Jira wiki markup a "|" ENDS the
// cell and a newline ENDS the row, so a CVE description containing either -
// and plenty do - silently mangles the table in the ticket IT reads. Escaped
// rather than stripped, so the text still says what the advisory said.
func row(k, v string) string {
	return "|" + cell(k) + "|" + cell(v) + "|\n"
}

func cell(v string) string {
	v = strings.ReplaceAll(v, "\r\n", " ")
	v = strings.ReplaceAll(v, "\n", " ")
	v = strings.ReplaceAll(v, "\r", " ")
	// \| is the wiki-markup escape for a literal pipe.
	v = strings.ReplaceAll(v, "|", "\\|")
	return strings.TrimSpace(v)
}

func sortedCopy(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

// CSVName is the attachment filename. Dated, because a ticket that stays open
// across several scans accumulates attachments and "which one is current" has
// to be answerable from the filename alone.
func CSVName(cve string, now time.Time) string {
	return fmt.Sprintf("%s-hosts-%s.csv",
		strings.ToLower(strings.TrimSpace(cve)), now.Format("2006-01-02"))
}

// HostCSV renders the host list.
//
// encoding/csv rather than strings.Join, so a hostname containing a comma or a
// quote cannot shift every following column. Scanner output is not input this
// codebase controls.
func HostCSV(f Finding) ([]byte, error) {
	var b strings.Builder
	w := csv.NewWriter(&b)
	if err := w.Write([]string{"hostname", "cve", "qid", "qid_title", "missing_kb", "evidence"}); err != nil {
		return nil, fmt.Errorf("writing CSV header: %w", err)
	}
	all := strings.Join(sortedCopy(f.QIDs), " ")
	for _, h := range sortedCopy(f.Hosts) {
		key := strings.ToLower(strings.TrimSpace(h))
		own := f.HostQIDs[key]
		if len(own) == 0 {
			// The scanner could not say which QID is on which host: one row,
			// every QID.
			if err := w.Write(csvRow(h, f.CVE, all, "", "", "")); err != nil {
				return nil, fmt.Errorf("writing CSV row for %q: %w", h, err)
			}
			continue
		}
		// One row per host and QID, so whoever patches can sort and filter
		// by what each machine needs.
		for _, q := range own {
			e := f.Evidence[key][q]
			title := ""
			if fx, ok := f.Fixes[q]; ok {
				title = fx.Title
			}
			if err := w.Write(csvRow(h, f.CVE, q, title, strings.Join(MissingKBs(e), " "), e)); err != nil {
				return nil, fmt.Errorf("writing CSV row for %q: %w", h, err)
			}
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return nil, fmt.Errorf("flushing CSV: %w", err)
	}
	return []byte(b.String()), nil
}

// csvRow makes scanner text safe for a spreadsheet: one line per cell, and a
// cell that starts like a formula (= + - @) prefixed with ' so a spreadsheet
// shows it rather than running it.
func csvRow(cells ...string) []string {
	out := make([]string, len(cells))
	for i, c := range cells {
		c = strings.Join(strings.Fields(strings.ReplaceAll(c, "\n", " | ")), " ")
		if c != "" && strings.ContainsRune("=+-@", rune(c[0])) {
			c = "'" + c
		}
		out[i] = c
	}
	return out
}

// CheckAllowed is the write gate, and it is the same decision as the mailer's
// VM_ALLOW_TO: this fleet may not write to a project nobody approved.
//
// Unset means create nothing. An install that reads Jira without being able to
// file into it is a legitimate state - and far better than one that guesses a
// project and files a ticket an audit trail cannot explain.
func CheckAllowed(projectKey, allowRaw string) error {
	want := strings.ToLower(strings.TrimSpace(projectKey))
	if want == "" {
		return fmt.Errorf("no project key - set JIRA_PROJECT_KEY; " +
			"the fleet will not guess where to file security findings")
	}
	for _, p := range strings.Split(allowRaw, ",") {
		if strings.EqualFold(strings.TrimSpace(p), want) {
			return nil
		}
	}
	return fmt.Errorf("project %q is not in JIRA_ALLOW_CREATE (%q); "+
		"add it to JIRA_ALLOW_CREATE in %s to let the fleet file tickets there",
		projectKey, allowRaw, fleetenv.CoreFile())
}

// CriticalCVSS is the CVSS base score at and above which a finding earns a
// ticket whether or not it is on CISA KEV: the bottom of CVSS's own
// "Critical" band.
const CriticalCVSS = 9.0

// CVSSScore parses the finding's CVSS base score. ok is false when there is
// none or it is not a number between 0 and 10.
func CVSSScore(f Finding) (score float64, ok bool) {
	v, err := strconv.ParseFloat(strings.TrimSpace(f.CVSS), 64)
	if err != nil || math.IsNaN(v) || v < 0 || v > 10 {
		return 0, false
	}
	return v, true
}

// IsCriticalCVSS reports a CVSS base score of CriticalCVSS or more.
func IsCriticalCVSS(f Finding) bool {
	v, ok := CVSSScore(f)
	return ok && v >= CriticalCVSS
}

// HighQDS is the Qualys Detection Score above which a confirmed detection
// earns a ticket on its own, KEV or not (decided 2026-11-11). QDS is the
// scanner's own 1-100 rating of the detection on our hosts, so it weighs
// exploitation evidence and the asset, not only the CVE's base score.
const HighQDS = 90

// IsHighQDS reports a QDS above HighQDS: 91 and up.
func IsHighQDS(f Finding) bool { return f.QDS > HighQDS }

// ShouldFile decides whether a finding earns a ticket: on CISA KEV, Sev5, a
// CVSS base score of 9.0 or more, or a QDS above 90.
//
// The CVSS rule exists because KEV-or-Sev5 missed CVE-2025-27918, a CVSS 9.8
// in a remote-access tool present on three workstations, for two weeks: not
// on KEV and a low EPSS ranked it Sev4, and a Sev4 earns a digest line, not a
// ticket. "Not on KEV" means nobody has confirmed exploitation yet, not that
// it is safe to leave.
//
// Note what is NOT here: anything about how many tickets already exist, or
// how busy IT is. Volume control is IdempotencyLabel's job - one ticket per
// CVE, forever - and mixing the two would mean a genuine new finding could be
// suppressed because the week was busy.
func ShouldFile(f Finding) bool {
	return f.KEV || f.Severity >= 5 || IsCriticalCVSS(f) || IsHighQDS(f)
}

// NeedsApproval reports whether a human must confirm before this is filed.
//
// KEV entries carry an external deadline, and a CVSS 9.0+ is critical by the
// standard's own measure, so for both delay is the larger risk and they go
// automatically, unassigned for triage. So does a QDS above 90: the scanner's
// own score for the detection on our hosts, not the fleet's judgement. What is
// left - a non-KEV Sev5 below CVSS 9.0 and QDS 91, which is the fleet's own
// scoring rather than an external one - drafts and waits, which matches the
// fleet's standing rule: auto-send scheduled reports, gate everything else.
func NeedsApproval(f Finding) bool { return !f.KEV && !IsCriticalCVSS(f) && !IsHighQDS(f) }
