package appscan

import (
	"fmt"
	"html"
	neturl "net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/zany2dmax/cti-agent/internal/emailkit"
)

// Block is the rendered report in both forms the mail needs.
type Block struct {
	Subject string
	Text    string
	HTML    string
}

// maxDetail caps the per-finding lines shown under one application.
//
// The detail exists to let somebody start work without opening Qualys. Past a
// dozen lines it stops being a starting point and becomes a wall, and the
// portal is better at walls. The count always states the true total, so a cap
// never understates the problem.
const maxDetail = 12

// Render builds the weekly application-security report.
//
// # WHAT THE SECTIONS MEAN, AND WHY THEY CHANGED
//
// This report used to open with a section headed COVERAGE GAPS, into which it
// put every scan that had not authenticated. On the first real send it named
// three applications as having a coverage gap. All three are public sites with
// no login: there is no credential missing, nothing to configure, and nothing
// for the App Dev audience to do. A report whose loudest section is a standing
// complaint about applications being what they are teaches its readers to skip
// the top of the page, which is the one habit a security email cannot afford.
//
// So authentication is now TWO different things:
//
//	a LABEL   Every count says which surface it describes - authenticated or
//	          unauthenticated. That caveat is the part worth keeping: a zero
//	          from a scan that only saw the public pages means something
//	          different from a zero from a scan that logged in, and a reader
//	          cannot tell them apart from the number.
//	a FAULT   Only when a credential WAS configured and did not work. Then the
//	          scan covered less than it was set up to cover while still looking
//	          configured in Qualys, and that is a scanner problem the fleet
//	          operator owns. It is alerted, not just printed - see
//	          cmd/cti-appscan.
//
// An incomplete scan is a fault for the same reason: its counts describe a
// measurement that was never finished.
//
// Order: faults, then what is open now, then what changed. Not lifecycle
// totals - one real application here carries 270 "Urgent" on record of which
// 247 are Fixed, and leading with 270 would be a false alarm an order of
// magnitude too large.
//
// # NOTHING IS CLICKABLE
//
// Every URL renders as plain text, including the footer. These reports are
// assembled from mail that arrived at a published address, and the findings
// themselves name attacker-reachable paths on our own sites. Neither belongs
// in an anchor. The one exception is the TLS grade's link to SSL Labs's
// results page, which this lane builds from a fixed address and a host name
// it has checked (ResultsPage), never from anything a message carried.
func Render(week []ScanResult, weekEnding time.Time) Block {
	return renderReport(week, nil, nil, weekEnding, false)
}

// RenderReport is the weekly report with every application the scanner
// defines (apps), so the ones with no scan this week are listed under NOT
// SCANNED THIS WEEK. A nil apps means the list could not be read, and the
// section is left out rather than shown empty. slot is RenderWithTicketSlot's.
func RenderReport(week []ScanResult, apps []App, weekEnding time.Time, slot bool) Block {
	return renderReport(week, apps, nil, weekEnding, slot)
}

// RenderReportTLS is RenderReport with each website's SSL Labs grade: a line
// under each application, a section for the hosts no row names (live
// websites with no web app), and the count below A in the opening line. A
// nil tls is RenderReport.
func RenderReportTLS(week []ScanResult, apps []App, tls *TLSState, weekEnding time.Time, slot bool) Block {
	return renderReport(week, apps, tls, weekEnding, slot)
}

// RenderWithTicketSlot is Render plus an invisible slot for
// StampTickets: the per-application Jira tickets, filed after rendering and
// before the send.
func RenderWithTicketSlot(week []ScanResult, weekEnding time.Time) Block {
	return renderReport(week, nil, nil, weekEnding, true)
}

func renderReport(week []ScanResult, apps []App, tls *TLSState, weekEnding time.Time, slot bool) Block {
	r := &report{weekEnding: weekEnding, org: orgName(), slot: slot, tls: tls}
	if apps != nil {
		r.appsKnown, r.totalApps = true, len(apps)
		r.notScanned = NotScannedApps(apps, week)
	}
	r.scans = append([]ScanResult(nil), week...)
	sortScans(r.scans)

	// THE TWO PARTITIONS OVERLAP, ON PURPOSE.
	//
	// A scan appears in faults because something is wrong with the SCAN, and in
	// counted because it produced numbers worth printing. An authentication
	// failure is both: the credential is broken AND the application's open
	// findings are still open.
	//
	// Making these exclusive - the obvious first implementation - dropped an
	// application with 23 Urgent open out of OPEN NOW entirely the week its
	// login broke, and the severity tiles went to zero with it. A report that
	// reads "0 Urgent" because the scanner had a bad password is the exact
	// failure mode this lane exists to prevent.
	//
	// An INCOMPLETE scan is the one case with no numbers to print: its counts
	// describe a crawl that stopped partway, so it is in faults only.
	for _, s := range r.scans {
		// A scan that finished with a caveat (Service Errors Detected) is in
		// both: listed as a fault so the operator sees it, and counted, since
		// what it found is real.
		if s.Fault() || s.Caveat != "" {
			r.faults = append(r.faults, s)
		}
		switch {
		case s.NoNotification && !s.Fault():
			r.unnotified = append(r.unnotified, s)
		case s.Complete && !s.NoNotification && !s.Unreachable():
			// Unreachable is the second case with no numbers to print: the
			// scan finished, but against a host that never answered.
			r.counted = append(r.counted, s)
		}
	}
	// A slot marker inside observed data (a finding title, a URL) is not a
	// stamp site: remove every one, then turn the renderer's sentinel into
	// the single real slot.
	fix := func(s string) string {
		s = strings.ReplaceAll(s, TicketsSlot, "")
		return strings.ReplaceAll(s, ticketsSentinel, TicketsSlot)
	}
	return Block{Subject: r.subject(), Text: fix(r.text()), HTML: fix(r.html())}
}

// report is one rendering's worth of state, so the text and HTML paths read
// the same partitioned input rather than each re-deriving it.
type report struct {
	scans      []ScanResult
	faults     []ScanResult // authentication failed, or the scan did not finish
	counted    []ScanResult // ran to completion, so its numbers mean something
	unnotified []ScanResult // the scanner ran it, no email arrived: no counts at all
	weekEnding time.Time
	org        string
	slot       bool // leave a TicketsSlot for StampTickets
	// The applications the scanner defines with no scan this week. Known only
	// when the scanner's application list was read (appsKnown).
	notScanned []App
	appsKnown  bool
	totalApps  int
	// tls is the SSL Labs grades, or nil when grading is off.
	tls *TLSState
}

// tlsFor is the grade line for a URL's host, or "" (no grade on file).
func (r *report) tlsFor(rawURL string, asHTML bool) string {
	if r.tls == nil {
		return ""
	}
	h := TLSHost(rawURL)
	if h == "" {
		return ""
	}
	if asHTML {
		l, _, _ := r.tls.TLSLineHTML(h)
		return l
	}
	l, _, _ := r.tls.TLSLine(h)
	return l
}

// tlsOthers is the graded hosts that no application row in this report
// names: the live websites with no web app, and apps whose row has no URL.
func (r *report) tlsOthers() []string {
	if r.tls == nil {
		return nil
	}
	named := map[string]bool{}
	for _, s := range r.counted {
		named[TLSHost(s.AppURL)] = true
	}
	for _, s := range r.unnotified {
		named[TLSHost(s.AppURL)] = true
	}
	for _, a := range r.notScanned {
		named[TLSHost(a.URL)] = true
	}
	var out []string
	for h := range r.tls.Hosts {
		if !named[h] {
			out = append(out, h)
		}
	}
	// Below A first, then by name.
	sort.Slice(out, func(i, j int) bool {
		bi, bj := r.tls.Hosts[out[i]].BelowA(), r.tls.Hosts[out[j]].BelowA()
		if bi != bj {
			return bi
		}
		return out[i] < out[j]
	})
	return out
}

// tlsLead is the opening line's TLS sentence, or "".
func (r *report) tlsLead() string {
	if r.tls == nil {
		return ""
	}
	n := len(r.tls.BelowA())
	if n == 0 {
		return ""
	}
	return fmt.Sprintf(" %d website(s) below A on TLS.", n)
}

// notScannedWhy explains NOT SCANNED THIS WEEK, once.
const notScannedWhy = "These applications are set up in the scanner, but no scan of them ran this " +
	"week, so nothing above covers them and their owners got no report. Usually the scan " +
	"schedule is missing, switched off, or less often than weekly. The scanner is where to look."

// orgName is the banner label, shared with the daily brief's FLEET_ORG.
//
// Read here rather than passed in so the renderer keeps the two-argument
// signature the lane and its tests already use. Default matches the digest (internal/brief).
func orgName() string {
	if s := strings.TrimSpace(os.Getenv("FLEET_ORG")); s != "" {
		return s
	}
	return "Security"
}

func e(s string) string { return html.EscapeString(s) }

// ─── the one clickable thing ────────────────────────────────────────────────

// portalHosts are the hosts a PortalURL may point at, per provider.
//
// Registered by the command, not hardcoded here: this package is the
// vendor-neutral boundary and has no business knowing Qualys pod names. Nothing
// registered means nothing is clickable - a forgotten registration degrades to
// plain text, it does not drop the link and it does not open the gate.
var portalHosts = map[string]map[string]bool{}

// AllowPortalHosts permits clickable links to these hosts for one provider.
// Call it before rendering; it is not safe to call concurrently with Render.
func AllowPortalHosts(provider string, hosts ...string) {
	if portalHosts[provider] == nil {
		portalHosts[provider] = map[string]bool{}
	}
	for _, h := range hosts {
		portalHosts[provider][strings.ToLower(h)] = true
	}
}

// clickable reports whether a scan's PortalURL may become an anchor.
//
// https only, no userinfo, and an exact host match for the scan's own
// provider. A Qualys host is not a valid portal for an Invicti result.
func clickable(s ScanResult) bool {
	if s.PortalURL == "" {
		return false
	}
	u, err := neturl.Parse(s.PortalURL)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Host == "" {
		return false
	}
	return portalHosts[s.Provider][strings.ToLower(u.Hostname())]
}

// linkFor is the report link for one scan, in the form both renderings need.
//
// href is set ONLY for a PortalURL that passed clickable(). Everything else -
// the link from the notification, a portal URL that failed the check, a link
// problem - comes back as text with no href, and the HTML path prints it as
// text. A failed PortalURL is not printed at all: it fell back to the email's
// link because the check exists to keep an unexpected URL out of the mail.
func linkFor(s ScanResult) (text, href string) {
	switch {
	case clickable(s):
		return "Qualys: " + s.PortalURL, s.PortalURL
	case s.ReportURL != "":
		return "report: " + s.ReportURL, ""
	case s.LinkProblem != "":
		return "report link was not usable: " + s.LinkProblem, ""
	}
	return "", ""
}

// linkHTML renders linkFor as one small line, or nothing.
func linkHTML(s ScanResult) string {
	text, href := linkFor(s)
	switch {
	case text == "":
		return ""
	case href != "":
		return fmt.Sprintf(`<div style="font:400 11px -apple-system,Segoe UI,Arial,sans-serif;`+
			`margin-top:2px"><a href="%s" style="color:#2c5282">open in Qualys</a></div>`, e(href))
	}
	// Plain, monospace, breakable: a long unlinked URL must not widen the
	// table it sits in.
	return fmt.Sprintf(`<div style="font:400 11px/1.4 ui-monospace,SFMono-Regular,Menlo,`+
		`Consolas,monospace;color:#718096;margin-top:2px;word-break:break-all">%s</div>`, e(text))
}

// ─── content: computed once, rendered twice ─────────────────────────────────
//
// Every fact below is produced by one of these helpers and then laid out by
// both the text and the HTML path. Writing the two renderings independently is
// how a fact ends up in one and not the other.

const emptyWeek = "No completed web application scans this week. That is " +
	"either a quiet week or a scheduling problem; the scan schedule in Qualys " +
	"is the place to tell which."

// title heads the plain-text rendering.
//
// ASCII only. text() underlines it with strings.Repeat("=", len(title)), and
// len() counts bytes - an em dash is three of them, so a prettier title gives
// a crooked underline.
func (r *report) title() string {
	return r.org + " AppSec Weekly - week ending " +
		r.weekEnding.Format("2 January 2006")
}

// faultCounts splits the faults by kind.
//
// One helper, because the subject line and the lead sentence must agree. They
// were two independent loops over the same slice, which is how a subject ends
// up saying something the body contradicts. A scan that is both incomplete and
// unauthenticated counts as failed: that is the more specific fact.
func (r *report) faultCounts() (failed, incomplete, unreachable int) {
	for _, s := range r.faults {
		// The same order faultLine uses, so a scan is counted under the
		// heading it is listed under.
		switch {
		case s.Complete && s.Unreachable():
			unreachable++
		case s.Auth.Failed():
			failed++
		default:
			incomplete++
		}
	}
	return failed, incomplete, unreachable
}

// subject names the most actionable thing in the mail.
//
// # IT SAYS CTI FLEET
//
// The first version read "[AppSec] Week of Oct 4: ...", which nowhere says
// where the mail came from. Every other message this fleet sends opens with
// CTI, so a reader sorting by subject, or a mail rule keyed on it, groups them
// - and somebody receiving one of these for the first time can tell it is the
// fleet rather than a Qualys notification that got reworded.
//
// A scanner fault outranks a finding count. "23 Urgent open" is a known
// quantity somebody is already working through; "the scanner could not log in
// to this application" means this week's numbers are not comparable with last
// week's, and nobody has looked at why.
func (r *report) subject() string {
	label := r.org + " AppSec Weekly " + r.weekEnding.Format("Jan 02")

	if len(r.scans) == 0 {
		return label + ": no completed scans this week"
	}

	failed, incomplete, unreachable := r.faultCounts()
	switch {
	case failed > 0:
		return fmt.Sprintf("[AUTH FAILED] %s: the scanner could not log in to "+
			"%d application(s)", label, failed)
	case incomplete > 0:
		return fmt.Sprintf("[INCOMPLETE] %s: %d scan(s) did not finish", label, incomplete)
	case unreachable > 0:
		return fmt.Sprintf("[UNREACHABLE] %s: the scanner could not reach "+
			"%d application(s)", label, unreachable)
	}

	urgent, apps := 0, 0
	for _, s := range r.counted {
		if n := s.AppState.Open().Urgent; n > 0 {
			urgent += n
			apps++
		}
	}
	// A scan with no completion notice has no counts, so it cannot be part of
	// "nothing urgent": saying so anyway reads as an all-clear for scans nobody
	// has numbers for. Seen live, on a week with one counted scan out of
	// thirteen.
	blind := len(r.unnotified)
	switch {
	case urgent > 0 && blind > 0:
		return fmt.Sprintf("%s: %d Urgent finding(s) open across %d application(s); "+
			"%d scan(s) have no counts", label, urgent, apps, blind)
	case urgent > 0:
		return fmt.Sprintf("%s: %d Urgent finding(s) open across %d application(s)",
			label, urgent, apps)
	case blind > 0 && len(r.counted) == 0:
		return fmt.Sprintf("%s: no counts for %d scan(s) - no completion notice arrived",
			label, blind)
	case blind > 0:
		return fmt.Sprintf("%s: nothing urgent in the %d scan(s) with counts; "+
			"%d scan(s) have none", label, len(r.counted), blind)
	}
	return label + ": nothing urgent open"
}

// leadLine is the one-sentence state of the week, in the banner's lead block.
//
// Named leadLine rather than lead because the package-level lead() renders a
// count line, and two things called lead in one file is how the wrong one gets
// called.
func (r *report) leadLine() string { return r.scanLead() + r.tlsLead() }

func (r *report) scanLead() string {
	if len(r.scans) == 0 {
		return emptyWeek
	}
	failed, incomplete, unreachable := r.faultCounts()
	if failed+incomplete+unreachable > 0 {
		var p []string
		if failed > 0 {
			p = append(p, fmt.Sprintf("%d scan(s) could not authenticate", failed))
		}
		if incomplete > 0 {
			p = append(p, fmt.Sprintf("%d did not finish", incomplete))
		}
		if unreachable > 0 {
			p = append(p, fmt.Sprintf("%d could not reach the site", unreachable))
		}
		return fmt.Sprintf("%d application(s) scanned this week. %s - the counts "+
			"for those are not comparable with last week's, and the fleet "+
			"operator has been told.", len(r.scans), strings.Join(p, " and "))
	}
	urgent := 0
	for _, s := range r.counted {
		urgent += s.AppState.Open().Urgent
	}
	blind := ""
	if n := len(r.unnotified); n > 0 {
		blind = fmt.Sprintf(" %d of them reached us with no completion notice, so there "+
			"are no counts for those and they are not part of this total.", n)
	}
	if urgent > 0 {
		return fmt.Sprintf("%d application(s) scanned this week, with %d Urgent "+
			"finding(s) open.%s Every scan ran as configured.",
			len(r.scans), urgent, blind)
	}
	if blind != "" {
		return fmt.Sprintf("%d application(s) scanned this week.%s Nothing Urgent "+
			"is open among the %d that have counts.", len(r.scans), blind, len(r.counted))
	}
	return fmt.Sprintf("%d application(s) scanned this week. Nothing Urgent is "+
		"open and every scan ran as configured.", len(r.scans))
}

// faultLine is the headline and the explanation for one scan-level fault.
func faultLine(s ScanResult) (head, detail string) {
	if s.Complete && s.Caveat != "" && !s.Auth.Failed() && !s.Unreachable() {
		return fmt.Sprintf("%s - finished with service errors", s.App),
			s.Caveat + " Its counts are reported under OPEN NOW, and there may be " +
				"findings the scan did not reach."
	}
	if s.Complete && s.Unreachable() {
		// Checked before authentication: with no host answering, a login
		// could not have been attempted, so "authentication failed" would
		// send somebody to fix a credential that may be fine.
		return fmt.Sprintf("%s - no host answered (%d scanned, 0 active)", s.App, s.HostsScanned),
			"The scan finished, but the scanner could not reach the site, so it " +
				"tested nothing and its zeroes are not a result. Either the site was " +
				"down when the scan ran or it is blocking the scanner. No counts are " +
				"reported for this application."
	}
	if s.Auth.Failed() {
		status := s.Auth.Status
		if status == "" {
			status = "no authentication status in the notification"
		}
		// Name the credential when the notification named one. It is what
		// somebody opens in Qualys to fix this, and "the credential" sends them
		// looking. When the vendor reported a failure without naming a record,
		// say that instead of printing an empty pair of quotes.
		which := "The credential configured for this application"
		if s.Auth.Record != "" {
			which = fmt.Sprintf("Credential %q", s.Auth.Record)
		}
		if s.NoNotification {
			// No email, so no counts to put a number on. "0 Urgent" here would
			// be the zero this report exists not to print.
			return fmt.Sprintf("%s - authentication failed (%s)", s.App, status),
				fmt.Sprintf("%s did not work, so this scan covered only the pages a "+
					"visitor can reach. No completion email for it reached the "+
					"mailbox, so this report has no counts for it at all. This is a "+
					"scanner problem rather than an application one - the fleet "+
					"operator has been alerted.", which)
		}
		return fmt.Sprintf("%s - authentication failed (%s)", s.App, status),
			fmt.Sprintf("%s did not work, so this scan covered only the pages a "+
				"visitor can reach while still appearing configured in Qualys. Its "+
				"%d links crawled and %d Urgent describe a smaller surface than the "+
				"scan was set up to cover, so they are not comparable with the "+
				"previous run. This is a scanner problem rather than an application "+
				"one - the fleet operator has been alerted.",
				which, s.LinksCrawled, s.ScanCounts.Urgent)
	}
	if BareFinished(s.Status) {
		// Qualys's notice says Finished, but the run is not in the scan list
		// (or the list could not be read), so the fleet cannot confirm it ran
		// to completion. "did not complete (FINISHED)" read as a contradiction.
		return fmt.Sprintf("%s - finished, but not confirmed in the scan list", s.App),
			"The scanner's notice says this scan finished, but its run was not found in the " +
				"scanner's scan list (or the list could not be read), so the fleet cannot confirm " +
				"it ran to completion. No counts are reported; check the scan in the scanner."
	}
	return fmt.Sprintf("%s - scan did not complete (%s)", s.App, s.Status),
		"Counts from a partial crawl describe a measurement that was never " +
			"finished, so none are reported for this application."
}

// unnotifiedWhy explains the list, once.
//
// The scanner's scan list says these ran; the counts come from the completion
// email, and none arrived. So no counts are shown - not zeroes, none. The
// usual cause is a scan with no notification configured in Qualys, which is a
// setting, not a fault.
const unnotifiedWhy = "Qualys ran these vulnerability scans, but no completion " +
	"email reached the mailbox, so this report has no counts for them - " +
	"which is not the same as none. Usually the scan has no notification " +
	"configured in Qualys."

// unnotifiedNote is the per-scan half: when it ran and, where the scanner
// reported it, how far it got.
func unnotifiedNote(s ScanResult) string {
	when := "launch time not reported"
	if !s.Started.IsZero() {
		when = "launched " + s.Started.UTC().Format("Mon 2 Jan 15:04 UTC")
	}
	if s.LinksCrawled > 0 {
		return fmt.Sprintf("%s, %d links crawled, counts unknown", when, s.LinksCrawled)
	}
	return when + ", counts unknown"
}

// rowNotes are the qualifiers on one OPEN NOW row: what a reader needs before
// comparing its numbers with last week's. Empty for an ordinary scheduled
// re-scan, which is most rows - a note on every row is a note on none.
func rowNotes(s ScanResult) []string {
	var notes []string
	if s.FirstScan {
		// "New" on a first scan is everything, and there is no baseline.
		notes = append(notes, "first scan with this setup - no previous run to compare against")
	}
	if strings.EqualFold(s.Launch, "manual") {
		notes = append(notes, "run by hand, not by the schedule")
	}
	if n := s.SensitiveCounts.Total(); n > 0 {
		notes = append(notes, fmt.Sprintf("%d sensitive-content finding(s) this scan "+
			"(data such as card numbers or credentials in a response): %s",
			n, counts(s.SensitiveCounts)))
	}
	return notes
}

// openLabel is the authenticated/unauthenticated tag that travels with every
// count. Both values are normal; neither is a defect.
func openLabel(s ScanResult) string { return "[" + s.Auth.Label() + "]" }

// scopeNote explains what the labels mean, listing only the kinds present.
//
// Deliberately a statement of SCOPE, not a verdict. The renderer knows that no
// credential was configured; it does not know whether the application has a
// login at all, and the three that triggered the original complaint do not.
// Saying "no authentication record" as though a record were missing is exactly
// the inference that was wrong.
func scopeNote(counted []ScanResult) string {
	var auth, unauth int
	for _, s := range counted {
		switch {
		case s.Auth.Failed():
			// Not described here. A broken login is a fault with its own
			// section; folding it into "these ran unauthenticated" is how it
			// would come to look like one of the normal ones.
		case s.Auth.Authenticated():
			auth++
		default:
			unauth++
		}
	}
	switch {
	case unauth == 0:
		return ""
	case auth == 0:
		// Not "all of the above". A scan whose login FAILED is also listed
		// above and is not counted here, so "all 3" under four rows was wrong
		// in exactly the week the note matters most.
		return fmt.Sprintf("%d scan(s) above ran unauthenticated: they cover "+
			"what a visitor can reach without logging in. For a site with no "+
			"login that is the whole application; where a login does exist, "+
			"nothing behind it was tested.", unauth)
	}
	return fmt.Sprintf("%d of the scans above ran unauthenticated and %d logged "+
		"in. An unauthenticated scan covers what a visitor can reach without "+
		"logging in - for a site with no login that is the whole application, "+
		"and where a login does exist, nothing behind it was tested. Which "+
		"applies is a property of the application, so these are labelled rather "+
		"than flagged.", unauth, auth)
}

// changePartsHTML joins the parts with a separator that must NOT be escaped.
//
// Each part is escaped individually. Escaping the joined string instead turns
// the separator into visible "&nbsp;" in the mail, which is what happened the
// first time this was written as one call.
func changePartsHTML(s ScanResult) string {
	parts := changeParts(s)
	for i := range parts {
		parts[i] = e(parts[i])
	}
	return strings.Join(parts, " &nbsp; ")
}

// changeParts is the new/reopened summary for one application.
func changeParts(s ScanResult) []string {
	var parts []string
	if n := s.AppState.New; n.Total() > 0 {
		parts = append(parts, "new: "+counts(n))
	}
	if r := s.AppState.Reopened; r.Total() > 0 {
		parts = append(parts, "reopened: "+counts(r))
	}
	return parts
}

// changed splits the completed scans into the ones worth listing individually
// and a count of the ones whose only movement was below the floor.
//
// The floor is the same one Attention() uses. The two disagreeing is how an
// unauthenticated scan's five reopened Minimal findings ended up as the lead
// item in the section meant to carry the week's actionable news.
func (r *report) changed() (worth []ScanResult, lowerOnly int) {
	for _, s := range r.scans {
		// An incomplete scan's counts are withheld in the faults section, so
		// printing them here would make the report contradict itself - and the
		// second number is the one people act on.
		if !s.Complete {
			continue
		}
		n, rp := s.AppState.New, s.AppState.Reopened
		switch {
		case n.Urgent+n.Crit+n.Serious+rp.Urgent+rp.Crit+rp.Serious > 0:
			worth = append(worth, s)
		case n.Total()+rp.Total() > 0:
			lowerOnly++
		}
	}
	return worth, lowerOnly
}

// detailLines is the per-finding detail for one application: the lines, then
// the cap note, then the report-link line. Only NEW and REOPENED - the backlog
// is a remediation programme, what appeared since the last scan is the thing a
// weekly report exists to surface.
func detailLines(s ScanResult) []string {
	var worth []Finding
	for _, f := range s.Findings {
		if (f.Status == "NEW" || f.Status == "REOPENED") && !f.Ignored {
			worth = append(worth, f)
		}
	}
	sort.SliceStable(worth, func(i, j int) bool { return worth[i].Severity > worth[j].Severity })

	var out []string
	for i, f := range worth {
		if i >= maxDetail {
			out = append(out, fmt.Sprintf(
				"... and %d more; the full list is in Qualys", len(worth)-i))
			break
		}
		line := fmt.Sprintf("sev %d  %s  %s", f.Severity, f.ID, f.Title)
		if f.Potential {
			line += " (potential - not confirmed by the scanner)"
		}
		if f.URL != "" {
			line += "  " + f.URL
			if f.Param != "" {
				line += "  (parameter: " + f.Param + ")"
			}
		}
		out = append(out, line)
		if fix := FixSummary(f.Remedy); fix != "" {
			out = append(out, "  fix: "+fix)
		}
	}
	if len(s.Findings) == 0 {
		out = append(out, "(per-finding detail not available for this run - "+
			"counts are from the scan notification)")
	}
	// The report link is NOT here any more. It used to be, which meant only
	// an application with a Serious-or-above change ever showed one - every
	// quiet application, including all three public sites, had no link at
	// all. It is rendered once per application, under OPEN NOW, by linkFor.
	return out
}

func lowerOnlyNote(n int) string {
	return fmt.Sprintf("%d other application(s) had Medium or Minimal findings "+
		"open or reopen this week. Not listed individually.", n)
}

// tiles totals open findings across every scan that ran to completion.
//
// Including one whose login failed. Those counts are a floor rather than a
// full picture, which the row's own label says - but they are real open
// findings, and dropping them would have the tiles read zero in the week a
// credential broke.
func (r *report) tiles() Counts {
	var c Counts
	for _, s := range r.counted {
		a := s.AppState.Open()
		c.Urgent += a.Urgent
		c.Crit += a.Crit
		c.Serious += a.Serious
		c.Medium += a.Medium
		c.Minimal += a.Minimal
	}
	return c
}

// band is one severity tile: Qualys's label and the daily brief's colours.
//
// The colours are the daily's Sev5-Sev1 palette and the LABELS ARE NOT. Qualys
// severity 5 is a claim about one HTTP response; the fleet's Sev5 means
// "exploited in the wild and confirmed present here". Reusing the palette
// keeps one visual language across the fleet's mail; reusing the words would
// let a web finding borrow a KEV entry's urgency, so the footer states the
// scale every time.
type band struct {
	label  string
	n      int
	fg, bg string
}

func (r *report) bands() []band {
	c := r.tiles()
	return []band{
		{"URGENT", c.Urgent, "#b3001b", "#fdecee"},
		{"CRITICAL", c.Crit, "#b25000", "#fff4e5"},
		{"SERIOUS", c.Serious, "#8a6d00", "#fffbe6"},
		{"MEDIUM", c.Medium, "#2c5282", "#ebf4ff"},
		{"MINIMAL", c.Minimal, "#4a5568", "#f4f5f7"},
	}
}

const scaleNote = "Severities are Qualys WAS severities (Urgent down to " +
	"Minimal), NOT the fleet's Sev5-Sev1 bands. A Qualys Urgent is a finding " +
	"in one HTTP response; a fleet Sev5 means exploited in the wild and " +
	"confirmed present in the estate. The two scales are not comparable."

// activeNote says which of Qualys's two count systems these numbers are.
//
// Generic on purpose. The numbers that motivated it - 270 Urgent on record of
// which 247 are fixed, so 23 open - belong to one tenant's application, and
// this repository is public and deliberately carries no estate detail.
const activeNote = "Counts are findings currently open, not lifecycle totals. " +
	"A lifecycle total includes everything the application has ever had, and " +
	"most of that is usually already fixed - it can run an order of magnitude " +
	"higher than the open count."

// ─── the plain-text rendering ───────────────────────────────────────────────

func (r *report) text() string {
	var b strings.Builder
	t := r.title()
	fmt.Fprintf(&b, "%s\n%s\n\n", t, strings.Repeat("=", len(t)))
	fmt.Fprintf(&b, "%s\n", r.leadLine())

	if len(r.scans) == 0 {
		fmt.Fprintf(&b, "\n%s\n", r.credit())
		return b.String()
	}

	if len(r.faults) > 0 {
		section(&b, fmt.Sprintf("SCANNER FAULTS (%d)", len(r.faults)))
		for _, s := range r.faults {
			head, detail := faultLine(s)
			fmt.Fprintf(&b, "  %s\n      %s\n", head, detail)
			if text, _ := linkFor(s); text != "" && !s.Complete {
				// Complete scans show their link under OPEN NOW. An incomplete
				// one never reaches OPEN NOW, so this is its only chance.
				fmt.Fprintf(&b, "      %s\n", text)
			}
		}
	}

	section(&b, "OPEN NOW")
	for _, s := range r.counted {
		// 24, not 22: "[authentication FAILED]" is 23 characters, so a 22-wide
		// column pushed the counts out by one on exactly the row a reader is
		// most likely to be comparing against the others.
		fmt.Fprintf(&b, "  %-28s %-24s %s\n", s.App, openLabel(s), lead(s.AppState.Open()))
		for _, n := range rowNotes(s) {
			fmt.Fprintf(&b, "      note: %s\n", n)
		}
		if l := r.tlsFor(s.AppURL, false); l != "" {
			fmt.Fprintf(&b, "      %s\n", l)
		}
		if text, _ := linkFor(s); text != "" {
			fmt.Fprintf(&b, "      %s\n", text)
		}
	}
	if len(r.counted) == 0 {
		b.WriteString("  No scan ran to completion this week, so there are no " +
			"counts to report; see SCANNER FAULTS above.\n")
	}
	if n := scopeNote(r.counted); n != "" {
		fmt.Fprintf(&b, "\n  %s\n", n)
	}

	if len(r.unnotified) > 0 {
		section(&b, fmt.Sprintf("SCANNED, NO NOTIFICATION (%d)", len(r.unnotified)))
		for _, s := range r.unnotified {
			fmt.Fprintf(&b, "  %-28s %-24s %s\n", s.App, openLabel(s), unnotifiedNote(s))
			if l := r.tlsFor(s.AppURL, false); l != "" {
				fmt.Fprintf(&b, "      %s\n", l)
			}
		}
		fmt.Fprintf(&b, "\n  %s\n", unnotifiedWhy)
	}

	if len(r.notScanned) > 0 {
		section(&b, fmt.Sprintf("NOT SCANNED THIS WEEK (%d of %d)", len(r.notScanned), r.totalApps))
		for _, a := range r.notScanned {
			fmt.Fprintf(&b, "  %-28s %s\n", oneLineName(a.Name), oneLineName(a.URL))
			if l := r.tlsFor(a.URL, false); l != "" {
				fmt.Fprintf(&b, "      %s\n", l)
			}
		}
		fmt.Fprintf(&b, "\n  %s\n", notScannedWhy)
	}

	if others := r.tlsOthers(); len(others) > 0 {
		section(&b, fmt.Sprintf("TLS, OTHER WEBSITES (%d)", len(others)))
		for _, h := range others {
			l, _, _ := r.tls.TLSLine(h)
			fmt.Fprintf(&b, "  %-28s %s\n", h, l)
		}
		fmt.Fprintf(&b, "\n  %s\n", tlsWhy)
	}

	section(&b, "CHANGED THIS WEEK")
	worth, lowerOnly := r.changed()
	if len(worth) == 0 {
		b.WriteString("  Nothing new or reopened at Serious or above.\n")
	}
	for _, s := range worth {
		fmt.Fprintf(&b, "  %-28s %s\n", s.App, strings.Join(changeParts(s), "   "))
		for _, line := range detailLines(s) {
			fmt.Fprintf(&b, "      %s\n", line)
		}
	}
	// Counted, not hidden. Quiet is not the same as absent.
	if lowerOnly > 0 {
		fmt.Fprintf(&b, "  %s\n", lowerOnlyNote(lowerOnly))
	}

	if r.slot {
		b.WriteString(ticketsSentinel)
	}
	fmt.Fprintf(&b, "\n%s\n%s\n%s\n", scaleNote, activeNote, r.credit())
	return b.String()
}

func section(b *strings.Builder, title string) {
	fmt.Fprintf(b, "\n%s\n%s\n", title, strings.Repeat("-", len(title)))
}

// credit is the plain-text foot: the configured attribution (FLEET_ATTRIBUTION,
// FLEET_REPO_URL) when there is one, else the line this lane has always had.
func (r *report) credit() string {
	return emailkit.CreditText(r.org, "cti-appscan",
		fmt.Sprintf("Generated by the %s AppSec lane.", r.org))
}

// creditHTML is the same for the HTML part, with the line linked when a URL is
// configured.
func (r *report) creditHTML() string {
	return creditHTML(r.org)
}

// ─── the HTML rendering ─────────────────────────────────────────────────────
//
// Table layout, inline CSS, 640px, the daily brief's palette and header band.
// Not because it is pleasant to write but because Outlook ignores most of
// everything else, and because a reader should recognise this as one of the
// fleet's emails before reading a word of it.

func (r *report) html() string {
	var b strings.Builder
	emailkit.Open(&b, r.subject(), r.org, "AppSec Weekly",
		"Week ending "+r.weekEnding.Format("Monday 2 January 2006"))

	// The lead block. Red when something is broken, green when nothing is -
	// the same two states the daily's lead uses.
	leadTone := emailkit.Green
	if len(r.faults) > 0 {
		leadTone = emailkit.Red
	} else if r.tiles().Urgent > 0 || r.tlsLead() != "" {
		leadTone = emailkit.Amber
	}
	emailkit.Lead(&b, leadTone, e(r.leadLine()))

	if len(r.scans) == 0 {
		b.WriteString(r.footerHTML())
		return b.String()
	}

	var tiles []emailkit.Tile
	for _, t := range r.bands() {
		tiles = append(tiles, emailkit.Tile{Label: t.label, N: t.n, Tone: emailkit.Tone{Fg: t.fg, Bg: t.bg}})
	}
	emailkit.Tiles(&b, tiles, fmt.Sprintf(`Open findings across %d application(s) whose scan ran to completion.
      Qualys WAS severities, not the fleet's Sev bands.`, len(r.counted)))

	b.WriteString(`
  <tr><td style="padding:16px 20px 4px 20px">
    <table width="100%" cellpadding="0" cellspacing="0" role="presentation">`)

	// Scanner faults. The only loud section, and only when there is one.
	if len(r.faults) > 0 {
		sectionHTML(&b, fmt.Sprintf("SCANNER FAULTS (%d)", len(r.faults)), "#b3001b")
		for _, s := range r.faults {
			head, detail := faultLine(s)
			fmt.Fprintf(&b, `
      <tr><td style="padding:0 0 12px 0">
        <table width="100%%" cellpadding="0" cellspacing="0" role="presentation"
               style="border-left:4px solid #b3001b;background:#fdecee;
                      border-radius:0 4px 4px 0">
          <tr><td style="padding:11px 13px">
            <div style="font:700 14px -apple-system,Segoe UI,Helvetica,Arial,sans-serif;
                        color:#b3001b">%s</div>
            <div style="font:400 13px/1.55 -apple-system,Segoe UI,Helvetica,Arial,
                        sans-serif;color:#1a202c;margin-top:5px">%s</div>
            %s
          </td></tr></table></td></tr>`, e(head), e(detail), faultLinkHTML(s))
		}
	}

	// Open now.
	sectionHTML(&b, "OPEN NOW", emailkit.Navy)
	b.WriteString(`
      <tr><td style="padding:0 0 6px 0">
        <table width="100%" cellpadding="0" cellspacing="0" role="presentation"
               style="font:400 13px -apple-system,Segoe UI,Helvetica,Arial,sans-serif;
                      border-collapse:collapse">`)
	for _, s := range r.counted {
		// The label is grey, not a warning colour. It describes which surface
		// the number covers; it is not a finding about the application.
		fmt.Fprintf(&b, `
          <tr><td style="padding:6px 8px 6px 0;border-bottom:1px solid #edf2f7;
                         color:#1a202c;font-weight:700">%s%s</td>
              <td style="padding:6px 8px;border-bottom:1px solid #edf2f7;
                         color:#718096;font-size:11px;white-space:nowrap">%s</td>
              <td align="right" style="padding:6px 0 6px 8px;
                         border-bottom:1px solid #edf2f7;color:#1a202c">%s</td></tr>`,
			e(s.App), linkHTML(s), e(s.Auth.Label()), e(lead(s.AppState.Open())))
		for _, n := range rowNotes(s) {
			fmt.Fprintf(&b, `
          <tr><td colspan="3" style="padding:0 0 6px 12px;border-bottom:1px solid #edf2f7;
                         color:#718096;font-size:11px">%s</td></tr>`, e(n))
		}
		if l := r.tlsFor(s.AppURL, true); l != "" {
			fmt.Fprintf(&b, `
          <tr><td colspan="3" style="padding:0 0 6px 12px;border-bottom:1px solid #edf2f7;
                         font-size:11px">%s</td></tr>`, l)
		}
	}
	b.WriteString(`
        </table></td></tr>`)
	if len(r.counted) == 0 {
		itemHTML(&b, "No scan ran to completion this week, so there are no counts "+
			"to report; see SCANNER FAULTS above.")
	}
	if n := scopeNote(r.counted); n != "" {
		fmt.Fprintf(&b, `
      <tr><td style="padding:2px 0 10px 0">
        <div style="font:400 12px/1.5 -apple-system,Segoe UI,Helvetica,Arial,sans-serif;
                    color:#744210;background:#fffbe6;padding:8px 10px;
                    border-radius:3px">%s</div></td></tr>`, e(n))
	}

	// Scanned, but no email: listed, never counted.
	if len(r.unnotified) > 0 {
		sectionHTML(&b, fmt.Sprintf("SCANNED, NO NOTIFICATION (%d)", len(r.unnotified)), "#4a5568")
		for _, s := range r.unnotified {
			itemHTML(&b, s.App+" \u2014 "+s.Auth.Label()+" \u2014 "+unnotifiedNote(s))
			if l := r.tlsFor(s.AppURL, true); l != "" {
				tlsItemHTML(&b, l)
			}
		}
		itemHTML(&b, unnotifiedWhy)
	}

	// In the scanner, but no scan this week: no report reached its owner.
	if len(r.notScanned) > 0 {
		sectionHTML(&b, fmt.Sprintf("NOT SCANNED THIS WEEK (%d of %d)", len(r.notScanned), r.totalApps), "#4a5568")
		for _, a := range r.notScanned {
			line := oneLineName(a.Name)
			if u := oneLineName(a.URL); u != "" {
				line += " \u2014 " + u
			}
			itemHTML(&b, line)
			if l := r.tlsFor(a.URL, true); l != "" {
				tlsItemHTML(&b, l)
			}
		}
		itemHTML(&b, notScannedWhy)
	}

	if others := r.tlsOthers(); len(others) > 0 {
		sectionHTML(&b, fmt.Sprintf("TLS, OTHER WEBSITES (%d)", len(others)), "#4a5568")
		for _, h := range others {
			l, _, _ := r.tls.TLSLineHTML(h)
			tlsItemHTML(&b, e(h)+" \u2014 "+l)
		}
		itemHTML(&b, tlsWhy)
	}

	// Changed this week.
	sectionHTML(&b, "CHANGED THIS WEEK", "#b25000")
	worth, lowerOnly := r.changed()
	if len(worth) == 0 {
		itemHTML(&b, "Nothing new or reopened at Serious or above.")
	}
	for _, s := range worth {
		fmt.Fprintf(&b, `
      <tr><td style="padding:0 0 12px 0">
        <table width="100%%" cellpadding="0" cellspacing="0" role="presentation"
               style="border-left:4px solid #b25000;background:#fff4e5;
                      border-radius:0 4px 4px 0">
          <tr><td style="padding:11px 13px">
            <div style="font:700 14px -apple-system,Segoe UI,Helvetica,Arial,sans-serif;
                        color:#1a202c">%s
              <span style="color:#718096;font-weight:400;font-size:11px">
                &middot; %s</span></div>
            <div style="font:400 13px/1.5 -apple-system,Segoe UI,Helvetica,Arial,
                        sans-serif;color:#1a202c;margin-top:5px">%s</div>`,
			e(s.App), e(s.Auth.Label()), changePartsHTML(s))
		for _, line := range detailLines(s) {
			// Monospace and unlinked. These are attacker-reachable paths on our
			// own sites, arriving from mail sent to a published address.
			fmt.Fprintf(&b, `
            <div style="font:400 12px/1.5 ui-monospace,SFMono-Regular,Menlo,
                        Consolas,monospace;color:#2d3748;background:#fff;
                        border:1px solid #f0e0c8;border-radius:3px;
                        padding:5px 7px;margin-top:5px;word-break:break-word">%s</div>`,
				e(line))
		}
		b.WriteString(`
          </td></tr></table></td></tr>`)
	}
	if lowerOnly > 0 {
		itemHTML(&b, lowerOnlyNote(lowerOnly))
	}
	if r.slot {
		b.WriteString(ticketsSentinel)
	}

	b.WriteString(`
    </table></td></tr>`)
	b.WriteString(r.footerHTML())
	return b.String()
}

func (r *report) footerHTML() string {
	var b strings.Builder
	emailkit.Foot(&b, e(scaleNote), e(activeNote),
		`Every URL above is plain text by design &mdash; these are attacker-reachable
      paths on our own applications, assembled from mail sent to a published
      address.`, r.creditHTML())
	return b.String()
}

// faultLinkHTML is the link for a fault entry - only for an incomplete scan,
// since a complete one already shows its link under OPEN NOW.
func faultLinkHTML(s ScanResult) string {
	if s.Complete {
		return ""
	}
	return linkHTML(s)
}

// sectionHTML is the underlined caps heading the daily uses for its bands.
func sectionHTML(b *strings.Builder, title, colour string) { emailkit.Section(b, title, colour) }

func itemHTML(b *strings.Builder, s string) { emailkit.Item(b, s) }

// tlsWhy explains the TLS lines, once.
const tlsWhy = "TLS grades are from Qualys SSL Labs, tested weekly; the worst server behind " +
	"a name counts. Any A is fine. No row above names these hosts: most are live " +
	"websites with no web app in the scanner."

// tlsItemHTML is an item whose text is already HTML (TLSLineHTML's link).
func tlsItemHTML(b *strings.Builder, safeHTML string) {
	fmt.Fprintf(b, `
      <tr><td style="padding:0 0 6px 12px;font:400 12px -apple-system,Segoe UI,Helvetica,Arial,
                     sans-serif">%s</td></tr>`, safeHTML)
}

// ─── shared number formatting ───────────────────────────────────────────────

// counts renders every band, omitting empty ones.
//
// "0 Urgent, 0 Critical, 0 Serious, 0 Medium, 2 Minimal" is five numbers to
// read before finding the one that is not zero.
func counts(c Counts) string {
	var p []string
	for _, b := range []struct {
		n     int
		label string
	}{
		{c.Urgent, "Urgent"},
		{c.Crit, "Critical"},
		{c.Serious, "Serious"},
		{c.Medium, "Medium"},
		{c.Minimal, "Minimal"},
	} {
		if b.n > 0 {
			p = append(p, fmt.Sprintf("%d %s", b.n, b.label))
		}
	}
	if len(p) == 0 {
		return "nothing open"
	}
	return strings.Join(p, " - ")
}

// lead renders Serious and above, with Medium and Minimal as a tail count.
//
// Medium and Minimal are real findings and are not hidden. But a line reading
// "0 Urgent - 0 Critical - 1 Serious - 2 Medium - 67 Minimal" puts 67 where
// the eye lands, and 67 Minimal findings on a web application is weather, not
// news.
//
// The tail is there because silence and zero must not look the same. "23
// Urgent - 21 Serious" with nothing after it would read as an application
// with no Medium or Minimal findings at all, which is a different and
// untrue claim.
func lead(c Counts) string {
	var p []string
	for _, b := range []struct {
		n     int
		label string
	}{
		{c.Urgent, "Urgent"},
		{c.Crit, "Critical"},
		{c.Serious, "Serious"},
	} {
		if b.n > 0 {
			p = append(p, fmt.Sprintf("%d %s", b.n, b.label))
		}
	}
	lower := c.Medium + c.Minimal
	switch {
	case len(p) == 0 && lower == 0:
		return "nothing open"
	case len(p) == 0:
		return fmt.Sprintf("nothing at Serious or above (%d lower)", lower)
	case lower == 0:
		return strings.Join(p, " - ")
	}
	return fmt.Sprintf("%s  (+%d lower)", strings.Join(p, " - "), lower)
}

// sortScans orders worst first, then by name so two runs over the same week
// produce the same document.
func sortScans(s []ScanResult) {
	sort.SliceStable(s, func(i, j int) bool {
		a, b := s[i], s[j]
		if a.Attention() != b.Attention() {
			return a.Attention()
		}
		if x, y := a.AppState.Open().Worst(), b.AppState.Open().Worst(); x != y {
			return x > y
		}
		return a.App < b.App
	})
}
