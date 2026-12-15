// cti-patchtuesday builds the monthly Microsoft Patch Tuesday synopsis.
//
// It reads the Qualys and BleepingComputer wrap-ups, correlates the CVEs
// against Qualys Host Detection to find what actually landed here, and writes
// the email. It does not send: cti-mailer is the single outbound channel, and
// run-patchtuesday hands this output to it.
//
//	cti-patchtuesday                      the most recent release
//	cti-patchtuesday --month 2026-08      replay a past month (testing)
//	cti-patchtuesday --dry-run            print the text version, write nothing
//	cti-patchtuesday --out d.html --text-out d.txt
//	cti-patchtuesday --subject-only       just the subject line
//	cti-patchtuesday --url-qualys URL --url-bleeping URL
//	cti-patchtuesday --provider none      skip Qualys (source parsing only)
//	cti-patchtuesday --mark-sent          record that the synopsis was delivered
//
// Exit 0 when the synopsis was produced, even from one source: a partial
// synopsis clearly labelled is more useful than silence. Exit 1 only when it
// could not produce anything at all.
//
// # THE RELEASE MANIFEST
//
// A normal run also writes $FLEET_HOME/state/patchtuesday-YYYY-MM.json listing
// the release's CVEs, with "sent": false. The daily digest reads it and holds
// those CVEs back - but only once run-patchtuesday has called --mark-sent,
// which it does after cti-mailer reports success and at no other time. A
// manifest from a run whose email never went out must not silence the daily,
// or those CVEs appear in no email at all from either lane.
//
// A --month replay neither writes nor changes the manifest. Overwriting would
// reset a sent month to unsent and the next daily would re-report a few
// hundred CVEs from weeks ago, which is a surprise with no visible cause
// produced by an operation documented as read-only.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/zany2dmax/cti-agent/internal/attribution"
	"github.com/zany2dmax/cti-agent/internal/config"
	"github.com/zany2dmax/cti-agent/internal/fleetenv"
	"github.com/zany2dmax/cti-agent/internal/httpx"
	"github.com/zany2dmax/cti-agent/internal/patchtuesday"
	"github.com/zany2dmax/cti-agent/internal/safelog"
	"github.com/zany2dmax/cti-agent/internal/sanitize"
	"github.com/zany2dmax/cti-agent/internal/vulnlookup/qualys"
)

func main() {
	// Inside a heartbeat the output is cleaned before the model reads it: see
	// internal/sanitize.
	if sanitize.ForBeat() {
		os.Exit(sanitize.Child("cti-patchtuesday"))
	}
	month := flag.String("month", "",
		"YYYY-MM to report on; default is the most recent release. Use this to "+
			"replay a past month and check the lane against an email you already sent")
	out := flag.String("out", "", "write the HTML here")
	textOut := flag.String("text-out", "", "write the plain-text version here")
	jsonOut := flag.String("json", "", "write the structured digest here, for inspection")
	dryRun := flag.Bool("dry-run", false, "print the text version to stdout, write nothing")
	subjectOnly := flag.Bool("subject-only", false, "print the subject line and exit")
	urlMSRC := flag.String("url-msrc", "",
		"override Microsoft's release-document URL (the CVRF API); 'none' to skip it")
	dropDir := flag.String("drop-dir", "",
		"folder holding saved copies of the two articles (a file named *qualys* "+
			"and one named *bleeping*, .html or .txt), used instead of fetching; "+
			"default $FLEET_HOME/inbox/patchtuesday/YYYY-MM")
	urlQualys := flag.String("url-qualys", "", "override the Qualys review URL")
	urlBleeping := flag.String("url-bleeping", "", "override the BleepingComputer URL")
	provider := flag.String("provider", "", "'none' to skip Qualys entirely")
	timeout := flag.Duration("timeout", 45*time.Second, "per-request HTTP timeout")
	maxRows := flag.Int("max-rows", 0,
		"cap the present-CVE table (default 25). The full list is always in --json")
	explain := flag.String("explain", "",
		"print every place a CVE was found on the source pages, and whether "+
			"anything ties it to a Microsoft product, then exit")
	markSent := flag.Bool("mark-sent", false,
		"record that this month's synopsis was delivered, and exit. The daily "+
			"digest holds back a release's CVEs only once this is set, so the "+
			"runner calls it after the mailer succeeds and never before")
	presentOut := flag.String("present-out", "",
		"write how many of the release's CVEs are present here (a whole number) to this file; "+
			"run-patchtuesday records it with the send")
	noManifest := flag.Bool("no-manifest", false,
		"do not write the release manifest. run-patchtuesday --dry-run passes "+
			"this, because a manifest is a statement about what was sent")
	flag.Parse()

	if err := refuseDryRunUndone(os.Args[1:], *dryRun); err != nil {
		fmt.Fprintf(os.Stderr, "cti-patchtuesday: %v\n", err)
		os.Exit(2)
	}
	if err := refuseDryRunOverrides(flag.CommandLine); err != nil {
		fmt.Fprintf(os.Stderr, "cti-patchtuesday: %v\n", err)
		os.Exit(2)
	}

	// The settings files (FLEET_ENV_FILES). The runner sources them in shell
	// before calling this, so under systemd this is a no-op; `sudo cti-agent
	// cti-patchtuesday` does not, and the wrapper only names the files. Without this that by-hand
	// run reports the three Qualys credentials missing and then reports every
	// CVE as NOT MEASURED - the same latent fault that surfaced in
	// cti-mailbox. Existing environment always wins, so the runner's values
	// are untouched.
	fleetenv.Load()

	now := time.Now()
	var year int
	var mon time.Month
	if *month != "" {
		y, m, err := patchtuesday.ParseMonth(*month)
		if err != nil {
			fmt.Fprintf(os.Stderr, "cti-patchtuesday: %v\n", err)
			os.Exit(1)
		}
		year, mon = y, m
	} else {
		year, mon = patchtuesday.TargetMonth(now)
	}

	// Refuse to summarise a release that has not happened. Without this a run
	// early in the month produces a confidently empty email, which reads as a
	// quiet month rather than as a mistake.
	if !patchtuesday.Released(year, mon, now) {
		fmt.Fprintf(os.Stderr,
			"cti-patchtuesday: %s Patch Tuesday is %s, which is in the future. "+
				"Nothing to summarise yet.\n",
			patchtuesday.MonthLabel(year, mon),
			patchtuesday.PatchTuesday(year, mon).Format("2006-01-02"))
		os.Exit(1)
	}

	// --dry-run promises to write nothing, and --mark-sent's only effect is a
	// write. Together they used to mark the manifest sent, because the
	// --mark-sent branch below returns before --dry-run is ever looked at.
	//
	// That mattered beyond tidiness: the orchestrator's grant for this binary
	// is "--dry-run, any arguments after it", which is only safe if no
	// invocation beginning with --dry-run can change state. A manifest marked
	// sent for a synopsis that never went out makes the daily digest drop the
	// whole release's CVEs, and nothing in either email would say so.
	if *markSent && *dryRun {
		fmt.Fprintln(os.Stderr,
			"cti-patchtuesday: --mark-sent with --dry-run is refused. A dry run "+
				"writes nothing, and marking a manifest sent is a write that makes "+
				"the daily digest hold back this release's CVEs.")
		os.Exit(2)
	}

	// --mark-sent is bookkeeping about a run that already happened, so it does
	// no fetching and must not be able to fail for any reason to do with the
	// sources. It comes before everything else for that reason.
	if *markSent {
		path := patchtuesday.ManifestPath(os.Getenv("FLEET_HOME"), year, mon)
		if path == "" {
			fmt.Fprintln(os.Stderr,
				"cti-patchtuesday: FLEET_HOME is not set, so there is no manifest to "+
					"mark. The daily digest will keep reporting this release's CVEs, "+
					"which is the safe direction to fail in.")
			os.Exit(1)
		}
		if err := patchtuesday.MarkSent(path, time.Now()); err != nil {
			fmt.Fprintf(os.Stderr, "cti-patchtuesday: %v\n", err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "cti-patchtuesday: marked %s sent in %s\n",
			patchtuesday.MonthKey(year, mon), filepath.Base(path))
		return
	}

	org := os.Getenv("FLEET_ORG")
	if org == "" {
		org = "Security"
	}

	d := &patchtuesday.Digest{Year: year, Month: mon}
	if *subjectOnly {
		r := &patchtuesday.Report{Digest: d, Org: org}
		fmt.Println(r.Subject())
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	client := httpx.New(*timeout)

	// Microsoft's own release document first: it is the primary source for
	// the counts, severities, zero-days and CVE list. See msrc.go.
	if !strings.EqualFold(*urlMSRC, "none") {
		mURL := *urlMSRC
		if mURL == "" {
			mURL = patchtuesday.MSRCAPIURL(year, mon)
		}
		ms, rel := patchtuesday.FetchMSRC(ctx, client, mURL, year, mon)
		d.Sources = append(d.Sources, ms)
		d.MSRC = rel
	}

	// Saved copies first. Both publishers' bot checks refuse this box, so the
	// operator can save the articles in a browser into the release's drop
	// folder; a saved copy is used instead of a fetch. See saved.go.
	drop := *dropDir
	if drop == "" {
		drop = patchtuesday.DropDir(os.Getenv("FLEET_HOME"), year, mon)
	}
	savedQ := patchtuesday.FindSaved(drop, "qualys")
	savedB := patchtuesday.FindSaved(drop, "bleeping")
	if savedQ == "" && savedB == "" {
		fmt.Fprintf(os.Stderr, "cti-patchtuesday: no saved articles in %s - fetching instead\n", drop)
	}

	var bs patchtuesday.Source
	if savedB != "" {
		bURL := *urlBleeping
		if bURL == "" {
			bURL = patchtuesday.BleepingURLCandidates(year, mon)[0]
		}
		bs = patchtuesday.LoadSaved(savedB, "BleepingComputer Patch Tuesday", bURL)
		fmt.Fprintf(os.Stderr, "cti-patchtuesday: BleepingComputer from saved copy %s\n", savedB)
	} else {
		bURL := *urlBleeping
		if bURL == "" {
			bURL = discoverBleeping(ctx, client, year, mon)
		}
		bs = patchtuesday.Fetch(ctx, client, "BleepingComputer Patch Tuesday", bURL)
		if !bs.Fetched {
			bs.Err += " - save the article to " + filepath.Join(drop, "bleeping.html") + " to include it"
		}
	}
	bs.Role = patchtuesday.RoleBleeping
	// With Microsoft's own data loaded the article is commentary, not the
	// source of the figures, so a missing one does not make the report
	// "incomplete". Without it, it is required.
	bs.Optional = d.MSRC != nil
	d.Sources = append(d.Sources, bs)

	// The Qualys blog is optional. It answers 403 to Azure addresses, and
	// everything it supplied is now Microsoft's except its published QQL,
	// which the lane rebuilds from our own detections when it is missing.
	qURL := *urlQualys
	if qURL == "" {
		qURL = patchtuesday.QualysURL(year, mon)
	}
	var qs patchtuesday.Source
	if savedQ != "" {
		qs = patchtuesday.LoadSaved(savedQ, "Qualys blog", qURL)
		fmt.Fprintf(os.Stderr, "cti-patchtuesday: Qualys blog from saved copy %s\n", savedQ)
	} else {
		qs = patchtuesday.Fetch(ctx, client, "Qualys blog", qURL)
		if !qs.Fetched {
			qs.Err += " - save the review to " + filepath.Join(drop, "qualys.html") + " to include it"
		}
	}
	qs.Role = patchtuesday.RoleQualysBlog
	qs.Optional = true
	d.Sources = append(d.Sources, qs)

	patchtuesday.Parse(d)

	anyFetched := false
	for _, s := range d.Sources {
		if s.Fetched {
			anyFetched = true
		}
		if line := sourceFailure(s); line != "" {
			fmt.Fprintln(os.Stderr, line)
		}
	}
	if !anyFetched {
		fmt.Fprintln(os.Stderr,
			"cti-patchtuesday: no source could be read - not sending a synopsis "+
				"built from nothing. Check outbound 443 to api.msrc.microsoft.com, "+
				"www.bleepingcomputer.com and blog.qualys.com, then retry with "+
				"--url-msrc / --url-bleeping / --url-qualys if a URL has changed.")
		os.Exit(1)
	}
	if d.MSRC != nil {
		fmt.Fprintf(os.Stderr, "cti-patchtuesday: Microsoft %s: %d CVE(s) needing action "+
			"(%d critical), %d cloud-only, %d exploited, %d publicly disclosed\n",
			d.MSRC.ID, d.MSRC.Total, d.MSRC.Critical, d.MSRC.CloudOnly,
			len(d.MSRC.Exploited), len(d.MSRC.Disclosed))
	}
	for _, c := range d.CrossCheck {
		fmt.Fprintf(os.Stderr, "cti-patchtuesday:   cross-check: %s\n", safelog.Line(c))
	}
	fmt.Fprintf(os.Stderr, "cti-patchtuesday: %s - %d CVE(s) in the sources, "+
		"%d QID(s) published in the review\n",
		patchtuesday.MonthLabel(year, mon), len(d.CVEs), len(d.PublishedQIDs()))
	for _, c := range d.ExcludedCVEs {
		fmt.Fprintf(os.Stderr,
			"cti-patchtuesday:   scoped out %s - every sighting names %q, none "+
				"names a Microsoft product\n", c, d.ExcludedWhy[c])
	}
	if note := d.CVECountNote(); note != "" {
		fmt.Fprintf(os.Stderr, "cti-patchtuesday:   %s\n", note)
	}
	if *explain != "" {
		fmt.Print(d.Explain(*explain))
		return
	}
	// Provenance. The August replay reported a total of 400 while the Qualys
	// post said 421, and nothing in the output said which page each figure had
	// come from, so the discrepancy could only be investigated by reading code.
	for _, k := range []string{"total", "critical", "important", "zero_days", "products", "categories", "qql"} {
		if v := d.From[k]; v != "" {
			fmt.Fprintf(os.Stderr, "cti-patchtuesday:   %-10s <- %s\n", k, safelog.Line(v))
		}
	}

	report := &patchtuesday.Report{Digest: d, Org: org, MaxRows: *maxRows,
		Attribution: attribution.Load(org, "cti-patchtuesday")}
	var detections map[int]patchtuesday.DetectionLike

	if strings.EqualFold(*provider, "none") {
		reason := "--provider none was passed, so Qualys was not queried"
		fmt.Fprintln(os.Stderr, "cti-patchtuesday: "+reason)
		report.Exposure = patchtuesday.Unmeasured(reason)
	} else {
		var err error
		detections, err = correlate(ctx, d, report)
		if err != nil {
			// The synopsis still goes out. Losing our own exposure numbers is
			// a real loss, so it is stated, not swallowed - and it is recorded
			// as "not measured" rather than left as a zero-value Exposure,
			// which the email would otherwise have rendered as a finding about
			// the KnowledgeBase.
			why := safelog.Line(err.Error())
			fmt.Fprintf(os.Stderr, "cti-patchtuesday: Qualys correlation failed: %s\n", why)
			report.Exposure = patchtuesday.Unmeasured(why)
			d.Sources = append(d.Sources, patchtuesday.Source{
				Name: "Qualys Host Detection (exposure)",
				Role: patchtuesday.RoleExposure, URL: "-",
				Err: why,
			})
		}
	}
	report.ChooseQQL(report.Exposure.DetectedQIDs(detections))

	if n := len(report.Patches); n > 0 {
		fmt.Fprintf(os.Stderr,
			"cti-patchtuesday: %d QID(s) with assets, covering %d of this "+
				"release's CVEs\n", n, patchtuesday.CVEsCovered(report.Patches))
	}

	if *dryRun {
		fmt.Print(report.Text())
		return
	}

	// --dry-run returned above, before --json: a dry run writes nothing, and
	// the orchestrator is granted dry runs on the strength of that.
	//
	// --json must never be the release manifest. run-patchtuesday --month
	// once built its --json path as state/patchtuesday-YYYY-MM.json, which is
	// exactly the manifest's name, so a replay overwrote the manifest with
	// a file the daily digest could not read as one.
	if *jsonOut != "" && sameFile(*jsonOut,
		patchtuesday.ManifestPath(os.Getenv("FLEET_HOME"), year, mon)) {
		fmt.Fprintf(os.Stderr, "cti-patchtuesday: refusing --json %s: that is the "+
			"release manifest the daily digest reads\n", *jsonOut)
		os.Exit(1)
	}
	if *jsonOut != "" {
		// *jsonOut is an operator-supplied --json path; 0o600 because the
		// structured digest carries the same host names as the email.
		f, err := os.OpenFile(*jsonOut, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		if err == nil {
			enc := json.NewEncoder(f)
			enc.SetIndent("", "  ")
			_ = enc.Encode(map[string]any{
				"month": patchtuesday.MonthLabel(year, mon), "digest": d,
				"exposure": report.Exposure, "qql": report.QQL,
				"qql_source": report.QQLSource, "qql_narrow": report.QQLNarrow,
				"patches": report.Patches, "subject": report.Subject(),
			})
			_ = f.Close()
		}
	}

	if *presentOut != "" {
		// What run-patchtuesday records with the send. A file that cannot be
		// written leaves the runner to record 0, as it did when the JSON
		// could not be read.
		if err := writeCount(*presentOut, len(report.Exposure.PresentCVEs)); err != nil {
			fmt.Fprintf(os.Stderr, "cti-patchtuesday: WARNING: --present-out: %s\n", safelog.Line(err.Error()))
		}
	}

	// The manifest, so the daily digest can leave this release's CVEs to this
	// email. Written unsent: the runner marks it sent after the mailer
	// succeeds. Not written on a dry run above, because a dry run sends
	// nothing and a manifest is a statement about what was sent.
	//
	// A failure here is loud but not fatal. The consequence of no manifest is
	// that the daily keeps reporting Microsoft's CVEs - noisy, and the right
	// direction to fail in. The consequence of treating it as fatal would be
	// losing a synopsis that was otherwise ready to go.
	//
	// NOT on a --month replay. The live monthly run never passes --month; the
	// flag exists to re-render a past release and check this lane against an
	// email already sent, which the orchestrator is pre-approved to do. Since
	// WriteManifest overwrites, a replay of a month whose manifest was marked
	// sent would reset it to unsent, and the next daily digest would start
	// re-reporting a few hundred CVEs that went out weeks ago. Noisy rather
	// than unsafe, but a surprise with no visible cause, produced by an
	// operation documented as read-only. A replay now reports what it would
	// have written and leaves the file alone.
	if *noManifest {
		fmt.Fprintln(os.Stderr,
			"cti-patchtuesday: --no-manifest - the release manifest was NOT written or changed")
	} else if *month != "" {
		fmt.Fprintf(os.Stderr,
			"cti-patchtuesday: replay of %s - the release manifest was NOT written "+
				"or changed, so this run cannot alter what the daily digest "+
				"suppresses\n", patchtuesday.MonthKey(year, mon))
	} else {
		writeManifest(d, report, year, mon)
	}
	wrote := false
	// 0600: this names vulnerable machines, same as every other report here.
	if *out != "" {
		// *out is an operator-supplied --out path.
		if err := os.WriteFile(*out, []byte(report.HTML()), 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "cti-patchtuesday: %v\n", err)
			os.Exit(1)
		}
		fmt.Fprintf(os.Stderr, "cti-patchtuesday: wrote %s\n", *out)
		wrote = true
	}
	if *textOut != "" {
		// *textOut is an operator-supplied --text-out path.
		if err := os.WriteFile(*textOut, []byte(report.Text()), 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "cti-patchtuesday: %v\n", err)
			os.Exit(1)
		}
		wrote = true
	}
	if !wrote {
		fmt.Print(report.Text())
	}
}

// writeManifest records the release so the daily digest can leave its CVEs
// to the monthly email. Unsent: run-patchtuesday marks it sent after the
// mailer succeeds, and only a sent manifest suppresses anything.
func writeManifest(d *patchtuesday.Digest, report *patchtuesday.Report,
	year int, mon time.Month) {

	mpath := patchtuesday.ManifestPath(os.Getenv("FLEET_HOME"), year, mon)
	if mpath == "" {
		fmt.Fprintln(os.Stderr,
			"cti-patchtuesday: NOTE FLEET_HOME is not set, so no release manifest "+
				"was written. The synopsis is unaffected; the daily digest will "+
				"keep reporting this release's CVEs alongside it.")
		return
	}
	m := patchtuesday.Manifest{
		Month:     patchtuesday.MonthKey(year, mon),
		WrittenAt: time.Now(),
		CVEs:      d.CVEs,
		QIDs:      report.Exposure.DetectingQIDs,
		Hosts:     report.Exposure.Hosts,
	}
	if err := patchtuesday.WriteManifest(mpath, m); err != nil {
		fmt.Fprintf(os.Stderr,
			"cti-patchtuesday: WARNING could not write %s (%v); the daily digest "+
				"will keep reporting this release's %d CVE(s)\n",
			mpath, err, len(d.CVEs))
		return
	}
	fmt.Fprintf(os.Stderr,
		"cti-patchtuesday: wrote %s (%d CVEs, unsent until --mark-sent)\n",
		filepath.Base(mpath), len(d.CVEs))
}

// sourceFailure is the stderr line for a source that could not be read, ""
// for one that was. Err and URL can carry a publisher's or a scanner's text
// (a listing-page href, a response body), so each is one record on one line
// (Prime threats 14508208, 14508209).
func sourceFailure(s patchtuesday.Source) string {
	switch {
	case s.Err != "" && s.Optional:
		return fmt.Sprintf("cti-patchtuesday: optional source %s not read (%s): %s",
			safelog.Line(s.Name), safelog.Line(s.Err), safelog.Line(s.URL))
	case s.Err != "":
		return fmt.Sprintf("cti-patchtuesday: %s unavailable (%s): %s",
			safelog.Line(s.Name), safelog.Line(s.Err), safelog.Line(s.URL))
	}
	return ""
}

// discoverBleeping finds the article URL. The slug embeds the flaw count
// ("...fixes-966-flaws-2-zero-days"), which is unknowable in advance, so the
// candidate is tried first and the tag listing is the fallback.
func discoverBleeping(ctx context.Context, c *http.Client, year int, mon time.Month) string {
	for _, u := range patchtuesday.BleepingURLCandidates(year, mon) {
		if s := patchtuesday.Fetch(ctx, c, "probe", u); s.Fetched {
			return u
		}
	}
	listing := patchtuesday.Fetch(ctx, c, "probe", patchtuesday.BleepingListing)
	if listing.Fetched {
		if u := patchtuesday.FindBleepingArticle(listing.RawHTML, year, mon); u != "" {
			return u
		}
	}
	// Return the canonical guess anyway: the fetch will fail and say so, which
	// is more useful than an empty URL in the error.
	return patchtuesday.BleepingURLCandidates(year, mon)[0]
}

// correlate maps the release's CVEs to QIDs and asks Qualys what is present.
func correlate(ctx context.Context, d *patchtuesday.Digest,
	r *patchtuesday.Report) (map[int]patchtuesday.DetectionLike, error) {

	// Scanner settings only. This command never touches a mailbox.
	cfg, err := config.LoadVulnLookup()
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	published := d.PublishedQIDs()
	if len(d.CVEs) == 0 && len(published) == 0 {
		return nil, fmt.Errorf("no CVEs and no published QIDs in the sources to correlate")
	}

	q := qualys.New(cfg.QualysBaseURL, cfg.QualysUsername, cfg.QualysPassword,
		cfg.QualysKBCachePath, cfg.QualysKBMaxAge)
	q.SetTagScope(cfg.QualysTagIDs, cfg.QualysTagLabel)

	// A KnowledgeBase that will not load is no longer fatal. The review's own
	// QID list is an independent route to a number, and on the morning after a
	// release it is usually the better one - so losing the mapping degrades the
	// correlation rather than cancelling it.
	kbStale := false
	kb, err := q.LoadOrBuildKBCache(ctx, cfg.QualysKBCachePath)
	if err != nil {
		if len(published) == 0 {
			return nil, fmt.Errorf("KnowledgeBase cache: %w", err)
		}
		fmt.Fprintf(os.Stderr,
			"cti-patchtuesday: KnowledgeBase cache unavailable (%v); correlating on "+
				"the %d QID(s) Qualys published in this month's review instead\n",
			err, len(published))
		kb, kbStale = map[string][]int{}, true
	}
	cveToQIDs := map[string][]int{}
	var allQIDs []int
	for _, cve := range d.CVEs {
		if qids := kb[strings.ToUpper(cve)]; len(qids) > 0 {
			cveToQIDs[strings.ToUpper(cve)] = qids
			allQIDs = append(allQIDs, qids...)
		}
	}
	// Union, not fallback. The two routes overlap but neither contains the
	// other: the mapping covers CVEs Qualys did not put in the QQL, and the
	// QQL covers detections the mapping has not caught up with.
	kbQIDs := len(dedupe(allQIDs))
	allQIDs = append(allQIDs, published...)

	det := map[int]patchtuesday.DetectionLike{}
	// One batched call rather than one per CVE. A Patch Tuesday can carry
	// hundreds of CVEs and thousands of QIDs; per-CVE lookups would take hours
	// and hammer the API.
	if len(allQIDs) == 0 {
		// Attempted, and honestly empty: Summarise records that we looked.
		r.Exposure = patchtuesday.Summarise(d.CVEs, cveToQIDs, published, det, kbStale)
		return det, nil
	}
	for _, chunk := range chunkInts(allQIDs, 300) {
		sums, err := q.HostDetections(ctx, chunk)
		if err != nil {
			return det, fmt.Errorf("host detections: %w", err)
		}
		for qid, s := range sums {
			det[qid] = patchtuesday.DetectionLike{
				QID: s.QID, HostCount: s.HostCount,
				Hosts: s.Hosts, HostsTruncated: s.HostsTruncated,
				// The per-QID risk score and scan date, from the response we
				// are already reading. These replace the Sev5-Sev1 column,
				// which could only be filled from the daily enrich lane's
				// output and so was empty for every CVE the daily had not
				// seen - which, for a Patch Tuesday, is all of them.
				MaxQDS: s.MaxQDS, LastSeen: s.LastSeen,
			}
		}
	}

	r.Exposure = patchtuesday.Summarise(d.CVEs, cveToQIDs, published, det, kbStale)
	r.Patches = buildPatches(r.Exposure, cveToQIDs, det)
	fmt.Fprintf(os.Stderr,
		"cti-patchtuesday: queried %d QID(s) (%d from the KnowledgeBase mapping, "+
			"%d published in the review); %d detection(s) on %d host(s)\n",
		len(r.Exposure.QIDs), kbQIDs, len(published),
		r.Exposure.Detections, r.Exposure.Hosts)
	return det, nil
}

// buildPatches turns the detecting QIDs into table rows.
//
// One row per QID, built from the provider's own per-QID host count. Nothing
// is unioned or summed here, which is what the CVE-keyed version had to do
// and got wrong twice: it merged host lists across a CVE's QIDs and printed
// the length, so a capped list became the host count.
func buildPatches(e patchtuesday.Exposure, cveToQIDs map[string][]int,
	det map[int]patchtuesday.DetectionLike) []patchtuesday.Patch {

	// Invert the CVE->QID map once. Only CVEs in this release are in it, so
	// the attribution stays scoped to the release.
	qidToCVEs := map[int][]string{}
	for cve, qids := range cveToQIDs {
		for _, q := range qids {
			qidToCVEs[q] = append(qidToCVEs[q], cve)
		}
	}
	published := map[int]bool{}
	for _, q := range e.PublishedQIDs {
		published[q] = true
	}

	out := make([]patchtuesday.Patch, 0, len(e.DetectingQIDs))
	for _, q := range e.DetectingQIDs {
		d := det[q]
		cves := qidToCVEs[q]
		sort.Strings(cves)
		p := patchtuesday.Patch{
			QID:       q,
			Hosts:     d.HostCount,
			QDS:       d.MaxQDS,
			LastSeen:  d.LastSeen,
			CVEs:      cves,
			Published: published[q],
			FromKB:    len(cves) > 0,
		}
		// HostCount is the provider's count of distinct hosts, so it is not a
		// floor in itself. The host *list* being truncated is what makes the
		// estate-wide union a floor, and that is recorded on the Exposure,
		// not here - a per-QID count does not become uncertain because a
		// different QID's list was cut off.
		out = append(out, p)
	}
	return out
}

func dedupe(in []int) []int {
	seen := map[int]bool{}
	var out []int
	for _, v := range in {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

func chunkInts(in []int, n int) [][]int {
	uniq := dedupe(in)
	var out [][]int
	for i := 0; i < len(uniq); i += n {
		j := i + n
		if j > len(uniq) {
			j = len(uniq)
		}
		out = append(out, uniq[i:j])
	}
	return out
}

// sameFile reports whether a and b name the same path, compared as cleaned
// absolute names. "" is never the same as anything.
//
// By name only, not by os.Stat and os.SameFile: both paths come from the
// operator and the environment, and the case this guards - run-patchtuesday
// building the manifest's own name - is a name collision. A stat here was
// flagged by gosec as G703 for no gain.
func sameFile(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	aa, errA := filepath.Abs(a)
	bb, errB := filepath.Abs(b)
	return errA == nil && errB == nil && aa == bb
}

// dryRunOverrides are the flags that choose where the lane reads from. The
// orchestrator is granted "--dry-run, any arguments after it", and with these
// a beat steered by a hostile advisory could make the box GET any URL it
// names (a request that can carry data out in its path) or read files from
// any folder the service can see. A dry run of the real sources needs none of
// them; an operator pointing the lane somewhere else runs it by hand without
// --dry-run, or with --out/--text-out to a scratch file.
var dryRunOverrides = []string{"url-msrc", "url-bleeping", "url-qualys", "drop-dir"}

// refuseDryRunOverrides reports an error when --dry-run is combined with a
// source override. --url-msrc none is allowed: it skips a fetch rather than
// redirecting one. A flag counts as given even when its value is empty, so
// "--drop-dir=" cannot slip past as unset.
func refuseDryRunOverrides(fs *flag.FlagSet) error {
	if f := fs.Lookup("dry-run"); f == nil || f.Value.String() != "true" {
		return nil
	}
	var bad []string
	fs.Visit(func(f *flag.Flag) {
		for _, name := range dryRunOverrides {
			if f.Name != name {
				continue
			}
			if name == "url-msrc" && strings.EqualFold(f.Value.String(), "none") {
				continue
			}
			bad = append(bad, "--"+name)
		}
	})
	if len(bad) == 0 {
		return nil
	}
	sort.Strings(bad)
	return fmt.Errorf("--dry-run with %s is refused. A dry run reads the "+
		"standard sources only; run without --dry-run to point the lane at "+
		"another URL or folder", strings.Join(bad, ", "))
}

// refuseDryRunUndone reports an error when --dry-run appears on the command
// line but the parsed value is false. The flag package lets a later
// occurrence win, so "--dry-run --dry-run=false --mark-sent" matches the
// orchestrator's "--dry-run, any arguments after it" grant and is then a real
// run: a manifest marked sent, --json/--out writes to any path, fetches from
// any URL. Every guard below reads the final value, so this one reads the
// arguments.
func refuseDryRunUndone(args []string, dryRun bool) error {
	if dryRun {
		return nil
	}
	for _, a := range args {
		if a == "--" {
			break
		}
		name := strings.TrimLeft(a, "-")
		if i := strings.IndexByte(name, '='); i >= 0 {
			name = name[:i]
		}
		if strings.HasPrefix(a, "-") && name == "dry-run" {
			return fmt.Errorf("%s turns off a --dry-run given earlier; refused, "+
				"because a command that starts as a dry run must stay one", a)
		}
	}
	return nil
}

// writeCount replaces path with n and a newline, 0600.
func writeCount(path string, n int) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := fmt.Fprintf(tmp, "%d\n", n); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}
