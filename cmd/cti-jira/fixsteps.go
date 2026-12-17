package main

import (
	"context"
	"fmt"
	"time"

	"github.com/zany2dmax/cti-agent/internal/config"
	"github.com/zany2dmax/cti-agent/internal/jira"
	"github.com/zany2dmax/cti-agent/internal/safelog"
)

// FIX STEPS FOR TICKETS FILED BEFORE THEM
//
// A CVE ticket filed since fix steps were added carries them in its
// description. One filed before has only hosts and QIDs. --post-fix-steps
// gives each open one the same steps, once, as a comment, with today's host
// CSV, and records that on the ticket (fix_steps_at in its exposure state)
// so it is never posted twice.
//
// A command rather than part of the daily follow-up: it comments on every
// open ticket at once, which is the operator's call to make, and it is a
// one-off. A ticket filed with fix steps is recorded as having them and
// skipped.

// fixStepsComment is the one-off comment: the steps for every detected QID.
func fixStepsComment(f jira.Finding, csvName string, now time.Time) string {
	body := "h3. How to fix\n" +
		"_This ticket was filed before the CTI agent added fix steps to its tickets. " +
		"These are for what the scanner finds today._\n\n"
	body += jira.FixStepsFor(f, nil)
	if csvName != "" {
		body += fmt.Sprintf("Which host needs which fix, with what the scanner found on it: "+
			"the qid, missing_kb and evidence columns of [^%s].\n\n", csvName)
	}
	body += "Reported by the CTI agent on " + now.Format("2006-01-02") + ".\n"
	return body
}

func doPostFixSteps(ctx context.Context, c *jira.Client, cfg config.Config, forReal bool, now time.Time) int {
	look, err := scannerFor(ctx, cfg)
	if err != nil {
		return die("CVE lookup unavailable: %s", safelog.Line(err.Error()))
	}
	if forReal {
		if err := jira.CheckAllowed(cfg.JiraProjectKey, cfg.JiraAllowCreate); err != nil {
			return die("%s", safelog.Line(err.Error()))
		}
	}
	issues, err := c.Search(ctx, followUpJQL(cfg.JiraProjectKey), followUpMax)
	if err != nil {
		return die("searching for the fleet's tickets: %s", safelog.Line(err.Error()))
	}
	var posted, skipped int
	for _, issue := range issues {
		cve := cveFromLabels(issue.Fields.Labels)
		if cve == "" || cve == testCVE || issue.IsDone() {
			continue
		}
		key := issue.Key
		prev, found := storedState(ctx, c, key, cve)
		if found && !prev.FixStepsAt.IsZero() {
			logf("%s (%s): fix steps already on the ticket (%s) - skipped",
				key, cve, prev.FixStepsAt.Format("2006-01-02"))
			skipped++
			continue
		}
		res, err := look(ctx, cve)
		if ok, why := followUpVerdict(res, err); !ok {
			logf("%s (%s): %s - skipped", key, cve, safelog.Line(why))
			skipped++
			continue
		}
		f := findingFromLookup(cve, res)
		if f.Count() == 0 {
			logf("%s (%s): no detections remain - nothing to fix, skipped", key, cve)
			skipped++
			continue
		}
		if !f.HasFixSteps() {
			logf("%s (%s): the scanner gave no fix records or evidence - skipped", key, cve)
			skipped++
			continue
		}
		csvName := jira.CSVName(f.CVE, now)
		comment := fixStepsComment(f, csvName, now)
		if !forReal {
			logf("DRY RUN %s (%s): WOULD COMMENT with fix steps for %d QID(s) on %d host(s):",
				key, cve, len(f.QIDs), f.Count())
			fmt.Println("----- " + key + " -----")
			fmt.Println(comment)
			posted++
			continue
		}
		csvBody, err := jira.HostCSV(f)
		if err != nil {
			logf("WARNING: %s: building the host CSV: %s - skipped", key, safelog.Line(err.Error()))
			skipped++
			continue
		}
		if err := c.AddComment(ctx, key, comment); err != nil {
			logf("WARNING: %s: commenting: %s", key, safelog.Line(err.Error()))
			skipped++
			continue
		}
		if len(f.Hosts) > 0 {
			if err := c.Attach(ctx, key, csvName, csvBody); err != nil {
				logf("WARNING: %s: fix steps posted but the CSV did not attach: %s",
					key, safelog.Line(err.Error()))
			}
		}
		// Only the record that the steps were posted, and the QIDs they were
		// for. The stored host set stays what IT was last told by the daily
		// follow-up, which compares against it.
		var st jira.ExposureState
		if found {
			st = *prev
		} else {
			st = jira.StateFrom(f, key, now)
			st.LastReportedAt = now
		}
		st.QIDs, st.QIDsDetected = f.QIDs, true
		st.FixStepsAt = now
		if err := c.SetProperty(ctx, key, jira.PropertyKey, st); err != nil {
			logf("WARNING: %s: fix steps posted but not recorded - a second run would "+
				"post them again: %s", key, safelog.Line(err.Error()))
		}
		logf("%s (%s): posted fix steps for %d QID(s) on %d host(s)", key, cve, len(f.QIDs), f.Count())
		posted++
	}
	verb := "posted"
	if !forReal {
		verb = "would post"
	}
	logf("fix steps: %s on %d ticket(s), %d skipped", verb, posted, skipped)
	return exitOK
}
