package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"time"

	"github.com/zany2dmax/cti-agent/internal/config"
	"github.com/zany2dmax/cti-agent/internal/layout"
	"github.com/zany2dmax/cti-agent/internal/safelog"
	"github.com/zany2dmax/cti-agent/internal/vmscan"
)

// slaSettings names each severity's SLA and ticket-age settings. They are
// spelled out here, in the vmscan lane's own program, so the settings
// manifest files them under vmscan.env.
var slaSettings = map[int][2]string{
	5: {"VMSCAN_SLA_DAYS_SEV5", "VMSCAN_TICKET_AFTER_SEV5"},
	4: {"VMSCAN_SLA_DAYS_SEV4", "VMSCAN_TICKET_AFTER_SEV4"},
	3: {"VMSCAN_SLA_DAYS_SEV3", "VMSCAN_TICKET_AFTER_SEV3"},
}

// kbBatch is how many QIDs one KnowledgeBase call asks for.
const kbBatch = 100

// slaGroupsPath is the operator's groups file: VMSCAN_SLA_GROUPS_FILE, or
// vmsla-groups.txt in the config directory.
func slaGroupsPath() string {
	if p := strings.TrimSpace(os.Getenv("VMSCAN_SLA_GROUPS_FILE")); p != "" {
		return p
	}
	return layout.Conf("vmsla-groups.txt")
}

// doSLAExplain runs --sla-explain: read the detections (all, for ages; then
// with the superseded filter, for the current fixes), judge them against the
// SLA settings, group the overdue ones into fixes and print every group, the
// ones a ticket would be filed for first. Read-only. Prints QIDs, titles and
// host counts, never a host. Exit 1 when anything was not read in full: a
// partial read must never look like the estate, and the ticket step will hold
// on the same condition.
func doSLAExplain(cfg config.Config) int {
	pol, err := vmscan.ParseSLAPolicy(slaSettings, os.Getenv)
	if err != nil {
		logf("config : %s", safelog.Line(err.Error()))
		return exitUsage
	}
	if cfg.QualysBaseURL == "" || cfg.QualysUsername == "" {
		return die("QUALYS_BASE_URL and QUALYS_USERNAME are not set")
	}
	rules, rulesLine, err := loadGroupRules(slaGroupsPath())
	if err != nil {
		return die("%s", safelog.Line(err.Error()))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Minute)
	defer cancel()
	now := time.Now().UTC()
	w := os.Stdout
	include := vmscan.ParseTagList(os.Getenv("VMSCAN_SLA_TAGS_INCLUDE"))
	exclude := vmscan.ParseTagList(os.Getenv("VMSCAN_SLA_TAGS_EXCLUDE"))
	scope := "every asset (VMSCAN_SLA_TAGS_INCLUDE and _EXCLUDE are not set)"
	if len(include)+len(exclude) > 0 {
		scope = fmt.Sprintf("assets tagged %s, not %s", tagWords(include, "all of"), tagWords(exclude, "any of"))
	}
	sevs := pol.Severities()
	book := vmscan.NewSLABook(now, pol)
	failed := false
	read := func(superseded bool, each func([]vmscan.Detection)) string {
		pages, complete, err := fetchDets(ctx, cfg.QualysBaseURL, cfg.QualysUsername, cfg.QualysPassword,
			vmscan.DetectionQuery{Severities: sevs, FilterSuperseded: superseded,
				TagsInclude: include, TagsExclude: exclude}, each)
		switch {
		case err != nil:
			failed = true
			return "NOT READ: " + safelog.Line(err.Error())
		case !complete:
			failed = true
			return fmt.Sprintf("%d page(s), INCOMPLETE - a later page failed", pages)
		default:
			return fmt.Sprintf("%d page(s), complete", pages)
		}
	}

	_, _ = fmt.Fprintf(w, "SLA explain %s: confirmed open detections (New/Active/Re-Opened), severities %s\n",
		now.Format("2006-01-02"), joinInts(sevs))
	_, _ = fmt.Fprintf(w, "scope: %s\n", scope)
	_, _ = fmt.Fprintf(w, "policy: %s\n", policyWords(pol))
	_, _ = fmt.Fprintf(w, "groups file: %s\n", rulesLine)

	logf("explain: reading detections for their ages (no superseded filter)")
	_, _ = fmt.Fprintf(w, "detections, for ages: %s\n", read(false, book.AddAll))
	if !failed {
		logf("explain: reading again with filter_superseded_qids=1, for the current fixes")
		_, _ = fmt.Fprintf(w, "detections, superseded filter (current fixes): %s\n", read(true, book.AddCurrent))
	}
	if failed {
		_, _ = fmt.Fprintln(w, "\nHOLD: the detections were not read in full, so nothing is judged. No ticket would be filed or changed.")
		return exitErr
	}
	if n := book.Skipped; n.Potential+n.NoDate > 0 {
		_, _ = fmt.Fprintf(w, "left out: %d not Confirmed, %d with no first-found date\n", n.Potential, n.NoDate)
	}

	_, _ = fmt.Fprintln(w, "\nBy severity (detections; hosts):")
	_, _ = fmt.Fprintf(w, "  %-4s %4s %8s %9s %7s  %-12s %9s %7s\n", "sev", "SLA", "open", "overdue", "hosts", "tickets", "past", "hosts")
	for _, s := range book.Summary() {
		after := "not yet"
		if s.TicketAfter > 0 {
			after = fmt.Sprintf("after %dd", s.TicketAfter)
		}
		_, _ = fmt.Fprintf(w, "  %-4d %3dd %8d %9d %7d  %-12s %9d %7d\n",
			s.Sev, s.Days, s.Open, s.Overdue, s.OverdueHosts, after, s.Ticket, s.TicketHosts)
	}

	qids := book.OverdueQIDs()
	logf("explain: looking up %d overdue QIDs in the KnowledgeBase", len(qids))
	kb, err := fetchKBAll(ctx, cfg, qids)
	if err != nil {
		_, _ = fmt.Fprintf(w, "\nKnowledgeBase: NOT READ: %s\n", safelog.Line(err.Error()))
		_, _ = fmt.Fprintln(w, "HOLD: without it the QIDs cannot be grouped. No ticket would be filed or changed.")
		return exitErr
	}
	groups := book.Groups(kb, rules)
	writeGroups(w, groups)
	logf("explain: done")
	return exitOK
}

// loadGroupRules reads the groups file. A missing file is no rules; one that
// cannot be read is an error, since the grouping would silently change.
func loadGroupRules(path string) (vmscan.GroupRules, string, error) {
	// #nosec G304 G703 -- the operator's own groups file, root-owned, named in the settings.
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		r, _ := vmscan.ParseGroupRules("")
		return r, safelog.Line(path) + " (none)", nil
	}
	if err != nil {
		return vmscan.GroupRules{}, "", fmt.Errorf("the groups file %s could not be read: %v", path, err)
	}
	r, problems := vmscan.ParseGroupRules(string(b))
	for _, p := range problems {
		logf("warn   : %s: %s", safelog.Line(path), safelog.Line(p))
	}
	line := fmt.Sprintf("%s (%d QIDs placed", safelog.Line(path), r.Len())
	if len(problems) > 0 {
		line += fmt.Sprintf(", %d line(s) skipped - see the warnings", len(problems))
	}
	return r, line + ")", nil
}

// fetchKBAll looks qids up in batches. Any failed batch fails the lot.
func fetchKBAll(ctx context.Context, cfg config.Config, qids []int) ([]vmscan.KBVuln, error) {
	var all []vmscan.KBVuln
	for i := 0; i < len(qids); i += kbBatch {
		end := i + kbBatch
		if end > len(qids) {
			end = len(qids)
		}
		v, _, err := fetchKB(ctx, cfg.QualysBaseURL, cfg.QualysUsername, cfg.QualysPassword, qids[i:end])
		if err != nil {
			return nil, err
		}
		all = append(all, v...)
	}
	return all, nil
}

func policyWords(p vmscan.SLAPolicy) string {
	var parts []string
	for _, s := range p.Severities() {
		t := "no tickets yet"
		if a, ok := p.TicketAfter[s]; ok {
			t = fmt.Sprintf("tickets after %d days", a)
		}
		parts = append(parts, fmt.Sprintf("sev%d SLA %d days, %s", s, p.Days[s], t))
	}
	return strings.Join(parts, "; ")
}

// groupWhat names a group for a person: its software, or its one QID's title.
func groupWhat(g vmscan.SLAGroup) string {
	switch g.How {
	case vmscan.HowSoftware, vmscan.HowMonthly:
		if len(g.QIDs) > 0 {
			return strings.Join(g.QIDs[0].Software, ", ")
		}
	case vmscan.HowFile:
		if len(g.QIDs) > 1 || !strings.HasPrefix(g.Slug, "qid-") {
			return g.Slug
		}
	}
	if len(g.QIDs) > 0 && g.QIDs[0].Title != "" {
		return g.QIDs[0].Title
	}
	return "(no KnowledgeBase title)"
}

func writeGroups(w io.Writer, groups []vmscan.SLAGroup) {
	var tick, rest []vmscan.SLAGroup
	for _, g := range groups {
		if g.Ticketed() {
			tick = append(tick, g)
		} else {
			rest = append(rest, g)
		}
	}
	_, _ = fmt.Fprintf(w, "\nFix groups: %d overdue, %d would get a ticket now.\n", len(groups), len(tick))

	_, _ = fmt.Fprintf(w, "\nWould get a ticket (%d), highest severity and most hosts first:\n", len(tick))
	if len(tick) == 0 {
		_, _ = fmt.Fprintln(w, "  none")
	}
	for i, g := range tick {
		_, _ = fmt.Fprintf(w, "\n  %d. %s  [sev %d, %s]\n", i+1, safelog.Line(g.Slug), g.Sev, g.How)
		_, _ = fmt.Fprintf(w, "     %s\n", clip(safelog.Line(groupWhat(g)), 100))
		_, _ = fmt.Fprintf(w, "     hosts past the ticket age %d; overdue %d; oldest %d days; %d QID(s)\n",
			len(g.TicketHosts), len(g.OverdueHosts), g.OldestDays, len(g.QIDs))
		for _, q := range g.QIDs {
			cur := " "
			if q.Current {
				cur = "*"
			}
			_, _ = fmt.Fprintf(w, "     %s %-8d sev %d  hosts %5d (ticket %5d)  %s\n", cur, q.QID, q.Sev,
				q.OverdueHosts, q.TicketHosts, clip(safelog.Line(q.Title), 80))
		}
	}
	if len(tick) > 0 {
		_, _ = fmt.Fprintln(w, "\n  * still current with the superseded filter on: the fix to install.")
	}

	_, _ = fmt.Fprintf(w, "\nOverdue, under the ticket age (%d groups):\n", len(rest))
	if len(rest) == 0 {
		_, _ = fmt.Fprintln(w, "  none")
		return
	}
	_, _ = fmt.Fprintf(w, "  %-3s %6s %6s %4s  %-40s %s\n", "sev", "hosts", "oldest", "QIDs", "group", "what")
	for _, g := range rest {
		_, _ = fmt.Fprintf(w, "  %-3d %6d %5dd %4d  %-40s %s\n", g.Sev, len(g.OverdueHosts), g.OldestDays,
			len(g.QIDs), clip(safelog.Line(g.Slug), 40), clip(safelog.Line(groupWhat(g)), 70))
	}
}
