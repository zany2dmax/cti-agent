package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/zany2dmax/cti-agent/internal/config"
	"github.com/zany2dmax/cti-agent/internal/safelog"
	"github.com/zany2dmax/cti-agent/internal/vmscan"
)

// parseSeverities reads --sla-severities: comma-separated 1-5, no repeats.
func parseSeverities(v string) ([]int, error) {
	var out []int
	seen := map[int]bool{}
	for _, f := range strings.Split(v, ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		n, err := strconv.Atoi(f)
		if err != nil || n < 1 || n > 5 {
			return nil, fmt.Errorf("--sla-severities: %q is not a severity 1-5", f)
		}
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("--sla-severities: no severity given")
	}
	sort.Ints(out)
	return out, nil
}

// doSLAProbe runs --sla-probe: two read-only passes over the detections (all,
// then with superseded QIDs filtered out) and one KnowledgeBase lookup, and
// prints counts to stdout. Exit 1 when a pass could not be read in full, so a
// floor is never mistaken for the estate.
func doSLAProbe(cfg config.Config, sevFlag string, kbN int) int {
	sevs, err := parseSeverities(sevFlag)
	if err != nil {
		logf("usage  : %s", err)
		return exitUsage
	}
	if kbN < 0 || kbN > 200 {
		logf("usage  : --sla-kb must be 0-200")
		return exitUsage
	}
	if cfg.QualysBaseURL == "" || cfg.QualysUsername == "" {
		return die("QUALYS_BASE_URL and QUALYS_USERNAME are not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Minute)
	defer cancel()
	now := time.Now().UTC()
	w := os.Stdout
	failed := false
	include := vmscan.ParseTagList(os.Getenv("VMSCAN_SLA_TAGS_INCLUDE"))
	exclude := vmscan.ParseTagList(os.Getenv("VMSCAN_SLA_TAGS_EXCLUDE"))
	scope := "every asset (VMSCAN_SLA_TAGS_INCLUDE and _EXCLUDE are not set)"
	if len(include)+len(exclude) > 0 {
		scope = fmt.Sprintf("assets tagged %s, not %s", tagWords(include, "all of"), tagWords(exclude, "any of"))
	}

	pass := func(superseded bool) (*vmscan.SLAProbe, string) {
		p := vmscan.NewSLAProbe(now)
		pages, complete, err := fetchDets(ctx, cfg.QualysBaseURL, cfg.QualysUsername, cfg.QualysPassword,
			vmscan.DetectionQuery{Severities: sevs, FilterSuperseded: superseded,
				TagsInclude: include, TagsExclude: exclude}, p.Add)
		switch {
		case err != nil:
			failed = true
			return nil, "not read: " + safelog.Line(err.Error())
		case !complete:
			failed = true
			return p, fmt.Sprintf("%d page(s), INCOMPLETE - a later page failed; these are floors", pages)
		default:
			return p, fmt.Sprintf("%d page(s), complete", pages)
		}
	}

	logf("probe  : reading confirmed open detections, severities %s", joinInts(sevs))
	all, status := pass(false)
	_, _ = fmt.Fprintf(w, "SLA probe %s: confirmed detections, status New/Active/Re-Opened, severities %s\n",
		now.Format("2006-01-02"), joinInts(sevs))
	_, _ = fmt.Fprintf(w, "scope: %s\n", scope)
	_, _ = fmt.Fprintf(w, "detections read: %s\n", status)
	if all == nil {
		return exitErr
	}
	writeProbe(w, all)

	logf("probe  : reading again with filter_superseded_qids=1")
	filtered, fstatus := pass(true)
	_, _ = fmt.Fprintf(w, "\nWith Qualys's superseded-QID filter (filter_superseded_qids=1): %s\n", fstatus)
	if filtered != nil {
		gone := all.Total - filtered.Total
		pct := 0.0
		if all.Total > 0 {
			pct = 100 * float64(gone) / float64(all.Total)
		}
		_, _ = fmt.Fprintf(w, "  detections %d (%d fewer, %.1f%%), QIDs %d (was %d), hosts %d (was %d)\n",
			filtered.Total, gone, pct, filtered.QIDs(), all.QIDs(), len(filtered.Hosts), len(all.Hosts))
		writeSevTable(w, filtered)
	}

	if kbN > 0 {
		top := all.TopQIDs(kbN)
		qids := make([]int, len(top))
		for i, t := range top {
			qids[i] = t.QID
		}
		_, _ = fmt.Fprintf(w, "\nKnowledgeBase, the %d most widespread QIDs:\n", len(top))
		if len(qids) == 0 {
			_, _ = fmt.Fprintln(w, "  none")
		} else if vulns, paths, err := fetchKB(ctx, cfg.QualysBaseURL, cfg.QualysUsername, cfg.QualysPassword, qids); err != nil {
			failed = true
			_, _ = fmt.Fprintf(w, "  not read: %s\n", safelog.Line(err.Error()))
		} else {
			writeKB(w, top, vulns, paths)
		}
	}
	if failed {
		logf("probe  : something was not read in full - see the output")
		return exitErr
	}
	logf("probe  : done")
	return exitOK
}

func writeProbe(w io.Writer, p *vmscan.SLAProbe) {
	_, _ = fmt.Fprintf(w, "hosts %d, detections %d, distinct QIDs %d\n", len(p.Hosts), p.Total, p.QIDs())
	_, _ = fmt.Fprintf(w, "by status: %s\n", countList(p.ByStatus))
	_, _ = fmt.Fprintf(w, "by type:   %s\n", countList(p.ByType))
	_, _ = fmt.Fprintln(w, "\nDetections by severity and days since first found:")
	writeSevTable(w, p)
}

func writeSevTable(w io.Writer, p *vmscan.SLAProbe) {
	_, _ = fmt.Fprintf(w, "  %-4s %10s %7s", "sev", "detections", "QIDs")
	for _, b := range vmscan.AgeBands {
		_, _ = fmt.Fprintf(w, " %8s", b.Label)
	}
	_, _ = fmt.Fprintf(w, " %8s\n", "no-date")
	var sevs []int
	for s := range p.BySev {
		sevs = append(sevs, s)
	}
	sort.Sort(sort.Reverse(sort.IntSlice(sevs)))
	for _, s := range sevs {
		st := p.BySev[s]
		_, _ = fmt.Fprintf(w, "  %-4d %10d %7d", s, st.Detections, len(st.QIDHosts))
		for _, n := range st.Bands {
			_, _ = fmt.Fprintf(w, " %8d", n)
		}
		_, _ = fmt.Fprintf(w, " %8d\n", st.NoDate)
	}
}

func writeKB(w io.Writer, top []vmscan.QIDCount, vulns []vmscan.KBVuln, paths map[string]int) {
	byQID := map[int]vmscan.KBVuln{}
	for _, v := range vulns {
		byQID[v.QID] = v
	}
	_, _ = fmt.Fprintf(w, "  %-8s %3s %6s %-5s %-28s %-24s %s\n", "QID", "sev", "hosts", "patch", "software", "vendor refs", "title")
	for _, t := range top {
		v, ok := byQID[t.QID]
		if !ok {
			_, _ = fmt.Fprintf(w, "  %-8d %3d %6d (not in the KnowledgeBase answer)\n", t.QID, t.Severity, t.Hosts)
			continue
		}
		_, _ = fmt.Fprintf(w, "  %-8d %3d %6d %-5s %-28s %-24s %s\n", t.QID, t.Severity, t.Hosts,
			v.Patchable, clip(safelog.Line(strings.Join(v.Software, ",")), 28),
			clip(strings.Join(v.VendorRefs, ","), 24), clip(safelog.Line(v.Title), 70))
		if len(v.Superseded) > 0 {
			_, _ = fmt.Fprintf(w, "  %-8s supersedence: %s\n", "", clip(safelog.Line(strings.Join(v.Superseded, "; ")), 100))
		}
	}
	_, _ = fmt.Fprintf(w, "\nKnowledgeBase fields present (entries carrying each, of %d):\n", len(vulns))
	var keys []string
	for k := range paths {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		_, _ = fmt.Fprintf(w, "  %4d  %s\n", paths[k], k)
	}
}

func countList(m map[string]int) string {
	var keys []string
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		name := k
		if name == "" {
			name = "(blank)"
		}
		parts[i] = fmt.Sprintf("%s %d", safelog.Line(name), m[k])
	}
	return strings.Join(parts, ", ")
}

func joinInts(v []int) string {
	s := make([]string, len(v))
	for i, n := range v {
		s[i] = strconv.Itoa(n)
	}
	return strings.Join(s, ",")
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

// tagWords names a tag list for the scope line: "none" when empty.
func tagWords(tags []string, how string) string {
	if len(tags) == 0 {
		return "none"
	}
	return how + " " + strings.Join(tags, ", ")
}
