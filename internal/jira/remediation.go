package jira

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// HOW TO FIX IT
//
// The ticket's fix steps come from two places in the scanner, both carried on
// the Finding:
//
//   - Fixes: the KnowledgeBase record of each detected QID - title, solution
//     text, whether there is a patch, and the vendor's references with their
//     links. The link is usually the fix document; the solution text is often
//     no more than "refer to the vendor advisory".
//   - Evidence: what the scanner saw on each host. For Windows and .NET it
//     names the exact KB the host is missing, with installed and required
//     versions, so the ticket can say "KB5143583: 9 hosts, KB5143581: 7"
//     instead of a list of every KB for every Windows build.
//
// The text is the scanner's and the vendor's own. Nothing here writes a fix
// step of its own: a made-up KB number on a ticket IT acts on is worse than a
// link.

// Fix is one QID's fix record. Mirrors vulnlookup.Fix: this package does not
// import the lookup's types (see Finding).
type Fix struct {
	QID       string
	Title     string
	Solution  string
	Patchable string // "1", "0", or "" when the scanner does not say
	Refs      []Ref
	Software  []string
}

// Ref is one vendor identifier and its link (empty when there is none).
type Ref struct {
	ID  string
	URL string
}

// MaxFixesShown is how many QIDs get a full fix block in a description. The
// rest get one line each; the CSV has every host's QID and evidence. Seven
// open tickets had one or two detected QIDs each (2026-12-17), so this is a
// bound, not a squeeze.
const MaxFixesShown = 5

// maxKBRows bounds the KB table of one fix.
const maxKBRows = 10

// maxVersionsShown is how many distinct "what was found" lines a fix without
// KBs shows.
const maxVersionsShown = 3

var (
	missingKBRE   = regexp.MustCompile(`(?i)Missing (?:Hot)?Patch/KB:\s*(KB\d{6,8})`)
	notInstallRE  = regexp.MustCompile(`(?i)\b(KB\d{6,8}) is not installed`)
	installedRE   = regexp.MustCompile(`(?i)Installed Version:\s*(\S+)`)
	requiredRE    = regexp.MustCompile(`(?i)Required Version:\s*(\S+)`)
	fileRE        = regexp.MustCompile(`(?i)File:\s*(\S+)`)
	versionIsRE   = regexp.MustCompile(`(?im)^(.+?)\s+Version is\s+(\S+)`)
	headerRE      = regexp.MustCompile(`^[A-Za-z]+( [A-Za-z]+)+$`)
	regKeyRE      = regexp.MustCompile(`(?i)\bHK(?:LM|CU|EY_[A-Z_]+)\\\S*`)
	kbLinkRE      = regexp.MustCompile(`(?i)\b(KB\d{6,8}) \((https?://[^\s)]+)\)`)
	pathSepRE     = regexp.MustCompile(`[\\/]`)
	wikiControlRE = regexp.MustCompile(`\{noformat\}`)
)

// MissingKBs are the KB numbers a RESULTS text says the host is missing, in
// the order it names them.
func MissingKBs(evidence string) []string {
	var out []string
	seen := map[string]bool{}
	for _, re := range []*regexp.Regexp{missingKBRE, notInstallRE} {
		for _, m := range re.FindAllStringSubmatch(evidence, -1) {
			kb := strings.ToUpper(m[1])
			if !seen[kb] {
				seen[kb] = true
				out = append(out, kb)
			}
		}
	}
	return out
}

// evidenceExample is one short line saying what was found: "iisutil.dll
// 10.0.19041.5737 -> 10.0.19041.7943", "vmtoolsd.exe 12.1.5.39265", or the
// first line of the text.
func evidenceExample(e string) string {
	file := ""
	if m := fileRE.FindStringSubmatch(e); m != nil {
		file = baseName(m[1])
	}
	if in := installedRE.FindStringSubmatch(e); in != nil {
		s := in[1]
		if req := requiredRE.FindStringSubmatch(e); req != nil {
			s += " -> " + req[1]
		}
		if file != "" {
			s = file + " " + s
		}
		return s
	}
	if m := versionIsRE.FindStringSubmatch(e); m != nil {
		return baseName(m[1]) + " " + m[2]
	}
	lines := strings.Split(e, "\n")
	line := strings.TrimSpace(lines[0])
	// A table: a header of words ("DisplayName DisplayVersion Key InstallPath
	// Publisher"), then rows. The first row says what was found.
	if headerRE.MatchString(line) && len(lines) > 1 {
		line = strings.TrimSpace(lines[1])
	}
	// Registry keys are long and say nothing a person acts on.
	line = strings.Join(strings.Fields(regKeyRE.ReplaceAllString(line, "")), " ")
	return truncateRunes(line, 120)
}

func baseName(p string) string {
	parts := pathSepRE.Split(p, -1)
	return parts[len(parts)-1]
}

func truncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "..."
}

// hostsFor returns the hosts that have qid, sorted.
func (f Finding) hostsFor(qid string) []string {
	var out []string
	for h, ids := range f.HostQIDs {
		for _, id := range ids {
			if id == qid {
				out = append(out, h)
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

// fixOrder is the detected QIDs, most hosts first, then by QID.
func (f Finding) fixOrder(only []string) []string {
	ids := only
	if ids == nil {
		ids = f.QIDs
	}
	ids = append([]string(nil), ids...)
	n := map[string]int{}
	for _, q := range ids {
		n[q] = len(f.hostsFor(q))
	}
	sort.SliceStable(ids, func(i, j int) bool {
		if n[ids[i]] != n[ids[j]] {
			return n[ids[i]] > n[ids[j]]
		}
		a, _ := strconv.Atoi(ids[i])
		b, _ := strconv.Atoi(ids[j])
		return a < b
	})
	return ids
}

// HasFixSteps reports whether there is anything to put under "How to fix".
func (f Finding) HasFixSteps() bool {
	return f.QIDsDetected && len(f.QIDs) > 0 && (len(f.Fixes) > 0 || len(f.Evidence) > 0 ||
		strings.TrimSpace(f.KEVAction) != "")
}

// FixSection is the "How to fix" section of a description, in wiki markup.
// Only for detected QIDs: without them the ticket would be fixing the whole
// KnowledgeBase. Empty when there is nothing to say.
func FixSection(f Finding, csvName string) string {
	if !f.QIDsDetected || len(f.QIDs) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("h3. How to fix\n")
	if a := strings.TrimSpace(f.KEVAction); a != "" && f.KEV {
		b.WriteString("*CISA required action:* " + wikiInline(a) + "\n\n")
	}
	if len(f.Fixes) == 0 && len(f.Evidence) == 0 {
		b.WriteString("The scanner's fix records could not be read this run. ")
		b.WriteString("Look the QIDs above up in the Qualys console.\n\n")
		return b.String()
	}
	writeFixes(&b, f, f.fixOrder(nil))
	if csvName != "" {
		_, _ = fmt.Fprintf(&b, "Which host needs which fix, with what the scanner found on it: "+
			"the qid, missing_kb and evidence columns of [^%s].\n\n", csvName)
	}
	return b.String()
}

// FixStepsFor is the fix blocks for some QIDs only, for a comment: a newly
// detected QID, or the one-off fix-steps comment on an older ticket.
func FixStepsFor(f Finding, qids []string) string {
	var b strings.Builder
	writeFixes(&b, f, f.fixOrder(qids))
	return b.String()
}

func writeFixes(b *strings.Builder, f Finding, order []string) {
	total := len(order)
	for i, q := range order {
		hosts := f.hostsFor(q)
		fx, haveFix := f.Fixes[q]
		title := strings.TrimSpace(fx.Title)
		if title == "" {
			title = "QID " + q
		}
		if i >= MaxFixesShown {
			if i == MaxFixesShown {
				_, _ = fmt.Fprintf(b, "*%d more QID(s), each in the CSV:*\n", total-MaxFixesShown)
			}
			_, _ = fmt.Fprintf(b, "* QID %s, %d host(s): %s\n", wikiInline(q), len(hosts), wikiInline(title))
			if i == total-1 {
				b.WriteString("\n")
			}
			continue
		}
		if total > 1 {
			_, _ = fmt.Fprintf(b, "*Fix %d of %d: %s*  (QID %s, %d host(s))\n", i+1, total, wikiInline(title), wikiInline(q), len(hosts))
		} else {
			_, _ = fmt.Fprintf(b, "*%s*  (QID %s, %d host(s))\n", wikiInline(title), wikiInline(q), len(hosts))
		}
		if haveFix && fx.Patchable == "0" {
			b.WriteString("*No vendor patch: mitigate or retire.* The scanner says there is no patch for this one.\n")
		}
		kbTable := writeKBTable(b, f, q, hosts, kbLinks(fx))
		refs := fx.Refs
		if kbTable {
			// The KBs our hosts need are in the table, linked. The rest of
			// the KB references are for Windows versions we don't run.
			refs = nil
			for _, r := range fx.Refs {
				if !kbIDRE.MatchString(strings.TrimSpace(r.ID)) {
					refs = append(refs, r)
				}
			}
		}
		if haveFix && len(refs) > 0 {
			b.WriteString("Vendor: ")
			for j, r := range refs {
				if j > 0 {
					b.WriteString(", ")
				}
				if j == 8 {
					_, _ = fmt.Fprintf(b, "and %d more", len(refs)-8)
					break
				}
				if r.URL != "" {
					b.WriteString("[" + linkText(r.ID) + "|" + r.URL + "]")
				} else {
					b.WriteString(wikiInline(r.ID))
				}
			}
			b.WriteString("\n")
		}
		switch {
		case haveFix && kbTable && strings.TrimSpace(fx.Solution) != "":
			// For Windows the solution is the list of every KB for every
			// Windows version, twice. The table has the ones our hosts need.
			b.WriteString("_Qualys's solution lists the update for every Windows version; " +
				"the table has the ones our hosts need._\n")
		case haveFix && strings.TrimSpace(fx.Solution) != "":
			b.WriteString("Qualys's solution:\n{noformat}\n")
			b.WriteString(wikiControlRE.ReplaceAllString(fx.Solution, "(noformat)"))
			b.WriteString("\n{noformat}\n")
		}
		if !haveFix {
			b.WriteString("_The scanner's fix record for this QID could not be read this run._\n")
		}
		b.WriteString("\n")
	}
}

var kbIDRE = regexp.MustCompile(`(?i)^KB\d{6,8}$`)

// kbLinks is each KB's link, from the fix record's references or from
// "KB5143583 (https://...)" in its solution text: Qualys's own links, never
// one built here.
func kbLinks(fx Fix) map[string]string {
	out := map[string]string{}
	for _, m := range kbLinkRE.FindAllStringSubmatch(fx.Solution, -1) {
		out[strings.ToUpper(m[1])] = safeURL(m[2])
	}
	for _, r := range fx.Refs {
		if id := strings.ToUpper(strings.TrimSpace(r.ID)); kbIDRE.MatchString(id) && r.URL != "" {
			out[id] = safeURL(r.URL)
		}
	}
	return out
}

// safeURL keeps a link only if nothing in it can end a wiki-markup link.
func safeURL(u string) string {
	if strings.ContainsAny(u, " |[]{}\n\r\t") ||
		(!strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://")) {
		return ""
	}
	return u
}

// writeKBTable groups the hosts with qid by the KB each is missing, or, when
// the scanner names no KB, lists the commonest things it found. It reports
// whether it wrote a KB table.
func writeKBTable(b *strings.Builder, f Finding, qid string, hosts []string, links map[string]string) bool {
	type row struct {
		kb      string
		n       int
		example string
	}
	byKB := map[string]*row{}
	versions := map[string]int{}
	for _, h := range hosts {
		e := f.Evidence[h][qid]
		if e == "" {
			continue
		}
		kbs := MissingKBs(e)
		if len(kbs) == 0 {
			versions[evidenceExample(e)]++
			continue
		}
		for _, kb := range kbs {
			r := byKB[kb]
			if r == nil {
				r = &row{kb: kb, example: evidenceExample(e)}
				byKB[kb] = r
			}
			r.n++
		}
	}
	if len(byKB) > 0 {
		rows := make([]*row, 0, len(byKB))
		for _, r := range byKB {
			rows = append(rows, r)
		}
		sort.Slice(rows, func(i, j int) bool {
			if rows[i].n != rows[j].n {
				return rows[i].n > rows[j].n
			}
			return rows[i].kb < rows[j].kb
		})
		b.WriteString("Install the update each host is missing (from what the scanner found on it):\n")
		b.WriteString("||KB||Hosts||Example from one host||\n")
		for i, r := range rows {
			if i == maxKBRows {
				_, _ = fmt.Fprintf(b, "|%d more KBs|in the CSV| |\n", len(rows)-maxKBRows)
				break
			}
			kb := cell(r.kb)
			if u := links[r.kb]; u != "" {
				kb = "[" + r.kb + "|" + u + "]"
			}
			b.WriteString("|" + kb + "|" + strconv.Itoa(r.n) + "|" + cell(r.example) + "|\n")
		}
	}
	if len(versions) > 0 {
		type v struct {
			s string
			n int
		}
		var vs []v
		for s, n := range versions {
			vs = append(vs, v{s, n})
		}
		sort.Slice(vs, func(i, j int) bool {
			if vs[i].n != vs[j].n {
				return vs[i].n > vs[j].n
			}
			return vs[i].s < vs[j].s
		})
		b.WriteString("What the scanner found:\n")
		for i, x := range vs {
			if i == maxVersionsShown {
				_, _ = fmt.Fprintf(b, "* ...and %d other(s), in the CSV\n", len(vs)-maxVersionsShown)
				break
			}
			_, _ = fmt.Fprintf(b, "* %s (%d host(s))\n", wikiInline(x.s), x.n)
		}
	}
	return len(byKB) > 0
}

// wikiInline makes scanner text safe on one line of wiki markup: one line, and
// the characters that start links, macros and table cells escaped.
func wikiInline(s string) string {
	s = cell(s)
	for _, c := range []string{"[", "]", "{", "}"} {
		s = strings.ReplaceAll(s, c, "\\"+c)
	}
	return s
}

// linkText is the text of a [text|url] link: no character that ends it.
func linkText(s string) string {
	return strings.NewReplacer("|", " ", "[", "(", "]", ")", "{", "(", "}", ")", "\n", " ").Replace(strings.TrimSpace(s))
}
