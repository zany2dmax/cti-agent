package live

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/zany2dmax/cti-agent/internal/assess/deck"
	"github.com/zany2dmax/cti-agent/internal/falcon"
)

// kind is where a section's numbers come from.
type kind int

const (
	other kind = iota
	cloud
	saas
)

func kindOf(name string) kind {
	n := strings.ToLower(name)
	switch {
	case strings.Contains(n, "saas"):
		return saas
	case provider(n) != "":
		return cloud
	}
	return other
}

func provider(lower string) string {
	for _, p := range []struct{ word, name string }{{"azure", "azure"}, {"aws", "aws"}, {"amazon", "aws"}, {"gcp", "gcp"}, {"google cloud", "gcp"}} {
		if strings.Contains(lower, p.word) {
			return p.name
		}
	}
	return ""
}

// Compare sets every number in the deck beside the snapshot.
func Compare(d deck.Deck, s *Snapshot) *Result {
	r := &Result{Taken: s.Taken, Vulns: s.Vulns, Failed: s.Failed}
	cp := &comparer{s: s, cloud: map[string]falcon.CloudRule{}, saas: map[string][]falcon.SaaSCheck{}}
	for _, c := range s.Cloud {
		cp.cloud[c.Provider+"\x00"+c.Name] = c
	}
	for _, c := range s.SaaS {
		cp.saas[c.App+"\x00"+c.Name] = append(cp.saas[c.App+"\x00"+c.Name], c)
	}
	byArea := map[string][]Number{}
	kinds := map[string]kind{}
	for _, n := range cp.items(d) {
		r.Numbers = append(r.Numbers, n.Number)
		if !n.resolved {
			byArea[n.area] = append(byArea[n.area], n.Number)
		}
		kinds[n.area] = n.kind
	}
	for _, a := range d.Areas {
		for _, m := range a.Metrics {
			var n Number
			if own := byArea[a.ID]; len(own) > 0 {
				n = total(m, own, kinds[a.ID])
				if len(a.Metrics) > 1 {
					n = Number{Total: true, State: NotComparable, Note: "the area has more than one total"}
				} else if unread(d, a.ID) {
					n = Number{Total: true, State: NotMeasured, Note: "part of this area could not be read from the deck"}
				}
			} else {
				n = cp.metric(a, m)
			}
			n.ID = a.ID
			if n.Name == "" {
				n.Name = m.Name
				if len(a.Metrics) == 1 {
					n.Name = a.Name
				}
			}
			cur := m.Current
			n.Deck = &cur
			r.Numbers = append(r.Numbers, n)
		}
	}
	sort.SliceStable(r.Numbers, func(i, j int) bool { return deck.IDLess(r.Numbers[i].ID, r.Numbers[j].ID) })
	return r
}

type comparer struct {
	s     *Snapshot
	cloud map[string]falcon.CloudRule   // provider, name
	saas  map[string][]falcon.SaaSCheck // app, name; more than one when the app is connected twice
}

type found struct {
	Number
	area     string
	kind     kind
	resolved bool
}

// items compares every lettered finding.
func (cp *comparer) items(d deck.Deck) []found {
	type row struct {
		found
	}
	var rows []row
	var cs []claim
	vocs := map[string]vocabulary{}
	for _, sec := range d.Sections {
		k := kindOf(sec.Name)
		var names []string
		scope := ""
		switch k {
		case cloud:
			p := provider(strings.ToLower(sec.Name))
			scope = "cloud " + p
			for _, c := range cp.s.Cloud {
				if c.Provider == p {
					names = append(names, p+"\x00"+c.Name)
				}
			}
		case saas:
			var app string
			app, names = cp.checksFor(sec.Name)
			scope = "saas " + app
		}
		if _, ok := vocs[scope]; !ok && len(names) > 0 {
			vocs[scope] = vocabularyOf(cp.scopeNames(k, names))
		}
		for _, it := range sec.Items {
			parts := claimsOf(sec, it, k == cloud)
			for _, c := range parts {
				c.names, c.voc, c.setting = names, vocs[scope], k == saas
				cs = append(cs, c)
				rows = append(rows, row{found{Number: Number{ID: c.id, Deck: c.n, skipped: c.skipped, checks: 1}, area: sec.AreaID(), kind: k, resolved: it.Resolved}})
			}
		}
	}
	rules, tied := match(cs)
	var out []found
	for i, w := range rows {
		src := map[kind]string{cloud: SrcCloud, saas: SrcSaaS}[w.kind]
		switch {
		case w.kind == other:
			w.State, w.Note = NoSource, "the lane does not know which CrowdStrike module this comes from"
		case cp.s.Failed[src] != "":
			w.State, w.Note = NotRead, src+" could not be read"
		case rules[i] == "":
			w.State, w.Note = NotMatched, "no CrowdStrike rule found by its wording: worded differently, or no longer listed"
		case tied[i]:
			w.State, w.Note = NotMatched, "two CrowdStrike rules fit this wording equally well"
		case w.kind == cloud:
			cp.readCloud(&w.Number, rules[i], cs[i].twins)
		default:
			cp.readSaaS(&w.Number, rules[i], cs[i].twins)
		}
		if w.Name == "" {
			w.Name = "—"
		}
		if w.resolved && (w.State == Failing || w.Live != nil && *w.Live > 0) {
			w.Note = join(w.Note, "the deck marks this resolved, but CrowdStrike still reports it")
		}
		out = append(out, w.found)
	}
	return out
}

// scopeNames are the names words are weighed against: every check of the
// app, not only the ones for one section.
func (cp *comparer) scopeNames(k kind, names []string) []string {
	if k != saas {
		return bare(names)
	}
	app := strings.SplitN(names[0], "\x00", 2)[0]
	var out []string
	for _, c := range cp.s.SaaS {
		if c.App == app {
			out = append(out, c.Name)
		}
	}
	return out
}

func bare(names []string) []string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = n[strings.IndexByte(n, 0)+1:]
	}
	return out
}

var reComponent = regexp.MustCompile(`\[([^\]]+)\]\s*$`)

// checksFor are the checks of the SaaS app a section names, and of the part
// of it ("Exchange") when the section names one that checks are marked with.
func (cp *comparer) checksFor(section string) (app string, names []string) {
	n := strings.ReplaceAll(strings.ToLower(section), "microsoft 365", "m365")
	for _, c := range cp.s.SaaS {
		if a := strings.ToLower(c.App); a != "" && strings.Contains(n, strings.ReplaceAll(a, "microsoft 365", "m365")) && len(c.App) > len(app) {
			app = c.App
		}
	}
	if app == "" {
		return "", nil
	}
	var all, part []string
	seen := map[string]bool{}
	for _, c := range cp.s.SaaS {
		k := app + "\x00" + c.Name
		if c.App != app || seen[k] {
			continue
		}
		seen[k] = true
		all = append(all, k)
		if m := reComponent.FindStringSubmatch(c.Name); m != nil && strings.Contains(n, strings.ToLower(m[1])) {
			part = append(part, k)
		}
	}
	if len(part) > 0 {
		return app, part
	}
	return app, all
}

func (cp *comparer) readCloud(n *Number, key string, twins [2]string) {
	rules := []falcon.CloudRule{cp.cloud[key]}
	n.Name = plain(rules[0].Name)
	twin, name, note, gone := twinOf(key, twins, func(k string) bool { _, ok := cp.cloud[k]; return ok })
	if gone {
		n.State, n.Note = NotMeasured, oneOfTwo
		return
	}
	if twin != "" {
		rules = append(rules, cp.cloud[twin])
		n.Name, n.Note = plain(name), note
	}
	failing := 0
	for _, c := range rules {
		if c.Failing == 0 && c.Assessed <= 0 {
			n.State, n.Note = NotMeasured, join(n.Note, "CrowdStrike does not say the rule looked at anything")
			return
		}
		failing += c.Failing
	}
	set(n, failing)
}

// twinOf finds the second rule of a finding that names two together
// ("Inbound/Outbound Filters"), and what to call the pair. gone is that the
// finding names two and CrowdStrike lists only this one.
func twinOf(key string, twins [2]string, exists func(string) bool) (twin, name, note string, gone bool) {
	a, b := twins[0], twins[1]
	if a == "" {
		return "", "", "", false
	}
	for _, w := range [][2]string{{a, b}, {b, a}} {
		if t := strings.Replace(key, w[0], w[1], 1); t != key && exists(t) {
			bareKey := key[strings.IndexByte(key, 0)+1:]
			return t, strings.Replace(bareKey, w[0], a+"/"+b, 1), "two CrowdStrike rules: " + a + " and " + b, false
		}
	}
	name = strings.ToLower(key)
	return "", "", "", strings.Contains(name, strings.ToLower(a)) != strings.Contains(name, strings.ToLower(b))
}

const oneOfTwo = "the finding covers two rules and CrowdStrike lists one"

// set records a live count and how it compares.
func set(n *Number, now int) {
	n.Live = &now
	switch {
	case n.Deck == nil && now > 0:
		n.State = Failing
	case n.Deck == nil:
		n.State = Passing
	case now > *n.Deck:
		n.State = Higher
	case now < *n.Deck:
		n.State = Lower
	default:
		n.State = Same
	}
}

func (cp *comparer) readSaaS(n *Number, key string, twins [2]string) {
	checks := append([]falcon.SaaSCheck(nil), cp.saas[key]...)
	n.Name = plain(checks[0].Name)
	twin, name, note, gone := twinOf(key, twins, func(k string) bool { return len(cp.saas[k]) > 0 })
	if gone {
		n.State, n.Note = NotMeasured, oneOfTwo
		return
	}
	if twin != "" {
		n.checks = 2
		checks = append(checks, cp.saas[twin]...)
		n.Name, n.Note = plain(name), note
	}
	failed, affected, uncounted := 0, 0, false
	for _, c := range checks {
		switch strings.ToLower(c.Status) {
		case "failed":
			failed++
			affected += c.Affected
			uncounted = uncounted || c.Affected == 0
		case "passed":
			if c.Looked == 0 {
				n.State, n.Note = NotMeasured, join(n.Note, "CrowdStrike shows a pass, but the check looked at nothing")
				return
			}
		case "stale":
			n.State, n.Note = NotMeasured, join(n.Note, "CrowdStrike's check is stale")
			return
		case "can't run":
			n.State, n.Note = NotMeasured, join(n.Note, "CrowdStrike's check cannot run")
			return
		case "dismissed":
			n.State, n.Note = NotMeasured, join(n.Note, "the check is dismissed in CrowdStrike")
			return
		default:
			n.State, n.Note = NotMeasured, join(n.Note, "the check is in a state the lane does not know")
			return
		}
	}
	n.failing = failed
	switch {
	case n.Deck == nil && failed > 0:
		n.State = Failing
	case n.Deck == nil:
		n.State = Passing
	case uncounted:
		n.State, n.Note = NotMeasured, join(n.Note, "the check fails but gives no count")
	default:
		set(n, affected)
	}
}

// unread reports whether the deck has something of this area, or of an
// unknown one, that the parser could not read.
func unread(d deck.Deck, area string) bool {
	for _, u := range d.Unread {
		if u.ID == "" || (deck.Section{ID: u.ID}).AreaID() == area {
			return true
		}
	}
	return false
}

func join(a, b string) string {
	if a == "" {
		return b
	}
	return a + "; " + b
}

// total compares an area's total: the sum of its findings' live counts, or
// for SaaS the number of its checks that still fail. Without a reading for
// every part there is no total.
func total(m deck.Metric, own []Number, k kind) Number {
	n := Number{Total: true}
	cur := m.Current
	n.Deck = &cur
	sum, missing, stated, checks := 0, 0, 0, 0
	for _, o := range own {
		checks += o.checks
		if o.Deck != nil {
			stated += *o.Deck
		}
		switch {
		case !o.State.Compared():
			missing++
		case k == saas:
			sum += o.failing
		case o.Live != nil:
			sum += *o.Live
		}
	}
	if missing > 0 {
		n.State, n.Note = NotMeasured, fmt.Sprintf("no current reading for %d of the %d numbers in it", missing, len(own))
		if k == other {
			n.State, n.Note = NoSource, ""
		}
		return n
	}
	// The findings read must be the ones the deck totalled.
	if k == cloud && stated != cur {
		n.State, n.Note = NotComparable, fmt.Sprintf("its findings add up to %s in the deck, not %s", deck.Itoa(stated), deck.Itoa(cur))
		return n
	}
	if k == saas && checks != cur {
		n.State, n.Note = NotComparable, fmt.Sprintf("the deck lists %s of the %s checks in it", deck.Itoa(checks), deck.Itoa(cur))
		return n
	}
	set(&n, sum)
	return n
}

// reAllCVEs is a row for every vulnerability, not a share of them.
var reAllCVEs = regexp.MustCompile(`^(?:total|number|of|open|cves?|vulnerabilities|present|\s)+$`)

// reAllVulns is an area for all of them: not "Critical Vulnerabilities".
var reAllVulns = regexp.MustCompile(`^(?:total|number|of|open|cves?|vulnerab\w+|assets|hosts|endpoints|devices|management|and|present|\s)+$`)

// metric compares one row of the trend tables that has no lettered findings.
func (cp *comparer) metric(a deck.Area, m deck.Metric) Number {
	where, row := strings.ToLower(a.Name), strings.ToLower(m.Name)
	has := func(s string, subs ...string) bool {
		for _, x := range subs {
			if strings.Contains(s, x) {
				return true
			}
		}
		return false
	}
	switch {
	case has(where, "vulnerab"):
		switch {
		case has(row, "cve") && reAllVulns.MatchString(where) && reAllCVEs.MatchString(row):
			if cp.s.Vulns == nil {
				return Number{State: NotRead, Note: SrcVulns + " could not be read"}
			}
			cur := m.Current
			n := Number{Deck: &cur, Note: "every open vulnerability, once per host"}
			set(&n, cp.s.Vulns.Open)
			return n
		case has(row, "external"):
			return Number{State: NoSource, Note: "the fleet has no access to external exposure data"}
		}
		return Number{State: NotComparable, Note: "the assessor's split is not known"}
	case has(where, "ldap", "password", "privilege escalation", "stealthy", "stale", "krbtgt", "guest account", "duplicated local"):
		return Number{State: NoSource, Note: "from Identity Protection, which the fleet's read-only access does not cover"}
	case has(where, "external media", "usb"):
		return Number{State: NoSource, Note: "the fleet has no access to device control data"}
	case has(where, "local admin", "unmanaged", "drive space", "disk space", "unwanted program", "remote monitoring"):
		return Number{State: NotComparable, Note: "the assessor's filter is not known"}
	}
	e := cp.s.Endpoints
	type reading struct {
		n, known int
		how      string
	}
	var x reading
	if e == nil {
		e = &falcon.EndpointCounts{}
	}
	switch {
	case has(where, "domain"):
		x = reading{e.NoDomain, e.DomainKnown, "managed hosts that name no domain"}
	case has(where, "unencrypted"):
		x = reading{e.UnencryptedC, e.EncryptionKnown, "workstations with an unencrypted C: drive"}
	case has(where, "end-of-", "eos", "eol", "end of "):
		x = reading{e.EndOfLife, e.EndOfLifeKnown, "hosts CrowdStrike marks as out of support"}
	case has(where, "security features"):
		field := ""
		for _, p := range []struct{ word, field string }{
			{"kernel dma", falcon.KernelDMA}, {"credential guard", falcon.CredentialGuard}, {"system guard", falcon.SystemGuard},
			{"virtualization", falcon.VBS}, {"secure boot", falcon.SecureBoot}, {"uefi", falcon.UEFIMemory}, {"iommu", falcon.IOMMU},
			{"memory overwrite", falcon.SecureMemoryOver},
		} {
			if has(row, p.word) {
				field = p.field
				break
			}
		}
		if field == "" {
			return Number{State: NotMatched, Note: "the lane does not know this setting"}
		}
		x = reading{e.ProtectionOff[field], e.ProtectionKnown[field], "managed hosts that report it off"}
		if has(row, "unavailable", "not available") {
			x.n, x.how = e.ProtectionAbsent[field], "managed hosts that report it not available"
		}
	default:
		return Number{State: NoSource, Note: "the lane does not know which CrowdStrike module this comes from"}
	}
	if cp.s.Failed[SrcEndpoints] != "" || cp.s.Endpoints == nil {
		return Number{State: NotRead, Note: SrcEndpoints + " could not be read"}
	}
	if x.known == 0 {
		return Number{State: NotMeasured, Note: "no host reported this setting"}
	}
	return Number{State: Approximate, Live: &x.n, Note: x.how + "; the assessor may count differently"}
}
