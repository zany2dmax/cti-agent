package vmscan

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// # OUT-OF-SLA FIX GROUPS
//
// The out-of-SLA tickets are one per fix: one QID, or the QIDs one patch
// fixes. This file decides which detections are overdue and how they group.
// It files nothing; cti-vmscan --sla-explain prints what it decides.
//
// Ages come from the read WITHOUT Qualys's superseded-QID filter. With the
// filter on, a host months behind on cumulative updates shows only this
// month's QID, first found this month, and would never look old. The VMDR
// dashboard counts the same way (checked against its "Detection Age" widget,
// 2026-12-14). The filtered read only marks which QIDs are the current fix,
// the ones to install.
//
// Grouping, first match wins:
//  1. The operator's groups file: a named group, or "alone".
//  2. Patchable QIDs: the sorted set of software (vendor/product) the
//     KnowledgeBase names. A set that holds a too-broad product (Windows
//     itself) groups only the QIDs whose vendor references are KB numbers,
//     the monthly updates; the rest of it (Store apps, say) stays alone.
//  3. Otherwise the QID alone (configuration issues, end-of-life software,
//     QIDs the KnowledgeBase did not return).

// SLASevs are the severities the SLA work covers.
var SLASevs = []int{5, 4, 3}

// SLAPolicy is the SLA in days per severity and, per severity, the age past
// which a ticket is filed. A severity with no Days is not judged; one with no
// TicketAfter is reported but not ticketed.
type SLAPolicy struct {
	Days        map[int]int
	TicketAfter map[int]int
}

// ParseSLAPolicy reads each severity's SLA and ticket-age settings, named in
// names (severity to {SLA days setting, ticket age setting}), through get
// (os.Getenv in the lane). cti-vmscan holds the names, so the settings
// manifest files them under the vmscan lane alone.
func ParseSLAPolicy(names map[int][2]string, get func(string) string) (SLAPolicy, error) {
	p := SLAPolicy{Days: map[int]int{}, TicketAfter: map[int]int{}}
	num := func(name string) (int, bool, error) {
		v := strings.TrimSpace(get(name))
		if v == "" {
			return 0, false, nil
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 3650 {
			return 0, false, fmt.Errorf("%s=%q is not a number of days, 1-3650", name, v)
		}
		return n, true, nil
	}
	for _, s := range SLASevs {
		dn, tn := names[s][0], names[s][1]
		if dn == "" || tn == "" {
			continue
		}
		d, dok, err := num(dn)
		if err != nil {
			return p, err
		}
		t, tok, err := num(tn)
		if err != nil {
			return p, err
		}
		if tok && !dok {
			return p, fmt.Errorf("%s is set but %s is not", tn, dn)
		}
		if tok && t < d {
			return p, fmt.Errorf("%s=%d is shorter than the SLA, %s=%d", tn, t, dn, d)
		}
		if dok {
			p.Days[s] = d
		}
		if tok {
			p.TicketAfter[s] = t
		}
	}
	if len(p.Days) == 0 {
		return p, fmt.Errorf("no SLA is set: set %s (and the other severities') in vmscan.env", names[5][0])
	}
	return p, nil
}

// Severities are the severities with an SLA, highest first.
func (p SLAPolicy) Severities() []int {
	var out []int
	for _, s := range SLASevs {
		if _, ok := p.Days[s]; ok {
			out = append(out, s)
		}
	}
	return out
}

type slaDet struct {
	host     string
	qid, sev int
	age      int // days since first found
}

// SLABook collects the detections and judges them against the policy.
type SLABook struct {
	Now     time.Time
	Policy  SLAPolicy
	dets    []slaDet
	current map[int]bool
	Skipped struct {
		Potential int // TYPE other than Confirmed
		NoDate    int // no first-found date: cannot be aged
		OtherSev  int // a severity with no SLA
	}
}

// NewSLABook starts an empty book that ages detections against now.
func NewSLABook(now time.Time, p SLAPolicy) *SLABook {
	return &SLABook{Now: now, Policy: p, current: map[int]bool{}}
}

// AddAll takes a page of the read without the superseded filter: the ages.
func (b *SLABook) AddAll(dets []Detection) {
	for _, d := range dets {
		switch {
		case !strings.EqualFold(d.Type, "Confirmed"):
			b.Skipped.Potential++
		case b.Policy.Days[d.Severity] == 0:
			b.Skipped.OtherSev++
		case d.FirstFound.IsZero():
			b.Skipped.NoDate++
		default:
			b.dets = append(b.dets, slaDet{host: d.HostID, qid: d.QID, sev: d.Severity,
				age: int(b.Now.Sub(d.FirstFound).Hours() / 24)})
		}
	}
}

// AddCurrent takes a page of the read with the superseded filter: the QIDs
// still current, the fixes to install.
func (b *SLABook) AddCurrent(dets []Detection) {
	for _, d := range dets {
		if strings.EqualFold(d.Type, "Confirmed") {
			b.current[d.QID] = true
		}
	}
}

// overdue is whether a detection is past its SLA; ticket, past its ticket age.
func (b *SLABook) overdue(d slaDet) bool { return d.age > b.Policy.Days[d.sev] }

func (b *SLABook) ticket(d slaDet) bool {
	t, ok := b.Policy.TicketAfter[d.sev]
	return ok && d.age > t
}

// SevSummary counts one severity's detections against the policy.
type SevSummary struct {
	Sev, Days, TicketAfter int // TicketAfter 0: not ticketed
	Open, Overdue, Ticket  int // detections
	OverdueHosts           int
	TicketHosts            int
}

// Summary counts each severity with an SLA, highest first.
func (b *SLABook) Summary() []SevSummary {
	var out []SevSummary
	for _, s := range b.Policy.Severities() {
		sum := SevSummary{Sev: s, Days: b.Policy.Days[s], TicketAfter: b.Policy.TicketAfter[s]}
		oh, th := map[string]bool{}, map[string]bool{}
		for _, d := range b.dets {
			if d.sev != s {
				continue
			}
			sum.Open++
			if b.overdue(d) {
				sum.Overdue++
				oh[d.host] = true
			}
			if b.ticket(d) {
				sum.Ticket++
				th[d.host] = true
			}
		}
		sum.OverdueHosts, sum.TicketHosts = len(oh), len(th)
		out = append(out, sum)
	}
	return out
}

// OverdueQIDs are the QIDs with at least one overdue detection, ascending:
// the ones to look up in the KnowledgeBase.
func (b *SLABook) OverdueQIDs() []int {
	seen := map[int]bool{}
	for _, d := range b.dets {
		if b.overdue(d) {
			seen[d.qid] = true
		}
	}
	out := make([]int, 0, len(seen))
	for q := range seen {
		out = append(out, q)
	}
	sort.Ints(out)
	return out
}

// GroupRules is the operator's groups file: QIDs merged under a name, or
// kept alone whatever the KnowledgeBase says.
type GroupRules struct {
	named map[int]string
	alone map[int]bool
}

var (
	groupNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
	kbRefRe     = regexp.MustCompile(`(?i)^KB[0-9]{6,8}$`)
)

// ParseGroupRules reads the groups file: one group per line, a name and its
// QIDs separated by spaces or commas; the name "alone" keeps each QID listed
// in its own ticket. # starts a comment. A QID listed twice keeps its first
// line. problems are lines that were skipped, for a warning.
//
//	java-se   387117 387986 388370
//	alone     92515
func ParseGroupRules(text string) (GroupRules, []string) {
	r := GroupRules{named: map[int]string{}, alone: map[int]bool{}}
	var problems []string
	for i, line := range strings.Split(text, "\n") {
		if j := strings.IndexByte(line, '#'); j >= 0 {
			line = line[:j]
		}
		f := strings.Fields(strings.ReplaceAll(line, ",", " "))
		if len(f) == 0 {
			continue
		}
		name := strings.ToLower(f[0])
		if name != "alone" && (!groupNameRe.MatchString(name) || strings.HasPrefix(name, "qid-")) {
			problems = append(problems, fmt.Sprintf("line %d: %q is not a group name (a-z, 0-9 and -, up to 40, not qid-...)", i+1, f[0]))
			continue
		}
		if len(f) == 1 {
			problems = append(problems, fmt.Sprintf("line %d: %s lists no QID", i+1, name))
			continue
		}
		for _, q := range f[1:] {
			n, err := strconv.Atoi(q)
			if err != nil || n < 1 {
				problems = append(problems, fmt.Sprintf("line %d: %q is not a QID", i+1, q))
				continue
			}
			if _, dup := r.named[n]; dup || r.alone[n] {
				problems = append(problems, fmt.Sprintf("line %d: QID %d is already listed; the first line wins", i+1, n))
				continue
			}
			if name == "alone" {
				r.alone[n] = true
			} else {
				r.named[n] = name
			}
		}
	}
	return r, problems
}

// Len is how many QIDs the rules place.
func (r GroupRules) Len() int { return len(r.named) + len(r.alone) }

// broadSoftware names products too broad to group on: one name covers fixes
// that ship separately (Windows covers both the monthly update and Store apps).
var broadSoftware = map[string]bool{"microsoft/windows": true}

// How a group was formed.
const (
	HowFile     = "groups file"
	HowSoftware = "software"
	HowMonthly  = "monthly update"
	HowAlone    = "alone"
	HowNotInKB  = "not in KnowledgeBase"
)

// groupOf is a QID's group key, display slug and how it was decided.
func groupOf(qid int, v KBVuln, inKB bool, r GroupRules) (key, slug, how string) {
	alone := func(h string) (string, string, string) {
		s := "qid-" + strconv.Itoa(qid)
		return s, s, h
	}
	if name, ok := r.named[qid]; ok {
		return "file:" + name, name, HowFile
	}
	if r.alone[qid] {
		return alone(HowFile)
	}
	if !inKB {
		return alone(HowNotInKB)
	}
	if strings.TrimSpace(v.Patchable) != "1" || len(v.Software) == 0 {
		return alone(HowAlone)
	}
	set := map[string]bool{}
	broad := false
	for _, s := range v.Software {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" || s == "/" {
			continue
		}
		set[s] = true
		broad = broad || broadSoftware[s]
	}
	if len(set) == 0 {
		return alone(HowAlone)
	}
	sw := make([]string, 0, len(set))
	for s := range set {
		sw = append(sw, s)
	}
	sort.Strings(sw)
	key = strings.Join(sw, "+")
	if !broad {
		return "sw:" + key, slugify(key), HowSoftware
	}
	for _, ref := range v.VendorRefs {
		if kbRefRe.MatchString(strings.TrimSpace(ref)) {
			return "kb:" + key, slugify(key + "-kb"), HowMonthly
		}
	}
	return alone(HowAlone)
}

// slugify turns a software key into a label-safe slug: a-z, 0-9 and single
// dashes, at most 48 characters (longer ones end in a short hash, so two long
// keys never share a slug).
func slugify(s string) string {
	var b strings.Builder
	dash := false
	for _, c := range strings.ToLower(s) {
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteRune(c)
			dash = false
		} else if !dash && b.Len() > 0 {
			b.WriteByte('-')
			dash = true
		}
	}
	out := strings.TrimRight(b.String(), "-")
	if len(out) > 48 {
		h := sha256.Sum256([]byte(s))
		out = strings.TrimRight(out[:40], "-") + "-" + hex.EncodeToString(h[:])[:7]
	}
	return out
}

// SLAQID is one QID inside a group.
type SLAQID struct {
	QID, Sev     int
	Title        string
	Software     []string
	VendorRefs   []string
	Current      bool // still listed with the superseded filter on: the fix to install
	InKB         bool
	OverdueHosts int
	TicketHosts  int
}

// SLAGroup is one fix: what an out-of-SLA ticket would cover.
type SLAGroup struct {
	Slug, How string
	Sev       int // the highest severity with an overdue detection
	QIDs      []SLAQID
	// Hosts with an overdue detection in the group, and those past the
	// ticket age. Qualys host ids, sorted; --sla-explain prints only counts.
	OverdueHosts []string
	TicketHosts  []string
	OldestDays   int // the oldest overdue detection
	Overdue      int // overdue detections
	Ticket       int // detections past the ticket age
}

// Ticketed is whether the policy files a ticket for this group now.
func (g SLAGroup) Ticketed() bool { return len(g.TicketHosts) > 0 }

// Groups folds the overdue detections into fix groups using the KnowledgeBase
// entries for OverdueQIDs and the operator's rules. Ticketed groups come
// first; within that, higher severity, then more hosts, then slug.
func (b *SLABook) Groups(kb []KBVuln, r GroupRules) []SLAGroup {
	byQID := map[int]KBVuln{}
	for _, v := range kb {
		byQID[v.QID] = v
	}
	type acc struct {
		g        SLAGroup
		oh, th   map[string]bool
		qids     map[int]*SLAQID
		qoh, qth map[int]map[string]bool
		key      string
	}
	groups := map[string]*acc{}
	for _, d := range b.dets {
		if !b.overdue(d) {
			continue
		}
		v, inKB := byQID[d.qid]
		key, slug, how := groupOf(d.qid, v, inKB, r)
		a := groups[key]
		if a == nil {
			a = &acc{g: SLAGroup{Slug: slug, How: how}, key: key, oh: map[string]bool{}, th: map[string]bool{},
				qids: map[int]*SLAQID{}, qoh: map[int]map[string]bool{}, qth: map[int]map[string]bool{}}
			groups[key] = a
		}
		q := a.qids[d.qid]
		if q == nil {
			q = &SLAQID{QID: d.qid, Sev: d.sev, Title: v.Title, Software: v.Software, VendorRefs: v.VendorRefs,
				Current: b.current[d.qid], InKB: inKB}
			a.qids[d.qid] = q
			a.qoh[d.qid], a.qth[d.qid] = map[string]bool{}, map[string]bool{}
		}
		a.g.Overdue++
		a.oh[d.host] = true
		a.qoh[d.qid][d.host] = true
		if d.sev > a.g.Sev {
			a.g.Sev = d.sev
		}
		if d.age > a.g.OldestDays {
			a.g.OldestDays = d.age
		}
		if b.ticket(d) {
			a.g.Ticket++
			a.th[d.host] = true
			a.qth[d.qid][d.host] = true
		}
	}
	// Two groups never share a slug (it becomes a ticket label): a groups-file
	// name that matches a software slug, say. The later key, in sorted order,
	// takes a short hash of its key.
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	slugs := map[string]bool{}
	for _, k := range keys {
		a := groups[k]
		if slugs[a.g.Slug] {
			h := sha256.Sum256([]byte(k))
			a.g.Slug = strings.TrimRight(trimTo(a.g.Slug, 40), "-") + "-" + hex.EncodeToString(h[:])[:7]
		}
		slugs[a.g.Slug] = true
	}
	out := make([]SLAGroup, 0, len(groups))
	for _, a := range groups {
		a.g.OverdueHosts = sortedKeys(a.oh)
		a.g.TicketHosts = sortedKeys(a.th)
		for id, q := range a.qids {
			q.OverdueHosts, q.TicketHosts = len(a.qoh[id]), len(a.qth[id])
			a.g.QIDs = append(a.g.QIDs, *q)
		}
		sort.Slice(a.g.QIDs, func(i, j int) bool {
			x, y := a.g.QIDs[i], a.g.QIDs[j]
			if x.Sev != y.Sev {
				return x.Sev > y.Sev
			}
			if x.OverdueHosts != y.OverdueHosts {
				return x.OverdueHosts > y.OverdueHosts
			}
			return x.QID < y.QID
		})
		out = append(out, a.g)
	}
	sort.Slice(out, func(i, j int) bool {
		x, y := out[i], out[j]
		if x.Ticketed() != y.Ticketed() {
			return x.Ticketed()
		}
		if x.Sev != y.Sev {
			return x.Sev > y.Sev
		}
		xh, yh := len(x.TicketHosts), len(y.TicketHosts)
		if !x.Ticketed() {
			xh, yh = len(x.OverdueHosts), len(y.OverdueHosts)
		}
		if xh != yh {
			return xh > yh
		}
		return x.Slug < y.Slug
	})
	return out
}

func trimTo(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
