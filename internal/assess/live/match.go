package live

import (
	"math"
	"regexp"
	"sort"
	"strings"

	"github.com/zany2dmax/cti-agent/internal/assess/deck"
)

// WHICH RULE IS THIS?
//
// The deck describes a CrowdStrike rule in the assessor's own words and gives
// no rule ID, and its letters move every month. So a finding is matched to a
// rule by wording: the words they share, each weighed by how few rules use
// it. There is no table of rules here on purpose. The table would be a list
// of what one tenant fails, and this repository is public; and a finding
// that is new next month would not be in it.
//
// A weak match, or two rules that fit equally well, is "not matched". The
// counts are never used to choose: a rule picked because its number agrees
// would always agree.

const (
	minScore = 0.50 // below this the wording is too different to trust
	tieGap   = 0.02 // two rules this close fit equally well
	// A rule that has left the list must leave its finding unmatched, not
	// hand it to a neighbor ("Backup Vault ..." for "Storage Account ...").
	// So most of what the rule's name says must be in the finding, and most
	// of what the count says, in words the rules use, must be in the name.
	maxUnsaid  = 0.25
	maxIgnored = 0.50
)

// synonyms bring the deck's wording and the rules' to the same words.
var synonyms = []struct {
	re   *regexp.Regexp
	with string
}{
	{regexp.MustCompile("[\u2010-\u2015]"), "-"},
	{regexp.MustCompile(`\bnon-compliant\b|\bcompliancy\b`), "compliance"},
	{regexp.MustCompile(`\bnsgs?\b`), "network security group"},
	{regexp.MustCompile(`\bvms?\b`), "virtual machine"},
	{regexp.MustCompile(`\bcmks?\b`), "customer managed key"},
	{regexp.MustCompile(`\btaps?\b`), "temporary access pass"},
	{regexp.MustCompile(`\bmicrosoft entra id\b|\bazure active directory\b|\bentra id\b|\baad\b`), "entraid"},
	{regexp.MustCompile(`\bhttp\(s\)|\bhttp/s\b`), "httpandhttps"},
	{regexp.MustCompile(`\bapplications?\b`), "app"},
	{regexp.MustCompile(`\bauthentication\b`), "auth"},
	{regexp.MustCompile(`\badministrat(?:or|ors|ive)\b|\badmins?\b`), "admin"},
	{regexp.MustCompile(`\bpublicly\b`), "public"},
	{regexp.MustCompile(`\b(?:doesn|isn|aren|don)['’]t\b|\black(?:s|ing)?\b|\bwithout\b`), "not"},
	{regexp.MustCompile(`\bdisabled\b|\bnot enabled\b`), "notenabled"},
}

var stopWords = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields("a an the that is are be of to in on for with and or by as this it its which their there s has have do does from at any was were been whose when " +
		// Words that say nothing about which rule it is.
		"azure aws rule rules policy policies status posture configured configuration config proper exist exists type types use using used not no enabled notenabled") {
		m[w] = true
	}
	return m
}()

var reWord = regexp.MustCompile(`[a-z0-9]+`)

type wordSet map[string]bool

// telling are words where one differs and the rule is another rule, however
// alike the rest, by family: which protocol, which way, which system.
var telling = func() map[string]int {
	m := map[string]int{}
	for i, family := range []string{
		"rdp ssh http httpandhttps ftp ftps sftp smb nfs telnet smtp imap pop tcp udp icmp dns tls ssl ldap ldaps",
		"ingress egress inbound outbound",
		"windows macos linux android",
		"read write",
	} {
		for _, w := range strings.Fields(family) {
			m[stem(w)] = i + 1
		}
	}
	return m
}()

// differs reports whether a claim and a rule's name disagree on a telling word
// or a number. What the count leaves unsaid, the finding's first sentence may
// say: "12 sheds take inbound parcels ... Two (2) take them at night".
func (c claim) differs(name wordSet) bool {
	said := map[int]bool{}
	for w := range c.own {
		said[telling[w]] = true
	}
	for w := range name {
		family := telling[w]
		number := w[0] >= '0' && w[0] <= '9'
		if (family > 0 || number) && !c.own[w] && (number || said[family] || !c.first[w]) {
			return true
		}
	}
	pair := wordSet{} // "Inbound/Outbound" says both and means either
	for _, t := range c.twins {
		for w := range words(t) {
			pair[w] = true
		}
	}
	either := false
	for w := range pair {
		either = either || name[w]
	}
	for w := range c.own {
		if telling[w] > 0 && !name[w] && (!either || !pair[w]) {
			return true
		}
	}
	return false
}

var (
	reNegation = regexp.MustCompile(`(?i)\b(?:not|no|never|cannot|lacks?|lacking|without|missing|fail(?:s|ed)?\s+to|(?:is|are|do|does)n['\x{2019}]t)\b`)
	reSwitched = regexp.MustCompile(`(?i)\b(?:enabled|disabled)\b`)
	reClause   = regexp.MustCompile(`(?i)[,;:]|\b(?:and|but|or|that|which|whose|with|while|where)\b`)
)

// stance is whether a text says a thing is so (+1) or is not (-1), and 0 when
// that is unclear. Where it speaks of a switch only a negation in front of
// the switch, in the same clause, turns it: "access enabled without a
// firewall" is on. "Not enabled" and "disabled" are both off.
func stance(text string) int {
	switches := reSwitched.FindAllStringIndex(text, -1)
	if len(switches) == 0 {
		switch len(reNegation.FindAllString(text, -1)) {
		case 0:
			return 1
		case 1:
			return -1
		}
		return 0
	}
	all := 0
	for i, at := range switches {
		before := text[:at[0]]
		if i > 0 {
			before = text[switches[i-1][1]:at[0]]
		}
		clause := before
		if cuts := reClause.FindAllStringIndex(before, -1); cuts != nil {
			clause = before[cuts[len(cuts)-1][1]:]
		}
		negations := len(reNegation.FindAllString(clause, -1))
		if negations > 1 || negations != len(reNegation.FindAllString(before, -1)) {
			return 0
		}
		on := 1
		if strings.EqualFold(text[at[0]:at[1]], "disabled") {
			on = -1
		}
		if negations == 1 {
			on = -on
		}
		if all != 0 && on != all {
			return 0
		}
		all = on
	}
	return all
}

// opposes reports whether a rule says the reverse of a claim, or may. A SaaS
// check is named for the setting it wants, so there only two switches compare.
func (c claim) opposes(key string) bool {
	if c.setting && (!reSwitched.MatchString(key) || !reSwitched.MatchString(c.text)) {
		return false
	}
	on := stance(c.text)
	return on == 0 || on != stance(key)
}

// words is a text's significant words, lower case, without endings.
func words(text string) wordSet {
	s := strings.ToLower(text)
	for _, y := range synonyms {
		s = y.re.ReplaceAllString(s, y.with)
	}
	out := wordSet{}
	for _, w := range reWord.FindAllString(s, -1) {
		if !stopWords[w] {
			out[stem(w)] = true
		}
	}
	return out
}

func stem(w string) string {
	if len(w) > 4 && strings.HasSuffix(w, "ies") {
		return w[:len(w)-3] + "y"
	}
	for _, e := range []string{"ing", "ed", "s"} {
		short := len(e) + 3 // "string" and "need" are whole words
		if e == "s" {
			short = 3 // "apps" and "keys" are not
		}
		if len(w) > short && strings.HasSuffix(w, e) && !strings.HasSuffix(w, "ss") && w != "https" {
			return strings.TrimRight(w[:len(w)-len(e)], "e")
		}
	}
	if len(w) > 4 {
		return strings.TrimRight(w, "e")
	}
	return w
}

// claim is one count (or one setting) in the deck to find a rule for.
type claim struct {
	text    string  // this count's own words, as written
	setting bool    // from a SaaS section
	skipped bool    // the finding has a later number that is not compared
	id      string  // the finding's key
	n       *int    // nil for a setting: it fails or it does not
	own     wordSet // the words of this count
	first   wordSet // the finding's first sentence
	rest    wordSet // everything it says, and the section's name
	names   []string
	voc     vocabulary
	twins   [2]string // "Inbound/Outbound": two rules in one finding
}

// reLeadIn is the assessor's opening, which says nothing about the rule:
// "XA identified a Global Mail Security Check reporting that ...".
var reLeadIn = regexp.MustCompile(`(?i)^.{0,120}?\breporting that\s+`)

// ruleWords are a rule name's words, without the module it is filed under
// ("[Exchange]"), which the section already chose,
// nor the provider or app a key starts with.
func ruleWords(key string) wordSet {
	name := key[strings.IndexByte(key, 0)+1:]
	return words(reComponent.ReplaceAllString(name, ""))
}

// vocabulary is the words a set of rule names uses, by how many use each.
type vocabulary struct {
	names int
	uses  map[string]int
}

func vocabularyOf(names []string) vocabulary {
	v := vocabulary{len(names), map[string]int{}}
	for _, n := range names {
		for w := range ruleWords(n) {
			v.uses[w]++
		}
	}
	return v
}

// weight is higher the fewer the names that use the word.
func (v vocabulary) weight(w string) float64 {
	return math.Log(float64(v.names+1) / (float64(v.uses[w]) + 0.5))
}

// score is how well a rule's name fits a claim, 0 to 1: mostly how much of
// the name the finding says, and partly how much of the count's own words
// the name says. 0 when either leaves too much out.
func (c claim) score(key string, name wordSet) float64 {
	if c.opposes(key) {
		return 0
	}
	if c.differs(name) {
		return 0
	}
	var all, hit, unsaid float64
	extra, left := false, false // a word only the rule has, and one only the count has
	for _, w := range name.sorted() {
		v := c.voc.weight(w)
		all += v
		switch {
		case c.own[w]:
			hit += v
		case c.first[w]:
			hit += v * 0.5
		case c.rest[w]:
			hit += v * 0.4
		default:
			unsaid += v
			extra = true
		}
	}
	var own, ownHit, known, ignored float64
	for _, w := range c.own.sorted() {
		v := c.voc.weight(w)
		own += v
		if c.voc.uses[w] > 0 {
			known += v
		}
		if name[w] {
			ownHit += v
		} else if c.voc.uses[w] > 0 {
			ignored += v
			left = true
		}
	}
	if extra && left { // each has a word of its own: "OS disk" is not "data disk"
		return 0
	}
	if all <= 0 || own <= 0 || known <= 0 || unsaid/all > maxUnsaid || ignored/known > maxIgnored {
		return 0
	}
	return 0.7*hit/all + 0.3*ownHit/own
}

// sorted keeps sums of floats the same from run to run.
func (s wordSet) sorted() []string {
	out := make([]string, 0, len(s))
	for w := range s {
		out = append(out, w)
	}
	sort.Strings(out)
	return out
}

type pairKey struct {
	claim int
	rule  string
}

// match picks a rule for each claim: the best pairs first, each rule once.
// The result has "" where nothing fits, and tied where two rules fit alike.
func match(cs []claim) (rules []string, tied []bool) {
	type pair struct {
		c     int
		name  string
		score float64
	}
	var ps []pair
	cache := map[string]wordSet{}
	for i, c := range cs {
		for _, n := range c.names {
			w, ok := cache[n]
			if !ok {
				w = ruleWords(n)
				cache[n] = w
			}
			if s := c.score(n, w); s >= minScore-tieGap {
				ps = append(ps, pair{i, n, s})
			}
		}
	}
	sort.Slice(ps, func(i, j int) bool {
		a, b := ps[i], ps[j]
		if a.score != b.score {
			return a.score > b.score
		}
		if a.c != b.c {
			return a.c < b.c
		}
		return a.name < b.name
	})
	rules, tied = make([]string, len(cs)), make([]bool, len(cs))
	got := make([]float64, len(cs))
	used := map[string]bool{}
	owner := map[string]int{}
	fit := map[pairKey]float64{}
	for _, p := range ps {
		fit[pairKey{p.c, p.name}] = p.score
	}
	for _, p := range ps {
		if rules[p.c] == "" && !used[p.name] && p.score >= minScore {
			rules[p.c], got[p.c] = p.name, p.score
			used[p.name], owner[p.name] = true, p.c
		}
	}
	for _, p := range ps {
		if rules[p.c] != "" && p.name != rules[p.c] && !used[p.name] && p.score > got[p.c]-tieGap && !cs[p.c].twin(rules[p.c], p.name) {
			tied[p.c] = true
		}
		// Two findings and two rules that would fit as well the other way
		// round: neither pairing can be trusted.
		if o := owner[p.name]; used[p.name] && o != p.c && rules[p.c] != "" {
			if swapped := fit[pairKey{o, rules[p.c]}]; swapped > 0 && p.score+swapped > got[p.c]+got[o]-tieGap {
				tied[p.c], tied[o] = true, true
			}
		}
	}
	return rules, tied
}

// twin reports whether two rules are the pair one finding names together.
func (c claim) twin(a, b string) bool {
	return c.twins[0] != "" && (strings.Replace(a, c.twins[0], c.twins[1], 1) == b || strings.Replace(a, c.twins[1], c.twins[0], 1) == b)
}

// reVerb is in a count's own words once they say what is wrong. Without it
// the count shares what follows: "70 sheds and Four (4) barns that
// do not have a lock".
var reVerb = regexp.MustCompile(`(?i)\b(?:that|whose|where|which|with|not|have|has|is|are|allows?|configured|using|enabled|present|exist)\b`)

// claimsOf splits a finding into the counts it states: every one in its first
// sentence, and "Four (4)" in later ones, where bare digits explain ("more
// than 80 is too many").
func claimsOf(s deck.Section, it deck.Item, split bool) (cs []claim) {
	text := deck.Unbracketed(it.Text)
	first := reLeadIn.ReplaceAllString(deck.FirstSentence(text), "")
	rest := words(text + " " + s.Name)
	base := claim{id: deck.Key(s.ID, it.Letter), first: words(first), rest: rest}
	if split {
		counts := deck.Counts(first)
		nFirst := len(counts)
		for _, c := range deck.Counts(text[len(deck.FirstSentence(text)):]) {
			if c.Digits {
				base.skipped = true
			} else { // only "One (1)" is surely a count there
				counts = append(counts, c)
			}
		}
		for i, c := range counts {
			k := base
			n := c.N
			k.n = &n
			own := deck.FirstSentence(c.Text)
			if i+1 < nFirst && !reVerb.MatchString(own) {
				own += " " + afterSubject(counts[i+1].Text)
			}
			k.say(own)
			cs = append(cs, k)
		}
	}
	if len(cs) == 0 {
		k := base
		k.n = it.Count
		// One rule is read for the whole finding, so any other number in it is not.
		stated := len(deck.Counts(text))
		k.skipped = stated > 1 || it.Count == nil && stated > 0
		k.say(first)
		cs = []claim{k}
	}
	return cs
}

// say sets the count's own words.
func (c *claim) say(text string) {
	c.text, c.own = text, words(text)
	if a, b, ok := deck.Either(text); ok {
		c.twins = [2]string{a, b}
	}
}

// afterSubject is a count's words from the first verb on.
func afterSubject(s string) string {
	if at := reVerb.FindStringIndex(s); at != nil {
		return s[at[0]:]
	}
	return ""
}
