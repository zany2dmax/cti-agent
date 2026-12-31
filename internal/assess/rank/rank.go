// Package rank turns a parsed deck into the month's candidates: one per open
// lettered item, and one per area that has only trend counts (the identity
// and endpoint areas carry no severity tags). Each gets the code score from
// the lane's design (severity, exposure, compromise lead), and the top N is
// what the email lists and, once turned on, tickets are filed for.
//
// It also finds the compromise leads: findings that may mean someone is
// already in, whatever severity the assessor gave them.
package rank

import (
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/zany2dmax/cti-agent/internal/assess/deck"
)

// Points, from the design's score table.
var severityPoints = map[string]int{deck.Critical: 40, deck.High: 30, deck.Medium: 15, deck.Low: 5, deck.Info: 0}

const (
	internetPoints = 25
	// A High tenant-wide setting (no MFA for anyone) is as open as a public
	// port. Lower ones are mostly hygiene and would crowd the top list.
	tenantPoints      = 25
	tenantLowerPoints = 10
	leadPoints        = 25
	// unratedPoints is for an area the assessor gave no severity: as Medium,
	// since 0 would put every identity and endpoint area last.
	unratedPoints = 15
)

// exploitedPoints is for open vulnerabilities on the known-exploited list: as
// good as an open door, whatever the deck's own row says.
const exploitedPoints = 25

// WithExploited adds what CrowdStrike says of the open vulnerabilities to the
// deck's row for them, which has no severity and would rank last: n of them
// are on CISA's known-exploited list. The result is sorted again.
func WithExploited(cs []Candidate, n int) []Candidate {
	out := append([]Candidate(nil), cs...)
	if n <= 0 {
		return out
	}
	for i := range out {
		c := &out[i]
		if c.Theme != ThemeVulns {
			continue
		}
		c.Score += exploitedPoints
		c.Reasons = append(append([]string(nil), c.Reasons...), "known to be exploited")
		c.Summary += "; " + deck.Itoa(n) + " open on CISA's known-exploited list"
		break // the count is of all of them, so it goes on one row
	}
	sort.SliceStable(out, func(i, j int) bool { return better(out[i], out[j]) })
	return out
}

// Candidate is one finding that could be in the month's top N.
type Candidate struct {
	Key      string   `json:"key"`      // "3a.c", or the area ID for a counts-only area
	Area     string   `json:"area"`     // the area or section name
	Severity string   `json:"severity"` // "" when the assessor gave none
	New      bool     `json:"new,omitempty"`
	Count    *int     `json:"count,omitempty"`
	Delta    *int     `json:"delta,omitempty"`
	Summary  string   `json:"summary"`
	Score    int      `json:"score"`
	Reasons  []string `json:"reasons"`
	Lead     string   `json:"lead,omitempty"`
	Metric   string   `json:"metric,omitempty"`   // the trend row, when it is one
	Required bool     `json:"required,omitempty"` // always in the top N
	Theme    string   `json:"theme,omitempty"`    // the piece of work it belongs to; see Group
	Action   string   `json:"action,omitempty"`   // set on a group
	Members  []string `json:"members,omitempty"`  // set by Group: the findings' keys
}

// ID is unique among the candidates: an area with two trend rows can have a
// candidate for each, and both have the area's Key.
func (c Candidate) ID() string {
	if c.Action == "" && c.Metric != "" {
		return c.Key + " " + c.Metric
	}
	return c.Key
}

// Lead is one possible sign of compromise.
type Lead struct {
	Label    string `json:"label"`
	Key      string `json:"key"`
	Count    *int   `json:"count,omitempty"`
	Delta    *int   `json:"delta,omitempty"`
	Severity string `json:"severity"` // "" when none was given
	Required bool   `json:"required,omitempty"`
}

type leadRule struct {
	label    string
	required bool
	weak     bool                         // listed as a lead, but no points: normal use looks the same
	item     func(first string) bool      // a lettered item's first sentence: the rest explains, and names other risks
	metric   func(area, name string) bool // a trend row
}

func has(s string, subs ...string) bool {
	l := strings.ToLower(s)
	for _, x := range subs {
		if !strings.Contains(l, x) {
			return false
		}
	}
	return true
}

// leads, in the order the email lists them. Compromised passwords and
// suspicious inbox rules are always in the top N (design 5c).
var leads = []leadRule{
	{label: "Accounts using known-compromised passwords", required: true,
		item:   func(t string) bool { return has(t, "compromised password") },
		metric: func(_, n string) bool { return has(n, "compromised password") }},
	{label: "Inbox rules forwarding or redirecting mail", required: true,
		item: func(t string) bool { return has(t, "inbox rule") }},
	{label: "Remote monitoring and management (RMM) tools",
		metric: func(a, n string) bool { return has(a, "remote monitoring") || has(n, "rmm") }},
	{label: "Stealthy privileges",
		metric: func(_, n string) bool { return has(n, "stealthy") }},
	{label: "KRBTGT password not rotated",
		metric: func(a, _ string) bool { return has(a, "krbtgt") }},
	{label: "Guest account enabled", weak: true,
		metric: func(a, _ string) bool { return has(a, "guest account") }},
	{label: "Files written to external media", weak: true,
		metric: func(a, _ string) bool { return has(a, "external media") }},
	{label: "Public storage containers",
		item: func(t string) bool { return has(t, "public", "container") && has(t, "blob") }},
}

var (
	reInternet = regexp.MustCompile(`(?i)\bany source\b|\bpublic(ly)?\b|global ip space|0\.0\.0\.0/0|\binternet\b|external network access|from all networks|anonymous`)
	reTenant   = regexp.MustCompile(`(?i)^[A-Z]{2,12} (?:has )?(?:identified|observed|discovered|found) an? global\b|\bglobally\b|no conditional access`)
)

// Rank builds the candidates and leads from a deck. Candidates come back
// scored and sorted, best first.
func Rank(d deck.Deck) ([]Candidate, []Lead) {
	var cs []Candidate
	lettered := map[string]bool{}
	for _, s := range d.Sections {
		for _, it := range s.Items {
			lettered[s.AreaID()] = true
			if it.Resolved {
				continue
			}
			c := Candidate{Key: deck.Key(s.ID, it.Letter), Area: s.Name, Severity: it.Severity, New: it.New,
				Count: it.Count, Delta: it.Delta, Summary: Summarize(it.Text)}
			c.Score = severityPoints[it.Severity]
			c.Reasons = append(c.Reasons, it.Severity)
			internet := reInternet.MatchString(deck.FirstSentence(it.Text))
			c.Theme = itemTheme(deck.FirstSentence(it.Text), internet)
			switch {
			case internet:
				c.Score += internetPoints
				c.Reasons = append(c.Reasons, "internet-facing")
			case reTenant.MatchString(it.Text):
				if it.Severity == deck.Critical || it.Severity == deck.High {
					c.Score += tenantPoints
				} else {
					c.Score += tenantLowerPoints
				}
				c.Reasons = append(c.Reasons, "tenant-wide setting")
			}
			for _, r := range leads {
				if r.item != nil && r.item(deck.FirstSentence(it.Text)) {
					c.Lead, c.Required = r.label, r.required
					c.Score += leadPoints
					c.Reasons = append(c.Reasons, "possible sign of compromise")
					break
				}
			}
			cs = append(cs, c)
		}
	}
	for _, a := range d.Areas {
		if lettered[a.ID] || len(a.Metrics) == 0 {
			continue
		}
		// A counts-only area: one candidate per metric that is a lead or
		// belongs to a theme, else one for the area's first count above 0.
		added := false
		for _, m := range a.Metrics {
			if m.Current == 0 {
				continue
			}
			var lead leadRule
			for _, r := range leads {
				if r.metric != nil && r.metric(a.Name, m.Name) {
					lead = r
					break
				}
			}
			if lead.label != "" || metricTheme(a.Name, m.Name) != "" {
				cs = append(cs, metricCandidate(a, m, lead))
				added = true
			}
		}
		if !added {
			for _, m := range a.Metrics {
				if m.Current > 0 {
					cs = append(cs, metricCandidate(a, m, leadRule{}))
					break
				}
			}
		}
	}
	sort.SliceStable(cs, func(i, j int) bool { return better(cs[i], cs[j]) })
	return cs, findLeads(cs)
}

// metricCandidate is a trend row as a candidate. Area and Metric stay as the
// deck has them, since rows are matched by them; they are never shown. The
// summary is shown, so the names in it are replaced.
func metricCandidate(a deck.Area, m deck.Metric, r leadRule) Candidate {
	n, dl := m.Current, m.Delta()
	c := Candidate{Metric: m.Name, Key: a.ID, Area: a.Name, Count: &n, Delta: &dl, Summary: Label(metricName(a, m)) + ": " + deck.Itoa(m.Current),
		Score: unratedPoints, Reasons: []string{"no severity given"}, Theme: metricTheme(a.Name, m.Name)}
	if r.label != "" {
		c.Lead, c.Required = r.label, r.required
	}
	if r.label != "" && !r.weak {
		c.Score += leadPoints
		c.Reasons = append(c.Reasons, "possible sign of compromise")
	}
	return c
}

// metricName says what a trend row counts. "Total Number of Checks" means
// nothing without its area.
func metricName(a deck.Area, m deck.Metric) string {
	switch {
	case !strings.HasPrefix(strings.ToLower(m.Name), "total"):
		return m.Name
	case len(a.Metrics) == 1:
		return a.Name
	}
	return a.Name + ", " + m.Name
}

func better(a, b Candidate) bool {
	if a.Score != b.Score {
		return a.Score > b.Score
	}
	if x, y := themeOrder(a), themeOrder(b); x != y {
		return x < y
	}
	ac, bc := 0, 0
	if a.Count != nil {
		ac = *a.Count
	}
	if b.Count != nil {
		bc = *b.Count
	}
	if ac != bc {
		return ac > bc
	}
	return deck.IDLess(a.Key, b.Key)
}

func findLeads(cs []Candidate) []Lead {
	var out []Lead
	for _, r := range leads {
		rows := map[string]int{} // trend rows per area
		for _, c := range cs {
			if c.Lead == r.label && c.Metric != "" {
				rows[c.Key]++
			}
		}
		for _, c := range cs {
			if c.Lead != r.label {
				continue
			}
			label := r.label
			if rows[c.Key] > 1 {
				label += ", " + Label(c.Metric) // two rows of one area: say which is which
			}
			out = append(out, Lead{Label: label, Key: c.Key, Count: c.Count, Delta: c.Delta, Severity: c.Severity, Required: r.required})
		}
	}
	return out
}

// Top is the best n candidates, with every required one in: a required
// candidate below the cut takes the place of the lowest one that is not.
func Top(cs []Candidate, n int) []Candidate {
	if n <= 0 || len(cs) == 0 {
		return nil
	}
	if n > len(cs) {
		n = len(cs)
	}
	top := append([]Candidate(nil), cs[:n]...)
	for _, c := range cs[n:] {
		if !c.Required {
			continue
		}
		for i := len(top) - 1; i >= 0; i-- {
			if !top[i].Required {
				top[i] = c
				break
			}
		}
	}
	sort.SliceStable(top, func(i, j int) bool { return better(top[i], top[j]) })
	return top
}

var (
	reCheckPrefix = regexp.MustCompile(`^[A-Z]{2,12} (?:has )?(?i:identified|observed|discovered|found)\s+(?:an? )?(?:Global )?[\w/ -]{0,60}?Security Check reporting that\s+(?:there (?:is|are)\s+)?`)
	reSaidPrefix  = regexp.MustCompile(`^[A-Z]{2,12} (?:has )?(?i:identified|observed|discovered|found)\s+(?:that\s+)?`)
	reArticleOne  = regexp.MustCompile(`^an? ([A-Z][a-z]+ \(\d+\))`) // "a One (1) application"
	reSharedWith  = regexp.MustCompile(`\b(Sharing with) [A-Z][\w&.'-]*(?: [A-Z][\w&.'-]*)*`)
	reBracket     = regexp.MustCompile(`\s*\[[^\]]{0,80}\]`)
	reQuoted      = regexp.MustCompile(`“[^”]{1,80}”|"[^"]{1,80}"`)
	// Single quotes also serve as apostrophes: a closing one is not followed
	// by a letter, a straight opening one follows a space or a bracket.
	reSingle     = regexp.MustCompile(`(^|[\s(])['‘](?:[^'‘’]|['’]\pL){1,80}['’]([^\pL]|$)`)
	reTight      = regexp.MustCompile(`\b[A-Z]{4,}\d{2,}[A-Z0-9]*\b`) // a host name with no hyphen: "SITEDC01"
	reDomain     = regexp.MustCompile(`\b(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}\b`)
	reEmail      = regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\b`)
	reIPv4       = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b`)
	reDomainUser = regexp.MustCompile(`\b[A-Za-z0-9-]+\\[A-Za-z0-9._$-]+`)
	// A host- or account-like token: letters and digits joined by a hyphen or
	// underscore, with a digit in it ("HOST-DC01", "svc_backup2").
	reHostLike = regexp.MustCompile(`\b[A-Za-z][A-Za-z0-9]*[-_][A-Za-z0-9_-]*\d[A-Za-z0-9_-]*\b`)
	// A short host or account name: letters, then digits ("WEB01", "dc01",
	// "srv1"). See techWords for what is kept.
	reShort = regexp.MustCompile(`\b([A-Za-z]{2,})(\d+)\b`)
	// An IPv6 address: all eight groups, or any form with "::" in it. Fewer
	// groups without "::" are left alone, since a time of day looks the same.
	reIPv6 = regexp.MustCompile(`(?i)(?:\b(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}\b|\b(?:[0-9a-f]{1,4}:){1,7}(?::[0-9a-f]{1,4}){1,7}\b|\b(?:[0-9a-f]{1,4}:){1,7}:|::(?:[0-9a-f]{1,4}:){0,6}[0-9a-f]{1,4}\b)(?:/\d{1,3})?`)
)

// techWords are the letters of tokens that look like a short host name but
// name a protocol, an algorithm, a standard or a product: "SMBv1", "SHA256",
// "TLS12", "Win10", "Tier0". They are kept, unless the digits start with a
// zero as a host's number does ("TLS01"). The cost is that a host named like
// one of these ("ms2") passes.
var techWords = map[string]bool{}

func init() {
	for _, w := range strings.Fields(`md sha rc aes des rsa dh wpa tls ssl ssh smb ntlm http tcp udp oauth saml utf base crc hmac pbkdf ed curve krb
		smbv ipv ntlmv lmv tlsv sslv sshv snmpv ikev cvssv oauthv imdsv psv powershellv
		win ie office ms
		kb cve cwe rfc iso soc nist sp cis pci fips cmmc
		fy cy tier level layer phase gen top ec`) {
		techWords[w] = true
	}
}

// maxSummary is the longest summary, in characters.
const maxSummary = 150

// Summarize is the item's first sentence, without the assessor's "X observed
// a ... Security Check reporting that" opening and the bracketed change, with
// quoted names, domain names, email and IP addresses, DOMAIN\user and
// host-like tokens (letters and digits joined by a hyphen, with a digit, or
// letters then digits) replaced, and the partner in "Sharing with Example
// Partner": counts and settings, not names. Any other unquoted plain proper
// name still passes; the email says so.
func Summarize(text string) string {
	s := deck.FirstSentence(strings.TrimSpace(text))
	if m := reCheckPrefix.FindString(s); m != "" {
		s = s[len(m):]
	} else if m := reSaidPrefix.FindString(s); m != "" {
		s = s[len(m):]
	}
	if strings.HasPrefix(s, "not ") {
		s = "there is " + s // the opening cut above took it
	}
	s = reArticleOne.ReplaceAllString(s, "$1")
	s = reBracket.ReplaceAllString(s, "")
	s = Redact(s)
	if r, size := utf8.DecodeRuneInString(s); size > 0 {
		s = strings.ToUpper(string(r)) + s[size:]
	}
	return short(s)
}

// Label is an area's or a trend row's name as it may be shown: names
// replaced, and no longer than a summary.
func Label(s string) string { return short(Redact(deck.OneLine(s))) }

// short cuts a line to maxSummary characters.
func short(s string) string {
	if utf8.RuneCountInString(s) > maxSummary {
		rs := []rune(s)
		s = strings.TrimSpace(string(rs[:maxSummary-1])) + "…"
	}
	return s
}

// Redact replaces the names in a line of deck text: what Summarize lists,
// IPv6 addresses, and short host-like tokens of letters then digits ("WEB01",
// "srv1"). A name of letters only is not recognized.
func Redact(s string) string {
	s = strings.NewReplacer("\u2010", "-", "\u2011", "-", "\u00ad", "").Replace(s)
	s = reSharedWith.ReplaceAllString(s, "$1 [name]")
	s = reSingle.ReplaceAllString(s, "$1[name]$2")
	s = reQuoted.ReplaceAllString(s, "[name]")
	s = reEmail.ReplaceAllString(s, "[email]")
	s = reDomainUser.ReplaceAllString(s, "[account]")
	keepAny := func(re *regexp.Regexp, with string) {
		s = re.ReplaceAllStringFunc(s, func(m string) string {
			if m == "0.0.0.0/0" || m == "0.0.0.0" {
				return m // "any address" is a setting, not a name
			}
			return with
		})
	}
	keepAny(reIPv4, "[address]")
	s = reIPv6.ReplaceAllStringFunc(s, func(m string) string {
		if !strings.ContainsAny(m, "0123456789") {
			return m // "std::fade": words, not an address
		}
		return "[address]"
	})
	s = reDomain.ReplaceAllString(s, "[domain]")
	s = reHostLike.ReplaceAllString(s, "[name]")
	s = reTight.ReplaceAllString(s, "[name]")
	s = reShort.ReplaceAllStringFunc(s, func(m string) string {
		i := strings.IndexAny(m, "0123456789")
		if techWords[strings.ToLower(m[:i])] && (m[i] != '0' || i == len(m)-1) {
			return m
		}
		return "[name]"
	})
	return strings.TrimSuffix(strings.Join(strings.Fields(s), " "), ".")
}
