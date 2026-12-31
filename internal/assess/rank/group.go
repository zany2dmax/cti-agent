package rank

import (
	"sort"
	"strings"

	"github.com/zany2dmax/cti-agent/internal/assess/deck"
)

// theme is one piece of work that several findings ask for. Fixing them one
// by one makes no sense, and listed one by one the largest theme (public
// exposure) fills the whole top list.
type theme struct {
	key    string
	action string
	item   func(first string, internet bool) bool // a lettered item's first sentence
	metric func(area, name string) bool           // a trend row
}

// ThemeVulns is the area that counts every open vulnerability.
const ThemeVulns = "vulnerabilities"

func hasAny(s string, subs ...string) bool {
	for _, x := range subs {
		if has(s, x) {
			return true
		}
	}
	return false
}

// themes, first match wins: the named identity problems come before public
// exposure, which is the widest. The order also settles a tie in score.
var themes = []theme{
	{key: "compromised-passwords", action: "Reset compromised passwords and check their sign-ins",
		item:   func(t string, _ bool) bool { return has(t, "compromised password") },
		metric: func(_, n string) bool { return has(n, "compromised password") }},
	{key: "inbox-rules", action: "Review and remove suspicious inbox rules",
		item: func(t string, _ bool) bool { return has(t, "inbox rule") }},
	{key: "mfa", action: "Enforce MFA and block risky sign-ins",
		item: func(t string, _ bool) bool {
			return hasAny(t, "conditional access", "mfa configured", "smtp auth")
		}},
	{key: "domain-controllers", action: "Harden the domain controllers",
		metric: func(a, n string) bool { return hasAny(a, "ldap", "krbtgt") || has(n, "stealthy") }},
	{key: "admin-roles", action: "Cut permanent and unneeded admin roles",
		item: func(t string, _ bool) bool {
			return hasAny(t, "privileged role", "global admin", "deprecated owner", "owner built-in role")
		}},
	{key: "rmm", action: "Review remote-access (RMM) tools",
		metric: func(a, n string) bool { return has(a, "remote monitoring") || has(n, "rmm") }},
	{key: ThemeVulns, action: "Patch open vulnerabilities, any known to be exploited first",
		metric: func(a, n string) bool { return has(a, "vulnerab") && !has(a, "external") && has(n, "cve") }},
	{key: "local-admins", action: "Fix shared and excess local admin rights",
		metric: func(a, n string) bool { return has(a, "local admin") || has(n, "privilege escalation") }},
	{key: "app-permissions", action: "Review applications with excessive permissions",
		item: func(t string, _ bool) bool {
			return has(t, "application") && hasAny(t, "write permission", "management permission", "application permissions", "api permissions")
		}},
	{key: "stale-accounts", action: "Disable stale accounts and review external users",
		item:   func(t string, _ bool) bool { return has(t, "external users", "with access") },
		metric: func(a, _ string) bool { return has(a, "stale account") }},
	{key: "public-exposure", action: "Close public network exposure",
		item: func(t string, internet bool) bool {
			return internet || hasAny(t, "network security group", "nsgs that")
		}},
}

func itemTheme(first string, internet bool) string {
	for _, t := range themes {
		if t.item != nil && t.item(first, internet) {
			return t.key
		}
	}
	return ""
}

func metricTheme(area, name string) string {
	for _, t := range themes {
		if t.metric != nil && t.metric(area, name) {
			return t.key
		}
	}
	return ""
}

// Each further finding in a group adds a little, up to a limit: one piece of
// work that closes several findings is worth more, but many small ones never
// outrank a serious one by number alone.
const (
	perMember  = 5
	maxMembers = 15
)

// Group joins the candidates that one piece of work would fix, and returns
// the result scored and sorted, best first. A candidate with no theme stays
// as it is. A group scores as its best member, plus the points above.
func Group(cs []Candidate) []Candidate {
	members := map[string][]Candidate{}
	var out []Candidate
	for _, c := range cs {
		if c.Theme == "" {
			c.Members = []string{c.Key}
			out = append(out, c)
			continue
		}
		members[c.Theme] = append(members[c.Theme], c)
	}
	for _, t := range themes {
		ms := members[t.key]
		if len(ms) == 0 {
			continue
		}
		sort.SliceStable(ms, func(i, j int) bool { return better(ms[i], ms[j]) })
		g := ms[0]
		g.Key = t.key
		g.Action = t.action
		g.Reasons = append([]string(nil), ms[0].Reasons...)
		seen := map[string]bool{}
		for _, m := range ms {
			g.Required = g.Required || m.Required
			g.New = g.New || m.New
			if g.Lead == "" {
				g.Lead = m.Lead
			}
			if severityRank(m.Severity) < severityRank(g.Severity) {
				g.Severity = m.Severity
			}
			if !seen[m.Key] {
				seen[m.Key] = true
				g.Members = append(g.Members, m.Key)
			}
		}
		if n := len(g.Members) - 1; n > 0 {
			add := n * perMember
			if add > maxMembers {
				add = maxMembers
			}
			g.Score += add
			g.Reasons = append(g.Reasons, deck.Itoa(n+1)+" related findings")
			g.Summary += " (and " + deck.Itoa(n) + " more)"
		}
		g.Summary = t.action + ". " + g.Summary
		sort.Slice(g.Members, func(i, j int) bool { return deck.IDLess(g.Members[i], g.Members[j]) })
		out = append(out, g)
	}
	sort.SliceStable(out, func(i, j int) bool { return better(out[i], out[j]) })
	return out
}

// themeOrder places an action among the themes; anything else comes after.
func themeOrder(c Candidate) int {
	if c.Action != "" {
		for i, t := range themes {
			if t.key == c.Key {
				return i
			}
		}
	}
	return len(themes)
}

func severityRank(s string) int {
	for i, x := range deck.Severities {
		if s == x {
			return i
		}
	}
	return len(deck.Severities)
}

// IDs lists the findings behind a candidate, at most limit of them (0: all).
func (c Candidate) IDs(limit int) string {
	if len(c.Members) == 0 {
		return c.Key
	}
	if limit <= 0 || len(c.Members) <= limit {
		return strings.Join(c.Members, ", ")
	}
	return strings.Join(c.Members[:limit], ", ") + " +" + deck.Itoa(len(c.Members)-limit)
}
