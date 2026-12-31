package appscan

// The SSL Labs grade of every website this lane knows: each web app's host and
// each live website from the domains lane. Graded weekly by
// `cti-appscan --ssllabs-grade` (internal/ssllabs), kept in
// state/appscan-ssllabs.json, and shown in the weekly report and the owners'
// emails. The rule is Jeff's: any A (A+, A, A-) is fine; everything else,
// T and M included, is "below A".

import (
	"errors"
	"fmt"
	"html"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/zany2dmax/cti-agent/internal/health"
	"github.com/zany2dmax/cti-agent/internal/ssllabs"
	"github.com/zany2dmax/cti-agent/internal/statefile"
)

// TLSStaleAfter is how old a host's newest grade may be before the lane's
// health report says so (ssllabs_stale): three weekly runs missed.
const TLSStaleAfter = 21 * 24 * time.Hour

// TLSGrade is one host's newest result.
type TLSGrade struct {
	// Grade is the worst endpoint's grade, or "" when SSL Labs could not
	// grade the host; Why then says why, in its words.
	Grade  string    `json:"grade,omitempty"`
	Why    string    `json:"why,omitempty"`
	Tested time.Time `json:"tested"`
	// Graded of Endpoints servers behind the name were graded.
	Graded    int `json:"graded,omitempty"`
	Endpoints int `json:"endpoints,omitempty"`
	// Public says SSL Labs listed the result on its public boards. It never
	// should; the report says so when it does.
	Public bool `json:"public,omitempty"`
	// NotPublic says the host was not sent to SSL Labs: it resolves only to
	// private addresses, or not at all.
	NotPublic bool `json:"notPublic,omitempty"`
}

// BelowA says the host has a grade and it is not an A.
func (g TLSGrade) BelowA() bool { return g.Grade != "" && !ssllabs.Passing(g.Grade) }

// TLSRun is what the newest grading run did.
type TLSRun struct {
	At time.Time `json:"at"`
	// Problem is why SSL Labs could not be used at all, or why new tests
	// stopped part way. Empty is a run that worked.
	Problem   string   `json:"problem,omitempty"`
	Graded    int      `json:"graded"`
	Unreached []string `json:"unreached,omitempty"`
	// ListProblem says a host list could not be read, so hosts that may be on
	// it kept their older grades. Empty is both lists read.
	ListProblem string `json:"listProblem,omitempty"`
}

// TLSState is state/appscan-ssllabs.json.
type TLSState struct {
	Run   TLSRun              `json:"run"`
	Hosts map[string]TLSGrade `json:"hosts"`
}

// DefaultTLSFile is where the grades are kept:
// $FLEET_HOME/state/appscan-ssllabs.json, or "" without FLEET_HOME.
//
// Only FLEET_HOME is read here. This package is in several lanes' commands,
// so an APPSCAN_ setting read here would count as theirs too and move out of
// appscan.env; cti-appscan alone reads the SSL Labs settings.
func DefaultTLSFile() string {
	home := strings.TrimSpace(os.Getenv("FLEET_HOME"))
	if home == "" {
		return ""
	}
	return filepath.Join(home, "state", "appscan-ssllabs.json")
}

const maxTLSBytes = 1 << 20

func (s *TLSState) validate() error {
	for h, g := range s.Hosts {
		if TLSHost(h) != h || h == "" {
			return fmt.Errorf("%w: host %q is not a plain host name", statefile.ErrInvalid, h)
		}
		if g.Grade != "" && !ssllabs.Known(g.Grade) {
			return fmt.Errorf("%w: %s has grade %q", statefile.ErrInvalid, h, g.Grade)
		}
	}
	return nil
}

// LoadTLS reads the grades. A missing file is no grades yet, not an error.
func LoadTLS(path string) (TLSState, error) {
	var s TLSState
	err := statefile.Read(path, &s, statefile.Options{MaxBytes: maxTLSBytes, Validate: s.validate})
	if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	if s.Hosts == nil {
		s.Hosts = map[string]TLSGrade{}
	}
	return s, err
}

// SaveTLS writes the grades, 0600: a list of our hosts and their weaknesses.
func SaveTLS(path string, s TLSState) error {
	return statefile.Write(path, s, statefile.Options{MaxBytes: maxTLSBytes, Validate: s.validate})
}

// TLSHost is the name SSL Labs is asked about: from a URL or a bare name,
// lower case, no port, no trailing dot. Unlike HostOf, "www." is kept: the
// bare name and the www name can be different servers with different
// certificates. "" when s holds no usable name.
func TLSHost(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return ""
		}
		s = u.Hostname()
	} else if i := strings.IndexAny(s, "/:"); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimSuffix(s, ".")
	if s == "" || len(s) > 253 {
		return ""
	}
	for _, r := range s {
		letter, digit := r >= 'a' && r <= 'z', r >= '0' && r <= '9'
		if !letter && !digit && r != '.' && r != '-' {
			return ""
		}
	}
	return s
}

// TLSTarget is one host to grade and what it is to the reader.
type TLSTarget struct {
	Host string
	// Apps are the web apps on this host (names); Sites the live websites.
	Apps  []string
	Sites []string
}

// TLSTargets is every web app's host and every live website's host, each
// once, sorted by host.
func TLSTargets(apps []App, sites []Site) []TLSTarget {
	by := map[string]*TLSTarget{}
	get := func(h string) *TLSTarget {
		t := by[h]
		if t == nil {
			t = &TLSTarget{Host: h}
			by[h] = t
		}
		return t
	}
	for _, a := range apps {
		if h := TLSHost(a.URL); h != "" {
			t := get(h)
			t.Apps = append(t.Apps, oneLineName(a.Name))
		}
	}
	for _, s := range sites {
		h := TLSHost(s.Host)
		if h == "" {
			h = TLSHost(s.URL)
		}
		if h == "" {
			h = TLSHost(s.Domain)
		}
		if h != "" {
			t := get(h)
			t.Sites = append(t.Sites, s.Domain)
		}
	}
	out := make([]TLSTarget, 0, len(by))
	for _, t := range by {
		out = append(out, *t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out
}

// Resolver looks a name up; net.DefaultResolver.LookupIPAddr in production.
type Resolver func(host string) ([]net.IP, error)

// PublicHost says whether host may be sent to SSL Labs: it resolves, and at
// least one address is public. A name that resolves only to private,
// loopback or link-local addresses is an internal site; sending it would
// tell a third party our internal names and get no grade.
//
// An error is a lookup that did not answer (the resolver is down, or timed
// out). It says nothing about the host, so it must not be recorded as "not
// public": that would replace a grade on file.
func PublicHost(host string, resolve Resolver) (bool, string, error) {
	if ip := net.ParseIP(host); ip != nil {
		if publicIP(ip) {
			return true, "", nil
		}
		return false, "a private address", nil
	}
	if !strings.Contains(host, ".") {
		return false, "not a public name", nil
	}
	ips, err := resolve(host)
	var dns *net.DNSError
	if err != nil && (!errors.As(err, &dns) || !dns.IsNotFound) {
		return false, "", fmt.Errorf("the name lookup failed: %w", err)
	}
	if len(ips) == 0 {
		return false, "does not resolve here", nil
	}
	for _, ip := range ips {
		if publicIP(ip) {
			return true, "", nil
		}
	}
	return false, "resolves only to private addresses", nil
}

func publicIP(ip net.IP) bool {
	notPublic := ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() || ip.IsMulticast() || ip.IsInterfaceLocalMulticast() || cgnat.Contains(ip)
	return !notPublic
}

// cgnat is 100.64.0.0/10, shared address space; not public, and net does not
// call it private.
var cgnat = func() *net.IPNet { _, n, _ := net.ParseCIDR("100.64.0.0/10"); return n }()

// TLSOrder is the order to test hosts in: never graded first, then oldest
// grade first, so a host the budget skipped one week goes first the next.
func TLSOrder(hosts []string, st TLSState) []string {
	out := append([]string(nil), hosts...)
	sort.SliceStable(out, func(i, j int) bool {
		a, b := st.Hosts[out[i]].Tested, st.Hosts[out[j]].Tested
		if a.Equal(b) {
			return out[i] < out[j]
		}
		return a.Before(b)
	})
	return out
}

// MergeTLS records a run. A failed call keeps the host's older grade; SSL
// Labs's own "cannot grade this" replaces it, since that is this week's
// answer. Hosts no longer on either list are dropped, unless unread names a
// list that could not be read: a host missing from targets may be on it.
// A host that failed and has no older grade is recorded as unreached, so it
// is not simply absent from the report.
func MergeTLS(st TLSState, targets []TLSTarget, notPublic map[string]string, res []ssllabs.Result,
	sum ssllabs.Summary, unread string, now time.Time) TLSState {
	keep := map[string]bool{}
	for _, t := range targets {
		keep[t.Host] = true
	}
	next := TLSState{Hosts: map[string]TLSGrade{}}
	unlisted := 0
	for h, g := range st.Hosts {
		switch {
		case g.NotPublic:
		case keep[h]:
			next.Hosts[h] = g
		case unread != "":
			next.Hosts[h] = g
			unlisted++
		}
	}
	for h, why := range notPublic {
		if keep[h] {
			next.Hosts[h] = TLSGrade{NotPublic: true, Why: why, Tested: now.UTC()}
		}
	}
	graded := 0
	for _, r := range res {
		h := TLSHost(r.Host)
		if h == "" || !keep[h] {
			continue
		}
		if r.Failed {
			continue
		}
		next.Hosts[h] = TLSGrade{Grade: r.Grade, Why: r.Why, Tested: r.Tested.UTC(),
			Graded: r.Graded, Endpoints: r.Endpoints, Public: r.Public}
		graded++
	}
	next.Run = TLSRun{At: now.UTC(), Problem: sum.Stopped, Graded: graded,
		Unreached: append([]string(nil), sum.Unreached...)}
	if unlisted > 0 {
		next.Run.ListProblem = fmt.Sprintf("%s could not be read - %d host(s) not graded, older grades kept", unread, unlisted)
	}
	for _, r := range res {
		if h := TLSHost(r.Host); r.Failed && keep[h] {
			if _, ok := next.Hosts[h]; !ok {
				next.Run.Unreached = append(next.Run.Unreached, h)
			}
		}
		if r.Failed && next.Run.Problem == "" && graded == 0 {
			next.Run.Problem = r.Why
		}
	}
	return next
}

// ResultsPage is SSL Labs's own results page for host, with hideResults=on
// so viewing it does not list the host on the public boards.
func ResultsPage(host string) string {
	q := url.Values{}
	q.Set("d", host)
	q.Set("hideResults", "on")
	return "https://www.ssllabs.com/ssltest/analyze.html?" + q.Encode()
}

// TLSLine is the report's one line for host: "TLS: A (SSL Labs, 2026-12-31)",
// with " - below A" when it is not an A. ok is false when the host has no
// entry at all (never graded, or grading is off).
func (st TLSState) TLSLine(host string) (line string, below, ok bool) {
	g, ok := st.Hosts[host]
	if !ok {
		return "", false, false
	}
	date := g.Tested.Format("2006-01-02")
	switch {
	case g.NotPublic:
		return "TLS: not tested - " + g.Why, false, true
	case g.Grade == "":
		why := g.Why
		if why == "" {
			why = "no grade"
		}
		return fmt.Sprintf("TLS: no grade (SSL Labs, %s: %s)", date, why), false, true
	}
	line = fmt.Sprintf("TLS: %s (SSL Labs, %s)", g.Grade, date)
	if g.BelowA() {
		line += " - below A"
	}
	if g.Graded > 0 && g.Graded < g.Endpoints {
		line += fmt.Sprintf(" - %d of %d servers graded", g.Graded, g.Endpoints)
	}
	if g.Public {
		line += " - FAULT: SSL Labs lists this result publicly"
	}
	return line, g.BelowA(), true
}

// TLSLineHTML is TLSLine for an email, the grade linked to SSL Labs's page.
// The link is built here from a fixed address and a checked host name.
func (st TLSState) TLSLineHTML(host string) (string, bool, bool) {
	line, below, ok := st.TLSLine(host)
	if !ok {
		return "", false, false
	}
	g := st.Hosts[host]
	if g.NotPublic || TLSHost(host) != host {
		return html.EscapeString(line), below, true
	}
	colour := "#276749"
	if below || g.Grade == "" || g.Public {
		colour = "#b3001b"
	}
	return fmt.Sprintf(`<a href="%s" style="color:%s">%s</a>`,
		html.EscapeString(ResultsPage(host)), colour, html.EscapeString(line)), below, true
}

// BelowA is the hosts with a grade that is not an A, sorted.
func (st TLSState) BelowA() []string {
	var out []string
	for h, g := range st.Hosts {
		if g.BelowA() {
			out = append(out, h)
		}
	}
	sort.Strings(out)
	return out
}

// TLSHealth adds the lane's SSL Labs gaps to a health report:
// ssllabs_unavailable when the newest run could not use SSL Labs (or there
// has been no run for over TLSStaleAfter), and ssllabs_stale for each host
// whose newest grade is older than TLSStaleAfter. enabled is whether
// the SSL Labs address is set (cti-appscan says): off, nothing is reported.
func TLSHealth(r *health.Report, st TLSState, targets []TLSTarget, enabled bool, now time.Time) {
	if !enabled {
		return
	}
	switch {
	case st.Run.At.IsZero():
		r.Add("SSL Labs", "", "ssllabs_unavailable", "no grading run yet - the weekly run grades every host")
		return
	case now.Sub(st.Run.At) > TLSStaleAfter:
		r.Add("SSL Labs", "", "ssllabs_unavailable",
			fmt.Sprintf("no grading run since %s", st.Run.At.Format("2006-01-02")))
	case st.Run.Problem != "" && st.Run.Graded == 0:
		r.Add("SSL Labs", "", "ssllabs_unavailable", st.Run.Problem)
	}
	if st.Run.ListProblem != "" {
		r.Add("SSL Labs host list", "", "ssllabs_unavailable", st.Run.ListProblem)
	}
	// A host with no entry is new since the last run (the next one grades
	// it) unless that run had it and never reached it.
	unreached := map[string]bool{}
	for _, h := range st.Run.Unreached {
		unreached[h] = true
	}
	for _, t := range targets {
		g, ok := st.Hosts[t.Host]
		switch {
		case ok && g.NotPublic:
		case !ok && unreached[t.Host]:
			r.Add(t.Host, "", "ssllabs_stale", "never graded - the weekly run did not reach it, or its test failed")
		case ok && now.Sub(g.Tested) > TLSStaleAfter:
			r.Add(t.Host, "", "ssllabs_stale", "graded "+g.Tested.Format("2006-01-02")+" - not graded in 21 days")
		}
	}
}

// TLSForReport is the grades a report shows, or nil when there are none:
// grading never ran (no SSL Labs address set), or FLEET_HOME is not set.
// warn is a line for the log when the file could not be read; the report then
// goes out without grades rather than not at all. Grades left from before
// grading was turned off still show, each with its date.
func TLSForReport() (st *TLSState, warn string) {
	path := DefaultTLSFile()
	if path == "" {
		return nil, ""
	}
	s, err := LoadTLS(path)
	if err != nil {
		return nil, "TLS grades unreadable, left out of the report: " + err.Error()
	}
	if len(s.Hosts) == 0 {
		return nil, ""
	}
	return &s, ""
}
