// cti-domains is the weekly check of the organisation's domains.
//
//	cti-domains --out r.html --text-out r.txt --subject-out r.subject
//	cti-domains --no-registrar               # DNS and web only
//	cti-domains --no-state-write             # dry run: do not advance the diff
//	cti-domains --check                      # inventory readable, GoDaddy token works
//
// For every domain in the inventory file: is it registered in the GoDaddy
// account (and is the account holding domains the file does not list), is it
// live or parked, does its certificate verify, and do its mail records match
// what the file says it does - a sending domain needs SPF, DKIM and an
// enforcing DMARC; a domain that does not send must say so in DNS so nobody
// else can send as it. Then what changed since last week.
//
// # IT DOES NOT SEND, AND IT ONLY READS
//
// Sending is cti-mailer's (--lane dom, DOM_TO against DOM_ALLOW_TO). The
// GoDaddy token is read-only and the client never requests auth codes. DNS
// and web probes are ordinary lookups and GETs of the domains we own.
package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/zany2dmax/cti-agent/internal/domains"
	"github.com/zany2dmax/cti-agent/internal/domains/godaddy"
	"github.com/zany2dmax/cti-agent/internal/domains/podgw"
	"github.com/zany2dmax/cti-agent/internal/fleetenv"
	"github.com/zany2dmax/cti-agent/internal/layout"
	"github.com/zany2dmax/cti-agent/internal/safelog"
)

const (
	exitOK  = 0
	exitErr = 1
)

func main() { os.Exit(run()) }

func logf(format string, a ...any) { fmt.Fprintf(os.Stderr, "[domains] "+format+"\n", a...) }

func die(format string, a ...any) int {
	logf("error  : "+format, a...)
	return exitErr
}

// registrarFor is a seam so the entry point can be tested without GoDaddy.
var registrarFor = func(token string) domains.Registrar { return godaddy.New(token) }

// resolver and webProber are seams for the same reason.
var (
	resolver   domains.Resolver
	webProber  domains.WebProber
	smtpProber domains.SMTPProber
)

// gatewayFor is a seam so the entry point can be tested without Proofpoint.
var gatewayFor = func(cluster, token string) domains.MailGateway {
	return &podgw.Gateway{Cluster: cluster, Token: token}
}

func defaultState() string {
	home := os.Getenv("FLEET_HOME")
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	return filepath.Join(home, "state", "domains-state.json")
}

func defaultInventory() string {
	if s := strings.TrimSpace(os.Getenv("DOMAINS_FILE")); s != "" {
		return s
	}
	return layout.Conf("domains.txt")
}

func run() int {
	// Before flag defaults are computed, so DOMAINS_FILE and FLEET_HOME from
	// the settings files apply to a run by hand exactly as they do under systemd.
	fleetenv.Load()

	inventory := flag.String("inventory", defaultInventory(), "the domain list (one per line, \"send\" marks a sender)")
	statePath := flag.String("state", defaultState(), "last week's observations, for the diff")
	noStateWrite := flag.Bool("no-state-write", false, "read last week's state but do not replace it (dry runs)")
	out := flag.String("out", "", "write the HTML here")
	textOut := flag.String("text-out", "", "write the plain-text version here")
	subjectOut := flag.String("subject-out", "", "write the subject line here (so the runner need not probe twice)")
	noRegistrar := flag.Bool("no-registrar", false, "skip GoDaddy; DNS and web checks only")
	concurrency := flag.Int("concurrency", 8, "domains probed at once")
	timeout := flag.Duration("timeout", 10*time.Second, "per-request web timeout")
	retries := flag.Int("retries", 1, "retries for a web request that got no response at all")
	csvOut := flag.String("csv-out", "", "write every probed host as CSV (sitecheck.go's columns first)")
	actionsOut := flag.String("actions-out", "",
		"write the DNS changes each domain needs as JSON, for cti-jira --domains-actions")
	websitesOut := flag.String("websites-out", "",
		"write the domains with a live website of their own (not landers, parked pages, "+
			"redirects or domains marked landing) as JSON, for the AppSec lane's coverage check")
	ticketSlot := flag.Bool("ticket-slot", false,
		"leave a slot beside the DNS changes for --stamp-ticket to fill with the lock-down ticket")
	stampTicket := flag.String("stamp-ticket", "",
		"stamp the cti-jira --ref-out FILE into the --out and --text-out reports "+
			"already written, then exit; a missing or unreadable FILE says the "+
			"status is unavailable")
	check := flag.Bool("check", false,
		"read-only: check the inventory can be read and the GoDaddy token works, print counts, and exit")
	flag.Parse()

	if *stampTicket != "" {
		return doStampTicket(*stampTicket, *out, *textOut)
	}
	if *check {
		return doCheck(*inventory)
	}

	f, err := os.Open(*inventory)
	if err != nil {
		return die("cannot read the inventory %s: %s - it lives outside the repository "+
			"(see RUNBOOK); create it with one domain per line", safelog.Line(*inventory), safelog.Line(err.Error()))
	}
	entries, problems, err := domains.ParseInventory(f)
	_ = f.Close()
	if err != nil {
		return die("reading %s: %s", safelog.Line(*inventory), safelog.Line(err.Error()))
	}
	for _, p := range problems {
		logf("warn   : %s", safelog.Line(p))
	}
	if len(entries) == 0 {
		// A report on zero domains would arrive saying "no issues".
		return die("%s lists no domains - refusing to report on nothing", safelog.Line(*inventory))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()

	opt := domains.Options{Now: time.Now(), ExpectRUA: strings.TrimSpace(os.Getenv("DOMAINS_DMARC_RUA"))}
	// THE MAIL GATEWAY. Off unless DOMAINS_MAIL_GATEWAY=pod. It reads in the
	// background while the probes run, and the lane waits for it before it
	// evaluates. See internal/domains/gateway.go for what a missing read does.
	gwStatus := &domains.GatewayStatus{}
	var gwDone chan struct{}
	gwDays := 0
	switch strings.ToLower(strings.TrimSpace(os.Getenv("DOMAINS_MAIL_GATEWAY"))) {
	case "", "off":
	case "pod":
		days := 7
		if v := strings.TrimSpace(os.Getenv("DOMAINS_GATEWAY_DAYS")); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > 28 {
				return die("DOMAINS_GATEWAY_DAYS=%q is not a number of days from 1 to 28", safelog.Line(v))
			}
			days = n
		}
		gwStatus.Enabled = true
		gwDays = days
	default:
		return die("DOMAINS_MAIL_GATEWAY=%q is not pod or off", safelog.Line(os.Getenv("DOMAINS_MAIL_GATEWAY")))
	}
	var cmp *domains.Comparison
	var regs []domains.Registration
	orgOf := map[string]domains.Registration{}
	// DOMAINS_REGISTRAR: which registrar holds the domains. godaddy (the
	// default) or none, for a fleet whose registrar the lane cannot read:
	// then the report says no registrar is configured, rather than raising
	// [REGISTRAR NOT CHECKED] every week for a check that can never run.
	switch r := strings.ToLower(strings.TrimSpace(os.Getenv("DOMAINS_REGISTRAR"))); r {
	case "", "godaddy":
	case "none", "off":
		opt.RegistrarOff = true
	default:
		return die("DOMAINS_REGISTRAR=%q is not godaddy or none", safelog.Line(r))
	}
	if opt.RegistrarOff {
		logf("note   : DOMAINS_REGISTRAR=none - no registrar is configured; registration, expiry and account checks not run")
	} else if *noRegistrar {
		logf("note   : --no-registrar - registration, expiry and account checks skipped")
	} else if tok := strings.TrimSpace(fleetenv.Secret("GODADDY_PAT")); tok == "" {
		opt.RegistrarErr = "GODADDY_PAT is not set (a secret: `sudo cti-agent-secrets set GODADDY_PAT`)"
		logf("warn   : %s - registrar checks skipped", opt.RegistrarErr)
	} else {
		reg := registrarFor(tok)
		list, err := reg.Domains(ctx)
		if err != nil {
			// Not fatal. DNS and mail posture are most of the report; the
			// subject says the registrar was not checked.
			opt.RegistrarErr = safelog.Line(err.Error())
			logf("warn   : registrar unavailable: %s", opt.RegistrarErr)
		} else {
			regs = list
			c := domains.Compare(reg.Name(), entries, regs)
			// Cancelled or long-expired registrations are history, not
			// work: their inventory lines are listed once for removal and
			// not probed, and unlisted ones are not reported at all.
			gone := c.SetAsideLapsed(opt.Now)
			if len(gone) > 0 {
				live := entries[:0:0]
				for _, e := range entries {
					if !gone[e.Name] {
						live = append(live, e)
					}
				}
				entries = live
			}
			cmp = &c
			opt.Registrar = reg.Name()
			orgOf = c.Covered
			logf("registrar: %d domain(s) in the %s account; %d inventory entr(ies) not there, "+
				"%d registration(s) not in the inventory, %d lapsed in domains.txt (not probed), "+
				"%d lapsed and unlisted (ignored)", len(regs), reg.Name(),
				len(c.NotAtRegistrar), len(c.NotInInventory), len(c.Lapsed), c.LapsedUnlisted)
		}
	}

	selectors := domains.DefaultDKIMSelectors
	if s := strings.Fields(strings.ReplaceAll(os.Getenv("DOMAINS_DKIM_SELECTORS"), ",", " ")); len(s) > 0 {
		selectors = s
	}
	// WHICH DNS. The box's own resolver may be an internal DNS server with a
	// split-horizon view: on the first real run the organisation's main
	// domain showed "no SPF record" and "no DMARC record" because the internal
	// zone for it carries neither, while the public zone carries both. This
	// lane reports what the INTERNET sees, so by default it asks public
	// resolvers, and the web and SMTP probes connect through the same answers.
	netRes, resDesc, err := dnsResolver(os.Getenv("DOMAINS_DNS_SERVERS"))
	if err != nil {
		return die("DOMAINS_DNS_SERVERS: %s", safelog.Line(err.Error()))
	}
	logf("dns    : %s", resDesc)
	var res domains.Resolver = netRes
	if resolver != nil {
		res = resolver
	}
	// Off unless DOMAINS_ALLOW_PRIVATE is 1, true or yes: a name that resolves
	// to a private or reserved address is listed, not fetched.
	allowPrivate := false
	switch strings.ToLower(strings.TrimSpace(os.Getenv("DOMAINS_ALLOW_PRIVATE"))) {
	case "1", "true", "yes", "on":
		allowPrivate = true
	}
	web := webProber
	if web == nil {
		web = domains.NetWebProber(*timeout, *retries, netRes, allowPrivate)
	}
	// SMTP greeting on the first answering MX: on unless DOMAINS_SMTP=off.
	smtpMode := ""
	sp := smtpProber
	if strings.EqualFold(strings.TrimSpace(os.Getenv("DOMAINS_SMTP")), "off") {
		sp, smtpMode = nil, "off"
	} else if sp == nil {
		port := 25
		if v := strings.TrimSpace(os.Getenv("DOMAINS_SMTP_PORT")); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > 65535 {
				return die("DOMAINS_SMTP_PORT=%q is not a port", safelog.Line(v))
			}
			port = n
		}
		sp = domains.NetSMTPProber(port, *timeout, netRes, allowPrivate)
	}
	// Started only after every setting is validated, so a configuration error
	// above never opens the (one-session) token for nothing.
	if gwStatus.Enabled {
		gwDone = make(chan struct{})
		since, to := domains.GatewayWindow(opt.Now, gwDays)
		go func() {
			defer close(gwDone)
			cluster := strings.TrimSpace(fleetenv.Secret("POD_CLUSTER_ID"))
			token := strings.TrimSpace(fleetenv.Secret("POD_API_TOKEN"))
			if cluster == "" || token == "" {
				gwStatus.Err = "POD_CLUSTER_ID and POD_API_TOKEN are not both set (credentials: `sudo cti-agent-secrets set NAME`)"
				return
			}
			// Its own deadline, not the lane's 30 minutes: a week of mail is
			// 15-20 minutes of reading and the unit allows an hour.
			gctx, gcancel := context.WithTimeout(context.Background(), 45*time.Minute)
			defer gcancel()
			ev, err := gatewayFor(cluster, token).Evidence(gctx, since, to)
			if err != nil {
				gwStatus.Err = safelog.Line(err.Error())
				return
			}
			gwStatus.Evidence = &ev
		}()
		logf("gateway: Proofpoint on Demand log, last %d day(s), reading in the background", gwDays)
	}
	p := domains.Prober{Resolver: res, Web: web, Selectors: selectors,
		Concurrency: *concurrency, PerDomain: 6 * *timeout, SMTP: sp, AllowPrivate: allowPrivate}
	results := p.Run(ctx, entries, orgOf)
	if smtpMode == "" && domains.SMTPBlocked(results) {
		smtpMode = "blocked"
		opt.SMTPBlocked = true
		logf("note   : no MX answered on the SMTP port - outbound SMTP looks blocked from this host")
	}
	// Proofpoint on Demand, from MX and SPF: off unless some domain's MX is
	// on PoD or PROOFPOINT_POD_TENANT pins the tenant.
	tenant, tenants := domains.HomeTenantWhy(results)
	domains.AssignRoutes(results, tenant)
	switch {
	case tenant != "":
		logf("pod    : Proofpoint on Demand tenant %s", safelog.Line(tenant))
	case len(tenants) > 0:
		logf("pod    : PoD tenants %v and none is a strict majority - the gateway "+
			"check is OFF this run; set PROOFPOINT_POD_TENANT", tenants)
	}
	if gwDone != nil {
		<-gwDone
		if gwStatus.Held() {
			logf("gateway: NO USABLE EVIDENCE (%s) - lock-down changes held, Jira left alone", gwStatus.HeldWhy())
		} else {
			logf("gateway: %d events read, %d outbound header-From domain(s)",
				gwStatus.Evidence.Events, len(gwStatus.Evidence.Outbound))
			if ev := gwStatus.Evidence; ev.ReceivedKnown {
				logf("gateway: mail delivered to %d recipient domain(s)", len(ev.Received))
			} else {
				logf("gateway: no recipient data (%s) - every null MX change goes to review",
					safelog.Line(ev.ReceivedWhy))
			}
		}
	}
	findings := domains.Evaluate(results, cmp, opt)
	findings = append(findings, domains.EvalGateway(results, gwStatus)...)

	prev, err := domains.LoadState(*statePath)
	if err != nil {
		// Fatal: carrying on would report "no changes" in a week that may
		// have had them, and overwrite the evidence.
		return die("%s", safelog.Line(err.Error()))
	}
	cur := domains.Snap(opt.Now, results, cmp, regs, prev)
	changes := domains.Diff(prev, cur, cmp != nil, opt.Registrar)
	findings = append(findings, domains.EvalProofpoint(results, cur, opt.Now)...)
	domains.SortFindings(findings)

	actions, skipped := domains.ActionsWithSkipped(results, opt.ExpectRUA, gwStatus)
	rep := domains.Report{Now: opt.Now, Results: results, Findings: findings, Changes: changes,
		Registrar: opt.Registrar, RegistrarErr: opt.RegistrarErr, RegistrarOff: opt.RegistrarOff, Problems: problems,
		FirstRun: prev == nil, Selectors: selectors, SMTP: smtpMode, Actions: actions,
		TicketSlot: *ticketSlot}
	if cmp != nil {
		rep.RegistrarOnly, rep.InventoryOnly, rep.Lapsed = cmp.NotInInventory, cmp.NotAtRegistrar, cmp.Lapsed
	}
	block := rep.Render()
	af := domains.NewActionsFile(opt.Now, actions)
	if gwStatus.Held() {
		af.Held, af.HeldWhy = true, gwStatus.HeldWhy()
	}
	af.Skipped = skipped
	if len(skipped) > 0 {
		logf("gateway: %d lock-down domain(s) left out because the gateway shows they send", len(skipped))
	}
	if n := nullMXReviewed(actions); n > 0 {
		logf("gateway: %d null MX change(s) moved to review: the domain receives mail, or the log cannot say", n)
	}
	logf("actions: %d exact DNS change(s), %d to review, on %d domain(s)", af.Exact, af.Review, af.Domains)

	for _, w := range []struct{ path, body string }{
		{*out, block.HTML}, {*textOut, block.Text}, {*subjectOut, block.Subject + "\n"},
		{*csvOut, string(domains.CSV(results))}, {*actionsOut, string(af.JSON())},
		{*websitesOut, string(domains.LiveWebsites(results, opt.Now).JSON())},
	} {
		if w.path == "" {
			continue
		}
		// 0600: a list of every domain we own and which ones are weak.
		if err := os.WriteFile(w.path, []byte(w.body), 0o600); err != nil {
			return die("writing %s: %s", safelog.Line(w.path), safelog.Line(err.Error()))
		}
		logf("wrote  : %s", safelog.Line(w.path))
	}
	if *out == "" && *textOut == "" {
		fmt.Print(block.Text)
	}

	// State LAST, after the report exists: a run that fails to render must
	// not advance the baseline and lose this week's changes.
	if *noStateWrite {
		logf("state  : not written (--no-state-write); next run still compares with %s",
			stateWhen(prev))
	} else {
		if err := os.MkdirAll(filepath.Dir(*statePath), 0o700); err != nil {
			return die("state dir: %s", safelog.Line(err.Error()))
		}
		if err := domains.SaveState(*statePath, cur); err != nil {
			return die("writing state: %s", safelog.Line(err.Error()))
		}
	}
	logf("subject: %s", safelog.Line(block.Subject))
	return exitOK
}

// defaultDNSServers are public resolvers, so the report describes the public
// view of every domain. Two operators, so one being unreachable is not an
// outage of the lane.
const defaultDNSServers = "1.1.1.1:53,8.8.8.8:53"

// dnsResolver builds the resolver from DOMAINS_DNS_SERVERS: empty for the
// public default, "system" for the host's own resolver, or a list of IPs
// (port optional). IPs only - a resolver named by hostname would be looked up
// through the very resolver it is meant to replace.
func dnsResolver(spec string) (*net.Resolver, string, error) {
	spec = strings.TrimSpace(spec)
	if strings.EqualFold(spec, "system") {
		return net.DefaultResolver, "the system resolver (DOMAINS_DNS_SERVERS=system)", nil
	}
	if spec == "" {
		spec = defaultDNSServers
	}
	var servers []string
	for _, s := range strings.Fields(strings.ReplaceAll(spec, ",", " ")) {
		host, port, err := net.SplitHostPort(s)
		if err != nil {
			host, port = strings.TrimSuffix(strings.TrimPrefix(s, "["), "]"), "53"
		}
		if net.ParseIP(host) == nil {
			return nil, "", fmt.Errorf("%q is not an IP address", s)
		}
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return nil, "", fmt.Errorf("%q has a bad port", s)
		}
		servers = append(servers, net.JoinHostPort(host, port))
	}
	if len(servers) == 0 {
		return nil, "", fmt.Errorf("%q lists no DNS servers", spec)
	}
	var next atomic.Uint32
	r := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			// Round-robin per attempt. The Go resolver retries a failed query
			// by dialling again, so a dead server costs one attempt, not the run.
			addr := servers[next.Add(1)%uint32(len(servers))] // #nosec G115 -- len(servers) is a handful of entries
			d := net.Dialer{Timeout: 5 * time.Second}
			return d.DialContext(ctx, network, addr)
		},
	}
	return r, "DNS servers " + strings.Join(servers, ", "), nil
}

// doCheck answers "would Tuesday's run get past its inputs?" without probing a
// single domain: the inventory parses and lists something, and the GoDaddy
// token lists the account. It writes nothing and prints counts only - no
// domain names - because the heartbeat runs it, and what a beat reads is sent
// with its context. The mail gateway is reported as configured or not; it is
// a log stream with no cheap call, so it is not exercised here.
func doCheck(inventory string) int {
	failed := 0
	f, err := os.Open(inventory) // #nosec G304 -- the operator's inventory path
	if err != nil {
		logf("FAIL   : inventory %s cannot be read: %s", safelog.Line(inventory), safelog.Line(err.Error()))
		failed++
	} else {
		entries, problems, perr := domains.ParseInventory(f)
		_ = f.Close()
		switch {
		case perr != nil:
			logf("FAIL   : inventory %s: %s", safelog.Line(inventory), safelog.Line(perr.Error()))
			failed++
		case len(entries) == 0:
			logf("FAIL   : inventory %s lists no domains", safelog.Line(inventory))
			failed++
		default:
			logf("OK     : inventory lists %d domain(s), %d line(s) with problems", len(entries), len(problems))
		}
	}

	if r := strings.ToLower(strings.TrimSpace(os.Getenv("DOMAINS_REGISTRAR"))); r == "none" || r == "off" {
		logf("note   : DOMAINS_REGISTRAR=none - no registrar to check")
	} else if r != "" && r != "godaddy" {
		logf("FAIL   : DOMAINS_REGISTRAR=%q is not godaddy or none", safelog.Line(r))
		failed++
	} else if tok := strings.TrimSpace(fleetenv.Secret("GODADDY_PAT")); tok == "" {
		logf("FAIL   : GODADDY_PAT is not set, so the registrar would not be checked (DOMAINS_REGISTRAR=none if there is none to check)")
		failed++
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		reg := registrarFor(tok)
		list, err := reg.Domains(ctx)
		cancel()
		if err != nil {
			logf("FAIL   : %s: %s", safelog.Line(reg.Name()), safelog.Line(err.Error()))
			failed++
		} else {
			logf("OK     : %s token works, %d domain(s) in the account", safelog.Line(reg.Name()), len(list))
		}
	}

	switch g := strings.ToLower(strings.TrimSpace(os.Getenv("DOMAINS_MAIL_GATEWAY"))); g {
	case "", "off":
		logf("note   : mail gateway check is off (DOMAINS_MAIL_GATEWAY)")
	case "pod":
		if strings.TrimSpace(fleetenv.Secret("POD_CLUSTER_ID")) == "" || strings.TrimSpace(fleetenv.Secret("POD_API_TOKEN")) == "" {
			logf("FAIL   : DOMAINS_MAIL_GATEWAY=pod but POD_CLUSTER_ID and POD_API_TOKEN are not both set")
			failed++
		} else {
			logf("note   : mail gateway is pod; its credentials are set but not exercised by --check")
		}
	default:
		logf("FAIL   : DOMAINS_MAIL_GATEWAY=%q is not pod or off", safelog.Line(g))
		failed++
	}

	if failed > 0 {
		logf("check  : %d problem(s); the next run would be degraded or fail", failed)
		return exitErr
	}
	logf("check  : OK")
	return exitOK
}

// doStampTicket fills the ticket slot in reports already written.
func doStampTicket(refPath, htmlPath, textPath string) int {
	ref, err := domains.ReadTicketRef(refPath)
	if err != nil {
		logf("ticket : %s unreadable (%s) - the report says the status is unavailable",
			safelog.Line(refPath), safelog.Line(err.Error()))
		ref = nil
	}
	for _, p := range []struct {
		path   string
		isHTML bool
	}{{htmlPath, true}, {textPath, false}} {
		if p.path == "" {
			continue
		}
		// #nosec G304 -- the runner's own report under $FLEET_HOME/state.
		b, err := os.ReadFile(p.path)
		if err != nil {
			return die("reading %s: %s", safelog.Line(p.path), safelog.Line(err.Error()))
		}
		out := domains.StampTicket(string(b), p.isHTML, ref)
		// Temp file and rename: a write that fails half-way must leave the
		// unstamped report, not a truncated one the runner then sends.
		tmp := p.path + ".stamp"
		// #nosec G703 -- tmp is the runner's own --out / --text-out report
		// (under $FLEET_HOME/state) plus a fixed suffix, given on the command
		// line by run-domains / run-appscan; nothing read from outside chooses it.
		if err := os.WriteFile(tmp, []byte(out), 0o600); err != nil {
			_ = os.Remove(tmp)
			return die("writing %s: %s", safelog.Line(tmp), safelog.Line(err.Error()))
		}
		if err := os.Rename(tmp, p.path); err != nil {
			_ = os.Remove(tmp)
			return die("replacing %s: %s", safelog.Line(p.path), safelog.Line(err.Error()))
		}
	}
	line, _ := domains.TicketLine(ref)
	if line == "" {
		line = "no lock-down ticket to mention"
	}
	logf("ticket : %s", safelog.Line(line))
	return exitOK
}

func stateWhen(s *domains.State) string {
	if s == nil {
		return "nothing (first run)"
	}
	return s.Taken.Format("2006-01-02")
}

// nullMXReviewed counts the MX review items on "no mail" domains, which are
// the null MX changes the gateway moved to review.
func nullMXReviewed(acts []domains.Action) int {
	n := 0
	for _, a := range acts {
		if a.Type == "MX" && !a.Exact() && a.Profile == domains.ProfileNoMail.String() {
			n++
		}
	}
	return n
}
