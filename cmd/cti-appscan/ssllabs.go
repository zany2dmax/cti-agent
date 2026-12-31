package main

// The SSL Labs grade of every website: --ssllabs-grade (weekly, from
// run-appscan, before the report), --ssllabs-register (once, by hand) and
// --ssllabs-check (does the API answer for the address?).

import (
	"context"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/zany2dmax/cti-agent/internal/appscan"
	"github.com/zany2dmax/cti-agent/internal/config"
	"github.com/zany2dmax/cti-agent/internal/health"
	"github.com/zany2dmax/cti-agent/internal/safelog"
	"github.com/zany2dmax/cti-agent/internal/ssllabs"
	"github.com/zany2dmax/cti-agent/internal/useragent"
)

// sslProduct is this command's User-Agent token.
const sslProduct = "cti-appscan"

// sslMaxConcurrent is the most tests at once, whatever the API allows: its
// own advice is to keep concurrent tests "to a minimum".
const sslMaxConcurrent = 3

// sslMinutes is the weekly time budget: APPSCAN_SSLLABS_MINUTES, 30 by
// default, 1 to 45 (the unit has an hour, and the report still has to run).
func sslMinutes() (time.Duration, error) {
	v := strings.TrimSpace(os.Getenv("APPSCAN_SSLLABS_MINUTES"))
	if v == "" {
		return 30 * time.Minute, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > 45 {
		return 0, fmt.Errorf("APPSCAN_SSLLABS_MINUTES is %q - a whole number of minutes, 1 to 45", safelog.Line(v))
	}
	return time.Duration(n) * time.Minute, nil
}

// sslClient is the client for APPSCAN_SSLLABS_EMAIL, or an error saying how
// to turn grading on.
func sslClient() (*ssllabs.Client, error) {
	email := strings.TrimSpace(os.Getenv("APPSCAN_SSLLABS_EMAIL"))
	if email == "" {
		return nil, fmt.Errorf("APPSCAN_SSLLABS_EMAIL is not set, so TLS grading is off - set it in " +
			"fleet.d/00-core.env to the address registered with SSL Labs")
	}
	return ssllabs.New(email, useragent.String(sslProduct))
}

// doSSLCheck is --ssllabs-check: one info call. Read-only.
func doSSLCheck() int {
	c, err := sslClient()
	if err != nil {
		return die("%s", err.Error())
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	info, err := c.Info(ctx)
	if err != nil {
		return die("%s", safelog.Line(err.Error()))
	}
	fmt.Printf("SSL Labs answers for the configured address: engine %s, criteria %s, "+
		"%d test(s) at once allowed, %d running, %s between new tests\n",
		safelog.Line(info.EngineVersion), safelog.Line(info.CriteriaVersion),
		info.MaxAssessments, info.CurrentAssessments, info.CoolOff())
	for _, m := range info.Messages {
		fmt.Printf("  message: %s\n", safelog.Line(m))
	}
	return exitOK
}

// doSSLRegister is --ssllabs-register: once per address, by hand.
func doSSLRegister(dry bool, first, last, org string) int {
	c, err := sslClient()
	if err != nil {
		return die("%s", err.Error())
	}
	if strings.TrimSpace(org) == "" {
		org = strings.TrimSpace(os.Getenv("FLEET_ORG"))
	}
	reg := ssllabs.Registration{FirstName: strings.TrimSpace(first), LastName: strings.TrimSpace(last),
		Email: strings.TrimSpace(os.Getenv("APPSCAN_SSLLABS_EMAIL")), Organization: org}
	if why := reg.Check(); why != "" {
		return die("--ssllabs-register: %s - give --ssllabs-first, --ssllabs-last and --ssllabs-org "+
			"(the organization defaults to FLEET_ORG)", why)
	}
	if dry {
		fmt.Printf("would register with SSL Labs (POST %sregister):\n  first name:   %s\n  last name:    %s\n"+
			"  email:        %s\n  organization: %s\nnothing was sent\n", ssllabs.BaseURL,
			safelog.Line(reg.FirstName), safelog.Line(reg.LastName), safelog.Line(reg.Email), safelog.Line(reg.Organization))
		return exitOK
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	res, err := c.Register(ctx, reg)
	if err != nil {
		return die("%s", safelog.Line(err.Error()))
	}
	logf("ssllabs: registered - %s. Check with: cti-appscan --ssllabs-check", safelog.Line(res.Message))
	return exitOK
}

// doSSLGrade is --ssllabs-grade: grade every web app's host and every live
// website, oldest grade first, within the time budget, and keep the result
// in the state file. A dry run lists the hosts and the order and calls only
// info; it writes nothing.
func doSSLGrade(cfg config.Config, dry bool) int {
	c, err := sslClient()
	if err != nil {
		return die("%s", err.Error())
	}
	budget, err := sslMinutes()
	if err != nil {
		return die("%s", err.Error())
	}
	path := appscan.DefaultTLSFile()
	if path == "" {
		return die("FLEET_HOME is not set, so there is no state directory to keep the grades in")
	}
	st, err := appscan.LoadTLS(path)
	if err != nil {
		// Not fatal: a run rebuilds the file from this week's results.
		logf("warn   : %s unreadable, starting from no grades: %s", safelog.Line(path), safelog.Line(err.Error()))
		st = appscan.TLSState{Hosts: map[string]appscan.TLSGrade{}}
	}

	var apps []appscan.App
	var unread []string // lists this run could not read: their hosts keep their grades
	if lister, _ := newScanner(cfg).(appscan.AppLister); lister != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		a, err := lister.Apps(ctx)
		cancel()
		if err != nil {
			// Without the list, a run would drop every web app's grade.
			return die("the web app list is unavailable, so nothing was graded: %s", safelog.Line(err.Error()))
		}
		apps = a
	} else {
		logf("warn   : no scanner credentials - grading only the live websites")
		unread = append(unread, "the web app list")
	}
	sites, asOf := loadSites()
	if asOf.IsZero() && len(sites) == 0 {
		unread = append(unread, "the live-websites list") // loadSites logged why
	}
	targets := appscan.TLSTargets(apps, sites)
	if len(targets) == 0 {
		return die("no hosts to grade: no web app has a URL and there is no live-websites list")
	}

	resolve := func(h string) ([]net.IP, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		addrs, err := net.DefaultResolver.LookupIPAddr(ctx, h)
		ips := make([]net.IP, 0, len(addrs))
		for _, a := range addrs {
			ips = append(ips, a.IP)
		}
		return ips, err
	}
	notPublic := map[string]string{}
	var unresolved []ssllabs.Result // a lookup that did not answer is a failed test: the older grade stays
	var hosts []string
	for _, t := range targets {
		ok, why, err := appscan.PublicHost(t.Host, resolve)
		if err != nil {
			unresolved = append(unresolved, ssllabs.Result{Host: t.Host, Failed: true, Why: err.Error()})
			continue
		}
		if !ok {
			notPublic[t.Host] = why
			continue
		}
		hosts = append(hosts, t.Host)
	}
	hosts = appscan.TLSOrder(hosts, st)

	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	if dry {
		info, err := c.Info(ctx)
		if err != nil {
			logf("warn   : %s", safelog.Line(err.Error()))
		} else {
			logf("ssllabs: %d test(s) at once allowed, %d running, %s between new tests",
				info.MaxAssessments, info.CurrentAssessments, info.CoolOff())
		}
		fmt.Printf("would grade %d host(s) in this order, within %s:\n", len(hosts), budget)
		for i, h := range hosts {
			last := "never graded"
			if g, ok := st.Hosts[h]; ok && !g.Tested.IsZero() {
				last = "last " + g.Tested.Format("2006-01-02")
				if g.Grade != "" {
					last += ", " + g.Grade
				}
			}
			fmt.Printf("  %2d. %s (%s)\n", i+1, h, last)
		}
		for _, t := range targets {
			if why, ok := notPublic[t.Host]; ok {
				fmt.Printf("  not sent: %s - %s\n", t.Host, why)
			}
		}
		for _, r := range unresolved {
			fmt.Printf("  not sent: %s - %s\n", r.Host, safelog.Line(r.Why))
		}
		fmt.Println("nothing was tested or written")
		return exitOK
	}

	logf("ssllabs: grading %d host(s), %d not public, within %s", len(hosts), len(notPublic), budget)
	res, sum, err := ssllabs.Grade(ctx, c, hosts, ssllabs.Options{MaxConcurrent: sslMaxConcurrent})
	if err != nil {
		// Recorded, so the report and the health check can say so, and the
		// older grades kept.
		sum.Stopped = err.Error()
		sum.Unreached = hosts
		logf("warn   : SSL Labs unavailable, nothing graded: %s", safelog.Line(err.Error()))
	}
	res = append(res, unresolved...)
	next := appscan.MergeTLS(st, targets, notPublic, res, sum, strings.Join(unread, " and "), time.Now())
	if err := appscan.SaveTLS(path, next); err != nil {
		return die("saving %s: %s", safelog.Line(path), safelog.Line(err.Error()))
	}
	below := next.BelowA()
	logf("ssllabs: %d graded, %d below A, %d not reached this week", next.Run.Graded, len(below), len(sum.Unreached))
	for _, r := range res {
		if r.Public {
			logf("FAULT  : SSL Labs lists %s publicly - publish was never sent; check the result on its site",
				safelog.Line(r.Host))
		}
		if r.Failed {
			logf("warn   : %s: %s - its older grade, if any, is kept", safelog.Line(r.Host), safelog.Line(r.Why))
		}
	}
	if next.Run.ListProblem != "" {
		logf("warn   : %s", safelog.Line(next.Run.ListProblem))
	}
	if sum.Stopped != "" {
		logf("warn   : new tests stopped: %s", safelog.Line(sum.Stopped))
	}
	// Never fatal past this point: the report goes out with the grades on file.
	return exitOK
}

// tlsGaps is the SSL Labs part of the lane's health report (TLSHealth), for
// --audit. Nothing when grading is off.
func tlsGaps(apps []appscan.App) []health.Gap {
	if strings.TrimSpace(os.Getenv("APPSCAN_SSLLABS_EMAIL")) == "" {
		return nil
	}
	now := time.Now()
	r := health.New("appscan", now)
	path := appscan.DefaultTLSFile()
	st, err := appscan.LoadTLS(path)
	if err != nil || path == "" {
		why := "FLEET_HOME is not set"
		if err != nil {
			why = "the grades file is unreadable: " + err.Error()
		}
		r.Add("SSL Labs", "", "ssllabs_unavailable", why)
		return r.Gaps
	}
	sites, _ := loadSites()
	appscan.TLSHealth(&r, st, appscan.TLSTargets(apps, sites), true, now)
	return r.Gaps
}
