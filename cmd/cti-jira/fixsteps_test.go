package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/zany2dmax/cti-agent/internal/jira"
	"github.com/zany2dmax/cti-agent/internal/vulnlookup"
)

type fakeFixes struct {
	calls [][]string
	err   error
}

func (ff *fakeFixes) Fixes(_ context.Context, ids []string) (map[string]vulnlookup.Fix, error) {
	ff.calls = append(ff.calls, ids)
	out := map[string]vulnlookup.Fix{}
	for _, id := range ids {
		out[id] = vulnlookup.Fix{ID: id, Title: "Fix for " + id,
			VendorRefs: []vulnlookup.VendorRef{{ID: "KB1", URL: "https://example.com/kb1"}}}
	}
	return out, ff.err
}

func presentWithQIDs(hostQIDs map[string][]string, detected ...string) vulnlookup.Result {
	var hosts []string
	for h := range hostQIDs {
		hosts = append(hosts, h)
	}
	return vulnlookup.Result{Status: vulnlookup.StatusPresent, Hosts: hosts, HostCount: len(hosts),
		ExternalIDs: detected, DetectedIDs: detected, HostIDs: hostQIDs}
}

func TestEachQIDsFixIsFetchedOncePerRun(t *testing.T) {
	sc := &scanner{answers: map[string]vulnlookup.Result{
		"CVE-2026-1": presentWithQIDs(map[string][]string{"a": {"10", "20"}}, "10", "20"),
		"CVE-2026-2": presentWithQIDs(map[string][]string{"b": {"20"}}, "20"),
	}}
	ff := &fakeFixes{}
	look := withFixes(sc.look, ff)
	r1, _ := look(context.Background(), "CVE-2026-1")
	r2, _ := look(context.Background(), "CVE-2026-2")
	if len(ff.calls) != 1 || strings.Join(ff.calls[0], ",") != "10,20" {
		t.Errorf("fetches = %v, want one, for 10 and 20", ff.calls)
	}
	if len(r1.Fixes) != 2 || r2.Fixes["20"].Title != "Fix for 20" {
		t.Errorf("fixes not attached: %v / %v", r1.Fixes, r2.Fixes)
	}
}

func TestAFailedFixFetchCostsTheFixNotTheLookup(t *testing.T) {
	sc := &scanner{answers: map[string]vulnlookup.Result{
		"CVE-2026-1": presentWithQIDs(map[string][]string{"a": {"10"}}, "10"),
	}}
	failing := &failingFixes{}
	res, err := withFixes(sc.look, failing)(context.Background(), "CVE-2026-1")
	if err != nil || res.Status != vulnlookup.StatusPresent || len(res.Hosts) != 1 {
		t.Errorf("the lookup failed with the fix fetch: %v %+v", err, res)
	}
	if res.Fixes != nil {
		t.Errorf("fixes = %v, want none", res.Fixes)
	}
}

type failingFixes struct{}

func (failingFixes) Fixes(context.Context, []string) (map[string]vulnlookup.Fix, error) {
	return nil, errors.New("qualys refused the KnowledgeBase request (1965)")
}

func fixScanner() *scanner {
	res := presentWithQIDs(map[string][]string{"host-a": {"92535"}, "host-b": {"92535"}}, "92535")
	res.Evidence = map[string]map[string]string{"host-a": {"92535": "Missing Patch/KB: KB5143583"}}
	res.Fixes = map[string]vulnlookup.Fix{"92535": {ID: "92535", Title: "Microsoft IIS RCE", Patchable: "1"}}
	return &scanner{answers: map[string]vulnlookup.Result{"CVE-2026-85880": res}}
}

func TestPostFixStepsCommentsOnceAndRecordsIt(t *testing.T) {
	fj, c := newFakeJira(t, ticket("SEC-1", "CVE-2026-85880", "indeterminate"))
	previously(fj, "SEC-1", "CVE-2026-85880", "host-a", "host-b")
	before := fj.state["SEC-1"]
	withScanner(t, fixScanner())

	if rc := doPostFixSteps(context.Background(), c, testCfg, true, time.Now()); rc != exitOK {
		t.Fatalf("rc = %d", rc)
	}
	if n := len(fj.comments["SEC-1"]); n != 1 {
		t.Fatalf("%d comments, want 1", n)
	}
	body := fj.comments["SEC-1"][0]
	for _, want := range []string{"h3. How to fix", "filed before the CTI agent added fix steps",
		"*Microsoft IIS RCE*  (QID 92535, 2 host(s))", "|KB5143583|1|"} {
		if !strings.Contains(body, want) {
			t.Errorf("comment missing %q:\n%s", want, body)
		}
	}
	st := fj.state["SEC-1"]
	if st.FixStepsAt.IsZero() || !st.QIDsDetected || strings.Join(st.QIDs, ",") != "92535" {
		t.Errorf("not recorded: %+v", st)
	}
	// What IT was last told about hosts is the follow-up's, and stays.
	if st.HostsHash != before.HostsHash || !st.LastReportedAt.Equal(before.LastReportedAt) {
		t.Errorf("the stored host set changed: %+v", st)
	}

	// A second run posts nothing.
	if rc := doPostFixSteps(context.Background(), c, testCfg, true, time.Now()); rc != exitOK {
		t.Fatalf("rc = %d", rc)
	}
	if n := len(fj.comments["SEC-1"]); n != 1 {
		t.Errorf("%d comments after a second run, want still 1", n)
	}
}

func TestPostFixStepsDryRunWritesNothing(t *testing.T) {
	fj, c := newFakeJira(t, ticket("SEC-1", "CVE-2026-85880", "indeterminate"))
	withScanner(t, fixScanner())
	if rc := doPostFixSteps(context.Background(), c, testCfg, false, time.Now()); rc != exitOK {
		t.Fatalf("rc = %d", rc)
	}
	if len(fj.comments) != 0 || len(fj.propPuts) != 0 {
		t.Errorf("a dry run wrote: comments %v, state %v", fj.comments, fj.propPuts)
	}
}

func TestPostFixStepsLeavesClosedAndFixedTicketsAlone(t *testing.T) {
	fj, c := newFakeJira(t,
		ticket("SEC-1", "CVE-2026-1", "done"),
		ticket("SEC-2", "CVE-2026-2", "indeterminate"))
	withScanner(t, &scanner{answers: map[string]vulnlookup.Result{
		"CVE-2026-1": fixScanner().answers["CVE-2026-85880"],
		"CVE-2026-2": {Status: vulnlookup.StatusNotPresent, DetectedIDs: []string{}},
	}})
	if rc := doPostFixSteps(context.Background(), c, testCfg, true, time.Now()); rc != exitOK {
		t.Fatalf("rc = %d", rc)
	}
	if len(fj.comments) != 0 {
		t.Errorf("commented on a closed or fixed ticket: %v", fj.comments)
	}
}

func TestATicketFiledWithFixStepsIsRecordedAsHavingThem(t *testing.T) {
	f := jira.Finding{CVE: "CVE-2026-1", QIDs: []string{"1"}, QIDsDetected: true,
		Hosts: []string{"a"}, HostQIDs: map[string][]string{"a": {"1"}},
		Fixes: map[string]jira.Fix{"1": {Title: "x"}}}
	if !f.HasFixSteps() {
		t.Error("a finding with a fix record has no fix steps")
	}
	f.Fixes = nil
	if f.HasFixSteps() {
		t.Error("a finding with nothing to say has fix steps")
	}
}

func TestThePostFixStepsFlagRunsAlone(t *testing.T) {
	if got := runWithArgs(t, "--post-fix-steps", "--follow-up", "--dry-run"); got == exitOK {
		t.Error("--post-fix-steps with --follow-up was accepted")
	}
}

// runWithArgs runs the command's flag handling with these arguments.
func runWithArgs(t *testing.T, args ...string) int {
	t.Helper()
	savedArgs, savedFlags := os.Args, flag.CommandLine
	t.Cleanup(func() { os.Args, flag.CommandLine = savedArgs, savedFlags })
	os.Args = append([]string{"cti-jira"}, args...)
	flag.CommandLine = flag.NewFlagSet("cti-jira", flag.ContinueOnError)
	flag.CommandLine.SetOutput(io.Discard)
	return run()
}
