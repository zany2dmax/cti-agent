package jira

import (
	"encoding/csv"
	"strings"
	"testing"
	"time"
)

func stateWith(hosts []string, qids []string, kept bool) *ExposureState {
	s := &ExposureState{
		CVE: "CVE-2026-85880", HostCount: len(hosts),
		HostsHash: HostsHashOf(hosts), QIDs: sortedCopy(qids), HostsKept: kept,
		// Reported long ago, so the weekly limit is not in play unless a test
		// sets it. Zero would be pre-upgrade state, which starts the clock.
		LastReportedAt: now.Add(-30 * 24 * time.Hour),
	}
	if kept {
		s.Hosts = sortedCopy(hosts)
	}
	return s
}

func finding(hosts, qids []string) Finding {
	return Finding{CVE: "CVE-2026-85880", Hosts: hosts, QIDs: qids, KEV: true, Severity: 5}
}

func TestAnUnchangedSetSaysNothing(t *testing.T) {
	// The whole anti-noise requirement. A daily "still 441 hosts" comment is
	// the ticket storm in a different costume.
	hosts := []string{"a.example.com", "b.example.com"}
	d := DiffExposure(stateWith(hosts, []string{"1"}, true), finding(hosts, []string{"1"}), now)
	if d.Material() {
		t.Errorf("an unchanged set was reported as material: %+v", d)
	}
}

func TestOrderAndCaseAreNotDrift(t *testing.T) {
	// The scanner promises no ordering and is inconsistent about case.
	// Without normalising, the same hosts back in a different sequence would
	// comment every single morning - and the comments would be ignored
	// within a week.
	prev := stateWith([]string{"A.example.com", "b.example.com"}, []string{"1", "2"}, true)
	f := finding([]string{"b.EXAMPLE.com", "a.example.com"}, []string{"2", "1"})
	d := DiffExposure(prev, f, now)
	if d.Material() {
		t.Errorf("reordered, recased hosts were reported as drift: new=%v gone=%v",
			d.NewHosts, d.GoneHosts)
	}
	if HostsHashOf([]string{"a", "b"}) != HostsHashOf([]string{"B", "A"}) {
		t.Error("the host hash is order- or case-sensitive")
	}
}

func TestGrowthIsMaterialAndNamesTheNewHosts(t *testing.T) {
	prev := stateWith([]string{"a.example.com"}, []string{"1"}, true)
	f := finding([]string{"a.example.com", "b.example.com"}, []string{"1"})
	d := DiffExposure(prev, f, now)
	if !d.Material() {
		t.Fatal("a new host was not material")
	}
	if len(d.NewHosts) != 1 || d.NewHosts[0] != "b.example.com" {
		t.Errorf("NewHosts = %v, want [b.example.com]", d.NewHosts)
	}
	c := DriftComment(d, f, "x.csv", now)
	if !strings.Contains(c, "b.example.com") {
		t.Errorf("comment does not name the new host: %q", c)
	}
	if !strings.Contains(c, "1 -> 2 hosts") {
		t.Errorf("comment does not lead with the change: %q", c)
	}
}

func TestShrinkingAloneIsNotMaterial(t *testing.T) {
	// Sets drift downward constantly as machines reboot, agents drop off and
	// scans complete partially. Commenting on every dip means a comment most
	// mornings, which is the thing the operator ruled out.
	prev := stateWith([]string{"a.example.com", "b.example.com", "c.example.com"}, []string{"1"}, true)
	f := finding([]string{"a.example.com"}, []string{"1"})
	d := DiffExposure(prev, f, now)
	if d.Material() {
		t.Error("a shrinking set triggered a comment on its own")
	}
	if len(d.GoneHosts) != 2 {
		t.Errorf("GoneHosts = %v, want 2", d.GoneHosts)
	}
}

func TestRemediatedHostsAreReportedWhenSomethingElseEarnsAComment(t *testing.T) {
	// Progress is worth seeing; it is just not worth an interruption. So it
	// rides along rather than triggering.
	prev := stateWith([]string{"a.example.com", "b.example.com"}, []string{"1"}, true)
	f := finding([]string{"a.example.com", "c.example.com"}, []string{"1"})
	d := DiffExposure(prev, f, now)
	if !d.Material() {
		t.Fatal("a new host should make this material")
	}
	c := DriftComment(d, f, "x.csv", now)
	if !strings.Contains(c, "c.example.com") {
		t.Error("comment omits the new host")
	}
	if !strings.Contains(c, "b.example.com") || !strings.Contains(c, "no longer detected") {
		t.Errorf("comment omits the remediated host: %q", c)
	}
}

func TestReachingZeroIsMaterialAndSaysItCanBeClosed(t *testing.T) {
	// The only good news this lane produces, and the signal IT needs.
	prev := stateWith([]string{"a.example.com", "b.example.com"}, []string{"1"}, true)
	f := finding(nil, []string{"1"})
	d := DiffExposure(prev, f, now)
	if !d.Resolved || !d.Material() {
		t.Fatalf("reaching zero was not material: %+v", d)
	}
	c := DriftComment(d, f, "", now)
	if !strings.Contains(c, "No detections remain") || !strings.Contains(c, "can be closed") {
		t.Errorf("the all-clear does not say it can be closed: %q", c)
	}
}

func TestGoingFromZeroToZeroIsNotAnAllClear(t *testing.T) {
	// A ticket already at zero must not announce the all-clear every run.
	prev := stateWith(nil, []string{"1"}, true)
	d := DiffExposure(prev, finding(nil, []string{"1"}), now)
	if d.Resolved {
		t.Error("zero -> zero was reported as newly resolved")
	}
	if d.Material() {
		t.Error("zero -> zero earned a comment")
	}
}

func TestANewQIDIsMaterialEvenWithTheSameHosts(t *testing.T) {
	// A second QID on the same boxes means a new detection path for the same
	// CVE, which changes what remediation has to cover.
	hosts := []string{"a.example.com"}
	d := DiffExposure(stateWith(hosts, []string{"1"}, true), finding(hosts, []string{"1", "2"}), now)
	if !d.Material() {
		t.Fatal("a new QID was not material")
	}
	if len(d.NewQIDs) != 1 || d.NewQIDs[0] != "2" {
		t.Errorf("NewQIDs = %v, want [2]", d.NewQIDs)
	}
}

func TestAFirstLookIsNotADiscovery(t *testing.T) {
	// No stored state means an older ticket, or one filed before state
	// existed. Announcing all 441 hosts as newly affected would be a lie told
	// loudly, on the day the feature shipped.
	d := DiffExposure(nil, finding([]string{"a.example.com", "b.example.com"}, []string{"1"}), now)
	if !d.FirstLook {
		t.Error("absent state was not flagged as a first look")
	}
	if d.Material() {
		t.Error("a first look earned a comment")
	}
	if len(d.NewHosts) != 0 {
		t.Errorf("a first look reported %d new hosts", len(d.NewHosts))
	}
}

func TestAnUnstoredHostListFallsBackToCountsAndSaysSo(t *testing.T) {
	// Past MaxPropertyHosts the list is dropped to stay inside Jira's 32KB
	// property limit. The comment must then compare totals and admit it
	// cannot name hosts, rather than listing the current set as if new.
	prev := stateWith([]string{"a.example.com"}, []string{"1"}, false)
	prev.HostCount = 900
	f := finding(make([]string, 950), []string{"1"})
	d := DiffExposure(prev, f, now)
	if !d.HostsUnknown {
		t.Fatal("a dropped host list was not flagged")
	}
	if !d.Material() {
		t.Fatal("growth in the totals was not material")
	}
	if len(d.NewHosts) != 0 {
		t.Error("hosts were named despite having nothing to compare against")
	}
	c := DriftComment(d, f, "x.csv", now)
	if !strings.Contains(c, "900 -> 950") {
		t.Errorf("comment does not give the totals: %q", c)
	}
	if !strings.Contains(c, "cannot be named") {
		t.Errorf("comment does not admit it cannot name hosts: %q", c)
	}
}

func TestAnUnstoredHostListIgnoresAShrink(t *testing.T) {
	prev := stateWith(nil, []string{"1"}, false)
	prev.HostCount = 900
	d := DiffExposure(prev, finding(make([]string, 850), []string{"1"}), now)
	if d.Material() {
		t.Error("a shrink in the totals triggered a comment")
	}
}

func TestStateDropsTheHostListOnlyWhenItIsTooBig(t *testing.T) {
	small := StateFrom(finding(make([]string, MaxPropertyHosts), []string{"1"}), "CR-1", now)
	if !small.HostsKept || len(small.Hosts) != MaxPropertyHosts {
		t.Errorf("a list at the limit was dropped: kept=%v n=%d", small.HostsKept, len(small.Hosts))
	}
	big := StateFrom(finding(make([]string, MaxPropertyHosts+1), []string{"1"}), "CR-1", now)
	if big.HostsKept || len(big.Hosts) != 0 {
		t.Errorf("a list over the limit was kept: kept=%v n=%d", big.HostsKept, len(big.Hosts))
	}
	if big.HostCount != MaxPropertyHosts+1 || big.HostsHash == "" {
		t.Error("the count and hash must survive even when the list does not")
	}
}

func TestACommentNamesAtMostTwentyHosts(t *testing.T) {
	// A comment listing 400 hosts is one nobody reads to the end, and the
	// full set is attached on the same update anyway.
	prev := stateWith([]string{"old.example.com"}, []string{"1"}, true)
	hosts := []string{"old.example.com"}
	for i := 0; i < 100; i++ {
		hosts = append(hosts, "new-"+itoa(i)+".example.com")
	}
	d := DiffExposure(prev, finding(hosts, []string{"1"}), now)
	c := DriftComment(d, finding(hosts, []string{"1"}), "x.csv", now)
	if n := strings.Count(c, "* new-"); n > MaxListedInComment {
		t.Errorf("comment lists %d hosts, limit %d", n, MaxListedInComment)
	}
	if !strings.Contains(c, "and 80 more") {
		t.Errorf("comment does not say how many were omitted: %q", c)
	}
	if !strings.Contains(c, "x.csv") {
		t.Error("comment does not point at the full list")
	}
}

func TestTheClosedTicketNoteDoesNotThreatenToReopen(t *testing.T) {
	// Somebody closed it deliberately. Software that reverses a human
	// decision nightly is software that gets switched off.
	c := ClosedButDetectedComment(finding([]string{"a.example.com"}, []string{"1"}), now)
	low := strings.ToLower(c)
	if !strings.Contains(low, "has not reopened") {
		t.Errorf("the note does not say it left the ticket alone: %q", c)
	}
	if !strings.Contains(low, "will not comment again") {
		t.Errorf("the note does not promise to stay quiet: %q", c)
	}
}

func TestStateFromRoundTripsThroughTheHash(t *testing.T) {
	f := finding([]string{"b.example.com", "a.example.com"}, []string{"2", "1"})
	st := StateFrom(f, "CR-1", now)
	if st.HostsHash != HostsHashOf(f.Hosts) {
		t.Error("stored hash does not match the finding")
	}
	if st.QIDs[0] != "1" {
		t.Errorf("QIDs were not sorted: %v", st.QIDs)
	}
	if st.TicketKey != "CR-1" {
		t.Errorf("TicketKey = %q", st.TicketKey)
	}
	// IsZero(), not == or Equal(). time.Time carries a monotonic reading and
	// a location alongside the instant, so == compares more than the moment
	// and can call two identical instants different - which is what QF1009
	// is warning about. IsZero is the question actually being asked.
	if st.UpdatedAt.IsZero() {
		t.Error("UpdatedAt was not set")
	}
}

func TestTheCSVIsNeverTruncatedWhateverTheStateLimitIs(t *testing.T) {
	// A ticket with no hostnames to work on is useless, so the attachment has
	// NO cap. MaxPropertyHosts bounds only the diff bookkeeping stored on the
	// issue, and MaxListedInComment bounds only the comment prose. Three
	// limits, three jobs - and this test exists so that a future tidy-up
	// cannot quietly reuse one of them for the deliverable.
	const n = MaxPropertyHosts*2 + 500 // comfortably past the state limit
	hosts := make([]string, n)
	for i := range hosts {
		hosts[i] = "host-" + itoa(i) + ".example.com"
	}
	f := finding(hosts, []string{"92101", "92145"})

	raw, err := HostCSV(f)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(strings.NewReader(string(raw))).ReadAll()
	if err != nil {
		t.Fatalf("the CSV does not parse: %v", err)
	}
	if got := len(rows) - 1; got != n { // -1 for the header
		t.Errorf("CSV has %d host rows, want %d - the deliverable was truncated", got, n)
	}

	// And the state for the same finding DOES drop its list, which is the
	// contrast this test is pinning.
	st := StateFrom(f, "CR-1", now)
	if st.HostsKept {
		t.Error("state kept a host list well past MaxPropertyHosts")
	}
	if st.HostCount != n {
		t.Errorf("state lost the count too: %d, want %d", st.HostCount, n)
	}
}

func TestAStaleAttachmentCanOnlyOverstateExposure(t *testing.T) {
	// No new CSV is attached on a run with no material change, so the newest
	// attachment on a long-lived ticket can lag reality. That is safe in one
	// direction only, and this pins which:
	//
	// growth is always material -> a new CSV is always attached when hosts
	// appear. So the only way an attachment goes stale is hosts going AWAY,
	// which means the stale list is a SUPERSET of the real one. Somebody
	// working it patches a machine that is already clean - wasted effort, not
	// a missed host.
	prev := stateWith([]string{"a.example.com", "b.example.com"}, []string{"1"}, true)

	shrunk := DiffExposure(prev, finding([]string{"a.example.com"}, []string{"1"}), now)
	if shrunk.Material() {
		t.Fatal("setup: a shrink should not be material")
	}

	grown := DiffExposure(prev, finding(
		[]string{"a.example.com", "b.example.com", "c.example.com"}, []string{"1"}), now)
	if !grown.Material() {
		t.Error("growth was not material - a new host could go without a fresh CSV")
	}
}

func TestAComebackAfterTheAllClearNamesTheHost(t *testing.T) {
	// The stored state after "no detections remain" has no hosts. That is a
	// measurement, and the comeback comment must name what came back - not
	// claim the previous list was too large to store.
	cleared := StateFrom(finding(nil, []string{"1"}), "CR-1", now)
	if !cleared.HostsKept {
		t.Fatal("an empty host list was treated as unstored")
	}
	f := finding([]string{"host-a"}, []string{"1"})
	d := DiffExposure(&cleared, f, now)
	if !d.Material() || len(d.NewHosts) != 1 || d.HostsUnknown {
		t.Errorf("drift = %+v", d)
	}
	if strings.Contains(DriftComment(d, f, "", now), "too large") {
		t.Error("the comment says a list of zero hosts was too large to store")
	}
}

func TestAProviderThatCannotNameHostsIsStillUnstored(t *testing.T) {
	f := finding(nil, []string{"1"})
	f.HostCount = 12
	if StateFrom(f, "CR-1", now).HostsKept {
		t.Error("a count of 12 with no names was recorded as a complete list")
	}
}

const agentScope = "hosts tagged Cloud Agent in Qualys"

func TestAScopeChangeToZeroIsNotAnAllClear(t *testing.T) {
	// The ticket was counted on every host; the fleet now counts only agent
	// hosts, and none has it. That is not remediation, and must not say so.
	prev := stateWith([]string{"a.example.com", "b.example.com"}, []string{"1"}, true)
	f := finding(nil, []string{"1"})
	f.Scope = agentScope
	d := DiffExposure(prev, f, now)
	if d.Resolved || !d.Rescoped || !d.Material() {
		t.Fatalf("want a material re-scope, not resolved: %+v", d)
	}
	c := DriftComment(d, f, "", now)
	if strings.Contains(c, "No detections remain") {
		t.Errorf("a change of scope was reported as remediation: %q", c)
	}
	for _, want := range []string{"not a fix", agentScope, "(2)"} {
		if !strings.Contains(c, want) {
			t.Errorf("comment lacks %q: %q", want, c)
		}
	}
}

func TestAScopeChangeWithHostsLeftIsARecountComment(t *testing.T) {
	// The ticket's title and CSV still carry the scan-only hosts. Re-basing
	// quietly would leave IT working from that list, so it is told once, with
	// the corrected list attached.
	prev := stateWith([]string{"a.example.com", "b.example.com", "c.example.com"}, []string{"1"}, true)
	f := finding([]string{"a.example.com", "d.example.com"}, []string{"1", "2"})
	f.Scope = agentScope
	d := DiffExposure(prev, f, now)
	if !d.Rescoped || !d.Material() || d.Resolved {
		t.Fatalf("want a material recount: %+v", d)
	}
	// Across scopes nothing is comparable, so nothing is called new.
	if len(d.NewHosts) > 0 || len(d.NewQIDs) > 0 {
		t.Errorf("hosts or QIDs reported as new across a scope change: %+v", d)
	}
	c := DriftComment(d, f, "hosts.csv", now)
	for _, want := range []string{"Recounted on " + agentScope + " only: 2 host(s) (was 3)",
		"every host the scanner reports", "[^hosts.csv]"} {
		if !strings.Contains(c, want) {
			t.Errorf("comment lacks %q: %q", want, c)
		}
	}
	for _, not := range []string{"No detections remain", "Exposure changed"} {
		if strings.Contains(c, not) {
			t.Errorf("recount reads as %q: %q", not, c)
		}
	}
	// The state written after the comment is in the new scope, so the next
	// run compares normally.
	st := StateFrom(f, "CR-1", now)
	if d2 := DiffExposure(&st, f, now); d2.Rescoped || d2.Material() {
		t.Errorf("the run after a recount still sees a scope change: %+v", d2)
	}
}

func TestAScopeChangeFromNothingToNothingIsQuiet(t *testing.T) {
	prev := stateWith(nil, []string{"1"}, true)
	f := finding(nil, []string{"1"})
	f.Scope = agentScope
	d := DiffExposure(prev, f, now)
	if !d.Rescoped || d.Material() {
		t.Fatalf("zero to zero across a scope change should be a quiet re-base: %+v", d)
	}
	prev.Summary = "kept title"
	st := RebaseState(*prev, f, "CR-1", now)
	if st.Scope != agentScope || st.Summary != "kept title" || !st.LastReportedAt.Equal(prev.LastReportedAt) {
		t.Errorf("re-based state wrong: %+v", st)
	}
}

func TestATicketNamesItsHostScope(t *testing.T) {
	f := finding([]string{"a.example.com"}, []string{"1"})
	f.Scope = agentScope
	if !strings.Contains(Description(f, now, ""), "only "+agentScope) {
		t.Error("the ticket does not say which hosts it counts")
	}
}

// A ticket's stored QIDs from before detected-only QIDs are every QID mapped
// to the CVE. Compared with today's detected ones they would read as dozens
// of QIDs "no longer detected" that were never on a host.
func TestStoredMappedQIDsAreNotDiffedAgainstDetectedOnes(t *testing.T) {
	hosts := []string{"a.example.com", "b.example.com"}
	prev := stateWith(hosts, []string{"1", "2", "3", "4"}, true) // the old, full mapping
	f := finding(hosts, []string{"2"})
	f.QIDsDetected = true
	d := DiffExposure(prev, f, now)
	if len(d.NewQIDs) != 0 || len(d.GoneQIDs) != 0 {
		t.Errorf("mapped vs detected QIDs were diffed: new %v, gone %v", d.NewQIDs, d.GoneQIDs)
	}
	if d.Material() {
		t.Error("switching to detected QIDs alone must not comment")
	}
	// The next stored state says what kind of list it holds, so later runs
	// compare detected with detected.
	st := StateFrom(f, "CR-1", now)
	if !st.QIDsDetected {
		t.Fatal("state did not record that its QIDs are detected ones")
	}
	f2 := finding(hosts, []string{"2", "5"})
	f2.QIDsDetected = true
	st.LastReportedAt = now.Add(-30 * 24 * time.Hour)
	d = DiffExposure(&st, f2, now)
	if len(d.NewQIDs) != 1 || d.NewQIDs[0] != "5" || !d.Material() {
		t.Errorf("a newly detected QID: NewQIDs = %v, material %v", d.NewQIDs, d.Material())
	}
}
