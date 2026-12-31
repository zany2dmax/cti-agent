package defender

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zany2dmax/cti-agent/internal/ticketref"
)

// Invented IDs only: the repository is public.
const (
	tSub   = "11111111-2222-3333-4444-555555555555"
	tVM    = "/subscriptions/" + tSub + "/resourcegroups/rg-test/providers/microsoft.compute/virtualmachines/vm-sql-01"
	tAlert = "/subscriptions/" + tSub + "/resourcegroups/rg-test/providers/microsoft.security/locations/centralus/alerts/2517000000000000000_aaaa"
)

func alertRowJSON(id, sev, status, title, uri string) json.RawMessage {
	row := map[string]any{
		"id": id, "name": "x", "subscriptionId": tSub,
		"properties": map[string]any{
			"alertDisplayName": title, "alertType": "SQL.VM_SQLInjection", "severity": sev, "status": status,
			"description": "A possible SQL injection attempt.", "intent": "PreAttack",
			"startTimeUtc": "2026-12-27T19:20:00Z", "timeGeneratedUtc": "2026-12-27T19:23:00Z",
			"alertUri":         uri,
			"remediationSteps": []string{"Check the application's queries.", "Block the source address."},
			"resourceIdentifiers": []map[string]string{
				{"type": "LogAnalytics", "workspaceId": "x"},
				{"type": "AzureResource", "azureResourceId": strings.ToUpper(tVM)},
			},
			"entities": []map[string]any{
				{"type": "ip", "address": "203.0.113.7"},
				{"type": "account", "name": "svc_app", "ntDomain": "CORP"},
				{"type": "azure-resource", "resourceId": tVM},
				{"type": "ip", "address": "203.0.113.7"},
			},
		},
	}
	b, _ := json.Marshal(row)
	return b
}

func TestAlertsQueryBounds(t *testing.T) {
	for _, d := range []int{0, -1, 31} {
		if _, err := AlertsQuery(d); err == nil {
			t.Errorf("AlertsQuery(%d) accepted", d)
		}
	}
	q, err := AlertsQuery(7)
	if err != nil || !strings.Contains(q, "ago(7d)") || !strings.Contains(q, "microsoft.security/locations/alerts") {
		t.Fatalf("AlertsQuery(7) = %q, %v", q, err)
	}
}

func TestParseAlerts(t *testing.T) {
	rows := []json.RawMessage{
		alertRowJSON(strings.ToUpper(tAlert), "High", "Active", "Potential SQL Injection",
			"https://portal.azure.com/#blade/x/alertId/1"),
		alertRowJSON(tAlert, "High", "Active", "duplicate", ""),
		alertRowJSON("/subscriptions/not-an-alert", "High", "Active", "bad id", ""),
		alertRowJSON(tAlert+"b", "Severe", "Active", "bad severity", ""),
		json.RawMessage(`{"id": 7}`),
	}
	as, problems := ParseAlerts(rows)
	if len(as) != 1 {
		t.Fatalf("got %d alerts, want 1: %+v", len(as), as)
	}
	if len(problems) != 3 {
		t.Errorf("got %d problems, want 3: %v", len(problems), problems)
	}
	a := as[0]
	if a.ID != tAlert || a.Resource != tVM || a.Host != "vm-sql-01" || a.Severity != "High" || !a.Open() {
		t.Errorf("parsed %+v", a)
	}
	if a.Portal == "" || a.Start.IsZero() || len(a.Remediation) != 2 {
		t.Errorf("portal %q, start %v, remediation %v", a.Portal, a.Start, a.Remediation)
	}
	want := []string{"ip 203[.]0[.]113[.]7", `account CORP\svc_app`}
	if strings.Join(a.Entities, "|") != strings.Join(want, "|") {
		t.Errorf("entities %q, want %q", a.Entities, want)
	}
}

func TestParseAlertsDropsForeignLinks(t *testing.T) {
	for _, uri := range []string{
		"https://portal.azure.com.evil.test/x", "http://portal.azure.com/x", "https://user@portal.azure.com/x",
		"https://portal.azure.com:8443/x", "javascript:alert(1)",
	} {
		as, _ := ParseAlerts([]json.RawMessage{alertRowJSON(tAlert, "High", "Active", "t", uri)})
		if len(as) != 1 || as[0].Portal != "" {
			t.Errorf("link %q kept as %q", uri, as[0].Portal)
		}
	}
}

func mkAlert(id, status string) Alert {
	return Alert{ID: id, Subscription: tSub, Severity: "High", Status: status, Title: "Potential SQL Injection",
		Host: "vm-sql-01", Resource: tVM}
}

func TestDiffAlertsLifecycle(t *testing.T) {
	day1 := time.Date(2026, 12, 27, 19, 30, 0, 0, time.UTC)
	ch, s := DiffAlerts(NewAlertState(), []Alert{mkAlert(tAlert, AlertActive)}, "High", nil, day1)
	if len(ch) != 1 || ch[0].Kind != AlertNew || ch[0].Group == "" {
		t.Fatalf("first run: %+v", ch)
	}
	g1 := ch[0].Group
	MarkAlertsEmailed(s, ch, day1)

	// Same alert again, now InProgress: nothing to report.
	ch, s = DiffAlerts(s, []Alert{mkAlert(tAlert, AlertInProgress)}, "High", nil, day1.Add(15*time.Minute))
	if len(ch) != 0 || s.Alerts[tAlert].Status != AlertInProgress || s.Alerts[tAlert].LastEmailed == nil {
		t.Fatalf("repeat: %+v %+v", ch, s.Alerts[tAlert])
	}

	// Dismissed in Defender.
	ch, s = DiffAlerts(s, []Alert{mkAlert(tAlert, AlertDismissed)}, "High", nil, day1.Add(time.Hour))
	if len(ch) != 1 || ch[0].Kind != AlertClosedDis || ch[0].Group != g1 || s.Alerts[tAlert].ClosedAt == nil {
		t.Fatalf("dismissed: %+v", ch)
	}

	// Active again the next day: reopened, in a new group.
	ch, s = DiffAlerts(s, []Alert{mkAlert(tAlert, AlertActive)}, "High", nil, day1.Add(24*time.Hour))
	if len(ch) != 1 || ch[0].Kind != AlertReopened || ch[0].Group == g1 || s.Alerts[tAlert].ClosedAt != nil {
		t.Fatalf("reopened: %+v", ch)
	}

	// Resolved.
	ch, _ = DiffAlerts(s, []Alert{mkAlert(tAlert, AlertResolved)}, "High", nil, day1.Add(25*time.Hour))
	if len(ch) != 1 || ch[0].Kind != AlertClosedRes {
		t.Fatalf("resolved: %+v", ch)
	}
}

func TestDiffAlertsQuietCases(t *testing.T) {
	now := time.Date(2026, 12, 27, 20, 0, 0, 0, time.UTC)
	med := mkAlert(tAlert, AlertActive)
	med.Severity = "Medium"
	done := mkAlert(tAlert+"2", AlertResolved)
	ch, s := DiffAlerts(NewAlertState(), []Alert{med, done}, "High", []string{"row 3 did not parse"}, now)
	if len(ch) != 0 {
		t.Errorf("a Medium alert or one first seen closed was reported: %+v", ch)
	}
	if _, ok := s.Alerts[tAlert]; ok {
		t.Error("a Medium alert was tracked at min severity High")
	}
	if r := s.Alerts[tAlert+"2"]; r == nil || r.ClosedAt == nil {
		t.Error("an alert first seen closed was not recorded as closed")
	}
	if len(s.Problems) != 1 || !s.LastRun.Equal(now) {
		t.Errorf("problems %v, last run %v", s.Problems, s.LastRun)
	}
	// Not returned any more (aged out of the lookback) and still open: kept,
	// never closed by absence; pruned only after keepAlerts.
	_, s2 := DiffAlerts(NewAlertState(), []Alert{mkAlert(tAlert, AlertActive)}, "High", nil, now)
	ch, s3 := DiffAlerts(s2, nil, "High", nil, now.Add(10*24*time.Hour))
	if len(ch) != 0 || s3.Alerts[tAlert] == nil || s3.Alerts[tAlert].ClosedAt != nil {
		t.Errorf("absent alert: %+v %+v", ch, s3.Alerts[tAlert])
	}
	_, s4 := DiffAlerts(s3, nil, "High", nil, now.Add(keepAlerts+time.Hour))
	if _, ok := s4.Alerts[tAlert]; ok {
		t.Error("an alert unseen for longer than keepAlerts was kept")
	}
}

func TestAlertGroupKey(t *testing.T) {
	d := time.Date(2026, 12, 27, 23, 59, 0, 0, time.UTC)
	a, b := AlertGroupKey(tVM, tAlert, d), AlertGroupKey(tVM, tAlert+"2", d.Add(-time.Hour))
	if a != b || !ValidAlertGroup(a) {
		t.Errorf("same resource, same day: %q %q", a, b)
	}
	if AlertGroupKey(tVM, tAlert, d.Add(2*time.Minute)) == a {
		t.Error("the next UTC day has the same group")
	}
	if AlertGroupKey("", tAlert, d) == AlertGroupKey("", tAlert+"2", d) {
		t.Error("two alerts with no resource share a group")
	}
}

func TestAlertTicketsGroups(t *testing.T) {
	now := time.Date(2026, 12, 27, 20, 0, 0, 0, time.UTC)
	a1, a2 := mkAlert(tAlert, AlertActive), mkAlert(tAlert+"2", AlertActive)
	a1.Portal = "https://portal.azure.com/#blade/x"
	_, s := DiffAlerts(NewAlertState(), []Alert{a1, a2}, "High", nil, now)
	x := AlertContext{Paths: map[string]string{"vm-sql-01": "High risk attack path, first seen 2026-12-11"}}
	tf := AlertTickets(s, []Alert{a1, a2}, x, 7*24*time.Hour, now)
	if err := tf.Validate(); err != nil {
		t.Fatal(err)
	}
	if len(tf.Groups) != 1 || len(tf.Groups[0].Alerts) != 2 || !tf.Groups[0].Open || tf.Groups[0].Dismissed {
		t.Fatalf("groups %+v", tf.Groups)
	}
	if tf.Groups[0].Facts[0][0] != "On an attack path" {
		t.Errorf("facts %v", tf.Groups[0].Facts)
	}
	h1 := tf.Groups[0].Hash

	// Both dismissed: the group is closed and Dismissed, and its hash moved.
	a1.Status, a2.Status = AlertDismissed, AlertDismissed
	_, s = DiffAlerts(s, []Alert{a1, a2}, "High", nil, now.Add(time.Hour))
	tf = AlertTickets(s, []Alert{a1, a2}, x, 7*24*time.Hour, now.Add(time.Hour))
	g := tf.Groups[0]
	if g.Open || !g.Dismissed || g.Hash == h1 {
		t.Errorf("closed group %+v", g)
	}
	// One resolved, one dismissed: closed, not Dismissed.
	a1.Status = AlertResolved
	s.Alerts[tAlert].Status = AlertResolved
	tf = AlertTickets(s, []Alert{a1, a2}, x, 7*24*time.Hour, now.Add(time.Hour))
	if tf.Groups[0].Dismissed {
		t.Error("a group with a resolved alert counts as dismissed")
	}
	// Out of the window: not listed.
	if tf = AlertTickets(s, nil, x, time.Hour, now.Add(30*time.Hour)); len(tf.Groups) != 0 {
		t.Errorf("an old group was listed: %+v", tf.Groups)
	}
}

func TestAlertTicketsValidate(t *testing.T) {
	ok := TicketAlert{ID: tAlert, Title: "t", Severity: "High", Status: AlertActive}
	good := AlertTicketsFile{Schema: AlertTicketsSchema, Groups: []AlertGroup{{Key: "0123456789abcdef-20261227", Alerts: []TicketAlert{ok}}}} // gitleaks:allow: an invented ticket group key, no secret
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	bad := []func(*AlertTicketsFile){
		func(f *AlertTicketsFile) { f.Schema = "x" },
		func(f *AlertTicketsFile) { f.Groups[0].Key = "../../etc" },
		func(f *AlertTicketsFile) { f.Groups = append(f.Groups, f.Groups[0]) },
		func(f *AlertTicketsFile) { f.Groups[0].Alerts[0].ID = "nope" },
		func(f *AlertTicketsFile) { f.Groups[0].Alerts[0].Portal = "https://evil.test/" },
		func(f *AlertTicketsFile) { f.Groups[0].Alerts = nil },
	}
	for i, mut := range bad {
		f := AlertTicketsFile{Schema: AlertTicketsSchema, Groups: []AlertGroup{{Key: good.Groups[0].Key, Alerts: []TicketAlert{ok}}}}
		mut(&f)
		if f.Validate() == nil {
			t.Errorf("bad file %d accepted", i)
		}
	}
	p := filepath.Join(t.TempDir(), "t.json")
	if err := WriteAlertTickets(p, good); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadAlertTickets(p); err != nil || len(got.Groups) != 1 {
		t.Fatalf("round trip: %+v %v", got, err)
	}
}

func TestAlertStateRoundTripAndValidate(t *testing.T) {
	now := time.Date(2026, 12, 27, 20, 0, 0, 0, time.UTC)
	_, s := DiffAlerts(NewAlertState(), []Alert{mkAlert(tAlert, AlertActive)}, "High", nil, now)
	p := filepath.Join(t.TempDir(), "defender-alerts.json")
	if err := SaveAlertState(p, s, now); err != nil {
		t.Fatal(err)
	}
	got, err := LoadAlertState(p, now)
	if err != nil || got.Alerts[tAlert] == nil || !got.LastRun.Equal(now) {
		t.Fatalf("load: %+v %v", got, err)
	}
	if empty, err := LoadAlertState(filepath.Join(t.TempDir(), "none.json"), now); err != nil || len(empty.Alerts) != 0 {
		t.Fatalf("missing file: %+v %v", empty, err)
	}
	s.Alerts[tAlert].Group = "x"
	if s.Validate(now) == nil {
		t.Error("a bad group key passed Validate")
	}
	s.Alerts[tAlert].Group = AlertGroupKey(tVM, tAlert, now)
	s.Alerts["/etc/passwd"] = &AlertRecord{Group: s.Alerts[tAlert].Group}
	if s.Validate(now) == nil {
		t.Error("a bad alert key passed Validate")
	}
}

func TestAlertReport(t *testing.T) {
	now := time.Date(2026, 12, 27, 20, 0, 0, 0, time.UTC)
	a := mkAlert(tAlert, AlertActive)
	a.Title = "<script>x</script>"
	a.Portal = "https://portal.azure.com/#blade/x"
	a.Entities = []string{"ip 203[.]0[.]113[.]7"}
	a.Remediation = []string{"Block the source."}
	ch, _ := DiffAlerts(NewAlertState(), []Alert{a}, "High", nil, now)
	r := AlertReport{Changes: ch, Generated: now, TicketSlot: true,
		Context: AlertContext{Paths: map[string]string{"vm-sql-01": "High risk attack path, first seen 2026-12-11"}}}
	if s := r.Subject(); !strings.HasPrefix(s, "Defender ALERT: High: ") || !strings.HasSuffix(s, " on vm-sql-01") {
		t.Errorf("subject %q", s)
	}
	h := r.HTML("Example Org")
	if strings.Contains(h, "<script>") {
		t.Error("the title was not escaped in the HTML")
	}
	txt := r.Text("Example Org")
	for _, want := range []string{"NEW ALERT", "On an attack path: YES", "Block the source.", "ip 203[.]0[.]113[.]7", alertSlotPrefix} {
		if !strings.Contains(txt, want) {
			t.Errorf("text has no %q", want)
		}
	}
	// Stamping: a refs file fills the slot; none says so.
	refs := &AlertTicketRefs{Groups: map[string]ticketref.Ref{ch[0].Group: {Action: "created", Key: "SEC-1", URL: "https://example.atlassian.net/browse/SEC-1"}}}
	h2, t2 := StampAlerts(h, txt, refs, "")
	if strings.Contains(t2, alertSlotPrefix) || strings.Contains(h2, alertSlotPrefix) || !strings.Contains(t2, "SEC-1 filed this run") {
		t.Errorf("stamped text: %s", t2)
	}
	_, t3 := StampAlerts(h, txt, nil, "the Jira step did not report")
	if !strings.Contains(t3, "status unavailable (the Jira step did not report)") {
		t.Errorf("unstamped text: %s", t3)
	}

	// Two alerts on two resources, and closes only.
	b := mkAlert(tAlert+"2", AlertActive)
	b.Host = "vm-web-02"
	ch, s := DiffAlerts(NewAlertState(), []Alert{mkAlert(tAlert, AlertActive), b}, "High", nil, now)
	if got := (AlertReport{Changes: ch}).Subject(); got != "Defender ALERT: 2 alerts on 2 resources" {
		t.Errorf("subject %q", got)
	}
	ch, _ = DiffAlerts(s, []Alert{mkAlert(tAlert, AlertResolved)}, "High", nil, now.Add(time.Hour))
	if got := (AlertReport{Changes: ch}).Subject(); got != "Defender alerts: 1 alert closed in Defender" {
		t.Errorf("subject %q", got)
	}
	if got := (AlertReport{}).Subject(); got != "" {
		t.Errorf("empty report subject %q", got)
	}
}

// Resource Graph's alert properties are PascalCase and KQL is case-sensitive:
// the filter must read TimeGeneratedUtc (and the REST spelling too).
func TestAlertsQueryReadsResourceGraphCasing(t *testing.T) {
	q, _ := AlertsQuery(7)
	for _, want := range []string{"properties.TimeGeneratedUtc", "properties.timeGeneratedUtc", `type =~ "microsoft.security/locations/alerts"`} {
		if !strings.Contains(q, want) {
			t.Errorf("query has no %s:\n%s", want, q)
		}
	}
}

// Resource Graph's real shape (2026-12-27): PascalCase keys, the details
// masked for a reader without access to sensitive data, a network entity
// whose address is a $ref to an ip entity, Markdown links in the steps.
func TestParseAlertsResourceGraphShape(t *testing.T) {
	row := json.RawMessage(`{"id": "` + tAlert + `", "subscriptionId": "` + tSub + `", "properties": {
	 "AlertDisplayName": "Potential SQL Injection", "Severity": "High", "Status": "Active",
	 "TimeGeneratedUtc": "2026-12-27T19:23:43.937Z", "StartTimeUtc": "2026-12-27T19:23:00Z",
	 "Description": "****************************", "AlertUri": "https://portal.azure.com/#blade/x",
	 "RemediationSteps": ["Read more about [SQL Injection](https://example.com/sqli) threats.", "*******"],
	 "ResourceIdentifiers": [{"$id": "1", "AzureResourceId": "` + strings.ToUpper(tVM) + `", "Type": "AzureResource"}],
	 "Entities": [
	  {"$id": "2", "Type": "host", "HostName": "VM-SQL-01", "IpInterfaces": [{"$id": "3", "Type": "ip", "Address": "203.0.113.9"}]},
	  {"$id": "4", "Type": "network-connection", "SourceAddress": {"$ref": "3"}},
	  {"$id": "5", "Type": "account", "Name": "*************** (MASKED)"},
	  {"$ref": "2"}]}}`)
	as, problems := ParseAlerts([]json.RawMessage{row})
	if len(as) != 1 || len(problems) != 0 {
		t.Fatalf("%+v %v", as, problems)
	}
	a := as[0]
	if !a.Masked || a.Description != MaskedDescription {
		t.Errorf("masked description: %v %q", a.Masked, a.Description)
	}
	if a.Resource != tVM || a.Severity != "High" || !a.Open() || a.Generated.IsZero() || a.Portal == "" {
		t.Errorf("parsed %+v", a)
	}
	if got := strings.Join(a.Entities, "|"); got != "host VM-SQL-01|network-connection 203[.]0[.]113[.]9" {
		t.Errorf("entities %q", got)
	}
	if len(a.Remediation) != 1 || a.Remediation[0] != "Read more about SQL Injection (https://example.com/sqli) threats." {
		t.Errorf("remediation %q", a.Remediation)
	}
}

// A group's Open, Dismissed and hash cover every alert in it, not only the
// 100 the file lists: with the first 100 dismissed and the 101st still
// Active, the ticket must stay open.
func TestAlertTicketsCountEveryAlertPastTheListedCap(t *testing.T) {
	now := time.Date(2026, 12, 27, 20, 0, 0, 0, time.UTC)
	closed := now.Add(-time.Hour)
	wantHash := func(s AlertState, ids []string) string {
		h := sha256.New()
		for _, id := range ids {
			_, _ = fmt.Fprintf(h, "%s=%s\n", id, s.Alerts[id].Status)
		}
		return hex.EncodeToString(h.Sum(nil))[:16]
	}
	build := func(n int) (AlertState, []string) {
		s := NewAlertState()
		var ids []string
		for i := 0; i < n; i++ {
			id := fmt.Sprintf("%s%03d", tAlert, i)
			ids = append(ids, id)
			c := closed
			s.Alerts[id] = &AlertRecord{FirstSeen: closed, LastSeen: now, Severity: "High", Status: AlertDismissed,
				Title: "Potential SQL Injection", Host: "vm-sql-01", Resource: tVM,
				Group: AlertGroupKey(tVM, id, now), ClosedAt: &c}
		}
		last := s.Alerts[ids[n-1]]
		last.Status, last.ClosedAt = AlertActive, nil
		return s, ids
	}

	s, ids := build(maxGroupAlerts + 1)
	tf := AlertTickets(s, nil, AlertContext{}, 7*24*time.Hour, now)
	if err := tf.Validate(); err != nil {
		t.Fatal(err)
	}
	if len(tf.Groups) != 1 {
		t.Fatalf("%d groups", len(tf.Groups))
	}
	g := tf.Groups[0]
	if !g.Open || g.Dismissed {
		t.Errorf("the alert past the cap is still Active, but the group reads open=%v dismissed=%v", g.Open, g.Dismissed)
	}
	if len(g.Alerts) != maxGroupAlerts || g.More != 1 {
		t.Errorf("%d alerts listed, %d more; want %d and 1", len(g.Alerts), g.More, maxGroupAlerts)
	}
	if g.Hash != wantHash(s, ids) {
		t.Error("the hash does not cover every alert in the group")
	}
	// The alert past the cap closing is a change the ticket must hear of.
	c := now
	s.Alerts[ids[maxGroupAlerts]].Status, s.Alerts[ids[maxGroupAlerts]].ClosedAt = AlertResolved, &c
	g2 := AlertTickets(s, nil, AlertContext{}, 7*24*time.Hour, now).Groups[0]
	if g2.Open || g2.Dismissed || g2.Hash == g.Hash {
		t.Errorf("after the last alert resolved: open=%v dismissed=%v, hash moved=%v", g2.Open, g2.Dismissed, g2.Hash != g.Hash)
	}

	// At the cap or under it nothing changed: every alert listed, and the
	// hash is the one a ticket filed before this fix carries.
	s, ids = build(maxGroupAlerts)
	g = AlertTickets(s, nil, AlertContext{}, 7*24*time.Hour, now).Groups[0]
	if len(g.Alerts) != maxGroupAlerts || g.More != 0 || !g.Open || g.Hash != wantHash(s, ids) {
		t.Errorf("a group of %d: %d listed, %d more, open=%v", maxGroupAlerts, len(g.Alerts), g.More, g.Open)
	}
	tf.Groups[0].More = -1
	if tf.Validate() == nil {
		t.Error("a negative count of unlisted alerts was accepted")
	}
}

// A new alert's group takes its day from the alert, not from the run's
// clock: the state is written only after the email, so a run whose send
// failed is repeated, and the repeat after UTC midnight must find the ticket
// the first run filed.
func TestANewAlertsGroupIsTheSameOnARerunAfterMidnight(t *testing.T) {
	before := time.Date(2026, 12, 30, 23, 50, 0, 0, time.UTC)
	after := time.Date(2026, 12, 31, 0, 5, 0, 0, time.UTC)
	group := func(a Alert, now time.Time) string {
		t.Helper()
		ch, s := DiffAlerts(NewAlertState(), []Alert{a}, "High", nil, now)
		if len(ch) != 1 || ch[0].Kind != AlertNew || ch[0].Group != s.Alerts[a.ID].Group {
			t.Fatalf("changes %+v", ch)
		}
		if err := s.Validate(now); err != nil {
			t.Fatal(err)
		}
		return ch[0].Group
	}

	a := mkAlert(tAlert, AlertActive)
	a.Start = time.Date(2026, 12, 29, 8, 0, 0, 0, time.UTC)
	a.Generated = time.Date(2026, 12, 30, 23, 40, 0, 0, time.UTC)
	g1, g2 := group(a, before), group(a, after)
	if g1 != g2 || g1 != AlertGroupKey(tVM, tAlert, a.Generated) || !strings.HasSuffix(g1, "-20261230") {
		t.Errorf("the rerun after midnight moved the group: %q then %q", g1, g2)
	}
	// No generated time: the start time.
	a.Generated = time.Time{}
	if g1, g2 = group(a, before), group(a, after); g1 != g2 || !strings.HasSuffix(g1, "-20261229") {
		t.Errorf("with only a start time: %q then %q", g1, g2)
	}
	// Neither: the run's clock, as before.
	a.Start = time.Time{}
	if g := group(a, after); !strings.HasSuffix(g, "-20261231") {
		t.Errorf("with no time on the alert: %q", g)
	}

	// An alert first seen already closed is keyed the same way.
	done := mkAlert(tAlert, AlertResolved)
	done.Generated = time.Date(2026, 12, 30, 23, 40, 0, 0, time.UTC)
	_, s := DiffAlerts(NewAlertState(), []Alert{done}, "High", nil, after)
	if g := s.Alerts[tAlert].Group; !strings.HasSuffix(g, "-20261230") {
		t.Errorf("first seen closed: %q", g)
	}

	// A group already in state is kept as recorded, whatever the alert's time.
	prev := NewAlertState()
	old := AlertGroupKey(tVM, tAlert, after)
	prev.Alerts[tAlert] = &AlertRecord{FirstSeen: before, LastSeen: before, Severity: "High", Status: AlertActive,
		Title: "t", Host: "vm-sql-01", Resource: tVM, Group: old}
	a.Generated = time.Date(2026, 12, 28, 1, 0, 0, 0, time.UTC)
	if _, s := DiffAlerts(prev, []Alert{a}, "High", nil, after); s.Alerts[tAlert].Group != old {
		t.Errorf("a recorded group changed: %q, was %q", s.Alerts[tAlert].Group, old)
	}
}
