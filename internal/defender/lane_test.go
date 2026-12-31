package defender

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The fixtures in testdata/arg have the shape of real Resource Graph rows
// (the read-only spike's field names) with every identifier invented: the
// repository is public. 203.0.113.0/24 is a documentation range.

const (
	fxPath = "aaaaaaaa-0000-5000-8000-000000000001"
	fxSub  = "11111111-2222-3333-4444-555555555555"
	fxVM   = "/subscriptions/11111111-2222-3333-4444-555555555555/resourcegroups/rg-web/providers/microsoft.compute/virtualmachines/vm-web-01"
)

func rows(t *testing.T, name string) []json.RawMessage {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "arg", name))
	if err != nil {
		t.Fatal(err)
	}
	var r []json.RawMessage
	if json.Unmarshal(b, &r) == nil {
		return r
	}
	var w struct {
		Data []json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(b, &w); err != nil {
		t.Fatal(err)
	}
	return w.Data
}

func fixtureInputs(t *testing.T, kev map[string]bool) Inputs {
	t.Helper()
	paths, problems := ParsePaths(rows(t, "paths.json"))
	if len(problems) > 0 {
		t.Fatalf("problems: %v", problems)
	}
	sw, edrs, problems := ParseAssessments(rows(t, "assessments.json"))
	if len(problems) > 0 {
		t.Fatalf("problems: %v", problems)
	}
	return Inputs{
		Paths: paths, Software: sw, EDRs: edrs,
		VMs: ParseVMs(rows(t, "vms.json")), Containers: ParseContainers(rows(t, "containers.json")), KEV: kev,
	}
}

func TestParsePathsReadsTheVMAndTheExposure(t *testing.T) {
	paths, _ := ParsePaths(rows(t, "paths.json"))
	if len(paths) != 1 {
		t.Fatalf("%d paths", len(paths))
	}
	p := paths[0]
	if p.ID != fxPath || p.Subscription != fxSub || p.VMID != fxVM || p.Risk != "High" {
		t.Fatalf("path: %+v", p)
	}
	if len(p.PublicIPs) != 1 || p.PublicIPs[0] != "203.0.113.10" {
		t.Fatalf("IPs: %v", p.PublicIPs)
	}
	if got := ExposureLine(p); got != "RDP 3389/TCP open to any address" {
		t.Fatalf("exposure: %q", got)
	}
	if p.MaxCVSS != 9.8 {
		t.Fatalf("max CVSS %v", p.MaxCVSS)
	}
}

func TestARowWithoutAnIDIsAProblemNotAPath(t *testing.T) {
	paths, problems := ParsePaths([]json.RawMessage{
		json.RawMessage(`{"name":"x","properties":{"attackPathId":"../../etc"}}`),
		json.RawMessage(`not json`),
	})
	if len(paths) != 0 || len(problems) != 2 {
		t.Fatalf("paths=%v problems=%v", paths, problems)
	}
}

func TestBuildJoinsLinkedAndNotYetLinkedSoftware(t *testing.T) {
	fs := Build(fixtureInputs(t, map[string]bool{"CVE-2099-0001": true}))
	if len(fs) != 1 {
		t.Fatalf("%d findings", len(fs))
	}
	f := fs[0]
	if f.VM == nil || f.VM.Power != "deallocated" || f.SubName != "Example Prod" {
		t.Fatalf("VM %+v sub %q", f.VM, f.SubName)
	}
	if len(f.Software) != 2 || f.Software[0].Name != "examplesoft" || !f.Software[0].Linked || f.Software[1].Linked {
		t.Fatalf("software: %+v", f.Software)
	}
	if s := f.Software[0]; s.CVEs != 2 || s.Critical != 1 || len(s.KEV) != 1 {
		t.Fatalf("examplesoft: %+v (duplicate CVEs must count once)", s)
	}
	if f.Software[1].CVEs != 1 {
		t.Fatalf("otherlib kept an invalid CVE ID: %+v", f.Software[1])
	}
	if len(f.KEV) != 1 || f.KEV[0] != "CVE-2099-0001" {
		t.Fatalf("KEV: %v", f.KEV)
	}
	if !f.HasEDR || f.EDR != "MDE,Crowdstrike" {
		t.Fatalf("EDR %q %v", f.EDR, f.HasEDR)
	}
	if Owner(f.VM.Tags) != "" || Owner(f.RGTags) != "team-web" {
		t.Fatalf("owner: vm %v rg %v", f.VM.Tags, f.RGTags)
	}
}

func TestQueriesRefuseAnIDThatCouldChangeTheQuery(t *testing.T) {
	if _, err := VMsQueries([]string{fxVM + `") | project secrets //`}); err == nil {
		t.Fatal("a hostile ID reached the query")
	}
	qs, err := AssessmentsQueries([]string{fxVM})
	if err != nil || len(qs) != 1 || !strings.Contains(qs[0], `"`+fxVM+`"`) {
		t.Fatalf("qs=%v err=%v", qs, err)
	}
	ids := make([]string, 0, maxVMsPerQuery+1)
	for i := 0; i <= maxVMsPerQuery; i++ {
		ids = append(ids, strings.Replace(fxVM, "vm-web-01", "vm-"+strings.Repeat("a", 1+i%50)+string(rune('a'+i%26))+itoa(i), 1))
	}
	if qs, err := VMsQueries(ids); err != nil || len(qs) != 2 {
		t.Fatalf("batches=%d err=%v", len(qs), err)
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	s := ""
	for ; i > 0; i /= 10 {
		s = string(rune('0'+i%10)) + s
	}
	return s
}

var t0 = time.Date(2099, 1, 10, 8, 40, 0, 0, time.UTC)

func TestDiffNewThenQuietThenWorseThenClosedThenReopened(t *testing.T) {
	empty := State{Version: StateVersion, Paths: map[string]*PathState{}}
	fs := Build(fixtureInputs(t, map[string]bool{}))

	ch, st := Diff(empty, fs, "High", true, t0)
	if len(ch) != 1 || ch[0].Kind != New {
		t.Fatalf("first run: %+v", ch)
	}
	MarkEmailed(st, ch, t0)

	// Microsoft re-sends an unchanged path: the lane stays quiet.
	ch, st = Diff(st, fs, "High", true, t0.Add(4*time.Hour))
	if len(ch) != 0 {
		t.Fatalf("unchanged path reported: %+v", ch)
	}
	if !st.Paths[fxPath].FirstSeen.Equal(t0) || st.Paths[fxPath].LastEmailed == nil {
		t.Fatalf("first seen or last emailed lost: %+v", st.Paths[fxPath])
	}

	// A CVE lands on KEV: worse.
	worseFs := Build(fixtureInputs(t, map[string]bool{"CVE-2099-0003": true}))
	ch, st = Diff(st, worseFs, "High", true, t0.Add(8*time.Hour))
	if len(ch) != 1 || ch[0].Kind != Worse || !strings.Contains(strings.Join(ch[0].Why, ";"), "CVE-2099-0003") {
		t.Fatalf("worse: %+v", ch)
	}

	// An incomplete run does not close a path it did not see.
	ch, st = Diff(st, nil, "High", false, t0.Add(12*time.Hour))
	if len(ch) != 0 || st.Paths[fxPath].ClosedAt != nil {
		t.Fatalf("closed on an incomplete run: %+v", ch)
	}
	ch, st = Diff(st, nil, "High", true, t0.Add(16*time.Hour))
	if len(ch) != 1 || ch[0].Kind != Closed || st.Paths[fxPath].ClosedAt == nil {
		t.Fatalf("closed: %+v", ch)
	}
	ch, _ = Diff(st, fs, "High", true, t0.Add(20*time.Hour))
	if len(ch) != 1 || ch[0].Kind != Reopened {
		t.Fatalf("reopened: %+v", ch)
	}
}

func TestAHigherCVECountAloneIsNotWorse(t *testing.T) {
	in := fixtureInputs(t, nil)
	_, st := Diff(State{Version: StateVersion, Paths: map[string]*PathState{}}, Build(in), "High", true, t0)
	in.Software[0].CVEs = append(in.Software[0].CVEs, CVE{ID: "CVE-2099-0999", Severity: "Critical"})
	if ch, _ := Diff(st, Build(in), "High", true, t0.Add(time.Hour)); len(ch) != 0 {
		t.Fatalf("reported: %+v", ch)
	}
}

func TestMinRiskLeavesLowerPathsOut(t *testing.T) {
	fs := Build(fixtureInputs(t, nil))
	if ch, st := Diff(State{Version: StateVersion, Paths: map[string]*PathState{}}, fs, "Critical", true, t0); len(ch) != 0 || len(st.Paths) != 0 {
		t.Fatalf("a High path passed a Critical floor: %+v", ch)
	}
}

func TestStateRoundTripAndRefusal(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "s.json")
	_, st := Diff(State{Version: StateVersion, Paths: map[string]*PathState{}}, Build(fixtureInputs(t, nil)), "High", true, t0)
	if err := SaveState(path, st, t0); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
	back, err := LoadState(path, t0)
	if err != nil || len(back.Paths) != 1 {
		t.Fatalf("back=%+v err=%v", back, err)
	}
	if err := os.WriteFile(path, []byte(`{"version":1,"paths":{"not-an-id":{}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadState(path, t0); err == nil {
		t.Fatal("a damaged state was trusted")
	}
	if s, err := LoadState(filepath.Join(dir, "missing.json"), t0); err != nil || len(s.Paths) != 0 {
		t.Fatalf("missing: %+v %v", s, err)
	}
}

func TestTheEmailLeadsWithTheExposureAndEscapesAzureStrings(t *testing.T) {
	in := fixtureInputs(t, map[string]bool{"CVE-2099-0001": true})
	in.VMs[0].Name = `<script>alert(1)</script>`
	ch, _ := Diff(State{Version: StateVersion, Paths: map[string]*PathState{}}, Build(in), "High", true, t0)
	r := Report{Changes: ch, Blind: 1, Generated: t0}
	subj := r.Subject()
	if !strings.Contains(subj, "RDP 3389/TCP open to any address") || !strings.Contains(subj, "1 CVE on KEV") {
		t.Fatalf("subject: %q", subj)
	}
	h := r.HTML("Example")
	if strings.Contains(h, "<script>") || !strings.Contains(h, "&lt;script&gt;") {
		t.Fatal("an Azure string reached the HTML unescaped")
	}
	if !strings.Contains(h, "https://portal.azure.com/#view/Microsoft_Azure_Security/AttackPathType.ReactView/attackPathType/bbbbbbbb-0000-0000-0000-000000000001/") {
		t.Fatal("no portal link built from the IDs")
	}
	txt := r.Text("Example")
	for _, want := range []string{"Exposure: RDP 3389/TCP open to any address", "starting it reopens the exposure",
		"its resource group says team-web", "on KEV: CVE-2099-0001", "Defender sees MDE,Crowdstrike",
		"1 subscription is without Defender CSPM", "not linked it to the path yet"} {
		if !strings.Contains(txt, want) {
			t.Errorf("text lacks %q", want)
		}
	}
}

func TestNothingToReportHasNoSubject(t *testing.T) {
	if s := (Report{}).Subject(); s != "" {
		t.Fatalf("subject %q", s)
	}
	closed := Report{Changes: []Change{{Kind: Closed, ID: fxPath, Prev: &PathState{Host: "vm-web-01", FirstSeen: t0}}}}
	if s := closed.Subject(); s != "Defender: attack path on vm-web-01 closed" {
		t.Fatalf("closed subject %q", s)
	}
}

// A risk level the lane does not know (Microsoft renamed or added one, or
// sent none) is a problem, so the run closes nothing by absence, and the path
// stays in the email and the tickets whatever the minimum.
func TestAnUnknownRiskLevelIsAProblemAndThePathStays(t *testing.T) {
	const other = "aaaaaaaa-0000-5000-8000-000000000002"
	paths, problems := ParsePaths([]json.RawMessage{
		json.RawMessage(`{"name":"x","properties":{"attackPathId":"` + fxPath + `","displayName":"p1","riskLevel":"Severe"}}`),
		json.RawMessage(`{"name":"y","properties":{"attackPathId":"` + other + `","displayName":"p2"}}`),
		json.RawMessage(`{"name":"z","properties":{"attackPathId":"aaaaaaaa-0000-5000-8000-000000000003","riskLevel":" high "}}`),
	})
	if len(paths) != 3 {
		t.Fatalf("%d paths, want all 3 kept: %+v", len(paths), paths)
	}
	if len(problems) != 2 || !strings.Contains(problems[0], "row 1") || !strings.Contains(problems[1], "row 2") ||
		!strings.Contains(problems[0], "unknown risk level") {
		t.Fatalf("problems: %v", problems)
	}
	if RiskKnown("Severe") || RiskKnown("") || !RiskKnown("critical") {
		t.Error("RiskKnown")
	}
	if !RiskAtOrAbove("Severe", "Critical") || !RiskAtOrAbove("", "Critical") || RiskAtOrAbove("High", "Critical") ||
		!RiskAtOrAbove("High", "High") {
		t.Error("RiskAtOrAbove")
	}

	// In state as High, and now returned with a level the lane does not
	// know: still tracked and ticketed at a Critical floor, never closed.
	fs := Build(Inputs{Paths: paths[:2]})
	first := t0.Add(-24 * time.Hour)
	prev := State{Version: StateVersion, Paths: map[string]*PathState{
		fxPath: {FirstSeen: first, LastSeen: first, Risk: "High", Host: "vm-web-01"},
	}}
	ch, st := Diff(prev, fs, "Critical", true, t0)
	for _, c := range ch {
		if c.Kind == Closed {
			t.Errorf("path %s, still returned by Defender, was reported closed", c.ID)
		}
	}
	if p := st.Paths[fxPath]; p == nil || p.ClosedAt != nil || !p.LastSeen.Equal(t0) {
		t.Errorf("the path in state: %+v", p)
	}
	if len(ch) != 1 || ch[0].Kind != New || ch[0].ID != other {
		t.Errorf("changes: %+v", ch)
	}
	tf := Tickets(fs, ch, "Critical", false, t0)
	if err := tf.Validate(); err != nil {
		t.Fatal(err)
	}
	if len(tf.Open) != 2 || len(tf.Closed) != 0 {
		t.Errorf("tickets: %d open, %d closed", len(tf.Open), len(tf.Closed))
	}
	if s := (Report{Changes: ch, Generated: t0}).Subject(); s == "" || strings.Contains(s, "a unknown") {
		t.Errorf("subject %q", s)
	}
}
