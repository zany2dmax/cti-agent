package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zany2dmax/cti-agent/internal/supplier"
)

func twoItems() []supplier.Item {
	mk := func(id, name string) supplier.Item {
		r := supplier.Request{MessageID: id, ConversationID: "conv-" + id, Subject: "New supplier request",
			From: "a@example.test", Received: time.Date(2026, 11, 5, 9, 0, 0, 0, time.UTC),
			State: supplier.StateRead, Form: &supplier.Form{Name: name, Notes: "x"}, SenderVouched: true}
		in := supplier.Input{MessageID: id, Sender: r.From, Subject: r.Subject, State: r.State, Form: r.Form, Body: "x"}
		return supplier.Item{Request: r, Input: supplier.Render(in, supplier.Config{}), Source: in.Source()}
	}
	return []supplier.Item{mk("a", "Cloud Backup Inc"), mk("b", "Gravel Co")}
}

func setup(t *testing.T, items []supplier.Item) string {
	t.Helper()
	dir := t.TempDir()
	if err := writeItems(dir, supplier.Collected{Items: items}); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"SUPPLIER_JIRA_PROJECT", "SUPPLIER_BOARD_URL", "SUPPLIER_TECH_TERMS", "FLEET_ORG"} {
		t.Setenv(k, "")
	}
	return dir
}

func TestCollectWritesOneInputPerRequestPrivately(t *testing.T) {
	dir := t.TempDir()
	if err := writeItems(dir, supplier.Collected{Items: twoItems()}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"requests.json", "000.input.txt", "001.input.txt"} {
		fi, err := os.Stat(filepath.Join(dir, name))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v %v", name, fi, err)
		}
	}
	b, _ := os.ReadFile(filepath.Join(dir, "000.input.txt"))
	if !strings.Contains(string(b), "<<<BEGIN UNTRUSTED CONTENT") {
		t.Error("the model's input has no untrusted block")
	}
}

func TestWithNoAddressTheLaneDoesNothing(t *testing.T) {
	t.Setenv("SUPPLIER_ADDRESS", "")
	dir := filepath.Join(t.TempDir(), "w")
	if code := doCollect(dir, 0); code != exitOK {
		t.Fatalf("exit %d", code)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "requests.json"))
	var col collected
	if err := json.Unmarshal(b, &col); err != nil || len(col.Items) != 0 || col.AutomaticSkipped != 0 {
		t.Errorf("requests.json = %s (%v)", b, err)
	}
}

func TestFinishWithNoModelMakesEveryRequestUnsureAndStillWritesTheDigest(t *testing.T) {
	dir := setup(t, twoItems())
	if code := doFinish(dir, false); code != exitOK {
		t.Fatalf("exit %d", code)
	}
	subj, _ := os.ReadFile(filepath.Join(dir, "digest.subject"))
	if !strings.Contains(string(subj), "0 critical, 2 unsure, 0 not critical") {
		t.Errorf("subject = %q", subj)
	}
	txt, _ := os.ReadFile(filepath.Join(dir, "digest.txt"))
	if !strings.Contains(string(txt), "No judgement was available") {
		t.Errorf("the digest does not say why:\n%s", txt)
	}
	// No project is set, so each Unsure needed an item and none could be filed:
	// nothing is recorded as reported, so the next run tries again.
	var recs []supplier.SeenRecord
	sb, _ := os.ReadFile(filepath.Join(dir, "seen.json"))
	if err := json.Unmarshal(sb, &recs); err != nil || len(recs) != 0 {
		t.Errorf("seen.json = %s (%v): a request whose item failed must not be recorded", sb, err)
	}
	// No project set: each Unsure needed an item and none could be filed, so the
	// runner has a problem to report after the digest goes out.
	if pb, _ := os.ReadFile(filepath.Join(dir, "problems.txt")); !strings.Contains(string(pb), "SUPPLIER_JIRA_PROJECT") {
		t.Errorf("problems = %q", pb)
	}
}

func TestFinishUsesTheModelsJudgementWhenItIsThere(t *testing.T) {
	// A No needs a staff sender: the test requests come from example.test.
	t.Setenv("SUPPLIER_INTERNAL_DOMAINS", "example.test")
	dir := setup(t, twoItems())
	no := `{"schema":"cti-supplier/1","message_id":"b","verdict":"no","reason":"gravel","evidence":["SUBJECT: New supplier request"]}`
	if err := os.WriteFile(filepath.Join(dir, "001.result.json"), []byte(no), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := doFinish(dir, false); code != exitOK {
		t.Fatalf("exit %d", code)
	}
	subj, _ := os.ReadFile(filepath.Join(dir, "digest.subject"))
	if !strings.Contains(string(subj), "0 critical, 1 unsure, 1 not critical") {
		t.Errorf("subject = %q", subj)
	}
	// The No needs no item, so it is recorded; the Unsure could not be filed.
	var recs []supplier.SeenRecord
	sb, _ := os.ReadFile(filepath.Join(dir, "seen.json"))
	if err := json.Unmarshal(sb, &recs); err != nil || len(recs) != 1 || recs[0].Entry.Verdict != "no" {
		t.Errorf("seen.json = %s (%v)", sb, err)
	}
}

func TestNoRequestsWritesNoDigest(t *testing.T) {
	dir := setup(t, nil)
	if code := doFinish(dir, false); code != exitOK {
		t.Fatalf("exit %d", code)
	}
	if _, err := os.Stat(filepath.Join(dir, "digest.subject")); err == nil {
		t.Error("a day with no requests wrote a digest")
	}
}

func TestCommitSeenRecordsLabelsAndRefusesNoStateDir(t *testing.T) {
	home := t.TempDir()
	t.Setenv("SUPPLIER_SEEN_FILE", "")
	t.Setenv("FLEET_HOME", home)
	f := filepath.Join(t.TempDir(), "seen.json")
	rec := `[{"label":"fleet-supplier-abc","entry":{"last_received":"2026-11-05T09:00:00Z","verdict":"unsure","ticket":"CYBR-7"}}]`
	if err := os.WriteFile(f, []byte(rec), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := doCommitSeen(f); code != exitOK {
		t.Fatalf("exit %d", code)
	}
	s, err := supplier.LoadSeen(filepath.Join(home, "state", "supplier-seen.json"))
	if err != nil || !s.Has("fleet-supplier-abc") || s["fleet-supplier-abc"].Ticket != "CYBR-7" || s["fleet-supplier-abc"].Verdict != "unsure" {
		t.Errorf("%v %v", s, err)
	}
	t.Setenv("FLEET_HOME", "")
	if code := doCommitSeen(f); code == exitOK {
		t.Error("committed with no state directory")
	}
}

func TestTheOperatorsTechWordListReplacesTheDefault(t *testing.T) {
	t.Setenv("SUPPLIER_TECH_TERMS", "")
	if c := laneConfig(); c.TechTerms == nil || len(c.TechTerms) != 0 {
		t.Errorf("set-and-empty should mean no words: %#v", c.TechTerms)
	}
	t.Setenv("SUPPLIER_TECH_TERMS", " Robot , drone ")
	if c := laneConfig(); len(c.TechTerms) != 2 || c.TechTerms[0] != "Robot" {
		t.Errorf("%#v", c.TechTerms)
	}
	if err := os.Unsetenv("SUPPLIER_TECH_TERMS"); err != nil {
		t.Fatal(err)
	}
	if c := laneConfig(); c.TechTerms != nil {
		t.Errorf("unset should be the defaults (nil): %#v", c.TechTerms)
	}
}

func TestTheAutomaticCountReachesTheDigest(t *testing.T) {
	dir := t.TempDir()
	if err := writeItems(dir, supplier.Collected{Items: twoItems(), Automatic: 3}); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"SUPPLIER_JIRA_PROJECT", "SUPPLIER_BOARD_URL", "SUPPLIER_TECH_TERMS", "FLEET_ORG"} {
		t.Setenv(k, "")
	}
	if code := doFinish(dir, false); code != exitOK {
		t.Fatalf("exit %d", code)
	}
	txt, _ := os.ReadFile(filepath.Join(dir, "digest.txt"))
	if !strings.Contains(string(txt), "3 automatic messages from the mail filter left out") {
		t.Errorf("digest.txt:\n%s", txt)
	}
}

func TestTheListOfEmailsReadReachesTheDigestWithWhatCameOfEach(t *testing.T) {
	dir := t.TempDir()
	items := twoItems()
	rows := []supplier.MailRow{
		{Label: items[0].Request.Label(), Received: time.Date(2026, 11, 5, 9, 0, 0, 0, time.UTC), From: "a@example.test", Subject: "Cloud Backup Inc", Handling: supplier.HandledNew},
		{Received: time.Date(2026, 11, 5, 10, 0, 0, 0, time.UTC), From: "filter@example.test", Subject: "End User Digest", Handling: supplier.HandledAutomatic},
		{Label: "fleet-supplier-0000000000000000", Received: time.Date(2026, 11, 4, 9, 0, 0, 0, time.UTC), From: "b@example.test", Subject: "Old one", Handling: supplier.HandledReported},
	}
	if err := writeItems(dir, supplier.Collected{Items: items, Read: rows}); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"SUPPLIER_JIRA_PROJECT", "SUPPLIER_BOARD_URL", "SUPPLIER_TECH_TERMS", "FLEET_ORG"} {
		t.Setenv(k, "")
	}
	t.Setenv("SUPPLIER_JIRA_PROJECT", "CYBR") // a dry run files nothing, but a project means an item could be filed
	if code := doFinish(dir, false); code != exitOK {
		t.Fatalf("exit %d", code)
	}
	txt, _ := os.ReadFile(filepath.Join(dir, "digest.txt"))
	for _, want := range []string{"EMAILS READ THIS RUN - 3 MESSAGES IN 2 REQUESTS", "Cloud Backup Inc", "[Unsure]",
		"[Left out: automatic message from the mail filter]", "[Reported earlier, nothing new]"} {
		if !strings.Contains(string(txt), want) {
			t.Errorf("digest.txt lacks %q:\n%s", want, txt)
		}
	}
}

func TestSplitListDropsEmpties(t *testing.T) {
	got := splitList(" a@example.test, ,b@example.test,")
	if len(got) != 2 || got[0] != "a@example.test" || got[1] != "b@example.test" {
		t.Errorf("%#v", got)
	}
}

func TestCommitOwnedRecordsSettledMailForTheCleanupUnderTheSupplierOwner(t *testing.T) {
	home := t.TempDir()
	t.Setenv("FLEET_HOME", home)
	t.Setenv("FLEET_PROCESSED_LOG", "")
	dir := t.TempDir()
	at := time.Date(2026, 11, 5, 9, 0, 0, 0, time.UTC)
	refs := []supplier.MsgRef{{ID: "m1", Subject: "new supplier\nforged line", Received: at}, {ID: "m1", Received: at}, {ID: "", Received: at}}
	if err := writeOwned(dir, refs); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "owned.json"))
	if strings.Count(string(b), `"id"`) != 1 || strings.Contains(string(b), "\\n") {
		t.Errorf("owned.json should hold one entry, deduplicated, with no newline in the subject:\n%s", b)
	}
	if code := doCommitOwned(filepath.Join(dir, "owned.json")); code != exitOK {
		t.Fatalf("exit %d", code)
	}
	got, _ := os.ReadFile(filepath.Join(home, "state", "processed-supplier.json"))
	if !strings.Contains(string(got), `"owner": "supplier"`) || !strings.Contains(string(got), `"m1"`) {
		t.Errorf("processed-supplier.json:\n%s", got)
	}
}

// A held thread (a credit application) is never written for a model: no input
// file, but the run is marked as having items so the runner still finishes it.
func TestAHeldItemHasNoInputFileButTheRunIsMarked(t *testing.T) {
	dir := t.TempDir()
	r := supplier.Request{MessageID: "h", ConversationID: "c", Subject: "credit application",
		From: "a@example.test", Received: time.Date(2026, 11, 5, 9, 0, 0, 0, time.UTC), State: supplier.StateNone}
	items := append(twoItems()[:1], supplier.Item{Request: r, Held: "credit application"})
	if err := writeItems(dir, supplier.Collected{Items: items}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "000.input.txt")); err != nil {
		t.Error("the ordinary item lost its input file")
	}
	if _, err := os.Stat(filepath.Join(dir, "001.input.txt")); err == nil {
		t.Error("a held thread was written for the model")
	}
	if _, err := os.Stat(filepath.Join(dir, "has-items")); err != nil {
		t.Errorf("the run is not marked as having items: %v", err)
	}
	empty := t.TempDir()
	if err := writeItems(empty, supplier.Collected{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(empty, "has-items")); err == nil {
		t.Error("an empty run was marked as having items")
	}
}

// run-supplier counts lines starting LAST-CHANCE and names them first in the
// operator's alert, so writeItems puts them first and the tag is exact.
func TestLastChanceDeferralsAreTaggedAndListedFirst(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2026, 11, 5, 9, 0, 0, 0, time.UTC)
	c := supplier.Collected{Deferred: []supplier.MailRow{
		{Received: at, From: "a@example.test", Subject: "has a day left"},
		{Received: at, From: "b@example.test", Subject: "leaves tomorrow", LastChance: true},
	}}
	if err := writeItems(dir, c); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(deferredPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], lastChanceTag+" ") || !strings.Contains(lines[0], "b@example.test") {
		t.Errorf("deferred.txt = %q, want the last-chance line first, tagged", lines)
	}
	if strings.HasPrefix(lines[1], lastChanceTag) {
		t.Errorf("a request with a day left was tagged: %q", lines[1])
	}
}
