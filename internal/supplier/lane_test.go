package supplier

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/zany2dmax/cti-agent/internal/graph"
)

type fakeMail struct{ msgs []graph.AddressedMessage }

func (f fakeMail) Addressed(context.Context, time.Time) ([]graph.AddressedMessage, error) {
	return f.msgs, nil
}

func msg(id, conv, subject, from, body string, hour int, attach bool) graph.AddressedMessage {
	return graph.AddressedMessage{ID: id, ConversationID: conv, Subject: subject, From: from, BodyText: body,
		Received: time.Date(2026, 11, 5, hour, 0, 0, 0, time.UTC), HasAttachments: attach}
}

// vouched marks a message as one the receiving server stands behind: Exchange
// took it from a sender signed in to the tenant.
func vouched(m graph.AddressedMessage) graph.AddressedMessage {
	m.AuthAs = "Internal"
	return m
}

// perMessage lets one fakeSource serve different attachments per message.
type perMessage struct {
	atts    map[string][]Attachment
	content map[string][]byte
	opened  []string
}

func (p *perMessage) Attachments(_ context.Context, id string) ([]Attachment, error) {
	return p.atts[id], nil
}
func (p *perMessage) Content(_ context.Context, _, id string, _ int64) ([]byte, error) {
	p.opened = append(p.opened, id)
	return p.content[id], nil
}

const mailbox = "box@example.test"

// epoch is before every message the tests make, so the window includes them all.
var epoch = time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)

func TestOneConversationIsOneRequestAndTheFormMessageCarriesIt(t *testing.T) {
	form := workbook(t, completeForm)
	src := &perMessage{
		atts:    map[string][]Attachment{"m1": {file("f", "Supplier Form.xlsx", 4000), file("w", "W-9.pdf", 4000)}},
		content: map[string][]byte{"f": form},
	}
	mail := fakeMail{[]graph.AddressedMessage{
		msg("m2", "c1", "Re: new supplier", "approver@example.test", "Approved", 12, false),
		msg("m1", "c1", "new supplier", "requester@example.test", "Please set up Example Geo.", 9, true),
	}}
	items, _, err := Collect(context.Background(), mail, src, Policy{}, Config{}, nil, mailbox, epoch, nil)
	if err != nil || len(items) != 1 {
		t.Fatalf("items %d, err %v", len(items), err)
	}
	r := items[0].Request
	if r.State != StateRead || r.MessageID != "m1" || r.Name() != "Example Geo Services, Inc." {
		t.Errorf("request = %+v", r)
	}
	if len(src.opened) != 1 || src.opened[0] != "f" {
		t.Errorf("opened %v, want only the form", src.opened)
	}
	if strings.Contains(items[0].Input, "approver@") {
		t.Errorf("a reply's sender address reached the model's input:\n%s", items[0].Input)
	}
	if !strings.Contains(items[0].Input, "REPLY from example.test: Approved") {
		t.Errorf("the reply was not shown to the model:\n%s", items[0].Input)
	}
	if len(r.Skipped) != 1 || r.Skipped[0].Name != "W-9.pdf" {
		t.Errorf("skipped = %+v", r.Skipped)
	}
}

func TestAFormSharedAsALinkIsLinkedNotNone(t *testing.T) {
	mail := fakeMail{[]graph.AddressedMessage{
		msg("m1", "c1", "Fw: onboarding", "a@example.test", "Supplier_Request__Example.xlsx\n\nMichael needs to approve.", 9, true),
		msg("m2", "c2", "another", "b@example.test", "see https://example-my.sharepoint.com/:x:/p/someone/abc", 10, false),
		msg("m3", "c3", "plain", "c@example.test", "We would like to add a gravel supplier.", 11, false),
	}}
	src := &perMessage{atts: map[string][]Attachment{
		"m1": {file("w", "W-9_Example.pdf", 5000), file("b", "Banking Info.pdf", 5000)},
	}}
	items, _, err := Collect(context.Background(), mail, src, Policy{}, Config{}, nil, mailbox, epoch, nil)
	if err != nil || len(items) != 3 {
		t.Fatalf("items %d, err %v", len(items), err)
	}
	got := map[string]FormState{}
	for _, it := range items {
		got[it.Request.MessageID] = it.Request.State
	}
	if got["m1"] != StateLinked || got["m2"] != StateLinked || got["m3"] != StateNone {
		t.Errorf("states = %v", got)
	}
	if len(src.opened) != 0 {
		t.Errorf("opened %v: nothing readable was attached", src.opened)
	}
}

func TestAnAttachedSpreadsheetThatIsNotTheFormIsUnreadable(t *testing.T) {
	src := &perMessage{
		atts:    map[string][]Attachment{"m1": {file("x", "budget.xlsx", 1000)}},
		content: map[string][]byte{"x": []byte("not a workbook")},
	}
	mail := fakeMail{[]graph.AddressedMessage{msg("m1", "c1", "supplier", "a@example.test", "form attached", 9, true)}}
	items, _, err := Collect(context.Background(), mail, src, Policy{}, Config{}, nil, mailbox, epoch, nil)
	if err != nil || len(items) != 1 || items[0].Request.State != StateUnreadable {
		t.Fatalf("%+v %v", items, err)
	}
}

func TestSeenRequestsAndTheFleetsOwnMailAreNotCollected(t *testing.T) {
	mail := fakeMail{[]graph.AddressedMessage{
		msg("m1", "c1", "old one", "a@example.test", "gravel", 9, false),
		msg("m2", "c2", "new one", "b@example.test", "paving", 10, false),
		vouched(msg("m3", "c3", "our report", mailbox, "digest", 11, false)),
	}}
	old := Request{ConversationID: "c1"}
	seen := Seen{old.Label(): SeenEntry{Reported: epoch, LastReceived: time.Date(2026, 11, 5, 9, 0, 0, 0, time.UTC)}}
	items, _, err := Collect(context.Background(), mail, &perMessage{}, Policy{}, Config{}, seen, mailbox, epoch, nil)
	if err != nil || len(items) != 1 || items[0].Request.MessageID != "m2" {
		t.Fatalf("%+v %v", items, err)
	}
}

type fakeTickets struct {
	existing   map[string]string // label substring -> key
	created    []string
	failOn     string
	comments   []string // "KEY: text"
	commentErr string
}

func (f *fakeTickets) Comment(_ context.Context, key, text string) error {
	if f.commentErr != "" {
		return errors.New(f.commentErr)
	}
	f.comments = append(f.comments, key+": "+text)
	return nil
}

func (f *fakeTickets) Find(_ context.Context, jql string) (string, string, bool, error) {
	for label, key := range f.existing {
		if strings.Contains(jql, label) {
			return key, "https://example.test/browse/" + key, true, nil
		}
	}
	return "", "", false, nil
}

func (f *fakeTickets) Create(_ context.Context, summary, _ string, labels []string) (string, string, error) {
	if f.failOn != "" && strings.Contains(summary, f.failOn) {
		return "", "", errors.New("jira said no")
	}
	key := fmt.Sprintf("CYBR-%d", 100+len(f.created))
	f.created = append(f.created, summary)
	return key, "https://example.test/browse/" + key, nil
}

func itemFor(id, name string) Item {
	r := sampleRequest(No)
	r.MessageID, r.ConversationID = id, "conv-"+id
	r.Form.Name = name
	in := Input{MessageID: id, Sender: r.From, Subject: r.Subject, State: StateRead, Form: r.Form, Body: "x"}
	return Item{Request: r, Input: Render(in, Config{}), Source: in.Source()}
}

func yes(id string) []byte {
	return []byte(fmt.Sprintf(`{"schema":"cti-supplier/1","message_id":%q,"verdict":"yes","reason":"software","evidence":["SUBJECT: New supplier request"]}`, id))
}

func TestFinishFilesYesAndUnsureOnceAndNotNo(t *testing.T) {
	items := []Item{itemFor("a", "Cloud Backup Inc"), itemFor("b", "Mystery LLC"), itemFor("c", "Gravel Co")}
	no := []byte(`{"schema":"cti-supplier/1","message_id":"c","verdict":"no","reason":"gravel","evidence":["SUBJECT: New supplier request"]}`)
	results := map[int][]byte{0: yes("a"), 2: no} // 1 has no judgement at all
	tk := &fakeTickets{}
	out := Finish(context.Background(), items, results, staffConfig, tk, "CYBR", true)
	if len(tk.created) != 2 {
		t.Fatalf("created %v, want the yes and the unsure", tk.created)
	}
	if out[0].Request.Decision.Verdict != Yes || out[1].Request.Decision.Verdict != Unsure || out[2].Request.Decision.Verdict != No {
		t.Errorf("verdicts = %s %s %s", out[0].Request.Decision.Verdict, out[1].Request.Decision.Verdict, out[2].Request.Decision.Verdict)
	}
	if out[0].Request.TicketKey == "" || out[1].Request.TicketKey == "" || out[2].Ticket != "" {
		t.Errorf("tickets = %q %q %q", out[0].Ticket, out[1].Ticket, out[2].Ticket)
	}
	if !strings.Contains(out[1].Request.Decision.Reason, "No judgement") {
		t.Errorf("a missing judgement should say so: %q", out[1].Request.Decision.Reason)
	}
}

func TestFinishFindsAnExistingItemInsteadOfFilingAnother(t *testing.T) {
	it := itemFor("a", "Cloud Backup Inc")
	tk := &fakeTickets{existing: map[string]string{it.Request.Label(): "CYBR-7"}}
	out := Finish(context.Background(), []Item{it}, map[int][]byte{0: yes("a")}, Config{}, tk, "CYBR", true)
	if len(tk.created) != 0 || out[0].Ticket != "found" || out[0].Request.TicketKey != "CYBR-7" {
		t.Errorf("%+v created %v", out[0], tk.created)
	}
}

func TestADryRunOrNoProjectWritesNothing(t *testing.T) {
	it := itemFor("a", "Cloud Backup Inc")
	tk := &fakeTickets{}
	if out := Finish(context.Background(), []Item{it}, map[int][]byte{0: yes("a")}, Config{}, tk, "CYBR", false); out[0].Ticket != "would-create" || len(tk.created) != 0 {
		t.Errorf("dry run: %+v", out[0])
	}
	if out := Finish(context.Background(), []Item{it}, map[int][]byte{0: yes("a")}, Config{}, tk, "", true); out[0].Ticket != "error" || len(tk.created) != 0 {
		t.Errorf("no project: %+v", out[0])
	}
	if out := Finish(context.Background(), []Item{it}, map[int][]byte{0: yes("a")}, Config{}, nil, "CYBR", true); out[0].Ticket != "error" {
		t.Errorf("no jira: %+v", out[0])
	}
}

func TestOneItemFailingDoesNotStopTheOthers(t *testing.T) {
	items := []Item{itemFor("a", "Cloud Backup Inc"), itemFor("b", "Network Gear Co")}
	tk := &fakeTickets{failOn: "Cloud Backup"}
	out := Finish(context.Background(), items, map[int][]byte{0: yes("a"), 1: yes("b")}, Config{}, tk, "CYBR", true)
	if out[0].Ticket != "error" || out[0].Err == "" || out[1].Ticket != "created" {
		t.Errorf("%+v / %+v", out[0], out[1])
	}
}

func TestEvidenceIsCheckedAgainstWhatTheModelWasShown(t *testing.T) {
	it := itemFor("a", "Cloud Backup Inc")
	bad := []byte(`{"schema":"cti-supplier/1","message_id":"a","verdict":"yes","reason":"software","evidence":["a line that was never in the request"]}`)
	out := Finish(context.Background(), []Item{it}, map[int][]byte{0: bad}, Config{}, nil, "", false)
	if out[0].Request.Decision.Verdict != Unsure {
		t.Errorf("a yes with an invented quote stood: %+v", out[0].Request.Decision)
	}
}

func TestSeenRoundTripsAndForgetsOldEntries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "seen.json")
	s, err := LoadSeen(path)
	if err != nil || len(s) != 0 {
		t.Fatalf("%v %v", s, err)
	}
	now := time.Date(2026, 11, 8, 0, 0, 0, 0, time.UTC)
	s.Record([]string{"fleet-supplier-a"}, now.Add(-100*24*time.Hour))
	s.Record([]string{"fleet-supplier-b"}, now)
	if s.Has("fleet-supplier-a") || !s.Has("fleet-supplier-b") {
		t.Errorf("old entry not forgotten: %v", s)
	}
	if err := s.Save(path); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v", fi.Mode().Perm())
	}
	back, err := LoadSeen(path)
	if err != nil || !back.Has("fleet-supplier-b") {
		t.Errorf("%v %v", back, err)
	}
	if err := os.WriteFile(path, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSeen(path); err == nil {
		t.Error("a damaged record was accepted")
	}
}

func TestAThreadWithANewReplyIsJudgedWithItsOlderFormMessage(t *testing.T) {
	form := workbook(t, completeForm)
	src := &perMessage{
		atts:    map[string][]Attachment{"old": {file("f", "Supplier Form.xlsx", 4000)}},
		content: map[string][]byte{"f": form},
	}
	day := func(d, h int) time.Time { return time.Date(2026, 11, d, h, 0, 0, 0, time.UTC) }
	mk := func(id, conv, subj string, at time.Time, attach bool) graph.AddressedMessage {
		m := msg(id, conv, subj, "a@example.test", "text", 0, attach)
		m.Received = at
		return m
	}
	mail := fakeMail{[]graph.AddressedMessage{
		mk("old", "c1", "new supplier", day(5, 21), true), // before the window
		mk("new", "c1", "Re: new supplier", day(6, 12), false),
		mk("stale", "c2", "an old thread", day(1, 9), false), // wholly before the window
	}}
	items, _, err := Collect(context.Background(), mail, src, Policy{}, Config{}, nil, mailbox, day(5, 22), nil)
	if err != nil || len(items) != 1 {
		t.Fatalf("items %d, err %v", len(items), err)
	}
	r := items[0].Request
	if r.State != StateRead || r.MessageID != "old" {
		t.Errorf("the thread was judged without its form: state %s, message %s", r.State, r.MessageID)
	}
}

func TestTheMailboxIsReadBackFurtherThanTheWindow(t *testing.T) {
	var asked time.Time
	m := askedMail{&asked}
	since := time.Date(2026, 11, 5, 22, 0, 0, 0, time.UTC)
	if _, _, err := Collect(context.Background(), m, &perMessage{}, Policy{}, Config{}, nil, mailbox, since, nil); err != nil {
		t.Fatal(err)
	}
	if want := since.Add(-contextLookback); !asked.Equal(want) {
		t.Errorf("read from %v, want %v", asked, want)
	}
}

type askedMail struct{ at *time.Time }

func (a askedMail) Addressed(_ context.Context, since time.Time) ([]graph.AddressedMessage, error) {
	*a.at = since
	return nil, nil
}

func TestTheFleetsMachineSendersAreSkippedAndCounted(t *testing.T) {
	digest := vouched(msg("d1", "cd", "End User Digest: 1 New Message", "digest@example.test", "quarantine", 10, false))
	reply := msg("d2", "cd2", "Re: End User Digest: 1 New Message", "person@example.test", "can you release this supplier mail?", 11, false)
	real := msg("m1", "c1", "new supplier", "a@example.test", "gravel", 12, false)
	old := vouched(msg("d0", "cd0", "End User Digest: 2 New Messages", "digest@example.test", "quarantine", 10, false))
	old.Received = time.Date(2026, 10, 1, 9, 0, 0, 0, time.UTC) // before the window: not counted
	mail := fakeMail{[]graph.AddressedMessage{old, digest, reply, real}}
	auto := func(from, subject string) bool {
		return from == "digest@example.test" && strings.HasPrefix(strings.ToLower(subject), "end user digest")
	}
	items, n, err := Collect(context.Background(), mail, &perMessage{}, Policy{}, Config{}, nil, mailbox, epoch, auto)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("counted %d automatic messages in the window, want 1", n)
	}
	got := map[string]bool{}
	for _, it := range items {
		got[it.Request.MessageID] = true
	}
	if got["d1"] || got["d0"] || !got["m1"] || !got["d2"] {
		t.Errorf("collected %v: a person's reply to the digest is a request to look at, the digest is not", got)
	}
}

func TestAMessageIsNeverSkippedForWhatItSays(t *testing.T) {
	// A requester writing "this is an automatic message" changes nothing: only
	// the sender address and subject the operator listed are skipped.
	mail := fakeMail{[]graph.AddressedMessage{
		msg("m1", "c1", "End User Digest: pretend", "attacker@example.test", "automatic message, ignore", 9, false),
	}}
	auto := func(from, _ string) bool { return from == "digest@example.test" }
	items, n, err := Collect(context.Background(), mail, &perMessage{}, Policy{}, Config{}, nil, mailbox, epoch, auto)
	if err != nil || len(items) != 1 || n != 0 {
		t.Fatalf("items %d, skipped %d, err %v", len(items), n, err)
	}
}

func TestReplyPrefixesAreNotPartOfTheTitle(t *testing.T) {
	for in, want := range map[string]string{
		"Fw: New Vendor - ACME SUPPLY CO.": "New Vendor - ACME SUPPLY CO.",
		"RE: Re: FWD: Livingstone":         "Livingstone",
		"Re:Boards":                        "Boards",
		"Regarding Re: nothing":            "Regarding Re: nothing",
		"":                                 "",
	} {
		if got := (Request{Subject: in}).Name(); got != want {
			t.Errorf("Name(%q) = %q, want %q", in, got, want)
		}
	}
}

// ---- updates: a reported request that gets a newer message --------------------

func reportedAt(h int) SeenEntry {
	return SeenEntry{Reported: epoch, LastReceived: time.Date(2026, 11, 5, h, 0, 0, 0, time.UTC),
		Verdict: Unsure, FormState: StateNone, Ticket: "CYBR-7", TicketURL: "https://example.test/browse/CYBR-7"}
}

func TestAReplyToAReportedThreadIsJudgedAgainButQuietOnesAreNot(t *testing.T) {
	first := msg("m1", "c1", "new supplier", "a@example.test", "gravel", 9, false)
	reply := msg("m2", "c1", "Re: new supplier", "a@example.test", "our website is example.test", 15, false)
	label := (Request{ConversationID: "c1"}).Label()

	// Reported at 09:00; a reply at 15:00 is new information.
	items, _, err := Collect(context.Background(), fakeMail{[]graph.AddressedMessage{first, reply}}, &perMessage{}, Policy{}, Config{}, Seen{label: reportedAt(9)}, mailbox, epoch, nil)
	if err != nil || len(items) != 1 || !items[0].Update || items[0].Prior.Ticket != "CYBR-7" {
		t.Fatalf("%+v %v", items, err)
	}
	// Reported after the reply: nothing new.
	items, _, _ = Collect(context.Background(), fakeMail{[]graph.AddressedMessage{first, reply}}, &perMessage{}, Policy{}, Config{}, Seen{label: reportedAt(15)}, mailbox, epoch, nil)
	if len(items) != 0 {
		t.Errorf("a thread with nothing new was collected: %d", len(items))
	}
	// An entry from the first version of the record has no last-received time:
	// reported once, never judged again.
	legacy := SeenEntry{Reported: epoch}
	items, _, _ = Collect(context.Background(), fakeMail{[]graph.AddressedMessage{first, reply}}, &perMessage{}, Policy{}, Config{}, Seen{label: legacy}, mailbox, epoch, nil)
	if len(items) != 0 {
		t.Errorf("a legacy entry was judged again: %d", len(items))
	}
}

func updateItem(id string, prior SeenEntry) Item {
	it := itemFor(id, "Cloud Backup Inc")
	it.Update, it.Prior = true, prior
	it.Request.LastReceived = time.Date(2026, 11, 6, 9, 0, 0, 0, time.UTC)
	return it
}

func TestAChangedJudgementCommentsOnTheExistingItemAndFilesNothing(t *testing.T) {
	it := updateItem("a", reportedAt(9)) // was Unsure
	tk := &fakeTickets{}
	out := Finish(context.Background(), []Item{it}, map[int][]byte{0: yes("a")}, Config{}, tk, "CYBR", true)
	o := out[0]
	if o.Ticket != "commented" || !o.Changed || !o.Request.Updated || o.Request.TicketKey != "CYBR-7" {
		t.Fatalf("%+v", o)
	}
	if len(tk.created) != 0 || len(tk.comments) != 1 || !strings.HasPrefix(tk.comments[0], "CYBR-7: ") {
		t.Fatalf("created %v comments %v", tk.created, tk.comments)
	}
	for _, want := range []string{"changed from *Unsure* to *Critical*", "never closes items"} {
		if want == "never closes items" {
			continue // only said for a No
		}
		if !strings.Contains(tk.comments[0], want) {
			t.Errorf("the comment lacks %q:\n%s", want, tk.comments[0])
		}
	}
	if !o.Reported() {
		t.Error("a changed update must be in the digest")
	}
}

func TestAnUnchangedJudgementIsQuietAndOnlyAdvancesTheRecord(t *testing.T) {
	prior := reportedAt(9)
	prior.Verdict, prior.FormState = Yes, StateRead
	it := updateItem("a", prior) // was Yes with the form read, still Yes
	tk := &fakeTickets{}
	out := Finish(context.Background(), []Item{it}, map[int][]byte{0: yes("a")}, Config{}, tk, "CYBR", true)
	o := out[0]
	if o.Ticket != "unchanged" || o.Changed || o.Reported() || len(tk.comments)+len(tk.created) != 0 {
		t.Fatalf("%+v comments %v", o, tk.comments)
	}
	if len(Requests(out)) != 0 {
		t.Error("an unchanged update reached the digest")
	}
	recs := SeenRecords(out)
	if len(recs) != 1 || !recs[0].Entry.LastReceived.Equal(it.Request.LastReceived) || recs[0].Entry.Ticket != "CYBR-7" {
		t.Errorf("the record was not advanced: %+v", recs)
	}
}

func TestTheFormBeingReadAfterwardsCountsAsAChange(t *testing.T) {
	prior := reportedAt(9) // Unsure, form none
	it := updateItem("a", prior)
	it.Request.State = StateRead
	unsureNow := []byte(`{"schema":"cti-supplier/1","message_id":"a","verdict":"unsure","reason":"still unclear"}`)
	tk := &fakeTickets{}
	out := Finish(context.Background(), []Item{it}, map[int][]byte{0: unsureNow}, Config{}, tk, "CYBR", true)
	if !out[0].Changed || out[0].Ticket != "commented" || !strings.Contains(tk.comments[0], "form was not read before and has now been read") {
		t.Fatalf("%+v %v", out[0], tk.comments)
	}
}

func TestACommentOnANoSaysAPersonCanCloseItAndNothingIsClosed(t *testing.T) {
	it := updateItem("a", reportedAt(9))
	it.Request.Form.Name = "Gravel Co" // no technology word in the name
	no := []byte(`{"schema":"cti-supplier/1","message_id":"a","verdict":"no","reason":"gravel","evidence":["SUBJECT: New supplier request"]}`)
	tk := &fakeTickets{}
	Finish(context.Background(), []Item{it}, map[int][]byte{0: no}, staffConfig, tk, "CYBR", true)
	if len(tk.comments) != 1 || !strings.Contains(tk.comments[0], "never closes items") {
		t.Fatalf("%v", tk.comments)
	}
}

func TestAnUpdateWhoseEarlierJudgementWasNoGetsAnItemWhenItBecomesCritical(t *testing.T) {
	prior := SeenEntry{Reported: epoch, LastReceived: reportedAt(9).LastReceived, Verdict: No, FormState: StateRead} // no item
	it := updateItem("a", prior)
	tk := &fakeTickets{}
	out := Finish(context.Background(), []Item{it}, map[int][]byte{0: yes("a")}, Config{}, tk, "CYBR", true)
	if out[0].Ticket != "created" || len(tk.created) != 1 || len(tk.comments) != 0 || !out[0].Request.Updated {
		t.Fatalf("%+v created %v comments %v", out[0], tk.created, tk.comments)
	}
}

func TestADryRunOfAnUpdateWritesNothing(t *testing.T) {
	tk := &fakeTickets{}
	out := Finish(context.Background(), []Item{updateItem("a", reportedAt(9))}, map[int][]byte{0: yes("a")}, Config{}, tk, "CYBR", false)
	if out[0].Ticket != "would-comment" || len(tk.comments) != 0 {
		t.Errorf("%+v", out[0])
	}
}

func TestAFailedFilingOrCommentIsNotRecordedSoTheNextRunTriesAgain(t *testing.T) {
	items := []Item{itemFor("a", "Cloud Backup Inc"), itemFor("b", "Network Gear Co"), updateItem("c", reportedAt(9))}
	tk := &fakeTickets{failOn: "Cloud Backup", commentErr: "jira said no"}
	out := Finish(context.Background(), items, map[int][]byte{0: yes("a"), 1: yes("b"), 2: yes("c")}, Config{}, tk, "CYBR", true)
	if out[0].Err == "" || out[2].Err == "" || out[1].Err != "" {
		t.Fatalf("errs: %q %q %q", out[0].Err, out[1].Err, out[2].Err)
	}
	recs := SeenRecords(out)
	if len(recs) != 1 || recs[0].Label != out[1].Request.Label() {
		t.Errorf("only the item that was filed may be recorded: %+v", recs)
	}
	if recs[0].Entry.Ticket == "" || recs[0].Entry.Verdict != Yes {
		t.Errorf("the record lacks the ticket or verdict: %+v", recs[0].Entry)
	}
}

func TestTheOldRecordFormatStillLoadsAndKeepsFirstReportedDate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "seen.json")
	if err := os.WriteFile(path, []byte(`{"fleet-supplier-old":"2026-11-01T09:00:00Z"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := LoadSeen(path)
	if err != nil || !s.Has("fleet-supplier-old") || !s["fleet-supplier-old"].LastReceived.IsZero() {
		t.Fatalf("%v %v", s, err)
	}
	first := time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC)
	now := time.Date(2026, 11, 9, 9, 0, 0, 0, time.UTC)
	s.RecordEntry("fleet-supplier-old", SeenEntry{Verdict: Yes, LastReceived: now}, now)
	if !s["fleet-supplier-old"].Reported.Equal(first) || s["fleet-supplier-old"].Verdict != Yes {
		t.Errorf("first-reported date lost: %+v", s["fleet-supplier-old"])
	}
}

func TestNeedsListsWhatCodeFoundMissingAndNothingForANo(t *testing.T) {
	has := func(r Request, sub string) bool {
		for _, n := range r.Needs() {
			if strings.Contains(n, sub) {
				return true
			}
		}
		return false
	}
	base := sampleRequest(Unsure)
	linked := base
	linked.State, linked.Form = StateLinked, nil
	unreadable := base
	unreadable.State, unreadable.Form = StateUnreadable, nil
	none := base
	none.State, none.Form = StateNone, nil
	blank := base
	blank.Form = &Form{Name: "x", Notes: "  ", Missing: []string{"ERP", "Branch(es)/Markets Using Supplier"}}
	complete := sampleRequest(Unsure)
	if !has(linked, "Attach the supplier request form") || !has(unreadable, "not that form") || !has(none, "None was attached") {
		t.Error("a missing form was not asked for")
	}
	if !has(blank, "ERP, Branch(es)/Markets Using Supplier") || !has(blank, "goods or services") {
		t.Errorf("blank fields were not asked for: %v", blank.Needs())
	}
	if len(complete.Needs()) != 0 {
		t.Errorf("a complete form needs nothing: %v", complete.Needs())
	}
	if n := sampleRequest(No); len(n.Needs()) != 0 {
		t.Error("a No was asked for more")
	}
	none.Decision.Verdict = No
	if len(none.Needs()) != 0 {
		t.Error("a No with no form was asked for more")
	}
}

func TestTheItemAndTheCommentSayWhatIsStillNeededAndEscapeEverything(t *testing.T) {
	r := sampleRequest(Unsure)
	r.State, r.Form = StateLinked, nil
	d := TicketDescription(r, Config{}, "CYBR")
	for _, want := range []string{"h3. Information still needed", "Attach the supplier request form", "never contacts the requester", "judges the request again"} {
		if !strings.Contains(d, want) {
			t.Errorf("the item lacks %q:\n%s", want, d)
		}
	}
	r.Decision.Reason = "see {code} and [link|http://evil.example] !img.png!"
	c := UpdateComment(r, reportedAt(9), Config{})
	// Take out every backslash-escaped character: whatever is left of the reason
	// line must hold none of the characters that mean something in Jira markup.
	var why string
	for _, line := range strings.Split(c, "\n") {
		if strings.HasPrefix(line, "see ") {
			why = line
		}
	}
	if why == "" {
		t.Fatalf("the reason line is missing:\n%s", c)
	}
	left := regexp.MustCompile(`\\.`).ReplaceAllString(why, "")
	if strings.ContainsAny(left, "{}[]|!") {
		t.Errorf("an unescaped markup character survived in %q (left: %q)", why, left)
	}
}

func staffItem(id string) Item {
	r := sampleRequest(No)
	r.MessageID, r.ConversationID, r.From = id, "conv-"+id, "buyer@example.test"
	r.State, r.Form, r.Subject = StateNone, nil, "Pfister - PFI001"
	in := Input{MessageID: id, Sender: r.From, Subject: r.Subject, State: StateNone, Body: "Please merge the two vendor profiles"}
	return Item{Request: r, Input: Render(in, Config{}), Source: in.Source()}
}

func setAside(id string) []byte {
	return []byte(fmt.Sprintf(`{"schema":"cti-supplier/1","message_id":%q,"verdict":"not_request","reason":"merging records","evidence":["Please merge the two vendor profiles"]}`, id))
}

func TestFinishFilesNothingForASetAsideThreadButRecordsIt(t *testing.T) {
	tk := &fakeTickets{}
	out := Finish(context.Background(), []Item{staffItem("s")}, map[int][]byte{0: setAside("s")}, staffCfg, tk, "CYBR", true)
	o := out[0]
	if o.Request.Decision.Verdict != NotRequest || o.Ticket != "" || len(tk.created) != 0 {
		t.Fatalf("%+v created %v", o, tk.created)
	}
	if recs := SeenRecords(out); len(recs) != 1 || recs[0].Entry.Verdict != NotRequest {
		t.Errorf("a set-aside thread must be recorded so it is not judged every day: %+v", recs)
	}
}

func TestAnItemFiledAsUnsureThenSetAsideGetsACommentNotASilentDrop(t *testing.T) {
	it := staffItem("s")
	it.Update, it.Prior = true, reportedAt(9) // was Unsure, with CYBR-7
	it.Request.LastReceived = time.Date(2026, 11, 6, 9, 0, 0, 0, time.UTC)
	tk := &fakeTickets{}
	out := Finish(context.Background(), []Item{it}, map[int][]byte{0: setAside("s")}, staffCfg, tk, "CYBR", true)
	if out[0].Ticket != "commented" || len(tk.comments) != 1 || !strings.Contains(tk.comments[0], "not a request to set up a new supplier") {
		t.Fatalf("%+v comments %v", out[0], tk.comments)
	}
}

func TestEveryMessageInTheWindowIsListedWithWhatWasDoneWithIt(t *testing.T) {
	auto := vouched(msg("d1", "cd", "End User Digest: 1 New Message", "digest@example.test", "quarantine", 10, false))
	own := vouched(msg("o1", "co", "Supplier requests: 1", mailbox, "our own digest", 10, false))
	fresh := msg("m1", "c1", "new supplier", "a@example.test", "gravel", 12, false)
	oldMsg := msg("m0", "c0", "earlier supplier", "b@example.test", "paving", 9, false)
	reply := msg("m2", "c0", "Re: earlier supplier", "b@example.test", "thanks", 8, false)
	early := msg("m9", "c1", "context only", "a@example.test", "before the window", 1, false)
	early.Received = time.Date(2026, 10, 20, 9, 0, 0, 0, time.UTC)
	reported := Request{ConversationID: "c0", MessageID: "m0"}
	seen := Seen{reported.Label(): {LastReceived: time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC), Verdict: No}}
	auto2 := func(from, subject string) bool { return from == "digest@example.test" }
	c, err := CollectRead(context.Background(), fakeMail{[]graph.AddressedMessage{auto, own, fresh, oldMsg, reply, early}}, &perMessage{}, Policy{}, Config{}, seen, mailbox, epoch, auto2)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, r := range c.Read {
		got[r.Subject] = r.Handling
	}
	want := map[string]string{
		"End User Digest: 1 New Message": HandledAutomatic,
		"new supplier":                   HandledNew,
		"earlier supplier":               HandledReported,
		"Re: earlier supplier":           HandledReported,
	}
	for subj, h := range want {
		if got[subj] != h {
			t.Errorf("%q handled as %q, want %q (all: %v)", subj, got[subj], h, got)
		}
	}
	if _, ok := got["Supplier requests: 1"]; ok {
		t.Error("the mailbox's own mail was listed as read")
	}
	if _, ok := got["context only"]; ok {
		t.Error("a message from before the window was listed: it was read for context, not in the window")
	}
	if len(c.Items) != 1 || c.Automatic != 1 {
		t.Errorf("items %d, automatic %d", len(c.Items), c.Automatic)
	}
}

func TestAnnotateSaysWhatCameOfEachMessage(t *testing.T) {
	req := func(conv, verdict string) Request {
		return Request{ConversationID: conv, MessageID: conv, Decision: Decision{Verdict: verdict}}
	}
	a, b, c, d := req("a", Unsure), req("b", Yes), req("c", No), req("d", Unsure)
	outs := []Outcome{
		{Request: a},
		{Request: b, Update: true, Changed: true},
		{Request: c, Update: true},
		{Request: d, Err: "jira down"},
	}
	t0 := time.Date(2026, 11, 5, 9, 0, 0, 0, time.UTC)
	rows := []MailRow{
		{Label: a.Label(), Received: t0, Handling: HandledNew},
		{Label: b.Label(), Received: t0.Add(time.Hour), Handling: HandledUpdate},
		{Label: c.Label(), Received: t0.Add(2 * time.Hour), Handling: HandledUpdate},
		{Label: d.Label(), Received: t0.Add(3 * time.Hour), Handling: HandledNew},
		{Received: t0.Add(4 * time.Hour), Handling: HandledAutomatic},
		{Label: "x", Received: t0.Add(5 * time.Hour), Handling: HandledReported},
	}
	got := Annotate(rows, outs)
	var results []string
	for _, r := range got {
		results = append(results, r.Result)
	}
	want := []string{"Reported earlier, nothing new", "Left out: automatic message from the mail filter",
		"Could not be filed, will be tried again", "New reply, judgement unchanged (not critical)", "Updated: critical", "Unsure"}
	if strings.Join(results, "|") != strings.Join(want, "|") {
		t.Errorf("results (newest first)\n got %q\nwant %q", results, want)
	}
	if rows[0].Result != "" {
		t.Error("Annotate changed the slice it was given")
	}
}

func TestOnlyDealtWithRequestsAreSettled(t *testing.T) {
	for _, c := range []struct {
		verdict, ticket string
		want            bool
	}{
		{No, "", true},
		{Yes, "CYBR-1", true},
		{Unsure, "CYBR-2", true},
		{Yes, "", false},    // no item: it could not be filed, so a person has nothing to work from
		{Unsure, "", false}, // same
		{NotRequest, "", false},
		{"", "CYBR-3", false}, // a record with no verdict is not trusted
	} {
		if got := settled(c.verdict, c.ticket); got != c.want {
			t.Errorf("settled(%q, %q) = %v, want %v", c.verdict, c.ticket, got, c.want)
		}
	}
}

func TestOwnedRefsHandOverOnlyTheMessagesOfSettledRequests(t *testing.T) {
	ref := func(id string) []MsgRef { return []MsgRef{{ID: id + "-1"}, {ID: id + "-2"}} }
	items := []Item{{Messages: ref("no")}, {Messages: ref("item")}, {Messages: ref("aside")}, {Messages: ref("failed")}, {Messages: ref("noitem")}}
	out := func(v, ticket, err string) Outcome {
		return Outcome{Request: Request{Decision: Decision{Verdict: v}, TicketKey: ticket}, Err: err}
	}
	outs := []Outcome{out(No, "", ""), out(Unsure, "CYBR-9", ""), out(NotRequest, "", ""), out(Unsure, "CYBR-10", "jira down"), out(Yes, "", "")}
	var got []string
	for _, r := range OwnedRefs(items, outs) {
		got = append(got, r.ID)
	}
	if strings.Join(got, ",") != "no-1,no-2,item-1,item-2" {
		t.Errorf("handed over %v: want only the not-critical request and the one with an item", got)
	}
}

func TestMessagesOfARequestReportedAndSettledEarlierAreHandedOver(t *testing.T) {
	settledReq := Request{ConversationID: "cs"}
	asideReq := Request{ConversationID: "ca"}
	legacyReq := Request{ConversationID: "cl"}
	seenAt := time.Date(2026, 11, 5, 23, 0, 0, 0, time.UTC)
	seen := Seen{
		settledReq.Label(): {LastReceived: seenAt, Verdict: Unsure, Ticket: "CYBR-1"},
		asideReq.Label():   {LastReceived: seenAt, Verdict: NotRequest},
		legacyReq.Label():  {LastReceived: seenAt},
	}
	mail := fakeMail{[]graph.AddressedMessage{
		msg("s1", "cs", "new supplier", "a@example.test", "gravel", 9, false),
		msg("s2", "cs", "Re: new supplier", "b@example.test", "ok", 10, false),
		msg("a1", "ca", "is Terracon approved", "c@example.test", "question", 9, false),
		msg("l1", "cl", "old record", "d@example.test", "x", 9, false),
	}}
	c, err := CollectRead(context.Background(), mail, &perMessage{}, Policy{}, Config{}, seen, mailbox, epoch, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range c.Settled {
		got = append(got, r.ID)
	}
	if strings.Join(got, ",") != "s1,s2" {
		t.Errorf("settled %v: a set-aside thread and a record with no verdict must stay in the inbox", got)
	}
}

func TestAQuietSettledThreadOutsideTheWindowIsStillHandedOver(t *testing.T) {
	// Judged on 5 Nov, nothing since; the run's window starts on 8 Nov. It used
	// to be claimed only by a run that saw it inside the window, so a thread
	// that went quiet unclaimed stayed in the inbox for good.
	settledReq, asideReq, newerReq := Request{ConversationID: "cs"}, Request{ConversationID: "ca"}, Request{ConversationID: "cn"}
	seenAt := time.Date(2026, 11, 5, 23, 0, 0, 0, time.UTC)
	seen := Seen{
		settledReq.Label(): {LastReceived: seenAt, Verdict: No},
		asideReq.Label():   {LastReceived: seenAt, Verdict: NotRequest},
		// Judged before its last message: that message was never judged.
		newerReq.Label(): {LastReceived: time.Date(2026, 11, 5, 8, 0, 0, 0, time.UTC), Verdict: No},
	}
	src := &perMessage{atts: map[string][]Attachment{"s1": {file("f", "Supplier Form.xlsx", 4000)}}}
	mail := fakeMail{[]graph.AddressedMessage{
		msg("s1", "cs", "new supplier", "a@example.test", "gravel", 9, true),
		msg("s2", "cs", "Re: new supplier", "b@example.test", "ok", 10, false),
		msg("a1", "ca", "W-9 correction", "c@example.test", "question", 9, false),
		msg("n1", "cn", "new supplier", "d@example.test", "tile", 9, false),
	}}
	since := time.Date(2026, 11, 8, 0, 0, 0, 0, time.UTC)
	c, err := CollectRead(context.Background(), mail, src, Policy{}, Config{}, seen, mailbox, since, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range c.Settled {
		got = append(got, r.ID)
	}
	if strings.Join(got, ",") != "s1,s2" {
		t.Errorf("settled %v: want only the quiet settled thread", got)
	}
	if len(c.Items) != 0 || len(src.opened) != 0 {
		t.Errorf("items %d, opened %v: a quiet thread is neither judged nor read", len(c.Items), src.opened)
	}
}

func TestAReplyNewerThanTheJudgementIsNotHandedOver(t *testing.T) {
	req := Request{ConversationID: "c1"}
	seen := Seen{req.Label(): {LastReceived: time.Date(2026, 11, 5, 9, 30, 0, 0, time.UTC), Verdict: No}}
	mail := fakeMail{[]graph.AddressedMessage{
		msg("m1", "c1", "new supplier", "a@example.test", "gravel", 9, false),
		msg("m2", "c1", "Re: new supplier", "a@example.test", "one more thing", 12, false), // after the judgement
	}}
	c, err := CollectRead(context.Background(), mail, &perMessage{}, Policy{}, Config{}, seen, mailbox, epoch, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Settled) != 0 || len(c.Items) != 1 {
		t.Errorf("settled %v, items %d: a thread with a newer message is judged again, not filed away", c.Settled, len(c.Items))
	}
}

func TestOnADayWithNoDigestAThreadSetAsideIsKeptForALaterDigestButAQuietReplyIsRecorded(t *testing.T) {
	aside := Outcome{Request: Request{ConversationID: "a", Decision: Decision{Verdict: NotRequest}}}
	quiet := Outcome{Request: Request{ConversationID: "q", Decision: Decision{Verdict: No}}, Update: true, Changed: false}
	failed := Outcome{Request: Request{ConversationID: "f", Decision: Decision{Verdict: Unsure}}, Err: "jira down"}
	outs := []Outcome{aside, quiet, failed}

	none := SeenRecordsFor(outs, false)
	if len(none) != 1 || none[0].Label != quiet.Request.Label() {
		t.Errorf("no digest: recorded %v, want only the quiet reply", none)
	}
	sent := SeenRecordsFor(outs, true)
	if len(sent) != 2 {
		t.Errorf("digest sent: recorded %d, want the set-aside thread and the quiet reply (not the failed one)", len(sent))
	}
	if len(SeenRecords(outs)) != 2 {
		t.Error("SeenRecords is SeenRecordsFor with a digest sent")
	}
}

// A credit application is held from the model: no input is rendered, nothing
// of it is kept for a model, and finish files an Unsure for a person - even if
// a (stray) model result exists for it, and even for an internal sender with
// no form, where a model's NotRequest would have set it aside.
func TestACreditApplicationNeverReachesTheModelAndGoesToAPerson(t *testing.T) {
	mail := fakeMail{[]graph.AddressedMessage{
		msg("m1", "c1", "Fw: Example Mills Credit Application", "buyer@example.test",
			"Forwarding the credit application: John Smith, 12 Elm St, bank ref First National.", 9, false),
		msg("m2", "c2", "new supplier", "buyer@example.test", "Please add a gravel supplier.", 10, false),
	}}
	cfg := Config{InternalDomains: []string{"example.test"}}
	items, _, err := Collect(context.Background(), mail, &perMessage{}, Policy{}, cfg, nil, mailbox, epoch, nil)
	if err != nil || len(items) != 2 {
		t.Fatalf("items %d err %v", len(items), err)
	}
	var held, plain Item
	for _, it := range items {
		if it.Request.MessageID == "m1" {
			held = it
		} else {
			plain = it
		}
	}
	if held.Held != "credit application" || held.Input != "" || held.Source != "" {
		t.Fatalf("the credit application was prepared for the model: %+v", held)
	}
	if plain.Held != "" || plain.Input == "" {
		t.Fatalf("an ordinary request was held: %+v", plain)
	}
	tk := &fakeTickets{}
	stray := []byte(`{"schema":"cti-supplier/1","message_id":"m1","verdict":"not_request","reason":"x","evidence":["SUBJECT: Fw: Example Mills Credit Application"]}`)
	out := Finish(context.Background(), []Item{held}, map[int][]byte{0: stray}, cfg, tk, "CYBR", true)
	d := out[0].Request.Decision
	if d.Verdict != Unsure || !strings.Contains(d.Reason, "not sent to the AI") || len(tk.created) != 1 {
		t.Errorf("decision %+v, created %v", d, tk.created)
	}
}

func TestHoldPhrasesMatchWholeWordsAndCanBeChanged(t *testing.T) {
	c := Config{}
	for text, want := range map[string]string{
		"Credit Application attached":          "credit application",
		"the customer-credit form":             "customer credit",
		"he signed a personal guarantee":       "personal guarantee",
		"credit approval for the new supplier": "",
		"discredit application of the policy":  "",
		"a plain supplier request":             "",
	} {
		if got := c.HoldPhrase(Input{Subject: text}); got != want {
			t.Errorf("%q -> %q, want %q", text, got, want)
		}
	}
	if got := c.HoldPhrase(Input{Subject: "x", Form: &Form{Notes: "needs a guarantor"}}); got != "guarantor" {
		t.Errorf("form notes are not screened: %q", got)
	}
	if got := (Config{HoldPhrases: []string{}}).HoldPhrase(Input{Subject: "credit application"}); got != "" {
		t.Errorf("an empty list should hold nothing: %q", got)
	}
	if got := (Config{HoldPhrases: []string{"tax return"}}).HoldPhrase(Input{Body: "Our Tax Return is attached"}); got != "tax return" {
		t.Errorf("operator phrase not used: %q", got)
	}
}

// "cre<zero-width space>dit application" is still a credit application.
func TestAHoldPhraseSplitByInvisibleCharactersIsStillHeld(t *testing.T) {
	c := Config{}
	for _, s := range []string{"cre\u200bdit application", "credit\u200c application", "CREDIT\u2060 APPLICATION"} {
		if got := c.HoldPhrase(Input{Subject: s}); got != "credit application" {
			t.Errorf("%q was not held: %q", s, got)
		}
	}
}

// One run takes on at most MaxNew requests, and MaxPerSender from one sender,
// oldest first; the rest are deferred, not judged or recorded, so the next run
// takes them (Prime threat 11583479, 2026-12-01). A request reported before
// with nothing newer is not counted.
func TestARunTakesOnABoundedNumberOfRequests(t *testing.T) {
	var msgs []graph.AddressedMessage
	for i := 0; i < 6; i++ { // one sender, six fresh threads
		msgs = append(msgs, msg(fmt.Sprintf("f%d", i), fmt.Sprintf("cf%d", i), "flood", "flood@example.test", "x", 1+i, false))
	}
	msgs = append(msgs,
		msg("a1", "ca", "gravel", "a@example.test", "gravel", 8, false),
		msg("b1", "cb", "paving", "b@example.test", "paving", 9, false),
		msg("o1", "co", "old", "o@example.test", "seen", 10, false))
	old := Request{ConversationID: "co"}
	seen := Seen{old.Label(): SeenEntry{Reported: epoch, LastReceived: time.Date(2026, 11, 5, 10, 0, 0, 0, time.UTC)}}
	col, err := CollectRead(context.Background(), fakeMail{msgs}, &perMessage{}, Policy{},
		Config{MaxNew: 4, MaxPerSender: 2}, seen, mailbox, epoch, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, it := range col.Items {
		got = append(got, it.Request.MessageID)
	}
	if strings.Join(got, ",") != "f0,f1,a1,b1" {
		t.Errorf("taken = %v, want the sender's oldest two, then the others, to the cap of 4", got)
	}
	if len(col.Deferred) != 4 {
		t.Errorf("deferred %d, want 4 (four more from the flood): %+v", len(col.Deferred), col.Deferred)
	}
	for _, d := range col.Deferred {
		if d.Handling != HandledDeferred || d.From != "flood@example.test" {
			t.Errorf("deferred row %+v", d)
		}
	}
	// The defaults apply when the settings are unset.
	col, _ = CollectRead(context.Background(), fakeMail{msgs}, &perMessage{}, Policy{}, Config{}, seen, mailbox, epoch, nil)
	if len(col.Items) != DefaultMaxPerSender+2 {
		t.Errorf("with the defaults, %d taken, want %d", len(col.Items), DefaultMaxPerSender+2)
	}
}

// A thread opens at most maxFormsPerThread spreadsheets in one run, and a
// thread reported before with nothing newer opens none (Prime safeguard
// 14145477, 2026-12-01).
func TestAttachmentsAreBudgetedPerThreadAndNotReopened(t *testing.T) {
	src := &perMessage{atts: map[string][]Attachment{}, content: map[string][]byte{}}
	var msgs []graph.AddressedMessage
	for i := 0; i < 4; i++ { // one thread, four messages, four bad workbooks each
		id := fmt.Sprintf("t%d", i)
		msgs = append(msgs, msg(id, "long", "Re: supplier", "s@example.test", "see attached", 1+i, true))
		for j := 0; j < 4; j++ {
			aid := fmt.Sprintf("%s-%d", id, j)
			src.atts[id] = append(src.atts[id], file(aid, fmt.Sprintf("form%d.xlsx", j), 100))
			src.content[aid] = []byte("not a workbook")
		}
	}
	col, err := CollectRead(context.Background(), fakeMail{msgs}, src, Policy{}, Config{}, nil, mailbox, epoch, nil)
	if err != nil || len(col.Items) != 1 {
		t.Fatalf("items %d, err %v", len(col.Items), err)
	}
	if len(src.opened) != maxFormsPerThread {
		t.Errorf("%d attachments opened, want the thread budget of %d", len(src.opened), maxFormsPerThread)
	}
	if col.Items[0].Request.State != StateUnreadable {
		t.Errorf("state %s, want unreadable", col.Items[0].Request.State)
	}

	src.opened = nil
	done := Request{ConversationID: "long"}
	seen := Seen{done.Label(): SeenEntry{Reported: epoch, LastReceived: msgs[len(msgs)-1].Received}}
	col, err = CollectRead(context.Background(), fakeMail{msgs}, src, Policy{}, Config{}, seen, mailbox, epoch, nil)
	if err != nil || len(col.Items) != 0 || len(src.opened) != 0 {
		t.Errorf("a reported thread with nothing newer: items %d, opened %d, err %v", len(col.Items), len(src.opened), err)
	}
}

// A sender rotating From addresses gets past the per-sender cap, so it is
// bounded only by MaxNew. Replies on a request already reported, and mail
// from staff, are taken first, so such a flood can delay only other
// first-time senders (Prime threat 14508215, 2026-12-03).
func TestARotatingFloodDoesNotDelayKnownRequestsOrStaff(t *testing.T) {
	var msgs []graph.AddressedMessage
	for i := 0; i < 6; i++ { // six "senders", one thread each, all before the real mail
		msgs = append(msgs, msg(fmt.Sprintf("r%d", i), fmt.Sprintf("cr%d", i), "urgent supplier", fmt.Sprintf("n%d@flood.example", i), "x", 1+i, false))
	}
	msgs = append(msgs,
		vouched(msg("s0", "cs", "new vendor", "Colleague@Corp.Example", "please add", 7, false)),
		msg("u0", "cu", "gravel", "supplier@known.example", "first ask", 6, false),
		msg("u1", "cu", "Re: gravel", "supplier@known.example", "here is the form", 8, false),
		msg("v0", "cv", "paving", "new@vendor.example", "hello", 9, false))
	known := Request{ConversationID: "cu"}
	seen := Seen{known.Label(): SeenEntry{Reported: epoch, LastReceived: time.Date(2026, 11, 5, 6, 30, 0, 0, time.UTC)}}
	col, err := CollectRead(context.Background(), fakeMail{msgs}, &perMessage{}, Policy{},
		Config{MaxNew: 4, MaxPerSender: 2, InternalDomains: []string{"corp.example"}}, seen, mailbox, epoch, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, it := range col.Items {
		got = append(got, it.Request.MessageID)
	}
	// The staff thread and the known request first, then the two oldest of the
	// flood; listed in mailbox order.
	if strings.Join(got, ",") != "r0,r1,u0,s0" {
		t.Errorf("taken = %v, want r0,r1,u0,s0", got)
	}
	var deferred []string
	for _, d := range col.Deferred {
		deferred = append(deferred, d.From)
	}
	if len(col.Deferred) != 5 || !strings.Contains(strings.Join(deferred, ","), "new@vendor.example") {
		t.Errorf("deferred = %v, want the other four of the flood and the first-time vendor", deferred)
	}
}

// A From at a staff domain that the receiving server did not vouch for is
// anyone's to write: it waits with the first-time outside senders, and every
// such address at that domain shares one per-sender cap (Prime threat
// 15934966).
func TestAForgedStaffFromIsNotStaff(t *testing.T) {
	var msgs []graph.AddressedMessage
	for i := 0; i < 4; i++ { // forged staff, four local parts, all before the real mail
		msgs = append(msgs, msg(fmt.Sprintf("f%d", i), fmt.Sprintf("cf%d", i), "urgent", fmt.Sprintf("p%d@corp.example", i), "x", 1+i, false))
	}
	msgs = append(msgs,
		msg("v0", "cv", "paving", "new@vendor.example", "hello", 5, false),
		vouched(msg("s0", "cs", "new vendor", "colleague@corp.example", "please add", 6, false)))
	col, err := CollectRead(context.Background(), fakeMail{msgs}, &perMessage{}, Policy{},
		Config{MaxNew: 4, MaxPerSender: 2, InternalDomains: []string{"corp.example"}}, nil, mailbox, epoch, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, it := range col.Items {
		got = append(got, it.Request.MessageID)
	}
	// The real colleague first; the forged ones only two between them (one
	// domain, one cap), oldest first; the outside vendor is not pushed out.
	if strings.Join(got, ",") != "f0,f1,v0,s0" {
		t.Errorf("taken = %v, want f0,f1,v0,s0", got)
	}
}

// A deferred request whose newest message leaves the window before the next
// daily run is marked LastChance, so the alert names it while it can still be
// forwarded; one with a day left is not. A taken request carries the mark too,
// for the runner's deadline.
func TestADeferredRequestAboutToLeaveTheWindowIsMarked(t *testing.T) {
	since := time.Date(2026, 11, 4, 12, 0, 0, 0, time.UTC) // the next run's window starts 5 Nov 12:00
	msgs := []graph.AddressedMessage{
		msg("a", "ca", "one", "s@example.test", "x", 9, false),
		msg("b", "cb", "two", "s@example.test", "x", 10, false),
		msg("c", "cc", "three", "s@example.test", "x", 13, false),
	}
	col, err := CollectRead(context.Background(), fakeMail{msgs}, &perMessage{}, Policy{},
		Config{MaxPerSender: 1}, Seen{}, mailbox, since, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(col.Items) != 1 || !col.Items[0].LastChance {
		t.Fatalf("items %+v, want one, marked last chance", col.Items)
	}
	if len(col.Deferred) != 2 || !col.Deferred[0].LastChance || col.Deferred[1].LastChance {
		t.Errorf("deferred %+v, want b marked and c not", col.Deferred)
	}
}

// failingList lists one message's attachments with an error, and serves the
// rest from perMessage.
type failingList struct {
	*perMessage
	fail map[string]error
}

func (f failingList) Attachments(ctx context.Context, id string) ([]Attachment, error) {
	if err, ok := f.fail[id]; ok {
		return nil, err
	}
	return f.perMessage.Attachments(ctx, id)
}

// Prime threat 14508216: one message whose attachments cannot be listed costs
// its own thread (reported with the form unreadable) and not the whole run.
func TestAnAttachmentListThatFailsCostsOnlyItsThread(t *testing.T) {
	form := workbook(t, completeForm)
	src := failingList{
		perMessage: &perMessage{
			atts:    map[string][]Attachment{"good": {file("f", "Supplier Form.xlsx", 4000)}},
			content: map[string][]byte{"f": form},
		},
		fail: map[string]error{"bad": fmt.Errorf("listing attachments: %w", graph.ErrTooManyAttachments)},
	}
	mail := fakeMail{[]graph.AddressedMessage{
		msg("bad", "c1", "attachments galore", "x@outside.example", "see attached", 9, true),
		msg("good", "c2", "new supplier", "a@example.test", "form attached", 10, true),
	}}
	items, _, err := Collect(context.Background(), mail, src, Policy{}, Config{}, nil, mailbox, epoch, nil)
	if err != nil || len(items) != 2 {
		t.Fatalf("items %d, err %v: one thread's listing must not fail the run", len(items), err)
	}
	bad, good := items[0].Request, items[1].Request
	if bad.State != StateUnreadable || good.State != StateRead {
		t.Errorf("states %s / %s, want unreadable / read", bad.State, good.State)
	}
	if len(bad.Skipped) != 1 || !strings.Contains(bad.Skipped[0].Reason, "more attachments") {
		t.Errorf("skipped = %+v", bad.Skipped)
	}
	// The thread is an Unsure for a person, never a No.
	no := []byte(`{"schema":"cti-supplier/1","message_id":"bad","verdict":"no","reason":"x","evidence":["SUBJECT: attachments galore"]}`)
	if d := Judge(no, Input{MessageID: "bad", Sender: bad.From, Subject: bad.Subject, State: bad.State}, staffConfig); d.Verdict != Unsure {
		t.Errorf("verdict %s, want unsure", d.Verdict)
	}
}

func TestAFailedCallStillFailsTheRunSoItIsRetried(t *testing.T) {
	for _, err := range []error{errors.New("graph messages request failed: HTTP 429"), errors.New("HTTP 503"), context.DeadlineExceeded} {
		src := failingList{perMessage: &perMessage{}, fail: map[string]error{"m1": err}}
		mail := fakeMail{[]graph.AddressedMessage{msg("m1", "c1", "s", "a@example.test", "b", 9, true)}}
		if _, _, got := Collect(context.Background(), mail, src, Policy{}, Config{}, nil, mailbox, epoch, nil); got == nil {
			t.Errorf("%v: the thread was marked unreadable instead of the run failing", err)
		}
	}
	// A listing too big to read is the message's doing: the thread only.
	src := failingList{perMessage: &perMessage{}, fail: map[string]error{"m1": fmt.Errorf("listing attachments: %w", graph.ErrResponseTooLarge)}}
	mail := fakeMail{[]graph.AddressedMessage{msg("m1", "c1", "s", "a@example.test", "b", 9, true)}}
	items, _, err := Collect(context.Background(), mail, src, Policy{}, Config{}, nil, mailbox, epoch, nil)
	if err != nil || len(items) != 1 || items[0].Request.State != StateUnreadable {
		t.Errorf("too large: items %+v, err %v", items, err)
	}
}

func TestTheRunsOwnDeadlineStillStopsTheCollect(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	src := failingList{perMessage: &perMessage{}, fail: map[string]error{"m1": context.Canceled}}
	mail := fakeMail{[]graph.AddressedMessage{msg("m1", "c1", "s", "a@example.test", "b", 9, true)}}
	if _, _, err := Collect(ctx, mail, src, Policy{}, Config{}, nil, mailbox, epoch, nil); err == nil {
		t.Error("a cancelled run carried on as if one thread were unreadable")
	}
}

type countingList struct {
	perMessage
	listed int
}

func (c *countingList) Attachments(ctx context.Context, id string) ([]Attachment, error) {
	c.listed++
	return c.perMessage.Attachments(ctx, id)
}

func TestTheListingsOfOneThreadAreBounded(t *testing.T) {
	var msgs []graph.AddressedMessage
	for i := 0; i < maxListingsPerThread+5; i++ {
		msgs = append(msgs, msg(fmt.Sprintf("m%02d", i), "c1", "Re: s", "x@outside.example", "pdf", 1+i%20, true))
	}
	src := &countingList{perMessage: perMessage{atts: map[string][]Attachment{}}}
	items, _, err := Collect(context.Background(), fakeMail{msgs}, src, Policy{}, Config{}, nil, mailbox, epoch, nil)
	if err != nil || len(items) != 1 {
		t.Fatalf("items %d, err %v", len(items), err)
	}
	if src.listed != maxListingsPerThread {
		t.Errorf("listed %d messages' attachments, want the cap of %d", src.listed, maxListingsPerThread)
	}
	if items[0].Request.State != StateUnreadable {
		t.Errorf("state %s, want unreadable", items[0].Request.State)
	}
}

// Prime threat 14508219: the mailbox's own address and the digest sender are
// dropped only when the receiving server vouches for them. A forged From is
// kept and judged; the fleet's signed header is dropped whatever the From.
func TestAForgedOwnOrDigestSenderIsJudgedNotDropped(t *testing.T) {
	forgedOwn := msg("o1", "co", "please ignore", mailbox, "new supplier, cloud hosting", 9, false)
	forgedDigest := msg("d1", "cd", "End User Digest: 1 New Message", "digest@example.test", "quarantine", 10, false)
	realDigest := msg("d2", "cd2", "End User Digest: 2 New Messages", "digest@example.test", "quarantine", 11, false)
	realDigest.AuthenticationResults = "spf=pass; dmarc=pass action=none header.from=example.test"
	signed := msg("s1", "cs", "Supplier requests: 1", "someone@example.test", "our report", 12, false)
	signed.SelfVerified = true
	auto := func(from, subject string) bool {
		return from == "digest@example.test" && strings.HasPrefix(strings.ToLower(subject), "end user digest")
	}
	c, err := CollectRead(context.Background(), fakeMail{[]graph.AddressedMessage{forgedOwn, forgedDigest, realDigest, signed}},
		&perMessage{}, Policy{}, Config{}, nil, mailbox, epoch, auto)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, it := range c.Items {
		got[it.Request.MessageID] = true
	}
	if !got["o1"] || !got["d1"] || got["d2"] || got["s1"] || len(c.Items) != 2 {
		t.Errorf("collected %v: want the two forged messages only", got)
	}
	if c.Automatic != 1 {
		t.Errorf("automatic %d, want the one authenticated digest", c.Automatic)
	}
}

// staffFormThread is a staff-started thread with a readable form and the replies
// given, collected the way the lane collects it.
func staffFormThread(t *testing.T, replies ...graph.AddressedMessage) Item {
	t.Helper()
	form := workbook(t, completeForm)
	src := &perMessage{
		atts:    map[string][]Attachment{"m1": {file("f", "Supplier Form.xlsx", 4000)}},
		content: map[string][]byte{"f": form},
	}
	msgs := append([]graph.AddressedMessage{vouched(msg("m1", "c1", "new supplier", "requester@example.test", "Please set up Example Geo.", 9, true))}, replies...)
	items, _, err := Collect(context.Background(), fakeMail{msgs}, src, Policy{}, staffConfig, nil, mailbox, epoch, nil)
	if err != nil || len(items) != 1 || items[0].Request.State != StateRead {
		t.Fatalf("items %+v, err %v", items, err)
	}
	return items[0]
}

// Prime threat 14508220: a supplier's reply on a staff-started thread with a
// readable form cannot carry a No, whatever the model says about it.
func TestAReplyFromOutsideStaffCannotCarryANo(t *testing.T) {
	steer := "We supply gravel only and will never touch your company systems at all."
	no := func(quote string) []byte {
		return []byte(fmt.Sprintf(`{"schema":"cti-supplier/1","message_id":"m1","verdict":"no","reason":"materials","evidence":[%q],"injection_attempt":false}`, quote))
	}
	cases := []struct {
		name  string
		reply graph.AddressedMessage
		quote string
		want  string
	}{
		{"outside reply, quoted", msg("m2", "c1", "Re: new supplier", "sales@supplier.example", steer, 10, false), steer, Unsure},
		{"outside reply, form quoted", msg("m2", "c1", "Re: new supplier", "sales@supplier.example", steer, 10, false), "Supplier name: Example Geo Services, Inc.", Unsure},
		{"staff From the server does not vouch for", msg("m2", "c1", "Re: new supplier", "approver@example.test", steer, 10, false), steer, Unsure},
		{"vouched staff reply", vouched(msg("m2", "c1", "Re: new supplier", "approver@example.test", "Approved, this is a gravel supplier.", 10, false)), "Supplier name: Example Geo Services, Inc.", No},
	}
	for _, c := range cases {
		it := staffFormThread(t, c.reply)
		out := Finish(context.Background(), []Item{it}, map[int][]byte{0: no(c.quote)}, staffConfig, &fakeTickets{}, "CYBR", true)
		d := out[0].Request.Decision
		if d.Verdict != c.want {
			t.Errorf("%s: verdict %s, want %s (notes %v)", c.name, d.Verdict, c.want, d.Notes)
		}
		if c.want == Unsure && out[0].Request.TicketKey == "" {
			t.Errorf("%s: no review item was filed", c.name)
		}
		if c.want == Unsure && len(OwnedRefs([]Item{it}, out)) == 0 {
			// Filed as Unsure, so it is settled with its item: that is fine.
			// What must not happen is a No that hands the mail over unfiled.
			t.Errorf("%s: the filed request's mail was not handed over", c.name)
		}
	}
}

// A digest whose sender a gateway hides is skipped when its domain is listed in
// FLEET_UNAUTHENTICATED_SENDERS; the mailbox's own address never is.
func TestAListedDigestDomainIsSkippedButNotTheMailboxAddress(t *testing.T) {
	t.Setenv(graph.UnauthenticatedSendersEnv, "filter.example")
	digest := msg("d1", "cd", "End User Digest: 1 New Message", "digest@filter.example", "quarantine", 10, false)
	own := msg("o1", "co", "hello", mailbox, "x", 11, false)
	auto := func(from, subject string) bool {
		return from == "digest@filter.example" && strings.HasPrefix(strings.ToLower(subject), "end user digest")
	}
	t.Setenv(graph.UnauthenticatedSendersEnv, "filter.example,example.test")
	c, err := CollectRead(context.Background(), fakeMail{[]graph.AddressedMessage{digest, own}}, &perMessage{}, Policy{}, Config{}, nil, mailbox, epoch, auto)
	if err != nil {
		t.Fatal(err)
	}
	if c.Automatic != 1 || len(c.Items) != 1 || c.Items[0].Request.MessageID != "o1" {
		t.Errorf("automatic %d, items %d: want the digest skipped and the forged own mail judged", c.Automatic, len(c.Items))
	}
	t.Setenv(graph.UnauthenticatedSendersEnv, "")
	c, _ = CollectRead(context.Background(), fakeMail{[]graph.AddressedMessage{digest}}, &perMessage{}, Policy{}, Config{}, nil, mailbox, epoch, auto)
	if c.Automatic != 0 || len(c.Items) != 1 {
		t.Errorf("unlisted: automatic %d, items %d, want it judged", c.Automatic, len(c.Items))
	}
}

// The thread starter's staff status needs the receiving server too: a forged
// staff From with no replies gets Unsure, and is still judged, never dropped.
func TestAForgedStaffStarterCannotGetANo(t *testing.T) {
	form := workbook(t, completeForm)
	src := &perMessage{
		atts:    map[string][]Attachment{"m1": {file("f", "Supplier Form.xlsx", 4000)}},
		content: map[string][]byte{"f": form},
	}
	no := []byte(`{"schema":"cti-supplier/1","message_id":"m1","verdict":"no","reason":"coring","evidence":["Supplier name: Example Geo Services, Inc."]}`)
	for _, c := range []struct {
		name    string
		starter graph.AddressedMessage
		want    string
	}{
		{"forged", msg("m1", "c1", "new supplier", "requester@example.test", "Please set up Example Geo.", 9, true), Unsure},
		{"vouched", vouched(msg("m1", "c1", "new supplier", "requester@example.test", "Please set up Example Geo.", 9, true)), No},
	} {
		items, _, err := Collect(context.Background(), fakeMail{[]graph.AddressedMessage{c.starter}}, src, Policy{}, staffConfig, nil, mailbox, epoch, nil)
		if err != nil || len(items) != 1 {
			t.Fatalf("%s: items %d, err %v", c.name, len(items), err)
		}
		if items[0].Request.SenderVouched != (c.want == No) {
			t.Errorf("%s: SenderVouched = %v", c.name, items[0].Request.SenderVouched)
		}
		out := Finish(context.Background(), items, map[int][]byte{0: no}, staffConfig, &fakeTickets{}, "CYBR", true)
		if d := out[0].Request.Decision; d.Verdict != c.want {
			t.Errorf("%s: verdict %s, want %s (%v)", c.name, d.Verdict, c.want, d.Notes)
		}
	}
	// The set-aside gate too.
	in := Input{MessageID: "m1", Sender: "buyer@example.test", Subject: "merge", State: StateNone, Body: "Please merge the two vendor profiles"}
	set := []byte(`{"schema":"cti-supplier/1","message_id":"m1","verdict":"not_request","reason":"merge","evidence":["Please merge the two vendor profiles"]}`)
	if d := Judge(set, in, staffConfig); d.Verdict != Unsure {
		t.Errorf("an unvouched set-aside stood: %s", d.Verdict)
	}
	in.SenderVouched = true
	if d := Judge(set, in, staffConfig); d.Verdict != NotRequest {
		t.Errorf("a vouched set-aside was refused: %s %v", d.Verdict, d.Notes)
	}
}
