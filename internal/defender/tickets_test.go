package defender

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zany2dmax/cti-agent/internal/ticketref"
)

// Every open path at the minimum risk is in the tickets file, URGENT when a
// CVE on it is on KEV; the hash moves with the facts "worse" covers.
func TestTicketsListOpenAndClosedPaths(t *testing.T) {
	empty := State{Version: StateVersion, Paths: map[string]*PathState{}}
	fs := Build(fixtureInputs(t, map[string]bool{"CVE-2099-0001": true}))
	ch, st := Diff(empty, fs, "High", true, t0)

	tf := Tickets(fs, ch, "High", false, t0)
	if err := tf.Validate(); err != nil {
		t.Fatal(err)
	}
	if len(tf.Open) != 1 || tf.Open[0].ID != fxPath || !tf.Open[0].Urgent || tf.Open[0].Hash == "" {
		t.Fatalf("open: %+v", tf.Open)
	}
	if len(tf.Open[0].Software) == 0 || !strings.Contains(tf.Open[0].Headline, "VM-WEB-01") {
		t.Fatalf("content: %+v", tf.Open[0])
	}
	for _, kv := range tf.Open[0].Facts {
		if kv[0] == "First seen" || kv[0] == "Portal" || kv[0] == "Ticket" {
			t.Errorf("fact %q belongs in the email only", kv[0])
		}
	}
	if Tickets(fs, ch, "Critical", false, t0).Open != nil {
		t.Error("a path below the minimum risk was listed")
	}
	calm := Tickets(Build(fixtureInputs(t, nil)), nil, "High", false, t0)
	if calm.Open[0].Urgent || calm.Open[0].Hash == tf.Open[0].Hash {
		t.Errorf("KEV did not change urgency or hash: %+v", calm.Open[0])
	}

	MarkEmailed(st, ch, t0)
	ch, _ = Diff(st, nil, "High", true, t0.Add(4*time.Hour))
	closed := Tickets(nil, ch, "High", false, t0)
	if len(closed.Open) != 0 || len(closed.Closed) != 1 || closed.Closed[0].ID != fxPath || closed.Closed[0].Line == "" {
		t.Fatalf("closed: %+v", closed)
	}

	p := filepath.Join(t.TempDir(), "t.json")
	if err := WriteTickets(p, tf); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode())
	}
	back, err := ReadTickets(p)
	if err != nil || back.Open[0].Hash != tf.Open[0].Hash {
		t.Fatalf("round trip: %v", err)
	}
}

func TestTicketsFileRefusesWhatABugCouldWrite(t *testing.T) {
	for name, tf := range map[string]TicketsFile{
		"schema":    {Schema: "other"},
		"bad id":    {Schema: TicketsSchema, Open: []TicketPath{{ID: "x\"); drop"}}},
		"duplicate": {Schema: TicketsSchema, Open: []TicketPath{{ID: fxPath}}, Closed: []TicketClosed{{ID: fxPath}}},
	} {
		if tf.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The email's Ticket lines: a link for a key, words otherwise, and "status
// unavailable" when cti-jira said nothing.
func TestStampFillsEveryTicketSlot(t *testing.T) {
	in := fixtureInputs(t, nil)
	fs := Build(in)
	ch, _ := Diff(State{Version: StateVersion, Paths: map[string]*PathState{}}, fs, "High", true, t0)
	rep := Report{Changes: ch, Generated: t0, TicketSlot: true}
	h, txt := rep.HTML("Example Org"), rep.Text("Example Org")
	if !strings.Contains(txt, slot(fxPath)) || !strings.Contains(h, slot(fxPath)) {
		t.Fatal("no ticket slot in the report")
	}

	refs := &TicketRefs{Paths: map[string]ticketref.Ref{fxPath: {
		Action: "created", Key: "SEC-123", URL: "https://example.atlassian.net/browse/SEC-123"}}}
	h2, t2 := Stamp(h, txt, refs, "")
	if strings.Contains(h2+t2, slotPrefix) {
		t.Fatal("a slot was left")
	}
	if !strings.Contains(t2, "SEC-123 filed this run") ||
		!strings.Contains(h2, `<a href="https://example.atlassian.net/browse/SEC-123">SEC-123</a> filed this run`) {
		t.Errorf("stamped:\n%s", t2)
	}

	_, t3 := Stamp(h, txt, nil, "the Jira step did not report")
	if !strings.Contains(t3, "status unavailable (the Jira step did not report)") {
		t.Errorf("nil refs:\n%s", t3)
	}
	_, t4 := Stamp(h, txt, &TicketRefs{Paths: map[string]ticketref.Ref{fxPath: {Action: "gate-closed"}}}, "")
	if !strings.Contains(t4, "write gate is closed") {
		t.Errorf("gate closed:\n%s", t4)
	}

	noSlot := Report{Changes: ch, Generated: t0}
	if strings.Contains(noSlot.Text("Example Org")+noSlot.HTML("Example Org"), slotPrefix) {
		t.Error("a slot without --ticket-slot")
	}
}

func TestReadRefsRefusesAKeyThatIsNotAPathID(t *testing.T) {
	p := filepath.Join(t.TempDir(), "r.json")
	b, _ := json.Marshal(map[string]any{"paths": map[string]any{"<script>": map[string]string{"action": "created"}}})
	_ = os.WriteFile(p, b, 0o600)
	if _, err := ReadRefs(p); err == nil {
		t.Fatal("accepted")
	}
	if _, err := ReadRefs(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("a missing file read as no tickets")
	}
}
