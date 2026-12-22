package defender

import (
	"fmt"
	"strings"
	"testing"

	"github.com/zany2dmax/cti-agent/internal/emailkit"
)

// What the email says for each kind of change, and what it leaves out when a
// fact is missing. The tests look for the fact (a host, a count, a label),
// not the sentence around it. Every identifier is invented.

const fxType = "bbbbbbbb-0000-0000-0000-000000000001"

func rdp() []Exposure {
	return []Exposure{{Ports: []string{"3389"}, Protocols: []string{"TCP"}, Sources: []string{"*"}}}
}

func change(kind ChangeKind, host string, mut func(*Finding)) Change {
	f := &Finding{Path: Path{ID: fxPath, Type: fxType, Name: "Internet exposed VM", Risk: "High", Exposures: rdp()},
		VM: &VM{Name: host, ResourceGroup: "rg-web"}}
	if mut != nil {
		mut(f)
	}
	return Change{Kind: kind, ID: f.Path.ID, Finding: f}
}

func closedChange(id, host string) Change {
	return Change{Kind: Closed, ID: id, Prev: &PathState{Host: host, FirstSeen: t0}}
}

// fact is the value facts gives a label, and whether the label is there.
func fact(c Change, kevUnavailable bool, label string) (string, bool) {
	for _, kv := range facts(c, kevUnavailable) {
		if kv[0] == label {
			return kv[1], true
		}
	}
	return "", false
}

func TestTheSubjectCountsEachKindAndNamesTheWorstHost(t *testing.T) {
	for _, c := range []struct {
		name    string
		changes []Change
		want    []string
		not     []string
	}{
		{"two closed, nothing open",
			[]Change{closedChange(fxPath, "vm-a"), closedChange(fxPath2, "vm-b")},
			[]string{"2 attack paths closed"}, []string{"vm-a", "worst"}},
		{"one open and one closed is a count, not a headline",
			[]Change{change(New, "vm-a", nil), closedChange(fxPath2, "vm-b")},
			[]string{"1 new attack path,", "1 closed", "worst: vm-a"}, []string{"worse", "RDP"}},
		{"new and reopened are counted together",
			[]Change{change(New, "vm-a", nil), change(Reopened, "vm-b", nil), change(Worse, "vm-c", nil)},
			[]string{"2 new attack paths", "1 worse", "worst: vm-a"}, []string{"closed"}},
		{"only worse",
			[]Change{change(Worse, "vm-a", nil), change(Worse, "vm-b", nil)},
			[]string{"2 worse", "worst: vm-a"}, []string{"new attack path", "closed"}},
	} {
		s := Report{Changes: c.changes}.Subject()
		for _, w := range c.want {
			if !strings.Contains(s, w) {
				t.Errorf("%s: subject %q lacks %q", c.name, s, w)
			}
		}
		for _, n := range c.not {
			if strings.Contains(s, n) {
				t.Errorf("%s: subject %q has %q", c.name, s, n)
			}
		}
	}
}

func TestTheHeadlineSaysWhatHappenedToThePath(t *testing.T) {
	noExposure := func(f *Finding) { f.Path.Exposures = nil }
	twoPackages := func(f *Finding) {
		f.Software = []SoftwareSummary{{Name: "a"}, {Name: "b"}}
		f.KEV = []string{"CVE-2099-0001", "CVE-2099-0002"}
	}
	for _, c := range []struct {
		name string
		ch   Change
		want []string
		not  []string
	}{
		{"new", change(New, "vm-a", nil), []string{"vm-a is internet-exposed", "(RDP 3389/TCP"}, []string{"package", "KEV"}},
		{"reopened", change(Reopened, "vm-a", nil), []string{"exposed again"}, nil},
		{"worse", change(Worse, "vm-a", nil), []string{"got worse"}, []string{"internet-exposed"}},
		{"new with no exposure insight", change(New, "vm-a", noExposure), []string{"on a high attack path"}, []string{"internet-exposed", "("}},
		{"worse with no exposure insight", change(Worse, "vm-a", noExposure), []string{"got worse"}, []string{"attack path"}},
		{"packages and KEV", change(New, "vm-a", twoPackages), []string{"2 vulnerable packages", "2 CVEs on KEV"}, nil},
		{"one package, none on KEV", change(New, "vm-a", func(f *Finding) { f.Software = []SoftwareSummary{{Name: "a"}} }),
			[]string{"1 vulnerable package"}, []string{"packages", "KEV"}},
	} {
		s := headline(c.ch)
		for _, w := range c.want {
			if !strings.Contains(s, w) {
				t.Errorf("%s: %q lacks %q", c.name, s, w)
			}
		}
		for _, n := range c.not {
			if strings.Contains(s, n) {
				t.Errorf("%s: %q has %q", c.name, s, n)
			}
		}
	}
}

func TestTheExposureNamesPortsProtocolAndWhoCanReachIt(t *testing.T) {
	for _, c := range []struct {
		e    Exposure
		want string
	}{
		{Exposure{Ports: []string{"22", "8443"}, Protocols: []string{"TCP"}, Sources: []string{"203.0.113.0/24"}}, "SSH 22, 8443/TCP open to 203.0.113.0/24"},
		{Exposure{Ports: []string{"*"}, Protocols: []string{"any protocol"}, Sources: []string{"Internet"}}, "every port open to any address"},
		{Exposure{Protocols: []string{"TCP", "UDP"}}, "a port open to the internet"},
		{Exposure{Ports: []string{"53"}, Protocols: []string{"UDP"}, Sources: []string{"203.0.113.7", "::/0"}}, "53/UDP open to any address"},
	} {
		if got := ExposureLine(Path{Exposures: []Exposure{c.e}}); got != c.want {
			t.Errorf("%+v: %q, want %q", c.e, got, c.want)
		}
	}
	if got := ExposureLine(Path{}); got != "" {
		t.Errorf("no exposure insight gave %q", got)
	}
}

func TestThePortalLinkNeedsBothIDs(t *testing.T) {
	if u := PortalURL(Path{ID: fxPath, Type: fxType, Name: "a b/c"}); !strings.Contains(u, fxType) ||
		!strings.HasSuffix(u, "/attackPathId/"+fxPath) || !strings.Contains(u, "a%20b%2Fc") {
		t.Errorf("url %q", u)
	}
	for _, p := range []Path{{ID: fxPath}, {Type: fxType}, {ID: "x", Type: fxType}, {ID: fxPath, Type: "x"}} {
		if u := PortalURL(p); u != "" {
			t.Errorf("%+v built %q", p, u)
		}
	}
}

func TestTheFactsSayOnlyWhatIsKnown(t *testing.T) {
	bare := change(New, "", func(f *Finding) {
		f.VM = nil
		f.Path = Path{ID: fxPath, Name: "Bare", Risk: "High", Subscription: fxSub}
	})
	for _, label := range []string{"Exposure", "Worse", "Owner", "KEV", "Portal"} {
		if v, ok := fact(bare, false, label); ok {
			t.Errorf("a bare path has a %s line: %q", label, v)
		}
	}
	if v, _ := fact(bare, false, "What"); strings.Contains(v, "partial") {
		t.Errorf("What = %q", v)
	}
	if v, _ := fact(bare, false, "First seen"); v != "this run" {
		t.Errorf("First seen = %q", v)
	}
	// With no subscription name the ID stands in; nothing else is claimed.
	if v, _ := fact(bare, false, "Where"); !strings.Contains(v, fxSub) || strings.Contains(v, "resource group") || strings.Contains(v, "public IP") {
		t.Errorf("Where = %q", v)
	}
	if v, _ := fact(bare, false, "Host"); !strings.Contains(v, "not found") {
		t.Errorf("Host = %q", v)
	}
	if v, _ := fact(bare, false, "EDR"); !strings.Contains(v, "no EDR finding") {
		t.Errorf("EDR = %q", v)
	}
	if v, ok := fact(bare, true, "KEV"); !ok || !strings.Contains(v, "not checked") {
		t.Errorf("KEV = %q", v)
	}

	full := change(Worse, "vm-a", func(f *Finding) {
		f.Path.Partial = true
		f.Path.Subscription = fxSub
		f.Path.PublicIPs = []string{"203.0.113.10", "203.0.113.11"}
		f.SubName = "Example Prod"
		f.VM.OS, f.VM.Size, f.VM.Power = "ubuntu 24.04", "", "running"
		f.VM.Tags = map[string]string{"OWNER": "team-web"}
		f.RGTags = map[string]string{"owner": "team-other"}
		f.HasEDR = true
	})
	full.Why = []string{"risk High to Critical", "1 more CVE on KEV"}
	full.Prev = &PathState{FirstSeen: t0}
	if v, _ := fact(full, false, "What"); !strings.Contains(v, "partial") {
		t.Errorf("What = %q", v)
	}
	if v, _ := fact(full, false, "Worse"); !strings.Contains(v, "risk High to Critical") || !strings.Contains(v, "1 more CVE on KEV") {
		t.Errorf("Worse = %q", v)
	}
	if v, _ := fact(full, false, "First seen"); !strings.HasPrefix(v, "2099-01-10") {
		t.Errorf("First seen = %q", v)
	}
	v, _ := fact(full, false, "Where")
	for _, w := range []string{"vm-a", "rg-web", "Example Prod", "203.0.113.10, 203.0.113.11"} {
		if !strings.Contains(v, w) {
			t.Errorf("Where = %q lacks %q", v, w)
		}
	}
	if strings.Contains(v, fxSub) {
		t.Errorf("Where = %q gives the ID beside the name", v)
	}
	if v, _ := fact(full, false, "Host"); v != "ubuntu 24.04, running" {
		t.Errorf("Host = %q", v)
	}
	if v, _ := fact(full, false, "Owner"); v != "team-web" {
		t.Errorf("Owner = %q, want the VM's own tag", v)
	}
	if v, _ := fact(full, false, "EDR"); !strings.Contains(v, "no EDR on this VM") {
		t.Errorf("EDR = %q", v)
	}
}

func TestAStoppedVMIsFlaggedAndARunningOneIsNot(t *testing.T) {
	for power, want := range map[string]bool{"deallocated": true, "stopped": true, "running": false, "": false} {
		c := change(New, "vm-a", func(f *Finding) { f.VM.Power = power })
		v, ok := fact(c, false, "Host")
		if got := strings.Contains(v, "reopens"); got != want {
			t.Errorf("power %q: Host = %q", power, v)
		}
		if power == "" && ok {
			t.Errorf("a VM with nothing known has a Host line: %q", v)
		}
	}
	c := change(New, "vm-a", nil)
	if v, _ := fact(c, false, "Owner"); !strings.Contains(v, "no owner tag on the VM or its resource group") {
		t.Errorf("Owner = %q", v)
	}
}

func TestASoftwareLineGivesTheCountsThatAreNotZero(t *testing.T) {
	bare := softwareLine(SoftwareSummary{Name: "examplesoft", Vendor: "ExampleSoft", CVEs: 1, Linked: true})
	if bare != "examplesoft: 1 CVE" {
		t.Errorf("bare line %q", bare)
	}
	full := softwareLine(SoftwareSummary{Name: "examplesoft", Vendor: "Example Corp", CVEs: 12, Critical: 3,
		MaxCVSS: 9.8, FixedVersion: "2.4.1", KEV: []string{"CVE-2099-0001"}})
	for _, w := range []string{"examplesoft (Example Corp): 12 CVEs", "3 critical", "9.8", "CVE-2099-0001", "2.4.1", "not linked"} {
		if !strings.Contains(full, w) {
			t.Errorf("%q lacks %q", full, w)
		}
	}
}

func manyPackages(n int) func(*Finding) {
	return func(f *Finding) {
		for i := 0; i < n; i++ {
			f.Software = append(f.Software, SoftwareSummary{Name: fmt.Sprintf("pkg%02d", i), CVEs: 1, Linked: true})
		}
	}
}

func TestTheSoftwareListIsCutAndTheRestCounted(t *testing.T) {
	r := Report{Changes: []Change{change(New, "vm-a", manyPackages(maxSoftwareLines+3))}, Generated: t0}
	for name, body := range map[string]string{"text": r.Text("Example"), "html": r.HTML("Example")} {
		if !strings.Contains(body, "pkg07") || strings.Contains(body, "pkg08") || !strings.Contains(body, "and 3 more packages") {
			t.Errorf("%s: the list is not cut at %d with the rest counted", name, maxSoftwareLines)
		}
	}
	r = Report{Changes: []Change{change(New, "vm-a", manyPackages(maxSoftwareLines))}, Generated: t0}
	if txt := r.Text("Example"); !strings.Contains(txt, "pkg07") || strings.Contains(txt, "more packages") {
		t.Error("a list that fits was cut")
	}
	r = Report{Changes: []Change{change(New, "vm-a", nil)}, Generated: t0}
	if txt, h := r.Text("Example"), r.HTML("Example"); strings.Contains(txt, "Vulnerable software") || strings.Contains(h, "Vulnerable software") {
		t.Error("a path with no software has a software heading")
	}
}

func TestClosedPathsAreListedApartWithTheirTicketSlot(t *testing.T) {
	open := Report{Changes: []Change{change(New, "vm-a", nil)}, Generated: t0, TicketSlot: true}
	if txt, h := open.Text("Example"), open.HTML("Example"); strings.Contains(txt, "CLOSED") || strings.Contains(h, "no longer returned") {
		t.Error("a report with nothing closed has a closed section")
	}
	if txt := open.Text("Example"); !strings.Contains(txt, "NEW: vm-a") || strings.Index(txt, "Ticket: "+slot(fxPath)) > strings.Index(txt, "Portal: ") {
		t.Errorf("the open path's ticket slot is missing or after the portal link:\n%s", txt)
	}
	if strings.Contains(open.Text("Example"), "without Defender CSPM") || strings.Contains(open.HTML("Example"), "without Defender CSPM") {
		t.Error("no blind subscriptions, but the note is there")
	}

	r := Report{Changes: []Change{closedChange(fxPath2, "vm-b"), {Kind: Closed, ID: fxPath3}}, Generated: t0, Blind: 2}
	for name, body := range map[string]string{"text": r.Text("Example"), "html": r.HTML("Example")} {
		for _, w := range []string{"vm-b (" + fxPath2 + ")", "first seen 2099-01-10", "an Azure resource (" + fxPath3 + ")", "2 subscriptions are without"} {
			if !strings.Contains(body, w) {
				t.Errorf("%s lacks %q", name, w)
			}
		}
		if strings.Contains(body, slotPrefix) || strings.Contains(body, "NEW:") {
			t.Errorf("%s has a ticket slot or an open path nobody asked for", name)
		}
		if strings.Count(body, "first seen") != 1 {
			t.Errorf("%s: a closed path with no state claims a first-seen date", name)
		}
	}
	r.TicketSlot = true
	for name, body := range map[string]string{"text": r.Text("Example"), "html": r.HTML("Example")} {
		if !strings.Contains(body, "Ticket: "+slot(fxPath2)) || !strings.Contains(body, "Ticket: "+slot(fxPath3)) {
			t.Errorf("%s: closed paths carry no ticket slot", name)
		}
	}
}

// The lead is red while anything is open and green when the run only closed
// paths; a path that got worse is amber, a new one red.
func TestTheColoursFollowTheNews(t *testing.T) {
	leadOf := func(tone emailkit.Tone) string {
		return "background:" + tone.Bg + ";border-left:4px solid " + tone.Fg
	}
	open := Report{Changes: []Change{closedChange(fxPath2, "vm-b"), change(New, "vm-a", nil)}, Generated: t0}.HTML("Example")
	if !strings.Contains(open, leadOf(emailkit.Red)) || strings.Contains(open, leadOf(emailkit.Green)) {
		t.Error("a report with an open path does not lead red")
	}
	closed := Report{Changes: []Change{closedChange(fxPath2, "vm-b")}, Generated: t0}.HTML("Example")
	if !strings.Contains(closed, leadOf(emailkit.Green)) || strings.Contains(closed, leadOf(emailkit.Red)) {
		t.Error("a report of closed paths only does not lead green")
	}

	// edgeBefore is the colour of the last left edge drawn before title: the
	// card that holds it.
	h := Report{Changes: []Change{change(Worse, "vm-w", nil), change(New, "vm-n", nil)}, Generated: t0}.HTML("Example")
	edgeBefore := func(title string) string {
		const edge = "border-left:4px solid "
		head, _, found := strings.Cut(h, title)
		i := strings.LastIndex(head, edge)
		if !found || i < 0 {
			t.Fatalf("no card titled %q", title)
		}
		return head[i+len(edge) : i+len(edge)+len(emailkit.Red.Fg)]
	}
	if got := edgeBefore("WORSE: vm-w"); got != emailkit.Amber.Fg {
		t.Errorf("the worse card's edge is %s, want amber %s", got, emailkit.Amber.Fg)
	}
	if got := edgeBefore("NEW: vm-n"); got != emailkit.Red.Fg {
		t.Errorf("the new card's edge is %s, want red %s", got, emailkit.Red.Fg)
	}
}
