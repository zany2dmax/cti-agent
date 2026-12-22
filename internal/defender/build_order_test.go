package defender

import (
	"reflect"
	"testing"
)

// What Build decides beyond the join itself: which finding and which package
// come first, and what a path with no VM may and may not pick up. Every
// identifier is invented.

const (
	fxPath2 = "aaaaaaaa-0000-5000-8000-000000000002"
	fxPath3 = "aaaaaaaa-0000-5000-8000-000000000003"
	fxPath4 = "aaaaaaaa-0000-5000-8000-000000000004"
)

func pathIDs(fs []Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Path.ID)
	}
	return out
}

// The email leads with the worst path: risk first, then how many CVEs on it
// are on KEV, then the CVSS score. The ID only settles a tie.
func TestBuildPutsTheWorstPathFirst(t *testing.T) {
	kevSoft := Software{PathRefs: []string{fxPath3}, Name: "kevsoft", CVEs: []CVE{{ID: "CVE-2099-0001"}}}
	in := Inputs{
		Paths: []Path{
			{ID: fxPath, Risk: "High", MaxCVSS: 5},
			{ID: fxPath2, Risk: "High", MaxCVSS: 9},
			{ID: fxPath3, Risk: "High", MaxCVSS: 1},
			{ID: fxPath4, Risk: "Critical"},
		},
		Software: []Software{kevSoft},
		KEV:      map[string]bool{"CVE-2099-0001": true},
	}
	want := []string{fxPath4, fxPath3, fxPath2, fxPath}
	if got := pathIDs(Build(in)); !reflect.DeepEqual(got, want) {
		t.Fatalf("order %v, want %v (risk, then KEV, then CVSS)", got, want)
	}
	// The same paths the other way round come out the same.
	in.Paths = []Path{in.Paths[3], in.Paths[2], in.Paths[1], in.Paths[0]}
	if got := pathIDs(Build(in)); !reflect.DeepEqual(got, want) {
		t.Fatalf("order depends on input order: %v", got)
	}
}

func TestBuildSettlesATieByPathID(t *testing.T) {
	in := Inputs{Paths: []Path{{ID: fxPath2, Risk: "Low"}, {ID: fxPath, Risk: "Low"}}}
	if got := pathIDs(Build(in)); !reflect.DeepEqual(got, []string{fxPath, fxPath2}) {
		t.Fatalf("order %v", got)
	}
}

// Within a path the software is listed worst first: KEV hits, then CVSS, then
// the number of Critical CVEs, then by name.
func TestBuildListsTheWorstSoftwareFirst(t *testing.T) {
	sw := func(name string, cvss float64, cves ...CVE) Software {
		return Software{PathRefs: []string{fxPath}, Name: name, MaxCVSS: cvss, CVEs: cves}
	}
	crit := func(id string) CVE { return CVE{ID: id, Severity: "Critical"} }
	in := Inputs{
		Paths: []Path{{ID: fxPath, Risk: "High"}},
		Software: []Software{
			sw("zeta", 7),
			sw("alpha", 7),
			sw("twocrit", 7, crit("CVE-2099-0011"), crit("CVE-2099-0012"), CVE{ID: "CVE-2099-0013", Severity: "High"}),
			sw("highcvss", 9.8),
			sw("onkev", 1, CVE{ID: "CVE-2099-0001"}),
		},
		KEV: map[string]bool{"CVE-2099-0001": true},
	}
	f := Build(in)[0]
	var got []string
	for _, s := range f.Software {
		got = append(got, s.Name)
	}
	want := []string{"onkev", "highcvss", "twocrit", "alpha", "zeta"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("software order %v, want %v", got, want)
	}
	if s := f.Software[2]; s.Critical != 2 || s.CVEs != 3 {
		t.Fatalf("twocrit: %d Critical of %d CVEs, want 2 of 3", s.Critical, s.CVEs)
	}
}

// A path whose target is not a VM has an empty VMID. It must not adopt an EDR
// row or a software row that also has no resource ID: that would put another
// machine's software on it.
func TestAPathWithNoVMPicksUpNothingByVM(t *testing.T) {
	in := Inputs{
		Paths:    []Path{{ID: fxPath, Risk: "High"}},
		Software: []Software{{ResourceID: "", Name: "stray"}},
		EDRs:     []EDR{{ResourceID: "", Found: "MDE"}},
	}
	f := Build(in)[0]
	if f.HasEDR || f.EDR != "" {
		t.Errorf("a path with no VM took an EDR row: %q", f.EDR)
	}
	if len(f.Software) != 0 {
		t.Errorf("a path with no VM took software by VM: %+v", f.Software)
	}
}

// Software that names its paths belongs to those paths only, even when
// another path is on the same VM.
func TestSoftwareThatNamesAnotherPathIsNotJoinedByVM(t *testing.T) {
	in := Inputs{
		Paths: []Path{{ID: fxPath, Risk: "High", VMID: fxVM}, {ID: fxPath2, Risk: "High", VMID: fxVM}},
		Software: []Software{
			{ResourceID: fxVM, PathRefs: []string{fxPath2}, Name: "named"},
			{ResourceID: fxVM, Name: "unnamed"},
			{ResourceID: fxVM + "-other", Name: "elsewhere"},
		},
	}
	for _, f := range Build(in) {
		var names []string
		for _, s := range f.Software {
			names = append(names, s.Name)
		}
		want := []string{"unnamed"}
		if f.Path.ID == fxPath2 {
			want = []string{"named", "unnamed"}
		}
		if !reflect.DeepEqual(names, want) {
			t.Errorf("path %s: software %v, want %v", f.Path.ID, names, want)
		}
	}
}

func TestVMIDsSkipsPathsWithNoVMAndRepeats(t *testing.T) {
	got := VMIDs([]Path{{VMID: fxVM}, {VMID: ""}, {VMID: fxVM}})
	if !reflect.DeepEqual(got, []string{fxVM}) {
		t.Fatalf("VMIDs = %q", got)
	}
}

func TestHostNamePrefersTheVMThenThePathThenSaysSo(t *testing.T) {
	for _, c := range []struct {
		f    Finding
		want string
	}{
		{Finding{VM: &VM{Name: "vm-web-01"}, Path: Path{VMName: "from-path"}}, "vm-web-01"},
		{Finding{VM: &VM{}, Path: Path{VMName: "from-path"}}, "from-path"},
		{Finding{Path: Path{VMName: "from-path"}}, "from-path"},
		{Finding{}, "an Azure resource"},
	} {
		if got := c.f.HostName(); got != c.want {
			t.Errorf("HostName = %q, want %q", got, c.want)
		}
	}
}
