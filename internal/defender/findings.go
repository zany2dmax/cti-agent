package defender

import (
	"sort"
	"strings"
)

// Finding is one attack path joined with what the email needs: the VM, its
// resource group's tags, the subscription's name, the vulnerable software on
// the path (summarised, never every CVE), the CVEs on CISA KEV and the EDRs
// Defender found.
type Finding struct {
	Path     Path
	VM       *VM
	RGTags   map[string]string
	SubName  string
	Software []SoftwareSummary
	KEV      []string // every CVE on the path that is on KEV, sorted
	EDR      string   // as Defender words it; "" when Defender has no EDR row
	HasEDR   bool     // Defender had an EDR row for the VM
}

// SoftwareSummary is one vulnerable package on the path.
type SoftwareSummary struct {
	Name         string
	Vendor       string
	FixedVersion string
	CVEs         int
	Critical     int
	MaxCVSS      float64
	KEV          []string
	Linked       bool // the assessment names this path; false: joined by VM only
}

// Inputs is everything Build joins.
type Inputs struct {
	Paths      []Path
	Software   []Software
	EDRs       []EDR
	VMs        []VM
	Containers []Container
	// KEV is the CISA KEV catalog; nil means it could not be read, and the
	// findings carry no KEV hits (the email says the check was unavailable).
	KEV map[string]bool
}

// Build joins the inputs into one finding per path, worst first.
//
// A software assessment belongs to a path when its risk.attackPathsReferences
// names the path, or, for a finding too new to carry the reference yet, when
// it is on the path's VM (design D13).
func Build(in Inputs) []Finding {
	vms := map[string]*VM{}
	for i := range in.VMs {
		vms[in.VMs[i].ID] = &in.VMs[i]
	}
	subs := map[string]string{}
	rgTags := map[string]map[string]string{}
	for _, c := range in.Containers {
		switch c.Kind {
		case "subscription":
			subs[c.Subscription] = c.Name
		case "resourcegroup":
			rgTags[c.Subscription+"/"+c.ResourceGroup] = c.Tags
		}
	}
	edr := map[string]string{}
	for _, e := range in.EDRs {
		edr[e.ResourceID] = e.Found
	}

	var out []Finding
	for _, p := range in.Paths {
		f := Finding{Path: p, SubName: subs[p.Subscription]}
		if vm, ok := vms[p.VMID]; ok {
			f.VM = vm
			f.RGTags = rgTags[vm.Subscription+"/"+strings.ToLower(vm.ResourceGroup)]
		}
		if found, ok := edr[p.VMID]; ok && p.VMID != "" {
			f.EDR, f.HasEDR = found, true
		}
		kevAll := map[string]bool{}
		for _, s := range in.Software {
			linked := contains(s.PathRefs, p.ID)
			byVM := len(s.PathRefs) == 0 && p.VMID != "" && s.ResourceID == p.VMID
			if !linked && !byVM {
				continue
			}
			sum := SoftwareSummary{
				Name: s.Name, Vendor: s.Vendor, FixedVersion: s.FixedVersion,
				CVEs: len(s.CVEs), MaxCVSS: s.MaxCVSS, Linked: linked,
			}
			for _, c := range s.CVEs {
				if c.Severity == "Critical" {
					sum.Critical++
				}
				if in.KEV[c.ID] {
					sum.KEV = append(sum.KEV, c.ID)
					kevAll[c.ID] = true
				}
			}
			sort.Strings(sum.KEV)
			f.Software = append(f.Software, sum)
		}
		sort.SliceStable(f.Software, func(i, j int) bool { return worseSoftware(f.Software[i], f.Software[j]) })
		for c := range kevAll {
			f.KEV = append(f.KEV, c)
		}
		sort.Strings(f.KEV)
		out = append(out, f)
	}
	sort.SliceStable(out, func(i, j int) bool { return worseFinding(out[i], out[j]) })
	return out
}

func worseSoftware(a, b SoftwareSummary) bool {
	if len(a.KEV) != len(b.KEV) {
		return len(a.KEV) > len(b.KEV)
	}
	if a.MaxCVSS != b.MaxCVSS {
		return a.MaxCVSS > b.MaxCVSS
	}
	if a.Critical != b.Critical {
		return a.Critical > b.Critical
	}
	return a.Name < b.Name
}

func worseFinding(a, b Finding) bool {
	if ra, rb := RiskRank(a.Path.Risk), RiskRank(b.Path.Risk); ra != rb {
		return ra > rb
	}
	if len(a.KEV) != len(b.KEV) {
		return len(a.KEV) > len(b.KEV)
	}
	if a.Path.MaxCVSS != b.Path.MaxCVSS {
		return a.Path.MaxCVSS > b.Path.MaxCVSS
	}
	return a.Path.ID < b.Path.ID
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// VMIDs is the VM resource IDs on the paths, for the VM and assessment
// queries.
func VMIDs(paths []Path) []string {
	var ids []string
	for _, p := range paths {
		if p.VMID != "" {
			ids = append(ids, p.VMID)
		}
	}
	return uniqueSorted(ids)
}

// Owner is the VM's owner tag, or "" when it has none. Tag names are matched
// without case: owner, Owner, OWNER.
func Owner(tags map[string]string) string {
	for k, v := range tags {
		if strings.EqualFold(k, "owner") && strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// HostName is what the email calls the path's host: the VM's name, else the
// name the path gives it, else "an Azure resource".
func (f Finding) HostName() string {
	if f.VM != nil && f.VM.Name != "" {
		return f.VM.Name
	}
	if f.Path.VMName != "" {
		return f.Path.VMName
	}
	return "an Azure resource"
}

// SoftwareNames is the vulnerable software on the path, sorted, for state.
func (f Finding) SoftwareNames() []string {
	var out []string
	for _, s := range f.Software {
		out = appendUnique(out, strings.ToLower(s.Name))
	}
	sort.Strings(out)
	return out
}
