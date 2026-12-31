package defender

// ATTACK PATHS FROM AZURE RESOURCE GRAPH
//
// The lane reads Defender for Cloud through Azure Resource Graph, not the
// notification email (parse.go), which names no VM, IP or CVE. Four queries
// (kql.go) give four kinds of row, parsed here into plain types:
//
//   - attack paths (securityresources, microsoft.security/attackpaths): the
//     VM, its public IP and the exposure (port, protocol, source CIDR) from
//     the graph's exposedToInternet insight. No CVEs and no timestamps.
//   - assessments (microsoft.security/assessments): one "Update <software>"
//     row per vulnerable package on a VM, its CVEs in a JSON string; and the
//     EDR assessment, which names the EDRs Defender found on the VM.
//   - VMs (resources): OS, size, power state, tags.
//   - resource groups and subscriptions (resourcecontainers): names and the
//     resource group's tags, the fallback when a VM has no owner tag.
//
// Everything here came from outside the fleet and goes into an email, so
// every string is made one bounded line (clean), and an ID that does not have
// its documented shape is dropped rather than trusted.

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/zany2dmax/cti-agent/internal/health"
)

// Path is one attack path, reduced to what the email uses.
type Path struct {
	ID           string // a GUID (UUIDv5: the same path keeps it)
	Type         string // attackPathType, a GUID; "" when not one
	Name         string // displayName
	Risk         string // Low, Medium, High, Critical
	Subscription string
	RiskFactors  []string
	// VMID is the target VM's Azure resource ID, lower case (Azure returns
	// it in mixed case in some tables and lower case in others).
	VMID      string
	VMName    string
	PublicIPs []string
	Exposures []Exposure
	MaxCVSS   float64
	Partial   bool
}

// Exposure is one effective inbound rule from the exposedToInternet insight.
type Exposure struct {
	Ports     []string
	Protocols []string
	Sources   []string
	Width     string // Defender's exposureWidth: low, medium, high
}

// Software is one "Update <software>" assessment on a VM.
type Software struct {
	ResourceID   string // lower case
	PathRefs     []string
	Name         string
	Vendor       string
	FixedVersion string
	MaxCVSS      float64
	CVEs         []CVE
	Unhealthy    bool
	FirstSeen    time.Time
}

// CVE is one entry of an assessment's CvesDetails.
type CVE struct {
	ID       string
	Severity string
}

// EDR is what the EDR assessment says is on a VM.
type EDR struct {
	ResourceID string
	Found      string // e.g. "MDE,Crowdstrike"; empty means none
}

// VM is the VM row from the resources table.
type VM struct {
	ID            string // lower case
	Name          string
	ResourceGroup string
	Subscription  string
	Location      string
	Size          string
	Power         string // e.g. "running", "deallocated"
	OS            string
	Tags          map[string]string
}

// Container is a subscription or resource group row from resourcecontainers.
type Container struct {
	Kind          string // "subscription" or "resourcegroup"
	Subscription  string
	ResourceGroup string // lower case; empty for a subscription
	Name          string
	Tags          map[string]string
}

var (
	exactGUIDRE = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	cveRE       = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,7}$`)
	vmIDRE      = regexp.MustCompile(`^/subscriptions/[0-9a-f-]{36}/resourcegroups/[a-z0-9._()-]{1,90}/providers/microsoft\.compute/virtualmachines/[a-z0-9._-]{1,64}$`)
	ipv4RE      = regexp.MustCompile(`^[0-9]{1,3}(\.[0-9]{1,3}){3}$`)
	cidrRE      = regexp.MustCompile(`^(\*|any|internet|[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?|[0-9a-fA-F:]{2,39}(/[0-9]{1,3})?)$`)
	portsRE     = regexp.MustCompile(`^(\*|[0-9]{1,5}(-[0-9]{1,5})?)$`)
)

// IsGUID reports whether s is a GUID.
func IsGUID(s string) bool { return exactGUIDRE.MatchString(s) }

// ValidVMID reports whether id (lower case) is a VM's Azure resource ID. The
// lane puts VM IDs into a Resource Graph query, so this shape is what keeps a
// hostile value from reaching the query text.
func ValidVMID(id string) bool { return vmIDRE.MatchString(id) }

func clean(s string, n int) string { return health.Clean(s, n) }

// raw shapes of the rows. Only the fields the lane uses.
type entity struct {
	EntityName        string            `json:"entityName"`
	EntityType        string            `json:"entityType"`
	EntityInternalID  string            `json:"entityInternalId"`
	EntityIdentifiers map[string]string `json:"entityIdentifiers"`
}

type pathRow struct {
	Name           string `json:"name"`
	SubscriptionID string `json:"subscriptionId"`
	Properties     struct {
		AttackPathID   string   `json:"attackPathId"`
		AttackPathType string   `json:"attackPathType"`
		DisplayName    string   `json:"displayName"`
		RiskLevel      string   `json:"riskLevel"`
		RiskFactors    []string `json:"riskFactors"`
		IsPartial      bool     `json:"isPartialAttackPath"`
		Target         entity   `json:"target"`
		EntryPoint     entity   `json:"entryPoint"`
		GraphComponent struct {
			Entities []entity `json:"entities"`
			Insights []struct {
				Title          string `json:"title"`
				AdditionalData struct {
					ExposedToInternet *struct {
						EffectiveRules []struct {
							DestinationPortRanges []string `json:"destinationPortRanges"`
							ProtocolRanges        []string `json:"protocolRanges"`
							SourceCidr            []string `json:"sourceCidr"`
						} `json:"effectiveRules"`
						ExposureWidth string `json:"exposureWidth"`
					} `json:"exposedToInternet"`
					HighRisk *struct {
						MaxCvssScore json.Number `json:"maxCvssScore"`
					} `json:"highRiskVulnerabilityInsights"`
				} `json:"additionalData"`
			} `json:"insights"`
		} `json:"graphComponent"`
	} `json:"properties"`
}

// ParsePaths reads attack path rows. A row that will not parse, or has no
// GUID ID, is returned as a problem, not dropped silently. A row whose risk
// level is not a known one is a problem too, and its path is kept.
func ParsePaths(rows []json.RawMessage) ([]Path, []string) {
	var out []Path
	var problems []string
	for i, raw := range rows {
		var r pathRow
		if err := json.Unmarshal(raw, &r); err != nil {
			problems = append(problems, fmt.Sprintf("attack path row %d would not parse", i+1))
			continue
		}
		p := r.Properties
		id := strings.ToLower(strings.TrimSpace(p.AttackPathID))
		if id == "" {
			id = strings.ToLower(strings.TrimSpace(r.Name))
		}
		if !IsGUID(id) {
			problems = append(problems, fmt.Sprintf("attack path row %d has no valid ID", i+1))
			continue
		}
		path := Path{
			ID:           id,
			Name:         clean(p.DisplayName, 160),
			Risk:         normRisk(p.RiskLevel),
			Subscription: strings.ToLower(strings.TrimSpace(r.SubscriptionID)),
			Partial:      p.IsPartial,
		}
		if !RiskKnown(path.Risk) {
			// Kept, and counted as at or above any minimum (RiskAtOrAbove): a
			// level the lane does not know must not drop the path, and the
			// problem keeps the run from closing anything by absence.
			problems = append(problems, fmt.Sprintf("attack path row %d has an unknown risk level", i+1))
		}
		if !IsGUID(path.Subscription) {
			path.Subscription = ""
		}
		if t := strings.ToLower(strings.TrimSpace(p.AttackPathType)); IsGUID(t) {
			path.Type = t
		}
		for _, f := range p.RiskFactors {
			if f = clean(f, 60); f != "" && len(path.RiskFactors) < 10 {
				path.RiskFactors = append(path.RiskFactors, f)
			}
		}
		// The target is the VM; when it is not a VM (another path type),
		// the entry point may be.
		for _, e := range []entity{p.Target, p.EntryPoint} {
			if path.VMID != "" {
				break
			}
			if strings.EqualFold(e.EntityType, "microsoft.compute/virtualmachines") {
				if id := strings.ToLower(strings.TrimSpace(e.EntityIdentifiers["azureResourceId"])); ValidVMID(id) {
					path.VMID = id
					path.VMName = clean(e.EntityName, 64)
				}
			}
		}
		if path.Name == "" {
			path.Name = "Attack path"
		}
		for _, e := range p.GraphComponent.Entities {
			if ip := strings.TrimSpace(e.EntityIdentifiers["IPv4Address"]); ipv4RE.MatchString(ip) && len(path.PublicIPs) < 8 {
				path.PublicIPs = appendUnique(path.PublicIPs, ip)
			}
		}
		for _, in := range p.GraphComponent.Insights {
			if x := in.AdditionalData.ExposedToInternet; x != nil {
				for _, rule := range x.EffectiveRules {
					if len(path.Exposures) >= 10 {
						break
					}
					path.Exposures = append(path.Exposures, Exposure{
						Ports:     keep(rule.DestinationPortRanges, portsRE, 20),
						Protocols: keepProtocols(rule.ProtocolRanges),
						Sources:   keep(rule.SourceCidr, cidrRE, 20),
						Width:     clean(x.ExposureWidth, 10),
					})
				}
			}
			if h := in.AdditionalData.HighRisk; h != nil {
				if f, err := h.MaxCvssScore.Float64(); err == nil && f > path.MaxCVSS && f <= 10 {
					path.MaxCVSS = f
				}
			}
		}
		out = append(out, path)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, problems
}

type assessmentRow struct {
	Properties struct {
		DisplayName    string            `json:"displayName"`
		AdditionalData map[string]string `json:"additionalData"`
		Metadata       struct {
			RecommendationCategory string `json:"recommendationCategory"`
		} `json:"metadata"`
		ResourceDetails map[string]string `json:"resourceDetails"`
		Risk            struct {
			AttackPathsReferences []string `json:"attackPathsReferences"`
		} `json:"risk"`
		Status struct {
			Code                string `json:"code"`
			FirstEvaluationDate string `json:"firstEvaluationDate"`
		} `json:"status"`
	} `json:"properties"`
}

// maxCVEsPerSoftware bounds one assessment's CVE list. The largest seen was
// a few thousand; far more is the wrong answer.
const maxCVEsPerSoftware = 20000

// ParseAssessments reads assessment rows: the software-update ones and the
// EDR one. Other assessments are ignored.
func ParseAssessments(rows []json.RawMessage) ([]Software, []EDR, []string) {
	var sw []Software
	var edrs []EDR
	var problems []string
	for i, raw := range rows {
		var r assessmentRow
		if err := json.Unmarshal(raw, &r); err != nil {
			problems = append(problems, fmt.Sprintf("assessment row %d would not parse", i+1))
			continue
		}
		p := r.Properties
		rid := strings.ToLower(strings.TrimSpace(p.ResourceDetails["ResourceId"]))
		if rid == "" {
			rid = strings.ToLower(strings.TrimSpace(p.ResourceDetails["Id"]))
		}
		if !ValidVMID(rid) {
			continue
		}
		ad := p.AdditionalData
		if found, ok := ad["EdrsFound"]; ok {
			edrs = append(edrs, EDR{ResourceID: rid, Found: clean(found, 80)})
			continue
		}
		if !strings.EqualFold(p.Metadata.RecommendationCategory, "SoftwareUpdate") {
			continue
		}
		s := Software{
			ResourceID:   rid,
			Name:         clean(ad["SoftwareName"], 80),
			Vendor:       clean(ad["SoftwareVendor"], 60),
			FixedVersion: clean(ad["FixedVersion"], 60),
			Unhealthy:    strings.EqualFold(p.Status.Code, "Unhealthy"),
		}
		if s.Name == "" {
			s.Name = clean(strings.TrimPrefix(p.DisplayName, "Update "), 80)
		}
		if f, err := strconv.ParseFloat(strings.TrimSpace(ad["MaxCvssScore"]), 64); err == nil && f >= 0 && f <= 10 {
			s.MaxCVSS = f
		}
		if t, err := time.Parse(time.RFC3339Nano, p.Status.FirstEvaluationDate); err == nil {
			s.FirstSeen = t.UTC()
		}
		for _, ref := range p.Risk.AttackPathsReferences {
			if ref = strings.ToLower(strings.TrimSpace(ref)); IsGUID(ref) && len(s.PathRefs) < 50 {
				s.PathRefs = append(s.PathRefs, ref)
			}
		}
		if js := ad["CvesDetails"]; js != "" {
			var cves []struct {
				CveID    string `json:"CveId"`
				Severity string `json:"Severity"`
			}
			if err := json.Unmarshal([]byte(js), &cves); err != nil {
				problems = append(problems, fmt.Sprintf("the CVE list of %q would not parse", s.Name))
			}
			seen := map[string]bool{}
			for _, c := range cves {
				id := strings.ToUpper(strings.TrimSpace(c.CveID))
				if !cveRE.MatchString(id) || seen[id] || len(s.CVEs) >= maxCVEsPerSoftware {
					continue
				}
				seen[id] = true
				s.CVEs = append(s.CVEs, CVE{ID: id, Severity: normSeverity(c.Severity)})
			}
		}
		sw = append(sw, s)
	}
	return sw, edrs, problems
}

type vmRow struct {
	ID             string            `json:"id"`
	Name           string            `json:"name"`
	ResourceGroup  string            `json:"resourceGroup"`
	SubscriptionID string            `json:"subscriptionId"`
	Location       string            `json:"location"`
	Tags           map[string]string `json:"tags"`
	Size           string            `json:"vmSize"`
	Power          string            `json:"powerState"`
	OSName         string            `json:"osName"`
	OSVersion      string            `json:"osVersion"`
	OSType         string            `json:"osType"`
}

// ParseVMs reads VM rows from the VM query (kql.go projects these names).
func ParseVMs(rows []json.RawMessage) []VM {
	var out []VM
	for _, raw := range rows {
		var r vmRow
		if json.Unmarshal(raw, &r) != nil {
			continue
		}
		id := strings.ToLower(strings.TrimSpace(r.ID))
		if !ValidVMID(id) {
			continue
		}
		os := strings.TrimSpace(strings.TrimSpace(r.OSName) + " " + strings.TrimSpace(r.OSVersion))
		if os == "" {
			os = r.OSType
		}
		out = append(out, VM{
			ID:            id,
			Name:          clean(r.Name, 64),
			ResourceGroup: clean(r.ResourceGroup, 90),
			Subscription:  strings.ToLower(strings.TrimSpace(r.SubscriptionID)),
			Location:      clean(r.Location, 40),
			Size:          clean(r.Size, 40),
			Power:         clean(strings.TrimPrefix(strings.ToLower(r.Power), "powerstate/"), 30),
			OS:            clean(os, 80),
			Tags:          cleanTags(r.Tags),
		})
	}
	return out
}

type containerRow struct {
	Type           string            `json:"type"`
	Name           string            `json:"name"`
	ResourceGroup  string            `json:"resourceGroup"`
	SubscriptionID string            `json:"subscriptionId"`
	Tags           map[string]string `json:"tags"`
}

// ParseContainers reads subscription and resource group rows.
func ParseContainers(rows []json.RawMessage) []Container {
	var out []Container
	for _, raw := range rows {
		var r containerRow
		if json.Unmarshal(raw, &r) != nil {
			continue
		}
		sub := strings.ToLower(strings.TrimSpace(r.SubscriptionID))
		if !IsGUID(sub) {
			continue
		}
		c := Container{Subscription: sub, Name: clean(r.Name, 90), Tags: cleanTags(r.Tags)}
		switch strings.ToLower(r.Type) {
		case "microsoft.resources/subscriptions":
			c.Kind = "subscription"
		case "microsoft.resources/subscriptions/resourcegroups":
			c.Kind = "resourcegroup"
			c.ResourceGroup = strings.ToLower(c.Name)
		default:
			continue
		}
		out = append(out, c)
	}
	return out
}

// Pricing is one subscription's Defender CSPM plan, for --check and the
// health report: a subscription without it can never show an attack path.
type Pricing struct {
	Subscription string
	Tier         string // Free or Standard
}

// ParsePricings reads the CloudPosture pricing rows (kql.go).
func ParsePricings(rows []json.RawMessage) []Pricing {
	var out []Pricing
	for _, raw := range rows {
		var r struct {
			SubscriptionID string `json:"subscriptionId"`
			Tier           string `json:"tier"`
		}
		if json.Unmarshal(raw, &r) != nil {
			continue
		}
		sub := strings.ToLower(strings.TrimSpace(r.SubscriptionID))
		if IsGUID(sub) {
			out = append(out, Pricing{Subscription: sub, Tier: clean(r.Tier, 20)})
		}
	}
	return out
}

func cleanTags(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := map[string]string{}
	for k, v := range in {
		if len(out) >= 30 {
			break
		}
		if k = clean(k, 40); k != "" {
			out[k] = clean(v, 80)
		}
	}
	return out
}

func keep(vals []string, re *regexp.Regexp, max int) []string {
	var out []string
	for _, v := range vals {
		v = strings.TrimSpace(v)
		if re.MatchString(v) && len(out) < max {
			out = appendUnique(out, v)
		}
	}
	return out
}

// keepProtocols names IANA protocol numbers the NSG rule uses.
func keepProtocols(vals []string) []string {
	var out []string
	for _, v := range vals {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "6", "tcp":
			out = appendUnique(out, "TCP")
		case "17", "udp":
			out = appendUnique(out, "UDP")
		case "*", "any":
			out = appendUnique(out, "any protocol")
		case "1", "icmp":
			out = appendUnique(out, "ICMP")
		}
	}
	return out
}

func appendUnique(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

// RiskRank orders risk levels; an unknown level ranks 0.
func RiskRank(r string) int {
	switch normRisk(r) {
	case "Low":
		return 1
	case "Medium":
		return 2
	case "High":
		return 3
	case "Critical":
		return 4
	}
	return 0
}

// RiskKnown reports whether r is one of the four levels the lane knows.
func RiskKnown(r string) bool { return RiskRank(r) > 0 }

// RiskAtOrAbove reports whether a path at risk is tracked at the minimum min.
// A level the lane does not know counts as at or above any minimum: Microsoft
// renaming or adding a level must not take a path out of the email and the
// tickets, or have it read as closed.
func RiskAtOrAbove(risk, min string) bool {
	return !RiskKnown(risk) || RiskRank(risk) >= RiskRank(min)
}

func normRisk(r string) string {
	switch strings.ToLower(strings.TrimSpace(r)) {
	case "low":
		return "Low"
	case "medium":
		return "Medium"
	case "high":
		return "High"
	case "critical":
		return "Critical"
	}
	return "Unknown"
}

func normSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return "Critical"
	case "high":
		return "High"
	case "medium":
		return "Medium"
	case "low":
		return "Low"
	}
	return ""
}
