package falcon

// POSTURE: COUNTS TO SET BESIDE SOMEONE ELSE'S REPORT
//
// The assess lane checks each count in the monthly assessment deck against
// what CrowdStrike says now. Four reads, each keeping counts and rule names
// only: host names, resource names and account IDs are never kept.
//
//   - CloudRules: resources failing each cloud rule (Cloud Security).
//   - SaaSChecks: every SaaS check with its state (Falcon Shield).
//   - VulnTotals: open vulnerabilities (Exposure Management).
//   - Endpoints: managed hosts by a few security settings (Discover).
//
// A read that ends short of the total the API gave is an error, never a
// smaller count: a partial read would look like an improvement.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

const (
	cloudRulesRoute = "/cloud-security-evaluations/combined/ioms-by-rule/v1"
	saasRoute       = "/saas-security/entities/checks/v3"
	vulnsRoute      = "/spotlight/queries/vulnerabilities/v1"
	hostsRoute      = "/discover/combined/hosts/v1"
	postureMaxPages = 200
)

// PostureProbes are the scopes the four reads need, each on its own route.
var PostureProbes = []Probe{
	{
		Scope: "Cloud Security API Detections: READ", What: "resources failing each cloud rule",
		Path: cloudRulesRoute, Query: url.Values{"limit": {"1"}},
		DeniedHint: "tick Cloud Security API Detections: Read on the API client",
	},
	{
		Scope: "SaaS Security: READ", What: "SaaS security checks and their state",
		Path: saasRoute, Query: url.Values{"limit": {"1"}},
		DeniedHint: "tick SaaS Security: Read on the API client",
	},
	{
		Scope: "Vulnerabilities: READ", What: "open vulnerability totals",
		Path: vulnsRoute, Query: url.Values{"limit": {"1"}, "filter": {openVulns}},
		DeniedHint: "tick Vulnerabilities: Read on the API client",
	},
	{
		Scope: "Assets: READ", What: "managed hosts and their security settings (Falcon Discover)",
		Path: hostsRoute, Query: url.Values{"limit": {"1"}, "filter": {managedHosts}},
		DeniedHint: "tick Assets: Read on the API client",
	},
}

const (
	openVulns    = "status:['open','reopen']"
	managedHosts = "entity_type:'managed'"
)

// pages reads every page of a route and hands each record to add. byAfter
// follows the cursor; otherwise the offset moves on by the records read.
func (c *Client) pages(ctx context.Context, route string, q url.Values, limit int, byAfter bool, add func(json.RawMessage) error) error {
	read, total, known, after := 0, 0, false, ""
	seen := map[string]bool{}
	for page := 0; page < postureMaxPages; page++ {
		pq := url.Values{"limit": {strconv.Itoa(limit)}}
		for k, v := range q {
			pq[k] = v
		}
		if byAfter {
			if after != "" {
				pq.Set("after", after)
			}
		} else {
			pq.Set("offset", strconv.Itoa(read))
		}
		resp, err := c.Get(ctx, route, pq)
		if err != nil {
			return err
		}
		if len(resp.Envelope.Errors) > 0 {
			return fmt.Errorf("falcon %s: %s", route, joinErrors(resp.Envelope.Errors))
		}
		var rows []json.RawMessage
		if len(resp.Envelope.Resources) > 0 {
			if err := json.Unmarshal(resp.Envelope.Resources, &rows); err != nil {
				return fmt.Errorf("falcon %s: resources are not a list", route)
			}
		}
		for _, r := range rows {
			// A record seen twice means the list moved between pages, so
			// another was missed: the count would be wrong either way.
			if seen[string(r)] {
				return fmt.Errorf("falcon %s: the list changed while it was being read", route)
			}
			seen[string(r)] = true
			if err := add(r); err != nil {
				return fmt.Errorf("falcon %s: %w", route, err)
			}
		}
		read += len(rows)
		if t, ok := resp.Total(); ok {
			total, known = t, true
		}
		if !known {
			return fmt.Errorf("falcon %s: the answer had no total, so it cannot be known to be complete", route)
		}
		next := resp.Envelope.Meta.Pagination.nextAfter()
		if read > total {
			return fmt.Errorf("falcon %s: read %d records of a total of %d", route, read, total)
		}
		if read == total {
			return nil
		}
		if len(rows) == 0 || (byAfter && (next == "" || next == after)) {
			return fmt.Errorf("falcon %s: read %d of %d records", route, read, total)
		}
		after = next
	}
	return fmt.Errorf("falcon %s: more than %d pages", route, postureMaxPages)
}

// CloudRule is one cloud rule with the resources failing it, over every
// account and region.
type CloudRule struct {
	Name     string `json:"name"`
	Provider string `json:"provider"` // azure, aws, gcp
	Failing  int    `json:"failing"`
	// Assessed is the resources the rule looked at; -1 when the API gave none.
	Assessed int `json:"assessed"`
}

// CloudRules reads every cloud rule, one entry per provider and rule name.
func (c *Client) CloudRules(ctx context.Context) ([]CloudRule, error) {
	by := map[string]int{}
	var out []CloudRule
	err := c.pages(ctx, cloudRulesRoute, nil, 500, false, func(raw json.RawMessage) error {
		var r struct {
			Provider string `json:"cloud_provider"`
			Failing  *int   `json:"misconfigurations"`
			Assessed *int   `json:"assessed_assets"`
			Rule     struct {
				Name string `json:"rule_name"`
			} `json:"rule"`
		}
		if err := json.Unmarshal(raw, &r); err != nil || r.Failing == nil || strings.TrimSpace(r.Rule.Name) == "" {
			return errors.New("a record has no rule name or count")
		}
		provider := strings.ToLower(strings.TrimSpace(r.Provider))
		k := provider + "\x00" + r.Rule.Name
		i, ok := by[k]
		if !ok {
			i = len(out)
			by[k] = i
			out = append(out, CloudRule{Name: r.Rule.Name, Provider: provider})
		}
		out[i].Failing += *r.Failing
		if r.Assessed == nil {
			out[i].Assessed = -1
		} else if out[i].Assessed >= 0 {
			out[i].Assessed += *r.Assessed
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// SaaSCheck is one SaaS security check.
type SaaSCheck struct {
	App      string `json:"app"` // the SaaS product
	Name     string `json:"name"`
	Status   string `json:"status"`   // Failed, Passed, Stale, Can't Run, Dismissed
	Affected int    `json:"affected"` // what fails it; 0 for a tenant-wide setting
	// Looked is how many things the check looked at; 0 when none or not said.
	Looked int `json:"looked"`
}

// SaaSChecks reads every SaaS check, whatever its state.
func (c *Client) SaaSChecks(ctx context.Context) ([]SaaSCheck, error) {
	var out []SaaSCheck
	err := c.pages(ctx, saasRoute, nil, 100, false, func(raw json.RawMessage) error {
		var r struct {
			App      string `json:"saas_name"`
			Name     string `json:"name"`
			Status   string `json:"status"`
			Affected *int   `json:"affected"`
			Looked   *int   `json:"affected_impact_total"`
		}
		if err := json.Unmarshal(raw, &r); err != nil || strings.TrimSpace(r.Name) == "" || r.Status == "" {
			return errors.New("a record has no check name or status")
		}
		k := SaaSCheck{App: r.App, Name: r.Name, Status: r.Status}
		if r.Affected != nil {
			k.Affected = *r.Affected
		}
		if r.Looked != nil {
			k.Looked = *r.Looked
		}
		out = append(out, k)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// VulnTotals are the open vulnerabilities, one per vulnerability per host.
type VulnTotals struct {
	Open          int `json:"open"`
	CriticalExPRT int `json:"critical_exprt"` // CrowdStrike's own rating, which weighs exploitation
	CriticalCVSS  int `json:"critical_cvss"`
	KEV           int `json:"kev"` // in CISA's Known Exploited Vulnerabilities list
}

// Vulns reads the totals, never a record.
func (c *Client) Vulns(ctx context.Context) (*VulnTotals, error) {
	var v VulnTotals
	for _, q := range []struct {
		to     *int
		filter string
	}{
		{&v.Open, openVulns},
		{&v.CriticalExPRT, openVulns + "+cve.exprt_rating:'CRITICAL'"},
		{&v.CriticalCVSS, openVulns + "+cve.severity:'CRITICAL'"},
		{&v.KEV, openVulns + "+cve.is_cisa_kev:true"},
	} {
		resp, err := c.Get(ctx, vulnsRoute, url.Values{"filter": {q.filter}, "limit": {"1"}})
		if err != nil {
			return nil, err
		}
		if len(resp.Envelope.Errors) > 0 {
			return nil, fmt.Errorf("falcon %s: %s", vulnsRoute, joinErrors(resp.Envelope.Errors))
		}
		n, ok := resp.Total()
		if !ok {
			return nil, fmt.Errorf("falcon %s: the answer had no total", vulnsRoute)
		}
		*q.to = n
	}
	return &v, nil
}

// Operating-system protections Endpoints counts, by Discover's field name.
const (
	KernelDMA        = "kernel_dma_protection_status"
	CredentialGuard  = "credential_guard_status" // #nosec G101 -- a Discover field name, not a credential
	SystemGuard      = "system_guard_status"
	VBS              = "virtualization_based_security_status"
	SecureBoot       = "secure_boot_enabled_status"
	UEFIMemory       = "uefi_memory_protection_status"
	IOMMU            = "iommu_protection_status"
	SecureMemoryOver = "secure_memory_overwrite_requested_status"
)

// EndpointCounts are the managed hosts by setting. Each "Known" field is how
// many hosts reported the setting at all: 0 means it was not measured.
type EndpointCounts struct {
	Hosts            int            `json:"hosts"`
	DomainKnown      int            `json:"domain_known"`      // hosts joined to a domain
	NoDomain         int            `json:"no_domain"`         // hosts that name no domain
	EncryptionKnown  int            `json:"encryption_known"`  // hosts reporting an encryption state
	UnencryptedC     int            `json:"unencrypted_c"`     // workstations with an unencrypted C: drive
	EndOfLifeKnown   int            `json:"end_of_life_known"` // hosts CrowdStrike could judge
	EndOfLife        int            `json:"end_of_life"`       // hosts whose OS is out of support
	ProtectionKnown  map[string]int `json:"protection_known"`  // by protection
	ProtectionOff    map[string]int `json:"protection_off"`    // reported off
	ProtectionAbsent map[string]int `json:"protection_absent"` // reported as not available
}

// Endpoints counts every managed host.
func (c *Client) Endpoints(ctx context.Context) (*EndpointCounts, error) {
	e := &EndpointCounts{ProtectionKnown: map[string]int{}, ProtectionOff: map[string]int{}, ProtectionAbsent: map[string]int{}}
	q := url.Values{"filter": {managedHosts}, "facet": {"system_insights"}}
	err := c.pages(ctx, hostsRoute, q, pageSize, true, func(raw json.RawMessage) error {
		var h struct {
			Domain     string         `json:"machine_domain"`
			Type       string         `json:"product_type_desc"`
			Encryption string         `json:"encryption_status"`
			Drives     []string       `json:"unencrypted_drives"`
			EOL        any            `json:"os_is_eol"`
			Security   map[string]any `json:"os_security"`
		}
		if err := json.Unmarshal(raw, &h); err != nil {
			return errors.New("a host record has an unexpected shape")
		}
		e.Hosts++
		if strings.TrimSpace(h.Domain) != "" {
			e.DomainKnown++
		} else {
			e.NoDomain++
		}
		if h.Encryption != "" || len(h.Drives) > 0 {
			e.EncryptionKnown++
		}
		if h.Type == "Workstation" {
			for _, d := range h.Drives {
				if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(d)), "C") {
					e.UnencryptedC++
					break
				}
			}
		}
		switch reported(h.EOL) {
		case "yes", "true":
			e.EndOfLife++
			e.EndOfLifeKnown++
		case "no", "false":
			e.EndOfLifeKnown++
		}
		for _, p := range []string{KernelDMA, CredentialGuard, SystemGuard, VBS, SecureBoot, UEFIMemory, IOMMU, SecureMemoryOver} {
			switch reported(h.Security[p]) {
			case "":
				continue
			case "false", "0", "no", "off", "disabled":
				e.ProtectionOff[p]++
			case "n/a":
				e.ProtectionAbsent[p]++
			}
			e.ProtectionKnown[p]++
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return e, nil
}

// reported is a setting's value as lower-case text: Discover sends some as
// true/false, some as 0/1 and some as words. "" when it sent none.
func reported(v any) string {
	if v == nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(fmt.Sprint(v)))
}
