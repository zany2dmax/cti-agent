package falcon

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"
)

// paged serves records by offset, or by cursor when the route pages that way.
func paged(t *testing.T, rows []string, byAfter bool) func(http.ResponseWriter, *http.Request) {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		limit, _ := strconv.Atoi(q.Get("limit"))
		if limit > 2 {
			limit = 2 // small pages, so every test turns one
		}
		from, _ := strconv.Atoi(q.Get("offset"))
		after := `"offset":0,"after":7` // a number here must not break the read
		if byAfter {
			from, _ = strconv.Atoi(q.Get("after"))
		}
		to := min(from+limit, len(rows))
		if byAfter {
			after = `"after":""`
			if to < len(rows) {
				after = fmt.Sprintf(`"after":"%d"`, to)
			}
		}
		_, _ = fmt.Fprintf(w, `{"meta":{"pagination":{"total":%d,%s}},"resources":[%s],"errors":[]}`, len(rows), after, strings.Join(rows[from:to], ","))
	}
}

func rule(provider, account, name string, failing, assessed int) string {
	return fmt.Sprintf(`{"cloud_provider":%q,"account_id":%q,"misconfigurations":%d,"assessed_assets":%d,"rule":{"rule_name":%q}}`,
		provider, account, failing, assessed, name)
}

func TestCloudRulesAreSummedOverAccounts(t *testing.T) {
	f, c := newFake(t)
	f.routes[cloudRulesRoute] = paged(t, []string{
		rule("azure", "a1", "Disk is open", 3, 9), rule("azure", "a2", "Disk is open", 2, 4),
		rule("aws", "b1", "Disk is open", 50, 60), rule("azure", "a1", "Vault is open", 0, 5),
	}, false)
	got, err := c.CloudRules(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []CloudRule{{"Disk is open", "azure", 5, 13}, {"Disk is open", "aws", 50, 60}, {"Vault is open", "azure", 0, 5}}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestAShortOrShiftingReadIsAnErrorNotASmallerCount(t *testing.T) {
	one := rule("azure", "a1", "Disk is open", 3, 9)
	for name, body := range map[string]string{
		"short":         `{"meta":{"pagination":{"total":5}},"resources":[]}`,
		"no total":      `{"meta":{},"resources":[` + one + `]}`,
		"total missing": `{"meta":{"pagination":{"offset":0}},"resources":[]}`,
		"over total":    `{"meta":{"pagination":{"total":1}},"resources":[` + one + `,` + rule("azure", "a2", "Disk is open", 1, 2) + `]}`,
		"repeated":      `{"meta":{"pagination":{"total":5}},"resources":[` + one + `]}`,
		"no count":      `{"meta":{"pagination":{"total":1}},"resources":[{"rule":{"rule_name":"x"}}]}`,
		"api error":     `{"meta":{"pagination":{"total":0}},"resources":[],"errors":[{"code":500,"message":"try later"}]}`,
	} {
		f, c := newFake(t)
		f.routes[cloudRulesRoute] = func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }
		if got, err := c.CloudRules(context.Background()); err == nil {
			t.Errorf("%s: got %v, want an error", name, got)
		} else if name == "over total" && !strings.Contains(err.Error(), "of a total of") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestSaaSChecksKeepEveryState(t *testing.T) {
	f, c := newFake(t)
	f.routes[saasRoute] = paged(t, []string{
		`{"name":"A","saas_name":"Mail","status":"Failed","affected":4,"affected_impact_total":9}`,
		`{"name":"B","saas_name":"Mail","status":"Stale","affected":null,"affected_impact_total":null}`,
		`{"name":"C","saas_name":"Mail","status":"Can't Run"}`,
	}, false)
	got, err := c.SaaSChecks(context.Background())
	if err != nil || len(got) != 3 || got[0].Affected != 4 || got[0].Looked != 9 || got[1].Status != "Stale" || got[2].Looked != 0 {
		t.Errorf("got %+v, %v", got, err)
	}
}

func TestVulnTotalsAskForOpenOnesOnly(t *testing.T) {
	f, c := newFake(t)
	f.routes[vulnsRoute] = func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("filter")
		if !strings.HasPrefix(q, openVulns) || r.URL.Query().Get("limit") != "1" {
			t.Errorf("query %v", r.URL.Query())
		}
		n := map[string]int{openVulns: 100, openVulns + "+cve.exprt_rating:'CRITICAL'": 5,
			openVulns + "+cve.severity:'CRITICAL'": 20, openVulns + "+cve.is_cisa_kev:true": 3}[q]
		ok(n)(w, r)
	}
	v, err := c.Vulns(context.Background())
	if err != nil || *v != (VulnTotals{100, 5, 20, 3}) {
		t.Errorf("got %+v, %v", v, err)
	}
}

func TestAMissingVulnTotalIsNotZero(t *testing.T) {
	f, c := newFake(t)
	f.routes[vulnsRoute] = func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"meta":{"pagination":{"limit":1}},"resources":[]}`))
	}
	if v, err := c.Vulns(context.Background()); err == nil {
		t.Errorf("got %+v, want an error", v)
	}
}

func TestEndpointsCountEachSettingAndWhoReportedIt(t *testing.T) {
	f, c := newFake(t)
	f.routes[hostsRoute] = paged(t, []string{
		`{"id":"1","product_type_desc":"Workstation","machine_domain":"example.test","encryption_status":"Unencrypted","unencrypted_drives":["C:","D:"],"os_is_eol":"Yes","os_security":{"credential_guard_status":false,"iommu_protection_status":0,"secure_memory_overwrite_requested_status":"N/A"}}`,
		`{"id":"2","product_type_desc":"Server","encryption_status":"Unencrypted","unencrypted_drives":["C:"],"os_is_eol":"No","os_security":{"credential_guard_status":true,"iommu_protection_status":"N/A"}}`,
		`{"id":"3","product_type_desc":"Workstation","encryption_status":"Encrypted","unencrypted_drives":["D:"],"os_is_eol":"Unknown","os_security":{"credential_guard_status":"Disabled"}}`,
	}, true)
	e, err := c.Endpoints(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if e.Hosts != 3 || e.NoDomain != 2 || e.DomainKnown != 1 || e.UnencryptedC != 1 || e.EncryptionKnown != 3 || e.EndOfLife != 1 || e.EndOfLifeKnown != 2 {
		t.Errorf("got %+v", e)
	}
	if e.ProtectionOff[CredentialGuard] != 2 || e.ProtectionKnown[CredentialGuard] != 3 || e.ProtectionOff[IOMMU] != 1 ||
		e.ProtectionAbsent[SecureMemoryOver] != 1 || e.ProtectionKnown[KernelDMA] != 0 {
		t.Errorf("got %+v", e)
	}
	b, _ := json.Marshal(e)
	if strings.Contains(string(b), "example.test") {
		t.Error("a host's domain was kept")
	}
}

func TestPostureProbesAreReads(t *testing.T) {
	f, c := newFake(t)
	for _, p := range PostureProbes {
		f.routes[p.Path] = ok(1)
		if p.Query.Get("limit") != "1" {
			t.Errorf("%s reads more than one record", p.Scope)
		}
		if r := c.RunProbe(context.Background(), p); r.Result != ProbeOK {
			t.Errorf("%s: %+v", p.Scope, r)
		}
	}
}
