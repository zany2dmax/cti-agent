package defender

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

// The rows come from outside the fleet. These tests pin the fallbacks and the
// bounds ParsePaths, ParseAssessments and ParseVMs apply to them. Every
// identifier is invented; 203.0.113.0/24 is a documentation range.

func raw(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

type obj = map[string]any

// pathRowWith is one attack path row with the given properties, at High risk
// unless they say otherwise (a row with no known risk level is a problem).
func pathRowWith(t *testing.T, props obj) json.RawMessage {
	t.Helper()
	if _, ok := props["attackPathId"]; !ok {
		props["attackPathId"] = fxPath
	}
	if _, ok := props["riskLevel"]; !ok {
		props["riskLevel"] = "High"
	}
	return raw(t, obj{"subscriptionId": fxSub, "properties": props})
}

func onePath(t *testing.T, props obj) Path {
	t.Helper()
	paths, problems := ParsePaths([]json.RawMessage{pathRowWith(t, props)})
	if len(paths) != 1 || len(problems) != 0 {
		t.Fatalf("paths=%d problems=%v", len(paths), problems)
	}
	return paths[0]
}

func TestAProblemNamesTheRowCountingFromOne(t *testing.T) {
	_, problems := ParsePaths([]json.RawMessage{
		pathRowWith(t, obj{}),
		json.RawMessage(`not json`),
		pathRowWith(t, obj{"attackPathId": "not-a-guid"}),
	})
	if len(problems) != 2 || !strings.Contains(problems[0], "row 2") || !strings.Contains(problems[1], "row 3") {
		t.Fatalf("problems: %q", problems)
	}
	_, _, problems = ParseAssessments([]json.RawMessage{json.RawMessage(`{}`), json.RawMessage(`[`)})
	if len(problems) != 1 || !strings.Contains(problems[0], "row 2") {
		t.Fatalf("assessment problems: %q", problems)
	}
}

func TestThePathIDFallsBackToTheRowName(t *testing.T) {
	paths, problems := ParsePaths([]json.RawMessage{
		raw(t, obj{"name": strings.ToUpper(fxPath2), "properties": obj{"attackPathId": "  ", "riskLevel": "High"}}),
	})
	if len(problems) != 0 || len(paths) != 1 || paths[0].ID != fxPath2 {
		t.Fatalf("paths=%+v problems=%v", paths, problems)
	}
}

func TestPathsComeOutInIDOrder(t *testing.T) {
	paths, _ := ParsePaths([]json.RawMessage{
		pathRowWith(t, obj{"attackPathId": fxPath3}),
		pathRowWith(t, obj{"attackPathId": fxPath}),
		pathRowWith(t, obj{"attackPathId": fxPath2}),
	})
	var got []string
	for _, p := range paths {
		got = append(got, p.ID)
	}
	if !reflect.DeepEqual(got, []string{fxPath, fxPath2, fxPath3}) {
		t.Fatalf("order %v", got)
	}
}

func TestAPathWithNoNameGetsOneAndKeepsARealOne(t *testing.T) {
	if p := onePath(t, obj{}); p.Name != "Attack path" {
		t.Errorf("Name = %q", p.Name)
	}
	if p := onePath(t, obj{"displayName": "Internet exposed VM"}); p.Name != "Internet exposed VM" {
		t.Errorf("Name = %q", p.Name)
	}
}

func TestRiskFactorsAreBoundedAndBlankOnesDropped(t *testing.T) {
	factors := []string{"", "   "}
	for i := 0; i < 12; i++ {
		factors = append(factors, fmt.Sprintf("factor %d", i))
	}
	p := onePath(t, obj{"riskFactors": factors})
	if len(p.RiskFactors) != 10 || p.RiskFactors[0] != "factor 0" || p.RiskFactors[9] != "factor 9" {
		t.Fatalf("risk factors: %q", p.RiskFactors)
	}
}

func TestPublicIPsAreBoundedUniqueAndOnlyIPv4(t *testing.T) {
	ents := []obj{
		{"entityIdentifiers": obj{"IPv4Address": "203.0.113.1"}},
		{"entityIdentifiers": obj{"IPv4Address": "203.0.113.1"}},
		{"entityIdentifiers": obj{"IPv4Address": "<b>203.0.113.99</b>"}},
	}
	for i := 2; i <= 12; i++ {
		ents = append(ents, obj{"entityIdentifiers": obj{"IPv4Address": fmt.Sprintf(" 203.0.113.%d ", i)}})
	}
	p := onePath(t, obj{"graphComponent": obj{"entities": ents}})
	want := []string{"203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4",
		"203.0.113.5", "203.0.113.6", "203.0.113.7", "203.0.113.8"}
	if !reflect.DeepEqual(p.PublicIPs, want) {
		t.Fatalf("IPs: %q", p.PublicIPs)
	}
}

func exposed(rules ...obj) obj {
	return obj{"additionalData": obj{"exposedToInternet": obj{"effectiveRules": rules, "exposureWidth": "high"}}}
}

func TestExposureRulesAndTheirPortsAreBounded(t *testing.T) {
	var rules []obj
	for i := 0; i < 12; i++ {
		rules = append(rules, obj{"destinationPortRanges": []string{fmt.Sprint(1000 + i)}})
	}
	p := onePath(t, obj{"graphComponent": obj{"insights": []obj{exposed(rules...)}}})
	if len(p.Exposures) != 10 || p.Exposures[9].Ports[0] != "1009" || p.Exposures[0].Width != "high" {
		t.Fatalf("%d exposures: %+v", len(p.Exposures), p.Exposures)
	}

	ports := []string{"22", "22", "22; drop", "80-443"}
	for i := 0; i < 25; i++ {
		ports = append(ports, fmt.Sprint(2000+i))
	}
	p = onePath(t, obj{"graphComponent": obj{"insights": []obj{exposed(obj{
		"destinationPortRanges": ports, "protocolRanges": []string{"6", "TCP", "17", "bogus"},
		"sourceCidr": []string{"*", "203.0.113.0/24", "0.0.0.0/0); drop"},
	})}}})
	x := p.Exposures[0]
	if len(x.Ports) != 20 || x.Ports[0] != "22" || x.Ports[1] != "80-443" || x.Ports[19] != "2017" {
		t.Errorf("ports: %q", x.Ports)
	}
	if !reflect.DeepEqual(x.Protocols, []string{"TCP", "UDP"}) {
		t.Errorf("protocols: %q", x.Protocols)
	}
	if !reflect.DeepEqual(x.Sources, []string{"*", "203.0.113.0/24"}) {
		t.Errorf("sources: %q", x.Sources)
	}
}

func cvss(v string) obj {
	return obj{"additionalData": obj{"highRiskVulnerabilityInsights": obj{"maxCvssScore": json.Number(v)}}}
}

func TestThePathScoreIsTheHighestValidOne(t *testing.T) {
	for _, c := range []struct {
		scores []string
		want   float64
	}{
		{[]string{"7.5", "9.1", "8"}, 9.1},
		{[]string{"9.1", "7.5"}, 9.1},
		{[]string{"10"}, 10},
		{[]string{"10.1", "55"}, 0},
		{[]string{"6", "11"}, 6},
	} {
		var ins []obj
		for _, s := range c.scores {
			ins = append(ins, cvss(s))
		}
		if p := onePath(t, obj{"graphComponent": obj{"insights": ins}}); p.MaxCVSS != c.want {
			t.Errorf("scores %v: MaxCVSS %v, want %v", c.scores, p.MaxCVSS, c.want)
		}
	}
}

// assessment is one software-update assessment on fxVM.
func assessment(t *testing.T, ad map[string]string, extra obj) json.RawMessage {
	t.Helper()
	props := obj{
		"additionalData":  ad,
		"metadata":        obj{"recommendationCategory": "SoftwareUpdate"},
		"resourceDetails": obj{"ResourceId": fxVM},
	}
	for k, v := range extra {
		props[k] = v
	}
	return raw(t, obj{"properties": props})
}

func oneSoftware(t *testing.T, ad map[string]string, extra obj) Software {
	t.Helper()
	sw, _, problems := ParseAssessments([]json.RawMessage{assessment(t, ad, extra)})
	if len(sw) != 1 || len(problems) != 0 {
		t.Fatalf("software=%d problems=%v", len(sw), problems)
	}
	return sw[0]
}

func TestSoftwareIsNamedFromTheTitleWhenTheFieldIsMissing(t *testing.T) {
	if s := oneSoftware(t, map[string]string{}, obj{"displayName": "Update examplesoft"}); s.Name != "examplesoft" {
		t.Errorf("Name = %q", s.Name)
	}
	if s := oneSoftware(t, map[string]string{"SoftwareName": "realname"}, obj{"displayName": "Update other"}); s.Name != "realname" {
		t.Errorf("Name = %q", s.Name)
	}
}

func TestASoftwareScoreOutsideZeroToTenIsNotKept(t *testing.T) {
	for in, want := range map[string]float64{
		"0": 0, " 7.5 ": 7.5, "10": 10, "10.01": 0, "-1": 0, "high": 0, "": 0,
	} {
		if s := oneSoftware(t, map[string]string{"SoftwareName": "s", "MaxCvssScore": in}, nil); s.MaxCVSS != want {
			t.Errorf("MaxCvssScore %q: %v, want %v", in, s.MaxCVSS, want)
		}
	}
}

func TestFirstSeenIsReadInUTCOrLeftZero(t *testing.T) {
	s := oneSoftware(t, map[string]string{"SoftwareName": "s"},
		obj{"status": obj{"code": "unhealthy", "firstEvaluationDate": "2026-10-02T03:04:05.5+02:00"}})
	want := time.Date(2026, 10, 2, 1, 4, 5, 500000000, time.UTC)
	if !s.FirstSeen.Equal(want) || s.FirstSeen.Location() != time.UTC || !s.Unhealthy {
		t.Errorf("FirstSeen = %v, Unhealthy = %v", s.FirstSeen, s.Unhealthy)
	}
	s = oneSoftware(t, map[string]string{"SoftwareName": "s"},
		obj{"status": obj{"firstEvaluationDate": "yesterday"}})
	if !s.FirstSeen.IsZero() {
		t.Errorf("an unreadable date became %v", s.FirstSeen)
	}
}

func TestPathReferencesAreGUIDsOnlyAndBounded(t *testing.T) {
	refs := []string{" " + strings.ToUpper(fxPath) + " ", "../../etc", ""}
	for i := 0; i < 60; i++ {
		refs = append(refs, fmt.Sprintf("bbbbbbbb-0000-5000-8000-%012d", i))
	}
	s := oneSoftware(t, map[string]string{"SoftwareName": "s"}, obj{"risk": obj{"attackPathsReferences": refs}})
	if len(s.PathRefs) != 50 || s.PathRefs[0] != fxPath || s.PathRefs[49] != "bbbbbbbb-0000-5000-8000-000000000048" {
		t.Fatalf("%d refs, first %q", len(s.PathRefs), s.PathRefs[0])
	}
}

func TestTheCVEListIsBounded(t *testing.T) {
	var b strings.Builder
	b.WriteString("[")
	for i := 0; i <= maxCVEsPerSoftware; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		fmt.Fprintf(&b, `{"CveId":"CVE-2099-%07d","Severity":"low"}`, i)
	}
	b.WriteString("]")
	s := oneSoftware(t, map[string]string{"SoftwareName": "s", "CvesDetails": b.String()}, nil)
	if len(s.CVEs) != maxCVEsPerSoftware {
		t.Fatalf("%d CVEs kept, want the cap of %d", len(s.CVEs), maxCVEsPerSoftware)
	}
	if s.CVEs[0].Severity != "Low" {
		t.Errorf("severity %q", s.CVEs[0].Severity)
	}
}

func TestACVEListThatWillNotParseIsAProblemAndTheSoftwareStays(t *testing.T) {
	sw, _, problems := ParseAssessments([]json.RawMessage{
		assessment(t, map[string]string{"SoftwareName": "examplesoft", "CvesDetails": "{not a list"}, nil),
	})
	if len(sw) != 1 || len(sw[0].CVEs) != 0 || len(problems) != 1 || !strings.Contains(problems[0], "examplesoft") {
		t.Fatalf("software=%+v problems=%q", sw, problems)
	}
}

func TestTheResourceIDFallsBackAndAnInvalidOneDropsTheRow(t *testing.T) {
	sw, _, _ := ParseAssessments([]json.RawMessage{
		raw(t, obj{"properties": obj{
			"additionalData":  map[string]string{"SoftwareName": "byid"},
			"metadata":        obj{"recommendationCategory": "softwareupdate"},
			"resourceDetails": obj{"Id": strings.ToUpper(fxVM[:15]) + fxVM[15:]},
		}}),
		raw(t, obj{"properties": obj{
			"additionalData":  map[string]string{"SoftwareName": "hostile"},
			"metadata":        obj{"recommendationCategory": "SoftwareUpdate"},
			"resourceDetails": obj{"ResourceId": fxVM + `") | project secrets`},
		}}),
		raw(t, obj{"properties": obj{
			"additionalData":  map[string]string{"SoftwareName": "othercategory"},
			"metadata":        obj{"recommendationCategory": "Compute"},
			"resourceDetails": obj{"ResourceId": fxVM},
		}}),
	})
	if len(sw) != 1 || sw[0].Name != "byid" || sw[0].ResourceID != fxVM {
		t.Fatalf("software: %+v", sw)
	}
}

func vmRowWith(extra obj) obj {
	r := obj{"id": fxVM, "name": "vm-web-01", "subscriptionId": fxSub}
	for k, v := range extra {
		r[k] = v
	}
	return r
}

func TestTheOSIsNameAndVersionOrElseTheType(t *testing.T) {
	for _, c := range []struct {
		row  obj
		want string
	}{
		{obj{"osName": " ubuntu ", "osVersion": "24.04", "osType": "Linux"}, "ubuntu 24.04"},
		{obj{"osName": "ubuntu", "osType": "Linux"}, "ubuntu"},
		{obj{"osName": " ", "osVersion": " ", "osType": "Linux"}, "Linux"},
	} {
		vms := ParseVMs([]json.RawMessage{raw(t, vmRowWith(c.row))})
		if len(vms) != 1 || vms[0].OS != c.want {
			t.Errorf("row %v: %+v, want OS %q", c.row, vms, c.want)
		}
	}
	vms := ParseVMs([]json.RawMessage{raw(t, vmRowWith(obj{"powerState": "PowerState/Deallocated"}))})
	if vms[0].Power != "deallocated" {
		t.Errorf("Power = %q", vms[0].Power)
	}
}

func TestTagsAreBoundedAndABlankNameIsDropped(t *testing.T) {
	tags := map[string]string{" ": "blank name"}
	for i := 0; i < 40; i++ {
		tags[fmt.Sprintf("tag%02d", i)] = "v"
	}
	vms := ParseVMs([]json.RawMessage{raw(t, vmRowWith(obj{"tags": tags}))})
	if n := len(vms[0].Tags); n != 30 {
		t.Fatalf("%d tags kept, want 30", n)
	}
	for k := range vms[0].Tags {
		if strings.TrimSpace(k) == "" {
			t.Error("a tag with a blank name was kept")
		}
	}
	if vms := ParseVMs([]json.RawMessage{raw(t, vmRowWith(nil))}); vms[0].Tags != nil {
		t.Errorf("no tags became %v", vms[0].Tags)
	}
}
