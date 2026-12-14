package vmscan

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func detPage(next string, hosts ...string) string {
	w := ""
	if next != "" {
		w = "<WARNING><CODE>1980</CODE><TEXT>more</TEXT><URL><![CDATA[" + next + "]]></URL></WARNING>"
	}
	return `<?xml version="1.0"?><HOST_LIST_VM_DETECTION_OUTPUT><RESPONSE><DATETIME>2026-12-14T00:00:00Z</DATETIME><HOST_LIST>` +
		strings.Join(hosts, "") + `</HOST_LIST>` + w + `</RESPONSE></HOST_LIST_VM_DETECTION_OUTPUT>`
}

func host(id string, dets ...string) string {
	return `<HOST><ID>` + id + `</ID><IP>192.0.2.1</IP><DNS><![CDATA[host-a.example.com]]></DNS><DETECTION_LIST>` +
		strings.Join(dets, "") + `</DETECTION_LIST></HOST>`
}

func det(qid, sev, status, first string) string {
	return `<DETECTION><QID>` + qid + `</QID><TYPE>Confirmed</TYPE><SEVERITY>` + sev + `</SEVERITY><STATUS>` + status +
		`</STATUS><FIRST_FOUND_DATETIME>` + first + `</FIRST_FOUND_DATETIME><LAST_FOUND_DATETIME>2026-12-13T00:00:00Z</LAST_FOUND_DATETIME></DETECTION>`
}

func TestParseDetectionPage(t *testing.T) {
	body := detPage("https://qualysapi.example.com/api/4.0/fo/asset/host/vm/detection/?action=list&id_min=9",
		host("101", det("90001", "5", "Active", "2026-01-01T00:00:00Z"), det("x", "5", "New", "")),
		host("102", det("90002", "4", "Re-Opened", "")))
	dets, next, err := ParseDetectionPage([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(next, "id_min=9") {
		t.Errorf("next = %q", next)
	}
	if len(dets) != 2 {
		t.Fatalf("got %d detections, want 2 (a non-numeric QID is skipped): %+v", len(dets), dets)
	}
	d := dets[0]
	if d.HostID != "101" || d.QID != 90001 || d.Severity != 5 || d.Status != "Active" ||
		!d.FirstFound.Equal(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("first detection = %+v", d)
	}
	if !dets[1].FirstFound.IsZero() {
		t.Errorf("a missing first-found date must stay zero, got %v", dets[1].FirstFound)
	}
}

func TestARefusedDetectionListIsAnError(t *testing.T) {
	for _, body := range []string{
		`<SIMPLE_RETURN><RESPONSE><CODE>1903</CODE><TEXT>Missing required parameter</TEXT></RESPONSE></SIMPLE_RETURN>`,
		`<HOST_LIST_VM_DETECTION_OUTPUT><RESPONSE><CODE>1965</CODE><TEXT>no</TEXT></RESPONSE></HOST_LIST_VM_DETECTION_OUTPUT>`,
		`not xml`,
	} {
		if _, _, err := ParseDetectionPage([]byte(body)); err == nil {
			t.Errorf("accepted %q", body)
		}
	}
}

func TestSameAPIRefusesAnotherHost(t *testing.T) {
	base := "https://qualysapi.example.com"
	if p, q, err := sameAPI(base, base+"/api/4.0/fo/asset/host/vm/detection/?action=list&id_min=5"); err != nil ||
		p != "/api/4.0/fo/asset/host/vm/detection/" || q.Get("id_min") != "5" {
		t.Errorf("same host: %q %v %v", p, q, err)
	}
	for _, next := range []string{
		"https://attacker.example/api/4.0/fo/asset/host/vm/detection/?id_min=5",
		"http://qualysapi.example.com/api/4.0/fo/asset/host/vm/detection/?id_min=5",
	} {
		if _, _, err := sameAPI(base, next); err == nil {
			t.Errorf("followed %s", next)
		}
	}
}

func TestFetchDetectionsFollowsPagesAndAsksForConfirmedOpen(t *testing.T) {
	var srv *httptest.Server
	var queries []string
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		queries = append(queries, r.URL.RawQuery)
		if r.URL.Query().Get("id_min") == "" {
			_, _ = fmt.Fprint(w, detPage(srv.URL+r.URL.Path+"?action=list&id_min=2",
				host("1", det("90001", "5", "Active", "2026-01-01T00:00:00Z"))))
			return
		}
		_, _ = fmt.Fprint(w, detPage("", host("2", det("90002", "4", "New", "2026-12-01T00:00:00Z"))))
	}))
	defer srv.Close()
	var got []Detection
	pages, complete, err := FetchDetections(context.Background(), srv.URL, "u", "p",
		DetectionQuery{Severities: []int{4, 5}, FilterSuperseded: true,
			TagsInclude: []string{"Agent Tag"}, TagsExclude: []string{"Skip A", "Skip B"}},
		func(d []Detection) { got = append(got, d...) })
	if err != nil || !complete || pages != 2 || len(got) != 2 {
		t.Fatalf("pages=%d complete=%v err=%v got=%d", pages, complete, err, len(got))
	}
	first := queries[0]
	for _, want := range []string{"include_vuln_type=confirmed", "severities=4%2C5", "filter_superseded_qids=1",
		"status=New%2CActive%2CRe-Opened", "show_results=0", "use_tags=1", "tag_set_by=name",
		"tag_include_selector=all", "tag_set_include=Agent+Tag", "tag_exclude_selector=any",
		"tag_set_exclude=Skip+A%2CSkip+B"} {
		if !strings.Contains(first, want) {
			t.Errorf("first query %q lacks %s", first, want)
		}
	}
}

func TestFetchDetectionsStopsAtAForeignNextPage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, detPage("https://attacker.example/next?id_min=2",
			host("1", det("90001", "5", "Active", "2026-01-01T00:00:00Z"))))
	}))
	defer srv.Close()
	n := 0
	pages, complete, err := FetchDetections(context.Background(), srv.URL, "u", "p",
		DetectionQuery{Severities: []int{5}}, func(d []Detection) { n += len(d) })
	if err != nil || complete || pages != 1 || n != 1 {
		t.Errorf("pages=%d complete=%v err=%v n=%d, want one page kept and incomplete", pages, complete, err, n)
	}
}

func TestFetchDetectionsFirstPageFailureIsAnError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "no", http.StatusUnauthorized)
	}))
	defer srv.Close()
	if _, _, err := FetchDetections(context.Background(), srv.URL, "u", "p",
		DetectionQuery{Severities: []int{5}}, func([]Detection) {}); err == nil {
		t.Error("a refused first page was not an error")
	}
	if _, _, err := FetchDetections(context.Background(), srv.URL, "u", "p",
		DetectionQuery{}, func([]Detection) {}); err == nil {
		t.Error("no severities was not an error")
	}
}

func TestSLAProbeBandsByFirstFound(t *testing.T) {
	now := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	p := NewSLAProbe(now)
	day := func(n int) time.Time { return now.AddDate(0, 0, -n) }
	p.Add([]Detection{
		{HostID: "1", QID: 1, Severity: 5, FirstFound: day(30)},
		{HostID: "1", QID: 2, Severity: 5, FirstFound: day(31)},
		{HostID: "2", QID: 2, Severity: 5, FirstFound: day(400)},
		{HostID: "2", QID: 3, Severity: 4},
	})
	s5 := p.BySev[5]
	if s5.Detections != 3 || len(s5.QIDHosts) != 2 || s5.QIDHosts[2] != 2 {
		t.Errorf("sev5 = %+v", s5)
	}
	if s5.Bands[0] != 1 || s5.Bands[1] != 1 || s5.Bands[len(AgeBands)-1] != 1 {
		t.Errorf("bands = %v", s5.Bands)
	}
	if p.BySev[4].NoDate != 1 || len(p.Hosts) != 2 || p.Total != 4 || p.QIDs() != 3 {
		t.Errorf("probe = %+v", p)
	}
	if top := p.TopQIDs(1); len(top) != 1 || top[0].QID != 2 || top[0].Hosts != 2 {
		t.Errorf("top = %+v", top)
	}
}

func TestParseKB(t *testing.T) {
	body := `<KNOWLEDGE_BASE_VULN_LIST_OUTPUT><RESPONSE><VULN_LIST>
<VULN><QID>90001</QID><TITLE><![CDATA[Example Browser Prior to 1.2 Multiple Vulnerabilities]]></TITLE>
<CATEGORY>Local</CATEGORY><PATCHABLE>1</PATCHABLE>
<SOFTWARE_LIST><SOFTWARE><PRODUCT><![CDATA[Browser]]></PRODUCT><VENDOR><![CDATA[Example]]></VENDOR></SOFTWARE>
<SOFTWARE><VENDOR>example</VENDOR><PRODUCT>browser_esr</PRODUCT></SOFTWARE></SOFTWARE_LIST>
<VENDOR_REFERENCE_LIST><VENDOR_REFERENCE><ID><![CDATA[EXB-2026-01]]></ID><URL>https://vendor.example/a</URL></VENDOR_REFERENCE></VENDOR_REFERENCE_LIST>
<SOLUTION><![CDATA[Customers are advised to upgrade to the latest version.]]></SOLUTION>
<SUPERSEDED_BY><QID>90009</QID></SUPERSEDED_BY></VULN>
<VULN><QID>90002</QID><TITLE>Other</TITLE><SOLUTION>Apply the fix.</SOLUTION></VULN>
</VULN_LIST></RESPONSE></KNOWLEDGE_BASE_VULN_LIST_OUTPUT>`
	vulns, paths, err := ParseKB([]byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if len(vulns) != 2 {
		t.Fatalf("got %d vulns", len(vulns))
	}
	v := vulns[0]
	if v.QID != 90001 || v.Patchable != "1" || len(v.VendorRefs) != 1 || v.VendorRefs[0] != "EXB-2026-01" {
		t.Errorf("first = %+v", v)
	}
	// Either element order, lower-cased, one entry per SOFTWARE.
	if strings.Join(v.Software, " ") != "example/browser example/browser_esr" {
		t.Errorf("software = %q", v.Software)
	}
	if len(v.Superseded) != 1 || v.Superseded[0] != "90009" {
		t.Errorf("supersedence = %v", v.Superseded)
	}
	if len(vulns[1].Software) != 0 {
		t.Errorf("no SOFTWARE_LIST read as %q", vulns[1].Software)
	}
	if paths["QID"] != 2 || paths["VENDOR_REFERENCE_LIST/VENDOR_REFERENCE/ID"] != 1 || paths["SUPERSEDED_BY/QID"] != 1 {
		t.Errorf("paths = %v", paths)
	}
	if _, _, err := ParseKB([]byte(`<SIMPLE_RETURN><RESPONSE><CODE>1960</CODE><TEXT>rate</TEXT></RESPONSE></SIMPLE_RETURN>`)); err == nil {
		t.Error("a refusal was not an error")
	}
}

func TestNoTagsMeansNoTagParameters(t *testing.T) {
	var query string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query = r.URL.RawQuery
		_, _ = fmt.Fprint(w, detPage(""))
	}))
	defer srv.Close()
	if _, _, err := FetchDetections(context.Background(), srv.URL, "u", "p",
		DetectionQuery{Severities: []int{5}}, func([]Detection) {}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(query, "tag") {
		t.Errorf("tag parameters without tags: %s", query)
	}
	if got := ParseTagList(" Agent Tag ,, Other "); len(got) != 2 || got[0] != "Agent Tag" || got[1] != "Other" {
		t.Errorf("ParseTagList = %q", got)
	}
}
