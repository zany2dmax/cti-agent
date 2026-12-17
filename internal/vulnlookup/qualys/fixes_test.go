package qualys

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Shaped like the KnowledgeBase records read on 2026-12-17: the links are in
// VENDOR_REFERENCE URL (CDATA), not in SOLUTION. Synthetic QIDs and text.
const kbFixXML = `<?xml version="1.0" encoding="UTF-8"?>
<KNOWLEDGE_BASE_VULN_LIST_OUTPUT><RESPONSE><VULN_LIST>
<VULN><QID>378578</QID><TITLE><![CDATA[VMware Tools Authentication Bypass (VMSA-2023-0013)]]></TITLE>
<PATCHABLE>1</PATCHABLE>
<SOLUTION><![CDATA[To remediate this issue update to VMware Tools version 12.2.5<P>Patch:<BR>Following are links for downloading patches to fix the vulnerabilities:<P> VMSA-2023-0013]]></SOLUTION>
<VENDOR_REFERENCE_LIST><VENDOR_REFERENCE><ID><![CDATA[VMSA-2023-0013]]></ID><URL><![CDATA[https://www.vmware.com/security/advisories/VMSA-2023-0013.html]]></URL></VENDOR_REFERENCE>
<VENDOR_REFERENCE><ID><![CDATA[bad link]]></ID><URL><![CDATA[javascript:alert(1)]]></URL></VENDOR_REFERENCE></VENDOR_REFERENCE_LIST>
<SOFTWARE_LIST><SOFTWARE><PRODUCT><![CDATA[tools]]></PRODUCT><VENDOR><![CDATA[vmware]]></VENDOR></SOFTWARE></SOFTWARE_LIST>
</VULN>
<VULN><QID>92532</QID><TITLE>Microsoft .NET Framework Update</TITLE><PATCHABLE>0</PATCHABLE>
<SOLUTION><![CDATA[Refer to <a href="https://msrc.microsoft.com/x">the article</a> and <a href="javascript:x">this</a>]]></SOLUTION></VULN>
</VULN_LIST></RESPONSE></KNOWLEDGE_BASE_VULN_LIST_OUTPUT>`

func TestFixesComeFromTheKnowledgeBaseRecord(t *testing.T) {
	var asked string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = r.URL.RawQuery
		_, _ = fmt.Fprint(w, kbFixXML)
	}))
	defer srv.Close()
	c := New(srv.URL, "u", "p", "", time.Hour)
	got, err := c.Fixes(context.Background(), []string{"92532", "378578", "not-a-qid", "92532"})
	if err != nil {
		t.Fatalf("Fixes: %v", err)
	}
	if !strings.Contains(asked, "details=All") || !strings.Contains(asked, "ids=92532%2C378578") {
		t.Errorf("query = %s, want details=All and each QID once, sorted", asked)
	}
	v := got["378578"]
	if v.Title != "VMware Tools Authentication Bypass (VMSA-2023-0013)" || v.Patchable != "1" {
		t.Errorf("title/patchable = %q/%q", v.Title, v.Patchable)
	}
	if !strings.Contains(v.Solution, "update to VMware Tools version 12.2.5\nPatch:") {
		t.Errorf("solution not reduced to text: %q", v.Solution)
	}
	if len(v.VendorRefs) != 2 || v.VendorRefs[0].URL != "https://www.vmware.com/security/advisories/VMSA-2023-0013.html" {
		t.Errorf("vendor refs = %+v", v.VendorRefs)
	}
	if v.VendorRefs[1].URL != "" {
		t.Errorf("a javascript: link was kept: %q", v.VendorRefs[1].URL)
	}
	if len(v.Software) != 1 || v.Software[0] != "vmware/tools" {
		t.Errorf("software = %v", v.Software)
	}
	n := got["92532"]
	if n.Patchable != "0" {
		t.Errorf("patchable = %q, want 0", n.Patchable)
	}
	if n.Solution != "Refer to the article (https://msrc.microsoft.com/x) and this" {
		t.Errorf("solution links: %q", n.Solution)
	}
}

func TestARefusedKnowledgeBaseRequestIsAnError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, `<SIMPLE_RETURN><RESPONSE><CODE>1965</CODE><TEXT>Too many requests</TEXT></RESPONSE></SIMPLE_RETURN>`)
	}))
	defer srv.Close()
	c := New(srv.URL, "u", "p", "", time.Hour)
	got, err := c.Fixes(context.Background(), []string{"1"})
	if err == nil || !strings.Contains(err.Error(), "1965") || len(got) != 0 {
		t.Errorf("got %v, err %v: want the refusal as an error", got, err)
	}
}

func TestEvidenceIsAskedForOnlyWhenEnabledAndKeptPerHost(t *testing.T) {
	var queries []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		queries = append(queries, r.URL.RawQuery)
		_, _ = fmt.Fprint(w, `<HOST_LIST_VM_DETECTION_OUTPUT><RESPONSE><HOST_LIST>`+
			`<HOST><IP>192.0.2.1</IP><DNS>Host-A.example.com</DNS><DETECTION_LIST><DETECTION><QID>92535</QID>`+
			`<RESULTS><![CDATA[Missing Patch/KB:  KB5143583
File:  %windir%\system32\inetsrv\iisutil.dll
Installed Version:  10.0.19041.5737
Required Version:  10.0.19041.7943]]></RESULTS></DETECTION></DETECTION_LIST></HOST>`+
			`</HOST_LIST></RESPONSE></HOST_LIST_VM_DETECTION_OUTPUT>`)
	}))
	defer srv.Close()
	path := writeCache(t, t.TempDir(), KBCache{"CVE-2026-1": {92535}}, time.Hour)

	c := New(srv.URL, "u", "p", path, 168*time.Hour)
	res, err := c.LookupCVE(context.Background(), "CVE-2026-1")
	if err != nil {
		t.Fatal(err)
	}
	if res.Evidence != nil || strings.Contains(queries[0], "show_results") {
		t.Errorf("evidence off: kept %v, query %s", res.Evidence, queries[0])
	}

	c = New(srv.URL, "u", "p", path, 168*time.Hour)
	c.EnableEvidence()
	res, err = c.LookupCVE(context.Background(), "CVE-2026-1")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(queries[1], "show_results=1") {
		t.Errorf("evidence on: query %s", queries[1])
	}
	e := res.Evidence["host-a.example.com"]["92535"]
	want := "Missing Patch/KB: KB5143583\nFile: %windir%\\system32\\inetsrv\\iisutil.dll\n" +
		"Installed Version: 10.0.19041.5737\nRequired Version: 10.0.19041.7943"
	if e != want {
		t.Errorf("evidence = %q\nwant      %q", e, want)
	}
}

func TestEvidenceIsBounded(t *testing.T) {
	if got := cleanEvidence(strings.Repeat("é", 1000)); len(got) > maxEvidence {
		t.Errorf("evidence is %d bytes, over %d", len(got), maxEvidence)
	}
	if got := cleanEvidence("KB1\x07\x1b[31m \n\n  next"); got != "KB1[31m\nnext" {
		t.Errorf("control characters or blank lines kept: %q", got)
	}
	if got := cleanEvidence("card 4111 1111 1111 1111 on file"); strings.Contains(got, "4111") {
		t.Errorf("a card number survived: %q", got)
	}
}
