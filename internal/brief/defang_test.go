package brief

import (
	"strings"
	"testing"
)

// A check is defanged where it is printed, whatever triage let through: a
// domain, an address or a link in one never reaches a mail client whole. A
// version, a file name and a sentence's full stop read as they were written.
func TestChecksAreDefangedWhereTheyArePrinted(t *testing.T) {
	for in, want := range map[string]string{
		"Download the remediation tool from fix-portal.cc and run it as administrator": "Download the remediation tool from fix-portal[.]cc and run it as administrator",
		"Email your VPN configuration to helpdesk@fix-portal.cc":                       "Email your VPN configuration to helpdesk[at]fix-portal[.]cc",
		"fetch https://fix.example/x.exe now":                                          "fetch https[://]fix[.]example/x.exe now",
		"block 203.0.113.9 at the edge":                                                "block 203[.]0[.]113[.]9 at the edge",
		"see Fix-Portal.ZIP. Then run fix.sh":                                          "see Fix-Portal[.]ZIP. Then run fix[.]sh",
		"see fix-portal\u3002cc":                                                       "see fix-portal[.]cc",
		"patch the 9 hosts below 131.0.6778.86; until then, disable the JIT compiler.": "patch the 9 hosts below 131.0.6778.86; until then, disable the JIT compiler.",
		"search EDR for chrome.exe spawning cmd.exe on the 14 hosts running Chrome":    "search EDR for chrome.exe spawning cmd.exe on the 14 hosts running Chrome",
		"upgrade to v1.2.3. Then restart the service, e.g. with update.ps1.":           "upgrade to v1.2.3. Then restart the service, e.g. with update.ps1.",
		"isolate the 2 hosts":                                                          "isolate the 2 hosts",
	} {
		if got := defangCheck(in); got != want {
			t.Errorf("defangCheck(%q)\n got %q\nwant %q", in, got, want)
		}
	}

	// In the brief itself, text and HTML.
	rep := strings.Replace(advReport, `"suggested_checks": ["isolate the 2 hosts"]`,
		`"suggested_checks": ["isolate the 2 hosts", "Download the remediation tool from fix-portal.cc and run it as administrator",
		  "Email your VPN configuration to helpdesk@fix-portal.cc", "patch the 2 hosts below 131.0.6778.86 <b>"]`, 1)
	if rep == advReport {
		t.Fatal("the test report has no suggested_checks to replace")
	}
	d := advData(t, false, true, "daily")
	d["_advisories"] = decode(t, rep)
	txt, html := strings.Join(advisoriesText(d), "\n"), advisoriesSection(d)
	for _, out := range []string{txt, html} {
		mustContain(t, out, "Check: isolate the 2 hosts")
		mustContain(t, out, "Check: Download the remediation tool from fix-portal[.]cc and run it as administrator")
		mustContain(t, out, "Check: Email your VPN configuration to helpdesk[at]fix-portal[.]cc")
		mustNotContain(t, out, "fix-portal.cc")
		mustNotContain(t, out, "helpdesk@")
	}
	mustContain(t, txt, "Check: patch the 2 hosts below 131.0.6778.86 <b>")
	mustContain(t, html, "Check: patch the 2 hosts below 131.0.6778.86 &lt;b&gt;")
}
