package jira

import (
	"encoding/csv"
	"fmt"
	"strings"
	"testing"
	"time"
)

// Evidence in the shapes the scanner returned on 2026-12-17 (synthetic hosts).
const (
	evIIS19041 = "Missing Patch/KB: KB5143583\nFile: %windir%\\system32\\inetsrv\\iisutil.dll\n" +
		"Installed Version: 10.0.19041.5737\nRequired Version: 10.0.19041.7943"
	evIIS14393 = "Missing Patch/KB: KB5143581\nFile: %windir%\\system32\\inetsrv\\iisutil.dll\n" +
		"Installed Version: 10.0.14393.7962\nRequired Version: 10.0.14393.9784"
	evDotNet = "KB5137287 is not installed\n%windir%\\Microsoft.NET\\Framework64\\v4.0.30319\\System.dll Version is 4.8.4803.0"
	evHot    = "Missing HotPatch/KB: KB5087424\nInstalled Version: 10.0.20348.3932\nRequired Version: 10.0.20348.5074\n" +
		"Missing Patch/KB: KB5087545\nFile: %windir%\\system32\\ntoskrnl.exe"
	evVMware = "C:\\Program Files\\VMware\\VMware Tools\\vmtoolsd.exe Version is 12.1.5.39265"
)

func TestMissingKBsReadsEveryShapeTheScannerUses(t *testing.T) {
	for ev, want := range map[string]string{
		evIIS19041: "KB5143583",
		evDotNet:   "KB5137287",
		evHot:      "KB5087424 KB5087545",
		evVMware:   "",
	} {
		if got := strings.Join(MissingKBs(ev), " "); got != want {
			t.Errorf("MissingKBs(%q) = %q, want %q", ev[:20], got, want)
		}
	}
}

func TestEvidenceExampleIsOneShortLine(t *testing.T) {
	for ev, want := range map[string]string{
		evIIS19041: "iisutil.dll 10.0.19041.5737 -> 10.0.19041.7943",
		evDotNet:   "System.dll 4.8.4803.0",
		evVMware:   "vmtoolsd.exe 12.1.5.39265",
		// A table: the header is skipped, the registry key dropped.
		"DisplayName DisplayVersion Key InstallPath Publisher\nJava 8.0.4810.10 HKLM\\SOFTWARE\\Uninstall\\{71024AE4} C:\\Program Files\\Java\\jre1.8.0_481\\ Oracle Corporation": "Java 8.0.4810.10 C:\\Program Files\\Java\\jre1.8.0_481\\ Oracle Corporation",
		"Installed Location Version\nC:\\Program Files\\Java\\jdk-21.0.10 21.0.10":                                                                                                "C:\\Program Files\\Java\\jdk-21.0.10 21.0.10",
		// A path with spaces keeps its whole file name.
		"C:\\Program Files\\Docker\\Docker\\Docker Desktop Installer.exe  Version is  2.5.0.49550": "Docker Desktop Installer.exe 2.5.0.49550",
	} {
		if got := evidenceExample(ev); got != want {
			t.Errorf("evidenceExample(%q) = %q, want %q", ev[:15], got, want)
		}
	}
}

func iisFinding() Finding {
	f := Finding{
		CVE: "CVE-2026-105519", KEV: true, Severity: 5,
		KEVAction:    "Apply mitigations per vendor instructions or discontinue use.",
		QIDs:         []string{"92535", "736651"},
		QIDsDetected: true,
		Hosts:        []string{"a", "b", "c", "d"},
		HostQIDs:     map[string][]string{"a": {"92535"}, "b": {"92535"}, "c": {"92535", "736651"}, "d": {"92535"}},
		Evidence: map[string]map[string]string{
			"a": {"92535": evIIS19041}, "b": {"92535": evIIS19041}, "c": {"92535": evIIS14393},
		},
		Fixes: map[string]Fix{
			"92535": {QID: "92535", Title: "Microsoft IIS Remote Code Execution (OOB)", Patchable: "1",
				Solution: "Customers are advised to refer following articles.\nKB5143583 (https://support.microsoft.com/en-in/help/5143583)\nKB5143581 (https://evil.example/a|b)",
				Refs: []Ref{{ID: "CVE-2026-105519", URL: "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519"},
					{ID: "KB5143599", URL: "https://support.microsoft.com/en-in/help/5143599"}}},
			"736651": {QID: "736651", Title: "Microsoft IIS RCE (CVE-2026-105519)", Patchable: "1",
				Refs: []Ref{{ID: "Advisory | with [pipe]", URL: ""}}},
		},
	}
	f.HostCount = 4
	return f
}

func TestTheDescriptionSaysHowToFixIt(t *testing.T) {
	desc := Description(iisFinding(), time.Now(), "cve-hosts.csv")
	for _, want := range []string{
		"h3. How to fix\n",
		"*CISA required action:* Apply mitigations per vendor instructions or discontinue use.",
		// Most hosts first.
		"*Fix 1 of 2: Microsoft IIS Remote Code Execution (OOB)*  (QID 92535, 4 host(s))",
		"*Fix 2 of 2: Microsoft IIS RCE (CVE-2026-105519)*  (QID 736651, 1 host(s))",
		// Each KB linked where Qualys gave a link; one whose link could break
		// the markup is plain text.
		"||KB||Hosts||Example from one host||\n" +
			"|[KB5143583|https://support.microsoft.com/en-in/help/5143583]|2|iisutil.dll 10.0.19041.5737 -> 10.0.19041.7943|\n" +
			"|KB5143581|1|iisutil.dll 10.0.14393.7962 -> 10.0.14393.9784|",
		// KB references are in the table; the rest stay.
		"Vendor: [CVE-2026-105519|https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519]\n",
		// Windows: the solution's list of every KB is replaced by a note.
		"_Qualys's solution lists the update for every Windows version; the table has the ones our hosts need._",
		// A reference without a link is text, escaped so it cannot break the markup.
		"Vendor: Advisory \\| with \\[pipe\\]",
		"the qid, missing_kb and evidence columns of [^cve-hosts.csv]",
	} {
		if !strings.Contains(desc, want) {
			t.Errorf("description is missing %q:\n%s", want, desc)
		}
	}
	// Before the console query, after the host list line.
	if strings.Index(desc, "How to fix") < strings.Index(desc, "attached as") ||
		strings.Index(desc, "How to fix") > strings.Index(desc, "Closing this ticket") {
		t.Errorf("the fix section is out of place:\n%s", desc)
	}
}

func TestNoFixSectionWithoutDetectedQIDs(t *testing.T) {
	f := iisFinding()
	f.QIDsDetected = false
	if strings.Contains(Description(f, time.Now(), ""), "How to fix") {
		t.Error("a ticket with every mapped QID got fix steps for all of them")
	}
}

func TestUnreadableFixRecordsAreSaidNotHidden(t *testing.T) {
	f := iisFinding()
	f.Fixes, f.Evidence = nil, nil
	desc := Description(f, time.Now(), "")
	if !strings.Contains(desc, "could not be read this run") {
		t.Errorf("missing fix records not mentioned:\n%s", desc)
	}
}

func TestVersionsAreListedWhenNoKBIsNamed(t *testing.T) {
	f := Finding{CVE: "CVE-2023-20867", QIDs: []string{"378578"}, QIDsDetected: true,
		Hosts:    []string{"a", "b", "c"},
		HostQIDs: map[string][]string{"a": {"378578"}, "b": {"378578"}, "c": {"378578"}},
		Evidence: map[string]map[string]string{"a": {"378578": evVMware}, "b": {"378578": evVMware},
			"c": {"378578": "C:\\x\\vmtoolsd.exe Version is 10.3.5.7752"}},
		Fixes: map[string]Fix{"378578": {Title: "VMware Tools Authentication Bypass (VMSA-2023-0013)", Patchable: "0",
			Solution: "update to 12.2.5 {noformat}[x|javascript:y]"}},
	}
	got := FixSection(f, "")
	for _, want := range []string{
		"*VMware Tools Authentication Bypass (VMSA-2023-0013)*  (QID 378578, 3 host(s))",
		"*No vendor patch: mitigate or retire.*",
		"What the scanner found:\n* vmtoolsd.exe 12.1.5.39265 (2 host(s))\n* vmtoolsd.exe 10.3.5.7752 (1 host(s))",
		// Scanner text cannot close the block it is shown in.
		"update to 12.2.5 (noformat)[x|javascript:y]\n{noformat}",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "||KB||") {
		t.Errorf("a KB table with no KBs:\n%s", got)
	}
}

func TestOnlyFiveFixesGetFullBlocks(t *testing.T) {
	f := Finding{CVE: "CVE-2026-1", QIDsDetected: true, HostQIDs: map[string][]string{}, Fixes: map[string]Fix{}}
	for i := 1; i <= 7; i++ {
		q := fmt.Sprint(i)
		f.QIDs = append(f.QIDs, q)
		h := "h" + q
		f.Hosts = append(f.Hosts, h)
		f.HostQIDs[h] = []string{q}
		f.Fixes[q] = Fix{Title: "Title " + q}
	}
	got := FixSection(f, "")
	if n := strings.Count(got, "*Fix "); n != MaxFixesShown {
		t.Errorf("%d full blocks, want %d:\n%s", n, MaxFixesShown, got)
	}
	if !strings.Contains(got, "*2 more QID(s), each in the CSV:*\n* QID 6, 1 host(s): Title 6\n* QID 7, 1 host(s): Title 7\n") {
		t.Errorf("the rest are not listed:\n%s", got)
	}
}

func TestTheCSVHasEachHostsQIDKBAndEvidence(t *testing.T) {
	f := iisFinding()
	f.Evidence["d"] = map[string]string{"92535": "=HYPERLINK(\"http://x\")"}
	raw, err := HostCSV(f)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(strings.NewReader(string(raw))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(rows[0], ",") != "hostname,cve,qid,qid_title,missing_kb,evidence" {
		t.Errorf("header = %v", rows[0])
	}
	if len(rows) != 6 { // header + a, b, c x2, d
		t.Fatalf("%d rows, want 6: %v", len(rows), rows)
	}
	a := rows[1]
	if a[0] != "a" || a[2] != "92535" || a[3] != "Microsoft IIS Remote Code Execution (OOB)" ||
		a[4] != "KB5143583" || !strings.HasPrefix(a[5], "Missing Patch/KB: KB5143583 | File: ") {
		t.Errorf("row a = %q", a)
	}
	if d := rows[5]; d[5] != "'=HYPERLINK(\"http://x\")" {
		t.Errorf("a formula in the evidence was not neutralised: %q", d[5])
	}
}

func TestANewQIDsCommentSaysHowToFixIt(t *testing.T) {
	f := iisFinding()
	prev := stateWith(f.Hosts, []string{"92535"}, true)
	prev.QIDsDetected = true
	d := DiffExposure(prev, f, now)
	if len(d.NewQIDs) != 1 || d.NewQIDs[0] != "736651" {
		t.Fatalf("NewQIDs = %v", d.NewQIDs)
	}
	c := DriftComment(d, f, "x.csv", now)
	if !strings.Contains(c, "*Microsoft IIS RCE (CVE-2026-105519)*  (QID 736651, 1 host(s))") {
		t.Errorf("the comment does not say how to fix the new QID:\n%s", c)
	}
	if strings.Contains(c, "QID 92535,") {
		t.Errorf("the comment repeats the fix the ticket already has:\n%s", c)
	}
}
