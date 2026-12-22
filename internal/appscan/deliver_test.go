package appscan

import (
	"archive/zip"
	"bytes"
	"hash/crc32"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zany2dmax/cti-agent/internal/emailkit"
)

func deliverOwners(t *testing.T) Owners {
	t.Helper()
	o, _, err := ParseOwners(strings.NewReader(`
id:101 | lead@example.com | watchers=qa@example.com
Name Only App | two@example.com
`))
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func TestBuildDeliveriesHoldsWhatWouldMislead(t *testing.T) {
	fin := time.Date(2026, 11, 2, 3, 0, 0, 0, time.UTC)
	ok := Auth{Record: "login", Status: "Successful"}
	scans := []ScanResult{
		{App: "Good App", AppID: "101", Reference: "was/1.1", Complete: true, Auth: ok, Finished: fin},
		{App: "Name Only App", AppID: "102", Reference: "was/1.2", Complete: true, Finished: fin},
		{App: "Unowned", AppID: "103", Reference: "was/1.3", Complete: true, Finished: fin},
		{App: "Cut Short", AppID: "101", Reference: "was/1.4", Complete: false, Status: "Time Limit Reached"},
		{App: "Login Broke", AppID: "104", Reference: "was/1.5", Complete: true, Auth: Auth{Record: "login", Status: "Failed"}},
		{App: "Dark", AppID: "105", Reference: "was/1.6", Complete: true, HostsScanned: 1},
		{App: "Email Only", Reference: "was/1.7", Complete: true},
		{App: "Sent Already", AppID: "106", Reference: "was/1.8", Complete: true},
		{App: "From The List", AppID: "101", Reference: "was/1.9", Complete: true, NoNotification: true, Started: fin},
		{App: "Unconfirmed", AppID: "107", Reference: "was/1.10", Complete: false, Status: "Finished"},
	}
	done := DeliveredLog{"id:106": {Ref: "was/1.8"}}
	f := BuildDeliveries(scans, deliverOwners(t), done, fin)
	got := map[string]Delivery{}
	for _, d := range f.Deliveries {
		got[d.App] = d
	}
	if _, ok := got["Sent Already"]; ok {
		t.Error("a scan in the delivered log was planned again")
	}
	for app, want := range map[string]string{
		"Good App": "", "Name Only App": "", "Unowned": "no owner",
		"Cut Short": "not counted as complete: Time Limit", "Login Broke": "login failed", "Dark": "no host answered",
		"Email Only":  "no web app id",
		"Unconfirmed": "no matching run was found in the Qualys scan list",
	} {
		d, ok := got[app]
		if !ok {
			t.Errorf("%s: not planned", app)
			continue
		}
		if (want == "") != (d.Hold == "") || !strings.Contains(d.Hold, want) {
			t.Errorf("%s: hold %q, want %q", app, d.Hold, want)
		}
	}
	if !got["Email Only"].Retry || got["Cut Short"].Retry {
		t.Error("only a hold that may clear by itself is retried")
	}
	if d := got["From The List"]; !d.LaunchOnly || !d.Finished.Equal(fin) {
		t.Errorf("a scan known only from the list has no date: %+v", d)
	}
	if got["Good App"].AuthLabel != "authenticated scan" {
		t.Errorf("auth label %q", got["Good App"].AuthLabel)
	}
}

func TestCommitDelivered(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sent.json")
	now := time.Date(2026, 11, 3, 7, 15, 0, 0, time.UTC)
	n, bad, err := CommitDelivered(p, strings.NewReader("id:1\twas/1.1\tsent\nbroken line\nid:2\twas/2.1\theld: x\n"), now)
	if err != nil || n != 2 || len(bad) != 1 {
		t.Fatalf("n %d bad %v err %v", n, bad, err)
	}
	if _, _, err := CommitDelivered(p, strings.NewReader("id:1\twas/1.2\tsent\n"), now); err != nil {
		t.Fatal(err)
	}
	l, err := LoadDeliveredLog(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(l) != 2 || l["id:1"].Ref != "was/1.2" || l["id:2"].Status != "held: x" {
		t.Errorf("log %+v", l)
	}
}

func zipOf(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for name, body := range files {
		f, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

const reportWithSession = `<html><body><pre>GET /account?sid=abc123 HTTP/1.1
Cookie: SESSION=live-session-value
Authorization: Bearer live-token
</pre><p>Set-Cookie: other=also-live</p></body></html>`

func TestRedactReportSingleHTML(t *testing.T) {
	name, body, err := RedactReport(zipOf(t, map[string]string{"report.html": reportWithSession}))
	if err != nil {
		t.Fatal(err)
	}
	if name != "report.html" {
		t.Errorf("name %q", name)
	}
	for _, leak := range []string{"live-session-value", "live-token", "also-live", "abc123"} {
		if strings.Contains(string(body), leak) {
			t.Errorf("%s survived redaction:\n%s", leak, body)
		}
	}
}

func TestRedactReportRezipsAndDropsUnknown(t *testing.T) {
	name, body, err := RedactReport(zipOf(t, map[string]string{
		"report.html": reportWithSession, "img/chart.png": "\x89PNG", "evidence.bin": "Cookie: x=1",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if name != "report.zip" || !IsZip(body) {
		t.Fatalf("name %q zip %v", name, IsZip(body))
	}
	zr, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range zr.File {
		names = append(names, f.Name)
	}
	if strings.Join(names, ",") != "report.html,img/chart.png" && strings.Join(names, ",") != "img/chart.png,report.html" {
		t.Errorf("entries %v - an unknown file must be left out", names)
	}
}

func TestRedactReportRefuses(t *testing.T) {
	for name, z := range map[string][]byte{
		"not a zip": []byte("<html></html>"),
		"no html":   zipOf(t, map[string]string{"a.png": "x"}),
		"zip slip":  zipOf(t, map[string]string{"../evil.html": "x"}),
		"absolute":  zipOf(t, map[string]string{"/etc/evil.html": "x"}),
	} {
		if _, _, err := RedactReport(z); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestRenderOwnerMail(t *testing.T) {
	t.Setenv("FLEET_ORG", "CR Agent Fleet")
	d := Delivery{App: `<script>Shop</script>`, Finished: time.Date(2026, 11, 2, 12, 0, 0, 0, time.UTC),
		AuthLabel: "unauthenticated scan", Open: Counts{Urgent: 2, Medium: 1}, ScanCounts: Counts{Crit: 1}}
	m := RenderOwnerMail(d, "shop-scan-report-2026-11-02.html", "")
	if strings.Contains(m.HTML, "<script>") {
		t.Error("application name not escaped")
	}
	for _, want := range []string{"2 Urgent, 1 Medium", "1 Critical", "need no login", "shop-scan-report-2026-11-02.html", "do not forward"} {
		if !strings.Contains(m.HTML, want) {
			t.Errorf("missing %q", want)
		}
	}
	if !strings.HasPrefix(m.Subject, "CR Web Application Scan Results: <script>Shop</script>") {
		t.Errorf("subject %q", m.Subject)
	}
	m = RenderOwnerMail(Delivery{App: "Listed", NoNotice: true, LaunchOnly: true,
		Finished: time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)}, "r.html", "")
	if !strings.Contains(m.HTML, "started on") || !strings.Contains(m.Subject, "2026") {
		t.Errorf("launch-only date: %q\n%s", m.Subject, m.HTML)
	}
	m = RenderOwnerMail(Delivery{App: "Big", NoNotice: true}, "", "it is 4.1 MB, over the 3 MB email limit")
	if strings.Contains(m.Subject, "0001") || strings.Contains(m.HTML, "0001") || !strings.Contains(m.HTML, "finished recently") {
		t.Errorf("zero date rendered: %q\n%s", m.Subject, m.HTML)
	}
	if !strings.Contains(m.HTML, "not attached: it is 4.1 MB") || strings.Contains(m.HTML, "Open findings") {
		t.Errorf("too-large mail:\n%s", m.HTML)
	}
}

// A scan Qualys sent no notice for is known only from its scan list, which
// has no counts. The report's own findings do: the email's tiles come from
// them, the same numbers as the attachment's summary (one on 15 Nov 2026
// went out with no tiles at all).
func TestAScanWithNoNoticeGetsItsTilesFromTheReportsFindings(t *testing.T) {
	t.Setenv("FLEET_ORG", "CR Agent Fleet")
	fs := []Finding{
		{ID: "1", Severity: 5}, {ID: "2", Severity: 3, Kind: "VULNERABILITY"},
		{ID: "3", Severity: 3}, {ID: "4", Severity: 4, Ignored: true},
		{ID: "5", Severity: 5, Kind: "SENSITIVE_CONTENT"}, {ID: "6", Severity: 2, Kind: "INFORMATION_GATHERED"},
	}
	if got, want := OpenVulnCounts(fs), (Counts{Urgent: 1, Serious: 2}); got != want {
		t.Fatalf("OpenVulnCounts = %+v, want %+v", got, want)
	}
	d := Delivery{App: "Listed", NoNotice: true, LaunchOnly: true, AuthLabel: "unauthenticated scan",
		Finished: time.Date(2026, 11, 15, 12, 0, 0, 0, time.UTC)}
	d.Open, d.OpenFromAPI = OpenVulnCounts(fs), true
	h := RenderOwnerMail(d, "r.html", "").HTML
	for _, want := range []string{"Open findings in the application:</b> 1 Urgent, 2 Serious", "sent no summary of this scan"} {
		if !strings.Contains(h, want) {
			t.Errorf("missing %q:\n%s", want, h)
		}
	}
	if strings.Contains(h, "Found by this scan") || strings.Contains(h, "first scan") {
		t.Errorf("claims to know what this one scan found:\n%s", h)
	}
}

func TestTheOwnerMailLooksLikeTheFleetsOtherEmails(t *testing.T) {
	t.Setenv("FLEET_ORG", "CR")
	t.Setenv("FLEET_ATTRIBUTION", "")
	t.Setenv("FLEET_REPO_URL", "")
	d := Delivery{App: "Shop", Finished: time.Date(2026, 11, 2, 12, 0, 0, 0, time.UTC),
		AuthLabel: "authenticated scan", Open: Counts{Urgent: 2, Medium: 1}, ScanCounts: Counts{Crit: 1}}
	h := RenderOwnerMail(d, "r.html", "").HTML
	for _, want := range []string{
		"background:" + emailkit.Navy, // the navy header band
		">CR</div>",                   // the org label in it
		"CR Web Application Scan Results",
		"max-width:640px", "background:" + emailkit.PageBG, // the same card on the same page
		"border-left:4px solid " + emailkit.Red.Fg, // red lead: something is Urgent
		"URGENT", "CRITICAL", "SERIOUS", "MEDIUM", "MINIMAL", // the severity tiles
		(&report{org: "CR"}).credit(), // the fallback credit
	} {
		if !strings.Contains(h, want) {
			t.Errorf("owner mail lacks %q", want)
		}
	}
	// Lead colour follows the worst band.
	d.Open = Counts{Crit: 1}
	if h := RenderOwnerMail(d, "r.html", "").HTML; !strings.Contains(h, "border-left:4px solid "+emailkit.Amber.Fg) {
		t.Error("Critical should lead amber")
	}
	d.Open = Counts{}
	if h := RenderOwnerMail(d, "r.html", "").HTML; !strings.Contains(h, "border-left:4px solid "+emailkit.Green.Fg) {
		t.Error("a clean scan should lead green")
	}
}

func TestTheOwnerMailCarriesTheFleetAttribution(t *testing.T) {
	t.Setenv("FLEET_ORG", "CR")
	t.Setenv("FLEET_REPO_URL", "")
	t.Setenv("FLEET_ATTRIBUTION", "")
	fallback := (&report{org: "CR"}).credit()
	t.Setenv("FLEET_ATTRIBUTION", "Sent by the CR Claude Code agent fleet <3")
	h := RenderOwnerMail(Delivery{App: "Shop", NoNotice: true}, "r.html", "").HTML
	if !strings.Contains(h, "Sent by the CR Claude Code agent fleet &lt;3") {
		t.Errorf("attribution missing or unescaped:\n%s", h)
	}
	if fallback == "" || strings.Contains(h, fallback) {
		t.Error("the fallback line must give way to FLEET_ATTRIBUTION")
	}

	t.Setenv("FLEET_REPO_URL", "https://example.test/fleet")
	if h := RenderOwnerMail(Delivery{App: "Shop", NoNotice: true}, "r.html", "").HTML; !strings.Contains(h, `href="https://example.test/fleet"`) {
		t.Error("a configured FLEET_REPO_URL should link the credit")
	}
}

func TestAReopenedFindingIsOpenInTheOwnerEmail(t *testing.T) {
	// A real notice's counts, 9 November 2026: Urgent "0 New, 1 Reopened,
	// 0 Active", Medium "0 New, 8 Reopened, 9 Active". The tiles read
	// 0 Urgent / 9 Medium above "Found by this scan: 1 Urgent, 17 Medium",
	// because they counted Active alone. A finding that came back is open.
	fin := time.Date(2026, 11, 9, 23, 46, 0, 0, time.UTC)
	s := ScanResult{App: "Good App", AppID: "101", Reference: "was/1.1",
		Complete: true, Finished: fin, ScanCounts: Counts{Urgent: 1, Medium: 17},
		AppState: Lifecycle{
			Reopened: Counts{Urgent: 1, Medium: 8},
			Active:   Counts{Medium: 9},
			Fixed:    Counts{Urgent: 1, Crit: 1, Serious: 93, Medium: 13, Minimal: 5},
		}}
	f := BuildDeliveries([]ScanResult{s}, deliverOwners(t), DeliveredLog{}, fin)
	if len(f.Deliveries) != 1 {
		t.Fatalf("deliveries: %+v", f.Deliveries)
	}
	d := f.Deliveries[0]
	if want := (Counts{Urgent: 1, Medium: 17}); d.Open != want {
		t.Errorf("open = %+v, want %+v (New + Reopened + Active)", d.Open, want)
	}
	if got := (Lifecycle{New: Counts{Crit: 2}, Reopened: Counts{Crit: 1}, Active: Counts{Crit: 3},
		Fixed: Counts{Crit: 9}, Ignored: Counts{Crit: 4}}).Open(); got.Crit != 6 {
		t.Errorf("Open() = %d Critical, want 6: Fixed and Ignored are not open", got.Crit)
	}
}

func TestOwnerMailNamesTheURLScanned(t *testing.T) {
	m := RenderOwnerMail(Delivery{App: "Shop", URL: "https://shop.example.com"}, "shop.html", "")
	if !strings.Contains(m.HTML, "https://shop.example.com") {
		t.Error("the email does not say which address was scanned")
	}
	if m2 := RenderOwnerMail(Delivery{App: "Shop"}, "shop.html", ""); strings.Contains(m2.HTML, " at <code") {
		t.Error("an empty URL left a dangling 'at'")
	}
}

func TestTheScanResultsTitleTakesTheOrganisationWithoutTheProductName(t *testing.T) {
	for in, want := range map[string]string{
		"CR Agent Fleet": "CR Web Application Scan Results",
		"CR":             "CR Web Application Scan Results",
		"Security":       "Security Web Application Scan Results",
		"Agent Fleet":    "Web Application Scan Results",
		"":               "Web Application Scan Results",
	} {
		if got := scanResultsTitle(in); got != want {
			t.Errorf("scanResultsTitle(%q) = %q, want %q", in, got, want)
		}
	}
}

// WriteReport is the only way a report reaches the disk, and it writes the
// redacted copy: the scan session in the scanner's archive is never written.
func TestWriteReportWritesOnlyTheRedactedReport(t *testing.T) {
	dir := t.TempDir()
	r, err := WriteReport(dir, "id:5", Report{Provider: "qualys-was", AppID: "5", App: "Shop",
		Body: zipOf(t, map[string]string{"report.html": reportWithSession})})
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, r.File))
	if err != nil {
		t.Fatal(err)
	}
	name, text, err := RedactReport(b)
	if err != nil || name != "report.html" {
		t.Fatalf("the written report is not a zip of the report: %q %v", name, err)
	}
	for _, live := range []string{"live-session-value", "live-token", "also-live", "abc123"} {
		if bytes.Contains(b, []byte(live)) || strings.Contains(string(text), live) {
			t.Errorf("%s was written", live)
		}
	}
	if r.Bytes != len(b) {
		t.Errorf("the manifest says %d bytes, the file has %d", r.Bytes, len(b))
	}
}

// An entry that declares a size near 2^63 is refused: added up as a signed
// number it would wrap negative and slip past the total's limit.
func TestAHugeDeclaredSizeIsRefused(t *testing.T) {
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	fw, err := w.CreateRaw(&zip.FileHeader{Name: "report.html", Method: zip.Store,
		UncompressedSize64: 1 << 63, CompressedSize64: 4, CRC32: crc32.ChecksumIEEE([]byte("<p/>"))})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write([]byte("<p/>")); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := RedactReport(buf.Bytes()); err == nil || !strings.Contains(err.Error(), "unzips to over") {
		t.Fatalf("a 2^63-byte entry was accepted: %v", err)
	}
}

// From the review of the staging change: shapes a scan session can take in
// the scanner's archive that redaction must still catch.
func TestTheReportsOtherShapesAreRedactedOrRefused(t *testing.T) {
	// SVG is text: kept, and redacted like the HTML.
	_, body, err := RedactReport(zipOf(t, map[string]string{"report.html": "<p>ok</p>",
		"chart.svg": "<svg><text>Cookie: sid=SVGSESSION</text></svg>"}))
	if err != nil || bytes.Contains(body, []byte("SVGSESSION")) {
		t.Errorf("the SVG kept its session (err %v)", err)
	}
	// A header name and its value in two table cells, the name with a colon.
	got := Redact(`<tr><td>Cookie:</td><td>JSESSIONID=CELLSESSION</td></tr>`)
	if strings.Contains(got, "CELLSESSION") {
		t.Errorf("a header split across cells kept its value: %s", got)
	}
	// Text in an encoding the expressions cannot read is refused, not passed.
	utf16 := []byte{0xff, 0xfe}
	for _, r := range "Cookie: sid=WIDESESSION" {
		utf16 = append(utf16, byte(r), 0)
	}
	if _, _, err := RedactReport(zipOf(t, map[string]string{"report.html": string(utf16)})); err == nil ||
		!strings.Contains(err.Error(), "not UTF-8") {
		t.Errorf("a UTF-16 report was accepted: %v", err)
	}
}

// A report written before WriteReport redacted (a killed run's leftover) is
// redacted again when it is loaded to be attached.
func TestLoadReportRedactsWhatItLoads(t *testing.T) {
	dir := t.TempDir()
	raw := zipOf(t, map[string]string{"report.html": reportWithSession})
	if err := os.WriteFile(filepath.Join(dir, ReportFile("id:9")), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	m := ReportsManifest{Provider: "qualys-was", Reports: map[string]Report{
		"id:9": {Provider: "qualys-was", AppID: "9", App: "Old", File: ReportFile("id:9"), Bytes: len(raw)}}}
	if err := WriteManifest(dir, m); err != nil {
		t.Fatal(err)
	}
	r, ok, err := LoadReport(dir, "id:9", "9")
	if err != nil || !ok {
		t.Fatalf("load: %v %v", ok, err)
	}
	_, text, err := RedactReport(r.Body)
	if err != nil {
		t.Fatal(err)
	}
	for _, live := range []string{"live-session-value", "live-token", "also-live"} {
		if bytes.Contains(r.Body, []byte(live)) || strings.Contains(string(text), live) {
			t.Errorf("%s would be attached", live)
		}
	}
	if r.Bytes != len(r.Body) {
		t.Errorf("Bytes %d for %d", r.Bytes, len(r.Body))
	}
}
