package qualys

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const kbXML = `<?xml version="1.0" encoding="UTF-8"?>
<KNOWLEDGE_BASE_VULN_LIST_OUTPUT>
  <RESPONSE>
    <VULN_LIST>
      <VULN>
        <QID>92272</QID>
        <TITLE>Google Chrome Prior to 131.0
          Multiple Vulnerabilities</TITLE>
        <CVE_LIST>
          <CVE><ID>CVE-2026-83549</ID></CVE>
          <CVE><ID>cve-2026-83548</ID></CVE>
        </CVE_LIST>
      </VULN>
      <VULN>
        <QID>92275</QID>
        <CVE_LIST>
          <CVE><ID>CVE-2026-83549</ID></CVE>
        </CVE_LIST>
      </VULN>
      <VULN>
        <QID>0</QID>
        <CVE_LIST><CVE><ID>CVE-2026-00001</ID></CVE></CVE_LIST>
      </VULN>
      <VULN>
        <QID>555</QID>
        <CVE_LIST><CVE><ID>  </ID></CVE></CVE_LIST>
      </VULN>
    </VULN_LIST>
  </RESPONSE>
</KNOWLEDGE_BASE_VULN_LIST_OUTPUT>`

func TestParseKB(t *testing.T) {
	got, err := parseKB([]byte(kbXML))
	if err != nil {
		t.Fatalf("parseKB: %v", err)
	}
	// Two QIDs map to the same CVE, and they must be merged, sorted, deduped.
	if q := got["CVE-2026-83549"]; len(q) != 2 || q[0] != 92272 || q[1] != 92275 {
		t.Errorf("CVE-2026-83549 -> %v, want [92272 92275]", q)
	}
	// Lowercase IDs in the feed must normalize.
	if q := got["CVE-2026-83548"]; len(q) != 1 || q[0] != 92272 {
		t.Errorf("lowercase CVE was not normalized: %v", q)
	}
	// QID 0 and blank CVE IDs are junk and must be dropped.
	if _, ok := got["CVE-2026-00001"]; ok {
		t.Error("a vuln with QID 0 should not produce a mapping")
	}
	if len(got) != 2 {
		t.Errorf("got %d CVE keys, want 2: %v", len(got), got)
	}
}

func TestParseKBRejectsGarbage(t *testing.T) {
	if _, err := parseKB([]byte("<html>not xml at all")); err == nil {
		t.Error("expected an error on unparseable XML")
	}
}

func TestFormatAge(t *testing.T) {
	cases := []struct {
		d    time.Duration
		want string
	}{
		{0, "0h"},
		{-time.Hour, "0h"},
		{90 * time.Minute, "2h"},
		{47 * time.Hour, "47h"},
		{72 * time.Hour, "3d"},
		{24 * 90 * time.Hour, "90d"},
	}
	for _, tc := range cases {
		if got := formatAge(tc.d); got != tc.want {
			t.Errorf("formatAge(%v) = %q, want %q", tc.d, got, tc.want)
		}
	}
}

// writeCache puts a cache on disk and backdates its mtime.
func writeCache(t *testing.T, dir string, cache KBCache, age time.Duration) string {
	t.Helper()
	path := filepath.Join(dir, "kb.json")
	b, err := json.Marshal(cache)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	when := time.Now().Add(-age)
	if err := os.Chtimes(path, when, when); err != nil {
		t.Fatal(err)
	}
	// A titles sidecar, as every cache written since titles were added has.
	// Without one the load does a full rebuild to create it (tested below).
	if err := os.WriteFile(titlesPath(path), []byte(`{"111":"Example Product Title"}`), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestFreshCacheIsUsedWithoutAnyNetworkCall(t *testing.T) {
	var called bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	dir := t.TempDir()
	path := writeCache(t, dir, KBCache{"CVE-2026-1": {111}}, 2*time.Hour)
	c := New(srv.URL, "u", "p", path, 168*time.Hour)

	cache, err := c.LoadOrBuildKBCache(context.Background(), path)
	if err != nil {
		t.Fatalf("LoadOrBuildKBCache: %v", err)
	}
	if called {
		t.Error("a fresh cache must not trigger any Qualys request")
	}
	if len(cache["CVE-2026-1"]) != 1 {
		t.Errorf("cache not loaded: %v", cache)
	}
	if c.kbStale {
		t.Error("a fresh cache must not be marked stale")
	}
}

func TestCacheIsMemoizedAcrossLookups(t *testing.T) {
	dir := t.TempDir()
	path := writeCache(t, dir, KBCache{"CVE-2026-1": {111}}, time.Hour)
	c := New("http://127.0.0.1:1", "u", "p", path, 168*time.Hour)

	first, err := c.LoadOrBuildKBCache(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	// Delete the file: a second call must not re-read it.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	second, err := c.LoadOrBuildKBCache(context.Background(), path)
	if err != nil {
		t.Fatalf("second call should have used the memoized cache: %v", err)
	}
	if len(second) != len(first) {
		t.Error("memoized cache differs from the first load")
	}
}

func TestStaleCacheRefreshesFromQualys(t *testing.T) {
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Query().Get("last_modified_after"))
		w.Header().Set("Content-Type", "text/xml")
		_, _ = w.Write([]byte(kbXML))
	}))
	defer srv.Close()

	dir := t.TempDir()
	// Old cache that knows nothing about the CVEs in kbXML - exactly the
	// situation that produced false UNKNOWNs.
	path := writeCache(t, dir, KBCache{"CVE-2020-1": {1}}, 30*24*time.Hour)
	c := New(srv.URL, "u", "p", path, 168*time.Hour)

	cache, err := c.LoadOrBuildKBCache(context.Background(), path)
	if err != nil {
		t.Fatalf("LoadOrBuildKBCache: %v", err)
	}
	if len(paths) == 0 || paths[0] == "" {
		t.Error("incremental refresh should send last_modified_after")
	}
	if _, ok := cache["CVE-2026-83549"]; !ok {
		t.Error("refresh did not merge in the newer CVE mapping")
	}
	if _, ok := cache["CVE-2020-1"]; !ok {
		t.Error("refresh dropped an existing mapping instead of merging")
	}
	if c.kbStale {
		t.Error("a successfully refreshed cache must not be marked stale")
	}

	// The refreshed cache must be persisted, or every run re-downloads.
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var onDisk KBCache
	if err := json.Unmarshal(b, &onDisk); err != nil {
		t.Fatalf("cache on disk is not valid JSON: %v", err)
	}
	if _, ok := onDisk["CVE-2026-83549"]; !ok {
		t.Error("refreshed mapping was not written to disk")
	}
}

func TestStaleCacheWithQualysDownIsMarkedUnverified(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	dir := t.TempDir()
	path := writeCache(t, dir, KBCache{"CVE-2020-1": {1}}, 60*24*time.Hour)
	c := New(srv.URL, "u", "p", path, 168*time.Hour)

	// The run must continue rather than fail outright...
	cache, err := c.LoadOrBuildKBCache(context.Background(), path)
	if err != nil {
		t.Fatalf("a stale cache with Qualys down should still return: %v", err)
	}
	if len(cache) != 1 {
		t.Errorf("expected the stale cache to be returned, got %v", cache)
	}
	// ...but it must be flagged, so results are not read as clean.
	if !c.kbStale {
		t.Fatal("cache should be marked stale when refresh and rebuild both fail")
	}

	// And that flag must reach the human-readable Reason.
	res, err := c.LookupCVE(context.Background(), "CVE-2026-83549")
	if err != nil {
		t.Fatalf("LookupCVE: %v", err)
	}
	if res.Status != "UNKNOWN" {
		t.Errorf("status = %q, want UNKNOWN", res.Status)
	}
	for _, want := range []string{"UNVERIFIED", "not confirmed absent"} {
		if !strings.Contains(res.Reason, want) {
			t.Errorf("Reason should contain %q, got: %s", want, res.Reason)
		}
	}
	if res.Source != "qualys" {
		t.Errorf("Source = %q, want qualys", res.Source)
	}
}

func TestFreshCacheMissSaysNoMappingNotUnverified(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	dir := t.TempDir()
	path := writeCache(t, dir, KBCache{"CVE-2020-1": {1}}, time.Hour)
	c := New(srv.URL, "u", "p", path, 168*time.Hour)

	res, err := c.LookupCVE(context.Background(), "CVE-2026-99999")
	if err != nil {
		t.Fatalf("LookupCVE: %v", err)
	}
	// A genuinely absent mapping in a current cache is a real finding and
	// must NOT be dressed up as a coverage gap.
	if strings.Contains(res.Reason, "UNVERIFIED") {
		t.Errorf("a fresh cache miss should not claim unverified coverage: %s", res.Reason)
	}
	if !strings.Contains(res.Reason, "No Qualys KnowledgeBase") {
		t.Errorf("unexpected reason: %s", res.Reason)
	}
}

func TestMissingCacheIsBuilt(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(kbXML))
	}))
	defer srv.Close()

	path := filepath.Join(t.TempDir(), "kb.json")
	c := New(srv.URL, "u", "p", path, 168*time.Hour)

	cache, err := c.LoadOrBuildKBCache(context.Background(), path)
	if err != nil {
		t.Fatalf("LoadOrBuildKBCache: %v", err)
	}
	if _, ok := cache["CVE-2026-83549"]; !ok {
		t.Error("built cache is missing an expected mapping")
	}
	if _, err := os.Stat(path); err != nil {
		t.Errorf("cache was not written: %v", err)
	}
}

func TestWriteKBCacheIsAtomicAndPrivate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "kb.json")
	if err := writeKBCache(path, KBCache{"CVE-2026-1": {1}}); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("cache mode is %#o, want 0600", perm)
	}
	// The temp file used for the atomic rename must not be left behind.
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Error("temp file was not cleaned up by the rename")
	}
}

func TestUnreadableCacheTriggersRebuild(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(kbXML))
	}))
	defer srv.Close()

	dir := t.TempDir()
	path := filepath.Join(dir, "kb.json")
	// A truncated cache must not be trusted as "no mappings for anything".
	if err := os.WriteFile(path, []byte(`{"CVE-2026-1": [1`), 0600); err != nil {
		t.Fatal(err)
	}
	c := New(srv.URL, "u", "p", path, 168*time.Hour)

	cache, err := c.LoadOrBuildKBCache(context.Background(), path)
	if err != nil {
		t.Fatalf("LoadOrBuildKBCache: %v", err)
	}
	if _, ok := cache["CVE-2026-83549"]; !ok {
		t.Error("a corrupt cache should have been rebuilt from Qualys")
	}
}

// The guard that makes an API version migration survivable.
//
// Go's XML decoder returns an empty struct and a NIL ERROR for a document
// whose element names it cannot match, so a renamed schema produces a
// successful-looking rebuild of nothing. Without this check that empty result
// is written over a good cache, and every CVE afterwards reports "no mapping"
// rather than "coverage unverified" - wrong, and reassuring.
func TestARebuildThatMatchedNothingCannotReplaceAGoodCache(t *testing.T) {
	existing := KBCache{}
	for i := 0; i < 1000; i++ {
		existing[fmt.Sprintf("CVE-2026-%05d", i)] = []int{i}
	}

	cases := []struct {
		name    string
		fresh   KBCache
		wantErr bool
		because string
	}{
		{"empty - the renamed-schema case", KBCache{}, true,
			"parseKB matched nothing and returned no error"},
		{"nil", nil, true, "same thing by another route"},
		{"a tenth of the previous", subset(existing, 100), true,
			"a partial parse, not a real contraction"},
		{"just under half", subset(existing, 499), true,
			"the boundary has to bite"},
		{"exactly half", subset(existing, 500), false,
			"at the threshold, allowed"},
		{"the same size", subset(existing, 1000), false, "a normal rebuild"},
		{"larger, as the KB usually is", grow(existing, 1200), false,
			"Qualys adds signatures; growth is the normal case"},
	}
	for _, c := range cases {
		err := checkPlausibleRebuild(existing, c.fresh)
		if c.wantErr && err == nil {
			t.Errorf("%s: accepted %d mappings over %d, want refusal (%s)",
				c.name, len(c.fresh), len(existing), c.because)
		}
		if !c.wantErr && err != nil {
			t.Errorf("%s: refused %d mappings over %d: %v (%s)",
				c.name, len(c.fresh), len(existing), err, c.because)
		}
	}
}

// A first build has nothing to compare against, but zero is still zero.
func TestAFirstBuildOfNothingIsStillRefused(t *testing.T) {
	if err := checkPlausibleRebuild(nil, KBCache{}); err == nil {
		t.Error("an empty first build must be refused - there is no cache to " +
			"fall back on, so writing it would make every CVE unmappable")
	}
	if err := checkPlausibleRebuild(nil, KBCache{"CVE-2026-1": {1}}); err != nil {
		t.Errorf("a small but real first build is legitimate: %v", err)
	}
}

// The refusal has to say what it saw. An operator mid-migration needs the two
// numbers to tell "Qualys changed the schema" from "our credentials lost
// entitlement to half the KnowledgeBase".
func TestTheRefusalNamesBothCounts(t *testing.T) {
	existing := KBCache{}
	for i := 0; i < 200; i++ {
		existing[fmt.Sprintf("CVE-2026-%05d", i)] = []int{i}
	}
	err := checkPlausibleRebuild(existing, subset(existing, 10))
	if err == nil {
		t.Fatal("expected a refusal")
	}
	for _, want := range []string{"10", "200"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("refusal %q does not mention %q", err, want)
		}
	}
	empty := checkPlausibleRebuild(existing, KBCache{})
	if empty == nil || !strings.Contains(empty.Error(), "element names") {
		t.Errorf("an empty parse should name the likely cause, got %v", empty)
	}
}

func subset(src KBCache, n int) KBCache {
	out := KBCache{}
	i := 0
	for k, v := range src {
		if i >= n {
			break
		}
		out[k] = v
		i++
	}
	return out
}

func grow(src KBCache, n int) KBCache {
	out := KBCache{}
	for k, v := range src {
		out[k] = v
	}
	for i := len(out); i < n; i++ {
		out[fmt.Sprintf("CVE-2027-%05d", i)] = []int{i}
	}
	return out
}

func TestParseKBKeepsTitlesOfQIDsWithACVE(t *testing.T) {
	_, titles, err := parseKBFull([]byte(kbXML))
	if err != nil {
		t.Fatal(err)
	}
	if got := titles[92272]; got != "Google Chrome Prior to 131.0 Multiple Vulnerabilities" {
		t.Errorf("title = %q (whitespace should be collapsed)", got)
	}
	if _, ok := titles[92275]; ok {
		t.Error("a QID with no TITLE got one")
	}
}

// A cache from before titles existed has no sidecar. The next load does one
// FULL rebuild, not an incremental top-up, so every QID gets its title; a
// partial sidecar would stop the rebuild from ever happening.
func TestACacheWithoutTitlesIsRebuiltOnceInFull(t *testing.T) {
	var incremental bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("last_modified_after") != "" {
			incremental = true
		}
		w.Header().Set("Content-Type", "text/xml")
		_, _ = w.Write([]byte(kbXML))
	}))
	defer srv.Close()

	dir := t.TempDir()
	path := writeCache(t, dir, KBCache{"CVE-2026-83549": {92272}}, time.Hour)
	if err := os.Remove(titlesPath(path)); err != nil {
		t.Fatal(err)
	}
	c := New(srv.URL, "u", "p", path, 168*time.Hour)
	if _, err := c.LoadOrBuildKBCache(context.Background(), path); err != nil {
		t.Fatal(err)
	}
	if incremental {
		t.Error("the titles rebuild must be a full download, not an incremental one")
	}
	if got := loadKBTitles(titlesPath(path)); got[92272] == "" {
		t.Errorf("titles sidecar not written: %v", got)
	}
	if got := c.titlesFor([]int{92275, 92272, 92272}); len(got) != 1 || !strings.HasPrefix(got[0], "Google Chrome") {
		t.Errorf("titlesFor = %q", got)
	}
}

func TestAFailedTitlesRebuildKeepsAFreshCacheFresh(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	dir := t.TempDir()
	path := writeCache(t, dir, KBCache{"CVE-2026-1": {111}}, time.Hour)
	if err := os.Remove(titlesPath(path)); err != nil {
		t.Fatal(err)
	}
	c := New(srv.URL, "u", "p", path, 168*time.Hour)
	cache, err := c.LoadOrBuildKBCache(context.Background(), path)
	if err != nil {
		t.Fatalf("a titles rebuild failure must not fail the load: %v", err)
	}
	if len(cache["CVE-2026-1"]) != 1 || c.kbStale {
		t.Errorf("cache = %v, stale = %v: want the fresh cache, not stale", cache, c.kbStale)
	}
}

func TestTitlesAreCappedPerCVE(t *testing.T) {
	c := &Client{kbTitles: KBTitles{}}
	var qids []int
	for q := 1; q <= maxTitlesPerCVE+2; q++ {
		c.kbTitles[q] = fmt.Sprintf("t%d", q)
		qids = append(qids, q)
	}
	if got := c.titlesFor(qids); len(got) != maxTitlesPerCVE {
		t.Errorf("titlesFor = %q", got)
	}
}

// CR-26125: the lowest-numbered QIDs were Amazon Linux advisories with no
// hosts here, and they named a Java runtime CVE on Windows and Linux. The
// titles come from the QIDs with detections, most hosts first.
func TestTitlesComeFromTheQIDsOnOurHosts(t *testing.T) {
	c := &Client{kbTitles: KBTitles{
		364736:  "Amazon Linux Security Advisory for java-17-amazon-corretto : ALAS2026-1",
		364750:  "Amazon Linux Security Advisory for java-21-amazon-corretto : ALAS2026-2",
		389494:  "Oracle Enterprise Linux Security Update for java-21-openjdk (ELSA-2026-1)",
		6057627: "Oracle Java SE Critical Patch Update - October 2026",
		6301130: "Amazon Corretto Multiple Vulnerabilities (Windows)",
	}}
	qids := []int{364736, 364750, 389494, 6057627, 6301130}
	hosts := map[int]int{6057627: 180, 6301130: 61, 389494: 2}
	got := c.titlesByHosts(qids, func(q int) int { return hosts[q] })
	want := []string{c.kbTitles[6057627], c.kbTitles[6301130], c.kbTitles[389494]}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("titles = %q, want the detected QIDs, most hosts first: %q", got, want)
	}
	// Nothing detected (NOT_PRESENT): every QID's title, in QID order.
	got = c.titlesByHosts(qids, func(int) int { return 0 })
	if len(got) != 5 || got[0] != c.kbTitles[364736] {
		t.Errorf("no detections: titles = %q", got)
	}
}

// CR-26369: one host with a kernel bug got a ticket naming ~250 QIDs, every
// QID the KnowledgeBase maps to the CVE. The lookup now also says which QIDs
// are on our hosts, and which host has which.
func TestOnlyDetectedQIDsAreNamedAndEachHostKeepsItsOwn(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		det := func(q int) string {
			return fmt.Sprintf(`<DETECTION><QID>%d</QID><QDS>70</QDS>`+
				`<LAST_FOUND_DATETIME>2026-12-01T00:00:00Z</LAST_FOUND_DATETIME></DETECTION>`, q)
		}
		_, _ = fmt.Fprint(w, `<?xml version="1.0" encoding="UTF-8"?><HOST_LIST_VM_DETECTION_OUTPUT><RESPONSE><HOST_LIST>`+
			`<HOST><IP>192.0.2.1</IP><DNS>Host-A.example.com</DNS><DETECTION_LIST>`+det(1000)+det(200)+`</DETECTION_LIST></HOST>`+
			`<HOST><IP>192.0.2.2</IP><DNS>host-b.example.com</DNS><DETECTION_LIST>`+det(1000)+`</DETECTION_LIST></HOST>`+
			`</HOST_LIST></RESPONSE></HOST_LIST_VM_DETECTION_OUTPUT>`)
	}))
	defer srv.Close()
	path := writeCache(t, t.TempDir(), KBCache{"CVE-2026-1": {200, 300, 1000}}, time.Hour)
	c := New(srv.URL, "u", "p", path, 168*time.Hour)

	res, err := c.LookupCVE(context.Background(), "CVE-2026-1")
	if err != nil {
		t.Fatalf("LookupCVE: %v", err)
	}
	if got := strings.Join(res.ExternalIDs, ","); got != "200,300,1000" {
		t.Errorf("ExternalIDs = %s, want every mapped QID", got)
	}
	// Numeric order, not string order: 200 before 1000.
	if got := strings.Join(res.DetectedIDs, ","); got != "200,1000" {
		t.Errorf("DetectedIDs = %s, want only the QIDs on a host", got)
	}
	if got := strings.Join(res.HostIDs["host-a.example.com"], ","); got != "200,1000" {
		t.Errorf("host-a QIDs = %s", got)
	}
	if got := strings.Join(res.HostIDs["host-b.example.com"], ","); got != "1000" {
		t.Errorf("host-b QIDs = %s", got)
	}
	for _, h := range res.Hosts {
		if _, ok := res.HostIDs[h]; !ok {
			t.Errorf("host %s has no entry in HostIDs", h)
		}
	}
}
