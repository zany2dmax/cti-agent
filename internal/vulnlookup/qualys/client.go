package qualys

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/zany2dmax/cti-agent/internal/httpx"
	"github.com/zany2dmax/cti-agent/internal/safelog"
	"github.com/zany2dmax/cti-agent/internal/vulnlookup"
)

type Client struct {
	baseURL     string
	username    string
	password    string
	kbCachePath string
	kbMaxAge    time.Duration
	http        *http.Client

	// tagIDs, when set, limits every detection lookup to hosts carrying at
	// least one of these asset tags (see SetTagScope). Hosts the scanner
	// found only by a network scan, and that no agent reports, are then not
	// counted: an immature auth setup makes those unreliable, and one machine
	// often shows up as two.
	tagIDs   []string
	tagLabel string

	// evidence, when set by EnableEvidence, asks Host List Detection for
	// each detection's RESULTS (what the scanner saw on the host: the
	// missing KB, the installed version, the file path) and keeps it. Off by
	// default: only ticketing reads it, and a Patch Tuesday sweep over the
	// whole estate has no use for a few hundred bytes per detection.
	evidence bool

	// Populated by LoadOrBuildKBCache so LookupCVE can tell the difference
	// between "Qualys has no QID for this CVE" and "our mapping is too old to
	// know about this CVE". Those look identical in the output otherwise, and
	// only one of them means you are actually covered.
	kbCache KBCache
	kbAge   time.Duration
	kbStale bool

	// kbTitles is the KnowledgeBase's own name for each QID that has a CVE
	// ("Google Chrome Prior to 131.0 Multiple Vulnerabilities"), kept in a
	// sidecar beside the cache. The digest names the product a finding is
	// about from it when neither CISA KEV nor NVD can. nil means the sidecar
	// does not exist yet, which triggers one full rebuild to create it.
	kbTitles KBTitles
	// builtTitles carries the titles out of BuildKBCache, whose exported
	// signature returns only the CVE map.
	builtTitles KBTitles
}

type DetectionSummary struct {
	QID       int
	HostCount int
	MaxQDS    int
	LastSeen  string

	// Hosts is every host carrying this detection, not a sample.
	//
	// It used to be capped at ten, which quietly made it a display sample
	// while callers kept using it as data. The Patch Tuesday table unioned
	// these lists across a CVE's QIDs and printed the result as a host count,
	// so every CVE mapped to two QIDs read "20 host(s)" and every CVE mapped
	// to one read "10" - the cap, not the estate. A number that is really a
	// buffer size is worse than no number.
	Hosts []string
	// HostsTruncated means Hosts - and HostCount - may be incomplete: the
	// estate is larger than maxHostsPerQID, or Qualys had more pages than
	// could be read (see getAllPages). Any count or union built from it is a
	// lower bound and must be reported as one.
	HostsTruncated bool
	// SampleHosts is a short list for printing. Separate from Hosts so that
	// "some names to show a human" and "the set to do arithmetic on" cannot be
	// confused for each other again.
	SampleHosts []string
	// Evidence maps a name in Hosts to the scanner's RESULTS text for this
	// QID on that host, cleaned and cut to maxEvidence. Only filled when the
	// client's evidence is on (EnableEvidence); nil otherwise.
	Evidence map[string]string
}

const (
	// Generous enough that no realistic estate truncates, bounded so a
	// pathological one cannot exhaust memory.
	maxHostsPerQID = 5000
	sampleHostsPer = 10

	// detectionPageSize is asked for explicitly rather than left to the
	// API's default (1000 hosts), so the page size is in the code, not in
	// a vendor setting that could change.
	detectionPageSize = 1000
	// maxPages bounds one paged call: 200 pages of 1000 hosts. Hitting it
	// marks the result incomplete; it never stops silently.
	maxPages = 200
)

type KBCache map[string][]int

// KBTitles maps a QID to its KnowledgeBase title.
type KBTitles map[int]string

// titlesPath is where the titles sidecar lives: beside the cache, so the two
// are configured, backed up and deleted together.
func titlesPath(cachePath string) string { return cachePath + ".titles.json" }

// maxTitlesPerCVE bounds the titles one lookup carries. A cumulative update
// can map to dozens of QIDs with near-identical titles. The digest and the
// ticket title name up to three products and count the rest ("+5 more"), so
// this carries enough for that count to say the CVE reaches further than the
// names shown.
const maxTitlesPerCVE = 8

// titlesByHosts is the titles of the QIDs that have detections here, the
// QID on most hosts first (ties in QID order); with none detected, every
// QID's, in QID order.
//
// The titles name the product a finding is about when NVD and CISA KEV do
// not, and they become the ticket's title. They were taken in QID number
// order from every QID the CVE maps to, detected or not, so a Java runtime
// CVE on 241 Windows and Linux hosts was filed as
// "java-17-amazon-corretto (Amazon Linux), ..." - the lowest-numbered QIDs
// were Amazon Linux advisories - and IT, with nothing in AWS, set it aside
// (CR-26125, 2026-11-19). The product is the one on our machines.
func (c *Client) titlesByHosts(qids []int, hostsOf func(int) int) []string {
	var hit []int
	for _, q := range qids {
		if hostsOf(q) > 0 {
			hit = append(hit, q)
		}
	}
	if len(hit) == 0 {
		return c.titlesFor(qids)
	}
	sort.SliceStable(hit, func(i, j int) bool { return hostsOf(hit[i]) > hostsOf(hit[j]) })
	return c.titlesFor(hit)
}

// titlesFor returns the titles of these QIDs, in QID order, without repeats.
func (c *Client) titlesFor(qids []int) []string {
	var out []string
	seen := map[string]bool{}
	for _, q := range qids {
		t := strings.Join(strings.Fields(c.kbTitles[q]), " ")
		if t == "" || seen[t] {
			continue
		}
		seen[t] = true
		out = append(out, t)
		if len(out) == maxTitlesPerCVE {
			break
		}
	}
	return out
}

func New(baseURL, username, password, kbCachePath string, kbMaxAge time.Duration) *Client {
	return &Client{
		baseURL:     strings.TrimRight(baseURL, "/"),
		username:    username,
		password:    password,
		kbCachePath: kbCachePath,
		kbMaxAge:    kbMaxAge,
		http:        httpx.New(5 * time.Minute),
	}
}

func (c *Client) Name() string { return "qualys" }

// SetTagScope limits detection lookups to hosts with at least one of ids
// (Qualys asset tag IDs, comma-separated, as config.ParseTagIDs leaves them).
// label names the scope in tickets and logs; empty names the IDs. No ids:
// every host.
func (c *Client) SetTagScope(ids, label string) {
	c.tagIDs = nil
	for _, id := range strings.Split(ids, ",") {
		if id = strings.TrimSpace(id); id != "" {
			c.tagIDs = append(c.tagIDs, id)
		}
	}
	c.tagLabel = strings.TrimSpace(label)
	if len(c.tagIDs) == 0 {
		log.Printf("Qualys host scope: every host (QUALYS_TAG_IDS is not set)")
		return
	}
	log.Printf("Qualys host scope: %s", c.Scope())
}

// Scope says which hosts the counts cover, in words for a ticket. Empty when
// every host is counted - which is also what state written before scopes
// existed holds, so a change of scope is visible to anything comparing them.
func (c *Client) Scope() string {
	if len(c.tagIDs) == 0 {
		return ""
	}
	if c.tagLabel != "" {
		return "hosts tagged " + c.tagLabel + " in Qualys"
	}
	return "hosts with Qualys tag ID " + strings.Join(c.tagIDs, " or ")
}

func (c *Client) LookupCVE(ctx context.Context, cve string) (vulnlookup.Result, error) {
	cache, err := c.LoadOrBuildKBCache(ctx, c.kbCachePath)
	if err != nil {
		return vulnlookup.Result{CVE: cve, Source: c.Name(), Status: vulnlookup.StatusUnknown, Reason: err.Error()}, err
	}

	normalizedCVE := strings.ToUpper(strings.TrimSpace(cve))
	qids := cache[normalizedCVE]
	if len(qids) == 0 {
		// Say WHY there is no mapping. A stale cache and a genuinely
		// unmapped CVE both produce UNKNOWN, but only the second one means
		// Qualys has nothing - the first means we did not look properly.
		reason := "No Qualys KnowledgeBase CVE-to-QID mapping found"
		if c.kbStale {
			reason = fmt.Sprintf(
				"KB cache is %s old and has no mapping for this CVE - coverage "+
					"UNVERIFIED, not confirmed absent. Refresh the cache: "+
					"delete %s and rerun.",
				formatAge(c.kbAge), c.kbCachePath)
			log.Printf("Qualys KB mapping: %s -> not in a %s-old cache (STALE, coverage unverified)",
				normalizedCVE, formatAge(c.kbAge))
		} else {
			log.Printf("Qualys KB mapping: %s -> no QIDs found (cache %s old)",
				normalizedCVE, formatAge(c.kbAge))
		}
		return vulnlookup.Result{
			CVE:    cve,
			Source: c.Name(),
			Status: vulnlookup.StatusUnknown,
			Reason: reason,
		}, nil
	}
	log.Printf("Qualys KB mapping: %s -> QIDs %s", normalizedCVE, strings.Join(qidStrings(qids), ","))

	detections, err := c.HostDetections(ctx, qids)
	if err != nil {
		return vulnlookup.Result{
			CVE:         cve,
			Source:      c.Name(),
			ExternalIDs: qidStrings(qids),
			Titles:      c.titlesFor(qids),
			Status:      vulnlookup.StatusUnknown,
			Reason:      fmt.Sprintf("Qualys detection lookup failed: %v", err),
		}, err
	}

	res := vulnlookup.Result{
		CVE:         cve,
		Source:      c.Name(),
		ExternalIDs: qidStrings(qids),
		Titles:      c.titlesFor(qids),
		Status:      vulnlookup.StatusNotPresent,
		Scope:       c.Scope(),
	}
	// Hosts are UNIONED across the CVE's QIDs, not summed.
	//
	// This used to be `res.HostCount += d.HostCount`, which double-counts
	// every machine that carries more than one QID for the same CVE - and
	// Microsoft CVEs routinely map to several QIDs for the same monthly
	// cumulative update, so the same ten machines were being counted once per
	// QID. The inflated figure then fed the digest's "PRESENT on N host(s)"
	// line and the host-count tiebreak in the Sev bands, which means it has
	// been overstating blast radius in the daily brief, not just here.
	//
	// The sum is still available as a count of detections; it is not a count
	// of machines, and the two were being used interchangeably.
	hostUnion := map[string]bool{}
	hostQIDs := map[string][]int{}
	var detected []int
	largestSingleQID := 0
	truncated := false
	for _, qid := range qids {
		d, ok := detections[qid]
		if !ok || d.HostCount == 0 {
			continue
		}
		res.Status = vulnlookup.StatusPresent
		detected = append(detected, qid)
		res.Detections += d.HostCount
		if d.HostCount > largestSingleQID {
			largestSingleQID = d.HostCount
		}
		if d.HostsTruncated || len(d.Hosts) < d.HostCount {
			truncated = true
		}
		if d.MaxQDS > res.MaxScore {
			res.MaxScore = d.MaxQDS
		}
		if d.LastSeen > res.LastSeen {
			res.LastSeen = d.LastSeen
		}
		for _, h := range d.Hosts {
			raw := h
			if h = strings.TrimSpace(strings.ToLower(h)); h != "" {
				hostUnion[h] = true
				hostQIDs[h] = append(hostQIDs[h], qid)
				if e := d.Evidence[raw]; e != "" {
					if res.Evidence == nil {
						res.Evidence = map[string]map[string]string{}
					}
					if res.Evidence[h] == nil {
						res.Evidence[h] = map[string]string{}
					}
					res.Evidence[h][strconv.Itoa(qid)] = e
				}
			}
		}
		res.SampleHosts = appendCapped(res.SampleHosts, d.SampleHosts, sampleHostsPer)
	}
	// Materialise the union. Sorted so the same estate produces the same list
	// on every run - a ticket that reorders its CSV every morning looks like
	// it changed when it did not.
	res.Hosts = make([]string, 0, len(hostUnion))
	for h := range hostUnion {
		res.Hosts = append(res.Hosts, h)
	}
	sort.Strings(res.Hosts)
	// Only the QIDs found on a host, and which host has which: what a ticket
	// names, rather than every QID the KnowledgeBase maps to the CVE.
	sort.Ints(detected)
	res.DetectedIDs = qidStrings(dedupeInts(detected))
	res.HostIDs = make(map[string][]string, len(hostQIDs))
	for h, ids := range hostQIDs {
		sort.Ints(ids)
		res.HostIDs[h] = qidStrings(dedupeInts(ids))
	}

	res.HostCount = len(hostUnion)
	// A union built from truncated lists can come out smaller than a single
	// QID's own count, which would understate exposure. One QID's count is a
	// proven floor, so never report less than the largest of them.
	if largestSingleQID > res.HostCount {
		res.HostCount = largestSingleQID
	}
	res.HostCountIsFloor = truncated
	if res.Status == vulnlookup.StatusNotPresent && res.Scope != "" {
		// Not "not present": present, maybe, on a host outside the scope.
		res.Reason = "not detected on " + res.Scope
	}
	res.Titles = c.titlesByHosts(qids, func(q int) int { return detections[q].HostCount })
	return res, nil
}

// appendCapped keeps a display list short without letting it grow per QID.
// (limit, not cap: cap is a builtin and shadowing it here would be asking for
// trouble in a file that also does arithmetic on slice lengths.)
func appendCapped(dst, src []string, limit int) []string {
	for _, s := range src {
		if len(dst) >= limit {
			return dst
		}
		dst = append(dst, s)
	}
	return dst
}

// LoadOrBuildKBCache returns the CVE->QID map, refreshing it when it has aged
// past kbMaxAge.
//
// The original version returned any parseable cache forever, with no expiry.
// A cache built once was then trusted indefinitely, so every CVE published
// after that build reported UNKNOWN - indistinguishable from "Qualys has no
// QID for it". That turns the whole point of the tool, telling you whether you
// are exposed, into a silent false negative.
func (c *Client) LoadOrBuildKBCache(ctx context.Context, cachePath string) (KBCache, error) {
	// Memoize: LookupCVE is called once per CVE and this is a 16MB+ file.
	if c.kbCache != nil {
		return c.kbCache, nil
	}

	var existing KBCache
	var age time.Duration
	haveCache := false

	if info, err := os.Stat(cachePath); err == nil {
		// #nosec G304 -- cachePath is QUALYS_KB_CACHE from the service
		// configuration, written by this same process.
		if b, err := os.ReadFile(cachePath); err == nil && len(b) > 0 {
			if err := json.Unmarshal(b, &existing); err == nil && len(existing) > 0 {
				haveCache = true
				age = time.Since(info.ModTime())
			} else {
				log.Printf("Qualys KB cache at %s is unreadable, rebuilding", cachePath)
			}
		}
	}

	c.kbTitles = loadKBTitles(titlesPath(cachePath))
	// A cache from before the titles sidecar existed gets one full rebuild,
	// so every QID has its title at once. An incremental top-up would only
	// title the QIDs Qualys changed since, and writing that partial sidecar
	// would stop the rebuild from ever happening.
	needTitles := haveCache && c.kbTitles == nil

	switch {
	case haveCache && age <= c.kbMaxAge && !needTitles:
		log.Printf("Qualys KB cache: %d CVEs, %s old (fresh)", len(existing), formatAge(age))
		c.kbCache, c.kbAge, c.kbStale = existing, age, false
		return existing, nil

	case needTitles:
		log.Printf("Qualys KB cache: %d CVEs, %s old, no QID titles yet (%s) - "+
			"one full rebuild to add them", len(existing), formatAge(age), titlesPath(cachePath))
		fresh, err := c.BuildKBCache(ctx)
		if err == nil {
			err = checkPlausibleRebuild(existing, fresh)
		}
		if err != nil {
			// Titles are a nicety. The cache we have is as good as it was;
			// only mark it stale if it was already past its age.
			stale := age > c.kbMaxAge
			log.Printf("Qualys KB rebuild for titles failed (%v) - keeping the %s-old cache "+
				"without titles", err, formatAge(age))
			c.kbCache, c.kbAge, c.kbStale = existing, age, stale
			return existing, nil
		}
		if err := writeKBCache(cachePath, fresh); err != nil {
			log.Printf("Qualys KB cache: could not write %s: %v", cachePath, err)
		}
		c.kbTitles = c.builtTitles
		c.saveTitles(cachePath)
		c.kbCache, c.kbAge, c.kbStale = fresh, 0, false
		return fresh, nil

	case haveCache:
		// Try an incremental top-up before falling back to a full rebuild:
		// the full KnowledgeBase is a large download and most of it has not
		// changed.
		log.Printf("Qualys KB cache: %d CVEs, %s old (older than %s) - refreshing",
			len(existing), formatAge(age), formatAge(c.kbMaxAge))
		added, err := c.refreshKBCacheSince(ctx, existing, time.Now().Add(-age))
		if err == nil {
			log.Printf("Qualys KB cache: merged %d new CVE mappings", added)
			if err := writeKBCache(cachePath, existing); err != nil {
				log.Printf("Qualys KB cache: could not write %s: %v", cachePath, err)
			}
			c.saveTitles(cachePath)
			c.kbCache, c.kbAge, c.kbStale = existing, 0, false
			return existing, nil
		}
		log.Printf("Qualys KB incremental refresh failed (%v) - attempting full rebuild", err)
		fresh, ferr := c.BuildKBCache(ctx)
		if ferr != nil {
			// Use the stale cache rather than failing the whole run, but mark
			// it so every UNKNOWN says its coverage is unverified.
			log.Printf("Qualys KB full rebuild also failed (%v) - continuing with the "+
				"STALE cache; UNKNOWN results are unverified, not clean", ferr)
			c.kbCache, c.kbAge, c.kbStale = existing, age, true
			return existing, nil
		}
		if perr := checkPlausibleRebuild(existing, fresh); perr != nil {
			// Keep the old cache and mark it stale, exactly as if the rebuild
			// had failed outright - because it did, it just did so quietly.
			log.Printf("Qualys KB rebuild REJECTED (%v) - keeping the %s-old cache; "+
				"UNKNOWN results are unverified, not clean", perr, formatAge(age))
			c.kbCache, c.kbAge, c.kbStale = existing, age, true
			return existing, nil
		}
		if err := writeKBCache(cachePath, fresh); err != nil {
			log.Printf("Qualys KB cache: could not write %s: %v", cachePath, err)
		}
		c.kbTitles = c.builtTitles
		c.saveTitles(cachePath)
		c.kbCache, c.kbAge, c.kbStale = fresh, 0, false
		return fresh, nil

	default:
		log.Printf("Qualys KB cache: not found at %s - building (this is a large "+
			"download and takes a few minutes)", cachePath)
		fresh, err := c.BuildKBCache(ctx)
		if err != nil {
			return nil, err
		}
		if err := checkPlausibleRebuild(nil, fresh); err != nil {
			// No cache to fall back on, so this one is fatal: a first build
			// that yields nothing must not be written and then trusted.
			return nil, err
		}
		if err := writeKBCache(cachePath, fresh); err != nil {
			return nil, err
		}
		log.Printf("Qualys KB cache: built %d CVE mappings", len(fresh))
		c.kbTitles = c.builtTitles
		c.saveTitles(cachePath)
		c.kbCache, c.kbAge, c.kbStale = fresh, 0, false
		return fresh, nil
	}
}

// refreshKBCacheSince merges in only the vulnerabilities Qualys has modified
// since the given time, mutating cache in place and returning how many CVE
// keys were added or changed.
func (c *Client) refreshKBCacheSince(ctx context.Context, cache KBCache, since time.Time) (int, error) {
	params := url.Values{}
	params.Set("action", "list")
	params.Set("details", "Basic")
	params.Set("last_modified_after", since.UTC().Format("2006-01-02"))
	endpoint := c.baseURL + "/api/4.0/fo/knowledge_base/vuln/?" + params.Encode()

	pages, complete, err := c.getAllPages(ctx, endpoint)
	if err != nil {
		return 0, err
	}
	if !complete {
		return 0, fmt.Errorf("incremental refresh: not every page of the KnowledgeBase could be read")
	}
	partial, titles, err := parseKBFull(pages...)
	if err != nil {
		return 0, err
	}
	if c.kbTitles == nil {
		c.kbTitles = KBTitles{}
	}
	for q, t := range titles {
		c.kbTitles[q] = t
	}
	if len(partial) == 0 {
		return 0, fmt.Errorf("incremental refresh returned no vulnerabilities")
	}
	changed := 0
	for cve, qids := range partial {
		merged := append(append([]int(nil), cache[cve]...), qids...)
		sort.Ints(merged)
		merged = dedupeInts(merged)
		if len(merged) != len(cache[cve]) {
			changed++
		}
		cache[cve] = merged
	}
	return changed, nil
}

// minRetainedFraction is how much of the previous cache a rebuild must
// reproduce before it is allowed to replace it.
//
// Half. The KnowledgeBase grows monotonically in practice - Qualys adds
// signatures, it does not retire tens of thousands at once - so a rebuild
// returning less than half of what we already had is far more likely to be a
// parse that silently matched nothing than a real contraction.
const minRetainedFraction = 0.5

// checkPlausibleRebuild refuses a rebuilt cache that cannot be what it claims.
//
// # WHY THIS EXISTS
//
// parseKB binds to element names - RESPONSE>VULN_LIST>VULN, CVE_LIST>CVE>ID.
// Go's XML decoder does NOT error on elements it cannot match: it returns an
// empty struct and a nil error. So if Qualys renames anything, parseKB
// succeeds, returns an empty KBCache, and writeKBCache atomically replaces a
// 160,000-CVE cache with "{}".
//
// Every CVE afterwards reports "no Qualys KnowledgeBase mapping" - and
// critically NOT "coverage unverified", because as far as the code is
// concerned the refresh worked. A successful-looking rebuild that destroys
// the data and then reads as a clean result is the exact failure this
// codebase keeps finding, and an API version migration is when it is most
// likely to happen.
//
// The v2.0 KnowledgeBase path reached End-of-Service in September 2026 with
// EOL 91 days out, which is why the endpoints above are now /api/4.0/. The
// operator checked the release notes and the response shape is unchanged.
// This guard is here because "checked the release notes" and "verified
// against 160,000 live records" are different statements, and the cost of
// being wrong is silent.
func checkPlausibleRebuild(existing, fresh KBCache) error {
	if len(fresh) == 0 {
		return fmt.Errorf("rebuild produced 0 CVE mappings: the response parsed "+
			"but matched nothing, which usually means the XML element names "+
			"changed (previous cache has %d)", len(existing))
	}
	if len(existing) == 0 {
		return nil // nothing to compare against; a first build is what it is
	}
	if min := int(float64(len(existing)) * minRetainedFraction); len(fresh) < min {
		return fmt.Errorf("rebuild produced %d CVE mappings, less than half the "+
			"%d already cached: refusing to replace a good cache with what is "+
			"probably a partial parse", len(fresh), len(existing))
	}
	return nil
}

func writeKBCache(path string, cache KBCache) error {
	b, err := json.Marshal(cache)
	if err != nil {
		return err
	}
	// Write via a temp file so an interrupted run cannot leave a truncated
	// cache that later parses as "no mappings for anything".
	//
	// The sidecar name is deliberate rather than os.CreateTemp: it has to land
	// on the same filesystem as the cache for os.Rename to be atomic, and it
	// has to be predictable so an interrupted run leaves one stale file rather
	// than accumulating them.
	tmp := path + ".tmp"
	// path is QUALYS_KB_CACHE from the service configuration,
	// and the mode is 0600 because this cache maps CVEs to our QIDs.
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func formatAge(d time.Duration) string {
	if d <= 0 {
		return "0h"
	}
	if h := d.Hours(); h < 48 {
		return fmt.Sprintf("%.0fh", h)
	}
	return fmt.Sprintf("%.0fd", d.Hours()/24)
}

func (c *Client) BuildKBCache(ctx context.Context) (KBCache, error) {
	params := url.Values{}
	params.Set("action", "list")
	params.Set("details", "Basic")
	endpoint := c.baseURL + "/api/4.0/fo/knowledge_base/vuln/?" + params.Encode()

	pages, complete, err := c.getAllPages(ctx, endpoint)
	if err != nil {
		return nil, err
	}
	if !complete {
		// A partial KnowledgeBase would map some CVEs and not others, and
		// an unmapped CVE reads as "coverage unverified" rather than as a
		// failure. Refuse it; the caller keeps the cache it has.
		return nil, fmt.Errorf("not every page of the KnowledgeBase could be read")
	}
	cache, titles, err := parseKBFull(pages...)
	if err != nil {
		return nil, err
	}
	c.builtTitles = titles
	return cache, nil
}

// parseKB turns KnowledgeBase XML responses - one per page - into a
// CVE->QID map.
func parseKB(bodies ...[]byte) (KBCache, error) {
	cache, _, err := parseKBFull(bodies...)
	return cache, err
}

// parseKBFull is parseKB plus each QID's title, for the QIDs that have a
// CVE (the only ones a finding can name). One pass: the KnowledgeBase is a
// large download and parsing it twice would double the cost.
func parseKBFull(bodies ...[]byte) (KBCache, KBTitles, error) {
	cache := KBCache{}
	titles := KBTitles{}
	for _, body := range bodies {
		var parsed kbPage
		if err := xml.Unmarshal(body, &parsed); err != nil {
			return nil, nil, fmt.Errorf("failed to parse Qualys KB XML: %w", err)
		}
		addKB(cache, parsed.Vulns)
		for _, v := range parsed.Vulns {
			t := strings.Join(strings.Fields(v.Title), " ")
			if v.QID != 0 && t != "" && len(v.CVEList.CVEs) > 0 {
				titles[v.QID] = t
			}
		}
	}
	for cve := range cache {
		sort.Ints(cache[cve])
		cache[cve] = dedupeInts(cache[cve])
	}
	return cache, titles, nil
}

// loadKBTitles reads the sidecar; nil when it is missing or unreadable, which
// LoadOrBuildKBCache takes as "build it".
func loadKBTitles(path string) KBTitles {
	// #nosec G304 -- QUALYS_KB_CACHE plus a fixed suffix, from the service
	// configuration, written by this same process.
	b, err := os.ReadFile(path)
	if err != nil || len(b) == 0 {
		return nil
	}
	var t KBTitles
	if err := json.Unmarshal(b, &t); err != nil || len(t) == 0 {
		return nil
	}
	return t
}

// saveTitles writes the sidecar atomically at 0600, like the cache. A failure
// is logged and costs product names, nothing else.
func (c *Client) saveTitles(cachePath string) {
	if len(c.kbTitles) == 0 {
		return
	}
	path := titlesPath(cachePath)
	b, err := json.Marshal(c.kbTitles)
	if err == nil {
		tmp := path + ".tmp"
		if err = os.WriteFile(tmp, b, 0600); err == nil {
			err = os.Rename(tmp, path)
		}
	}
	if err != nil {
		log.Printf("Qualys KB titles: could not write %s: %v", path, err)
	}
}

// kbPage is one page of a KnowledgeBase list response.
type kbPage struct {
	Vulns []kbVuln `xml:"RESPONSE>VULN_LIST>VULN"`
}

type kbVuln struct {
	QID     int    `xml:"QID"`
	Title   string `xml:"TITLE"`
	CVEList struct {
		CVEs []struct {
			ID string `xml:"ID"`
		} `xml:"CVE"`
	} `xml:"CVE_LIST"`
}

func addKB(cache KBCache, vulns []kbVuln) {
	for _, vuln := range vulns {
		for _, cve := range vuln.CVEList.CVEs {
			id := strings.ToUpper(strings.TrimSpace(cve.ID))
			if id == "" || vuln.QID == 0 {
				continue
			}
			cache[id] = append(cache[id], vuln.QID)
		}
	}
}

func (c *Client) HostDetections(ctx context.Context, qids []int) (map[int]DetectionSummary, error) {
	if len(qids) == 0 {
		return map[int]DetectionSummary{}, nil
	}
	params := url.Values{}
	params.Set("action", "list")
	params.Set("show_qds", "1")
	params.Set("status", "New,Active,Re-Opened")
	params.Set("qids", joinInts(qids))
	params.Set("truncation_limit", strconv.Itoa(detectionPageSize))
	if c.evidence {
		// Said outright rather than left to the API's default.
		params.Set("show_results", "1")
	}
	c.addTagScope(params)
	endpoint := c.baseURL + "/api/4.0/fo/asset/host/vm/detection/?" + params.Encode()

	pages, complete, err := c.getAllPages(ctx, endpoint)
	if err != nil {
		return nil, err
	}
	out, err := parseHostDetectionsWith(c.evidence, pages...)
	if err != nil {
		return nil, err
	}
	if !complete {
		// Some hosts were not read. Every count is then a floor, and says so.
		for q, s := range out {
			s.HostsTruncated = true
			out[q] = s
		}
	}
	return out, nil
}

// addTagScope adds the tag filter to a detection query. tag_set_by is said
// outright although "id" is Qualys's default, so a change of default there
// cannot quietly turn the IDs into names.
func (c *Client) addTagScope(params url.Values) {
	if len(c.tagIDs) == 0 {
		return
	}
	params.Set("use_tags", "1")
	params.Set("tag_set_by", "id")
	params.Set("tag_include_selector", "any")
	params.Set("tag_set_include", strings.Join(c.tagIDs, ","))
}

// PAGING
//
// Qualys list APIs return one page and, when there is more, a WARNING in the
// response carrying the URL of the next page:
//
//	<RESPONSE> ... <WARNING><CODE>1980</CODE><TEXT>...</TEXT>
//	  <URL>https://.../detection/?action=list&...&id_min=12345</URL></WARNING>
//
// This client used to read the first page and stop, so a QID on more hosts
// than one page holds - a cumulative update on most of the Windows estate -
// was counted from the first page only, with nothing in the output saying
// so. getAllPages follows the URL until there is none.

// errUnreadablePage is a response body that is not XML.
var errUnreadablePage = errors.New("unreadable page")

type qualysWarning struct {
	Warning struct {
		Code string `xml:"CODE"`
		Text string `xml:"TEXT"`
		URL  string `xml:"URL"`
	} `xml:"RESPONSE>WARNING"`
}

// getAllPages fetches endpoint and every following page. complete is false
// when a later page could not be fetched or read, the next-page URL was
// unusable, or maxPages was reached - the pages read so far are still
// returned, so the caller can report a floor. A failure of the FIRST page, or
// a cancelled context, is an error.
func (c *Client) getAllPages(ctx context.Context, endpoint string) (pages [][]byte, complete bool, err error) {
	for n := 0; ; n++ {
		if n == maxPages {
			log.Printf("Qualys: stopped after %d pages - results are incomplete", maxPages)
			return pages, false, nil
		}
		body, err := c.doQualysGET(ctx, endpoint)
		if err != nil {
			if n == 0 {
				return nil, false, err
			}
			if ctxErr := ctx.Err(); ctxErr != nil {
				// Cancelled, not a Qualys failure: stop, don't report a floor.
				return nil, false, ctxErr
			}
			log.Printf("Qualys: page %d failed (%s) - results are incomplete", n+1, safelog.Line(err.Error()))
			return pages, false, nil
		}
		next, err := c.nextPage(body)
		if errors.Is(err, errUnreadablePage) && n > 0 {
			// A garbled later page is treated like a failed one: keep the
			// pages that parsed, report a floor. A garbled FIRST page goes
			// through to the caller's parser, which reports it.
			log.Printf("Qualys: page %d is not readable XML - results are incomplete", n+1)
			return pages, false, nil
		}
		pages = append(pages, body)
		if err != nil && !errors.Is(err, errUnreadablePage) {
			log.Printf("Qualys: %s - results are incomplete", safelog.Line(err.Error()))
			return pages, false, nil
		}
		if next == "" {
			if n > 0 {
				log.Printf("Qualys: read %d pages", n+1)
			}
			return pages, true, nil
		}
		endpoint = next
	}
}

// nextPage returns the next page's URL from a response, "" when there is
// none. The URL must point at the same scheme and host as the configured
// API: it comes from a response body, and the request that follows it
// carries the account's credentials.
func (c *Client) nextPage(body []byte) (string, error) {
	var w qualysWarning
	if err := xml.Unmarshal(body, &w); err != nil {
		return "", errUnreadablePage
	}
	raw := strings.TrimSpace(w.Warning.URL)
	if raw == "" {
		return "", nil
	}
	next, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("unusable next-page URL from Qualys: %v", err)
	}
	base, err := url.Parse(c.baseURL)
	if err != nil {
		return "", fmt.Errorf("unusable QUALYS_BASE_URL: %v", err)
	}
	if !strings.EqualFold(next.Scheme, base.Scheme) || !strings.EqualFold(next.Host, base.Host) {
		return "", fmt.Errorf("next-page URL points at %s://%s, not the configured %s://%s - not followed",
			next.Scheme, next.Host, base.Scheme, base.Host)
	}
	return next.String(), nil
}

func (c *Client) doQualysGET(ctx context.Context, endpoint string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.SetBasicAuth(c.username, c.password)
	req.Header.Set("X-Requested-With", "cti-agent")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = resp.Body.Close()
	}()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		// A failure is read only as far as an error needs, then cut short
		// with control characters replaced: the body is the remote end's
		// text, and this error is printed to stderr and stored in reports
		// (Prime threat 14508209).
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBodyBytes))
		return nil, fmt.Errorf("qualys request failed: HTTP %d: %s", resp.StatusCode,
			safelog.LineMax(string(body), maxErrorBodyRunes))
	}
	body, err := httpx.ReadBody(resp.Body, maxResponseBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to read Qualys response: %w", err)
	}
	return body, nil
}

// maxResponseBytes caps one Qualys API response. The largest is the
// unpaginated KnowledgeBase list a first cache build downloads; a detection
// page is a few MB. Generous, because the point is a bound, not a squeeze.
const maxResponseBytes = 1 << 30

// maxErrorBodyBytes and maxErrorBodyRunes bound how much of a failed
// response is read, and how much of it an error keeps.
const (
	maxErrorBodyBytes = 64 << 10
	maxErrorBodyRunes = 300
)

// parseHostDetectionsWith reads Host List Detection responses - one per page -
// into per-QID summaries. A host is counted once per QID across all pages.
//
// keepEvidence also keeps each detection's RESULTS text (EnableEvidence).
func parseHostDetectionsWith(keepEvidence bool, bodies ...[]byte) (map[int]DetectionSummary, error) {
	type detection struct {
		QID      int    `xml:"QID"`
		QDS      string `xml:"QDS"`
		LastSeen string `xml:"LAST_FOUND_DATETIME"`
		Results  string `xml:"RESULTS"`
	}
	type host struct {
		IP         string      `xml:"IP"`
		DNS        string      `xml:"DNS"`
		NetBIOS    string      `xml:"NETBIOS"`
		Detections []detection `xml:"DETECTION_LIST>DETECTION"`
	}
	type root struct {
		Hosts []host `xml:"RESPONSE>HOST_LIST>HOST"`
	}
	var hosts []host
	for _, b := range bodies {
		var parsed root
		if err := xml.Unmarshal(b, &parsed); err != nil {
			return nil, fmt.Errorf("failed to parse host detection XML: %w", err)
		}
		hosts = append(hosts, parsed.Hosts...)
	}

	out := map[int]DetectionSummary{}
	seenHostPerQID := map[int]map[string]bool{}
	for _, h := range hosts {
		name := firstNonEmpty(h.DNS, h.NetBIOS, h.IP)
		for _, d := range h.Detections {
			if d.QID == 0 {
				continue
			}
			s := out[d.QID]
			s.QID = d.QID
			if seenHostPerQID[d.QID] == nil {
				seenHostPerQID[d.QID] = map[string]bool{}
			}
			if !seenHostPerQID[d.QID][name] {
				seenHostPerQID[d.QID][name] = true
				s.HostCount++
				if len(s.Hosts) < maxHostsPerQID {
					s.Hosts = append(s.Hosts, name)
				} else {
					s.HostsTruncated = true
				}
				if len(s.SampleHosts) < sampleHostsPer {
					s.SampleHosts = append(s.SampleHosts, name)
				}
			}
			if keepEvidence && s.Evidence == nil {
				s.Evidence = map[string]string{}
			}
			if keepEvidence && len(s.Evidence) < maxHostsPerQID {
				if e := cleanEvidence(d.Results); e != "" && s.Evidence[name] == "" {
					s.Evidence[name] = e
				}
			}
			if qds, err := strconv.Atoi(strings.TrimSpace(d.QDS)); err == nil && qds > s.MaxQDS {
				s.MaxQDS = qds
			}
			if d.LastSeen > s.LastSeen {
				s.LastSeen = d.LastSeen
			}
			out[d.QID] = s
		}
	}
	return out, nil
}

func qidStrings(vals []int) []string {
	out := make([]string, 0, len(vals))
	for _, v := range vals {
		out = append(out, strconv.Itoa(v))
	}
	return out
}

func joinInts(vals []int) string {
	parts := make([]string, 0, len(vals))
	for _, v := range vals {
		parts = append(parts, strconv.Itoa(v))
	}
	return strings.Join(parts, ",")
}

func dedupeInts(vals []int) []int {
	if len(vals) == 0 {
		return vals
	}
	out := vals[:1]
	for _, v := range vals[1:] {
		if v != out[len(out)-1] {
			out = append(out, v)
		}
	}
	return out
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return "unknown"
}
