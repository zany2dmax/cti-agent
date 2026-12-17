package qualys

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/zany2dmax/cti-agent/internal/redact"
	"github.com/zany2dmax/cti-agent/internal/vulnlookup"
)

// HOW TO FIX IT, FROM THE SCANNER
//
// A CVE ticket used to say which hosts and which QIDs, and nothing about the
// fix: IT looked every QID up in the console. Two things in Qualys answer it.
//
//   - The KnowledgeBase record of each QID: its title, SOLUTION text,
//     PATCHABLE, and VENDOR_REFERENCE_LIST, whose links (the VMware advisory,
//     the MSRC page, the Oracle alert) are the fix documents. SOLUTION itself
//     carries no links in the records checked on 2026-12-17.
//   - Each detection's RESULTS: what the scanner saw on that host. For a
//     Windows or .NET QID it names the exact KB the host is missing, with
//     installed and required versions; for other software, the version and
//     the path. Per host, so it goes in the CSV and is grouped on the ticket.
//
// Both are read only for ticketing: the KnowledgeBase only for the QIDs
// detected on hosts, a handful per run, and RESULTS only when EnableEvidence
// was called.

// EnableEvidence makes detection lookups ask for and keep each detection's
// RESULTS (DetectionSummary.Evidence, Result.Evidence).
func (c *Client) EnableEvidence() { c.evidence = true }

// maxEvidence bounds one host's RESULTS for one QID. A Windows result naming
// the missing KB and two versions is about 200 bytes; a long one is a file
// listing, and the start of it is what says what was found.
const maxEvidence = 400

// cleanEvidence makes one RESULTS text safe to print: control characters
// other than newline and tab removed, anything that checks itself as a tax
// id, IBAN or card number removed (redact.Strict, which leaves versions and
// paths alone), blank lines dropped, and cut to maxEvidence.
func cleanEvidence(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return r
		}
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, html.UnescapeString(s))
	s = redact.Strict(s)
	var lines []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(kbSpaceRE.ReplaceAllString(l, " ")); l != "" {
			lines = append(lines, l)
		}
	}
	return clip(strings.Join(lines, "\n"), maxEvidence)
}

// fixChunk QIDs per KnowledgeBase request. They go in a GET URL; ticketing
// asks for a few at a time, so this only bounds a pathological call.
const fixChunk = 100

// maxFixText bounds a SOLUTION. The ones seen run 400-1,900 characters; a
// longer one is a table of every KB for every Windows build, which the
// ticket's per-host KBs replace.
const maxFixText = 4000

// Fixes reads the KnowledgeBase record of each QID. IDs that are not QIDs
// are skipped. A failed chunk costs its own QIDs, not the rest; the error
// says which. Implements vulnlookup.FixFetcher.
func (c *Client) Fixes(ctx context.Context, ids []string) (map[string]vulnlookup.Fix, error) {
	var qids []int
	seen := map[int]bool{}
	for _, id := range ids {
		n, err := strconv.Atoi(strings.TrimSpace(id))
		if err != nil || n <= 0 || seen[n] {
			continue
		}
		seen[n] = true
		qids = append(qids, n)
	}
	sort.Ints(qids)
	out := map[string]vulnlookup.Fix{}
	var errs []error
	for i := 0; i < len(qids); i += fixChunk {
		end := min(i+fixChunk, len(qids))
		params := url.Values{}
		params.Set("action", "list")
		params.Set("details", "All")
		params.Set("ids", joinInts(qids[i:end]))
		body, err := c.doQualysGET(ctx, c.baseURL+"/api/4.0/fo/knowledge_base/vuln/?"+params.Encode())
		if err == nil {
			var got map[string]vulnlookup.Fix
			if got, err = parseFixes(body); err == nil {
				for k, v := range got {
					out[k] = v
				}
				continue
			}
		}
		errs = append(errs, fmt.Errorf("KnowledgeBase QIDs %d-%d: %w", qids[i], qids[end-1], err))
	}
	return out, errors.Join(errs...)
}

// kbFixVuln is the part of a KnowledgeBase VULN a fix needs. Element names as
// the API documents them and as the records of 2026-12-17 carry them. A
// rename parses to empty strings, and the ticket then shows less, never
// something wrong.
type kbFixVuln struct {
	QID        int    `xml:"QID"`
	Title      string `xml:"TITLE"`
	Patchable  string `xml:"PATCHABLE"`
	Solution   string `xml:"SOLUTION"`
	VendorRefs []struct {
		ID  string `xml:"ID"`
		URL string `xml:"URL"`
	} `xml:"VENDOR_REFERENCE_LIST>VENDOR_REFERENCE"`
	Software []struct {
		Vendor  string `xml:"VENDOR"`
		Product string `xml:"PRODUCT"`
	} `xml:"SOFTWARE_LIST>SOFTWARE"`
}

func parseFixes(body []byte) (map[string]vulnlookup.Fix, error) {
	var doc struct {
		Code  string      `xml:"RESPONSE>CODE"`
		Text  string      `xml:"RESPONSE>TEXT"`
		Vulns []kbFixVuln `xml:"RESPONSE>VULN_LIST>VULN"`
	}
	if err := xml.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("the KnowledgeBase response is not the expected XML: %w", err)
	}
	if strings.TrimSpace(doc.Code) != "" {
		return nil, fmt.Errorf("qualys refused the KnowledgeBase request (%s): %s",
			safeOneLine(doc.Code, 20), safeOneLine(doc.Text, 200))
	}
	out := map[string]vulnlookup.Fix{}
	for _, v := range doc.Vulns {
		if v.QID == 0 {
			continue
		}
		f := vulnlookup.Fix{
			ID:        strconv.Itoa(v.QID),
			Title:     safeOneLine(v.Title, 200),
			Solution:  bound(htmlToText(v.Solution), maxFixText),
			Patchable: strings.TrimSpace(v.Patchable),
		}
		if f.Patchable != "0" && f.Patchable != "1" {
			f.Patchable = ""
		}
		for _, r := range v.VendorRefs {
			id := safeOneLine(r.ID, 120)
			if id == "" {
				continue
			}
			f.VendorRefs = append(f.VendorRefs, vulnlookup.VendorRef{ID: id, URL: httpURL(r.URL)})
		}
		for _, sw := range v.Software {
			vp := strings.ToLower(safeOneLine(sw.Vendor, 60) + "/" + safeOneLine(sw.Product, 80))
			if vp != "/" {
				f.Software = append(f.Software, vp)
			}
		}
		out[f.ID] = f
	}
	return out, nil
}

// httpURL keeps a link only when it is an absolute http(s) URL with a host
// and nothing that could end a wiki-markup link early.
func httpURL(raw string) string {
	raw = strings.TrimSpace(html.UnescapeString(raw))
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return ""
	}
	if strings.ContainsAny(raw, " |[]{}\n\r\t") {
		return ""
	}
	return raw
}

// safeOneLine is a field for one line: tags and entities resolved, control
// characters and runs of space collapsed, cut to n runes.
func safeOneLine(s string, n int) string {
	s = htmlToText(s)
	s = strings.Join(strings.FieldsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}), " ")
	return clip(s, n)
}

var (
	kbAnchorRE = regexp.MustCompile(`(?is)<a\s[^>]*href\s*=\s*["']([^"']+)["'][^>]*>(.*?)</a>`)
	kbBlockRE  = regexp.MustCompile(`(?i)<br\s*/?>|</?(p|div|tr|h[1-6]|ul|ol|table)[^>]*>`)
	kbItemRE   = regexp.MustCompile(`(?i)<li[^>]*>`)
	kbTagRE    = regexp.MustCompile(`(?s)<[^>]*>`)
	kbBlankRE  = regexp.MustCompile(`\n{3,}`)
	kbSpaceRE  = regexp.MustCompile(`[ \t\r\f\v]+`)
)

// htmlToText keeps paragraphs, list items and http(s) link targets, as
// "text (url)". The same reduction as the web-app lane's
// (internal/appscan/qualys), kept separate so the two lanes do not share a
// package for one function.
func htmlToText(s string) string {
	s = kbAnchorRE.ReplaceAllStringFunc(s, func(m string) string {
		sub := kbAnchorRE.FindStringSubmatch(m)
		href := httpURL(sub[1])
		text := strings.TrimSpace(kbTagRE.ReplaceAllString(sub[2], ""))
		switch {
		case href == "":
			return text
		case text == "" || text == href:
			return href
		}
		return text + " (" + href + ")"
	})
	s = kbItemRE.ReplaceAllString(s, "\n- ")
	s = kbBlockRE.ReplaceAllString(s, "\n")
	s = kbTagRE.ReplaceAllString(s, "")
	s = html.UnescapeString(s)
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = strings.TrimSpace(kbSpaceRE.ReplaceAllString(l, " "))
	}
	s = strings.Join(lines, "\n")
	s = kbBlankRE.ReplaceAllString(s, "\n\n")
	return strings.TrimSpace(s)
}

// bound cuts s to n bytes at a sentence or line end where it can, and marks
// the cut.
func bound(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := clip(s, n)
	if i := strings.LastIndexAny(cut, ".\n"); i > n/2 {
		cut = cut[:i+1]
	}
	return strings.TrimSpace(cut) + " [...]"
}

// clip cuts s to at most n bytes without splitting a rune.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func utf8RuneStart(b byte) bool { return b&0xC0 != 0x80 }
