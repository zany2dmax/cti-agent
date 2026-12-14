package vmscan

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// # THE SLA PROBE
//
// The out-of-SLA tickets (BACKLOG) need three things this lane has never read:
// every confirmed detection with its severity and first-found date, how much of
// that the superseded-QID filter removes, and which KnowledgeBase fields could
// group QIDs that one patch fixes. Before any of that is designed into tickets,
// cti-vmscan --sla-probe reads them once, read-only, and prints counts.
//
// It prints no host name, IP or Qualys host id: the output is meant to be
// pasted into a conversation. QIDs, titles and vendor references are Qualys's
// public KnowledgeBase, not ours.

// Detection is one confirmed vulnerability on one host.
type Detection struct {
	HostID     string
	QID        int
	Severity   int
	Status     string
	Type       string
	FirstFound time.Time
	LastFound  time.Time
}

// DetectionQuery is what FetchDetections asks Qualys for.
type DetectionQuery struct {
	Severities       []int    // 1-5; required
	FilterSuperseded bool     // filter_superseded_qids=1
	TagsInclude      []string // only assets carrying every one of these tags (by name)
	TagsExclude      []string // and none of these
	PageHosts        int      // truncation_limit; default 500
	MaxPages         int      // stop after this many pages; default 1000
}

type xmlDetectionPage struct {
	XMLName xml.Name `xml:"HOST_LIST_VM_DETECTION_OUTPUT"`
	Hosts   []struct {
		ID         string `xml:"ID"`
		Detections []struct {
			QID        string `xml:"QID"`
			Type       string `xml:"TYPE"`
			Severity   string `xml:"SEVERITY"`
			Status     string `xml:"STATUS"`
			FirstFound string `xml:"FIRST_FOUND_DATETIME"`
			LastFound  string `xml:"LAST_FOUND_DATETIME"`
		} `xml:"DETECTION_LIST>DETECTION"`
	} `xml:"RESPONSE>HOST_LIST>HOST"`
	WarningURL string `xml:"RESPONSE>WARNING>URL"`
	Code       string `xml:"RESPONSE>CODE"`
	Text       string `xml:"RESPONSE>TEXT"`
}

// ParseDetectionPage reads one page of the Host Detection API. next is the
// following page's URL as Qualys gave it ("" on the last page); the caller
// checks it before following it, because the request carries credentials.
func ParseDetectionPage(body []byte) (dets []Detection, next string, err error) {
	var x xmlDetectionPage
	if err := xml.Unmarshal(body, &x); err != nil {
		// Qualys answers some refusals with SIMPLE_RETURN, not the list root.
		var s struct {
			Code string `xml:"RESPONSE>CODE"`
			Text string `xml:"RESPONSE>TEXT"`
		}
		if xml.Unmarshal(body, &s) == nil && (s.Code != "" || s.Text != "") {
			return nil, "", fmt.Errorf("qualys refused the detection list (%s): %s",
				strings.TrimSpace(s.Code), strings.TrimSpace(s.Text))
		}
		return nil, "", fmt.Errorf("the detection list did not parse: %w", err)
	}
	if x.Code != "" {
		return nil, "", fmt.Errorf("qualys refused the detection list (%s): %s",
			strings.TrimSpace(x.Code), strings.TrimSpace(x.Text))
	}
	for _, h := range x.Hosts {
		for _, d := range h.Detections {
			qid, err := strconv.Atoi(strings.TrimSpace(d.QID))
			if err != nil {
				continue
			}
			sev, _ := strconv.Atoi(strings.TrimSpace(d.Severity))
			dets = append(dets, Detection{
				HostID:     strings.TrimSpace(h.ID),
				QID:        qid,
				Severity:   sev,
				Status:     strings.TrimSpace(d.Status),
				Type:       strings.TrimSpace(d.Type),
				FirstFound: qualysTime(d.FirstFound),
				LastFound:  qualysTime(d.LastFound),
			})
		}
	}
	return dets, strings.TrimSpace(x.WarningURL), nil
}

// sameAPI turns a next-page URL from a response body into a path and query on
// the configured API, refusing one that points anywhere else.
func sameAPI(baseURL, next string) (string, url.Values, error) {
	n, err := url.Parse(next)
	if err != nil {
		return "", nil, fmt.Errorf("unusable next-page URL from Qualys: %v", err)
	}
	b, err := url.Parse(strings.TrimRight(baseURL, "/"))
	if err != nil {
		return "", nil, fmt.Errorf("unusable QUALYS_BASE_URL: %v", err)
	}
	if !strings.EqualFold(n.Scheme, b.Scheme) || !strings.EqualFold(n.Host, b.Host) {
		return "", nil, fmt.Errorf("next-page URL points at %s://%s, not %s://%s - not followed",
			n.Scheme, n.Host, b.Scheme, b.Host)
	}
	return n.Path, n.Query(), nil
}

// FetchDetections reads every page of confirmed, open detections for the
// query's severities and hands each page to each. complete is false when a
// later page failed, its next-page URL was refused, or MaxPages was reached;
// the pages already handed over stand. A failed first page is an error.
func FetchDetections(ctx context.Context, baseURL, username, password string, dq DetectionQuery,
	each func([]Detection)) (pages int, complete bool, err error) {
	if len(dq.Severities) == 0 {
		return 0, false, errors.New("no severities to ask for")
	}
	if dq.PageHosts <= 0 {
		dq.PageHosts = 500
	}
	if dq.MaxPages <= 0 {
		dq.MaxPages = 1000
	}
	sevs := make([]string, len(dq.Severities))
	for i, s := range dq.Severities {
		sevs[i] = strconv.Itoa(s)
	}
	path := "/api/4.0/fo/asset/host/vm/detection/"
	q := url.Values{}
	q.Set("action", "list")
	q.Set("show_results", "0")
	q.Set("show_igs", "0")
	q.Set("include_vuln_type", "confirmed")
	q.Set("status", "New,Active,Re-Opened")
	q.Set("severities", strings.Join(sevs, ","))
	q.Set("truncation_limit", strconv.Itoa(dq.PageHosts))
	if dq.FilterSuperseded {
		q.Set("filter_superseded_qids", "1")
	}
	// The asset scope the VMDR dashboard uses (agent assets, less an excluded
	// tag). Without it, an asset found by both a scan and its agent is
	// counted twice.
	if len(dq.TagsInclude) > 0 || len(dq.TagsExclude) > 0 {
		q.Set("use_tags", "1")
		q.Set("tag_set_by", "name")
		if len(dq.TagsInclude) > 0 {
			q.Set("tag_include_selector", "all")
			q.Set("tag_set_include", strings.Join(dq.TagsInclude, ","))
		}
		if len(dq.TagsExclude) > 0 {
			q.Set("tag_exclude_selector", "any")
			q.Set("tag_set_exclude", strings.Join(dq.TagsExclude, ","))
		}
	}
	for {
		if pages == dq.MaxPages {
			return pages, false, nil
		}
		body, err := qualysGet(ctx, baseURL, username, password, path, q, "detection list")
		if err == nil {
			var dets []Detection
			var next string
			if dets, next, err = ParseDetectionPage(body); err == nil {
				pages++
				each(dets)
				if next == "" {
					return pages, true, nil
				}
				if path, q, err = sameAPI(baseURL, next); err == nil {
					continue
				}
			}
		}
		if pages == 0 || ctx.Err() != nil {
			return pages, false, err
		}
		return pages, false, nil
	}
}

// AgeBands are the probe's age columns, in days since first found.
var AgeBands = []struct {
	Label string
	Max   int // inclusive; -1 for no limit
}{{"0-30", 30}, {"31-60", 60}, {"61-90", 90}, {"91-180", 180}, {"181-365", 365}, {">365", -1}}

// SevStats counts one severity's detections.
type SevStats struct {
	Detections int
	QIDHosts   map[int]int
	Bands      []int // parallel to AgeBands
	NoDate     int
}

// SLAProbe accumulates detection counts across pages.
type SLAProbe struct {
	Now      time.Time
	Hosts    map[string]struct{}
	BySev    map[int]*SevStats
	ByStatus map[string]int
	ByType   map[string]int
	Total    int
}

// NewSLAProbe starts an empty count, ageing detections against now.
func NewSLAProbe(now time.Time) *SLAProbe {
	return &SLAProbe{Now: now, Hosts: map[string]struct{}{}, BySev: map[int]*SevStats{},
		ByStatus: map[string]int{}, ByType: map[string]int{}}
}

// Add counts one page of detections.
func (p *SLAProbe) Add(dets []Detection) {
	for _, d := range dets {
		p.Total++
		p.Hosts[d.HostID] = struct{}{}
		p.ByStatus[d.Status]++
		p.ByType[d.Type]++
		s := p.BySev[d.Severity]
		if s == nil {
			s = &SevStats{QIDHosts: map[int]int{}, Bands: make([]int, len(AgeBands))}
			p.BySev[d.Severity] = s
		}
		s.Detections++
		s.QIDHosts[d.QID]++
		if d.FirstFound.IsZero() {
			s.NoDate++
			continue
		}
		age := int(p.Now.Sub(d.FirstFound).Hours() / 24)
		for i, b := range AgeBands {
			if b.Max < 0 || age <= b.Max {
				s.Bands[i]++
				break
			}
		}
	}
}

// QIDs is the number of distinct QIDs across every severity.
func (p *SLAProbe) QIDs() int {
	n := 0
	for _, s := range p.BySev {
		n += len(s.QIDHosts)
	}
	return n
}

// TopQIDs returns up to n QIDs with the most hosts, most first, then by QID.
func (p *SLAProbe) TopQIDs(n int) []QIDCount {
	var all []QIDCount
	for sev, s := range p.BySev {
		for q, h := range s.QIDHosts {
			all = append(all, QIDCount{QID: q, Severity: sev, Hosts: h})
		}
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].Hosts != all[j].Hosts {
			return all[i].Hosts > all[j].Hosts
		}
		return all[i].QID < all[j].QID
	})
	if len(all) > n {
		all = all[:n]
	}
	return all
}

// QIDCount is one QID and how many hosts have it.
type QIDCount struct {
	QID, Severity, Hosts int
}

// KBVuln is what the probe shows of one KnowledgeBase entry.
type KBVuln struct {
	QID        int
	Title      string
	Category   string
	Patchable  string
	VendorRefs []string
	Software   []string // "vendor/product" from SOFTWARE_LIST, lower case
	Superseded []string // text of any element whose name mentions SUPERSED
}

// ParseKB reads the KnowledgeBase list API. paths counts, for each element
// path under VULN (VENDOR_REFERENCE_LIST/VENDOR_REFERENCE/ID, say), how many
// entries carry it: that is the census of what grouping could use.
func ParseKB(body []byte) (vulns []KBVuln, paths map[string]int, err error) {
	paths = map[string]int{}
	dec := xml.NewDecoder(bytes.NewReader(body))
	var stack []string
	var cur *KBVuln
	var seen map[string]bool
	var text strings.Builder
	var code, msg, swVendor, swProduct string
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, nil, fmt.Errorf("the KnowledgeBase list did not parse: %w", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			stack = append(stack, t.Name.Local)
			text.Reset()
			if t.Name.Local == "VULN" && cur == nil {
				cur, seen = &KBVuln{}, map[string]bool{}
			} else if cur != nil {
				seen[kbPath(stack)] = true
			}
		case xml.CharData:
			text.Write(t)
		case xml.EndElement:
			v := strings.TrimSpace(text.String())
			name := t.Name.Local
			switch {
			case cur != nil && name == "VULN":
				for p := range seen {
					paths[p]++
				}
				vulns = append(vulns, *cur)
				cur = nil
			case cur != nil:
				switch p := kbPath(stack); {
				case p == "QID":
					cur.QID, _ = strconv.Atoi(v)
				case p == "TITLE":
					cur.Title = v
				case p == "CATEGORY":
					cur.Category = v
				case p == "PATCHABLE":
					cur.Patchable = v
				case p == "VENDOR_REFERENCE_LIST/VENDOR_REFERENCE/ID":
					cur.VendorRefs = append(cur.VendorRefs, v)
				case p == "SOFTWARE_LIST/SOFTWARE/VENDOR":
					swVendor = strings.ToLower(v)
				case p == "SOFTWARE_LIST/SOFTWARE/PRODUCT":
					swProduct = strings.ToLower(v)
				case p == "SOFTWARE_LIST/SOFTWARE":
					if swVendor != "" || swProduct != "" {
						cur.Software = append(cur.Software, swVendor+"/"+swProduct)
					}
					swVendor, swProduct = "", ""
				case strings.Contains(p, "SUPERSED") && v != "":
					cur.Superseded = append(cur.Superseded, v)
				}
			case name == "CODE" && len(stack) >= 2 && stack[len(stack)-2] == "RESPONSE":
				code = v
			case name == "TEXT" && len(stack) >= 2 && stack[len(stack)-2] == "RESPONSE":
				msg = v
			}
			stack = stack[:len(stack)-1]
			text.Reset()
		}
	}
	if code != "" {
		return nil, nil, fmt.Errorf("qualys refused the KnowledgeBase list (%s): %s", code, msg)
	}
	return vulns, paths, nil
}

// kbPath is the element path below VULN, or "" outside one.
func kbPath(stack []string) string {
	for i, s := range stack {
		if s == "VULN" {
			return strings.Join(stack[i+1:], "/")
		}
	}
	return ""
}

// FetchKB reads the KnowledgeBase entries for qids, with every detail.
func FetchKB(ctx context.Context, baseURL, username, password string, qids []int) ([]KBVuln, map[string]int, error) {
	ids := make([]string, len(qids))
	for i, q := range qids {
		ids[i] = strconv.Itoa(q)
	}
	q := url.Values{}
	q.Set("action", "list")
	q.Set("details", "All")
	q.Set("ids", strings.Join(ids, ","))
	body, err := qualysGet(ctx, baseURL, username, password, "/api/4.0/fo/knowledge_base/vuln/", q, "KnowledgeBase list")
	if err != nil {
		return nil, nil, err
	}
	return ParseKB(body)
}

// ParseTagList reads a comma-separated list of Qualys tag names, as the
// VMSCAN_SLA_TAGS_* settings hold them. The API takes the list
// comma-separated, so a name cannot itself hold a comma.
func ParseTagList(v string) []string {
	var out []string
	for _, f := range strings.Split(v, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}
