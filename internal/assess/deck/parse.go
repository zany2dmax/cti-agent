package deck

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Severity levels as the deck tags them.
const (
	Critical = "CRITICAL"
	High     = "HIGH"
	Medium   = "MEDIUM"
	Low      = "LOW"
	Info     = "INFO"
)

// Severities in order, worst first.
var Severities = []string{Critical, High, Medium, Low, Info}

// Deck is everything read from one deck. It is what findings.json holds.
type Deck struct {
	ReportDate     string    `json:"report_date,omitempty"`
	PreviousPull   string    `json:"previous_pull,omitempty"`
	CurrentPull    string    `json:"current_pull,omitempty"`
	RiskLevel      string    `json:"risk_level,omitempty"`
	ActiveFindings int       `json:"active_findings,omitempty"`
	Areas          []Area    `json:"areas"`
	Sections       []Section `json:"sections"`
	Unread         []Unread  `json:"unread,omitempty"`
	Slides         int       `json:"slides"`
}

// Area is one numbered finding area from the trend tables, with its metrics.
type Area struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Metrics []Metric `json:"metrics"`
	Slide   int      `json:"slide"`
}

// Metric is one trend-table row: previous and current counts and the change
// the deck prints (unsigned; "-" means none).
type Metric struct {
	Name     string `json:"name"`
	Previous int    `json:"previous"`
	Current  int    `json:"current"`
	Change   string `json:"change"`
	New      bool   `json:"new,omitempty"` // the table gives no previous count
}

// Delta is current minus previous, 0 when there is no previous count.
func (m Metric) Delta() int {
	if m.New {
		return 0
	}
	return m.Current - m.Previous
}

// Section is one finding on a slide: its ID ("3a", "26"), name, and either
// lettered items (the SaaS and cloud slides) or plain text (the identity and
// endpoint slides, which carry no severity tags).
type Section struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Items  []Item `json:"items,omitempty"`
	Text   string `json:"text,omitempty"`
	Slide  int    `json:"slide"`
	AIRead bool   `json:"ai_read,omitempty"`
}

// AreaID is the section's area number: "3" for "3a".
func (s Section) AreaID() string { return strings.TrimRight(s.ID, "abcdefghijklmnopqrstuvwxyz") }

// Item is one lettered finding.
type Item struct {
	Letter         string     `json:"letter"`
	Severity       string     `json:"severity"`
	New            bool       `json:"new,omitempty"`
	Resolved       bool       `json:"resolved,omitempty"`
	Count          *int       `json:"count,omitempty"`
	Delta          *int       `json:"delta,omitempty"`
	Text           string     `json:"text"`
	Recommendation string     `json:"recommendation,omitempty"`
	WordDigit      []Mismatch `json:"word_digit,omitempty"`
}

// Mismatch is a number written as a word and digits that disagree: "Five (7)".
type Mismatch struct {
	Text   string `json:"text"`
	Word   int    `json:"word"`
	Digits int    `json:"digits"`
}

// Unread is something the parser could not read, said plainly.
type Unread struct {
	Slide  int    `json:"slide,omitempty"`
	ID     string `json:"id,omitempty"`
	Reason string `json:"reason"`
}

// Key is the finding's ID with its letter: "3a.c".
func Key(sectionID, letter string) string {
	if letter == "" {
		return sectionID
	}
	return sectionID + "." + letter
}

var (
	reDate       = regexp.MustCompile(`\b(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\.? (\d{1,2}),? (\d{4})\b`)
	rePrevPull   = regexp.MustCompile(`(?i)previous pull date:\s*` + reDate.String())
	reCurrPull   = regexp.MustCompile(`(?i)current pull date:\s*` + reDate.String())
	reLevel      = regexp.MustCompile(`^(CRITICAL|HIGH|MEDIUM|LOW)$`)
	reRiskInline = regexp.MustCompile(`(?i)observed risk level:?\s*(CRITICAL|HIGH|MEDIUM|LOW)\b`)
	reActive     = regexp.MustCompile(`(?i)^(\d{1,3})\s*active findings$`)
	reNumber     = regexp.MustCompile(`^\d[\d,]*$`)
	reAreaID     = regexp.MustCompile(`^\d{1,2}$`)
	reNoCount    = regexp.MustCompile(`(?i)^(?:[-–—]|n/?a|new|none)?$`)
	reTitle      = regexp.MustCompile(`^(\d{1,2}[a-z]?)\s+(\S.*)$`)
	reNIST       = regexp.MustCompile(`\s*[–—-]\s*NIST CSF\b.*$`)
	reItem       = regexp.MustCompile(`(?i)^([a-z])\)\s*((?:\[\s*(?:NEW|RESOLVED)\s*\]\s*)*)\[\s*(CRITICAL|HIGH|MEDIUM|LOW|INFO)\s*\]\s*((?:\[\s*(?:NEW|RESOLVED)\s*\]\s*)*)(.*)$`)
	reLooseTag   = regexp.MustCompile(`(?i)\[\s*(CRITICAL|HIGH|MEDIUM|LOW|INFO)\s*\]|^[a-z]\)\s*\[`)
	reLettered   = regexp.MustCompile(`^[a-z]\)\s`)
	reTaggedCell = regexp.MustCompile(`(?i)^(?:[a-z]\)\s*)?\[\s*(CRITICAL|HIGH|MEDIUM|LOW|INFO)\s*\]`)
)

// boilerplate is slide furniture that is never part of a finding's text.
var boilerplate = map[string]bool{
	"legend": true, "high": true, "low": true, "medium": true, "critical": true, "info": true,
	"critical medium": true, "info trending": true, "trending": true, "findings": true,
	"findings legend": true, "saas security findings": true,
}

func isBoilerplate(t string) bool {
	l := strings.ToLower(strings.TrimSpace(t))
	return boilerplate[l] || strings.HasPrefix(l, "data pull date:") || strings.HasPrefix(l, "*previous pull date")
}

// Parse reads a deck's slides into findings.
func Parse(slides []Slide) Deck {
	d := Deck{Slides: len(slides)}
	areas := map[string]int{} // area ID -> index in d.Areas
	left := maxDeckBytes
	for _, s := range slides {
		if s.Hidden {
			// Kept in the file but not part of the report: an old finding
			// parked at the back, with last spring's dates and counts.
			continue
		}
		s.Lines = capLines(&d, s, &left)
		readHeader(&d, s)
		if isTrendSlide(s) {
			readTrends(&d, areas, s)
			continue
		}
		d.Sections = append(d.Sections, readSections(&d, s)...)
	}
	if d.RiskLevel == "" {
		d.Unread = append(d.Unread, Unread{Reason: "could not read the observed risk level"})
	}
	if d.ReportDate == "" {
		d.Unread = append(d.Unread, Unread{Reason: "could not read the report date on the cover"})
	}
	if d.CurrentPull == "" {
		d.Unread = append(d.Unread, Unread{Reason: "could not read the data pull dates"})
	}
	if len(d.Areas) == 0 {
		d.Unread = append(d.Unread, Unread{Reason: "found no trend tables"})
	}
	read := map[string]bool{}
	letters := map[string]string{} // area ID -> the letters of its sections
	for _, s := range d.Sections {
		read[s.AreaID()] = true
		letters[s.AreaID()] += strings.TrimPrefix(s.ID, s.AreaID())
	}
	for _, s := range d.Sections {
		// 3a and 3c without 3b: a slide was lost, though the area has others.
		if l := strings.TrimPrefix(s.ID, s.AreaID()); l > "a" && !strings.Contains(letters[s.AreaID()], string(l[0]-1)) {
			d.Unread = append(d.Unread, Unread{Slide: s.Slide, ID: s.AreaID() + string(l[0]-1), Reason: "found " + s.ID + " but no finding slide before it with this ID"})
		}
	}
	for _, a := range d.Areas {
		if !read[a.ID] {
			// The check on the parser itself: a deck whose layout changed
			// must say so, not come out as a month with no findings.
			d.Unread = append(d.Unread, Unread{Slide: a.Slide, ID: a.ID, Reason: "the trend table names this area but no finding slide was read for it"})
		}
		if len(a.Metrics) == 0 {
			d.Unread = append(d.Unread, Unread{Slide: a.Slide, ID: a.ID, Reason: "the trend table names this area but has no counts for it"})
		}
	}
	sort.SliceStable(d.Sections, func(i, j int) bool { return d.Sections[i].Slide < d.Sections[j].Slide })
	sort.SliceStable(d.Areas, func(i, j int) bool { return idLess(d.Areas[i].ID, d.Areas[j].ID) })
	return d
}

// Limits on the text that is read. A real paragraph is a few hundred bytes.
// The zip's caps bound memory; these bound the time a crafted deck can take,
// since the reading below and in the packages after it is slow for text made
// to be slow, though no longer worse than in proportion to its length.
const (
	maxLineBytes = 4 << 10  // one paragraph or table cell
	maxTextBytes = 16 << 10 // one item's text, its recommendation, or a section's plain text
	maxDeckBytes = 4 << 20  // all the text of a deck; a real one has a few hundred KB
)

// cut is s within max bytes, ending on a whole character.
func cut(s string, max int) (string, bool) {
	if len(s) <= max {
		return s, false
	}
	for max > 0 && !utf8.RuneStart(s[max]) {
		max--
	}
	return s[:max], true
}

// capLines is the slide's lines with none longer than maxLineBytes, and none
// at all once the deck's text has passed maxDeckBytes; left is what remains
// of that. What is cut is reported. The caller's slide is left as it is.
func capLines(d *Deck, s Slide, left *int) []Line {
	out := make([]Line, 0, len(s.Lines))
	long := 0
	for _, l := range s.Lines {
		if l.Cells != nil {
			cells := make([]string, len(l.Cells))
			was := long
			for j, c := range l.Cells {
				var over bool
				if cells[j], over = cut(c, maxLineBytes); over && long == was {
					long++
				}
			}
			l.Cells, l.Text = cells, strings.Join(cells, "\t")
		} else {
			var over bool
			if l.Text, over = cut(l.Text, maxLineBytes); over {
				long++
			}
		}
		if *left < len(l.Text) {
			if *left >= 0 {
				d.Unread = append(d.Unread, Unread{Slide: s.N, Reason: fmt.Sprintf("the deck has more than %s bytes of text, so nothing from here on is read", Itoa(maxDeckBytes))})
			}
			*left = -1
			break
		}
		*left -= len(l.Text)
		out = append(out, l)
	}
	if long > 0 {
		d.Unread = append(d.Unread, Unread{Slide: s.N, Reason: fmt.Sprintf("%d paragraph%s longer than %s bytes, so only the start is read",
			long, map[bool]string{true: " is", false: "s are"}[long == 1], Itoa(maxLineBytes))})
	}
	return out
}

// readHeader picks up the report date, pull dates, risk level and the number
// of active findings, wherever they are.
func readHeader(d *Deck, s Slide) {
	for i, l := range s.Lines {
		t := l.Text
		if d.ReportDate == "" && s.N == 1 {
			if m := reDate.FindString(t); m != "" {
				d.ReportDate = canonDate(reDate.FindStringSubmatch(m))
			}
		}
		if m := rePrevPull.FindStringSubmatch(t); m != nil && d.PreviousPull == "" {
			d.PreviousPull = canonDate(m)
		}
		if m := reCurrPull.FindStringSubmatch(t); m != nil && d.CurrentPull == "" {
			d.CurrentPull = canonDate(m)
		}
		if d.RiskLevel == "" {
			if m := reRiskInline.FindStringSubmatch(t); m != nil {
				d.RiskLevel = strings.ToUpper(m[1])
			} else if strings.EqualFold(t, "Observed Risk Level") {
				d.RiskLevel = neighbour(s.Lines, i, func(x string) bool { return reLevel.MatchString(x) })
			}
		}
		if d.ActiveFindings == 0 {
			if m := reActive.FindStringSubmatch(t); m != nil {
				d.ActiveFindings, _ = strconv.Atoi(m[1])
			} else if strings.EqualFold(t, "Active Findings") {
				if n := neighbour(s.Lines, i, func(x string) bool { return reNumber.MatchString(x) && len(x) <= 3 }); n != "" {
					d.ActiveFindings, _ = strconv.Atoi(n)
				}
			}
		}
	}
}

// canonDate writes a matched date in full: "January 2, 2027".
func canonDate(m []string) string {
	t, err := time.Parse("Jan 2 2006", m[1]+" "+m[2]+" "+m[3])
	if err != nil {
		return ""
	}
	return t.Format("January 2, 2006")
}

// neighbour is the line just before or just after i that ok accepts, the one
// after first; "" when neither does.
func neighbour(lines []Line, i int, ok func(string) bool) string {
	if i+1 < len(lines) && ok(lines[i+1].Text) {
		return lines[i+1].Text
	}
	if i > 0 && ok(lines[i-1].Text) {
		return lines[i-1].Text
	}
	return ""
}

func isTrendSlide(s Slide) bool {
	for _, l := range s.Lines {
		if _, ok := trendColumns(l); ok {
			return true
		}
	}
	return false
}

// columns are the places of a trend table's columns in its rows; change is
// -1 when the table has none.
type columns struct{ metric, previous, current, change int }

// trendColumns reads a trend table's header row. Only a table row counts: a
// finding's text can hold the same words.
func trendColumns(l Line) (columns, bool) {
	c := columns{-1, -1, -1, -1}
	for i, t := range l.Cells {
		switch t = strings.ToLower(t); {
		case strings.HasPrefix(t, "metric"):
			c.metric = i
		case strings.HasPrefix(t, "previous"):
			c.previous = i
		case strings.HasPrefix(t, "current"):
			c.current = i
		case strings.HasPrefix(t, "chg"), strings.HasPrefix(t, "change"):
			c.change = i
		}
	}
	return c, c.metric >= 0 && c.previous >= 0 && c.current >= 0
}

// readTrends reads the area rows ("6 | Example Misconfigurations") and the
// metric rows under each. A row it does not understand is reported.
func readTrends(d *Deck, areas map[string]int, s Slide) {
	var col columns
	cur, box := -1, 0
	for _, l := range s.Lines {
		if c, ok := trendColumns(l); ok {
			col, cur, box = c, -1, l.Box
			continue
		}
		if l.Cells == nil || box == 0 || l.Box != box {
			continue
		}
		cell := func(i int) string {
			if i < 0 || i >= len(l.Cells) {
				return ""
			}
			return l.Cells[i]
		}
		unread := func(id, name, why string) {
			d.Unread = append(d.Unread, Unread{Slide: s.N, ID: id, Reason: fmt.Sprintf("trend row %q: %s", name, why)})
		}
		prev, now := cell(col.previous), cell(col.current)
		first, name := l.Cells[0], cell(col.metric)
		counts := prev != "" || now != ""
		if col.metric > 0 && reAreaID.MatchString(first) && name != "" {
			if i, ok := areas[first]; ok {
				cur = i
			} else {
				d.Areas = append(d.Areas, Area{ID: first, Name: name, Slide: s.N})
				cur = len(d.Areas) - 1
				areas[first] = cur
			}
			if !counts {
				continue
			}
		} else if name = first; name == "" {
			// The metric's name fills the "#" and "Metric" columns, merged.
			name = cell(col.metric)
		}
		if cur < 0 {
			unread("", name, "no area is named above it in its table")
			continue
		}
		id := d.Areas[cur].ID
		if !reNumber.MatchString(now) {
			unread(id, name, fmt.Sprintf("the current count %q is not a number", now))
			continue
		}
		m := Metric{Name: name, Current: atoi(now), Change: cell(col.change)}
		switch {
		case reNumber.MatchString(prev):
			m.Previous = atoi(prev)
		case reNoCount.MatchString(prev):
			m.New = true
		default:
			unread(id, name, fmt.Sprintf("the previous count %q is not a number", prev))
			continue
		}
		if m.Change == "" || m.Change == "–" || m.Change == "—" {
			m.Change = "-"
		}
		d.Areas[cur].Metrics = append(d.Areas[cur].Metrics, m)
	}
}

// How close two boxes must be to count as side by side, and how far above
// its heading a finding's text box may start, in points. The text box
// usually starts just above the heading and runs behind it.
const (
	sameRow   = 15
	bodyAbove = 20
	// The name's box starts at least this far right of the ID's; the text
	// box starts closer.
	nameRight = 20
	// IDs on one slide line up; a number elsewhere is a figure or the page.
	sameColumn = 10
	maxName    = 200
)

var reBadge = regexp.MustCompile(`^(\d{1,2}[A-Za-z]?)\.?$`)

// heading is one finding's ID and name, and where on the slide they are.
type heading struct {
	id, name string
	y        int
	x        int
	nist     bool
	boxes    [2]int // the ID's box and the name's
}

// readSections reads one finding slide: none for a slide that is not one (a
// cover, an agenda, a chart page), several when it holds several findings.
func readSections(d *Deck, s Slide) []Section {
	if hs := headings(d, s); len(hs) > 0 {
		return placedSections(d, s, hs)
	}
	id, name, at := titleLine(s)
	if id != "" && !looksLikeFinding(s) {
		return nil // "30 Day Plan"
	}
	var body []Line
	for i, l := range s.Lines {
		if i != at && !l.Title {
			body = append(body, l)
		}
	}
	if sec, ok := readSection(d, s.N, id, name, body); ok {
		return []Section{sec}
	}
	return nil
}

// looksLikeFinding says whether a slide carries what every finding slide
// does: the data pull date, a NIST CSF category or a severity tag. A number
// at the start of a title proves nothing.
func looksLikeFinding(s Slide) bool {
	for _, l := range s.Lines {
		if isPullDate(l.Text) || reNIST.MatchString(l.Text) || reLooseTag.MatchString(l.Text) {
			return true
		}
	}
	return false
}

func isPullDate(t string) bool { return strings.HasPrefix(strings.ToLower(t), "data pull date:") }

// titleLine finds a finding's ID and name on one line: the title
// placeholder, or a line like "26 Password Policy ... – NIST CSF". at is -1
// when there is none.
func titleLine(s Slide) (id, name string, at int) {
	for i, l := range s.Lines {
		if m := reTitle.FindStringSubmatch(l.Text); l.Title && m != nil {
			return m[1], areaName(m[2]), i
		}
	}
	for i, l := range s.Lines {
		if l.Cells != nil || reItem.MatchString(l.Text) {
			continue
		}
		if m := reTitle.FindStringSubmatch(l.Text); m != nil && (reNIST.MatchString(l.Text) || strings.Contains(l.Text, " – ")) {
			return m[1], areaName(m[2]), i
		}
	}
	return "", "", -1
}

func areaName(t string) string { return strings.TrimSpace(reNIST.ReplaceAllString(t, "")) }

// headings finds the findings whose ID is in a box of its own ("3a") with
// the name in the box beside it, top to bottom. Numbered steps on other
// pages look alike, so the slide must also carry the data pull date, or the
// name its NIST CSF category.
func headings(d *Deck, s Slide) []heading {
	type box struct {
		text  string
		lines int
		first Line
	}
	boxes, pull := map[int]*box{}, false
	var order []*box
	for _, l := range s.Lines {
		pull = pull || isPullDate(l.Text)
		if !l.Placed || l.Title || l.Cells != nil {
			continue
		}
		b := boxes[l.Box]
		if b == nil {
			b = &box{first: l}
			boxes[l.Box] = b
			order = append(order, b)
		}
		// Only a box of up to three paragraphs is looked at below; joining
		// every paragraph of a long one took time with their number squared.
		if b.lines < 4 {
			b.text = strings.TrimSpace(b.text + " " + l.Text)
		}
		b.lines++
	}
	var all []heading
	for _, b := range order {
		id := reBadge.FindStringSubmatch(b.text)
		if id == nil || b.lines != 1 {
			continue
		}
		// The name is the box level with it, which can have two paragraphs.
		var name *box
		off := func(x *box) int { return abs(x.first.Y - b.first.Y) }
		for _, x := range order {
			if x == b || x.first.X < b.first.X+nameRight || off(x) > sameRow || x.lines > 3 || len(x.text) > maxName ||
				reBadge.MatchString(x.text) || reLooseTag.MatchString(x.text) {
				continue
			}
			if name == nil || off(x) < off(name) || (off(x) == off(name) && x.first.X < name.first.X) {
				name = x
			}
		}
		h := heading{id: strings.ToLower(id[1]), x: b.first.X, y: b.first.Y, boxes: [2]int{b.first.Box, 0}}
		if name != nil {
			h.name, h.nist, h.boxes[1] = areaName(name.text), reNIST.MatchString(name.text), name.first.Box
		}
		if pull || h.nist {
			all = append(all, h)
		}
	}
	if len(all) == 0 {
		return nil
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].y < all[j].y })
	// The finding IDs line up under the leftmost one of the top row.
	col := all[0].x
	for _, h := range all {
		if h.y-all[0].y <= sameRow && h.x < col {
			col = h.x
		}
	}
	var out []heading
	for _, h := range all {
		switch {
		case abs(h.x-col) > sameColumn:
			if h.nist {
				d.Unread = append(d.Unread, Unread{Slide: s.N, ID: h.id, Reason: "a finding is beside another on the slide, so their text cannot be told apart"})
			}
			continue
		case h.name == "":
			// Still a heading: the text under it is not the finding's above.
			d.Unread = append(d.Unread, Unread{Slide: s.N, ID: h.id, Reason: "the slide has this finding ID but no heading beside it"})
		}
		out = append(out, h)
	}
	return out
}

// placedSections gives each box of text to the finding whose heading is the
// nearest above it. The order of the boxes in the file says nothing: a slide
// can store its second finding first.
func placedSections(d *Deck, s Slide, hs []heading) []Section {
	used := map[int]bool{}
	for _, h := range hs {
		used[h.boxes[0]] = true
		if h.boxes[1] > 0 {
			used[h.boxes[1]] = true
		}
	}
	bodies := make([][]Line, len(hs))
	lost := false
	for _, l := range s.Lines {
		if used[l.Box] || l.Title || isBoilerplate(l.Text) {
			continue
		}
		if !l.Placed && len(hs) > 1 {
			lost = true
			continue
		}
		at := 0
		for i, h := range hs {
			if l.Placed && h.y <= l.Y+bodyAbove {
				at = i
			}
		}
		bodies[at] = append(bodies[at], l)
	}
	if lost {
		d.Unread = append(d.Unread, Unread{Slide: s.N, Reason: "the slide has text with no position, so it cannot be told which finding it belongs to"})
	}
	var out []Section
	for i, h := range hs {
		if sec, ok := readSection(d, s.N, h.id, h.name, bodies[i]); ok {
			out = append(out, sec)
		}
	}
	return out
}

// readSection reads one finding's text into items. ok is false when it has
// no ID.
func readSection(d *Deck, slide int, id, name string, body []Line) (Section, bool) {
	sec := Section{Slide: slide, ID: id, Name: name}
	var cur *Item
	var text, shared []string
	auto := false     // the current item was lettered by PowerPoint
	skipping := false // inside a finding that could not be read
	repeats := false
	letters := map[string]bool{}
	tagged, inTable := 0, 0
	grew := false // the current item got more text after its first line
	over := false // some text went past maxTextBytes and was left out
	// room says whether add still fits after have.
	room := func(have, add string) bool {
		if len(have)+1+len(add) > maxTextBytes {
			over = true
			return false
		}
		return true
	}
	// The counts are read once the item's text is whole: reading them again
	// for every line took time with the number of lines squared.
	done := func() {
		if cur != nil && grew {
			fillCounts(cur)
		}
		grew = false
	}
	size, sharedSize := 0, 0 // of text and of shared
	for _, l := range body {
		t := l.Text
		for _, c := range l.Cells {
			if reTaggedCell.MatchString(c) {
				inTable++
			}
		}
		if isBoilerplate(t) || l.Cells != nil {
			continue
		}
		if reLooseTag.MatchString(t) {
			tagged++
		}
		if m := reItem.FindStringSubmatch(t); m != nil {
			skipping = false
			done()
			sec.Items = append(sec.Items, newItem(m))
			cur, auto = &sec.Items[len(sec.Items)-1], l.Auto
			if letters[cur.Letter] {
				repeats = true
			}
			letters[cur.Letter] = true
			continue
		}
		switch {
		case cur != nil && reLettered.MatchString(t):
			// A finding of its own whose severity could not be read. It must
			// not end up as text of the one before.
			d.Unread = append(d.Unread, Unread{Slide: slide, ID: Key(id, t[:1]), Reason: "the finding has no severity tag that could be read, so it is left out"})
			skipping = true
			continue
		case skipping && (!l.Plain || !auto):
			continue
		case cur == nil:
			if size+1+len(t) > maxTextBytes {
				over = true
				continue
			}
			size += 1 + len(t)
			text = append(text, t)
		case auto && l.Plain:
			// A plain paragraph after a lettered list is about the whole
			// list ("... recommends remediating these misconfigurations").
			if sharedSize+1+len(t) > maxTextBytes {
				over = true
				continue
			}
			sharedSize += 1 + len(t)
			shared = append(shared, t)
		case strings.HasPrefix(t, "❖"):
			r := strings.TrimSpace(strings.TrimPrefix(t, "❖"))
			if room(cur.Recommendation, r) {
				cur.Recommendation = strings.TrimSpace(cur.Recommendation + " " + r)
			}
		case cur.Recommendation != "":
			if room(cur.Recommendation, t) {
				cur.Recommendation += " " + t
			}
		default:
			if room(cur.Text, t) {
				cur.Text += " " + t
				grew = true
			}
		}
	}
	done()
	if over && sec.ID != "" {
		d.Unread = append(d.Unread, Unread{Slide: slide, ID: sec.ID, Reason: fmt.Sprintf("a finding's text is longer than %s bytes, so the rest of it is not read", Itoa(maxTextBytes))})
	}
	if sec.ID == "" {
		if tagged > 0 {
			d.Unread = append(d.Unread, Unread{Slide: slide, Reason: "a slide has findings but no finding ID in its title"})
		}
		return Section{}, false
	}
	for i := range sec.Items {
		if sec.Items[i].Recommendation == "" {
			sec.Items[i].Recommendation = strings.Join(shared, " ")
		}
	}
	if repeats {
		d.Unread = append(d.Unread, Unread{Slide: slide, ID: sec.ID, Reason: "its letters repeat, so another finding's text may be mixed in"})
	}
	if inTable > 0 {
		d.Unread = append(d.Unread, Unread{Slide: slide, ID: sec.ID, Reason: fmt.Sprintf("%d findings are in a table, which the lane does not read", inTable)})
	}
	switch {
	case len(sec.Items) == 0:
		sec.Text = strings.Join(text, "\n")
		if tagged > 0 {
			d.Unread = append(d.Unread, Unread{Slide: slide, ID: sec.ID, Reason: "the slide has severity tags but no lettered item could be read"})
		} else if strings.TrimSpace(sec.Text) == "" {
			d.Unread = append(d.Unread, Unread{Slide: slide, ID: sec.ID, Reason: "the finding slide has no text that could be read"})
		}
	case tagged > len(sec.Items):
		d.Unread = append(d.Unread, Unread{Slide: slide, ID: sec.ID, Reason: fmt.Sprintf("the slide has %d lines with severity tags but %d were read as findings", tagged, len(sec.Items))})
	}
	return sec, true
}

// TaggedLines counts the lines of a section's text with a severity tag: how
// many findings it holds.
func TaggedLines(text string) int {
	n := 0
	for _, l := range strings.Split(text, "\n") {
		if reLooseTag.MatchString(l) {
			n++
		}
	}
	return n
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

func newItem(m []string) Item {
	tags := strings.ToUpper(strings.ReplaceAll(m[2]+m[4], " ", ""))
	it := Item{Letter: strings.ToLower(m[1]), Severity: strings.ToUpper(m[3]), New: strings.Contains(tags, "[NEW]"),
		Resolved: strings.Contains(tags, "[RESOLVED]"), Text: strings.TrimSpace(m[5])}
	fillCounts(&it)
	return it
}

// fillCounts sets the count, change and word/digit mismatches from the
// item's text so far.
func fillCounts(it *Item) {
	it.Count = FirstCount(it.Text)
	it.Delta = Change(it.Text)
	it.WordDigit = WordDigitMismatches(it.Text)
}

func atoi(s string) int {
	n, _ := strconv.Atoi(strings.ReplaceAll(s, ",", ""))
	return n
}

// idLess orders finding IDs by number, then letter: 2 < 3a < 3b < 10.
func idLess(a, b string) bool {
	na, la := splitID(a)
	nb, lb := splitID(b)
	if na != nb {
		return na < nb
	}
	return la < lb
}

func splitID(id string) (int, string) {
	i := 0
	for i < len(id) && id[i] >= '0' && id[i] <= '9' {
		i++
	}
	n, _ := strconv.Atoi(id[:i])
	return n, id[i:]
}

// IDLess orders finding keys ("3a.c", "26") by area number, then the rest.
func IDLess(a, b string) bool {
	sa, ia, _ := strings.Cut(a, ".")
	sb, ib, _ := strings.Cut(b, ".")
	if sa != sb {
		return idLess(sa, sb)
	}
	return ia < ib
}

// String is a one-line description for logs.
func (d Deck) String() string {
	items := 0
	for _, s := range d.Sections {
		items += len(s.Items)
	}
	return fmt.Sprintf("%d slides, %d areas, %d finding slides, %d items, %d unread", d.Slides, len(d.Areas), len(d.Sections), items, len(d.Unread))
}
