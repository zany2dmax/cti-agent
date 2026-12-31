package brief

import (
	"fmt"
	"strings"
	"time"

	"github.com/zany2dmax/cti-agent/internal/emailkit"
)

// ── FLEET ADVISORIES: SEEN SINCE TRIAGE ─────────────────────────────────────
//
// run-iocrecheck (cti-falcon --recheck) looks the indicators of recent
// advisories up in Falcon again every 4 hours. An indicator that was on no
// host at triage and is on one now is listed at the top of the daily's FLEET
// ADVISORIES, before anything triaged today: the operator was alerted when
// it was noticed, and this is the record a reader of the brief sees. An
// indicator that was already on our hosts at triage and is on more now is a
// rise: listed after those, plainly, and never alerted (the count of a busy
// domain rises every run, and anyone can mail the fleet one). Only what was
// noticed in the last 30 hours is listed: briefs a day apart show each
// sighting once, or twice near the boundary. Briefs more than 30 hours apart
// (a missed day) can leave one out; the alert at the time still went out.

const (
	recheckSchema = "cti-ioc-recheck/1"
	// recheckShown is how far back "since the last brief" reaches: a day,
	// plus the timers' slack and a late or caught-up digest.
	recheckShown = 30 * time.Hour
	// recheckStale: a re-check older than this has missed runs.
	recheckStale   = 26 * time.Hour
	maxRecheckRows = 20
	// maxRecheckRises is kept apart from the rows, so a flood of rises
	// cannot push a sighting out of the brief.
	maxRecheckRises = 5
)

// recheckData is what the daily shows: the sightings noticed in the window,
// and a note when the re-check itself has stopped running.
type recheckData struct {
	rows       []obj // on no host at triage, on one now: incident leads
	rises      []obj // already on our hosts at triage, on more now
	risesExtra int   // rises past maxRecheckRises
	note       string
}

// SetIOCRecheck reads cti-falcon --recheck's result. A missing file shows
// nothing (the timer is not on); a stale or malformed one says so.
func SetIOCRecheck(data obj, path string, now time.Time) {
	if path == "" {
		return
	}
	v, ok := readJSON(path)
	if !ok {
		return
	}
	o, isObj := v.(obj)
	if !isObj || o["schema"] != recheckSchema {
		data["_ioc_recheck"] = recheckData{note: "The indicator re-check's result could not be read, so sightings since triage are not shown."}
		return
	}
	var d recheckData
	ran, err := time.Parse(time.RFC3339, str(o["ran"]))
	if err != nil || now.Sub(ran) > recheckStale {
		when := "at an unknown time"
		if err == nil {
			when = "at " + ran.UTC().Format("2006-01-02 15:04") + " UTC"
		}
		d.note = "The indicator re-check last ran " + when + ", so sightings since then are not shown. Check cti-agent-iocrecheck.timer."
	}
	// Indicators left unchecked are a blind spot, whatever filled the cap.
	var gaps []string
	if n := int(num(o["over_cap"])); n > 0 {
		gaps = append(gaps, fmt.Sprintf("%d not looked up again (over the lookup cap; threat-intel senders' indicators are looked up first, then the newest)", n))
	}
	if n := int(num(o["lookups_failed"])); n > 0 {
		gaps = append(gaps, fmt.Sprintf("%d lookup(s) failed", n))
	}
	if len(gaps) > 0 {
		g := "Indicator re-check: " + strings.Join(gaps, "; ") + "."
		if d.note != "" {
			g = d.note + " " + g
		}
		d.note = g
	}
	for _, x := range asList(or(o["since_triage"], []any{})) {
		s, ok := x.(obj)
		if !ok {
			continue
		}
		t, err := time.Parse(time.RFC3339, str(s["noticed"]))
		if err != nil || now.Sub(t) > recheckShown || t.After(now.Add(time.Hour)) {
			continue
		}
		switch {
		case !recheckLead(s):
			if len(d.rises) < maxRecheckRises {
				d.rises = append(d.rises, s)
			} else {
				d.risesExtra++
			}
		case len(d.rows) < maxRecheckRows:
			d.rows = append(d.rows, s)
		}
	}
	data["_ioc_recheck"] = d
}

func recheckOf(data obj) recheckData {
	d, _ := data["_ioc_recheck"].(recheckData)
	return d
}

// recheckFrom names the advisories an indicator came from.
func recheckFrom(s obj) string {
	var parts []string
	for _, x := range firstN(asList(or(s["advisories"], []any{})), 3) {
		if a, ok := x.(obj); ok {
			parts = append(parts, fmt.Sprintf("%q (%s)", str(or(a["subject"], "(no subject)")), str(a["day"])))
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return " From " + strings.Join(parts, "; ") + "."
}

// recheckLead: the indicator was on no host at triage. A result from before
// "lead" was written says so by its count.
func recheckLead(s obj) bool {
	if b, ok := s["lead"].(bool); ok {
		return b
	}
	return num(or(s["hosts_before"], json0)) == 0
}

// recheckRiseLine is a larger count of an indicator triage already saw on
// our hosts: said, not an alert.
func recheckRiseLine(s obj) string {
	noticed := strings.Replace(cut(str(s["noticed"]), 16), "T", " ", 1)
	value := strings.ReplaceAll(str(s["value"]), ".", "[.]")
	return fmt.Sprintf("More hosts since triage: %s (%s) now on %s host(s), was %s; noticed %s UTC.%s It was on our hosts when triaged, so no alert was sent.",
		value, str(s["type"]), str(s["hosts_seen_on"]), str(or(s["hosts_before"], json0)), noticed, recheckFrom(s))
}

func recheckRisesMore(d recheckData) string {
	if d.risesExtra == 0 {
		return ""
	}
	return fmt.Sprintf("and %d more rise(s), in the re-check's result", d.risesExtra)
}

func recheckLine(s obj) string {
	noticed := strings.Replace(cut(str(s["noticed"]), 16), "T", " ", 1)
	// Defanged, as in the alert, so no mail client makes a live link of it.
	value := strings.ReplaceAll(str(s["value"]), ".", "[.]")
	return fmt.Sprintf("SEEN SINCE TRIAGE: %s (%s) now on %s host(s), was %s; noticed %s UTC.%s Treat it as an incident lead.",
		value, str(s["type"]), str(s["hosts_seen_on"]), str(or(s["hosts_before"], json0)), noticed, recheckFrom(s))
}

// recheckHTML is the rows for the daily's HTML section. Everything in them
// came from mail anyone can send: escaped text, never a link.
func recheckHTML(data obj) string {
	d := recheckOf(data)
	red := emailkit.Red
	var b strings.Builder
	for _, s := range d.rows {
		b.WriteString(`<tr><td style="padding:6px 0;border-bottom:1px solid #edf2f7">` +
			`<div style="background:` + red.Bg + `;color:` + red.Fg + `;border-left:3px solid ` + red.Fg + `;` +
			`padding:4px 8px;margin:4px 0;font-weight:700">` + htmlEscape(recheckLine(s)) + `</div></td></tr>`)
	}
	for _, s := range d.rises {
		b.WriteString(`<tr><td style="padding:4px 0;color:#4a5568">` + htmlEscape(recheckRiseLine(s)) + `</td></tr>`)
	}
	if more := recheckRisesMore(d); more != "" {
		b.WriteString(`<tr><td style="padding:4px 0;color:#718096">` + htmlEscape(more) + `</td></tr>`)
	}
	if d.note != "" {
		b.WriteString(`<tr><td style="padding:4px 0;color:#718096">` + htmlEscape(d.note) + `</td></tr>`)
	}
	return b.String()
}

func recheckText(data obj) []string {
	d := recheckOf(data)
	var lines []string
	for _, s := range d.rows {
		lines = append(lines, "  >>> "+recheckLine(s))
	}
	for _, s := range d.rises {
		lines = append(lines, "  "+recheckRiseLine(s))
	}
	if more := recheckRisesMore(d); more != "" {
		lines = append(lines, "  "+more)
	}
	if d.note != "" {
		lines = append(lines, "  "+d.note)
	}
	return lines
}

// recheckSummary is the heading's addition, or "".
func recheckSummary(data obj) string {
	if n := len(recheckOf(data).rows); n > 0 {
		return fmt.Sprintf(", %d seen on our hosts since triage", n)
	}
	return ""
}
