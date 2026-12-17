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
// advisories up in Falcon again every 4 hours. An indicator now seen on more
// hosts than at triage is listed at the top of the daily's FLEET ADVISORIES,
// before anything triaged today: the operator was alerted when it was
// noticed, and this is the record a reader of the brief sees. Only what was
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
)

// recheckData is what the daily shows: the sightings noticed in the window,
// and a note when the re-check itself has stopped running.
type recheckData struct {
	rows []obj
	note string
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
		gaps = append(gaps, fmt.Sprintf("%d not looked up again (over the lookup cap; the oldest go first)", n))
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
		if len(d.rows) == maxRecheckRows {
			break
		}
		d.rows = append(d.rows, s)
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
