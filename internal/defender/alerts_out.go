package defender

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/zany2dmax/cti-agent/internal/emailkit"
	"github.com/zany2dmax/cti-agent/internal/statefile"
	"github.com/zany2dmax/cti-agent/internal/ticketref"
)

// LoadAlertState reads the alert state; a missing file is an empty state (the
// first run), a damaged one is an error, since starting fresh would re-mail
// every open alert.
func LoadAlertState(path string, now time.Time) (AlertState, error) {
	s := NewAlertState()
	err := statefile.Read(path, &s, statefile.Options{Validate: func() error { return s.Validate(now) }})
	if errors.Is(err, os.ErrNotExist) {
		return NewAlertState(), nil
	}
	if err != nil {
		return AlertState{}, err
	}
	if s.Alerts == nil {
		s.Alerts = map[string]*AlertRecord{}
	}
	return s, nil
}

// SaveAlertState writes the alert state atomically, 0600.
func SaveAlertState(path string, s AlertState, now time.Time) error {
	return statefile.Write(path, s, statefile.Options{Validate: func() error { return s.Validate(now) }})
}

// AlertContext is what the lane already knows about an alert's resource.
type AlertContext struct {
	// VMs by lower-cased resource ID.
	VMs map[string]VM
	// Paths: open attack paths by lower-cased host name, as a short line
	// ("High risk attack path, first seen 2026-12-11").
	Paths map[string]string
}

// facts is the resource's facts, for the email and the ticket.
func (x AlertContext) facts(host, resource, subscription string) [][2]string {
	var out [][2]string
	if line, ok := x.Paths[strings.ToLower(host)]; ok {
		out = append(out, [2]string{"On an attack path", "YES: " + line})
	}
	if vm, ok := x.VMs[resource]; ok {
		if vm.OS != "" {
			out = append(out, [2]string{"OS", vm.OS})
		}
		if vm.Power != "" {
			out = append(out, [2]string{"Power state", vm.Power})
		}
		if o := Owner(vm.Tags); o != "" {
			out = append(out, [2]string{"Owner tag", o})
		}
	}
	if resource != "" {
		out = append(out, [2]string{"Resource ID", resource})
	} else if subscription != "" {
		out = append(out, [2]string{"Subscription", subscription})
	}
	return out
}

// ALERT TICKETS (D21, D24, D27, D28)
//
// cti-defender --alerts writes every ticket group with an alert seen in the
// lookback window: the open ones (so a ticket Jira refused last run is filed
// this run) and the closed ones (so a close that failed is tried again).
// cti-jira --defender-alerts files, comments on or closes each group's ONE
// ticket, found by its label (cti-defender-alert-<group>).

// AlertTicketsSchema names the alert tickets file format.
const AlertTicketsSchema = "cti-defender-alert-tickets/1"

const maxAlertGroups = 500

// maxGroupAlerts is how many of one group's alerts the file lists.
const maxGroupAlerts = 100

// AlertTicketsFile is what cti-defender --alerts hands cti-jira.
type AlertTicketsFile struct {
	Schema    string       `json:"schema"`
	Generated time.Time    `json:"generated"`
	Groups    []AlertGroup `json:"groups"`
}

// AlertGroup is one ticket: the alerts on one resource first reported on one day.
type AlertGroup struct {
	Key  string `json:"key"`
	Host string `json:"host"`
	// Open: at least one alert on it is still open in Defender.
	Open bool `json:"open"`
	// Dismissed: closed, and every alert on it was Dismissed (D28).
	Dismissed bool          `json:"dismissed,omitempty"`
	Hash      string        `json:"hash"`
	Facts     [][2]string   `json:"facts"`
	Alerts    []TicketAlert `json:"alerts"`
	// More: alerts in the group past the maxGroupAlerts listed. Open,
	// Dismissed and Hash count them too.
	More int `json:"more,omitempty"`
}

// TicketAlert is one alert's ticket content.
type TicketAlert struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Severity    string   `json:"severity"`
	Status      string   `json:"status"`
	Start       string   `json:"start,omitempty"`
	Description string   `json:"description,omitempty"`
	Intent      string   `json:"intent,omitempty"`
	Remediation []string `json:"remediation,omitempty"`
	Entities    []string `json:"entities,omitempty"`
	Portal      string   `json:"portal,omitempty"`
}

// Validate refuses a file a bug or an edit could have produced: cti-jira
// writes into Jira from it.
func (t AlertTicketsFile) Validate() error {
	if t.Schema != AlertTicketsSchema {
		return fmt.Errorf("not a %s file", AlertTicketsSchema)
	}
	if len(t.Groups) > maxAlertGroups {
		return fmt.Errorf("%d groups, more than %d", len(t.Groups), maxAlertGroups)
	}
	seen := map[string]bool{}
	for _, g := range t.Groups {
		if !ValidAlertGroup(g.Key) || seen[g.Key] {
			return errors.New("a group has no valid, unique key")
		}
		seen[g.Key] = true
		if len(g.Alerts) == 0 || len(g.Alerts) > maxGroupAlerts || g.More < 0 || g.More > maxAlerts || len(g.Facts) > 20 {
			return fmt.Errorf("group %s lists no alerts or too much", g.Key)
		}
		for _, a := range g.Alerts {
			if !ValidAlertID(a.ID) || len(a.Remediation) > 12 || len(a.Entities) > 20 {
				return fmt.Errorf("group %s has an alert with no valid ID or too much", g.Key)
			}
			if a.Portal != "" && portalOnly(a.Portal) == "" {
				return fmt.Errorf("group %s has a link that is not the Azure portal", g.Key)
			}
		}
	}
	return nil
}

// ReadAlertTickets reads and checks an alert tickets file.
func ReadAlertTickets(path string) (AlertTicketsFile, error) {
	// #nosec G304 -- the runner's own file.
	b, err := os.ReadFile(path)
	if err != nil {
		return AlertTicketsFile{}, err
	}
	if len(b) > 8<<20 {
		return AlertTicketsFile{}, errors.New("alert tickets file is over 8 MiB")
	}
	var t AlertTicketsFile
	if err := json.Unmarshal(b, &t); err != nil {
		return AlertTicketsFile{}, err
	}
	return t, t.Validate()
}

// WriteAlertTickets writes the file 0600.
func WriteAlertTickets(path string, t AlertTicketsFile) error {
	if err := t.Validate(); err != nil {
		return err
	}
	b, err := json.MarshalIndent(t, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

// AlertTickets builds the tickets file from the state this run leads to:
// every group with an alert seen within window of now. alerts is this run's
// alerts, for the details; an alert in state that was not returned this run
// is listed from its record.
func AlertTickets(next AlertState, alerts []Alert, x AlertContext, window time.Duration, now time.Time) AlertTicketsFile {
	t := AlertTicketsFile{Schema: AlertTicketsSchema, Generated: now.UTC()}
	byID := map[string]Alert{}
	for _, a := range alerts {
		byID[a.ID] = a
	}
	groups := map[string][]string{}
	recent := map[string]bool{}
	for id, r := range next.Alerts {
		groups[r.Group] = append(groups[r.Group], id)
		if now.Sub(r.LastSeen) <= window {
			recent[r.Group] = true
		}
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		if recent[k] {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		if len(t.Groups) == maxAlertGroups {
			break
		}
		ids := groups[k]
		sort.Strings(ids)
		g := AlertGroup{Key: k, Dismissed: true}
		h := sha256.New()
		var resource, sub string
		// Open, Dismissed and the hash cover EVERY alert in the group; only
		// the listed alerts are capped. Stopping at the cap before reading
		// the rest closed a ticket whose 101st alert was still open.
		for _, id := range ids {
			r := next.Alerts[id]
			a, ok := byID[id]
			if !ok {
				a = Alert{ID: id, Title: r.Title, Severity: r.Severity, Status: r.Status, Host: r.Host, Resource: r.Resource}
			}
			if g.Host == "" {
				g.Host, resource, sub = a.Host, a.Resource, a.Subscription
			}
			if r.ClosedAt == nil {
				g.Open = true
			}
			if a.Status != AlertDismissed {
				g.Dismissed = false
			}
			_, _ = fmt.Fprintf(h, "%s=%s\n", id, a.Status)
			if len(g.Alerts) == maxGroupAlerts {
				g.More++
				continue
			}
			ta := TicketAlert{
				ID: id, Title: a.Title, Severity: a.Severity, Status: a.Status, Description: a.Description,
				Intent: a.Intent, Remediation: a.Remediation, Entities: a.Entities, Portal: a.Portal,
			}
			if !a.Start.IsZero() {
				ta.Start = a.Start.Format("2006-01-02 15:04 UTC")
			}
			g.Alerts = append(g.Alerts, ta)
		}
		if g.Open {
			g.Dismissed = false
		}
		g.Hash = hex.EncodeToString(h.Sum(nil))[:16]
		g.Facts = x.facts(g.Host, resource, sub)
		t.Groups = append(t.Groups, g)
	}
	return t
}

// AlertTicketRefs is what cti-jira did with each group, for the email.
type AlertTicketRefs struct {
	Groups map[string]ticketref.Ref `json:"groups"`
}

// ReadAlertRefs reads cti-jira's --ref-out file for alerts.
func ReadAlertRefs(path string) (*AlertTicketRefs, error) {
	// #nosec G304 -- the runner's own file.
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(b) > 4<<20 {
		return nil, errors.New("alert ticket refs file is over 4 MiB")
	}
	var r AlertTicketRefs
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	for k := range r.Groups {
		if !ValidAlertGroup(k) {
			return nil, errors.New("alert ticket refs name a group that is not a group key")
		}
	}
	return &r, nil
}

// alertSlotPrefix marks where a group's ticket line goes. Letters, digits and
// dashes only, so it survives HTML escaping unchanged.
const alertSlotPrefix = "CTIDEFENDERALERTSLOT-"

func alertSlot(k string) string { return alertSlotPrefix + k }

// StampAlerts fills every alert ticket slot in the HTML and text, from refs
// (nil: the ticket step did not run or its answer could not be read).
func StampAlerts(htmlBody, text string, refs *AlertTicketRefs, why string) (string, string) {
	seen := map[string]bool{}
	rest := text
	for {
		i := strings.Index(rest, alertSlotPrefix)
		if i < 0 {
			break
		}
		rest = rest[i+len(alertSlotPrefix):]
		if len(rest) < 25 || !ValidAlertGroup(rest[:25]) || seen[rest[:25]] {
			continue
		}
		k := rest[:25]
		seen[k] = true
		var r *ticketref.Ref
		if refs != nil {
			if got, ok := refs.Groups[k]; ok {
				r = &got
			}
		}
		words := ticketWords(r, why)
		htmlLine := html.EscapeString(words)
		if r != nil {
			if key, u := r.SafeKey(), r.SafeURL(); key != "" && u != "" {
				htmlLine = `<a href="` + html.EscapeString(u) + `">` + html.EscapeString(key) + `</a>` +
					html.EscapeString(strings.TrimPrefix(words, key))
			}
		}
		htmlBody = strings.ReplaceAll(htmlBody, alertSlot(k), htmlLine)
		text = strings.ReplaceAll(text, alertSlot(k), words)
	}
	return htmlBody, text
}

// AlertReport is one alert email.
type AlertReport struct {
	Changes    []AlertChange
	Context    AlertContext
	Generated  time.Time
	TicketSlot bool
}

func (r AlertReport) counts() (open, closed int, hosts int) {
	hs := map[string]bool{}
	for _, c := range r.Changes {
		if c.Closing() {
			closed++
			continue
		}
		open++
		hs[strings.ToLower(c.Alert.Host)] = true
	}
	return open, closed, len(hs)
}

// Subject is the email's subject, or "" when there is nothing to send.
func (r AlertReport) Subject() string {
	open, closed, hosts := r.counts()
	switch {
	case open == 1:
		for _, c := range r.Changes {
			if !c.Closing() {
				s := "Defender ALERT: " + c.Alert.Severity + ": " + subjectSafe(c.Alert.Title) + " on " + subjectSafe(c.Alert.Host)
				if c.Kind == AlertReopened {
					s += " (reopened)"
				}
				return s
			}
		}
	case open > 1:
		where := "1 resource"
		if hosts != 1 {
			where = fmt.Sprintf("%d resources", hosts)
		}
		return fmt.Sprintf("Defender ALERT: %d alerts on %s", open, where)
	case closed > 0:
		return fmt.Sprintf("Defender alerts: %s closed in Defender", plural(closed, "alert", "alerts"))
	}
	return ""
}

func alertKindLabel(k AlertChangeKind) string {
	switch k {
	case AlertNew:
		return "NEW ALERT"
	case AlertReopened:
		return "REOPENED"
	case AlertClosedRes:
		return "RESOLVED"
	case AlertClosedDis:
		return "DISMISSED"
	}
	return strings.ToUpper(string(k))
}

// alertFacts is one open alert's facts, in order.
func (r AlertReport) alertFacts(c AlertChange) [][2]string {
	a := c.Alert
	out := [][2]string{{"Severity", a.Severity}, {"Resource", a.Host}}
	if !a.Start.IsZero() {
		out = append(out, [2]string{"Started", a.Start.Format("2006-01-02 15:04 UTC")})
	}
	if a.Intent != "" {
		out = append(out, [2]string{"Intent", a.Intent})
	}
	out = append(out, r.Context.facts(a.Host, a.Resource, a.Subscription)...)
	if r.TicketSlot {
		out = append(out, [2]string{"Ticket", alertSlot(c.Group)})
	}
	if a.Portal != "" {
		out = append(out, [2]string{"Portal", a.Portal})
	}
	return out
}

func closedAlertLine(c AlertChange) string {
	how := "resolved"
	if c.Kind == AlertClosedDis {
		how = "dismissed (false positive or accepted risk)"
	}
	return fmt.Sprintf("%s on %s was %s in Defender.", c.Alert.Title, c.Alert.Host, how)
}

// Text is the plain-text part.
func (r AlertReport) Text(org string) string {
	var b strings.Builder
	b.WriteString(r.Subject() + "\n\n")
	for _, c := range r.Changes {
		if c.Closing() {
			continue
		}
		b.WriteString(alertKindLabel(c.Kind) + ": " + c.Alert.Title + "\n")
		for _, kv := range r.alertFacts(c) {
			b.WriteString("  " + kv[0] + ": " + kv[1] + "\n")
		}
		if c.Alert.Description != "" {
			b.WriteString("  What happened: " + c.Alert.Description + "\n")
		}
		if len(c.Alert.Entities) > 0 {
			b.WriteString("  Entities:\n")
			for _, e := range c.Alert.Entities {
				b.WriteString("    - " + e + "\n")
			}
		}
		if len(c.Alert.Remediation) > 0 {
			b.WriteString("  What to do (Microsoft's steps):\n")
			for i, s := range c.Alert.Remediation {
				fmt.Fprintf(&b, "    %d. %s\n", i+1, s)
			}
		}
		b.WriteString("\n")
	}
	var closed []string
	for _, c := range r.Changes {
		if c.Closing() {
			line := closedAlertLine(c)
			if r.TicketSlot {
				line += " Ticket: " + alertSlot(c.Group)
			}
			closed = append(closed, line)
		}
	}
	if len(closed) > 0 {
		b.WriteString("CLOSED IN DEFENDER\n")
		for _, l := range closed {
			b.WriteString("  " + l + "\n")
		}
		b.WriteString("\n")
	}
	b.WriteString("Read-only: the lane reads Defender for Cloud through Azure Resource Graph and changes nothing in Azure. " +
		"Addresses are defanged ([.]), so nothing here is a live link.\n")
	b.WriteString(emailkit.CreditText(org, "cti-defender", "Generated by the "+org+" fleet") + "\n")
	return b.String()
}

// HTML is the HTML part.
func (r AlertReport) HTML(org string) string {
	var b strings.Builder
	subject := r.Subject()
	emailkit.Open(&b, subject, org, "Defender for Cloud security alerts", r.Generated.UTC().Format("2006-01-02 15:04 UTC"))
	open, _, _ := r.counts()
	tone := emailkit.Red
	if open == 0 {
		tone = emailkit.Green
	}
	emailkit.Lead(&b, tone, esc(subject))
	emailkit.BodyOpen(&b)
	for _, c := range r.Changes {
		if c.Closing() {
			continue
		}
		var lines strings.Builder
		for _, kv := range r.alertFacts(c) {
			val := esc(kv[1])
			if kv[0] == "Portal" {
				val = `<a href="` + esc(kv[1]) + `" style="color:` + emailkit.Blue.Fg + `">Open the alert in the Azure portal</a>`
			}
			if kv[0] == "On an attack path" {
				val = "<b>" + val + "</b>"
			}
			lines.WriteString("<b>" + esc(kv[0]) + ":</b> " + val + "<br>")
		}
		if c.Alert.Description != "" {
			lines.WriteString("<b>What happened:</b> " + esc(c.Alert.Description) + "<br>")
		}
		if len(c.Alert.Entities) > 0 {
			lines.WriteString("<b>Entities:</b><ul style=\"margin:4px 0 0 18px;padding:0\">")
			for _, e := range c.Alert.Entities {
				lines.WriteString("<li>" + esc(e) + "</li>")
			}
			lines.WriteString("</ul>")
		}
		if len(c.Alert.Remediation) > 0 {
			lines.WriteString("<b>What to do (Microsoft's steps):</b><ol style=\"margin:4px 0 0 18px;padding:0\">")
			for _, s := range c.Alert.Remediation {
				lines.WriteString("<li>" + esc(s) + "</li>")
			}
			lines.WriteString("</ol>")
		}
		emailkit.Card(&b, emailkit.Red, alertKindLabel(c.Kind)+": "+c.Alert.Title, lines.String())
	}
	var closed []AlertChange
	for _, c := range r.Changes {
		if c.Closing() {
			closed = append(closed, c)
		}
	}
	if len(closed) > 0 {
		emailkit.Section(&b, "Closed in Defender", emailkit.Green.Fg)
		for _, c := range closed {
			line := closedAlertLine(c)
			if r.TicketSlot {
				line += " Ticket: " + alertSlot(c.Group)
			}
			emailkit.Item(&b, line)
		}
	}
	emailkit.BodyClose(&b)
	emailkit.Note(&b, "Read-only: the lane reads Defender for Cloud through Azure Resource Graph and changes nothing in Azure. "+
		"Addresses are defanged ([.]), so nothing here is a live link.")
	emailkit.Foot(&b, emailkit.Credit(org, "cti-defender", "Generated by the "+org+" fleet"))
	return b.String()
}

// AlertVMIDs is the alerts' resources that are VMs, for the VM query.
func AlertVMIDs(alerts []Alert) []string {
	var ids []string
	for _, a := range alerts {
		if ValidVMID(a.Resource) {
			ids = append(ids, a.Resource)
		}
	}
	return uniqueSorted(ids)
}

// PathLines is the open attack paths in the path state, by lower-cased host,
// for AlertContext.Paths.
func PathLines(s State) map[string]string {
	out := map[string]string{}
	for _, p := range s.Paths {
		if p.ClosedAt != nil || p.Host == "" {
			continue
		}
		out[strings.ToLower(p.Host)] = fmt.Sprintf("%s risk attack path, first seen %s", normRisk(p.Risk), p.FirstSeen.UTC().Format("2006-01-02"))
	}
	return out
}
