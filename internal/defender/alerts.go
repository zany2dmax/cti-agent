package defender

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// SECURITY ALERTS (alerts design D18 to D29)
//
// Defender for Cloud raises security alerts ("Potential SQL Injection",
// "Suspicious process executed") as well as attack paths. The path run never
// read them, so an alert reached people only through Microsoft's email and a
// hand-forward to the help desk. cti-defender --alerts reads them from the same
// Resource Graph, as the same app, every 15 minutes (D20):
//
//   - only alerts at the minimum severity or above (default High, D19)
//     are tracked, mailed and ticketed;
//   - an alert is mailed when it is NEW, REOPENED (Active again after being
//     closed), or CLOSED in Defender (Resolved or Dismissed);
//   - alerts are ticketed ONE TICKET PER RESOURCE PER DAY (D27): the first
//     alert on a resource that day files it, later ones are comments, and the
//     ticket closes when every alert on it is closed (D22, D28). The day is
//     the UTC day Defender generated the alert (alertDay), so a repeated run
//     finds the same ticket; a reopened alert takes the day it reopened.
//
// Unlike attack paths, alerts carry their own timestamps. The query looks
// back a number of days (default 7, set in cmd/cti-defender), so a box that
// was down for a few days loses nothing; the state stops repeats. An alert that ages out of the
// lookback while still open is left as it is, never closed by absence: only
// Defender saying Resolved or Dismissed closes it.

// AlertsQuery is the Resource Graph query for alerts generated in the last
// days days. days is bounded so a bad setting cannot ask for years.
//
// Resource Graph stores an alert's properties in PascalCase
// (TimeGeneratedUtc), not the camelCase of the Alerts REST API
// (timeGeneratedUtc), and KQL property names are case-sensitive: the first
// build filtered on properties.timeGeneratedUtc, which is always null there,
// so it read no alert at all (2026-12-27, 64 alerts in the tenant). The
// filter reads both spellings; the row parser ignores case.
func AlertsQuery(days int) (string, error) {
	if days < 1 || days > 30 {
		return "", fmt.Errorf("alerts lookback %d days: must be 1 to 30", days)
	}
	return fmt.Sprintf(`securityresources
| where type =~ "microsoft.security/locations/alerts"
| extend generated = todatetime(coalesce(tostring(properties.TimeGeneratedUtc), tostring(properties.timeGeneratedUtc)))
| where generated > ago(%dd)
| project id, name, subscriptionId, properties`, days), nil
}

// AlertSeverityRank orders Defender alert severities; unknown ranks 0.
func AlertSeverityRank(s string) int {
	switch NormAlertSeverity(s) {
	case "Informational":
		return 1
	case "Low":
		return 2
	case "Medium":
		return 3
	case "High":
		return 4
	}
	return 0
}

// NormAlertSeverity is Microsoft's severity in one spelling, or "".
func NormAlertSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "informational", "information":
		return "Informational"
	case "low":
		return "Low"
	case "medium":
		return "Medium"
	case "high":
		return "High"
	}
	return ""
}

// Alert statuses, as Microsoft spells them.
const (
	AlertActive     = "Active"
	AlertInProgress = "InProgress"
	AlertResolved   = "Resolved"
	AlertDismissed  = "Dismissed"
)

func normAlertStatus(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "active", "new":
		return AlertActive
	case "inprogress", "in progress":
		return AlertInProgress
	case "resolved":
		return AlertResolved
	case "dismissed":
		return AlertDismissed
	}
	return ""
}

func alertStatusOpen(s string) bool { return s == AlertActive || s == AlertInProgress }

// Alert is one Defender for Cloud security alert, reduced to what the email
// and the ticket use. Every string is cleaned; nothing here is trusted.
type Alert struct {
	ID           string // lower-cased Azure resource ID of the alert
	Subscription string
	Severity     string
	Status       string
	Title        string
	Type         string
	Description  string
	Intent       string
	Start        time.Time
	Generated    time.Time
	// Resource is the lower-cased Azure resource ID the alert is about, or ""
	// when Microsoft named none.
	Resource string
	// Host is the resource's name (the last part of its ID), else the alert's
	// compromised entity.
	Host        string
	Entities    []string
	Remediation []string
	// Portal is set only when the alert's link is an https portal.azure.com URL.
	Portal string
	// Masked: Microsoft returned the description as asterisks, as it does for
	// a reader without access to the alert's sensitive data. Description then
	// says so, and points to the portal.
	Masked bool
}

// MaskedDescription stands in for a description Microsoft masked.
const MaskedDescription = "Microsoft hides this alert's details (the statement, addresses and accounts) from the fleet's " +
	"app. Open the alert in the Azure portal to read them."

// masked reports whether s is only Microsoft's mask: asterisks, spaces and
// the word MASKED.
func masked(s string) bool {
	s = strings.TrimSpace(strings.ReplaceAll(s, "(MASKED)", ""))
	return strings.Contains(s, "*") && strings.Trim(s, `*\ `) == ""
}

var mdLinkRE = regexp.MustCompile(`\[([^\]\n]{1,200})\]\((https?://[^)\s]{1,500})\)`)

// plainLinks turns Markdown links in Microsoft's text into "text (url)".
func plainLinks(s string) string { return mdLinkRE.ReplaceAllString(s, "$1 ($2)") }

// Open reports whether Defender still has the alert open.
func (a Alert) Open() bool { return alertStatusOpen(a.Status) }

var (
	alertIDRE = regexp.MustCompile(`^/subscriptions/[0-9a-f-]{36}/(resourcegroups/[a-z0-9._()-]{1,90}/)?providers/microsoft\.security/locations/[a-z0-9]{1,40}/alerts/[a-z0-9._-]{1,128}$`)
	resIDRE   = regexp.MustCompile(`^/subscriptions/[0-9a-f-]{36}(/[a-z0-9._()-]{1,90}){0,10}$`)
	groupRE   = regexp.MustCompile(`^[0-9a-f]{16}-[0-9]{8}$`)
)

// ValidAlertID reports whether id is a lower-cased alert resource ID.
func ValidAlertID(id string) bool { return len(id) <= 400 && alertIDRE.MatchString(id) }

// ValidAlertGroup reports whether k is a ticket group key (D27).
func ValidAlertGroup(k string) bool { return groupRE.MatchString(k) }

type alertRow struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	SubscriptionID string `json:"subscriptionId"`
	Properties     struct {
		AlertDisplayName    string            `json:"alertDisplayName"`
		AlertType           string            `json:"alertType"`
		CompromisedEntity   string            `json:"compromisedEntity"`
		Description         string            `json:"description"`
		Intent              string            `json:"intent"`
		Severity            string            `json:"severity"`
		Status              string            `json:"status"`
		StartTimeUtc        string            `json:"startTimeUtc"`
		TimeGeneratedUtc    string            `json:"timeGeneratedUtc"`
		AlertURI            string            `json:"alertUri"`
		RemediationSteps    []string          `json:"remediationSteps"`
		ExtendedProperties  map[string]string `json:"extendedProperties"`
		ResourceIdentifiers []struct {
			Type            string `json:"type"`
			AzureResourceID string `json:"azureResourceId"`
		} `json:"resourceIdentifiers"`
		Entities []map[string]any `json:"entities"`
	} `json:"properties"`
}

// maxAlertRows bounds one run's rows: far above any real week.
const maxAlertRows = 20000

// ParseAlerts reads alert rows. A row that will not parse, or has no valid ID,
// severity or status, is a problem, not dropped silently.
func ParseAlerts(rows []json.RawMessage) ([]Alert, []string) {
	var out []Alert
	var problems []string
	if len(rows) > maxAlertRows {
		problems = append(problems, fmt.Sprintf("%d alert rows, more than %d; only the first %d were read", len(rows), maxAlertRows, maxAlertRows))
		rows = rows[:maxAlertRows]
	}
	seen := map[string]bool{}
	for i, raw := range rows {
		var r alertRow
		if err := json.Unmarshal(raw, &r); err != nil {
			problems = append(problems, fmt.Sprintf("alert row %d did not parse", i+1))
			continue
		}
		id := strings.ToLower(strings.TrimSpace(r.ID))
		if !ValidAlertID(id) {
			problems = append(problems, fmt.Sprintf("alert row %d has no valid alert ID", i+1))
			continue
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		p := r.Properties
		a := Alert{
			ID:           id,
			Subscription: strings.ToLower(strings.TrimSpace(r.SubscriptionID)),
			Severity:     NormAlertSeverity(p.Severity),
			Status:       normAlertStatus(p.Status),
			Title:        clean(p.AlertDisplayName, 160),
			Type:         clean(p.AlertType, 120),
			Description:  clean(plainLinks(p.Description), 1200),
			Intent:       clean(p.Intent, 120),
			Start:        parseAlertTime(p.StartTimeUtc),
			Generated:    parseAlertTime(p.TimeGeneratedUtc),
			Portal:       portalOnly(p.AlertURI),
		}
		if a.Severity == "" || a.Status == "" {
			problems = append(problems, fmt.Sprintf("alert row %d has an unknown severity or status", i+1))
			continue
		}
		if a.Title == "" {
			a.Title = "Defender alert"
		}
		if masked(p.Description) {
			a.Description, a.Masked = MaskedDescription, true
		}
		if !IsGUID(a.Subscription) {
			a.Subscription = ""
		}
		for _, ri := range p.ResourceIdentifiers {
			rid := strings.ToLower(strings.TrimSpace(ri.AzureResourceID))
			if strings.EqualFold(ri.Type, "AzureResource") && resIDRE.MatchString(rid) {
				a.Resource = rid
				break
			}
		}
		if a.Resource != "" {
			a.Host = clean(a.Resource[strings.LastIndex(a.Resource, "/")+1:], 90)
		}
		if a.Host == "" {
			a.Host = clean(p.CompromisedEntity, 90)
		}
		if a.Host == "" {
			a.Host = "an unnamed resource"
		}
		for _, s := range p.RemediationSteps {
			if s = clean(plainLinks(s), 400); s != "" && !masked(s) && len(a.Remediation) < 12 {
				a.Remediation = append(a.Remediation, s)
			}
		}
		a.Entities = alertEntities(p.Entities)
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, problems
}

func parseAlertTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(s))
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}

// portalOnly is the link when it is an https URL on portal.azure.com, else "".
// The email and the ticket never carry a link the lane could not check.
func portalOnly(raw string) string {
	raw = strings.TrimSpace(raw)
	if len(raw) > 2000 {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || !strings.EqualFold(u.Hostname(), PortalHost) || u.User != nil || u.Port() != "" {
		return ""
	}
	return u.String()
}

// alertEntities is the alert's entities as short lines: "ip 203.0.113[.]7",
// "account svc_sql". Addresses and URLs are defanged, so nothing in the email
// is a live link a reader could click by accident.
func alertEntities(es []map[string]any) []string {
	var out []string
	seen := map[string]bool{}
	// Entities refer to each other: {"$ref": "3"} is the entity whose "$id" is
	// "3", which may itself be nested inside another entity.
	byID := map[string]map[string]any{}
	var collect func(v any, depth int)
	collect = func(v any, depth int) {
		if depth > 6 {
			return
		}
		switch t := v.(type) {
		case map[string]any:
			if id, ok := t["$id"].(string); ok && len(byID) < 500 {
				byID[id] = t
			}
			for _, x := range t {
				collect(x, depth+1)
			}
		case []any:
			for _, x := range t {
				collect(x, depth+1)
			}
		}
	}
	for _, e := range es {
		collect(map[string]any(e), 0)
	}
	// Resource Graph spells entity keys in PascalCase (Type, HostName), the
	// REST API in camelCase: look them up without case.
	str := func(m map[string]any, k string) string {
		if v, ok := m[k].(string); ok {
			return strings.TrimSpace(v)
		}
		for mk, mv := range m {
			if strings.EqualFold(mk, k) {
				v, _ := mv.(string)
				return strings.TrimSpace(v)
			}
		}
		return ""
	}
	for _, e := range es {
		if len(out) == 20 {
			break
		}
		typ := strings.ToLower(str(e, "type"))
		val := ""
		switch typ {
		case "ip":
			val = defang(str(e, "address"))
		case "network-connection":
			val = defang(firstOf(addr(e, "sourceAddress", byID), addr(e, "destinationAddress", byID)))
		case "url":
			val = defang(str(e, "url"))
		case "host":
			val = firstOf(str(e, "hostName"), str(e, "netBiosName"), str(e, "azureID"))
		case "account":
			val = firstOf(str(e, "name"), str(e, "upnSuffix"))
			if d := str(e, "ntDomain"); d != "" && val != "" {
				val = d + `\` + val
			}
		case "process":
			val = firstOf(str(e, "commandLine"), str(e, "processId"))
		case "file":
			val = firstOf(str(e, "name"), str(e, "directory"))
		case "dns":
			val = defang(str(e, "domainName"))
		case "azure-resource", "azureresource":
			continue // the resource is already named
		default:
			continue
		}
		line := clean(typ+" "+val, 160)
		if val == "" || masked(val) || seen[line] {
			continue
		}
		seen[line] = true
		out = append(out, line)
	}
	return out
}

// addr is an address field of a network entity: a string, an inline ip
// entity, or a {"$ref"} to one.
func addr(e map[string]any, k string, byID map[string]map[string]any) string {
	var v any
	for mk, mv := range e {
		if strings.EqualFold(mk, k) {
			v = mv
		}
	}
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case map[string]any:
		if ref, ok := t["$ref"].(string); ok {
			t = byID[ref]
		}
		for mk, mv := range t {
			if strings.EqualFold(mk, "address") {
				s, _ := mv.(string)
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func firstOf(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// defang makes an address or URL unclickable: dots become [.] and http
// becomes hxxp.
func defang(s string) string {
	s = strings.ReplaceAll(s, ".", "[.]")
	s = strings.Replace(s, "http", "hxxp", 1)
	return s
}

// ALERT STATE (D18 to D22)
//
// state/defender-alerts.json, keyed on the alert ID. It is a separate file
// from the path state, so the two timers never write the same file. LastRun
// and Problems are read by the path run's health report (alerts_stale,
// alerts_unreadable), since one lane has one health report.

// AlertStateVersion is the alert state file's format.
const AlertStateVersion = 1

// keepAlerts is how long an alert stays in state after it was last seen.
const keepAlerts = 90 * 24 * time.Hour

// maxAlerts bounds the state.
const maxAlerts = 5000

// AlertState is the lane's record of the alerts it has seen.
type AlertState struct {
	Version  int                     `json:"version"`
	LastRun  time.Time               `json:"lastRun"`
	Problems []string                `json:"problems,omitempty"`
	Alerts   map[string]*AlertRecord `json:"alerts"`
}

// AlertRecord is one alert as last seen.
type AlertRecord struct {
	FirstSeen   time.Time  `json:"firstSeen"`
	LastSeen    time.Time  `json:"lastSeen"`
	Severity    string     `json:"severity"`
	Status      string     `json:"status"`
	Title       string     `json:"title"`
	Host        string     `json:"host"`
	Resource    string     `json:"resource,omitempty"`
	Group       string     `json:"group"`
	LastEmailed *time.Time `json:"lastEmailed,omitempty"`
	ClosedAt    *time.Time `json:"closedAt,omitempty"`
}

// NewAlertState is an empty state.
func NewAlertState() AlertState {
	return AlertState{Version: AlertStateVersion, Alerts: map[string]*AlertRecord{}}
}

// Validate refuses a state a bug or a damaged file could have produced.
func (s AlertState) Validate(now time.Time) error {
	if s.Version != AlertStateVersion {
		return fmt.Errorf("alert state version %d, want %d", s.Version, AlertStateVersion)
	}
	if len(s.Alerts) > maxAlerts {
		return fmt.Errorf("%d alerts, more than %d", len(s.Alerts), maxAlerts)
	}
	if len(s.Problems) > 50 {
		return errors.New("alert state lists too many problems")
	}
	future := now.Add(48 * time.Hour)
	if s.LastRun.After(future) {
		return errors.New("alert state's last run is in the future")
	}
	for id, a := range s.Alerts {
		if !ValidAlertID(id) || a == nil {
			return errors.New("an alert key is not an alert ID")
		}
		if !ValidAlertGroup(a.Group) {
			return fmt.Errorf("alert %s has no valid ticket group", id)
		}
		if a.Resource != "" && !resIDRE.MatchString(a.Resource) {
			return fmt.Errorf("alert %s has a resource that is not a resource ID", id)
		}
		for _, t := range []*time.Time{&a.FirstSeen, &a.LastSeen, a.LastEmailed, a.ClosedAt} {
			if t != nil && t.After(future) {
				return fmt.Errorf("alert %s has a time in the future", id)
			}
		}
	}
	return nil
}

// AlertChangeKind says why an alert is in this run's email.
type AlertChangeKind string

const (
	AlertNew       AlertChangeKind = "new"
	AlertReopened  AlertChangeKind = "reopened"
	AlertClosedRes AlertChangeKind = "resolved"
	AlertClosedDis AlertChangeKind = "dismissed"
)

// AlertChange is one alert the email reports.
type AlertChange struct {
	Kind  AlertChangeKind
	Alert Alert
	Prev  *AlertRecord // nil for new
	Group string
}

// Closing reports whether the change is the alert closing in Defender.
func (c AlertChange) Closing() bool { return c.Kind == AlertClosedRes || c.Kind == AlertClosedDis }

// AlertGroupKey is the ticket group of an alert on resource (or, with none,
// the alert itself) first reported on day (D27): a short hash of the
// resource, and the UTC date.
func AlertGroupKey(resource, alertID string, day time.Time) string {
	k := resource
	if k == "" {
		k = alertID
	}
	h := sha256.Sum256([]byte(k))
	return hex.EncodeToString(h[:])[:16] + "-" + day.UTC().Format("20060102")
}

// alertDay is the time a new alert's ticket group takes its day from: when
// Defender generated the alert, else when the alert started, else now. It is
// the alert's own time, not the run's clock, because the state is written
// only after the email went out while the ticket is filed before it: a run
// whose send failed is repeated, and across UTC midnight the run's clock
// would give the same alert a second group, and so a second ticket, leaving
// the first one in a group no state names.
func alertDay(a Alert, now time.Time) time.Time {
	switch {
	case !a.Generated.IsZero():
		return a.Generated
	case !a.Start.IsZero():
		return a.Start
	}
	return now
}

// DiffAlerts compares this run's alerts with the state, and returns the
// changes to report and the state to write once they are reported. Alerts
// below minSeverity are not tracked here.
func DiffAlerts(prev AlertState, alerts []Alert, minSeverity string, problems []string, now time.Time) ([]AlertChange, AlertState) {
	now = now.UTC()
	next := NewAlertState()
	next.LastRun = now
	for i, p := range problems {
		if i == 50 {
			break
		}
		next.Problems = append(next.Problems, clean(p, 300))
	}
	for id, a := range prev.Alerts {
		cp := *a
		next.Alerts[id] = &cp
	}
	min := AlertSeverityRank(minSeverity)
	var changes []AlertChange
	for _, a := range alerts {
		if AlertSeverityRank(a.Severity) < min {
			continue
		}
		old, had := prev.Alerts[a.ID]
		rec := &AlertRecord{
			FirstSeen: now, LastSeen: now, Severity: a.Severity, Status: a.Status,
			Title: a.Title, Host: a.Host, Resource: a.Resource,
		}
		switch {
		case !had && a.Open():
			rec.Group = AlertGroupKey(a.Resource, a.ID, alertDay(a, now))
			changes = append(changes, AlertChange{Kind: AlertNew, Alert: a, Group: rec.Group})
		case !had:
			// First seen already closed: someone handled it before the lane
			// ran. Recorded, so it is not reported if it never reopens.
			rec.Group = AlertGroupKey(a.Resource, a.ID, alertDay(a, now))
			t := now
			rec.ClosedAt = &t
		case old.ClosedAt != nil && a.Open():
			rec.FirstSeen = old.FirstSeen
			rec.Group = AlertGroupKey(a.Resource, a.ID, now)
			changes = append(changes, AlertChange{Kind: AlertReopened, Alert: a, Prev: old, Group: rec.Group})
		case old.ClosedAt == nil && !a.Open():
			rec.FirstSeen, rec.Group, rec.LastEmailed = old.FirstSeen, old.Group, old.LastEmailed
			t := now
			rec.ClosedAt = &t
			kind := AlertClosedRes
			if a.Status == AlertDismissed {
				kind = AlertClosedDis
			}
			changes = append(changes, AlertChange{Kind: kind, Alert: a, Prev: old, Group: rec.Group})
		default:
			rec.FirstSeen, rec.Group, rec.LastEmailed, rec.ClosedAt = old.FirstSeen, old.Group, old.LastEmailed, old.ClosedAt
		}
		next.Alerts[a.ID] = rec
	}
	for id, a := range next.Alerts {
		if now.Sub(a.LastSeen) > keepAlerts {
			delete(next.Alerts, id)
		}
	}
	sort.SliceStable(changes, func(i, j int) bool {
		ci, cj := changes[i].Closing(), changes[j].Closing()
		if ci != cj {
			return !ci
		}
		return changes[i].Alert.ID < changes[j].Alert.ID
	})
	return changes, next
}

// MarkAlertsEmailed records that the changes went out.
func MarkAlertsEmailed(s AlertState, changes []AlertChange, now time.Time) {
	t := now.UTC()
	for _, c := range changes {
		if r, ok := s.Alerts[c.Alert.ID]; ok {
			tt := t
			r.LastEmailed = &tt
		}
	}
}
