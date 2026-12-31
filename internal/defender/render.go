package defender

import (
	"fmt"
	"html"
	"net/url"
	"strings"
	"time"

	"github.com/zany2dmax/cti-agent/internal/emailkit"
)

// THE EMAIL (design section 6, D16)
//
// One email per run, only when a path is new, reopened, worse or closed;
// nothing to report sends nothing. Each path leads with its exposure (the
// open port and who can reach it), then where it is, then why it matters: one
// line per vulnerable package (CVE count, max CVSS, KEV hits, fixed version),
// never every CVE. The portal link is built here from the IDs, never taken
// from a notification email. Every string from Azure is escaped.

// maxSoftwareLines bounds the packages listed per path; the rest are counted.
const maxSoftwareLines = 8

// Report is one run's email.
type Report struct {
	Changes []Change
	// KEVUnavailable: the KEV catalog could not be read, so no CVE is
	// marked as on KEV. Said in the email, not hidden.
	KEVUnavailable bool
	// TicketSlot leaves a slot on each path for Stamp to fill with its
	// Jira ticket, after cti-jira has run.
	TicketSlot bool
	// Blind is the number of subscriptions without Defender CSPM, where no
	// attack path can ever show.
	Blind     int
	Generated time.Time
}

// Subject is the email's subject line; "" when there is nothing to send.
func (r Report) Subject() string {
	var open []Change
	closed := 0
	for _, c := range r.Changes {
		if c.Kind == Closed {
			closed++
		} else {
			open = append(open, c)
		}
	}
	switch {
	case len(open) == 0 && closed == 0:
		return ""
	case len(open) == 0 && closed == 1:
		return "Defender: attack path on " + subjectSafe(r.Changes[0].Prev.Host) + " closed"
	case len(open) == 0:
		return fmt.Sprintf("Defender: %d attack paths closed", closed)
	case len(open) == 1 && closed == 0:
		return "Defender: " + headline(open[0])
	}
	counts := map[ChangeKind]int{}
	for _, c := range open {
		counts[c.Kind]++
	}
	var parts []string
	if n := counts[New] + counts[Reopened]; n > 0 {
		parts = append(parts, plural(n, "new attack path", "new attack paths"))
	}
	if n := counts[Worse]; n > 0 {
		parts = append(parts, fmt.Sprintf("%d worse", n))
	}
	if closed > 0 {
		parts = append(parts, fmt.Sprintf("%d closed", closed))
	}
	return "Defender: " + strings.Join(parts, ", ") + " (worst: " + subjectSafe(open[0].Finding.HostName()) + ")"
}

// headline is one path in a sentence: the host, its exposure, its worst fact.
func headline(c Change) string {
	f := c.Finding
	host := subjectSafe(f.HostName())
	verb := " is internet-exposed"
	switch c.Kind {
	case Worse:
		verb = " got worse"
	case Reopened:
		verb = " is exposed again"
	}
	if len(f.Path.Exposures) == 0 && c.Kind != Worse {
		verb = " is on a " + strings.ToLower(f.Path.Risk) + " attack path"
		if !RiskKnown(f.Path.Risk) {
			verb = " is on an attack path"
		}
	}
	s := host + verb
	if e := ExposureLine(f.Path); e != "" {
		s += " (" + e + ")"
	}
	if n := len(f.Software); n > 0 {
		s += " with " + plural(n, "vulnerable package", "vulnerable packages")
		if k := len(f.KEV); k > 0 {
			s += fmt.Sprintf(" (%d CVE%s on KEV)", k, pluralS(k))
		}
	}
	return s
}

func pluralS(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// subjectSafe is a name from Azure fit for a subject: one short line.
func subjectSafe(s string) string { return clean(s, 64) }

var portNames = map[string]string{
	"22": "SSH", "23": "Telnet", "80": "HTTP", "443": "HTTPS", "445": "SMB",
	"1433": "SQL Server", "3306": "MySQL", "3389": "RDP", "5432": "PostgreSQL",
	"5900": "VNC", "5985": "WinRM", "5986": "WinRM",
}

// ExposureLine is the first exposure in words: "RDP 3389/TCP open to any
// address". "" when the path has no exposure insight.
func ExposureLine(p Path) string {
	if len(p.Exposures) == 0 {
		return ""
	}
	e := p.Exposures[0]
	var ports []string
	for _, port := range e.Ports {
		if name, ok := portNames[port]; ok {
			port = name + " " + port
		}
		if port == "*" {
			port = "every port"
		}
		ports = append(ports, port)
	}
	s := strings.Join(ports, ", ")
	if s == "" {
		s = "a port"
	}
	if len(e.Protocols) == 1 && e.Protocols[0] != "any protocol" {
		s += "/" + e.Protocols[0]
	}
	return s + " open to " + sources(e.Sources)
}

func sources(srcs []string) string {
	var out []string
	for _, s := range srcs {
		switch strings.ToLower(s) {
		case "*", "any", "internet", "0.0.0.0/0", "::/0":
			return "any address"
		}
		out = append(out, s)
	}
	if len(out) == 0 {
		return "the internet"
	}
	return strings.Join(out, ", ")
}

// PortalURL is the attack path's page in the Azure portal, built from its
// IDs; "" when the path has no type ID to build it from.
func PortalURL(p Path) string {
	if !IsGUID(p.ID) || !IsGUID(p.Type) {
		return ""
	}
	return "https://portal.azure.com/#view/Microsoft_Azure_Security/AttackPathType.ReactView/attackPathType/" +
		p.Type + "/attackPathTypeName/" + url.PathEscape(p.Name) + "/attackPathId/" + p.ID
}

// facts is the path's lines, as label and plain value, in the order the
// email shows them.
func facts(c Change, kevUnavailable bool) [][2]string {
	f := c.Finding
	p := f.Path
	var out [][2]string
	if e := ExposureLine(p); e != "" {
		out = append(out, [2]string{"Exposure", e})
	}
	what := p.Name + ", risk " + p.Risk
	if p.Partial {
		what += " (partial path)"
	}
	out = append(out, [2]string{"What", what})
	if len(c.Why) > 0 {
		out = append(out, [2]string{"Worse", strings.Join(c.Why, "; ")})
	}
	if c.Prev != nil && !c.Prev.FirstSeen.IsZero() {
		out = append(out, [2]string{"First seen", c.Prev.FirstSeen.UTC().Format("2006-01-02") + " (by this lane)"})
	} else {
		out = append(out, [2]string{"First seen", "this run"})
	}
	where := f.HostName()
	if vm := f.VM; vm != nil {
		where += ", resource group " + vm.ResourceGroup
	}
	if f.SubName != "" {
		where += ", subscription " + f.SubName
	} else if p.Subscription != "" {
		where += ", subscription " + p.Subscription
	}
	if len(p.PublicIPs) > 0 {
		where += ", public IP " + strings.Join(p.PublicIPs, ", ")
	}
	out = append(out, [2]string{"Where", where})
	if vm := f.VM; vm != nil {
		var host []string
		for _, s := range []string{vm.OS, vm.Size, vm.Power} {
			if s != "" {
				host = append(host, s)
			}
		}
		if vm.Power == "deallocated" || vm.Power == "stopped" {
			host = append(host, "starting it reopens the exposure")
		}
		if len(host) > 0 {
			out = append(out, [2]string{"Host", strings.Join(host, ", ")})
		}
		owner := Owner(vm.Tags)
		switch {
		case owner != "":
			out = append(out, [2]string{"Owner", owner})
		case Owner(f.RGTags) != "":
			out = append(out, [2]string{"Owner", "no owner tag on the VM; its resource group says " + Owner(f.RGTags)})
		default:
			out = append(out, [2]string{"Owner", "no owner tag on the VM or its resource group"})
		}
	} else {
		out = append(out, [2]string{"Host", "not found in Azure Resource Graph"})
	}
	switch {
	case !f.HasEDR:
		out = append(out, [2]string{"EDR", "Defender has no EDR finding for this VM"})
	case strings.TrimSpace(f.EDR) == "":
		out = append(out, [2]string{"EDR", "Defender found no EDR on this VM"})
	default:
		out = append(out, [2]string{"EDR", "Defender sees " + f.EDR})
	}
	if kevUnavailable {
		out = append(out, [2]string{"KEV", "not checked: the KEV catalog could not be read"})
	}
	if u := PortalURL(p); u != "" {
		out = append(out, [2]string{"Portal", u})
	}
	return out
}

// softwareLine is one vulnerable package in words.
func softwareLine(s SoftwareSummary) string {
	line := s.Name
	if s.Vendor != "" && !strings.EqualFold(s.Vendor, s.Name) {
		line += " (" + s.Vendor + ")"
	}
	line += ": " + plural(s.CVEs, "CVE", "CVEs")
	if s.Critical > 0 {
		line += fmt.Sprintf(", %d critical", s.Critical)
	}
	if s.MaxCVSS > 0 {
		line += fmt.Sprintf(", max CVSS %.1f", s.MaxCVSS)
	}
	if len(s.KEV) > 0 {
		line += ", on KEV: " + joinMax(s.KEV, 5)
	}
	if s.FixedVersion != "" {
		line += ", fixed in " + s.FixedVersion
	}
	if !s.Linked {
		line += " (on the VM; Defender has not linked it to the path yet)"
	}
	return line
}

func kindLabel(k ChangeKind) string {
	switch k {
	case New:
		return "NEW"
	case Reopened:
		return "REOPENED"
	case Worse:
		return "WORSE"
	}
	return "CLOSED"
}

func closedLine(c Change) string {
	host := "an Azure resource"
	if c.Prev != nil && c.Prev.Host != "" {
		host = c.Prev.Host
	}
	s := "The attack path on " + host + " (" + c.ID + ") is no longer returned by Defender"
	if c.Prev != nil && !c.Prev.FirstSeen.IsZero() {
		s += "; first seen " + c.Prev.FirstSeen.UTC().Format("2006-01-02")
	}
	return s + ". Confirm the fix in Azure before treating it as resolved."
}

// Text is the plain-text part.
func (r Report) Text(org string) string {
	var b strings.Builder
	b.WriteString(r.Subject() + "\n\n")
	for _, c := range r.Changes {
		if c.Kind == Closed {
			continue
		}
		b.WriteString(kindLabel(c.Kind) + ": " + c.Finding.HostName() + "\n")
		for _, kv := range r.factsWithTicket(c) {
			b.WriteString("  " + kv[0] + ": " + kv[1] + "\n")
		}
		if sw := c.Finding.Software; len(sw) > 0 {
			b.WriteString("  Vulnerable software:\n")
			for i, s := range sw {
				if i == maxSoftwareLines {
					fmt.Fprintf(&b, "    and %d more packages\n", len(sw)-i)
					break
				}
				b.WriteString("    - " + softwareLine(s) + "\n")
			}
		}
		b.WriteString("\n")
	}
	var closed []string
	for _, c := range r.Changes {
		if c.Kind == Closed {
			line := closedLine(c)
			if r.TicketSlot {
				line += " Ticket: " + slot(c.ID)
			}
			closed = append(closed, line)
		}
	}
	if len(closed) > 0 {
		b.WriteString("CLOSED\n")
		for _, l := range closed {
			b.WriteString("  " + l + "\n")
		}
		b.WriteString("\n")
	}
	if r.Blind > 0 {
		fmt.Fprintf(&b, "Note: %s without Defender CSPM, where no attack path can show.\n\n",
			plural(r.Blind, "subscription is", "subscriptions are"))
	}
	b.WriteString("Read-only: the lane reads Defender for Cloud through Azure Resource Graph and changes nothing in Azure.\n")
	b.WriteString(emailkit.CreditText(org, "cti-defender", "Generated by the "+org+" fleet") + "\n")
	return b.String()
}

// HTML is the HTML part.
func (r Report) HTML(org string) string {
	var b strings.Builder
	subject := r.Subject()
	emailkit.Open(&b, subject, org, "Defender for Cloud attack paths", r.Generated.UTC().Format("2006-01-02 15:04 UTC"))
	tone := emailkit.Red
	if !r.hasOpen() {
		tone = emailkit.Green
	}
	emailkit.Lead(&b, tone, esc(strings.TrimPrefix(subject, "Defender: ")))
	emailkit.BodyOpen(&b)
	for _, c := range r.Changes {
		if c.Kind == Closed {
			continue
		}
		t := emailkit.Red
		if c.Kind == Worse {
			t = emailkit.Amber
		}
		var lines strings.Builder
		for _, kv := range r.factsWithTicket(c) {
			val := esc(kv[1])
			if kv[0] == "Portal" {
				val = `<a href="` + esc(kv[1]) + `" style="color:` + emailkit.Blue.Fg + `">Open the attack path in the Azure portal</a>`
			}
			lines.WriteString("<b>" + esc(kv[0]) + ":</b> " + val + "<br>")
		}
		if sw := c.Finding.Software; len(sw) > 0 {
			lines.WriteString("<b>Vulnerable software:</b><ul style=\"margin:4px 0 0 18px;padding:0\">")
			for i, s := range sw {
				if i == maxSoftwareLines {
					fmt.Fprintf(&lines, "<li>and %d more packages</li>", len(sw)-i)
					break
				}
				lines.WriteString("<li>" + esc(softwareLine(s)) + "</li>")
			}
			lines.WriteString("</ul>")
		}
		emailkit.Card(&b, t, kindLabel(c.Kind)+": "+c.Finding.HostName(), lines.String())
	}
	var closed []Change
	for _, c := range r.Changes {
		if c.Kind == Closed {
			closed = append(closed, c)
		}
	}
	if len(closed) > 0 {
		emailkit.Section(&b, "Closed", emailkit.Green.Fg)
		for _, c := range closed {
			line := closedLine(c)
			if r.TicketSlot {
				line += " Ticket: " + slot(c.ID)
			}
			emailkit.Item(&b, line)
		}
	}
	emailkit.BodyClose(&b)
	var notes []string
	if r.Blind > 0 {
		notes = append(notes, esc(fmt.Sprintf("%s without Defender CSPM, where no attack path can show.",
			plural(r.Blind, "subscription is", "subscriptions are"))))
	}
	notes = append(notes, "Read-only: the lane reads Defender for Cloud through Azure Resource Graph and changes nothing in Azure.")
	emailkit.Note(&b, strings.Join(notes, "<br>"))
	emailkit.Foot(&b, emailkit.Credit(org, "cti-defender", "Generated by the "+org+" fleet"))
	return b.String()
}

func (r Report) hasOpen() bool {
	for _, c := range r.Changes {
		if c.Kind != Closed {
			return true
		}
	}
	return false
}

func esc(s string) string { return html.EscapeString(s) }

// factsWithTicket is the path's facts, with the ticket slot after the
// exposure facts when the report has one.
func (r Report) factsWithTicket(c Change) [][2]string {
	out := facts(c, r.KEVUnavailable)
	if !r.TicketSlot {
		return out
	}
	for i, kv := range out {
		if kv[0] == "Portal" {
			return append(out[:i:i], append([][2]string{{"Ticket", slot(c.ID)}}, out[i:]...)...)
		}
	}
	return append(out, [2]string{"Ticket", slot(c.ID)})
}
