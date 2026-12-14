package mailbrief

import (
	"fmt"
	"html"
	"sort"
	"strings"
	"time"

	"github.com/zany2dmax/cti-agent/internal/emailkit"
)

// Rollup is everything one rollup shows.
type Rollup struct {
	Date      time.Time
	Items     []Item // every new message, sorted or not
	Moved     []Move // what the cleanup moved since the last rollup
	Deferred  int    // new messages over this run's cap, left for the next run
	IntakeCut bool   // the intake had more mail than it reads in one run
	JudgeName string // which model sorted, for the footer
	// ModelProblem says why the model stopped sorting part-way, in plain
	// words for the reader: a refused credential, say. Empty when nothing
	// went wrong for the whole run.
	ModelProblem string
	// CleanFolder is where the cleanup files Junk; empty when the cleanup
	// lane is off. CleanAfter is how long it waits.
	CleanFolder string
	CleanAfter  time.Duration
}

// Rendered is the email.
type Rendered struct {
	Subject, HTML, Text string
}

// Render builds the rollup. Every string from mail is escaped; nothing from
// mail becomes a link.
func Render(r Rollup) Rendered {
	by := map[Category][]Item{}
	var unsorted []Item
	for _, it := range r.Items {
		if it.Sorted() {
			by[it.Category] = append(by[it.Category], it)
		} else {
			unsorted = append(unsorted, it)
		}
	}
	for _, list := range by {
		sort.SliceStable(list, func(i, j int) bool { return list[i].Received.After(list[j].Received) })
	}
	day := r.Date.Format("Mon 2 Jan")
	subject := subjectLine(by, len(unsorted), day)
	org := emailkit.Org()

	// The plain-text part.
	var t strings.Builder
	fmt.Fprintf(&t, "Your mail, %s\n\n", day)
	for _, c := range Categories {
		list := by[c]
		if len(list) == 0 {
			continue
		}
		fmt.Fprintf(&t, "%s (%d)\n", strings.ToUpper(c.Title()), len(list))
		for _, it := range list {
			fmt.Fprintf(&t, "  - %s: %s\n", who(it), it.Subject)
			if it.Summary != "" && c != Routine {
				fmt.Fprintf(&t, "      %s\n", it.Summary)
			}
			if w := warning(it); w != "" {
				fmt.Fprintf(&t, "      ! %s\n", w)
			}
		}
		t.WriteString("\n")
	}
	if len(unsorted) > 0 {
		fmt.Fprintf(&t, "NOT SORTED (%d) - the model gave no usable answer; never treated as junk\n", len(unsorted))
		for _, it := range unsorted {
			fmt.Fprintf(&t, "  - %s: %s\n", who(it), it.Subject)
		}
		t.WriteString("\n")
	}
	if len(r.Moved) > 0 {
		fmt.Fprintf(&t, "MOVED TO %s SINCE THE LAST ROLLUP (%d) - drag one back to keep it\n", strings.ToUpper(r.Moved[0].Folder), len(r.Moved))
		for _, m := range r.Moved {
			fmt.Fprintf(&t, "  - %s: %s\n", m.From, m.Subject)
		}
		t.WriteString("\n")
	}
	for _, n := range notes(r) {
		t.WriteString(n + "\n")
	}
	t.WriteString("\n" + emailkit.CreditText(org, "cti-mailbrief", "Personal mail rollup") + "\n")

	// The HTML part.
	e := html.EscapeString
	var h strings.Builder
	emailkit.Open(&h, subject, org, "Your mail", day)
	need := len(by[NeedsYou]) + len(by[NeedsReply])
	tone, lead := emailkit.Green, "Nothing needs you today."
	if need > 0 {
		tone, lead = emailkit.Amber, fmt.Sprintf("%d message(s) need you or a reply.", need)
	}
	if len(by[NeedsYou]) > 0 {
		tone = emailkit.Red
	}
	emailkit.Lead(&h, tone, "<b>"+e(lead)+"</b>")
	emailkit.Tiles(&h, []emailkit.Tile{
		{Label: "Needs you", N: len(by[NeedsYou]), Tone: emailkit.Red},
		{Label: "Reply", N: len(by[NeedsReply]), Tone: emailkit.Amber},
		{Label: "Worth a look", N: len(by[WorthALook]), Tone: emailkit.Blue},
		{Label: "Routine", N: len(by[Routine]), Tone: emailkit.Grey},
		{Label: "Junk", N: len(by[Junk]), Tone: emailkit.Grey},
	}, "")
	emailkit.BodyOpen(&h)
	tones := map[Category]emailkit.Tone{NeedsYou: emailkit.Red, NeedsReply: emailkit.Amber,
		WorthALook: emailkit.Blue, Routine: emailkit.Grey, Junk: emailkit.Grey}
	for _, c := range Categories {
		list := by[c]
		if len(list) == 0 {
			continue
		}
		emailkit.Section(&h, fmt.Sprintf("%s (%d)", c.Title(), len(list)), tones[c].Fg)
		if c == Routine || c == Junk {
			// One line each: these are for skimming.
			for _, it := range list {
				line := who(it) + ": " + it.Subject
				if w := warning(it); w != "" {
					line += " (" + w + ")"
				}
				emailkit.Item(&h, line)
			}
			if c == Junk && r.CleanFolder != "" {
				emailkit.Item(&h, fmt.Sprintf("These move to %s in about %s unless the sender is on your lists or you flag or answer the message.",
					r.CleanFolder, roundDur(r.CleanAfter)))
			}
			continue
		}
		for _, it := range list {
			var lines strings.Builder
			if it.Summary != "" {
				lines.WriteString(e(it.Summary) + "<br>")
			}
			if w := warning(it); w != "" {
				lines.WriteString("<b>" + e(w) + "</b><br>")
			}
			fmt.Fprintf(&lines, "%s &middot; %s", e(who(it)), e(it.Received.Local().Format("Mon 15:04")))
			emailkit.Card(&h, tones[c], it.Subject, lines.String())
		}
	}
	if len(unsorted) > 0 {
		emailkit.Section(&h, fmt.Sprintf("Not sorted (%d)", len(unsorted)), emailkit.Amber.Fg)
		emailkit.Item(&h, "The model gave no usable answer for these. They are never treated as junk.")
		for _, it := range unsorted {
			emailkit.Item(&h, who(it)+": "+it.Subject)
		}
	}
	if len(r.Moved) > 0 {
		emailkit.Section(&h, fmt.Sprintf("Moved to %s since the last rollup (%d)", r.Moved[0].Folder, len(r.Moved)), emailkit.Grey.Fg)
		emailkit.Item(&h, "Nothing was deleted. Drag a message back to keep it, and add its sender to MAILBRIEF_KNOWN so it is never moved again.")
		for _, m := range r.Moved {
			emailkit.Item(&h, m.From+": "+m.Subject)
		}
	}
	emailkit.BodyClose(&h)
	for _, n := range notes(r) {
		emailkit.Note(&h, e(n))
	}
	emailkit.Foot(&h, "Personal mail rollup", emailkit.Credit(org, "cti-mailbrief", "Personal mail rollup"))
	return Rendered{Subject: subject, HTML: h.String(), Text: t.String()}
}

func subjectLine(by map[Category][]Item, unsorted int, day string) string {
	var parts []string
	if n := len(by[NeedsYou]); n > 0 {
		parts = append(parts, fmt.Sprintf("%d need you", n))
	}
	if n := len(by[NeedsReply]); n > 0 {
		parts = append(parts, fmt.Sprintf("%d to reply", n))
	}
	if n := len(by[WorthALook]); n > 0 {
		parts = append(parts, fmt.Sprintf("%d worth a look", n))
	}
	if unsorted > 0 {
		parts = append(parts, fmt.Sprintf("%d not sorted", unsorted))
	}
	if len(parts) == 0 {
		return "Your mail, " + day + ": nothing needs you"
	}
	return "Your mail, " + day + ": " + strings.Join(parts, ", ")
}

func who(it Item) string {
	if it.Name != "" && it.Addr != "" {
		return it.Name + " (" + Domain(it.Addr) + ")"
	}
	if it.Addr != "" {
		return it.Addr
	}
	return it.Name
}

func warning(it Item) string {
	switch {
	case it.Note != "" && it.Phishing:
		return "Looks like phishing: " + it.Note
	case it.Phishing:
		return "Looks like phishing: do not click or reply"
	case it.Note != "":
		return it.Note
	case !it.Authenticated && (it.Category == NeedsYou || it.Category == NeedsReply):
		return "Proton could not authenticate this sender"
	}
	return ""
}

func notes(r Rollup) []string {
	var n []string
	if r.Deferred > 0 {
		n = append(n, fmt.Sprintf("%d more new message(s) were over this run's limit and will be in the next rollup.", r.Deferred))
	}
	if r.IntakeCut {
		n = append(n, "Your mailbox had more new mail than one run reads; the oldest was left out.")
	}
	if r.ModelProblem != "" {
		n = append(n, r.ModelProblem)
	}
	if r.JudgeName != "" {
		n = append(n, "Sorted by "+r.JudgeName+", with no tools: it read each message and could do nothing else. Your VIP and known-sender lists overrule it.")
	}
	return n
}

func roundDur(d time.Duration) string {
	if d >= 24*time.Hour && d%(24*time.Hour) == 0 {
		if d == 24*time.Hour {
			return "a day"
		}
		return fmt.Sprintf("%d days", d/(24*time.Hour))
	}
	return fmt.Sprintf("%d hours", int(d.Hours()))
}
