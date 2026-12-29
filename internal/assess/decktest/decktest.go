// Package decktest builds invented .pptx decks for tests: real zip and slide
// XML, laid out like a monthly compromise-assessment deck, with invented
// names and numbers only. Never put a real deck, its text or a company name
// in a test.
package decktest

import (
	"archive/zip"
	"bytes"
	"fmt"
	"html"
	"strings"
)

// Shape is one thing on a slide: a title, a text box of paragraphs, or a
// table of rows.
type Shape struct {
	Title  string
	Paras  []string
	Rows   [][]string
	X, Y   int    // position in points; 0, 0 writes none
	Group  bool   // in a group drawn at twice its own coordinates
	Bullet string // how the paragraphs are drawn, see Finding
}

// Slide is the shapes of one slide.
type Slide []Shape

// Hidden marks a slide as hidden when it is among its shapes.
func Hidden() Shape { return Shape{Bullet: "hidden"} }

// Finding is one finding as the real decks lay it out: a box of text that
// starts a little above the heading, a box with only the ID, and a box with
// only the name. A paragraph is lettered by PowerPoint, so its "a)" is not in
// the text, unless it starts with "> " (a diamond bullet one level down) or
// "= " (plain).
func Finding(y int, id, name string, paras ...string) []Shape {
	return []Shape{
		{Paras: paras, X: 50, Y: y, Bullet: "auto"},
		{Paras: []string{id}, X: 40, Y: y + 5},
		{Paras: []string{name}, X: 77, Y: y + 5},
	}
}

// Join puts shapes and findings on one slide, in that order in the file.
func Join(parts ...[]Shape) Slide {
	var out Slide
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// Merged is a cell covered by a merged one, with text left in it that
// PowerPoint does not show.
func Merged(t string) string { return "\x00" + t }

// Title is a title placeholder.
func Title(t string) Shape { return Shape{Title: t} }

// Text is a text box with one paragraph per string.
func Text(paras ...string) Shape { return Shape{Paras: paras} }

// Table is a table with one row per slice.
func Table(rows ...[]string) Shape { return Shape{Rows: rows} }

// Build writes the slides as a .pptx. Slide parts are numbered in reverse
// so a reader that orders by file name instead of presentation.xml fails.
func Build(slides ...Slide) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	put := func(name, body string) {
		w, err := zw.Create(name)
		if err != nil {
			panic(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			panic(err)
		}
	}
	put("[Content_Types].xml", `<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>`)
	var ids, rels strings.Builder
	n := len(slides)
	for i, s := range slides {
		part := n - i
		fmt.Fprintf(&ids, `<p:sldId id="%d" r:id="rId%d"/>`, 256+i, 10+i)
		fmt.Fprintf(&rels, `<Relationship Id="rId%d" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/slide" Target="slides/slide%d.xml"/>`, 10+i, part)
		put(fmt.Sprintf("ppt/slides/slide%d.xml", part), slideXML(s))
	}
	put("ppt/presentation.xml", `<?xml version="1.0" encoding="UTF-8"?><p:presentation xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><p:sldIdLst>`+ids.String()+`</p:sldIdLst></p:presentation>`)
	put("ppt/_rels/presentation.xml.rels", `<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">`+rels.String()+`</Relationships>`)
	if err := zw.Close(); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

func findingPara(t string) string {
	pr := `<a:pPr marL="342900" indent="-342900"><a:buFont typeface="+mj-lt"/><a:buAutoNum type="alphaLcParenR"/></a:pPr>`
	if r, ok := strings.CutPrefix(t, "> "); ok {
		t, pr = r, `<a:pPr marL="742950" lvl="1" indent="-285750"><a:buFont typeface="Wingdings" pitchFamily="2"/><a:buChar char="v"/></a:pPr>`
	} else if r, ok := strings.CutPrefix(t, "= "); ok {
		t, pr = r, ""
	}
	return strings.Replace(para(t), "<a:p>", "<a:p>"+pr, 1)
}

func xfrm(tag string, x, y int) string {
	if x == 0 && y == 0 {
		return ""
	}
	return fmt.Sprintf(`<%s><a:off x="%d" y="%d"/><a:ext cx="12700" cy="12700"/></%s>`, tag, x*12700, y*12700, tag)
}

func para(t string) string {
	// Split a paragraph into two runs, as PowerPoint often does.
	if len(t) > 8 {
		h := len(t) / 2
		for h < len(t) && t[h]&0xC0 == 0x80 {
			h++
		}
		return `<a:p><a:r><a:rPr lang="en-US"/><a:t>` + html.EscapeString(t[:h]) + `</a:t></a:r><a:r><a:t>` + html.EscapeString(t[h:]) + `</a:t></a:r></a:p>`
	}
	return `<a:p><a:r><a:t>` + html.EscapeString(t) + `</a:t></a:r></a:p>`
}

func slideXML(s Slide) string {
	var b strings.Builder
	show := ""
	for _, sh := range s {
		if sh.Bullet == "hidden" {
			show = `show="0" `
		}
	}
	b.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?><p:sld ` + show + `xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:p="http://schemas.openxmlformats.org/presentationml/2006/main"><p:cSld><p:spTree>`)
	for i, sh := range s {
		switch {
		case sh.Bullet == "hidden":
		case sh.Title != "":
			fmt.Fprintf(&b, `<p:sp><p:nvSpPr><p:cNvPr id="%d" name="Title %d"/><p:cNvSpPr/><p:nvPr><p:ph type="title"/></p:nvPr></p:nvSpPr><p:txBody><a:bodyPr/>%s</p:txBody></p:sp>`, i+2, i, para(sh.Title))
		case sh.Rows != nil:
			fmt.Fprintf(&b, `<p:graphicFrame><p:nvGraphicFramePr><p:cNvPr id="%d" name="Table %d"/></p:nvGraphicFramePr>%s<a:graphic><a:graphicData><a:tbl>`, i+2, i, xfrm("p:xfrm", sh.X, sh.Y))
			for _, r := range sh.Rows {
				b.WriteString(`<a:tr>`)
				for _, c := range r {
					merge := ""
					if t, ok := strings.CutPrefix(c, "\x00"); ok {
						c, merge = t, ` hMerge="1"`
					}
					b.WriteString(`<a:tc` + merge + `><a:txBody><a:bodyPr/>` + para(c) + `</a:txBody></a:tc>`)
				}
				b.WriteString(`</a:tr>`)
			}
			b.WriteString(`</a:tbl></a:graphicData></a:graphic></p:graphicFrame>`)
		default:
			// Wrapped in a group, as text boxes often are.
			grp, x, y := "", sh.X, sh.Y
			if sh.Group {
				// Children at half the coordinates, drawn at twice the size.
				grp = `<p:grpSpPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="2000" cy="2000"/><a:chOff x="0" y="0"/><a:chExt cx="1000" cy="1000"/></a:xfrm></p:grpSpPr>`
				x, y = x/2, y/2
			}
			fmt.Fprintf(&b, `<p:grpSp>%s<p:sp><p:nvSpPr><p:cNvPr id="%d" name="TextBox %d"/><p:cNvSpPr/><p:nvPr/></p:nvSpPr><p:spPr>%s</p:spPr><p:txBody><a:bodyPr/>`, grp, i+2, i, xfrm("a:xfrm", x, y))
			for _, p := range sh.Paras {
				if sh.Bullet == "auto" {
					b.WriteString(findingPara(p))
				} else {
					b.WriteString(para(p))
				}
			}
			b.WriteString(`</p:txBody></p:sp></p:grpSp>`)
		}
	}
	b.WriteString(`</p:spTree></p:cSld></p:sld>`)
	return b.String()
}

// Legend is the severity legend every slide carries.
func Legend() Shape { return Text("Legend", "High", "Low", "Critical Medium", "Info Trending") }

// TrendHeader is a trend table's header row.
var TrendHeader = []string{"#", "Metric", "Previous*", "Current**", "Trend", "Chg."}

// Sample is the invented deck the lane's tests use: a cover, a summary with
// the risk level, two trend tables, the finding slides, and a hidden slide
// with an old finding. One finding slide has its ID in the title; the rest are
// laid out as Finding does, one with two findings stored in reverse order. It
// holds two deliberate problems: "Five (7)" in 2a.b, and the Monitor row
// (area 5) prints no change for 4 -> 6.
func Sample() []byte {
	pull := "*Previous Pull Date: November 3, 2026 **Current Pull Date: January 4, 2027"
	date := []Shape{Text("Data Pull Date: January 4, 2027"), Legend()}
	return Build(
		Slide{Title("Example Org Compromise Assessment Report"), Text("January 12, 2027")},
		Slide{
			Text("Observed Risk Level", "MEDIUM"),
			Text("8", "Active Findings"),
			Table(TrendHeader,
				[]string{"1", "Cloud Network Misconfigurations", "", "", "", ""},
				[]string{"Total Number of Misconfigurations", Merged("Left Over Heading"), "40", "52", "", "12"},
				[]string{"2", "Directory SaaS Security Checks", "", "", "", ""},
				[]string{"Total Number of Checks", Merged(""), "2", "3", "", "1"},
				[]string{"3", "Mail SaaS Security Checks", "", "", "", ""},
				[]string{"Total Number of Checks", Merged(""), "2", "2", "", "-"},
				[]string{"4", "Storage Misconfigurations", "", "", "", ""},
				[]string{"Total Number of Misconfigurations", Merged(""), "300", "250", "", "50"},
				[]string{"5", "Monitor Misconfigurations", "", "", "", ""},
				[]string{"Total Number of Misconfigurations", Merged(""), "4", "6", "", "-"},
			),
			Legend(), Text(pull),
		},
		Slide{
			Text("Trends Summary"),
			Table(TrendHeader,
				[]string{"6", "Password Policy Best Practices", "", "", "", ""},
				[]string{"Compromised Passwords", Merged(""), "12", "9", "", "3"},
				[]string{"Duplicated Passwords", Merged(""), "80", "85", "", "5"},
				[]string{"7", "Stale Accounts and Hosts", "", "", "", ""},
				[]string{"Total Number of Stale Accounts", Merged(""), "500", "640", "", "140"},
				[]string{"8", "Remote Monitoring and Management (RMM) Tools", "", "", "", ""},
				[]string{"Total Number of RMM Tools", Merged(""), "7", "7", "", "-"},
			),
			Legend(), Text(pull),
		},
		Slide{
			Title("1a Cloud Network Security Group Misconfigurations – NIST CSF Protect: Technology Infrastructure"),
			Text("Findings", "Data Pull Date: January 4, 2027",
				"a) [HIGH] XA observed 14 network security groups that allow RDP access from any source. Ports exposed to the internet should be reviewed.",
				"❖ XA recommends restricting RDP to known ranges.",
				"b) [NEW] [MEDIUM] XA identified Two (2) route tables [an increase of Two (2)] with a default route to the internet.",
				"c) [RESOLVED] [LOW] XA observed One (1) subnet without flow logs."),
			Legend(),
		},
		Join([]Shape{Title("SaaS Security Findings")}, Finding(91, "2a", "Directory SaaS Security Checks – Access Control",
			"[HIGH] XA identified a Global Directory Security Check reporting that there is no Conditional Access Policy enforcing MFA for all users.",
			"> XA recommends enforcing MFA for all users.",
			"[MEDIUM] XA identified a Directory Security Check reporting that Five (7) Applications have Directory Management Permissions such as ‘app-sample-one’.",
			"> XA recommends reviewing the applications.",
			"[LOW] XA observed a Directory Security Check reporting that 31 User accounts [a decrease of 4] hold a Permanent Privileged Role.",
			"> XA recommends time-limited roles."), date),
		Join([]Shape{Title("SaaS Security Findings")}, Finding(91, "3a", "Mail SaaS Security Checks – Data Leakage Protection",
			"[LOW] XA identified a Mail Security Check reporting that there are 42 Suspicious Inbox Rules [an increase of One (1)]. This check identifies users with inbox rules that forward mail externally.",
			"[INFO] XA observed a Mail Security Check reporting that Organization Sharing with Example Partner Co is enabled."), date),
		Join([]Shape{Title("Findings")},
			Finding(255, "5", "Monitor Misconfigurations - NIST CSF Detect: Continuous Monitoring",
				"[MEDIUM] XA identified Three (3) workspaces without alerts.",
				"= In accordance with best practices, XA recommends turning alerts on."),
			Finding(91, "4", "Storage Misconfigurations – NIST CSF Protect: Data Security",
				"[MEDIUM] XA identified 40 storage accounts without key rotation.",
				"[LOW] XA identified 12 storage accounts without a private endpoint.",
				"= In accordance with best practices, XA recommends remediating these misconfigurations."), date),
		Join([]Shape{Title("Findings")},
			Finding(210, "7", "Stale Accounts and Hosts – NIST CSF Protect: ID Management",
				"= XA observed 640 accounts that have not signed in for 90 days."),
			Finding(91, "6", "Password Policy Best Practices – NIST CSF Protect: ID Management",
				"= XA observed Nine (9) accounts using compromised passwords, a decrease of Three (3) from the previous report."),
			[]Shape{{Paras: []string{"EXAMPLE.TEST’s Domain’s Policy:", "Minimum password length: 14"}, X: 600, Y: 130}}, date),
		Join([]Shape{Title("Findings")}, Finding(91, "8", "Remote Monitoring and Management (RMM) Tools – NIST CSF Identify: Asset Management",
			"= XA observed Seven (7) RMM tools on 120 hosts."), date),
		Join([]Shape{Hidden(), Title("Resolved Findings"), Text("Data Pull Date: May 5, 2026")}, Finding(91, "9", "Old Firewall Misconfigurations – NIST CSF Protect",
			"[RESOLVED] [HIGH] XA identified Zero (0) firewalls open to the internet.")),
		Slide{Title("Next Steps"), Shape{Paras: []string{"1"}, X: 12, Y: 116}, Shape{Paras: []string{"Open the dashboard"}, X: 50, Y: 110}},
	)
}
