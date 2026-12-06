package brief

import (
	"encoding/json"
	"strings"
	"testing"
)

// The novelty counts come from the enriched file. A string there is escaped
// like every other footer value, never written as markup (Prime threat
// 14508223).
func TestTheNoveltyCountsAreEscaped(t *testing.T) {
	d := bandData(nil, nil)
	d["novelty"] = obj{"new": `<a href="https://example.com/x">3</a>`, "seen_before": "<img src=x onerror=alert(1)>"}
	d["source_meta"] = obj{"since": `<b onclick="x">2026-11-21T06:00</b>`}
	html := render(d, "daily")
	mustNotContain(t, html, `<a href="https://example.com/x">`)
	mustNotContain(t, html, "<img src=x")
	mustNotContain(t, html, "<b onclick")
	mustContain(t, html, "&lt;a href=&quot;https://example.com/x&quot;&gt;3&lt;/a&gt; new")
	mustContain(t, html, "&lt;img src=x onerror=alert(1)&gt; previously reported")
}

// Numbers still read as they always did.
func TestTheNoveltyCountsStillRender(t *testing.T) {
	d := bandData(nil, nil)
	d["novelty"] = obj{"new": json0, "seen_before": json.Number("7")}
	mustContain(t, render(d, "daily"), "0 new, 7 previously reported")
}

// A partial mailbox read says PARTIAL WINDOW at the top of both renderings,
// with the count, before anything else in the body (Prime threat 14508218).
func TestAPartialWindowIsBannerAtTheTop(t *testing.T) {
	d := bandData(nil, nil)
	d["source_meta"] = obj{"partial": "5000"}
	html := render(d, "daily")
	i := strings.Index(html, "<b>PARTIAL WINDOW</b>")
	if i < 0 {
		t.Fatalf("no PARTIAL WINDOW banner:\n%s", html)
	}
	if j := strings.Index(html, "CVEs reviewed"); j >= 0 && j < i {
		t.Error("the banner comes after the lead; it belongs at the top")
	}
	mustContain(t, html, "after 5000 messages")
	mustContain(t, html, "Move the flood out of the folder")
	txt := renderText(d, "daily")
	mustContain(t, txt, "PARTIAL WINDOW - the mailbox read stopped at its limit after 5000 messages")
}

func TestAWholeReadHasNoPartialBanner(t *testing.T) {
	for _, meta := range []obj{{}, {"partial": ""}, {"partial": "<b>5</b>"}} {
		d := bandData(nil, nil)
		d["source_meta"] = meta
		mustNotContain(t, render(d, "daily"), "PARTIAL WINDOW")
		mustNotContain(t, renderText(d, "daily"), "PARTIAL WINDOW")
	}
}
