package attribution

import (
	"strings"
	"testing"
)

func TestNothingConfiguredRendersNothing(t *testing.T) {
	t.Setenv("FLEET_ATTRIBUTION", "")
	t.Setenv("FLEET_REPO_URL", "")
	a := Load("CR", "test")
	if !a.Empty() || a.HTML("#000") != "" || a.Text() != "" {
		t.Errorf("a fresh install must advertise nobody: %+v", a)
	}
}

func TestTheConfiguredLineIsUsedAndEscaped(t *testing.T) {
	t.Setenv("FLEET_ATTRIBUTION", `Sent by the CR agent fleet <b>&</b>`)
	t.Setenv("FLEET_REPO_URL", "")
	a := Load("CR", "test")
	if a.Line != `Sent by the CR agent fleet <b>&</b>` {
		t.Errorf("Line = %q", a.Line)
	}
	h := a.HTML("#2c5282")
	if strings.Contains(h, "<b>") || !strings.Contains(h, "&lt;b&gt;") {
		t.Errorf("not escaped: %s", h)
	}
	if strings.Contains(h, "<a ") {
		t.Errorf("no URL, so no link: %s", h)
	}
}

func TestAURLAloneGivesTheDefaultWordingAndALink(t *testing.T) {
	t.Setenv("FLEET_ATTRIBUTION", "")
	t.Setenv("FLEET_REPO_URL", "https://example.test/fleet")
	a := Load("CR", "test")
	if !strings.Contains(a.Line, "CR Claude Code Agent Fleet") || a.URL != "https://example.test/fleet" {
		t.Errorf("%+v", a)
	}
	if h := a.HTML("#2c5282"); !strings.Contains(h, `href="https://example.test/fleet"`) {
		t.Errorf("no link: %s", h)
	}
	if !strings.Contains(a.Text(), "\nhttps://example.test/fleet") {
		t.Errorf("text part lacks the URL on its own line: %q", a.Text())
	}
}

func TestOnlyHTTPLinksAreRendered(t *testing.T) {
	t.Setenv("FLEET_ATTRIBUTION", "From the fleet")
	for _, bad := range []string{"javascript:alert(1)", "file:///etc/passwd", "data:text/html,x", "not a url"} {
		t.Setenv("FLEET_REPO_URL", bad)
		if a := Load("CR", "test"); a.URL != "" || strings.Contains(a.HTML("#000"), "href") {
			t.Errorf("%q was rendered as a link: %+v", bad, a)
		}
	}
}

func TestSafeLinkURL(t *testing.T) {
	for _, bad := range []string{"javascript:alert(1)", "data:text/html;base64,PHNjcmlwdD4=",
		"file:///etc/passwd", "github.com/example/cti-agent", "https://", "   ", ""} {
		if got := safeLinkURL(bad); got != "" {
			t.Errorf("safeLinkURL(%q) = %q, want it refused", bad, got)
		}
	}
	for _, ok := range []string{"https://github.com/example/cti-agent",
		"http://intranet.example.com/cti", "HTTPS://GitHub.com/Example/cti-agent"} {
		if safeLinkURL(ok) == "" {
			t.Errorf("safeLinkURL(%q) refused a usable link", ok)
		}
	}
}

func TestARefusedURLKeepsTheText(t *testing.T) {
	a, refused := New("CR", " Published by the CR fleet ", " javascript:alert(1) ")
	if !refused || a.URL != "" || a.Line != "Published by the CR fleet" {
		t.Errorf("refused=%v %+v", refused, a)
	}
	if h := a.HTML("#000"); strings.Contains(h, "javascript") || strings.Contains(h, "<a ") {
		t.Errorf("rendered as a link anyway: %s", h)
	}
	t.Setenv("FLEET_ATTRIBUTION", "Published by the CR fleet")
	t.Setenv("FLEET_REPO_URL", "javascript:alert(1)")
	if a := Load("CR", "test"); a.Line != "Published by the CR fleet" || a.URL != "" {
		t.Errorf("Load: %+v", a)
	}
	// A refused URL with no text gives nothing, and says it refused.
	if a, refused := New("CR", "", "file:///x"); !refused || !a.Empty() {
		t.Errorf("refused=%v %+v", refused, a)
	}
	if _, refused := New("CR", "", "  "); refused {
		t.Error("a blank URL is unset, not refused")
	}
}

func TestExplicitTextWinsOverTheDefault(t *testing.T) {
	a, _ := New("ignored", "Sent by the fleet", "https://example.test/")
	if a.Line != "Sent by the fleet" || a.URL != "https://example.test/" {
		t.Errorf("%+v", a)
	}
}

func TestTheURLIsEscapedInTheHref(t *testing.T) {
	a := Attribution{Line: "x", URL: `https://example.com/?a=1&b="2"`}
	h := a.HTML("#2c5282")
	if strings.Contains(h, `b="2"`) || !strings.Contains(h, `href="https://example.com/?a=1&amp;b=&#34;2&#34;"`) {
		t.Errorf("href not escaped: %s", h)
	}
}

func TestHTMLWithUsesTheLanesStyleAndEscaper(t *testing.T) {
	esc := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#x27;").Replace
	a := Attribution{Line: "O'Neil <b>", URL: "https://example.com/?q='1'"}
	want := `<a href="https://example.com/?q=&#x27;1&#x27;" style="color:#1d4ed8">O&#x27;Neil &lt;b&gt;</a>`
	if got := a.HTMLWith("color:#1d4ed8", esc); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if got := (Attribution{Line: "<i>"}).HTMLWith("x", esc); got != "&lt;i&gt;" {
		t.Errorf("no URL: %s", got)
	}
	if (Attribution{}).HTMLWith("x", esc) != "" {
		t.Error("zero renders nothing")
	}
}
