package brief

import (
	"strings"
	"testing"
)

// The brief is an email and emails are forwarded: it names how many hosts,
// never which. A report with sample_hosts in it - any report, old or hand-run
// - must not put a name back.
func TestTheBriefNeverNamesAHost(t *testing.T) {
	var g struct {
		Cases []struct {
			Env  map[string]any `json:"env"`
			Data map[string]any `json:"data"`
		} `json:"cases"`
	}
	readGolden(t, "testdata/golden-render.json.gz", &g)
	const secret = "secret-host-01.corp.invalid"
	planted := 0
	for _, c := range g.Cases {
		fs, _ := c.Data["findings"].([]any)
		for _, f := range fs {
			if m, ok := f.(map[string]any); ok {
				m["sample_hosts"] = secret + ", other-host-02.corp.invalid"
				planted++
			}
		}
		for _, kind := range []string{"daily", "weekly"} {
			env := envOf(c.Env, func(string) {})
			if out := Render(c.Data, kind, goldenNow, env) + RenderText(c.Data, kind, goldenNow, env); strings.Contains(out, secret) {
				t.Fatalf("a %s brief names a host", kind)
			}
		}
	}
	if planted == 0 {
		t.Fatal("no findings to plant a host name in - the test checked nothing")
	}
}
