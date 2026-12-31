// Package qualysxml decodes the Qualys VM API's list responses and tells
// apart the three things Qualys can send besides a complete list: a refusal,
// a truncation warning, and a notice that the API version is being retired.
//
// A refusal often comes with HTTP 200 and its own root element,
// SIMPLE_RETURN, so decoding it as the expected list fails with a type error
// that hides the reason. On 2026-12-31 the scan list and the scan schedules
// both reported only "did not parse" when Qualys had said why.
package qualysxml

import (
	"encoding/xml"
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/zany2dmax/cti-agent/internal/safelog"
)

type envelope struct {
	Code     string `xml:"RESPONSE>CODE"`
	Text     string `xml:"RESPONSE>TEXT"`
	Warnings []struct {
		Code string `xml:"CODE"`
		Text string `xml:"TEXT"`
		URL  string `xml:"URL"`
	} `xml:"RESPONSE>WARNING"`
}

// retirementRE matches Qualys's API life cycle notices: "This API Path ... has
// reached End-of-Service (EOS) and will be EOL in 265 days".
var retirementRE = regexp.MustCompile(`\bEO[SL]\b|(?i:\bend[- ]of[- ](service|support|life)\b)`)

// logf prints a retirement notice. A variable so a test can read it.
var logf = func(format string, a ...any) { _, _ = fmt.Fprintf(os.Stderr, "[qualys] "+format+"\n", a...) }

// Decode reads a complete list response into out. what names it in errors
// ("scan list"). A refusal is an error carrying Qualys's code and text. A
// warning is an error too, because a list that stopped part-way would read as
// the whole picture, unless it is plainly a retirement notice: that one is
// logged, and the list is used.
func Decode(body []byte, out any, what string) error {
	var e envelope
	if err := xml.Unmarshal(body, &e); err != nil {
		return fmt.Errorf("the %s did not parse: %w", what, err)
	}
	code, text := strings.TrimSpace(e.Code), strings.TrimSpace(e.Text)
	if code != "" || text != "" {
		return fmt.Errorf("qualys refused the %s (%s): %s", what, code, text)
	}
	for _, w := range e.Warnings {
		code, text, next := strings.TrimSpace(w.Code), strings.TrimSpace(w.Text), strings.TrimSpace(w.URL)
		if code == "" && text == "" && next == "" {
			continue
		}
		// 1980 is the truncation code, and a next-page URL means there is more.
		if code != "1980" && next == "" && retirementRE.MatchString(text) {
			logf("notice on the %s: %s", what, safelog.Line(text))
			continue
		}
		return fmt.Errorf("qualys truncated the %s (%s %s) - refusing to use a partial list", what, code, text)
	}
	if err := xml.Unmarshal(body, out); err != nil {
		return fmt.Errorf("the %s did not parse: %w", what, err)
	}
	return nil
}
