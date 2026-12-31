package qualysxml

import (
	"encoding/xml"
	"fmt"
	"strings"
	"testing"
)

type list struct {
	XMLName xml.Name `xml:"THING_LIST_OUTPUT"`
	Things  []string `xml:"RESPONSE>THING"`
}

func page(warning string) []byte {
	return []byte(`<THING_LIST_OUTPUT><RESPONSE><THING>a</THING><THING>b</THING>` + warning +
		`</RESPONSE></THING_LIST_OUTPUT>`)
}

// capture records the notices logged during a test.
func capture(t *testing.T) *[]string {
	t.Helper()
	var got []string
	old := logf
	logf = func(f string, a ...any) { got = append(got, fmt.Sprintf(f, a...)) }
	t.Cleanup(func() { logf = old })
	return &got
}

func TestARefusalSaysWhatQualysSaid(t *testing.T) {
	var l list
	err := Decode([]byte(`<SIMPLE_RETURN><RESPONSE><CODE>1901</CODE><TEXT>Unrecognized version</TEXT></RESPONSE></SIMPLE_RETURN>`),
		&l, "thing list")
	if err == nil || !strings.Contains(err.Error(), "qualys refused the thing list (1901): Unrecognized version") {
		t.Fatalf("err = %v", err)
	}
}

func TestARetirementNoticeIsLoggedAndTheListIsUsed(t *testing.T) {
	for _, text := range []string{
		"API EOS Warning: This API Path /api/x/ will be EOS in 84 days and will be EOL in 265 days.",
		"This API Path /api/x/ has reached End-of-Service (EOS) and will be EOL in 265 days.",
		"This version reaches end of life soon.",
	} {
		notes := capture(t)
		var l list
		if err := Decode(page("<WARNING><TEXT>"+text+"</TEXT></WARNING>"), &l, "thing list"); err != nil {
			t.Errorf("%q: %v", text, err)
		}
		if len(l.Things) != 2 || len(*notes) != 1 || !strings.Contains((*notes)[0], text) {
			t.Errorf("%q: things %v, notes %v", text, l.Things, *notes)
		}
	}
}

func TestAnyOtherWarningIsStillAPartialList(t *testing.T) {
	notice := "<WARNING><TEXT>will be EOL in 9 days</TEXT></WARNING>"
	for name, w := range map[string]string{
		"truncated":              "<WARNING><CODE>1980</CODE><TEXT>1000 record limit exceeded</TEXT></WARNING>",
		"unknown":                "<WARNING><TEXT>something new</TEXT></WARNING>",
		"a word containing eol":  "<WARNING><TEXT>geology videos</TEXT></WARNING>",
		"no text, only the code": "<WARNING><CODE>1980</CODE></WARNING>",
		"next page, EOL text":    "<WARNING><TEXT>EOL</TEXT><URL>https://x.example/</URL></WARNING>",
		"1980 with EOL text":     "<WARNING><CODE>1980</CODE><TEXT>EOL</TEXT></WARNING>",
		"a notice, then a cut":   notice + "<WARNING><CODE>1980</CODE><TEXT>limit</TEXT></WARNING>",
		"a cut, then a notice":   "<WARNING><CODE>1980</CODE><TEXT>limit</TEXT></WARNING>" + notice,
	} {
		capture(t)
		var l list
		if err := Decode(page(w), &l, "thing list"); err == nil || !strings.Contains(err.Error(), "partial list") {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestWhatIsNotTheListDoesNotParse(t *testing.T) {
	for _, body := range []string{"not xml", "<OTHER><RESPONSE/></OTHER>"} {
		var l list
		if err := Decode([]byte(body), &l, "thing list"); err == nil || !strings.Contains(err.Error(), "did not parse") {
			t.Errorf("%q: err = %v", body, err)
		}
	}
}
