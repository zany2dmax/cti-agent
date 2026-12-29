package airead

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/zany2dmax/cti-agent/internal/assess/deck"
	"github.com/zany2dmax/cti-agent/internal/assess/decktest"
	"github.com/zany2dmax/cti-agent/internal/modelcall"
)

type fake struct {
	answer string
	err    error
	calls  int
	input  string
}

func (f *fake) Run(_ context.Context, in string) (string, modelcall.Usage, error) {
	f.calls++
	f.input = in
	return f.answer, modelcall.Usage{InputTokens: 100}, f.err
}

// A slide whose letters lack the bracket, so the parser cannot read it.
func unreadable(t *testing.T) deck.Deck {
	t.Helper()
	data := decktest.Build(decktest.Slide{
		decktest.Title("9 Example Area – NIST CSF Protect"),
		decktest.Text("a [HIGH] XA observed 12 storage accounts that allow public access.",
			"b [NEW] [LOW] XA observed One (1) key vault without diagnostic logging."),
	})
	slides, err := deck.ReadSlides(data)
	if err != nil {
		t.Fatal(err)
	}
	d := deck.Parse(slides)
	// Only the slide's own entry; a one-slide deck also has no header.
	var own []deck.Unread
	for _, u := range d.Unread {
		if u.Slide > 0 {
			own = append(own, u)
		}
	}
	d.Unread = own
	if len(d.Unread) != 1 {
		t.Fatalf("setup: unread = %+v", d.Unread)
	}
	return d
}

func TestKeepsOnlyWhatTheSlideSays(t *testing.T) {
	d := unreadable(t)
	f := &fake{answer: "```json\n" + `{"items":[
		{"letter":"a","severity":"HIGH","text":"XA observed 12 storage accounts that allow public access.","count":12},
		{"letter":"b","severity":"LOW","resolved":true,"text":"XA observed One (1) key vault without diagnostic logging.","count":1},
		{"letter":"c","severity":"HIGH","text":"XA observed 900 domain admins with no password.","count":900},
		{"letter":"d","severity":"CRITICAL","text":"XA observed 12 storage accounts that allow public access.","count":12},
		{"letter":"e","severity":"LOW","text":"XA observed One (1) key vault without diagnostic logging.","count":7},
		{"letter":"f","severity":"HIGH","text":"storage accounts","count":null}
	]}` + "\n```"}
	res := Fill(context.Background(), f, &d)
	if res.Asked != 1 || res.Read != 1 || res.Dropped != 4 || res.Usage.InputTokens != 100 {
		t.Fatalf("result = %+v", res)
	}
	if len(d.Unread) != 0 || len(d.Sections) != 1 || !d.Sections[0].AIRead || len(d.Sections[0].Items) != 2 {
		t.Fatalf("deck = %+v", d)
	}
	b := d.Sections[0].Items[1]
	if !b.New || b.Resolved {
		t.Errorf("the tags came from the model, not the slide: %+v", b)
	}
	if !strings.HasPrefix(f.input, "<slide>\n") || !strings.Contains(f.input, "12 storage accounts") {
		t.Errorf("input = %q", f.input)
	}
}

func TestAFailedOrEmptyAnswerLeavesItUnread(t *testing.T) {
	for _, f := range []*fake{
		{err: errors.New("boom")},
		{answer: "I cannot help with that."},
		{answer: `{"items":[]}`},
	} {
		d := unreadable(t)
		res := Fill(context.Background(), f, &d)
		if len(d.Unread) != 1 || d.Sections[0].AIRead {
			t.Errorf("%+v: deck = %+v, result %+v", f, d, res)
		}
	}
}

func TestStopsAfterARefusedCredential(t *testing.T) {
	d := unreadable(t)
	d.Unread = append(d.Unread, d.Unread[0], d.Unread[0])
	f := &fake{err: fmt.Errorf("%w: 401", modelcall.ErrCredential)}
	Fill(context.Background(), f, &d)
	if f.calls != 1 {
		t.Errorf("%d calls after a refused credential", f.calls)
	}
}

func TestOnlyTaggedSlidesAreSent(t *testing.T) {
	slides, err := deck.ReadSlides(decktest.Sample())
	if err != nil {
		t.Fatal(err)
	}
	d := deck.Parse(slides)
	f := &fake{}
	Fill(context.Background(), f, &d)
	if f.calls != 0 {
		t.Errorf("asked the model about a deck the parser read whole")
	}
}

func TestAPartialReadIsReported(t *testing.T) {
	d := unreadable(t)
	Fill(context.Background(), &fake{answer: `{"items":[{"letter":"a","severity":"HIGH","text":"XA observed 12 storage accounts that allow public access.","count":12}]}`}, &d)
	if len(d.Unread) != 1 || !strings.Contains(d.Unread[0].Reason, "1 of 2 findings") {
		t.Errorf("unread = %+v", d.Unread)
	}
	// 1 is a digit of 12, not a number in the text.
	d = unreadable(t)
	res := Fill(context.Background(), &fake{answer: `{"items":[{"letter":"a","severity":"HIGH","text":"XA observed 12 storage accounts that allow public access.","count":1}]}`}, &d)
	if res.Dropped != 1 {
		t.Errorf("result = %+v", res)
	}
}
