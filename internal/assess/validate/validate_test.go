package validate

import (
	"strings"
	"testing"

	"github.com/zany2dmax/cti-agent/internal/assess/deck"
	"github.com/zany2dmax/cti-agent/internal/assess/decktest"
)

func TestFindsTheSampleDecksTwoProblems(t *testing.T) {
	slides, err := deck.ReadSlides(decktest.Sample())
	if err != nil {
		t.Fatal(err)
	}
	ps := Check(deck.Parse(slides))
	if len(ps) != 2 || Inconsistencies(ps) != 2 {
		t.Fatalf("problems = %+v", ps)
	}
	if ps[0].ID != "2a.b" || ps[0].Kind != KindWordDigit || !strings.Contains(ps[0].Detail, "Five (7)") {
		t.Errorf("first = %+v", ps[0])
	}
	if ps[1].ID != "5" || ps[1].Kind != KindChange || !strings.Contains(ps[1].Detail, "4 -> 6 is shown as no change") {
		t.Errorf("second = %+v", ps[1])
	}
}

func TestChangeChecks(t *testing.T) {
	a := deck.Area{ID: "20"}
	for _, c := range []struct {
		m    deck.Metric
		want bool
	}{
		{deck.Metric{Name: "x", Previous: 800, Current: 860, Change: "60"}, false},
		{deck.Metric{Name: "x", Previous: 70, Current: 50, Change: "20"}, false},
		{deck.Metric{Name: "x", Previous: 6, Current: 6, Change: "-"}, false},
		{deck.Metric{Name: "x", Previous: 5000, Current: 4000, Change: "1,100"}, true},
		{deck.Metric{Name: "x", Previous: 1, Current: 1, Change: "?"}, true},
	} {
		if _, got := changeProblem(a, c.m); got != c.want {
			t.Errorf("%+v: problem = %v", c.m, got)
		}
	}
}

func TestATotalThatDisagreesAndUnreadPartsAreListed(t *testing.T) {
	d := deck.Deck{ActiveFindings: 3, Areas: []deck.Area{{ID: "1"}, {ID: "2"}},
		Unread: []deck.Unread{{Reason: "could not read the assessor's observed risk level"}}}
	ps := Check(d)
	if len(ps) != 2 || Inconsistencies(ps) != 1 {
		t.Fatalf("%+v", ps)
	}
}

func TestAChecksTotalThatDisagreesWithTheFindingsListed(t *testing.T) {
	area := func(name string, n int) deck.Area {
		return deck.Area{ID: "4", Name: "Example Checks", Metrics: []deck.Metric{{Name: name, Previous: n, Current: n, Change: "-"}}}
	}
	secs := []deck.Section{{ID: "4a", Items: []deck.Item{{Letter: "a"}, {Letter: "b"}}}, {ID: "4b", Items: []deck.Item{{Letter: "a"}, {Letter: "b", Resolved: true}}}}
	for _, c := range []struct {
		area deck.Area
		want int
	}{
		{area("Total Number of Checks", 4), 1},
		{area("Total Number of Checks", 3), 0},
		{area("Total Number of Misconfigurations", 40), 0}, // counts resources, not findings
	} {
		if ps := Check(deck.Deck{Areas: []deck.Area{c.area}, Sections: secs}); len(ps) != c.want {
			t.Errorf("%+v: problems = %+v", c.area, ps)
		}
	}
}
