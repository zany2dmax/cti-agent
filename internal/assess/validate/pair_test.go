package validate

import (
	"testing"

	"github.com/zany2dmax/cti-agent/internal/assess/deck"
)

// One finding can cover two checks ("Inbound/Outbound Filters"), so its
// area may say one more check than the slides list, but not two.
func TestAFindingForTwoChecksIsNotAWrongTotal(t *testing.T) {
	for current, want := range map[int]int{1: 1, 2: 0, 3: 0, 4: 1} {
		d := deck.Deck{
			Areas: []deck.Area{{ID: "1", Name: "Mail SaaS Security Checks", Metrics: []deck.Metric{{Name: "Total Number of Checks", Previous: current, Current: current, Change: "-"}}}},
			Sections: []deck.Section{{ID: "1a", Name: "Mail SaaS Security Checks", Items: []deck.Item{
				{Letter: "a", Text: "Protection for pages with Inbound/Outbound Filters is off."},
				{Letter: "b", Text: "The iOS/iPadOS policy is missing."},
			}}},
		}
		if got := len(Check(d)); got != want {
			t.Errorf("a total of %d gives %d problems, want %d: %v", current, got, want, Check(d))
		}
	}
}
