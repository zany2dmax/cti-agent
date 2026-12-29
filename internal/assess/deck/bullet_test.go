package deck

import "testing"

// The start number comes from the deck, so one outside a to z leaves the text
// as it is instead of a stray character in front of it.
func TestAutoLetterOutsideAToZ(t *testing.T) {
	for _, c := range []struct {
		start    int
		want     string
		lettered bool
	}{
		{1, "a) Item", true}, {26, "z) Item", true},
		{0, "Item", false}, {-5, "Item", false}, {27, "Item", false},
	} {
		sh := &shape{auto: map[int]counter{}}
		got, lettered := sh.bullet(&paragraph{auto: "alphaLcParenR", start: c.start}, "Item")
		if got != c.want || lettered != c.lettered {
			t.Errorf("start %d: got %q, %v; want %q, %v", c.start, got, lettered, c.want, c.lettered)
		}
	}
}
