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

func TestCountsSplitsAFindingIntoItsCounts(t *testing.T) {
	for text, want := range map[string][]int{
		"30 gates are open and Four (4) gates [an increase of Five (5)] are ajar": {30, 4},
		"Six (6) machines answer on port 8080, and Nine (9) on port 8443":         {6, 9},
		"70 sheds do not have 5 or 6 keys":                                        {70},
		"1,200 keys not rotated in 90 days":                                       {1200},
		"Three (3) firewalls with TCP port 7 open to 0.0.0.0/0":                   {3},
		"5 of 20 vaults are open":                                                 {5},
		"Five (5) of the 20 vaults open":                                          {5},
		"There is no policy":                                                      {},
	} {
		var got []int
		for _, c := range Counts(text) {
			got = append(got, c.N)
		}
		if len(got) != len(want) {
			t.Errorf("%q: %v, want %v", text, got, want)
			continue
		}
		for i := range want {
			if got[i] != want[i] {
				t.Errorf("%q: %v, want %v", text, got, want)
			}
		}
	}
}
