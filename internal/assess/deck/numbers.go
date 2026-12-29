package deck

import (
	"regexp"
	"strconv"
	"strings"
)

var words = map[string]int{
	"zero": 0, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7,
	"eight": 8, "nine": 9, "ten": 10, "eleven": 11, "twelve": 12, "thirteen": 13,
	"fourteen": 14, "fifteen": 15, "sixteen": 16, "seventeen": 17, "eighteen": 18,
	"nineteen": 19, "twenty": 20, "thirty": 30, "forty": 40, "fifty": 50, "sixty": 60,
	"seventy": 70, "eighty": 80, "ninety": 90,
}

// wordNumber reads "Six" or "Twenty-One".
func wordNumber(s string) (int, bool) {
	parts := strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return r == '-' || r == '\u2011' || r == ' ' })
	if len(parts) == 2 {
		tens, ok := words[parts[0]]
		unit, ok2 := words[parts[1]]
		if ok && ok2 && tens >= 20 && unit > 0 && unit < 10 {
			return tens + unit, true
		}
	}
	if len(parts) == 0 {
		return 0, false
	}
	n, ok := words[parts[len(parts)-1]]
	return n, ok
}

var (
	// "Six (6)", "Twenty (20)": a number word, then the digits in brackets.
	reWordDigits = regexp.MustCompile(`(?i)\b((?:(?:twenty|thirty|forty|fifty|sixty|seventy|eighty|ninety)[-\x{2011} ])?[a-z]+)\s*\((\d[\d,]*)\)`)
	// A count: digits followed by a word ("12 users", "1,200 accounts").
	reDigitsWord = regexp.MustCompile(`(?:^|[\s\[(])(\d[\d,]*)\s+[A-Za-z]`)
	// "[an increase of Three (3)]", "a decrease of 30", "an increase of 131 from".
	reChange = regexp.MustCompile(`(?i)\b(increase|decrease) of\s+(?:[A-Za-z]+(?:[-\x{2011} ][A-Za-z]+)?\s*\()?(\d[\d,]*)\)?`)
	// The number just after these is part of a name or a port, not a count:
	// "Microsoft 365", "Windows 11", "ports 22 and 3389".
	reNotCount = regexp.MustCompile(`(?i)(?:\b(?:microsoft|office|windows|server|version|tls|ssl|smb|ios|android|macos)|\bports?(?:\s+\d+(?:\s*(?:,|/|and|or)\s*(?:and\s+|or\s+)?)?)*)\s*$`)
)

// FirstCount is the count an item states first: the digits of "Six (6)" if
// that comes first, else the first number that is followed by a word. Nil
// when the item states none ("there is no Conditional Access Policy").
func FirstCount(text string) *int {
	first := FirstSentence(text)
	best, at := -1, len(first)+1
	if m := reWordDigits.FindStringSubmatchIndex(first); m != nil {
		if _, ok := wordNumber(first[m[2]:m[3]]); ok {
			best, at = atoi(first[m[4]:m[5]]), m[0]
		}
	}
	for _, m := range reDigitsWord.FindAllStringSubmatchIndex(first, -1) {
		if m[2] >= at {
			break
		}
		// Not the digits of "Six (6)" and not part of "0.0.0.0/0" or "1.2".
		if m[2] > 0 && strings.ContainsAny(first[m[2]-1:m[2]], "(./") {
			continue
		}
		if reNotCount.MatchString(first[:m[2]]) {
			continue
		}
		best, at = atoi(first[m[2]:m[3]]), m[2]
		break
	}
	if best < 0 {
		return nil
	}
	return &best
}

// Change is the change the item states, signed: +3 for "[an increase of
// Three (3)]", -30 for "a decrease of 30". Nil when it states none.
func Change(text string) *int {
	m := reChange.FindStringSubmatch(text)
	if m == nil {
		return nil
	}
	n := atoi(m[2])
	if strings.EqualFold(m[1], "decrease") {
		n = -n
	}
	return &n
}

// WordDigitMismatches finds "Five (7)": a number word whose digits disagree.
func WordDigitMismatches(text string) []Mismatch {
	var out []Mismatch
	for _, m := range reWordDigits.FindAllStringSubmatch(text, -1) {
		w, ok := wordNumber(m[1])
		if !ok {
			continue
		}
		if d := atoi(m[2]); d != w {
			out = append(out, Mismatch{Text: m[0], Word: w, Digits: d})
		}
	}
	return out
}

// reAbbrev ends in a full stop that does not end a sentence.
var reAbbrev = regexp.MustCompile(`(?i)(?:^|[\s(])(?:inc|ltd|corp|co|llc|e\.g|i\.e|etc|vs|no|st|dr|mr|ms|mrs)$`)

// FirstSentence is the text up to the first full stop that ends a sentence:
// not one inside "0.0.0.0" or "1.2", or after "Inc" or "e.g".
func FirstSentence(t string) string {
	for i := 0; i+1 < len(t); i++ {
		if t[i] == '.' && t[i+1] == ' ' && !reAbbrev.MatchString(t[:i]) {
			return t[:i]
		}
	}
	return t
}

// Itoa formats a count with thousands separators: 1,200.
func Itoa(n int) string {
	s := strconv.Itoa(n)
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	var b strings.Builder
	for i, r := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(r)
	}
	if neg {
		return "-" + b.String()
	}
	return b.String()
}
