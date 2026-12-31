package deck

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

var words = map[string]int{
	"zero": 0, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7,
	"eight": 8, "nine": 9, "ten": 10, "eleven": 11, "twelve": 12, "thirteen": 13,
	"fourteen": 14, "fifteen": 15, "sixteen": 16, "seventeen": 17, "eighteen": 18,
	"nineteen": 19, "twenty": 20, "thirty": 30, "forty": 40, "fifty": 50, "sixty": 60,
	"seventy": 70, "eighty": 80, "ninety": 90,
}

// NumberWords are the words read as numbers, in order: "zero" to "nineteen"
// and the tens. "Twenty-One" is two of them.
func NumberWords() []string {
	out := make([]string, 0, len(words))
	for w := range words {
		out = append(out, w)
	}
	sort.Slice(out, func(i, j int) bool { return words[out[i]] < words[out[j]] })
	return out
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

// lookBack is how much of the text before a number is read to tell what the
// number is ("ports 22, 80 and", "fewer than"). Reading all of it for every
// number took time with the text's length squared.
const lookBack = 120

// before is the end of s, from the start of a word, at most lookBack bytes.
func before(s string) string {
	if len(s) <= lookBack {
		return s
	}
	s = s[len(s)-lookBack:]
	if i := strings.IndexByte(s, ' '); i >= 0 {
		return s[i:] // not from the middle of a word, which would read as a whole one
	}
	return s
}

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
		if reNotCount.MatchString(before(first[:m[2]])) {
			continue
		}
		best = atoi(first[m[2]:m[3]])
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

// abbrevTail is how much of the text before a full stop is looked at for an
// abbreviation: more than the longest one and the space before it, so that
// the start of the tail is never taken for the start of the text. Matching
// the whole text at every full stop took time with its length squared.
const abbrevTail = 8

// FirstSentence is the text up to the first full stop that ends a sentence:
// not one inside "0.0.0.0" or "1.2", or after "Inc" or "e.g".
func FirstSentence(t string) string {
	for i := 0; i+1 < len(t); i++ {
		if t[i] == '.' && t[i+1] == ' ' && !reAbbrev.MatchString(t[max(0, i-abbrevTail):i]) {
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

// Count is one count a finding states, with the words it belongs to.
type Count struct {
	N    int
	Text string // from this count up to the next one
	// Digits: the count is bare digits, not "Six (6)".
	Digits bool
}

var (
	// "within 90 days": a period, not a count of things.
	rePeriod = regexp.MustCompile(`(?i)^\s*(?:days?|hours?|minutes?|months?|years?|characters?|%|percent)\b`)
	// "5 or 6 keys": a range the finding compares with.
	reRangeAfter  = regexp.MustCompile(`(?i)^\s+(?:or|to)\s+\d`)
	reRangeBefore = regexp.MustCompile(`(?i)\d\s+(?:or|to)\s*$`)
	// "5 of 20 vaults": the 20 is what the 5 are out of.
	reOutOf = regexp.MustCompile(`(?i)\d\)?\s+(?:out\s+)?of\s+(?:the\s+)?$`)
	// "fewer than 2 owners", after a count: a limit, not a count.
	reLimit    = regexp.MustCompile(`(?i)\b(?:(?:fewer|less|more|greater)\s+than|at\s+(?:least|most)|up\s+to|over|under|exactly|only)\s+$`)
	reBrackets = regexp.MustCompile(`\[[^\]]*\]`)
)

// Unbracketed is the text without its "[an increase of Five (5)]" notes.
func Unbracketed(text string) string { return reBrackets.ReplaceAllString(text, "") }

// Counts are the counts in a text, in order, leaving out changes in
// brackets, ports, versions, periods and ranges. One finding can hold
// several: "30 gates that are open and Four (4) gates that are ajar".
func Counts(text string) []Count {
	text = Unbracketed(text)
	type at struct {
		start, end, n int
		digits        bool
	}
	var found []at
	for _, m := range reWordDigits.FindAllStringSubmatchIndex(text, -1) {
		if _, ok := wordNumber(text[m[2]:m[3]]); ok && !reOutOf.MatchString(before(text[:m[2]])) {
			found = append(found, at{m[2], m[1], atoi(text[m[4]:m[5]]), false})
		}
	}
	for _, m := range reDigitsWord.FindAllStringSubmatchIndex(text, -1) {
		pre := before(text[:m[2]])
		if m[2] > 0 && strings.ContainsAny(text[m[2]-1:m[2]], "(./") || reNotCount.MatchString(pre) {
			continue
		}
		if rest := text[m[3]:]; rePeriod.MatchString(rest) || reRangeAfter.MatchString(rest) || reRangeBefore.MatchString(pre) || reOutOf.MatchString(pre) {
			continue
		}
		found = append(found, at{m[2], m[3], atoi(text[m[2]:m[3]]), true})
	}
	sort.Slice(found, func(i, j int) bool { return found[i].start < found[j].start })
	counts := found[:0]
	for i, f := range found {
		if i == 0 || !reLimit.MatchString(before(text[:f.start])) {
			counts = append(counts, f)
		}
	}
	found = counts
	out := make([]Count, 0, len(found))
	for i, f := range found {
		end := len(text)
		if i+1 < len(found) {
			end = found[i+1].start
		}
		if f.end > end {
			continue
		}
		out = append(out, Count{N: f.n, Text: strings.TrimSpace(text[f.end:end]), Digits: f.digits})
	}
	return out
}

// reEither is "Inbound/Outbound Filters": two capitalized words that each
// name one check.
var reEither = regexp.MustCompile(`\b([A-Z][a-z]{3,})/([A-Z][a-z]{3,})\b`)

// Either is the pair of alternatives a finding names together, for a finding
// that covers two checks whose names differ by that word.
func Either(text string) (a, b string, ok bool) {
	m := reEither.FindStringSubmatch(FirstSentence(text))
	if m == nil {
		return "", "", false
	}
	return m[1], m[2], true
}

// OneLine is text on one line, without control, direction or invisible
// characters: what is printed is what was there to read.
func OneLine(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return ' '
		case !unicode.IsPrint(r), unicode.Is(unicode.Variation_Selector, r), unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r):
			return -1
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}
