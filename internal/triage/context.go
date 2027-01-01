package triage

// WHAT AN INDICATOR IS
//
// "www[.]shop-cdn[.]example, 10 hosts" tells nobody anything. The advisory
// says what it is, either in the sentence that names it or in the heading
// over the list it stands in ("Domains: checkout skimmer loader and relays").
// Code copies that line, so a sighting can carry it to the person who reads
// it. It is the advisory's text, so it is as untrusted as the rest: it goes to
// people, quoted, and never to the judge, which must not see the advisory.

import (
	"strings"

	"github.com/zany2dmax/cti-agent/internal/falcon"
)

const (
	maxContextRunes = 200
	// maxHeadingUp is how far above a listed indicator its heading may be.
	maxHeadingUp = 60
)

var refangLine = strings.NewReplacer("[.]", ".", "(.)", ".", "[dot]", ".", "[DOT]", ".", "\u00a0", " ", "\r", "\n")

// contextLines is the body ready for contextOf: refanged, one line each.
func contextLines(body string) []string {
	return strings.Split(refangLine.Replace(body), "\n")
}

// contextOf is the heading over the list value stands in, or failing that
// the sentence that names it, or "".
func contextOf(lines []string, value string) string {
	sentence := ""
	for i, l := range lines {
		at := indexIndicator(l, value)
		if at < 0 {
			continue
		}
		if startsWithIndicator(l) {
			for j := i - 1; j >= 0 && j >= i-maxHeadingUp; j-- {
				if h := strings.TrimSpace(lines[j]); h != "" && !startsWithIndicator(h) && wordCount(h) >= 2 {
					return safeField(h, maxContextRunes)
				}
			}
			continue
		}
		if sentence == "" {
			sentence = safeField(sentenceAt(l, at), maxContextRunes)
		}
	}
	return sentence
}

// indexIndicator finds value as a whole indicator: example.com is not in
// www.example.com, nor in example.com.au.
func indexIndicator(line, value string) int {
	low := lowerASCII(line)
	word := func(c byte) bool {
		return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_'
	}
	for from := 0; ; {
		i := strings.Index(low[from:], value)
		if i < 0 {
			return -1
		}
		i += from
		end := i + len(value)
		before := i == 0 || (!word(low[i-1]) && low[i-1] != '.')
		after := end == len(low) || (!word(low[end]) && (low[end] != '.' || end+1 == len(low) || !word(low[end+1])))
		if before && after {
			return i
		}
		from = end
	}
}

// lowerASCII lowers A to Z only, so a position in it is the same position in s.
// strings.ToLower changes the length of some letters (U+023A grows, U+0130
// can shrink), and the mail is anyone's to write. Indicators are ASCII.
func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// startsWithIndicator reports whether a line is a list entry: its first word,
// past any bullet, is an indicator or a link.
func startsWithIndicator(l string) bool {
	l = strings.ToLower(strings.TrimLeft(l, " \t\u2022\u00b7*-\u2013\u2014>(\"'|"))
	if strings.HasPrefix(l, "http://") || strings.HasPrefix(l, "https://") ||
		strings.HasPrefix(l, "hxxp://") || strings.HasPrefix(l, "hxxps://") {
		return true
	}
	if i := strings.IndexAny(l, " \t,;:/()|\"'"); i >= 0 {
		l = l[:i]
	}
	_, _, err := falcon.ClassifyIndicator(strings.TrimRight(l, "."))
	return err == nil
}

func wordCount(s string) int {
	n := 0
	for _, w := range strings.Fields(s) {
		if strings.IndexFunc(w, func(r rune) bool { return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' }) >= 0 {
			n++
		}
	}
	return n
}

// sentenceAt is the sentence around position at, cut to fit around it.
func sentenceAt(l string, at int) string {
	if at > len(l) {
		at = len(l)
	}
	start, end := 0, len(l)
	if i := strings.LastIndex(l[:at], ". "); i >= 0 {
		start = i + 2
	}
	if i := strings.Index(l[at:], ". "); i >= 0 {
		end = at + i + 1
	}
	lead := []rune(strings.ToValidUTF8(l[start:at], ""))
	rest := strings.ToValidUTF8(l[at:end], "")
	if keep := maxContextRunes * 2 / 3; len(lead) > keep {
		return "..." + string(lead[len(lead)-keep:]) + rest
	}
	return string(lead) + rest
}
