package triage

import (
	"regexp"
	"strings"
)

// The advisory's guidance (the reader's mitigations and detection passages)
// and the judge's checks reach a person as the fleet's recommendation. An
// advisory is mail anyone can send, so its words are held to what a person
// can safely act on: no links or addresses, which a mail client would make
// live, and nothing that switches off a defence. A real advisory never needs
// either in a check: what to block is an indicator, which code looks up.
var (
	// A link, an address or a defanged one.
	linkishRE = regexp.MustCompile(`(?i)\b(?:https?|hxxps?|ftp)://|\bwww\.|\[\.\]|\(\.\)|\[dot\]|` +
		`\b\d{1,3}(?:\.\d{1,3}){3}\b|` +
		`\b[a-z0-9-]+\.(?:com|net|org|io|ru|cn|xyz|top|info|biz|co|us|uk|de|me|app|dev|online|site|club|link)\b`)
	// Switching a defence off, or letting something past one.
	weakenRE = regexp.MustCompile(`(?i)\b(?:disabl\w*|stop\w*|uninstall\w*|remov\w*|turn\w*\s+off|whitelist\w*|allowlist\w*|allow\w*|permit\w*|exclu\w*|bypass\w*|suspend\w*|kill\w*)\b` +
		`[^.;]{0,60}?\b(?:edr|falcon|crowdstrike|sensors?|antivirus|anti-virus|av|defender|firewalls?|logging|logs?|auditing|audit|mfa|2fa|monitoring|security|protection|inbound|outbound|traffic)\b`)
	// A negation just before a passage: cut from "do not allow ...", it says
	// the opposite.
	negatedRE = regexp.MustCompile(`(?:\bnot|\bnever|n't|\bno|\bavoid|\bwithout)\s*$`)
)

// unsafeGuidance says why a passage or a check must not reach a person as a
// recommendation, or "" when it may.
func unsafeGuidance(s string) string {
	switch {
	case linkishRE.MatchString(s):
		return "holds a link or an address"
	case weakenRE.MatchString(s):
		return "would switch off or get past a defence"
	}
	return ""
}

// passageIn reports whether q is in src (both folded) as a whole passage:
// word boundaries at both ends, and never just after a negation.
func passageIn(src, q string) (bool, string) {
	if !wordIn(src, q, false) {
		return false, "not in the advisory word for word"
	}
	for from := 0; ; {
		i := strings.Index(src[from:], q)
		if i < 0 {
			return true, ""
		}
		start := from + i
		lo := max(0, start-12)
		if negatedRE.MatchString(src[lo:start]) {
			return false, "cut from a sentence that negates it"
		}
		from = start + 1
	}
}
