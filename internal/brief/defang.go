package brief

import (
	"regexp"
	"strings"
)

// ── CHECKS ARE DEFANGED WHERE THEY ARE PRINTED ──────────────────────────────
//
// A verdict's suggested checks are a model's words about mail anyone can
// send. Triage removes a check that holds a link, a domain or an address
// (internal/triage, unsafeGuidance); this is the second control, for the
// one it misses and for a report written before a rule was added. Whatever
// a mail client could make live is broken up: a full stop inside a domain
// or an IP address becomes [.], an @ becomes [at], a scheme's :// becomes
// [://]. A version ("131.0.6778.86"), a file name ("cmd.exe") and a
// sentence's full stop are left as they are, so a real check reads as it
// was written.

var (
	// A run of labels joined by full stops.
	checkDottedRE = regexp.MustCompile(`[\pL\pN](?:[\pL\pN_-]*[\pL\pN])?(?:\.[\pL\pN](?:[\pL\pN_-]*[\pL\pN])?)+`)
	checkTLDRE    = regexp.MustCompile(`^\pL{2,63}$`)
	checkIPv4RE   = regexp.MustCompile(`^\d{1,3}(?:\.\d{1,3}){3}$`)
	// Full stops that are not ASCII but read as one in a name.
	checkDots = strings.NewReplacer("\u3002", "[.]", "\uFF0E", "[.]", "\uFF61", "[.]", "\u2024", "[.]",
		"://", "[://]", "@", "[at]", "\uFF20", "[at]")
)

// checkFileExts are file-name endings that are not top-level domains: a
// token ending in one is a file, not an address. An ending that is both
// (.sh, .py, .zip, .com) is not here, so it is defanged. The same list as
// internal/triage/guidance.go, which this package does not import (it
// carries the model call).
var checkFileExts = func() map[string]bool {
	m := map[string]bool{}
	for _, e := range strings.Fields(`exe dll sys msi msp msu msc bat vbs js jse wsf hta lnk scr cpl ocx drv inf reg
		log txt cfg conf ini json xml yaml yml toml php jsp jspx asp aspx ashx asmx cgi jar war ear
		dmp evtx evt etl pcap tmp dat bin db sqlite mdb bak old pem crt cer key pfx csv tsv pdf
		doc docx xls xlsx xlsm ppt pptx rtf html htm css gz tgz tar bz rar iso img vhd vhdx vmdk ova
		dmg pkg deb rpm apk plist elf ko dylib`) {
		m[e] = true
	}
	return m
}()

// defangCheck returns a check with nothing in it a mail client would make
// a link of.
func defangCheck(s string) string {
	s = checkDottedRE.ReplaceAllStringFunc(s, func(tok string) string {
		last := tok[strings.LastIndexByte(tok, '.')+1:]
		if checkIPv4RE.MatchString(tok) || (checkTLDRE.MatchString(last) && !checkFileExts[strings.ToLower(last)]) {
			return strings.ReplaceAll(tok, ".", "[.]")
		}
		return tok
	})
	return checkDots.Replace(s)
}
