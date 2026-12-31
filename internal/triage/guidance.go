package triage

import (
	"regexp"
	"strings"
)

// The advisory's guidance (the reader's mitigations and detection passages)
// and the judge's checks reach a person as the fleet's recommendation. An
// advisory is mail anyone can send, so its words are held to what a person
// can safely act on: no links or addresses, which a mail client would make
// live, nothing that switches off a defence, and nothing that asks for a
// secret to be sent anywhere. A real advisory never needs any of them in a
// check: what to block is an indicator, which code looks up.
//
// The rules refuse by shape, not by list: any name.tld is an address
// whatever the TLD, so a new TLD needs no change here. What they cost is a
// check that names a dotted setting ("log4j2.formatMsgNoLookups") or a
// script by a file extension that is also a TLD (.sh, .py, .zip): refused,
// with the reason in the report's removed list. The brief defangs what it
// prints as well (internal/brief, defangCheck), so this is not the only
// control.
var (
	// A link, a mail address, an IP address or a defanged one.
	linkishRE = regexp.MustCompile(`(?i)\b(?:https?|hxxps?|ftp)://|\bwww\.|\[\.\]|\(\.\)|\[dot\]|\[at\]|@|` +
		`\b\d{1,3}(?:\.\d{1,3}){3}\b|` +
		// Dots a mail client or a browser reads as a full stop in a name.
		`[\x{3002}\x{FF0E}\x{FF61}\x{2024}]`)
	// A run of labels joined by full stops: a version, a file name, a
	// domain. dottedIsAddress says which.
	dottedRE = regexp.MustCompile(`[\pL\pN](?:[\pL\pN_-]*[\pL\pN])?(?:\.[\pL\pN](?:[\pL\pN_-]*[\pL\pN])?)+`)
	// The last label of a domain: letters only, as in falcon.ClassifyIndicator.
	tldShapeRE = regexp.MustCompile(`^\pL{2,63}$`)
	// Switching a defence off, or letting something past one.
	weakenRE = regexp.MustCompile(`(?i)\b(?:disabl\w*|deactivat\w*|stop\w*|paus\w*|unload\w*|terminat\w*|uninstall\w*|remov\w*|turn\w*\s+off|switch\w*\s+off|` +
		`lower\w*|weaken\w*|relax\w*|whitelist\w*|allowlist\w*|allow\w*|permit\w*|exclu\w*|bypass\w*|suspend\w*|kill\w*)\b` +
		`[^.;]{0,60}?\b(?:edr|falcon|crowdstrike|sensors?|antivirus|anti-virus|av|defender|firewalls?|logging|logs?|auditing|audit|mfa|2fa|monitoring|security|protection|prevention|` +
		`real-?time|scanning|tamper|amsi|selinux|apparmor|smartscreen|uac|waf|dlp|siem|inbound|outbound|traffic)\b`)
	// An exclusion, however it is added: what is excluded is not scanned.
	exclusionRE = regexp.MustCompile(`(?i)exclusion|\bexclud\w*\b[^.;]{0,60}?\b(?:scan\w*|detection\w*|inspection|polic(?:y|ies))\b`)
	// A defence left running but told only to watch.
	watchOnlyRE = regexp.MustCompile(`(?i)\b(?:detect(?:ion)?|audit|monitor(?:ing)?|report|log(?:ging)?|alert|notify|observ\w+|passive|learning|permissive|simulation)(?:-only|[\s-]+mode)\b|` +
		`\b(?:detect(?:ion)?|audit|monitor(?:ing)?|passive)\s+only\b`)
	// The commands and switches that do it: Set-MpPreference
	// -DisableRealtimeMonitoring, a DisableAntiSpyware value, -Enabled
	// False, netsh, setenforce.
	weakenCmdRE = regexp.MustCompile(`(?i)\b(?:set|add|remove)-mppreference\b|(?:^|[\s"'(=:,])[-/]{1,2}disable\w*|[-/]enabled?\s*[:=]?\s*(?:\$?false|0)\b|` +
		`\b(?:netsh|setenforce|bcdedit|auditpol|wevtutil)\b|\b(?:sc|net|systemctl|service)\s+(?:stop|disable|delete|mask)\b|\bufw\s+disable\b|\biptables\s+-(?:F|X)\b`)
	// DisableRealtimeMonitoring, DisableAntiSpyware: the defence is inside
	// the word, so weakenRE's word boundaries miss it.
	disableWordRE = regexp.MustCompile(`\b(?:Disable|disable)[A-Z]\w+`)
	// Asking for a secret, or the configuration, to be sent or typed
	// somewhere.
	sendSecretRE = regexp.MustCompile(`(?i)\b(?:send\w*|e-?mail\w*|mail\w*|forward\w*|submit\w*|upload\w*|shar(?:e|es|ed|ing)|provid\w*|suppl(?:y|ies|ied|ying)|giv(?:e|es|ing)|enter\w*|paste\w*|reply\w*|text\w*|post\s+(?:your|the|all))\b` +
		`[^.;]{0,80}?\b(?:passwords?|passphrases?|credentials?|creds|logins?|secrets?|tokens?|api\s+keys?|private\s+keys?|recovery\s+keys?|` +
		`(?:mfa|2fa|otp|one-time|verification|security)\s+codes?|configs?|configurations?|backups?)\b`)
	// A negation just before a passage: cut from "do not allow ...", it says
	// the opposite.
	negatedRE = regexp.MustCompile(`(?:\bnot|\bnever|n't|\bno|\bavoid|\bwithout)\s*$`)
)

// fileExts are the endings of file names an advisory or a check names
// ("chrome.exe spawning cmd.exe"), which are not addresses. None is a
// top-level domain; an ending that is both (.sh, .py, .zip, .com) is left
// out, so it reads as an address.
var fileExts = map[string]bool{}

func init() {
	for _, e := range strings.Fields(`exe dll sys msi msp msu msc bat vbs js jse wsf hta lnk scr cpl ocx drv inf reg
		log txt cfg conf ini json xml yaml yml toml php jsp jspx asp aspx ashx asmx cgi jar war ear
		dmp evtx evt etl pcap tmp dat bin db sqlite mdb bak old pem crt cer key pfx csv tsv pdf
		doc docx xls xlsx xlsm ppt pptx rtf html htm css gz tgz tar bz rar iso img vhd vhdx vmdk ova
		dmg pkg deb rpm apk plist elf ko dylib`) {
		fileExts[e] = true
	}
}

// dottedIsAddress reports whether a run of labels joined by full stops is
// one a mail client could make a link of: its last label is letters only
// and is not a file name's ending. "131.0.6778.86", "v1.2.3" and "cmd.exe"
// are not; "fix-portal.cc" is, whatever the TLD.
func dottedIsAddress(tok string) bool {
	last := tok[strings.LastIndexByte(tok, '.')+1:]
	return tldShapeRE.MatchString(last) && !fileExts[strings.ToLower(last)]
}

// hasAddress reports whether s names a domain anywhere.
func hasAddress(s string) bool {
	for _, tok := range dottedRE.FindAllString(s, -1) {
		if dottedIsAddress(tok) {
			return true
		}
	}
	return false
}

// unsafeGuidance says why a passage or a check must not reach a person as a
// recommendation, or "" when it may.
func unsafeGuidance(s string) string {
	switch {
	case linkishRE.MatchString(s), hasAddress(s):
		return "holds a link or an address"
	case weakenRE.MatchString(s), exclusionRE.MatchString(s), watchOnlyRE.MatchString(s),
		weakenCmdRE.MatchString(s), disableWordRE.MatchString(s):
		return "would switch off or get past a defence"
	case sendSecretRE.MatchString(s):
		return "asks for a secret or the configuration to be sent somewhere"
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
