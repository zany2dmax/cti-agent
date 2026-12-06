package protonintake

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"fmt"
	"html"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// DefaultAuthServID is the authserv-id Proton's inbound servers write in the
// Authentication-Results headers they add.
const DefaultAuthServID = "mail.protonmail.ch"

// Parse turns one raw message, as Bridge serves it, into a Message. id and
// received come from the IMAP server (the UID and INTERNALDATE); partial says
// the fetch stopped before the end of the message.
//
// # WHOSE AUTHENTICATION VERDICT
//
// The digest believes a sender only when the receiving server authenticated
// it. Here the receiving server is Proton, which adds its verdict as
// Authentication-Results headers (one per method: dmarc, spf, dkim, arc) with
// its own authserv-id, ABOVE the Received header it adds when it accepts the
// message. Anything below that Received header came with the message and is
// the sender's to write, so Parse reads only the Authentication-Results
// headers that carry authServID and come before the first Received header.
// A message with none has no verdict, and the digest treats its sender as
// unauthenticated.
func Parse(raw []byte, id string, received time.Time, partial bool, authServID string) Message {
	m := Message{ID: id, Received: received.UTC(), BodyCut: partial}
	hdrs, bodyStart := rawHeaders(raw)
	m.AuthResults = cut(protonVerdict(hdrs, authServID), MaxHeaderLen)

	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		// Unparseable headers: keep what the raw pass found, and the bytes
		// after the header block as text.
		m.Body, m.BodyCut = textCap(toUTF8(raw[bodyStart:], ""), m.BodyCut)
		return m
	}
	dec := mime.WordDecoder{CharsetReader: charsetReader}
	if s, err := dec.DecodeHeader(msg.Header.Get("Subject")); err == nil {
		m.Subject = s
	} else {
		m.Subject = msg.Header.Get("Subject")
	}
	m.Subject = cut(oneLine(m.Subject), MaxSubjectLen)
	m.From = cut(oneLine(fromHeader(msg.Header.Get("From"), &dec)), MaxFromLen)
	m.AutoSubmitted = cut(oneLine(msg.Header.Get("Auto-Submitted")), 200)
	m.AutoResponseSuppress = cut(oneLine(msg.Header.Get("X-Auto-Response-Suppress")), 200)

	text, isHTML := bodyText(msg.Header, msg.Body, 0)
	if isHTML {
		text = htmlToText(text)
	}
	m.Body, m.BodyCut = textCap(text, m.BodyCut)
	return m
}

type header struct{ name, value string }

// rawHeaders returns the header fields in order, unfolded, and where the body
// starts.
func rawHeaders(raw []byte) ([]header, int) {
	end := len(raw)
	start := len(raw)
	if i := bytes.Index(raw, []byte("\r\n\r\n")); i >= 0 {
		end, start = i, i+4
	}
	if i := bytes.Index(raw, []byte("\n\n")); i >= 0 && i < end {
		end, start = i, i+2
	}
	var out []header
	sc := bufio.NewScanner(bytes.NewReader(raw[:end]))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if line == "" {
			break
		}
		if (line[0] == ' ' || line[0] == '\t') && len(out) > 0 {
			out[len(out)-1].value += " " + strings.TrimSpace(line)
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		out = append(out, header{strings.ToLower(strings.TrimSpace(name)), strings.TrimSpace(value)})
		if len(out) > 1000 {
			break
		}
	}
	return out, start
}

// protonVerdict joins the results of Proton's own Authentication-Results
// headers: those with authServID, above the first Received header.
func protonVerdict(hdrs []header, authServID string) string {
	id := strings.ToLower(strings.TrimSpace(authServID))
	if id == "" {
		return ""
	}
	var parts []string
	for _, h := range hdrs {
		if h.name == "received" {
			break
		}
		if h.name != "authentication-results" {
			continue
		}
		serv, results, ok := strings.Cut(h.value, ";")
		// The authserv-id may carry a version: "mail.protonmail.ch 1".
		if f := strings.Fields(serv); !ok || len(f) == 0 || strings.ToLower(f[0]) != id {
			continue
		}
		if r := strings.TrimSpace(results); r != "" && !strings.EqualFold(r, "none") {
			parts = append(parts, r)
		}
	}
	return oneLine(strings.Join(parts, "; "))
}

// fromHeader is "Name <addr>" or "addr", as graph.Message.From holds it.
func fromHeader(v string, dec *mime.WordDecoder) string {
	p := mail.AddressParser{WordDecoder: dec}
	a, err := p.Parse(v)
	if err != nil {
		return strings.TrimSpace(v)
	}
	if a.Name != "" {
		return a.Name + " <" + a.Address + ">"
	}
	return a.Address
}

// bodyText finds the message's text: the first text/plain part, else the
// first text/html part (isHTML). Attachments are never read.
func bodyText(h mail.Header, body io.Reader, depth int) (string, bool) {
	if depth > 8 {
		return "", false
	}
	ct := h.Get("Content-Type")
	if ct == "" {
		ct = "text/plain; charset=us-ascii"
	}
	mt, params, err := mime.ParseMediaType(ct)
	if err != nil {
		mt, params = "text/plain", map[string]string{}
	}
	if disp, _, _ := mime.ParseMediaType(h.Get("Content-Disposition")); disp == "attachment" {
		return "", false
	}
	switch {
	case strings.HasPrefix(mt, "multipart/"):
		mr := multipart.NewReader(body, params["boundary"])
		var htmlText string
		for i := 0; i < 100; i++ {
			p, err := mr.NextRawPart()
			if err != nil {
				break
			}
			t, isHTML := bodyText(mail.Header(p.Header), p, depth+1)
			if t == "" {
				continue
			}
			if !isHTML {
				return t, false
			}
			if htmlText == "" {
				htmlText = t
			}
		}
		return htmlText, htmlText != ""
	case mt == "text/plain", mt == "text/html":
		b, _ := io.ReadAll(io.LimitReader(decodeTransfer(h.Get("Content-Transfer-Encoding"), body), 4*MaxBodyBytes))
		return toUTF8(b, params["charset"]), mt == "text/html"
	}
	return "", false
}

func decodeTransfer(enc string, r io.Reader) io.Reader {
	switch strings.ToLower(strings.TrimSpace(enc)) {
	case "base64":
		// The decoder skips line breaks itself.
		return base64.NewDecoder(base64.StdEncoding, r)
	case "quoted-printable":
		return quotedprintable.NewReader(r)
	}
	return r
}

// toUTF8 decodes the charsets the standard library can (UTF-8, ASCII, Latin-1
// and Windows-1252 as Latin-1); anything else keeps its valid UTF-8 and loses
// the rest.
func toUTF8(b []byte, charset string) string {
	switch strings.ToLower(strings.TrimSpace(charset)) {
	case "iso-8859-1", "latin1", "latin-1", "windows-1252", "cp1252":
		r := make([]rune, len(b))
		for i, c := range b {
			r[i] = rune(c)
		}
		return string(r)
	}
	return strings.ToValidUTF8(string(b), "�")
}

func charsetReader(charset string, input io.Reader) (io.Reader, error) {
	switch strings.ToLower(charset) {
	case "iso-8859-1", "latin1", "windows-1252", "cp1252":
		b, err := io.ReadAll(io.LimitReader(input, 64<<10))
		if err != nil {
			return nil, err
		}
		return strings.NewReader(toUTF8(b, "latin1")), nil
	}
	return nil, fmt.Errorf("unhandled charset %q", charset)
}

var (
	scriptRE = regexp.MustCompile(`(?is)<(script|style|head)\b.*?</(script|style|head)\s*>`)
	breakRE  = regexp.MustCompile(`(?i)<(br|/p|/div|/tr|/li|/h[1-6]|/table)\b[^>]*>`)
	tagRE    = regexp.MustCompile(`(?s)<[^>]*>`)
	blankRE  = regexp.MustCompile(`[ \t\x{00a0}]+`)
	linesRE  = regexp.MustCompile(`\n\s*\n+`)
)

// htmlToText is a plain reading of an HTML body: enough for the CVE
// extractor and triage, which read text, and nothing is rendered.
func htmlToText(s string) string {
	s = scriptRE.ReplaceAllString(s, " ")
	s = breakRE.ReplaceAllString(s, "\n")
	s = tagRE.ReplaceAllString(s, " ")
	s = html.UnescapeString(s)
	s = blankRE.ReplaceAllString(s, " ")
	s = linesRE.ReplaceAllString(s, "\n\n")
	return strings.TrimSpace(s)
}

// textCap caps a body at MaxBodyBytes on a rune boundary.
func textCap(s string, wasCut bool) (string, bool) {
	s = strings.ToValidUTF8(s, "�")
	if len(s) <= MaxBodyBytes {
		return s, wasCut
	}
	s = s[:MaxBodyBytes]
	for !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s, true
}

// oneLine drops control characters, so a header cannot forge a log line.
func oneLine(s string) string {
	s = strings.ToValidUTF8(s, "�")
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, strings.TrimSpace(s))
}

// cut caps s at n bytes on a rune boundary.
func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}
