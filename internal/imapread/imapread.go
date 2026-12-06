// Package imapread is an IMAP4rev1 client for one server: Proton Mail
// Bridge, listening on this machine. This file is read-only: it is what the
// proton and mailbrief lanes use to read a Proton mailbox, and it can do
// nothing else. move.go adds the one change the mailclean lane may make (move
// a message into one folder) as a separate type a reader never holds; see
// there.
//
// # WHY IT IS SO SMALL
//
// The Go module has no dependencies, so there is no go-imap here. Intake needs
// six commands - STARTTLS, LOGIN, EXAMINE, UID SEARCH, UID FETCH, LOGOUT - and
// this implements those and parses only the responses they produce.
//
// # WHAT IT CANNOT DO, BY CONSTRUCTION
//
//   - Change the mailbox. The folder is opened with EXAMINE, which the server
//     opens read-only, and messages are fetched with BODY.PEEK, which does not
//     set \Seen. There is no STORE, COPY, MOVE, EXPUNGE, APPEND or DELETE in
//     this file, and a test fails if one appears.
//   - Talk to anything but this machine. Dial refuses a host that is not a
//     loopback IP literal: Bridge listens on 127.0.0.1, and a name would mean
//     trusting DNS for where the password goes.
//   - Trust a certificate it was not given. Bridge serves a self-signed
//     certificate it generated itself, so there is no CA to check it against.
//     The connection is accepted only when the server's certificate is,
//     byte for byte, the one in the pinned file; anything else is refused
//     before LOGIN is sent.
//
// # LIMITS
//
// Every response line is capped (MaxLine), every literal is capped
// (Config.MaxMessageBytes plus a margin), and the whole session runs under
// one deadline (Config.Timeout). A server that misbehaves gets an error, not
// the process's memory.
package imapread

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/zany2dmax/cti-agent/internal/httpx"
)

// MaxLine caps the non-literal bytes of one server response.
const MaxLine = 64 << 10

// Security says how the connection is encrypted. Bridge defaults to
// STARTTLS on its IMAP port; "ssl" is its implicit-TLS setting.
const (
	StartTLS = "starttls"
	SSL      = "ssl"
)

// Config is one connection to Bridge.
type Config struct {
	Addr            string        // host:port; the host must be a loopback IP
	Security        string        // StartTLS or SSL
	PinnedCert      []byte        // DER of Bridge's certificate (LoadPin)
	Timeout         time.Duration // for the whole session
	MaxMessageBytes int           // the most of one message to fetch
}

// ErrPin is wrapped when the server's certificate is not the pinned one.
var ErrPin = errors.New("the server's certificate is not the pinned Bridge certificate")

// LoadPin reads a PEM file and returns the DER of its first certificate.
func LoadPin(pemBytes []byte) ([]byte, error) {
	for rest := pemBytes; ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return nil, errors.New("no CERTIFICATE block in the pinned certificate file")
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		if _, err := x509.ParseCertificate(b.Bytes); err != nil {
			return nil, fmt.Errorf("the pinned certificate does not parse: %w", err)
		}
		return b.Bytes, nil
	}
}

// CheckAddr refuses an address whose host is not a loopback IP literal.
func CheckAddr(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("bridge address %q: %w", addr, err)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("bridge address %q: the host must be a loopback IP such as 127.0.0.1 (Bridge listens only on this machine)", addr)
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("bridge address %q: bad port", addr)
	}
	return nil
}

// PinnedTLS is the TLS configuration for talking to Bridge: TLS 1.2 or
// newer, and the one certificate the operator copied from Bridge, byte for
// byte. Bridge's SMTP side (internal/smtpsend) uses it too.
func PinnedTLS(pin []byte) *tls.Config {
	return &tls.Config{
		MinVersion: httpx.MinTLS,
		// #nosec G402 -- not a disabled check: the chain check is replaced
		// by an exact pin in VerifyConnection below. Bridge's certificate is
		// self-signed for localhost, so no CA can vouch for it, and the only
		// certificate accepted is the one the operator copied from Bridge.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(pin) == 0 || len(cs.PeerCertificates) == 0 || !bytes.Equal(cs.PeerCertificates[0].Raw, pin) {
				return ErrPin
			}
			return nil
		},
	}
}

// Client is one session. It is not safe for concurrent use.
type Client struct {
	conn       net.Conn
	r          *bufio.Reader
	tag        int
	maxLiteral int
	n          int // non-literal bytes read in the current response
}

// Dial connects, checks the certificate against the pin, and reads the
// greeting. The caller must Close it.
func Dial(cfg Config) (*Client, error) {
	if err := CheckAddr(cfg.Addr); err != nil {
		return nil, err
	}
	if len(cfg.PinnedCert) == 0 {
		return nil, errors.New("no pinned certificate: Bridge's certificate is self-signed, and nothing else can vouch for it")
	}
	if cfg.Security != StartTLS && cfg.Security != SSL {
		return nil, fmt.Errorf("security %q: want %s or %s", cfg.Security, StartTLS, SSL)
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 5 * time.Minute
	}
	if cfg.MaxMessageBytes <= 0 {
		cfg.MaxMessageBytes = 1 << 20
	}
	d := net.Dialer{Timeout: 30 * time.Second}
	raw, err := d.Dial("tcp", cfg.Addr)
	if err != nil {
		return nil, fmt.Errorf("connect to Bridge at %s: %w (is Bridge running?)", cfg.Addr, err)
	}
	_ = raw.SetDeadline(time.Now().Add(cfg.Timeout))
	c := &Client{conn: raw, r: bufio.NewReader(raw), maxLiteral: cfg.MaxMessageBytes + 4096}

	if cfg.Security == SSL {
		if err := c.startTLS(cfg.PinnedCert); err != nil {
			_ = raw.Close()
			return nil, err
		}
	}
	if err := c.greeting(); err != nil {
		_ = c.conn.Close()
		return nil, err
	}
	if cfg.Security == StartTLS {
		if _, err := c.run("STARTTLS", nil); err != nil {
			_ = c.conn.Close()
			return nil, fmt.Errorf("STARTTLS: %w", err)
		}
		// Anything already buffered arrived in plain text after the server
		// agreed to STARTTLS: an injection, never something to read as if
		// it came over TLS.
		if c.r.Buffered() > 0 {
			_ = c.conn.Close()
			return nil, errors.New("STARTTLS: the server sent data before the TLS handshake")
		}
		if err := c.startTLS(cfg.PinnedCert); err != nil {
			_ = c.conn.Close()
			return nil, err
		}
	}
	return c, nil
}

func (c *Client) startTLS(pin []byte) error {
	conf := PinnedTLS(pin)
	tc := tls.Client(c.conn, conf)
	if err := tc.Handshake(); err != nil {
		return fmt.Errorf("TLS with Bridge: %w", err)
	}
	c.conn = tc
	c.r = bufio.NewReader(tc)
	return nil
}

// Close ends the session: LOGOUT, best effort, then the connection.
func (c *Client) Close() error {
	if c == nil || c.conn == nil {
		return nil
	}
	_, _ = c.run("LOGOUT", nil)
	err := c.conn.Close()
	c.conn = nil
	return err
}

func (c *Client) greeting() error {
	c.n = 0
	line, err := c.restOfLine()
	if err != nil {
		return fmt.Errorf("the Bridge greeting: %w", err)
	}
	if !strings.HasPrefix(line, "* OK") {
		return fmt.Errorf("the Bridge greeting was not OK: %s", clip(line))
	}
	return nil
}

// Login authenticates with Bridge's own mailbox password (the one Bridge
// shows for the account, not the Proton account password).
func (c *Client) Login(user, pass string) error {
	u, err := quote(user)
	if err != nil {
		return fmt.Errorf("user: %w", err)
	}
	p, err := quote(pass)
	if err != nil {
		return fmt.Errorf("password: %w", err)
	}
	if _, err := c.run("LOGIN "+u+" "+p, nil); err != nil {
		// Never the command: it holds the password.
		return fmt.Errorf("LOGIN refused: %w", err)
	}
	return nil
}

// Mailbox is what EXAMINE reported.
type Mailbox struct {
	Exists      int
	UIDValidity uint32
}

var (
	uidValidityRE = regexp.MustCompile(`(?i)\[UIDVALIDITY ([0-9]{1,10})\]`)
	existsRE      = regexp.MustCompile(`(?i)^([0-9]{1,10}) EXISTS$`)
)

// Examine opens a folder read-only.
func (c *Client) Examine(folder string) (Mailbox, error) {
	q, err := quoteFolder(folder)
	if err != nil {
		return Mailbox{}, err
	}
	var mb Mailbox
	_, err = c.run("EXAMINE "+q, func(kind string, text string) error {
		if m := uidValidityRE.FindStringSubmatch(text); m != nil {
			v, _ := strconv.ParseUint(m[1], 10, 32)
			mb.UIDValidity = uint32(v)
		}
		if m := existsRE.FindStringSubmatch(strings.TrimSpace(kind + " " + text)); m != nil {
			mb.Exists, _ = strconv.Atoi(m[1])
		}
		return nil
	})
	if err != nil {
		return Mailbox{}, fmt.Errorf("EXAMINE %s: %w", clip(folder), err)
	}
	return mb, nil
}

// SearchSince returns the UIDs of messages whose internal date is on or after
// since's day (IMAP SEARCH compares whole days), in ascending order.
func (c *Client) SearchSince(since time.Time) ([]uint32, error) {
	var uids []uint32
	_, err := c.run("UID SEARCH SINCE "+since.UTC().Format("2-Jan-2006"), func(kind, text string) error {
		if !strings.EqualFold(kind, "SEARCH") {
			return nil
		}
		for _, f := range strings.Fields(text) {
			v, err := strconv.ParseUint(f, 10, 32)
			if err != nil || v == 0 {
				return fmt.Errorf("bad UID %q in SEARCH", clip(f))
			}
			uids = append(uids, uint32(v))
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("UID SEARCH: %w", err)
	}
	sort.Slice(uids, func(i, j int) bool { return uids[i] < uids[j] })
	return uids, nil
}

// Fetched is one message as fetched.
type Fetched struct {
	UID          uint32
	Size         int       // RFC822.SIZE: the whole message
	InternalDate time.Time // when the server received it
	Raw          []byte    // at most max bytes of the message
	Partial      bool      // Size was over max: Raw is the start only
}

// Fetch reads at most max bytes of one message, without marking it read.
func (c *Client) Fetch(uid uint32, max int) (Fetched, error) {
	if max <= 0 || max > c.maxLiteral-4096 {
		max = c.maxLiteral - 4096
	}
	var got Fetched
	found := false
	cmd := fmt.Sprintf("UID FETCH %d (UID RFC822.SIZE INTERNALDATE BODY.PEEK[]<0.%d>)", uid, max)
	_, err := c.run(cmd, nil, func(items map[string]value) error {
		u, ok := items["UID"]
		if !ok {
			return nil // an unsolicited FLAGS update for another message
		}
		v, err := strconv.ParseUint(u.atom, 10, 32)
		if err != nil || uint32(v) != uid {
			return nil
		}
		found = true
		got.UID = uid
		if s, ok := items["RFC822.SIZE"]; ok {
			got.Size, _ = strconv.Atoi(s.atom)
		}
		if d, ok := items["INTERNALDATE"]; ok {
			if t, err := time.Parse("2-Jan-2006 15:04:05 -0700", strings.TrimSpace(d.str)); err == nil {
				got.InternalDate = t
			}
		}
		for k, b := range items {
			if strings.HasPrefix(k, "BODY[]") {
				got.Raw = b.bytes
			}
		}
		return nil
	})
	if err != nil {
		return Fetched{}, fmt.Errorf("UID FETCH %d: %w", uid, err)
	}
	if !found {
		return Fetched{}, fmt.Errorf("UID FETCH %d: no such message (removed since the search?)", uid)
	}
	if len(got.Raw) > max {
		got.Raw = got.Raw[:max]
	}
	got.Partial = got.Size > len(got.Raw)
	return got, nil
}

// --- the protocol --------------------------------------------------------

// run sends one tagged command and reads to its tagged response. untagged
// gets every untagged response that is not a FETCH ("EXISTS", "OK", "SEARCH",
// with the rest of its line); fetch gets each FETCH's items.
func (c *Client) run(cmd string, untagged func(kind, text string) error, fetch ...func(map[string]value) error) (string, error) {
	if c.conn == nil {
		return "", errors.New("connection closed")
	}
	if strings.ContainsAny(cmd, "\r\n\x00") {
		return "", errors.New("a command may not hold CR, LF or NUL")
	}
	c.tag++
	tag := "a" + strconv.Itoa(c.tag)
	if _, err := io.WriteString(c.conn, tag+" "+cmd+"\r\n"); err != nil {
		return "", err
	}
	for {
		c.n = 0
		first, err := c.atom()
		if err != nil {
			return "", err
		}
		if first == "+" {
			// A continuation request: nothing here sends a literal.
			_, _ = c.restOfLine()
			return "", errors.New("unexpected continuation request")
		}
		if first != "*" {
			if first != tag {
				return "", fmt.Errorf("unexpected tag %q", clip(first))
			}
			if err := c.sp(); err != nil {
				return "", err
			}
			status, err := c.atom()
			if err != nil {
				return "", err
			}
			text, err := c.restOfLine()
			if err != nil {
				return "", err
			}
			if !strings.EqualFold(status, "OK") {
				return "", fmt.Errorf("%s %s", strings.ToUpper(status), clip(strings.TrimSpace(text)))
			}
			return strings.TrimSpace(text), nil
		}
		if err := c.sp(); err != nil {
			return "", err
		}
		kind, err := c.atom()
		if err != nil {
			return "", err
		}
		if strings.EqualFold(kind, "BYE") {
			text, _ := c.restOfLine()
			if strings.EqualFold(strings.Fields(cmd)[0], "LOGOUT") {
				continue
			}
			return "", fmt.Errorf("server closed the session: %s", clip(strings.TrimSpace(text)))
		}
		if _, isNum := strconv.Atoi(kind); isNum == nil {
			// "* n EXISTS", "* n EXPUNGE", "* n FETCH (...)".
			if err := c.sp(); err != nil {
				return "", err
			}
			what, err := c.atom()
			if err != nil {
				return "", err
			}
			if strings.EqualFold(what, "FETCH") {
				if err := c.sp(); err != nil {
					return "", err
				}
				items, err := c.fetchItems()
				if err != nil {
					return "", err
				}
				if err := c.crlf(); err != nil {
					return "", err
				}
				for _, f := range fetch {
					if err := f(items); err != nil {
						return "", err
					}
				}
				continue
			}
			rest, err := c.restOfLine()
			if err != nil {
				return "", err
			}
			if untagged != nil {
				if err := untagged(kind, strings.TrimSpace(what+" "+rest)); err != nil {
					return "", err
				}
			}
			continue
		}
		rest, err := c.restOfLine()
		if err != nil {
			return "", err
		}
		if untagged != nil {
			if err := untagged(strings.ToUpper(kind), strings.TrimSpace(rest)); err != nil {
				return "", err
			}
		}
	}
}

// value is one parsed IMAP value: an atom, a string (quoted or literal), a
// list, or NIL.
type value struct {
	atom  string
	str   string
	bytes []byte
	list  []value
	isStr bool
	isNil bool
}

func (c *Client) readByte() (byte, error) {
	b, err := c.r.ReadByte()
	if err != nil {
		return 0, err
	}
	c.n++
	if c.n > MaxLine {
		return 0, fmt.Errorf("a server response is over %d bytes", MaxLine)
	}
	return b, nil
}

func (c *Client) peek() (byte, error) {
	b, err := c.r.Peek(1)
	if err != nil {
		return 0, err
	}
	return b[0], nil
}

func (c *Client) sp() error {
	b, err := c.readByte()
	if err != nil {
		return err
	}
	if b != ' ' {
		return fmt.Errorf("protocol: want a space, got %q", b)
	}
	return nil
}

func (c *Client) crlf() error {
	b, err := c.readByte()
	if err != nil {
		return err
	}
	if b == '\r' {
		if b, err = c.readByte(); err != nil {
			return err
		}
	}
	if b != '\n' {
		return fmt.Errorf("protocol: want end of line, got %q", b)
	}
	return nil
}

// atom reads up to a space, a bracket of a list, a quote, a brace or the end
// of the line. Section specifiers such as BODY[]<0> are one atom.
func (c *Client) atom() (string, error) {
	var sb strings.Builder
	for {
		b, err := c.peek()
		if err != nil {
			return "", err
		}
		switch b {
		case ' ', '(', ')', '"', '{', '\r', '\n':
			if sb.Len() == 0 {
				return "", fmt.Errorf("protocol: want an atom, got %q", b)
			}
			return sb.String(), nil
		}
		if b < 0x20 || b == 0x7f {
			return "", fmt.Errorf("protocol: control byte 0x%02x in an atom", b)
		}
		if _, err := c.readByte(); err != nil {
			return "", err
		}
		sb.WriteByte(b)
	}
}

func (c *Client) quoted() (string, error) {
	if _, err := c.readByte(); err != nil { // the opening quote
		return "", err
	}
	var sb strings.Builder
	for {
		b, err := c.readByte()
		if err != nil {
			return "", err
		}
		switch b {
		case '"':
			return sb.String(), nil
		case '\\':
			if b, err = c.readByte(); err != nil {
				return "", err
			}
		case '\r', '\n':
			return "", errors.New("protocol: line break in a quoted string")
		}
		sb.WriteByte(b)
	}
}

// literal reads {n}CRLF and then n bytes, refusing n over the cap.
func (c *Client) literal() ([]byte, error) {
	if _, err := c.readByte(); err != nil { // {
		return nil, err
	}
	var digits strings.Builder
	for {
		b, err := c.readByte()
		if err != nil {
			return nil, err
		}
		if b == '}' {
			break
		}
		if b == '+' {
			continue
		}
		if b < '0' || b > '9' || digits.Len() >= 10 {
			return nil, errors.New("protocol: bad literal length")
		}
		digits.WriteByte(b)
	}
	if err := c.crlf(); err != nil {
		return nil, err
	}
	n, err := strconv.Atoi(digits.String())
	if err != nil || n < 0 {
		return nil, errors.New("protocol: bad literal length")
	}
	if n > c.maxLiteral {
		return nil, fmt.Errorf("a literal of %d bytes is over the %d-byte limit", n, c.maxLiteral)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(c.r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func (c *Client) value(depth int) (value, error) {
	if depth > 8 {
		return value{}, errors.New("protocol: lists nested too deep")
	}
	b, err := c.peek()
	if err != nil {
		return value{}, err
	}
	switch b {
	case '"':
		s, err := c.quoted()
		return value{str: s, bytes: []byte(s), isStr: true}, err
	case '{':
		lb, err := c.literal()
		return value{str: string(lb), bytes: lb, isStr: true}, err
	case '(':
		_, _ = c.readByte()
		var l []value
		for {
			b, err := c.peek()
			if err != nil {
				return value{}, err
			}
			if b == ')' {
				_, _ = c.readByte()
				return value{list: l}, nil
			}
			if len(l) > 0 {
				if err := c.sp(); err != nil {
					return value{}, err
				}
			}
			v, err := c.value(depth + 1)
			if err != nil {
				return value{}, err
			}
			l = append(l, v)
			if len(l) > 1000 {
				return value{}, errors.New("protocol: list too long")
			}
		}
	}
	a, err := c.atom()
	if err != nil {
		return value{}, err
	}
	if strings.EqualFold(a, "NIL") {
		return value{isNil: true}, nil
	}
	return value{atom: a}, nil
}

// fetchItems reads a FETCH's parenthesised list of name/value pairs.
func (c *Client) fetchItems() (map[string]value, error) {
	b, err := c.readByte()
	if err != nil {
		return nil, err
	}
	if b != '(' {
		return nil, errors.New("protocol: FETCH without a list")
	}
	items := map[string]value{}
	for {
		b, err := c.peek()
		if err != nil {
			return nil, err
		}
		if b == ')' {
			_, _ = c.readByte()
			return items, nil
		}
		if len(items) > 0 {
			if err := c.sp(); err != nil {
				return nil, err
			}
		}
		name, err := c.atom()
		if err != nil {
			return nil, err
		}
		if err := c.sp(); err != nil {
			return nil, err
		}
		v, err := c.value(0)
		if err != nil {
			return nil, err
		}
		items[strings.ToUpper(name)] = v
		if len(items) > 32 {
			return nil, errors.New("protocol: too many FETCH items")
		}
	}
}

// restOfLine reads to the end of the line, skipping (not keeping) any literal
// in it, and returns the text.
func (c *Client) restOfLine() (string, error) {
	var sb strings.Builder
	for {
		b, err := c.readByte()
		if err != nil {
			return "", err
		}
		if b == '\n' {
			s := strings.TrimSuffix(sb.String(), "\r")
			if i := strings.LastIndexByte(s, '{'); i >= 0 && strings.HasSuffix(s, "}") {
				if n, err := strconv.Atoi(strings.TrimSuffix(s[i+1:len(s)-1], "+")); err == nil && n >= 0 {
					if n > c.maxLiteral {
						return "", fmt.Errorf("a literal of %d bytes is over the %d-byte limit", n, c.maxLiteral)
					}
					if _, err := io.CopyN(io.Discard, c.r, int64(n)); err != nil {
						return "", err
					}
					sb.Reset()
					sb.WriteString(s[:i])
					continue
				}
			}
			return s, nil
		}
		sb.WriteByte(b)
	}
}

// quote makes an IMAP quoted string, refusing what cannot be one.
func quote(s string) (string, error) {
	if s == "" {
		return "", errors.New("empty")
	}
	if len(s) > 1024 {
		return "", errors.New("too long")
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r > 0x7e {
			return "", errors.New("only printable ASCII is supported")
		}
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`, nil
}

// quoteFolder quotes a folder name. Non-ASCII names would need IMAP's
// modified UTF-7 and are refused.
func quoteFolder(s string) (string, error) {
	q, err := quote(s)
	if err != nil {
		return "", fmt.Errorf("folder %q: %w", clip(s), err)
	}
	return q, nil
}

// clip shortens server text for an error message.
func clip(s string) string {
	if len(s) > 200 {
		return s[:200] + "..."
	}
	return s
}
