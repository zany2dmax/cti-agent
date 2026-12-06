// Package smtpsend sends one message through Proton Mail Bridge's SMTP
// server on this machine. It is how the personal lanes (mailbrief) mail their
// owner; the company lanes send through Microsoft Graph with cti-mailer.
//
// # WHY NOT cti-mailer
//
// cti-mailer is the Graph sender, and every lane that mails runs it. Teaching
// it Bridge would put the Proton mailbox password in reach of every one of
// those lanes (a program's secrets are imported into every unit that runs
// it). The personal lanes send through this package instead, with the same
// recipient rules (internal/mailer's Lane: their own list, their own
// allowlist, no fallback) and the same attribution line.
//
// # WHAT IT TRUSTS
//
// The same as internal/imapread: a loopback IP literal only, and Bridge's
// self-signed certificate pinned byte for byte (imapread.PinnedTLS). The
// password is never sent before TLS is up with the pinned certificate.
package smtpsend

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"strings"
	"time"

	"github.com/zany2dmax/cti-agent/internal/imapread"
)

// Config is one connection to Bridge's SMTP server.
type Config struct {
	Addr       string        // host:port; a loopback IP (Bridge's default port is 1025)
	Security   string        // imapread.StartTLS or imapread.SSL
	PinnedCert []byte        // DER of Bridge's certificate (imapread.LoadPin)
	Timeout    time.Duration // the whole session; 0 = 2 minutes
}

// Message is one email. HTML and Text are both sent, as alternatives.
type Message struct {
	From    string
	To      []string
	Subject string
	HTML    string
	Text    string
	Date    time.Time
}

// MaxBytes caps the encoded message.
const MaxBytes = 4 << 20

// Send delivers m, logging in as user with Bridge's mailbox password.
func Send(cfg Config, user, pass string, m Message) error {
	body, err := Build(m)
	if err != nil {
		return err
	}
	c, err := login(cfg, user, pass)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	if err := c.Mail(m.From); err != nil {
		return fmt.Errorf("MAIL FROM: %w", err)
	}
	for _, to := range m.To {
		if err := c.Rcpt(to); err != nil {
			return fmt.Errorf("RCPT TO %s: %w", to, err)
		}
	}
	w, err := c.Data()
	if err != nil {
		return fmt.Errorf("DATA: %w", err)
	}
	if _, err := w.Write(body); err != nil {
		_ = w.Close()
		return fmt.Errorf("sending the message: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("the Bridge did not accept the message: %w", err)
	}
	_ = c.Quit()
	return nil
}

// Check connects, starts TLS with the pinned certificate and logs in, then
// quits: whether a send would get as far as the message. Nothing is sent.
func Check(cfg Config, user, pass string) error {
	c, err := login(cfg, user, pass)
	if err != nil {
		return err
	}
	_ = c.Quit()
	_ = c.Close()
	return nil
}

// login is a session that is encrypted with the pinned certificate and
// authenticated, or an error before the password went anywhere else.
func login(cfg Config, user, pass string) (*smtp.Client, error) {
	if err := imapread.CheckAddr(cfg.Addr); err != nil {
		return nil, err
	}
	if len(cfg.PinnedCert) == 0 {
		return nil, errors.New("no pinned certificate: Bridge's certificate is self-signed, and nothing else can vouch for it")
	}
	if cfg.Security != imapread.StartTLS && cfg.Security != imapread.SSL {
		return nil, fmt.Errorf("security %q: want %s or %s", cfg.Security, imapread.StartTLS, imapread.SSL)
	}
	if user == "" || pass == "" {
		return nil, errors.New("no Bridge user name or password")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 2 * time.Minute
	}
	host, _, _ := net.SplitHostPort(cfg.Addr)
	d := net.Dialer{Timeout: 30 * time.Second}
	conn, err := d.Dial("tcp", cfg.Addr)
	if err != nil {
		return nil, fmt.Errorf("connect to Bridge SMTP at %s: %w (is Bridge running?)", cfg.Addr, err)
	}
	_ = conn.SetDeadline(time.Now().Add(cfg.Timeout))
	if cfg.Security == imapread.SSL {
		tc := tls.Client(conn, imapread.PinnedTLS(cfg.PinnedCert))
		if err := tc.Handshake(); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("TLS with Bridge SMTP: %w", err)
		}
		conn = tc
	}
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("the Bridge SMTP greeting: %w", err)
	}
	fail := func(err error) (*smtp.Client, error) { _ = c.Close(); return nil, err }
	if cfg.Security == imapread.StartTLS {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return fail(errors.New("the Bridge SMTP does not offer STARTTLS: refusing to send the password in plain text"))
		}
		if err := c.StartTLS(imapread.PinnedTLS(cfg.PinnedCert)); err != nil {
			return fail(fmt.Errorf("STARTTLS with Bridge SMTP: %w", err))
		}
	}
	if st, ok := c.TLSConnectionState(); !ok || !st.HandshakeComplete {
		return fail(errors.New("no TLS with Bridge SMTP: refusing to send the password"))
	}
	if err := c.Auth(smtp.PlainAuth("", user, pass, host)); err != nil {
		// Never the credentials: only that they were refused.
		return fail(fmt.Errorf("the Bridge SMTP refused the login: %w", err))
	}
	return c, nil
}

// Build encodes m as a MIME message: multipart/alternative, quoted-printable,
// marked Auto-Submitted so the intake knows it for the fleet's own mail.
func Build(m Message) ([]byte, error) {
	from, err := mail.ParseAddress(m.From)
	if err != nil || from.Name != "" {
		return nil, fmt.Errorf("from %q: want a bare address", m.From)
	}
	if len(m.To) == 0 {
		return nil, errors.New("no recipients")
	}
	var tos []string
	for _, t := range m.To {
		a, err := mail.ParseAddress(t)
		if err != nil || a.Name != "" || a.Address != t {
			return nil, fmt.Errorf("recipient %q: want a bare address", t)
		}
		tos = append(tos, a.Address)
	}
	if strings.ContainsAny(m.Subject, "\r\n") {
		return nil, errors.New("the subject holds a line break")
	}
	if strings.TrimSpace(m.HTML) == "" && strings.TrimSpace(m.Text) == "" {
		return nil, errors.New("an empty message")
	}
	date := m.Date
	if date.IsZero() {
		date = time.Now()
	}
	rnd := make([]byte, 12)
	if _, err := rand.Read(rnd); err != nil {
		return nil, err
	}
	boundary := "fleet-" + hex.EncodeToString(rnd)

	var b bytes.Buffer
	h := func(k, v string) { fmt.Fprintf(&b, "%s: %s\r\n", k, v) }
	h("From", from.Address)
	h("To", strings.Join(tos, ", "))
	h("Subject", mime.QEncoding.Encode("utf-8", m.Subject))
	h("Date", date.Format(time.RFC1123Z))
	h("MIME-Version", "1.0")
	h("Auto-Submitted", "auto-generated")
	h("Content-Type", `multipart/alternative; boundary="`+boundary+`"`)
	b.WriteString("\r\n")
	part := func(ctype, body string) error {
		fmt.Fprintf(&b, "--%s\r\nContent-Type: %s; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n", boundary, ctype)
		qw := quotedprintable.NewWriter(&b)
		if _, err := qw.Write([]byte(body)); err != nil {
			return err
		}
		if err := qw.Close(); err != nil {
			return err
		}
		b.WriteString("\r\n")
		return nil
	}
	if strings.TrimSpace(m.Text) != "" {
		if err := part("text/plain", m.Text); err != nil {
			return nil, err
		}
	}
	if strings.TrimSpace(m.HTML) != "" {
		if err := part("text/html", m.HTML); err != nil {
			return nil, err
		}
	}
	fmt.Fprintf(&b, "--%s--\r\n", boundary)
	if b.Len() > MaxBytes {
		return nil, fmt.Errorf("the message is %d bytes, over the %d-byte cap", b.Len(), MaxBytes)
	}
	return b.Bytes(), nil
}
