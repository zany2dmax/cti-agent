// cti-proton is the proton lane: it reads a Proton Mail mailbox through
// Proton Mail Bridge, running on this machine, and saves the mail as text for
// the daily digest to read beside the Graph mailbox.
//
//	cti-proton --out /var/lib/cti-agent/state/proton-latest.json
//	cti-proton --check     # can it reach Bridge, log in and open the folder?
//
// Read-only, by construction (internal/imapread): the folder is opened with
// EXAMINE and messages are fetched with BODY.PEEK, so nothing is marked read,
// moved, deleted or sent. It connects only to a loopback address, and only
// when Bridge's certificate is the pinned one.
//
// # SETTINGS
//
//   - PROTON_BRIDGE_ADDR: Bridge's IMAP address (default 127.0.0.1:1143)
//   - PROTON_BRIDGE_SECURITY: starttls (Bridge's default) or ssl
//   - PROTON_BRIDGE_CERT: Bridge's certificate, PEM, copied out of Bridge's
//     own folder (default /etc/cti-agent/proton-bridge.pem)
//   - PROTON_FOLDER: the folder to read (default INBOX)
//   - PROTON_AUTHSERV_ID: whose Authentication-Results to believe (default
//     mail.protonmail.ch)
//   - PROTON_BRIDGE_USER: the Bridge account's IMAP user name (a credential)
//   - PROTON_BRIDGE_PASSWORD: Bridge's mailbox password for it (a secret)
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/zany2dmax/cti-agent/internal/fleetenv"
	"github.com/zany2dmax/cti-agent/internal/imapread"
	"github.com/zany2dmax/cti-agent/internal/layout"
	"github.com/zany2dmax/cti-agent/internal/protonintake"
	"github.com/zany2dmax/cti-agent/internal/safelog"
)

const usage = "usage: cti-proton --out FILE [--lookback DURATION] [--max N] | cti-proton --check"

// maxFetch is the most of one message fetched: enough for any advisory's
// text, and a message over it is kept with its start and marked cut.
const maxFetch = 2 << 20

// session is what a run needs from Bridge, so the tests can stand in.
type session interface {
	Examine(folder string) (imapread.Mailbox, error)
	SearchSince(since time.Time) ([]uint32, error)
	Fetch(uid uint32, max int) (imapread.Fetched, error)
	Close() error
}

type deps struct {
	open func(settings) (session, error)
	now  func() time.Time
}

type settings struct {
	addr, security, certPath, folder, authServID, user, password string
}

func loadSettings() settings {
	return settings{
		addr:       envOr("PROTON_BRIDGE_ADDR", "127.0.0.1:1143"),
		security:   strings.ToLower(envOr("PROTON_BRIDGE_SECURITY", imapread.StartTLS)),
		certPath:   envOr("PROTON_BRIDGE_CERT", layout.Conf("proton-bridge.pem")),
		folder:     envOr("PROTON_FOLDER", "INBOX"),
		authServID: envOr("PROTON_AUTHSERV_ID", protonintake.DefaultAuthServID),
		user:       fleetenv.Secret("PROTON_BRIDGE_USER"),
		password:   fleetenv.Secret("PROTON_BRIDGE_PASSWORD"),
	}
}

func envOr(name, def string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	return def
}

func main() {
	fleetenv.Load()
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, deps{open: openBridge, now: time.Now}))
}

func openBridge(s settings) (session, error) {
	if s.user == "" || s.password == "" {
		return nil, errors.New("PROTON_BRIDGE_USER and PROTON_BRIDGE_PASSWORD must both be set " +
			"(Bridge's IMAP user and mailbox password, from Bridge's account info; stored with cti-agent-secrets)")
	}
	// #nosec G304,G703 -- the operator's own PROTON_BRIDGE_CERT, a root-owned
	// file under /etc/cti-agent; reading the certificate they name is the point.
	pemBytes, err := os.ReadFile(s.certPath)
	if err != nil {
		return nil, fmt.Errorf("the Bridge certificate: %w (copy cert.pem from Bridge's folder to PROTON_BRIDGE_CERT)", err)
	}
	pin, err := imapread.LoadPin(pemBytes)
	if err != nil {
		return nil, fmt.Errorf("the Bridge certificate %s: %w", s.certPath, err)
	}
	c, err := imapread.Dial(imapread.Config{
		Addr:            s.addr,
		Security:        s.security,
		PinnedCert:      pin,
		Timeout:         10 * time.Minute,
		MaxMessageBytes: maxFetch,
	})
	if err != nil {
		return nil, err
	}
	if err := c.Login(s.user, s.password); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

func run(args []string, stdout, stderr io.Writer, d deps) int {
	logf := func(format string, a ...any) {
		_, _ = fmt.Fprintln(stderr, "[proton] "+safelog.LineMax(fmt.Sprintf(format, a...), 4000))
	}
	fs := flag.NewFlagSet("cti-proton", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("out", "", "write the mail read to this file (required unless --check)")
	check := fs.Bool("check", false, "connect, log in and open the folder; read no mail and write nothing")
	lookback := fs.Duration("lookback", 72*time.Hour, "read mail Bridge received in this window")
	maxN := fs.Int("max", 200, fmt.Sprintf("read at most this many of the newest messages (1-%d)", protonintake.MaxMessages))
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 || (*out == "") == !*check {
		_, _ = fmt.Fprintln(stderr, usage)
		return 2
	}
	if *lookback < time.Hour || *lookback > 31*24*time.Hour {
		_, _ = fmt.Fprintln(stderr, "--lookback must be between 1h and 744h")
		return 2
	}
	if *maxN < 1 || *maxN > protonintake.MaxMessages {
		_, _ = fmt.Fprintf(stderr, "--max must be between 1 and %d\n", protonintake.MaxMessages)
		return 2
	}

	s := loadSettings()
	sess, err := d.open(s)
	if err != nil {
		logf("FAIL: %s", err)
		if *check {
			_, _ = fmt.Fprintf(stdout, "FAIL: %s\n", safelog.Line(err.Error()))
		}
		return 1
	}
	defer func() { _ = sess.Close() }()

	mb, err := sess.Examine(s.folder)
	if err != nil {
		logf("FAIL: %s", err)
		if *check {
			_, _ = fmt.Fprintf(stdout, "FAIL: %s\n", safelog.Line(err.Error()))
		}
		return 1
	}
	if *check {
		_, _ = fmt.Fprintf(stdout, "OK: logged in to Bridge at %s; %s holds %d message(s), opened read-only\n",
			safelog.Line(s.addr), safelog.Line(s.folder), mb.Exists)
		return 0
	}

	now := d.now()
	since := now.Add(-*lookback)
	uids, err := sess.SearchSince(since.Add(-24 * time.Hour)) // SEARCH works in whole days
	if err != nil {
		logf("FAIL: %s", err)
		return 1
	}
	file := protonintake.File{
		Version:   protonintake.Version,
		Generated: now.UTC(),
		Since:     since.UTC(),
		Folder:    s.folder,
	}
	// Newest first, so a flood costs the oldest mail, and is said.
	for i := len(uids) - 1; i >= 0; i-- {
		f, err := sess.Fetch(uids[i], maxFetch)
		if err != nil {
			logf("FAIL: %s", err)
			return 1
		}
		if f.InternalDate.IsZero() || f.InternalDate.Before(since) {
			continue
		}
		file.Matched++
		if len(file.Messages) >= *maxN {
			// The rest are older. Counted, not fetched: SEARCH matched whole
			// days, so this can count a few from before the window.
			file.Matched += i
			break
		}
		m := protonintake.Parse(f.Raw, protonintake.MessageID(mb.UIDValidity, f.UID), f.InternalDate, f.Partial, s.authServID)
		file.Messages = append(file.Messages, m)
	}
	file.Truncated = file.Matched > len(file.Messages)

	if err := protonintake.Write(*out, file, now); err != nil {
		logf("FAIL: could not write %s: %s", *out, err)
		return 1
	}
	verdicts := 0
	for _, m := range file.Messages {
		if m.AuthResults != "" {
			verdicts++
		}
	}
	logf("read %d message(s) from %s received since %s; %d carry Proton's authentication verdict; wrote %s",
		len(file.Messages), s.folder, since.Format(time.RFC3339), verdicts, *out)
	if file.Truncated {
		logf("WARNING: about %d message(s) in the window, more than --max %d: the oldest (about %d) were left out",
			file.Matched, *maxN, file.Matched-len(file.Messages))
	}
	if len(file.Messages) > 0 && verdicts == 0 {
		logf("WARNING: no message carries an Authentication-Results header from %s, so the digest "+
			"trusts none of their senders. Check PROTON_AUTHSERV_ID against a message's headers", s.authServID)
	}
	return 0
}
