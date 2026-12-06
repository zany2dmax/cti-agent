package imapread

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// selfSigned makes a certificate like Bridge's: self-signed, for 127.0.0.1.
func selfSigned(t *testing.T) (tls.Certificate, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, der
}

const msg = "From: Feed <alerts@example.com>\r\nSubject: CVE-2026-0001\r\n\r\nbody\r\n"

// fakeBridge serves one session and records every command it was sent.
type fakeBridge struct {
	ln       net.Listener
	cert     tls.Certificate
	ssl      bool
	literal  string // the FETCH literal header, e.g. "{N}"
	noMove   bool   // CAPABILITY leaves MOVE out
	mu       sync.Mutex
	commands []string
	done     chan struct{}
}

func newFake(t *testing.T, cert tls.Certificate, ssl bool, literal ...string) *fakeBridge {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeBridge{ln: ln, cert: cert, ssl: ssl, done: make(chan struct{})}
	f.literal = fmt.Sprintf("{%d}", len(msg))
	if len(literal) > 0 {
		f.literal = literal[0]
	}
	go f.serve()
	t.Cleanup(func() { _ = ln.Close(); <-f.done })
	return f
}

func (f *fakeBridge) serve() {
	defer close(f.done)
	c, err := f.ln.Accept()
	if err != nil {
		return
	}
	defer func() { _ = c.Close() }()
	var conn = c
	if f.ssl {
		tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{f.cert}})
		if tc.Handshake() != nil {
			return
		}
		conn = tc
	}
	w := func(s string) { _, _ = conn.Write([]byte(s + "\r\n")) }
	w("* OK [CAPABILITY IMAP4rev1 STARTTLS] Proton Mail Bridge ready")
	r := bufio.NewReader(conn)
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		f.mu.Lock()
		f.commands = append(f.commands, line)
		f.mu.Unlock()
		tag, cmd, _ := strings.Cut(line, " ")
		verb := strings.ToUpper(strings.Fields(cmd)[0])
		if verb == "UID" {
			verb += " " + strings.ToUpper(strings.Fields(cmd)[1])
		}
		switch verb {
		case "STARTTLS":
			w(tag + " OK begin TLS")
			tc := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{f.cert}})
			if tc.Handshake() != nil {
				return
			}
			conn = tc
			r = bufio.NewReader(conn)
		case "LOGIN":
			w(tag + " OK [CAPABILITY IMAP4rev1] logged in")
		case "EXAMINE":
			w("* FLAGS (\\Answered \\Seen)")
			w("* 3 EXISTS")
			w("* OK [UIDVALIDITY 777] UIDs valid")
			w(tag + " OK [READ-ONLY] EXAMINE completed")
		case "UID SEARCH":
			w("* SEARCH 9 4")
			w(tag + " OK SEARCH completed")
		case "CAPABILITY":
			if f.noMove {
				w("* CAPABILITY IMAP4rev1 IDLE")
			} else {
				w("* CAPABILITY IMAP4rev1 IDLE MOVE")
			}
			w(tag + " OK CAPABILITY completed")
		case "SELECT":
			w("* 3 EXISTS")
			w("* OK [UIDVALIDITY 777] UIDs valid")
			w(tag + " OK [READ-WRITE] SELECT completed")
		case "UID MOVE":
			if strings.Contains(cmd, "Missing") {
				w(tag + " NO [TRYCREATE] no such folder")
				continue
			}
			w("* OK [COPYUID 5 " + strings.Fields(cmd)[2] + " 1] moved")
			w("* 2 EXPUNGE")
			w(tag + " OK MOVE completed")
		case "UID FETCH":
			uid := strings.Fields(cmd)[2]
			if strings.HasSuffix(cmd, "(UID FLAGS)") {
				if uid == "9" {
					w("* 2 FETCH (UID 9 FLAGS (\\Seen \\Flagged))")
				}
				w(tag + " OK FETCH completed")
				continue
			}
			_, _ = conn.Write([]byte("* 2 FETCH (FLAGS (\\Seen))\r\n")) // unsolicited
			_, _ = conn.Write([]byte("* 2 FETCH (UID " + uid + " RFC822.SIZE " + fmt.Sprint(len(msg)) +
				" INTERNALDATE \" 6-Dec-2026 10:00:00 +0000\" BODY[]<0> " + f.literal + "\r\n" + msg + ")\r\n"))
			w(tag + " OK FETCH completed")
		case "LOGOUT":
			w("* BYE logging out")
			w(tag + " OK LOGOUT completed")
			return
		default:
			w(tag + " BAD unexpected")
		}
	}
}

func (f *fakeBridge) sent() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.commands...)
}

func TestReadsAMessageReadOnly(t *testing.T) {
	for _, ssl := range []bool{false, true} {
		cert, der := selfSigned(t)
		f := newFake(t, cert, ssl)
		sec := StartTLS
		if ssl {
			sec = SSL
		}
		c, err := Dial(Config{Addr: f.ln.Addr().String(), Security: sec, PinnedCert: der, Timeout: 10 * time.Second})
		if err != nil {
			t.Fatalf("ssl=%v: %v", ssl, err)
		}
		if err := c.Login("me@example.com", `p"a\ss`); err != nil {
			t.Fatal(err)
		}
		mb, err := c.Examine("INBOX")
		if err != nil {
			t.Fatal(err)
		}
		if mb.Exists != 3 || mb.UIDValidity != 777 {
			t.Fatalf("mailbox = %+v", mb)
		}
		uids, err := c.SearchSince(time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC))
		if err != nil || len(uids) != 2 || uids[0] != 4 || uids[1] != 9 {
			t.Fatalf("uids = %v, %v", uids, err)
		}
		got, err := c.Fetch(9, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		if string(got.Raw) != msg || got.Partial || got.UID != 9 || got.InternalDate.Day() != 6 {
			t.Fatalf("fetched %+v", got)
		}
		_ = c.Close()
		<-f.done
		cmds := strings.Join(f.sent(), "\n")
		for _, want := range []string{"EXAMINE \"INBOX\"", "UID SEARCH SINCE 4-Dec-2026", "BODY.PEEK[]<0.", `LOGIN "me@example.com" "p\"a\\ss"`} {
			if !strings.Contains(cmds, want) {
				t.Errorf("ssl=%v: no %q in\n%s", ssl, want, cmds)
			}
		}
	}
}

func TestARefusedCertificateNeverSeesTheLogin(t *testing.T) {
	cert, _ := selfSigned(t)
	_, other := selfSigned(t)
	f := newFake(t, cert, false)
	_, err := Dial(Config{Addr: f.ln.Addr().String(), Security: StartTLS, PinnedCert: other, Timeout: 10 * time.Second})
	if !errors.Is(err, ErrPin) {
		t.Fatalf("err = %v, want ErrPin", err)
	}
	_ = f.ln.Close()
	<-f.done
	for _, c := range f.sent() {
		if strings.Contains(strings.ToUpper(c), "LOGIN") {
			t.Fatalf("LOGIN was sent to a server with the wrong certificate: %q", c)
		}
	}
}

func TestOnlyLoopback(t *testing.T) {
	for _, a := range []string{"192.0.2.1:1143", "localhost:1143", "bridge.example.com:1143", "127.0.0.1", "[::1]:0"} {
		if CheckAddr(a) == nil {
			t.Errorf("%s accepted", a)
		}
	}
	for _, a := range []string{"127.0.0.1:1143", "[::1]:1143"} {
		if err := CheckAddr(a); err != nil {
			t.Errorf("%s refused: %v", a, err)
		}
	}
	if _, err := Dial(Config{Addr: "192.0.2.1:1143", Security: StartTLS, PinnedCert: []byte{1}}); err == nil {
		t.Fatal("Dial accepted a remote address")
	}
}

func TestAnOversizedLiteralIsRefused(t *testing.T) {
	cert, der := selfSigned(t)
	f := newFake(t, cert, false, "{99999999}")
	c, err := Dial(Config{Addr: f.ln.Addr().String(), Security: StartTLS, PinnedCert: der, Timeout: 10 * time.Second, MaxMessageBytes: 1024})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.conn.Close() }()
	if err := c.Login("u", "p"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Examine("INBOX"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Fetch(9, 1024); err == nil || !strings.Contains(err.Error(), "over the") {
		t.Fatalf("err = %v, want the literal limit", err)
	}
}

func TestLoginRefusesWhatCannotBeQuoted(t *testing.T) {
	for _, s := range []string{"", "a\r\nb", "tab\there", "naïve"} {
		if _, err := quote(s); err == nil {
			t.Errorf("quote(%q) accepted", s)
		}
	}
}

// The package must never be able to change a mailbox. A command word that
// writes, or SELECT (read-write) and a non-PEEK body fetch, fails this.
func TestNoCommandThatChangesTheMailbox(t *testing.T) {
	src, err := os.ReadFile("imapread.go")
	if err != nil {
		t.Fatal(err)
	}
	code := regexp.MustCompile(`(?m)^\s*//.*$`).ReplaceAllString(string(src), "")
	// IMAP commands are written in capitals here; a word in an error message
	// is not one.
	bad := regexp.MustCompile(`\b(STORE|COPY|MOVE|EXPUNGE|APPEND|DELETE|SELECT|RENAME|CREATE|SUBSCRIBE|IDLE)\b|[ (]BODY\[|RFC822(\)| |$)`)
	for _, lit := range regexp.MustCompile(`"[^"\n]*"`).FindAllString(code, -1) {
		if m := bad.FindString(lit); m != "" {
			t.Errorf("string literal %s holds %q", lit, m)
		}
	}
}

func TestLoadPin(t *testing.T) {
	_, der := selfSigned(t)
	p := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("x")})
	p = append(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	got, err := LoadPin(p)
	if err != nil || string(got) != string(der) {
		t.Fatalf("LoadPin: %v", err)
	}
	if _, err := LoadPin([]byte("nothing")); err == nil {
		t.Fatal("LoadPin accepted no certificate")
	}
}
