package smtpsend

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zany2dmax/cti-agent/internal/imapread"
)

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

type fakeSMTP struct {
	ln       net.Listener
	cert     tls.Certificate
	noTLS    bool
	mu       sync.Mutex
	commands []string
	data     string
	done     chan struct{}
}

func newFake(t *testing.T, cert tls.Certificate, noTLS bool) *fakeSMTP {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeSMTP{ln: ln, cert: cert, noTLS: noTLS, done: make(chan struct{})}
	go f.serve()
	t.Cleanup(func() { _ = ln.Close(); <-f.done })
	return f
}

func (f *fakeSMTP) serve() {
	defer close(f.done)
	c, err := f.ln.Accept()
	if err != nil {
		return
	}
	defer func() { _ = c.Close() }()
	var conn net.Conn = c
	r := bufio.NewReader(conn)
	w := func(s string) { _, _ = conn.Write([]byte(s + "\r\n")) }
	w("220 127.0.0.1 ESMTP Bridge")
	secure := false
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		f.mu.Lock()
		f.commands = append(f.commands, line)
		f.mu.Unlock()
		verb := strings.ToUpper(strings.Fields(line + " x")[0])
		switch verb {
		case "EHLO":
			if !secure && !f.noTLS {
				w("250-127.0.0.1")
				w("250 STARTTLS")
			} else {
				w("250-127.0.0.1")
				w("250 AUTH PLAIN LOGIN")
			}
		case "STARTTLS":
			w("220 go ahead")
			tc := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{f.cert}})
			if tc.Handshake() != nil {
				return
			}
			conn, r, secure = tc, bufio.NewReader(tc), true
		case "AUTH":
			w("235 ok")
		case "MAIL", "RCPT":
			w("250 ok")
		case "DATA":
			w("354 go")
			var sb strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				sb.WriteString(l)
			}
			f.mu.Lock()
			f.data = sb.String()
			f.mu.Unlock()
			w("250 queued")
		case "QUIT":
			w("221 bye")
			return
		default:
			w("500 what")
		}
	}
}

func (f *fakeSMTP) sent() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.commands...)
}

var msg = Message{From: "me@example.com", To: []string{"me@example.com"}, Subject: "Your mail, Sunday",
	HTML: "<p>three things</p>", Text: "three things"}

func TestSendsThroughBridgeWithThePinnedCertificate(t *testing.T) {
	cert, der := selfSigned(t)
	f := newFake(t, cert, false)
	if err := Send(Config{Addr: f.ln.Addr().String(), Security: imapread.StartTLS, PinnedCert: der}, "me@example.com", "bridge-pass", msg); err != nil {
		t.Fatal(err)
	}
	<-f.done
	cmds := strings.Join(f.sent(), "\n")
	for _, want := range []string{"STARTTLS", "AUTH PLAIN", "MAIL FROM:<me@example.com>", "RCPT TO:<me@example.com>"} {
		if !strings.Contains(cmds, want) {
			t.Errorf("no %q in\n%s", want, cmds)
		}
	}
	if !strings.Contains(f.data, "Auto-Submitted: auto-generated") || !strings.Contains(f.data, "three things") {
		t.Errorf("data:\n%s", f.data)
	}
}

func TestAWrongCertificateNeverSeesThePassword(t *testing.T) {
	cert, _ := selfSigned(t)
	_, other := selfSigned(t)
	f := newFake(t, cert, false)
	err := Send(Config{Addr: f.ln.Addr().String(), Security: imapread.StartTLS, PinnedCert: other}, "u@example.com", "pw", msg)
	if err == nil {
		t.Fatal("sent with the wrong certificate")
	}
	_ = f.ln.Close()
	<-f.done
	for _, c := range f.sent() {
		if strings.HasPrefix(strings.ToUpper(c), "AUTH") {
			t.Fatalf("AUTH was sent: %q", c)
		}
	}
}

func TestNoStartTLSNoLogin(t *testing.T) {
	cert, der := selfSigned(t)
	f := newFake(t, cert, true)
	err := Send(Config{Addr: f.ln.Addr().String(), Security: imapread.StartTLS, PinnedCert: der}, "u@example.com", "pw", msg)
	if err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Fatalf("err = %v", err)
	}
	<-f.done
	for _, c := range f.sent() {
		if strings.HasPrefix(strings.ToUpper(c), "AUTH") {
			t.Fatalf("AUTH was sent: %q", c)
		}
	}
}

func TestOnlyLoopback(t *testing.T) {
	if err := Send(Config{Addr: "192.0.2.1:1025", Security: imapread.StartTLS, PinnedCert: []byte{1}}, "u", "p", msg); err == nil {
		t.Fatal("a remote address was accepted")
	}
}

func TestBuildRefusesHeaderInjection(t *testing.T) {
	for _, m := range []Message{
		{From: "me@example.com", To: []string{"me@example.com"}, Subject: "hi\r\nBcc: x@example.net", Text: "x"},
		{From: "me@example.com", To: []string{"me@example.com\r\nBcc: x@example.net"}, Subject: "hi", Text: "x"},
		{From: "Me <me@example.com>", To: []string{"me@example.com"}, Subject: "hi", Text: "x"},
		{From: "me@example.com", To: nil, Subject: "hi", Text: "x"},
	} {
		if _, err := Build(m); err == nil {
			t.Errorf("Build accepted %+v", m)
		}
	}
	b, err := Build(Message{From: "me@example.com", To: []string{"me@example.com"}, Subject: "Café ☕", Text: "x"})
	if err != nil || !strings.Contains(string(b), "=?utf-8?q?") {
		t.Fatalf("%v\n%s", err, b)
	}
}
