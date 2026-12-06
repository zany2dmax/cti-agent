package imapread

import (
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

func moverSession(t *testing.T, f *fakeBridge, der []byte) *Client {
	t.Helper()
	c, err := Dial(Config{Addr: f.ln.Addr().String(), Security: StartTLS, PinnedCert: der, Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Login("u", "p"); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestMoverMovesOneMessageIntoOneFolder(t *testing.T) {
	cert, der := selfSigned(t)
	f := newFake(t, cert, false)
	c := moverSession(t, f, der)
	m, err := c.OpenMover("INBOX", "Folders/Fleet-Junk")
	if err != nil {
		t.Fatal(err)
	}
	if m.UIDValidity() != 777 {
		t.Fatalf("uidvalidity %d", m.UIDValidity())
	}
	flags, found, err := m.Flags(9)
	if err != nil || !found || strings.Join(flags, " ") != `\Seen \Flagged` {
		t.Fatalf("flags %v %v %v", flags, found, err)
	}
	if _, found, err := m.Flags(4); err != nil || found {
		t.Fatalf("a missing message was found: %v", err)
	}
	if err := m.Move(4); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	<-f.done
	cmds := strings.Join(f.sent(), "\n")
	for _, want := range []string{`SELECT "INBOX"`, `UID MOVE 4 "Folders/Fleet-Junk"`} {
		if !strings.Contains(cmds, want) {
			t.Errorf("no %q in\n%s", want, cmds)
		}
	}
	for _, never := range []string{"STORE", "EXPUNGE", "COPY", "DELETE", "CREATE"} {
		for _, line := range f.sent() {
			if strings.Contains(strings.ToUpper(line), never) && !strings.Contains(line, "MOVE") {
				t.Errorf("sent %q", line)
			}
		}
	}
}

func TestMoverRefusesAServerWithoutMove(t *testing.T) {
	cert, der := selfSigned(t)
	f := newFake(t, cert, false)
	f.noMove = true
	c := moverSession(t, f, der)
	defer func() { _ = c.Close() }()
	if _, err := c.OpenMover("INBOX", "Folders/Fleet-Junk"); err == nil || !strings.Contains(err.Error(), "MOVE") {
		t.Fatalf("err = %v", err)
	}
}

func TestMoverRefusesTheSameFolderAndAMissingOne(t *testing.T) {
	cert, der := selfSigned(t)
	f := newFake(t, cert, false)
	c := moverSession(t, f, der)
	defer func() { _ = c.Close() }()
	if _, err := c.OpenMover("INBOX", "inbox"); err == nil {
		t.Fatal("moving into the folder being read was accepted")
	}
	m, err := c.OpenMover("INBOX", "Folders/Missing")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Move(9); err == nil || !strings.Contains(err.Error(), "create it in Proton") {
		t.Fatalf("err = %v", err)
	}
}

// move.go may select a folder and move a message, and nothing else: no flag
// change, no expunge, no copy, no folder created or removed.
func TestMoveMakesNoOtherChange(t *testing.T) {
	src, err := os.ReadFile("move.go")
	if err != nil {
		t.Fatal(err)
	}
	code := regexp.MustCompile(`(?m)^\s*//.*$`).ReplaceAllString(string(src), "")
	bad := regexp.MustCompile(`\b(STORE|COPY|EXPUNGE|APPEND|DELETE|RENAME|CREATE|SUBSCRIBE)\b|[ (]BODY\[|RFC822`)
	for _, lit := range regexp.MustCompile(`"[^"\n]*"`).FindAllString(code, -1) {
		if m := bad.FindString(lit); m != "" {
			t.Errorf("string literal %s holds %q", lit, m)
		}
	}
}
