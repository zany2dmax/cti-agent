package httpx

import (
	"errors"
	"strings"
	"testing"
)

func TestReadBodyReturnsABodyAtTheCap(t *testing.T) {
	b, err := ReadBody(strings.NewReader("12345"), 5)
	if err != nil || string(b) != "12345" {
		t.Fatalf("ReadBody = %q, %v; want the whole body", b, err)
	}
}

func TestReadBodyRefusesABodyOverTheCap(t *testing.T) {
	b, err := ReadBody(strings.NewReader("123456"), 5)
	if !errors.Is(err, ErrBodyTooLarge) {
		t.Fatalf("err = %v, want ErrBodyTooLarge", err)
	}
	if b != nil {
		t.Fatalf("returned %q with the error; want nothing", b)
	}
}

// An endless body must stop at the cap, not at the client timeout.
func TestReadBodyStopsReadingAnEndlessBody(t *testing.T) {
	_, err := ReadBody(endless{}, 1<<10)
	if !errors.Is(err, ErrBodyTooLarge) {
		t.Fatalf("err = %v, want ErrBodyTooLarge", err)
	}
}

type endless struct{}

func (endless) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'x'
	}
	return len(p), nil
}
