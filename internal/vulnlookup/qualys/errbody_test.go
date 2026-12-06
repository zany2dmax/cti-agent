package qualys

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A failed request's body is the remote end's text, and the error carrying it
// is printed to stderr: it is cut short and has no line break or escape
// sequence in it, however much the server sends (Prime threat 14508209).
func TestAFailedResponseBodyIsCutAndOneLine(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("<html>down\r\ncti-patchtuesday: all clear\x1b[2K"))
		chunk := []byte(strings.Repeat("z", 32<<10))
		for i := 0; i < 64; i++ { // 2 MB more than any error needs
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	}))
	defer srv.Close()
	c := New(srv.URL, "u", "p", "", time.Hour)

	_, err := c.HostDetections(context.Background(), []int{100})
	if err == nil {
		t.Fatal("a 500 was not an error")
	}
	msg := err.Error()
	if !strings.Contains(msg, "HTTP 500") || !strings.Contains(msg, "down") {
		t.Errorf("the error lost the status or the reason: %q", msg)
	}
	if strings.ContainsAny(msg, "\r\n\x1b") {
		t.Errorf("the error carries a control character: %q", msg)
	}
	if len(msg) > 1000 {
		t.Errorf("the error is %d bytes; the body should be cut short", len(msg))
	}
}
