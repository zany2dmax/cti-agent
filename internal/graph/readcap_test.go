package graph

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zany2dmax/cti-agent/internal/httpx"
)

// streamPast writes n bytes and more: a response bigger than any cap.
func streamPast(w http.ResponseWriter, n int) {
	chunk := []byte(strings.Repeat("x", 32<<10))
	for sent := 0; sent <= n; sent += len(chunk) {
		if _, err := w.Write(chunk); err != nil {
			return
		}
	}
}

// An oversized token response is refused after a bounded read, not buffered
// whole (Prime threat 14508212).
func TestAnOversizedTokenResponseIsRefused(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusBadRequest} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(status)
			streamPast(w, maxTokenBytes)
		}))
		c := New("tenant", "client", "secret")
		c.tokenEndpoint = srv.URL + "/tenant/oauth2/v2.0/token"
		_, err := c.AccessToken(context.Background())
		srv.Close()
		if !errors.Is(err, httpx.ErrBodyTooLarge) {
			t.Errorf("HTTP %d: err = %v, want ErrBodyTooLarge", status, err)
		}
	}
}

// A refused token request still says why, on one line.
func TestATokenErrorIsCappedAndOneLine(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"invalid_client"}` + "\nforged line" + strings.Repeat("y", 2000)))
	}))
	defer srv.Close()
	c := New("tenant", "client", "secret")
	c.tokenEndpoint = srv.URL + "/tenant/oauth2/v2.0/token"
	_, err := c.AccessToken(context.Background())
	if err == nil || !strings.Contains(err.Error(), "invalid_client") {
		t.Fatalf("err = %v, want the token endpoint's reason", err)
	}
	if strings.Contains(err.Error(), "\n") || len(err.Error()) > 1000 {
		t.Errorf("token error is not one capped line: %d bytes, %q", len(err.Error()), err.Error()[:100])
	}
}

// An oversized sendMail response is refused after a bounded read (Prime
// threat 14508213).
func TestAnOversizedSendMailResponseIsRefused(t *testing.T) {
	c, srv := tokenAndSend(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		streamPast(w, maxSendMailResponseBytes)
	})
	defer srv.Close()
	_, err := c.SendMail(context.Background(), validReq())
	if !errors.Is(err, httpx.ErrBodyTooLarge) {
		t.Fatalf("err = %v, want ErrBodyTooLarge", err)
	}
}
