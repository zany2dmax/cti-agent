package main

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/zany2dmax/cti-agent/internal/graph"
)

// A read that stopped at its page limit does not stop the run: failing would
// let a flood suppress the brief every morning, and with no ledger the cleanup
// would never drain it. The brief goes out marked PARTIAL WINDOW instead
// (Prime threat 14508218).
func TestATruncatedReadGoesOnMarkedPartial(t *testing.T) {
	err := fmt.Errorf("%w: 5000 messages read, more in the window", graph.ErrTruncated)
	truncated, fatal := readOutcome(err)
	if fatal != "" {
		t.Fatalf("a truncated read stopped the run: %q", fatal)
	}
	if !truncated {
		t.Fatal("a truncated read was not marked partial")
	}
}

func TestAnyOtherReadErrorStopsTheRun(t *testing.T) {
	truncated, fatal := readOutcome(errors.New("HTTP 403\nforged"))
	if truncated || !strings.HasPrefix(fatal, "graph read failed: ") || strings.Contains(fatal, "\n") {
		t.Errorf("got %v, %q", truncated, fatal)
	}
}

func TestACompleteReadGoesOnWhole(t *testing.T) {
	if truncated, fatal := readOutcome(nil); truncated || fatal != "" {
		t.Errorf("a complete read: %v, %q", truncated, fatal)
	}
}
