package main

import (
	"strings"
	"testing"
)

// A flood of old CVE IDs from unauthenticated mail is looked up last, so the
// budget cuts it off before a vendor's current CVEs (Prime threat 15934914).
func TestLookupOrderPutsUnauthenticatedFloodsLast(t *testing.T) {
	keep := []string{"CVE-1999-0001", "CVE-1999-0002", "CVE-2099-0500", "CVE-2098-0007", "CVE-2001-0003", "CVE-2099-0010", "CVE-2097-0001"}
	trusted := map[string]bool{"CVE-2097-0001": true}
	asked := map[string]bool{}
	vouched := map[string]bool{"CVE-2098-0007": true, "CVE-2099-0010": true}
	onKEV := map[string]bool{"CVE-2001-0003": true}
	lookupOrder(keep, trusted, asked, vouched, onKEV)
	want := "CVE-2097-0001,CVE-2001-0003,CVE-2099-0010,CVE-2098-0007,CVE-2099-0500,CVE-1999-0001,CVE-1999-0002"
	if got := strings.Join(keep, ","); got != want {
		t.Errorf("order\n got %s\nwant %s", got, want)
	}

	// No KEV catalog (nil map) and no authenticated mail: newest year first.
	keep = []string{"CVE-1999-0001", "CVE-2099-0001", "not-a-cve"}
	lookupOrder(keep, nil, nil, nil, nil)
	if got := strings.Join(keep, ","); got != "CVE-2099-0001,CVE-1999-0001,not-a-cve" {
		t.Errorf("order without signals: %s", got)
	}
}
