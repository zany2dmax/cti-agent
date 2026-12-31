package main

import (
	"fmt"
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
	// The KEV CVE that only unauthenticated mail named goes after the
	// authenticated sender's, ahead of the rest of the flood.
	want := "CVE-2097-0001,CVE-2099-0010,CVE-2098-0007,CVE-2001-0003,CVE-2099-0500,CVE-1999-0001,CVE-1999-0002"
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

// CISA KEV ranks a CVE only among those from the same kind of sender. The KEV
// list is public, so a flood of KEV IDs from unauthenticated mail used to go
// ahead of everything an authenticated sender named and use up the budget.
func TestLookupOrderKeepsAKEVFloodBehindAuthenticatedMail(t *testing.T) {
	trusted := map[string]bool{"CVE-2090-0001": true}
	asked := map[string]bool{"CVE-2090-0002": true}
	vouched := map[string]bool{"CVE-2098-0001": true, "CVE-2097-0001": true, "CVE-2096-0001": true}
	onKEV := map[string]bool{"CVE-2096-0001": true}
	keep := []string{"CVE-2098-0001", "CVE-2097-0001", "CVE-2096-0001", "CVE-2090-0001", "CVE-2090-0002", "CVE-1998-0001"}
	// The flood: more KEV IDs than the budget, named by nobody vouched for.
	for i := 0; i < maxLookups; i++ {
		id := fmt.Sprintf("CVE-2099-%04d", i+1)
		keep = append(keep, id)
		onKEV[id] = true
	}
	lookupOrder(keep, trusted, asked, vouched, onKEV)

	// Feeds and asks, then vouched on KEV, then vouched, newest year first.
	want := "CVE-2090-0001,CVE-2090-0002,CVE-2096-0001,CVE-2098-0001,CVE-2097-0001"
	if got := strings.Join(keep[:5], ","); got != want {
		t.Errorf("first five\n got %s\nwant %s", got, want)
	}
	// Then the flood, and last what is neither vouched for nor on KEV.
	if keep[5] != "CVE-2099-0001" {
		t.Errorf("after the vouched CVEs: %s, want the first of the KEV flood", keep[5])
	}
	if last := keep[len(keep)-1]; last != "CVE-1998-0001" {
		t.Errorf("last = %s, want the CVE that is neither vouched for nor on KEV", last)
	}
}
