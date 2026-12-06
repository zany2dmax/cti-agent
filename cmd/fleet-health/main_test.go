package main

import "testing"

// Opt-in lanes: FLEET_LANES unset or empty is no lanes, so no lane's health
// gaps are told.
func TestInUseIsOnlyTheLanesNamed(t *testing.T) {
	if inUse("")("appscan") {
		t.Error("empty FLEET_LANES ran appscan")
	}
	use := inUse("checkin, appscan")
	if !use("appscan") || !use("checkin") || use("digest") {
		t.Errorf("checkin, appscan: appscan %v checkin %v digest %v", use("appscan"), use("checkin"), use("digest"))
	}
}
