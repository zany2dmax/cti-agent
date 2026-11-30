package appscan

import (
	"strings"
	"testing"
	"time"
)

// A resend plans the one application's newest scan again, whatever the
// delivered log says, and leaves every other application to the log.
func TestForResendPlansOneAppAgain(t *testing.T) {
	fin := time.Date(2026, 11, 2, 3, 0, 0, 0, time.UTC)
	ok := Auth{Record: "login", Status: "Successful"}
	scans := []ScanResult{
		{App: "Good App", AppID: "101", Reference: "was/1.1", Complete: true, Auth: ok, Finished: fin.Add(-24 * time.Hour)},
		{App: "Good App", AppID: "101", Reference: "was/1.2", Complete: true, Auth: ok, Finished: fin},
		{App: "Other", AppID: "102", Reference: "was/1.3", Complete: true, Finished: fin},
	}
	done := DeliveredLog{
		"id:101": {Ref: "was/1.2", Status: "held: no owner on file"},
		"id:102": {Ref: "was/1.9", Status: "sent"},
	}
	got, rest := ForResend(scans, done, "id:101")
	if len(got) != 1 || got[0].Reference != "was/1.2" {
		t.Fatalf("want only the newest scan of id:101, got %+v", got)
	}
	if _, ok := rest["id:101"]; ok {
		t.Error("the resent application's log entry was kept, so it would be skipped")
	}
	if _, ok := done["id:101"]; !ok {
		t.Error("ForResend changed the caller's log")
	}
	if rest["id:102"].Ref != "was/1.9" {
		t.Error("another application's log entry was lost")
	}
	f := BuildDeliveries(got, deliverOwners(t), rest, fin)
	if len(f.Deliveries) != 1 || f.Deliveries[0].Hold != "" {
		t.Fatalf("a held scan whose owner is now on file should send: %+v", f.Deliveries)
	}
}

// A resend overrides only the record, never a hold.
func TestForResendKeepsEveryHold(t *testing.T) {
	scans := []ScanResult{{App: "Cut Short", AppID: "101", Reference: "was/2.1", Complete: false, Status: "Time Limit Reached"}}
	got, rest := ForResend(scans, DeliveredLog{"id:101": {Ref: "was/2.1", Status: "held: x"}}, "id:101")
	f := BuildDeliveries(got, deliverOwners(t), rest, time.Now())
	if len(f.Deliveries) != 1 || !strings.Contains(f.Deliveries[0].Hold, "not counted as complete") {
		t.Fatalf("an incomplete scan was not held on resend: %+v", f.Deliveries)
	}
}

func TestForResendNothingFound(t *testing.T) {
	got, _ := ForResend([]ScanResult{{App: "Other", AppID: "102"}}, nil, "id:101")
	if len(got) != 0 {
		t.Fatalf("planned %+v for an app with no scan", got)
	}
}

func TestValidResendKey(t *testing.T) {
	for k, want := range map[string]bool{
		"id:123": true, "id:0": true,
		"": false, "123": false, "id:": false, "id:12a": false, "name:portal": false,
		"id:123\n": false, " id:123": false, "id:123456789012345678901": false,
	} {
		if ValidResendKey(k) != want {
			t.Errorf("ValidResendKey(%q) = %v, want %v", k, !want, want)
		}
	}
}
