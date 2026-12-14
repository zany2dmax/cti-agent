package main

import (
	"context"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/zany2dmax/cti-agent/internal/config"
	"github.com/zany2dmax/cti-agent/internal/vmscan"
)

// probeOut runs doSLAProbe and returns its exit code, stdout and stderr.
func probeOut(t *testing.T, cfg config.Config, sevs string, kb int) (int, string, string) {
	t.Helper()
	or, ow, _ := os.Pipe()
	er, ew, _ := os.Pipe()
	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = ow, ew
	code := doSLAProbe(cfg, sevs, kb)
	os.Stdout, os.Stderr = oldOut, oldErr
	_ = ow.Close()
	_ = ew.Close()
	out, _ := io.ReadAll(or)
	errOut, _ := io.ReadAll(er)
	return code, string(out), string(errOut)
}

func stubProbe(t *testing.T, complete bool) *[]vmscan.DetectionQuery {
	t.Helper()
	oldD, oldK := fetchDets, fetchKB
	t.Cleanup(func() { fetchDets, fetchKB = oldD, oldK })
	var asked []vmscan.DetectionQuery
	fetchDets = func(_ context.Context, _, _, _ string, dq vmscan.DetectionQuery, each func([]vmscan.Detection)) (int, bool, error) {
		asked = append(asked, dq)
		old := time.Now().AddDate(0, 0, -200)
		dets := []vmscan.Detection{
			{HostID: "host-secret-1", QID: 90001, Severity: 5, Status: "Active", Type: "Confirmed", FirstFound: old},
			{HostID: "host-secret-2", QID: 90001, Severity: 5, Status: "Active", Type: "Confirmed", FirstFound: old},
		}
		if !dq.FilterSuperseded {
			dets = append(dets, vmscan.Detection{HostID: "host-secret-2", QID: 90002, Severity: 4, Status: "New", Type: "Confirmed"})
		}
		each(dets)
		return 1, complete, nil
	}
	fetchKB = func(_ context.Context, _, _, _ string, qids []int) ([]vmscan.KBVuln, map[string]int, error) {
		return []vmscan.KBVuln{{QID: 90001, Title: "Example Browser Multiple Vulnerabilities", Patchable: "1",
			Latest: true, VendorRefs: []string{"EXB-2026-01"}}}, map[string]int{"QID": 1}, nil
	}
	return &asked
}

func TestSLAProbePrintsCountsNeverHosts(t *testing.T) {
	asked := stubProbe(t, true)
	cfg := config.Config{QualysBaseURL: "https://qualysapi.example.com", QualysUsername: "u"}
	code, out, _ := probeOut(t, cfg, "5,4", 25)
	if code != exitOK {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if len(*asked) != 2 || (*asked)[0].FilterSuperseded || !(*asked)[1].FilterSuperseded {
		t.Errorf("passes = %+v, want all then superseded-filtered", *asked)
	}
	if got := (*asked)[0].Severities; len(got) != 2 || got[0] != 4 || got[1] != 5 {
		t.Errorf("severities = %v", got)
	}
	for _, want := range []string{"hosts 2, detections 3, distinct QIDs 2", "1 fewer, 33.3%",
		"EXB-2026-01", "Example Browser", "181-365"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "host-secret") {
		t.Errorf("output names a host:\n%s", out)
	}
}

func TestSLAProbeFailsOnAFloor(t *testing.T) {
	stubProbe(t, false)
	cfg := config.Config{QualysBaseURL: "https://qualysapi.example.com", QualysUsername: "u"}
	code, out, _ := probeOut(t, cfg, "5", 0)
	if code != exitErr || !strings.Contains(out, "INCOMPLETE") {
		t.Errorf("exit %d, want %d with INCOMPLETE:\n%s", code, exitErr, out)
	}
}

func TestSLAProbeUsage(t *testing.T) {
	stubProbe(t, true)
	cfg := config.Config{QualysBaseURL: "https://qualysapi.example.com", QualysUsername: "u"}
	for _, c := range []struct {
		sevs string
		kb   int
	}{{"6", 0}, {"", 0}, {"high", 0}, {"5", -1}, {"5", 201}} {
		if code, _, _ := probeOut(t, cfg, c.sevs, c.kb); code != exitUsage {
			t.Errorf("%+v: exit %d, want %d", c, code, exitUsage)
		}
	}
	if code, _, _ := probeOut(t, config.Config{}, "5", 0); code != exitErr {
		t.Errorf("no Qualys settings: exit %d, want %d", code, exitErr)
	}
}
