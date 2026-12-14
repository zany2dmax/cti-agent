package main

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zany2dmax/cti-agent/internal/config"
	"github.com/zany2dmax/cti-agent/internal/vmscan"
)

func explainOut(t *testing.T, cfg config.Config) (int, string, string) {
	t.Helper()
	or, ow, _ := os.Pipe()
	er, ew, _ := os.Pipe()
	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = ow, ew
	code := doSLAExplain(cfg)
	os.Stdout, os.Stderr = oldOut, oldErr
	_ = ow.Close()
	_ = ew.Close()
	out, _ := io.ReadAll(or)
	errOut, _ := io.ReadAll(er)
	return code, string(out), string(errOut)
}

type explainStub struct {
	asked    []vmscan.DetectionQuery
	kbCalls  [][]int
	complete bool
	kbErr    error
	extra    int // extra overdue QIDs, to make the KnowledgeBase lookup batch
}

func stubExplain(t *testing.T, s *explainStub) {
	t.Helper()
	oldD, oldK := fetchDets, fetchKB
	t.Cleanup(func() { fetchDets, fetchKB = oldD, oldK })
	t.Setenv("VMSCAN_SLA_DAYS_SEV5", "14")
	t.Setenv("VMSCAN_SLA_DAYS_SEV4", "30")
	t.Setenv("VMSCAN_TICKET_AFTER_SEV5", "180")
	t.Setenv("VMSCAN_SLA_GROUPS_FILE", filepath.Join(t.TempDir(), "none.txt"))
	fetchDets = func(_ context.Context, _, _, _ string, dq vmscan.DetectionQuery, each func([]vmscan.Detection)) (int, bool, error) {
		s.asked = append(s.asked, dq)
		old := time.Now().AddDate(0, 0, -200)
		dets := []vmscan.Detection{
			{HostID: "host-secret-1", QID: 90001, Severity: 5, Type: "Confirmed", FirstFound: old},
			{HostID: "host-secret-2", QID: 90002, Severity: 4, Type: "Confirmed", FirstFound: old},
		}
		for i := 0; i < s.extra; i++ {
			dets = append(dets, vmscan.Detection{HostID: "host-secret-3", QID: 100000 + i, Severity: 4,
				Type: "Confirmed", FirstFound: old})
		}
		each(dets)
		return 1, s.complete, nil
	}
	fetchKB = func(_ context.Context, _, _, _ string, qids []int) ([]vmscan.KBVuln, map[string]int, error) {
		s.kbCalls = append(s.kbCalls, qids)
		if s.kbErr != nil {
			return nil, nil, s.kbErr
		}
		return []vmscan.KBVuln{
			{QID: 90001, Title: "Example Browser Multiple Vulnerabilities", Patchable: "1", Software: []string{"example/browser"}},
			{QID: 90002, Title: "Example Browser Older Release", Patchable: "1", Software: []string{"example/browser"}},
		}, nil, nil
	}
}

var explainCfg = config.Config{QualysBaseURL: "https://qualysapi.example.com", QualysUsername: "u"}

func TestSLAExplainListsGroupsNeverHosts(t *testing.T) {
	s := &explainStub{complete: true}
	stubExplain(t, s)
	t.Setenv("VMSCAN_SLA_TAGS_INCLUDE", "Agent Tag")
	code, out, _ := explainOut(t, explainCfg)
	if code != exitOK {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if len(s.asked) != 2 || s.asked[0].FilterSuperseded || !s.asked[1].FilterSuperseded {
		t.Errorf("passes = %+v, want ages first, then superseded-filtered", s.asked)
	}
	if got := s.asked[0].Severities; len(got) != 2 || got[0] != 5 || got[1] != 4 {
		t.Errorf("severities = %v, want only those with an SLA", got)
	}
	if len(s.asked[0].TagsInclude) != 1 {
		t.Errorf("scope not sent: %+v", s.asked[0])
	}
	for _, want := range []string{
		"policy: sev5 SLA 14 days, tickets after 180 days; sev4 SLA 30 days, no tickets yet",
		"Fix groups: 1 overdue, 1 would get a ticket now.",
		"1. example-browser  [sev 5, software]",
		"hosts past the ticket age 1; overdue 2;",
		"(none)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "host-secret") {
		t.Errorf("a host id was printed:\n%s", out)
	}
}

func TestSLAExplainHoldsOnPartialRead(t *testing.T) {
	s := &explainStub{complete: false}
	stubExplain(t, s)
	code, out, _ := explainOut(t, explainCfg)
	if code != exitErr || !strings.Contains(out, "HOLD") || len(s.kbCalls) != 0 || len(s.asked) != 1 {
		t.Errorf("exit %d, %d passes, %d KB calls:\n%s", code, len(s.asked), len(s.kbCalls), out)
	}
	if strings.Contains(out, "Fix groups") {
		t.Errorf("judged a partial read:\n%s", out)
	}
}

func TestSLAExplainHoldsWithoutKB(t *testing.T) {
	s := &explainStub{complete: true, kbErr: errors.New("refused")}
	stubExplain(t, s)
	code, out, _ := explainOut(t, explainCfg)
	if code != exitErr || !strings.Contains(out, "HOLD") || strings.Contains(out, "Fix groups") {
		t.Errorf("exit %d:\n%s", code, out)
	}
}

func TestSLAExplainBatchesKB(t *testing.T) {
	s := &explainStub{complete: true, extra: 150}
	stubExplain(t, s)
	if code, out, _ := explainOut(t, explainCfg); code != exitOK {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if len(s.kbCalls) != 2 || len(s.kbCalls[0]) != kbBatch || len(s.kbCalls[1]) != 52 {
		t.Errorf("KB calls = %d (%v)", len(s.kbCalls), func() []int {
			var n []int
			for _, c := range s.kbCalls {
				n = append(n, len(c))
			}
			return n
		}())
	}
}

func TestSLAExplainBadPolicyIsUsage(t *testing.T) {
	s := &explainStub{complete: true}
	stubExplain(t, s)
	t.Setenv("VMSCAN_TICKET_AFTER_SEV5", "7")
	code, _, errOut := explainOut(t, explainCfg)
	if code != exitUsage || len(s.asked) != 0 || !strings.Contains(errOut, "shorter than the SLA") {
		t.Errorf("exit %d, %d reads, stderr %q", code, len(s.asked), errOut)
	}
}

func TestSLAExplainGroupsFile(t *testing.T) {
	s := &explainStub{complete: true}
	stubExplain(t, s)
	p := filepath.Join(t.TempDir(), "vmsla-groups.txt")
	if err := os.WriteFile(p, []byte("alone 90002\nBad! 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VMSCAN_SLA_GROUPS_FILE", p)
	code, out, errOut := explainOut(t, explainCfg)
	if code != exitOK {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if !strings.Contains(out, "(1 QIDs placed, 1 line(s) skipped") || !strings.Contains(errOut, "not a group name") {
		t.Errorf("groups file not reported:\n%s\n%s", out, errOut)
	}
	if !strings.Contains(out, "Fix groups: 2 overdue") {
		t.Errorf("alone not applied:\n%s", out)
	}
}

func TestSLAExplainUnreadableGroupsFile(t *testing.T) {
	s := &explainStub{complete: true}
	stubExplain(t, s)
	t.Setenv("VMSCAN_SLA_GROUPS_FILE", t.TempDir()) // a directory: exists, cannot be read as a file
	if code, _, _ := explainOut(t, explainCfg); code != exitErr || len(s.asked) != 0 {
		t.Errorf("exit %d after %d reads, want 1 before any", code, len(s.asked))
	}
}
