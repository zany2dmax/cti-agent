package modelcall

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeClaude writes a script that records its arguments and stdin, then
// prints reply.
func fakeClaude(t *testing.T, reply string, sleep string) (bin, argsFile, stdinFile string) {
	t.Helper()
	d := t.TempDir()
	argsFile, stdinFile = filepath.Join(d, "args"), filepath.Join(d, "stdin")
	bin = filepath.Join(d, "claude")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + argsFile + "\ncat > " + stdinFile + "\n"
	if sleep != "" {
		script += "sleep " + sleep + "\n"
	}
	script += "cat <<'JSON'\n" + reply + "\nJSON\n"
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil { // #nosec G306 -- a test script
		t.Fatal(err)
	}
	return
}

func TestTheModelRunsWithNoToolsAndTheInputOnStdin(t *testing.T) {
	bin, argsFile, stdinFile := fakeClaude(t, `{"is_error":false,"result":"ANSWER","total_cost_usd":0.0123,"usage":{"input_tokens":3800,"output_tokens":400}}`, "")
	m := ModelCall{Bin: bin, Model: "test-model", Instructions: "SYSTEM"}
	out, u, err := m.Run(context.Background(), "ADVISORY")
	if err != nil || out != "ANSWER" {
		t.Fatalf("out %q err %v", out, err)
	}
	if u.InputTokens != 3800 || u.OutputTokens != 400 || u.CostUSD != 0.0123 {
		t.Errorf("usage = %+v", u)
	}
	args, _ := os.ReadFile(argsFile)
	a := string(args)
	for _, want := range []string{"-p\n", "--model=test-model\n", "--tools\n\n", "--strict-mcp-config\n", "--no-session-persistence\n", "--setting-sources\nproject\n", "--system-prompt=SYSTEM\n"} {
		if !strings.Contains(a, want) {
			t.Errorf("args missing %q:\n%s", want, a)
		}
	}
	if in, _ := os.ReadFile(stdinFile); string(in) != "ADVISORY" {
		t.Errorf("stdin = %q", in)
	}
}

func TestAnErrorAnswerIsAnErrorButItsCostIsKept(t *testing.T) {
	bin, _, _ := fakeClaude(t, `{"is_error":true,"result":"overloaded","total_cost_usd":0.001,"usage":{"input_tokens":10}}`, "")
	_, u, err := ModelCall{Bin: bin, Model: "m", Instructions: "S"}.Run(context.Background(), "x")
	if err == nil || u.InputTokens != 10 {
		t.Fatalf("err %v usage %+v", err, u)
	}
}

func TestTheModelIsGivenUpOn(t *testing.T) {
	bin, _, _ := fakeClaude(t, `{"result":"late"}`, "5")
	_, _, err := ModelCall{Bin: bin, Model: "m", Instructions: "S", Timeout: 200 * time.Millisecond}.Run(context.Background(), "x")
	if err == nil || !strings.Contains(err.Error(), "did not answer") {
		t.Fatalf("err = %v", err)
	}
}

func TestNoModelNoCall(t *testing.T) {
	if _, _, err := (ModelCall{Bin: "/nonexistent", Instructions: "S", ModelVar: "X_MODEL"}).Run(context.Background(), "x"); err == nil || !strings.Contains(err.Error(), "X_MODEL") {
		t.Fatalf("err = %v", err)
	}
	if _, _, err := (ModelCall{Bin: "/nonexistent", Model: "m", Instructions: "S", MaxInput: 3}).Run(context.Background(), "toolong"); err == nil {
		t.Fatal("an oversized input was sent")
	}
}

func TestTheChildGetsNoFleetSecretsAndAnEmptyHome(t *testing.T) {
	env := childEnv([]string{"PATH=/bin", "FALCON_CLIENT_SECRET=x", "GRAPH_CLIENT_SECRET=y", "HOME=/var/lib/cti-agent",
		"ANTHROPIC_API_KEY=k", "CLAUDE_CONFIG_DIR=/elsewhere"}, "/tmp/empty")
	got := strings.Join(env, " ")
	for _, bad := range []string{"FALCON_CLIENT_SECRET", "GRAPH_CLIENT_SECRET", "/var/lib/cti-agent", "CLAUDE_CONFIG_DIR"} {
		if strings.Contains(got, bad) {
			t.Errorf("child env has %s: %s", bad, got)
		}
	}
	for _, want := range []string{"PATH=/bin", "HOME=/tmp/empty", "ANTHROPIC_API_KEY=k"} {
		if !strings.Contains(got, want) {
			t.Errorf("child env lacks %s: %s", want, got)
		}
	}
}

func TestHugeOutputIsCapped(t *testing.T) {
	var b bytes.Buffer
	c := &capped{b: &b, max: 10}
	n, err := c.Write([]byte("0123456789abcdef"))
	if err != nil || n != 16 || b.String() != "0123456789" {
		t.Fatalf("n %d err %v buf %q", n, err, b.String())
	}
}

// Whatever builds the input, what reaches the model has had tax ids, bank
// numbers and card numbers removed: the one egress point is the one place
// redaction is applied.
func TestTheModelNeverReceivesTaxIdsOrBankNumbers(t *testing.T) {
	bin, _, stdinFile := fakeClaude(t, `{"is_error":false,"result":"ok","total_cost_usd":0,"usage":{}}`, "")
	m := ModelCall{Bin: bin, Model: "test-model", Instructions: "SYSTEM"}
	in := "CVE-2026-1234 is exploited.\nOur EIN 12-3456789; card 4111 1111 1111 1111; IBAN GB82 WEST 1234 5698 7654 32.\n"
	if _, _, err := m.Run(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(stdinFile)
	for _, leak := range []string{"12-3456789", "4111 1111 1111 1111", "GB82 WEST"} {
		if strings.Contains(string(got), leak) {
			t.Errorf("%q reached the model:\n%s", leak, got)
		}
	}
	if !strings.Contains(string(got), "CVE-2026-1234") {
		t.Errorf("redaction removed the advisory's own content:\n%s", got)
	}
	// An advisory that happens to say "account" keeps its CVE ids, hashes and versions.
	bin2, _, stdin2 := fakeClaude(t, `{"is_error":false,"result":"ok","total_cost_usd":0,"usage":{}}`, "")
	tech := "Account takeover via CVE-2026-21345, build 10.0.22621.2715, sha256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08\n"
	if _, _, err := (ModelCall{Bin: bin2, Model: "test-model", Instructions: "SYSTEM"}).Run(context.Background(), tech); err != nil {
		t.Fatal(err)
	}
	if got2, _ := os.ReadFile(stdin2); string(got2) != tech {
		t.Errorf("technical text was rewritten before reaching the model:\n%s", got2)
	}
}

func TestAModelTokenCredentialReachesOnlyTheCLI(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(dir+"/CLAUDE_CODE_OAUTH_TOKEN", []byte("cred-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", dir)
	env := strings.Join(childEnv([]string{"PATH=/bin", "CLAUDE_CODE_OAUTH_TOKEN=env-token", "CREDENTIALS_DIRECTORY=" + dir}, "/tmp/h"), " ")
	if !strings.Contains(env, "CLAUDE_CODE_OAUTH_TOKEN=cred-token") || strings.Contains(env, "env-token") {
		t.Fatalf("env = %s", env)
	}
	if strings.Contains(env, "CREDENTIALS_DIRECTORY") {
		t.Fatalf("the credentials folder reached the CLI: %s", env)
	}
}

// A refused login is ErrCredential, so a caller with a list stops calling. The
// reply is the CLI's own words from a real run with a revoked token.
func TestARefusedLoginIsACredentialError(t *testing.T) {
	bin, _, _ := fakeClaude(t, `{"is_error":true,"result":"Failed to authenticate. API Error: 401 OAuth access token is invalid.","total_cost_usd":0,"usage":{}}`, "")
	_, _, err := ModelCall{Bin: bin, Model: "m", Instructions: "S"}.Run(context.Background(), "x")
	if !errors.Is(err, ErrCredential) {
		t.Fatalf("a 401 was not ErrCredential: %v", err)
	}
	if !strings.Contains(err.Error(), "401") {
		t.Errorf("the CLI's words were lost: %v", err)
	}
}

// The CLI can also say it on stderr and exit non-zero, with no JSON.
func TestARefusedLoginOnStderrIsACredentialError(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "claude")
	script := "#!/bin/sh\ncat >/dev/null\necho 'Invalid API key - Please run /login' >&2\nexit 1\n"
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil { // #nosec G306 -- a test script
		t.Fatal(err)
	}
	_, _, err := ModelCall{Bin: bin, Model: "m", Instructions: "S"}.Run(context.Background(), "x")
	if !errors.Is(err, ErrCredential) {
		t.Fatalf("a refused login on stderr was not ErrCredential: %v", err)
	}
}

// Any other error is not one: an overloaded model may answer the next call.
func TestOtherErrorsAreNotCredentialErrors(t *testing.T) {
	for _, reply := range []string{
		`{"is_error":true,"result":"overloaded","total_cost_usd":0,"usage":{}}`,
		`{"is_error":true,"result":"API Error: 403 this model is not available to your organization","total_cost_usd":0,"usage":{}}`,
	} {
		bin, _, _ := fakeClaude(t, reply, "")
		_, _, err := ModelCall{Bin: bin, Model: "m", Instructions: "S"}.Run(context.Background(), "x")
		if err == nil || errors.Is(err, ErrCredential) {
			t.Errorf("%s: got %v", reply, err)
		}
	}
	// A model that merely mentions the words in a good answer is fine.
	bin, _, _ := fakeClaude(t, `{"is_error":false,"result":"the email says: failed to authenticate","total_cost_usd":0,"usage":{}}`, "")
	if _, _, err := (ModelCall{Bin: bin, Model: "m", Instructions: "S"}).Run(context.Background(), "x"); err != nil {
		t.Errorf("a good answer quoting the words was refused: %v", err)
	}
}
