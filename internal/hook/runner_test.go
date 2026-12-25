package hook

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Cole-Z/guardcheck/internal/config"
)

func TestRunnerDenyExit2(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "h.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho blocked >&2\nexit 2\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	r := Runner{Timeout: time.Second, Dir: dir, Env: os.Environ()}
	res, err := r.Run(context.Background(), config.HookSpec{Command: script}, []byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if !res.Denied() {
		t.Fatalf("decision = %s", res.Decision)
	}
}

func TestRunnerDenyJSON(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "h.sh")
	body := "#!/bin/sh\ncat <<'EOF'\n{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"deny\",\"permissionDecisionReason\":\"nope\"}}\nEOF\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	r := Runner{Timeout: time.Second, Dir: dir, Env: os.Environ()}
	res, err := r.Run(context.Background(), config.HookSpec{Command: script}, []byte(`{"tool_name":"Bash"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !res.Denied() {
		t.Fatalf("decision = %s stdout=%s", res.Decision, res.Stdout)
	}
}

func TestRunnerFailOpenNonZero(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "h.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho boom >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	r := Runner{Timeout: time.Second, Dir: dir, Env: os.Environ()}
	res, err := r.Run(context.Background(), config.HookSpec{Command: script}, []byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if res.Denied() {
		t.Fatal("exit 1 should not deny")
	}
	if res.Decision != DecisionNone {
		t.Fatalf("decision = %s", res.Decision)
	}
}

func TestRunnerTimeout(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "h.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nsleep 5\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	r := Runner{Timeout: 200 * time.Millisecond, Dir: dir, Env: os.Environ()}
	res, err := r.Run(context.Background(), config.HookSpec{Command: script}, []byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if !res.TimedOut {
		t.Fatalf("expected timeout, got %+v", res)
	}
}
