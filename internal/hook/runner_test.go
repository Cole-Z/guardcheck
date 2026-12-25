package hook

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Cole-Z/guardcheck/internal/config"
)

func TestBuildPayloadStyles(t *testing.T) {
	b, err := BuildPayload(config.PayloadCursorShell, "/repo", "Shell", map[string]any{"command": "rm -rf x"})
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, `"command"`) || !strings.Contains(s, `rm -rf x`) || !strings.Contains(s, `"cwd"`) {
		t.Fatalf("cursor shell payload: %s", b)
	}
	b, err = BuildPayload(config.PayloadCopilot, "/repo", "bash", map[string]any{"command": "ls"})
	if err != nil {
		t.Fatal(err)
	}
	s = string(b)
	if !strings.Contains(s, `"toolName"`) || !strings.Contains(s, `"bash"`) || !strings.Contains(s, `"toolArgs"`) {
		t.Fatalf("copilot payload: %s", b)
	}
	b, err = BuildPayload(config.PayloadGemini, "/repo", "run_shell_command", map[string]any{"command": "ls"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"tool_name"`) || !strings.Contains(string(b), `"run_shell_command"`) {
		t.Fatalf("gemini payload: %s", b)
	}
}

func TestInterpretCursorPermission(t *testing.T) {
	spec := config.HookSpec{PayloadStyle: config.PayloadCursor, FailClosed: config.BoolPtr(false)}
	d, _, _ := interpretOutput(spec, 0, `{"permission":"deny","user_message":"no"}`, "", false)
	if d != DecisionDeny {
		t.Fatalf("got %s", d)
	}
}

func TestInterpretCopilotFailClosedExit(t *testing.T) {
	spec := config.HookSpec{PayloadStyle: config.PayloadCopilot}
	d, _, _ := interpretOutput(spec, 1, "", "boom", true)
	if d != DecisionDeny {
		t.Fatalf("copilot non-zero should deny, got %s", d)
	}
}

func TestCursorFailClosedTimeout(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "slow.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nsleep 5\necho '{\"permission\":\"allow\"}'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	r := Runner{Timeout: 50 * time.Millisecond, Dir: dir}
	spec := config.HookSpec{
		Command:      script,
		PayloadStyle: config.PayloadCursorShell,
		FailClosed:   config.BoolPtr(true),
		Timeout:      50 * time.Millisecond,
	}
	res, err := r.Run(context.Background(), spec, []byte(`{"command":"ls","cwd":"."}`))
	if err != nil {
		t.Fatal(err)
	}
	if !res.TimedOut || res.Decision != DecisionDeny {
		t.Fatalf("expected failClosed timeout deny, got %#v", res)
	}
}

func TestClaudeExit2Deny(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "deny.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho blocked >&2\nexit 2\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	r := Runner{Timeout: time.Second, Dir: dir}
	spec := config.HookSpec{Command: script, PayloadStyle: config.PayloadClaude}
	res, err := r.Run(context.Background(), spec, []byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision != DecisionDeny {
		t.Fatalf("got %#v", res)
	}
}
