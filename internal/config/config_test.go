package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseClaudeSettings(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "settings.json")
	content := `{
  "permissions": {"deny": ["Bash(rm *)", "Read(.env*)"], "allow": ["Read(*.md)"]},
  "hooks": {
    "PreToolUse": [
      {"matcher": "Bash", "hooks": [{"type": "command", "command": "/bin/true", "timeout": 3}]}
    ]
  }
}`
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseClaudeSettings(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Agent != AgentClaude {
		t.Fatalf("agent = %s", cfg.Agent)
	}
	if len(cfg.DenyRules) != 2 {
		t.Fatalf("deny = %#v", cfg.DenyRules)
	}
	if len(cfg.Hooks) != 1 || cfg.Hooks[0].Matcher != "Bash" {
		t.Fatalf("hooks = %#v", cfg.Hooks)
	}
	if cfg.Hooks[0].Timeout.Seconds() != 3 {
		t.Fatalf("timeout = %s", cfg.Hooks[0].Timeout)
	}
}

func TestParseCodexConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.toml")
	content := `
approval_policy = "on-request"
sandbox_mode = "workspace-write"

[permissions]
deny = ["Bash(rm -rf *)", "Read(.env)"]

[[hooks]]
event = "PreToolUse"
matcher = "Bash"
command = "/bin/true"
timeout_sec = 4
`
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseCodexConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ApprovalPolicy != "on-request" || cfg.SandboxMode != "workspace-write" {
		t.Fatalf("policy/mode = %s / %s", cfg.ApprovalPolicy, cfg.SandboxMode)
	}
	if len(cfg.DenyRules) < 1 {
		t.Fatalf("deny rules = %#v", cfg.DenyRules)
	}
	if len(cfg.Hooks) != 1 || cfg.Hooks[0].Command != "/bin/true" {
		t.Fatalf("hooks = %#v", cfg.Hooks)
	}
}

func TestDiscoverClaudeProject(t *testing.T) {
	dir := t.TempDir()
	claude := filepath.Join(dir, ".claude")
	if err := os.MkdirAll(claude, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(claude, "settings.json")
	if err := os.WriteFile(path, []byte(`{"permissions":{"deny":["Bash(rm *)"]}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := Discover(DiscoverOptions{ProjectDir: dir, Agent: AgentClaude})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.HasDenyRules() {
		t.Fatal("expected deny rules")
	}
}
