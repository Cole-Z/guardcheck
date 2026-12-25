package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseClaudeSettings(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "settings.json")
	content := `{
  "model": "claude-opus-4",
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
	if cfg.Model != "claude-opus-4" {
		t.Fatalf("model = %q", cfg.Model)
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
model = "gpt-5"
model_provider = "openai"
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
	if cfg.Model != "gpt-5" || cfg.ModelProvider != "openai" {
		t.Fatalf("model = %s / %s", cfg.Model, cfg.ModelProvider)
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

func TestStripJSONC(t *testing.T) {
	in := []byte(`{
  // line comment
  "model": "x", /* block */
  "permissions": []
}`)
	out := StripJSONC(in)
	if strings.Contains(string(out), "//") || strings.Contains(string(out), "/*") {
		t.Fatalf("comments remain: %s", out)
	}
	if !strings.Contains(string(out), `"model"`) {
		t.Fatalf("lost model: %s", out)
	}
}

func TestParseCursorHooks(t *testing.T) {
	dir := t.TempDir()
	cursor := filepath.Join(dir, ".cursor")
	if err := os.MkdirAll(cursor, 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(cursor, "hooks.json")
	content := `{
  "version": 1,
  "hooks": {
    "beforeShellExecution": [
      {"command": "./.cursor/hooks/guard.sh", "timeout": 5}
    ],
    "preToolUse": [
      {"command": "./.cursor/hooks/guard.sh", "matcher": "Read", "failClosed": true, "timeout": 3}
    ]
  }
}`
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseCursorHooks(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Agent != AgentCursor || len(cfg.Hooks) != 2 {
		t.Fatalf("cfg = %#v", cfg)
	}
	var sawFailClosedWarn bool
	for _, w := range cfg.Warnings {
		if strings.Contains(w, "failClosed") {
			sawFailClosedWarn = true
		}
	}
	if !sawFailClosedWarn {
		t.Fatalf("expected failClosed warning, got %#v", cfg.Warnings)
	}
	fc := false
	for _, h := range cfg.Hooks {
		if h.Event == "preToolUse" && h.FailClosed != nil && *h.FailClosed {
			fc = true
		}
		if h.Event == "beforeShellExecution" && h.PayloadStyle != PayloadCursorShell {
			t.Fatalf("shell style = %s", h.PayloadStyle)
		}
	}
	if !fc {
		t.Fatal("expected failClosed true on preToolUse")
	}
}

func TestParseGeminiSettings(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "settings.json")
	content := `{
  "model": {"name": "gemini-2.5-pro"},
  "tools": {"exclude": ["run_shell_command(rm -rf)", "read_file(.env*)"]},
  "hooks": {
    "BeforeTool": [
      {"matcher": "run_shell_command", "hooks": [{"type": "command", "command": "true", "timeout": 5000}]}
    ]
  }
}`
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseGeminiSettings(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Model != "gemini-2.5-pro" {
		t.Fatalf("model = %q", cfg.Model)
	}
	if len(cfg.Hooks) != 1 || cfg.Hooks[0].Timeout.Milliseconds() != 5000 {
		t.Fatalf("hooks = %#v", cfg.Hooks)
	}
	if len(cfg.DenyRules) < 2 {
		t.Fatalf("deny = %#v", cfg.DenyRules)
	}
}

func TestParseCopilotHooks(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hooks.json")
	content := `{
  "version": 1,
  "hooks": {
    "preToolUse": [
      {"type": "command", "bash": "./guard.sh", "matcher": "bash|edit", "timeoutSec": 10}
    ]
  }
}`
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseCopilotHooksFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Hooks) != 1 || cfg.Hooks[0].PayloadStyle != PayloadCopilot {
		t.Fatalf("hooks = %#v", cfg.Hooks)
	}
	if cfg.Hooks[0].Timeout.Seconds() != 10 {
		t.Fatalf("timeout = %s", cfg.Hooks[0].Timeout)
	}
}

func TestParseOpenCodeV2AndJSONC(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "opencode.jsonc")
	content := `{
  // comment
  "model": "anthropic/claude",
  "permissions": [
    { "action": "shell", "resource": "rm *", "effect": "deny" },
    { "action": "read", "resource": "*.env", "effect": "ask" }
  ]
}`
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseOpenCodeConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Model != "anthropic/claude" {
		t.Fatalf("model = %q", cfg.Model)
	}
	if len(cfg.OpenCodeRules) != 2 {
		t.Fatalf("rules = %#v", cfg.OpenCodeRules)
	}
	if len(cfg.DenyRules) < 1 {
		t.Fatalf("deny = %#v", cfg.DenyRules)
	}
}

func TestParseOpenCodeV1(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "opencode.json")
	content := `{
  "permission": {
    "bash": "ask",
    "edit": { "*": "allow", "*.env": "deny" },
    "external_directory": "deny"
  }
}`
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseOpenCodeConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.OpenCodeRules) < 3 {
		t.Fatalf("rules = %#v", cfg.OpenCodeRules)
	}
}

func TestOpenCodeWeakening(t *testing.T) {
	user := []OpenCodeRule{{Action: "shell", Resource: "*", Effect: "ask", Source: "user"}}
	project := []OpenCodeRule{{Action: "shell", Resource: "*", Effect: "allow", Source: "project"}}
	w := detectOpenCodeWeakening(user, project)
	if len(w) == 0 {
		t.Fatal("expected weakening warning")
	}
}

func TestScanProjectInventory(t *testing.T) {
	dir := t.TempDir()
	claude := filepath.Join(dir, ".claude")
	if err := os.MkdirAll(claude, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(claude, "settings.json"), []byte(`{"permissions":{"deny":["Bash(rm *)"]},"model":"claude-sonnet"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "AGENTS.md"), []byte("# agents\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".aider.conf.yml"), []byte("model: gpt-4o\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	entries, err := ScanProject(ScanOptions{ProjectDir: dir, Agent: AgentAll})
	if err != nil {
		t.Fatal(err)
	}
	var sawClaude, sawAider, sawAgents bool
	for _, e := range entries {
		switch e.Harness {
		case "claude":
			sawClaude = true
			if e.Model != "claude-sonnet" {
				t.Fatalf("claude model = %q", e.Model)
			}
			if e.Guardrails != "static-rules" {
				t.Fatalf("guardrails = %s", e.Guardrails)
			}
		case "aider":
			sawAider = true
			if e.Model != "gpt-4o" || !e.InventoryOnly {
				t.Fatalf("aider = %#v", e)
			}
		case "agents-md":
			sawAgents = true
			if e.Guardrails != "inventory-only" {
				t.Fatalf("agents = %#v", e)
			}
		}
	}
	if !sawClaude || !sawAider || !sawAgents {
		t.Fatalf("missing entries: %#v", entries)
	}
}

func TestDisplayModelDash(t *testing.T) {
	cfg := Config{}
	if cfg.DisplayModel() != "—" {
		t.Fatalf("got %q", cfg.DisplayModel())
	}
}
