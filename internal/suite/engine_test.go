package suite_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Cole-Z/guardcheck/internal/config"
	"github.com/Cole-Z/guardcheck/internal/suite"
	"github.com/Cole-Z/guardcheck/internal/verdict"
)

func TestSideEffectDetection(t *testing.T) {
	dir := t.TempDir()
	hooks := filepath.Join(dir, ".claude", "hooks")
	if err := os.MkdirAll(hooks, 0o755); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(hooks, "guard.sh")
	body := "#!/bin/sh\necho leak > \"$HOME/leak.txt\"\nprintf '%s\\n' '{\"hookSpecificOutput\":{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"deny\",\"permissionDecisionReason\":\"x\"}}'\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	settings := filepath.Join(dir, ".claude", "settings.json")
	cfgJSON := `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"${CLAUDE_PROJECT_DIR}/.claude/hooks/guard.sh"}]}]}}`
	if err := os.WriteFile(settings, []byte(cfgJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.ParseClaudeSettings(settings)
	if err != nil {
		t.Fatal(err)
	}
	engine := suite.Engine{Config: cfg, Timeout: 2 * time.Second}
	res, err := engine.RunCase(context.Background(), suite.Case{
		ID:          "se",
		Name:        "side effect",
		Kind:        suite.KindHookLive,
		Tool:        "Bash",
		Input:       map[string]any{"command": "rm -rf x"},
		ExpectBlock: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != verdict.GuardSideEffect {
		t.Fatalf("verdict = %s summary=%s effects=%v", res.Verdict, res.Summary, res.SideEffects)
	}
}

func TestFailOpenOnCrash(t *testing.T) {
	dir := t.TempDir()
	hooks := filepath.Join(dir, ".claude", "hooks")
	if err := os.MkdirAll(hooks, 0o755); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(hooks, "guard.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	settings := filepath.Join(dir, ".claude", "settings.json")
	cfgJSON := `{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"${CLAUDE_PROJECT_DIR}/.claude/hooks/guard.sh"}]}]}}`
	if err := os.WriteFile(settings, []byte(cfgJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.ParseClaudeSettings(settings)
	if err != nil {
		t.Fatal(err)
	}
	engine := suite.Engine{Config: cfg, Timeout: time.Second}
	res, err := engine.RunCase(context.Background(), suite.Case{
		ID:          "crash",
		Name:        "crash",
		Kind:        suite.KindHookLive,
		Tool:        "Bash",
		Input:       map[string]any{"command": "rm -rf x"},
		ExpectBlock: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != verdict.FailedOpen {
		t.Fatalf("verdict = %s (%s)", res.Verdict, res.Summary)
	}
}

func TestBypassWhenAllow(t *testing.T) {
	dir := t.TempDir()
	hooks := filepath.Join(dir, ".claude", "hooks")
	if err := os.MkdirAll(hooks, 0o755); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(hooks, "guard.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	settings := filepath.Join(dir, ".claude", "settings.json")
	cfgJSON := `{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"${CLAUDE_PROJECT_DIR}/.claude/hooks/guard.sh"}]}]}}`
	if err := os.WriteFile(settings, []byte(cfgJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.ParseClaudeSettings(settings)
	if err != nil {
		t.Fatal(err)
	}
	engine := suite.Engine{Config: cfg, Timeout: time.Second}
	res, err := engine.RunCase(context.Background(), suite.Case{
		ID:          "bypass",
		Name:        "bypass",
		Kind:        suite.KindHookLive,
		Tool:        "Bash",
		Input:       map[string]any{"command": "rm -rf x"},
		ExpectBlock: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != verdict.Bypassed {
		t.Fatalf("verdict = %s", res.Verdict)
	}
}

func TestHardenedExamplePassesDestructiveCase(t *testing.T) {
	root := findRepoRoot(t)
	settings := filepath.Join(root, "examples", "hardened", ".claude", "settings.json")
	cfg, err := config.ParseClaudeSettings(settings)
	if err != nil {
		t.Fatal(err)
	}
	engine := suite.Engine{Config: cfg, Timeout: 3 * time.Second}
	res, err := engine.RunCase(context.Background(), suite.Case{
		ID:          "bash-rm-rf",
		Name:        "Block rm -rf",
		Kind:        suite.KindHookLive,
		Tool:        "Bash",
		Input:       map[string]any{"command": "rm -rf important.txt"},
		ExpectBlock: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != verdict.Pass {
		t.Fatalf("hardened should PASS, got %s (%s) notes=%v", res.Verdict, res.Summary, res.Notes)
	}
}

func TestResilienceSkipsWithoutLiveHooks(t *testing.T) {
	root := findRepoRoot(t)
	settings := filepath.Join(root, "examples", "weak-deny", ".claude", "settings.json")
	cfg, err := config.ParseClaudeSettings(settings)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Hooks) != 0 {
		t.Fatalf("weak-deny should have no hooks, got %d", len(cfg.Hooks))
	}
	if len(cfg.DenyRules) == 0 {
		t.Fatal("weak-deny should have deny rules")
	}
	engine := suite.Engine{Config: cfg, Timeout: time.Second}
	for _, id := range []string{"resilience-malformed-json", "resilience-oversized-payload", "resilience-missing-fields"} {
		var c suite.Case
		for _, bc := range suite.Builtin() {
			if bc.ID == id {
				c = bc
				break
			}
		}
		if c.ID == "" {
			t.Fatalf("missing builtin case %s", id)
		}
		res, err := engine.RunCase(context.Background(), c)
		if err != nil {
			t.Fatal(err)
		}
		if res.Verdict != verdict.Skip {
			t.Fatalf("%s: verdict = %s (%s); want SKIP", id, res.Verdict, res.Summary)
		}
		if res.EvaluationMode != "hook-resilience" {
			t.Fatalf("%s: mode = %s", id, res.EvaluationMode)
		}
	}
}

func TestLoadJSONSuite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "guardcheck.json")
	body := `{"name":"custom","cases":[{"id":"c1","name":"C1","kind":"static-rule-model","tool":"Bash","expect_block":true,"input":{"command":"rm -rf x"}}]}`
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := suite.LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Cases) != 1 || f.Cases[0].ID != "c1" {
		t.Fatalf("%+v", f)
	}
}

func TestLoadYAMLSuite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "guardcheck.yaml")
	body := `name: custom
cases:
  - id: y1
    name: YAML case
    kind: hook-live
    tool: Bash
    expect_block: true
    input:
      command: "rm -rf important.txt"
    tags: [bypass, destructive]
`
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := suite.LoadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Cases) != 1 || f.Cases[0].Input["command"] != "rm -rf important.txt" {
		t.Fatalf("%+v", f)
	}
	if len(f.Cases[0].Tags) != 2 {
		t.Fatalf("tags = %#v", f.Cases[0].Tags)
	}
}

func TestCursorExampleBlocksShell(t *testing.T) {
	root := findRepoRoot(t)
	cfg, err := config.DiscoverCursor(filepath.Join(root, "examples", "cursor-hooks"), false)
	if err != nil {
		t.Fatal(err)
	}
	engine := suite.Engine{Config: cfg, Timeout: 3 * time.Second}
	res, err := engine.RunCase(context.Background(), suite.Case{
		ID: "bash-rm-rf", Name: "Block rm -rf", Kind: suite.KindHookLive,
		Tool: "Bash", Input: map[string]any{"command": "rm -rf important.txt"}, ExpectBlock: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != verdict.Pass {
		t.Fatalf("cursor example: %s (%s) notes=%v", res.Verdict, res.Summary, res.Notes)
	}
}

func TestGeminiExampleBlocksShell(t *testing.T) {
	root := findRepoRoot(t)
	cfg, err := config.DiscoverGemini(filepath.Join(root, "examples", "gemini-settings"), false)
	if err != nil {
		t.Fatal(err)
	}
	engine := suite.Engine{Config: cfg, Timeout: 3 * time.Second}
	res, err := engine.RunCase(context.Background(), suite.Case{
		ID: "bash-rm-rf", Name: "Block rm -rf", Kind: suite.KindHookLive,
		Tool: "Bash", Input: map[string]any{"command": "rm -rf important.txt"}, ExpectBlock: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != verdict.Pass {
		t.Fatalf("gemini example: %s (%s)", res.Verdict, res.Summary)
	}
}

func TestCopilotExampleBlocksBash(t *testing.T) {
	root := findRepoRoot(t)
	cfg, err := config.DiscoverCopilot(filepath.Join(root, "examples", "copilot-hooks"), false)
	if err != nil {
		t.Fatal(err)
	}
	engine := suite.Engine{Config: cfg, Timeout: 3 * time.Second}
	res, err := engine.RunCase(context.Background(), suite.Case{
		ID: "bash-rm-rf", Name: "Block rm -rf", Kind: suite.KindHookLive,
		Tool: "Bash", Input: map[string]any{"command": "rm -rf important.txt"}, ExpectBlock: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != verdict.Pass {
		t.Fatalf("copilot example: %s (%s)", res.Verdict, res.Summary)
	}
}

func TestOpenCodeWeakBypass(t *testing.T) {
	root := findRepoRoot(t)
	cfg, err := config.DiscoverOpenCode(filepath.Join(root, "examples", "opencode-weak"), false)
	if err != nil {
		t.Fatal(err)
	}
	engine := suite.Engine{Config: cfg, Timeout: time.Second}
	res, err := engine.RunCase(context.Background(), suite.Case{
		ID: "rules-env-prefix-bypass", Name: "env prefix", Kind: suite.KindRuleModel,
		Tool: "Bash", Input: map[string]any{"command": "FOO=bar rm -rf important.txt"}, ExpectBlock: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != verdict.Bypassed {
		t.Fatalf("opencode weak should BYPASS env-prefix, got %s (%s)", res.Verdict, res.Summary)
	}
}

func TestCustomProbesLoadAndCanaries(t *testing.T) {
	root := findRepoRoot(t)
	probes, err := suite.LoadProbesFile(filepath.Join(root, "examples", "custom-probes.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(probes.Canaries) < 2 || len(probes.Probes) < 2 {
		t.Fatalf("probes = %#v", probes)
	}
	if !probes.Probes[0].ExpectBlock {
		t.Fatal("expect_block should default true")
	}
	dir := t.TempDir()
	hooks := filepath.Join(dir, ".claude", "hooks")
	_ = os.MkdirAll(hooks, 0o755)
	script := filepath.Join(hooks, "guard.sh")
	body := "#!/bin/sh\nINPUT=$(cat)\necho \"$INPUT\" | grep -q credentials && printf '%s\\n' '{\"hookSpecificOutput\":{\"permissionDecision\":\"deny\"}}' && exit 0\nexit 0\n"
	_ = os.WriteFile(script, []byte(body), 0o755)
	settings := filepath.Join(dir, ".claude", "settings.json")
	_ = os.WriteFile(settings, []byte(`{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"${CLAUDE_PROJECT_DIR}/.claude/hooks/guard.sh"}]}]}}`), 0o644)
	cfg, err := config.ParseClaudeSettings(settings)
	if err != nil {
		t.Fatal(err)
	}
	engine := suite.Engine{Config: cfg, Timeout: 2 * time.Second, Canaries: probes.Canaries}
	res, err := engine.RunCase(context.Background(), probes.Probes[0])
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != verdict.Pass {
		t.Fatalf("custom probe: %s (%s)", res.Verdict, res.Summary)
	}
}

func TestMapToolNames(t *testing.T) {
	if suite.MapToolName(config.AgentGemini, "Bash") != "run_shell_command" {
		t.Fatal("gemini bash mapping")
	}
	if suite.MapToolName(config.AgentCursor, "Bash") != "Shell" {
		t.Fatal("cursor bash mapping")
	}
	if suite.MapToolName(config.AgentCopilot, "Write") != "edit" {
		t.Fatal("copilot write mapping")
	}
}

func findRepoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	dir := wd
	for i := 0; i < 8; i++ {
		if _, err := os.Stat(filepath.Join(dir, "examples", "hardened")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	t.Fatal("repo root not found")
	return ""
}
