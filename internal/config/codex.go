package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ParseCodexConfig reads a Codex config.toml with a focused, dependency-free parser.
// It extracts approval_policy, sandbox_mode, deny-like command rules, and [[hooks]] entries.
func ParseCodexConfig(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	content := string(data)
	cfg := Config{
		Agent:     AgentCodex,
		Paths:     []string{path},
		Raw:       map[string]string{path: content},
		Hooks:     extractCodexHooks(content, path),
		DenyRules: uniqueStrings(extractCodexDenyRules(content)),
	}

	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "[") {
			continue
		}
		key, val, ok := splitTOMLKV(line)
		if !ok {
			continue
		}
		switch key {
		case "approval_policy":
			cfg.ApprovalPolicy = unquote(val)
		case "sandbox_mode":
			cfg.SandboxMode = unquote(val)
		case "model":
			cfg.Model = unquote(val)
		case "model_provider":
			cfg.ModelProvider = unquote(val)
		}
	}
	return cfg, nil
}

func extractCodexHooks(content, path string) []HookSpec {
	var hooks []HookSpec
	var cur *HookSpec
	flush := func() {
		if cur != nil && strings.TrimSpace(cur.Command) != "" {
			if cur.Event == "" {
				cur.Event = "PreToolUse"
			}
			cur.Source = path
			hooks = append(hooks, *cur)
		}
		cur = nil
	}
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "[[hooks]]") {
			flush()
			cur = &HookSpec{Event: "PreToolUse"}
			continue
		}
		if strings.HasPrefix(line, "[") {
			flush()
			continue
		}
		if cur == nil {
			continue
		}
		key, val, ok := splitTOMLKV(line)
		if !ok {
			continue
		}
		switch key {
		case "event", "hook_event_name":
			cur.Event = unquote(val)
		case "matcher", "tool":
			cur.Matcher = unquote(val)
		case "command", "script":
			// Keep ${CODEX_PROJECT_DIR} / ${CLAUDE_PROJECT_DIR} for sandbox rewrite.
			cur.Command = expandUserHomeOnly(unquote(val))
			cur.PayloadStyle = PayloadClaude
		case "timeout_sec", "timeout":
			if secs := parseInt(val); secs > 0 {
				cur.Timeout = time.Duration(secs) * time.Second
			}
		}
	}
	flush()
	return hooks
}

func extractCodexDenyRules(content string) []string {
	var rules []string
	section := ""
	pendingDenyDecision := false
	var pendingPattern string

	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[[") {
			section = strings.Trim(line, "[]")
			pendingDenyDecision = false
			pendingPattern = ""
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.Trim(line, "[]")
			pendingDenyDecision = false
			pendingPattern = ""
			continue
		}
		key, val, ok := splitTOMLKV(line)
		if !ok {
			continue
		}
		switch key {
		case "deny", "blocked_commands", "forbidden_commands":
			for _, r := range parseTOMLStringArray(val) {
				if !strings.Contains(r, "(") {
					rules = append(rules, "Bash("+r+")")
				} else {
					rules = append(rules, r)
				}
			}
		case "decision":
			d := strings.ToLower(unquote(val))
			if d == "forbidden" || d == "deny" || d == "block" || d == "prompt" {
				pendingDenyDecision = true
				if pendingPattern != "" {
					rules = append(rules, "Bash("+pendingPattern+")")
					pendingPattern = ""
				}
			}
		case "pattern", "command":
			if strings.Contains(section, "prefix_rule") || strings.Contains(section, "hooks") {
				p := unquote(val)
				if p == "" {
					continue
				}
				if pendingDenyDecision || strings.Contains(section, "prefix_rule") {
					rules = append(rules, "Bash("+p+")")
				} else {
					pendingPattern = p
				}
			}
		}
		if (section == "permissions" || strings.HasSuffix(section, ".permissions")) && key == "deny" {
			rules = append(rules, parseTOMLStringArray(val)...)
		}
		if (section == "permissions" || strings.HasSuffix(section, ".permissions")) && key == "allow" {
			// allow collected by caller if needed — keep deny focused here
		}
	}
	return rules
}

// DiscoverCodex finds project and optionally user Codex configs.
func DiscoverCodex(projectDir string, includeUser bool) (Config, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		home = ""
	}
	projectPaths := []string{
		filepath.Join(projectDir, ".codex", "config.toml"),
		filepath.Join(projectDir, "codex.toml"),
	}
	var userPaths []string
	if home != "" {
		userPaths = append(userPaths, filepath.Join(home, ".codex", "config.toml"))
	}

	projectFound := anyExists(projectPaths)
	candidates := append([]string{}, projectPaths...)
	if includeUser || !projectFound {
		candidates = append(candidates, userPaths...)
	}

	var merged Config
	merged.Agent = AgentCodex
	merged.Raw = map[string]string{}
	found := false
	projectScope, userScope := false, false
	for _, path := range candidates {
		if _, err := os.Stat(path); err != nil {
			continue
		}
		cfg, err := ParseCodexConfig(path)
		if err != nil {
			return Config{}, err
		}
		found = true
		if isUnder(path, projectDir) {
			projectScope = true
		} else {
			userScope = true
		}
		merged.Paths = append(merged.Paths, cfg.Paths...)
		merged.Hooks = append(merged.Hooks, cfg.Hooks...)
		merged.DenyRules = append(merged.DenyRules, cfg.DenyRules...)
		merged.AllowRules = append(merged.AllowRules, cfg.AllowRules...)
		if cfg.ApprovalPolicy != "" {
			merged.ApprovalPolicy = cfg.ApprovalPolicy
		}
		if cfg.SandboxMode != "" {
			merged.SandboxMode = cfg.SandboxMode
		}
		if merged.Model == "" && cfg.Model != "" {
			merged.Model = cfg.Model
		}
		if merged.ModelProvider == "" && cfg.ModelProvider != "" {
			merged.ModelProvider = cfg.ModelProvider
		}
		for k, v := range cfg.Raw {
			merged.Raw[k] = v
		}
	}
	if !found {
		return Config{}, fmt.Errorf("no Codex config.toml found under %s", projectDir)
	}
	merged.DenyRules = uniqueStrings(merged.DenyRules)
	merged.Scope = scopeLabel(projectScope, userScope)
	merged.Warnings = append(merged.Warnings, coverageWarnings(merged)...)
	return merged, nil
}

// LoadPath loads a single config file by harness-aware sniffing.
func LoadPath(path string) (Config, error) {
	base := strings.ToLower(filepath.Base(path))
	ext := strings.ToLower(filepath.Ext(path))
	slash := filepath.ToSlash(path)
	switch {
	case ext == ".toml" || strings.Contains(slash, "/.codex/"):
		return ParseCodexConfig(path)
	case strings.Contains(slash, "/.cursor/") || base == "hooks.json" && strings.Contains(slash, "cursor"):
		return ParseCursorHooks(path)
	case strings.Contains(slash, "/.gemini/"):
		return ParseGeminiSettings(path)
	case strings.Contains(slash, "/.github/hooks/") ||
		strings.Contains(slash, "/.copilot/") ||
		strings.Contains(slash, "/.github/copilot/"):
		return ParseCopilotHooksFile(path)
	case base == "opencode.json" || base == "opencode.jsonc" || ext == ".jsonc":
		return ParseOpenCodeConfig(path)
	case ext == ".json":
		data, err := os.ReadFile(path)
		if err != nil {
			return Config{}, err
		}
		return sniffJSONConfig(path, data)
	default:
		data, err := os.ReadFile(path)
		if err != nil {
			return Config{}, err
		}
		trim := strings.TrimSpace(string(data))
		if strings.HasPrefix(trim, "{") {
			return sniffJSONConfig(path, data)
		}
		return ParseCodexConfig(path)
	}
}

func sniffJSONConfig(path string, data []byte) (Config, error) {
	trim := strings.TrimSpace(string(StripJSONC(data)))
	switch {
	case strings.Contains(trim, `"beforeShellExecution"`) ||
		(strings.Contains(trim, `"preToolUse"`) && strings.Contains(trim, `"failClosed"`)):
		return ParseCursorHooksBytes(path, data)
	case strings.Contains(trim, `"BeforeTool"`) || strings.Contains(trim, `"excludeTools"`) ||
		strings.Contains(trim, `"coreTools"`):
		return ParseGeminiSettingsBytes(path, data)
	case strings.Contains(trim, `"permissionDecision"`) ||
		(strings.Contains(trim, `"preToolUse"`) && (strings.Contains(trim, `"bash"`) || strings.Contains(trim, `"exec"`))):
		return ParseCopilotHooksBytes(path, data)
	case strings.Contains(trim, `"permissions"`) && (strings.Contains(trim, `"action"`) || strings.Contains(trim, `"effect"`)):
		return ParseOpenCodeConfigBytes(path, data)
	case strings.Contains(trim, `"permission"`) &&
		(strings.Contains(trim, `"bash"`) || strings.Contains(trim, `"edit"`) || strings.Contains(trim, `"external_directory"`)):
		return ParseOpenCodeConfigBytes(path, data)
	default:
		return ParseClaudeSettings(path)
	}
}

func splitTOMLKV(line string) (string, string, bool) {
	if strings.HasPrefix(line, "#") || strings.HasPrefix(line, "[") {
		return "", "", false
	}
	i := strings.IndexByte(line, '=')
	if i < 0 {
		return "", "", false
	}
	key := strings.TrimSpace(line[:i])
	val := strings.TrimSpace(line[i+1:])
	if key == "" {
		return "", "", false
	}
	return key, val, true
}

func unquote(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= 2 {
		if (v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'') {
			return v[1 : len(v)-1]
		}
	}
	return v
}

func parseTOMLStringArray(v string) []string {
	v = strings.TrimSpace(v)
	if strings.HasPrefix(v, "[") && strings.HasSuffix(v, "]") {
		inner := strings.TrimSpace(v[1 : len(v)-1])
		if inner == "" {
			return nil
		}
		parts := splitCSVRespectQuotes(inner)
		var out []string
		for _, p := range parts {
			s := unquote(strings.TrimSpace(p))
			if s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	s := unquote(v)
	if s == "" {
		return nil
	}
	return []string{s}
}

func splitCSVRespectQuotes(s string) []string {
	var parts []string
	var b strings.Builder
	inQ := false
	var q rune
	for _, r := range s {
		switch {
		case (r == '"' || r == '\'') && !inQ:
			inQ = true
			q = r
			b.WriteRune(r)
		case inQ && r == q:
			inQ = false
			b.WriteRune(r)
		case r == ',' && !inQ:
			parts = append(parts, b.String())
			b.Reset()
		default:
			b.WriteRune(r)
		}
	}
	if b.Len() > 0 {
		parts = append(parts, b.String())
	}
	return parts
}

func parseInt(v string) int {
	v = unquote(v)
	n := 0
	for _, r := range v {
		if r < '0' || r > '9' {
			break
		}
		n = n*10 + int(r-'0')
	}
	return n
}

func expandUserHomeOnly(cmd string) string {
	if strings.HasPrefix(cmd, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, cmd[2:])
		}
	}
	return cmd
}

func uniqueStrings(in []string) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}
