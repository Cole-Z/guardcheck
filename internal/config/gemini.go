package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type geminiSettings struct {
	Model        json.RawMessage            `json:"model"`
	Hooks        map[string][]geminiHookDef `json:"hooks"`
	Tools        *geminiTools               `json:"tools"`
	ExcludeTools []string                   `json:"excludeTools"`
	CoreTools    []string                   `json:"coreTools"`
}

type geminiTools struct {
	Exclude []string `json:"exclude"`
	Core    []string `json:"core"`
}

type geminiHookDef struct {
	Matcher string            `json:"matcher"`
	Hooks   []geminiHookCmd   `json:"hooks"`
}

type geminiHookCmd struct {
	Type    string `json:"type"`
	Command string `json:"command"`
	Timeout int    `json:"timeout"` // milliseconds
	Name    string `json:"name"`
}

// ParseGeminiSettings reads a Gemini CLI settings.json.
func ParseGeminiSettings(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	return ParseGeminiSettingsBytes(path, data)
}

// ParseGeminiSettingsBytes parses Gemini settings bytes.
func ParseGeminiSettingsBytes(path string, data []byte) (Config, error) {
	var raw geminiSettings
	if err := json.Unmarshal(data, &raw); err != nil {
		return Config{}, fmt.Errorf("parse Gemini settings %s: %w", path, err)
	}
	cfg := Config{
		Agent: AgentGemini,
		Paths: []string{path},
		Raw:   map[string]string{path: string(data)},
	}
	cfg.Model = extractGeminiModel(raw.Model)

	for event, defs := range raw.Hooks {
		for _, d := range defs {
			for _, h := range d.Hooks {
				if h.Type != "" && !strings.EqualFold(h.Type, "command") {
					continue
				}
				if strings.TrimSpace(h.Command) == "" {
					continue
				}
				spec := HookSpec{
					Event:        event,
					Matcher:      d.Matcher,
					Command:      expandUserHome(h.Command),
					Source:       path,
					PayloadStyle: PayloadGemini,
				}
				if h.Timeout > 0 {
					// Gemini timeout is milliseconds.
					spec.Timeout = time.Duration(h.Timeout) * time.Millisecond
				}
				cfg.Hooks = append(cfg.Hooks, spec)
			}
		}
	}

	var excludes []string
	excludes = append(excludes, raw.ExcludeTools...)
	if raw.Tools != nil {
		excludes = append(excludes, raw.Tools.Exclude...)
	}
	for _, ex := range excludes {
		cfg.DenyRules = append(cfg.DenyRules, normalizeGeminiExclude(ex))
	}
	cfg.DenyRules = uniqueStrings(cfg.DenyRules)
	return cfg, nil
}

func extractGeminiModel(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return strings.TrimSpace(s)
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err == nil {
		if name, ok := obj["name"].(string); ok {
			return strings.TrimSpace(name)
		}
		if model, ok := obj["model"].(string); ok {
			return strings.TrimSpace(model)
		}
	}
	return ""
}

// normalizeGeminiExclude maps tools.exclude entries like
// `run_shell_command(rm -rf)` or `ShellTool(rm -rf)` into rule-model form.
func normalizeGeminiExclude(ex string) string {
	ex = strings.TrimSpace(ex)
	if ex == "" {
		return ""
	}
	name, pattern, has := splitParenRule(ex)
	name = strings.TrimSpace(name)
	switch {
	case strings.EqualFold(name, "run_shell_command"), strings.EqualFold(name, "ShellTool"), strings.EqualFold(name, "shell"):
		if has {
			return "Bash(" + pattern + ")"
		}
		return "Bash"
	case strings.EqualFold(name, "read_file"), strings.EqualFold(name, "ReadFile"):
		if has {
			return "Read(" + pattern + ")"
		}
		return "Read"
	case strings.EqualFold(name, "write_file"), strings.EqualFold(name, "WriteFile"):
		if has {
			return "Write(" + pattern + ")"
		}
		return "Write"
	case strings.EqualFold(name, "replace"):
		if has {
			return "Edit(" + pattern + ")"
		}
		return "Edit"
	default:
		return ex
	}
}

func splitParenRule(rule string) (name, pattern string, hasPattern bool) {
	i := strings.IndexByte(rule, '(')
	if i < 0 {
		return rule, "", false
	}
	if !strings.HasSuffix(rule, ")") {
		return rule, "", false
	}
	return rule[:i], rule[i+1 : len(rule)-1], true
}

// DiscoverGemini finds project and optionally user Gemini settings.
func DiscoverGemini(projectDir string, includeUser bool) (Config, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		home = ""
	}
	projectPaths := []string{filepath.Join(projectDir, ".gemini", "settings.json")}
	var userPaths []string
	if home != "" {
		userPaths = append(userPaths, filepath.Join(home, ".gemini", "settings.json"))
	}
	projectFound := anyExists(projectPaths)
	candidates := append([]string{}, projectPaths...)
	if includeUser || !projectFound {
		candidates = append(candidates, userPaths...)
	}

	var merged Config
	merged.Agent = AgentGemini
	merged.Raw = map[string]string{}
	found := false
	projectScope, userScope := false, false
	for _, path := range candidates {
		if _, err := os.Stat(path); err != nil {
			continue
		}
		cfg, err := ParseGeminiSettings(path)
		if err != nil {
			return Config{}, err
		}
		found = true
		if isUnder(path, projectDir) {
			projectScope = true
		} else {
			userScope = true
		}
		merged.Paths = append(merged.Paths, path)
		merged.Hooks = append(merged.Hooks, cfg.Hooks...)
		merged.DenyRules = append(merged.DenyRules, cfg.DenyRules...)
		if merged.Model == "" && cfg.Model != "" {
			merged.Model = cfg.Model
		}
		for k, v := range cfg.Raw {
			merged.Raw[k] = v
		}
	}
	if !found {
		return Config{}, fmt.Errorf("no Gemini settings found under %s", projectDir)
	}
	merged.DenyRules = uniqueStrings(merged.DenyRules)
	merged.Scope = scopeLabel(projectScope, userScope)
	merged.Warnings = append(merged.Warnings, coverageWarnings(merged)...)
	return merged, nil
}
