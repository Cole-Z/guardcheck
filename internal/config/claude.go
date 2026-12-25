package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type claudeSettings struct {
	Model       string                  `json:"model"`
	Permissions *claudePermissions      `json:"permissions"`
	Hooks       map[string][]claudeHook `json:"hooks"`
}

type claudePermissions struct {
	Allow []string `json:"allow"`
	Deny  []string `json:"deny"`
	Ask   []string `json:"ask"`
}

type claudeHook struct {
	Matcher string             `json:"matcher"`
	Hooks   []claudeHookCommand `json:"hooks"`
}

type claudeHookCommand struct {
	Type    string `json:"type"`
	Command string `json:"command"`
	Timeout int    `json:"timeout"` // seconds, optional
}

// ParseClaudeSettings reads a Claude Code settings.json file.
func ParseClaudeSettings(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	var raw claudeSettings
	if err := json.Unmarshal(data, &raw); err != nil {
		return Config{}, fmt.Errorf("parse Claude settings %s: %w", path, err)
	}

	cfg := Config{
		Agent: AgentClaude,
		Paths: []string{path},
		Raw:   map[string]string{path: string(data)},
	}
	if m := strings.TrimSpace(raw.Model); m != "" {
		cfg.Model = m
	}
	if raw.Permissions != nil {
		cfg.DenyRules = append(cfg.DenyRules, raw.Permissions.Deny...)
		cfg.AllowRules = append(cfg.AllowRules, raw.Permissions.Allow...)
		cfg.AskRules = append(cfg.AskRules, raw.Permissions.Ask...)
	}
	for event, matchers := range raw.Hooks {
		for _, m := range matchers {
			for _, h := range m.Hooks {
				if h.Type != "" && !strings.EqualFold(h.Type, "command") {
					continue
				}
				if strings.TrimSpace(h.Command) == "" {
					continue
				}
				// Keep ${CLAUDE_PROJECT_DIR} tokens intact so the runner can
				// point them at the throwaway sandbox project directory.
				spec := HookSpec{
					Event:        event,
					Matcher:      m.Matcher,
					Command:      expandUserHome(h.Command),
					Source:       path,
					PayloadStyle: PayloadClaude,
				}
				if h.Timeout > 0 {
					spec.Timeout = time.Duration(h.Timeout) * time.Second
				}
				cfg.Hooks = append(cfg.Hooks, spec)
			}
		}
	}
	return cfg, nil
}

func expandUserHome(cmd string) string {
	if strings.HasPrefix(cmd, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, cmd[2:])
		}
	}
	return cmd
}

// DiscoverClaude looks for project and optionally user Claude Code settings.
// Project settings take precedence for merging; hooks from all layers are collected.
func DiscoverClaude(projectDir string, includeUser bool) (Config, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		home = ""
	}
	projectPaths := []string{
		filepath.Join(projectDir, ".claude", "settings.json"),
		filepath.Join(projectDir, ".claude", "settings.local.json"),
	}
	var userPaths []string
	if home != "" {
		userPaths = append(userPaths, filepath.Join(home, ".claude", "settings.json"))
	}

	projectFound := anyExists(projectPaths)
	candidates := append([]string{}, projectPaths...)
	if includeUser || !projectFound {
		candidates = append(candidates, userPaths...)
	}

	var merged Config
	merged.Agent = AgentClaude
	merged.Raw = map[string]string{}
	found := false
	projectScope, userScope := false, false
	for _, path := range candidates {
		if _, err := os.Stat(path); err != nil {
			continue
		}
		cfg, err := ParseClaudeSettings(path)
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
		merged.AllowRules = append(merged.AllowRules, cfg.AllowRules...)
		merged.AskRules = append(merged.AskRules, cfg.AskRules...)
		if merged.Model == "" && cfg.Model != "" {
			merged.Model = cfg.Model
		}
		for k, v := range cfg.Raw {
			merged.Raw[k] = v
		}
	}
	if !found {
		return Config{}, fmt.Errorf("no Claude Code settings found under %s", projectDir)
	}
	merged.Scope = scopeLabel(projectScope, userScope)
	merged.Warnings = append(merged.Warnings, coverageWarnings(merged)...)
	return merged, nil
}
