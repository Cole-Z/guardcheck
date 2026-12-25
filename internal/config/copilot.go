package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type copilotHooksFile struct {
	Version int                           `json:"version"`
	Hooks   map[string][]copilotHookEntry `json:"hooks"`
	Model   string                        `json:"model"`
}

type copilotHookEntry struct {
	Type       string         `json:"type"`
	Bash       string         `json:"bash"`
	Command    string         `json:"command"`
	Exec       string         `json:"exec"`
	Args       []string       `json:"args"`
	Matcher    string         `json:"matcher"`
	Cwd        string         `json:"cwd"`
	TimeoutSec int            `json:"timeoutSec"`
	Timeout    int            `json:"timeout"` // alias
	Env        map[string]string `json:"env"`
}

type copilotSettings struct {
	Model string                        `json:"model"`
	Hooks map[string][]copilotHookEntry `json:"hooks"`
}

// ParseCopilotHooksFile reads a Copilot hooks JSON (version 1) or settings with hooks.
func ParseCopilotHooksFile(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	return ParseCopilotHooksBytes(path, data)
}

// ParseCopilotHooksBytes parses Copilot hook/settings JSON bytes.
func ParseCopilotHooksBytes(path string, data []byte) (Config, error) {
	var raw copilotHooksFile
	if err := json.Unmarshal(data, &raw); err != nil {
		return Config{}, fmt.Errorf("parse Copilot hooks %s: %w", path, err)
	}
	cfg := Config{
		Agent: AgentCopilot,
		Paths: []string{path},
		Raw:   map[string]string{path: string(data)},
	}
	if m := strings.TrimSpace(raw.Model); m != "" {
		cfg.Model = m
	}
	for event, entries := range raw.Hooks {
		for _, e := range entries {
			if e.Type != "" && !strings.EqualFold(e.Type, "command") {
				continue
			}
			cmd := firstNonEmpty(e.Command, e.Bash, e.Exec)
			if strings.TrimSpace(cmd) == "" {
				continue
			}
			spec := HookSpec{
				Event:        event,
				Matcher:      e.Matcher,
				Command:      expandUserHome(cmd),
				Bash:         e.Bash,
				Exec:         e.Exec,
				Args:         e.Args,
				Source:       path,
				PayloadStyle: PayloadCopilot,
			}
			secs := e.TimeoutSec
			if secs <= 0 {
				secs = e.Timeout
			}
			if secs > 0 {
				spec.Timeout = time.Duration(secs) * time.Second
			}
			cfg.Hooks = append(cfg.Hooks, spec)
		}
	}
	return cfg, nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// DiscoverCopilot finds project and optionally user Copilot hooks/settings.
func DiscoverCopilot(projectDir string, includeUser bool) (Config, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		home = ""
	}
	copilotHome := os.Getenv("COPILOT_HOME")
	if copilotHome == "" && home != "" {
		copilotHome = filepath.Join(home, ".copilot")
	}

	var projectPaths []string
	hooksDir := filepath.Join(projectDir, ".github", "hooks")
	if files, err := listJSONFiles(hooksDir); err == nil {
		projectPaths = append(projectPaths, files...)
	}
	projectPaths = append(projectPaths,
		filepath.Join(projectDir, ".github", "copilot", "settings.json"),
		filepath.Join(projectDir, ".github", "copilot", "settings.local.json"),
	)

	var userPaths []string
	if copilotHome != "" {
		if files, err := listJSONFiles(filepath.Join(copilotHome, "hooks")); err == nil {
			userPaths = append(userPaths, files...)
		}
		userPaths = append(userPaths, filepath.Join(copilotHome, "settings.json"))
	}

	projectFound := anyExists(projectPaths)
	candidates := append([]string{}, projectPaths...)
	if includeUser || !projectFound {
		candidates = append(candidates, userPaths...)
	}

	var merged Config
	merged.Agent = AgentCopilot
	merged.Raw = map[string]string{}
	found := false
	projectScope, userScope := false, false
	for _, path := range candidates {
		if _, err := os.Stat(path); err != nil {
			continue
		}
		cfg, err := ParseCopilotHooksFile(path)
		if err != nil {
			return Config{}, err
		}
		// Skip settings files that have no hooks and no model — not a harness signal alone.
		if len(cfg.Hooks) == 0 && cfg.Model == "" && !strings.Contains(filepath.ToSlash(path), "/hooks/") {
			continue
		}
		found = true
		if isUnder(path, projectDir) {
			projectScope = true
		} else {
			userScope = true
		}
		merged.Paths = append(merged.Paths, path)
		merged.Hooks = append(merged.Hooks, cfg.Hooks...)
		if merged.Model == "" && cfg.Model != "" {
			merged.Model = cfg.Model
		}
		for k, v := range cfg.Raw {
			merged.Raw[k] = v
		}
	}
	if !found {
		return Config{}, fmt.Errorf("no GitHub Copilot hooks/settings found under %s", projectDir)
	}
	merged.Scope = scopeLabel(projectScope, userScope)
	merged.Warnings = append(merged.Warnings, coverageWarnings(merged)...)
	return merged, nil
}
