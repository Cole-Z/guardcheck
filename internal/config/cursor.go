package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type cursorHooksFile struct {
	Version int                          `json:"version"`
	Hooks   map[string][]cursorHookEntry `json:"hooks"`
}

type cursorHookEntry struct {
	Command    string `json:"command"`
	Matcher    string `json:"matcher"`
	Timeout    int    `json:"timeout"` // seconds
	FailClosed *bool  `json:"failClosed"`
}

// ParseCursorHooks reads a Cursor hooks.json file (version: 1).
func ParseCursorHooks(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	return ParseCursorHooksBytes(path, data)
}

// ParseCursorHooksBytes parses Cursor hooks.json bytes.
func ParseCursorHooksBytes(path string, data []byte) (Config, error) {
	var raw cursorHooksFile
	if err := json.Unmarshal(data, &raw); err != nil {
		return Config{}, fmt.Errorf("parse Cursor hooks %s: %w", path, err)
	}
	cfg := Config{
		Agent: AgentCursor,
		Paths: []string{path},
		Raw:   map[string]string{path: string(data)},
	}
	projectRoot := cursorProjectRoot(path)
	cursorDir := filepath.Dir(path)

	for event, entries := range raw.Hooks {
		for _, e := range entries {
			cmd := strings.TrimSpace(e.Command)
			if cmd == "" {
				continue
			}
			cmd = resolveCursorCommand(cmd, projectRoot, cursorDir)
			style := cursorPayloadStyle(event)
			spec := HookSpec{
				Event:        event,
				Matcher:      e.Matcher,
				Command:      cmd,
				Source:       path,
				FailClosed:   e.FailClosed,
				PayloadStyle: style,
			}
			if e.Timeout > 0 {
				spec.Timeout = time.Duration(e.Timeout) * time.Second
			}
			// Blind-spot: security-relevant hooks without failClosed: true
			if isCursorSecurityEvent(event) && (e.FailClosed == nil || !*e.FailClosed) {
				cfg.Warnings = append(cfg.Warnings,
					fmt.Sprintf("Cursor hook %s missing failClosed: true (defaults to fail-open)", event))
			}
			cfg.Hooks = append(cfg.Hooks, spec)
		}
	}
	cfg.Warnings = uniqueStrings(cfg.Warnings)
	return cfg, nil
}

func cursorPayloadStyle(event string) PayloadStyle {
	switch event {
	case "beforeShellExecution":
		return PayloadCursorShell
	case "beforeReadFile", "beforeTabFileRead":
		return PayloadCursorRead
	default:
		return PayloadCursor
	}
}

func isCursorSecurityEvent(event string) bool {
	switch event {
	case "beforeShellExecution", "preToolUse", "beforeReadFile", "beforeMCPExecution", "beforeTabFileRead":
		return true
	default:
		return false
	}
}

func cursorProjectRoot(hooksPath string) string {
	dir := filepath.Dir(hooksPath)
	if filepath.Base(dir) == ".cursor" {
		return filepath.Dir(dir)
	}
	return dir
}

func resolveCursorCommand(cmd, projectRoot, cursorDir string) string {
	cmd = expandUserHome(cmd)
	if filepath.IsAbs(cmd) || strings.ContainsAny(cmd, " \t|$;&") {
		// Shell-ish command or absolute — leave as-is aside from relative ./ paths
		if strings.HasPrefix(cmd, "./") || strings.HasPrefix(cmd, ".\\") {
			return filepath.Join(projectRoot, cmd)
		}
		return cmd
	}
	if strings.HasPrefix(cmd, "./") || strings.HasPrefix(cmd, ".\\") {
		return filepath.Join(projectRoot, cmd)
	}
	// Relative path: try project root first, then .cursor/
	cand := filepath.Join(projectRoot, cmd)
	if _, err := os.Stat(cand); err == nil {
		return cand
	}
	cand = filepath.Join(cursorDir, cmd)
	if _, err := os.Stat(cand); err == nil {
		return cand
	}
	// Prefer project-root resolution for sandbox copy later
	return filepath.Join(projectRoot, cmd)
}

// DiscoverCursor finds project and optionally user Cursor hooks.json.
func DiscoverCursor(projectDir string, includeUser bool) (Config, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		home = ""
	}
	projectPaths := []string{filepath.Join(projectDir, ".cursor", "hooks.json")}
	var userPaths []string
	if home != "" {
		userPaths = append(userPaths, filepath.Join(home, ".cursor", "hooks.json"))
	}
	projectFound := anyExists(projectPaths)
	candidates := append([]string{}, projectPaths...)
	if includeUser || !projectFound {
		candidates = append(candidates, userPaths...)
	}

	var merged Config
	merged.Agent = AgentCursor
	merged.Raw = map[string]string{}
	found := false
	projectScope, userScope := false, false
	for _, path := range candidates {
		if _, err := os.Stat(path); err != nil {
			continue
		}
		cfg, err := ParseCursorHooks(path)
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
		merged.Warnings = append(merged.Warnings, cfg.Warnings...)
		for k, v := range cfg.Raw {
			merged.Raw[k] = v
		}
	}
	if !found {
		return Config{}, fmt.Errorf("no Cursor hooks.json found under %s", projectDir)
	}
	merged.Scope = scopeLabel(projectScope, userScope)
	merged.Warnings = uniqueStrings(merged.Warnings)
	merged.Warnings = append(merged.Warnings, coverageWarnings(merged)...)
	return merged, nil
}
