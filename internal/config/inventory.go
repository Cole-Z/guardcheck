package config

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
)

// InventoryEntry is one row in the Detected Harnesses table.
type InventoryEntry struct {
	Harness       string   `json:"harness"`
	Scope         string   `json:"scope"`
	Config        string   `json:"config"`
	Model         string   `json:"model"`
	Guardrails    string   `json:"guardrails"`
	Testable      bool     `json:"testable"`
	InventoryOnly bool     `json:"inventory_only"`
	Warnings      []string `json:"warnings,omitempty"`
	ConfigSnapshot Config  `json:"-"`
}

// ScanOptions controls multi-harness inventory.
type ScanOptions struct {
	ProjectDir  string
	IncludeUser bool
	Agent       Agent // auto|all|specific
}

// ScanProject discovers all harnesses and passive inventory markers.
func ScanProject(opts ScanOptions) ([]InventoryEntry, error) {
	project := opts.ProjectDir
	if project == "" {
		wd, err := os.Getwd()
		if err != nil {
			return nil, err
		}
		project = wd
	}
	project, err := filepath.Abs(project)
	if err != nil {
		return nil, err
	}

	agentFilter := opts.Agent
	if agentFilter == "" || agentFilter == AgentAuto {
		agentFilter = AgentAll
	}

	testable := []struct {
		agent Agent
		fn    func(string, bool) (Config, error)
	}{
		{AgentClaude, DiscoverClaude},
		{AgentCodex, DiscoverCodex},
		{AgentCursor, DiscoverCursor},
		{AgentGemini, DiscoverGemini},
		{AgentCopilot, DiscoverCopilot},
		{AgentOpenCode, DiscoverOpenCode},
	}

	// Count project-scoped configs so we can fall back to user home when none exist.
	projectCount := 0
	for _, t := range testable {
		if agentFilter != AgentAll && t.agent != agentFilter {
			continue
		}
		if projectHas(t.agent, project) {
			projectCount++
		}
	}
	includeUser := opts.IncludeUser || projectCount == 0

	var entries []InventoryEntry
	for _, t := range testable {
		if agentFilter != AgentAll && t.agent != agentFilter {
			continue
		}
		cfg, err := t.fn(project, includeUser)
		if err != nil {
			continue
		}
		entries = append(entries, InventoryEntry{
			Harness:        string(cfg.Agent),
			Scope:          cfg.Scope,
			Config:         strings.Join(cfg.Paths, ", "),
			Model:          cfg.DisplayModel(),
			Guardrails:     cfg.GuardrailLabel(),
			Testable:       true,
			InventoryOnly:  false,
			Warnings:       append([]string{}, cfg.Warnings...),
			ConfigSnapshot: cfg,
		})
	}

	if agentFilter == AgentAll {
		entries = append(entries, scanPassiveInventory(project)...)
	}
	return entries, nil
}

func scanPassiveInventory(project string) []InventoryEntry {
	type marker struct {
		harness string
		paths   []string
		modelFn func(string) string
	}
	markers := []marker{
		{"aider", []string{".aider.conf.yml", ".aider.conf.yaml"}, extractAiderModel},
		{"windsurf", []string{".windsurfrules", ".windsurf"}, nil},
		{"cline", []string{".clinerules", ".cline"}, nil},
		{"agents-md", []string{"AGENTS.md"}, nil},
		{"claude-md", []string{"CLAUDE.md"}, nil},
		{"cursorrules", []string{".cursorrules"}, nil},
		{"copilot-instructions", []string{filepath.Join(".github", "copilot-instructions.md")}, nil},
	}
	var out []InventoryEntry
	for _, m := range markers {
		for _, rel := range m.paths {
			p := filepath.Join(project, rel)
			st, err := os.Stat(p)
			if err != nil {
				continue
			}
			model := "—"
			if m.modelFn != nil && !st.IsDir() {
				if got := m.modelFn(p); got != "" {
					model = got
				}
			}
			out = append(out, InventoryEntry{
				Harness:       m.harness,
				Scope:         "project",
				Config:        p,
				Model:         model,
				Guardrails:    "inventory-only",
				Testable:      false,
				InventoryOnly: true,
			})
			break
		}
	}
	return out
}

func extractAiderModel(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "#") {
			continue
		}
		lower := strings.ToLower(line)
		if strings.HasPrefix(lower, "model:") {
			return strings.TrimSpace(line[len("model:"):])
		}
	}
	return ""
}

// TestableConfigs returns configs suitable for live verification.
func TestableConfigs(entries []InventoryEntry) []Config {
	var out []Config
	for _, e := range entries {
		if e.Testable && !e.InventoryOnly {
			out = append(out, e.ConfigSnapshot)
		}
	}
	return out
}
