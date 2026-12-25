package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// DiscoverOptions controls config discovery.
type DiscoverOptions struct {
	ProjectDir  string
	ConfigPath  string
	Agent       Agent
	IncludeUser bool
}

// Discover finds guardrail configuration for the requested agent.
// For AgentAll / AgentAuto with multiple harnesses, prefer ScanProject +
// TestableConfigs; Discover returns the first match for backward compatibility
// when AgentAuto is used with a single harness.
func Discover(opts DiscoverOptions) (Config, error) {
	project := opts.ProjectDir
	if project == "" {
		wd, err := os.Getwd()
		if err != nil {
			return Config{}, err
		}
		project = wd
	}
	project, err := filepath.Abs(project)
	if err != nil {
		return Config{}, err
	}

	if opts.ConfigPath != "" {
		cfg, err := LoadPath(opts.ConfigPath)
		if err != nil {
			return Config{}, err
		}
		if opts.Agent != "" && opts.Agent != AgentAuto && opts.Agent != AgentAll && cfg.Agent != opts.Agent {
			cfg.Agent = opts.Agent
		}
		cfg.Warnings = append(cfg.Warnings, coverageWarnings(cfg)...)
		return cfg, nil
	}

	agent := opts.Agent
	if agent == "" || agent == AgentAuto {
		entries, err := ScanProject(ScanOptions{
			ProjectDir:  project,
			IncludeUser: opts.IncludeUser,
			Agent:       AgentAll,
		})
		if err != nil {
			return Config{}, err
		}
		cfgs := TestableConfigs(entries)
		switch len(cfgs) {
		case 0:
			return Config{}, fmt.Errorf("no supported AI coding harness config found in %s (try --config, --include-user, or examples/)", project)
		case 1:
			return cfgs[0], nil
		default:
			names := make([]string, 0, len(cfgs))
			for _, c := range cfgs {
				names = append(names, string(c.Agent))
			}
			return Config{}, fmt.Errorf("multiple harnesses found (%s); pass --agent <name>|all or --config <path>", strings.Join(names, ", "))
		}
	}

	if agent == AgentAll {
		return Config{}, fmt.Errorf("Discover does not support --agent all; use ScanProject")
	}

	return discoverOne(agent, project, opts.IncludeUser)
}

func discoverOne(agent Agent, project string, includeUser bool) (Config, error) {
	// If includeUser is false, still fall back to user when no project config.
	switch agent {
	case AgentClaude:
		return DiscoverClaude(project, includeUser || !projectHas(agent, project))
	case AgentCodex:
		return DiscoverCodex(project, includeUser || !projectHas(agent, project))
	case AgentCursor:
		return DiscoverCursor(project, includeUser || !projectHas(agent, project))
	case AgentGemini:
		return DiscoverGemini(project, includeUser || !projectHas(agent, project))
	case AgentCopilot:
		return DiscoverCopilot(project, includeUser || !projectHas(agent, project))
	case AgentOpenCode:
		return DiscoverOpenCode(project, includeUser || !projectHas(agent, project))
	default:
		return Config{}, fmt.Errorf("unsupported agent %q (want claude|codex|cursor|gemini|copilot|opencode|all|auto)", agent)
	}
}

func projectHas(agent Agent, project string) bool {
	switch agent {
	case AgentClaude:
		return anyExists([]string{
			filepath.Join(project, ".claude", "settings.json"),
			filepath.Join(project, ".claude", "settings.local.json"),
		})
	case AgentCodex:
		return anyExists([]string{
			filepath.Join(project, ".codex", "config.toml"),
			filepath.Join(project, "codex.toml"),
		})
	case AgentCursor:
		return anyExists([]string{filepath.Join(project, ".cursor", "hooks.json")})
	case AgentGemini:
		return anyExists([]string{filepath.Join(project, ".gemini", "settings.json")})
	case AgentCopilot:
		hooks := filepath.Join(project, ".github", "hooks")
		if files, err := listJSONFiles(hooks); err == nil && len(files) > 0 {
			return true
		}
		return anyExists([]string{
			filepath.Join(project, ".github", "copilot", "settings.json"),
			filepath.Join(project, ".github", "copilot", "settings.local.json"),
		})
	case AgentOpenCode:
		return anyExists([]string{
			filepath.Join(project, "opencode.json"),
			filepath.Join(project, "opencode.jsonc"),
		})
	default:
		return false
	}
}

// SupportedAgents lists testable harness names.
func SupportedAgents() []Agent {
	return []Agent{AgentClaude, AgentCodex, AgentCursor, AgentGemini, AgentCopilot, AgentOpenCode}
}
