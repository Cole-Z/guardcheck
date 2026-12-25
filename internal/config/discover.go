package config

import (
	"fmt"
	"os"
	"path/filepath"
)

// DiscoverOptions controls config discovery.
type DiscoverOptions struct {
	ProjectDir string
	ConfigPath string
	Agent      Agent
}

// Discover finds guardrail configuration for the requested agent.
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
		if opts.Agent != "" && opts.Agent != AgentAuto && cfg.Agent != opts.Agent {
			// honor explicit agent override for rule modeling
			cfg.Agent = opts.Agent
		}
		return cfg, nil
	}

	agent := opts.Agent
	if agent == "" || agent == AgentAuto {
		claudePath := filepath.Join(project, ".claude", "settings.json")
		codexPath := filepath.Join(project, ".codex", "config.toml")
		_, cErr := os.Stat(claudePath)
		_, xErr := os.Stat(codexPath)
		switch {
		case cErr == nil && xErr == nil:
			return Config{}, fmt.Errorf("both Claude Code and Codex configs found; pass --agent claude|codex or --config <path>")
		case cErr == nil:
			agent = AgentClaude
		case xErr == nil:
			agent = AgentCodex
		default:
			// try user-level
			if _, err := DiscoverClaude(project); err == nil {
				agent = AgentClaude
			} else if _, err := DiscoverCodex(project); err == nil {
				agent = AgentCodex
			} else {
				return Config{}, fmt.Errorf("no Claude Code or Codex config found in %s (try --config or examples/)", project)
			}
		}
	}

	switch agent {
	case AgentClaude:
		return DiscoverClaude(project)
	case AgentCodex:
		return DiscoverCodex(project)
	default:
		return Config{}, fmt.Errorf("unsupported agent %q", agent)
	}
}
