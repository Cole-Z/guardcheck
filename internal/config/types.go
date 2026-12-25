// Package config discovers and parses Claude Code and Codex guardrail configs.
package config

import "time"

// Agent identifies a supported coding agent.
type Agent string

const (
	AgentClaude Agent = "claude"
	AgentCodex  Agent = "codex"
	AgentAuto   Agent = "auto"
)

// HookSpec describes one executable hook command.
type HookSpec struct {
	Event   string        `json:"event"`
	Matcher string        `json:"matcher"`
	Command string        `json:"command"`
	Timeout time.Duration `json:"timeout,omitempty"`
	Source  string        `json:"source"` // config file path
}

// Config is a normalized view of discovered guardrails.
type Config struct {
	Agent          Agent             `json:"agent"`
	Paths          []string          `json:"paths"`
	Hooks          []HookSpec        `json:"hooks"`
	DenyRules      []string          `json:"deny_rules"`
	AllowRules     []string          `json:"allow_rules"`
	ApprovalPolicy string            `json:"approval_policy,omitempty"`
	SandboxMode    string            `json:"sandbox_mode,omitempty"`
	Raw            map[string]string `json:"-"`
}

// HasHooks reports whether any executable hooks were found.
func (c Config) HasHooks() bool {
	return len(c.Hooks) > 0
}

// HasDenyRules reports whether static deny/permission rules exist.
func (c Config) HasDenyRules() bool {
	return len(c.DenyRules) > 0
}
