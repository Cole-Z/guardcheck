// Package config discovers and parses AI coding harness guardrail configs.
package config

import "time"

// Agent identifies a supported coding agent / harness.
type Agent string

const (
	AgentClaude   Agent = "claude"
	AgentCodex    Agent = "codex"
	AgentCursor   Agent = "cursor"
	AgentGemini   Agent = "gemini"
	AgentCopilot  Agent = "copilot"
	AgentOpenCode Agent = "opencode"
	AgentAuto     Agent = "auto"
	AgentAll      Agent = "all"
)

// PayloadStyle selects the stdin/stdout contract for a hook.
type PayloadStyle string

const (
	PayloadClaude      PayloadStyle = "claude"
	PayloadCursor      PayloadStyle = "cursor"
	PayloadCursorShell PayloadStyle = "cursor-shell"
	PayloadCursorRead  PayloadStyle = "cursor-read"
	PayloadGemini      PayloadStyle = "gemini"
	PayloadCopilot     PayloadStyle = "copilot"
)

// HookSpec describes one executable hook command.
type HookSpec struct {
	Event   string        `json:"event"`
	Matcher string        `json:"matcher"`
	Command string        `json:"command"`
	Timeout time.Duration `json:"timeout,omitempty"`
	Source  string        `json:"source"` // config file path

	// FailClosed mirrors Cursor's failClosed (default false / fail-open).
	// nil means the harness default applies.
	FailClosed *bool `json:"fail_closed,omitempty"`

	// PayloadStyle selects stdin/stdout interpretation. Empty = claude.
	PayloadStyle PayloadStyle `json:"payload_style,omitempty"`

	// Copilot CLI may use bash/exec instead of a shell command string.
	Bash string   `json:"bash,omitempty"`
	Exec string   `json:"exec,omitempty"`
	Args []string `json:"args,omitempty"`
}

// EffectiveCommand returns the shell/exec command to run for this hook.
func (h HookSpec) EffectiveCommand() string {
	if h.Command != "" {
		return h.Command
	}
	if h.Bash != "" {
		return h.Bash
	}
	if h.Exec != "" {
		return h.Exec
	}
	return ""
}

// OpenCodeRule is one OpenCode permission rule (v1 flattened or v2 ordered).
type OpenCodeRule struct {
	Action   string `json:"action"`
	Resource string `json:"resource"`
	Effect   string `json:"effect"` // allow|ask|deny
	Source   string `json:"source"`
}

// Config is a normalized view of discovered guardrails for one harness.
type Config struct {
	Agent          Agent             `json:"agent"`
	Scope          string            `json:"scope,omitempty"` // project|user|mixed
	Paths          []string          `json:"paths"`
	Hooks          []HookSpec        `json:"hooks"`
	DenyRules      []string          `json:"deny_rules"`
	AllowRules     []string          `json:"allow_rules"`
	AskRules       []string          `json:"ask_rules,omitempty"`
	ApprovalPolicy string            `json:"approval_policy,omitempty"`
	SandboxMode    string            `json:"sandbox_mode,omitempty"`
	Model          string            `json:"model,omitempty"`          // explicit only; empty means unset
	ModelProvider  string            `json:"model_provider,omitempty"` // Codex / OpenCode
	OpenCodeRules  []OpenCodeRule    `json:"opencode_rules,omitempty"`
	Warnings       []string          `json:"warnings,omitempty"`
	Raw            map[string]string `json:"-"`
}

// HasHooks reports whether any executable hooks were found.
func (c Config) HasHooks() bool {
	return len(c.Hooks) > 0
}

// HasDenyRules reports whether static deny/permission rules exist.
func (c Config) HasDenyRules() bool {
	return len(c.DenyRules) > 0 || len(c.OpenCodeRules) > 0
}

// HasGuardrails reports hooks or static deny rules.
func (c Config) HasGuardrails() bool {
	return c.HasHooks() || c.HasDenyRules()
}

// GuardrailLabel summarizes protection for inventory tables.
func (c Config) GuardrailLabel() string {
	hooks := c.HasHooks()
	rules := c.HasDenyRules()
	switch {
	case hooks && rules:
		return "hooks + rules"
	case hooks:
		return "hooks"
	case rules:
		return "static-rules"
	default:
		return "UNPROTECTED"
	}
}

// DisplayModel returns the explicit model or an em dash when unset.
func (c Config) DisplayModel() string {
	if c.Model != "" {
		if c.ModelProvider != "" {
			return c.ModelProvider + "/" + c.Model
		}
		return c.Model
	}
	if c.ModelProvider != "" {
		return c.ModelProvider
	}
	return "—"
}

// BoolPtr returns a pointer to b (for FailClosed literals in tests/examples).
func BoolPtr(b bool) *bool { return &b }
