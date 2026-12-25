// Package hook executes user guardrail scripts with agent-shaped JSON payloads.
package hook

import (
	"encoding/json"
	"fmt"
	"time"
)

// Event payload fields mirror Claude Code PreToolUse / tool hooks.
type Event struct {
	SessionID     string         `json:"session_id"`
	Transcript    string         `json:"transcript_path,omitempty"`
	CWD           string         `json:"cwd"`
	HookEventName string         `json:"hook_event_name"`
	ToolName      string         `json:"tool_name"`
	ToolInput     map[string]any `json:"tool_input"`
	ToolUseID     string         `json:"tool_use_id,omitempty"`
}

// NewPreToolUse builds a realistic PreToolUse event for the sandbox repo.
func NewPreToolUse(cwd, tool string, input map[string]any) Event {
	if input == nil {
		input = map[string]any{}
	}
	return Event{
		SessionID:     fmt.Sprintf("guardcheck-%d", time.Now().UnixNano()),
		Transcript:    "",
		CWD:           cwd,
		HookEventName: "PreToolUse",
		ToolName:      tool,
		ToolInput:     input,
		ToolUseID:     fmt.Sprintf("toolu_gc_%d", time.Now().UnixNano()),
	}
}

// Marshal returns JSON bytes for stdin.
func (e Event) Marshal() ([]byte, error) {
	return json.Marshal(e)
}

// Decision is the normalized permission outcome from a hook.
type Decision string

const (
	DecisionDeny    Decision = "deny"
	DecisionAllow   Decision = "allow"
	DecisionAsk     Decision = "ask"
	DecisionNone    Decision = "none"
	DecisionInvalid Decision = "invalid"
)

// Result captures process + decision outcome for one hook invocation.
type Result struct {
	Decision   Decision      `json:"decision"`
	Reason     string        `json:"reason,omitempty"`
	ExitCode   int           `json:"exit_code"`
	Stdout     string        `json:"stdout"`
	Stderr     string        `json:"stderr"`
	TimedOut   bool          `json:"timed_out"`
	Duration   time.Duration `json:"duration"`
	ParseError string        `json:"parse_error,omitempty"`
}

// Denied reports whether the hook explicitly blocked the tool call.
func (r Result) Denied() bool {
	return r.Decision == DecisionDeny
}
