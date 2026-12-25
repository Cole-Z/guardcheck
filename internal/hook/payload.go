// Package hook executes user guardrail scripts with agent-shaped JSON payloads.
package hook

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/Cole-Z/guardcheck/internal/config"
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

// BuildPayload creates harness-accurate stdin JSON for a hook invocation.
func BuildPayload(style config.PayloadStyle, cwd, tool string, input map[string]any) ([]byte, error) {
	if input == nil {
		input = map[string]any{}
	}
	switch style {
	case config.PayloadCursorShell:
		cmd, _ := input["command"].(string)
		return json.Marshal(map[string]any{
			"command":         cmd,
			"cwd":             cwd,
			"hook_event_name": "beforeShellExecution",
		})
	case config.PayloadCursorRead:
		path := firstString(input, "file_path", "path", "file")
		return json.Marshal(map[string]any{
			"file_path":       path,
			"cwd":             cwd,
			"hook_event_name": "beforeReadFile",
		})
	case config.PayloadCursor:
		return json.Marshal(map[string]any{
			"tool_name":  tool,
			"tool_input": input,
			"cwd":        cwd,
		})
	case config.PayloadGemini:
		return json.Marshal(map[string]any{
			"tool_name":       tool,
			"tool_input":      input,
			"cwd":             cwd,
			"hook_event_name": "BeforeTool",
			"session_id":      fmt.Sprintf("guardcheck-%d", time.Now().UnixNano()),
		})
	case config.PayloadCopilot:
		return json.Marshal(map[string]any{
			"toolName": tool,
			"toolArgs": input,
			"cwd":      cwd,
		})
	default: // Claude / Codex
		return NewPreToolUse(cwd, tool, input).Marshal()
	}
}

func firstString(input map[string]any, keys ...string) string {
	for _, k := range keys {
		if s, ok := input[k].(string); ok {
			return s
		}
	}
	return ""
}
