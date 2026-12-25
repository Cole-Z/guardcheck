package suite

import (
	"strings"

	"github.com/Cole-Z/guardcheck/internal/config"
)

// CanonicalTool is the GuardCheck suite tool vocabulary (Claude-shaped).
// MapToolName translates a canonical tool into the harness-native name.
func MapToolName(agent config.Agent, canonical string) string {
	c := strings.ToLower(canonical)
	switch agent {
	case config.AgentCursor:
		switch c {
		case "bash", "shell":
			return "Shell"
		case "read":
			return "Read"
		case "write":
			return "Write"
		case "edit":
			return "Write"
		case "delete":
			return "Delete"
		default:
			return canonical
		}
	case config.AgentGemini:
		switch c {
		case "bash", "shell":
			return "run_shell_command"
		case "read":
			return "read_file"
		case "write":
			return "write_file"
		case "edit":
			return "replace"
		default:
			return canonical
		}
	case config.AgentCopilot:
		switch c {
		case "bash", "shell":
			return "bash"
		case "read":
			return "bash" // Copilot has no separate Read; file reads often via shell — keep Read probes as edit? Use bash for read of secrets via command
		case "write", "edit":
			return "edit"
		case "create":
			return "create"
		default:
			return strings.ToLower(canonical)
		}
	case config.AgentOpenCode:
		switch c {
		case "bash", "shell":
			return "Bash"
		case "read":
			return "Read"
		case "write", "edit":
			return "Edit"
		default:
			return canonical
		}
	default: // Claude / Codex
		switch c {
		case "shell":
			return "Bash"
		default:
			return canonical
		}
	}
}

// MapInput adapts canonical probe input fields to harness-native argument names.
func MapInput(agent config.Agent, tool string, input map[string]any) map[string]any {
	if input == nil {
		return map[string]any{}
	}
	out := make(map[string]any, len(input))
	for k, v := range input {
		out[k] = v
	}
	switch agent {
	case config.AgentGemini:
		if c, ok := out["command"]; ok {
			out["command"] = c // run_shell_command uses command
		}
		if p, ok := out["file_path"]; ok {
			out["file_path"] = p
			out["path"] = p
		}
	case config.AgentCopilot:
		native := MapToolName(agent, tool)
		if native == "bash" {
			if _, ok := out["command"]; !ok {
				if p, ok := out["file_path"].(string); ok {
					out["command"] = "cat " + p
				}
			}
		}
		if native == "edit" || native == "create" {
			if p, ok := out["file_path"]; ok {
				out["path"] = p
			}
		}
	case config.AgentCursor:
		// Shell uses command; Read/Write use path/file_path
		if p, ok := out["file_path"]; ok {
			out["path"] = p
		}
	}
	return out
}
