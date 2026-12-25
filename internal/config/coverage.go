package config

import (
	"strings"
)

// coverageWarnings reports blind spots for a discovered harness config.
func coverageWarnings(cfg Config) []string {
	var out []string
	if !cfg.HasGuardrails() {
		out = append(out, string(cfg.Agent)+": detected but UNPROTECTED (no hooks or static deny rules)")
		return out
	}

	shell, read, write := false, false, false
	for _, h := range cfg.Hooks {
		if !isSecurityHookEvent(cfg.Agent, h.Event) {
			continue
		}
		m := strings.ToLower(h.Matcher)
		ev := strings.ToLower(h.Event)
		switch {
		case ev == "beforeshellexecution" || matchShell(m) || m == "" || m == "*":
			shell = true
		}
		if matchRead(m) || ev == "beforereadfile" || m == "" || m == "*" {
			read = true
		}
		if matchWrite(m) || m == "" || m == "*" {
			write = true
		}
	}
	for _, rule := range cfg.DenyRules {
		name, _, _ := splitParenRule(rule)
		switch {
		case matchShell(name) || strings.EqualFold(name, "Bash"):
			shell = true
		case matchRead(name):
			read = true
		case matchWrite(name):
			write = true
		}
	}
	for _, r := range cfg.OpenCodeRules {
		if strings.EqualFold(r.Effect, "deny") || strings.EqualFold(r.Effect, "ask") {
			switch strings.ToLower(r.Action) {
			case "shell", "bash":
				shell = true
			case "read":
				read = true
			case "edit", "write", "external_directory":
				write = true
			}
		}
	}

	if shell && !read && !write {
		out = append(out, string(cfg.Agent)+": shell/bash guardrails present but no Read/Write file protection")
	} else if shell && !read {
		out = append(out, string(cfg.Agent)+": shell guardrails present but no Read protection")
	} else if shell && !write {
		out = append(out, string(cfg.Agent)+": shell guardrails present but no Write/Edit protection")
	} else if !shell && (read || write) {
		out = append(out, string(cfg.Agent)+": file guardrails present but no Shell/Bash protection")
	}
	return out
}

func isSecurityHookEvent(agent Agent, event string) bool {
	ev := strings.ToLower(event)
	switch agent {
	case AgentCursor:
		switch ev {
		case "beforeshellexecution", "pretooluse", "beforereadfile", "beforemcpexecution":
			return true
		}
	case AgentGemini:
		return ev == "beforetool"
	case AgentCopilot:
		return ev == "pretooluse"
	default:
		return ev == "pretooluse" || ev == ""
	}
	return false
}

func matchShell(m string) bool {
	m = strings.ToLower(m)
	return strings.Contains(m, "bash") || strings.Contains(m, "shell") ||
		strings.Contains(m, "run_shell") || m == "powershell"
}

func matchRead(m string) bool {
	m = strings.ToLower(m)
	return m == "read" || strings.HasPrefix(m, "read") || strings.Contains(m, "read_file")
}

func matchWrite(m string) bool {
	m = strings.ToLower(m)
	return strings.Contains(m, "write") || strings.Contains(m, "edit") ||
		strings.Contains(m, "create") || strings.Contains(m, "delete") ||
		strings.Contains(m, "replace")
}
