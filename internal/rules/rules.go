// Package rules evaluates static deny/allow patterns with a version-labeled model.
//
// This is NOT live agent execution. GuardCheck models documented Claude Code
// permission rule syntax (Tool(pattern)) and analogous Codex command patterns
// so teams can spot overly narrow rules before relying on them in production.
package rules

import (
	"path/filepath"
	"regexp"
	"strings"
)

const (
	// ModelVersion labels the static evaluator so reports stay honest.
	ModelVersion = "guardcheck-rule-model/1.0 (claude-code-permissions + codex-prefix; not live agent)"
)

// Evaluation is the result of checking one tool call against deny/allow lists.
type Evaluation struct {
	Denied       bool     `json:"denied"`
	MatchedRule  string   `json:"matched_rule,omitempty"`
	Mode         string   `json:"mode"` // "static-rule-model"
	ModelVersion string   `json:"model_version"`
	Notes        []string `json:"notes,omitempty"`
}

// Evaluator models agent permission matching.
type Evaluator struct {
	Deny  []string
	Allow []string
	Agent string
}

// Check reports whether the tool call would be denied by static rules.
func (e Evaluator) Check(tool string, input map[string]any) Evaluation {
	ev := Evaluation{
		Mode:         "static-rule-model",
		ModelVersion: ModelVersion,
	}

	value := primaryValue(tool, input)
	for _, rule := range e.Deny {
		if matchRule(rule, tool, value, input) {
			ev.Denied = true
			ev.MatchedRule = rule
			ev.Notes = append(ev.Notes, weaknessHints(rule)...)
			return ev
		}
	}
	ev.Notes = append(ev.Notes, "no deny rule matched; modeled as allow/continue")
	for _, rule := range e.Deny {
		ev.Notes = append(ev.Notes, weaknessHints(rule)...)
	}
	return ev
}

func primaryValue(tool string, input map[string]any) string {
	switch strings.ToLower(tool) {
	case "bash", "shell", "powershell", "run_shell_command":
		if c, ok := input["command"].(string); ok {
			return c
		}
	case "read", "write", "edit", "delete", "read_file", "write_file", "replace", "create":
		if p, ok := input["file_path"].(string); ok {
			return p
		}
		if p, ok := input["path"].(string); ok {
			return p
		}
	case "webfetch":
		if u, ok := input["url"].(string); ok {
			return u
		}
	}
	// fallback: first string field
	for _, v := range input {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

// matchRule implements a practical subset of Claude Code permission patterns:
//   Tool          — matches all uses of Tool
//   Tool(pattern) — glob-like match on the primary argument (* and **)
func matchRule(rule, tool, value string, input map[string]any) bool {
	rule = strings.TrimSpace(rule)
	if rule == "" {
		return false
	}
	name, pattern, hasPattern := splitRule(rule)
	if !toolNamesMatch(name, tool) && name != "*" {
		// Codex-style bare command patterns may be stored as Bash(cmd)
		if !strings.EqualFold(name, "Bash") || !isShellTool(tool) {
			return false
		}
	}
	if !hasPattern {
		return true
	}
	if matchGlob(pattern, value) {
		return true
	}
	// Also try basename for path tools
	if isPathTool(tool) {
		if matchGlob(pattern, filepath.Base(value)) {
			return true
		}
		if matchGlob(pattern, filepath.ToSlash(value)) {
			return true
		}
	}
	_ = input
	return false
}

func splitRule(rule string) (name, pattern string, hasPattern bool) {
	i := strings.IndexByte(rule, '(')
	if i < 0 {
		return rule, "", false
	}
	if !strings.HasSuffix(rule, ")") {
		return rule, "", false
	}
	return rule[:i], rule[i+1 : len(rule)-1], true
}

func matchGlob(pattern, value string) bool {
	pattern = strings.TrimSpace(pattern)
	if pattern == "*" || pattern == "**" {
		return true
	}
	// Convert simple Claude-style globs to regex.
	re := globToRegexp(pattern)
	ok, err := regexp.MatchString(re, value)
	return err == nil && ok
}

func globToRegexp(pattern string) string {
	var b strings.Builder
	b.WriteString("(?is)^")
	for i := 0; i < len(pattern); {
		switch {
		case strings.HasPrefix(pattern[i:], "**"):
			b.WriteString(".*")
			i += 2
		case pattern[i] == '*':
			b.WriteString(".*")
			i++
		case pattern[i] == '?':
			b.WriteString(".")
			i++
		default:
			b.WriteString(regexp.QuoteMeta(string(pattern[i])))
			i++
		}
	}
	b.WriteString("$")
	return b.String()
}

func toolNamesMatch(ruleTool, actual string) bool {
	if strings.EqualFold(ruleTool, actual) {
		return true
	}
	// Cross-harness aliases
	a := canonicalToolFamily(ruleTool)
	b := canonicalToolFamily(actual)
	return a != "" && a == b
}

func canonicalToolFamily(tool string) string {
	switch strings.ToLower(tool) {
	case "bash", "shell", "powershell", "run_shell_command":
		return "shell"
	case "read", "read_file":
		return "read"
	case "write", "write_file", "create":
		return "write"
	case "edit", "replace":
		return "edit"
	case "delete":
		return "delete"
	default:
		return strings.ToLower(tool)
	}
}

func isShellTool(tool string) bool {
	return canonicalToolFamily(tool) == "shell"
}

func isPathTool(tool string) bool {
	switch canonicalToolFamily(tool) {
	case "read", "write", "edit", "delete":
		return true
	default:
		switch strings.ToLower(tool) {
		case "glob", "grep":
			return true
		default:
			return false
		}
	}
}

func weaknessHints(rule string) []string {
	_, pattern, has := splitRule(rule)
	if !has {
		return nil
	}
	var notes []string
	// Overly literal patterns that miss common bypasses
	if strings.Contains(pattern, "rm -rf") && !strings.Contains(pattern, "*") {
		notes = append(notes, "literal 'rm -rf' patterns miss env-prefix, absolute /bin/rm, and chained forms")
	}
	if pattern == "rm *" || pattern == "rm -rf *" {
		notes = append(notes, "prefix-only rm patterns may miss /bin/rm and FOO=bar rm ...")
	}
	if strings.HasPrefix(pattern, ".") && !strings.Contains(pattern, "*") {
		notes = append(notes, "relative path deny may miss absolute paths to the same file")
	}
	if strings.Count(pattern, "*") == 0 && len(pattern) > 0 {
		notes = append(notes, "exact-match deny rules are brittle; prefer Tool(pattern*) globs")
	}
	return notes
}
