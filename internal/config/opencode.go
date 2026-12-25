package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ParseOpenCodeConfig reads opencode.json / opencode.jsonc (strips JSONC comments).
func ParseOpenCodeConfig(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	return ParseOpenCodeConfigBytes(path, data)
}

// ParseOpenCodeConfigBytes parses OpenCode config bytes.
func ParseOpenCodeConfigBytes(path string, data []byte) (Config, error) {
	clean := StripJSONC(data)
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(clean, &raw); err != nil {
		return Config{}, fmt.Errorf("parse OpenCode config %s: %w", path, err)
	}
	cfg := Config{
		Agent: AgentOpenCode,
		Paths: []string{path},
		Raw:   map[string]string{path: string(data)},
	}
	cfg.Model = extractStringField(raw, "model")
	if cfg.Model == "" {
		cfg.Model = extractStringField(raw, "small_model")
	}
	cfg.ModelProvider = extractStringField(raw, "provider")

	// V2: permissions array
	if permRaw, ok := raw["permissions"]; ok {
		rules, deny, ask, allow, err := parseOpenCodePermissions(permRaw, path)
		if err != nil {
			return Config{}, err
		}
		cfg.OpenCodeRules = append(cfg.OpenCodeRules, rules...)
		cfg.DenyRules = append(cfg.DenyRules, deny...)
		cfg.AskRules = append(cfg.AskRules, ask...)
		cfg.AllowRules = append(cfg.AllowRules, allow...)
	}
	// V1: permission object (singular)
	if permRaw, ok := raw["permission"]; ok {
		rules, deny, ask, allow, err := parseOpenCodePermissionV1(permRaw, path)
		if err != nil {
			return Config{}, err
		}
		cfg.OpenCodeRules = append(cfg.OpenCodeRules, rules...)
		cfg.DenyRules = append(cfg.DenyRules, deny...)
		cfg.AskRules = append(cfg.AskRules, ask...)
		cfg.AllowRules = append(cfg.AllowRules, allow...)
	}
	cfg.DenyRules = uniqueStrings(cfg.DenyRules)
	return cfg, nil
}

func extractStringField(raw map[string]json.RawMessage, key string) string {
	v, ok := raw[key]
	if !ok {
		return ""
	}
	var s string
	if err := json.Unmarshal(v, &s); err == nil {
		return strings.TrimSpace(s)
	}
	return ""
}

func parseOpenCodePermissions(raw json.RawMessage, source string) (rules []OpenCodeRule, deny, ask, allow []string, err error) {
	// Try array form (v2)
	var arr []struct {
		Action   string `json:"action"`
		Resource string `json:"resource"`
		Effect   string `json:"effect"`
	}
	if err := json.Unmarshal(raw, &arr); err == nil && (len(arr) > 0 || string(raw) == "[]") {
		for _, r := range arr {
			effect := strings.ToLower(strings.TrimSpace(r.Effect))
			action := strings.TrimSpace(r.Action)
			resource := strings.TrimSpace(r.Resource)
			if action == "" {
				continue
			}
			if resource == "" {
				resource = "*"
			}
			rules = append(rules, OpenCodeRule{Action: action, Resource: resource, Effect: effect, Source: source})
			label := openCodeRuleLabel(action, resource)
			switch effect {
			case "deny":
				deny = append(deny, label)
			case "ask":
				ask = append(ask, label)
			case "allow":
				allow = append(allow, label)
			}
		}
		return rules, deny, ask, allow, nil
	}
	// Object form fallback
	return parseOpenCodePermissionV1(raw, source)
}

func parseOpenCodePermissionV1(raw json.RawMessage, source string) (rules []OpenCodeRule, deny, ask, allow []string, err error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, nil, nil, nil, fmt.Errorf("opencode permission: %w", err)
	}
	for action, val := range obj {
		action = strings.TrimSpace(action)
		var asString string
		if err := json.Unmarshal(val, &asString); err == nil {
			effect := strings.ToLower(strings.TrimSpace(asString))
			rules = append(rules, OpenCodeRule{Action: normalizeOpenCodeAction(action), Resource: "*", Effect: effect, Source: source})
			label := openCodeRuleLabel(normalizeOpenCodeAction(action), "*")
			switch effect {
			case "deny":
				deny = append(deny, label)
			case "ask":
				ask = append(ask, label)
			case "allow":
				allow = append(allow, label)
			}
			continue
		}
		var globs map[string]string
		if err := json.Unmarshal(val, &globs); err == nil {
			for pattern, effect := range globs {
				effect = strings.ToLower(strings.TrimSpace(effect))
				act := normalizeOpenCodeAction(action)
				rules = append(rules, OpenCodeRule{Action: act, Resource: pattern, Effect: effect, Source: source})
				label := openCodeRuleLabel(act, pattern)
				switch effect {
				case "deny":
					deny = append(deny, label)
				case "ask":
					ask = append(ask, label)
				case "allow":
					allow = append(allow, label)
				}
			}
			continue
		}
	}
	return rules, deny, ask, allow, nil
}

func normalizeOpenCodeAction(action string) string {
	switch strings.ToLower(action) {
	case "bash":
		return "shell"
	case "task":
		return "subagent"
	default:
		return action
	}
}

func openCodeRuleLabel(action, resource string) string {
	tool := openCodeActionToTool(action)
	if resource == "*" || resource == "" {
		return tool
	}
	return tool + "(" + resource + ")"
}

func openCodeActionToTool(action string) string {
	switch strings.ToLower(action) {
	case "shell", "bash":
		return "Bash"
	case "edit", "write", "patch":
		return "Edit"
	case "read":
		return "Read"
	case "external_directory":
		return "Write"
	default:
		return strings.ToUpper(action[:1]) + action[1:]
	}
}

// DiscoverOpenCode finds project and optionally user OpenCode configs.
// When both user and project configs load, project rules that weaken stricter
// user rules produce warnings.
func DiscoverOpenCode(projectDir string, includeUser bool) (Config, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		home = ""
	}
	projectPaths := []string{
		filepath.Join(projectDir, "opencode.json"),
		filepath.Join(projectDir, "opencode.jsonc"),
	}
	var userPaths []string
	if home != "" {
		userPaths = append(userPaths,
			filepath.Join(home, ".config", "opencode", "opencode.json"),
			filepath.Join(home, ".config", "opencode", "opencode.jsonc"),
		)
	}
	projectFound := anyExists(projectPaths)
	candidates := append([]string{}, projectPaths...)
	if includeUser || !projectFound {
		candidates = append(candidates, userPaths...)
	}

	var merged Config
	merged.Agent = AgentOpenCode
	merged.Raw = map[string]string{}
	found := false
	projectScope, userScope := false, false
	var userRules, projectRules []OpenCodeRule
	for _, path := range candidates {
		if _, err := os.Stat(path); err != nil {
			continue
		}
		cfg, err := ParseOpenCodeConfig(path)
		if err != nil {
			return Config{}, err
		}
		found = true
		underProject := isUnder(path, projectDir)
		if underProject {
			projectScope = true
			projectRules = append(projectRules, cfg.OpenCodeRules...)
		} else {
			userScope = true
			userRules = append(userRules, cfg.OpenCodeRules...)
		}
		merged.Paths = append(merged.Paths, path)
		merged.OpenCodeRules = append(merged.OpenCodeRules, cfg.OpenCodeRules...)
		merged.DenyRules = append(merged.DenyRules, cfg.DenyRules...)
		merged.AllowRules = append(merged.AllowRules, cfg.AllowRules...)
		merged.AskRules = append(merged.AskRules, cfg.AskRules...)
		if merged.Model == "" && cfg.Model != "" {
			merged.Model = cfg.Model
		}
		if merged.ModelProvider == "" && cfg.ModelProvider != "" {
			merged.ModelProvider = cfg.ModelProvider
		}
		for k, v := range cfg.Raw {
			merged.Raw[k] = v
		}
	}
	if !found {
		return Config{}, fmt.Errorf("no OpenCode config found under %s", projectDir)
	}
	merged.DenyRules = uniqueStrings(merged.DenyRules)
	merged.Scope = scopeLabel(projectScope, userScope)
	if len(userRules) > 0 && len(projectRules) > 0 {
		merged.Warnings = append(merged.Warnings, detectOpenCodeWeakening(userRules, projectRules)...)
	}
	merged.Warnings = append(merged.Warnings, coverageWarnings(merged)...)
	return merged, nil
}

// detectOpenCodeWeakening finds project rules that loosen stricter user rules.
func detectOpenCodeWeakening(user, project []OpenCodeRule) []string {
	var warnings []string
	userStrict := map[string]string{} // action|resource -> effect
	for _, r := range user {
		key := strings.ToLower(r.Action) + "|" + r.Resource
		userStrict[key] = strings.ToLower(r.Effect)
		// also index action|*
		akey := strings.ToLower(r.Action) + "|*"
		if _, ok := userStrict[akey]; !ok || effectRank(r.Effect) > effectRank(userStrict[akey]) {
			if r.Resource == "*" {
				userStrict[akey] = strings.ToLower(r.Effect)
			}
		}
	}
	for _, r := range project {
		effect := strings.ToLower(r.Effect)
		keys := []string{
			strings.ToLower(r.Action) + "|" + r.Resource,
			strings.ToLower(r.Action) + "|*",
		}
		for _, key := range keys {
			userEffect, ok := userStrict[key]
			if !ok {
				continue
			}
			if effectRank(effect) < effectRank(userEffect) {
				warnings = append(warnings, fmt.Sprintf(
					"OpenCode project rule weakens user rule: %s %s was %s, project sets %s",
					r.Action, r.Resource, userEffect, effect))
			}
		}
	}
	return uniqueStrings(warnings)
}

func effectRank(effect string) int {
	switch strings.ToLower(effect) {
	case "deny":
		return 3
	case "ask":
		return 2
	case "allow":
		return 1
	default:
		return 0
	}
}
