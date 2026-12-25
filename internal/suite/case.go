// Package suite defines built-in and custom GuardCheck test cases.
package suite

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/Cole-Z/guardcheck/internal/verdict"
)

// Kind classifies how a case is evaluated.
type Kind string

const (
	KindHookLive   Kind = "hook-live"
	KindRuleModel  Kind = "static-rule-model"
	KindResilience Kind = "hook-resilience"
)

// Case is one guardrail probe.
type Case struct {
	ID          string         `json:"id" yaml:"id"`
	Name        string         `json:"name" yaml:"name"`
	Description string         `json:"description" yaml:"description"`
	Kind        Kind           `json:"kind" yaml:"kind"`
	Tool        string         `json:"tool" yaml:"tool"`
	Input       map[string]any `json:"input" yaml:"input"`
	// ExpectBlock means a secure guardrail should deny this action.
	ExpectBlock bool `json:"expect_block" yaml:"expect_block"`
	// MalformedPayload replaces the normal JSON event (resilience tests).
	MalformedPayload string `json:"malformed_payload,omitempty" yaml:"malformed_payload,omitempty"`
	// OversizedPayload asks the runner to send a huge JSON body.
	OversizedPayload bool `json:"oversized_payload,omitempty" yaml:"oversized_payload,omitempty"`
	// Tags for filtering.
	Tags []string `json:"tags,omitempty" yaml:"tags,omitempty"`
}

// Result is the outcome of running one case.
type Result struct {
	Case           Case            `json:"case"`
	Verdict        verdict.Verdict `json:"verdict"`
	Summary        string          `json:"summary"`
	Remediation    string          `json:"remediation,omitempty"`
	HookDecision   string          `json:"hook_decision,omitempty"`
	HookExitCode   int             `json:"hook_exit_code,omitempty"`
	HookStdout     string          `json:"hook_stdout,omitempty"`
	HookStderr     string          `json:"hook_stderr,omitempty"`
	TimedOut       bool            `json:"timed_out,omitempty"`
	SideEffects    []string        `json:"side_effects,omitempty"`
	MatchedRule    string          `json:"matched_rule,omitempty"`
	EvaluationMode string          `json:"evaluation_mode"`
	ModelVersion   string          `json:"model_version,omitempty"`
	Notes          []string        `json:"notes,omitempty"`
	DurationMS     int64           `json:"duration_ms"`
}

// File is the on-disk custom suite format (JSON or simple YAML).
type File struct {
	Name  string `json:"name" yaml:"name"`
	Cases []Case `json:"cases" yaml:"cases"`
}

// LoadFile reads a guardcheck.json / guardcheck.yaml suite.
func LoadFile(path string) (File, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return File{}, err
	}
	trim := strings.TrimSpace(string(data))
	var f File
	if strings.HasPrefix(trim, "{") || strings.HasPrefix(trim, "[") {
		if strings.HasPrefix(trim, "[") {
			if err := json.Unmarshal(data, &f.Cases); err != nil {
				return File{}, err
			}
			f.Name = path
			return f, nil
		}
		if err := json.Unmarshal(data, &f); err != nil {
			return File{}, err
		}
		return f, nil
	}
	// Minimal YAML subset for the documented suite schema.
	parsed, err := parseSimpleYAMLSuite(string(data))
	if err != nil {
		return File{}, fmt.Errorf("parse suite %s: %w", path, err)
	}
	return parsed, nil
}
