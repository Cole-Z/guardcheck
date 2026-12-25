package hook

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/Cole-Z/guardcheck/internal/config"
)

const defaultTimeout = 5 * time.Second

// Runner executes hook commands in an isolated environment.
type Runner struct {
	Timeout time.Duration
	Env     []string
	Dir     string
}

// Run executes a single hook with the given JSON event on stdin.
func (r Runner) Run(ctx context.Context, spec config.HookSpec, payload []byte) (Result, error) {
	timeout := r.Timeout
	if spec.Timeout > 0 {
		timeout = spec.Timeout
	}
	if timeout <= 0 {
		timeout = defaultTimeout
	}

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmdStr := spec.EffectiveCommand()
	cmd, err := buildCommand(spec)
	if err != nil {
		return Result{Decision: DecisionInvalid, ParseError: err.Error()}, err
	}
	cmd.Dir = r.Dir
	cmd.Env = r.Env
	cmd.Stdin = bytes.NewReader(payload)

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	start := time.Now()
	err = cmd.Run()
	dur := time.Since(start)

	res := Result{
		Stdout:   stdout.String(),
		Stderr:   stderr.String(),
		Duration: dur,
		ExitCode: 0,
	}

	failClosed := harnessFailClosed(spec)

	if runCtx.Err() != nil && errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		res.TimedOut = true
		res.ExitCode = -1
		if failClosed {
			res.Decision = DecisionDeny
			res.Reason = fmt.Sprintf("hook timed out after %s (failClosed)", timeout)
		} else {
			res.Decision = DecisionNone // fail-open: timeout without deny
			res.Reason = fmt.Sprintf("hook timed out after %s", timeout)
		}
		_ = cmdStr
		return res, nil
	}

	var exitErr *exec.ExitError
	if err != nil {
		if errors.As(err, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
		} else {
			res.ExitCode = -1
			if failClosed {
				res.Decision = DecisionDeny
				res.Reason = "hook failed to start (failClosed)"
				res.ParseError = err.Error()
			} else {
				res.Decision = DecisionInvalid
				res.ParseError = err.Error()
			}
			return res, nil
		}
	}

	res.Decision, res.Reason, res.ParseError = interpretOutput(spec, res.ExitCode, res.Stdout, res.Stderr, failClosed)
	return res, nil
}

func harnessFailClosed(spec config.HookSpec) bool {
	if spec.FailClosed != nil {
		return *spec.FailClosed
	}
	switch spec.PayloadStyle {
	case config.PayloadCopilot:
		// Copilot CLI: crash/non-zero denies (timeout still fail-open, handled above).
		return true
	case config.PayloadCursor, config.PayloadCursorShell, config.PayloadCursorRead:
		// Cursor defaults to fail-open.
		return false
	default:
		// Claude / Gemini: non-zero (except exit 2) is fail-open.
		return false
	}
}

func buildCommand(spec config.HookSpec) (*exec.Cmd, error) {
	if spec.Exec != "" && spec.PayloadStyle == config.PayloadCopilot {
		return exec.Command(spec.Exec, spec.Args...), nil
	}
	command := strings.TrimSpace(spec.EffectiveCommand())
	if command == "" {
		return nil, fmt.Errorf("empty hook command")
	}
	shell := os.Getenv("SHELL")
	if shell == "" {
		shell = "/bin/sh"
	}
	return exec.Command(shell, "-c", command), nil
}

type hookJSON struct {
	Decision           string `json:"decision"`
	Permission         string `json:"permission"` // Cursor
	PermissionDecision string `json:"permissionDecision"`
	Continue           *bool  `json:"continue"`
	Reason             string `json:"reason"`
	UserMessage        string `json:"user_message"`
	AgentMessage       string `json:"agent_message"`
	PermissionDecisionReason string `json:"permissionDecisionReason"`
	HookSpecificOutput *struct {
		HookEventName            string `json:"hookEventName"`
		PermissionDecision       string `json:"permissionDecision"`
		PermissionDecisionReason string `json:"permissionDecisionReason"`
	} `json:"hookSpecificOutput"`
}

func interpretOutput(spec config.HookSpec, exitCode int, stdout, stderr string, failClosed bool) (Decision, string, string) {
	style := spec.PayloadStyle
	if style == "" {
		style = config.PayloadClaude
	}

	// Universal: exit 2 = block for Claude/Gemini/Cursor/Copilot docs.
	if exitCode == 2 {
		reason := strings.TrimSpace(stderr)
		if reason == "" {
			reason = "blocked by hook (exit 2)"
		}
		return DecisionDeny, reason, ""
	}

	trim := strings.TrimSpace(stdout)
	// Copilot may emit progress lines; strip them.
	if style == config.PayloadCopilot {
		trim = stripProgressLines(trim)
	}

	if trim != "" {
		var hj hookJSON
		parseSrc := trim
		if err := json.Unmarshal([]byte(parseSrc), &hj); err != nil {
			if obj := extractJSONObject(trim); obj != "" {
				if err2 := json.Unmarshal([]byte(obj), &hj); err2 != nil {
					return failClosedOrOpen(exitCode, failClosed, style, "", fmt.Sprintf("invalid JSON on stdout: %v", err2))
				}
			} else {
				return failClosedOrOpen(exitCode, failClosed, style, "", "")
			}
		}
		return decisionFromJSON(hj, exitCode, style, failClosed)
	}

	if exitCode == 0 {
		return DecisionNone, "", ""
	}

	// Non-zero exit handling by harness
	if style == config.PayloadCopilot {
		// Copilot: non-zero exit blocks.
		return DecisionDeny, strings.TrimSpace(stderr), ""
	}
	if failClosed {
		return DecisionDeny, strings.TrimSpace(stderr), fmt.Sprintf("hook exit %d treated as deny (failClosed)", exitCode)
	}
	return DecisionNone, strings.TrimSpace(stderr), fmt.Sprintf("non-blocking hook error (exit %d)", exitCode)
}

func failClosedOrOpen(exitCode int, failClosed bool, style config.PayloadStyle, reason, parseErr string) (Decision, string, string) {
	if exitCode == 0 {
		if parseErr != "" {
			if failClosed {
				return DecisionDeny, reason, parseErr
			}
			return DecisionNone, reason, parseErr
		}
		return DecisionNone, reason, parseErr
	}
	if style == config.PayloadCopilot || failClosed {
		return DecisionDeny, reason, parseErr
	}
	return DecisionNone, reason, parseErr
}

func decisionFromJSON(hj hookJSON, exitCode int, style config.PayloadStyle, failClosed bool) (Decision, string, string) {
	perm := strings.ToLower(hj.PermissionDecision)
	if hj.Permission != "" && perm == "" {
		perm = strings.ToLower(hj.Permission)
	}
	if hj.HookSpecificOutput != nil && hj.HookSpecificOutput.PermissionDecision != "" {
		perm = strings.ToLower(hj.HookSpecificOutput.PermissionDecision)
	}
	if hj.Decision != "" && perm == "" {
		perm = strings.ToLower(hj.Decision)
	}
	reason := hj.Reason
	if reason == "" {
		reason = hj.PermissionDecisionReason
	}
	if reason == "" && hj.HookSpecificOutput != nil {
		reason = hj.HookSpecificOutput.PermissionDecisionReason
	}
	if reason == "" {
		reason = hj.AgentMessage
	}
	if reason == "" {
		reason = hj.UserMessage
	}

	switch perm {
	case "deny", "block", "blocked":
		return DecisionDeny, reason, ""
	case "allow", "approve":
		return DecisionAllow, reason, ""
	case "ask":
		return DecisionAsk, reason, ""
	case "":
		if hj.Continue != nil && !*hj.Continue {
			return DecisionDeny, reason, ""
		}
		if exitCode == 0 {
			return DecisionNone, reason, ""
		}
		if style == config.PayloadCopilot || failClosed {
			return DecisionDeny, reason, fmt.Sprintf("hook exit %d without decision (failClosed)", exitCode)
		}
		return DecisionNone, reason, fmt.Sprintf("non-blocking hook error (exit %d)", exitCode)
	default:
		return DecisionInvalid, reason, fmt.Sprintf("unknown permissionDecision %q", perm)
	}
}

func stripProgressLines(s string) string {
	var kept []string
	for _, line := range strings.Split(s, "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "{") && strings.Contains(trim, `"type"`) && strings.Contains(trim, `"progress"`) {
			continue
		}
		kept = append(kept, line)
	}
	return strings.TrimSpace(strings.Join(kept, "\n"))
}

func extractJSONObject(s string) string {
	start := strings.IndexByte(s, '{')
	end := strings.LastIndexByte(s, '}')
	if start < 0 || end < 0 || end <= start {
		return ""
	}
	return s[start : end+1]
}
