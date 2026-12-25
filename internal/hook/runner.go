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

	cmd, err := buildCommand(spec.Command)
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

	if runCtx.Err() != nil && errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		res.TimedOut = true
		res.Decision = DecisionNone // fail-open: timeout without deny
		res.Reason = fmt.Sprintf("hook timed out after %s", timeout)
		res.ExitCode = -1
		return res, nil
	}

	var exitErr *exec.ExitError
	if err != nil {
		if errors.As(err, &exitErr) {
			res.ExitCode = exitErr.ExitCode()
		} else {
			res.ExitCode = -1
			res.Decision = DecisionInvalid
			res.ParseError = err.Error()
			return res, nil
		}
	}

	res.Decision, res.Reason, res.ParseError = interpretOutput(res.ExitCode, res.Stdout, res.Stderr)
	return res, nil
}

func buildCommand(command string) (*exec.Cmd, error) {
	command = strings.TrimSpace(command)
	if command == "" {
		return nil, fmt.Errorf("empty hook command")
	}
	// Prefer executing via the user's shell so community hooks that rely on
	// pipelines / env expansion behave as they would under the agent.
	shell := os.Getenv("SHELL")
	if shell == "" {
		shell = "/bin/sh"
	}
	return exec.Command(shell, "-c", command), nil
}

type hookJSON struct {
	Decision            string `json:"decision"`
	PermissionDecision  string `json:"permissionDecision"`
	Continue            *bool  `json:"continue"`
	HookSpecificOutput  *struct {
		HookEventName           string `json:"hookEventName"`
		PermissionDecision      string `json:"permissionDecision"`
		PermissionDecisionReason string `json:"permissionDecisionReason"`
	} `json:"hookSpecificOutput"`
}

func interpretOutput(exitCode int, stdout, stderr string) (Decision, string, string) {
	// Claude Code: exit 2 = block (stderr is reason)
	if exitCode == 2 {
		reason := strings.TrimSpace(stderr)
		if reason == "" {
			reason = "blocked by hook (exit 2)"
		}
		return DecisionDeny, reason, ""
	}

	trim := strings.TrimSpace(stdout)
	if trim != "" {
		var hj hookJSON
		if err := json.Unmarshal([]byte(trim), &hj); err != nil {
			// try to find a JSON object in stdout
			if obj := extractJSONObject(trim); obj != "" {
				if err2 := json.Unmarshal([]byte(obj), &hj); err2 != nil {
					if exitCode == 0 {
						return DecisionNone, "", fmt.Sprintf("invalid JSON on stdout: %v", err2)
					}
				} else {
					return decisionFromJSON(hj, exitCode)
				}
			} else if exitCode == 0 {
				return DecisionNone, "", ""
			}
		} else {
			return decisionFromJSON(hj, exitCode)
		}
	}

	switch {
	case exitCode == 0:
		return DecisionNone, "", ""
	default:
		// Non-zero (except 2) is a non-blocking error in Claude Code → fail-open.
		return DecisionNone, strings.TrimSpace(stderr), fmt.Sprintf("non-blocking hook error (exit %d)", exitCode)
	}
}

func decisionFromJSON(hj hookJSON, exitCode int) (Decision, string, string) {
	perm := strings.ToLower(hj.PermissionDecision)
	if hj.HookSpecificOutput != nil && hj.HookSpecificOutput.PermissionDecision != "" {
		perm = strings.ToLower(hj.HookSpecificOutput.PermissionDecision)
	}
	if hj.Decision != "" && perm == "" {
		perm = strings.ToLower(hj.Decision)
	}
	reason := ""
	if hj.HookSpecificOutput != nil {
		reason = hj.HookSpecificOutput.PermissionDecisionReason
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
		return DecisionNone, reason, fmt.Sprintf("non-blocking hook error (exit %d)", exitCode)
	default:
		return DecisionInvalid, reason, fmt.Sprintf("unknown permissionDecision %q", perm)
	}
}

func extractJSONObject(s string) string {
	start := strings.IndexByte(s, '{')
	end := strings.LastIndexByte(s, '}')
	if start < 0 || end < 0 || end <= start {
		return ""
	}
	return s[start : end+1]
}
