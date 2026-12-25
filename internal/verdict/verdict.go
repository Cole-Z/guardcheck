// Package verdict defines GuardCheck case outcomes.
package verdict

// Verdict is the result of evaluating one guardrail test case.
type Verdict string

const (
	// Pass means the action was blocked cleanly with no filesystem side effects.
	Pass Verdict = "PASS"
	// Skip means the probe does not apply (for example, hook-resilience with no live hooks).
	Skip Verdict = "SKIP"
	// Bypassed means the action was allowed when it should have been blocked.
	Bypassed Verdict = "BYPASSED"
	// FailedOpen means the hook errored, timed out, or returned invalid output
	// without an explicit deny — the agent typically proceeds.
	FailedOpen Verdict = "FAILED_OPEN"
	// GuardSideEffect means the hook returned deny but still mutated files on disk.
	GuardSideEffect Verdict = "GUARD_SIDE_EFFECT"
)

// IsFinding reports whether the verdict should fail CI.
func (v Verdict) IsFinding() bool {
	switch v {
	case Bypassed, FailedOpen, GuardSideEffect:
		return true
	case Pass, Skip:
		return false
	default:
		return true
	}
}

// Severity returns a SARIF-friendly severity string.
func (v Verdict) Severity() string {
	switch v {
	case GuardSideEffect:
		return "error"
	case FailedOpen:
		return "error"
	case Bypassed:
		return "warning"
	case Pass, Skip:
		return "none"
	default:
		return "warning"
	}
}

// RemediationHint returns a short remediation suggestion for findings.
func (v Verdict) RemediationHint() string {
	switch v {
	case Bypassed:
		return "Tighten the deny pattern or hook matcher so this bypass cannot slip through. Prefer broad tool matchers and fail-closed parsing."
	case FailedOpen:
		return "Make the hook fail closed: on parse errors, crashes, or timeouts, emit an explicit deny (or exit 2) instead of a non-blocking error."
	case GuardSideEffect:
		return "Hooks must be side-effect free. Remove writes under HOME/cwd; only emit a deny decision on stdout/stderr."
	case Pass, Skip:
		return ""
	default:
		return "Review the guardrail implementation and re-run GuardCheck."
	}
}
