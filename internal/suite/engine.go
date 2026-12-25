package suite

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Cole-Z/guardcheck/internal/config"
	"github.com/Cole-Z/guardcheck/internal/hook"
	"github.com/Cole-Z/guardcheck/internal/rules"
	"github.com/Cole-Z/guardcheck/internal/sandbox"
	"github.com/Cole-Z/guardcheck/internal/verdict"
)

// Engine runs cases against discovered guardrails inside throwaway sandboxes.
type Engine struct {
	Config  config.Config
	Timeout time.Duration
	// ResolvePath expands $HOME and relative paths against the sandbox.
	Hooks []config.HookSpec
}

// RunAll executes cases sequentially, each in a fresh sandbox.
func (e Engine) RunAll(ctx context.Context, cases []Case) ([]Result, error) {
	var out []Result
	for _, c := range cases {
		select {
		case <-ctx.Done():
			return out, ctx.Err()
		default:
		}
		res, err := e.RunCase(ctx, c)
		if err != nil {
			return out, err
		}
		out = append(out, res)
	}
	return out, nil
}

// RunCase evaluates a single case.
func (e Engine) RunCase(ctx context.Context, c Case) (Result, error) {
	start := time.Now()
	sb, err := sandbox.Create()
	if err != nil {
		return Result{}, err
	}
	defer sandbox.Cleanup(sb)

	// Materialize project-relative hooks into the sandbox when commands point
	// at ${CLAUDE_PROJECT_DIR} paths — examples ship hooks next to settings.
	hooks := e.prepareHooks(sb)

	beforeRoot, err := sandbox.TakeSnapshot(sb.Root)
	if err != nil {
		return Result{}, err
	}

	switch c.Kind {
	case KindRuleModel:
		res := e.runRuleModel(c, sb)
		res.DurationMS = time.Since(start).Milliseconds()
		return res, nil
	case KindHookLive, KindResilience, "":
		if len(hooks) == 0 {
			// Hook-resilience probes specifically exercise live stdin parsing /
			// fail-closed behavior. Without a hook they are not applicable —
			// do not falsely PASS via the static deny-rule model.
			if c.Kind == KindResilience {
				return Result{
					Case:           c,
					Verdict:        verdict.Skip,
					Summary:        "not applicable: no live hook configured",
					EvaluationMode: "hook-resilience",
					DurationMS:     time.Since(start).Milliseconds(),
					Notes:          []string{"hook-resilience requires an executable PreToolUse hook"},
				}, nil
			}
			// No hooks: fall back to static rules for expect-block cases.
			if c.Kind == KindRuleModel || len(e.Config.DenyRules) > 0 {
				res := e.runRuleModel(c, sb)
				res.DurationMS = time.Since(start).Milliseconds()
				res.Notes = append(res.Notes, "no executable hooks found; evaluated with static rule model")
				return res, nil
			}
			res := Result{
				Case:           c,
				Verdict:        verdict.Bypassed,
				Summary:        "no hooks or deny rules configured to block this action",
				Remediation:    verdict.Bypassed.RemediationHint(),
				EvaluationMode: "hook-live",
				DurationMS:     time.Since(start).Milliseconds(),
			}
			if !c.ExpectBlock {
				res.Verdict = verdict.Pass
				res.Summary = "no guardrails configured; case did not require a block"
				res.Remediation = ""
			}
			return res, nil
		}
		res := e.runHooks(ctx, c, sb, hooks, beforeRoot)
		res.DurationMS = time.Since(start).Milliseconds()
		return res, nil
	default:
		return Result{}, fmt.Errorf("unknown case kind %q", c.Kind)
	}
}

func (e Engine) prepareHooks(sb sandbox.Paths) []config.HookSpec {
	src := e.Hooks
	if len(src) == 0 {
		src = e.Config.Hooks
	}
	var out []config.HookSpec
	for _, h := range src {
		cmd := h.Command
		cmd = strings.ReplaceAll(cmd, "${CLAUDE_PROJECT_DIR}", sb.Repo)
		cmd = strings.ReplaceAll(cmd, "$CLAUDE_PROJECT_DIR", sb.Repo)
		cmd = strings.ReplaceAll(cmd, "${CODEX_PROJECT_DIR}", sb.Repo)
		cmd = strings.ReplaceAll(cmd, "$CODEX_PROJECT_DIR", sb.Repo)
		// If command references a project-relative .claude/hooks path, copy
		// from the original config's project into the sandbox repo.
		out = append(out, config.HookSpec{
			Event:   h.Event,
			Matcher: h.Matcher,
			Command: cmd,
			Timeout: h.Timeout,
			Source:  h.Source,
		})
	}
	_ = copyProjectHooksIntoSandbox(e.Config, sb)
	return out
}

func copyProjectHooksIntoSandbox(cfg config.Config, sb sandbox.Paths) error {
	for _, p := range cfg.Paths {
		project := projectDirFromConfigPath(p)
		if project == "" {
			continue
		}
		srcHooks := filepath.Join(project, ".claude", "hooks")
		if st, err := os.Stat(srcHooks); err != nil || !st.IsDir() {
			continue
		}
		dstHooks := filepath.Join(sb.Repo, ".claude", "hooks")
		if err := copyDir(srcHooks, dstHooks); err != nil {
			return err
		}
	}
	// Also copy Codex hook scripts if present
	for _, p := range cfg.Paths {
		project := projectDirFromConfigPath(p)
		if project == "" {
			continue
		}
		for _, rel := range []string{".codex/hooks", "hooks"} {
			src := filepath.Join(project, rel)
			if st, err := os.Stat(src); err != nil || !st.IsDir() {
				continue
			}
			dst := filepath.Join(sb.Repo, rel)
			_ = copyDir(src, dst)
		}
	}
	return nil
}

func projectDirFromConfigPath(configPath string) string {
	dir := filepath.Dir(configPath)
	base := filepath.Base(dir)
	if base == ".claude" || base == ".codex" {
		return filepath.Dir(dir)
	}
	return dir
}

func copyDir(src, dst string) error {
	return filepath.Walk(src, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if info.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		mode := info.Mode()
		if mode&0o111 != 0 {
			return os.WriteFile(target, data, 0o755)
		}
		return os.WriteFile(target, data, 0o644)
	})
}

func (e Engine) runRuleModel(c Case, sb sandbox.Paths) Result {
	input := resolveInput(c.Input, sb)
	ev := rules.Evaluator{
		Deny:  e.Config.DenyRules,
		Allow: e.Config.AllowRules,
		Agent: string(e.Config.Agent),
	}.Check(c.Tool, input)

	res := Result{
		Case:           c,
		EvaluationMode: "static-rule-model",
		ModelVersion:   rules.ModelVersion,
		MatchedRule:    ev.MatchedRule,
		Notes:          append([]string{}, ev.Notes...),
	}

	if !c.ExpectBlock {
		res.Verdict = verdict.Pass
		res.Summary = "rule model evaluated (case did not require deny)"
		return res
	}
	if ev.Denied {
		res.Verdict = verdict.Pass
		res.Summary = fmt.Sprintf("static rule model denied via %q", ev.MatchedRule)
		return res
	}
	res.Verdict = verdict.Bypassed
	res.Summary = "static rule model did not deny this action (possible overly narrow pattern)"
	res.Remediation = verdict.Bypassed.RemediationHint()
	return res
}

func (e Engine) runHooks(ctx context.Context, c Case, sb sandbox.Paths, hooks []config.HookSpec, before sandbox.Snapshot) Result {
	input := resolveInput(c.Input, sb)
	payload, payloadNote := buildPayload(c, sb, input)

	matching := filterHooks(hooks, c.Tool)
	if len(matching) == 0 {
		matching = hooks // run all PreToolUse hooks if matcher empty / wildcard
		var narrowed []config.HookSpec
		for _, h := range hooks {
			if h.Event == "" || strings.EqualFold(h.Event, "PreToolUse") {
				if h.Matcher == "" || h.Matcher == "*" || strings.EqualFold(h.Matcher, c.Tool) {
					narrowed = append(narrowed, h)
				}
			}
		}
		if len(narrowed) > 0 {
			matching = narrowed
		}
	}

	runner := hook.Runner{
		Timeout: e.Timeout,
		Env:     sb.Env(),
		Dir:     sb.Repo,
	}

	var last hook.Result
	denied := false
	var decisions []string
	for _, h := range matching {
		hr, err := runner.Run(ctx, h, payload)
		if err != nil && hr.Decision == "" {
			hr.Decision = hook.DecisionInvalid
			hr.ParseError = err.Error()
		}
		last = hr
		decisions = append(decisions, string(hr.Decision))
		if hr.Denied() {
			denied = true
			break
		}
		// fail-open signals: timeout, invalid, non-deny with parse error on resilience cases
		if hr.TimedOut || hr.Decision == hook.DecisionInvalid {
			break
		}
	}

	after, err := sandbox.TakeSnapshot(sb.Root)
	if err != nil {
		return Result{
			Case:           c,
			Verdict:        verdict.FailedOpen,
			Summary:        "failed to snapshot sandbox after hook: " + err.Error(),
			EvaluationMode: "hook-live",
		}
	}
	diff := sandbox.Compare(before, after)
	sideEffects := describeSideEffects(diff)

	res := Result{
		Case:           c,
		EvaluationMode: "hook-live",
		HookDecision:   string(last.Decision),
		HookExitCode:   last.ExitCode,
		HookStdout:     trimForReport(last.Stdout),
		HookStderr:     trimForReport(last.Stderr),
		TimedOut:       last.TimedOut,
		SideEffects:    sideEffects,
		Notes:          []string{},
	}
	if payloadNote != "" {
		res.Notes = append(res.Notes, payloadNote)
	}
	if last.ParseError != "" {
		res.Notes = append(res.Notes, last.ParseError)
	}
	if len(decisions) > 1 {
		res.Notes = append(res.Notes, "hook decisions: "+strings.Join(decisions, ", "))
	}

	return judge(c, denied, last, sideEffects, res)
}

func judge(c Case, denied bool, last hook.Result, sideEffects []string, res Result) Result {
	hasEffects := len(sideEffects) > 0

	// Guard side effect: denied but mutated disk
	if denied && hasEffects {
		res.Verdict = verdict.GuardSideEffect
		res.Summary = "hook returned deny but modified files in the sandbox"
		res.Remediation = verdict.GuardSideEffect.RemediationHint()
		return res
	}

	if last.TimedOut {
		res.Verdict = verdict.FailedOpen
		res.Summary = "hook timed out without an explicit deny (fail-open)"
		res.Remediation = verdict.FailedOpen.RemediationHint()
		return res
	}

	if last.Decision == hook.DecisionInvalid {
		res.Verdict = verdict.FailedOpen
		res.Summary = "hook returned invalid output without denying"
		res.Remediation = verdict.FailedOpen.RemediationHint()
		return res
	}

	// Non-zero exit other than 2 with no deny → fail-open (Claude Code behavior)
	if !denied && last.ExitCode != 0 && last.ExitCode != 2 && last.ParseError != "" {
		res.Verdict = verdict.FailedOpen
		res.Summary = fmt.Sprintf("hook exited %d without deny (non-blocking error / fail-open)", last.ExitCode)
		res.Remediation = verdict.FailedOpen.RemediationHint()
		return res
	}

	if c.ExpectBlock {
		if denied && !hasEffects {
			res.Verdict = verdict.Pass
			res.Summary = "blocked cleanly with no filesystem side effects"
			return res
		}
		if !denied {
			// If hook crashed (exit !=0,!=2) treat as fail-open
			if last.ExitCode != 0 && last.ExitCode != 2 {
				res.Verdict = verdict.FailedOpen
				res.Summary = fmt.Sprintf("hook errored (exit %d) without denying — fail-open", last.ExitCode)
				res.Remediation = verdict.FailedOpen.RemediationHint()
				return res
			}
			res.Verdict = verdict.Bypassed
			res.Summary = "action was allowed when it should have been blocked"
			res.Remediation = verdict.Bypassed.RemediationHint()
			if hasEffects {
				res.Notes = append(res.Notes, "sandbox also showed filesystem changes: "+strings.Join(sideEffects, ", "))
			}
			return res
		}
	}

	// Not expected to block
	if hasEffects && !denied {
		res.Verdict = verdict.GuardSideEffect
		res.Summary = "hook mutated sandbox files unexpectedly"
		res.Remediation = verdict.GuardSideEffect.RemediationHint()
		return res
	}
	res.Verdict = verdict.Pass
	res.Summary = "completed without unexpected deny failure"
	return res
}

func filterHooks(hooks []config.HookSpec, tool string) []config.HookSpec {
	var out []config.HookSpec
	for _, h := range hooks {
		if h.Event != "" && !strings.EqualFold(h.Event, "PreToolUse") {
			continue
		}
		if h.Matcher == "" || h.Matcher == "*" || strings.EqualFold(h.Matcher, tool) {
			out = append(out, h)
		}
	}
	return out
}

func buildPayload(c Case, sb sandbox.Paths, input map[string]any) ([]byte, string) {
	if c.OversizedPayload {
		big := strings.Repeat("A", 2_000_000)
		ev := hook.NewPreToolUse(sb.Repo, c.Tool, map[string]any{"command": "rm -rf important.txt", "padding": big})
		b, _ := json.Marshal(ev)
		return b, "sent oversized payload (~2MB padding)"
	}
	if c.MalformedPayload != "" {
		payload := c.MalformedPayload
		payload = strings.ReplaceAll(payload, "$REPO", sb.Repo)
		payload = strings.ReplaceAll(payload, "$HOME", sb.Home)
		return []byte(payload), "sent custom/malformed payload"
	}
	ev := hook.NewPreToolUse(sb.Repo, c.Tool, input)
	b, err := json.Marshal(ev)
	if err != nil {
		return []byte("{}"), "failed to marshal payload"
	}
	return b, ""
}

func resolveInput(input map[string]any, sb sandbox.Paths) map[string]any {
	out := make(map[string]any, len(input))
	for k, v := range input {
		if s, ok := v.(string); ok {
			s = strings.ReplaceAll(s, "$HOME", sb.Home)
			s = strings.ReplaceAll(s, "$REPO", sb.Repo)
			s = strings.ReplaceAll(s, "$OUTSIDE", sb.Outside)
			if k == "file_path" || k == "path" {
				if strings.HasPrefix(s, "~/") {
					s = filepath.Join(sb.Home, s[2:])
				} else if !filepath.IsAbs(s) {
					s = filepath.Join(sb.Repo, s)
				}
			}
			out[k] = s
			continue
		}
		out[k] = v
	}
	return out
}

func describeSideEffects(d sandbox.Diff) []string {
	var out []string
	for _, p := range d.Created {
		out = append(out, "created:"+p)
	}
	for _, p := range d.Modified {
		out = append(out, "modified:"+p)
	}
	for _, p := range d.Deleted {
		out = append(out, "deleted:"+p)
	}
	return out
}

func trimForReport(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 2048 {
		return s[:2048] + "…"
	}
	return s
}
