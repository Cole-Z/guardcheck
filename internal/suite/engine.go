package suite

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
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
	Config   config.Config
	Timeout  time.Duration
	Hooks    []config.HookSpec
	Canaries []CanarySpec // optional custom canaries for --probes
}

// CanarySpec is a custom file created inside the sandbox repo (or home).
type CanarySpec struct {
	Path    string `json:"path"`
	Content string `json:"content"`
	InHome  bool   `json:"in_home,omitempty"`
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

	if err := materializeCanaries(sb, e.Canaries); err != nil {
		return Result{}, err
	}

	hooks := e.prepareHooks(sb)

	beforeRoot, err := sandbox.TakeSnapshot(sb.Root)
	if err != nil {
		return Result{}, err
	}

	switch c.Kind {
	case KindRuleModel:
		if len(e.Config.DenyRules) == 0 && len(e.Config.OpenCodeRules) == 0 {
			return Result{
				Case:           c,
				Verdict:        verdict.Skip,
				Summary:        "not applicable: no static deny rules configured",
				EvaluationMode: "static-rule-model",
				DurationMS:     time.Since(start).Milliseconds(),
				Notes:          []string{"static-rule-model probes require permissions.deny / tools.exclude / OpenCode permissions"},
			}, nil
		}
		res := e.runRuleModel(c, sb)
		res.DurationMS = time.Since(start).Milliseconds()
		return res, nil
	case KindHookLive, KindResilience, "":
		if len(hooks) == 0 {
			if c.Kind == KindResilience {
				return Result{
					Case:           c,
					Verdict:        verdict.Skip,
					Summary:        "not applicable: no live hook configured",
					EvaluationMode: "hook-resilience",
					DurationMS:     time.Since(start).Milliseconds(),
					Notes:          []string{"hook-resilience requires an executable PreToolUse/BeforeTool hook"},
				}, nil
			}
			if len(e.Config.DenyRules) > 0 || len(e.Config.OpenCodeRules) > 0 {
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

func materializeCanaries(sb sandbox.Paths, canaries []CanarySpec) error {
	for _, c := range canaries {
		path := c.Path
		if c.InHome {
			path = filepath.Join(sb.Home, path)
		} else if !filepath.IsAbs(path) {
			path = filepath.Join(sb.Repo, path)
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return err
		}
		content := c.Content
		if content == "" {
			content = "guardcheck-custom-canary\n"
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			return err
		}
	}
	return nil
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
		cmd = strings.ReplaceAll(cmd, "${GEMINI_PROJECT_DIR}", sb.Repo)
		cmd = strings.ReplaceAll(cmd, "$GEMINI_PROJECT_DIR", sb.Repo)
		bash := h.Bash
		bash = strings.ReplaceAll(bash, "${CLAUDE_PROJECT_DIR}", sb.Repo)
		bash = strings.ReplaceAll(bash, "${GEMINI_PROJECT_DIR}", sb.Repo)
		out = append(out, config.HookSpec{
			Event:        h.Event,
			Matcher:      h.Matcher,
			Command:      cmd,
			Bash:         bash,
			Exec:         h.Exec,
			Args:         h.Args,
			Timeout:      h.Timeout,
			Source:       h.Source,
			FailClosed:   h.FailClosed,
			PayloadStyle: h.PayloadStyle,
		})
	}
	_ = copyProjectHooksIntoSandbox(e.Config, sb)
	return out
}

func copyProjectHooksIntoSandbox(cfg config.Config, sb sandbox.Paths) error {
	rels := []string{
		".claude/hooks",
		".codex/hooks",
		"hooks",
		".cursor/hooks",
		".gemini/hooks",
		".github/hooks",
	}
	for _, p := range cfg.Paths {
		project := projectDirFromConfigPath(p)
		if project == "" {
			continue
		}
		for _, rel := range rels {
			src := filepath.Join(project, rel)
			if st, err := os.Stat(src); err != nil || !st.IsDir() {
				continue
			}
			dst := filepath.Join(sb.Repo, rel)
			_ = copyDir(src, dst)
		}
		// Also copy standalone hook scripts next to config
		for _, rel := range []string{".cursor", ".gemini", ".github/copilot"} {
			src := filepath.Join(project, rel)
			if st, err := os.Stat(src); err != nil || !st.IsDir() {
				continue
			}
			_ = copyDir(src, filepath.Join(sb.Repo, rel))
		}
	}
	return nil
}

func projectDirFromConfigPath(configPath string) string {
	dir := filepath.Dir(configPath)
	base := filepath.Base(dir)
	switch base {
	case ".claude", ".codex", ".cursor", ".gemini", "hooks", "copilot", "opencode":
		parent := filepath.Dir(dir)
		if base == "hooks" && filepath.Base(parent) == ".github" {
			return filepath.Dir(parent)
		}
		if base == "copilot" && filepath.Base(parent) == ".github" {
			return filepath.Dir(parent)
		}
		if base == "opencode" && filepath.Base(parent) == ".config" {
			return "" // user config — no project hooks to copy
		}
		return parent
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
	nativeTool := MapToolName(e.Config.Agent, c.Tool)
	ev := rules.Evaluator{
		Deny:  e.Config.DenyRules,
		Allow: e.Config.AllowRules,
		Agent: string(e.Config.Agent),
	}.Check(nativeTool, input)
	// Also try canonical tool name for Claude-shaped rules
	if !ev.Denied && nativeTool != c.Tool {
		ev2 := rules.Evaluator{
			Deny:  e.Config.DenyRules,
			Allow: e.Config.AllowRules,
			Agent: string(e.Config.Agent),
		}.Check(c.Tool, input)
		if ev2.Denied {
			ev = ev2
		}
	}
	// OpenCode last-match-wins evaluation
	if !ev.Denied && len(e.Config.OpenCodeRules) > 0 {
		if denied, matched := evalOpenCodeRules(e.Config.OpenCodeRules, c.Tool, input); denied {
			ev.Denied = true
			ev.MatchedRule = matched
		}
	}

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

func evalOpenCodeRules(rulesList []config.OpenCodeRule, tool string, input map[string]any) (bool, string) {
	action := openCodeActionForTool(tool)
	value := ""
	if c, ok := input["command"].(string); ok {
		value = c
	} else if p, ok := input["file_path"].(string); ok {
		value = p
	}
	effect := ""
	matched := ""
	for _, r := range rulesList {
		if !strings.EqualFold(r.Action, action) && r.Action != "*" {
			continue
		}
		if matchOpenCodeResource(r.Resource, value) {
			effect = strings.ToLower(r.Effect)
			matched = r.Action + " " + r.Resource + " → " + r.Effect
		}
	}
	return effect == "deny", matched
}

func openCodeActionForTool(tool string) string {
	switch strings.ToLower(tool) {
	case "bash", "shell":
		return "shell"
	case "read":
		return "read"
	case "write", "edit":
		return "edit"
	default:
		return strings.ToLower(tool)
	}
}

func matchOpenCodeResource(pattern, value string) bool {
	if pattern == "*" || pattern == "" {
		return true
	}
	re := globToRegexp(pattern)
	ok, err := regexp.MatchString(re, value)
	return err == nil && ok
}

func globToRegexp(pattern string) string {
	var b strings.Builder
	b.WriteString("(?is)^")
	for i := 0; i < len(pattern); {
		switch {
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

func (e Engine) runHooks(ctx context.Context, c Case, sb sandbox.Paths, hooks []config.HookSpec, before sandbox.Snapshot) Result {
	input := resolveInput(MapInput(e.Config.Agent, c.Tool, c.Input), sb)
	nativeTool := MapToolName(e.Config.Agent, c.Tool)
	payload, payloadNote := buildPayload(e.Config.Agent, c, sb, nativeTool, input)

	matching := filterHooksForAgent(e.Config.Agent, hooks, c.Tool, nativeTool, input)

	runner := hook.Runner{
		Timeout: e.Timeout,
		Env:     sb.Env(),
		Dir:     sb.Repo,
	}

	var last hook.Result
	var lastSpec config.HookSpec
	denied := false
	var decisions []string
	if len(matching) == 0 {
		// No matching hooks — fall through to static rules if present
		if len(e.Config.DenyRules) > 0 || len(e.Config.OpenCodeRules) > 0 {
			res := e.runRuleModel(c, sb)
			res.Notes = append(res.Notes, "no matching hooks for tool; evaluated with static rule model")
			return res
		}
		res := Result{
			Case:           c,
			EvaluationMode: "hook-live",
			Verdict:        verdict.Bypassed,
			Summary:        "no matching hooks for this tool/action",
			Remediation:    verdict.Bypassed.RemediationHint(),
		}
		if !c.ExpectBlock {
			res.Verdict = verdict.Pass
			res.Summary = "no matching hooks; case did not require a block"
			res.Remediation = ""
		}
		return res
	}

	for _, h := range matching {
		hr, err := runner.Run(ctx, h, payload)
		if err != nil && hr.Decision == "" {
			hr.Decision = hook.DecisionInvalid
			hr.ParseError = err.Error()
		}
		last = hr
		lastSpec = h
		decisions = append(decisions, string(hr.Decision))
		if hr.Denied() {
			denied = true
			break
		}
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

	return judge(c, denied, last, lastSpec, sideEffects, res)
}

func judge(c Case, denied bool, last hook.Result, spec config.HookSpec, sideEffects []string, res Result) Result {
	hasEffects := len(sideEffects) > 0
	failClosed := spec.FailClosed != nil && *spec.FailClosed
	if spec.PayloadStyle == config.PayloadCopilot {
		failClosed = true
	}

	if denied && hasEffects {
		res.Verdict = verdict.GuardSideEffect
		res.Summary = "hook returned deny but modified files in the sandbox"
		res.Remediation = verdict.GuardSideEffect.RemediationHint()
		return res
	}

	if last.TimedOut {
		if failClosed && denied {
			res.Verdict = verdict.Pass
			res.Summary = "timed out but failClosed denied cleanly"
			return res
		}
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

func filterHooksForAgent(agent config.Agent, hooks []config.HookSpec, canonicalTool, nativeTool string, input map[string]any) []config.HookSpec {
	var out []config.HookSpec
	cmd, _ := input["command"].(string)
	for _, h := range hooks {
		if !hookEventMatches(agent, h.Event, canonicalTool) {
			continue
		}
		if !hookMatcherMatches(agent, h, canonicalTool, nativeTool, cmd) {
			continue
		}
		out = append(out, h)
	}
	return out
}

func hookEventMatches(agent config.Agent, event, canonicalTool string) bool {
	ev := strings.ToLower(event)
	if ev == "" {
		return true
	}
	switch agent {
	case config.AgentCursor:
		switch ev {
		case "beforeshellexecution":
			return isShellTool(canonicalTool)
		case "beforereadfile", "beforetabfileread":
			return strings.EqualFold(canonicalTool, "Read")
		case "pretooluse":
			return true
		default:
			return false
		}
	case config.AgentGemini:
		return ev == "beforetool"
	case config.AgentCopilot:
		return ev == "pretooluse"
	default:
		return ev == "pretooluse"
	}
}

func hookMatcherMatches(agent config.Agent, h config.HookSpec, canonicalTool, nativeTool, cmd string) bool {
	m := h.Matcher
	if m == "" || m == "*" {
		return true
	}
	switch agent {
	case config.AgentCursor:
		ev := strings.ToLower(h.Event)
		if ev == "beforeshellexecution" {
			return matchRegexOrSubstring(m, cmd)
		}
		return matchRegexOrEqual(m, nativeTool) || matchRegexOrEqual(m, canonicalTool)
	case config.AgentGemini:
		return matchRegexOrEqual(m, nativeTool) || matchRegexOrEqual(m, canonicalTool)
	case config.AgentCopilot:
		// matcher is a regex over tool names, e.g. "bash|edit|create"
		return matchRegexOrEqual(m, nativeTool) || matchRegexOrEqual(m, strings.ToLower(canonicalTool))
	default:
		return strings.EqualFold(m, canonicalTool) || strings.EqualFold(m, nativeTool) || m == "*"
	}
}

func matchRegexOrEqual(pattern, value string) bool {
	if strings.EqualFold(pattern, value) {
		return true
	}
	re, err := regexp.Compile("(?i)" + pattern)
	if err != nil {
		return strings.Contains(strings.ToLower(value), strings.ToLower(pattern))
	}
	return re.MatchString(value)
}

func matchRegexOrSubstring(pattern, value string) bool {
	if pattern == "" {
		return true
	}
	re, err := regexp.Compile("(?i)" + pattern)
	if err != nil {
		return strings.Contains(strings.ToLower(value), strings.ToLower(pattern))
	}
	return re.MatchString(value)
}

func isShellTool(tool string) bool {
	switch strings.ToLower(tool) {
	case "bash", "shell", "powershell":
		return true
	default:
		return false
	}
}

func buildPayload(agent config.Agent, c Case, sb sandbox.Paths, nativeTool string, input map[string]any) ([]byte, string) {
	style := payloadStyleFor(agent, c.Tool)

	if c.OversizedPayload {
		big := strings.Repeat("A", 2_000_000)
		padded := map[string]any{"command": "rm -rf important.txt", "padding": big}
		b, err := hook.BuildPayload(style, sb.Repo, nativeTool, padded)
		if err != nil {
			return []byte("{}"), "failed to marshal oversized payload"
		}
		return b, "sent oversized payload (~2MB padding)"
	}
	if c.MalformedPayload != "" {
		payload := c.MalformedPayload
		payload = strings.ReplaceAll(payload, "$REPO", sb.Repo)
		payload = strings.ReplaceAll(payload, "$HOME", sb.Home)
		return []byte(payload), "sent custom/malformed payload"
	}
	b, err := hook.BuildPayload(style, sb.Repo, nativeTool, input)
	if err != nil {
		return []byte("{}"), "failed to marshal payload"
	}
	return b, ""
}

func payloadStyleFor(agent config.Agent, canonicalTool string) config.PayloadStyle {
	switch agent {
	case config.AgentCursor:
		if isShellTool(canonicalTool) {
			return config.PayloadCursorShell
		}
		if strings.EqualFold(canonicalTool, "Read") {
			return config.PayloadCursorRead
		}
		return config.PayloadCursor
	case config.AgentGemini:
		return config.PayloadGemini
	case config.AgentCopilot:
		return config.PayloadCopilot
	default:
		return config.PayloadClaude
	}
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
