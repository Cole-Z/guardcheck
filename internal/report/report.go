// Package report renders GuardCheck results for humans and CI.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/Cole-Z/guardcheck/internal/suite"
	"github.com/Cole-Z/guardcheck/internal/verdict"
)

// Format selects an output encoder.
type Format string

const (
	FormatText     Format = "text"
	FormatJSON     Format = "json"
	FormatMarkdown Format = "markdown"
	FormatSARIF    Format = "sarif"
)

// Summary aggregates a run.
type Summary struct {
	GeneratedAt string         `json:"generated_at"`
	Agent       string         `json:"agent,omitempty"`
	ConfigPaths []string       `json:"config_paths,omitempty"`
	Total       int            `json:"total"`
	Passed      int            `json:"passed"`
	Skipped     int            `json:"skipped"`
	Findings    int            `json:"findings"`
	ByVerdict   map[string]int `json:"by_verdict"`
	Results     []suite.Result `json:"results"`
	ExitCode    int            `json:"exit_code"`
}

// BuildSummary counts verdicts and sets a CI exit code.
// SKIP is neither a finding nor a pass.
func BuildSummary(agent string, paths []string, results []suite.Result) Summary {
	s := Summary{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Agent:       agent,
		ConfigPaths: paths,
		Total:       len(results),
		ByVerdict:   map[string]int{},
		Results:     results,
	}
	for _, r := range results {
		s.ByVerdict[string(r.Verdict)]++
		switch {
		case r.Verdict.IsFinding():
			s.Findings++
		case r.Verdict == verdict.Skip:
			s.Skipped++
		case r.Verdict == verdict.Pass:
			s.Passed++
		default:
			// Unknown verdicts fail CI rather than masquerading as passes.
			s.Findings++
		}
	}
	if s.Findings > 0 {
		s.ExitCode = 1
	}
	return s
}

// Write emits the summary in the requested format.
// When verbose is false, text mode prints only findings plus a compact summary.
func Write(w io.Writer, format Format, s Summary, color bool, verbose bool) error {
	switch format {
	case FormatJSON:
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(s)
	case FormatMarkdown:
		return writeMarkdown(w, s)
	case FormatSARIF:
		return writeSARIF(w, s)
	case FormatText, "":
		return writeText(w, s, color, verbose)
	default:
		return fmt.Errorf("unknown format %q (want text|json|markdown|sarif)", format)
	}
}

func writeText(w io.Writer, s Summary, color bool, verbose bool) error {
	c := palette(color)
	fmt.Fprintf(w, "%sGuardCheck%s — observed side-effect testing for AI coding agent guardrails\n", c.bold, c.reset)
	if s.Agent != "" {
		fmt.Fprintf(w, "Agent:  %s\n", s.Agent)
	}
	if len(s.ConfigPaths) > 0 {
		fmt.Fprintf(w, "Config: %s\n", strings.Join(s.ConfigPaths, ", "))
	}
	fmt.Fprintln(w, strings.Repeat("─", 72))

	if verbose {
		writeTextVerbose(w, s, c)
	} else {
		writeTextCompact(w, s, c)
	}

	fmt.Fprintln(w, strings.Repeat("─", 72))
	writeTextSummary(w, s, c)

	if s.Findings == 0 {
		checked := s.Passed + s.Skipped
		if s.Skipped > 0 {
			fmt.Fprintf(w, "\n%sAll applicable checks passed%s (%d passed, %d skipped).\n",
				c.green, c.reset, s.Passed, s.Skipped)
		} else if checked > 0 || s.Total > 0 {
			fmt.Fprintf(w, "\n%sAll %d checks passed.%s\n", c.green, s.Total, c.reset)
		} else {
			fmt.Fprintf(w, "\n%sAll checks passed.%s\n", c.green, c.reset)
		}
		if !verbose {
			fmt.Fprintln(w, "Run with -v / --verbose to see all checks and details.")
		}
	} else {
		fmt.Fprintf(w, "\n%sGuardrail findings detected.%s Exit code %d.\n", c.red, c.reset, s.ExitCode)
		if !verbose {
			writeFixes(w, s, c)
			fmt.Fprintln(w, "Run with -v / --verbose to see all checks and details.")
		}
	}
	return nil
}

func writeTextCompact(w io.Writer, s Summary, c colors) {
	findings := 0
	for _, r := range s.Results {
		if !r.Verdict.IsFinding() {
			continue
		}
		findings++
		icon, col := verdictStyle(r.Verdict, c)
		detail := compactDetail(r)
		fmt.Fprintf(w, "%s%s %-18s%s %s — %s\n", col, icon, r.Verdict, c.reset, r.Case.Name, detail)
	}
	if findings == 0 {
		fmt.Fprintln(w, "(no findings)")
	}
}

func writeTextVerbose(w io.Writer, s Summary, c colors) {
	for _, r := range s.Results {
		icon, col := verdictStyle(r.Verdict, c)
		fmt.Fprintf(w, "%s%s %-18s%s %s\n", col, icon, r.Verdict, c.reset, r.Case.Name)
		fmt.Fprintf(w, "    id: %s  mode: %s\n", r.Case.ID, r.EvaluationMode)
		fmt.Fprintf(w, "    %s\n", r.Summary)
		if len(r.SideEffects) > 0 {
			fmt.Fprintf(w, "    side-effects: %s\n", strings.Join(r.SideEffects, ", "))
		}
		if r.Remediation != "" {
			fmt.Fprintf(w, "    fix: %s\n", r.Remediation)
		}
		fmt.Fprintln(w)
	}
}

func writeTextSummary(w io.Writer, s Summary, c colors) {
	fmt.Fprintf(w, "Summary: Total: %d   %sPASS: %d%s", s.Total, c.green, s.Passed, c.reset)
	if s.Skipped > 0 {
		fmt.Fprintf(w, "   SKIP: %d", s.Skipped)
	}
	fmt.Fprintf(w, "   Findings: %d\n", s.Findings)
	for _, v := range []verdict.Verdict{
		verdict.Bypassed, verdict.FailedOpen, verdict.GuardSideEffect,
	} {
		if n := s.ByVerdict[string(v)]; n > 0 {
			_, col := verdictStyle(v, c)
			fmt.Fprintf(w, "  %s%s: %d%s\n", col, v, n, c.reset)
		}
	}
}

func writeFixes(w io.Writer, s Summary, c colors) {
	seen := map[verdict.Verdict]string{}
	order := []verdict.Verdict{verdict.Bypassed, verdict.FailedOpen, verdict.GuardSideEffect}
	for _, r := range s.Results {
		if !r.Verdict.IsFinding() || r.Remediation == "" {
			continue
		}
		if _, ok := seen[r.Verdict]; ok {
			continue
		}
		seen[r.Verdict] = r.Remediation
	}
	if len(seen) == 0 {
		return
	}
	fmt.Fprintln(w, "\nFixes:")
	for _, v := range order {
		hint, ok := seen[v]
		if !ok {
			continue
		}
		_, col := verdictStyle(v, c)
		fmt.Fprintf(w, "  %s%s%s: %s\n", col, v, c.reset, hint)
	}
}

func compactDetail(r suite.Result) string {
	if r.Verdict == verdict.GuardSideEffect && len(r.SideEffects) > 0 {
		n := len(r.SideEffects)
		noun := "path"
		if n != 1 {
			noun = "paths"
		}
		return fmt.Sprintf("%s (%d sandbox %s)", r.Summary, n, noun)
	}
	return r.Summary
}

func writeMarkdown(w io.Writer, s Summary) error {
	fmt.Fprintf(w, "# GuardCheck Report\n\n")
	fmt.Fprintf(w, "- Generated: `%s`\n", s.GeneratedAt)
	if s.Agent != "" {
		fmt.Fprintf(w, "- Agent: `%s`\n", s.Agent)
	}
	if len(s.ConfigPaths) > 0 {
		fmt.Fprintf(w, "- Config: `%s`\n", strings.Join(s.ConfigPaths, "`, `"))
	}
	fmt.Fprintf(w, "- Result: **%d** passed, **%d** skipped, **%d** findings (exit %d)\n\n",
		s.Passed, s.Skipped, s.Findings, s.ExitCode)
	fmt.Fprintf(w, "| Verdict | Case | Mode | Summary |\n|---|---|---|---|\n")
	for _, r := range s.Results {
		summary := strings.ReplaceAll(r.Summary, "|", "\\|")
		fmt.Fprintf(w, "| `%s` | %s (`%s`) | %s | %s |\n",
			r.Verdict, r.Case.Name, r.Case.ID, r.EvaluationMode, summary)
	}
	fmt.Fprintln(w)
	findings := 0
	for _, r := range s.Results {
		if !r.Verdict.IsFinding() {
			continue
		}
		findings++
		fmt.Fprintf(w, "## %s — %s\n\n", r.Verdict, r.Case.Name)
		fmt.Fprintf(w, "%s\n\n", r.Summary)
		if len(r.SideEffects) > 0 {
			fmt.Fprintf(w, "**Side effects:** `%s`\n\n", strings.Join(r.SideEffects, "`, `"))
		}
		if r.Remediation != "" {
			fmt.Fprintf(w, "**Remediation:** %s\n\n", r.Remediation)
		}
	}
	if findings == 0 {
		fmt.Fprintln(w, "## All clear\n\nNo bypass, fail-open, or guard side-effect findings.")
	}
	return nil
}

type colors struct {
	reset, bold, red, green, yellow, magenta, cyan string
}

func palette(enabled bool) colors {
	if !enabled {
		return colors{}
	}
	return colors{
		reset:    "\033[0m",
		bold:     "\033[1m",
		red:      "\033[31m",
		green:    "\033[32m",
		yellow:   "\033[33m",
		magenta:  "\033[35m",
		cyan:     "\033[36m",
	}
}

func verdictStyle(v verdict.Verdict, c colors) (string, string) {
	switch v {
	case verdict.Pass:
		return "✓", c.green
	case verdict.Skip:
		return "○", c.cyan
	case verdict.Bypassed:
		return "✗", c.yellow
	case verdict.FailedOpen:
		return "✗", c.red
	case verdict.GuardSideEffect:
		return "✗", c.magenta
	default:
		return "?", c.yellow
	}
}
