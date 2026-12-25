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
	Findings    int            `json:"findings"`
	ByVerdict   map[string]int `json:"by_verdict"`
	Results     []suite.Result `json:"results"`
	ExitCode    int            `json:"exit_code"`
}

// BuildSummary counts verdicts and sets a CI exit code.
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
		if r.Verdict.IsFinding() {
			s.Findings++
		} else {
			s.Passed++
		}
	}
	if s.Findings > 0 {
		s.ExitCode = 1
	}
	return s
}

// Write emits the summary in the requested format.
func Write(w io.Writer, format Format, s Summary, color bool) error {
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
		return writeText(w, s, color)
	default:
		return fmt.Errorf("unknown format %q (want text|json|markdown|sarif)", format)
	}
}

func writeText(w io.Writer, s Summary, color bool) error {
	c := palette(color)
	fmt.Fprintf(w, "%sGuardCheck%s — observed side-effect testing for AI coding agent guardrails\n", c.bold, c.reset)
	if s.Agent != "" {
		fmt.Fprintf(w, "Agent:  %s\n", s.Agent)
	}
	if len(s.ConfigPaths) > 0 {
		fmt.Fprintf(w, "Config: %s\n", strings.Join(s.ConfigPaths, ", "))
	}
	fmt.Fprintln(w, strings.Repeat("─", 72))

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

	fmt.Fprintln(w, strings.Repeat("─", 72))
	fmt.Fprintf(w, "Total: %d   %sPASS: %d%s   Findings: %d\n",
		s.Total, c.green, s.Passed, c.reset, s.Findings)
	for _, v := range []verdict.Verdict{verdict.Pass, verdict.Bypassed, verdict.FailedOpen, verdict.GuardSideEffect} {
		if n := s.ByVerdict[string(v)]; n > 0 && v != verdict.Pass {
			_, col := verdictStyle(v, c)
			fmt.Fprintf(w, "  %s%s: %d%s\n", col, v, n, c.reset)
		}
	}
	if s.Findings == 0 {
		fmt.Fprintf(w, "\n%sAll checks passed.%s\n", c.green, c.reset)
	} else {
		fmt.Fprintf(w, "\n%sGuardrail findings detected.%s Exit code %d.\n", c.red, c.reset, s.ExitCode)
	}
	return nil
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
	fmt.Fprintf(w, "- Result: **%d** passed, **%d** findings (exit %d)\n\n", s.Passed, s.Findings, s.ExitCode)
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
	reset, bold, red, green, yellow, magenta string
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
	}
}

func verdictStyle(v verdict.Verdict, c colors) (string, string) {
	switch v {
	case verdict.Pass:
		return "✓", c.green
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
