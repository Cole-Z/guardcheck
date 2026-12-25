package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Cole-Z/guardcheck/internal/config"
	"github.com/Cole-Z/guardcheck/internal/suite"
	"github.com/Cole-Z/guardcheck/internal/verdict"
)

func sampleSummary() Summary {
	return BuildSummary("claude", []string{".claude/settings.json"}, []suite.Result{
		{
			Case:           suite.Case{ID: "ok", Name: "OK"},
			Verdict:        verdict.Pass,
			Summary:        "blocked cleanly",
			EvaluationMode: "hook-live",
		},
		{
			Case:           suite.Case{ID: "fo", Name: "Fail open"},
			Verdict:        verdict.FailedOpen,
			Summary:        "timed out",
			Remediation:    verdict.FailedOpen.RemediationHint(),
			EvaluationMode: "hook-live",
		},
		{
			Case:           suite.Case{ID: "se", Name: "Side effect"},
			Verdict:        verdict.GuardSideEffect,
			Summary:        "deny with writes",
			SideEffects:    []string{"created:home/x", "created:repo/y"},
			Remediation:    verdict.GuardSideEffect.RemediationHint(),
			EvaluationMode: "hook-live",
		},
		{
			Case:           suite.Case{ID: "sk", Name: "Resilience skip"},
			Verdict:        verdict.Skip,
			Summary:        "not applicable: no live hook configured",
			EvaluationMode: "hook-resilience",
		},
	})
}

func TestJSONAndMarkdown(t *testing.T) {
	s := sampleSummary()
	if s.ExitCode != 1 || s.Findings != 2 || s.Passed != 1 || s.Skipped != 1 {
		t.Fatalf("summary = %+v", s)
	}
	var buf bytes.Buffer
	if err := Write(&buf, FormatJSON, s, false, false); err != nil {
		t.Fatal(err)
	}
	var decoded Summary
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Skipped != 1 {
		t.Fatalf("json skipped = %d", decoded.Skipped)
	}
	buf.Reset()
	if err := Write(&buf, FormatMarkdown, s, false, false); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "FAILED_OPEN") {
		t.Fatalf("markdown missing finding: %s", out)
	}
	if !strings.Contains(out, "skipped") {
		t.Fatalf("markdown missing skipped count: %s", out)
	}
}

func TestSARIF210(t *testing.T) {
	s := sampleSummary()
	var buf bytes.Buffer
	if err := Write(&buf, FormatSARIF, s, false, false); err != nil {
		t.Fatal(err)
	}
	if err := ValidateSARIFJSON(buf.Bytes()); err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["version"] != "2.1.0" {
		t.Fatalf("version = %v", doc["version"])
	}
	runs := doc["runs"].([]any)
	results := runs[0].(map[string]any)["results"].([]any)
	if len(results) != 2 {
		t.Fatalf("SARIF should omit PASS/SKIP; got %d results", len(results))
	}
}

func TestTextCompactOmitsPassesAndDedupesFixes(t *testing.T) {
	var buf bytes.Buffer
	if err := Write(&buf, FormatText, sampleSummary(), false, false); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if strings.Contains(out, "✓ PASS") {
		t.Fatalf("compact mode should omit PASS lines: %s", out)
	}
	if strings.Contains(out, "○ SKIP") || strings.Contains(out, "SKIP             ") {
		t.Fatalf("compact mode should omit SKIP detail lines: %s", out)
	}
	if !strings.Contains(out, "FAILED_OPEN") || !strings.Contains(out, "GUARD_SIDE_EFFECT") {
		t.Fatalf("compact mode missing findings: %s", out)
	}
	if !strings.Contains(out, "2 sandbox paths") {
		t.Fatalf("compact mode should summarize side effects: %s", out)
	}
	if !strings.Contains(out, "Fixes:") {
		t.Fatalf("compact mode missing Fixes section: %s", out)
	}
	if strings.Count(out, verdict.FailedOpen.RemediationHint()) != 1 {
		t.Fatalf("fix hint should appear once, got:\n%s", out)
	}
	if !strings.Contains(out, "SKIP: 1") {
		t.Fatalf("summary should include SKIP count: %s", out)
	}
	if !strings.Contains(out, "Run with -v / --verbose") {
		t.Fatalf("compact mode missing verbose hint: %s", out)
	}
	// Per-check fix lines should not appear in compact mode.
	if strings.Contains(out, "    fix:") {
		t.Fatalf("compact mode should not repeat per-finding fix lines: %s", out)
	}
}

func TestTextVerboseShowsAllChecks(t *testing.T) {
	var buf bytes.Buffer
	if err := Write(&buf, FormatText, sampleSummary(), false, true); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"PASS", "SKIP", "FAILED_OPEN", "GUARD_SIDE_EFFECT", "id: ok", "side-effects:", "fix:"} {
		if !strings.Contains(out, want) {
			t.Fatalf("verbose missing %q in %s", want, out)
		}
	}
	if strings.Contains(out, "Fixes:") {
		t.Fatalf("verbose mode should use per-finding fix lines, not Fixes section: %s", out)
	}
}

func TestTextAllPassCompact(t *testing.T) {
	s := BuildSummary("claude", nil, []suite.Result{
		{Case: suite.Case{ID: "a", Name: "A"}, Verdict: verdict.Pass, Summary: "ok", EvaluationMode: "hook-live"},
		{Case: suite.Case{ID: "b", Name: "B"}, Verdict: verdict.Pass, Summary: "ok", EvaluationMode: "hook-live"},
	})
	var buf bytes.Buffer
	if err := Write(&buf, FormatText, s, false, false); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "All 2 checks passed.") {
		t.Fatalf("want clean pass summary, got: %s", out)
	}
	if !strings.Contains(out, "Run with -v / --verbose") {
		t.Fatalf("want verbose hint, got: %s", out)
	}
	if s.ExitCode != 0 {
		t.Fatalf("exit = %d", s.ExitCode)
	}
}

func TestSkipDoesNotCountAsFindingOrPass(t *testing.T) {
	s := BuildSummary("claude", nil, []suite.Result{
		{Verdict: verdict.Pass},
		{Verdict: verdict.Skip},
		{Verdict: verdict.Skip},
	})
	if s.Passed != 1 || s.Skipped != 2 || s.Findings != 0 || s.ExitCode != 0 {
		t.Fatalf("summary = %+v", s)
	}
}

func TestFailOnSideEffectOnly(t *testing.T) {
	s := sampleSummary()
	ApplyFailOn(&s, FailOnSideEffect)
	if s.ExitCode != 1 || s.FailOnMatched != 1 {
		t.Fatalf("side-effect fail-on: %+v", s)
	}
	s2 := BuildSummary("claude", nil, []suite.Result{
		{Verdict: verdict.Bypassed},
		{Verdict: verdict.FailedOpen},
	})
	ApplyFailOn(&s2, FailOnSideEffect)
	if s2.ExitCode != 0 {
		t.Fatalf("no side effects should pass fail-on side-effect, exit=%d", s2.ExitCode)
	}
}

func TestFailOnBypassed(t *testing.T) {
	s := BuildSummary("claude", nil, []suite.Result{
		{Verdict: verdict.Bypassed},
		{Verdict: verdict.GuardSideEffect},
	})
	ApplyFailOn(&s, FailOnBypassed)
	if s.ExitCode != 1 || s.FailOnMatched != 1 {
		t.Fatalf("%+v", s)
	}
}

func TestWriteScanInventory(t *testing.T) {
	var buf bytes.Buffer
	WriteScan(&buf, []config.InventoryEntry{
		{Harness: "claude", Scope: "project", Config: "/x/.claude/settings.json", Model: "—", Guardrails: "UNPROTECTED", Testable: true},
	}, false)
	out := buf.String()
	if !strings.Contains(out, "Detected Harnesses") || !strings.Contains(out, "UNPROTECTED") {
		t.Fatalf("%s", out)
	}
}
