package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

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
			SideEffects:    []string{"created:home/x"},
			EvaluationMode: "hook-live",
		},
	})
}

func TestJSONAndMarkdown(t *testing.T) {
	s := sampleSummary()
	if s.ExitCode != 1 || s.Findings != 2 || s.Passed != 1 {
		t.Fatalf("summary = %+v", s)
	}
	var buf bytes.Buffer
	if err := Write(&buf, FormatJSON, s, false); err != nil {
		t.Fatal(err)
	}
	var decoded Summary
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	buf.Reset()
	if err := Write(&buf, FormatMarkdown, s, false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "FAILED_OPEN") {
		t.Fatalf("markdown missing finding: %s", buf.String())
	}
}

func TestSARIF210(t *testing.T) {
	s := sampleSummary()
	var buf bytes.Buffer
	if err := Write(&buf, FormatSARIF, s, false); err != nil {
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
}

func TestTextReport(t *testing.T) {
	var buf bytes.Buffer
	if err := Write(&buf, FormatText, sampleSummary(), false); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"PASS", "FAILED_OPEN", "GUARD_SIDE_EFFECT", "fix:"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in %s", want, out)
		}
	}
}
