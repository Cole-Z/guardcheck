package verdict

import "testing"

func TestIsFindingAndHints(t *testing.T) {
	if Pass.IsFinding() {
		t.Fatal("PASS should not be a finding")
	}
	if Skip.IsFinding() {
		t.Fatal("SKIP should not be a finding")
	}
	if Skip.RemediationHint() != "" {
		t.Fatal("SKIP should not have remediation")
	}
	if Skip.Severity() != "none" {
		t.Fatalf("SKIP severity = %q", Skip.Severity())
	}
	for _, v := range []Verdict{Bypassed, FailedOpen, GuardSideEffect} {
		if !v.IsFinding() {
			t.Fatalf("%s should be a finding", v)
		}
		if v.RemediationHint() == "" {
			t.Fatalf("%s missing remediation", v)
		}
	}
}
