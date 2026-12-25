package verdict

import "testing"

func TestIsFindingAndHints(t *testing.T) {
	if Pass.IsFinding() {
		t.Fatal("PASS should not be a finding")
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
