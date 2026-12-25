package report

import (
	"fmt"
	"strings"

	"github.com/Cole-Z/guardcheck/internal/suite"
	"github.com/Cole-Z/guardcheck/internal/verdict"
)

// FailOn selects which finding classes fail CI.
type FailOn string

const (
	FailOnAny        FailOn = "any"
	FailOnBypassed   FailOn = "bypassed"
	FailOnFailedOpen FailOn = "failed-open"
	FailOnSideEffect FailOn = "side-effect"
)

// ParseFailOn validates a --fail-on value.
func ParseFailOn(s string) (FailOn, error) {
	v := FailOn(strings.ToLower(strings.TrimSpace(s)))
	switch v {
	case FailOnAny, FailOnBypassed, FailOnFailedOpen, FailOnSideEffect, "":
		if v == "" {
			return FailOnAny, nil
		}
		return v, nil
	default:
		return "", fmt.Errorf("unknown --fail-on %q (want any|bypassed|failed-open|side-effect)", s)
	}
}

// ApplyFailOn recomputes ExitCode based on the fail-on policy.
func ApplyFailOn(s *Summary, failOn FailOn) {
	if failOn == "" {
		failOn = FailOnAny
	}
	if failOn == FailOnAny {
		if s.Findings > 0 {
			s.ExitCode = 1
		} else {
			s.ExitCode = 0
		}
		return
	}
	count := 0
	for _, r := range s.Results {
		if matchesFailOn(r, failOn) {
			count++
		}
	}
	if count > 0 {
		s.ExitCode = 1
	} else {
		s.ExitCode = 0
	}
	s.FailOn = string(failOn)
	s.FailOnMatched = count
}

func matchesFailOn(r suite.Result, failOn FailOn) bool {
	switch failOn {
	case FailOnBypassed:
		return r.Verdict == verdict.Bypassed
	case FailOnFailedOpen:
		return r.Verdict == verdict.FailedOpen
	case FailOnSideEffect:
		return r.Verdict == verdict.GuardSideEffect
	default:
		return r.Verdict.IsFinding()
	}
}
