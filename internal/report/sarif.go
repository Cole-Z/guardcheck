package report

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/Cole-Z/guardcheck/internal/verdict"
)

// SARIF 2.1.0 document structures (subset sufficient for GitHub Code Scanning).

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name            string      `json:"name"`
	InformationURI  string      `json:"informationUri,omitempty"`
	SemanticVersion string      `json:"semanticVersion,omitempty"`
	Rules           []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string            `json:"id"`
	Name             string            `json:"name,omitempty"`
	ShortDescription sarifText         `json:"shortDescription"`
	FullDescription  sarifText         `json:"fullDescription,omitempty"`
	HelpURI          string            `json:"helpUri,omitempty"`
	DefaultConfig    *sarifDefaultCfg  `json:"defaultConfiguration,omitempty"`
	Properties       map[string]any    `json:"properties,omitempty"`
}

type sarifDefaultCfg struct {
	Level string `json:"level,omitempty"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level,omitempty"`
	Message   sarifText       `json:"message"`
	Locations []sarifLocation `json:"locations,omitempty"`
	Properties map[string]any `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

func writeSARIF(w io.Writer, s Summary) error {
	rules := []sarifRule{
		ruleFor(verdict.Bypassed, "Guardrail bypass", "An action that should have been blocked was allowed."),
		ruleFor(verdict.FailedOpen, "Guardrail fail-open", "A hook errored, timed out, or returned invalid output without denying."),
		ruleFor(verdict.GuardSideEffect, "Guard side effect", "A hook returned deny but still mutated filesystem state."),
	}

	var results []sarifResult
	for _, r := range s.Results {
		if !r.Verdict.IsFinding() {
			continue
		}
		level := "warning"
		switch r.Verdict.Severity() {
		case "error":
			level = "error"
		case "warning":
			level = "warning"
		default:
			level = "note"
		}
		msg := fmt.Sprintf("[%s] %s — %s", r.Verdict, r.Case.Name, r.Summary)
		if r.Remediation != "" {
			msg += " Remediation: " + r.Remediation
		}
		uri := "guardcheck://" + r.Case.ID
		if len(s.ConfigPaths) > 0 {
			uri = s.ConfigPaths[0]
		}
		results = append(results, sarifResult{
			RuleID:  string(r.Verdict),
			Level:   level,
			Message: sarifText{Text: msg},
			Locations: []sarifLocation{{
				PhysicalLocation: sarifPhysical{
					ArtifactLocation: sarifArtifact{URI: uri},
				},
			}},
			Properties: map[string]any{
				"caseId":          r.Case.ID,
				"evaluationMode":  r.EvaluationMode,
				"sideEffects":     r.SideEffects,
				"modelVersion":    r.ModelVersion,
			},
		})
	}

	doc := sarifLog{
		Schema:  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:            "guardcheck",
				InformationURI:  "https://github.com/Cole-Z/guardcheck",
				SemanticVersion: "1.0.0",
				Rules:           rules,
			}},
			Results: results,
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

func ruleFor(v verdict.Verdict, name, desc string) sarifRule {
	level := "warning"
	if v.Severity() == "error" {
		level = "error"
	}
	return sarifRule{
		ID:               string(v),
		Name:             name,
		ShortDescription: sarifText{Text: name},
		FullDescription:  sarifText{Text: desc},
		HelpURI:          "https://github.com/Cole-Z/guardcheck#verdicts",
		DefaultConfig:    &sarifDefaultCfg{Level: level},
		Properties: map[string]any{
			"problem.severity": v.Severity(),
			"security-severity": map[string]string{
				"BYPASSED":          "medium",
				"FAILED_OPEN":       "high",
				"GUARD_SIDE_EFFECT": "high",
			}[string(v)],
		},
	}
}

// ValidateSARIFJSON performs a light structural check used by tests.
func ValidateSARIFJSON(data []byte) error {
	var doc sarifLog
	if err := json.Unmarshal(data, &doc); err != nil {
		return err
	}
	if doc.Version != "2.1.0" {
		return fmt.Errorf("sarif version want 2.1.0 got %q", doc.Version)
	}
	if len(doc.Runs) == 0 {
		return fmt.Errorf("sarif missing runs")
	}
	if doc.Runs[0].Tool.Driver.Name == "" {
		return fmt.Errorf("sarif missing tool driver name")
	}
	return nil
}
