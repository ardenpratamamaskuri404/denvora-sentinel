// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package findings

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestNewIDIsDeterministicAndPrefixed(t *testing.T) {
	id1 := NewID("SEC-AWS-001", "config/dev.env", 12, "AKIA****MPLE")
	id2 := NewID("SEC-AWS-001", "config/dev.env", 12, "AKIA****MPLE")
	id3 := NewID("SEC-AWS-001", "config/dev.env", 13, "AKIA****MPLE")

	if !strings.HasPrefix(id1, "fnd_") || len(id1) != 20 {
		t.Fatalf("unexpected finding ID format: %q", id1)
	}
	if id1 != id2 {
		t.Fatalf("expected deterministic ID, got %q != %q", id1, id2)
	}
	if id1 == id3 {
		t.Fatal("expected distinct IDs for different line numbers")
	}
}

func TestFindingValidationAndReportJSON(t *testing.T) {
	now := time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC)
	f := Finding{
		ID:          NewID("SEC-AWS-001", "config/dev.env", 12, "AKIA****MPLE"),
		RuleID:      "SEC-AWS-001",
		Module:      "secrets",
		Title:       "AWS Access Key ID",
		Description: "Synthetic example finding.",
		Severity:    SeverityHigh,
		Confidence:  ConfidenceHigh,
		Path:        "config/dev.env",
		Line:        12,
		Evidence:    "AWS_ACCESS_KEY_ID=AKIA****MPLE",
		Remediation: "Rotate key and inject via environment.",
	}
	if err := f.Validate(); err != nil {
		t.Fatalf("unexpected validation error: %v", err)
	}

	report := Report{
		SchemaVersion: SchemaVersion,
		Tool: ToolInfo{
			Name:           "denvora-sentinel",
			Command:        "dvs",
			Version:        "0.1.0",
			RuleSetVersion: "2026.12.0",
		},
		Scan: Scan{
			ID:             "scn_sample_01",
			Target:         ".",
			StartedAt:      now,
			FinishedAt:     &now,
			DurationMs:     120,
			Status:         StatusCompleted,
			RuleSetVersion: "2026.12.0",
			Modules:        []string{"secrets"},
			Offline:        true,
			FindingCount:   1,
		},
		Summary:     Summarize(10, 2, []Finding{f}),
		Findings:    []Finding{f},
		Diagnostics: []Diagnostic{},
	}

	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal report failed: %v", err)
	}
	var decoded Report
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal report failed: %v", err)
	}
	if decoded.SchemaVersion != SchemaVersion || decoded.Summary.BySeverity.High != 1 {
		t.Fatalf("unexpected decoded report: %+v", decoded)
	}
}

func TestFindingValidateRejectsInvalidFields(t *testing.T) {
	base := Finding{
		ID:         "fnd_1234",
		RuleID:     "SEC-001",
		Module:     "secrets",
		Title:      "Test",
		Severity:   SeverityMedium,
		Confidence: ConfidenceMedium,
		Line:       1,
	}

	bad := base
	bad.Severity = Severity("extreme")
	if err := bad.Validate(); err == nil {
		t.Fatal("expected error for invalid severity")
	}

	bad = base
	bad.Confidence = Confidence("certain")
	if err := bad.Validate(); err == nil {
		t.Fatal("expected error for invalid confidence")
	}

	bad = base
	bad.Line = -1
	if err := bad.Validate(); err == nil {
		t.Fatal("expected error for negative line")
	}
}
