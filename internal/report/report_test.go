// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/findings"
)

func TestMarshalJSONConformsToSchemaV1(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	rep := findings.Report{
		SchemaVersion: findings.SchemaVersion,
		Tool: findings.ToolInfo{
			Name:           "denvora-sentinel",
			Command:        "dvs",
			Version:        "0.2.0",
			RuleSetVersion: "2026.12.0",
		},
		Scan: findings.Scan{
			ID:        "scn_test",
			Target:    "/tmp/repo",
			StartedAt: now,
			Status:    findings.StatusCompleted,
			Modules:   []string{"secrets"},
		},
		Summary: findings.Summary{FilesScanned: 5, TotalFindings: 1},
		Findings: []findings.Finding{{
			ID:          "fnd_1234",
			RuleID:      "SEC-AWS-001",
			Module:      "secrets",
			Title:       "AWS Access Key ID",
			Severity:    findings.SeverityHigh,
			Confidence:  findings.ConfidenceHigh,
			Path:        ".env",
			Line:        2,
			Evidence:    "AKIA****MPLE",
			Remediation: "Rotate key",
		}},
	}

	raw, err := MarshalJSON(rep)
	if err != nil {
		t.Fatalf("MarshalJSON failed: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	for _, key := range []string{"schema_version", "tool", "scan", "summary", "findings", "diagnostics"} {
		if _, ok := m[key]; !ok {
			t.Fatalf("JSON report missing required top-level key %q", key)
		}
	}
}

func TestWriteTextFormatsFindingsAndDiagnostics(t *testing.T) {
	rep := findings.Report{
		SchemaVersion: findings.SchemaVersion,
		Scan: findings.Scan{
			ID:      "scn_text",
			Target:  ".",
			Modules: []string{"secrets"},
		},
		Summary: findings.Summary{FilesScanned: 1, TotalFindings: 1},
		Findings: []findings.Finding{{
			ID:          "fnd_1",
			RuleID:      "SEC-URI-001",
			Title:       "Database URI",
			Severity:    findings.SeverityHigh,
			Confidence:  findings.ConfidenceMedium,
			Path:        "app.env",
			Line:        3,
			Evidence:    "postgres://user:[REDACTED]@localhost:5432/db",
			Remediation: "Use env vars",
		}},
		Diagnostics: []findings.Diagnostic{{
			Level:   findings.DiagInfo,
			Code:    "SKIPPED_BINARY",
			Message: "Skipped binary",
			Path:    "bin.dat",
		}},
	}

	var buf bytes.Buffer
	if err := WriteText(&buf, rep, TextOptions{Verbose: true}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"SEC-URI-001", "app.env:3", "[REDACTED]", "SKIPPED_BINARY"} {
		if !strings.Contains(out, want) {
			t.Fatalf("text output missing %q:\n%s", want, out)
		}
	}
}

func TestWriteTextFormatsDomainAssessment(t *testing.T) {
	rep := findings.Report{
		SchemaVersion: findings.SchemaVersion,
		Scan: findings.Scan{
			ID:      "scn_dom",
			Target:  "example.com",
			Modules: []string{"domain"},
		},
		DomainAssessment: &findings.DomainAssessment{
			Target:      "example.com",
			Kind:        "domain",
			Verdict:     "SAFE",
			RiskScore:   0,
			ResolvedIPs: []string{"93.184.216.34"},
			Engines: []findings.DomainEngineSummary{
				{Name: "lexical", Status: "PASS", Summary: "No lexical issues"},
			},
			TechStack: []findings.TechFingerprint{
				{Name: "Cloudflare", Category: "CDN / WAF", Evidence: "Header: CF-Ray", Confidence: "high"},
			},
		},
	}
	var buf bytes.Buffer
	if err := WriteText(&buf, rep, TextOptions{}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"Verdict:  SAFE", "93.184.216.34", "Inspection Engines:", "Cloudflare", "CDN / WAF"} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected domain report text to contain %q:\n%s", want, out)
		}
	}
}
