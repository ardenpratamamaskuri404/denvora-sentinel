// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package codeaudit

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/config"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/findings"
)

func TestCodeAuditSampleFixturesAndFalsePositives(t *testing.T) {
	scanner, err := NewScanner()
	if err != nil {
		t.Fatalf("NewScanner failed: %v", err)
	}

	sampleDir := filepath.Join("..", "..", "..", "testdata", "sample-code")
	res, err := scanner.Scan(context.Background(), ScanOptions{
		Target: sampleDir,
		Config: config.Default(),
	})
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}

	gotRules := make(map[string]bool)
	for _, f := range res.Findings {
		gotRules[f.RuleID] = true
		if f.Path == "clean.go" {
			t.Fatalf("unexpected finding in clean.go false-positive fixture: %+v", f)
		}
		if f.RuleID == "CODE-PY-001" && strings.Contains(f.Evidence, "SafeLoader") {
			t.Fatalf("yaml.SafeLoader false positive was not filtered: %+v", f)
		}
	}

	expected := []string{
		"CODE-GO-001", "CODE-GO-002", "CODE-GO-003", "CODE-GO-004",
		"CODE-JS-001", "CODE-JS-003",
		"CODE-PY-001", "CODE-PY-002", "CODE-PY-004",
	}
	for _, id := range expected {
		if !gotRules[id] {
			t.Fatalf("expected rule %s in sample-code findings, got %+v", id, gotRules)
		}
	}
}

func TestCodeAuditTestFileDowngradeAndInlineSuppression(t *testing.T) {
	dir := t.TempDir()
	testGo := filepath.Join(dir, "sample_test.go")
	content := "package p\nimport \"crypto/tls\"\nfunc f() {\n\t_ = &tls.Config{InsecureSkipVerify: true}\n\t_ = &tls.Config{InsecureSkipVerify: true} // dvs:ignore CODE-GO-002 reason=\"unit test fixture\"\n}\n"
	if err := os.WriteFile(testGo, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	scanner, err := NewScanner()
	if err != nil {
		t.Fatal(err)
	}
	res, err := scanner.Scan(context.Background(), ScanOptions{
		Target: dir,
		Config: config.Default(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("expected 1 finding (second suppressed), got %d: %+v", len(res.Findings), res.Findings)
	}
	f := res.Findings[0]
	if f.Severity != findings.SeverityLow || f.Confidence != findings.ConfidenceLow {
		t.Fatalf("expected downgraded severity/confidence in *_test.go, got sev=%s conf=%s", f.Severity, f.Confidence)
	}
	if !strings.Contains(f.Evidence, "[heuristic in test file]") {
		t.Fatalf("expected test-file heuristic annotation in evidence: %q", f.Evidence)
	}

	suppressedDiag := false
	for _, d := range res.Diagnostics {
		if d.Code == "SUPPRESSED_FINDING" {
			suppressedDiag = true
		}
	}
	if !suppressedDiag {
		t.Fatal("expected SUPPRESSED_FINDING diagnostic for dvs:ignore")
	}
}
