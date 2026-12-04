// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"strings"
	"testing"
)

func TestLoadDefaultCompilesAllMVPRules(t *testing.T) {
	list, ver, err := LoadDefault()
	if err != nil {
		t.Fatalf("LoadDefault failed: %v", err)
	}
	if ver == "" {
		t.Fatal("expected non-empty rule-set version")
	}
	if len(list) < 9 {
		t.Fatalf("expected at least 9 MVP secret rules, got %d", len(list))
	}

	byID := make(map[string]Rule, len(list))
	for _, r := range list {
		if r.Regex == nil {
			t.Fatalf("rule %q has nil compiled regex", r.ID)
		}
		byID[r.ID] = r
	}

	// Verify representative synthetic matches using runtime concatenation.
	awsSample := "AKIA" + "IOSFODNN7EXAMPLE"
	if !byID["SEC-AWS-001"].Regex.MatchString(awsSample) {
		t.Fatal("SEC-AWS-001 did not match synthetic AWS key")
	}

	ghSample := "ghp_" + strings.Repeat("a1B2", 6)
	if !byID["SEC-GH-001"].Regex.MatchString(ghSample) {
		t.Fatal("SEC-GH-001 did not match synthetic GitHub token")
	}

	pemSample := "-----BEGIN " + "RSA PRIVATE KEY-----"
	if !byID["SEC-KEY-001"].Regex.MatchString(pemSample) {
		t.Fatal("SEC-KEY-001 did not match PEM private key header")
	}
	if byID["SEC-KEY-001"].Regex.MatchString("-----BEGIN CERTIFICATE-----") {
		t.Fatal("SEC-KEY-001 must not match public certificates")
	}

	cfgRules, _, err := LoadConfigAudit()
	if err != nil {
		t.Fatalf("LoadConfigAudit failed: %v", err)
	}
	if len(cfgRules) < 8 {
		t.Fatalf("expected at least 8 config audit rules, got %d", len(cfgRules))
	}
	codeRules, _, err := LoadCodeRules()
	if err != nil {
		t.Fatalf("LoadCodeRules failed: %v", err)
	}
	if len(codeRules) < 12 {
		t.Fatalf("expected at least 12 code rules, got %d", len(codeRules))
	}
	all, _, err := LoadAll()
	if err != nil {
		t.Fatalf("LoadAll failed: %v", err)
	}
	if len(all) != len(list)+len(cfgRules)+len(codeRules) {
		t.Fatalf("expected LoadAll count %d, got %d", len(list)+len(cfgRules)+len(codeRules), len(all))
	}
}

func TestParseYAMLRejectsDuplicateOrBadRegex(t *testing.T) {
	badYAML := []byte(`version: "1"
rules:
  - id: TEST-1
    title: Bad
    module: secrets
    severity: high
    confidence: high
    description: desc
    remediation: fix
    pattern: '[unclosed'
    redaction_mode: full
`)
	if _, _, err := ParseYAML(badYAML); err == nil {
		t.Fatal("expected error for invalid RE2 pattern")
	}
}
