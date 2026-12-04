// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/config"
)

func TestRedactValueModes(t *testing.T) {
	if got := RedactValue("short123", "prefix_suffix"); got != "[REDACTED]" {
		t.Fatalf("short secret must fully redact, got %q", got)
	}
	if got := RedactValue("abcdefghijklmnop", "prefix_suffix"); got != "abcd****mnop" {
		t.Fatalf("unexpected prefix_suffix redaction: %q", got)
	}
	if got := RedactValue("postgres://alice:SuperSecret99@db.local:5432/prod", "uri_userinfo"); got != "postgres://alice:[REDACTED]@db.local:5432/prod" {
		t.Fatalf("unexpected uri_userinfo redaction: %q", got)
	}
	if got := RedactValue("-----BEGIN RSA PRIVATE KEY-----", "pem_header"); !strings.Contains(got, "[REDACTED]") {
		t.Fatalf("unexpected pem_header redaction: %q", got)
	}
}

func TestScanCleanProjectFixturesZeroFindings(t *testing.T) {
	sc, err := NewScanner()
	if err != nil {
		t.Fatalf("NewScanner failed: %v", err)
	}
	cleanDir := filepath.Join("..", "..", "..", "testdata", "clean-project")
	res, err := sc.Scan(context.Background(), ScanOptions{
		Target: cleanDir,
		Config: config.Default(),
	})
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}
	if res.FilesScanned < 2 {
		t.Fatalf("expected at least 2 clean files scanned, got %d", res.FilesScanned)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("expected 0 findings in clean-project, got %+v", res.Findings)
	}
}

func TestScanSampleSecretsFixturesAndSuppressions(t *testing.T) {
	sc, err := NewScanner()
	if err != nil {
		t.Fatalf("NewScanner failed: %v", err)
	}
	sampleDir := filepath.Join("..", "..", "..", "testdata", "sample-secrets")
	res, err := sc.Scan(context.Background(), ScanOptions{
		Target:      sampleDir,
		Config:      config.Default(),
		ShowContext: true,
	})
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}
	if len(res.Findings) != 2 {
		t.Fatalf("expected 2 non-suppressed findings, got %d: %+v", len(res.Findings), res.Findings)
	}

	rawJSON, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	serialized := string(rawJSON)
	for _, rawSecret := range []string{
		"syntheticPass987",
		"xK9mP2vQ8nL4zR7wT1yB6cH3jF5dG0sA",
		"pQ7rT3vX9zB2nM5kL8wJ4cF1hD6gS0aE",
	} {
		if strings.Contains(serialized, rawSecret) {
			t.Fatalf("raw secret %q leaked into serialized scan output!", rawSecret)
		}
	}

	suppressedDiag := false
	for _, d := range res.Diagnostics {
		if d.Code == "SUPPRESSED_FINDING" {
			suppressedDiag = true
		}
	}
	if !suppressedDiag {
		t.Fatal("expected SUPPRESSED_FINDING diagnostic for inline dvs:ignore")
	}
}

func TestScanDetectsAllProviderRulesWithoutRawLeakage(t *testing.T) {
	sc, err := NewScanner()
	if err != nil {
		t.Fatalf("NewScanner failed: %v", err)
	}

	tmp := t.TempDir()
	// Dynamically assembled synthetic tokens (never live credentials).
	awsID := "AKIA" + "IOSFODNN7EXAMPLE"
	awsSecret := "wJalrXUtnFEMI/K7MDENG/bPxRfiCY" + "EXAMPLEKEY"
	ghToken := "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"
	stripeKey := "sk_live_" + "51AbCdEfGhIjKlMnOpQrStUvWx"
	slackTok := "xoxb-" + "123456789012-123456789012-AbCdEfGhIjKl"
	jwtTok := "eyJhbGciOiJIUzI1NiJ9." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0." + "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	pemHeader := "-----BEGIN " + "EC PRIVATE KEY-----"

	content := strings.Join([]string{
		"AWS_ACCESS_KEY_ID=" + awsID,
		"AWS_SECRET_ACCESS_KEY=" + awsSecret,
		"GITHUB_TOKEN=" + ghToken,
		"STRIPE_API_KEY=" + stripeKey,
		"SLACK_BOT_TOKEN=" + slackTok,
		"AUTH_JWT=" + jwtTok,
		pemHeader,
	}, "\n") + "\n"

	if err := os.WriteFile(filepath.Join(tmp, "secrets.env"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := sc.Scan(context.Background(), ScanOptions{
		Target:      tmp,
		Config:      config.Default(),
		ShowContext: true,
	})
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}

	ruleHits := map[string]bool{}
	for _, f := range res.Findings {
		ruleHits[f.RuleID] = true
		if err := f.Validate(); err != nil {
			t.Fatalf("invalid finding %+v: %v", f, err)
		}
	}

	for _, want := range []string{
		"SEC-AWS-001", "SEC-AWS-002", "SEC-GH-001",
		"SEC-STRIPE-001", "SEC-SLACK-001", "SEC-JWT-001", "SEC-KEY-001",
	} {
		if !ruleHits[want] {
			t.Fatalf("expected rule %q to trigger, got %+v", want, ruleHits)
		}
	}

	rawOut, _ := json.Marshal(res)
	outStr := string(rawOut)
	for _, leak := range []string{awsID, awsSecret, ghToken, stripeKey, slackTok, jwtTok} {
		if strings.Contains(outStr, leak) {
			t.Fatalf("raw secret %q leaked into Finding/JSON output!", leak)
		}
	}
}
