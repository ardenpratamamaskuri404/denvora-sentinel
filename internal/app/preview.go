// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"fmt"
	"time"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/config"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/findings"
)

// PreviewService backs the v0.1 CLI/TUI shell using clearly labeled sample
// preview data without fabricating real scan execution results.
type PreviewService struct {
	target string
	cfg    config.Result
}

// NewPreviewService constructs a v0.1 application service for target and cfg.
func NewPreviewService(target string, cfg config.Result) *PreviewService {
	if target == "" {
		target = "."
	}
	return &PreviewService{
		target: target,
		cfg:    cfg,
	}
}

// Modules returns the authoritative module catalog and implementation state.
func (s *PreviewService) Modules() []ModuleDescriptor {
	return []ModuleDescriptor{
		{
			ID:              "secrets",
			Name:            "Secret Scanner",
			TargetVersion:   "v0.2",
			Status:          ModulePlanned,
			Description:     "Detect exposed tokens, API keys, and private key headers locally with strict redaction.",
			SupportedInputs: []string{".env", "YAML/JSON", "Source code", "Config files"},
		},
		{
			ID:              "audit-config",
			Name:            "Configuration Auditor",
			TargetVersion:   "v0.3",
			Status:          ModulePlanned,
			Description:     "Inspect Dockerfiles, Compose stacks, and application configs for risky defaults.",
			SupportedInputs: []string{"Dockerfile", "compose.yaml", ".env", "YAML/JSON"},
		},
		{
			ID:              "deps",
			Name:            "Dependency Auditor",
			TargetVersion:   "v0.4",
			Status:          ModulePlanned,
			Description:     "Check manifests and lockfiles against advisories with explicit --offline mode.",
			SupportedInputs: []string{"go.mod", "package-lock.json", "requirements.txt"},
		},
		{
			ID:              "code",
			Name:            "Code Security Analyzer",
			TargetVersion:   "v0.5",
			Status:          ModulePlanned,
			Description:     "Scoped pattern checks with explicit confidence levels and heuristic labels.",
			SupportedInputs: []string{"Go", "JavaScript/TypeScript", "Python"},
		},
		{
			ID:              "reports",
			Name:            "Reporting & History",
			TargetVersion:   "v0.6 / v0.7",
			Status:          ModulePlanned,
			Description:     "Sanitized pure-Go SQLite history and JSON, HTML, and SARIF 2.1.0 report exports.",
			SupportedInputs: []string{"Completed scans"},
		},
	}
}

// Snapshot returns clearly labeled sample preview data for the v0.1 UI shell.
func (s *PreviewService) Snapshot(_ context.Context) (DashboardSnapshot, error) {
	now := time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC)
	prev := now.Add(-24 * time.Hour)

	sampleFindings := []findings.Finding{
		{
			ID:          findings.NewID("SEC-AWS-001", "config/dev.env", 12, "AKIA****MPLE"),
			RuleID:      "SEC-AWS-001",
			Module:      "secrets",
			Title:       "[SAMPLE] AWS Access Key ID",
			Description: "Sample preview finding demonstrating how a detected IAM key identifier will be presented.",
			Severity:    findings.SeverityHigh,
			Confidence:  findings.ConfidenceHigh,
			Path:        "config/dev.env",
			Line:        12,
			Evidence:    "AWS_ACCESS_KEY_ID=AKIA****MPLE",
			Remediation: "Revoke active IAM keys and inject credentials via environment or secrets manager.",
			References:  []string{"https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html"},
		},
		{
			ID:          findings.NewID("SEC-GH-001", "scripts/deploy.sh", 8, "ghp_****9a2f"),
			RuleID:      "SEC-GH-001",
			Module:      "secrets",
			Title:       "[SAMPLE] GitHub Personal Access Token",
			Description: "Sample preview finding showing redacted token context before export or storage.",
			Severity:    findings.SeverityHigh,
			Confidence:  findings.ConfidenceHigh,
			Path:        "scripts/deploy.sh",
			Line:        8,
			Evidence:    "GITHUB_TOKEN=ghp_****9a2f",
			Remediation: "Revoke token in GitHub settings and use scoped short-lived tokens.",
		},
		{
			ID:          findings.NewID("SEC-URI-001", "docker-compose.yml", 19, "postgres://dev:[REDACTED]@db:5432/app"),
			RuleID:      "SEC-URI-001",
			Module:      "secrets",
			Title:       "[SAMPLE] Database URI with Embedded Password",
			Description: "Sample preview finding showing URI userinfo masking.",
			Severity:    findings.SeverityMedium,
			Confidence:  findings.ConfidenceMedium,
			Path:        "docker-compose.yml",
			Line:        19,
			Evidence:    "DATABASE_URL=postgres://dev:[REDACTED]@db:5432/app",
			Remediation: "Supply database credentials via runtime environment variables.",
		},
	}

	recentScans := []findings.Scan{
		{
			ID:             "scn_sample_01",
			Target:         "./sample-app (preview)",
			StartedAt:      now,
			FinishedAt:     &now,
			DurationMs:     420,
			Status:         findings.StatusCompleted,
			RuleSetVersion: "preview-v0.1",
			Modules:        []string{"secrets"},
			Offline:        true,
			FindingCount:   len(sampleFindings),
		},
		{
			ID:             "scn_sample_02",
			Target:         "./demo-api (preview)",
			StartedAt:      prev,
			FinishedAt:     &prev,
			DurationMs:     310,
			Status:         findings.StatusCompleted,
			RuleSetVersion: "preview-v0.1",
			Modules:        []string{"secrets"},
			Offline:        true,
			FindingCount:   0,
		},
	}

	return DashboardSnapshot{
		Target:          s.target,
		UsingSampleData: true,
		Notice:          "SAMPLE PREVIEW — Scanner engines activate in v0.2+; no live files were scanned.",
		Config:          s.cfg,
		Summary:         findings.Summarize(124, 18, sampleFindings),
		RecentScans:     recentScans,
		Findings:        sampleFindings,
		Modules:         s.Modules(),
	}, nil
}

// StartScan returns ErrNotImplemented honestly until scanner modules arrive in v0.2.
func (s *PreviewService) StartScan(_ context.Context, req ScanRequest) (findings.Report, error) {
	return findings.Report{}, fmt.Errorf("local scan of %q: %w (scheduled for v0.2)", req.Target, ErrNotImplemented)
}
