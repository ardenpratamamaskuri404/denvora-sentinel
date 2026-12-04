// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sync"
	"time"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/config"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/findings"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/rules"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/scanner/secrets"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/version"
)

// LocalService is the v0.2+ application core executing local scanners
// without printing directly or mutating scanned files.
type LocalService struct {
	target  string
	cfg     config.Result
	scanner *secrets.Scanner

	mu          sync.Mutex
	recentScans []findings.Scan
	lastReport  *findings.Report
}

// NewLocalService initializes a LocalService backed by the embedded Secret Scanner.
func NewLocalService(target string, cfg config.Result) (*LocalService, error) {
	if target == "" {
		target = "."
	}
	sc, err := secrets.NewScanner()
	if err != nil {
		return nil, fmt.Errorf("initialize secret scanner: %w", err)
	}
	return &LocalService{
		target:  target,
		cfg:     cfg,
		scanner: sc,
	}, nil
}

// Modules returns the current capability catalog, marking Secret Scanner implemented.
func (s *LocalService) Modules() []ModuleDescriptor {
	return []ModuleDescriptor{
		{
			ID:              "secrets",
			Name:            "Secret Scanner",
			TargetVersion:   "v0.2",
			Status:          ModuleImplemented,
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
			Description:     "Sanitized pure-Go SQLite history and HTML/SARIF report exports (JSON v1 active in v0.2).",
			SupportedInputs: []string{"Completed scans"},
		},
	}
}

// Rules returns the loaded RE2 rules and rule-set version for CLI listing.
func (s *LocalService) Rules() ([]rules.Rule, string) {
	return s.scanner.Rules(), s.scanner.RuleSetVersion()
}

// Snapshot returns live session scan state (no fabricated findings).
func (s *LocalService) Snapshot(_ context.Context) (DashboardSnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	snap := DashboardSnapshot{
		Target:          s.target,
		UsingSampleData: false,
		Config:          s.cfg,
		Modules:         s.Modules(),
		RecentScans:     append([]findings.Scan(nil), s.recentScans...),
	}
	if s.lastReport != nil {
		snap.Summary = s.lastReport.Summary
		snap.Findings = append([]findings.Finding(nil), s.lastReport.Findings...)
		snap.Notice = fmt.Sprintf("Last scan %s completed (%d findings across %d files).",
			s.lastReport.Scan.ID, s.lastReport.Summary.TotalFindings, s.lastReport.Summary.FilesScanned)
	} else {
		snap.Notice = "Ready — press r to run local Secret Scanner (no fabricated findings)."
	}
	return snap, nil
}

// StartScan executes local inspection for enabled modules and returns a sanitized Report.
func (s *LocalService) StartScan(ctx context.Context, req ScanRequest) (findings.Report, error) {
	target := req.Target
	if target == "" {
		target = s.target
	}

	started := time.Now().UTC()
	res, err := s.scanner.Scan(ctx, secrets.ScanOptions{
		Target:      target,
		Config:      s.cfg.Config,
		Excludes:    req.Exclude,
		ShowContext: req.ShowContext,
	})
	if err != nil {
		return findings.Report{}, err
	}
	finished := time.Now().UTC()

	verInfo := version.Current()
	summary := findings.Summarize(res.FilesScanned, res.FilesSkipped, res.Findings)
	scanID := newScanID()

	scanMeta := findings.Scan{
		ID:             scanID,
		Target:         res.Target,
		StartedAt:      started,
		FinishedAt:     &finished,
		DurationMs:     finished.Sub(started).Milliseconds(),
		Status:         findings.StatusCompleted,
		RuleSetVersion: res.RuleSetVersion,
		Modules:        []string{"secrets"},
		Offline:        true,
		FindingCount:   len(res.Findings),
	}

	rep := findings.Report{
		SchemaVersion: findings.SchemaVersion,
		Tool: findings.ToolInfo{
			Name:           "denvora-sentinel",
			Command:        "dvs",
			Version:        verInfo.Version,
			RuleSetVersion: res.RuleSetVersion,
		},
		Scan:        scanMeta,
		Summary:     summary,
		Findings:    res.Findings,
		Diagnostics: res.Diagnostics,
	}

	s.mu.Lock()
	s.lastReport = &rep
	s.recentScans = append([]findings.Scan{scanMeta}, s.recentScans...)
	s.mu.Unlock()

	return rep, nil
}

func newScanID() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("scn_%x", time.Now().UnixNano())
	}
	return "scn_" + hex.EncodeToString(b[:])
}
