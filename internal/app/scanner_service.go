// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/config"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/findings"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/rules"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/scanner/configaudit"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/scanner/engine"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/scanner/secrets"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/version"
)

// LocalService is the v0.2+ application core executing local scanners
// without printing directly or mutating scanned files.
type LocalService struct {
	target        string
	cfg           config.Result
	scanner       *secrets.Scanner
	configScanner *configaudit.Scanner

	mu          sync.Mutex
	recentScans []findings.Scan
	lastReport  *findings.Report
}

// NewLocalService initializes a LocalService backed by all implemented local scanners.
func NewLocalService(target string, cfg config.Result) (*LocalService, error) {
	if target == "" {
		target = "."
	}
	sc, err := secrets.NewScanner()
	if err != nil {
		return nil, fmt.Errorf("initialize secret scanner: %w", err)
	}
	ca, err := configaudit.NewScanner()
	if err != nil {
		return nil, fmt.Errorf("initialize configuration auditor: %w", err)
	}
	return &LocalService{
		target:        target,
		cfg:           cfg,
		scanner:       sc,
		configScanner: ca,
	}, nil
}

// Modules returns the current capability catalog and active implementation state.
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
			Status:          ModuleImplemented,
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
			Description:     "Sanitized pure-Go SQLite history and HTML/SARIF report exports (JSON v1 active in v0.2+).",
			SupportedInputs: []string{"Completed scans"},
		},
	}
}

// Rules returns all loaded RE2 rules and rule-set version for CLI listing.
func (s *LocalService) Rules() ([]rules.Rule, string) {
	sec := s.scanner.Rules()
	cfg := s.configScanner.Rules()
	all := make([]rules.Rule, 0, len(sec)+len(cfg))
	all = append(all, sec...)
	all = append(all, cfg...)
	return all, s.scanner.RuleSetVersion()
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
		snap.Notice = "Ready — press r to run local security scanners (no fabricated findings)."
	}
	return snap, nil
}

// StartScan executes local inspection for requested enabled modules and returns a sanitized Report.
func (s *LocalService) StartScan(ctx context.Context, req ScanRequest) (findings.Report, error) {
	target := req.Target
	if target == "" {
		target = s.target
	}

	selected := req.Modules
	if len(selected) == 0 {
		selected = []string{"secrets", "audit-config"}
	}

	runSecrets := slices.Contains(selected, "secrets")
	runConfig := slices.Contains(selected, "audit-config")
	if !runSecrets && !runConfig {
		return findings.Report{}, fmt.Errorf("no implemented modules selected: %w", ErrNotImplemented)
	}

	started := time.Now().UTC()
	var (
		resolvedTarget string
		activeModules  []string
		filesScanned   int
		filesSkipped   int
		allFindings    = []findings.Finding{}
		allDiags       = []findings.Diagnostic{}
		seenIDs        = make(map[string]struct{})
	)

	if runSecrets {
		res, err := s.scanner.Scan(ctx, secrets.ScanOptions{
			Target:      target,
			Config:      s.cfg.Config,
			Excludes:    req.Exclude,
			ShowContext: req.ShowContext,
		})
		if err != nil {
			return findings.Report{}, err
		}
		resolvedTarget = res.Target
		activeModules = append(activeModules, "secrets")
		filesScanned = res.FilesScanned
		filesSkipped = res.FilesSkipped
		allDiags = append(allDiags, res.Diagnostics...)
		for _, f := range res.Findings {
			if _, dup := seenIDs[f.ID]; !dup {
				seenIDs[f.ID] = struct{}{}
				allFindings = append(allFindings, f)
			}
		}
	}

	if runConfig {
		res, err := s.configScanner.Scan(ctx, configaudit.ScanOptions{
			Target:   target,
			Config:   s.cfg.Config,
			Excludes: req.Exclude,
		})
		if err != nil {
			return findings.Report{}, err
		}
		if resolvedTarget == "" {
			resolvedTarget = res.Target
			filesScanned = res.FilesScanned
			filesSkipped = res.FilesSkipped
			allDiags = append(allDiags, res.Diagnostics...)
		} else if res.FilesScanned > filesScanned {
			filesScanned = res.FilesScanned
		}
		activeModules = append(activeModules, "audit-config")
		for _, f := range res.Findings {
			if _, dup := seenIDs[f.ID]; !dup {
				seenIDs[f.ID] = struct{}{}
				allFindings = append(allFindings, f)
			}
		}
	}

	engine.SortFindings(allFindings)
	finished := time.Now().UTC()

	verInfo := version.Current()
	summary := findings.Summarize(filesScanned, filesSkipped, allFindings)
	scanID := newScanID()

	scanMeta := findings.Scan{
		ID:             scanID,
		Target:         resolvedTarget,
		StartedAt:      started,
		FinishedAt:     &finished,
		DurationMs:     finished.Sub(started).Milliseconds(),
		Status:         findings.StatusCompleted,
		RuleSetVersion: s.scanner.RuleSetVersion(),
		Modules:        activeModules,
		Offline:        true,
		FindingCount:   len(allFindings),
	}

	rep := findings.Report{
		SchemaVersion: findings.SchemaVersion,
		Tool: findings.ToolInfo{
			Name:           "denvora-sentinel",
			Command:        "dvs",
			Version:        verInfo.Version,
			RuleSetVersion: s.scanner.RuleSetVersion(),
		},
		Scan:        scanMeta,
		Summary:     summary,
		Findings:    allFindings,
		Diagnostics: allDiags,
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
