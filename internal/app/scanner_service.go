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
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/scanner/astgo"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/scanner/codeaudit"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/scanner/configaudit"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/scanner/deps"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/scanner/domain"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/scanner/engine"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/scanner/githistory"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/scanner/secrets"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/storage"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/version"
)

// LocalService is the v0.2+ application core executing local scanners
// without printing directly or mutating scanned files.
type LocalService struct {
	target        string
	cfg           config.Result
	scanner       *secrets.Scanner
	configScanner *configaudit.Scanner
	depsScanner   *deps.Scanner
	codeScanner   *codeaudit.Scanner
	astGoScanner  *astgo.Scanner
	gitScanner    *githistory.Scanner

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
	da, err := deps.NewScanner()
	if err != nil {
		return nil, fmt.Errorf("initialize dependency auditor: %w", err)
	}
	cs, err := codeaudit.NewScanner()
	if err != nil {
		return nil, fmt.Errorf("initialize code analyzer: %w", err)
	}
	gs, err := githistory.NewScanner()
	if err != nil {
		return nil, fmt.Errorf("initialize git history scanner: %w", err)
	}
	return &LocalService{
		target:        target,
		cfg:           cfg,
		scanner:       sc,
		configScanner: ca,
		depsScanner:   da,
		codeScanner:   cs,
		astGoScanner:  astgo.NewScanner(),
		gitScanner:    gs,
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
			Status:          ModuleImplemented,
			Description:     "Check manifests and lockfiles against advisories with explicit --offline mode.",
			SupportedInputs: []string{"go.mod", "package-lock.json", "requirements.txt"},
		},
		{
			ID:              "domain",
			Name:            "Domain & URL Safety",
			TargetVersion:   "v1.5",
			Status:          ModuleImplemented,
			Description:     "Multi-engine safety verdict (Lexical, DNS, RDAP, TLS, HTTP, Tech, Threat-Intel).",
			SupportedInputs: []string{"Domain names", "HTTP/HTTPS URLs"},
		},
		{
			ID:              "code",
			Name:            "Code & Go AST SAST",
			TargetVersion:   "v1.5",
			Status:          ModuleImplemented,
			Description:     "Go AST taint/structural SAST plus scoped JS/TS/Python security pattern checks.",
			SupportedInputs: []string{"Go AST", "JavaScript/TypeScript", "Python", "Git history"},
		},
		{
			ID:              "git-history",
			Name:            "Git History Leak Scanner",
			TargetVersion:   "v0.6",
			Status:          ModuleImplemented,
			Description:     "Scan local Git commit diffs for historical credential leaks with redaction and pre-commit hooks.",
			SupportedInputs: []string{"Git repositories"},
		},
		{
			ID:              "reports",
			Name:            "Reporting & History",
			TargetVersion:   "v0.7",
			Status:          ModuleImplemented,
			Description:     "Sanitized pure-Go SQLite history and JSON/HTML/SARIF 2.1.0 report exports.",
			SupportedInputs: []string{"Completed scans"},
		},
	}
}

// Rules returns all loaded RE2 rules and rule-set version for CLI listing.
func (s *LocalService) Rules() ([]rules.Rule, string) {
	sec := s.scanner.Rules()
	cfg := s.configScanner.Rules()
	code := s.codeScanner.Rules()
	all := make([]rules.Rule, 0, len(sec)+len(cfg)+len(code))
	all = append(all, sec...)
	all = append(all, cfg...)
	all = append(all, code...)
	return all, s.scanner.RuleSetVersion()
}

// Snapshot returns live session scan state (no fabricated findings).
func (s *LocalService) Snapshot(ctx context.Context) (DashboardSnapshot, error) {
	s.mu.Lock()
	last := s.lastReport
	recent := append([]findings.Scan(nil), s.recentScans...)
	s.mu.Unlock()

	snap := DashboardSnapshot{
		Target:          s.target,
		UsingSampleData: false,
		Config:          s.cfg,
		Modules:         s.Modules(),
		RecentScans:     recent,
	}
	if last != nil {
		snap.Summary = last.Summary
		snap.Findings = append([]findings.Finding(nil), last.Findings...)
		snap.DomainAssessment = last.DomainAssessment
		if last.DomainAssessment != nil {
			snap.Notice = fmt.Sprintf("Domain %s assessed: %s (risk score %d/100).",
				last.DomainAssessment.Target, last.DomainAssessment.Verdict, last.DomainAssessment.RiskScore)
		} else {
			snap.Notice = fmt.Sprintf("Last scan %s completed (%d findings across %d files).",
				last.Scan.ID, last.Summary.TotalFindings, last.Summary.FilesScanned)
		}
		return snap, nil
	}

	if s.cfg.Config.History.Enabled {
		if st, err := storage.Open(""); err == nil {
			defer func() { _ = st.Close() }()
			if scans, err := st.ListScans(ctx, 20); err == nil && len(scans) > 0 {
				snap.RecentScans = scans
				if rep, err := st.GetReport(ctx, scans[0].ID); err == nil {
					snap.Summary = rep.Summary
					snap.Findings = rep.Findings
					snap.DomainAssessment = rep.DomainAssessment
					snap.Notice = fmt.Sprintf("Loaded scan %s from local history (%d findings).", rep.Scan.ID, rep.Summary.TotalFindings)
					return snap, nil
				}
			}
		}
	}

	snap.Notice = "Ready — press r to run local security scanners or d to inspect a domain/URL."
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
		selected = []string{"secrets", "audit-config", "deps", "code"}
	}

	runSecrets := slices.Contains(selected, "secrets")
	runConfig := slices.Contains(selected, "audit-config")
	runDeps := slices.Contains(selected, "deps")
	runCode := slices.Contains(selected, "code")
	runGitHistory := slices.Contains(selected, "git-history")
	runDomain := slices.Contains(selected, "domain")
	if !runSecrets && !runConfig && !runDeps && !runCode && !runGitHistory && !runDomain {
		return findings.Report{}, fmt.Errorf("no implemented modules selected: %w", ErrNotImplemented)
	}

	offline := req.Offline || s.cfg.Config.Scan.Offline
	started := time.Now().UTC()
	var (
		resolvedTarget   string
		activeModules    []string
		filesScanned     int
		filesSkipped     int
		domainAssessment *findings.DomainAssessment
		allFindings      = []findings.Finding{}
		allDiags         = []findings.Diagnostic{}
		seenIDs          = make(map[string]struct{})
	)

	mergeFindings := func(list []findings.Finding) {
		for _, f := range list {
			if _, dup := seenIDs[f.ID]; !dup {
				seenIDs[f.ID] = struct{}{}
				allFindings = append(allFindings, f)
			}
		}
	}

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
		mergeFindings(res.Findings)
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
		mergeFindings(res.Findings)
	}

	if runDeps {
		res, err := s.depsScanner.Scan(ctx, deps.ScanOptions{
			Target:   target,
			Config:   s.cfg.Config,
			Excludes: req.Exclude,
			Offline:  offline,
		})
		if err != nil {
			return findings.Report{}, err
		}
		if resolvedTarget == "" {
			resolvedTarget = res.Target
			filesScanned = res.FilesScanned
			filesSkipped = res.FilesSkipped
			allDiags = append(allDiags, res.Diagnostics...)
		} else {
			// Preserve advisory freshness, unavailable, and unpinned diagnostics without duplicating walker skips.
			for _, d := range res.Diagnostics {
				if d.Scanner == "deps" && (d.Code == "ADVISORY_CHECK_COMPLETE" || d.Code == "ADVISORY_DATA_UNAVAILABLE" || d.Code == "UNPINNED_DEPENDENCY" || d.Code == "INVALID_MANIFEST" || d.Code == "SUPPRESSED_FINDING") {
					allDiags = append(allDiags, d)
				}
			}
		}
		activeModules = append(activeModules, "deps")
		mergeFindings(res.Findings)
	}

	if runCode {
		res, err := s.codeScanner.Scan(ctx, codeaudit.ScanOptions{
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
		} else {
			for _, d := range res.Diagnostics {
				if d.Scanner == "code" && (d.Code == "SUPPRESSED_FINDING" || d.Code == "READ_ERROR") {
					allDiags = append(allDiags, d)
				}
			}
		}
		activeModules = append(activeModules, "code")
		mergeFindings(res.Findings)

		astRes, astErr := s.astGoScanner.Scan(ctx, astgo.ScanOptions{
			Target:   target,
			Config:   s.cfg.Config,
			Excludes: req.Exclude,
		})
		if astErr != nil {
			return findings.Report{}, astErr
		}
		for _, d := range astRes.Diagnostics {
			if d.Scanner == "code" && (d.Code == "SUPPRESSED_FINDING" || d.Code == "READ_ERROR") {
				allDiags = append(allDiags, d)
			}
		}
		mergeFindings(astRes.Findings)
	}

	if runGitHistory {
		res, err := s.gitScanner.Scan(ctx, githistory.ScanOptions{
			Target:      target,
			Config:      s.cfg.Config,
			MaxCommits:  req.MaxCommits,
			ShowContext: req.ShowContext,
		})
		if err != nil {
			return findings.Report{}, err
		}
		if resolvedTarget == "" {
			resolvedTarget = res.Target
			filesScanned = res.CommitsScanned
		}
		allDiags = append(allDiags, res.Diagnostics...)
		activeModules = append(activeModules, "git-history")
		mergeFindings(res.Findings)
	}

	if runDomain {
		parsedEngines, err := domain.ParseEngines(req.Engines)
		if err != nil {
			return findings.Report{}, err
		}
		domRes, err := domain.Inspect(ctx, target, domain.InspectorConfig{
			Kind:    domain.TargetKind(req.DomainKind),
			Offline: offline,
			Engines: parsedEngines,
			Timeout: req.Timeout,
		})
		if err != nil {
			return findings.Report{}, err
		}
		if resolvedTarget == "" {
			resolvedTarget = domRes.Assessment.Target
		}
		assessCopy := domRes.Assessment
		domainAssessment = &assessCopy
		activeModules = append(activeModules, "domain")
		allDiags = append(allDiags, domRes.Diagnostics...)
		mergeFindings(domRes.Findings)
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
		Offline:        offline,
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
		Scan:             scanMeta,
		Summary:          summary,
		DomainAssessment: domainAssessment,
		Findings:         allFindings,
		Diagnostics:      allDiags,
	}

	if s.cfg.Config.History.Enabled && !req.NoHistory {
		if st, storeErr := storage.Open(""); storeErr == nil {
			if _, pruneErr := st.PruneRetention(ctx, s.cfg.Config.History.RetentionDays); pruneErr != nil {
				rep.Diagnostics = append(rep.Diagnostics, findings.Diagnostic{
					Level:     findings.DiagWarn,
					Code:      "HISTORY_PRUNE_WARN",
					Message:   pruneErr.Error(),
					Scanner:   "storage",
					Timestamp: time.Now().UTC(),
				})
			}
			if saveErr := st.SaveReport(ctx, rep); saveErr != nil {
				rep.Diagnostics = append(rep.Diagnostics, findings.Diagnostic{
					Level:     findings.DiagWarn,
					Code:      "HISTORY_SAVE_WARN",
					Message:   saveErr.Error(),
					Scanner:   "storage",
					Timestamp: time.Now().UTC(),
				})
			}
			_ = st.Close()
		} else {
			rep.Diagnostics = append(rep.Diagnostics, findings.Diagnostic{
				Level:     findings.DiagWarn,
				Code:      "HISTORY_UNAVAILABLE",
				Message:   storeErr.Error(),
				Scanner:   "storage",
				Timestamp: time.Now().UTC(),
			})
		}
	}

	s.mu.Lock()
	s.lastReport = &rep
	s.recentScans = append([]findings.Scan{scanMeta}, s.recentScans...)
	s.mu.Unlock()

	return rep, nil
}

// History lists persisted scan metadata entries from local SQLite storage.
func (s *LocalService) History(ctx context.Context, limit int) ([]findings.Scan, error) {
	st, err := storage.Open("")
	if err != nil {
		return nil, err
	}
	defer func() { _ = st.Close() }()
	return st.ListScans(ctx, limit)
}

// Findings queries persisted sanitized findings optionally filtered by scan ID and severity.
func (s *LocalService) Findings(ctx context.Context, scanID string, severity findings.Severity, limit int) ([]findings.Finding, error) {
	st, err := storage.Open("")
	if err != nil {
		return nil, err
	}
	defer func() { _ = st.Close() }()
	return st.ListFindings(ctx, scanID, severity, limit)
}

// GetReport retrieves a persisted sanitized report by scanID (or latest when empty).
func (s *LocalService) GetReport(ctx context.Context, scanID string) (findings.Report, error) {
	st, err := storage.Open("")
	if err != nil {
		return findings.Report{}, err
	}
	defer func() { _ = st.Close() }()
	return st.GetReport(ctx, scanID)
}

// ClearHistory deletes persisted scan records (all, or older than olderThan when positive).
func (s *LocalService) ClearHistory(ctx context.Context, olderThan time.Duration) (int64, error) {
	st, err := storage.Open("")
	if err != nil {
		return 0, err
	}
	defer func() { _ = st.Close() }()
	if olderThan > 0 {
		return st.PruneOlderThan(ctx, time.Now().UTC().Add(-olderThan))
	}
	return st.ClearAll(ctx)
}

func newScanID() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("scn_%x", time.Now().UnixNano())
	}
	return "scn_" + hex.EncodeToString(b[:])
}
