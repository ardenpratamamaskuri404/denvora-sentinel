// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

// Package codeaudit implements Sentinel's v0.6 scoped pattern-based Code
// Security Analyzer for Go, JavaScript/TypeScript, and Python source files.
package codeaudit

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/config"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/findings"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/rules"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/scanner/engine"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/tui/styles"
)

const (
	scannerName    = "code"
	maxEvidenceLen = 140
)

// ScanOptions configures a local Code Security Analyzer run.
type ScanOptions struct {
	Target   string
	Config   config.Config
	Excludes []string
}

// ScanResult holds sanitized code findings and diagnostics.
type ScanResult struct {
	Target         string
	RuleSetVersion string
	FilesScanned   int
	FilesSkipped   int
	Findings       []findings.Finding
	Diagnostics    []findings.Diagnostic
}

// Scanner evaluates scoped heuristic and pattern-based code checks on Go, JS/TS, and Python files.
type Scanner struct {
	rules          []rules.Rule
	ruleSetVersion string
}

// NewScanner initializes a Code Security Analyzer using Sentinel's embedded code catalog.
func NewScanner() (*Scanner, error) {
	list, ver, err := rules.LoadCodeRules()
	if err != nil {
		return nil, err
	}
	return &Scanner{
		rules:          list,
		ruleSetVersion: ver,
	}, nil
}

// Rules returns a copy of the loaded code rules.
func (s *Scanner) Rules() []rules.Rule {
	out := make([]rules.Rule, len(s.rules))
	copy(out, s.rules)
	return out
}

// RuleSetVersion returns the active rule-set version.
func (s *Scanner) RuleSetVersion() string {
	return s.ruleSetVersion
}

// Scan inspects Go, JS/TS, and Python files in opts.Target using bounded non-mutating reads.
func (s *Scanner) Scan(ctx context.Context, opts ScanOptions) (ScanResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	excludes := make([]string, 0, len(opts.Config.Scan.Exclude)+len(opts.Excludes))
	excludes = append(excludes, opts.Config.Scan.Exclude...)
	excludes = append(excludes, opts.Excludes...)

	walkRes, err := engine.Walk(ctx, engine.WalkOptions{
		Root:             opts.Target,
		Excludes:         excludes,
		AllowlistPaths:   opts.Config.Allowlist.Paths,
		MaxFileSizeBytes: opts.Config.Scan.MaxFileSizeBytes,
		FollowSymlinks:   opts.Config.Scan.FollowSymlinks,
		ScannerName:      scannerName,
	})
	if err != nil {
		return ScanResult{}, err
	}

	activeRules := engine.FilterEnabledRules(s.rules, opts.Config.Rules.Disabled)
	var list []findings.Finding
	diags := append([]findings.Diagnostic(nil), walkRes.Diagnostics...)

	for _, entry := range walkRes.Files {
		if err := ctx.Err(); err != nil {
			return ScanResult{}, err
		}

		matching := make([]rules.Rule, 0, 4)
		for _, r := range activeRules {
			if engine.MatchesFileType(entry.RelPath, r.FileTypes) {
				matching = append(matching, r)
			}
		}
		if len(matching) == 0 {
			continue
		}

		fileFindings, fileDiags, scanErr := s.scanFile(entry, matching, opts.Config)
		if scanErr != nil {
			diags = append(diags, findings.Diagnostic{
				Level:     findings.DiagWarn,
				Code:      "READ_ERROR",
				Message:   scanErr.Error(),
				Path:      entry.RelPath,
				Scanner:   scannerName,
				Timestamp: time.Now().UTC(),
			})
			continue
		}
		list = append(list, fileFindings...)
		diags = append(diags, fileDiags...)
	}

	engine.SortFindings(list)
	return ScanResult{
		Target:         walkRes.Root,
		RuleSetVersion: s.ruleSetVersion,
		FilesScanned:   len(walkRes.Files),
		FilesSkipped:   walkRes.FilesSkipped,
		Findings:       list,
		Diagnostics:    diags,
	}, nil
}

func (s *Scanner) scanFile(entry engine.FileEntry, active []rules.Rule, cfg config.Config) ([]findings.Finding, []findings.Diagnostic, error) {
	// #nosec G304 -- entry.AbsPath is canonicalized and validated by engine.Walk.
	f, err := os.Open(entry.AbsPath)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = f.Close() }()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)

	isTestFile := isSourceTestFile(entry.RelPath)
	var out []findings.Finding
	var diags []findings.Diagnostic
	seenLineRule := make(map[string]struct{})
	lineNum := 0

	for scanner.Scan() {
		lineNum++
		rawLine := scanner.Text()
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || isCommentOnlyLine(trimmed) {
			continue
		}

		inlineSuppressedRule, inlineReason := engine.ParseInlineIgnore(rawLine)

		for _, r := range active {
			if reason, ok := engine.MatchRuleAllowlist(r.ID, entry.RelPath, cfg.Allowlist.Rules); ok {
				diags = append(diags, findings.Diagnostic{
					Level:     findings.DiagInfo,
					Code:      "SUPPRESSED_FINDING",
					Message:   fmt.Sprintf("Suppressed %s via allowlist (%s)", r.ID, reason),
					Path:      entry.RelPath,
					Scanner:   scannerName,
					Timestamp: time.Now().UTC(),
				})
				continue
			}

			loc := r.Regex.FindStringIndex(rawLine)
			if loc == nil {
				continue
			}
			if isKnownFalsePositive(r.ID, rawLine) {
				continue
			}

			if inlineSuppressedRule != "" && strings.EqualFold(inlineSuppressedRule, r.ID) {
				diags = append(diags, findings.Diagnostic{
					Level:     findings.DiagInfo,
					Code:      "SUPPRESSED_FINDING",
					Message:   fmt.Sprintf("Suppressed %s inline (%s)", r.ID, inlineReason),
					Path:      entry.RelPath,
					Scanner:   scannerName,
					Timestamp: time.Now().UTC(),
				})
				continue
			}

			key := fmt.Sprintf("%d:%s", lineNum, r.ID)
			if _, dup := seenLineRule[key]; dup {
				continue
			}
			seenLineRule[key] = struct{}{}

			sev := r.Severity
			conf := r.Confidence
			evidence := truncateEvidence(styles.SanitizeText(strings.TrimSpace(rawLine)))
			if isTestFile {
				conf = findings.ConfidenceLow
				if sev.Rank() > findings.SeverityLow.Rank() {
					sev = findings.SeverityLow
				}
				evidence = "[heuristic in test file] " + evidence
			}

			out = append(out, findings.Finding{
				ID:          findings.NewID(r.ID, entry.RelPath, lineNum, evidence),
				RuleID:      r.ID,
				Module:      scannerName,
				Title:       r.Title,
				Description: r.Description,
				Severity:    sev,
				Confidence:  conf,
				Path:        entry.RelPath,
				Line:        lineNum,
				Evidence:    evidence,
				Remediation: r.Remediation,
				References:  append([]string(nil), r.References...),
			})
		}
	}

	if err := scanner.Err(); err != nil {
		return out, diags, fmt.Errorf("read %s: %w", entry.RelPath, err)
	}
	return out, diags, nil
}

func isCommentOnlyLine(trimmed string) bool {
	return strings.HasPrefix(trimmed, "//") ||
		strings.HasPrefix(trimmed, "#") ||
		strings.HasPrefix(trimmed, "/*") ||
		strings.HasPrefix(trimmed, "* ") ||
		trimmed == "*"
}

func isKnownFalsePositive(ruleID, rawLine string) bool {
	lower := strings.ToLower(rawLine)
	if ruleID == "CODE-PY-001" && strings.Contains(lower, "yaml.load") {
		if strings.Contains(lower, "safeloader") || strings.Contains(lower, "csafeloader") {
			return true
		}
	}
	return false
}

func isSourceTestFile(relPath string) bool {
	base := strings.ToLower(filepath.Base(relPath))
	return strings.HasSuffix(base, "_test.go") ||
		strings.HasSuffix(base, ".test.js") ||
		strings.HasSuffix(base, ".test.ts") ||
		strings.HasSuffix(base, ".spec.js") ||
		strings.HasSuffix(base, ".spec.ts") ||
		strings.HasPrefix(base, "test_") ||
		strings.HasSuffix(base, "_test.py")
}

func truncateEvidence(s string) string {
	if len(s) <= maxEvidenceLen {
		return s
	}
	return s[:maxEvidenceLen] + "..."
}
