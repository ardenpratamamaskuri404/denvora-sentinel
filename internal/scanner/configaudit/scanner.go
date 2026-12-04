// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

// Package configaudit implements Sentinel's Configuration Auditor for inspecting
// Dockerfiles, Compose files, .env files, and application YAML/JSON configs.
package configaudit

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/config"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/findings"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/rules"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/scanner/engine"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/tui/styles"
)

const (
	scannerName    = "audit-config"
	maxEvidenceLen = 120
)

var dockerNonRootUserRe = regexp.MustCompile(`(?i)^\s*USER\s+([^\s#]+)`)

// ScanOptions configures a local Configuration Auditor run.
type ScanOptions struct {
	Target   string
	Config   config.Config
	Excludes []string
}

// ScanResult holds sanitized configuration findings and diagnostics.
type ScanResult struct {
	Target         string
	RuleSetVersion string
	FilesScanned   int
	FilesSkipped   int
	Findings       []findings.Finding
	Diagnostics    []findings.Diagnostic
}

// Scanner evaluates narrowly scoped configuration security rules on local files.
type Scanner struct {
	rules          []rules.Rule
	ruleSetVersion string
}

// NewScanner initializes a Configuration Auditor with Sentinel's embedded config rules.
func NewScanner() (*Scanner, error) {
	list, ver, err := rules.LoadConfigAudit()
	if err != nil {
		return nil, err
	}
	return &Scanner{
		rules:          list,
		ruleSetVersion: ver,
	}, nil
}

// Rules returns a copy of the loaded configuration audit rules.
func (s *Scanner) Rules() []rules.Rule {
	out := make([]rules.Rule, len(s.rules))
	copy(out, s.rules)
	return out
}

// RuleSetVersion returns the active rule-set version.
func (s *Scanner) RuleSetVersion() string {
	return s.ruleSetVersion
}

// Scan inspects supported configuration files inside opts.Target without modifying any file.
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

	out := ScanResult{
		Target:         walkRes.Root,
		RuleSetVersion: s.ruleSetVersion,
		FilesSkipped:   walkRes.FilesSkipped,
		Diagnostics:    walkRes.Diagnostics,
		Findings:       []findings.Finding{},
	}

	seenIDs := make(map[string]struct{})
	for _, fe := range walkRes.Files {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ScanResult{}, ctxErr
		}
		if !isSupportedConfigFile(fe.RelPath, activeRules) {
			continue
		}

		fileFindings, fileDiags, readErr := scanConfigFile(fe, activeRules, opts.Config.Allowlist.Rules)
		if readErr != nil {
			out.FilesSkipped++
			out.Diagnostics = append(out.Diagnostics, findings.Diagnostic{
				Level:     findings.DiagWarn,
				Code:      "UNREADABLE_FILE",
				Message:   fmt.Sprintf("Could not inspect config file: %v", readErr),
				Path:      fe.RelPath,
				Scanner:   scannerName,
				Timestamp: time.Now().UTC(),
			})
			continue
		}
		out.FilesScanned++
		out.Diagnostics = append(out.Diagnostics, fileDiags...)
		for _, f := range fileFindings {
			if _, dup := seenIDs[f.ID]; dup {
				continue
			}
			seenIDs[f.ID] = struct{}{}
			out.Findings = append(out.Findings, f)
		}
	}

	engine.SortFindings(out.Findings)
	return out, nil
}

func isSupportedConfigFile(relPath string, activeRules []rules.Rule) bool {
	for _, r := range activeRules {
		if engine.MatchesFileType(relPath, r.FileTypes) {
			return true
		}
	}
	return false
}

func scanConfigFile(fe engine.FileEntry, activeRules []rules.Rule, ruleAllowlist []config.AllowlistRule) ([]findings.Finding, []findings.Diagnostic, error) {
	// #nosec G304 -- AbsPath comes from engine.Walk inside canonicalized scan root.
	f, err := os.Open(fe.AbsPath)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = f.Close() }()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)

	var lines []string
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	if err := sc.Err(); err != nil {
		return nil, nil, err
	}

	lastDockerNonRootLine := findLastDockerNonRootLine(lines)

	var found []findings.Finding
	var diags []findings.Diagnostic

	for idx, line := range lines {
		lineNum := idx + 1
		if strings.TrimSpace(line) == "" {
			continue
		}

		inlineSuppressedRule, inlineReason := engine.ParseInlineIgnore(line)

		for _, r := range activeRules {
			if !engine.MatchesFileType(fe.RelPath, r.FileTypes) {
				continue
			}
			if r.ID == "CFG-APP-003" && !strings.Contains(strings.ToLower(fe.RelPath), "prod") {
				continue
			}
			if r.ID == "CFG-DOCKER-001" && lastDockerNonRootLine > lineNum {
				continue
			}

			if reason, ok := engine.MatchRuleAllowlist(r.ID, fe.RelPath, ruleAllowlist); ok {
				diags = append(diags, findings.Diagnostic{
					Level:     findings.DiagInfo,
					Code:      "SUPPRESSED_FINDING",
					Message:   fmt.Sprintf("Suppressed %s via allowlist (%s)", r.ID, reason),
					Path:      fe.RelPath,
					Scanner:   scannerName,
					Timestamp: time.Now().UTC(),
				})
				continue
			}

			loc := r.Regex.FindStringSubmatchIndex(line)
			if loc == nil {
				continue
			}

			if inlineSuppressedRule != "" && strings.EqualFold(inlineSuppressedRule, r.ID) {
				diags = append(diags, findings.Diagnostic{
					Level:     findings.DiagInfo,
					Code:      "SUPPRESSED_FINDING",
					Message:   fmt.Sprintf("Suppressed %s inline (%s)", r.ID, inlineReason),
					Path:      fe.RelPath,
					Scanner:   scannerName,
					Timestamp: time.Now().UTC(),
				})
				continue
			}

			start, end := loc[0], loc[1]
			if len(loc) >= 4 && loc[2] >= 0 && loc[3] >= 0 {
				start, end = loc[2], loc[3]
			}
			evidence := strings.TrimSpace(styles.SanitizeText(line[start:end]))
			if len(evidence) > maxEvidenceLen {
				evidence = evidence[:maxEvidenceLen-3] + "..."
			}

			found = append(found, findings.Finding{
				ID:          findings.NewID(r.ID, fe.RelPath, lineNum, evidence),
				RuleID:      r.ID,
				Module:      r.Module,
				Title:       r.Title,
				Description: r.Description,
				Severity:    r.Severity,
				Confidence:  r.Confidence,
				Path:        fe.RelPath,
				Line:        lineNum,
				Evidence:    evidence,
				Remediation: r.Remediation,
				References:  r.References,
			})
		}
	}

	return found, diags, nil
}

func findLastDockerNonRootLine(lines []string) int {
	last := 0
	for i, line := range lines {
		m := dockerNonRootUserRe.FindStringSubmatch(line)
		if len(m) != 2 {
			continue
		}
		user := strings.ToLower(strings.TrimSpace(m[1]))
		if user != "root" && user != "0" && user != "0:0" {
			last = i + 1
		}
	}
	return last
}
