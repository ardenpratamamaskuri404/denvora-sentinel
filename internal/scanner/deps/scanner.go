// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package deps

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/config"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/findings"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/scanner/engine"
)

const scannerName = "deps"

// ScanOptions configures a Dependency Auditor run.
type ScanOptions struct {
	Target   string
	Config   config.Config
	Excludes []string
	Offline  bool
}

// ScanResult holds sanitized dependency findings, diagnostics, and advisory metadata.
type ScanResult struct {
	Target            string
	AdvisorySource    string
	AdvisoryFreshness string
	LiveDataAvailable bool
	FilesScanned      int
	FilesSkipped      int
	PackagesChecked   int
	Findings          []findings.Finding
	Diagnostics       []findings.Diagnostic
}

// Scanner inspects local manifests and lockfiles against vulnerability advisories.
type Scanner struct {
	client *AdvisoryClient
}

// NewScanner initializes a Dependency Auditor with OSV.dev and offline fallback support.
func NewScanner() (*Scanner, error) {
	c, err := NewAdvisoryClient()
	if err != nil {
		return nil, err
	}
	return &Scanner{client: c}, nil
}

// Client returns the underlying AdvisoryClient (useful for testing with mock endpoints).
func (s *Scanner) Client() *AdvisoryClient {
	return s.client
}

// Scan inspects supported manifests in opts.Target and clearly distinguishes
// vulnerable, not known vulnerable, and unavailable advisory data states.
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

	out := ScanResult{
		Target:       walkRes.Root,
		FilesSkipped: walkRes.FilesSkipped,
		Diagnostics:  walkRes.Diagnostics,
		Findings:     []findings.Finding{},
	}

	var allDeps []Dependency
	for _, fe := range walkRes.Files {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ScanResult{}, ctxErr
		}
		if !IsSupportedManifest(fe.RelPath) {
			continue
		}
		parsed, diags, parseErr := ParseManifest(fe)
		if parseErr != nil {
			out.FilesSkipped++
			out.Diagnostics = append(out.Diagnostics, findings.Diagnostic{
				Level:     findings.DiagWarn,
				Code:      "UNREADABLE_FILE",
				Message:   fmt.Sprintf("Could not parse manifest: %v", parseErr),
				Path:      fe.RelPath,
				Scanner:   scannerName,
				Timestamp: time.Now().UTC(),
			})
			continue
		}
		out.FilesScanned++
		out.Diagnostics = append(out.Diagnostics, diags...)
		allDeps = append(allDeps, parsed...)
	}

	unique := deduplicateDeps(allDeps)
	out.PackagesChecked = len(unique)

	outcome := s.client.Lookup(ctx, unique, opts.Offline)
	out.AdvisorySource = outcome.Source
	out.AdvisoryFreshness = outcome.Freshness
	out.LiveDataAvailable = outcome.LiveDataAvailable

	if outcome.LiveDataAvailable {
		out.Diagnostics = append(out.Diagnostics, findings.Diagnostic{
			Level:     findings.DiagInfo,
			Code:      "ADVISORY_CHECK_COMPLETE",
			Message:   fmt.Sprintf("Checked %d dependencies against %s (freshness: %s); unmatched packages have no known published advisory in this source.", len(unique), outcome.Source, outcome.Freshness),
			Scanner:   scannerName,
			Timestamp: time.Now().UTC(),
		})
	} else {
		lvl := findings.DiagInfo
		if !opts.Offline {
			lvl = findings.DiagWarn
		}
		out.Diagnostics = append(out.Diagnostics, findings.Diagnostic{
			Level:     lvl,
			Code:      "ADVISORY_DATA_UNAVAILABLE",
			Message:   fmt.Sprintf("%s (source=%s, snapshot_updated=%s, checked=%d)", outcome.UnavailableReason, outcome.Source, outcome.Freshness, len(unique)),
			Scanner:   scannerName,
			Timestamp: time.Now().UTC(),
		})
	}

	// Map matched advisories back to all manifest occurrences.
	byPkg := make(map[string][]Dependency)
	for _, d := range allDeps {
		k := strings.ToLower(d.Ecosystem) + "|" + strings.ToLower(d.Name) + "|" + d.Version
		byPkg[k] = append(byPkg[k], d)
	}

	seenIDs := make(map[string]struct{})
	for _, m := range outcome.Matches {
		ruleID := "DEP-" + m.Advisory.ID
		if isRuleDisabled(ruleID, m.Advisory.ID, opts.Config.Rules.Disabled) {
			continue
		}

		k := strings.ToLower(m.Dependency.Ecosystem) + "|" + strings.ToLower(m.Dependency.Name) + "|" + m.Dependency.Version
		for _, occ := range byPkg[k] {
			if reason, ok := engine.MatchRuleAllowlist(ruleID, occ.RelPath, opts.Config.Allowlist.Rules); ok {
				out.Diagnostics = append(out.Diagnostics, findings.Diagnostic{
					Level:     findings.DiagInfo,
					Code:      "SUPPRESSED_FINDING",
					Message:   fmt.Sprintf("Suppressed %s via allowlist (%s)", ruleID, reason),
					Path:      occ.RelPath,
					Scanner:   scannerName,
					Timestamp: time.Now().UTC(),
				})
				continue
			}

			evidence := fmt.Sprintf("%s %s@%s (%s)", occ.Ecosystem, occ.Name, occ.Version, m.Advisory.ID)
			remediation := fmt.Sprintf("Upgrade %s to a non-vulnerable release and verify compatibility.", occ.Name)
			if m.Advisory.FixedVersion != "" {
				remediation = fmt.Sprintf("Upgrade %s from %s to fixed version %s (advisory %s).", occ.Name, occ.Version, m.Advisory.FixedVersion, m.Advisory.ID)
			}

			f := findings.Finding{
				ID:          findings.NewID(ruleID, occ.RelPath, occ.Line, evidence),
				RuleID:      ruleID,
				Module:      scannerName,
				Title:       m.Advisory.Title,
				Description: fmt.Sprintf("%s [source=%s, freshness=%s]", m.Advisory.Summary, outcome.Source, outcome.Freshness),
				Severity:    m.Advisory.Severity,
				Confidence:  findings.ConfidenceHigh,
				Path:        occ.RelPath,
				Line:        occ.Line,
				Evidence:    evidence,
				Remediation: remediation,
				References:  []string{m.Advisory.Reference},
			}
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

func deduplicateDeps(list []Dependency) []Dependency {
	seen := make(map[string]struct{}, len(list))
	out := make([]Dependency, 0, len(list))
	for _, d := range list {
		k := strings.ToLower(d.Ecosystem) + "|" + strings.ToLower(d.Name) + "|" + d.Version
		if _, ok := seen[k]; ok {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, d)
	}
	return out
}

func isRuleDisabled(ruleID, rawID string, disabled []string) bool {
	return slices.ContainsFunc(disabled, func(d string) bool {
		t := strings.TrimSpace(d)
		return strings.EqualFold(t, ruleID) || strings.EqualFold(t, rawID)
	})
}
