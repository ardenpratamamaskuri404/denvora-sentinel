// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package secrets

import (
	"bufio"
	"context"
	"fmt"
	"math"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/config"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/findings"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/rules"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/scanner/engine"
)

const scannerName = "secrets"

var inlineIgnoreRe = regexp.MustCompile(`(?i)(?:#|//)\s*dvs:ignore\s+([A-Za-z0-9_-]+)\s+reason="([^"]+)"`)

// ScanOptions configures a local Secret Scanner run.
type ScanOptions struct {
	Target      string
	Config      config.Config
	Excludes    []string
	ShowContext bool
}

// ScanResult holds sanitized findings, diagnostics, and file counts from a scan.
type ScanResult struct {
	Target         string
	RuleSetVersion string
	FilesScanned   int
	FilesSkipped   int
	Findings       []findings.Finding
	Diagnostics    []findings.Diagnostic
}

// Scanner inspects local text files for exposed secret patterns using linear-time RE2 rules.
type Scanner struct {
	rules          []rules.Rule
	ruleSetVersion string
}

// NewScanner initializes a Secret Scanner with Sentinel's embedded rule catalog.
func NewScanner() (*Scanner, error) {
	list, ver, err := rules.LoadDefault()
	if err != nil {
		return nil, err
	}
	return &Scanner{
		rules:          list,
		ruleSetVersion: ver,
	}, nil
}

// Rules returns a copy of the loaded rules catalog.
func (s *Scanner) Rules() []rules.Rule {
	out := make([]rules.Rule, len(s.rules))
	copy(out, s.rules)
	return out
}

// RuleSetVersion returns the active rule-set version string.
func (s *Scanner) RuleSetVersion() string {
	return s.ruleSetVersion
}

// Scan traverses opts.Target safely and returns strictly redacted findings.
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

	disabled := make(map[string]struct{}, len(opts.Config.Rules.Disabled))
	for _, id := range opts.Config.Rules.Disabled {
		disabled[strings.ToUpper(strings.TrimSpace(id))] = struct{}{}
	}

	activeRules := make([]rules.Rule, 0, len(s.rules))
	for _, r := range s.rules {
		if !r.EnabledByDefault {
			continue
		}
		if _, off := disabled[strings.ToUpper(r.ID)]; off {
			continue
		}
		activeRules = append(activeRules, r)
	}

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
		fileFindings, fileDiags, readErr := scanFile(fe, activeRules, opts.Config.Allowlist.Rules, opts.ShowContext)
		if readErr != nil {
			out.FilesSkipped++
			out.Diagnostics = append(out.Diagnostics, findings.Diagnostic{
				Level:     findings.DiagWarn,
				Code:      "UNREADABLE_FILE",
				Message:   fmt.Sprintf("Could not inspect file: %v", readErr),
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

	sort.Slice(out.Findings, func(i, j int) bool {
		if out.Findings[i].Path != out.Findings[j].Path {
			return out.Findings[i].Path < out.Findings[j].Path
		}
		if out.Findings[i].Line != out.Findings[j].Line {
			return out.Findings[i].Line < out.Findings[j].Line
		}
		return out.Findings[i].RuleID < out.Findings[j].RuleID
	})

	return out, nil
}

func scanFile(fe engine.FileEntry, activeRules []rules.Rule, ruleAllowlist []config.AllowlistRule, showContext bool) ([]findings.Finding, []findings.Diagnostic, error) {
	// #nosec G304 -- AbsPath comes from engine.Walk inside canonicalized scan root.
	f, err := os.Open(fe.AbsPath)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = f.Close() }()

	sc := bufio.NewScanner(f)
	// Allow lines up to 1 MiB for long single-line config/JSON entries.
	sc.Buffer(make([]byte, 64*1024), 1024*1024)

	var found []findings.Finding
	var diags []findings.Diagnostic

	lineNum := 0
	for sc.Scan() {
		lineNum++
		line := sc.Text()
		if strings.TrimSpace(line) == "" {
			continue
		}

		inlineSuppressedRule, inlineReason := parseInlineIgnore(line)

		for _, r := range activeRules {
			if !matchesFileType(fe.RelPath, r.FileTypes) {
				continue
			}
			if reason, ok := matchRuleAllowlist(r.ID, fe.RelPath, ruleAllowlist); ok {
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

			locs := r.Regex.FindAllStringSubmatchIndex(line, -1)
			for _, idx := range locs {
				capStart, capEnd := idx[0], idx[1]
				if len(idx) >= 4 && idx[2] >= 0 && idx[3] >= 0 {
					capStart, capEnd = idx[2], idx[3]
				}
				rawSecret := line[capStart:capEnd]

				if r.MinEntropy > 0 && (isLikelyPlaceholder(rawSecret) || shannonEntropy(rawSecret) < r.MinEntropy) {
					continue
				}
				if r.RedactionMode == rules.RedactURIUserinfo && isRedactedURIPassword(rawSecret) {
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

				masked, evidence := BuildEvidence(line, capStart, capEnd, r.RedactionMode, showContext)
				finding := findings.Finding{
					ID:          findings.NewID(r.ID, fe.RelPath, lineNum, masked),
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
				}
				found = append(found, finding)
			}
		}
	}

	if err := sc.Err(); err != nil {
		return found, diags, err
	}
	return found, diags, nil
}

func parseInlineIgnore(line string) (ruleID, reason string) {
	m := inlineIgnoreRe.FindStringSubmatch(line)
	if len(m) != 3 {
		return "", ""
	}
	return strings.TrimSpace(m[1]), strings.TrimSpace(m[2])
}

func matchRuleAllowlist(ruleID, relPath string, list []config.AllowlistRule) (string, bool) {
	for _, item := range list {
		if !strings.EqualFold(strings.TrimSpace(item.RuleID), ruleID) {
			continue
		}
		pat := filepath.ToSlash(strings.TrimSpace(item.Path))
		if pat == "" {
			return item.Reason, true
		}
		if pat == relPath || strings.HasPrefix(relPath, strings.TrimSuffix(pat, "/**")+"/") {
			return item.Reason, true
		}
		if ok, _ := path.Match(pat, relPath); ok {
			return item.Reason, true
		}
	}
	return "", false
}

func matchesFileType(relPath string, allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	base := path.Base(relPath)
	ext := path.Ext(relPath)
	for _, ft := range allowed {
		if ft == "*" || ft == base || ft == ext {
			return true
		}
	}
	return false
}

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	counts := make(map[rune]int)
	total := 0
	for _, r := range s {
		counts[r]++
		total++
	}
	var entropy float64
	for _, c := range counts {
		p := float64(c) / float64(total)
		entropy -= p * math.Log2(p)
	}
	return entropy
}

func isLikelyPlaceholder(raw string) bool {
	low := strings.ToLower(strings.TrimSpace(raw))
	for _, marker := range []string{
		"example", "changeme", "placeholder", "your_", "replace_me",
		"dummy", "sample", "not_a_secret", "redacted",
	} {
		if strings.Contains(low, marker) {
			return true
		}
	}
	return false
}

func isRedactedURIPassword(raw string) bool {
	schemeIdx := strings.Index(raw, "://")
	if schemeIdx < 0 {
		return false
	}
	rest := raw[schemeIdx+3:]
	atIdx := strings.Index(rest, "@")
	if atIdx < 0 {
		return false
	}
	userinfo := rest[:atIdx]
	colonIdx := strings.Index(userinfo, ":")
	if colonIdx < 0 {
		return false
	}
	pass := userinfo[colonIdx+1:]
	return isLikelyPlaceholder(pass) || strings.Trim(pass, "*") == ""
}
