// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

// Package githistory implements Sentinel's v0.6 Git commit-history and diff
// secret scanner, ensuring historical leaks are surfaced with strict redaction.
package githistory

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/config"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/findings"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/rules"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/scanner/engine"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/scanner/secrets"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/tui/styles"
)

const (
	scannerName       = "git-history"
	defaultMaxCommits = 100
	commitMarker      = "DVS_COMMIT:"
)

var hunkLineRe = regexp.MustCompile(`^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@`)

// ScanOptions configures a Git commit-history leak scan.
type ScanOptions struct {
	Target      string
	Config      config.Config
	MaxCommits  int
	ShowContext bool
}

// ScanResult holds redacted historical leak findings and scan metadata.
type ScanResult struct {
	Target         string
	RuleSetVersion string
	CommitsScanned int
	Findings       []findings.Finding
	Diagnostics    []findings.Diagnostic
}

// Scanner scans Git commit diffs passively for historical secret exposures.
type Scanner struct {
	rules          []rules.Rule
	ruleSetVersion string
}

// NewScanner initializes a Git history scanner loaded with Sentinel's secret rules.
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

// Rules returns a copy of the loaded secret rules used against git history.
func (s *Scanner) Rules() []rules.Rule {
	out := make([]rules.Rule, len(s.rules))
	copy(out, s.rules)
	return out
}

// RuleSetVersion returns the active rule-set version.
func (s *Scanner) RuleSetVersion() string {
	return s.ruleSetVersion
}

// Scan inspects up to opts.MaxCommits Git commits for exposed secrets without mutating history.
func (s *Scanner) Scan(ctx context.Context, opts ScanOptions) (ScanResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	target := strings.TrimSpace(opts.Target)
	if target == "" {
		target = "."
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return ScanResult{}, fmt.Errorf("%w: resolve target %q: %v", engine.ErrTargetUnavailable, target, err)
	}
	info, err := os.Stat(absTarget)
	if err != nil || !info.IsDir() {
		return ScanResult{}, fmt.Errorf("%w: target %q is not an accessible directory", engine.ErrTargetUnavailable, target)
	}

	gitRoot, err := resolveGitRoot(ctx, absTarget)
	if err != nil {
		return ScanResult{}, err
	}

	maxCommits := opts.MaxCommits
	if maxCommits <= 0 {
		maxCommits = defaultMaxCommits
	}

	activeRules := engine.FilterEnabledRules(s.rules, opts.Config.Rules.Disabled)

	// #nosec G204 -- invokes fixed git binary against validated local directory and bounded numeric limit.
	cmd := exec.CommandContext(
		ctx,
		"git",
		"-C", gitRoot,
		"log",
		"-n", strconv.Itoa(maxCommits),
		"--date=iso-strict",
		"--format="+commitMarker+"%h|%ad|%s",
		"-p",
		"--no-color",
		"-U0",
	)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return ScanResult{}, err
	}
	var stderrBuf bytes.Buffer
	cmd.Stderr = &stderrBuf

	if err := cmd.Start(); err != nil {
		return ScanResult{}, fmt.Errorf("%w: failed to invoke git: %v", engine.ErrTargetUnavailable, err)
	}

	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)

	var (
		commitsScanned int
		commitSHA      string
		commitDate     string
		commitSubj     string
		relFile        string
		lineNum        int
		outFindings    []findings.Finding
		diags          []findings.Diagnostic
		seen           = make(map[string]struct{})
	)

	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, commitMarker):
			commitsScanned++
			meta := strings.SplitN(strings.TrimPrefix(line, commitMarker), "|", 3)
			commitSHA = safePart(meta, 0)
			commitDate = safePart(meta, 1)
			commitSubj = styles.SanitizeText(safePart(meta, 2))
			relFile = ""
			lineNum = 0

		case strings.HasPrefix(line, "+++ b/"):
			relFile = filepath.ToSlash(strings.TrimPrefix(line, "+++ b/"))
			lineNum = 0

		case strings.HasPrefix(line, "+++ /dev/null"):
			relFile = ""

		case strings.HasPrefix(line, "@@ "):
			if m := hunkLineRe.FindStringSubmatch(line); len(m) == 2 {
				parsedLine, convErr := strconv.Atoi(m[1])
				if convErr == nil && parsedLine > 0 {
					lineNum = parsedLine - 1
				}
			}

		case strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++") && relFile != "" && commitSHA != "":
			lineNum++
			added := strings.TrimPrefix(line, "+")
			if strings.TrimSpace(added) == "" {
				continue
			}

			for _, r := range activeRules {
				if !engine.MatchesFileType(relFile, r.FileTypes) {
					continue
				}
				if reason, ok := engine.MatchRuleAllowlist(r.ID, relFile, opts.Config.Allowlist.Rules); ok {
					diags = append(diags, findings.Diagnostic{
						Level:     findings.DiagInfo,
						Code:      "SUPPRESSED_FINDING",
						Message:   fmt.Sprintf("Suppressed %s in commit %s via allowlist (%s)", r.ID, commitSHA, reason),
						Path:      relFile + "@" + commitSHA,
						Scanner:   scannerName,
						Timestamp: time.Now().UTC(),
					})
					continue
				}

				matchIdx := r.Regex.FindStringSubmatchIndex(added)
				if matchIdx == nil {
					continue
				}
				capStart, capEnd := matchIdx[0], matchIdx[1]
				if len(matchIdx) >= 4 && matchIdx[2] >= 0 && matchIdx[3] > matchIdx[2] {
					capStart, capEnd = matchIdx[2], matchIdx[3]
				}

				masked, evidence := secrets.BuildEvidence(added, capStart, capEnd, r.RedactionMode, opts.ShowContext)
				commitPath := fmt.Sprintf("%s@%s", relFile, commitSHA)
				id := findings.NewID(r.ID, commitPath, lineNum, masked)
				if _, dup := seen[id]; dup {
					continue
				}
				seen[id] = struct{}{}

				desc := fmt.Sprintf("%s Detected in Git commit %s (%s: %s); secret remains exposed in Git history even if later deleted.",
					r.Description, commitSHA, commitDate, truncateSubject(commitSubj))

				outFindings = append(outFindings, findings.Finding{
					ID:          id,
					RuleID:      r.ID,
					Module:      scannerName,
					Title:       "[Git History] " + r.Title,
					Description: desc,
					Severity:    r.Severity,
					Confidence:  r.Confidence,
					Path:        commitPath,
					Line:        lineNum,
					Evidence:    evidence,
					Remediation: r.Remediation + " Rotate the exposed credential and rewrite history (e.g. git filter-repo) before force-pushing if leaked publicly.",
					References:  append([]string(nil), r.References...),
				})
			}
		}
	}

	scanErr := sc.Err()
	waitErr := cmd.Wait()
	if scanErr != nil {
		return ScanResult{}, fmt.Errorf("read git log output: %w", scanErr)
	}
	if waitErr != nil {
		msg := strings.TrimSpace(stderrBuf.String())
		if strings.Contains(strings.ToLower(msg), "does not have any commits yet") {
			diags = append(diags, findings.Diagnostic{
				Level:     findings.DiagInfo,
				Code:      "GIT_HISTORY_EMPTY",
				Message:   "Repository has no commits yet",
				Path:      gitRoot,
				Scanner:   scannerName,
				Timestamp: time.Now().UTC(),
			})
			return ScanResult{
				Target:         gitRoot,
				RuleSetVersion: s.ruleSetVersion,
				CommitsScanned: 0,
				Findings:       []findings.Finding{},
				Diagnostics:    diags,
			}, nil
		}
		return ScanResult{}, fmt.Errorf("git log failed: %w (%s)", waitErr, msg)
	}

	engine.SortFindings(outFindings)
	diags = append(diags, findings.Diagnostic{
		Level:     findings.DiagInfo,
		Code:      "GIT_HISTORY_COMPLETE",
		Message:   fmt.Sprintf("Scanned %d commit(s) cleanly with pre-output secret redaction", commitsScanned),
		Path:      gitRoot,
		Scanner:   scannerName,
		Timestamp: time.Now().UTC(),
	})

	return ScanResult{
		Target:         gitRoot,
		RuleSetVersion: s.ruleSetVersion,
		CommitsScanned: commitsScanned,
		Findings:       outFindings,
		Diagnostics:    diags,
	}, nil
}

func resolveGitRoot(ctx context.Context, absTarget string) (string, error) {
	// #nosec G204 -- executes fixed git binary on canonicalized local path to check repository root.
	cmd := exec.CommandContext(ctx, "git", "-C", absTarget, "rev-parse", "--show-toplevel")
	var out, errOut bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errOut
	if err := cmd.Run(); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return "", fmt.Errorf("%w: git executable not found in PATH", engine.ErrTargetUnavailable)
		}
		return "", fmt.Errorf("%w: %q is not inside a Git repository (%s)", engine.ErrTargetUnavailable, absTarget, strings.TrimSpace(errOut.String()))
	}
	root := strings.TrimSpace(out.String())
	if root == "" {
		return absTarget, nil
	}
	return filepath.Clean(root), nil
}

func safePart(parts []string, idx int) string {
	if idx < 0 || idx >= len(parts) {
		return ""
	}
	return strings.TrimSpace(parts[idx])
}

func truncateSubject(s string) string {
	if len(s) <= 72 {
		return s
	}
	return s[:69] + "..."
}
