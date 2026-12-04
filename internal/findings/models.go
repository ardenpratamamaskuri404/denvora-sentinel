// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

// Package findings defines the core domain models for scans, findings,
// diagnostics, severities, and versioned security reports.
package findings

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

// SchemaVersion is the current versioned JSON report contract.
const SchemaVersion = "1.0.0"

// Severity estimates potential security impact of a finding.
type Severity string

// Supported severity levels ordered from highest to lowest impact.
const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

// Valid reports whether s is a recognized severity level.
func (s Severity) Valid() bool {
	switch s {
	case SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo:
		return true
	default:
		return false
	}
}

// Rank returns a numeric order (higher means more severe) for threshold comparisons.
func (s Severity) Rank() int {
	switch s {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	case SeverityInfo:
		return 1
	default:
		return 0
	}
}

// Confidence indicates how strongly a rule matched the underlying evidence.
type Confidence string

// Supported confidence levels for rule matches.
const (
	ConfidenceHigh   Confidence = "high"
	ConfidenceMedium Confidence = "medium"
	ConfidenceLow    Confidence = "low"
)

// Valid reports whether c is a recognized confidence level.
func (c Confidence) Valid() bool {
	switch c {
	case ConfidenceHigh, ConfidenceMedium, ConfidenceLow:
		return true
	default:
		return false
	}
}

// ScanStatus represents the lifecycle state of a scan.
type ScanStatus string

// Supported lifecycle states for a scan run.
const (
	StatusQueued    ScanStatus = "queued"
	StatusRunning   ScanStatus = "running"
	StatusCompleted ScanStatus = "completed"
	StatusFailed    ScanStatus = "failed"
	StatusCancelled ScanStatus = "cancelled"
)

// Valid reports whether st is a recognized scan status.
func (st ScanStatus) Valid() bool {
	switch st {
	case StatusQueued, StatusRunning, StatusCompleted, StatusFailed, StatusCancelled:
		return true
	default:
		return false
	}
}

// Scan describes metadata for a single local inspection run.
type Scan struct {
	ID             string     `json:"id"`
	Target         string     `json:"target"`
	StartedAt      time.Time  `json:"started_at"`
	FinishedAt     *time.Time `json:"finished_at,omitempty"`
	DurationMs     int64      `json:"duration_ms"`
	Status         ScanStatus `json:"status"`
	RuleSetVersion string     `json:"rule_set_version"`
	Modules        []string   `json:"modules"`
	Offline        bool       `json:"offline"`
	FindingCount   int        `json:"finding_count"`
}

// Finding represents a single sanitized security observation.
// Raw secret material must never be placed in any Finding field.
type Finding struct {
	ID          string     `json:"id"`
	RuleID      string     `json:"rule_id"`
	Module      string     `json:"module"`
	Title       string     `json:"title"`
	Description string     `json:"description"`
	Severity    Severity   `json:"severity"`
	Confidence  Confidence `json:"confidence"`
	Path        string     `json:"path"`
	Line        int        `json:"line"`
	Evidence    string     `json:"evidence"`
	Remediation string     `json:"remediation"`
	References  []string   `json:"references,omitempty"`
}

// NewID generates a deterministic finding identifier from non-secret metadata
// and a redacted fingerprint so raw credentials are never hashed or persisted.
func NewID(ruleID, relPath string, line int, redactedFingerprint string) string {
	normPath := filepath.ToSlash(strings.TrimSpace(relPath))
	payload := fmt.Sprintf("%s:%s:%d:%s", strings.TrimSpace(ruleID), normPath, line, redactedFingerprint)
	sum := sha256.Sum256([]byte(payload))
	return "fnd_" + hex.EncodeToString(sum[:8])
}

// Validate checks required Finding invariants.
func (f Finding) Validate() error {
	if strings.TrimSpace(f.ID) == "" {
		return errors.New("finding.id must not be empty")
	}
	if strings.TrimSpace(f.RuleID) == "" {
		return errors.New("finding.rule_id must not be empty")
	}
	if strings.TrimSpace(f.Module) == "" {
		return errors.New("finding.module must not be empty")
	}
	if strings.TrimSpace(f.Title) == "" {
		return errors.New("finding.title must not be empty")
	}
	if !f.Severity.Valid() {
		return fmt.Errorf("invalid finding.severity %q", f.Severity)
	}
	if !f.Confidence.Valid() {
		return fmt.Errorf("invalid finding.confidence %q", f.Confidence)
	}
	if f.Line < 0 {
		return fmt.Errorf("finding.line (%d) must be non-negative", f.Line)
	}
	return nil
}

// DiagnosticLevel classifies non-fatal scanner observations.
type DiagnosticLevel string

// Supported severity levels for non-fatal scanner diagnostics.
const (
	DiagInfo  DiagnosticLevel = "info"
	DiagWarn  DiagnosticLevel = "warn"
	DiagError DiagnosticLevel = "error"
)

// Diagnostic captures non-fatal traversal or scanner warnings (without secrets).
type Diagnostic struct {
	Level     DiagnosticLevel `json:"level"`
	Code      string          `json:"code"`
	Message   string          `json:"message"`
	Path      string          `json:"path,omitempty"`
	Scanner   string          `json:"scanner"`
	Timestamp time.Time       `json:"timestamp"`
}

// ToolInfo identifies the binary and rule-set version that generated a report.
type ToolInfo struct {
	Name           string `json:"name"`
	Command        string `json:"command"`
	Version        string `json:"version"`
	RuleSetVersion string `json:"rule_set_version"`
}

// SeverityCounts tracks finding totals per severity bucket.
type SeverityCounts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Info     int `json:"info"`
}

// Summary aggregates scan file and finding counts.
type Summary struct {
	FilesScanned  int            `json:"files_scanned"`
	FilesSkipped  int            `json:"files_skipped"`
	TotalFindings int            `json:"total_findings"`
	BySeverity    SeverityCounts `json:"by_severity"`
}

// Summarize computes a Summary from a slice of validated findings.
func Summarize(filesScanned, filesSkipped int, list []Finding) Summary {
	s := Summary{
		FilesScanned:  filesScanned,
		FilesSkipped:  filesSkipped,
		TotalFindings: len(list),
	}
	for _, f := range list {
		switch f.Severity {
		case SeverityCritical:
			s.BySeverity.Critical++
		case SeverityHigh:
			s.BySeverity.High++
		case SeverityMedium:
			s.BySeverity.Medium++
		case SeverityLow:
			s.BySeverity.Low++
		case SeverityInfo:
			s.BySeverity.Info++
		}
	}
	return s
}

// Report is the top-level versioned JSON output envelope.
type Report struct {
	SchemaVersion    string            `json:"schema_version"`
	Tool             ToolInfo          `json:"tool"`
	Scan             Scan              `json:"scan"`
	Summary          Summary           `json:"summary"`
	DomainAssessment *DomainAssessment `json:"domain_assessment,omitempty"`
	Findings         []Finding         `json:"findings"`
	Diagnostics      []Diagnostic      `json:"diagnostics"`
}
