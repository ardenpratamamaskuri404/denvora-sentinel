// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

// Package app defines the shared application service interfaces and domain
// snapshots consumed by both CLI commands and the Bubble Tea TUI.
package app

import (
	"context"
	"errors"
	"time"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/config"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/findings"
)

// ErrNotImplemented indicates a planned scanner or export capability is not yet active.
var ErrNotImplemented = errors.New("capability is not yet implemented in this release")

// ModuleStatus distinguishes implemented vs experimental vs planned modules.
type ModuleStatus string

// Supported module implementation states.
const (
	ModuleImplemented  ModuleStatus = "implemented"
	ModuleExperimental ModuleStatus = "experimental"
	ModulePlanned      ModuleStatus = "planned"
)

// ModuleDescriptor describes a Sentinel inspection or reporting module.
type ModuleDescriptor struct {
	ID              string
	Name            string
	TargetVersion   string
	Status          ModuleStatus
	Description     string
	SupportedInputs []string
}

// ScanRequest specifies parameters for running local scanners.
type ScanRequest struct {
	Target      string
	Modules     []string
	Exclude     []string
	Offline     bool
	NoHistory   bool
	ShowContext bool
	FailOn      findings.Severity
	DomainKind  string
	Engines     []string
	Timeout     time.Duration
	MaxCommits  int
}

// DashboardSnapshot holds the state rendered by the TUI and status commands.
type DashboardSnapshot struct {
	Target           string
	UsingSampleData  bool
	Notice           string
	Config           config.Result
	Summary          findings.Summary
	RecentScans      []findings.Scan
	Findings         []findings.Finding
	Modules          []ModuleDescriptor
	DomainAssessment *findings.DomainAssessment
}

// Service is the shared application core boundary used by both CLI and TUI.
type Service interface {
	Modules() []ModuleDescriptor
	Snapshot(ctx context.Context) (DashboardSnapshot, error)
	StartScan(ctx context.Context, req ScanRequest) (findings.Report, error)
}

// HistoryProvider is implemented by services backed by sanitized local persistence.
type HistoryProvider interface {
	History(ctx context.Context, limit int) ([]findings.Scan, error)
	Findings(ctx context.Context, scanID string, severity findings.Severity, limit int) ([]findings.Finding, error)
	GetReport(ctx context.Context, scanID string) (findings.Report, error)
	ClearHistory(ctx context.Context, olderThan time.Duration) (int64, error)
}
