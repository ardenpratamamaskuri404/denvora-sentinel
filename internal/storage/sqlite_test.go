// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/findings"
)

func sampleReport(id string, started time.Time, sev findings.Severity) findings.Report {
	fin := started.Add(150 * time.Millisecond)
	return findings.Report{
		SchemaVersion: findings.SchemaVersion,
		Tool: findings.ToolInfo{
			Name:           "denvora-sentinel",
			Command:        "dvs",
			Version:        "0.7.0-test",
			RuleSetVersion: "2026.12.0",
		},
		Scan: findings.Scan{
			ID:             id,
			Target:         "/repo/app",
			StartedAt:      started,
			FinishedAt:     &fin,
			DurationMs:     150,
			Status:         findings.StatusCompleted,
			RuleSetVersion: "2026.12.0",
			Modules:        []string{"secrets"},
			FindingCount:   1,
		},
		Summary: findings.Summarize(3, 0, []findings.Finding{{Severity: sev}}),
		Findings: []findings.Finding{{
			ID:          findings.NewID("SEC-AWS-001", ".env", 2, "AKIA****MPLE"),
			RuleID:      "SEC-AWS-001",
			Module:      "secrets",
			Title:       "AWS Access Key ID",
			Description: "Synthetic redacted finding",
			Severity:    sev,
			Confidence:  findings.ConfidenceHigh,
			Path:        ".env",
			Line:        2,
			Evidence:    "AKIA****MPLE",
			Remediation: "Rotate key",
		}},
		Diagnostics: []findings.Diagnostic{},
	}
}

func TestSQLiteStoreSaveQueryPruneAndClear(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "history.db")
	store, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open sqlite store failed: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	ctx := context.Background()
	oldTime := time.Date(2026, 10, 1, 10, 0, 0, 0, time.UTC)
	newTime := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)

	if err := store.SaveReport(ctx, sampleReport("scn_old", oldTime, findings.SeverityMedium)); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveReport(ctx, sampleReport("scn_new", newTime, findings.SeverityHigh)); err != nil {
		t.Fatal(err)
	}

	scans, err := store.ListScans(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(scans) != 2 || scans[0].ID != "scn_new" {
		t.Fatalf("unexpected scans list: %+v", scans)
	}

	highOnly, err := store.ListFindings(ctx, "", findings.SeverityHigh, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(highOnly) != 1 || highOnly[0].Severity != findings.SeverityHigh {
		t.Fatalf("expected 1 high finding, got %+v", highOnly)
	}

	rep, err := store.GetReport(ctx, "scn_new")
	if err != nil {
		t.Fatal(err)
	}
	if rep.Scan.ID != "scn_new" || len(rep.Findings) != 1 {
		t.Fatalf("unexpected GetReport result: %+v", rep)
	}

	pruned, err := store.PruneOlderThan(ctx, time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC))
	if err != nil || pruned != 1 {
		t.Fatalf("expected 1 pruned scan, got %d (err=%v)", pruned, err)
	}

	cleared, err := store.ClearAll(ctx)
	if err != nil || cleared != 1 {
		t.Fatalf("expected 1 remaining scan cleared, got %d (err=%v)", cleared, err)
	}

	if _, err := store.GetReport(ctx, ""); !errors.Is(err, ErrScanNotFound) {
		t.Fatalf("expected ErrScanNotFound after ClearAll, got %v", err)
	}
}
