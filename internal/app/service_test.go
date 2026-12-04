// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/config"
)

func TestLocalServiceScansRealFixturesAndUpdatesSnapshot(t *testing.T) {
	sampleDir := filepath.Join("..", "..", "testdata", "sample-secrets")
	svc, err := NewLocalService(sampleDir, config.Result{Config: config.Default()})
	if err != nil {
		t.Fatalf("NewLocalService failed: %v", err)
	}

	snapBefore, err := svc.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if snapBefore.UsingSampleData {
		t.Fatal("LocalService must not report UsingSampleData=true")
	}

	rep, err := svc.StartScan(context.Background(), ScanRequest{
		Target:      sampleDir,
		ShowContext: true,
	})
	if err != nil {
		t.Fatalf("StartScan failed: %v", err)
	}
	if rep.Summary.TotalFindings != 2 {
		t.Fatalf("expected 2 findings in sample-secrets, got %d", rep.Summary.TotalFindings)
	}

	snapAfter, err := svc.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(snapAfter.RecentScans) != 1 || len(snapAfter.Findings) != 2 {
		t.Fatalf("expected Snapshot updated after StartScan, got %+v", snapAfter)
	}
}

func TestLocalServiceRunsDepsModuleOffline(t *testing.T) {
	depsDir := filepath.Join("..", "..", "testdata", "sample-deps")
	svc, err := NewLocalService(depsDir, config.Result{Config: config.Default()})
	if err != nil {
		t.Fatalf("NewLocalService failed: %v", err)
	}

	rep, err := svc.StartScan(context.Background(), ScanRequest{
		Target:  depsDir,
		Modules: []string{"deps"},
		Offline: true,
	})
	if err != nil {
		t.Fatalf("StartScan deps failed: %v", err)
	}
	if !rep.Scan.Offline || rep.Summary.TotalFindings != 6 {
		t.Fatalf("expected offline=true and 6 findings, got offline=%t findings=%d", rep.Scan.Offline, rep.Summary.TotalFindings)
	}
}

func TestLocalServiceRunsDomainModuleOffline(t *testing.T) {
	svc, err := NewLocalService(".", config.Result{Config: config.Default()})
	if err != nil {
		t.Fatalf("NewLocalService failed: %v", err)
	}

	rep, err := svc.StartScan(context.Background(), ScanRequest{
		Target:     "paypa1.com",
		Modules:    []string{"domain"},
		DomainKind: "domain",
		Offline:    true,
	})
	if err != nil {
		t.Fatalf("StartScan domain failed: %v", err)
	}
	if rep.DomainAssessment == nil || rep.DomainAssessment.Verdict != "RISKY" {
		t.Fatalf("expected RISKY domain assessment, got %+v", rep.DomainAssessment)
	}

	snap, err := svc.Snapshot(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if snap.DomainAssessment == nil || snap.DomainAssessment.Target != "paypa1.com" {
		t.Fatalf("expected Snapshot to store DomainAssessment, got %+v", snap.DomainAssessment)
	}
}

func TestLocalServiceRunsCodeModule(t *testing.T) {
	codeDir := filepath.Join("..", "..", "testdata", "sample-code")
	svc, err := NewLocalService(codeDir, config.Result{Config: config.Default()})
	if err != nil {
		t.Fatalf("NewLocalService failed: %v", err)
	}

	rep, err := svc.StartScan(context.Background(), ScanRequest{
		Target:  codeDir,
		Modules: []string{"code"},
	})
	if err != nil {
		t.Fatalf("StartScan code failed: %v", err)
	}
	if rep.Summary.TotalFindings < 9 {
		t.Fatalf("expected at least 9 sample-code findings, got %d", rep.Summary.TotalFindings)
	}
}

func TestPreviewServiceMarksSampleDataAndDoesNotFabricateScans(t *testing.T) {
	svc := NewPreviewService(".", config.Result{Config: config.Default()})

	snap, err := svc.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("unexpected Snapshot error: %v", err)
	}
	if !snap.UsingSampleData {
		t.Fatal("expected UsingSampleData=true in v0.1 preview")
	}
	if !strings.Contains(snap.Notice, "SAMPLE PREVIEW") {
		t.Fatalf("expected explicit SAMPLE PREVIEW notice, got %q", snap.Notice)
	}
	for _, f := range snap.Findings {
		if err := f.Validate(); err != nil {
			t.Fatalf("sample finding %q failed validation: %v", f.ID, err)
		}
		if !strings.HasPrefix(f.Title, "[SAMPLE]") {
			t.Fatalf("sample finding %q must be clearly labeled [SAMPLE]", f.Title)
		}
	}
	for _, m := range snap.Modules {
		if m.Status != ModulePlanned {
			t.Fatalf("expected planned status in v0.1 for %q, got %q", m.ID, m.Status)
		}
	}

	_, err = svc.StartScan(context.Background(), ScanRequest{Target: "."})
	if !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("expected ErrNotImplemented, got %v", err)
	}
}
