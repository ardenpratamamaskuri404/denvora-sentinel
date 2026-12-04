// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/config"
)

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
