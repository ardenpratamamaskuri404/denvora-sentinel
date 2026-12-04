// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package configaudit

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/config"
)

func TestScanCleanConfigsZeroFindings(t *testing.T) {
	sc, err := NewScanner()
	if err != nil {
		t.Fatalf("NewScanner failed: %v", err)
	}
	cleanDir := filepath.Join("..", "..", "..", "testdata", "clean-project")
	res, err := sc.Scan(context.Background(), ScanOptions{
		Target: cleanDir,
		Config: config.Default(),
	})
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}
	if res.FilesScanned < 2 {
		t.Fatalf("expected clean Dockerfile and compose.yaml scanned, got %d", res.FilesScanned)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("expected 0 findings in clean-project configs, got %+v", res.Findings)
	}
}

func TestScanSampleConfigsDetectsAllCategories(t *testing.T) {
	sc, err := NewScanner()
	if err != nil {
		t.Fatalf("NewScanner failed: %v", err)
	}
	sampleDir := filepath.Join("..", "..", "..", "testdata", "sample-configs")
	res, err := sc.Scan(context.Background(), ScanOptions{
		Target: sampleDir,
		Config: config.Default(),
	})
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}

	hits := map[string]bool{}
	for _, f := range res.Findings {
		hits[f.RuleID] = true
		if err := f.Validate(); err != nil {
			t.Fatalf("invalid finding %+v: %v", f, err)
		}
	}

	for _, want := range []string{
		"CFG-DOCKER-001",
		"CFG-DOCKER-002",
		"CFG-COMPOSE-001",
		"CFG-COMPOSE-002",
		"CFG-COMPOSE-003",
		"CFG-APP-001",
		"CFG-APP-002",
		"CFG-APP-003",
	} {
		if !hits[want] {
			t.Fatalf("expected rule %q to trigger, got %+v", want, hits)
		}
	}
}

func TestDockerTemporaryRootThenNonRootIsNotFlagged(t *testing.T) {
	sc, err := NewScanner()
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	dockerfile := strings.Join([]string{
		"FROM golang:1.24-alpine",
		"USER root",
		"RUN apk add --no-cache ca-certificates",
		"USER nobody",
		"CMD [\"/app\"]",
	}, "\n")
	if err := os.WriteFile(filepath.Join(tmp, "Dockerfile"), []byte(dockerfile), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := sc.Scan(context.Background(), ScanOptions{
		Target: tmp,
		Config: config.Default(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("expected 0 findings when Dockerfile switches back to non-root USER, got %+v", res.Findings)
	}
}
