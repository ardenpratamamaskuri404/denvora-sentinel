// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package app

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/config"
)

func buildSyntheticLargeRepo(tb testing.TB, fileCount int) string {
	tb.Helper()
	root := tb.TempDir()

	for i := range fileCount {
		sub := filepath.Join(root, fmt.Sprintf("pkg%02d", i%20))
		if err := os.MkdirAll(sub, 0o750); err != nil {
			tb.Fatal(err)
		}
		var (
			name    string
			content string
		)
		switch i % 4 {
		case 0:
			name = fmt.Sprintf("mod_%03d.go", i)
			content = "package pkg\nfunc Helper() string { return \"clean\" }\n"
		case 1:
			name = fmt.Sprintf("view_%03d.js", i)
			content = "export function render(x) { return String(x); }\n"
		case 2:
			name = fmt.Sprintf("worker_%03d.py", i)
			content = "def run_task(x):\n    return str(x)\n"
		default:
			name = fmt.Sprintf("cfg_%03d.yaml", i)
			content = "service:\n  port: 8080\n  debug: false\n"
		}
		if err := os.WriteFile(filepath.Join(sub, name), []byte(content), 0o600); err != nil {
			tb.Fatal(err)
		}
	}

	// Excluded dependency vendor folder that must not be scanned.
	nodeMod := filepath.Join(root, "node_modules", "bad-pkg")
	if err := os.MkdirAll(nodeMod, 0o750); err != nil {
		tb.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nodeMod, "index.js"), []byte("eval(userInput)\n"), 0o600); err != nil {
		tb.Fatal(err)
	}

	// Binary file that must be skipped by binary sniffer.
	binPayload := append([]byte{0x7f, 'E', 'L', 'F', 0x00, 0x00}, bytes.Repeat([]byte{0x01}, 128)...)
	if err := os.WriteFile(filepath.Join(root, "artifact.bin"), binPayload, 0o600); err != nil {
		tb.Fatal(err)
	}

	// Oversized file (> 2 MiB default cap) that must be skipped safely.
	oversized := bytes.Repeat([]byte("A=clean\n"), 300*1024) // ~2.4 MiB
	if err := os.WriteFile(filepath.Join(root, "huge.txt"), oversized, 0o600); err != nil {
		tb.Fatal(err)
	}

	return root
}

func TestLargeRepositoryScanPerformanceAndGuards(t *testing.T) {
	t.Setenv("DVS_DB_PATH", filepath.Join(t.TempDir(), "perf-test.db"))
	repoDir := buildSyntheticLargeRepo(t, 500)

	svc, err := NewLocalService(repoDir, config.Result{Config: config.Default()})
	if err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	rep, err := svc.StartScan(context.Background(), ScanRequest{
		Target:    repoDir,
		Modules:   []string{"secrets", "audit-config", "deps", "code"},
		Offline:   true,
		NoHistory: true,
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("large repo scan failed: %v", err)
	}
	if rep.Summary.FilesScanned < 500 {
		t.Fatalf("expected >= 500 scanned files, got %d", rep.Summary.FilesScanned)
	}
	if rep.Summary.FilesSkipped < 2 {
		t.Fatalf("expected binary + oversized files skipped (>=2), got %d", rep.Summary.FilesSkipped)
	}
	if rep.Summary.TotalFindings != 0 {
		t.Fatalf("expected 0 findings (vendor node_modules excluded), got %+v", rep.Findings)
	}
	if elapsed > 10*time.Second {
		t.Fatalf("large repo scan exceeded 10s budget: %s", elapsed)
	}
}

func BenchmarkLargeRepositoryScan(b *testing.B) {
	b.Setenv("DVS_DB_PATH", filepath.Join(b.TempDir(), "bench.db"))
	repoDir := buildSyntheticLargeRepo(b, 200)
	svc, err := NewLocalService(repoDir, config.Result{Config: config.Default()})
	if err != nil {
		b.Fatal(err)
	}
	req := ScanRequest{
		Target:    repoDir,
		Modules:   []string{"secrets", "audit-config", "code"},
		Offline:   true,
		NoHistory: true,
	}

	b.ResetTimer()
	for b.Loop() {
		if _, err := svc.StartScan(context.Background(), req); err != nil {
			b.Fatal(err)
		}
	}
}
