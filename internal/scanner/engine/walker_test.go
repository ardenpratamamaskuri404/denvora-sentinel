// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateTargetRejectsMissingOrFile(t *testing.T) {
	tmp := t.TempDir()
	if _, err := ValidateTarget(filepath.Join(tmp, "missing")); !errors.Is(err, ErrTargetUnavailable) {
		t.Fatalf("expected ErrTargetUnavailable for missing dir, got %v", err)
	}

	filePath := filepath.Join(tmp, "file.txt")
	if err := os.WriteFile(filePath, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateTarget(filePath); !errors.Is(err, ErrTargetUnavailable) {
		t.Fatalf("expected ErrTargetUnavailable for non-directory, got %v", err)
	}
}

func TestWalkEnforcesExclusionsBinarySizeAndSymlinks(t *testing.T) {
	tmp := t.TempDir()

	// Eligible text file
	if err := os.WriteFile(filepath.Join(tmp, "app.env"), []byte("PORT=8080\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Excluded vendor directory
	if err := os.MkdirAll(filepath.Join(tmp, "node_modules", "pkg"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "node_modules", "pkg", "index.js"), []byte("const x = 1;"), 0o600); err != nil {
		t.Fatal(err)
	}
	// .dvsignore rule
	if err := os.WriteFile(filepath.Join(tmp, ".dvsignore"), []byte("*.min.js\nignored_dir/\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "bundle.min.js"), []byte("minified"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(tmp, "ignored_dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "ignored_dir", "secret.txt"), []byte("ignored"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Binary file with null byte
	if err := os.WriteFile(filepath.Join(tmp, "image.bin"), []byte{0x89, 0x50, 0x4e, 0x47, 0x00, 0x01}, 0o600); err != nil {
		t.Fatal(err)
	}
	// Oversized file (> 1024 bytes custom cap)
	if err := os.WriteFile(filepath.Join(tmp, "big.txt"), []byte(strings.Repeat("a", 2048)), 0o600); err != nil {
		t.Fatal(err)
	}
	// Optional symlink test (skipped cleanly if OS denies symlink privilege)
	_ = os.Symlink(filepath.Join(tmp, "app.env"), filepath.Join(tmp, "link.env"))

	res, err := Walk(context.Background(), WalkOptions{
		Root:             tmp,
		Excludes:         []string{"node_modules/**"},
		MaxFileSizeBytes: 1024,
		ScannerName:      "test",
	})
	if err != nil {
		t.Fatalf("Walk failed: %v", err)
	}

	gotFiles := map[string]bool{}
	for _, f := range res.Files {
		gotFiles[f.RelPath] = true
	}
	if !gotFiles["app.env"] {
		t.Fatalf("expected app.env in eligible files, got %+v", gotFiles)
	}
	for _, excluded := range []string{"node_modules/pkg/index.js", "bundle.min.js", "ignored_dir/secret.txt", "image.bin", "big.txt", "link.env"} {
		if gotFiles[excluded] {
			t.Fatalf("expected %q to be excluded/skipped, got %+v", excluded, gotFiles)
		}
	}

	codes := map[string]bool{}
	for _, d := range res.Diagnostics {
		codes[d.Code] = true
	}
	if !codes["SKIPPED_BINARY"] || !codes["SKIPPED_TOO_LARGE"] {
		t.Fatalf("expected SKIPPED_BINARY and SKIPPED_TOO_LARGE diagnostics, got %+v", res.Diagnostics)
	}
}

func TestWalkRespectsCancellation(t *testing.T) {
	tmp := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmp, "a.txt"), []byte("hi"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := Walk(ctx, WalkOptions{Root: tmp}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}
