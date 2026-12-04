// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package githistory

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/config"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/scanner/engine"
)

func runGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	// #nosec G204 -- unit test helper running fixed git commands against an isolated t.TempDir() repository.
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
}

func TestGitHistoryDetectsDeletedCommitLeakWithRedaction(t *testing.T) {
	repo := t.TempDir()
	runGit(t, repo, "init")
	runGit(t, repo, "config", "user.email", "test@denvora.local")
	runGit(t, repo, "config", "user.name", "Denvora Tester")

	secretVal := "AKIA" + "IOSFODNN7EXAMPLE"
	envFile := filepath.Join(repo, "app.env")
	if err := os.WriteFile(envFile, []byte("AWS_ACCESS_KEY_ID="+secretVal+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "app.env")
	runGit(t, repo, "commit", "-m", "add temporary env")

	// Remove the secret in a follow-up commit so HEAD has zero leaks.
	if err := os.WriteFile(envFile, []byte("AWS_ACCESS_KEY_ID=placeholder\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "app.env")
	runGit(t, repo, "commit", "-m", "remove hardcoded key")

	sc, err := NewScanner()
	if err != nil {
		t.Fatalf("NewScanner failed: %v", err)
	}
	res, err := sc.Scan(context.Background(), ScanOptions{
		Target:      repo,
		Config:      config.Default(),
		MaxCommits:  10,
		ShowContext: true,
	})
	if err != nil {
		t.Fatalf("Scan failed: %v", err)
	}
	if res.CommitsScanned != 2 {
		t.Fatalf("expected 2 commits scanned, got %d", res.CommitsScanned)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("expected 1 historical leak finding, got %d: %+v", len(res.Findings), res.Findings)
	}
	f := res.Findings[0]
	if f.RuleID != "SEC-AWS-001" || f.Module != "git-history" {
		t.Fatalf("unexpected rule/module: %+v", f)
	}
	if strings.Contains(f.Evidence, secretVal) || strings.Contains(f.Description, secretVal) {
		t.Fatalf("raw secret leaked in Finding fields: %+v", f)
	}
	if !strings.Contains(f.Evidence, "AKIA****MPLE") {
		t.Fatalf("expected redacted AKIA****MPLE in evidence, got %q", f.Evidence)
	}
}

func TestInstallPreCommitHookAndNonGitTarget(t *testing.T) {
	nonGit := t.TempDir()
	sc, err := NewScanner()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sc.Scan(context.Background(), ScanOptions{Target: nonGit, Config: config.Default()}); !errors.Is(err, engine.ErrTargetUnavailable) {
		t.Fatalf("expected ErrTargetUnavailable for non-git dir, got %v", err)
	}

	repo := t.TempDir()
	runGit(t, repo, "init")
	hookPath, err := InstallPreCommitHook(context.Background(), repo, false)
	if err != nil {
		t.Fatalf("InstallPreCommitHook failed: %v", err)
	}
	// #nosec G304 -- reading newly written hook in temp test repo.
	data, err := os.ReadFile(hookPath)
	if err != nil || !strings.Contains(string(data), "dvs secrets") {
		t.Fatalf("unexpected hook content (%v): %s", err, string(data))
	}
	if _, err := InstallPreCommitHook(context.Background(), repo, false); err == nil {
		t.Fatal("expected error when hook exists without force")
	}
}
