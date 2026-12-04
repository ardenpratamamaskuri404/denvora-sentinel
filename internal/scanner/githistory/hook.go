// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package githistory

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// PreCommitHookScript returns a standalone POSIX shell pre-commit hook script
// that runs Denvora Sentinel Secret Scanner before allowing a commit.
func PreCommitHookScript() string {
	return `#!/bin/sh
# Installed by Denvora Sentinel (dvs)
set -e

if ! command -v dvs >/dev/null 2>&1; then
  echo "[denvora-sentinel] 'dvs' binary not found in PATH; skipping pre-commit scan." >&2
  exit 0
fi

exec dvs secrets . --fail-on high --no-history --quiet
`
}

// InstallPreCommitHook installs Sentinel's pre-commit hook into the repository's
// .git/hooks directory, refusing to overwrite an existing hook unless force is true.
func InstallPreCommitHook(ctx context.Context, targetDir string, force bool) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	absDir, err := filepath.Abs(targetDir)
	if err != nil {
		return "", err
	}
	gitRoot, err := resolveGitRoot(ctx, absDir)
	if err != nil {
		return "", err
	}

	hookDir := filepath.Join(gitRoot, ".git", "hooks")
	if err := os.MkdirAll(hookDir, 0o750); err != nil {
		return "", fmt.Errorf("create hooks directory: %w", err)
	}
	hookPath := filepath.Join(hookDir, "pre-commit")

	if !force {
		if _, err := os.Stat(hookPath); err == nil {
			return "", fmt.Errorf("pre-commit hook already exists at %s (pass --force to overwrite)", hookPath)
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
	}

	// #nosec G306 -- git pre-commit hook script intentionally requires executable permission (0o750).
	if err := os.WriteFile(hookPath, []byte(PreCommitHookScript()), 0o750); err != nil {
		return "", fmt.Errorf("write pre-commit hook: %w", err)
	}
	return hookPath, nil
}
