// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

// Package engine provides target validation and safe local filesystem traversal
// with symlink, binary, file-size, and exclusion safeguards.
package engine

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/config"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/findings"
)

const binarySniffBytes = 8192

// ErrTargetUnavailable indicates the requested scan target cannot be accessed.
var ErrTargetUnavailable = errors.New("scan target is unavailable")

// FileEntry describes an eligible local text file ready for inspection.
type FileEntry struct {
	AbsPath string
	RelPath string
	Size    int64
}

// WalkOptions configures safe local directory traversal.
type WalkOptions struct {
	Root             string
	Excludes         []string
	AllowlistPaths   []config.AllowlistPath
	MaxFileSizeBytes int64
	FollowSymlinks   bool
	ScannerName      string
}

// WalkResult returns eligible files alongside skip counts and diagnostics.
type WalkResult struct {
	Root         string
	Files        []FileEntry
	FilesSkipped int
	Diagnostics  []findings.Diagnostic
}

// ValidateTarget verifies target exists, is readable, and resolves to a canonical directory.
func ValidateTarget(target string) (string, error) {
	trimmed := strings.TrimSpace(target)
	if trimmed == "" {
		return "", fmt.Errorf("%w: target path must not be empty", ErrTargetUnavailable)
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return "", fmt.Errorf("%w: resolve path %q: %w", ErrTargetUnavailable, target, err)
	}
	canonical, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("%w: access %q: %w", ErrTargetUnavailable, target, err)
	}
	info, err := os.Stat(canonical)
	if err != nil {
		return "", fmt.Errorf("%w: stat %q: %w", ErrTargetUnavailable, target, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("%w: target %q is not a directory", ErrTargetUnavailable, target)
	}
	// Verify directory is listable/readable before walking.
	// #nosec G304 -- canonical target directory validated above.
	f, err := os.Open(canonical)
	if err != nil {
		return "", fmt.Errorf("%w: open directory %q: %w", ErrTargetUnavailable, target, err)
	}
	_ = f.Close()
	return canonical, nil
}

// Walk safely traverses a validated local directory while enforcing exclusions,
// symlink containment, size limits, and binary file guards.
func Walk(ctx context.Context, opts WalkOptions) (WalkResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	root, err := ValidateTarget(opts.Root)
	if err != nil {
		return WalkResult{}, err
	}

	maxSize := opts.MaxFileSizeBytes
	if maxSize <= 0 {
		maxSize = config.DefaultMaxFileSizeBytes
	}
	scannerName := opts.ScannerName
	if scannerName == "" {
		scannerName = "engine"
	}

	patterns := make([]string, 0, len(opts.Excludes)+len(opts.AllowlistPaths)+8)
	patterns = append(patterns, opts.Excludes...)
	for _, ap := range opts.AllowlistPaths {
		patterns = append(patterns, ap.Path)
	}
	ignorePatterns, diag := loadDVSIgnore(root, scannerName)
	patterns = append(patterns, ignorePatterns...)

	res := WalkResult{Root: root}
	if diag != nil {
		res.Diagnostics = append(res.Diagnostics, *diag)
	}

	walkErr := filepath.WalkDir(root, func(curr string, d fs.DirEntry, err error) error {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}

		relOS, relErr := filepath.Rel(root, curr)
		if relErr != nil {
			relOS = curr
		}
		rel := filepath.ToSlash(relOS)

		if err != nil {
			if curr == root {
				return err
			}
			res.FilesSkipped++
			res.Diagnostics = append(res.Diagnostics, findings.Diagnostic{
				Level:     findings.DiagWarn,
				Code:      "UNREADABLE_FILE",
				Message:   fmt.Sprintf("Skipped unreadable path: %v", err),
				Path:      rel,
				Scanner:   scannerName,
				Timestamp: time.Now().UTC(),
			})
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}

		if rel == "." {
			return nil
		}

		// Symlink guard: do not traverse symlinks by default to prevent cycles or escapes.
		if d.Type()&os.ModeSymlink != 0 && !opts.FollowSymlinks {
			res.FilesSkipped++
			res.Diagnostics = append(res.Diagnostics, findings.Diagnostic{
				Level:     findings.DiagInfo,
				Code:      "SKIPPED_SYMLINK",
				Message:   "Skipped symlink during safe local traversal",
				Path:      rel,
				Scanner:   scannerName,
				Timestamp: time.Now().UTC(),
			})
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}

		if matchAnyExclude(rel, d.IsDir(), patterns) {
			if d.IsDir() {
				return fs.SkipDir
			}
			res.FilesSkipped++
			return nil
		}

		if d.IsDir() {
			return nil
		}

		info, infoErr := d.Info()
		if infoErr != nil {
			res.FilesSkipped++
			res.Diagnostics = append(res.Diagnostics, findings.Diagnostic{
				Level:     findings.DiagWarn,
				Code:      "UNREADABLE_FILE",
				Message:   fmt.Sprintf("Could not inspect file metadata: %v", infoErr),
				Path:      rel,
				Scanner:   scannerName,
				Timestamp: time.Now().UTC(),
			})
			return nil
		}
		if !info.Mode().IsRegular() {
			res.FilesSkipped++
			return nil
		}
		if info.Size() > maxSize {
			res.FilesSkipped++
			res.Diagnostics = append(res.Diagnostics, findings.Diagnostic{
				Level:     findings.DiagInfo,
				Code:      "SKIPPED_TOO_LARGE",
				Message:   fmt.Sprintf("Skipped file exceeding %d bytes limit (%d bytes)", maxSize, info.Size()),
				Path:      rel,
				Scanner:   scannerName,
				Timestamp: time.Now().UTC(),
			})
			return nil
		}

		isBin, readErr := isBinaryFile(curr)
		if readErr != nil {
			res.FilesSkipped++
			res.Diagnostics = append(res.Diagnostics, findings.Diagnostic{
				Level:     findings.DiagWarn,
				Code:      "UNREADABLE_FILE",
				Message:   fmt.Sprintf("Could not read file header: %v", readErr),
				Path:      rel,
				Scanner:   scannerName,
				Timestamp: time.Now().UTC(),
			})
			return nil
		}
		if isBin {
			res.FilesSkipped++
			res.Diagnostics = append(res.Diagnostics, findings.Diagnostic{
				Level:     findings.DiagInfo,
				Code:      "SKIPPED_BINARY",
				Message:   "Skipped binary file during text inspection",
				Path:      rel,
				Scanner:   scannerName,
				Timestamp: time.Now().UTC(),
			})
			return nil
		}

		res.Files = append(res.Files, FileEntry{
			AbsPath: curr,
			RelPath: rel,
			Size:    info.Size(),
		})
		return nil
	})
	if walkErr != nil {
		return WalkResult{}, walkErr
	}

	return res, nil
}

func isBinaryFile(absPath string) (bool, error) {
	// #nosec G304 -- absPath originates from WalkDir inside canonicalized scan root.
	f, err := os.Open(absPath)
	if err != nil {
		return false, err
	}
	defer func() { _ = f.Close() }()

	buf := make([]byte, binarySniffBytes)
	n, err := f.Read(buf)
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	return bytes.IndexByte(buf[:n], 0) >= 0, nil
}

func loadDVSIgnore(root, scannerName string) ([]string, *findings.Diagnostic) {
	ignorePath := filepath.Join(root, ".dvsignore")
	// #nosec G304 -- .dvsignore is explicitly read from the validated scan root.
	f, err := os.Open(ignorePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, &findings.Diagnostic{
			Level:     findings.DiagWarn,
			Code:      "UNREADABLE_IGNORE",
			Message:   fmt.Sprintf("Could not read .dvsignore: %v", err),
			Path:      ".dvsignore",
			Scanner:   scannerName,
			Timestamp: time.Now().UTC(),
		}
	}
	defer func() { _ = f.Close() }()

	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out, nil
}

func matchAnyExclude(rel string, isDir bool, patterns []string) bool {
	base := path.Base(rel)
	segments := strings.Split(rel, "/")

	for _, raw := range patterns {
		p := filepath.ToSlash(strings.TrimSpace(raw))
		if p == "" {
			continue
		}
		p = strings.TrimPrefix(p, "./")
		dirOnly := strings.HasSuffix(p, "/")
		p = strings.TrimSuffix(p, "/")
		p = strings.TrimSuffix(p, "/**")

		if dirOnly && !isDir && !strings.HasPrefix(rel, p+"/") {
			continue
		}
		if rel == p || strings.HasPrefix(rel, p+"/") {
			return true
		}
		if !strings.Contains(p, "/") {
			if ok, _ := path.Match(p, base); ok {
				return true
			}
			for _, seg := range segments {
				if ok, _ := path.Match(p, seg); ok {
					return true
				}
			}
		}
		if ok, _ := path.Match(p, rel); ok {
			return true
		}
	}
	return false
}
