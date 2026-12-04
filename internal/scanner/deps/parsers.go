// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

// Package deps implements Sentinel's Dependency Auditor for inspecting local
// package manifests and lockfiles against vulnerability advisories.
package deps

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/findings"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/scanner/engine"
)

// Supported OSV ecosystem identifiers.
const (
	EcosystemGo   = "Go"
	EcosystemNpm  = "npm"
	EcosystemPyPI = "PyPI"
)

// Dependency represents a single resolved third-party package from a manifest or lockfile.
type Dependency struct {
	Ecosystem string
	Name      string
	Version   string
	RelPath   string
	Line      int
}

// ParseManifest inspects supported manifest/lockfile formats and extracts dependencies.
func ParseManifest(fe engine.FileEntry) ([]Dependency, []findings.Diagnostic, error) {
	base := path.Base(fe.RelPath)
	switch base {
	case "go.mod":
		return parseGoMod(fe)
	case "package-lock.json":
		return parsePackageLock(fe)
	case "requirements.txt":
		return parseRequirementsTxt(fe)
	default:
		return nil, nil, nil
	}
}

// IsSupportedManifest reports whether relPath is a supported dependency manifest or lockfile.
func IsSupportedManifest(relPath string) bool {
	switch path.Base(relPath) {
	case "go.mod", "package-lock.json", "requirements.txt":
		return true
	default:
		return false
	}
}

func parseGoMod(fe engine.FileEntry) ([]Dependency, []findings.Diagnostic, error) {
	// #nosec G304 -- AbsPath comes from engine.Walk inside canonicalized scan root.
	f, err := os.Open(fe.AbsPath)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = f.Close() }()

	var deps []Dependency
	inRequireBlock := false
	lineNum := 0

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		lineNum++
		raw := sc.Text()
		if idx := strings.Index(raw, "//"); idx >= 0 {
			raw = raw[:idx]
		}
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}

		if inRequireBlock {
			if line == ")" {
				inRequireBlock = false
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				ver := normalizeGoModVersion(fields[1])
				deps = append(deps, Dependency{
					Ecosystem: EcosystemGo,
					Name:      fields[0],
					Version:   ver,
					RelPath:   fe.RelPath,
					Line:      lineNum,
				})
			}
			continue
		}

		if strings.HasPrefix(line, "require (") || line == "require(" {
			inRequireBlock = true
			continue
		}
		if strings.HasPrefix(line, "require ") {
			rest := strings.TrimSpace(strings.TrimPrefix(line, "require "))
			fields := strings.Fields(rest)
			if len(fields) >= 2 {
				ver := normalizeGoModVersion(fields[1])
				deps = append(deps, Dependency{
					Ecosystem: EcosystemGo,
					Name:      fields[0],
					Version:   ver,
					RelPath:   fe.RelPath,
					Line:      lineNum,
				})
			}
		}
	}
	return deps, nil, sc.Err()
}

func normalizeGoModVersion(raw string) string {
	v := strings.TrimPrefix(strings.TrimSpace(raw), "v")
	v = strings.TrimSuffix(v, "+incompatible")
	return v
}

type packageLockJSON struct {
	Packages     map[string]packageLockEntry `json:"packages"`
	Dependencies map[string]packageLockEntry `json:"dependencies"`
}

type packageLockEntry struct {
	Version string `json:"version"`
}

func parsePackageLock(fe engine.FileEntry) ([]Dependency, []findings.Diagnostic, error) {
	// #nosec G304 -- AbsPath comes from engine.Walk inside canonicalized scan root.
	data, err := os.ReadFile(fe.AbsPath)
	if err != nil {
		return nil, nil, err
	}
	var lock packageLockJSON
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil, []findings.Diagnostic{{
			Level:     findings.DiagWarn,
			Code:      "INVALID_MANIFEST",
			Message:   fmt.Sprintf("Could not parse package-lock.json: %v", err),
			Path:      fe.RelPath,
			Scanner:   "deps",
			Timestamp: time.Now().UTC(),
		}}, nil
	}

	seen := make(map[string]Dependency)
	if len(lock.Packages) > 0 {
		for key, entry := range lock.Packages {
			if key == "" || entry.Version == "" {
				continue
			}
			name := extractNodeModuleName(key)
			if name == "" {
				continue
			}
			k := name + "@" + entry.Version
			seen[k] = Dependency{
				Ecosystem: EcosystemNpm,
				Name:      name,
				Version:   entry.Version,
				RelPath:   fe.RelPath,
				Line:      1,
			}
		}
	} else {
		for name, entry := range lock.Dependencies {
			if name == "" || entry.Version == "" {
				continue
			}
			k := name + "@" + entry.Version
			seen[k] = Dependency{
				Ecosystem: EcosystemNpm,
				Name:      name,
				Version:   entry.Version,
				RelPath:   fe.RelPath,
				Line:      1,
			}
		}
	}

	out := make([]Dependency, 0, len(seen))
	for _, d := range seen {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Version < out[j].Version
	})
	return out, nil, nil
}

func extractNodeModuleName(pkgKey string) string {
	const marker = "node_modules/"
	idx := strings.LastIndex(pkgKey, marker)
	if idx < 0 {
		return ""
	}
	return strings.TrimSpace(pkgKey[idx+len(marker):])
}

func parseRequirementsTxt(fe engine.FileEntry) ([]Dependency, []findings.Diagnostic, error) {
	// #nosec G304 -- AbsPath comes from engine.Walk inside canonicalized scan root.
	f, err := os.Open(fe.AbsPath)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = f.Close() }()

	var deps []Dependency
	var diags []findings.Diagnostic
	lineNum := 0

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		lineNum++
		raw := sc.Text()
		if idx := strings.Index(raw, "#"); idx >= 0 {
			raw = raw[:idx]
		}
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "-") {
			continue
		}

		// Strip environment markers (e.g. ; python_version >= "3.10").
		if semi := strings.Index(line, ";"); semi >= 0 {
			line = strings.TrimSpace(line[:semi])
		}

		if idx := strings.Index(line, "=="); idx > 0 {
			name := strings.TrimSpace(line[:idx])
			if br := strings.Index(name, "["); br > 0 {
				name = strings.TrimSpace(name[:br])
			}
			ver := strings.TrimSpace(line[idx+2:])
			if name != "" && ver != "" {
				deps = append(deps, Dependency{
					Ecosystem: EcosystemPyPI,
					Name:      strings.ToLower(name),
					Version:   ver,
					RelPath:   fe.RelPath,
					Line:      lineNum,
				})
			}
			continue
		}

		diags = append(diags, findings.Diagnostic{
			Level:     findings.DiagInfo,
			Code:      "UNPINNED_DEPENDENCY",
			Message:   "Skipped unpinned requirement without exact '==' version",
			Path:      fmt.Sprintf("%s:%d", fe.RelPath, lineNum),
			Scanner:   "deps",
			Timestamp: time.Now().UTC(),
		})
	}
	return deps, diags, sc.Err()
}
