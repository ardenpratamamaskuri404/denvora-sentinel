// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package deps

import (
	"path/filepath"
	"testing"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/scanner/engine"
)

func TestParseManifestsGoNpmPyPI(t *testing.T) {
	base := filepath.Join("..", "..", "..", "testdata", "sample-deps")

	goDeps, _, err := ParseManifest(engine.FileEntry{
		AbsPath: filepath.Join(base, "go.mod"),
		RelPath: "go.mod",
	})
	if err != nil {
		t.Fatalf("parse go.mod failed: %v", err)
	}
	if len(goDeps) != 2 || goDeps[0].Ecosystem != EcosystemGo || goDeps[0].Version != "3.2.0" {
		t.Fatalf("unexpected go.mod deps: %+v", goDeps)
	}

	npmDeps, _, err := ParseManifest(engine.FileEntry{
		AbsPath: filepath.Join(base, "package-lock.json"),
		RelPath: "package-lock.json",
	})
	if err != nil {
		t.Fatalf("parse package-lock.json failed: %v", err)
	}
	if len(npmDeps) != 2 || npmDeps[0].Name != "lodash" || npmDeps[0].Version != "4.17.20" {
		t.Fatalf("unexpected npm deps: %+v", npmDeps)
	}

	pyDeps, pyDiags, err := ParseManifest(engine.FileEntry{
		AbsPath: filepath.Join(base, "requirements.txt"),
		RelPath: "requirements.txt",
	})
	if err != nil {
		t.Fatalf("parse requirements.txt failed: %v", err)
	}
	if len(pyDeps) != 2 || pyDeps[0].Name != "flask" || pyDeps[1].Version != "1.26.4" {
		t.Fatalf("unexpected pypi deps: %+v", pyDeps)
	}
	if len(pyDiags) != 1 || pyDiags[0].Code != "UNPINNED_DEPENDENCY" {
		t.Fatalf("expected UNPINNED_DEPENDENCY diagnostic, got %+v", pyDiags)
	}
}
