// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package sbom

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/config"
)

func TestGenerateCycloneDXAndSPDXFromManifests(t *testing.T) {
	dir := t.TempDir()
	goMod := "module example.com/demo\n\ngo 1.26.0\n\nrequire github.com/spf13/cobra v1.8.0\n"
	reqTxt := "requests==2.32.3\n"
	pkgLock := `{"name":"web","lockfileVersion":3,"packages":{"node_modules/@scope/pkg":{"version":"1.2.3"}}}`

	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(goMod), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte(reqTxt), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(pkgLock), 0o600); err != nil {
		t.Fatal(err)
	}

	cdxRes, err := Generate(context.Background(), Options{
		Target:      dir,
		Format:      FormatCycloneDX,
		Config:      config.Default(),
		ToolVersion: "1.5.0",
	})
	if err != nil {
		t.Fatal(err)
	}
	if cdxRes.ComponentCount != 3 {
		t.Fatalf("expected 3 components, got %d (%+v)", cdxRes.ComponentCount, cdxRes.Components)
	}

	var cdxDoc map[string]any
	if err := json.Unmarshal(cdxRes.Data, &cdxDoc); err != nil {
		t.Fatal(err)
	}
	if cdxDoc["bomFormat"] != "CycloneDX" || cdxDoc["specVersion"] != "1.5" {
		t.Fatalf("unexpected CycloneDX header: %+v", cdxDoc)
	}
	rawCDX := string(cdxRes.Data)
	for _, want := range []string{"pkg:golang/github.com/spf13/cobra@1.8.0", "pkg:pypi/requests@2.32.3", "pkg:npm/@scope/pkg@1.2.3"} {
		if !strings.Contains(rawCDX, want) {
			t.Fatalf("CycloneDX SBOM missing expected PURL %q:\n%s", want, rawCDX)
		}
	}

	spdxRes, err := Generate(context.Background(), Options{
		Target:      dir,
		Format:      FormatSPDX,
		Config:      config.Default(),
		ToolVersion: "1.5.0",
	})
	if err != nil {
		t.Fatal(err)
	}
	var spdxDoc map[string]any
	if err := json.Unmarshal(spdxRes.Data, &spdxDoc); err != nil {
		t.Fatal(err)
	}
	if spdxDoc["spdxVersion"] != "SPDX-2.3" || spdxDoc["dataLicense"] != "CC0-1.0" {
		t.Fatalf("unexpected SPDX header: %+v", spdxDoc)
	}
	if !strings.Contains(string(spdxRes.Data), "SPDXRef-Package-1") {
		t.Fatalf("SPDX output missing package reference:\n%s", string(spdxRes.Data))
	}
}

func TestParseFormatRejectsInvalid(t *testing.T) {
	if _, err := ParseFormat("xml-unknown"); err == nil {
		t.Fatal("expected error for invalid SBOM format")
	}
}
