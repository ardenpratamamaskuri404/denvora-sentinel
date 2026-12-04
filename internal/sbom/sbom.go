// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

// Package sbom generates CycloneDX 1.5 and SPDX 2.3 JSON Software Bills of
// Materials (SBOMs) from local dependency manifests and lockfiles.
package sbom

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/config"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/scanner/deps"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/scanner/engine"
)

// Format identifies supported SBOM serialization standards.
type Format string

const (
	// FormatCycloneDX serializes CycloneDX 1.5 JSON.
	FormatCycloneDX Format = "cyclonedx"
	// FormatSPDX serializes SPDX 2.3 JSON.
	FormatSPDX Format = "spdx"
)

// ParseFormat normalizes user-specified SBOM output format names.
func ParseFormat(raw string) (Format, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "cyclonedx", "cdx":
		return FormatCycloneDX, nil
	case "spdx":
		return FormatSPDX, nil
	default:
		return "", fmt.Errorf("unsupported sbom format %q (valid: cyclonedx, spdx)", raw)
	}
}

// Options configures local SBOM generation.
type Options struct {
	Target      string
	Format      Format
	Config      config.Config
	ToolVersion string
}

// Component represents a normalized dependency component included in an SBOM.
type Component struct {
	Ecosystem string
	Name      string
	Version   string
	PURL      string
	Manifest  string
}

// Result contains the serialized SBOM payload and inventory metadata.
type Result struct {
	Target         string
	Format         Format
	ComponentCount int
	Components     []Component
	Data           []byte
}

// Generate scans dependency manifests inside opts.Target and serializes an SBOM.
func Generate(ctx context.Context, opts Options) (Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	fmtName, err := ParseFormat(string(opts.Format))
	if err != nil {
		return Result{}, err
	}
	target := opts.Target
	if strings.TrimSpace(target) == "" {
		target = "."
	}
	ver := strings.TrimSpace(opts.ToolVersion)
	if ver == "" {
		ver = "1.5.0"
	}

	walkRes, err := engine.Walk(ctx, engine.WalkOptions{
		Root:             target,
		Excludes:         opts.Config.Scan.Exclude,
		AllowlistPaths:   opts.Config.Allowlist.Paths,
		MaxFileSizeBytes: opts.Config.Scan.MaxFileSizeBytes,
		FollowSymlinks:   opts.Config.Scan.FollowSymlinks,
		ScannerName:      "sbom",
	})
	if err != nil {
		return Result{}, err
	}

	seen := make(map[string]struct{})
	var components []Component
	for _, fe := range walkRes.Files {
		if err := ctx.Err(); err != nil {
			return Result{}, err
		}
		if !deps.IsSupportedManifest(fe.RelPath) {
			continue
		}
		parsed, _, parseErr := deps.ParseManifest(fe)
		if parseErr != nil {
			continue
		}
		for _, d := range parsed {
			purl := buildPURL(d.Ecosystem, d.Name, d.Version)
			key := purl + "|" + fe.RelPath
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			components = append(components, Component{
				Ecosystem: d.Ecosystem,
				Name:      d.Name,
				Version:   d.Version,
				PURL:      purl,
				Manifest:  fe.RelPath,
			})
		}
	}

	sort.Slice(components, func(i, j int) bool {
		if components[i].PURL != components[j].PURL {
			return components[i].PURL < components[j].PURL
		}
		return components[i].Manifest < components[j].Manifest
	})

	rootName := filepath.Base(walkRes.Root)
	if rootName == "" || rootName == "." || rootName == string(filepath.Separator) {
		rootName = "workspace"
	}

	var raw []byte
	switch fmtName {
	case FormatCycloneDX:
		raw, err = encodeCycloneDX(rootName, ver, components)
	case FormatSPDX:
		raw, err = encodeSPDX(rootName, ver, components)
	}
	if err != nil {
		return Result{}, err
	}

	return Result{
		Target:         walkRes.Root,
		Format:         fmtName,
		ComponentCount: len(components),
		Components:     components,
		Data:           raw,
	}, nil
}

func buildPURL(ecosystem, name, version string) string {
	var ptype string
	pkgName := strings.TrimSpace(name)
	switch ecosystem {
	case deps.EcosystemGo:
		ptype = "golang"
	case deps.EcosystemNpm:
		ptype = "npm"
	case deps.EcosystemPyPI:
		ptype = "pypi"
		pkgName = strings.ToLower(pkgName)
	default:
		ptype = strings.ToLower(strings.TrimSpace(ecosystem))
	}
	if strings.HasPrefix(pkgName, "@") {
		parts := strings.SplitN(pkgName, "/", 2)
		if len(parts) == 2 {
			pkgName = url.PathEscape(parts[0]) + "/" + parts[1]
		}
	}
	ver := strings.TrimSpace(version)
	if ver == "" {
		return fmt.Sprintf("pkg:%s/%s", ptype, pkgName)
	}
	return fmt.Sprintf("pkg:%s/%s@%s", ptype, pkgName, url.PathEscape(ver))
}

func encodeCycloneDX(rootName, toolVer string, components []Component) ([]byte, error) {
	type cdxProperty struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	type cdxComponent struct {
		Type       string        `json:"type"`
		BOMRef     string        `json:"bom-ref,omitempty"`
		Name       string        `json:"name"`
		Version    string        `json:"version,omitempty"`
		PURL       string        `json:"purl,omitempty"`
		Properties []cdxProperty `json:"properties,omitempty"`
	}
	type cdxTool struct {
		Vendor  string `json:"vendor"`
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	type cdxMetadata struct {
		Timestamp string        `json:"timestamp"`
		Tools     []cdxTool     `json:"tools"`
		Component *cdxComponent `json:"component,omitempty"`
	}
	type cdxBOM struct {
		BOMFormat    string         `json:"bomFormat"`
		SpecVersion  string         `json:"specVersion"`
		SerialNumber string         `json:"serialNumber"`
		Version      int            `json:"version"`
		Metadata     cdxMetadata    `json:"metadata"`
		Components   []cdxComponent `json:"components"`
	}

	items := make([]cdxComponent, 0, len(components))
	for _, c := range components {
		items = append(items, cdxComponent{
			Type:    "library",
			BOMRef:  c.PURL,
			Name:    c.Name,
			Version: c.Version,
			PURL:    c.PURL,
			Properties: []cdxProperty{
				{Name: "denvora:ecosystem", Value: c.Ecosystem},
				{Name: "denvora:manifest", Value: c.Manifest},
			},
		})
	}

	bom := cdxBOM{
		BOMFormat:    "CycloneDX",
		SpecVersion:  "1.5",
		SerialNumber: "urn:uuid:" + deterministicUUID(rootName, components),
		Version:      1,
		Metadata: cdxMetadata{
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Tools: []cdxTool{{
				Vendor:  "Denvora",
				Name:    "denvora-sentinel",
				Version: toolVer,
			}},
			Component: &cdxComponent{
				Type:   "application",
				BOMRef: "root:" + rootName,
				Name:   rootName,
			},
		},
		Components: items,
	}
	return json.MarshalIndent(bom, "", "  ")
}

func encodeSPDX(rootName, toolVer string, components []Component) ([]byte, error) {
	type spdxExternalRef struct {
		ReferenceCategory string `json:"referenceCategory"`
		ReferenceType     string `json:"referenceType"`
		ReferenceLocator  string `json:"referenceLocator"`
	}
	type spdxPackage struct {
		Name             string            `json:"name"`
		SPDXID           string            `json:"SPDXID"`
		VersionInfo      string            `json:"versionInfo,omitempty"`
		DownloadLocation string            `json:"downloadLocation"`
		FilesAnalyzed    bool              `json:"filesAnalyzed"`
		ExternalRefs     []spdxExternalRef `json:"externalRefs,omitempty"`
	}
	type spdxRelationship struct {
		SPDXElementID      string `json:"spdxElementId"`
		RelationshipType   string `json:"relationshipType"`
		RelatedSPDXElement string `json:"relatedSpdxElement"`
	}
	type spdxCreationInfo struct {
		Created  string   `json:"created"`
		Creators []string `json:"creators"`
	}
	type spdxDocument struct {
		SPDXVersion       string             `json:"spdxVersion"`
		DataLicense       string             `json:"dataLicense"`
		SPDXID            string             `json:"SPDXID"`
		Name              string             `json:"name"`
		DocumentNamespace string             `json:"documentNamespace"`
		CreationInfo      spdxCreationInfo   `json:"creationInfo"`
		Packages          []spdxPackage      `json:"packages"`
		Relationships     []spdxRelationship `json:"relationships"`
	}

	pkgs := make([]spdxPackage, 0, len(components))
	rels := make([]spdxRelationship, 0, len(components))
	for i, c := range components {
		spdxID := fmt.Sprintf("SPDXRef-Package-%d", i+1)
		pkgs = append(pkgs, spdxPackage{
			Name:             c.Name,
			SPDXID:           spdxID,
			VersionInfo:      c.Version,
			DownloadLocation: "NOASSERTION",
			FilesAnalyzed:    false,
			ExternalRefs: []spdxExternalRef{{
				ReferenceCategory: "PACKAGE-MANAGER",
				ReferenceType:     "purl",
				ReferenceLocator:  c.PURL,
			}},
		})
		rels = append(rels, spdxRelationship{
			SPDXElementID:      "SPDXRef-DOCUMENT",
			RelationshipType:   "DESCRIBES",
			RelatedSPDXElement: spdxID,
		})
	}

	doc := spdxDocument{
		SPDXVersion:       "SPDX-2.3",
		DataLicense:       "CC0-1.0",
		SPDXID:            "SPDXRef-DOCUMENT",
		Name:              rootName,
		DocumentNamespace: "https://denvora.dev/spdx/" + url.PathEscape(rootName) + "/" + deterministicUUID(rootName, components),
		CreationInfo: spdxCreationInfo{
			Created:  time.Now().UTC().Format(time.RFC3339),
			Creators: []string{"Tool: denvora-sentinel-" + toolVer},
		},
		Packages:      pkgs,
		Relationships: rels,
	}
	return json.MarshalIndent(doc, "", "  ")
}

func deterministicUUID(rootName string, components []Component) string {
	h := sha256.New()
	_, _ = h.Write([]byte(rootName))
	for _, c := range components {
		_, _ = h.Write([]byte("\n" + c.PURL + "|" + c.Manifest))
	}
	sum := hex.EncodeToString(h.Sum(nil))
	return fmt.Sprintf("%s-%s-4%s-a%s-%s", sum[0:8], sum[8:12], sum[13:16], sum[17:20], sum[20:32])
}
