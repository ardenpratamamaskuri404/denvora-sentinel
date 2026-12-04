// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/findings"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/tui/styles"
)

const (
	sarifSchema  = "https://json.schemastore.org/sarif-2.1.0.json"
	sarifVersion = "2.1.0"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name            string      `json:"name"`
	InformationURI  string      `json:"informationUri"`
	SemanticVersion string      `json:"semanticVersion,omitempty"`
	Rules           []sarifRule `json:"rules,omitempty"`
}

type sarifRule struct {
	ID               string            `json:"id"`
	Name             string            `json:"name"`
	ShortDescription sarifMessage      `json:"shortDescription"`
	FullDescription  sarifMessage      `json:"fullDescription,omitempty"`
	Help             sarifMessage      `json:"help,omitempty"`
	DefaultConfig    sarifDefaultCfg   `json:"defaultConfiguration"`
	Properties       map[string]string `json:"properties,omitempty"`
}

type sarifDefaultCfg struct {
	Level string `json:"level"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             sarifMessage      `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	Properties          map[string]string `json:"properties,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion          `json:"region,omitempty"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

// MarshalSARIF serializes rep into a valid SARIF 2.1.0 document suitable for
// GitHub Code Scanning and CI pipelines (with all secret values redacted).
func MarshalSARIF(rep findings.Report) ([]byte, error) {
	ruleSeen := make(map[string]bool)
	var rules []sarifRule
	results := make([]sarifResult, 0, len(rep.Findings))

	for _, f := range rep.Findings {
		level := sarifLevel(f.Severity)
		if !ruleSeen[f.RuleID] {
			ruleSeen[f.RuleID] = true
			rules = append(rules, sarifRule{
				ID:               f.RuleID,
				Name:             styles.SanitizeText(f.Title),
				ShortDescription: sarifMessage{Text: styles.SanitizeText(f.Title)},
				FullDescription:  sarifMessage{Text: styles.SanitizeText(f.Description)},
				Help:             sarifMessage{Text: styles.SanitizeText(f.Remediation)},
				DefaultConfig:    sarifDefaultCfg{Level: level},
				Properties: map[string]string{
					"module":            f.Module,
					"security-severity": sarifSecuritySeverity(f.Severity),
				},
			})
		}

		locURI := filepath.ToSlash(strings.TrimSpace(f.Path))
		if locURI == "" {
			locURI = filepath.ToSlash(strings.TrimSpace(rep.Scan.Target))
		}
		if locURI == "" {
			locURI = "."
		}
		startLine := f.Line
		if startLine < 1 {
			startLine = 1
		}

		msg := fmt.Sprintf("[%s | confidence=%s] %s (%s)",
			strings.ToUpper(string(f.Severity)),
			f.Confidence,
			styles.SanitizeText(f.Title),
			styles.SanitizeText(f.Evidence),
		)

		results = append(results, sarifResult{
			RuleID:  f.RuleID,
			Level:   level,
			Message: sarifMessage{Text: msg},
			Locations: []sarifLocation{{
				PhysicalLocation: sarifPhysicalLocation{
					ArtifactLocation: sarifArtifactLocation{URI: locURI},
					Region:           &sarifRegion{StartLine: startLine},
				},
			}},
			PartialFingerprints: map[string]string{
				"primaryLocationLineHash": f.ID,
			},
			Properties: map[string]string{
				"module":     f.Module,
				"confidence": string(f.Confidence),
			},
		})
	}

	doc := sarifLog{
		Schema:  sarifSchema,
		Version: sarifVersion,
		Runs: []sarifRun{{
			Tool: sarifTool{
				Driver: sarifDriver{
					Name:            "Denvora Sentinel",
					InformationURI:  "https://github.com/ardenpratamamaskuri404/denvora-sentinel",
					SemanticVersion: rep.Tool.Version,
					Rules:           rules,
				},
			},
			Results: results,
		}},
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return nil, fmt.Errorf("encode SARIF 2.1.0 report: %w", err)
	}
	return buf.Bytes(), nil
}

func sarifLevel(sev findings.Severity) string {
	switch sev {
	case findings.SeverityCritical, findings.SeverityHigh:
		return "error"
	case findings.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

func sarifSecuritySeverity(sev findings.Severity) string {
	switch sev {
	case findings.SeverityCritical:
		return "9.5"
	case findings.SeverityHigh:
		return "8.0"
	case findings.SeverityMedium:
		return "5.5"
	case findings.SeverityLow:
		return "3.0"
	default:
		return "1.0"
	}
}
