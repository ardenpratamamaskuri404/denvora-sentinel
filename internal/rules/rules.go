// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

// Package rules loads, validates, and compiles RE2 detection rules.
package rules

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/findings"
	rulesassets "github.com/ardenpratamamaskuri404/denvora-sentinel/rules"
	"gopkg.in/yaml.v3"
)

// Supported redaction modes for matched rule captures.
const (
	RedactFull         = "full"
	RedactPrefixSuffix = "prefix_suffix"
	RedactPEMHeader    = "pem_header"
	RedactURIUserinfo  = "uri_userinfo"
)

// Rule defines a single compiled RE2 detection rule.
type Rule struct {
	ID               string              `yaml:"id" json:"id"`
	Title            string              `yaml:"title" json:"title"`
	Module           string              `yaml:"module" json:"module"`
	Severity         findings.Severity   `yaml:"severity" json:"severity"`
	Confidence       findings.Confidence `yaml:"confidence" json:"confidence"`
	Description      string              `yaml:"description" json:"description"`
	Remediation      string              `yaml:"remediation" json:"remediation"`
	Pattern          string              `yaml:"pattern" json:"-"`
	RedactionMode    string              `yaml:"redaction_mode" json:"redaction_mode"`
	MinEntropy       float64             `yaml:"min_entropy" json:"min_entropy,omitempty"`
	FileTypes        []string            `yaml:"file_types" json:"file_types"`
	References       []string            `yaml:"references" json:"references,omitempty"`
	EnabledByDefault bool                `yaml:"enabled_by_default" json:"enabled_by_default"`
	Regex            *regexp.Regexp      `yaml:"-" json:"-"`
}

type ruleCatalogYAML struct {
	Version string `yaml:"version"`
	Rules   []Rule `yaml:"rules"`
}

// LoadDefault parses and compiles Sentinel's embedded secret rule catalog.
func LoadDefault() ([]Rule, string, error) {
	return ParseYAML(rulesassets.SecretsYAML)
}

// LoadConfigAudit parses and compiles Sentinel's embedded Configuration Auditor catalog.
func LoadConfigAudit() ([]Rule, string, error) {
	return ParseYAML(rulesassets.ConfigYAML)
}

// LoadCodeRules parses and compiles Sentinel's embedded Go/JS/TS/Python code analyzer rules.
func LoadCodeRules() ([]Rule, string, error) {
	return ParseYAML(rulesassets.CodeYAML)
}

// LoadAll parses and compiles all built-in Sentinel rule catalogs.
func LoadAll() ([]Rule, string, error) {
	secRules, secVer, err := LoadDefault()
	if err != nil {
		return nil, "", err
	}
	cfgRules, _, err := LoadConfigAudit()
	if err != nil {
		return nil, "", err
	}
	codeRules, _, err := LoadCodeRules()
	if err != nil {
		return nil, "", err
	}
	all := make([]Rule, 0, len(secRules)+len(cfgRules)+len(codeRules))
	all = append(all, secRules...)
	all = append(all, cfgRules...)
	all = append(all, codeRules...)
	return all, secVer, nil
}

// ParseYAML parses, validates, and compiles YAML rules using Go's linear-time RE2 engine.
func ParseYAML(data []byte) ([]Rule, string, error) {
	var cat ruleCatalogYAML
	if err := yaml.Unmarshal(data, &cat); err != nil {
		return nil, "", fmt.Errorf("parse rules yaml: %w", err)
	}
	if strings.TrimSpace(cat.Version) == "" {
		return nil, "", fmt.Errorf("rules catalog version must not be empty")
	}

	seen := make(map[string]struct{}, len(cat.Rules))
	for i := range cat.Rules {
		r := &cat.Rules[i]
		if err := validateRule(r, seen); err != nil {
			return nil, "", err
		}
		compiled, err := regexp.Compile(r.Pattern)
		if err != nil {
			return nil, "", fmt.Errorf("compile RE2 pattern for rule %q: %w", r.ID, err)
		}
		r.Regex = compiled
	}
	return cat.Rules, cat.Version, nil
}

func validateRule(r *Rule, seen map[string]struct{}) error {
	if strings.TrimSpace(r.ID) == "" {
		return fmt.Errorf("rule id must not be empty")
	}
	if _, dup := seen[r.ID]; dup {
		return fmt.Errorf("duplicate rule id %q", r.ID)
	}
	seen[r.ID] = struct{}{}

	if strings.TrimSpace(r.Title) == "" {
		return fmt.Errorf("rule %q missing title", r.ID)
	}
	if strings.TrimSpace(r.Module) == "" {
		return fmt.Errorf("rule %q missing module", r.ID)
	}
	if !r.Severity.Valid() {
		return fmt.Errorf("rule %q invalid severity %q", r.ID, r.Severity)
	}
	if !r.Confidence.Valid() {
		return fmt.Errorf("rule %q invalid confidence %q", r.ID, r.Confidence)
	}
	switch r.RedactionMode {
	case RedactFull, RedactPrefixSuffix, RedactPEMHeader, RedactURIUserinfo:
	default:
		return fmt.Errorf("rule %q invalid redaction_mode %q", r.ID, r.RedactionMode)
	}
	if strings.TrimSpace(r.Pattern) == "" {
		return fmt.Errorf("rule %q pattern must not be empty", r.ID)
	}
	if strings.TrimSpace(r.Remediation) == "" {
		return fmt.Errorf("rule %q remediation must not be empty", r.ID)
	}
	return nil
}
