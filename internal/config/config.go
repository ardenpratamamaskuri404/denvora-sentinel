// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

// Package config loads and validates Denvora Sentinel configuration across
// CLI flags, DVS_* environment variables, .dvs.yaml files, and safe defaults.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	// CurrentSchemaVersion is the only supported .dvs.yaml version.
	CurrentSchemaVersion = 1

	// DefaultMaxFileSizeBytes caps scanned files at 2 MiB by default.
	DefaultMaxFileSizeBytes int64 = 2 * 1024 * 1024

	// MinFileSizeBytes prevents misconfigured sub-1 KiB limits.
	MinFileSizeBytes int64 = 1024

	// MaxAllowedFileSizeBytes caps configurable limits at 50 MiB.
	MaxAllowedFileSizeBytes int64 = 50 * 1024 * 1024
)

// Config represents the complete Sentinel configuration schema.
type Config struct {
	Version   int             `yaml:"version"`
	Scan      ScanConfig      `yaml:"scan"`
	History   HistoryConfig   `yaml:"history"`
	Output    OutputConfig    `yaml:"output"`
	Rules     RulesConfig     `yaml:"rules"`
	Allowlist AllowlistConfig `yaml:"allowlist"`
}

// ScanConfig controls local traversal exclusions and safety limits.
type ScanConfig struct {
	Exclude          []string `yaml:"exclude"`
	MaxFileSizeBytes int64    `yaml:"max_file_size_bytes"`
	FollowSymlinks   bool     `yaml:"follow_symlinks"`
	Offline          bool     `yaml:"offline"`
}

// HistoryConfig controls optional local SQLite scan persistence.
type HistoryConfig struct {
	Enabled       bool `yaml:"enabled"`
	RetentionDays int  `yaml:"retention_days"`
}

// OutputConfig controls presentation, exit threshold, and export defaults.
type OutputConfig struct {
	Format  string `yaml:"format"`
	NoColor bool   `yaml:"no_color"`
	FailOn  string `yaml:"fail_on"`
}

// RulesConfig controls rule enablement.
type RulesConfig struct {
	Disabled []string `yaml:"disabled"`
}

// AllowlistConfig defines narrowly scoped suppressions with required reasons.
type AllowlistConfig struct {
	Paths []AllowlistPath `yaml:"paths"`
	Rules []AllowlistRule `yaml:"rules"`
}

// AllowlistPath suppresses all rules under a glob path with a documented reason.
type AllowlistPath struct {
	Path   string `yaml:"path"`
	Reason string `yaml:"reason"`
}

// AllowlistRule suppresses a specific rule ID under an optional path with a reason.
type AllowlistRule struct {
	RuleID string `yaml:"rule_id"`
	Path   string `yaml:"path"`
	Reason string `yaml:"reason"`
}

// Overrides captures explicit CLI flag overrides applied last in precedence.
type Overrides struct {
	NoColor   *bool
	NoHistory *bool
	Offline   *bool
	Format    *string
	FailOn    *string
	Exclude   []string
}

// LoadOptions configures how Sentinel discovers and merges configuration layers.
type LoadOptions struct {
	ExplicitPath   string
	WorkDir        string
	UserConfigPath string
	Overrides      Overrides
	EnvLookup      func(string) (string, bool)
}

// Result contains the validated configuration and the resolved source path (if any).
type Result struct {
	Config     Config
	ConfigPath string
}

// Default returns Sentinel's built-in safe baseline configuration.
func Default() Config {
	return Config{
		Version: CurrentSchemaVersion,
		Scan: ScanConfig{
			Exclude: []string{
				".git/**",
				"node_modules/**",
				"vendor/**",
				"dist/**",
				"build/**",
			},
			MaxFileSizeBytes: DefaultMaxFileSizeBytes,
			FollowSymlinks:   false,
			Offline:          false,
		},
		History: HistoryConfig{
			Enabled:       true,
			RetentionDays: 90,
		},
		Output: OutputConfig{
			Format:  "text",
			NoColor: false,
			FailOn:  "",
		},
		Rules: RulesConfig{
			Disabled: []string{},
		},
		Allowlist: AllowlistConfig{
			Paths: []AllowlistPath{},
			Rules: []AllowlistRule{},
		},
	}
}

// Load resolves configuration according to documented precedence:
// CLI flags > DVS_* env vars > explicit --config / DVS_CONFIG > ./.dvs.yaml > user config > defaults.
func Load(opts LoadOptions) (Result, error) {
	envLookup := opts.EnvLookup
	if envLookup == nil {
		envLookup = os.LookupEnv
	}

	cfg := Default()
	var resolvedPath string

	userPath := opts.UserConfigPath
	if userPath == "" {
		if dir, err := os.UserConfigDir(); err == nil && dir != "" {
			userPath = filepath.Join(dir, "dvs", "config.yaml")
		}
	}
	if userPath != "" {
		loaded, err := mergeOptionalFile(&cfg, userPath)
		if err != nil {
			return Result{}, err
		}
		if loaded {
			resolvedPath = userPath
		}
	}

	explicitPath := strings.TrimSpace(opts.ExplicitPath)
	if explicitPath == "" {
		if v, ok := envLookup("DVS_CONFIG"); ok && strings.TrimSpace(v) != "" {
			explicitPath = strings.TrimSpace(v)
		}
	}

	if explicitPath != "" {
		if err := mergeRequiredFile(&cfg, explicitPath); err != nil {
			return Result{}, err
		}
		resolvedPath = explicitPath
	} else {
		workDir := opts.WorkDir
		if workDir == "" {
			wd, err := os.Getwd()
			if err != nil {
				return Result{}, fmt.Errorf("resolve working directory: %w", err)
			}
			workDir = wd
		}
		for _, candidate := range []string{".dvs.yaml", ".dvs.yml"} {
			p := filepath.Join(workDir, candidate)
			loaded, err := mergeOptionalFile(&cfg, p)
			if err != nil {
				return Result{}, err
			}
			if loaded {
				resolvedPath = p
				break
			}
		}
	}

	if err := applyEnv(&cfg, envLookup); err != nil {
		return Result{}, err
	}
	applyOverrides(&cfg, opts.Overrides)

	if err := Validate(cfg); err != nil {
		return Result{}, err
	}

	return Result{Config: cfg, ConfigPath: resolvedPath}, nil
}

// Validate checks every field against docs/CONFIG-SCHEMA.md constraints.
func Validate(cfg Config) error {
	if cfg.Version != CurrentSchemaVersion {
		return fmt.Errorf("invalid config version %d: expected %d", cfg.Version, CurrentSchemaVersion)
	}
	if cfg.Scan.MaxFileSizeBytes < MinFileSizeBytes || cfg.Scan.MaxFileSizeBytes > MaxAllowedFileSizeBytes {
		return fmt.Errorf(
			"scan.max_file_size_bytes (%d) must be between %d and %d",
			cfg.Scan.MaxFileSizeBytes, MinFileSizeBytes, MaxAllowedFileSizeBytes,
		)
	}
	if cfg.History.RetentionDays < 0 {
		return fmt.Errorf("history.retention_days (%d) must be non-negative", cfg.History.RetentionDays)
	}
	switch cfg.Output.Format {
	case "text", "json", "sarif":
	default:
		return fmt.Errorf("invalid output.format %q: expected text, json, or sarif", cfg.Output.Format)
	}
	switch cfg.Output.FailOn {
	case "", "critical", "high", "medium", "low", "info":
	default:
		return fmt.Errorf("invalid output.fail_on %q: expected critical, high, medium, low, or info", cfg.Output.FailOn)
	}
	for i, p := range cfg.Allowlist.Paths {
		if strings.TrimSpace(p.Path) == "" {
			return fmt.Errorf("allowlist.paths[%d].path must not be empty", i)
		}
		if strings.TrimSpace(p.Reason) == "" {
			return fmt.Errorf("allowlist.paths[%d].reason must not be empty", i)
		}
	}
	for i, r := range cfg.Allowlist.Rules {
		if strings.TrimSpace(r.RuleID) == "" {
			return fmt.Errorf("allowlist.rules[%d].rule_id must not be empty", i)
		}
		if strings.TrimSpace(r.Reason) == "" {
			return fmt.Errorf("allowlist.rules[%d].reason must not be empty", i)
		}
	}
	return nil
}

func mergeOptionalFile(cfg *Config, path string) (bool, error) {
	// #nosec G304 -- path is resolved from user home config dir or ./.dvs.yaml.
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("read config %q: %w", path, err)
	}
	if err := decodeStrictYAML(cfg, data, path); err != nil {
		return false, err
	}
	return true, nil
}

func mergeRequiredFile(cfg *Config, path string) error {
	// #nosec G304 -- explicit configuration file path intentionally supplied by the user.
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read explicit config %q: %w", path, err)
	}
	return decodeStrictYAML(cfg, data, path)
}

func decodeStrictYAML(cfg *Config, data []byte, path string) error {
	if len(bytes.TrimSpace(data)) == 0 {
		return fmt.Errorf("parse config %q: file is empty", path)
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("parse config %q: %w", path, err)
	}
	return nil
}

func applyEnv(cfg *Config, lookup func(string) (string, bool)) error {
	if v, ok := lookup("NO_COLOR"); ok && strings.TrimSpace(v) != "" {
		cfg.Output.NoColor = true
	}
	if v, ok := lookup("DVS_NO_COLOR"); ok && strings.TrimSpace(v) != "" {
		b, err := parseBoolEnv("DVS_NO_COLOR", v)
		if err != nil {
			return err
		}
		cfg.Output.NoColor = b
	}
	if v, ok := lookup("DVS_NO_HISTORY"); ok && strings.TrimSpace(v) != "" {
		b, err := parseBoolEnv("DVS_NO_HISTORY", v)
		if err != nil {
			return err
		}
		cfg.History.Enabled = !b
	}
	if v, ok := lookup("DVS_OFFLINE"); ok && strings.TrimSpace(v) != "" {
		b, err := parseBoolEnv("DVS_OFFLINE", v)
		if err != nil {
			return err
		}
		cfg.Scan.Offline = b
	}
	if v, ok := lookup("DVS_FAIL_ON"); ok && strings.TrimSpace(v) != "" {
		cfg.Output.FailOn = strings.ToLower(strings.TrimSpace(v))
	}
	if v, ok := lookup("DVS_FORMAT"); ok && strings.TrimSpace(v) != "" {
		cfg.Output.Format = strings.ToLower(strings.TrimSpace(v))
	}
	return nil
}

func applyOverrides(cfg *Config, ov Overrides) {
	if ov.NoColor != nil {
		cfg.Output.NoColor = *ov.NoColor
	}
	if ov.NoHistory != nil {
		cfg.History.Enabled = !*ov.NoHistory
	}
	if ov.Offline != nil {
		cfg.Scan.Offline = *ov.Offline
	}
	if ov.Format != nil && strings.TrimSpace(*ov.Format) != "" {
		cfg.Output.Format = strings.ToLower(strings.TrimSpace(*ov.Format))
	}
	if ov.FailOn != nil {
		cfg.Output.FailOn = strings.ToLower(strings.TrimSpace(*ov.FailOn))
	}
	if len(ov.Exclude) > 0 {
		cfg.Scan.Exclude = append(cfg.Scan.Exclude, ov.Exclude...)
	}
}

func parseBoolEnv(name, raw string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes", "on":
		return true, nil
	case "0", "false", "no", "off":
		return false, nil
	default:
		return false, fmt.Errorf("invalid boolean value for %s: %q", name, raw)
	}
}
