// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func emptyEnv(string) (string, bool) { return "", false }

func TestLoadDefaultsWhenNoFilesExist(t *testing.T) {
	tmp := t.TempDir()
	res, err := Load(LoadOptions{
		WorkDir:        tmp,
		UserConfigPath: filepath.Join(tmp, "missing-user.yaml"),
		EnvLookup:      emptyEnv,
	})
	if err != nil {
		t.Fatalf("unexpected error loading defaults: %v", err)
	}
	if res.ConfigPath != "" {
		t.Fatalf("expected empty ConfigPath, got %q", res.ConfigPath)
	}
	if res.Config.Version != CurrentSchemaVersion {
		t.Fatalf("expected version %d, got %d", CurrentSchemaVersion, res.Config.Version)
	}
	if res.Config.Scan.MaxFileSizeBytes != DefaultMaxFileSizeBytes {
		t.Fatalf("unexpected MaxFileSizeBytes: %d", res.Config.Scan.MaxFileSizeBytes)
	}
	if res.Config.Scan.FollowSymlinks {
		t.Fatal("follow_symlinks must default to false")
	}
}

func TestLoadPrecedenceAndOverrides(t *testing.T) {
	tmp := t.TempDir()
	userCfg := filepath.Join(tmp, "user.yaml")
	projCfg := filepath.Join(tmp, ".dvs.yaml")

	if err := os.WriteFile(userCfg, []byte("version: 1\noutput:\n  format: json\n  fail_on: medium\nhistory:\n  enabled: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(projCfg, []byte("version: 1\noutput:\n  format: sarif\nscan:\n  offline: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	env := map[string]string{
		"DVS_OFFLINE":    "1",
		"DVS_NO_HISTORY": "true",
		"DVS_FAIL_ON":    "high",
	}
	cliFormat := "text"
	cliNoColor := true

	res, err := Load(LoadOptions{
		WorkDir:        tmp,
		UserConfigPath: userCfg,
		EnvLookup: func(k string) (string, bool) {
			v, ok := env[k]
			return v, ok
		},
		Overrides: Overrides{
			Format:  &cliFormat,
			NoColor: &cliNoColor,
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.ConfigPath != projCfg {
		t.Fatalf("expected ConfigPath %q, got %q", projCfg, res.ConfigPath)
	}
	if res.Config.Output.Format != "text" {
		t.Fatalf("expected CLI override format text, got %q", res.Config.Output.Format)
	}
	if res.Config.Output.FailOn != "high" {
		t.Fatalf("expected env fail_on high, got %q", res.Config.Output.FailOn)
	}
	if !res.Config.Scan.Offline {
		t.Fatal("expected env DVS_OFFLINE=1 to set offline=true")
	}
	if res.Config.History.Enabled {
		t.Fatal("expected env DVS_NO_HISTORY=true to disable history")
	}
	if !res.Config.Output.NoColor {
		t.Fatal("expected CLI override NoColor=true")
	}
}

func TestLoadExplicitConfigMissingFails(t *testing.T) {
	tmp := t.TempDir()
	_, err := Load(LoadOptions{
		ExplicitPath:   filepath.Join(tmp, "does-not-exist.yaml"),
		UserConfigPath: filepath.Join(tmp, "missing-user.yaml"),
		EnvLookup:      emptyEnv,
	})
	if err == nil {
		t.Fatal("expected error for missing explicit config")
	}
}

func TestLoadRejectsUnknownYAMLField(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, ".dvs.yaml")
	if err := os.WriteFile(cfgPath, []byte("version: 1\nunknown_key: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(LoadOptions{
		ExplicitPath:   cfgPath,
		UserConfigPath: filepath.Join(tmp, "missing-user.yaml"),
		EnvLookup:      emptyEnv,
	})
	if err == nil || !strings.Contains(err.Error(), "unknown_key") {
		t.Fatalf("expected unknown field error, got: %v", err)
	}
}

func TestValidateConstraints(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(*Config)
		wantErr string
	}{
		{
			name:    "bad version",
			mutate:  func(c *Config) { c.Version = 2 },
			wantErr: "invalid config version",
		},
		{
			name:    "too small max file size",
			mutate:  func(c *Config) { c.Scan.MaxFileSizeBytes = 100 },
			wantErr: "max_file_size_bytes",
		},
		{
			name:    "negative retention",
			mutate:  func(c *Config) { c.History.RetentionDays = -1 },
			wantErr: "retention_days",
		},
		{
			name:    "invalid format",
			mutate:  func(c *Config) { c.Output.Format = "xml" },
			wantErr: "output.format",
		},
		{
			name:    "invalid fail_on",
			mutate:  func(c *Config) { c.Output.FailOn = "urgent" },
			wantErr: "output.fail_on",
		},
		{
			name: "missing allowlist path reason",
			mutate: func(c *Config) {
				c.Allowlist.Paths = []AllowlistPath{{Path: "testdata/**"}}
			},
			wantErr: "allowlist.paths[0].reason",
		},
		{
			name: "missing allowlist rule reason",
			mutate: func(c *Config) {
				c.Allowlist.Rules = []AllowlistRule{{RuleID: "SEC-AWS-001"}}
			},
			wantErr: "allowlist.rules[0].reason",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := Default()
			tc.mutate(&c)
			err := Validate(c)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}
