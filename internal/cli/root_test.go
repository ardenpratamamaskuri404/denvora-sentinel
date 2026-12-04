// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func emptyEnv(string) (string, bool) { return "", false }

func runTestCmd(t *testing.T, opts RootOptions, args ...string) (string, string, error) {
	t.Helper()
	var out, errBuf bytes.Buffer
	opts.Out = &out
	opts.Err = &errBuf
	if opts.EnvLookup == nil {
		opts.EnvLookup = emptyEnv
	}
	if opts.WorkDir == "" {
		opts.WorkDir = t.TempDir()
	}
	if opts.UserConfigPath == "" {
		opts.UserConfigPath = filepath.Join(opts.WorkDir, "missing-user.yaml")
	}

	cmd := NewRootCmd(opts)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), errBuf.String(), err
}

func TestHelpCommand(t *testing.T) {
	out, _, err := runTestCmd(t, RootOptions{}, "--help")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(out, "Denvora Sentinel") || !strings.Contains(out, "version") {
		t.Fatalf("unexpected help output: %q", out)
	}
}

func TestVersionCommandAndFlag(t *testing.T) {
	for _, args := range [][]string{{"version"}, {"--version"}, {"-v"}} {
		out, _, err := runTestCmd(t, RootOptions{}, args...)
		if err != nil {
			t.Fatalf("args %v returned error: %v", args, err)
		}
		if !strings.Contains(out, "dvs version") || !strings.Contains(out, "go:") {
			t.Fatalf("args %v unexpected version output: %q", args, out)
		}
	}
}

func TestSettingsLoadsProjectConfig(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, ".dvs.yaml")
	content := "version: 1\noutput:\n  format: json\n  fail_on: high\nhistory:\n  enabled: false\n"
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	out, _, err := runTestCmd(t, RootOptions{WorkDir: tmp}, "settings")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, want := range []string{
		"output.format: json",
		"output.fail_on: high",
		"history.enabled: false",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in settings output, got:\n%s", want, out)
		}
	}
}

func TestInvalidArgsAndConfigReturnExitCode2(t *testing.T) {
	tmp := t.TempDir()

	_, _, err := runTestCmd(t, RootOptions{WorkDir: tmp}, "--config", filepath.Join(tmp, "missing.yaml"), "version")
	if got := ExitCode(err); got != ExitInvalidArgs {
		t.Fatalf("expected exit code %d for missing config, got %d (err=%v)", ExitInvalidArgs, got, err)
	}

	_, _, err = runTestCmd(t, RootOptions{WorkDir: tmp}, "--verbose", "--quiet", "version")
	if got := ExitCode(err); got != ExitInvalidArgs {
		t.Fatalf("expected exit code %d for conflicting flags, got %d (err=%v)", ExitInvalidArgs, got, err)
	}
}

func TestExecuteMapsUnknownFlagToExitCode2(t *testing.T) {
	var out, errBuf bytes.Buffer
	err := Execute([]string{"--does-not-exist"}, &out, &errBuf)
	if got := ExitCode(err); got != ExitInvalidArgs {
		t.Fatalf("expected exit code %d, got %d (err=%v)", ExitInvalidArgs, got, err)
	}
}
