// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/app"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/config"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/findings"
	"github.com/spf13/cobra"
)

func emptyEnv(string) (string, bool) { return "", false }

func runTestCmd(t *testing.T, opts RootOptions, args ...string) (string, string, error) {
	t.Helper()
	var out, errBuf bytes.Buffer
	opts.In = strings.NewReader("")
	opts.Out = &out
	opts.Err = &errBuf
	if opts.EnvLookup == nil {
		opts.EnvLookup = emptyEnv
	}
	if opts.IsTTY == nil {
		opts.IsTTY = func() bool { return false }
	}
	if opts.WorkDir == "" {
		opts.WorkDir = t.TempDir()
	}
	if opts.UserConfigPath == "" {
		opts.UserConfigPath = filepath.Join(opts.WorkDir, "missing-user.yaml")
	}
	if os.Getenv("DVS_DB_PATH") == "" {
		t.Setenv("DVS_DB_PATH", filepath.Join(t.TempDir(), "test-history.db"))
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
	for _, want := range []string{"Denvora Sentinel", "version", "scan", "secrets", "audit-config", "deps", "rules"} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in help output:\n%s", want, out)
		}
	}
}

func TestRootWithoutArgsNonTTYShowsHelpAndTTYLaunchesTUI(t *testing.T) {
	out, _, err := runTestCmd(t, RootOptions{
		IsTTY: func() bool { return false },
	})
	if err != nil {
		t.Fatalf("non-TTY root returned error: %v", err)
	}
	if !strings.Contains(out, "Usage:") {
		t.Fatalf("expected help output in non-TTY mode, got %q", out)
	}

	tuiCalled := false
	_, _, err = runTestCmd(t, RootOptions{
		IsTTY: func() bool { return true },
		RunTUI: func(_ *cobra.Command, svc app.Service, _ config.Result) error {
			tuiCalled = svc != nil
			return nil
		},
	})
	if err != nil {
		t.Fatalf("TTY root returned error: %v", err)
	}
	if !tuiCalled {
		t.Fatal("expected TTY root to invoke RunTUI with shared app.Service")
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

func TestRulesCommandTextAndJSON(t *testing.T) {
	out, _, err := runTestCmd(t, RootOptions{}, "rules", "--format", "json")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(out, `"SEC-AWS-001"`) || !strings.Contains(out, `"rule_set_version"`) {
		t.Fatalf("unexpected json rules output: %s", out)
	}

	_, _, err = runTestCmd(t, RootOptions{}, "rules", "--format", "xml")
	if got := ExitCode(err); got != ExitInvalidArgs {
		t.Fatalf("expected exit code %d for bad format, got %d", ExitInvalidArgs, got)
	}
}

func TestScanCleanAndSampleSecretsEndToEnd(t *testing.T) {
	cleanDir := filepath.Join("..", "..", "testdata", "clean-project")
	out, _, err := runTestCmd(t, RootOptions{}, "scan", cleanDir, "--offline")
	if err != nil {
		t.Fatalf("expected clean scan exit 0, got %v", err)
	}
	if !strings.Contains(out, "No findings detected") {
		t.Fatalf("unexpected clean scan output:\n%s", out)
	}

	sampleDir := filepath.Join("..", "..", "testdata", "sample-secrets")
	reportFile := filepath.Join(t.TempDir(), "report.json")
	_, _, err = runTestCmd(t, RootOptions{},
		"secrets", sampleDir,
		"--format", "json",
		"--output", reportFile,
		"--show-context",
		"--fail-on", "medium",
	)
	if got := ExitCode(err); got != ExitThreshold {
		t.Fatalf("expected exit code %d when threshold met, got %d (err=%v)", ExitThreshold, got, err)
	}

	// #nosec G304 -- reading test report output written to t.TempDir().
	raw, readErr := os.ReadFile(reportFile)
	if readErr != nil {
		t.Fatalf("expected report file written: %v", readErr)
	}
	if strings.Contains(string(raw), "syntheticPass987") || strings.Contains(string(raw), "xK9mP2vQ8nL4zR7wT1yB6cH3jF5dG0sA") {
		t.Fatal("raw secret leaked into exported JSON report")
	}

	var rep findings.Report
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatalf("invalid exported JSON: %v", err)
	}
	if rep.SchemaVersion != findings.SchemaVersion || rep.Summary.TotalFindings != 2 {
		t.Fatalf("unexpected exported report: %+v", rep)
	}
}

func TestScanMissingTargetAndPlannedCommands(t *testing.T) {
	_, _, err := runTestCmd(t, RootOptions{}, "scan", ".", "--fail-on", "bogus")
	if got := ExitCode(err); got != ExitInvalidArgs {
		t.Fatalf("expected exit code %d for bad --fail-on, got %d", ExitInvalidArgs, got)
	}

	_, _, err = runTestCmd(t, RootOptions{}, "scan", filepath.Join(t.TempDir(), "missing-target"))
	if got := ExitCode(err); got != ExitUnavailable {
		t.Fatalf("expected exit code %d for missing target, got %d (err=%v)", ExitUnavailable, got, err)
	}
}

func TestDepsCommandOfflineAndExitThreshold(t *testing.T) {
	cleanDir := filepath.Join("..", "..", "testdata", "clean-project")
	out, _, err := runTestCmd(t, RootOptions{}, "deps", cleanDir, "--offline")
	if err != nil {
		t.Fatalf("expected clean offline deps scan exit 0, got %v", err)
	}
	if !strings.Contains(out, "ADVISORY_DATA_UNAVAILABLE") {
		t.Fatalf("expected advisory status notice in output:\n%s", out)
	}

	sampleDepsDir := filepath.Join("..", "..", "testdata", "sample-deps")
	out, _, err = runTestCmd(t, RootOptions{}, "deps", sampleDepsDir, "--offline", "--format", "json", "--fail-on", "critical")
	if got := ExitCode(err); got != ExitThreshold {
		t.Fatalf("expected exit code %d when critical dep finding present, got %d (err=%v)", ExitThreshold, got, err)
	}
	if !strings.Contains(out, "DEP-GHSA-xvch-5gv4-984h") || !strings.Contains(out, "ADVISORY_DATA_UNAVAILABLE") {
		t.Fatalf("unexpected deps JSON output:\n%s", out)
	}
}

func TestDomainAndURLCommandsOffline(t *testing.T) {
	out, _, err := runTestCmd(t, RootOptions{}, "domain", "example.com", "--offline")
	if err != nil {
		t.Fatalf("expected clean offline domain exit 0, got %v", err)
	}
	if !strings.Contains(out, "Verdict:  SAFE") || !strings.Contains(out, "SKIPPED") {
		t.Fatalf("unexpected offline domain output:\n%s", out)
	}

	out, _, err = runTestCmd(t, RootOptions{}, "url", "http://google.com@evil-login.xyz/signin", "--offline", "--format", "json", "--fail-on", "high")
	if got := ExitCode(err); got != ExitThreshold {
		t.Fatalf("expected exit code %d for risky phishing URL, got %d (err=%v)", ExitThreshold, got, err)
	}
	if !strings.Contains(out, `"verdict": "RISKY"`) || !strings.Contains(out, "DOM-LEX-USERINFO") {
		t.Fatalf("unexpected domain JSON output:\n%s", out)
	}

	_, _, err = runTestCmd(t, RootOptions{}, "url", "javascript:alert(1)", "--offline")
	if got := ExitCode(err); got != ExitInvalidArgs {
		t.Fatalf("expected exit code %d for non-HTTP scheme, got %d", ExitInvalidArgs, got)
	}
}

func TestCodeAndGitHistoryCommands(t *testing.T) {
	sampleCodeDir := filepath.Join("..", "..", "testdata", "sample-code")
	out, _, err := runTestCmd(t, RootOptions{}, "code", sampleCodeDir, "--format", "json", "--fail-on", "high")
	if got := ExitCode(err); got != ExitThreshold {
		t.Fatalf("expected exit code %d for high code finding, got %d (err=%v)", ExitThreshold, got, err)
	}
	if !strings.Contains(out, "CODE-PY-001") || !strings.Contains(out, "CODE-GO-002") {
		t.Fatalf("unexpected code JSON output:\n%s", out)
	}

	hookOut, _, err := runTestCmd(t, RootOptions{}, "git-history", "--print-hook")
	if err != nil {
		t.Fatalf("expected --print-hook exit 0, got %v", err)
	}
	if !strings.Contains(hookOut, "dvs secrets") {
		t.Fatalf("unexpected pre-commit hook script:\n%s", hookOut)
	}

	nonGit := t.TempDir()
	_, _, err = runTestCmd(t, RootOptions{}, "git-history", nonGit)
	if got := ExitCode(err); got != ExitUnavailable {
		t.Fatalf("expected exit code %d for non-git dir, got %d", ExitUnavailable, got)
	}
}

func TestV07HistoryReportFindingsAndInitEndToEnd(t *testing.T) {
	t.Setenv("DVS_DB_PATH", filepath.Join(t.TempDir(), "cli-history.db"))

	sampleSecrets := filepath.Join("..", "..", "testdata", "sample-secrets")
	sarifPath := filepath.Join(t.TempDir(), "out.sarif")
	_, _, err := runTestCmd(t, RootOptions{}, "secrets", sampleSecrets, "--format", "sarif", "--output", sarifPath)
	if err != nil {
		t.Fatalf("secrets --format sarif failed: %v", err)
	}
	// #nosec G304 -- reading sarif output in t.TempDir().
	sarifRaw, err := os.ReadFile(sarifPath)
	if err != nil || !strings.Contains(string(sarifRaw), `"2.1.0"`) {
		t.Fatalf("unexpected SARIF file (%v): %s", err, string(sarifRaw))
	}

	histOut, _, err := runTestCmd(t, RootOptions{}, "history")
	if err != nil || !strings.Contains(histOut, "scn_") {
		t.Fatalf("expected persisted scan in history (%v):\n%s", err, histOut)
	}

	findOut, _, err := runTestCmd(t, RootOptions{}, "findings", "--severity", "high")
	if err != nil || !strings.Contains(findOut, "SEC-URI-001") {
		t.Fatalf("expected persisted high finding (<nil>): %v\n%s", err, findOut)
	}
	allFindOut, _, err := runTestCmd(t, RootOptions{}, "findings")
	if err != nil || !strings.Contains(allFindOut, "SEC-GENERIC-001") {
		t.Fatalf("expected SEC-GENERIC-001 in unfiltered findings (%v):\n%s", err, allFindOut)
	}

	htmlPath := filepath.Join(t.TempDir(), "report.html")
	_, _, err = runTestCmd(t, RootOptions{}, "report", "--format", "html", "--output", htmlPath)
	if err != nil {
		t.Fatalf("dvs report --format html failed: %v", err)
	}
	// #nosec G304 -- reading HTML output in t.TempDir().
	htmlRaw, err := os.ReadFile(htmlPath)
	if err != nil || !strings.Contains(string(htmlRaw), "Denvora Sentinel") {
		t.Fatalf("unexpected HTML report (%v)", err)
	}

	clearOut, _, err := runTestCmd(t, RootOptions{}, "history", "clear", "--yes")
	if err != nil || !strings.Contains(clearOut, "Removed 1") {
		t.Fatalf("expected 1 scan cleared (%v):\n%s", err, clearOut)
	}

	cfgPath := filepath.Join(t.TempDir(), ".dvs.yaml")
	_, _, err = runTestCmd(t, RootOptions{}, "init", "--output", cfgPath)
	if err != nil {
		t.Fatalf("dvs init failed: %v", err)
	}
	if _, err := os.Stat(cfgPath); err != nil {
		t.Fatalf("expected scaffolded config file at %s: %v", cfgPath, err)
	}
	_, _, err = runTestCmd(t, RootOptions{}, "init", "--output", cfgPath)
	if err == nil {
		t.Fatal("expected init without --force to refuse overwriting existing file")
	}
}

func TestAuditConfigCommandAndRulesFilter(t *testing.T) {
	out, _, err := runTestCmd(t, RootOptions{}, "rules", "--module", "audit-config", "--format", "json")
	if err != nil {
		t.Fatalf("rules --module audit-config failed: %v", err)
	}
	if !strings.Contains(out, "CFG-DOCKER-001") || strings.Contains(out, "SEC-AWS-001") {
		t.Fatalf("unexpected filtered rules output:\n%s", out)
	}

	sampleCfgDir := filepath.Join("..", "..", "testdata", "sample-configs")
	out, _, err = runTestCmd(t, RootOptions{}, "audit-config", sampleCfgDir, "--format", "json", "--fail-on", "critical")
	if got := ExitCode(err); got != ExitThreshold {
		t.Fatalf("expected exit code %d when critical finding present, got %d (err=%v)", ExitThreshold, got, err)
	}
	if !strings.Contains(out, "CFG-COMPOSE-001") || !strings.Contains(out, "CFG-DOCKER-001") {
		t.Fatalf("expected config audit findings in JSON output:\n%s", out)
	}
}

func TestHistoryClearRequiresYesConfirmation(t *testing.T) {
	_, _, err := runTestCmd(t, RootOptions{}, "history", "clear")
	if got := ExitCode(err); got != ExitInvalidArgs {
		t.Fatalf("expected exit code %d without --yes, got %d", ExitInvalidArgs, got)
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

func TestV10CLIContractFreeze(t *testing.T) {
	root := NewRootCmd(RootOptions{})
	expected := []string{
		"version", "settings", "rules", "check", "scan", "secrets", "audit-config",
		"deps", "code", "git-history", "domain", "url", "sbom",
		"findings", "history", "report", "init", "update",
	}
	registered := make(map[string]bool)
	for _, sub := range root.Commands() {
		registered[sub.Name()] = true
	}
	for _, name := range expected {
		if !registered[name] {
			t.Fatalf("v1.5 CLI contract missing expected subcommand %q", name)
		}
	}
}

func TestCheckSBOMAndUpdateCommands(t *testing.T) {
	// 1. dvs check on local fixture
	sampleSecrets := filepath.Join("..", "..", "testdata", "sample-secrets")
	out, _, err := runTestCmd(t, RootOptions{}, "check", sampleSecrets, "--format", "json", "--offline", "--no-history")
	if err != nil {
		t.Fatalf("dvs check local failed: %v", err)
	}
	if !strings.Contains(out, "SEC-") {
		t.Fatalf("expected secret findings from dvs check local:\n%s", out)
	}

	// 2. dvs check on suspicious URL in offline mode
	out, _, err = runTestCmd(t, RootOptions{}, "check", "http://paypal.com@evil-login.xyz/signin", "--offline", "--format", "json", "--no-history")
	if err != nil {
		t.Fatalf("dvs check domain failed: %v", err)
	}
	if !strings.Contains(out, "DOM-") || !strings.Contains(out, `"verdict": "RISKY"`) {
		t.Fatalf("expected DOM- RISKY findings from dvs check url:\n%s", out)
	}

	// 3. dvs sbom cyclonedx & spdx
	sampleDeps := filepath.Join("..", "..", "testdata", "sample-deps")
	out, _, err = runTestCmd(t, RootOptions{}, "sbom", sampleDeps, "--format", "cyclonedx")
	if err != nil || !strings.Contains(out, `"bomFormat": "CycloneDX"`) {
		t.Fatalf("dvs sbom cyclonedx failed: err=%v out=%s", err, out)
	}
	out, _, err = runTestCmd(t, RootOptions{}, "sbom", sampleDeps, "--format", "spdx")
	if err != nil || !strings.Contains(out, `"spdxVersion": "SPDX-2.3"`) {
		t.Fatalf("dvs sbom spdx failed: err=%v out=%s", err, out)
	}

	// 4. dvs update --check against mocked GitHub release endpoint
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"tag_name":"v9.9.9","html_url":"https://example.com/releases/v9.9.9","assets":[]}`))
	}))
	defer srv.Close()
	t.Setenv("DVS_UPDATE_API_URL", srv.URL)

	out, _, err = runTestCmd(t, RootOptions{}, "update", "--check", "--format", "json")
	if err != nil {
		t.Fatalf("dvs update --check failed: %v", err)
	}
	if !strings.Contains(out, `"update_available": true`) || !strings.Contains(out, `"latest_version": "9.9.9"`) {
		t.Fatalf("unexpected dvs update --check JSON output:\n%s", out)
	}
}
