// Copyright 2026 Denvora
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/app"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/findings"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/report"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/rules"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/scanner/domain"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/scanner/engine"
	"github.com/ardenpratamamaskuri404/denvora-sentinel/internal/scanner/githistory"
	"github.com/spf13/cobra"
)

func newRulesCmd(state *appState) *cobra.Command {
	var moduleFilter string
	var format string

	cmd := &cobra.Command{
		Use:   "rules",
		Short: "List enabled detection rules, modules, and rule-set version",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			format = strings.ToLower(strings.TrimSpace(format))
			if format != "text" && format != "json" {
				return newInvalidArgsError(fmt.Errorf("invalid --format %q: expected text or json", format))
			}

			svc, err := state.serviceFor(".")
			if err != nil {
				return err
			}

			type ruleProvider interface {
				Rules() ([]rules.Rule, string)
			}
			if rp, ok := svc.(ruleProvider); ok {
				list, ruleVer := rp.Rules()
				var filtered []rules.Rule
				for _, r := range list {
					if moduleFilter == "" || strings.EqualFold(r.Module, moduleFilter) {
						filtered = append(filtered, r)
					}
				}
				if format == "json" {
					payload := struct {
						RuleSetVersion string       `json:"rule_set_version"`
						Rules          []rules.Rule `json:"rules"`
					}{
						RuleSetVersion: ruleVer,
						Rules:          filtered,
					}
					enc := json.NewEncoder(cmd.OutOrStdout())
					enc.SetIndent("", "  ")
					return enc.Encode(payload)
				}

				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Rule-set version: %s\n", ruleVer)
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "RULE ID          MODULE   SEVERITY  CONFIDENCE  TITLE")
				for _, r := range filtered {
					_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%-16s %-8s %-9s %-11s %s\n",
						r.ID, r.Module, r.Severity, r.Confidence, r.Title)
				}
				return nil
			}

			mods := svc.Modules()
			if format == "json" {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				return enc.Encode(mods)
			}
			for _, m := range mods {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%-14s %-12s %-11s %s\n", m.ID, m.TargetVersion, m.Status, m.Description)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&moduleFilter, "module", "", "filter by module id (secrets, audit-config, deps, code)")
	cmd.Flags().StringVar(&format, "format", "text", "output format (text|json)")
	return cmd
}

func newScanCmd(state *appState) *cobra.Command {
	return newScannerSubcommand(state, scannerCmdSpec{
		use:         "scan <path>",
		short:       "Run enabled local scanners against a project directory",
		modules:     []string{"secrets", "audit-config", "deps", "code"},
		allowCtx:    false,
		implemented: true,
	})
}

func newSecretsCmd(state *appState) *cobra.Command {
	return newScannerSubcommand(state, scannerCmdSpec{
		use:         "secrets <path>",
		short:       "Run only the Secret Scanner",
		modules:     []string{"secrets"},
		allowCtx:    true,
		implemented: true,
	})
}

func newAuditConfigCmd(state *appState) *cobra.Command {
	return newScannerSubcommand(state, scannerCmdSpec{
		use:         "audit-config <path>",
		short:       "Inspect local configuration files for risky settings",
		modules:     []string{"audit-config"},
		allowCtx:    false,
		implemented: true,
	})
}

func newDepsCmd(state *appState) *cobra.Command {
	return newScannerSubcommand(state, scannerCmdSpec{
		use:         "deps <path>",
		short:       "Inspect manifests and lockfiles for dependency advisories",
		modules:     []string{"deps"},
		allowCtx:    false,
		implemented: true,
	})
}

func newCodeCmd(state *appState) *cobra.Command {
	return newScannerSubcommand(state, scannerCmdSpec{
		use:         "code <path>",
		short:       "Run heuristic Go, JS/TS, and Python code security checks",
		modules:     []string{"code"},
		allowCtx:    false,
		implemented: true,
	})
}

func newGitHistoryCmd(state *appState) *cobra.Command {
	var (
		format      string
		outputPath  string
		failOn      string
		noHistory   bool
		maxCommits  int
		showContext bool
		printHook   bool
		installHook bool
		forceHook   bool
	)

	cmd := &cobra.Command{
		Use:   "git-history [path]",
		Short: "Scan Git commit history for leaked secrets with redaction and optional pre-commit hook",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			target := "."
			if len(args) == 1 {
				target = args[0]
			}
			if printHook {
				_, _ = fmt.Fprint(cmd.OutOrStdout(), githistory.PreCommitHookScript())
				return nil
			}
			if installHook {
				hookPath, err := githistory.InstallPreCommitHook(cmd.Context(), target, forceHook)
				if err != nil {
					if errors.Is(err, engine.ErrTargetUnavailable) {
						return &ExitError{Code: ExitUnavailable, Err: err}
					}
					return &ExitError{Code: ExitGeneralError, Err: err}
				}
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Installed Denvora Sentinel pre-commit hook at %s\n", hookPath)
				return nil
			}

			if err := validateOutputFlags(cmd, state, &format, &failOn); err != nil {
				return err
			}
			if maxCommits < 0 {
				return newInvalidArgsError(errors.New("--max-commits must be non-negative"))
			}

			svc, err := state.serviceFor(".")
			if err != nil {
				return err
			}
			rep, err := svc.StartScan(cmd.Context(), app.ScanRequest{
				Target:      target,
				Modules:     []string{"git-history"},
				NoHistory:   noHistory,
				ShowContext: showContext,
				MaxCommits:  maxCommits,
				FailOn:      findings.Severity(failOn),
			})
			if err != nil {
				if errors.Is(err, engine.ErrTargetUnavailable) {
					return &ExitError{Code: ExitUnavailable, Err: err}
				}
				return &ExitError{Code: ExitScanIncomplete, Err: err}
			}
			if err := emitScanOutput(cmd, rep, format, outputPath, state.verbose, state.quiet); err != nil {
				return err
			}
			if failOn != "" && meetsThreshold(rep.Findings, findings.Severity(failOn)) {
				return &ExitError{
					Code: ExitThreshold,
					Err:  fmt.Errorf("git history scan detected leaks at or above %s threshold", failOn),
				}
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&format, "format", "text", "output format (text|json)")
	cmd.Flags().StringVar(&outputPath, "output", "", "write output report to path")
	cmd.Flags().StringVar(&failOn, "fail-on", "", "exit with code 3 when findings meet or exceed severity")
	cmd.Flags().BoolVar(&noHistory, "no-history", false, "do not persist scan metadata in local history")
	cmd.Flags().IntVar(&maxCommits, "max-commits", 100, "maximum number of recent commits to scan")
	cmd.Flags().BoolVar(&showContext, "show-context", false, "include redacted diff line context")
	cmd.Flags().BoolVar(&printHook, "print-hook", false, "print recommended .git/hooks/pre-commit script and exit")
	cmd.Flags().BoolVar(&installHook, "install-hook", false, "install pre-commit hook script into target repository")
	cmd.Flags().BoolVar(&forceHook, "force", false, "overwrite existing pre-commit hook when used with --install-hook")
	return cmd
}

func newDomainCmd(state *appState) *cobra.Command {
	return newDomainInspectSubcommand(state, "domain <domain>", "Inspect domain safety verdict and passive infrastructure clues", domain.KindDomain)
}

func newURLCmd(state *appState) *cobra.Command {
	return newDomainInspectSubcommand(state, "url <url>", "Inspect URL safety verdict, redirects, headers, and tech clues", domain.KindURL)
}

func newDomainInspectSubcommand(state *appState, use, short string, kind domain.TargetKind) *cobra.Command {
	var (
		format     string
		outputPath string
		failOn     string
		noHistory  bool
		offline    bool
		engines    []string
		timeout    time.Duration
	)

	cmd := &cobra.Command{
		Use:   use,
		Short: short,
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validateOutputFlags(cmd, state, &format, &failOn); err != nil {
				return err
			}
			if timeout <= 0 {
				return newInvalidArgsError(errors.New("--timeout must be positive"))
			}
			if _, err := domain.ParseEngines(engines); err != nil {
				return newInvalidArgsError(err)
			}
			if _, err := domain.NormalizeTarget(args[0], kind); err != nil {
				return newInvalidArgsError(err)
			}

			svc, err := state.serviceFor(".")
			if err != nil {
				return err
			}
			rep, err := svc.StartScan(cmd.Context(), app.ScanRequest{
				Target:     args[0],
				Modules:    []string{"domain"},
				Offline:    offline,
				NoHistory:  noHistory,
				FailOn:     findings.Severity(failOn),
				DomainKind: string(kind),
				Engines:    engines,
				Timeout:    timeout,
			})
			if err != nil {
				return &ExitError{Code: ExitScanIncomplete, Err: err}
			}
			if err := emitScanOutput(cmd, rep, format, outputPath, state.verbose, state.quiet); err != nil {
				return err
			}
			if failOn != "" && meetsThreshold(rep.Findings, findings.Severity(failOn)) {
				return &ExitError{
					Code: ExitThreshold,
					Err:  fmt.Errorf("inspection detected findings at or above %s threshold", failOn),
				}
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&format, "format", "text", "output format (text|json)")
	cmd.Flags().StringVar(&outputPath, "output", "", "write output report to path")
	cmd.Flags().StringVar(&failOn, "fail-on", "", "exit with code 3 when findings meet or exceed severity")
	cmd.Flags().BoolVar(&noHistory, "no-history", false, "do not persist inspection metadata in local history")
	cmd.Flags().BoolVar(&offline, "offline", false, "run lexical/homograph analysis only without network probes")
	cmd.Flags().StringArrayVar(&engines, "engines", nil, "engines to run (lexical,dns,rdap,tls,http,tech)")
	cmd.Flags().DurationVar(&timeout, "timeout", 10*time.Second, "per-probe network timeout")
	return cmd
}

func validateOutputFlags(cmd *cobra.Command, state *appState, format, failOn *string) error {
	if !cmd.Flags().Changed("format") {
		*format = state.loaded.Config.Output.Format
	}
	*format = strings.ToLower(strings.TrimSpace(*format))
	switch *format {
	case "text", "json":
	case "sarif":
		return newInvalidArgsError(fmt.Errorf("--format sarif is scheduled for v0.7"))
	default:
		return newInvalidArgsError(fmt.Errorf("invalid --format %q: expected text or json", *format))
	}

	if !cmd.Flags().Changed("fail-on") {
		*failOn = state.loaded.Config.Output.FailOn
	}
	*failOn = strings.ToLower(strings.TrimSpace(*failOn))
	if *failOn != "" && !findings.Severity(*failOn).Valid() {
		return newInvalidArgsError(fmt.Errorf("invalid --fail-on %q: expected critical, high, medium, low, or info", *failOn))
	}
	return nil
}

type scannerCmdSpec struct {
	use         string
	short       string
	modules     []string
	allowCtx    bool
	implemented bool
	milestone   string
}

func newScannerSubcommand(state *appState, spec scannerCmdSpec) *cobra.Command {
	var (
		format      string
		outputPath  string
		excludes    []string
		failOn      string
		noHistory   bool
		offline     bool
		showContext bool
	)

	cmd := &cobra.Command{
		Use:   spec.use,
		Short: spec.short,
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := validateOutputFlags(cmd, state, &format, &failOn); err != nil {
				return err
			}

			if !spec.implemented {
				return &ExitError{
					Code: ExitScanIncomplete,
					Err:  fmt.Errorf("%s is scheduled for %s: %w", spec.modules[0], spec.milestone, app.ErrNotImplemented),
				}
			}

			svc, err := state.serviceFor(args[0])
			if err != nil {
				return err
			}
			rep, err := svc.StartScan(cmd.Context(), app.ScanRequest{
				Target:      args[0],
				Modules:     spec.modules,
				Exclude:     excludes,
				Offline:     offline,
				NoHistory:   noHistory,
				ShowContext: showContext,
				FailOn:      findings.Severity(failOn),
			})
			if err != nil {
				if errors.Is(err, engine.ErrTargetUnavailable) {
					return &ExitError{Code: ExitUnavailable, Err: err}
				}
				return &ExitError{Code: ExitScanIncomplete, Err: err}
			}

			if err := emitScanOutput(cmd, rep, format, outputPath, state.verbose, state.quiet); err != nil {
				return err
			}

			if failOn != "" && meetsThreshold(rep.Findings, findings.Severity(failOn)) {
				return &ExitError{
					Code: ExitThreshold,
					Err:  fmt.Errorf("scan detected findings at or above %s threshold", failOn),
				}
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&format, "format", "text", "output format (text|json)")
	cmd.Flags().StringVar(&outputPath, "output", "", "write output report to path")
	cmd.Flags().StringArrayVar(&excludes, "exclude", nil, "exclude glob pattern (repeatable)")
	cmd.Flags().StringVar(&failOn, "fail-on", "", "exit with code 3 when findings meet or exceed severity")
	cmd.Flags().BoolVar(&noHistory, "no-history", false, "do not persist scan metadata in local history")
	cmd.Flags().BoolVar(&offline, "offline", false, "disable optional network lookups")
	if spec.allowCtx {
		cmd.Flags().BoolVar(&showContext, "show-context", false, "include redacted line context")
	}
	return cmd
}

func emitScanOutput(cmd *cobra.Command, rep findings.Report, format, outputPath string, verbose, quiet bool) error {
	if format == "json" {
		raw, err := report.MarshalJSON(rep)
		if err != nil {
			return err
		}
		if outputPath != "" {
			if err := report.WriteFile(outputPath, raw); err != nil {
				return err
			}
			if !quiet {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Wrote JSON report to %s (%d findings)\n", outputPath, rep.Summary.TotalFindings)
			}
			return nil
		}
		_, err = cmd.OutOrStdout().Write(raw)
		return err
	}

	if outputPath != "" {
		raw, err := report.MarshalJSON(rep)
		if err != nil {
			return err
		}
		if err := report.WriteFile(outputPath, raw); err != nil {
			return err
		}
	}
	return report.WriteText(cmd.OutOrStdout(), rep, report.TextOptions{
		Verbose: verbose,
		Quiet:   quiet,
	})
}

func meetsThreshold(list []findings.Finding, threshold findings.Severity) bool {
	minRank := threshold.Rank()
	if minRank <= 0 {
		return false
	}
	for _, f := range list {
		if f.Severity.Rank() >= minRank {
			return true
		}
	}
	return false
}

func newFindingsCmd(_ *appState) *cobra.Command {
	var scanID, severity, format string
	cmd := &cobra.Command{
		Use:   "findings",
		Short: "Browse persisted findings from a prior scan (v0.6)",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if severity != "" && !findings.Severity(strings.ToLower(severity)).Valid() {
				return newInvalidArgsError(fmt.Errorf("invalid --severity %q", severity))
			}
			return &ExitError{Code: ExitUnavailable, Err: fmt.Errorf("persisted findings lookup is scheduled for v0.6: %w", app.ErrNotImplemented)}
		},
	}
	cmd.Flags().StringVar(&scanID, "scan-id", "", "target scan identifier")
	cmd.Flags().StringVar(&severity, "severity", "", "filter by severity")
	cmd.Flags().StringVar(&format, "format", "text", "output format (text|json)")
	return cmd
}

func newHistoryCmd(_ *appState) *cobra.Command {
	var before string
	var yes bool

	historyCmd := &cobra.Command{
		Use:   "history",
		Short: "List saved local scan history (v0.6)",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			return &ExitError{Code: ExitUnavailable, Err: fmt.Errorf("SQLite scan history is scheduled for v0.6: %w", app.ErrNotImplemented)}
		},
	}

	clearCmd := &cobra.Command{
		Use:   "clear",
		Short: "Delete saved local scan history entries (v0.6/v0.7)",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if !yes {
				return newInvalidArgsError(fmt.Errorf("destructive action requires --yes confirmation"))
			}
			return &ExitError{Code: ExitUnavailable, Err: fmt.Errorf("history clearing is scheduled for v0.6/v0.7: %w", app.ErrNotImplemented)}
		},
	}
	clearCmd.Flags().StringVar(&before, "before", "", "prune scans older than duration (e.g. 30d)")
	clearCmd.Flags().BoolVar(&yes, "yes", false, "confirm history deletion without prompt")

	historyCmd.AddCommand(clearCmd)
	return historyCmd
}

func newReportCmd(_ *appState) *cobra.Command {
	var format, outputPath, scanID string
	cmd := &cobra.Command{
		Use:   "report",
		Short: "Export a report from a saved scan ID (v0.6/v0.7; use scan --format json now)",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			format = strings.ToLower(strings.TrimSpace(format))
			if format != "json" && format != "html" && format != "sarif" {
				return newInvalidArgsError(fmt.Errorf("invalid --format %q: expected json, html, or sarif", format))
			}
			return &ExitError{Code: ExitUnavailable, Err: fmt.Errorf("stored-scan report export is scheduled for v0.6/v0.7 (use 'dvs scan <path> --format json' in v0.2): %w", app.ErrNotImplemented)}
		},
	}
	cmd.Flags().StringVar(&format, "format", "json", "report format (json|html|sarif)")
	cmd.Flags().StringVar(&outputPath, "output", "", "destination file path")
	cmd.Flags().StringVar(&scanID, "scan-id", "", "scan ID to export")
	return cmd
}

func newInitCmd(_ *appState) *cobra.Command {
	var force bool
	cmd := &cobra.Command{
		Use:   "init",
		Short: "Scaffold a project .dvs.yaml configuration file (v0.7)",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			return &ExitError{Code: ExitUnavailable, Err: fmt.Errorf("dvs init is scheduled for v0.7: %w", app.ErrNotImplemented)}
		},
	}
	cmd.Flags().BoolVar(&force, "force", false, "overwrite existing .dvs.yaml")
	return cmd
}
